"""Deterministic SOAR blast-radius evaluator and hard safety policy blocks."""
from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.demo_catalog import DEMO_WORKSPACE_ID
from app.sentinel_mcp.incidents_arm import check_watchlists
from app.workspaces.credentials import GRAPH_SCOPE, acquire_workspace_token
from app.workspaces.registry import resolve_workspace

GLOBAL_ADMIN_ROLE_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"
AZURE_WIRESERVER_NET = ipaddress.ip_network("168.63.129.16/32")
LOOPBACK_V4_NET = ipaddress.ip_network("127.0.0.0/8")
LINK_LOCAL_V4_NET = ipaddress.ip_network("169.254.0.0/16")
AWS_IPV6_IMDS_NET = ipaddress.ip_network("fd00:ec2::254/128")

RFC1918_AND_ULA_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

PROTECTED_WATCHLIST_ALIASES = frozenset({
    "authorizedscanners",
    "authorizedinfrastructure",
    "critical_infrastructure_hosts",
    "domain_controllers",
})

ACTION_META: dict[str, dict[str, Any]] = {
    "incident_update": {"reversible": True, "default_risk": "low", "target_type": "incident"},
    "incident_comment": {"reversible": True, "default_risk": "low", "target_type": "incident"},
    "watchlist_upsert": {"reversible": True, "default_risk": "medium", "target_type": "watchlist"},
    "ti_create": {"reversible": True, "default_risk": "medium", "target_type": "indicator"},
    "entra_revoke_sessions": {"reversible": False, "default_risk": "high", "target_type": "user"},
    "entra_disable_user": {"reversible": True, "default_risk": "high", "target_type": "user"},
    "entra_disable_service_principal": {"reversible": True, "default_risk": "high", "target_type": "service_principal"},
    "mde_isolate_device": {"reversible": True, "default_risk": "high", "target_type": "device"},
    "s1_isolate_endpoint": {"reversible": True, "default_risk": "high", "target_type": "device"},
    "network_block_ip": {"reversible": True, "default_risk": "high", "target_type": "ip"},
    "rule_deploy": {"reversible": True, "default_risk": "medium", "target_type": "rule"},
    "rule_update": {"reversible": True, "default_risk": "medium", "target_type": "rule"},
    "sentinel_workbook_upsert": {"reversible": True, "default_risk": "low", "target_type": "workbook"},
    "playbook_trigger": {"reversible": False, "default_risk": "high", "target_type": "playbook"},
}

SUPPORTED_ACTION_TYPES: frozenset[str] = frozenset(ACTION_META.keys())


def is_reversible_action(action_type: str) -> bool:
    meta = ACTION_META.get(action_type)
    return bool(meta["reversible"]) if meta else False


def default_target_type(action_type: str) -> str:
    meta = ACTION_META.get(action_type)
    return str(meta["target_type"]) if meta else "resource"


def default_risk_for(action_type: str) -> str:
    meta = ACTION_META.get(action_type)
    return str(meta["default_risk"]) if meta else "medium"


def _overlaps(
    a: ipaddress.IPv4Network | ipaddress.IPv6Network,
    b: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    return a.version == b.version and a.overlaps(b)


def _check_entra_cached_identity(tenant_id: str, target_low: str, *, is_demo: bool) -> tuple[bool, str]:
    """Check cached Entra directory (or demo Entra directory) for Global Admin or CA-excluded break-glass."""
    from app.entra import cache as entra_cache

    domains_sources: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    people_dom = entra_cache.read_domain(tenant_id, "people")
    roles_dom = entra_cache.read_domain(tenant_id, "roles")
    ca_dom = entra_cache.read_domain(tenant_id, "ca")
    if people_dom and roles_dom:
        domains_sources.append((
            people_dom.get("data") or {},
            roles_dom.get("data") or {},
            (ca_dom or {}).get("data") or {},
        ))

    if is_demo:
        from app.entra import demo as entra_demo

        domains_sources.append((
            (entra_demo._people().get("data") or {}),  # noqa: SLF001
            (entra_demo._roles().get("data") or {}),  # noqa: SLF001
            {},
        ))

    for people_data, roles_data, ca_data in domains_sources:
        users = people_data.get("users") or []
        matched_user = None
        for u in users:
            uid = str(u.get("id") or "").lower()
            upn = str(u.get("upn") or u.get("userPrincipalName") or "").lower()
            mail = str(u.get("mail") or "").lower()
            if target_low in {s for s in (uid, upn, mail) if s}:
                matched_user = u
                break
        if matched_user is None:
            continue

        uid = str(matched_user.get("id") or "")
        upn = str(matched_user.get("upn") or target_low)
        if (
            upn.lower().startswith("bg-")
            or "breakglass" in upn.lower()
            or "break glass" in str(matched_user.get("display_name") or "").lower()
        ):
            return (
                True,
                f"Account '{target_low}' is a protected break-glass emergency account and cannot be disabled.",
            )

        defs_by_id = {
            str(d.get("id") or ""): str(d.get("template_id") or "")
            for d in (roles_data.get("definitions") or [])
        }
        for asg in roles_data.get("assignments") or []:
            if str(asg.get("principal_id") or "") == uid:
                rid = str(asg.get("role_id") or "")
                tmpl = str(asg.get("role_template_id") or defs_by_id.get(rid) or "")
                rname = str(asg.get("role_name") or "").lower()
                if tmpl == GLOBAL_ADMIN_ROLE_TEMPLATE_ID or rname == "global administrator":
                    return (
                        True,
                        f"Account '{target_low}' holds Global Administrator ({GLOBAL_ADMIN_ROLE_TEMPLATE_ID}) and cannot be disabled.",
                    )

        policies = [
            p for p in (ca_data.get("policies") or [])
            if str(p.get("state") or "").lower() == "enabled"
        ]
        if policies:
            excluded_from_all = all(
                uid in (p.get("exclude_users") or (p.get("users") or {}).get("excludeUsers") or [])
                for p in policies
            )
            if excluded_from_all:
                return (
                    True,
                    f"Account '{target_low}' is excluded from all Conditional Access policies (break-glass pattern) and cannot be disabled.",
                )

    return False, ""


_SAFE_GRAPH_USER_CHAR_MAP: dict[str, str] = {
    ch: ch for ch in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@+-"
}


async def _check_live_graph_identity(ws: dict[str, Any], target_user: str) -> tuple[bool, str]:
    """Best-effort live Microsoft Graph check for Global Administrator membership."""
    token, err = await acquire_workspace_token(ws, GRAPH_SCOPE)
    if err or not token:
        return False, ""
    stripped = (target_user or "").strip()
    if not stripped or len(stripped) > 128 or ".." in stripped:
        return False, ""
    if any(ch not in _SAFE_GRAPH_USER_CHAR_MAP for ch in stripped):
        return False, ""
    canonical_user = "".join(_SAFE_GRAPH_USER_CHAR_MAP[ch] for ch in stripped)
    encoded = quote(canonical_user, safe="")
    url = f"https://graph.microsoft.com/v1.0/users/{encoded}/transitiveMemberOf"
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
        if resp.status_code != 200:
            return False, ""
        for entry in (resp.json() or {}).get("value") or []:
            if not isinstance(entry, dict):
                continue
            tmpl = str(entry.get("roleTemplateId") or "").strip().lower()
            dname = str(entry.get("displayName") or "").strip().lower()
            if tmpl == GLOBAL_ADMIN_ROLE_TEMPLATE_ID or dname == "global administrator":
                return (
                    True,
                    f"Account '{target_user}' holds Global Administrator ({GLOBAL_ADMIN_ROLE_TEMPLATE_ID}) in Microsoft Graph and cannot be disabled.",
                )
    except Exception:  # noqa: BLE001
        return False, ""
    return False, ""


async def evaluate_blast_radius(
    *,
    action_type: str,
    target_id: str,
    params: dict[str, Any] | None = None,
    workspace_id: str | None = None,
    tenant_id: str = "default",
    operator_identifiers: set[str] | None = None,
    allow_internal_isolation: bool = False,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Evaluate target blast radius and enforce deterministic hard safety blocks."""
    p = dict(params or {})
    allow_internal = bool(allow_internal_isolation or p.get("allow_internal_isolation", False))
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    reversible = is_reversible_action(action_type)
    risk = default_risk_for(action_type)
    warnings: list[str] = []
    watchlist_matches: list[dict[str, Any]] = []

    raw_target = str(
        target_id
        or p.get("ip")
        or p.get("source_address_prefix")
        or p.get("user_principal_name")
        or p.get("upn")
        or p.get("user_id")
        or ""
    ).strip()

    def _result(*, blocked: bool, reason: str = "", rule: str = "") -> dict[str, Any]:
        return {
            "blocked": blocked,
            "reason": reason,
            "rule": rule,
            "action_type": action_type,
            "target_id": raw_target,
            "workspace_id": wid,
            "reversible": reversible,
            "risk": risk,
            "warnings": warnings,
            "watchlist_matches": watchlist_matches,
        }

    # ------------------------------------------------------------------ 1. network_block_ip
    if action_type == "network_block_ip":
        if not raw_target:
            return _result(
                blocked=True,
                reason="A target IP address or CIDR is required for network_block_ip.",
                rule="invalid_ip",
            )
        try:
            net = ipaddress.ip_network(raw_target, strict=False)
        except ValueError:
            return _result(
                blocked=True,
                reason=f"Invalid IP address or CIDR '{raw_target}'.",
                rule="invalid_ip",
            )

        if _overlaps(net, LOOPBACK_V4_NET) or net.is_loopback:
            return _result(
                blocked=True,
                reason=f"Hard block: Loopback IP space ({raw_target}) is protected and cannot be blocked.",
                rule="loopback",
            )

        if _overlaps(net, LINK_LOCAL_V4_NET) or _overlaps(net, AWS_IPV6_IMDS_NET) or net.is_link_local:
            return _result(
                blocked=True,
                reason=f"Hard block: Link-local / Cloud IMDS metadata IP ({raw_target} in 169.254.0.0/16) cannot be blocked.",
                rule="imds_link_local",
            )

        if _overlaps(net, AZURE_WIRESERVER_NET):
            return _result(
                blocked=True,
                reason=f"Hard block: Azure Fabric WireServer ({raw_target} / 168.63.129.16) is critical platform infrastructure and cannot be blocked.",
                rule="azure_wireserver",
            )

        if net.is_unspecified or net.is_multicast:
            return _result(
                blocked=True,
                reason=f"Hard block: Unspecified or multicast address ({raw_target}) cannot be blocked.",
                rule="unspecified_or_multicast",
            )

        if net.version == 4 and net.prefixlen < 24:
            return _result(
                blocked=True,
                reason=f"Hard block: IPv4 CIDR {net} is broader than /24 maximum containment subnet.",
                rule="cidr_too_broad",
            )
        if net.version == 6 and net.prefixlen < 64:
            return _result(
                blocked=True,
                reason=f"Hard block: IPv6 CIDR {net} is broader than /64 maximum containment subnet.",
                rule="cidr_too_broad",
            )

        is_rfc1918 = any(_overlaps(net, rnet) for rnet in RFC1918_AND_ULA_NETS)
        if is_rfc1918 and not allow_internal:
            return _result(
                blocked=True,
                reason=(
                    f"Hard block: RFC1918 internal address {raw_target} cannot be blocked unless "
                    "allow_internal_isolation=True is explicitly specified."
                ),
                rule="rfc1918_internal",
            )
        if is_rfc1918 and allow_internal:
            warnings.append("Internal RFC1918 isolation override enabled (allow_internal_isolation=True).")

        probes = {raw_target, str(net.network_address)}
        for probe in probes:
            wl_res = await check_watchlists(probe, workspace_id=wid, db=db)
            for m in wl_res.get("matches") or []:
                if m not in watchlist_matches:
                    watchlist_matches.append(m)
                alias = str(m.get("watchlist_alias") or "").strip()
                if alias.lower() in PROTECTED_WATCHLIST_ALIASES:
                    return _result(
                        blocked=True,
                        reason=f"Hard block: IP {raw_target} is listed in protected Sentinel Watchlist '{alias}'.",
                        rule="protected_watchlist",
                    )

        return _result(blocked=False)

    # ------------------------------------------------------------------ 2. entra_disable_user
    if action_type == "entra_disable_user":
        if not raw_target:
            return _result(
                blocked=True,
                reason="A target user UPN or object ID is required for entra_disable_user.",
                rule="missing_user",
            )

        target_low = raw_target.lower()
        op_ids = {str(x).strip().lower() for x in (operator_identifiers or set()) if str(x).strip()}
        if target_low in op_ids:
            return _result(
                blocked=True,
                reason=f"Hard block: Operator '{raw_target}' cannot disable their own account.",
                rule="self_lockout",
            )

        local_part = target_low.split("@", 1)[0]
        if (
            "breakglass" in target_low
            or "break-glass" in target_low
            or "break_glass" in target_low
            or local_part.startswith("bg-")
            or local_part in ("u-bg1", "u-bg2")
            or bool(p.get("is_break_glass"))
            or bool(p.get("ca_excluded"))
            or bool(p.get("ca_excluded_all"))
        ):
            return _result(
                blocked=True,
                reason=f"Hard block: Emergency break-glass / CA-excluded account '{raw_target}' cannot be disabled.",
                rule="break_glass",
            )

        raw_roles: list[str] = []
        for r_key in ("role_template_ids", "roles", "directory_roles"):
            val = p.get(r_key)
            if isinstance(val, list):
                raw_roles.extend(str(x).strip().lower() for x in val)
            elif isinstance(val, str) and val.strip():
                raw_roles.append(val.strip().lower())
        if p.get("roleTemplateId"):
            raw_roles.append(str(p["roleTemplateId"]).strip().lower())
        if p.get("is_global_admin"):
            raw_roles.append(GLOBAL_ADMIN_ROLE_TEMPLATE_ID)

        if (
            GLOBAL_ADMIN_ROLE_TEMPLATE_ID in raw_roles
            or "global administrator" in raw_roles
            or "global_admin" in raw_roles
            or "globaladmin" in raw_roles
            or local_part in ("globaladmin", "global-admin", "global_admin", "ga-admin")
        ):
            return _result(
                blocked=True,
                reason=(
                    f"Hard block: Account '{raw_target}' holds Global Administrator "
                    f"({GLOBAL_ADMIN_ROLE_TEMPLATE_ID}) and cannot be disabled."
                ),
                rule="global_administrator",
            )

        cached_blocked, cached_reason = _check_entra_cached_identity(tenant_id, target_low, is_demo=is_demo)
        if cached_blocked:
            return _result(blocked=True, reason=f"Hard block: {cached_reason}", rule="entra_protected_identity")

        if ws and not is_demo:
            live_blocked, live_reason = await _check_live_graph_identity(ws, raw_target)
            if live_blocked:
                return _result(blocked=True, reason=f"Hard block: {live_reason}", rule="graph_global_admin")

        wl_res = await check_watchlists(raw_target, workspace_id=wid, db=db)
        watchlist_matches.extend(wl_res.get("matches") or [])
        if any("vip" in str(m.get("watchlist_alias") or "").lower() for m in watchlist_matches):
            warnings.append(f"Account '{raw_target}' is in VIPUsers Watchlist — high business impact.")

        return _result(blocked=False)

    # ------------------------------------------------------------------ 3. Other SOAR actions
    if raw_target:
        wl_res = await check_watchlists(raw_target, workspace_id=wid, db=db)
        watchlist_matches.extend(wl_res.get("matches") or [])
        if is_demo:
            from app.demo_sentinel_extensions import list_demo_watchlists_catalog

            t_low_check = raw_target.strip().lower()
            for dw in list_demo_watchlists_catalog():
                for it in dw.get("items") or []:
                    if any(str(v).strip().lower() == t_low_check for v in it.values()):
                        watchlist_matches.append({"watchlist_alias": dw["alias"], "search_key": raw_target})
        if action_type in ("mde_isolate_device", "s1_isolate_endpoint"):
            for m in watchlist_matches:
                al = str(m.get("watchlist_alias") or "").strip().lower()
                if al in PROTECTED_WATCHLIST_ALIASES:
                    return _result(
                        blocked=True,
                        reason=f"Hard block: Endpoint '{raw_target}' belongs to protected infrastructure watchlist '{m.get('watchlist_alias')}'.",
                        rule="protected_infra_or_dc_host",
                    )
        if any("vip" in str(m.get("watchlist_alias") or "").lower() for m in watchlist_matches):
            warnings.append(f"Target '{raw_target}' matched VIP Watchlist.")
        if any("crownjewel" in str(m.get("watchlist_alias") or "").lower() for m in watchlist_matches):
            warnings.append(f"Target '{raw_target}' matched CrownJewelAssets Watchlist.")

    return _result(blocked=False)
