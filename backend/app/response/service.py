"""Safe SOAR execution, encrypted pre/post state ledger, dual-control policy, and 1-click rollback."""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import httpx
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.crypto import decrypt, encrypt
from app.core.http_pool import shared_async_client
from app.core.security import Principal
from app.demo_catalog import (
    DEMO_SUBSCRIPTION_ID,
    DEMO_WORKSPACE_ID,
    build_demo_incident_cache_records,
    list_demo_analytics_rules,
)
from app.models import Approval, AuditLog, SentinelIncidentCache, SoarAction, ToolCall
from app.response.blast_radius import (
    SUPPORTED_ACTION_TYPES,
    default_risk_for,
    default_target_type,
    evaluate_blast_radius,
    is_reversible_action,
)
from app.workspaces.credentials import GRAPH_SCOPE, acquire_workspace_token, get_workspace_arm_token
from app.workspaces.registry import resolve_workspace, workspace_arm_id

HTTP_TIMEOUT_S = 20.0
TIERED_DUAL_CONTROL_ACTIONS = frozenset({"entra_disable_user", "network_block_ip"})

# Tenant + workspace scoped Demo SOAR state overlay for deterministic E2E Demo Mode execution & rollback
_DEMO_SOAR_STATE: dict[str, dict[str, Any]] = {}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _demo_bucket(tenant_id: str, workspace_id: str) -> dict[str, Any]:
    key = f"{tenant_id or 'default'}:{workspace_id or DEMO_WORKSPACE_ID}"
    if key not in _DEMO_SOAR_STATE:
        _DEMO_SOAR_STATE[key] = {
            "incidents": {},
            "incident_comments": {},
            "watchlists": {},
            "ti_indicators": {},
            "blocked_ips": {},
            "disabled_users": {},
            "disabled_service_principals": {},
            "isolated_devices": {},
            "revoked_sessions": {},
            "analytics_rules": {},
            "portal_workbooks": {},
            "playbook_runs": [],
        }
    return _DEMO_SOAR_STATE[key]


def get_demo_soar_state(tenant_id: str = "default", workspace_id: str = DEMO_WORKSPACE_ID) -> dict[str, Any]:
    """Return a copy of active Demo Mode SOAR state for ``(tenant_id, workspace_id)``."""
    b = _demo_bucket(tenant_id, workspace_id)
    return {
        "incidents": dict(b["incidents"]),
        "incident_comments": {k: list(v) for k, v in b["incident_comments"].items()},
        "watchlists": dict(b["watchlists"]),
        "ti_indicators": dict(b["ti_indicators"]),
        "blocked_ips": dict(b["blocked_ips"]),
        "disabled_users": dict(b["disabled_users"]),
        "disabled_service_principals": dict(b.get("disabled_service_principals") or {}),
        "isolated_devices": dict(b.get("isolated_devices") or {}),
        "revoked_sessions": dict(b["revoked_sessions"]),
        "analytics_rules": dict(b["analytics_rules"]),
        "portal_workbooks": dict(b["portal_workbooks"]),
        "playbook_runs": list(b["playbook_runs"]),
    }


def clear_demo_soar_state(
    tenant_id: str | None = None,
    workspace_id: str = DEMO_WORKSPACE_ID,
) -> int:
    """Clear active in-memory Demo SOAR overlays for ``workspace_id``."""
    wid = workspace_id or DEMO_WORKSPACE_ID
    if tenant_id is None:
        suffix = f":{wid}"
        keys = [k for k in _DEMO_SOAR_STATE if k.endswith(suffix)]
    else:
        keys = [k for k in (f"{tenant_id or 'default'}:{wid}", f"default:{wid}") if k in _DEMO_SOAR_STATE]
    for k in keys:
        _DEMO_SOAR_STATE.pop(k, None)
    return len(keys)


def list_demo_custom_watchlist_items(workspace_id: str = DEMO_WORKSPACE_ID) -> list[dict[str, Any]]:
    """Return custom Watchlist entries added via SOAR across demo buckets for ``workspace_id``."""
    out: list[dict[str, Any]] = []
    suffix = f":{workspace_id}"
    for key, bucket in _DEMO_SOAR_STATE.items():
        if key.endswith(suffix):
            out.extend(bucket["watchlists"].values())
    return out


def current_approval_policy() -> str:
    pol = str(get_settings().soar_approval_policy or "single_approver").strip().lower()
    if pol in ("single_approver", "tiered_dual_control", "strict_dual_control"):
        return pol
    return "single_approver"


def policy_requires_dual_control(policy: str, action_type: str) -> bool:
    if policy == "strict_dual_control":
        return True
    if policy == "tiered_dual_control":
        return action_type in TIERED_DUAL_CONTROL_ACTIONS
    return False


def _encrypt_state(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return encrypt(raw)


def _decrypt_state(ciphertext: str) -> dict[str, Any]:
    if not ciphertext:
        return {}
    dec = decrypt(ciphertext)
    if not dec:
        return {}
    try:
        parsed = json.loads(dec)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def action_to_dict(row: SoarAction) -> dict[str, Any]:
    desired = _decrypt_state(row.desired_encrypted)
    before = _decrypt_state(row.before_encrypted) if row.before_encrypted else None
    after = _decrypt_state(row.after_encrypted) if row.after_encrypted else None
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "workspace_id": row.workspace_id,
        "case_id": row.case_id,
        "incident_arm_id": row.incident_arm_id,
        "tool_call_id": row.tool_call_id,
        "action_type": row.action_type,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "operation": row.operation,
        "status": row.status,
        "risk": row.risk,
        "reversible": is_reversible_action(row.action_type),
        "summary": row.summary_json or {},
        "blast_radius": row.blast_radius_json or {},
        "desired": desired,
        "before_state": before,
        "after_state": after,
        "has_before_state": bool(row.before_encrypted),
        "has_after_state": bool(row.after_encrypted),
        "expected_state_hash": row.expected_state_hash,
        "requires_dual_approval": bool(row.requires_dual_approval),
        "requested_by": row.requested_by,
        "requested_at": _iso(row.requested_at),
        "decided_by": row.decided_by,
        "decided_at": _iso(row.decided_at),
        "second_approver": row.second_approver,
        "second_approved_at": _iso(row.second_approved_at),
        "decision_reason": row.decision_reason,
        "applied_by": row.applied_by,
        "applied_at": _iso(row.applied_at),
        "rolled_back_by": row.rolled_back_by,
        "rolled_back_at": _iso(row.rolled_back_at),
        "error_code": row.error_code,
        "error_message": row.error_message,
        "rollback_of": row.rollback_of,
        "evidence_id": row.evidence_id,
    }


def _extract_incident_number(target_id: str, incident_arm_id: str | None, params: dict[str, Any]) -> int | None:
    if params.get("incident_number") is not None:
        try:
            return int(params["incident_number"])
        except (TypeError, ValueError):
            pass
    cleaned = str(target_id or "").strip().lstrip("#")
    if cleaned.isdigit():
        return int(cleaned)
    m = re.search(r"(\d{3,7})$", str(incident_arm_id or "").strip())
    if m:
        return int(m.group(1))
    return None


def _ip_rule_name(ip_or_cidr: str) -> str:
    ip_hash = hashlib.sha256(ip_or_cidr.strip().encode("utf-8")).hexdigest()[:10]
    return f"SAW-Deny-{ip_hash}"


def _default_demo_nsg_arm_id() -> str:
    return (
        f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-corp"
        "/providers/Microsoft.Network/networkSecurityGroups/nsg-contoso-edge"
    )


async def _ensure_demo_incident_row(
    db: AsyncSession,
    *,
    tenant_id: str,
    workspace_id: str,
    incident_number: int,
) -> SentinelIncidentCache | None:
    row = (
        await db.execute(
            select(SentinelIncidentCache).where(
                SentinelIncidentCache.workspace_id == workspace_id,
                SentinelIncidentCache.incident_number == incident_number,
            )
        )
    ).scalar_one_or_none()
    if row is not None:
        return row
    if workspace_id == DEMO_WORKSPACE_ID:
        for rec in build_demo_incident_cache_records(tenant_id):
            if int(rec["incident_number"]) == incident_number:
                new_row = SentinelIncidentCache(**rec)
                db.add(new_row)
                await db.flush()
                return new_row
    return None


def _require_arm_path(arm_id: str, label: str) -> str:
    cleaned = (arm_id or "").strip()
    if not cleaned.startswith("/subscriptions/"):
        raise HTTPException(status_code=400, detail=f"Valid ARM resource ID starting with '/subscriptions/' is required for {label}.")
    return cleaned


# --------------------------------------------------------------------------- Demo Execution & Rollback
async def _execute_demo_action(
    db: AsyncSession,
    action: SoarAction,
    desired: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    wid = action.workspace_id or DEMO_WORKSPACE_ID
    bucket = _demo_bucket(action.tenant_id, wid)
    atype = action.action_type
    now_iso = _iso(_now()) or ""

    if atype == "incident_update":
        inc_num = _extract_incident_number(action.target_id, action.incident_arm_id, desired)
        if inc_num is None:
            raise HTTPException(status_code=400, detail="incident_number or numeric target_id is required for incident_update.")
        row = await _ensure_demo_incident_row(db, tenant_id=action.tenant_id, workspace_id=wid, incident_number=inc_num)
        if row is None:
            raise HTTPException(status_code=404, detail=f"Incident #{inc_num} not found in workspace '{wid}'.")
        before = {
            "incident_number": row.incident_number,
            "status": row.status,
            "severity": row.severity,
            "classification": row.classification,
            "owner_upn": row.owner_upn,
            "title": row.title,
            "description": row.description,
            "etag": row.etag,
            "watchlist_tags": list(row.watchlist_tags_json or []),
        }
        if desired.get("status"):
            row.status = str(desired["status"])
        if desired.get("severity"):
            row.severity = str(desired["severity"])
        if "classification" in desired:
            row.classification = str(desired["classification"]) if desired["classification"] else None
        if "owner_upn" in desired or "owner" in desired:
            owner_val = desired.get("owner_upn")
            if owner_val is None and isinstance(desired.get("owner"), dict):
                owner_val = desired["owner"].get("userPrincipalName")
            elif owner_val is None and isinstance(desired.get("owner"), str):
                owner_val = desired["owner"]
            row.owner_upn = str(owner_val) if owner_val else None
        if desired.get("title"):
            row.title = str(desired["title"])[:512]
        if desired.get("description"):
            row.description = str(desired["description"])
        if isinstance(desired.get("labels"), list):
            row.watchlist_tags_json = [str(x) for x in desired["labels"] if str(x)]
        row.etag = f'"{inc_num}-v{uuid.uuid4().hex[:6]}"'
        row.last_modified_utc = _now()

        after = {
            "incident_number": row.incident_number,
            "status": row.status,
            "severity": row.severity,
            "classification": row.classification,
            "owner_upn": row.owner_upn,
            "title": row.title,
            "description": row.description,
            "etag": row.etag,
            "watchlist_tags": list(row.watchlist_tags_json or []),
        }
        bucket["incidents"][str(inc_num)] = dict(after)
        return before, after

    if atype == "incident_comment":
        inc_key = str(_extract_incident_number(action.target_id, action.incident_arm_id, desired) or action.target_id)
        comment_id = str(desired.get("comment_id") or uuid.uuid4())
        msg = str(desired.get("message") or desired.get("comment") or "SAW SOAR automated note")
        before = {"incident_key": inc_key, "comment_id": comment_id, "existed": False}
        entry = {"comment_id": comment_id, "message": msg, "author": action.requested_by, "created_at": now_iso}
        bucket["incident_comments"].setdefault(inc_key, []).append(entry)
        return before, {"incident_key": inc_key, "comment": entry}

    if atype == "watchlist_upsert":
        alias = str(desired.get("watchlist_alias") or action.target_id or "CustomWatchlist")
        search_key = str(desired.get("search_key") or desired.get("entity_value") or action.target_id)
        item_id = str(desired.get("item_id") or hashlib.sha256(f"{alias}:{search_key}".encode("utf-8")).hexdigest()[:16])
        wl_key = f"{alias}:{search_key.lower()}"
        prior = bucket["watchlists"].get(wl_key)
        before = {"wl_key": wl_key, "existed": prior is not None, "prior_item": prior}
        new_entry = {
            "item_id": item_id,
            "watchlist_alias": alias,
            "watchlist_name": str(desired.get("watchlist_name") or alias),
            "search_key": search_key,
            "item": desired.get("item") or {"SearchKey": search_key, "AddedBy": "SAW-SOAR"},
            "updated_at": now_iso,
        }
        bucket["watchlists"][wl_key] = new_entry
        return before, new_entry

    if atype == "ti_create":
        ind_val = str(desired.get("indicator") or action.target_id)
        ind_id = str(desired.get("indicator_id") or f"saw-ti-{uuid.uuid4().hex[:12]}")
        prior = bucket["ti_indicators"].get(ind_id)
        before = {"indicator_id": ind_id, "existed": prior is not None, "prior": prior}
        created = {
            "indicator_id": ind_id,
            "indicator": ind_val,
            "pattern_type": str(desired.get("pattern_type") or "ipv4-addr"),
            "pattern": str(desired.get("pattern") or f"[ipv4-addr:value = '{ind_val}']"),
            "confidence": int(desired.get("confidence") or 90),
            "valid_from": now_iso,
            "valid_until": _iso(_now() + timedelta(days=int(desired.get("ttl_days") or 30))),
        }
        bucket["ti_indicators"][ind_id] = created
        return before, created

    if atype == "entra_revoke_sessions":
        upn = action.target_id.strip().lower()
        prior = bucket["revoked_sessions"].get(upn)
        before = {
            "user_principal_name": action.target_id,
            "signInSessionsValidFromDateTime": (prior or {}).get("signInSessionsValidFromDateTime", "2026-01-01T00:00:00Z"),
        }
        after = {
            "user_principal_name": action.target_id,
            "revoked": True,
            "signInSessionsValidFromDateTime": now_iso,
        }
        bucket["revoked_sessions"][upn] = after
        return before, after

    if atype == "entra_disable_user":
        upn = action.target_id.strip().lower()
        prior_entry = bucket["disabled_users"].get(upn)
        was_enabled = True if prior_entry is None else bool(prior_entry.get("accountEnabled", False))
        before = {
            "user_principal_name": action.target_id,
            "accountEnabled": was_enabled,
        }
        after = {
            "user_principal_name": action.target_id,
            "accountEnabled": False,
            "disabled_at": now_iso,
        }
        bucket["disabled_users"][upn] = after
        return before, after

    if atype == "entra_disable_service_principal":
        sp_key = action.target_id.strip().lower()
        sp_map = bucket.setdefault("disabled_service_principals", {})
        prior_sp = sp_map.get(sp_key)
        was_sp_enabled = True if prior_sp is None else bool(prior_sp.get("accountEnabled", False))
        before = {"service_principal": action.target_id, "accountEnabled": was_sp_enabled}
        after = {"service_principal": action.target_id, "accountEnabled": False, "disabled_at": now_iso}
        sp_map[sp_key] = after
        return before, after

    if atype in ("mde_isolate_device", "s1_isolate_endpoint"):
        dev_key = action.target_id.strip().lower()
        iso_map = bucket.setdefault("isolated_devices", {})
        prior_iso = iso_map.get(dev_key)
        iso_type = str(desired.get("isolation_type") or ("SentinelOneNetworkQuarantine" if atype == "s1_isolate_endpoint" else "Selective"))
        before = {"device": action.target_id, "isolated": bool(prior_iso and prior_iso.get("isolated", False))}
        after = {
            "device": action.target_id,
            "isolated": True,
            "edr_provider": "SentinelOne" if atype == "s1_isolate_endpoint" else "MicrosoftDefender",
            "isolation_type": iso_type,
            "isolated_at": now_iso,
        }
        iso_map[dev_key] = after
        return before, after

    if atype == "network_block_ip":
        ip_val = action.target_id.strip()
        nsg_arm_id = str(desired.get("nsg_arm_id") or _default_demo_nsg_arm_id())
        rule_name = _ip_rule_name(ip_val)
        used_priorities = {int(v.get("priority", 100)) for v in bucket["blocked_ips"].values()}
        priority = next((p for p in range(100, 401) if p not in used_priorities), 400)
        prior_rule = bucket["blocked_ips"].get(ip_val)
        before = {
            "ip": ip_val,
            "nsg_arm_id": nsg_arm_id,
            "rule_name": rule_name,
            "existed": prior_rule is not None,
            "prior_rule": prior_rule,
        }
        after = {
            "ip": ip_val,
            "nsg_arm_id": nsg_arm_id,
            "rule_name": rule_name,
            "priority": priority,
            "access": "Deny",
            "direction": "Inbound",
            "sourceAddressPrefix": ip_val,
            "blocked": True,
            "applied_at": now_iso,
        }
        bucket["blocked_ips"][ip_val] = after
        return before, after

    if atype in ("rule_deploy", "rule_update"):
        rule_id = str(desired.get("rule_id") or action.target_id or f"saw-rule-{uuid.uuid4().hex[:8]}")
        prior_rule = bucket["analytics_rules"].get(rule_id)
        if prior_rule is None:
            for base_r in list_demo_analytics_rules():
                if base_r["name"] == rule_id or base_r["id"] == rule_id:
                    prior_rule = dict(base_r)
                    break
        before = {"rule_id": rule_id, "existed": prior_rule is not None, "prior_rule": prior_rule}
        after = {
            **(prior_rule or {}),
            "id": rule_id,
            "name": rule_id.split("/")[-1],
            "display_name": str(desired.get("display_name") or (prior_rule or {}).get("display_name") or rule_id),
            "query": str(desired.get("query") or desired.get("kql_query") or (prior_rule or {}).get("query") or ""),
            "severity": str(desired.get("severity") or (prior_rule or {}).get("severity") or "Medium"),
            "enabled": bool(desired.get("enabled", True)),
            "updated_at": now_iso,
        }
        bucket["analytics_rules"][rule_id] = after
        return before, after

    if atype == "sentinel_workbook_upsert":
        from app.demo_catalog import DEMO_RESOURCE_GROUP
        from app.portal_workbooks.service import get_seeded_demo_portal_workbook

        raw_wb = str(desired.get("workbook_id_guid") or action.target_id or uuid.uuid4()).strip()
        wb_guid = raw_wb.rstrip("/").split("/")[-1]
        wb_arm_id = (
            raw_wb
            if raw_wb.startswith("/subscriptions/")
            else (
                f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{DEMO_RESOURCE_GROUP}"
                f"/providers/Microsoft.Insights/workbooks/{wb_guid}"
            )
        )
        source_id = str(
            desired.get("source_id")
            or desired.get("workspace_arm_id")
            or (
                f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{DEMO_RESOURCE_GROUP}"
                f"/providers/Microsoft.OperationalInsights/workspaces/{wid}"
            )
        )
        prior_wb = bucket["portal_workbooks"].get(wb_guid)
        if prior_wb is None:
            prior_wb = get_seeded_demo_portal_workbook(wb_guid, workspace_id=wid)
        nb_raw = desired.get("notebook_json")
        if isinstance(nb_raw, str):
            try:
                nb_dict = json.loads(nb_raw)
            except ValueError:
                nb_dict = {}
            serialized_str = nb_raw
        elif isinstance(nb_raw, dict):
            nb_dict = dict(nb_raw)
            serialized_str = json.dumps(nb_dict)
        else:
            nb_dict = {"version": "Notebook/1.0", "items": [], "isLocked": False}
            serialized_str = json.dumps(nb_dict)

        display_name = str(
            desired.get("display_name")
            or (prior_wb or {}).get("display_name")
            or ((prior_wb or {}).get("properties") or {}).get("displayName")
            or wb_guid
        )
        before = {
            "workbook_id_guid": wb_guid,
            "workbook_arm_id": wb_arm_id,
            "existed": prior_wb is not None,
            "prior_workbook": prior_wb,
        }
        after = {
            "id": wb_arm_id,
            "name": wb_guid,
            "type": "Microsoft.Insights/workbooks",
            "kind": "shared",
            "location": str(desired.get("location") or "eastus"),
            "display_name": display_name,
            "category": "sentinel",
            "source_id": source_id,
            "notebook_json": nb_dict,
            "properties": {
                "displayName": display_name,
                "serializedData": serialized_str,
                "version": "Notebook/1.0",
                "category": "sentinel",
                "sourceId": source_id,
                "timeModified": now_iso,
            },
            "updated_at": now_iso,
        }
        bucket["portal_workbooks"][wb_guid] = after
        return before, after

    if atype == "playbook_trigger":
        logic_app_id = str(desired.get("logic_app_resource_id") or action.target_id)
        tracking_id = f"run-{uuid.uuid4().hex[:12]}"
        before = {"logic_app_resource_id": logic_app_id, "triggered_before": len(bucket["playbook_runs"])}
        after = {
            "logic_app_resource_id": logic_app_id,
            "incident_arm_id": action.incident_arm_id or "",
            "tracking_id": tracking_id,
            "status": "Succeeded",
            "triggered_at": now_iso,
        }
        bucket["playbook_runs"].append(after)
        return before, after

    raise HTTPException(status_code=400, detail=f"Unsupported action_type '{atype}'.")


async def _rollback_demo_action(
    db: AsyncSession,
    action: SoarAction,
    before: dict[str, Any],
) -> dict[str, Any]:
    wid = action.workspace_id or DEMO_WORKSPACE_ID
    bucket = _demo_bucket(action.tenant_id, wid)
    atype = action.action_type

    if atype == "incident_update":
        inc_num = int(before.get("incident_number") or _extract_incident_number(action.target_id, action.incident_arm_id, {}) or 0)
        row = await _ensure_demo_incident_row(db, tenant_id=action.tenant_id, workspace_id=wid, incident_number=inc_num)
        if row is not None:
            row.status = str(before.get("status") or "New")
            row.severity = str(before.get("severity") or "Medium")
            row.classification = before.get("classification")
            row.owner_upn = before.get("owner_upn")
            if before.get("title"):
                row.title = str(before["title"])
            if "description" in before and before["description"] is not None:
                row.description = str(before["description"])
            if before.get("etag"):
                row.etag = str(before["etag"])
            if "watchlist_tags" in before:
                row.watchlist_tags_json = list(before.get("watchlist_tags") or [])
            row.last_modified_utc = _now()
        bucket["incidents"][str(inc_num)] = dict(before)
        return {"restored": True, "incident_number": inc_num, "state": before}

    if atype == "incident_comment":
        inc_key = str(before.get("incident_key") or "")
        cid = str(before.get("comment_id") or "")
        comments = bucket["incident_comments"].get(inc_key) or []
        bucket["incident_comments"][inc_key] = [c for c in comments if c.get("comment_id") != cid]
        return {"restored": True, "deleted_comment_id": cid}

    if atype == "watchlist_upsert":
        wl_key = str(before.get("wl_key") or "")
        if before.get("existed") and isinstance(before.get("prior_item"), dict):
            bucket["watchlists"][wl_key] = dict(before["prior_item"])
        else:
            bucket["watchlists"].pop(wl_key, None)
        return {"restored": True, "wl_key": wl_key}

    if atype == "ti_create":
        ind_id = str(before.get("indicator_id") or "")
        if before.get("existed") and isinstance(before.get("prior"), dict):
            bucket["ti_indicators"][ind_id] = dict(before["prior"])
        else:
            bucket["ti_indicators"].pop(ind_id, None)
        return {"restored": True, "indicator_id": ind_id}

    if atype == "entra_disable_user":
        upn = str(before.get("user_principal_name") or action.target_id).strip().lower()
        prior_enabled = bool(before.get("accountEnabled", True))
        if prior_enabled:
            bucket["disabled_users"].pop(upn, None)
        else:
            bucket["disabled_users"][upn] = {"user_principal_name": action.target_id, "accountEnabled": False}
        return {"restored": True, "user_principal_name": action.target_id, "accountEnabled": prior_enabled}

    if atype == "entra_disable_service_principal":
        sp_key = str(before.get("service_principal") or action.target_id).strip().lower()
        prior_enabled = bool(before.get("accountEnabled", True))
        sp_map = bucket.setdefault("disabled_service_principals", {})
        if prior_enabled:
            sp_map.pop(sp_key, None)
        else:
            sp_map[sp_key] = {"service_principal": action.target_id, "accountEnabled": False}
        return {"restored": True, "service_principal": action.target_id, "accountEnabled": prior_enabled}

    if atype in ("mde_isolate_device", "s1_isolate_endpoint"):
        dev_key = str(before.get("device") or action.target_id).strip().lower()
        was_iso = bool(before.get("isolated", False))
        iso_map = bucket.setdefault("isolated_devices", {})
        if not was_iso:
            iso_map.pop(dev_key, None)
        return {"restored": True, "device": action.target_id, "isolated": was_iso}

    if atype == "network_block_ip":
        ip_val = str(before.get("ip") or action.target_id).strip()
        if before.get("existed") and isinstance(before.get("prior_rule"), dict):
            bucket["blocked_ips"][ip_val] = dict(before["prior_rule"])
        else:
            bucket["blocked_ips"].pop(ip_val, None)
        return {"restored": True, "ip": ip_val, "blocked": bool(before.get("existed"))}

    if atype in ("rule_deploy", "rule_update"):
        rule_id = str(before.get("rule_id") or action.target_id)
        if before.get("existed") and isinstance(before.get("prior_rule"), dict):
            bucket["analytics_rules"][rule_id] = dict(before["prior_rule"])
        else:
            bucket["analytics_rules"].pop(rule_id, None)
        return {"restored": True, "rule_id": rule_id}

    if atype == "sentinel_workbook_upsert":
        wb_guid = str(before.get("workbook_id_guid") or action.target_id).rstrip("/").split("/")[-1]
        if before.get("existed") and isinstance(before.get("prior_workbook"), dict):
            bucket["portal_workbooks"][wb_guid] = dict(before["prior_workbook"])
        else:
            bucket["portal_workbooks"].pop(wb_guid, None)
        return {
            "restored": True,
            "workbook_id_guid": wb_guid,
            "existed": bool(before.get("existed")),
        }

    raise HTTPException(status_code=400, detail=f"Action '{atype}' is not reversible.")


# --------------------------------------------------------------------------- Live ARM & Graph Execution / Rollback
async def _execute_live_action(
    ws: dict[str, Any],
    action: SoarAction,
    desired: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    atype = action.action_type
    ws_arm = workspace_arm_id(ws)

    if atype in ("entra_revoke_sessions", "entra_disable_user"):
        token, err = await acquire_workspace_token(ws, GRAPH_SCOPE)
        if err or not token:
            raise HTTPException(status_code=502, detail=err or "Unable to acquire Microsoft Graph token.")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        encoded_user = quote(action.target_id.strip(), safe="@._-")
        user_url = f"https://graph.microsoft.com/v1.0/users/{encoded_user}"
        async with shared_async_client(timeout=HTTP_TIMEOUT_S, caller_httpx=httpx) as client:
            get_r = await client.get(
                user_url,
                params={"$select": "id,userPrincipalName,accountEnabled,signInSessionsValidFromDateTime"},
                headers=headers,
            )
            if get_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Microsoft Graph user lookup failed: HTTP {get_r.status_code}")
            before = get_r.json()
            if atype == "entra_revoke_sessions":
                rev_r = await client.post(f"{user_url}/revokeSignInSessions", headers=headers)
                if rev_r.status_code >= 400:
                    raise HTTPException(status_code=502, detail=f"Graph revokeSignInSessions failed: HTTP {rev_r.status_code}")
                return before, rev_r.json() if rev_r.content else {"value": True}
            patch_r = await client.patch(user_url, headers=headers, json={"accountEnabled": False})
            if patch_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Graph user disable failed: HTTP {patch_r.status_code}")
            return before, {"userPrincipalName": action.target_id, "accountEnabled": False}

    if atype == "entra_disable_service_principal":
        token, err = await acquire_workspace_token(ws, GRAPH_SCOPE)
        if err or not token:
            raise HTTPException(status_code=502, detail=err or "Unable to acquire Microsoft Graph token.")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        sp_id = quote(action.target_id.strip(), safe="-_")
        sp_url = f"https://graph.microsoft.com/v1.0/servicePrincipals/{sp_id}"
        async with shared_async_client(timeout=HTTP_TIMEOUT_S, caller_httpx=httpx) as client:
            get_r = await client.get(sp_url, params={"$select": "id,appId,displayName,accountEnabled"}, headers=headers)
            if get_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Graph servicePrincipal lookup failed: HTTP {get_r.status_code}")
            before = get_r.json()
            patch_r = await client.patch(sp_url, headers=headers, json={"accountEnabled": False})
            if patch_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Graph servicePrincipal disable failed: HTTP {patch_r.status_code}")
            return before, {"id": before.get("id"), "accountEnabled": False}

    if atype == "mde_isolate_device":
        token, err = await acquire_workspace_token(ws, "https://api.securitycenter.microsoft.com/.default")
        if err or not token:
            raise HTTPException(status_code=502, detail=err or "Unable to acquire Defender for Endpoint API token.")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        machine_id = quote(action.target_id.strip(), safe="-_.")
        iso_type = str(desired.get("isolation_type") or "Selective")
        comment = str(desired.get("comment") or action.rationale or "Isolated by Sentinel Agentic Workbench SOAR")[:250]
        async with shared_async_client(timeout=HTTP_TIMEOUT_S, caller_httpx=httpx) as client:
            post_r = await client.post(
                f"https://api.securitycenter.microsoft.com/api/machines/{machine_id}/isolate",
                headers=headers,
                json={"Comment": comment, "IsolationType": iso_type},
            )
            if post_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Defender isolate machine failed: HTTP {post_r.status_code}")
            return {"machine_id": action.target_id.strip()}, post_r.json() if post_r.content else {"isolated": True}

    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        raise HTTPException(status_code=502, detail=err or "Unable to acquire Azure Resource Manager token.")
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    async with shared_async_client(timeout=HTTP_TIMEOUT_S, caller_httpx=httpx) as client:
        if atype == "incident_update":
            inc_arm = _require_arm_path(action.incident_arm_id or action.target_id, "incident_update")
            url = f"https://management.azure.com{inc_arm}?api-version=2024-03-01"
            get_r = await client.get(url, headers=headers)
            if get_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Sentinel incident GET failed: HTTP {get_r.status_code}")
            before = get_r.json()
            updated_doc = json.loads(json.dumps(before))
            props = updated_doc.setdefault("properties", {})
            for fld in ("status", "severity", "classification", "classificationComment", "title", "description"):
                if fld in desired and desired[fld] is not None:
                    props[fld] = desired[fld]
            if desired.get("owner_upn"):
                props.setdefault("owner", {})["userPrincipalName"] = desired["owner_upn"]
            put_headers = dict(headers)
            if before.get("etag"):
                put_headers["If-Match"] = str(before["etag"])
            put_r = await client.put(url, headers=put_headers, json=updated_doc)
            if put_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Sentinel incident PUT failed: HTTP {put_r.status_code}")
            return before, put_r.json()

        if atype == "incident_comment":
            inc_arm = _require_arm_path(action.incident_arm_id or action.target_id, "incident_comment")
            comment_id = str(desired.get("comment_id") or uuid.uuid4())
            url = f"https://management.azure.com{inc_arm}/comments/{comment_id}?api-version=2024-03-01"
            body = {"properties": {"message": str(desired.get("message") or desired.get("comment") or "")}}
            put_r = await client.put(url, headers=headers, json=body)
            if put_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Sentinel comment PUT failed: HTTP {put_r.status_code}")
            return {"incident_arm_id": inc_arm, "comment_id": comment_id}, put_r.json()

        if atype == "watchlist_upsert":
            base_arm = _require_arm_path(ws_arm, "watchlist_upsert")
            alias = quote(str(desired.get("watchlist_alias") or action.target_id), safe="-_")
            item_id = quote(str(desired.get("item_id") or uuid.uuid4()), safe="-_")
            url = f"https://management.azure.com{base_arm}/providers/Microsoft.SecurityInsights/watchlists/{alias}/watchlistItems/{item_id}?api-version=2024-03-01"
            get_r = await client.get(url, headers=headers)
            existed = get_r.status_code == 200
            before = {"url": url, "existed": existed, "prior": get_r.json() if existed else None}
            put_r = await client.put(url, headers=headers, json={"properties": {"itemsKeyValue": desired.get("item") or {}}})
            if put_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Watchlist item PUT failed: HTTP {put_r.status_code}")
            return before, put_r.json()

        if atype == "ti_create":
            base_arm = _require_arm_path(ws_arm, "ti_create")
            url = f"https://management.azure.com{base_arm}/providers/Microsoft.SecurityInsights/threatIntelligence/main/createIndicator?api-version=2024-03-01"
            ind_val = str(desired.get("indicator") or action.target_id)
            payload = {
                "kind": "indicator",
                "properties": {
                    "displayName": f"SAW Blocked IOC: {ind_val}",
                    "patternType": str(desired.get("pattern_type") or "ipv4-addr"),
                    "pattern": str(desired.get("pattern") or f"[ipv4-addr:value = '{ind_val}']"),
                    "source": "Sentinel Agentic Workbench",
                    "confidence": int(desired.get("confidence") or 90),
                    "validFrom": _iso(_now()),
                },
            }
            post_r = await client.post(url, headers=headers, json=payload)
            if post_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Sentinel TI createIndicator failed: HTTP {post_r.status_code}")
            resp_json = post_r.json()
            return {"base_arm": base_arm, "indicator_name": resp_json.get("name", "")}, resp_json

        if atype == "network_block_ip":
            nsg_arm = _require_arm_path(str(desired.get("nsg_arm_id") or ""), "network_block_ip")
            rule_name = _ip_rule_name(action.target_id)
            nsg_url = f"https://management.azure.com{nsg_arm}?api-version=2023-11-01"
            nsg_r = await client.get(nsg_url, headers=headers)
            if nsg_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"NSG GET failed: HTTP {nsg_r.status_code}")
            nsg_json = nsg_r.json()
            sec_rules = (nsg_json.get("properties") or {}).get("securityRules") or []
            used_p = {int((sr.get("properties") or {}).get("priority") or 0) for sr in sec_rules}
            priority = next((p for p in range(100, 401) if p not in used_p), 400)
            rule_url = f"https://management.azure.com{nsg_arm}/securityRules/{rule_name}?api-version=2023-11-01"
            rule_body = {
                "properties": {
                    "protocol": "*",
                    "sourcePortRange": "*",
                    "destinationPortRange": "*",
                    "sourceAddressPrefix": action.target_id.strip(),
                    "destinationAddressPrefix": "*",
                    "access": "Deny",
                    "priority": priority,
                    "direction": "Inbound",
                    "description": "Contained by Sentinel Agentic Workbench SOAR",
                }
            }
            put_r = await client.put(rule_url, headers=headers, json=rule_body)
            if put_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"NSG securityRule PUT failed: HTTP {put_r.status_code}")
            return {"nsg_arm": nsg_arm, "rule_name": rule_name, "etag": nsg_json.get("etag", "")}, put_r.json()

        if atype in ("rule_deploy", "rule_update"):
            rule_arm = (
                action.target_id
                if action.target_id.startswith("/subscriptions/")
                else f"{_require_arm_path(ws_arm, atype)}/providers/Microsoft.SecurityInsights/alertRules/{quote(action.target_id, safe='-_')}"
            )
            url = f"https://management.azure.com{rule_arm}?api-version=2024-03-01"
            get_r = await client.get(url, headers=headers)
            existed = get_r.status_code == 200
            before = {"rule_arm": rule_arm, "existed": existed, "prior": get_r.json() if existed else None}
            rule_payload = desired.get("arm_payload") or {
                "kind": "Scheduled",
                "properties": {
                    "displayName": str(desired.get("display_name") or action.target_id),
                    "description": str(desired.get("description") or ""),
                    "severity": str(desired.get("severity") or "Medium"),
                    "enabled": bool(desired.get("enabled", True)),
                    "query": str(desired.get("query") or desired.get("kql_query") or ""),
                    "queryFrequency": str(desired.get("query_frequency") or "PT1H"),
                    "queryPeriod": str(desired.get("query_period") or "PT1H"),
                    "triggerOperator": "GreaterThan",
                    "triggerThreshold": 0,
                },
            }
            put_r = await client.put(url, headers=headers, json=rule_payload)
            if put_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Sentinel alertRule PUT failed: HTTP {put_r.status_code}")
            return before, put_r.json()

        if atype == "sentinel_workbook_upsert":
            sub = str(ws.get("subscription_id") or "").strip()
            rg = str(ws.get("resource_group") or "").strip()
            raw_wb = str(desired.get("workbook_id_guid") or action.target_id).strip()
            if raw_wb.startswith("/subscriptions/"):
                wb_arm = raw_wb
            else:
                if not sub or not rg:
                    raise HTTPException(
                        status_code=400,
                        detail="Workspace subscription_id and resource_group are required for sentinel_workbook_upsert.",
                    )
                wb_arm = (
                    f"/subscriptions/{quote(sub, safe='-_')}/resourceGroups/{quote(rg, safe='-_.')}"
                    f"/providers/Microsoft.Insights/workbooks/{quote(raw_wb, safe='-_')}"
                )
            get_url = f"https://management.azure.com{wb_arm}?canFetchContent=true&api-version=2023-06-01"
            put_url = f"https://management.azure.com{wb_arm}?api-version=2023-06-01"
            get_r = await client.get(get_url, headers=headers)
            existed = get_r.status_code == 200
            prior_json = get_r.json() if existed else None
            before = {"workbook_arm": wb_arm, "existed": existed, "prior": prior_json}
            nb_obj = desired.get("notebook_json") or {}
            serialized_str = nb_obj if isinstance(nb_obj, str) else json.dumps(nb_obj)
            location = str(
                desired.get("location")
                or ((prior_json or {}).get("location") if isinstance(prior_json, dict) else "")
                or ws.get("location")
                or "eastus"
            )
            source_id = str(desired.get("source_id") or desired.get("workspace_arm_id") or ws_arm or "")
            wb_payload = desired.get("arm_payload") or {
                "kind": "shared",
                "location": location,
                "properties": {
                    "displayName": str(desired.get("display_name") or raw_wb),
                    "serializedData": serialized_str,
                    "version": "Notebook/1.0",
                    "category": "sentinel",
                    "sourceId": source_id,
                },
            }
            put_r = await client.put(put_url, headers=headers, json=wb_payload)
            if put_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Sentinel workbook PUT failed: HTTP {put_r.status_code}")
            return before, put_r.json()

        if atype == "playbook_trigger":
            inc_arm = _require_arm_path(action.incident_arm_id or "", "playbook_trigger")
            logic_app_id = _require_arm_path(str(desired.get("logic_app_resource_id") or action.target_id), "playbook_trigger")
            url = f"https://management.azure.com{inc_arm}/runPlaybook?api-version=2024-03-01"
            post_r = await client.post(url, headers=headers, json={"LogicAppsResourceId": logic_app_id})
            if post_r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Sentinel runPlaybook failed: HTTP {post_r.status_code}")
            return {"incident_arm": inc_arm, "logic_app_id": logic_app_id}, {"triggered": True, "status_code": post_r.status_code}

    raise HTTPException(status_code=400, detail=f"Unsupported action_type '{atype}'.")


async def _rollback_live_action(
    ws: dict[str, Any],
    action: SoarAction,
    before: dict[str, Any],
) -> dict[str, Any]:
    atype = action.action_type

    if atype == "entra_disable_user":
        token, err = await acquire_workspace_token(ws, GRAPH_SCOPE)
        if err or not token:
            raise HTTPException(status_code=502, detail=err or "Unable to acquire Microsoft Graph token.")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        encoded_user = quote(action.target_id.strip(), safe="@._-")
        prior_enabled = bool(before.get("accountEnabled", True))
        async with shared_async_client(timeout=HTTP_TIMEOUT_S, caller_httpx=httpx) as client:
            r = await client.patch(
                f"https://graph.microsoft.com/v1.0/users/{encoded_user}",
                headers=headers,
                json={"accountEnabled": prior_enabled},
            )
            if r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Graph rollback failed: HTTP {r.status_code}")
        return {"restored": True, "accountEnabled": prior_enabled}

    if atype == "entra_disable_service_principal":
        token, err = await acquire_workspace_token(ws, GRAPH_SCOPE)
        if err or not token:
            raise HTTPException(status_code=502, detail=err or "Unable to acquire Microsoft Graph token.")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        sp_id = quote(str(before.get("id") or action.target_id).strip(), safe="-_")
        prior_enabled = bool(before.get("accountEnabled", True))
        async with shared_async_client(timeout=HTTP_TIMEOUT_S, caller_httpx=httpx) as client:
            r = await client.patch(
                f"https://graph.microsoft.com/v1.0/servicePrincipals/{sp_id}",
                headers=headers,
                json={"accountEnabled": prior_enabled},
            )
            if r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Graph servicePrincipal rollback failed: HTTP {r.status_code}")
        return {"restored": True, "accountEnabled": prior_enabled}

    if atype == "mde_isolate_device":
        token, err = await acquire_workspace_token(ws, "https://api.securitycenter.microsoft.com/.default")
        if err or not token:
            raise HTTPException(status_code=502, detail=err or "Unable to acquire Defender for Endpoint API token.")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        machine_id = quote(str(before.get("machine_id") or action.target_id).strip(), safe="-_.")
        async with shared_async_client(timeout=HTTP_TIMEOUT_S, caller_httpx=httpx) as client:
            r = await client.post(
                f"https://api.securitycenter.microsoft.com/api/machines/{machine_id}/unisolate",
                headers=headers,
                json={"Comment": "Released isolation via Sentinel Agentic Workbench rollback"},
            )
            if r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Defender unisolate failed: HTTP {r.status_code}")
        return {"restored": True, "isolated": False}

    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        raise HTTPException(status_code=502, detail=err or "Unable to acquire Azure Resource Manager token.")
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    async with shared_async_client(timeout=HTTP_TIMEOUT_S, caller_httpx=httpx) as client:
        if atype == "incident_update":
            inc_arm = _require_arm_path(action.incident_arm_id or action.target_id, "incident_update")
            url = f"https://management.azure.com{inc_arm}?api-version=2024-03-01"
            prior_body = dict(before)
            prior_body.pop("etag", None)
            r = await client.put(url, headers=headers, json=prior_body)
            if r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Incident rollback PUT failed: HTTP {r.status_code}")
            return r.json()

        if atype == "incident_comment":
            inc_arm = _require_arm_path(str(before.get("incident_arm_id") or action.incident_arm_id or ""), "incident_comment")
            cid = quote(str(before.get("comment_id") or ""), safe="-_")
            url = f"https://management.azure.com{inc_arm}/comments/{cid}?api-version=2024-03-01"
            r = await client.delete(url, headers=headers)
            if r.status_code >= 400 and r.status_code != 404:
                raise HTTPException(status_code=502, detail=f"Comment DELETE failed: HTTP {r.status_code}")
            return {"deleted": True}

        if atype == "watchlist_upsert":
            url = str(before.get("url") or "")
            if not url.startswith("https://management.azure.com/subscriptions/"):
                raise HTTPException(status_code=400, detail="Invalid watchlist rollback URL.")
            if before.get("existed") and isinstance(before.get("prior"), dict):
                r = await client.put(url, headers=headers, json=before["prior"])
            else:
                r = await client.delete(url, headers=headers)
            if r.status_code >= 400 and r.status_code != 404:
                raise HTTPException(status_code=502, detail=f"Watchlist rollback failed: HTTP {r.status_code}")
            return {"restored": True}

        if atype == "ti_create":
            base_arm = _require_arm_path(str(before.get("base_arm") or workspace_arm_id(ws)), "ti_create")
            ind_name = quote(str(before.get("indicator_name") or ""), safe="-_")
            url = f"https://management.azure.com{base_arm}/providers/Microsoft.SecurityInsights/threatIntelligence/main/indicators/{ind_name}?api-version=2024-03-01"
            r = await client.delete(url, headers=headers)
            if r.status_code >= 400 and r.status_code != 404:
                raise HTTPException(status_code=502, detail=f"TI indicator DELETE failed: HTTP {r.status_code}")
            return {"deleted": True}

        if atype == "network_block_ip":
            nsg_arm = _require_arm_path(str(before.get("nsg_arm") or ""), "network_block_ip")
            rule_name = quote(str(before.get("rule_name") or _ip_rule_name(action.target_id)), safe="-_")
            url = f"https://management.azure.com{nsg_arm}/securityRules/{rule_name}?api-version=2023-11-01"
            r = await client.delete(url, headers=headers)
            if r.status_code >= 400 and r.status_code != 404:
                raise HTTPException(status_code=502, detail=f"NSG securityRule DELETE failed: HTTP {r.status_code}")
            return {"deleted": True}

        if atype in ("rule_deploy", "rule_update"):
            rule_arm = _require_arm_path(str(before.get("rule_arm") or action.target_id), atype)
            url = f"https://management.azure.com{rule_arm}?api-version=2024-03-01"
            if before.get("existed") and isinstance(before.get("prior"), dict):
                r = await client.put(url, headers=headers, json=before["prior"])
            else:
                r = await client.delete(url, headers=headers)
            if r.status_code >= 400 and r.status_code != 404:
                raise HTTPException(status_code=502, detail=f"AlertRule rollback failed: HTTP {r.status_code}")
            return {"restored": True}

        if atype == "sentinel_workbook_upsert":
            wb_arm = _require_arm_path(str(before.get("workbook_arm") or action.target_id), atype)
            url = f"https://management.azure.com{wb_arm}?api-version=2023-06-01"
            if before.get("existed") and isinstance(before.get("prior"), dict):
                r = await client.put(url, headers=headers, json=before["prior"])
            else:
                r = await client.delete(url, headers=headers)
            if r.status_code >= 400 and r.status_code != 404:
                raise HTTPException(status_code=502, detail=f"Sentinel workbook rollback failed: HTTP {r.status_code}")
            return {"restored": True}

    raise HTTPException(status_code=400, detail=f"Action '{atype}' is not reversible.")


# --------------------------------------------------------------------------- Public Service Functions
async def list_actions(
    db: AsyncSession,
    tenant_id: str,
    *,
    workspace_id: str | None = None,
    case_id: str | None = None,
    status: str | None = None,
    action_type: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    stmt = select(SoarAction).where(SoarAction.tenant_id == tenant_id)
    if workspace_id:
        stmt = stmt.where(SoarAction.workspace_id == workspace_id)
    if case_id:
        stmt = stmt.where(SoarAction.case_id == case_id)
    if status:
        wanted = [s.strip() for s in status.split(",") if s.strip()]
        if wanted:
            stmt = stmt.where(SoarAction.status.in_(wanted))
    if action_type:
        stmt = stmt.where(SoarAction.action_type == action_type)
    stmt = stmt.order_by(SoarAction.requested_at.desc()).limit(max(1, min(limit, 500)))
    rows = (await db.execute(stmt)).scalars().all()
    return [action_to_dict(r) for r in rows]


async def propose_action(
    db: AsyncSession,
    *,
    tenant_id: str,
    requested_by: str,
    operator_email: str = "",
    action_type: str,
    target_id: str,
    target_type: str | None = None,
    workspace_id: str | None = None,
    case_id: str | None = None,
    incident_arm_id: str | None = None,
    tool_call_id: str | None = None,
    operation: str = "execute",
    risk: str | None = None,
    params: dict[str, Any] | None = None,
    allow_internal_isolation: bool = False,
    rationale: str = "",
    commit: bool = True,
) -> SoarAction:
    atype = (action_type or "").strip()
    if atype not in SUPPORTED_ACTION_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported SOAR action_type '{atype}'. Supported: {', '.join(sorted(SUPPORTED_ACTION_TYPES))}.",
        )

    desired = dict(params or {})
    if allow_internal_isolation:
        desired["allow_internal_isolation"] = True
    if rationale and "rationale" not in desired:
        desired["rationale"] = rationale

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    operator_ids = {requested_by, operator_email}
    blast = await evaluate_blast_radius(
        action_type=atype,
        target_id=target_id,
        params=desired,
        workspace_id=wid,
        tenant_id=tenant_id,
        operator_identifiers=operator_ids,
        allow_internal_isolation=bool(desired.get("allow_internal_isolation", False)),
        db=db,
    )
    if blast["blocked"]:
        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=requested_by,
                action="soar.propose.blocked",
                target=f"{atype}:{target_id}"[:512],
                metadata_json={"reason": blast["reason"], "rule": blast.get("rule", ""), "workspace_id": wid},
            )
        )
        if commit:
            await db.commit()
        raise HTTPException(status_code=400, detail=blast["reason"])

    eff_target_id = str(blast.get("target_id") or target_id).strip()
    policy = current_approval_policy()
    needs_dual = policy_requires_dual_control(policy, atype)
    desired_json = json.dumps(desired, sort_keys=True, separators=(",", ":"), default=str)

    row = SoarAction(
        tenant_id=tenant_id,
        workspace_id=wid,
        case_id=case_id or None,
        incident_arm_id=incident_arm_id or None,
        tool_call_id=tool_call_id or None,
        action_type=atype,
        target_type=target_type or default_target_type(atype),
        target_id=eff_target_id[:1024],
        operation=operation or "execute",
        status="proposed",
        risk=risk or default_risk_for(atype),
        summary_json={
            "title": f"{atype} on {eff_target_id}",
            "rationale": rationale,
            "reversible": is_reversible_action(atype),
        },
        blast_radius_json=blast,
        desired_encrypted=encrypt(desired_json),
        before_encrypted="",
        after_encrypted="",
        expected_state_hash=hashlib.sha256(desired_json.encode("utf-8")).hexdigest(),
        requires_dual_approval=needs_dual,
        requested_by=requested_by,
    )
    db.add(row)
    await db.flush()
    db.add(
        AuditLog(
            tenant_id=tenant_id,
            actor_id=requested_by,
            action="soar.propose",
            target=row.id,
            metadata_json={
                "action_type": atype,
                "target_id": eff_target_id,
                "workspace_id": wid,
                "requires_dual_approval": needs_dual,
            },
        )
    )
    if commit:
        await db.commit()
        await db.refresh(row)
    return row


async def approve_action(
    db: AsyncSession,
    *,
    principal: Principal,
    action_id: str,
    reason: str = "",
) -> SoarAction:
    row = (
        await db.execute(
            select(SoarAction).where(
                SoarAction.id == action_id,
                SoarAction.tenant_id == principal.tenant_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="SOAR action not found.")
    if row.status not in ("proposed", "awaiting_second_approval"):
        raise HTTPException(status_code=400, detail=f"Action in status '{row.status}' cannot be approved.")

    desired = _decrypt_state(row.desired_encrypted)

    # Re-evaluate blast-radius at execution time (including approver self-lockout guard!)
    blast = await evaluate_blast_radius(
        action_type=row.action_type,
        target_id=row.target_id,
        params=desired,
        workspace_id=row.workspace_id,
        tenant_id=principal.tenant_id,
        operator_identifiers={principal.subject, principal.email, row.requested_by},
        allow_internal_isolation=bool(desired.get("allow_internal_isolation", False)),
        db=db,
    )
    if blast["blocked"]:
        raise HTTPException(status_code=400, detail=blast["reason"])

    policy = current_approval_policy()
    needs_dual = bool(row.requires_dual_approval or policy_requires_dual_control(policy, row.action_type))
    now = _now()

    if needs_dual:
        if row.decided_by is None:
            row.decided_by = principal.subject
            row.decided_at = now
            row.decision_reason = reason or None
            row.requires_dual_approval = True
            row.status = "awaiting_second_approval"
            db.add(
                AuditLog(
                    tenant_id=principal.tenant_id,
                    actor_id=principal.subject,
                    action="soar.approve.first",
                    target=row.id,
                    metadata_json={"action_type": row.action_type, "policy": policy},
                )
            )
            await db.commit()
            await db.refresh(row)
            return row
        if row.decided_by == principal.subject:
            raise HTTPException(
                status_code=403,
                detail=f"Policy '{policy}' requires a second distinct approver.",
            )
        row.second_approver = principal.subject
        row.second_approved_at = now
    else:
        row.decided_by = principal.subject
        row.decided_at = now

    if reason:
        row.decision_reason = reason

    ws = resolve_workspace(row.workspace_id)
    wid = ws["id"] if ws else (row.workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID or ws is None)

    if is_demo:
        before_state, after_state = await _execute_demo_action(db, row, desired)
    else:
        assert ws is not None
        before_state, after_state = await _execute_live_action(ws, row, desired)

    row.before_encrypted = _encrypt_state(before_state)
    row.after_encrypted = _encrypt_state(after_state)
    row.status = "applied"
    row.applied_by = principal.subject
    row.applied_at = now

    if row.tool_call_id:
        tc = await db.get(ToolCall, row.tool_call_id)
        if tc is not None and tc.tenant_id == principal.tenant_id:
            tc.status = "succeeded"
            tc.approved_by = principal.subject
            tc.result_json = after_state
        approvals = (
            await db.execute(
                select(Approval).where(
                    Approval.tool_call_id == row.tool_call_id,
                    Approval.tenant_id == principal.tenant_id,
                    Approval.decision == "pending",
                )
            )
        ).scalars().all()
        for ap in approvals:
            ap.decision = "approved"
            ap.approver_id = principal.subject
            ap.reason = reason or None
            ap.decided_at = now

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="soar.approve",
            target=row.id,
            metadata_json={
                "action_type": row.action_type,
                "target_id": row.target_id,
                "workspace_id": wid,
                "policy": policy,
            },
        )
    )
    await db.commit()
    await db.refresh(row)
    return row


async def reject_action(
    db: AsyncSession,
    *,
    principal: Principal,
    action_id: str,
    reason: str = "",
) -> SoarAction:
    row = (
        await db.execute(
            select(SoarAction).where(
                SoarAction.id == action_id,
                SoarAction.tenant_id == principal.tenant_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="SOAR action not found.")
    if row.status not in ("proposed", "awaiting_second_approval"):
        raise HTTPException(status_code=400, detail=f"Action in status '{row.status}' cannot be rejected.")

    now = _now()
    row.status = "rejected"
    row.decided_by = principal.subject
    row.decided_at = now
    row.decision_reason = reason or "Rejected by approver"

    if row.tool_call_id:
        tc = await db.get(ToolCall, row.tool_call_id)
        if tc is not None and tc.tenant_id == principal.tenant_id:
            tc.status = "rejected"
            tc.approved_by = principal.subject
        approvals = (
            await db.execute(
                select(Approval).where(
                    Approval.tool_call_id == row.tool_call_id,
                    Approval.tenant_id == principal.tenant_id,
                    Approval.decision == "pending",
                )
            )
        ).scalars().all()
        for ap in approvals:
            ap.decision = "rejected"
            ap.approver_id = principal.subject
            ap.reason = row.decision_reason
            ap.decided_at = now

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="soar.reject",
            target=row.id,
            metadata_json={"action_type": row.action_type, "reason": row.decision_reason},
        )
    )
    await db.commit()
    await db.refresh(row)
    return row


async def rollback_action(
    db: AsyncSession,
    *,
    principal: Principal,
    action_id: str,
    reason: str = "",
) -> SoarAction:
    row = (
        await db.execute(
            select(SoarAction).where(
                SoarAction.id == action_id,
                SoarAction.tenant_id == principal.tenant_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="SOAR action not found.")
    if row.status != "applied":
        raise HTTPException(status_code=400, detail=f"Only 'applied' actions can be rolled back (current: '{row.status}').")
    if not is_reversible_action(row.action_type):
        raise HTTPException(
            status_code=400,
            detail=f"Action type '{row.action_type}' is irreversible and cannot be rolled back.",
        )
    if not row.before_encrypted:
        raise HTTPException(status_code=400, detail="Missing encrypted pre-state snapshot; rollback unavailable.")

    before_state = _decrypt_state(row.before_encrypted)
    if not before_state:
        raise HTTPException(status_code=400, detail="Unable to decrypt pre-state snapshot for rollback.")

    ws = resolve_workspace(row.workspace_id)
    wid = ws["id"] if ws else (row.workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID or ws is None)

    if is_demo:
        restore_result = await _rollback_demo_action(db, row, before_state)
    else:
        assert ws is not None
        restore_result = await _rollback_live_action(ws, row, before_state)

    now = _now()
    row.status = "rolled_back"
    row.rolled_back_by = principal.subject
    row.rolled_back_at = now
    current_after = _decrypt_state(row.after_encrypted)
    current_after["rollback_result"] = restore_result
    current_after["rolled_back_at"] = _iso(now)
    if reason:
        current_after["rollback_reason"] = reason
    row.after_encrypted = _encrypt_state(current_after)

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="soar.rollback",
            target=row.id,
            metadata_json={
                "action_type": row.action_type,
                "target_id": row.target_id,
                "workspace_id": wid,
                "reason": reason,
            },
        )
    )
    await db.commit()
    await db.refresh(row)
    return row
