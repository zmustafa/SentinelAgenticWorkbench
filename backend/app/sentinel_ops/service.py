"""Read-only Sentinel Watchlist Studio, Native Hunting/Functions/Bookmarks, Automation Pipeline & Detection-as-Code."""
from __future__ import annotations

import asyncio
import base64
import io
import json
import re
import zipfile
from datetime import datetime, timezone
from typing import Any

import httpx
import yaml
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.http_pool import shared_async_client
from app.coverage.service import fetch_workspace_analytics_rules
from app.demo_catalog import DEMO_WORKSPACE_ID
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import resolve_workspace, workspace_arm_id

_SECRET_RE = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{12,}"
    r"|(?:password|secret|apikey|api_key|client_secret|sas|sig)\s*[=:]\s*[^\s,;\"']{6,})"
)


def _scrub(text: str) -> str:
    return _SECRET_RE.sub("[REDACTED]", text or "")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now().isoformat().replace("+00:00", "Z")


def _slug(val: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_-]+", "-", (val or "item").strip()).strip("-").lower()
    return s[:72] or "item"


def _categorize_watchlist(alias: str, display_name: str) -> tuple[str, int]:
    low = f"{alias} {display_name}".lower()
    if any(w in low for w in ("travel", "pentest", "retest", "temp", "exception")):
        return "Temporary Exception / Pentest", 30
    if any(w in low for w in ("allow", "suppress", "exclude", "benign", "whitelist")):
        return "Allowlist / Suppression", 90
    if any(w in low for w in ("sap",)):
        return "SAP ERP Security", 180
    if any(w in low for w in ("infrastructure", "domain_controller", "switch", "router", "firewall")):
        return "Protected Infrastructure", 180
    if any(w in low for w in ("ransomware", "ioc", "threatstream", "edr_killer", "mal")):
        return "Threat Intel / IOCs", 60
    if any(w in low for w in ("vip", "admin", "terminated", "user", "identity")):
        return "Identity & VIP Context", 90
    if any(w in low for w in ("scanner", "domain_controller", "infrastructure", "nat", "elb", "ec2")):
        return "Protected Infrastructure", 180
    return "SOC Operational Context", 180


async def list_watchlists_governance(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Read-only Watchlist Studio inventory, `_GetWatchlist` rule dependency map, and TTL staleness audit."""
    _ = db
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    if is_demo:
        from app.demo_sentinel_extensions import list_demo_watchlists_catalog

        wlists = list_demo_watchlists_catalog()
        return {
            "workspace_id": wid,
            "source": "demo",
            "total_watchlists": len(wlists),
            "stale_ttl_count": sum(1 for w in wlists if w.get("governance_status") == "stale_ttl_expired"),
            "protected_count": sum(1 for w in wlists if w.get("governance_status") == "protected"),
            "referenced_count": sum(1 for w in wlists if w.get("referenced_by_rules")),
            "watchlists": wlists,
            "checked_at": _now_iso(),
        }

    rules = await fetch_workspace_analytics_rules(wid, tenant_id=tenant_id)
    refs_by_alias_low: dict[str, list[str]] = {}
    for r in rules:
        q = str(r.get("query") or "")
        rname = str(r.get("display_name") or r.get("name") or "")
        for m in re.finditer(r"_?GetWatchlist(?:Alias)?\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", q, re.IGNORECASE):
            al_low = m.group(1).strip().lower()
            bucket = refs_by_alias_low.setdefault(al_low, [])
            if rname and rname not in bucket and len(bucket) < 15:
                bucket.append(rname)

    arm_id = workspace_arm_id(ws) if ws else ""
    token, err = (await get_workspace_arm_token(ws)) if ws else (None, "No workspace")
    out: list[dict[str, Any]] = []
    now_dt = _now()

    if arm_id and token and not err:
        next_url: str | None = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights/watchlists?api-version=2024-03-01"
        pages = 0
        try:
            async with shared_async_client(timeout=25.0, caller_httpx=httpx) as client:
                while next_url and pages < 4:
                    pages += 1
                    resp = await client.get(next_url, headers={"Authorization": f"Bearer {token}"})
                    if resp.status_code != 200:
                        break
                    body = resp.json() or {}
                    for w in body.get("value") or []:
                        props = w.get("properties") or {}
                        alias = str(props.get("watchlistAlias") or w.get("name") or "").strip()
                        dname = str(props.get("displayName") or alias).strip()
                        upd_raw = str(props.get("updated") or props.get("created") or "").strip()
                        days_old = 0
                        if upd_raw:
                            try:
                                upd_dt = datetime.fromisoformat(upd_raw.replace("Z", "+00:00"))
                                days_old = max(0, int((now_dt - upd_dt.astimezone(timezone.utc)).total_seconds() // 86400))
                            except ValueError:
                                days_old = 0
                        cat, ttl_days = _categorize_watchlist(alias, dname)
                        is_stale = days_old > ttl_days and cat in ("Temporary Exception / Pentest", "Allowlist / Suppression")
                        is_prot = cat == "Protected Infrastructure"
                        gov_status = "stale_ttl_expired" if is_stale else ("protected" if is_prot else "healthy")
                        gov_finding = (
                            f"Not updated in {days_old} days (recommended TTL <= {ttl_days}d for {cat}); review for expired exceptions."
                            if is_stale
                            else ""
                        )
                        out.append(
                            {
                                "alias": alias,
                                "display_name": dname,
                                "search_key": str(props.get("itemsSearchKey") or ""),
                                "provider": str(props.get("provider") or "Microsoft"),
                                "category": cat,
                                "updated_at": upd_raw,
                                "days_since_update": days_old,
                                "ttl_policy_days": ttl_days,
                                "governance_status": gov_status,
                                "governance_finding": gov_finding,
                                "referenced_by_rules": refs_by_alias_low.get(alias.lower(), []),
                                "items": [],
                            }
                        )
                    next_url = body.get("nextLink")
        except Exception:  # noqa: BLE001
            pass

    out.sort(
        key=lambda x: (
            0 if x["governance_status"] == "stale_ttl_expired" else (1 if x["referenced_by_rules"] else 2),
            -x["days_since_update"],
            x["alias"].lower(),
        )
    )
    return {
        "workspace_id": wid,
        "source": "live_arm",
        "total_watchlists": len(out),
        "stale_ttl_count": sum(1 for w in out if w["governance_status"] == "stale_ttl_expired"),
        "protected_count": sum(1 for w in out if w["governance_status"] == "protected"),
        "referenced_count": sum(1 for w in out if w["referenced_by_rules"]),
        "watchlists": out,
        "checked_at": _now_iso(),
    }


async def get_watchlist_items_preview(
    workspace_id: str | None,
    watchlist_alias: str,
) -> dict[str, Any]:
    """Read-only fetch of up to 50 items inside a single Sentinel Watchlist."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    alias = (watchlist_alias or "").strip()
    if is_demo:
        from app.demo_sentinel_extensions import list_demo_watchlists_catalog

        match = next((w for w in list_demo_watchlists_catalog() if w["alias"].lower() == alias.lower()), None)
        return {
            "workspace_id": wid,
            "alias": alias,
            "items": list((match or {}).get("items") or []),
        }

    arm_id = workspace_arm_id(ws) if ws else ""
    token, err = (await get_workspace_arm_token(ws)) if ws else (None, "No workspace")
    items: list[dict[str, Any]] = []
    if arm_id and token and not err and alias:
        url = (
            f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights"
            f"/watchlists/{alias}/watchlistItems?api-version=2024-03-01"
        )
        try:
            async with shared_async_client(timeout=15.0, caller_httpx=httpx) as client:
                resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
            if resp.status_code == 200:
                for it in ((resp.json() or {}).get("value") or [])[:50]:
                    kv = (it.get("properties") or {}).get("itemsKeyValue") or {}
                    if isinstance(kv, dict):
                        items.append({k: _scrub(str(v)) for k, v in kv.items()})
        except Exception:  # noqa: BLE001
            pass
    return {"workspace_id": wid, "alias": alias, "items": items}


async def list_native_hunting_and_functions(
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Read-only sync of Log Analytics `savedSearches` (KQL Functions/Parsers, Hunts, Livestreams) + `bookmarks`."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    if is_demo:
        from app.demo_sentinel_extensions import (
            list_demo_hunting_bookmarks,
            list_demo_saved_searches_and_functions,
        )

        saved = list_demo_saved_searches_and_functions()
        bookmarks = list_demo_hunting_bookmarks()
        funcs = [s for s in saved if s["kind"] == "kql_function"]
        hunts = [s for s in saved if s["kind"] != "kql_function"]
        return {
            "workspace_id": wid,
            "source": "demo",
            "kql_functions_count": len(funcs),
            "hunting_queries_count": len(hunts),
            "bookmarks_count": len(bookmarks),
            "unlinked_bookmarks_count": sum(1 for b in bookmarks if not b.get("incident_number")),
            "kql_functions": funcs,
            "hunting_queries": hunts,
            "bookmarks": bookmarks,
            "checked_at": _now_iso(),
        }

    arm_id = workspace_arm_id(ws) if ws else ""
    token, err = (await get_workspace_arm_token(ws)) if ws else (None, "No workspace")
    funcs: list[dict[str, Any]] = []
    hunts: list[dict[str, Any]] = []
    bookmarks: list[dict[str, Any]] = []

    if arm_id and token and not err:
        ss_url = f"https://management.azure.com{arm_id}/savedSearches?api-version=2020-08-01"
        bm_url = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights/bookmarks?api-version=2024-03-01"
        try:
            async with shared_async_client(timeout=25.0, caller_httpx=httpx) as client:
                ss_resp, bm_resp = await asyncio.gather(
                    client.get(ss_url, headers={"Authorization": f"Bearer {token}"}),
                    client.get(bm_url, headers={"Authorization": f"Bearer {token}"}),
                )
            if ss_resp.status_code == 200:
                for s in (ss_resp.json() or {}).get("value") or []:
                    props = s.get("properties") or {}
                    fn_alias = str(props.get("functionAlias") or "").strip()
                    cat = str(props.get("category") or "Uncategorized").strip()
                    dname = str(props.get("displayName") or s.get("name") or "").strip()
                    q_body = _scrub(str(props.get("query") or "").strip())
                    if not q_body:
                        continue
                    if fn_alias:
                        funcs.append(
                            {
                                "id": str(s.get("name") or fn_alias),
                                "display_name": dname,
                                "category": cat,
                                "function_alias": fn_alias,
                                "function_parameters": str(props.get("functionParameters") or ""),
                                "kind": "kql_function",
                                "query": q_body[:2000],
                            }
                        )
                    else:
                        kind = "livestream" if "live stream" in cat.lower() else "hunting_query"
                        hunts.append(
                            {
                                "id": str(s.get("name") or dname),
                                "display_name": dname,
                                "category": cat,
                                "function_alias": "",
                                "function_parameters": "",
                                "kind": kind,
                                "query": q_body[:2000],
                            }
                        )
            if bm_resp.status_code == 200:
                for b in ((bm_resp.json() or {}).get("value") or [])[:100]:
                    props = b.get("properties") or {}
                    inc_info = props.get("incidentInfo") or {}
                    bookmarks.append(
                        {
                            "id": str(b.get("name") or ""),
                            "display_name": str(props.get("displayName") or "Bookmark"),
                            "labels": list(props.get("labels") or []),
                            "incident_number": inc_info.get("incidentId") or None,
                            "created_by": str((props.get("createdBy") or {}).get("email") or (props.get("createdBy") or {}).get("name") or ""),
                            "created_at": str(props.get("created") or ""),
                            "notes": _scrub(str(props.get("notes") or "")),
                            "query": _scrub(str(props.get("query") or "")[:1500]),
                        }
                    )
        except Exception:  # noqa: BLE001
            pass

    return {
        "workspace_id": wid,
        "source": "live_arm",
        "kql_functions_count": len(funcs),
        "hunting_queries_count": len(hunts),
        "bookmarks_count": len(bookmarks),
        "unlinked_bookmarks_count": sum(1 for b in bookmarks if not b.get("incident_number")),
        "kql_functions": funcs[:160],
        "hunting_queries": hunts[:200],
        "bookmarks": bookmarks[:100],
        "checked_at": _now_iso(),
    }


async def get_automation_pipeline(
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Read-only Sentinel Automation Rules execution pipeline + Logic App Playbooks + WorkspaceTransform DCRs."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    if is_demo:
        from app.demo_sentinel_extensions import list_demo_automation_rules_and_playbooks

        demo_data = list_demo_automation_rules_and_playbooks()
        arules = demo_data["automation_rules"]
        pbs = demo_data["playbooks"]
        wtrans = demo_data["workspace_transforms"]
        return {
            "workspace_id": wid,
            "source": "demo",
            "total_automation_rules": len(arules),
            "enabled_automation_rules": sum(1 for r in arules if r["enabled"]),
            "broken_playbook_links_count": sum(1 for r in arules if r.get("health_status") == "broken_target_disabled"),
            "total_playbooks": len(pbs),
            "disabled_playbooks_count": sum(1 for p in pbs if p["state"].lower() != "enabled"),
            "automation_rules": arules,
            "playbooks": pbs,
            "workspace_transforms": wtrans,
            "checked_at": _now_iso(),
        }

    arm_id = workspace_arm_id(ws) if ws else ""
    sub_id = str((ws or {}).get("subscription_id") or "").strip()
    token, err = (await get_workspace_arm_token(ws)) if ws else (None, "No workspace")
    arules: list[dict[str, Any]] = []
    playbooks: list[dict[str, Any]] = []
    workspace_transforms: list[dict[str, Any]] = []

    if arm_id and sub_id and token and not err:
        ar_url = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights/automationRules?api-version=2024-03-01"
        la_url = f"https://management.azure.com/subscriptions/{sub_id}/providers/Microsoft.Logic/workflows?api-version=2019-05-01"
        dcr_url = f"https://management.azure.com/subscriptions/{sub_id}/providers/Microsoft.Insights/dataCollectionRules?api-version=2022-06-01"
        try:
            async with shared_async_client(timeout=25.0, caller_httpx=httpx) as client:
                ar_r, la_r, dcr_r = await asyncio.gather(
                    client.get(ar_url, headers={"Authorization": f"Bearer {token}"}),
                    client.get(la_url, headers={"Authorization": f"Bearer {token}"}),
                    client.get(dcr_url, headers={"Authorization": f"Bearer {token}"}),
                )
            pb_state_by_id_low: dict[str, str] = {}
            if la_r.status_code == 200:
                for wf in (la_r.json() or {}).get("value") or []:
                    wf_id = str(wf.get("id") or "")
                    wf_name = str(wf.get("name") or "")
                    state = str((wf.get("properties") or {}).get("state") or "Unknown")
                    m_rg = re.search(r"/resourceGroups/([^/]+)", wf_id, re.IGNORECASE)
                    rg_name = m_rg.group(1) if m_rg else ""
                    pb_state_by_id_low[wf_id.lower()] = state
                    pb_state_by_id_low[wf_name.lower()] = state
                    playbooks.append(
                        {
                            "name": wf_name,
                            "resource_group": rg_name,
                            "state": state,
                            "runs_7d": None,
                            "failed_runs_7d": None,
                            "avg_duration_ms": None,
                        }
                    )
            if ar_r.status_code == 200:
                for ar in (ar_r.json() or {}).get("value") or []:
                    props = ar.get("properties") or {}
                    tlog = props.get("triggeringLogic") or {}
                    enabled = bool(tlog.get("isEnabled"))
                    conds = tlog.get("conditions") or []
                    actions_out: list[dict[str, Any]] = []
                    broken_target = False
                    issue_msg = ""
                    for act in props.get("actions") or []:
                        atype = str(act.get("actionType") or "")
                        acfg = act.get("actionConfiguration") or {}
                        if atype == "RunPlaybook":
                            la_res_id = str(acfg.get("logicAppResourceId") or "")
                            pb_name = la_res_id.rstrip("/").split("/")[-1] if la_res_id else "Playbook"
                            pb_st = pb_state_by_id_low.get(la_res_id.lower()) or pb_state_by_id_low.get(pb_name.lower()) or ""
                            if enabled and pb_st.lower() == "disabled":
                                broken_target = True
                                issue_msg = f"Enabled Automation Rule triggers Disabled Logic App '{pb_name}'."
                            actions_out.append({"type": "RunPlaybook", "playbook_name": pb_name})
                        else:
                            status_chg = str(acfg.get("status") or "")
                            cls_chg = str(acfg.get("classification") or "")
                            lbls = [str(l.get("labelName") or "") for l in (acfg.get("labels") or []) if isinstance(l, dict)]
                            detail_parts = [p for p in (status_chg, cls_chg, (", ".join(lbls) if lbls else "")) if p]
                            actions_out.append({"type": atype, "detail": " · ".join(detail_parts) or "Modify incident properties"})
                    arules.append(
                        {
                            "id": str(ar.get("name") or ""),
                            "order": int(props.get("order") or 999),
                            "display_name": str(props.get("displayName") or ar.get("name") or ""),
                            "enabled": enabled,
                            "triggers_on": str(tlog.get("triggersOn") or "Incidents"),
                            "triggers_when": str(tlog.get("triggersWhen") or "Created"),
                            "conditions_summary": f"{len(conds)} condition(s)",
                            "actions": actions_out,
                            "health_status": "broken_target_disabled" if broken_target else ("healthy" if enabled else "disabled"),
                            "issue": issue_msg,
                        }
                    )
            if dcr_r.status_code == 200:
                for dcr in (dcr_r.json() or {}).get("value") or []:
                    kind = str(dcr.get("kind") or "")
                    flows = (dcr.get("properties") or {}).get("dataFlows") or []
                    if kind == "WorkspaceTransforms" or any("SecurityIncident" in str(f.get("streams") or "") for f in flows):
                        for f in flows:
                            if f.get("transformKql") and f.get("transformKql") != "source":
                                workspace_transforms.append(
                                    {
                                        "dcr_name": str(dcr.get("name") or ""),
                                        "kind": kind or "WorkspaceTransforms",
                                        "stream": ", ".join(str(s) for s in (f.get("streams") or [])),
                                        "has_transform_kql": True,
                                        "summary": "Active ingestion-time transformKql mutating stream before rule evaluation.",
                                    }
                                )
        except Exception:  # noqa: BLE001
            pass

    arules.sort(key=lambda x: (x["order"], x["display_name"].lower()))
    return {
        "workspace_id": wid,
        "source": "live_arm",
        "total_automation_rules": len(arules),
        "enabled_automation_rules": sum(1 for r in arules if r["enabled"]),
        "broken_playbook_links_count": sum(1 for r in arules if r.get("health_status") == "broken_target_disabled"),
        "total_playbooks": len(playbooks),
        "disabled_playbooks_count": sum(1 for p in playbooks if p["state"].lower() != "enabled"),
        "automation_rules": arules,
        "playbooks": playbooks,
        "workspace_transforms": workspace_transforms,
        "checked_at": _now_iso(),
    }


async def build_detection_as_code_bundle(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Export secret-scrubbed Git-ready Detection-as-Code bundle (`.zip` base64 + manifest) from read-only Sentinel state."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    rules, hunting_data, wl_data, auto_data = await asyncio.gather(
        fetch_workspace_analytics_rules(wid, tenant_id=tenant_id),
        list_native_hunting_and_functions(wid),
        list_watchlists_governance(db, tenant_id=tenant_id, workspace_id=wid),
        get_automation_pipeline(wid),
    )

    buf = io.BytesIO()
    file_manifest: list[dict[str, Any]] = []

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for r in rules[:150]:
            slug = _slug(str(r.get("display_name") or r.get("name") or "rule"))
            yml_obj = {
                "name": r.get("display_name") or r.get("name"),
                "kind": r.get("kind") or "Scheduled",
                "severity": r.get("severity") or "Medium",
                "enabled": bool(r.get("enabled", True)),
                "tactics": r.get("tactics") or [],
                "relevantTechniques": r.get("techniques") or [],
                "queryFrequency": r.get("query_frequency") or "PT1H",
                "queryPeriod": r.get("query_period") or "PT1H",
                "query": _scrub(str(r.get("query") or "")),
            }
            path = f"analytics-rules/{slug}.yaml"
            raw_bytes = yaml.safe_dump(yml_obj, sort_keys=False).encode("utf-8")
            zf.writestr(path, raw_bytes)
            file_manifest.append({"path": path, "kind": "analytics_rule", "bytes": len(raw_bytes)})

        for fn in (hunting_data.get("kql_functions") or [])[:100]:
            slug = _slug(str(fn.get("function_alias") or fn.get("display_name") or "fn"))
            header = f"// Function Alias: {fn.get('function_alias')} | Category: {fn.get('category')}\n"
            path = f"kql-functions/{slug}.kql"
            raw_bytes = (header + _scrub(str(fn.get("query") or "")) + "\n").encode("utf-8")
            zf.writestr(path, raw_bytes)
            file_manifest.append({"path": path, "kind": "kql_function", "bytes": len(raw_bytes)})

        for hq in (hunting_data.get("hunting_queries") or [])[:100]:
            slug = _slug(str(hq.get("display_name") or "hunt"))
            header = f"// Hunting Query: {hq.get('display_name')} | Category: {hq.get('category')}\n"
            path = f"hunting-queries/{slug}.kql"
            raw_bytes = (header + _scrub(str(hq.get("query") or "")) + "\n").encode("utf-8")
            zf.writestr(path, raw_bytes)
            file_manifest.append({"path": path, "kind": "hunting_query", "bytes": len(raw_bytes)})

        auto_bytes = json.dumps(auto_data.get("automation_rules") or [], indent=2).encode("utf-8")
        zf.writestr("automation-rules/pipeline.json", auto_bytes)
        file_manifest.append({"path": "automation-rules/pipeline.json", "kind": "automation_pipeline", "bytes": len(auto_bytes)})

        wl_manifest = [
            {
                "alias": w["alias"],
                "display_name": w["display_name"],
                "search_key": w["search_key"],
                "category": w["category"],
                "ttl_policy_days": w["ttl_policy_days"],
                "referenced_by_rules": w["referenced_by_rules"],
            }
            for w in (wl_data.get("watchlists") or [])
        ]
        wl_bytes = json.dumps(wl_manifest, indent=2).encode("utf-8")
        zf.writestr("watchlists/watchlists-manifest.json", wl_bytes)
        file_manifest.append({"path": "watchlists/watchlists-manifest.json", "kind": "watchlists_manifest", "bytes": len(wl_bytes)})

        readme = (
            f"# Sentinel Detection-as-Code Snapshot (`{wid}`)\n\n"
            f"- Exported UTC: `{_now_iso()}`\n"
            f"- Analytics Rules: `{len(rules)}`\n"
            f"- KQL Functions / Parsers: `{hunting_data.get('kql_functions_count', 0)}`\n"
            f"- Hunting Queries: `{hunting_data.get('hunting_queries_count', 0)}`\n"
            f"- Automation Rules: `{auto_data.get('total_automation_rules', 0)}`\n"
            f"- Watchlists Manifest: `{wl_data.get('total_watchlists', 0)}`\n\n"
            "Generated read-only by Sentinel Agentic Workbench (all secrets scrubbed).\n"
        ).encode("utf-8")
        zf.writestr("README.md", readme)
        file_manifest.append({"path": "README.md", "kind": "readme", "bytes": len(readme)})

    zip_bytes = buf.getvalue()
    return {
        "workspace_id": wid,
        "filename": f"sentinel-dac-{_slug(wid)}.zip",
        "total_files": len(file_manifest),
        "total_bytes": len(zip_bytes),
        "files": file_manifest[:120],
        "zip_base64": base64.b64encode(zip_bytes).decode("ascii"),
        "exported_at": _now_iso(),
    }
