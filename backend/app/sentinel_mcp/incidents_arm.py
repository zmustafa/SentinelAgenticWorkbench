"""Microsoft Sentinel Incident, Alert, Watchlist, and UEBA context adapters."""
from __future__ import annotations

import json
import re
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.demo_catalog import DEMO_WORKSPACE_ID
from app.sentinel_mcp.demo_kql_emulator import parse_timespan
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import resolve_workspace, workspace_arm_id


def _ensure_obj(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str):
        s = val.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except ValueError:
                return val
    return val


def _kql_str(val: str) -> str:
    escaped = (val or "").replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _lookback_iso(lookback: str) -> tuple[str, str]:
    td = parse_timespan(lookback or "14d")
    if td is None or td.total_seconds() <= 0:
        return "14d", "P14D"
    days = max(1, min(90, int(td.total_seconds() // 86400) or 1))
    return f"{days}d", f"P{days}D"


async def _list_incidents_via_arm(ws: dict[str, Any], top: int = 50) -> list[dict[str, Any]]:
    arm_id = workspace_arm_id(ws)
    if not arm_id:
        return []
    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        return []
    url = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights/incidents"
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(
                url,
                params={
                    "api-version": "2024-03-01",
                    "$top": str(min(max(1, top), 100)),
                    "$orderby": "properties/lastModifiedTimeUtc desc",
                },
                headers={"Authorization": f"Bearer {token}"},
            )
        if resp.status_code != 200:
            return []
        out: list[dict[str, Any]] = []
        for item in (resp.json() or {}).get("value") or []:
            props = item.get("properties") or {}
            owner = props.get("owner") or {}
            add = props.get("additionalData") or {}
            out.append({
                "incident_number": props.get("incidentNumber"),
                "incident_id": item.get("name", ""),
                "incident_arm_id": item.get("id", ""),
                "title": props.get("title", ""),
                "description": props.get("description", ""),
                "severity": props.get("severity", "Medium"),
                "status": props.get("status", "New"),
                "classification": props.get("classification") or "",
                "owner_upn": owner.get("userPrincipalName") or owner.get("email") or "",
                "assigned_to": owner.get("assignedTo") or "",
                "alert_count": int(add.get("alertsCount") or 0),
                "tactics": list(add.get("tactics") or []),
                "techniques": list(add.get("techniques") or []),
                "labels": [lb.get("labelName", "") for lb in (props.get("labels") or []) if isinstance(lb, dict)],
                "created_time_utc": props.get("createdTimeUtc"),
                "last_modified_utc": props.get("lastModifiedTimeUtc"),
            })
        return out
    except Exception:  # noqa: BLE001
        return []


def _normalize_incident_row(row: dict[str, Any], ws_id: str) -> dict[str, Any]:
    owner = _ensure_dynamic_dict(row.get("Owner"))
    add = _ensure_dynamic_dict(row.get("AdditionalData"))
    labels_raw = _ensure_obj(row.get("Labels"))
    labels: list[str] = []
    if isinstance(labels_raw, list):
        for lb in labels_raw:
            if isinstance(lb, dict) and lb.get("labelName"):
                labels.append(str(lb["labelName"]))
            elif isinstance(lb, str):
                labels.append(lb)
    alert_ids = _ensure_obj(row.get("AlertIds"))
    return {
        "workspace_id": ws_id,
        "incident_number": int(row.get("IncidentNumber") or 0),
        "incident_id": str(row.get("IncidentName") or ""),
        "title": str(row.get("Title") or ""),
        "description": str(row.get("Description") or ""),
        "severity": str(row.get("Severity") or "Medium"),
        "status": str(row.get("Status") or "New"),
        "classification": str(row.get("Classification") or ""),
        "classification_reason": str(row.get("ClassificationReason") or ""),
        "classification_comment": str(row.get("ClassificationComment") or ""),
        "owner_upn": str(owner.get("userPrincipalName") or ""),
        "assigned_to": str(owner.get("assignedTo") or ""),
        "alert_ids": list(alert_ids) if isinstance(alert_ids, list) else [],
        "alert_count": int(add.get("alertsCount") or (len(alert_ids) if isinstance(alert_ids, list) else 0)),
        "tactics": list(add.get("tactics") or []),
        "techniques": list(add.get("techniques") or []),
        "labels": labels,
        "first_activity_utc": row.get("FirstActivityTime"),
        "last_activity_utc": row.get("LastActivityTime"),
        "created_time_utc": row.get("CreatedTime"),
        "last_modified_utc": row.get("LastModifiedTime") or row.get("TimeGenerated"),
    }


def extract_sentinel_alert_entities(
    alerts: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str], list[str], list[str], list[str]]:
    """Extract normalized entities (skipping JSON.NET $ref stubs, unwrapping nested IpInterfaces & Arc hosts)."""
    entities: list[dict[str, Any]] = []
    ips: list[str] = []
    users: list[str] = []
    hosts: list[str] = []
    cloud_resources: list[str] = []

    def _add_ip(val: Any) -> None:
        s = str(val or "").strip()
        if s and s not in ips:
            ips.append(s)

    for al in alerts:
        ent_list = _ensure_obj(al.get("Entities"))
        if not isinstance(ent_list, list):
            continue
        for ent in ent_list:
            if not isinstance(ent, dict) or ("$ref" in ent and "Type" not in ent):
                continue
            if ent not in entities:
                entities.append(ent)
            etype = str(ent.get("Type") or "").lower().strip()
            if etype in ("ip", "ipaddress"):
                _add_ip(ent.get("Address"))
            elif etype == "network-connection":
                src = ent.get("SourceAddress")
                dst = ent.get("DestinationAddress")
                if isinstance(src, dict):
                    _add_ip(src.get("Address"))
                if isinstance(dst, dict):
                    _add_ip(dst.get("Address"))
                if ent.get("FriendlyName") and re.fullmatch(r"[0-9a-fA-F:.]+", str(ent["FriendlyName"])):
                    _add_ip(ent["FriendlyName"])
            elif etype in ("account", "user"):
                upn = str(ent.get("UserPrincipalName") or "").strip()
                if not upn and ent.get("Name") and ent.get("UPNSuffix"):
                    upn = f"{ent['Name']}@{ent['UPNSuffix']}"
                if not upn:
                    upn = str(ent.get("AccountName") or ent.get("Name") or "").strip()
                if upn and upn not in users:
                    users.append(upn)
            elif etype in ("host", "machine"):
                hname = str(ent.get("HostName") or ent.get("DnsDomain") or "").strip()
                if ent.get("HostName") and ent.get("DnsDomain") and "." not in str(ent["HostName"]):
                    hname = f"{ent['HostName']}.{ent['DnsDomain']}"
                az_id = str(ent.get("AzureID") or "").strip()
                if not hname and az_id:
                    hname = az_id.rstrip("/").split("/")[-1]
                if hname and hname not in hosts:
                    hosts.append(hname)
                if az_id and az_id not in cloud_resources:
                    cloud_resources.append(az_id)
                for iface in (ent.get("IpInterfaces") or []):
                    if isinstance(iface, dict):
                        _add_ip(iface.get("Address"))
            elif etype in ("cloudresource", "azure-resource", "amazon-resource"):
                rid = str(ent.get("ResourceId") or ent.get("ResourceName") or "").strip()
                if rid and rid not in cloud_resources:
                    cloud_resources.append(rid)

    return entities, ips, users, hosts, cloud_resources


def _ensure_dynamic_dict(val: Any) -> dict[str, Any]:
    parsed = _ensure_obj(val)
    return parsed if isinstance(parsed, dict) else {}


async def list_incidents(
    workspace_id: str | None = None,
    *,
    status: str | None = None,
    severity: str | None = None,
    lookback: str = "14d",
    assigned_to: str | None = None,
    limit: int = 50,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """List deduplicated Microsoft Sentinel incidents via KQL ``arg_max`` or ARM fallback."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    kql_lb, iso_ts = _lookback_iso(lookback)

    kql = (
        "SecurityIncident\n"
        f"| where TimeGenerated > ago({kql_lb})\n"
        "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
        "| extend _IsOpen = iff(Status in (\"New\", \"Active\"), 1, 0)\n"
        "| order by _IsOpen desc, IncidentNumber desc\n"
        "| project TimeGenerated, IncidentNumber, IncidentName, Title, Description, Severity, Status, "
        "Classification, ClassificationReason, ClassificationComment, Owner, AlertIds, AdditionalData, "
        "Labels, FirstActivityTime, LastActivityTime, CreatedTime, LastModifiedTime"
    )
    res = await execute_guarded_kql(
        kql,
        workspace_id=wid,
        timespan=iso_ts,
        max_rows=min(max(1, limit * 2), 200),
        purpose="List Sentinel incidents",
        db=db,
    )
    incidents: list[dict[str, Any]] = []
    if res.get("ok") and res.get("rows"):
        incidents = [_normalize_incident_row(r, wid) for r in res["rows"]]
    elif ws and not ws.get("is_demo"):
        incidents = await _list_incidents_via_arm(ws, top=limit)

    if status:
        wanted_st = {s.strip().lower() for s in status.split(",") if s.strip()}
        incidents = [i for i in incidents if str(i.get("status") or "").lower() in wanted_st]
    if severity:
        wanted_sev = {s.strip().lower() for s in severity.split(",") if s.strip()}
        incidents = [i for i in incidents if str(i.get("severity") or "").lower() in wanted_sev]
    if assigned_to:
        needle = assigned_to.strip().lower()
        incidents = [
            i
            for i in incidents
            if needle in str(i.get("owner_upn") or "").lower()
            or needle in str(i.get("assigned_to") or "").lower()
        ]

    sliced = incidents[: max(1, min(limit, 200))]
    return {
        "ok": True,
        "workspace_id": wid,
        "count": len(sliced),
        "incidents": sliced,
    }


async def check_watchlists(
    entity_value: str,
    workspace_id: str | None = None,
    *,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Check all active Sentinel Watchlists for ``entity_value``."""
    needle = (entity_value or "").strip()
    if not needle:
        return {"ok": False, "error": "entity_value is required."}
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    if ws and not ws.get("is_demo") and wid != DEMO_WORKSPACE_ID:
        from app.sentinel_mcp.schema_index import get_workspace_schemas

        schemas = await get_workspace_schemas(wid, db=db)
        if schemas and not any(s["table_name"].lower() == "watchlist" for s in schemas):
            return {
                "ok": True,
                "workspace_id": wid,
                "entity_value": needle,
                "matched": False,
                "match_count": 0,
                "matches": [],
            }

    kql = (
        "Watchlist\n"
        "| where IsDeleted == false\n"
        f"| where SearchKey =~ {_kql_str(needle)} or WatchlistItem has {_kql_str(needle)}"
    )
    res = await execute_guarded_kql(
        kql,
        workspace_id=wid,
        timespan="P30D",
        max_rows=50,
        purpose=f"Watchlist check for {needle}",
        db=db,
    )
    matches: list[dict[str, Any]] = []
    for row in res.get("rows") or []:
        matches.append({
            "watchlist_alias": row.get("WatchlistAlias", ""),
            "watchlist_name": row.get("WatchlistName", ""),
            "search_key": row.get("SearchKey", ""),
            "item": _ensure_obj(row.get("WatchlistItem")),
        })

    # Include any custom Watchlist items added via Demo Mode SOAR
    if (ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID:
        try:
            from app.response.service import list_demo_custom_watchlist_items

            needle_low = needle.lower()
            seen_pairs = {(m["watchlist_alias"], str(m["search_key"]).lower()) for m in matches}
            for item in list_demo_custom_watchlist_items(wid):
                sk = str(item.get("search_key") or "")
                alias = str(item.get("watchlist_alias") or "")
                blob_str = json.dumps(item.get("item") or {}, default=str).lower()
                if (sk.lower() == needle_low or needle_low in blob_str) and (alias, sk.lower()) not in seen_pairs:
                    seen_pairs.add((alias, sk.lower()))
                    matches.append({
                        "watchlist_alias": alias,
                        "watchlist_name": item.get("watchlist_name") or alias,
                        "search_key": sk,
                        "item": item.get("item") or {},
                    })
        except Exception:  # noqa: BLE001
            pass

    return {
        "ok": True,
        "workspace_id": wid,
        "entity_value": needle,
        "matched": bool(matches),
        "match_count": len(matches),
        "matches": matches,
    }


async def get_incident_context(
    incident_number_or_id: str | int,
    workspace_id: str | None = None,
    *,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Assemble full forensic incident context: metadata, alerts, entities, Watchlists, UEBA."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    raw_ref = str(incident_number_or_id or "").strip().lstrip("#")
    if not raw_ref:
        return {"ok": False, "error": "incident_number_or_id is required."}

    if re.fullmatch(r"\d+", raw_ref):
        inc_filter = f"IncidentNumber == {int(raw_ref)}"
    else:
        tail_id = raw_ref.rstrip("/").split("/")[-1]
        inc_filter = f"IncidentName =~ {_kql_str(tail_id)} or Title has {_kql_str(raw_ref)}"

    inc_kql = (
        "SecurityIncident\n"
        "| where TimeGenerated > ago(30d)\n"
        f"| where {inc_filter}\n"
        "| summarize arg_max(TimeGenerated, *) by IncidentNumber"
    )
    inc_res = await execute_guarded_kql(
        inc_kql,
        workspace_id=wid,
        timespan="P90D",
        max_rows=5,
        purpose=f"Fetch incident {raw_ref}",
        db=db,
    )
    rows = inc_res.get("rows") or []
    if not rows:
        return {
            "ok": False,
            "workspace_id": wid,
            "error": f"Incident '{incident_number_or_id}' not found in workspace '{wid}'.",
        }

    incident = _normalize_incident_row(rows[0], wid)
    inc_num = incident["incident_number"]
    alert_ids = incident.get("alert_ids") or []

    # Fetch linked SecurityAlert records
    if alert_ids:
        quoted_ids = ", ".join(_kql_str(str(a)) for a in alert_ids[:50])
        alert_kql = (
            "SecurityAlert\n"
            "| where TimeGenerated > ago(30d)\n"
            f"| where SystemAlertId in ({quoted_ids})\n"
            "| order by TimeGenerated asc"
        )
    else:
        alert_kql = (
            "SecurityAlert\n"
            "| where TimeGenerated > ago(30d)\n"
            f"| where ExtendedProperties has {_kql_str(str(inc_num))}\n"
            "| order by TimeGenerated asc"
        )
    alert_res = await execute_guarded_kql(
        alert_kql,
        workspace_id=wid,
        timespan="P30D",
        max_rows=100,
        purpose=f"Fetch alerts for incident #{inc_num}",
        db=db,
    )
    alerts = alert_res.get("rows") or []
    raw_entities, ips, users, hosts, cloud_resources = extract_sentinel_alert_entities(alerts)

    # Match extracted entities against Watchlists
    watchlist_matches: list[dict[str, Any]] = []
    seen_wl: set[tuple[str, str]] = set()
    for candidate in [*ips, *users, *hosts, *cloud_resources]:
        # Short resource leaf check too (e.g. kv-contoso-nonprod)
        probes = [candidate]
        if "/" in candidate and candidate.startswith("/subscriptions/"):
            leaf = candidate.rstrip("/").split("/")[-1]
            if leaf:
                probes.append(leaf)
        for p in probes:
            wl_res = await check_watchlists(p, workspace_id=wid, db=db)
            for m in wl_res.get("matches") or []:
                sig = (str(m.get("watchlist_alias")), str(m.get("search_key")))
                if sig not in seen_wl:
                    seen_wl.add(sig)
                    watchlist_matches.append(m)

    # Fetch recent BehaviorAnalytics UEBA anomalies for extracted users & IPs
    ueba_clauses: list[str] = []
    if users:
        q_users = ", ".join(_kql_str(u) for u in users[:20])
        ueba_clauses.append(f"UserPrincipalName in~ ({q_users})")
    if ips:
        q_ips = ", ".join(_kql_str(ip) for ip in ips[:20])
        ueba_clauses.append(f"SourceIPAddress in ({q_ips})")

    ueba_anomalies: list[dict[str, Any]] = []
    if ueba_clauses:
        ueba_kql = (
            "BehaviorAnalytics\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where ({' or '.join(ueba_clauses)}) and InvestigationPriority >= 3\n"
            "| order by InvestigationPriority desc, TimeGenerated desc"
        )
        ueba_res = await execute_guarded_kql(
            ueba_kql,
            workspace_id=wid,
            timespan="P14D",
            max_rows=25,
            purpose=f"Fetch UEBA anomalies for incident #{inc_num}",
            db=db,
        )
        ueba_anomalies = ueba_res.get("rows") or []

    return {
        "ok": True,
        "workspace_id": wid,
        "incident": incident,
        "alerts": alerts,
        "entities": raw_entities,
        "entity_summary": {
            "ips": ips,
            "users": users,
            "hosts": hosts,
            "cloud_resources": cloud_resources,
        },
        "watchlist_matches": watchlist_matches,
        "ueba_anomalies": ueba_anomalies,
    }
