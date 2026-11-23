"""Unified Multi-Workspace Sentinel Incidents sync, deterministic triage scoring, AI triage, and Case promotion."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.deep_agents import _is_llm_configured
from app.agent.factory import build_provider
from app.cases.store import add_event
from app.core.config import get_settings
from app.core.security import Principal
from app.demo_catalog import (
    DEMO_CUSTOMER_ID,
    DEMO_RESOURCE_GROUP,
    DEMO_SUBSCRIPTION_ID,
    DEMO_WORKSPACE_ID,
    DEMO_WORKSPACE_NAME,
    list_demo_analytics_rules,
)
from app.models import AuditLog, Case, SentinelIncidentCache, SoarAction
from app.response.blast_radius import evaluate_blast_radius, is_reversible_action
from app.response.service import action_to_dict, get_demo_soar_state
from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime
from app.sentinel_mcp.incidents_arm import (
    _list_incidents_via_arm,
    _normalize_incident_row,
    extract_sentinel_alert_entities,
    get_incident_context,
)
from app.sentinel_mcp.ioc_sweeper import classify_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.threat_intel import enrich_threat_intel
from app.workspaces.registry import list_workspaces, resolve_workspace

SEVERITY_BASE_SCORE: dict[str, int] = {
    "critical": 45,
    "high": 45,
    "medium": 25,
    "low": 10,
    "informational": 5,
    "info": 5,
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _parse_dt(val: Any, fallback: datetime) -> datetime:
    dt = to_utc_datetime(val)
    return dt if dt is not None else fallback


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


def _is_external_routable_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    for rfc_net in (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("fc00::/7"),
    ):
        if addr.version == rfc_net.version and addr in rfc_net:
            return False
    return True


def compute_triage_score(
    *,
    severity: str,
    watchlist_tags: list[str] | None = None,
    watchlist_matches: list[dict[str, Any]] | None = None,
    ti_enrichments: list[dict[str, Any]] | None = None,
    ueba_anomalies: list[dict[str, Any]] | None = None,
    rule_fp_rate: float = 0.0,
) -> int:
    """Compute deterministic Composite Triage Score (0-100).

    Formula:
      * Base severity: High=45, Medium=25, Low=10, Informational=5
      * +20 if any mapped entity hits a VIP or CrownJewel Watchlist
      * +15 if any external IP has AbuseIPDB >= 80 or VirusTotal malicious_votes >= 5
        (and is NOT GreyNoise riot)
      * +15 if any mapped user/host/IP has UEBA InvestigationPriority >= 7
      * -20 if triggering Analytics Rule has historical FalsePositive rate >= 80% (0.80)
    """
    score = SEVERITY_BASE_SCORE.get(str(severity or "Medium").strip().lower(), 25)

    # 1. +20 VIP / CrownJewel Watchlist hit
    all_wl_tokens: list[str] = [str(t).lower() for t in (watchlist_tags or [])]
    for m in watchlist_matches or []:
        if isinstance(m, dict) and m.get("watchlist_alias"):
            all_wl_tokens.append(str(m["watchlist_alias"]).lower())
    if any(("vip" in tok or "crownjewel" in tok) for tok in all_wl_tokens):
        score += 20

    # 2. +15 AbuseIPDB >= 80 or VT malicious >= 5 (and NOT GreyNoise riot)
    ti_hit = False
    for ti in ti_enrichments or []:
        if not isinstance(ti, dict):
            continue
        p_verdicts = ti.get("provider_verdicts") or []
        is_riot = any(
            isinstance(pv, dict) and pv.get("provider") == "greynoise" and bool(pv.get("riot"))
            for pv in p_verdicts
        )
        if is_riot:
            continue
        for pv in p_verdicts:
            if not isinstance(pv, dict):
                continue
            prov = str(pv.get("provider") or "").lower()
            if prov == "abuseipdb":
                abuse_score = int(pv.get("abuse_confidence_score") or pv.get("confidence_score") or 0)
                if abuse_score >= 80:
                    ti_hit = True
                    break
            elif prov == "virustotal":
                mal_votes = int(pv.get("malicious_votes") or 0)
                if mal_votes >= 5:
                    ti_hit = True
                    break
        if ti_hit:
            break
    if ti_hit:
        score += 15

    # 3. +15 UEBA InvestigationPriority >= 7
    if any(
        isinstance(u, dict) and int(u.get("InvestigationPriority") or 0) >= 7
        for u in (ueba_anomalies or [])
    ):
        score += 15

    # 4. -20 if triggering rule historical FP rate >= 80%
    pct = rule_fp_rate / 100.0 if rule_fp_rate > 1.0 else rule_fp_rate
    if pct >= 0.80:
        score -= 20

    return max(0, min(100, int(score)))


def incident_row_to_dict(row: SentinelIncidentCache) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "workspace_id": row.workspace_id,
        "workspace_name": row.workspace_name,
        "incident_number": row.incident_number,
        "incident_arm_id": row.incident_arm_id,
        "etag": row.etag,
        "title": row.title,
        "description": row.description,
        "severity": row.severity,
        "status": row.status,
        "classification": row.classification,
        "owner_upn": row.owner_upn,
        "alert_count": row.alert_count,
        "entities": row.entities_json or [],
        "alerts": row.alerts_json or [],
        "mitre_tactics": row.mitre_tactics_json or [],
        "mitre_techniques": row.mitre_techniques_json or [],
        "watchlist_tags": row.watchlist_tags_json or [],
        "ai_triage_score": row.ai_triage_score,
        "ai_summary": row.ai_summary,
        "created_time_utc": _iso(row.created_time_utc),
        "last_modified_utc": _iso(row.last_modified_utc),
        "synced_at": _iso(row.synced_at),
    }


def _target_workspaces(workspace_id: str | None) -> list[dict[str, Any]]:
    demo_fallback = {
        "id": DEMO_WORKSPACE_ID,
        "display_name": DEMO_WORKSPACE_NAME,
        "workspace_name": DEMO_WORKSPACE_ID,
        "customer_id": DEMO_CUSTOMER_ID,
        "subscription_id": DEMO_SUBSCRIPTION_ID,
        "resource_group": DEMO_RESOURCE_GROUP,
        "auth_mode": "demo",
        "is_demo": True,
    }
    if workspace_id:
        ws = resolve_workspace(workspace_id)
        if ws and ws["id"] == workspace_id:
            return [ws]
        if workspace_id == DEMO_WORKSPACE_ID:
            return [demo_fallback]
        if ws:
            return [ws]
        return [{**demo_fallback, "id": workspace_id, "workspace_name": workspace_id, "display_name": workspace_id}]

    enabled = [w for w in list_workspaces() if not w.get("disabled")]
    return enabled if enabled else [demo_fallback]


def _extract_entities_from_alerts(alerts: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str], list[str], list[str], list[str]]:
    return extract_sentinel_alert_entities(alerts)


def _compute_rule_fp_rates(
    all_incidents: list[dict[str, Any]],
    alerts_by_id: dict[str, dict[str, Any]],
    *,
    is_demo: bool,
) -> dict[str, float]:
    """Map rule/alert/title names (lowercased) to 30-day FalsePositive closure rate (0.0-1.0)."""
    counts: dict[str, list[int]] = {}  # key -> [fp_count, total_closed]
    for inc in all_incidents:
        if str(inc.get("status") or "").lower() != "closed":
            continue
        cls_val = str(inc.get("classification") or "").strip().lower()
        if not cls_val:
            continue
        is_fp = 1 if cls_val == "falsepositive" else 0
        keys = {str(inc.get("title") or "").strip().lower()}
        for aid in inc.get("alert_ids") or []:
            al = alerts_by_id.get(str(aid))
            if al and al.get("AlertName"):
                keys.add(str(al["AlertName"]).strip().lower())
        for k in keys:
            if not k:
                continue
            pair = counts.setdefault(k, [0, 0])
            pair[0] += is_fp
            pair[1] += 1

    rates: dict[str, float] = {
        k: (fp / tot) for k, (fp, tot) in counts.items() if tot > 0
    }
    if is_demo:
        for rule in list_demo_analytics_rules():
            fp = int(rule.get("false_positive_count_30d") or 0)
            tp = int(rule.get("true_positive_count_30d") or 0)
            tot = fp + tp
            if tot > 0:
                rname = str(rule.get("display_name") or "").strip().lower()
                if rname:
                    rates[rname] = max(rates.get(rname, 0.0), fp / tot)
    return rates


async def sync_incidents(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Deduplicate & sync Sentinel incidents across connected workspaces into SentinelIncidentCache."""
    now_dt = _now()
    synced_rows: list[SentinelIncidentCache] = []

    for ws in _target_workspaces(workspace_id):
        wid = str(ws["id"])
        wname = str(ws.get("display_name") or ws.get("workspace_name") or wid)
        is_demo = bool(ws.get("is_demo") or wid == DEMO_WORKSPACE_ID)
        sub_id = str(ws.get("subscription_id") or DEMO_SUBSCRIPTION_ID)
        rg_name = str(ws.get("resource_group") or DEMO_RESOURCE_GROUP)

        # 1. Deduplicated KQL query prioritizing open (New/Active) incidents + compact projection
        inc_kql = (
            "SecurityIncident\n"
            "| where TimeGenerated > ago(30d)\n"
            "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
            "| extend _IsOpen = iff(Status in (\"New\", \"Active\"), 1, 0)\n"
            "| order by _IsOpen desc, IncidentNumber desc\n"
            "| take 100\n"
            "| project TimeGenerated, IncidentNumber, IncidentName, Title, Description, Severity, Status, "
            "Classification, ClassificationReason, ClassificationComment, Owner, AlertIds, AdditionalData, "
            "Labels, FirstActivityTime, LastActivityTime, CreatedTime, LastModifiedTime"
        )
        inc_res = await execute_guarded_kql(
            inc_kql,
            workspace_id=wid,
            timespan="P30D",
            max_rows=200,
            purpose=f"Sync deduplicated incidents for {wid}",
            db=db,
        )
        normalized_incs: list[dict[str, Any]] = []
        if inc_res.get("ok") and inc_res.get("rows"):
            normalized_incs = [_normalize_incident_row(r, wid) for r in inc_res["rows"]]
        elif not is_demo:
            normalized_incs = await _list_incidents_via_arm(ws, top=100)

        if not normalized_incs:
            continue

        # 2. Bulk fetch alerts, Watchlist, and UEBA for fast deterministic triage scoring
        wanted_alert_ids: list[str] = []
        for inc_item in normalized_incs:
            for aid in inc_item.get("alert_ids") or []:
                s_aid = str(aid).strip()
                if s_aid and s_aid not in wanted_alert_ids:
                    wanted_alert_ids.append(s_aid)
        if wanted_alert_ids:
            quoted_aids = ", ".join(json.dumps(a) for a in wanted_alert_ids[:300])
            alert_query = (
                "SecurityAlert\n"
                "| where TimeGenerated > ago(30d)\n"
                f"| where SystemAlertId in ({quoted_aids})\n"
                "| summarize arg_max(TimeGenerated, *) by SystemAlertId"
            )
        else:
            alert_query = "SecurityAlert\n| where TimeGenerated > ago(14d)\n| order by TimeGenerated desc"
        alert_res = await execute_guarded_kql(
            alert_query,
            workspace_id=wid,
            timespan="P30D",
            max_rows=500,
            purpose=f"Bulk fetch alerts for {wid}",
            db=db,
        )
        all_alerts = list(alert_res.get("rows") or [])
        alerts_by_id = {str(a.get("SystemAlertId") or ""): a for a in all_alerts if a.get("SystemAlertId")}
        alerts_by_inc: dict[int, list[dict[str, Any]]] = {}
        for a in all_alerts:
            ext = _ensure_obj(a.get("ExtendedProperties"))
            if isinstance(ext, dict) and ext.get("IncidentNumber") is not None:
                try:
                    alerts_by_inc.setdefault(int(ext["IncidentNumber"]), []).append(a)
                except (TypeError, ValueError):
                    pass

        wl_res = await execute_guarded_kql(
            "Watchlist\n| where IsDeleted == false",
            workspace_id=wid,
            timespan="P90D",
            max_rows=500,
            purpose=f"Bulk fetch watchlists for {wid}",
            db=db,
        )
        wl_map: dict[str, str] = {}
        for w in wl_res.get("rows") or []:
            sk = str(w.get("SearchKey") or "").strip().lower()
            alias = str(w.get("WatchlistAlias") or "").strip()
            if sk and alias:
                wl_map[sk] = alias

        ueba_res = await execute_guarded_kql(
            "BehaviorAnalytics\n| where TimeGenerated > ago(14d) and InvestigationPriority >= 7",
            workspace_id=wid,
            timespan="P14D",
            max_rows=200,
            purpose=f"Bulk fetch high-priority UEBA for {wid}",
            db=db,
        )
        high_ueba_rows = list(ueba_res.get("rows") or [])

        fp_rates = _compute_rule_fp_rates(normalized_incs, alerts_by_id, is_demo=is_demo)
        ti_memo: dict[str, dict[str, Any]] = {}
        demo_overrides = get_demo_soar_state(tenant_id, wid)["incidents"] if is_demo else {}

        for inc in normalized_incs:
            inc_num = int(inc.get("incident_number") or 0)
            if inc_num <= 0:
                continue

            linked_alerts = [
                alerts_by_id[str(aid)]
                for aid in (inc.get("alert_ids") or [])
                if str(aid) in alerts_by_id
            ]
            if not linked_alerts:
                linked_alerts = alerts_by_inc.get(inc_num, [])

            entities, ips, users, hosts, resources = _extract_entities_from_alerts(linked_alerts)
            wl_tags: list[str] = []
            for cand in [*ips, *users, *hosts, *resources]:
                probes = [cand.lower()]
                if "/" in cand and cand.startswith("/subscriptions/"):
                    leaf = cand.rstrip("/").split("/")[-1].lower()
                    if leaf:
                        probes.append(leaf)
                for pr in probes:
                    if pr in wl_map and wl_map[pr] not in wl_tags:
                        wl_tags.append(wl_map[pr])

            ext_ips = [ip for ip in ips if _is_external_routable_ip(ip)]
            ti_list: list[dict[str, Any]] = []
            should_enrich_ti = is_demo or str(inc.get("status") or "").lower() in ("new", "active") or len(ti_memo) < 10
            if should_enrich_ti:
                for ip in ext_ips[:3]:
                    if ip not in ti_memo:
                        ti_memo[ip] = await enrich_threat_intel(ip, "ipv4", workspace_id=wid, db=db)
                    ti_list.append(ti_memo[ip])

            u_low = {u.lower() for u in users}
            ip_set = set(ips)
            matched_ueba = [
                r for r in high_ueba_rows
                if str(r.get("UserPrincipalName") or "").lower() in u_low
                or str(r.get("SourceIPAddress") or "") in ip_set
            ]

            rule_candidates = [str(inc.get("title") or "").strip().lower()]
            for al in linked_alerts:
                if al.get("AlertName"):
                    rule_candidates.append(str(al["AlertName"]).strip().lower())
            max_fp_rate = max((fp_rates.get(rc, 0.0) for rc in rule_candidates if rc), default=0.0)

            eff_severity = str(inc.get("severity") or "Medium")
            eff_status = str(inc.get("status") or "New")
            eff_cls = inc.get("classification") or None
            eff_owner = inc.get("owner_upn") or None
            eff_title = str(inc.get("title") or f"Incident #{inc_num}")
            eff_desc = str(inc.get("description") or "")
            eff_etag = f'"{inc_num}-v1"'

            # Apply any active Demo SOAR incident overrides
            if str(inc_num) in demo_overrides:
                ov = demo_overrides[str(inc_num)]
                eff_severity = str(ov.get("severity") or eff_severity)
                eff_status = str(ov.get("status") or eff_status)
                eff_cls = ov.get("classification")
                eff_owner = ov.get("owner_upn")
                eff_title = str(ov.get("title") or eff_title)
                eff_desc = str(ov.get("description") or eff_desc)
                eff_etag = str(ov.get("etag") or eff_etag)
                if "watchlist_tags" in ov:
                    wl_tags = list(ov.get("watchlist_tags") or [])

            score = compute_triage_score(
                severity=eff_severity,
                watchlist_tags=wl_tags,
                ti_enrichments=ti_list,
                ueba_anomalies=matched_ueba,
                rule_fp_rate=max_fp_rate,
            )

            inc_arm_id = str(inc.get("incident_arm_id") or "")
            if not inc_arm_id:
                inc_name = str(inc.get("incident_id") or f"incident-{inc_num}")
                inc_arm_id = (
                    f"/subscriptions/{sub_id}/resourceGroups/{rg_name}"
                    f"/providers/Microsoft.OperationalInsights/workspaces/{wid}"
                    f"/providers/Microsoft.SecurityInsights/incidents/{inc_name}"
                )

            existing = (
                await db.execute(
                    select(SentinelIncidentCache).where(
                        SentinelIncidentCache.workspace_id == wid,
                        SentinelIncidentCache.incident_number == inc_num,
                    )
                )
            ).scalar_one_or_none()

            created_dt = _parse_dt(inc.get("created_time_utc"), now_dt)
            modified_dt = _parse_dt(inc.get("last_modified_utc"), now_dt)

            if existing is None:
                row = SentinelIncidentCache(
                    tenant_id=tenant_id,
                    workspace_id=wid,
                    workspace_name=wname,
                    incident_number=inc_num,
                    incident_arm_id=inc_arm_id,
                    etag=eff_etag,
                    title=eff_title[:512],
                    description=eff_desc,
                    severity=eff_severity,
                    status=eff_status,
                    classification=eff_cls,
                    owner_upn=eff_owner,
                    alert_count=int(inc.get("alert_count") or max(1, len(linked_alerts))),
                    entities_json=entities,
                    alerts_json=linked_alerts,
                    mitre_tactics_json=list(inc.get("tactics") or []),
                    mitre_techniques_json=list(inc.get("techniques") or []),
                    watchlist_tags_json=wl_tags,
                    ai_triage_score=score,
                    ai_summary=eff_desc or None,
                    created_time_utc=created_dt,
                    last_modified_utc=modified_dt,
                    synced_at=now_dt,
                )
                db.add(row)
                synced_rows.append(row)
            else:
                existing.tenant_id = tenant_id
                existing.workspace_name = wname
                existing.incident_arm_id = inc_arm_id
                if str(inc_num) not in demo_overrides:
                    existing.title = eff_title[:512]
                    existing.description = eff_desc
                    existing.severity = eff_severity
                    existing.status = eff_status
                    existing.classification = eff_cls
                    existing.owner_upn = eff_owner
                else:
                    existing.title = eff_title[:512]
                    existing.description = eff_desc
                    existing.severity = eff_severity
                    existing.status = eff_status
                    existing.classification = eff_cls
                    existing.owner_upn = eff_owner
                    existing.etag = eff_etag
                existing.alert_count = int(inc.get("alert_count") or max(1, len(linked_alerts)))
                existing.entities_json = entities
                existing.alerts_json = linked_alerts
                existing.mitre_tactics_json = list(inc.get("tactics") or [])
                existing.mitre_techniques_json = list(inc.get("techniques") or [])
                existing.watchlist_tags_json = wl_tags
                existing.ai_triage_score = score
                if not existing.ai_summary:
                    existing.ai_summary = eff_desc or None
                existing.created_time_utc = created_dt
                existing.last_modified_utc = modified_dt
                existing.synced_at = now_dt
                synced_rows.append(existing)

    await db.commit()
    for r in synced_rows:
        await db.refresh(r)

    synced_rows.sort(key=lambda r: (r.ai_triage_score, r.incident_number), reverse=True)
    return {
        "synced_count": len(synced_rows),
        "incidents": [incident_row_to_dict(r) for r in synced_rows],
    }


async def list_cached_incidents(
    db: AsyncSession,
    tenant_id: str,
    *,
    workspace_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    q: str | None = None,
) -> list[dict[str, Any]]:
    stmt = select(SentinelIncidentCache).where(SentinelIncidentCache.tenant_id == tenant_id)
    if workspace_id:
        stmt = stmt.where(SentinelIncidentCache.workspace_id == workspace_id)
    rows = list((await db.execute(stmt)).scalars().all())

    # Auto-sync once when cache is completely empty for the requested scope
    if not rows:
        await sync_incidents(db, tenant_id=tenant_id, workspace_id=workspace_id)
        rows = list((await db.execute(stmt)).scalars().all())

    if severity:
        wanted_sev = {s.strip().lower() for s in severity.split(",") if s.strip()}
        rows = [r for r in rows if (r.severity or "").lower() in wanted_sev]
    if status:
        wanted_st = {s.strip().lower() for s in status.split(",") if s.strip()}
        rows = [r for r in rows if (r.status or "").lower() in wanted_st]
    if q and q.strip():
        needle = q.strip().lower().lstrip("#")
        filtered: list[SentinelIncidentCache] = []
        for r in rows:
            blob = " ".join([
                str(r.incident_number),
                r.title or "",
                r.description or "",
                r.owner_upn or "",
                json.dumps(r.entities_json or [], default=str),
                " ".join(str(x) for x in (r.mitre_tactics_json or [])),
                " ".join(str(x) for x in (r.mitre_techniques_json or [])),
                " ".join(str(x) for x in (r.watchlist_tags_json or [])),
            ]).lower()
            if needle in blob:
                filtered.append(r)
        rows = filtered

    rows.sort(key=lambda r: (r.ai_triage_score, r.incident_number), reverse=True)
    return [incident_row_to_dict(r) for r in rows]


async def _get_or_sync_incident_row(
    db: AsyncSession,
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
    if row is not None and row.tenant_id == tenant_id:
        return row
    await sync_incidents(db, tenant_id=tenant_id, workspace_id=workspace_id)
    return (
        await db.execute(
            select(SentinelIncidentCache).where(
                SentinelIncidentCache.workspace_id == workspace_id,
                SentinelIncidentCache.incident_number == incident_number,
            )
        )
    ).scalar_one_or_none()


async def get_incident_detail(
    db: AsyncSession,
    tenant_id: str,
    workspace_id: str,
    incident_number: int,
) -> dict[str, Any]:
    row = await _get_or_sync_incident_row(db, tenant_id, workspace_id, incident_number)
    ctx = await get_incident_context(incident_number, workspace_id=workspace_id, db=db)
    if row is None and not ctx.get("ok"):
        raise HTTPException(
            status_code=404,
            detail=f"Incident #{incident_number} not found in workspace '{workspace_id}'.",
        )

    inc_dict = incident_row_to_dict(row) if row is not None else dict(ctx["incident"])
    alerts = list(ctx.get("alerts") or inc_dict.get("alerts") or [])
    entities = list(ctx.get("entities") or inc_dict.get("entities") or [])
    wl_matches = list(ctx.get("watchlist_matches") or [])
    wl_tags = list(inc_dict.get("watchlist_tags") or [])
    for m in wl_matches:
        alias = str(m.get("watchlist_alias") or "")
        if alias and alias not in wl_tags:
            wl_tags.append(alias)
    ueba = list(ctx.get("ueba_anomalies") or [])

    # Linked Cases
    cases_rows = (
        await db.execute(
            select(Case).where(
                Case.tenant_id == tenant_id,
                Case.deleted_at.is_(None),
            )
        )
    ).scalars().all()
    linked_cases: list[dict[str, Any]] = []
    linked_case_ids: set[str] = set()
    for c in cases_rows:
        matches_inc = (
            c.sentinel_incident_number == incident_number
            and (not c.workspace_id or c.workspace_id == workspace_id)
        ) or f"incident-{incident_number}" in (c.finding_uids or [])
        if matches_inc:
            linked_case_ids.add(c.id)
            linked_cases.append({
                "id": c.id,
                "title": c.title,
                "status": c.status,
                "severity": c.severity,
                "verdict": c.verdict,
                "opened_at": _iso(c.opened_at),
            })

    # Linked SOAR Actions
    ent_summary = ctx.get("entity_summary") or {}
    entity_targets = {
        str(incident_number),
        str(inc_dict.get("incident_arm_id") or ""),
        *(ent_summary.get("ips") or []),
        *(ent_summary.get("users") or []),
    }
    soar_rows = (
        await db.execute(
            select(SoarAction)
            .where(SoarAction.tenant_id == tenant_id)
            .order_by(SoarAction.requested_at.desc())
            .limit(100)
        )
    ).scalars().all()
    linked_soar: list[dict[str, Any]] = []
    for sa in soar_rows:
        if (
            (sa.incident_arm_id and sa.incident_arm_id == inc_dict.get("incident_arm_id"))
            or (sa.case_id and sa.case_id in linked_case_ids)
            or (sa.workspace_id == workspace_id and sa.target_id in entity_targets)
        ):
            linked_soar.append(action_to_dict(sa))

    demo_comments = get_demo_soar_state(tenant_id, workspace_id)["incident_comments"].get(str(incident_number), [])

    return {
        **inc_dict,
        "incident": inc_dict,
        "alerts": alerts,
        "entities": entities,
        "entity_summary": ent_summary,
        "watchlist_tags": wl_tags,
        "watchlist_matches": wl_matches,
        "ueba_anomalies": ueba,
        "linked_cases": linked_cases,
        "linked_soar_actions": linked_soar,
        "comments": demo_comments,
    }


async def triage_incident(
    db: AsyncSession,
    workspace_id: str,
    incident_number: int,
    *,
    tenant_id: str = "default",
) -> dict[str, Any]:
    """Run AI / deterministic KQL+TI+UEBA triage on an incident and recommend safe SOAR actions."""
    row = await _get_or_sync_incident_row(db, tenant_id, workspace_id, incident_number)
    ctx = await get_incident_context(incident_number, workspace_id=workspace_id, db=db)
    if row is None and not ctx.get("ok"):
        raise HTTPException(
            status_code=404,
            detail=f"Incident #{incident_number} not found in workspace '{workspace_id}'.",
        )

    ent_summary = ctx.get("entity_summary") or {}
    ips = list(ent_summary.get("ips") or [])
    users = list(ent_summary.get("users") or [])
    hosts = list(ent_summary.get("hosts") or [])
    resources = list(ent_summary.get("cloud_resources") or [])
    wl_matches = list(ctx.get("watchlist_matches") or [])
    ueba = list(ctx.get("ueba_anomalies") or [])

    ti_results: list[dict[str, Any]] = []
    for ip in [x for x in ips if _is_external_routable_ip(x)][:5]:
        ti_results.append(await enrich_threat_intel(ip, "ipv4", workspace_id=workspace_id, db=db))

    # Build blast-radius-vetted recommended SOAR actions
    recommended_actions: list[dict[str, Any]] = []
    for ti in ti_results:
        ip_val = str(ti.get("indicator") or "")
        if ti.get("verdict") == "malicious" and ip_val:
            br = await evaluate_blast_radius(
                action_type="network_block_ip",
                target_id=ip_val,
                workspace_id=workspace_id,
                tenant_id=tenant_id,
                db=db,
            )
            if not br["blocked"]:
                recommended_actions.append({
                    "action_type": "network_block_ip",
                    "target_id": ip_val,
                    "workspace_id": workspace_id,
                    "reversible": is_reversible_action("network_block_ip"),
                    "rationale": (
                        f"Block confirmed malicious external IP {ip_val} "
                        f"(TI confidence {ti.get('confidence_score', 90)}%)."
                    ),
                    "params": {},
                })
                recommended_actions.append({
                    "action_type": "ti_create",
                    "target_id": ip_val,
                    "workspace_id": workspace_id,
                    "reversible": is_reversible_action("ti_create"),
                    "rationale": f"Publish {ip_val} to Sentinel ThreatIntelIndicators.",
                    "params": {"indicator": ip_val, "confidence": int(ti.get("confidence_score") or 90)},
                })

    max_ueba = max((int(u.get("InvestigationPriority") or 0) for u in ueba), default=0)
    for upn in users[:3]:
        if max_ueba >= 7 or any(ti.get("verdict") == "malicious" for ti in ti_results):
            recommended_actions.append({
                "action_type": "entra_revoke_sessions",
                "target_id": upn,
                "workspace_id": workspace_id,
                "reversible": is_reversible_action("entra_revoke_sessions"),
                "rationale": f"Revoke active refresh/session tokens for {upn} following anomalous activity.",
                "params": {"user_principal_name": upn},
            })
            br_user = await evaluate_blast_radius(
                action_type="entra_disable_user",
                target_id=upn,
                workspace_id=workspace_id,
                tenant_id=tenant_id,
                db=db,
            )
            if not br_user["blocked"]:
                recommended_actions.append({
                    "action_type": "entra_disable_user",
                    "target_id": upn,
                    "workspace_id": workspace_id,
                    "reversible": is_reversible_action("entra_disable_user"),
                    "rationale": f"Temporarily disable compromised account {upn} (1-click reversible).",
                    "params": {"user_principal_name": upn},
                })

    if not recommended_actions:
        recommended_actions.append({
            "action_type": "incident_comment",
            "target_id": str(incident_number),
            "workspace_id": workspace_id,
            "reversible": is_reversible_action("incident_comment"),
            "rationale": f"Post automated triage findings to Sentinel Incident #{incident_number}.",
            "params": {"incident_number": incident_number},
        })

    # Recompute deterministic triage score
    inc_meta = ctx.get("incident") or (incident_row_to_dict(row) if row else {})
    wl_tags = [str(m.get("watchlist_alias") or "") for m in wl_matches if m.get("watchlist_alias")]
    is_scanner = any(t.lower() == "authorizedscanners" for t in wl_tags)
    score = row.ai_triage_score if row is not None else compute_triage_score(
        severity=str(inc_meta.get("severity") or "Medium"),
        watchlist_tags=wl_tags,
        ti_enrichments=ti_results,
        ueba_anomalies=ueba,
    )

    # Deterministic evidence summary (used as fallback or grounding for active LLM)
    ti_lines = [
        f"{t['indicator']} ({t['verdict']}, {t['confidence_score']}% confidence)"
        for t in ti_results
    ]
    deterministic_summary = (
        f"Triage Score {score}/100 for Incident #{incident_number} ({inc_meta.get('severity', 'Medium')}): "
        f"{inc_meta.get('title', '')}. "
        f"Correlated {len(ctx.get('alerts') or [])} alert(s) touching "
        f"{len(users)} user(s) ({', '.join(users[:3]) or 'none'}), "
        f"{len(hosts)} host(s) ({', '.join(hosts[:3]) or 'none'}), and "
        f"{len(resources)} cloud resource(s). "
        + (f"Watchlist hits: {', '.join(wl_tags)}. " if wl_tags else "")
        + (f"Threat Intel: {'; '.join(ti_lines)}. " if ti_lines else "")
        + (f"Max UEBA InvestigationPriority: {max_ueba}. " if max_ueba else "")
        + (
            "Activity matches AuthorizedScanners Watchlist — likely benign scheduled scan."
            if is_scanner
            else f"Recommended {len(recommended_actions)} approval-gated SOAR action(s)."
        )
    )

    ai_summary = deterministic_summary
    if _is_llm_configured():
        try:
            provider = build_provider(get_settings())
            prompt_msgs = [
                {
                    "role": "system",
                    "content": (
                        "You are a Senior SOC Triage Analyst. Write a concise, evidence-grounded "
                        "3-5 sentence triage assessment summarizing severity, blast radius, TI/UEBA "
                        "signals, and containment priority."
                    ),
                },
                {
                    "role": "user",
                    "content": deterministic_summary,
                },
            ]
            buf = ""
            async for ev in provider.stream(prompt_msgs, None, max_tokens=350):
                if ev.type == "token":
                    buf += ev.text
            if buf.strip():
                ai_summary = buf.strip()
        except Exception:  # noqa: BLE001
            ai_summary = deterministic_summary

    if row is not None:
        row.ai_summary = ai_summary
        row.ai_triage_score = score
        await db.commit()
        await db.refresh(row)
        out_inc = incident_row_to_dict(row)
    else:
        out_inc = {**inc_meta, "ai_summary": ai_summary, "ai_triage_score": score}

    return {
        "incident": out_inc,
        "ai_summary": ai_summary,
        "recommended_actions": recommended_actions,
    }


def _map_case_severity(sentinel_sev: str) -> str:
    low = (sentinel_sev or "").strip().lower()
    if low in ("critical", "high"):
        return "critical"
    if low == "medium":
        return "warning"
    return "info"


async def promote_to_case(
    db: AsyncSession,
    principal: Principal,
    workspace_id: str,
    incident_number: int,
) -> Case:
    """Promote a Sentinel incident into a durable forensic Case File with full IOC & MITRE metadata."""
    tenant_id = principal.tenant_id
    actor = principal.email or principal.subject or ""

    existing = (
        await db.execute(
            select(Case).where(
                Case.tenant_id == tenant_id,
                Case.workspace_id == workspace_id,
                Case.sentinel_incident_number == incident_number,
                Case.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing

    row = await _get_or_sync_incident_row(db, tenant_id, workspace_id, incident_number)
    if row is None:
        raise HTTPException(
            status_code=404,
            detail=f"Incident #{incident_number} not found in workspace '{workspace_id}'.",
        )

    iocs: list[dict[str, Any]] = []
    seen_iocs: set[str] = set()
    primary_upn = ""
    for ent in row.entities_json or []:
        if not isinstance(ent, dict):
            continue
        etype = str(ent.get("Type") or "").lower()
        cand = str(
            ent.get("Address")
            or ent.get("UserPrincipalName")
            or ent.get("ResourceId")
            or ent.get("HostName")
            or ""
        ).strip()
        if not cand or cand.lower() in seen_iocs:
            continue
        seen_iocs.add(cand.lower())
        if etype in ("account", "user") and not primary_upn:
            primary_upn = cand
        clean_val, detected_type = classify_indicator(cand)
        iocs.append({"value": clean_val, "type": detected_type, "entity_type": etype or detected_type})

    verdict: str | None = None
    if row.classification:
        cls_low = row.classification.lower()
        if "true" in cls_low:
            verdict = "true_positive"
        elif "benign" in cls_low:
            verdict = "benign_positive"
        elif "false" in cls_low:
            verdict = "false_positive"

    case = Case(
        tenant_id=tenant_id,
        title=f"Incident #{row.incident_number}: {row.title}"[:512],
        summary=row.ai_summary or row.description or row.title,
        status="investigating",
        severity=_map_case_severity(row.severity),
        verdict=verdict,
        risk_score=row.ai_triage_score,
        workspace_id=row.workspace_id,
        workspace_name=row.workspace_name,
        sentinel_incident_number=row.incident_number,
        sentinel_incident_arm_id=row.incident_arm_id,
        mitre_tactics_json=list(row.mitre_tactics_json or []),
        mitre_techniques_json=list(row.mitre_techniques_json or []),
        iocs_json=iocs,
        principal_id=primary_upn or None,
        principal_name=primary_upn or None,
        principal_kind="user" if primary_upn else None,
        finding_uids=[f"incident-{row.incident_number}"],
        assignee=row.owner_upn or actor or None,
        opened_by=actor,
    )
    db.add(case)
    await db.commit()
    await db.refresh(case)

    await add_event(
        db,
        tenant_id=tenant_id,
        case_id=case.id,
        kind="opened",
        actor=actor,
        message=f"Promoted Microsoft Sentinel Incident #{row.incident_number} ({row.workspace_id}) to Case File.",
        payload={
            "workspace_id": row.workspace_id,
            "sentinel_incident_number": row.incident_number,
            "sentinel_incident_arm_id": row.incident_arm_id,
            "ai_triage_score": row.ai_triage_score,
        },
    )
    db.add(
        AuditLog(
            tenant_id=tenant_id,
            actor_id=principal.subject,
            action="incident.promote_case",
            target=case.id,
            metadata_json={
                "workspace_id": row.workspace_id,
                "incident_number": row.incident_number,
            },
        )
    )
    await db.commit()
    await db.refresh(case)
    return case
