"""Unified Multi-Workspace Sentinel Incidents sync, deterministic triage scoring, AI triage, and Case promotion."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.deep_agents import _is_llm_configured
from app.agent.factory import build_provider
from app.cases.store import add_event
from app.core.config import get_settings
from app.core.db import SessionLocal, engine as app_engine
from app.core.http_pool import shared_async_client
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
from app.sentinel_mcp.demo_kql_emulator import parse_timespan, to_utc_datetime
from app.sentinel_mcp.incidents_arm import (
    _list_incidents_via_arm,
    _normalize_incident_row,
    extract_sentinel_alert_entities,
    get_incident_context,
)
from app.sentinel_mcp.ioc_sweeper import classify_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.sentinel_mcp.threat_intel import enrich_threat_intel, enrich_threat_intel_batch
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import list_workspaces, resolve_workspace, workspace_arm_id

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
    if any(
        ("vip" in tok or "crownjewel" in tok or "sensitiveuser" in tok or "administrative_user" in tok or "pci_" in tok)
        for tok in all_wl_tokens
    ):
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


def _build_incident_metadata(inc: dict[str, Any], existing_meta: dict[str, Any] | None = None) -> dict[str, Any]:
    prev = dict(existing_meta or {})
    comments = list(inc.get("comments") or prev.get("comments") or [])
    tasks = list(inc.get("tasks") or prev.get("tasks") or [])
    labels = [str(x).strip() for x in (inc.get("labels") or prev.get("labels") or []) if str(x).strip()]
    alert_products = [
        str(x).strip()
        for x in (inc.get("alert_product_names") or prev.get("alert_product_names") or [])
        if str(x).strip()
    ]
    comments_count = max(
        int(inc.get("comments_count") or 0),
        int(prev.get("comments_count") or 0),
        len(comments),
    )
    return {
        "classification_reason": inc.get("classification_reason") or prev.get("classification_reason") or None,
        "classification_comment": inc.get("classification_comment") or prev.get("classification_comment") or None,
        "assigned_to": inc.get("assigned_to") or prev.get("assigned_to") or None,
        "owner_email": inc.get("owner_email") or prev.get("owner_email") or None,
        "provider_name": inc.get("provider_name") or prev.get("provider_name") or None,
        "provider_incident_id": inc.get("provider_incident_id") or prev.get("provider_incident_id") or None,
        "incident_url": inc.get("incident_url") or prev.get("incident_url") or None,
        "provider_incident_url": inc.get("provider_incident_url") or prev.get("provider_incident_url") or None,
        "alert_product_names": alert_products,
        "comments_count": comments_count,
        "bookmarks_count": max(int(inc.get("bookmarks_count") or 0), int(prev.get("bookmarks_count") or 0)),
        "labels": labels,
        "comments": comments,
        "tasks": tasks,
        "first_activity_utc": inc.get("first_activity_utc") or prev.get("first_activity_utc") or None,
        "last_activity_utc": inc.get("last_activity_utc") or prev.get("last_activity_utc") or None,
        "closed_time_utc": inc.get("closed_time_utc") or prev.get("closed_time_utc") or None,
        "modified_by": inc.get("modified_by") or prev.get("modified_by") or None,
    }


def _collect_alert_subtechniques(base_techniques: list[str], linked_alerts: list[dict[str, Any]]) -> list[str]:
    merged: list[str] = []
    for bt in base_techniques:
        for part in re.split(r"[;,]", str(bt or "")):
            s_part = part.strip()
            if s_part and s_part not in merged:
                merged.append(s_part)
    for al in linked_alerts:
        if not isinstance(al, dict):
            continue
        ext_obj = _ensure_obj(al.get("ExtendedProperties"))
        for raw_t in [
            al.get("Techniques"),
            al.get("SubTechniques"),
            ext_obj.get("MitreTechniques") if isinstance(ext_obj, dict) else None,
        ]:
            parsed_t = _ensure_obj(raw_t)
            if isinstance(parsed_t, list):
                items: list[Any] = []
                for x in parsed_t:
                    items.extend(re.split(r"[;,]", str(x or "")))
            elif isinstance(parsed_t, str) and parsed_t.strip():
                items = re.split(r"[;,]", parsed_t)
            else:
                items = []
            for item in items:
                s_item = str(item).strip()
                if s_item and s_item not in merged:
                    merged.append(s_item)
    return merged


def incident_row_to_dict(
    row: SentinelIncidentCache,
    *,
    linked_case_id: str | None = None,
    linked_case_status: str | None = None,
) -> dict[str, Any]:
    entities = list(row.entities_json or [])
    alerts = list(row.alerts_json or [])
    tactics = list(row.mitre_tactics_json or [])
    techniques = list(row.mitre_techniques_json or [])
    wl_tags = list(row.watchlist_tags_json or [])
    meta = dict(row.metadata_json or {}) if isinstance(row.metadata_json, dict) else {}
    comments = list(meta.get("comments") or [])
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
        "classification_reason": meta.get("classification_reason"),
        "classification_comment": meta.get("classification_comment"),
        "owner_upn": row.owner_upn,
        "assigned_to": meta.get("assigned_to"),
        "owner_email": meta.get("owner_email"),
        "provider_name": meta.get("provider_name"),
        "provider_incident_id": meta.get("provider_incident_id"),
        "incident_url": meta.get("incident_url"),
        "provider_incident_url": meta.get("provider_incident_url"),
        "alert_product_names": list(meta.get("alert_product_names") or []),
        "comments_count": max(int(meta.get("comments_count") or 0), len(comments)),
        "bookmarks_count": int(meta.get("bookmarks_count") or 0),
        "labels": list(meta.get("labels") or []),
        "comments": comments,
        "tasks": list(meta.get("tasks") or []),
        "first_activity_utc": meta.get("first_activity_utc"),
        "last_activity_utc": meta.get("last_activity_utc"),
        "closed_time_utc": meta.get("closed_time_utc"),
        "modified_by": meta.get("modified_by"),
        "alert_count": row.alert_count,
        "entities": entities,
        "entities_json": entities,
        "alerts": alerts,
        "alerts_json": alerts,
        "mitre_tactics": tactics,
        "mitre_tactics_json": tactics,
        "mitre_techniques": techniques,
        "mitre_techniques_json": techniques,
        "watchlist_tags": wl_tags,
        "watchlist_tags_json": wl_tags,
        "ai_triage_score": row.ai_triage_score,
        "ai_summary": row.ai_summary,
        "linked_case_id": linked_case_id or "",
        "linked_case_status": linked_case_status or "",
        "created_time_utc": _iso(row.created_time_utc),
        "last_modified_utc": _iso(row.last_modified_utc),
        "synced_at": _iso(row.synced_at),
    }


async def _load_linked_cases_by_incident(
    db: AsyncSession,
    tenant_id: str,
) -> dict[tuple[str, int], tuple[str, str]]:
    rows = (
        await db.execute(
            select(Case.id, Case.workspace_id, Case.sentinel_incident_number, Case.status)
            .where(
                Case.tenant_id == tenant_id,
                Case.deleted_at.is_(None),
                Case.sentinel_incident_number.is_not(None),
            )
            .order_by(Case.updated_at.desc())
        )
    ).all()
    mapping: dict[tuple[str, int], tuple[str, str]] = {}
    for cid, wid, inc_num, st in rows:
        if inc_num is None:
            continue
        key = (str(wid or ""), int(inc_num))
        if key not in mapping:
            mapping[key] = (cid, st or "open")
    return mapping


def _target_workspaces(
    workspace_id: str | None,
    tenant_id: str = "default",
) -> list[dict[str, Any]]:
    from app.demo_catalog import is_demo_loaded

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
    if enabled:
        return enabled
    if is_demo_loaded(tenant_id).get("loaded"):
        return [demo_fallback]
    return []


def _call_target_workspaces(workspace_id: str | None, tenant_id: str = "default") -> list[dict[str, Any]]:
    try:
        return _target_workspaces(workspace_id, tenant_id=tenant_id)
    except TypeError:
        return _target_workspaces(workspace_id)  # type: ignore[call-arg]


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


_SLICE_SYNC_TTL_SECONDS = 180.0
_WS_ENRICH_TTL_SECONDS = 180.0
_RECENT_SLICE_SYNC: dict[tuple[str, ...], float] = {}
_WS_ENRICH_CACHE: dict[str, tuple[float, dict[str, str], dict[str, list[dict[str, Any]]], list[dict[str, Any]]]] = {}
_ACTIVE_SYNC_TASKS: dict[tuple[str, ...], asyncio.Task[dict[str, Any]]] = {}

_SUBWINDOW_SUPERSETS: dict[str, tuple[str, ...]] = {
    "24h": ("24h", "3d", "7d", "14d", "30d", "90d", "180d", "365d", "all"),
    "3d": ("3d", "7d", "14d", "30d", "90d", "180d", "365d", "all"),
    "7d": ("7d", "14d", "30d", "90d", "180d", "365d", "all"),
    "14d": ("14d", "30d", "90d", "180d", "365d", "all"),
    "30d": ("30d", "90d", "180d", "365d", "all"),
    "90d": ("90d", "180d", "365d", "all"),
    "180d": ("180d", "365d", "all"),
    "365d": ("365d", "all"),
}


def _is_slice_fresh(
    *,
    tenant_id: str,
    wid: str,
    eff_lb: str,
    start_utc: str | None,
    end_utc: str | None,
    severity: str | None,
    status: str | None,
    numeric_q: str,
    now_mono: float,
) -> bool:
    s_start = (start_utc or "").strip()
    s_end = (end_utc or "").strip()
    s_sev = (severity or "").strip().lower()
    s_st = (status or "").strip().lower()
    if s_sev == "all":
        s_sev = ""
    if s_st == "all":
        s_st = ""

    candidate_lbs = (eff_lb,) if (s_start or s_end) else _SUBWINDOW_SUPERSETS.get(eff_lb, (eff_lb,))
    # An unfiltered ("") severity/status sync also covers filtered slices within its balanced 120-row window,
    # and an exact (s_sev, s_st) slice sync always covers itself.
    sev_candidates = (s_sev, "") if s_sev else ("",)
    st_candidates = (s_st, "") if s_st else ("",)
    for cand_lb in candidate_lbs:
        for cand_sev in sev_candidates:
            for cand_st in st_candidates:
                sig = (tenant_id, wid, cand_lb, s_start, s_end, cand_sev, cand_st, numeric_q)
                last_t = _RECENT_SLICE_SYNC.get(sig)
                if last_t is not None and (now_mono - last_t) < _SLICE_SYNC_TTL_SECONDS:
                    return True
    return False


def _kql_quote(val: str) -> str:
    escaped = (val or "").replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _kql_dt(dt: datetime) -> str:
    utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_window_bound(raw: str | None, *, is_end: bool = False) -> datetime | None:
    if not raw or not raw.strip():
        return None
    s = raw.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        s = f"{s}T23:59:59.999999Z" if is_end else f"{s}T00:00:00Z"
    return to_utc_datetime(s)


def _resolve_incident_window(
    lookback: str | None,
    start_utc: str | None,
    end_utc: str | None,
    now_dt: datetime,
) -> tuple[datetime | None, datetime | None, str, str, bool, bool, str]:
    """Resolve (start_dt, end_dt, kql_ago, kql_timespan, is_custom, exceeds_90d, window_label)."""
    start_dt = _parse_window_bound(start_utc, is_end=False)
    end_dt = _parse_window_bound(end_utc, is_end=True)
    if start_dt is not None or end_dt is not None:
        eff_end = end_dt or now_dt
        eff_start = start_dt or (eff_end - timedelta(days=30))
        if eff_start > eff_end:
            eff_start, eff_end = eff_end, eff_start
        age_days = max(1, int(((now_dt - eff_start).total_seconds() // 86400) + 2))
        exceeds_90d = age_days > 90
        clamped_days = min(90, age_days)
        label = f"{eff_start.strftime('%Y-%m-%d')} → {eff_end.strftime('%Y-%m-%d')}"
        return eff_start, eff_end, f"{clamped_days}d", f"P{clamped_days}D", True, exceeds_90d, label

    lb = (lookback or "30d").strip().lower()
    if lb == "all":
        return now_dt - timedelta(days=365), now_dt, "90d", "P90D", False, True, "All History (up to 365d)"

    td = parse_timespan(lb)
    if td is None or td.total_seconds() <= 0:
        td = timedelta(days=30)
        lb = "30d"

    total_hours = max(1, int(td.total_seconds() // 3600))
    total_days = td.total_seconds() / 86400.0
    exceeds_90d = total_days > 90.0
    eff_start = now_dt - td
    if total_hours < 24:
        kql_ago = f"{total_hours}h"
        kql_ts = f"PT{total_hours}H"
    else:
        days_int = max(1, int(round(total_days)))
        clamped_days = min(90, days_int)
        kql_ago = f"{clamped_days}d"
        kql_ts = f"P{clamped_days}D"
    return eff_start, now_dt, kql_ago, kql_ts, False, exceeds_90d, f"Last {lb}"


def _build_live_incident_kql(
    *,
    start_dt: datetime | None,
    end_dt: datetime | None,
    kql_ago: str,
    is_custom: bool,
    exceeds_90d: bool,
    severity: str | None,
    status: str | None,
    q: str | None,
) -> str:
    lines: list[str] = ["SecurityIncident"]
    if is_custom and start_dt is not None and not exceeds_90d:
        lines.append(f"| where TimeGenerated >= datetime({_kql_dt(start_dt)})")
    else:
        lines.append(f"| where TimeGenerated > ago({ '90d' if exceeds_90d else kql_ago })")
    lines.append("| summarize arg_max(TimeGenerated, *) by IncidentNumber")
    lines.append("| extend _RefTime = coalesce(CreatedTime, FirstActivityTime, LastModifiedTime, TimeGenerated)")

    if is_custom and start_dt is not None and end_dt is not None:
        lines.append(
            f"| where _RefTime between (datetime({_kql_dt(start_dt)}) .. datetime({_kql_dt(end_dt)}))"
        )
    elif start_dt is not None and not exceeds_90d:
        lines.append(
            f"| where _RefTime >= datetime({_kql_dt(start_dt)}) or LastModifiedTime >= datetime({_kql_dt(start_dt)})"
        )

    if severity:
        sevs = [s.strip() for s in severity.split(",") if s.strip() and s.strip().lower() != "all"]
        if sevs:
            lines.append(f"| where Severity in~ ({', '.join(_kql_quote(s) for s in sevs)})")

    has_explicit_status = False
    if status:
        sts = [s.strip() for s in status.split(",") if s.strip() and s.strip().lower() != "all"]
        if sts:
            has_explicit_status = True
            lines.append(f"| where Status in~ ({', '.join(_kql_quote(s) for s in sts)})")

    if q and q.strip():
        needle = q.strip().lstrip("#")
        if needle.isdigit():
            lines.append(
                f"| where IncidentNumber == {int(needle)} or Title has {_kql_quote(needle)} or Description has {_kql_quote(needle)}"
            )
        else:
            q_lit = _kql_quote(q.strip())
            lines.append(
                f"| where Title has {q_lit} or Description has {q_lit} or tostring(Owner) has {q_lit} or tostring(AdditionalData) has {q_lit}"
            )

    lines.append(
        '| extend _IsOpen = iff(Status in~ ("New", "Active"), 1, 0), '
        '_SevRank = case(Severity =~ "High" or Severity =~ "Critical", 4, Severity =~ "Medium", 3, Severity =~ "Low", 2, 1)'
    )
    if has_explicit_status or is_custom:
        lines.append("| order by _SevRank desc, _RefTime desc, IncidentNumber desc")
        lines.append("| take 120")
    else:
        # Balanced Open + Closed buckets so High/Medium Closed incidents are never starved by Open Informational volume
        lines.append("| order by _IsOpen desc, _SevRank desc, _RefTime desc, IncidentNumber desc")
        lines.append("| extend _BucketRank = row_number(1, prev(_IsOpen) != _IsOpen)")
        lines.append("| where _BucketRank <= 60")

    lines.append(
        '| extend Description = substring(tostring(Description), 0, 1200), '
        'ClassificationComment = substring(tostring(ClassificationComment), 0, 600), '
        'Owner = pack("userPrincipalName", Owner.userPrincipalName, "assignedTo", Owner.assignedTo, "email", Owner.email), '
        'AlertIds = array_slice(todynamic(AlertIds), 0, 25), '
        'Labels = array_slice(todynamic(Labels), 0, 15), '
        'Comments = array_slice(todynamic(column_ifexists("Comments", dynamic([]))), 0, 8), '
        'Tasks = array_slice(todynamic(column_ifexists("Tasks", dynamic([]))), 0, 8), '
        'ClosedTime = column_ifexists("ClosedTime", datetime(null)), '
        'ModifiedBy = tostring(column_ifexists("ModifiedBy", "")), '
        'ProviderName = tostring(column_ifexists("ProviderName", "")), '
        'ProviderIncidentId = tostring(column_ifexists("ProviderIncidentId", "")), '
        'IncidentUrl = tostring(column_ifexists("IncidentUrl", "")), '
        'AdditionalData = pack("alertsCount", AdditionalData.alertsCount, "commentsCount", AdditionalData.commentsCount, '
        '"bookmarksCount", AdditionalData.bookmarksCount, "tactics", AdditionalData.tactics, '
        '"techniques", AdditionalData.techniques, "alertProductNames", AdditionalData.alertProductNames, '
        '"providerIncidentUrl", AdditionalData.providerIncidentUrl)'
    )
    lines.append(
        "| project TimeGenerated, IncidentNumber, IncidentName, Title, Description, Severity, Status, "
        "Classification, ClassificationReason, ClassificationComment, Owner, AlertIds, AdditionalData, "
        "Labels, Comments, Tasks, ProviderName, ProviderIncidentId, IncidentUrl, "
        "FirstActivityTime, LastActivityTime, CreatedTime, LastModifiedTime, ClosedTime, ModifiedBy"
    )
    return "\n".join(lines)


def _sync_flight_key(
    tenant_id: str,
    workspace_id: str | None,
    lookback: str | None,
    start_utc: str | None,
    end_utc: str | None,
    severity: str | None,
    status: str | None,
    q: str | None,
) -> tuple[str, ...]:
    s_q = (q or "").strip().lstrip("#")
    numeric_q = s_q if s_q.isdigit() else ""
    s_sev = (severity or "").strip().lower()
    s_st = (status or "").strip().lower()
    return (
        tenant_id,
        (workspace_id or "*").strip(),
        (lookback or "30d").strip().lower(),
        (start_utc or "").strip(),
        (end_utc or "").strip(),
        "" if s_sev == "all" else s_sev,
        "" if s_st == "all" else s_st,
        numeric_q,
    )


async def sync_incidents(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    lookback: str | None = "30d",
    start_utc: str | None = None,
    end_utc: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    q: str | None = None,
) -> dict[str, Any]:
    """Deduplicate & sync Sentinel incidents across connected workspaces into SentinelIncidentCache."""
    # Single-flight coalescing on the live app engine so concurrent GET + POST syncs never double-run
    if getattr(db, "bind", None) is app_engine:
        flight_key = _sync_flight_key(
            tenant_id, workspace_id, lookback, start_utc, end_utc, severity, status, q
        )
        existing_task = _ACTIVE_SYNC_TASKS.get(flight_key)
        if existing_task is not None and not existing_task.done():
            return await asyncio.shield(existing_task)

        async def _run_isolated_sync() -> dict[str, Any]:
            async with SessionLocal() as iso_db:
                return await _sync_incidents_impl(
                    iso_db,
                    tenant_id=tenant_id,
                    workspace_id=workspace_id,
                    lookback=lookback,
                    start_utc=start_utc,
                    end_utc=end_utc,
                    severity=severity,
                    status=status,
                    q=q,
                )

        task = asyncio.create_task(_run_isolated_sync())
        _ACTIVE_SYNC_TASKS[flight_key] = task
        try:
            return await asyncio.shield(task)
        finally:
            if _ACTIVE_SYNC_TASKS.get(flight_key) is task:
                _ACTIVE_SYNC_TASKS.pop(flight_key, None)

    return await _sync_incidents_impl(
        db,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        lookback=lookback,
        start_utc=start_utc,
        end_utc=end_utc,
        severity=severity,
        status=status,
        q=q,
    )


async def _sync_incidents_impl(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    lookback: str | None = "30d",
    start_utc: str | None = None,
    end_utc: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    q: str | None = None,
) -> dict[str, Any]:
    now_dt = _now()
    start_dt, end_dt, kql_ago, kql_ts, is_custom, exceeds_90d, window_label = _resolve_incident_window(
        lookback, start_utc, end_utc, now_dt
    )
    synced_rows: list[SentinelIncidentCache] = []
    int_q_num = int(q.strip().lstrip("#")) if (q and q.strip().lstrip("#").isdigit()) else None

    for ws in _call_target_workspaces(workspace_id, tenant_id=tenant_id):
        wid = str(ws["id"])
        wname = str(ws.get("display_name") or ws.get("workspace_name") or wid)
        is_demo = bool(ws.get("is_demo") or wid == DEMO_WORKSPACE_ID)
        sub_id = str(ws.get("subscription_id") or DEMO_SUBSCRIPTION_ID)
        rg_name = str(ws.get("resource_group") or DEMO_RESOURCE_GROUP)

        if is_demo:
            inc_kql = (
                "SecurityIncident\n"
                "| where TimeGenerated > ago(90d)\n"
                "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
                "| extend _IsOpen = iff(Status in (\"New\", \"Active\"), 1, 0)\n"
                "| order by _IsOpen desc, IncidentNumber desc\n"
                "| take 200\n"
                "| project TimeGenerated, IncidentNumber, IncidentName, Title, Description, Severity, Status, "
                "Classification, ClassificationReason, ClassificationComment, Owner, AlertIds, AdditionalData, "
                "Labels, FirstActivityTime, LastActivityTime, CreatedTime, LastModifiedTime, ClosedTime"
            )
            inc_res = await execute_guarded_kql(
                inc_kql,
                workspace_id=wid,
                timespan="P90D",
                max_rows=200,
                purpose=f"Sync deduplicated incidents for {wid}",
                db=db,
            )
            normalized_incs = (
                [_normalize_incident_row(r, wid) for r in inc_res["rows"]]
                if (inc_res.get("ok") and inc_res.get("rows"))
                else []
            )
            if exceeds_90d or is_custom:
                from app.demo_catalog import build_demo_dataset

                seen_demo_nums = {int(x.get("incident_number") or 0) for x in normalized_incs}
                for raw_demo_inc in build_demo_dataset(now_dt).get("SecurityIncident") or []:
                    d_num = int(raw_demo_inc.get("IncidentNumber") or 0)
                    if d_num > 0 and d_num not in seen_demo_nums:
                        normalized_incs.append(_normalize_incident_row(raw_demo_inc, wid))
                        seen_demo_nums.add(d_num)
        else:
            # Live workspace: run KQL when window overlaps last 90d, plus ARM OData for >90d historical windows
            run_kql = not (is_custom and end_dt is not None and end_dt < (now_dt - timedelta(days=90)))
            run_arm = exceeds_90d

            async def _fetch_kql_live() -> list[dict[str, Any]]:
                if not run_kql:
                    return []
                live_kql = _build_live_incident_kql(
                    start_dt=start_dt,
                    end_dt=end_dt,
                    kql_ago=kql_ago,
                    is_custom=is_custom,
                    exceeds_90d=exceeds_90d,
                    severity=severity,
                    status=status,
                    q=q,
                )
                res = await execute_guarded_kql(
                    live_kql,
                    workspace_id=wid,
                    timespan="P90D" if exceeds_90d else kql_ts,
                    max_rows=150,
                    max_serialized_bytes=524_288,
                    max_cell_chars=16_384,
                    purpose=f"Sync deduplicated incidents for {wid} ({window_label})",
                    db=db,
                )
                if res.get("ok") and res.get("rows"):
                    return [_normalize_incident_row(r, wid) for r in res["rows"]]
                return []

            async def _fetch_arm_live() -> list[dict[str, Any]]:
                return await _list_incidents_via_arm(
                    ws,
                    top=100,
                    start_dt=start_dt if (is_custom or exceeds_90d) else None,
                    end_dt=end_dt if is_custom else None,
                    severity=severity,
                    status=status,
                    incident_number=int_q_num,
                )

            if run_arm:
                kql_incs, arm_incs = await asyncio.gather(_fetch_kql_live(), _fetch_arm_live())
            else:
                kql_incs = await _fetch_kql_live()
                arm_incs = await _fetch_arm_live() if not kql_incs else []

            by_inc_num: dict[int, dict[str, Any]] = {}
            for item in kql_incs:
                num = int(item.get("incident_number") or 0)
                if num > 0:
                    by_inc_num[num] = item
            for item in arm_incs:
                num = int(item.get("incident_number") or 0)
                if num <= 0:
                    continue
                if q and q.strip() and int_q_num is None:
                    q_low = q.strip().lower()
                    hay = f"{num} {item.get('title') or ''} {item.get('description') or ''} {item.get('owner_upn') or ''}".lower()
                    if q_low not in hay:
                        continue
                if num not in by_inc_num:
                    by_inc_num[num] = item
                elif item.get("incident_arm_id") and not by_inc_num[num].get("incident_arm_id"):
                    by_inc_num[num]["incident_arm_id"] = item["incident_arm_id"]
            normalized_incs = list(by_inc_num.values())

        s_sev_sig = (severity or "").strip().lower()
        s_st_sig = (status or "").strip().lower()
        slice_sig = (
            tenant_id,
            wid,
            (lookback or "30d").strip().lower(),
            (start_utc or "").strip(),
            (end_utc or "").strip(),
            "" if s_sev_sig == "all" else s_sev_sig,
            "" if s_st_sig == "all" else s_st_sig,
            str(int_q_num) if int_q_num is not None else "",
        )
        _RECENT_SLICE_SYNC[slice_sig] = time.monotonic()

        if not normalized_incs:
            continue

        # 2. Bulk fetch alerts, schema-gated Watchlist, and schema-gated UEBA in parallel
        schemas = await get_workspace_schemas(wid, db=db)
        schema_tables_low = {s["table_name"].lower(): s for s in schemas} if schemas else {}
        has_watchlist = is_demo or not schema_tables_low or ("watchlist" in schema_tables_low)
        has_ueba = is_demo or (
            "behavioranalytics" in schema_tables_low
            and float(schema_tables_low["behavioranalytics"].get("total_gb_14d") or 0.0) > 0.0
        )

        wanted_alert_ids: list[str] = []
        for inc_item in normalized_incs:
            for aid in inc_item.get("alert_ids") or []:
                s_aid = str(aid).strip()
                if s_aid and s_aid not in wanted_alert_ids:
                    wanted_alert_ids.append(s_aid)

        # Wanted SystemAlertIds are already pinned to synced incidents; search full 90d warm retention so
        # alerts that fired earlier than a short lookback (e.g. 24h) on a recently modified incident are never dropped.
        alert_ago = "90d" if (is_demo or exceeds_90d or bool(wanted_alert_ids)) else kql_ago
        alert_ts = "P90D" if (is_demo or exceeds_90d or bool(wanted_alert_ids)) else kql_ts
        if wanted_alert_ids:
            quoted_aids = ", ".join(json.dumps(a) for a in wanted_alert_ids[:300])
            alert_query = (
                "SecurityAlert\n"
                f"| where TimeGenerated > ago({alert_ago})\n"
                f"| where SystemAlertId in ({quoted_aids})\n"
                "| summarize arg_max(TimeGenerated, *) by SystemAlertId"
            )
        elif is_demo:
            alert_query = "SecurityAlert\n| where TimeGenerated > ago(90d)\n| order by TimeGenerated desc"
        else:
            alert_query = ""

        async def _kql_sub(q_str: str, ts_str: str, max_r: int, purp: str) -> dict[str, Any]:
            if not q_str:
                return {"ok": True, "rows": []}
            async with SessionLocal() as sub_db:
                return await execute_guarded_kql(
                    q_str,
                    workspace_id=wid,
                    timespan=ts_str,
                    max_rows=max_r,
                    max_serialized_bytes=524_288,
                    max_cell_chars=16_384,
                    purpose=purp,
                    db=sub_db,
                )

        async def _empty_kql() -> dict[str, Any]:
            return {"ok": True, "rows": []}

        cached_enrich = None if is_demo else _WS_ENRICH_CACHE.get(wid)
        now_mono = time.monotonic()
        if cached_enrich is not None and (now_mono - cached_enrich[0]) < _WS_ENRICH_TTL_SECONDS:
            alert_res = await _kql_sub(alert_query, alert_ts, 500, f"Bulk fetch alerts for {wid}")
            wl_map = dict(cached_enrich[1])
            wl_rows_by_key = dict(cached_enrich[2])
            high_ueba_rows = list(cached_enrich[3])
        else:
            wl_bulk_kql = (
                "Watchlist\n| where IsDeleted == false"
                if is_demo
                else (
                    "Watchlist\n"
                    "| summarize arg_max(TimeGenerated, *) by _DTItemId\n"
                    "| where _DTItemStatus != \"Delete\""
                )
            )
            alert_res, wl_res, ueba_res = await asyncio.gather(
                _kql_sub(alert_query, alert_ts, 500, f"Bulk fetch alerts for {wid}"),
                _kql_sub(wl_bulk_kql, "P90D", 500, f"Bulk fetch watchlists for {wid}")
                if has_watchlist
                else _empty_kql(),
                _kql_sub(
                    "BehaviorAnalytics\n| where TimeGenerated > ago(14d) and InvestigationPriority >= 7",
                    "P14D",
                    200,
                    f"Bulk fetch high-priority UEBA for {wid}",
                )
                if has_ueba
                else _empty_kql(),
            )
            wl_map = {}
            wl_rows_by_key = {}
            for w in wl_res.get("rows") or []:
                sk = str(w.get("SearchKey") or "").strip().lower()
                alias = str(w.get("WatchlistAlias") or "").strip()
                if sk and alias:
                    wl_map[sk] = alias
                    wl_rows_by_key.setdefault(sk, []).append(
                        {"watchlist_alias": alias, "search_key": sk}
                    )
            high_ueba_rows = list(ueba_res.get("rows") or [])
            if not is_demo:
                _WS_ENRICH_CACHE[wid] = (now_mono, wl_map, wl_rows_by_key, high_ueba_rows)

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

        fp_rates = _compute_rule_fp_rates(normalized_incs, alerts_by_id, is_demo=is_demo)
        demo_overrides = get_demo_soar_state(tenant_id, wid)["incidents"] if is_demo else {}

        # Pre-collect unique external IPs needing TI enrichment (open incidents & demo; skip slow external HTTP on bulk closed history)
        candidate_ti_ips: list[str] = []
        for inc in normalized_incs:
            inc_num = int(inc.get("incident_number") or 0)
            if inc_num <= 0:
                continue
            is_open = is_demo or str(inc.get("status") or "").lower() in ("new", "active")
            if not is_open:
                continue
            l_alerts = [
                alerts_by_id[str(aid)]
                for aid in (inc.get("alert_ids") or [])
                if str(aid) in alerts_by_id
            ] or alerts_by_inc.get(inc_num, [])
            _, inc_ips, _, _, _ = _extract_entities_from_alerts(l_alerts)
            for ip in inc_ips:
                if _is_external_routable_ip(ip) and ip not in candidate_ti_ips:
                    candidate_ti_ips.append(ip)

        ti_memo: dict[str, dict[str, Any]] = {}
        if candidate_ti_ips:
            async with SessionLocal() as sub_db:
                ti_memo = await enrich_threat_intel_batch(
                    candidate_ti_ips[:40],
                    workspace_id=wid,
                    db=sub_db,
                    watchlist_rows_by_key=wl_rows_by_key,
                )

        ws_arm_prefix = workspace_arm_id(ws) or (
            f"/subscriptions/{sub_id}/resourceGroups/{rg_name}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{ws.get('workspace_name') or wid}"
        )

        existing_ws_rows = (
            await db.execute(
                select(SentinelIncidentCache).where(SentinelIncidentCache.workspace_id == wid)
            )
        ).scalars().all()
        existing_by_num: dict[int, SentinelIncidentCache] = {
            r.incident_number: r for r in existing_ws_rows
        }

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
            ti_list = [ti_memo[ip] for ip in ext_ips[:3] if ip in ti_memo]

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
                inc_arm_id = f"{ws_arm_prefix}/providers/Microsoft.SecurityInsights/incidents/{inc_name}"

            existing = existing_by_num.get(inc_num)

            created_dt = _parse_dt(inc.get("created_time_utc"), now_dt)
            modified_dt = _parse_dt(inc.get("last_modified_utc"), now_dt)
            merged_techniques = _collect_alert_subtechniques(list(inc.get("techniques") or []), linked_alerts)
            existing_meta = (
                dict(existing.metadata_json)
                if (existing is not None and isinstance(existing.metadata_json, dict))
                else None
            )
            inc_meta = _build_incident_metadata(inc, existing_meta)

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
                    mitre_techniques_json=merged_techniques,
                    watchlist_tags_json=wl_tags,
                    metadata_json=inc_meta,
                    ai_triage_score=score,
                    ai_summary=eff_desc or None,
                    created_time_utc=created_dt,
                    last_modified_utc=modified_dt,
                    synced_at=now_dt,
                )
                db.add(row)
                existing_by_num[inc_num] = row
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
                if entities or not existing.entities_json:
                    existing.entities_json = entities
                if linked_alerts or not existing.alerts_json:
                    existing.alerts_json = linked_alerts
                existing.mitre_tactics_json = list(inc.get("tactics") or existing.mitre_tactics_json or [])
                existing.mitre_techniques_json = merged_techniques or list(existing.mitre_techniques_json or [])
                existing.watchlist_tags_json = wl_tags
                existing.metadata_json = inc_meta
                existing.ai_triage_score = score
                if not existing.ai_summary:
                    existing.ai_summary = eff_desc or None
                existing.created_time_utc = created_dt
                existing.last_modified_utc = modified_dt
                existing.synced_at = now_dt
                synced_rows.append(existing)

        # Commit each workspace's cache batch immediately so SQLite never holds a write transaction across network I/O
        await db.commit()

    await db.commit()

    synced_rows.sort(key=lambda r: (r.ai_triage_score, r.incident_number), reverse=True)
    case_map = await _load_linked_cases_by_incident(db, tenant_id)
    return {
        "synced_count": len(synced_rows),
        "window_label": window_label,
        "incidents": [
            incident_row_to_dict(
                r,
                linked_case_id=(case_map.get((r.workspace_id, r.incident_number)) or case_map.get(("", r.incident_number)) or ("", ""))[0],
                linked_case_status=(case_map.get((r.workspace_id, r.incident_number)) or case_map.get(("", r.incident_number)) or ("", ""))[1],
            )
            for r in synced_rows
        ],
    }


def _row_matches_window(
    row: SentinelIncidentCache,
    *,
    start_dt: datetime | None,
    end_dt: datetime | None,
    is_custom: bool,
) -> bool:
    c_dt = to_utc_datetime(row.created_time_utc)
    m_dt = to_utc_datetime(row.last_modified_utc)
    if is_custom:
        ref_dt = c_dt or m_dt
        if ref_dt is None:
            return False
        if start_dt is not None and ref_dt < start_dt:
            return False
        if end_dt is not None and ref_dt > end_dt:
            return False
        return True
    if start_dt is not None:
        c_ok = c_dt is not None and c_dt >= start_dt
        m_ok = m_dt is not None and m_dt >= start_dt
        if (c_dt is not None or m_dt is not None) and not (c_ok or m_ok):
            return False
    return True


def _spawn_background_sync(
    *,
    tenant_id: str,
    workspace_id: str | None,
    lookback: str,
    start_utc: str | None,
    end_utc: str | None,
    severity: str | None,
    status: str | None,
    q: str | None,
) -> bool:
    flight_key = _sync_flight_key(
        tenant_id, workspace_id, lookback, start_utc, end_utc, severity, status, q
    )
    existing_task = _ACTIVE_SYNC_TASKS.get(flight_key)
    if existing_task is not None and not existing_task.done():
        return True

    async def _bg() -> dict[str, Any]:
        try:
            async with SessionLocal() as bg_db:
                return await _sync_incidents_impl(
                    bg_db,
                    tenant_id=tenant_id,
                    workspace_id=workspace_id,
                    lookback=lookback,
                    start_utc=start_utc,
                    end_utc=end_utc,
                    severity=severity,
                    status=status,
                    q=q,
                )
        finally:
            if _ACTIVE_SYNC_TASKS.get(flight_key) is task:
                _ACTIVE_SYNC_TASKS.pop(flight_key, None)

    task = asyncio.create_task(_bg())
    _ACTIVE_SYNC_TASKS[flight_key] = task
    return True


def _filter_cached_rows(
    rows: list[SentinelIncidentCache],
    *,
    filter_time: bool,
    start_dt: datetime | None,
    end_dt: datetime | None,
    is_custom: bool,
    severity: str | None,
    status: str | None,
    q: str | None,
) -> list[SentinelIncidentCache]:
    out = rows
    if filter_time:
        out = [
            r
            for r in out
            if _row_matches_window(r, start_dt=start_dt, end_dt=end_dt, is_custom=is_custom)
        ]
    if severity:
        wanted_sev = {s.strip().lower() for s in severity.split(",") if s.strip() and s.strip().lower() != "all"}
        if wanted_sev:
            out = [r for r in out if (r.severity or "").lower() in wanted_sev]
    if status:
        wanted_st = {s.strip().lower() for s in status.split(",") if s.strip() and s.strip().lower() != "all"}
        if wanted_st:
            out = [r for r in out if (r.status or "").lower() in wanted_st]
    if q and q.strip():
        needle = q.strip().lower().lstrip("#")
        filtered: list[SentinelIncidentCache] = []
        for r in out:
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
        out = filtered
    return out


async def list_cached_incidents_with_meta(
    db: AsyncSession,
    tenant_id: str,
    *,
    workspace_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    q: str | None = None,
    lookback: str | None = None,
    start_utc: str | None = None,
    end_utc: str | None = None,
    limit: int | None = None,
    refresh: bool = False,
) -> dict[str, Any]:
    now_dt = _now()
    has_time_filter = bool((lookback and lookback.strip()) or (start_utc and start_utc.strip()) or (end_utc and end_utc.strip()))
    eff_lb = (lookback or "30d").strip().lower()
    filter_time = has_time_filter and not (eff_lb == "all" and not start_utc and not end_utc)
    win = _resolve_incident_window(eff_lb, start_utc, end_utc, now_dt)
    start_dt, end_dt, is_custom, exceeds_90d = win[0], win[1], win[4], win[5]

    stmt = select(SentinelIncidentCache).where(SentinelIncidentCache.tenant_id == tenant_id)
    if workspace_id:
        stmt = stmt.where(SentinelIncidentCache.workspace_id == workspace_id)
    rows = list((await db.execute(stmt)).scalars().all())

    target_ws_list = _call_target_workspaces(workspace_id, tenant_id=tenant_id)
    live_ws_ids = [
        str(w["id"])
        for w in target_ws_list
        if not (bool(w.get("is_demo")) or str(w.get("id")) == DEMO_WORKSPACE_ID)
    ]
    has_live_ws = bool(live_ws_ids)
    cached_ws_ids = {r.workspace_id for r in rows}
    missing_any_live_ws = any(wid not in cached_ws_ids for wid in live_ws_ids)

    s_q = (q or "").strip().lstrip("#")
    numeric_q = s_q if s_q.isdigit() else ""
    numeric_q_missing = bool(
        numeric_q and not any(r.incident_number == int(numeric_q) for r in rows)
    )

    need_live_sync = False
    if has_live_ws:
        now_mono = time.monotonic()
        for wid in live_ws_ids:
            if not _is_slice_fresh(
                tenant_id=tenant_id,
                wid=wid,
                eff_lb=eff_lb,
                start_utc=start_utc,
                end_utc=end_utc,
                severity=severity,
                status=status,
                numeric_q=numeric_q if numeric_q_missing else "",
                now_mono=now_mono,
            ):
                need_live_sync = True
                break

    pre_filtered = _filter_cached_rows(
        rows,
        filter_time=filter_time,
        start_dt=start_dt,
        end_dt=end_dt,
        is_custom=is_custom,
        severity=severity,
        status=status,
        q=q,
    )

    sync_in_progress = False
    is_app_db = getattr(db, "bind", None) is app_engine
    must_block = (
        not rows
        or refresh
        or missing_any_live_ws
        or numeric_q_missing
        or ((exceeds_90d or is_custom) and not pre_filtered and need_live_sync)
    )

    if must_block and (not rows or need_live_sync or refresh):
        await sync_incidents(
            db,
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            lookback=eff_lb,
            start_utc=start_utc,
            end_utc=end_utc,
            severity=severity,
            status=status,
            q=numeric_q or None,
        )
        rows = list((await db.execute(stmt)).scalars().all())
        pre_filtered = _filter_cached_rows(
            rows,
            filter_time=filter_time,
            start_dt=start_dt,
            end_dt=end_dt,
            is_custom=is_custom,
            severity=severity,
            status=status,
            q=q,
        )
    elif need_live_sync and is_app_db:
        # Return cached incidents immediately (< 30 ms) and refresh Sentinel in the background!
        sync_in_progress = _spawn_background_sync(
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            lookback=eff_lb,
            start_utc=start_utc,
            end_utc=end_utc,
            severity=severity,
            status=status,
            q=None,
        )
    elif is_app_db:
        # Report if an existing background/manual sync is currently running for any target workspace
        sync_in_progress = any(
            not t.done() and k[0] == tenant_id and (not workspace_id or k[1] in ("*", workspace_id))
            for k, t in _ACTIVE_SYNC_TASKS.items()
        )

    latest_sync_dt: datetime | None = None
    for r in rows:
        s_dt = to_utc_datetime(r.synced_at)
        if s_dt is not None and (latest_sync_dt is None or s_dt > latest_sync_dt):
            latest_sync_dt = s_dt

    pre_filtered.sort(key=lambda r: (r.ai_triage_score, r.incident_number), reverse=True)
    total_matching = len(pre_filtered)
    sliced_rows = pre_filtered[: max(1, int(limit))] if isinstance(limit, int) and limit > 0 else pre_filtered
    case_map = await _load_linked_cases_by_incident(db, tenant_id)
    items = [
        incident_row_to_dict(
            r,
            linked_case_id=(case_map.get((r.workspace_id, r.incident_number)) or case_map.get(("", r.incident_number)) or ("", ""))[0],
            linked_case_status=(case_map.get((r.workspace_id, r.incident_number)) or case_map.get(("", r.incident_number)) or ("", ""))[1],
        )
        for r in sliced_rows
    ]
    return {
        "incidents": items,
        "total_count": total_matching,
        "cache_hit": bool(rows),
        "sync_in_progress": sync_in_progress,
        "last_synced_at": _iso(latest_sync_dt),
    }


async def list_cached_incidents(
    db: AsyncSession,
    tenant_id: str,
    *,
    workspace_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    q: str | None = None,
    lookback: str | None = None,
    start_utc: str | None = None,
    end_utc: str | None = None,
) -> list[dict[str, Any]]:
    res = await list_cached_incidents_with_meta(
        db,
        tenant_id,
        workspace_id=workspace_id,
        severity=severity,
        status=status,
        q=q,
        lookback=lookback,
        start_utc=start_utc,
        end_utc=end_utc,
    )
    return list(res["incidents"])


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
    await sync_incidents(
        db,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        lookback="365d",
        q=str(incident_number),
    )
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

    ctx_inc = dict(ctx.get("incident") or {}) if ctx.get("ok") else {}
    alerts = list(ctx.get("alerts") or (row.alerts_json if row is not None else []) or [])
    entities = list(ctx.get("entities") or (row.entities_json if row is not None else []) or [])
    wl_matches = list(ctx.get("watchlist_matches") or [])
    wl_tags = list((row.watchlist_tags_json if row is not None else []) or [])
    for m in wl_matches:
        alias = str(m.get("watchlist_alias") or "")
        if alias and alias not in wl_tags:
            wl_tags.append(alias)

    if row is not None:
        dirty = False
        if alerts and len(alerts) >= len(row.alerts_json or []):
            if row.alerts_json != alerts:
                row.alerts_json = alerts
                dirty = True
        if entities and len(entities) >= len(row.entities_json or []):
            if row.entities_json != entities:
                row.entities_json = entities
                dirty = True
        if wl_tags and row.watchlist_tags_json != wl_tags:
            row.watchlist_tags_json = wl_tags
            dirty = True
        if ctx_inc:
            merged_meta = _build_incident_metadata(
                ctx_inc,
                row.metadata_json if isinstance(row.metadata_json, dict) else None,
            )
            if row.metadata_json != merged_meta:
                row.metadata_json = merged_meta
                dirty = True
            merged_techs = _collect_alert_subtechniques(
                list(ctx_inc.get("techniques") or row.mitre_techniques_json or []),
                alerts,
            )
            if merged_techs and row.mitre_techniques_json != merged_techs:
                row.mitre_techniques_json = merged_techs
                dirty = True
            if ctx_inc.get("tactics") and not row.mitre_tactics_json:
                row.mitre_tactics_json = list(ctx_inc["tactics"])
                dirty = True
            if ctx_inc.get("description") and len(str(ctx_inc["description"])) > len(str(row.description or "")):
                row.description = str(ctx_inc["description"])
                dirty = True
        if dirty:
            await db.commit()
            await db.refresh(row)
        inc_dict = incident_row_to_dict(row)
    else:
        meta = _build_incident_metadata(ctx_inc)
        tactics = list(ctx_inc.get("tactics") or [])
        techniques = _collect_alert_subtechniques(list(ctx_inc.get("techniques") or []), alerts)
        inc_dict = {
            **ctx_inc,
            **meta,
            "entities": entities,
            "entities_json": entities,
            "alerts": alerts,
            "alerts_json": alerts,
            "mitre_tactics": tactics,
            "mitre_tactics_json": tactics,
            "mitre_techniques": techniques,
            "mitre_techniques_json": techniques,
            "watchlist_tags": wl_tags,
            "watchlist_tags_json": wl_tags,
        }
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
    merged_comments: list[dict[str, Any]] = []
    seen_comment_keys: set[str] = set()
    for raw_c in [*(inc_dict.get("comments") or []), *(demo_comments or [])]:
        if not isinstance(raw_c, dict):
            continue
        msg = str(raw_c.get("message") or raw_c.get("comment") or "").strip()
        if not msg:
            continue
        ts = str(raw_c.get("created_time_utc") or raw_c.get("created_at") or "").strip()
        sig = f"{ts[:19]}|{msg[:160]}"
        if sig in seen_comment_keys:
            continue
        seen_comment_keys.add(sig)
        merged_comments.append({
            "id": str(raw_c.get("id") or f"c-{len(merged_comments) + 1}"),
            "message": msg,
            "created_time_utc": ts or None,
            "last_modified_utc": raw_c.get("last_modified_utc") or None,
            "author_name": str(raw_c.get("author_name") or raw_c.get("author") or "SOC Analyst"),
            "author_upn": str(raw_c.get("author_upn") or raw_c.get("user_upn") or ""),
        })
    merged_comments.sort(key=lambda c: str(c.get("created_time_utc") or ""), reverse=True)
    inc_dict["comments"] = merged_comments
    inc_dict["comments_count"] = max(int(inc_dict.get("comments_count") or 0), len(merged_comments))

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
        "comments": merged_comments,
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
            async with asyncio.timeout(30.0):
                async for ev in provider.stream(prompt_msgs, None, max_tokens=2048):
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


async def get_xdr_tasks_and_phishing_triage(
    db: AsyncSession,
    *,
    tenant_id: str,
    workspace_id: str,
    incident_number: int,
) -> dict[str, Any]:
    """Read-only Unified Defender XDR Incident Tasks & 1-Click Phishing/BEC correlation."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    if is_demo:
        from app.demo_sentinel_extensions import list_demo_incident_tasks_and_phishing

        return {
            "workspace_id": wid,
            "incident_number": incident_number,
            "source": "demo",
            **list_demo_incident_tasks_and_phishing(incident_number),
        }

    detail = await get_incident_detail(db, tenant_id, wid, incident_number)
    inc = detail.get("incident") or {}
    arm_inc_id = str(inc.get("incident_arm_id") or "")
    tasks: list[dict[str, Any]] = []

    if ws and arm_inc_id:
        token, err = await get_workspace_arm_token(ws)
        if token and not err:
            try:
                async with shared_async_client(timeout=15.0, caller_httpx=httpx) as client:
                    resp = await client.get(
                        f"https://management.azure.com{arm_inc_id}/tasks?api-version=2024-03-01",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                if resp.status_code == 200:
                    for idx, t in enumerate((resp.json() or {}).get("value") or []):
                        props = t.get("properties") or {}
                        tasks.append(
                            {
                                "id": str(t.get("name") or f"task-{idx + 1}"),
                                "title": str(props.get("title") or "Incident Task"),
                                "status": str(props.get("status") or "New"),
                                "description": str(props.get("description") or ""),
                            }
                        )
            except Exception:  # noqa: BLE001
                pass

    entities = inc.get("entities_json") or []
    users = [
        str(e.get("upn") or e.get("value") or "")
        for e in entities
        if isinstance(e, dict) and str(e.get("type") or "").lower() in ("account", "user", "upn", "mailbox")
    ]
    users = [u for u in users if "@" in u][:5]

    schemas = await get_workspace_schemas(wid, db=db)
    known = {s["table_name"].lower() for s in schemas}

    url_clickers: list[dict[str, Any]] = []
    risky_signins: list[dict[str, Any]] = []
    inbox_rules: list[dict[str, Any]] = []
    sender_addr = ""
    subject_str = str(inc.get("title") or "")

    if users:
        q_users = ", ".join(json.dumps(u) for u in users)
        if "emailevents" in known:
            em_res = await execute_guarded_kql(
                f"EmailEvents\n| where TimeGenerated > ago(7d) and RecipientEmailAddress in~ ({q_users})\n"
                "| order by TimeGenerated desc\n| take 10",
                workspace_id=wid,
                timespan="P7D",
                max_rows=10,
                purpose="XDR Phishing EmailEvents triage",
                db=db,
            )
            if em_res.get("rows"):
                r0 = em_res["rows"][0]
                sender_addr = str(r0.get("SenderFromAddress") or r0.get("SenderMailFromAddress") or "")
                subject_str = str(r0.get("Subject") or subject_str)

        if "urlclickevents" in known:
            uc_res = await execute_guarded_kql(
                f"UrlClickEvents\n| where TimeGenerated > ago(7d) and AccountUpn in~ ({q_users})\n"
                "| order by TimeGenerated desc\n| take 10",
                workspace_id=wid,
                timespan="P7D",
                max_rows=10,
                purpose="XDR Phishing UrlClickEvents triage",
                db=db,
            )
            for r in uc_res.get("rows") or []:
                url_clickers.append(
                    {
                        "upn": str(r.get("AccountUpn") or ""),
                        "clicked_at": str(r.get("TimeGenerated") or ""),
                        "action": str(r.get("ActionType") or "Clicked"),
                        "ip": str(r.get("IPAddress") or ""),
                    }
                )

        if "signinlogs" in known:
            si_res = await execute_guarded_kql(
                f"SigninLogs\n| where TimeGenerated > ago(7d) and UserPrincipalName in~ ({q_users})\n"
                "| where RiskLevelDuringSignIn in ('high', 'medium') or ResultType != '0'\n"
                "| top 10 by TimeGenerated desc",
                workspace_id=wid,
                timespan="P7D",
                max_rows=10,
                purpose="XDR Phishing post-click risky sign-ins",
                db=db,
            )
            for r in si_res.get("rows") or []:
                risky_signins.append(
                    {
                        "upn": str(r.get("UserPrincipalName") or ""),
                        "ip": str(r.get("IPAddress") or ""),
                        "app": str(r.get("AppDisplayName") or ""),
                        "result_type": str(r.get("ResultType") or ""),
                        "risk_level": str(r.get("RiskLevelDuringSignIn") or "none"),
                    }
                )

        if "officeactivity" in known:
            oa_res = await execute_guarded_kql(
                f"OfficeActivity\n| where TimeGenerated > ago(7d) and UserId in~ ({q_users})\n"
                "| where Operation in~ ('New-InboxRule', 'Set-InboxRule', 'UpdateInboxRules')\n"
                "| take 10",
                workspace_id=wid,
                timespan="P7D",
                max_rows=10,
                purpose="XDR BEC inbox rule persistence check",
                db=db,
            )
            for r in oa_res.get("rows") or []:
                inbox_rules.append(
                    {
                        "upn": str(r.get("UserId") or ""),
                        "rule_name": str(r.get("OfficeObjectId") or r.get("Operation") or "InboxRule"),
                        "action": str(r.get("Operation") or ""),
                    }
                )

    labels_low = [str(x).lower() for x in (inc.get("labels_json") or [])]
    mismatch = any("mismatch" in l for l in labels_low)
    vip_hits = [u for u in users if any("vip" in l for l in labels_low)]
    has_compromise_signals = bool(url_clickers or risky_signins or inbox_rules)
    verdict = "confirmed_credential_phish_and_bec" if (inbox_rules or (url_clickers and risky_signins)) else ("suspicious_phish_needs_review" if (url_clickers or mismatch) else "no_post_delivery_compromise_detected")

    return {
        "workspace_id": wid,
        "incident_number": incident_number,
        "source": "live",
        "tasks": tasks,
        "phishing_triage": {
            "incident_number": incident_number,
            "sender_address": sender_addr or "See XDR Email Entity",
            "return_path": "",
            "return_path_mismatch": mismatch,
            "subject": subject_str,
            "recipient_count": len(users),
            "vip_recipients": vip_hits,
            "lure_urls": [],
            "url_clickers": url_clickers,
            "post_click_risky_signins": risky_signins,
            "suspicious_inbox_rules": inbox_rules,
            "foreign_travel_match": any("travel" in l for l in labels_low),
            "verdict": verdict,
            "confidence": 90 if has_compromise_signals else 70,
            "recommended_soar_actions": (
                ["Revoke Entra refresh sessions via Safe SOAR", "Inspect Exchange Inbox Rules & isolate clicked host"]
                if has_compromise_signals
                else ["Verify sender alignment and close as BenignPositive if user-reported simulation"]
            ),
        },
    }

