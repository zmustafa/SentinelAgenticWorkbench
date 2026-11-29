"""Tier 1 Platform-Bridge & Tier 2 Compound Forensic Tools for ``sentinel-mcp``.

Exposes SAW's full platform intelligence (Analytics Rule KQL + FP precision, Cohort T0
baseline assessment, Proactive FinOps/Coverage/Connector Health posture, DCR transformKql
validation, Surgical Basic-log planning, War Room / Attack Graph / Evidence Locker bridge)
and 1-call compound forensic workflows (Host Timeline Reconstruction with recursive
multi-layer payload decoding, Fleet Command Hunting with agent-noise separation, and
AWS IAM Principal / Access Key CloudTrail Profiling) directly to the LLM agent.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException

from app.agent.builtins import decode_payload_multilayer
from app.core.db import SessionLocal
from app.demo_catalog import DEMO_WORKSPACE_ID
from app.sentinel_mcp.incidents_arm import check_watchlists, get_incident_context
from app.sentinel_mcp.ioc_sweeper import _kql_quote, classify_indicator, refang_indicator
from app.sentinel_mcp.kql_guard import (
    KqlGuardError,
    execute_guarded_kql,
    extract_referenced_tables,
    format_utc_iso,
    parse_utc_iso,
    strip_kql_comments,
)
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.registry import resolve_workspace

_SECRET_SCRUB_RE = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{12,}"
    r"|(?:password|secret|apikey|api_key|client_secret|sas|sig)\s*[=:]\s*[^\s,;\"']{6,})"
)

# Sensitive lateral movement & database ports highlighted during host timeline reconstruction
_SENSITIVE_LATERAL_DB_PORTS: dict[int, str] = {
    22: "SSH",
    135: "RPC",
    139: "NetBIOS",
    389: "LDAP",
    445: "SMB",
    636: "LDAPS",
    1433: "MSSQL",
    1521: "Oracle DB",
    2375: "Docker API",
    3306: "MySQL/MariaDB",
    3389: "RDP",
    5432: "PostgreSQL",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    6379: "Redis",
    6443: "Kubernetes API",
    9200: "Elasticsearch",
    27017: "MongoDB",
    50000: "SAP / IBM DB2",
}

# Known benign monitoring / management agents filtered or bucketed during fleet hunts
_BENIGN_AGENT_MARKERS: tuple[str, ...] = (
    "azuremonitoragent",
    "ama_agent",
    "omsagent",
    "waagent",
    "walinuxagent",
    "mdatp",
    "wdavdaemon",
    "msmpeng.exe",
    "senseir.exe",
    "qualys",
    "crowdstrike",
    "falcon-sensor",
    "dynatrace",
    "datadog",
    "newrelic",
    "zabbix_agent",
    "collectd",
    "telegraf",
    "node_exporter",
    "puppet",
    "chef-client",
    "ssm-agent",
    "amazon-ssm-agent",
)

_WEB_OR_APP_PARENTS: frozenset[str] = frozenset({
    "java", "java.exe", "w3wp.exe", "nginx", "httpd", "apache2", "tomcat",
    "node", "node.exe", "php", "php-fpm", "python", "python3", "ruby",
    "dotnet", "dotnet.exe", "gunicorn", "uvicorn", "sqlservr.exe", "mysqld", "postgres",
})
_SHELL_BINARIES: frozenset[str] = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "ash", "cmd.exe", "cmd",
    "powershell.exe", "powershell", "pwsh", "pwsh.exe",
})

_SUSPICIOUS_CLI_HINTS: tuple[str, ...] = (
    "base64", "-enc", "encodedcommand", "frombase64string", "gzip", "/dev/shm",  # noqa: S108  # nosec B108
    "/tmp/", "/var/tmp", "/proc/self", "curl ", "wget ", "chmod +x", "whoami",  # noqa: S108  # nosec B108
    "nc ", "ncat", "netcat", "socat", "python -c", "python3 -c", "perl -e",
    "bash -i", "/dev/tcp/", "169.254.169.254", "mimikatz", "procdump", "certutil",
)


def _scrub(value: Any) -> Any:
    if isinstance(value, str):
        return _SECRET_SCRUB_RE.sub("[REDACTED]", value)
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


def _resolve_wid(workspace_id: str | None) -> str:
    ws = resolve_workspace(workspace_id)
    return ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)


def _normalize_lookback_iso(lookback: str | None, default_days: int = 7) -> tuple[str, str]:
    raw = (lookback or f"{default_days}d").strip().lower()
    m = re.fullmatch(r"p?t?(\d+)([dhw])", raw)
    if not m:
        return f"{default_days}d", f"P{default_days}D"
    n = max(1, int(m.group(1)))
    u = m.group(2)
    if u == "h":
        n = min(n, 720)
        return f"{n}h", f"PT{n}H"
    days = min(n * 7 if u == "w" else n, 90)
    return f"{days}d", f"P{days}D"


def _is_private_or_internal_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or (isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.IPv4Network("100.64.0.0/10"))
        )
    except ValueError:
        return False


# ===========================================================================
# TIER 1 — PLATFORM-BRIDGE TOOLS
# ===========================================================================

def _extract_inline_exclusions(kql_query: str) -> list[str]:
    """Extract negative filter stages (`!in`, `!has`, `!contains`, `!=`, `not(...)`) from rule KQL."""
    cleaned = strip_kql_comments(kql_query or "")
    exclusions: list[str] = []
    for line in cleaned.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if ("where " in low or low.startswith("| where")) and any(
            op in low for op in ("!in", "!has", "!contains", "!=", "!startswith", "!endswith", "not(")
        ):
            exclusions.append(s[:300])
    return exclusions[:20]


async def get_analytics_rule_detail(
    rule_or_incident: str,
    *,
    workspace_id: str | None = None,
    lookback_days: int = 30,
    tenant_id: str = "default",
) -> dict[str, Any]:
    """Fetch Sentinel Analytics Rule KQL, inline exclusions, MITRE mapping, and closed-incident FP/TP precision."""
    from app.coverage.service import fetch_workspace_analytics_rules

    started = time.perf_counter()
    wid = _resolve_wid(workspace_id)
    needle_raw = str(rule_or_incident or "").strip().lstrip("#")
    if not needle_raw:
        return {"ok": False, "workspace_id": wid, "error": "rule_or_incident is required."}

    days = max(1, min(int(lookback_days or 30), 90))
    incident_summary: dict[str, Any] | None = None
    candidate_rule_ids: set[str] = set()
    candidate_titles: list[str] = []

    # If caller passed an incident number (e.g. "4821") or incident GUID, pull linked rule IDs & alert names first
    if needle_raw.isdigit() or len(needle_raw) >= 32:
        inc_ctx = await get_incident_context(needle_raw, wid)
        if inc_ctx.get("ok") and inc_ctx.get("incident"):
            inc = inc_ctx["incident"]
            incident_summary = {
                "incident_number": inc.get("incident_number"),
                "title": inc.get("title"),
                "severity": inc.get("severity"),
                "status": inc.get("status"),
            }
            if inc.get("title"):
                candidate_titles.append(str(inc["title"]))
            for rid in inc.get("related_analytic_rule_ids") or []:
                s_rid = str(rid or "").strip()
                if s_rid:
                    candidate_rule_ids.add(s_rid.lower())
                    candidate_rule_ids.add(s_rid.rsplit("/", 1)[-1].lower())
            for al in inc_ctx.get("alerts") or []:
                for akey in ("alert_name", "AlertDisplayName", "AlertName", "DisplayName", "name"):
                    aname = str(al.get(akey) or "").strip()
                    if aname and aname not in candidate_titles:
                        candidate_titles.append(aname)

    rules = await fetch_workspace_analytics_rules(wid, tenant_id=tenant_id)
    schemas = await get_workspace_schemas(wid)
    known_tables = {s["table_name"].lower() for s in schemas}

    needle_low = needle_raw.lower()
    search_terms = [t.lower() for t in ([needle_raw] if not needle_raw.isdigit() else []) + candidate_titles if t]

    _INCIDENT_TITLE_STOPWORDS = {
        "multiple", "failed", "failure", "user", "users", "logon", "login", "sign", "signin",
        "attempts", "attempt", "involving", "suspicious", "activity", "detected", "detection",
        "alert", "alerts", "event", "events", "account", "accounts", "access", "from", "with",
        "over", "high", "medium", "host", "hosts", "potential", "possible", "unusual", "anomalous",
        "one", "more", "than", "into", "onto", "that", "this", "windows", "linux", "azure", "cloud",
    }

    matched_rules: list[dict[str, Any]] = []
    for r in rules:
        rid_full = str(r.get("id") or "").lower()
        rname_id = str(r.get("name") or "").lower()
        disp = str(r.get("display_name") or "").strip()
        disp_low = disp.lower()

        score = 0
        if rid_full and (rid_full in candidate_rule_ids or rname_id in candidate_rule_ids):
            score = 100
        elif needle_low in (rid_full, rname_id, disp_low):
            score = 95
        elif incident_summary is not None:
            for st in search_terms:
                if st == disp_low:
                    score = max(score, 90)
                elif st in disp_low or disp_low in st:
                    score = max(score, 75)
                else:
                    domain_toks = [
                        tok
                        for tok in re.findall(r"[a-z0-9_-]{4,}", st)
                        if tok not in _INCIDENT_TITLE_STOPWORDS
                    ]
                    matched_dom = [tok for tok in domain_toks if tok in disp_low]
                    if len(matched_dom) >= 2:
                        score = max(score, 55)
        else:
            for st in search_terms:
                if st == disp_low:
                    score = max(score, 90)
                elif st in disp_low or disp_low in st:
                    score = max(score, 75)
                elif any(tok in disp_low for tok in re.findall(r"[a-z0-9_-]{4,}", st)):
                    score = max(score, 40)

        if score > 0:
            q_text = str(r.get("query") or "")
            ref_tbls = extract_referenced_tables(strip_kql_comments(q_text), known_tables or None) if q_text else []
            matched_rules.append({
                "_score": score,
                "id": r.get("id"),
                "name": r.get("name"),
                "display_name": disp,
                "kind": r.get("kind", "Scheduled"),
                "enabled": bool(r.get("enabled", True)),
                "severity": r.get("severity", "Medium"),
                "description": r.get("description", ""),
                "query": q_text,
                "query_frequency": r.get("query_frequency", ""),
                "query_period": r.get("query_period", ""),
                "tactics": r.get("tactics") or [],
                "techniques": r.get("techniques") or [],
                "referenced_tables": ref_tbls,
                "inline_exclusions": _extract_inline_exclusions(q_text),
            })

    matched_rules.sort(key=lambda item: (-int(item.get("_score", 0)), str(item.get("display_name") or "")))
    if matched_rules and int(matched_rules[0].get("_score", 0)) >= 75:
        matched_rules = [m for m in matched_rules if int(m.get("_score", 0)) >= 75]
    for m in matched_rules:
        m.pop("_score", None)
    top_rules = matched_rules[:5]

    # Query SecurityIncident precision / FP / TP history over `days`
    # Note: SecurityIncident is free (IsBillable == false) in Sentinel so it may not appear
    # in Usage-derived schema lists; always attempt the bounded query and ignore if absent.
    title_probe = (
        top_rules[0]["display_name"]
        if top_rules and top_rules[0].get("display_name")
        else (candidate_titles[0] if candidate_titles else needle_raw)
    )
    rule_guid_probe = str(top_rules[0].get("name") or "").strip() if top_rules else ""
    precision_stats: dict[str, Any] = {
        "lookback_days": days,
        "title_filter": title_probe,
        "total_incidents": 0,
        "closed_incidents": 0,
        "true_positive": 0,
        "benign_positive": 0,
        "false_positive": 0,
        "undetermined": 0,
        "open_or_active": 0,
        "precision_pct": None,
        "false_or_benign_rate_pct": None,
        "breakdown": [],
    }
    scanned_mb = 0.0

    if title_probe:
        filter_token = title_probe.strip()[:120]
        where_clauses_inc = [f"Title contains {_kql_quote(filter_token)}"]
        if rule_guid_probe and len(rule_guid_probe) >= 16 and wid != DEMO_WORKSPACE_ID:
            where_clauses_inc.append(f"tostring(RelatedAnalyticRuleIds) has {_kql_quote(rule_guid_probe)}")
        hist_kql = (
            "SecurityIncident\n"
            f"| where TimeGenerated > ago({days}d)\n"
            f"| where {' or '.join(where_clauses_inc)}\n"
            "| summarize arg_max(TimeGenerated, Status, Classification, ClassificationReason, Severity, Title) by IncidentNumber\n"
            "| summarize Count=count() by Status=tostring(Status), Classification=tostring(Classification)"
        )
        hist_res = await execute_guarded_kql(
            hist_kql,
            workspace_id=wid,
            timespan=f"P{days}D",
            max_rows=50,
            purpose=f"Analytics rule precision history for {filter_token}",
        )
        if hist_res.get("ok"):
            scanned_mb = float(hist_res.get("scanned_mb") or 0.0)
            tp = bp = fp = undet = active_n = total_n = 0
            breakdown_rows: list[dict[str, Any]] = []
            for r in hist_res.get("rows") or []:
                cnt = int(r.get("Count") or 0)
                st_val = str(r.get("Status") or "")
                cl_val = str(r.get("Classification") or "")
                total_n += cnt
                breakdown_rows.append({"status": st_val, "classification": cl_val or "Unclassified", "count": cnt})
                if st_val.lower() == "closed":
                    cl_low = cl_val.lower()
                    if "truepositive" in cl_low:
                        tp += cnt
                    elif "benignpositive" in cl_low:
                        bp += cnt
                    elif "falsepositive" in cl_low:
                        fp += cnt
                    else:
                        undet += cnt
                else:
                    active_n += cnt
            closed_classified = tp + bp + fp
            precision_stats.update({
                "filter_token": filter_token,
                "total_incidents": total_n,
                "closed_incidents": tp + bp + fp + undet,
                "true_positive": tp,
                "benign_positive": bp,
                "false_positive": fp,
                "undetermined": undet,
                "open_or_active": active_n,
                "precision_pct": round((tp / closed_classified) * 100.0, 1) if closed_classified > 0 else None,
                "false_or_benign_rate_pct": round(((fp + bp) / closed_classified) * 100.0, 1) if closed_classified > 0 else None,
                "breakdown": breakdown_rows,
            })

    duration_ms = max(1, int((time.perf_counter() - started) * 1000))
    return {
        "ok": True,
        "workspace_id": wid,
        "query_input": rule_or_incident,
        **({"incident": incident_summary} if incident_summary else {}),
        "matched_rule_count": len(top_rules),
        "rules": top_rules,
        "historical_precision": precision_stats,
        "scanned_mb": round(scanned_mb, 4),
        "duration_ms": duration_ms,
        **(
            {
                "note": (
                    "No ARM Scheduled alertRule matched directly (rule may be a Microsoft/Fusion/Defender XDR "
                    "managed detection without exposed KQL); historical SecurityIncident precision was still computed."
                )
            }
            if not top_rules
            else {}
        ),
    }


async def assess_cohort_for_agent(
    *,
    indicators: list[str] | None = None,
    raw_text: str | None = None,
    anchor_time_local: str | None = None,
    timezone_name: str = "UTC",
    baseline_days: int = 14,
    incident_window_hours: int = 12,
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Run SAW's Compromised-Cohort Blast-Radius Assessment (Pre-T0 vs Incident Window vs Post-Containment)."""
    from app.cohort import service as cohort_service

    wid = _resolve_wid(workspace_id)
    win_h = max(1, min(int(incident_window_hours or 12), 720))
    b_days = max(1, min(int(baseline_days or 14), 90))
    tz_str = (timezone_name or "UTC").strip() or "UTC"

    anchor_str = (anchor_time_local or "").strip()
    if not anchor_str:
        default_t0 = datetime.now(timezone.utc) - timedelta(hours=win_h)
        anchor_str = default_t0.strftime("%Y-%m-%dT%H:%M")
        tz_str = "UTC"

    try:
        async with SessionLocal() as db:
            res = await cohort_service.assess_cohort(
                workspace_id=wid,
                indicators=indicators,
                raw_text=raw_text,
                anchor_time_local=anchor_str,
                timezone_name=tz_str,
                baseline_days=b_days,
                incident_window_hours=win_h,
                db=db,
            )
            return {"ok": True, **res}
    except HTTPException as exc:
        return {"ok": False, "workspace_id": wid, "error": str(exc.detail)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "workspace_id": wid, "error": str(exc)}


async def get_proactive_posture_summary(
    *,
    section: str = "all",
    refresh: bool = False,
    workspace_id: str | None = None,
    tenant_id: str = "default",
) -> dict[str, Any]:
    """Return bounded FinOps 30d ingestion/Zombie Tables, MITRE ATT&CK Coverage, and Connector Health posture."""
    from app.coverage import service as coverage_service
    from app.finops import service as finops_service
    from app.health import service as health_service

    wid = _resolve_wid(workspace_id)
    sec = (section or "all").strip().lower()
    if sec not in ("all", "finops", "coverage", "health"):
        return {"ok": False, "error": "section must be one of: all, finops, coverage, health."}

    out: dict[str, Any] = {"ok": True, "workspace_id": wid, "section": sec}

    async with SessionLocal() as db:
        if sec in ("all", "finops"):
            fin = None if refresh else await finops_service.get_latest_finops(db, tenant_id=tenant_id, workspace_id=wid)
            if fin is None:
                fin = await finops_service.analyze_finops(db, tenant_id=tenant_id, workspace_id=wid)
                await db.commit()
            summary_f = fin.get("summary") or fin
            out["finops"] = {
                "snapshot_id": fin.get("id"),
                "created_at": fin.get("created_at"),
                "total_30d_gb": summary_f.get("total_30d_gb", fin.get("total_30d_gb")),
                "avg_daily_gb": summary_f.get("avg_daily_gb", fin.get("avg_daily_gb")),
                "p50_daily_gb": summary_f.get("p50_daily_gb", fin.get("p50_daily_gb")),
                "p90_daily_gb": summary_f.get("p90_daily_gb", fin.get("p90_daily_gb")),
                "estimated_monthly_usd": summary_f.get("estimated_monthly_usd", fin.get("estimated_monthly_usd")),
                "recommended_tier": summary_f.get("recommended_tier") or (fin.get("commitment_tiers") or {}).get("recommended_tier"),
                "zombie_table_count": len(fin.get("zombie_tables") or []),
                "zombie_tables": (fin.get("zombie_tables") or [])[:15],
                "top_tables": (fin.get("table_breakdown") or [])[:15],
                "recent_spikes": (fin.get("spikes") or [])[:10],
            }

        if sec in ("all", "coverage"):
            cov = None if refresh else await coverage_service.get_latest_coverage(db, tenant_id=tenant_id, workspace_id=wid)
            if cov is None:
                cov = await coverage_service.scan_mitre_coverage(db, tenant_id=tenant_id, workspace_id=wid)
                await db.commit()
            techs = cov.get("techniques") or []
            untapped = [
                {
                    "technique_id": t.get("technique_id"),
                    "name": t.get("name"),
                    "tactic": t.get("tactic"),
                    "populated_tables": t.get("populated_tables") or [],
                }
                for t in techs
                if t.get("status") == "untapped"
            ]
            out["coverage"] = {
                "run_id": cov.get("id"),
                "created_at": cov.get("created_at"),
                "coverage_pct": cov.get("coverage_pct"),
                "active_rules_count": cov.get("active_rules_count"),
                "covered_count": cov.get("covered_count"),
                "untapped_count": len(untapped),
                "untapped_techniques": untapped[:15],
                "broken_rules_count": len(cov.get("broken_rules") or []),
                "broken_rules": (cov.get("broken_rules") or [])[:20],
            }

        if sec in ("all", "health"):
            hlth = None if refresh else await health_service.get_latest_connector_health(db, tenant_id=tenant_id, workspace_id=wid)
            if hlth is None:
                hlth = await health_service.check_connector_health(db, tenant_id=tenant_id, workspace_id=wid)
                await db.commit()
            connectors = hlth.get("connectors") or []
            unhealthy = [
                {
                    "name": c.get("name") or c.get("table_name"),
                    "category": c.get("category") or c.get("source_kind"),
                    "status": c.get("status"),
                    "hours_since_last_event": c.get("hours_since_last_event"),
                    "anomaly_zscore": c.get("anomaly_zscore"),
                    "diagnosis": c.get("diagnosis"),
                    "remediation": c.get("remediation"),
                }
                for c in connectors
                if str(c.get("status") or "").lower() in ("silent", "degraded", "critical", "warning")
            ]
            out["health"] = {
                "run_id": hlth.get("id"),
                "created_at": hlth.get("created_at"),
                "overall_status": hlth.get("overall_status"),
                "total_feeds": len(connectors),
                "silent_count": hlth.get("silent_count", len(hlth.get("silent_sources") or [])),
                "degraded_count": hlth.get("degraded_count", 0),
                "unhealthy_feeds": unhealthy[:25],
            }

    return out


async def validate_dcr_for_agent(
    *,
    table_name: str = "CommonSecurityLog",
    transform_kql: str = "",
    goal: str = "",
    drop_columns: list[str] | None = None,
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Validate or generate an Azure Monitor DCR streaming ``transformKql`` filter + Bicep snippet + savings estimate."""
    from app.finops import service as finops_service

    wid = _resolve_wid(workspace_id)
    async with SessionLocal() as db:
        res = await finops_service.build_dcr_transform(
            db,
            workspace_id=wid,
            table_name=table_name or "CommonSecurityLog",
            transform_kql=transform_kql or None,
            goal=goal or "",
            drop_columns=drop_columns,
        )
        return {"ok": bool(res.get("valid", True)), "workspace_id": wid, **res}


async def plan_basic_log_query_for_agent(
    *,
    kql: str = "",
    template_id: str = "",
    center_utc: str | None = None,
    window_minutes: int = 30,
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Plan a <=6h surgical Basic/Auxiliary log query with exact GB/USD scan estimates and curated templates."""
    from app.sentinel_mcp.exfil_templates import build_surgical_basic_plan, list_exfil_templates

    wid = _resolve_wid(workspace_id)
    templates = list_exfil_templates()
    chosen_kql = (kql or "").strip()

    if not chosen_kql and template_id:
        tpl = next((t for t in templates if t["id"] == template_id.strip()), None)
        if tpl is None:
            return {
                "ok": False,
                "workspace_id": wid,
                "error": f"Unknown template_id '{template_id}'. Available: {[t['id'] for t in templates]}",
            }
        chosen_kql = str(tpl["kql"])

    if not chosen_kql:
        return {
            "ok": True,
            "workspace_id": wid,
            "templates": templates,
            "usage_note": (
                "Pass 'kql' or 'template_id' + 'center_utc' to compute exact start_utc, end_utc, "
                "estimated_scan_gb, and estimated_cost_usd before calling sentinel_query_kql(..., allow_paid_scan=True)."
            ),
        }

    try:
        async with SessionLocal() as db:
            plan = await build_surgical_basic_plan(
                chosen_kql,
                workspace_id=wid,
                center_utc=center_utc,
                window_minutes=max(5, min(int(window_minutes or 30), 360)),
                db=db,
            )
        return {"ok": True, **plan}
    except KqlGuardError as exc:
        return {"ok": False, "workspace_id": wid, "error_code": exc.code, "error": str(exc)}


async def warroom_and_graph_bridge(
    *,
    action: str = "summary",
    incident_number: int | None = None,
    indicator: str = "",
    graph_id: str = "",
    warroom_run_id: str = "",
    node_id: str = "",
    case_id: str = "",
    seal_kql: str = "",
    seal_title: str = "",
    lookback: str = "14d",
    workspace_id: str | None = None,
    tenant_id: str = "default",
    actor: str = "agent",
) -> dict[str, Any]:
    """Read War Room specialist findings, read/build/expand Attack Graphs, or SHA-256 seal KQL into Evidence Locker."""
    from app.attack_graph.builder import (
        build_attack_graph,
        expand_node,
        get_attack_graph,
        list_attack_graphs,
    )
    from app.evidence import hasher as evidence_hasher
    from app.warroom.orchestrator import get_warroom_run, list_warroom_runs

    wid = _resolve_wid(workspace_id)
    act = (action or "summary").strip().lower()
    if act not in ("summary", "build_graph", "expand_node", "seal_evidence"):
        return {
            "ok": False,
            "error": "action must be one of: summary, build_graph, expand_node, seal_evidence.",
        }

    async with SessionLocal() as db:
        if act == "build_graph":
            if incident_number is None and not indicator.strip():
                return {"ok": False, "error": "Provide incident_number or indicator for action='build_graph'."}
            built = await build_attack_graph(
                workspace_id=wid,
                indicator=indicator.strip() or None,
                incident_number=incident_number,
                case_id=case_id.strip() or None,
                lookback=lookback or "14d",
                tenant_id=tenant_id,
                db=db,
            )
            await db.commit()
            return {
                "ok": True,
                "action": "build_graph",
                "graph": _compact_graph_summary(built),
            }

        if act == "expand_node":
            if not graph_id.strip() or not node_id.strip():
                return {"ok": False, "error": "Both graph_id and node_id are required for action='expand_node'."}
            expanded = await expand_node(
                graph_id=graph_id.strip(),
                node_id=node_id.strip(),
                lookback=lookback or "7d",
                tenant_id=tenant_id,
                db=db,
            )
            if expanded is None:
                return {"ok": False, "error": f"Attack Graph '{graph_id}' not found."}
            await db.commit()
            return {
                "ok": True,
                "action": "expand_node",
                "graph": _compact_graph_summary(expanded),
            }

        if act == "seal_evidence":
            if not seal_kql.strip():
                return {"ok": False, "error": "seal_kql is required for action='seal_evidence'."}
            captured = await evidence_hasher.capture_kql_evidence(
                tenant_id=tenant_id,
                workspace_id=wid,
                title=(seal_title or "Agent Forensic KQL Snapshot").strip()[:200],
                kql_query=seal_kql.strip(),
                created_by=actor,
                timespan="P7D",
                case_id=case_id.strip() or None,
                tags=["agent-sealed"],
                db=db,
            )
            if case_id.strip():
                from app.cases import store as case_store

                await case_store.attach(
                    db,
                    tenant_id,
                    case_id.strip(),
                    field="evidence_snapshot_ids",
                    values=[captured["item"]["id"]],
                    actor=actor,
                    label="agent-sealed KQL evidence",
                )
            await db.commit()
            return {
                "ok": True,
                "action": "seal_evidence",
                "evidence_id": captured["item"]["id"],
                "title": captured["item"]["title"],
                "row_count": captured["item"]["row_count"],
                "sha256_digest": captured["sha256_digest"],
                "case_id": case_id.strip() or None,
            }

        # Default: action == "summary"
        wr_detail: dict[str, Any] | None = None
        if warroom_run_id.strip():
            wr_detail = await get_warroom_run(warroom_run_id.strip(), tenant_id=tenant_id, db=db)
        else:
            runs = await list_warroom_runs(tenant_id=tenant_id, workspace_id=wid, limit=25, db=db)
            matched_run = None
            for r in runs:
                if incident_number is not None and r.get("incident_number") == incident_number:
                    matched_run = r
                    break
                if case_id.strip() and r.get("case_id") == case_id.strip():
                    matched_run = r
                    break
            if matched_run is None and incident_number is None and not case_id.strip() and runs:
                matched_run = runs[0]
            if matched_run and matched_run.get("id"):
                wr_detail = await get_warroom_run(str(matched_run["id"]), tenant_id=tenant_id, db=db)

        gr_detail: dict[str, Any] | None = None
        if graph_id.strip():
            gr_detail = await get_attack_graph(graph_id.strip(), tenant_id=tenant_id, db=db)
        else:
            graphs = await list_attack_graphs(tenant_id=tenant_id, workspace_id=wid, limit=25, db=db)
            matched_g = None
            for g in graphs:
                if incident_number is not None and g.get("incident_number") == incident_number:
                    matched_g = g
                    break
                if case_id.strip() and g.get("case_id") == case_id.strip():
                    matched_g = g
                    break
                if indicator.strip() and indicator.strip().lower() in str(g.get("seed_indicator") or "").lower():
                    matched_g = g
                    break
            if matched_g is None and incident_number is None and not indicator.strip() and graphs:
                matched_g = graphs[0]
            if matched_g and matched_g.get("id"):
                gr_detail = await get_attack_graph(str(matched_g["id"]), tenant_id=tenant_id, db=db)

        return {
            "ok": True,
            "workspace_id": wid,
            "warroom_run": _compact_warroom_summary(wr_detail) if wr_detail else None,
            "attack_graph": _compact_graph_summary(gr_detail) if gr_detail else None,
        }


def _compact_warroom_summary(run: dict[str, Any]) -> dict[str, Any]:
    report = run.get("report") or {}
    specialists = run.get("specialist_outputs") or {}
    skeptic = specialists.get("skeptic") if isinstance(specialists, dict) else None
    return {
        "id": run.get("id"),
        "status": run.get("status"),
        "incident_number": run.get("incident_number"),
        "case_id": run.get("case_id"),
        "verdict": run.get("verdict") or report.get("verdict"),
        "confidence": run.get("confidence") or report.get("confidence"),
        "executive_summary": str(report.get("executive_summary") or run.get("executive_markdown") or "")[:2000],
        "confirmed_iocs": (report.get("confirmed_iocs") or run.get("confirmed_iocs") or [])[:25],
        "mitre_techniques": (report.get("mitre_techniques") or [])[:20],
        "skeptic_summary": str((skeptic or {}).get("summary") or "")[:1200] if isinstance(skeptic, dict) else "",
        "attack_graph_id": run.get("attack_graph_id"),
    }


def _compact_graph_summary(graph: dict[str, Any]) -> dict[str, Any]:
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    degree: dict[str, int] = {}
    for e in edges:
        s = str(e.get("source") or "")
        t = str(e.get("target") or "")
        if s:
            degree[s] = degree.get(s, 0) + 1
        if t:
            degree[t] = degree.get(t, 0) + 1
    ranked_nodes = sorted(
        nodes,
        key=lambda n: (-float(n.get("risk_score") or 0), -degree.get(str(n.get("id") or ""), 0)),
    )
    return {
        "id": graph.get("id"),
        "title": graph.get("title"),
        "incident_number": graph.get("incident_number"),
        "case_id": graph.get("case_id"),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "mitre_tactics": graph.get("mitre_tactics") or [],
        "top_entities": [
            {
                "id": n.get("id"),
                "label": n.get("label"),
                "kind": n.get("kind"),
                "risk_score": n.get("risk_score"),
                "degree": degree.get(str(n.get("id") or ""), 0),
                "swimlane": n.get("swimlane"),
            }
            for n in ranked_nodes[:20]
        ],
        "sample_edges": [
            {
                "source": e.get("source"),
                "target": e.get("target"),
                "relation": e.get("relation"),
                "source_table": e.get("source_table"),
                "hit_count": e.get("hit_count"),
            }
            for e in edges[:25]
        ],
        **({"sweep_diagnostics": graph["sweep_diagnostics"]} if graph.get("sweep_diagnostics") else {}),
    }


# ===========================================================================
# TIER 2 — COMPOUND FORENSIC TOOLS
# ===========================================================================

async def reconstruct_host_timeline(
    host_or_ip: str,
    *,
    start_utc: str | None = None,
    end_utc: str | None = None,
    lookback: str = "7d",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """One-call multi-table VM/endpoint timeline with recursive payload decoding and DB/egress pivot extraction."""
    started = time.perf_counter()
    wid = _resolve_wid(workspace_id)
    target = refang_indicator(str(host_or_ip or "")).strip()
    if not target:
        return {"ok": False, "workspace_id": wid, "error": "host_or_ip is required."}

    _, target_type = classify_indicator(target)
    short_host = target.split(".")[0] if target_type != "ipv4" and "." in target else target

    kql_lb, iso_ts = _normalize_lookback_iso(lookback, default_days=7)
    s_dt = parse_utc_iso(start_utc) if start_utc else None
    e_dt = parse_utc_iso(end_utc) if end_utc else None
    if s_dt and e_dt and e_dt > s_dt:
        time_clause = f"| where TimeGenerated between (datetime({format_utc_iso(s_dt)}) .. datetime({format_utc_iso(e_dt)}))\n"
        age_days = max(1, int((datetime.now(timezone.utc) - s_dt).total_seconds() // 86400) + 2)
        iso_ts = f"P{min(age_days, 30)}D"
    else:
        time_clause = f"| where TimeGenerated > ago({kql_lb})\n"

    schemas = await get_workspace_schemas(wid)
    schema_map = {
        s["table_name"]: s
        for s in schemas
        if str(s.get("plan") or "Analytics") == "Analytics"
        and (float(s.get("total_gb_14d") or 0.0) > 0.0 or s["table_name"] == "SecurityAlert")
    }

    q_target = _kql_quote(target)
    q_short = _kql_quote(short_host)

    def _host_pred(tname: str) -> str:
        sch = schema_map.get(tname)
        if not sch:
            return ""
        col_names = {c["name"] for c in (sch.get("columns") or [])}
        parts: list[str] = []
        if target_type in ("ipv4", "ipv6"):
            for ic in sch.get("ip_columns") or []:
                parts.append(f"{ic} == {q_target}")
        else:
            q_short_prefix = _kql_quote(f"{short_host}.")
            for hc in sch.get("host_columns") or []:
                parts.append(f"{hc} =~ {q_target}")
                parts.append(f"{hc} startswith {q_short_prefix}")
                if short_host.lower() != target.lower():
                    parts.append(f"{hc} =~ {q_short}")
            for rc in ("ResourceId", "Resource"):
                if rc in col_names:
                    parts.append(f"{rc} has {q_short}")
        return " or ".join(dict.fromkeys(parts))

    queries: list[tuple[str, str]] = []

    # 1. Process execution legs (prioritize encoded/DB/shell/suspicious CLI so late-day attacks are never drowned by 00:00Z daemon noise)
    if "DeviceProcessEvents" in schema_map and _host_pred("DeviceProcessEvents"):
        cols = {c["name"] for c in schema_map["DeviceProcessEvents"].get("columns") or []}
        proj = [
            c
            for c in (
                "TimeGenerated", "DeviceName", "AccountName", "InitiatingProcessFileName",
                "InitiatingProcessCommandLine", "FileName", "FolderPath", "ProcessCommandLine", "SHA256",
            )
            if c in cols
        ]
        proj_str = ", ".join(proj)
        host_where = _host_pred("DeviceProcessEvents")
        if "ProcessCommandLine" in cols and "FileName" in cols:
            queries.append((
                "DeviceProcessEvents:encoded_or_db",
                f"DeviceProcessEvents\n{time_clause}| where {host_where}\n"
                '| where not(ProcessCommandLine has "/etc/opt/microsoft/mdatp")\n'
                '| where ProcessCommandLine has_any ("base64", "b64decode", "EncodedCommand", "-enc", "frombase64", '
                '"python3 -c", "python -c", "sqlcmd", "psql", "mysql", "pymssql", "pyodbc", "sqlplus", '
                '"redis-cli", "/dev/shm", "Invoke-", "pwsh", "powershell", "nc ", "socat")\n'
                f"| project {proj_str}\n| order by TimeGenerated asc\n| take 80",
            ))
            queries.append((
                "DeviceProcessEvents",
                f"DeviceProcessEvents\n{time_clause}| where {host_where}\n"
                f"| project {proj_str}\n| order by TimeGenerated asc\n| take 80",
            ))
        else:
            queries.append((
                "DeviceProcessEvents",
                f"DeviceProcessEvents\n{time_clause}| where {host_where}\n"
                f"| project {proj_str}\n| order by TimeGenerated asc\n| take 150",
            ))
    if "SecurityEvent" in schema_map and _host_pred("SecurityEvent"):
        cols = {c["name"] for c in schema_map["SecurityEvent"].get("columns") or []}
        ev_filter = "| where EventID in (4688, 4624, 4625, 4648, 4672, 4698, 7045)\n" if "EventID" in cols else ""
        proj = [c for c in ("TimeGenerated", "Computer", "EventID", "Account", "NewProcessName", "ParentProcessName", "CommandLine", "IpAddress") if c in cols]
        queries.append((
            "SecurityEvent",
            f"SecurityEvent\n{time_clause}{ev_filter}| where {_host_pred('SecurityEvent')}\n"
            f"| project {', '.join(proj)}\n| order by TimeGenerated asc\n| take 120",
        ))
    if "Syslog" in schema_map and _host_pred("Syslog"):
        cols = {c["name"] for c in schema_map["Syslog"].get("columns") or []}
        proj = [c for c in ("TimeGenerated", "Computer", "HostIP", "ProcessName", "SeverityLevel", "SyslogMessage") if c in cols]
        queries.append((
            "Syslog",
            f"Syslog\n{time_clause}| where {_host_pred('Syslog')}\n"
            '| where ProcessName in~ ("sudo", "sshd", "cron", "CRON", "systemd", "sh", "bash") '
            'or SyslogMessage has_any ("COMMAND=", "/dev/shm", "/tmp/", "base64", "Accepted ", "Failed password", "curl", "wget")\n'
            f"| project {', '.join(proj)}\n| order by TimeGenerated asc\n| take 120",
        ))

    # 2. Network & DB pivot legs
    if "DeviceNetworkEvents" in schema_map and _host_pred("DeviceNetworkEvents"):
        cols = {c["name"] for c in schema_map["DeviceNetworkEvents"].get("columns") or []}
        has_all_net = {"RemoteIP", "RemotePort", "InitiatingProcessFileName"}.issubset(cols)
        if has_all_net:
            queries.append((
                "DeviceNetworkEvents",
                f"DeviceNetworkEvents\n{time_clause}| where {_host_pred('DeviceNetworkEvents')}\n"
                "| summarize Connections=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), "
                "SampleUrls=make_set(RemoteUrl, 5) by RemoteIP, RemotePort, InitiatingProcessFileName, ActionType\n"
                "| order by Connections desc\n| take 80",
            ))

    # 3. File staging & logon & alert legs
    if "DeviceFileEvents" in schema_map and _host_pred("DeviceFileEvents"):
        cols = {c["name"] for c in schema_map["DeviceFileEvents"].get("columns") or []}
        if {"FolderPath", "FileName"}.issubset(cols):
            proj = [c for c in ("TimeGenerated", "DeviceName", "ActionType", "FolderPath", "FileName", "InitiatingProcessFileName", "InitiatingProcessCommandLine", "SHA256") if c in cols]
            queries.append((
                "DeviceFileEvents",
                f"DeviceFileEvents\n{time_clause}| where {_host_pred('DeviceFileEvents')}\n"
                '| where FolderPath has_any ("/dev/shm", "/tmp", "/var/tmp", "\\\\Temp", "\\\\Users\\\\Public", "\\\\ProgramData", ".ssh", "cron")\n'
                f"| project {', '.join(proj)}\n| order by TimeGenerated asc\n| take 80",
            ))
    if "DeviceLogonEvents" in schema_map and _host_pred("DeviceLogonEvents"):
        cols = {c["name"] for c in schema_map["DeviceLogonEvents"].get("columns") or []}
        proj = [c for c in ("TimeGenerated", "DeviceName", "ActionType", "LogonType", "AccountName", "RemoteIP", "RemoteDeviceName") if c in cols]
        queries.append((
            "DeviceLogonEvents",
            f"DeviceLogonEvents\n{time_clause}| where {_host_pred('DeviceLogonEvents')}\n"
            f"| project {', '.join(proj)}\n| order by TimeGenerated asc\n| take 60",
        ))
    if "DeviceRegistryEvents" in schema_map and _host_pred("DeviceRegistryEvents"):
        cols = {c["name"] for c in schema_map["DeviceRegistryEvents"].get("columns") or []}
        proj = [c for c in ("TimeGenerated", "DeviceName", "ActionType", "RegistryKey", "RegistryValueName", "RegistryValueData", "InitiatingProcessFileName", "InitiatingProcessCommandLine") if c in cols]
        queries.append((
            "DeviceRegistryEvents",
            f"DeviceRegistryEvents\n{time_clause}| where {_host_pred('DeviceRegistryEvents')}\n"
            '| where RegistryKey has_any ("CurrentVersion\\\\Run", "RunOnce", "Services\\\\", "Image File Execution Options", "Schedule\\\\TaskCache", "Winlogon")\n'
            f"| project {', '.join(proj)}\n| order by TimeGenerated asc\n| take 50",
        ))
    if "DeviceEvents" in schema_map and _host_pred("DeviceEvents"):
        cols = {c["name"] for c in schema_map["DeviceEvents"].get("columns") or []}
        proj = [c for c in ("TimeGenerated", "DeviceName", "ActionType", "FileName", "ProcessCommandLine", "InitiatingProcessFileName", "RemoteIP", "RemoteUrl") if c in cols]
        queries.append((
            "DeviceEvents",
            f"DeviceEvents\n{time_clause}| where {_host_pred('DeviceEvents')}\n"
            '| where ActionType has_any ("PowerShell", "Amsi", "Asr", "SmartScreen", "ExploitGuard", "ScheduledTask", "ServiceInstalled", "RemoteService")\n'
            f"| project {', '.join(proj)}\n| order by TimeGenerated asc\n| take 50",
        ))
    if "Event" in schema_map and _host_pred("Event"):
        cols = {c["name"] for c in schema_map["Event"].get("columns") or []}
        if {"EventID", "RenderedDescription"}.issubset(cols):
            queries.append((
                "Event",
                f"Event\n{time_clause}| where {_host_pred('Event')}\n"
                "| where EventID in (4104, 7045, 4698)\n"
                "| project TimeGenerated, Computer, EventID, Source, UserName, RenderedDescription\n"
                "| order by TimeGenerated asc\n| take 50",
            ))
    if "SentinelOneThreats_CL" in schema_map and _host_pred("SentinelOneThreats_CL"):
        cols = {c["name"] for c in schema_map["SentinelOneThreats_CL"].get("columns") or []}
        proj = [
            c for c in (
                "TimeGenerated", "AgentComputerName", "AgentComputerName_s",
                "ThreatName", "ThreatName_s", "Classification", "Classification_s",
                "FilePath", "FilePath_s", "ProcessArguments", "MitigationStatus", "IncidentStatus_s",
            ) if c in cols
        ]
        if proj:
            queries.append((
                "SentinelOneThreats_CL",
                f"SentinelOneThreats_CL\n{time_clause}| where {_host_pred('SentinelOneThreats_CL')}\n"
                f"| project {', '.join(proj)}\n| order by TimeGenerated asc\n| take 40",
            ))
    if "SentinelOneActivities_CL" in schema_map and _host_pred("SentinelOneActivities_CL"):
        cols = {c["name"] for c in schema_map["SentinelOneActivities_CL"].get("columns") or []}
        proj = [
            c for c in (
                "TimeGenerated", "AgentName_s", "ActivityType_s", "User_s",
                "ProcessName_s", "CommandLine_s", "DstIp_s", "DstPort_d", "Sha256_s",
            ) if c in cols
        ]
        if proj:
            queries.append((
                "SentinelOneActivities_CL",
                f"SentinelOneActivities_CL\n{time_clause}| where {_host_pred('SentinelOneActivities_CL')}\n"
                f"| project {', '.join(proj)}\n| order by TimeGenerated asc\n| take 50",
            ))
    # Always probe SecurityAlert (free Sentinel table, even if omitted from Usage)
    queries.append((
        "SecurityAlert",
        f"SecurityAlert\n{time_clause}| where CompromisedEntity has {q_short} or Entities has {q_target}\n"
        "| project TimeGenerated, AlertName, AlertSeverity, Tactics, Techniques, ProviderName, Description\n"
        "| order by TimeGenerated asc\n| take 40",
    ))

    sem = asyncio.Semaphore(4)

    async def _run_leg(label: str, kql_str: str) -> tuple[str, dict[str, Any]]:
        async with sem:
            res = await execute_guarded_kql(
                kql_str,
                workspace_id=wid,
                timespan=iso_ts,
                max_rows=150,
                allow_paid_scan=False,
                purpose=f"Host timeline ({label}) for {target}",
            )
            return label, res

    leg_results = await asyncio.gather(*(_run_leg(lbl, q) for lbl, q in queries))

    timeline: list[dict[str, Any]] = []
    decoded_payloads: list[dict[str, Any]] = []
    seen_decoded_cmds: set[str] = set()
    external_egress: list[dict[str, Any]] = []
    db_and_lateral_pivots: list[dict[str, Any]] = []
    staging_artifacts: list[dict[str, Any]] = []
    linked_alerts: list[dict[str, Any]] = []
    tables_queried: dict[str, int] = {}
    total_scanned_mb = 0.0

    def _inspect_cmd(ts_val: Any, src_table: str, proc_name: str, parent_name: str, cmd_raw: str) -> bool:
        cmd_s = str(cmd_raw or "").strip()
        if not cmd_s:
            return False
        low_c = cmd_s.lower()
        is_suspicious = any(h in low_c for h in _SUSPICIOUS_CLI_HINTS) or (
            parent_name.lower() in _WEB_OR_APP_PARENTS and proc_name.lower() in _SHELL_BINARIES
        )
        for m_sp in re.findall(
            r"(?:/dev/shm/[^\s\"';|)&]+|/tmp/[^\s\"';|)&]+|/var/tmp/[^\s\"';|)&]+|/proc/self/[^\s\"';|)&]+)",
            cmd_s,
        ):
            if m_sp not in staging_artifacts:
                staging_artifacts.append({"path": m_sp, "source": src_table, "timestamp": ts_val})
        if cmd_s not in seen_decoded_cmds and (
            is_suspicious or re.search(r"[A-Za-z0-9+/=]{24,}", cmd_s)
        ):
            seen_decoded_cmds.add(cmd_s)
            dec = decode_payload_multilayer(cmd_s)
            if dec.get("layers"):
                decoded_payloads.append({
                    "timestamp": ts_val,
                    "source_table": src_table,
                    "process": proc_name,
                    "parent_process": parent_name,
                    "original_command": _scrub(cmd_s[:1000]),
                    "layers": _scrub(dec["layers"]),
                    "final_decoded": _scrub(dec["final_decoded"]),
                    "extracted_indicators": dec.get("extracted_indicators") or {},
                })
                return True
        return is_suspicious

    seen_dpe_keys: set[tuple[str, str, str]] = set()
    for raw_label, res in leg_results:
        if not res.get("ok"):
            continue
        label = "DeviceProcessEvents" if raw_label.startswith("DeviceProcessEvents") else raw_label
        rows = res.get("rows") or []
        total_scanned_mb += float(res.get("scanned_mb") or 0.0)

        if label == "DeviceProcessEvents":
            added_dpe = 0
            for r in rows:
                cmd = str(r.get("ProcessCommandLine") or "")
                fn = str(r.get("FileName") or "")
                pfn = str(r.get("InitiatingProcessFileName") or "")
                ts = r.get("TimeGenerated")
                dpe_key = (str(ts or ""), fn, cmd)
                if dpe_key in seen_dpe_keys:
                    continue
                if raw_label == "DeviceProcessEvents" and fn.lower() in (
                    "mdatp_audisp_plugin",
                    "omsagent",
                    "azuremonitoragent",
                    "waagent",
                ):
                    continue
                seen_dpe_keys.add(dpe_key)
                added_dpe += 1
                flagged = _inspect_cmd(ts, label, fn, pfn, cmd)
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "process",
                    "table": label,
                    "actor": r.get("AccountName") or "",
                    "summary": f"{pfn or '?'} -> {fn}: {_scrub(cmd[:240])}",
                    "suspicious": flagged,
                })
            tables_queried[label] = tables_queried.get(label, 0) + added_dpe
            continue

        tables_queried[label] = len(rows)
        if label == "SecurityEvent":
            for r in rows:
                ev_id = r.get("EventID")
                cmd = str(r.get("CommandLine") or "")
                fn = str(r.get("NewProcessName") or "").rsplit("\\", 1)[-1]
                pfn = str(r.get("ParentProcessName") or "").rsplit("\\", 1)[-1]
                ts = r.get("TimeGenerated")
                flagged = _inspect_cmd(ts, label, fn, pfn, cmd) if cmd else False
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "windows_security",
                    "table": label,
                    "actor": r.get("Account") or "",
                    "summary": f"Event {ev_id}: {fn or r.get('IpAddress') or ''} {_scrub(cmd[:220])}".strip(),
                    "suspicious": flagged or str(ev_id) in ("4625", "4672", "4698", "7045"),
                })
        elif label == "Syslog":
            for r in rows:
                msg = str(r.get("SyslogMessage") or "")
                pn = str(r.get("ProcessName") or "")
                ts = r.get("TimeGenerated")
                flagged = _inspect_cmd(ts, label, pn, "", msg)
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "syslog",
                    "table": label,
                    "actor": pn,
                    "summary": f"{pn}: {_scrub(msg[:240])}",
                    "suspicious": flagged,
                })
        elif label == "DeviceNetworkEvents":
            for r in rows:
                rip = str(r.get("RemoteIP") or "").strip()
                try:
                    rport = int(r.get("RemotePort") or 0)
                except (TypeError, ValueError):
                    rport = 0
                proc = str(r.get("InitiatingProcessFileName") or "")
                conns = int(r.get("Connections") or 0)
                if rip and not _is_private_or_internal_ip(rip):
                    external_egress.append({
                        "remote_ip": rip,
                        "remote_port": rport,
                        "process": proc,
                        "action": r.get("ActionType"),
                        "connections": conns,
                        "first_seen": r.get("FirstSeen"),
                        "last_seen": r.get("LastSeen"),
                        "sample_urls": r.get("SampleUrls") or [],
                    })
                if rport in _SENSITIVE_LATERAL_DB_PORTS:
                    db_and_lateral_pivots.append({
                        "remote_ip": rip,
                        "remote_port": rport,
                        "service": _SENSITIVE_LATERAL_DB_PORTS[rport],
                        "is_internal_peer": _is_private_or_internal_ip(rip),
                        "process": proc,
                        "connections": conns,
                        "first_seen": r.get("FirstSeen"),
                        "last_seen": r.get("LastSeen"),
                    })
        elif label == "DeviceFileEvents":
            for r in rows:
                fpath = f"{r.get('FolderPath') or ''}/{r.get('FileName') or ''}".replace("//", "/")
                ts = r.get("TimeGenerated")
                staging_artifacts.append({
                    "path": fpath,
                    "action": r.get("ActionType"),
                    "process": r.get("InitiatingProcessFileName"),
                    "sha256": r.get("SHA256"),
                    "source": label,
                    "timestamp": ts,
                })
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "file_staging",
                    "table": label,
                    "actor": r.get("InitiatingProcessFileName") or "",
                    "summary": f"{r.get('ActionType')}: {fpath}",
                    "suspicious": True,
                })
        elif label == "DeviceLogonEvents":
            for r in rows:
                ts = r.get("TimeGenerated")
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "logon",
                    "table": label,
                    "actor": r.get("AccountName") or "",
                    "summary": f"{r.get('ActionType')} ({r.get('LogonType')}) from {r.get('RemoteIP') or 'local'}",
                    "suspicious": str(r.get("ActionType") or "").lower() == "logonfailed",
                })
        elif label == "DeviceRegistryEvents":
            for r in rows:
                ts = r.get("TimeGenerated")
                val_data = str(r.get("RegistryValueData") or "")
                _inspect_cmd(ts, label, str(r.get("InitiatingProcessFileName") or ""), "", val_data)
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "registry_persistence",
                    "table": label,
                    "actor": r.get("InitiatingProcessFileName") or "",
                    "summary": f"{r.get('ActionType')}: {r.get('RegistryKey')}\\{r.get('RegistryValueName')} = {_scrub(val_data[:180])}",
                    "suspicious": True,
                })
        elif label == "DeviceEvents":
            for r in rows:
                ts = r.get("TimeGenerated")
                cmd = str(r.get("ProcessCommandLine") or "")
                _inspect_cmd(ts, label, str(r.get("FileName") or ""), str(r.get("InitiatingProcessFileName") or ""), cmd)
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "defender_event",
                    "table": label,
                    "actor": r.get("InitiatingProcessFileName") or "",
                    "summary": f"{r.get('ActionType')}: {r.get('FileName') or ''} {_scrub(cmd[:200])}".strip(),
                    "suspicious": True,
                })
        elif label == "Event":
            for r in rows:
                ts = r.get("TimeGenerated")
                desc = str(r.get("RenderedDescription") or "")
                _inspect_cmd(ts, label, f"EventID-{r.get('EventID')}", "", desc)
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "windows_event",
                    "table": label,
                    "actor": r.get("UserName") or "",
                    "summary": f"Event {r.get('EventID')} ({r.get('Source')}): {_scrub(desc[:220])}",
                    "suspicious": True,
                })
        elif label == "SentinelOneThreats_CL":
            for r in rows:
                ts = r.get("TimeGenerated")
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "edr_threat",
                    "table": label,
                    "actor": r.get("Classification") or "SentinelOne",
                    "summary": f"[SentinelOne {r.get('MitigationStatus')}] {r.get('ThreatName')} ({r.get('FilePath')})",
                    "suspicious": True,
                })
        elif label == "SecurityAlert":
            for r in rows:
                ts = r.get("TimeGenerated")
                linked_alerts.append({
                    "timestamp": ts,
                    "alert_name": r.get("AlertName"),
                    "severity": r.get("AlertSeverity"),
                    "tactics": r.get("Tactics"),
                    "techniques": r.get("Techniques"),
                    "provider": r.get("ProviderName"),
                })
                timeline.append({
                    "timestamp": str(ts or ""),
                    "category": "alert",
                    "table": label,
                    "actor": r.get("ProviderName") or "",
                    "summary": f"[{r.get('AlertSeverity')}] {r.get('AlertName')}",
                    "suspicious": True,
                })

    timeline.sort(key=lambda ev: (not bool(ev.get("suspicious")), str(ev.get("timestamp") or "")))
    # Present suspicious events + chronological sequence bounded to 120 entries
    selected_timeline = sorted(timeline[:120], key=lambda ev: str(ev.get("timestamp") or ""))
    duration_ms = max(1, int((time.perf_counter() - started) * 1000))

    return {
        "ok": True,
        "workspace_id": wid,
        "host_or_ip": target,
        "lookback": lookback,
        "tables_queried": tables_queried,
        "timeline_event_count": len(selected_timeline),
        "decoded_payload_count": len(decoded_payloads),
        "decoded_payloads": decoded_payloads[:25],
        "db_and_lateral_pivots": db_and_lateral_pivots[:30],
        "external_egress": external_egress[:30],
        "staging_artifacts": staging_artifacts[:30],
        "linked_alerts": linked_alerts[:25],
        "timeline": selected_timeline,
        "scanned_mb": round(total_scanned_mb, 4),
        "duration_ms": duration_ms,
    }


async def hunt_fleet_command(
    *,
    command_terms: list[str] | None = None,
    query_pattern: str = "",
    parent_process: str = "",
    exclude_benign_agents: bool = True,
    lookback: str = "7d",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Hunt across all VMs/endpoints (`DeviceProcessEvents`, `SecurityEvent`, `Syslog`) for CLI/process markers."""
    started = time.perf_counter()
    wid = _resolve_wid(workspace_id)
    terms = [str(t).strip() for t in (command_terms or []) if str(t).strip()]
    if query_pattern.strip():
        terms.append(query_pattern.strip())
    parent_tok = parent_process.strip()

    if not terms and not parent_tok:
        return {
            "ok": False,
            "workspace_id": wid,
            "error": "Provide 'command_terms', 'query_pattern', or 'parent_process' to hunt across the fleet.",
        }

    kql_lb, iso_ts = _normalize_lookback_iso(lookback, default_days=7)
    schemas = await get_workspace_schemas(wid)
    populated = {
        s["table_name"]: s
        for s in schemas
        if str(s.get("plan") or "Analytics") == "Analytics" and float(s.get("total_gb_14d") or 0.0) > 0.0
    }

    quoted_terms = ", ".join(_kql_quote(t) for t in terms[:15])
    legs: list[tuple[str, str]] = []

    if "DeviceProcessEvents" in populated:
        clauses_dpe: list[str] = []
        if quoted_terms:
            clauses_dpe.append(f"(ProcessCommandLine has_any ({quoted_terms}) or FolderPath has_any ({quoted_terms}))")
        if parent_tok:
            clauses_dpe.append(f"InitiatingProcessFileName has {_kql_quote(parent_tok)}")
        legs.append((
            "DeviceProcessEvents",
            f"DeviceProcessEvents\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' and '.join(clauses_dpe)}\n"
            "| summarize Hits=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), "
            "SampleCmds=make_set(ProcessCommandLine, 5), Parents=make_set(InitiatingProcessFileName, 5), "
            "Accounts=make_set(AccountName, 5) by Host=DeviceName, Process=FileName\n"
            "| order by Hits desc\n| take 150",
        ))

    if "SecurityEvent" in populated:
        cols_se = {c["name"] for c in populated["SecurityEvent"].get("columns") or []}
        if "CommandLine" in cols_se:
            clauses_se = ["EventID == 4688"] if "EventID" in cols_se else []
            if quoted_terms:
                clauses_se.append(f"CommandLine has_any ({quoted_terms})")
            if parent_tok and "ParentProcessName" in cols_se:
                clauses_se.append(f"ParentProcessName has {_kql_quote(parent_tok)}")
            parent_agg = "make_set(ParentProcessName, 5)" if "ParentProcessName" in cols_se else "dynamic([])"
            legs.append((
                "SecurityEvent",
                f"SecurityEvent\n| where TimeGenerated > ago({kql_lb})\n"
                f"| where {' and '.join(clauses_se)}\n"
                "| summarize Hits=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), "
                f"SampleCmds=make_set(CommandLine, 5), Parents={parent_agg}, "
                "Accounts=make_set(Account, 5) by Host=Computer, Process=NewProcessName\n"
                "| order by Hits desc\n| take 150",
            ))

    if "Syslog" in populated and quoted_terms:
        legs.append((
            "Syslog",
            f"Syslog\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where SyslogMessage has_any ({quoted_terms})"
            + (f" and ProcessName has {_kql_quote(parent_tok)}" if parent_tok else "")
            + "\n| summarize Hits=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), "
            "SampleCmds=make_set(SyslogMessage, 5), Parents=dynamic([]), Accounts=dynamic([]) "
            "by Host=Computer, Process=ProcessName\n"
            "| order by Hits desc\n| take 150",
        ))

    if not legs:
        return {
            "ok": True,
            "workspace_id": wid,
            "tables_searched": [],
            "suspicious_hosts": [],
            "note": "None of DeviceProcessEvents, SecurityEvent (with CommandLine), or Syslog are populated in this workspace.",
        }

    results = await asyncio.gather(*(
        execute_guarded_kql(
            kql_q,
            workspace_id=wid,
            timespan=iso_ts,
            max_rows=150,
            allow_paid_scan=False,
            purpose=f"Fleet command hunt ({tname})",
        )
        for tname, kql_q in legs
    ))

    by_host: dict[str, dict[str, Any]] = {}
    suppressed_agent_hits = 0
    suppressed_agents: set[str] = set()
    total_scanned_mb = 0.0

    for (tname, _), res in zip(legs, results, strict=False):
        if not res.get("ok"):
            continue
        total_scanned_mb += float(res.get("scanned_mb") or 0.0)
        for r in res.get("rows") or []:
            host = str(r.get("Host") or "unknown").strip()
            proc = str(r.get("Process") or "").strip()
            hits = int(r.get("Hits") or 0)
            cmds = r.get("SampleCmds") if isinstance(r.get("SampleCmds"), list) else [str(r.get("SampleCmds") or "")]
            parents = r.get("Parents") if isinstance(r.get("Parents"), list) else []
            combined_low = " ".join([proc, *parents, *(str(c) for c in cmds)]).lower()

            matched_agent = next((ag for ag in _BENIGN_AGENT_MARKERS if ag in combined_low), None)
            if exclude_benign_agents and matched_agent:
                suppressed_agent_hits += hits
                suppressed_agents.add(matched_agent)
                continue

            entry = by_host.setdefault(host, {
                "host": host,
                "total_hits": 0,
                "tables": [],
                "processes": [],
                "parent_processes": [],
                "web_or_app_shell_spawn": False,
                "sample_commands": [],
                "decoded_payloads": [],
                "first_seen": r.get("FirstSeen"),
                "last_seen": r.get("LastSeen"),
            })
            entry["total_hits"] += hits
            if tname not in entry["tables"]:
                entry["tables"].append(tname)
            if proc and proc not in entry["processes"]:
                entry["processes"].append(proc)
            for p in parents:
                ps = str(p or "").strip()
                if ps and ps not in entry["parent_processes"]:
                    entry["parent_processes"].append(ps)
                if ps.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower() in _WEB_OR_APP_PARENTS and (
                    proc.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower() in _SHELL_BINARIES
                ):
                    entry["web_or_app_shell_spawn"] = True
            for c in cmds:
                cs = str(c or "").strip()
                if cs and len(entry["sample_commands"]) < 8:
                    scrubbed = _scrub(cs[:400])
                    if scrubbed not in entry["sample_commands"]:
                        entry["sample_commands"].append(scrubbed)
                dec = decode_payload_multilayer(cs)
                if dec.get("layers") and len(entry["decoded_payloads"]) < 4:
                    entry["decoded_payloads"].append({
                        "encoding": dec["layers"][-1]["encoding"],
                        "final_decoded": _scrub(dec["final_decoded"][:500]),
                    })

    suspicious_hosts = sorted(
        by_host.values(),
        key=lambda h: (
            not bool(h["web_or_app_shell_spawn"]),
            -len(h["decoded_payloads"]),
            -int(h["total_hits"]),
            str(h["host"]),
        ),
    )

    return {
        "ok": True,
        "workspace_id": wid,
        "lookback": lookback,
        "tables_searched": [t for t, _ in legs],
        "suspicious_host_count": len(suspicious_hosts),
        "suspicious_hosts": suspicious_hosts[:40],
        "benign_agent_noise_filtered": {
            "enabled": exclude_benign_agents,
            "suppressed_event_count": suppressed_agent_hits,
            "matched_agents": sorted(suppressed_agents),
        },
        "scanned_mb": round(total_scanned_mb, 4),
        "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
    }


def _classify_aws_caller(source_ip: str, user_agent: str, watchlist_hit: bool) -> str:
    ip_low = (source_ip or "").strip().lower()
    ua_low = (user_agent or "").strip().lower()

    if any(
        tok in ua_low
        for tok in (
            "kali", "parrot", "pentoo", "blackarch", "pacu", "stratus-red-team",
            "cloudfox", "enumerate-iam", "weirdaal", "scoutsuite", "prowler",
        )
    ):
        return "offensive_or_security_tooling"
    if (
        ip_low in ("aws internal", "lambda.amazonaws.com", "states.amazonaws.com", "ecs-tasks.amazonaws.com")
        or ip_low.endswith(".amazonaws.com")
        or "aws_lambda_" in ua_low
        or "exec-env/aws_lambda" in ua_low
        or "amazon-ssm" in ua_low
    ):
        return "aws_managed_service_or_lambda"
    if watchlist_hit or any(tok in ua_low for tok in ("githubactions", "terraform", "aws-cdk", "eks/")):
        return "authorized_automation_or_watchlist_nat"
    if any(tok in ua_low for tok in ("aws-cli/", "boto3/", "botocore/", "python-requests", "curl/", "go-http-client")):
        return "external_sdk_or_cli_caller"
    return "interactive_or_standard_caller"


_SENSITIVE_AWS_API_PREFIXES: tuple[str, ...] = (
    "GetCallerIdentity",
    "AssumeRole",
    "GetFederationToken",
    "GetSecretValue",
    "BatchGetSecretValue",
    "ListSecrets",
    "GetParameter",
    "GetParameters",
    "CreateAccessKey",
    "CreateUser",
    "CreateRole",
    "AttachRolePolicy",
    "AttachUserPolicy",
    "PutRolePolicy",
    "PutUserPolicy",
    "PassRole",
    "UpdateAssumeRolePolicy",
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "RunInstances",
    "ModifyInstanceAttribute",
    "CreateSnapshot",
    "ModifySnapshotAttribute",
    "GetObject",
    "ListBuckets",
    "PutBucketPolicy",
)


async def profile_aws_principal(
    principal_or_key: str = "",
    *,
    principals: list[str] | None = None,
    lookback: str = "14d",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """One-call AWSCloudTrail + GuardDuty + Watchlist behavioral profiler for one or more IAM Roles, ARNs, or Access Keys."""
    started = time.perf_counter()
    wid = _resolve_wid(workspace_id)
    targets: list[str] = []
    if str(principal_or_key or "").strip():
        targets.append(str(principal_or_key).strip())
    for p in principals or []:
        ps = str(p or "").strip()
        if ps and ps not in targets:
            targets.append(ps)
    targets = targets[:20]
    if not targets:
        return {"ok": False, "workspace_id": wid, "error": "Provide 'principal_or_key' or 'principals'."}
    target = targets[0] if len(targets) == 1 else f"{targets[0]} (+{len(targets) - 1} more)"

    kql_lb, iso_ts = _normalize_lookback_iso(lookback, default_days=14)
    schemas = await get_workspace_schemas(wid)
    ct_schema = next((s for s in schemas if s["table_name"] == "AWSCloudTrail"), None)
    if ct_schema is None:
        return {
            "ok": False,
            "workspace_id": wid,
            "error": f"Table 'AWSCloudTrail' is not available in workspace '{wid}'.",
        }

    ct_cols = {c["name"] for c in (ct_schema.get("columns") or [])}
    quoted_list = ", ".join(_kql_quote(t) for t in targets)
    q_target = _kql_quote(targets[0])

    match_clauses: list[str] = []
    if len(targets) == 1 and re.fullmatch(r"(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,24}", targets[0].upper()) and "UserIdentityAccessKeyId" in ct_cols:
        match_clauses.append(f"UserIdentityAccessKeyId =~ {q_target}")
    else:
        for col in ("UserIdentityArn", "SessionIssuerArn", "UserIdentityUserName", "SessionIssuerUserName"):
            if col in ct_cols:
                match_clauses.append(f"{col} has_any ({quoted_list})" if len(targets) > 1 else f"{col} has {q_target}")
        if "UserIdentityAccessKeyId" in ct_cols:
            match_clauses.append(f"UserIdentityAccessKeyId in~ ({quoted_list})" if len(targets) > 1 else f"UserIdentityAccessKeyId =~ {q_target}")
        if "Resources" in ct_cols and len(targets) == 1:
            match_clauses.append(f"Resources has {q_target}")
    where_principal = " or ".join(match_clauses) if match_clauses else f"UserIdentityArn has_any ({quoted_list})"

    err_col = "ErrorCode" if "ErrorCode" in ct_cols else '""'
    region_col = "AWSRegion" if "AWSRegion" in ct_cols else ("AwsRegion" if "AwsRegion" in ct_cols else '""')
    acct_col = "RecipientAccountId" if "RecipientAccountId" in ct_cols else (
        "UserIdentityAccountId" if "UserIdentityAccountId" in ct_cols else '""'
    )
    principal_expr_parts = [c for c in ("SessionIssuerUserName", "UserIdentityUserName", "UserIdentityArn") if c in ct_cols]
    principal_expr = f"coalesce({', '.join(principal_expr_parts)}, '')" if len(principal_expr_parts) >= 2 else (principal_expr_parts[0] if principal_expr_parts else '""')

    caller_kql = (
        "AWSCloudTrail\n"
        f"| where TimeGenerated > ago({kql_lb})\n"
        f"| where {where_principal}\n"
        "| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), "
        f"Principals=make_set({principal_expr}, 15), "
        f"Regions=make_set({region_col}, 10), Accounts=make_set({acct_col}, 10), "
        f"ErrorCodes=make_set({err_col}, 10), TopAPIs=make_set(strcat(EventSource, ':', EventName), 15) "
        "by SourceIpAddress, UserAgent, UserIdentityType\n"
        "| order by Events desc\n| take 50"
    )
    api_kql = (
        "AWSCloudTrail\n"
        f"| where TimeGenerated > ago({kql_lb})\n"
        f"| where {where_principal}\n"
        f"| summarize Calls=count(), Errors=countif(isnotempty({err_col})), "
        "SourceIPs=make_set(SourceIpAddress, 8), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
        "by EventSource, EventName\n"
        "| order by Calls desc\n| take 60"
    )

    tasks: list[Any] = [
        execute_guarded_kql(
            caller_kql,
            workspace_id=wid,
            timespan=iso_ts,
            max_rows=50,
            purpose=f"AWS caller runtime fingerprint for {target}",
        ),
        execute_guarded_kql(
            api_kql,
            workspace_id=wid,
            timespan=iso_ts,
            max_rows=60,
            purpose=f"AWS API breakdown for {target}",
        ),
    ]
    has_gd = any(
        s["table_name"] == "AWSGuardDuty" and float(s.get("total_gb_14d") or 0.0) > 0.0
        for s in schemas
    )
    if has_gd:
        tasks.append(
            execute_guarded_kql(
                f"AWSGuardDuty\n| where TimeGenerated > ago({kql_lb})\n"
                f"| where ResourceDetails has {q_target} or Title has {q_target}\n"
                "| project TimeGenerated, ActivityType, Severity, Title, Description\n| take 20",
                workspace_id=wid,
                timespan=iso_ts,
                max_rows=20,
                purpose=f"AWSGuardDuty findings for {target}",
            )
        )

    gathered = await asyncio.gather(*tasks)
    caller_res = gathered[0]
    api_res = gathered[1]
    gd_res = gathered[2] if len(gathered) > 2 else {"ok": False, "rows": []}

    # Check top external public IPs against Sentinel Watchlists concurrently
    candidate_ips: list[str] = []
    for r in caller_res.get("rows") or []:
        sip = str(r.get("SourceIpAddress") or "").strip()
        try:
            ip_obj = ipaddress.ip_address(sip)
            if ip_obj.is_global and sip not in candidate_ips:
                candidate_ips.append(sip)
        except ValueError:
            pass
    wl_results = await asyncio.gather(*(check_watchlists(ip, wid) for ip in candidate_ips[:6]))
    wl_by_ip = {
        ip: wl
        for ip, wl in zip(candidate_ips[:6], wl_results, strict=False)
        if wl.get("ok") and int(wl.get("match_count") or 0) > 0
    }

    caller_fingerprints: list[dict[str, Any]] = []
    classifications_seen: set[str] = set()
    total_events = 0
    for r in caller_res.get("rows") or []:
        sip = str(r.get("SourceIpAddress") or "")
        ua = str(r.get("UserAgent") or "")
        ev_cnt = int(r.get("Events") or 0)
        total_events += ev_cnt
        wl_hit = sip in wl_by_ip
        cls_label = _classify_aws_caller(sip, ua, wl_hit)
        classifications_seen.add(cls_label)
        caller_fingerprints.append({
            "source_ip": sip,
            "user_agent": ua[:300],
            "identity_type": r.get("UserIdentityType"),
            "principals": r.get("Principals") or [],
            "runtime_classification": cls_label,
            "watchlist_matched": wl_hit,
            **({"watchlist_aliases": [m.get("watchlist_alias") for m in wl_by_ip[sip].get("matches") or []]} if wl_hit else {}),
            "events": ev_cnt,
            "first_seen": r.get("FirstSeen"),
            "last_seen": r.get("LastSeen"),
            "regions": r.get("Regions") or [],
            "accounts": r.get("Accounts") or [],
            "error_codes": [e for e in (r.get("ErrorCodes") or []) if e],
            "top_apis": r.get("TopAPIs") or [],
        })

    sensitive_calls: list[dict[str, Any]] = []
    access_denied_total = 0
    all_apis: list[dict[str, Any]] = []
    for r in api_res.get("rows") or []:
        ev_name = str(r.get("EventName") or "")
        ev_src = str(r.get("EventSource") or "")
        calls_n = int(r.get("Calls") or 0)
        errs_n = int(r.get("Errors") or 0)
        access_denied_total += errs_n
        item = {
            "event_source": ev_src,
            "event_name": ev_name,
            "calls": calls_n,
            "errors": errs_n,
            "source_ips": r.get("SourceIPs") or [],
            "first_seen": r.get("FirstSeen"),
            "last_seen": r.get("LastSeen"),
        }
        all_apis.append(item)
        if any(ev_name.startswith(pref) or ev_name == pref for pref in _SENSITIVE_AWS_API_PREFIXES):
            sensitive_calls.append(item)

    scanned_mb = sum(float(g.get("scanned_mb") or 0.0) for g in gathered if isinstance(g, dict))
    if "offensive_or_security_tooling" in classifications_seen:
        assessment_hint = (
            "Offensive/pentest User-Agent detected. Cross-check source_ip against AuthorizedScanners / "
            "red-team exercise windows before classifying as True Positive vs Benign Positive."
        )
    elif classifications_seen == {"aws_managed_service_or_lambda"}:
        assessment_hint = (
            "100% of observed CloudTrail calls originate from AWS managed service / AWS_Lambda runtime "
            "environments — strong Benign Positive indicator unless the Lambda function code itself was modified."
        )
    elif "external_sdk_or_cli_caller" in classifications_seen:
        assessment_hint = (
            "External CLI/SDK calls observed outside AWS internal infrastructure — verify whether source IPs "
            "belong to corporate NAT/VPN or anomalous external ASN."
        )
    else:
        assessment_hint = "Standard CloudTrail principal activity observed."

    return {
        "ok": True,
        "workspace_id": wid,
        "principal_or_key": target,
        "lookback": lookback,
        "total_cloudtrail_events": total_events,
        "total_error_events": access_denied_total,
        "runtime_classifications": sorted(classifications_seen),
        "assessment_hint": assessment_hint,
        "caller_fingerprints": caller_fingerprints,
        "sensitive_api_calls": sensitive_calls[:25],
        "top_api_calls": all_apis[:30],
        "guardduty_findings": (gd_res.get("rows") or [])[:20] if gd_res.get("ok") else [],
        "scanned_mb": round(scanned_mb, 4),
        "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
    }


async def profile_identity_or_principal(
    principal: str = "",
    *,
    principals: list[str] | None = None,
    platform: str = "auto",
    lookback: str = "14d",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """One-call multi-platform behavioral profiler across Entra ID (Users, Service Principals, Managed Identities),
    Azure RBAC/Data-Plane, Microsoft 365 / CloudAppEvents, AWS CloudTrail, and GCP Audit Logs.
    """
    started = time.perf_counter()
    wid = _resolve_wid(workspace_id)
    targets: list[str] = []
    if str(principal or "").strip():
        targets.append(refang_indicator(str(principal).strip()))
    for p in principals or []:
        ps = refang_indicator(str(p or "").strip())
        if ps and ps not in targets:
            targets.append(ps)
    targets = targets[:15]
    if not targets:
        return {"ok": False, "workspace_id": wid, "error": "Provide 'principal' or 'principals'."}

    plat = (platform or "auto").strip().lower()
    first = targets[0]
    looks_aws = (
        plat == "aws"
        or first.lower().startswith("arn:aws:")
        or bool(re.fullmatch(r"(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,24}", first.upper()))
        or (plat == "auto" and any(x in first.lower() for x in ("awsreservedsso", "-lambda-role", "ec2role", "iamrole")))
    )
    if looks_aws and plat in ("auto", "aws"):
        aws_res = await profile_aws_principal(
            first if len(targets) == 1 else "",
            principals=targets if len(targets) > 1 else None,
            lookback=lookback,
            workspace_id=wid,
        )
        if aws_res.get("ok") and int(aws_res.get("total_cloudtrail_events") or 0) > 0:
            return {"platform_detected": "aws", **aws_res}
        if plat == "aws":
            return {"platform_detected": "aws", **aws_res}

    kql_lb, iso_ts = _normalize_lookback_iso(lookback, default_days=14)
    schemas = await get_workspace_schemas(wid)
    schema_map = {
        s["table_name"]: s
        for s in schemas
        if str(s.get("plan") or "Analytics") == "Analytics"
    }
    quoted = ", ".join(_kql_quote(t) for t in targets)
    q_first = _kql_quote(first)

    legs: list[tuple[str, str]] = []

    # 1. Entra Workforce Interactive SigninLogs
    if "SigninLogs" in schema_map and plat in ("auto", "entra", "entra_user", "azure", "m365"):
        cols_si = {c["name"] for c in schema_map["SigninLogs"].get("columns") or []}
        si_match = [f"{c} in~ ({quoted})" for c in ("UserPrincipalName", "UserId", "Identity", "AppId") if c in cols_si]
        pr_expr = "coalesce(UserPrincipalName, Identity)" if "Identity" in cols_si else "UserPrincipalName"
        si_uid_proj = "UserIds=make_set(UserId, 3), " if "UserId" in cols_si else ""
        if si_match:
            legs.append((
                "SigninLogs",
                f"SigninLogs\n| where TimeGenerated > ago({kql_lb})\n"
                f"| where {' or '.join(si_match)}\n"
                "| summarize SignIns=count(), Success=countif(ResultType == '0'), Failed=countif(ResultType != '0'), "
                f"{si_uid_proj}DistinctIPs=dcount(IPAddress), SampleIPs=make_set(IPAddress, 10), Apps=make_set(AppDisplayName, 10), "
                "FailureCodes=make_set_if(ResultType, ResultType != '0', 8), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
                f"by Principal={pr_expr}, ConditionalAccessStatus=tostring(ConditionalAccessStatus)\n"
                "| order by SignIns desc\n| take 30",
            ))

    # 2. Entra Non-Interactive Token Replay
    if "AADNonInteractiveUserSignInLogs" in schema_map and plat in ("auto", "entra", "entra_user"):
        cols_ni = {c["name"] for c in schema_map["AADNonInteractiveUserSignInLogs"].get("columns") or []}
        ni_match = [f"{c} in~ ({quoted})" for c in ("UserPrincipalName", "UserId", "AppId") if c in cols_ni]
        if ni_match:
            legs.append((
                "AADNonInteractiveUserSignInLogs",
                f"AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago({kql_lb})\n"
                f"| where {' or '.join(ni_match)}\n"
                "| summarize TokenRefreshes=count(), DistinctIPs=dcount(IPAddress), SampleIPs=make_set(IPAddress, 8), "
                "Apps=make_set(AppDisplayName, 8) by Principal=UserPrincipalName\n| take 20",
            ))

    # 3. Entra Workload Identities (Service Principals & Managed Identities)
    if "AADServicePrincipalSignInLogs" in schema_map and plat in ("auto", "entra", "entra_workload", "azure"):
        legs.append((
            "AADServicePrincipalSignInLogs",
            f"AADServicePrincipalSignInLogs\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where ServicePrincipalName in~ ({quoted}) or ServicePrincipalId in~ ({quoted}) or AppId in~ ({quoted}) or ServicePrincipalName has {q_first}\n"
            "| summarize Calls=count(), Failed=countif(ResultType != '0'), SampleIPs=make_set(IPAddress, 10), "
            "Resources=make_set(ResourceDisplayName, 10), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by ServicePrincipalName, ServicePrincipalId, AppId\n| order by Calls desc\n| take 25",
        ))
    if "AADManagedIdentitySignInLogs" in schema_map and plat in ("auto", "entra", "entra_workload", "azure"):
        legs.append((
            "AADManagedIdentitySignInLogs",
            f"AADManagedIdentitySignInLogs\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where ServicePrincipalName in~ ({quoted}) or ServicePrincipalId in~ ({quoted}) or ServicePrincipalName has {q_first}\n"
            "| summarize Calls=count(), Failed=countif(ResultType != '0'), Resources=make_set(ResourceDisplayName, 10), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by ServicePrincipalName, ServicePrincipalId\n"
            "| order by Calls desc\n| take 25",
        ))

    # 4. Entra Directory AuditLogs & Identity Protection Risk
    if "AuditLogs" in schema_map and plat in ("auto", "entra", "entra_user", "entra_workload", "azure"):
        legs.append((
            "AuditLogs",
            f"AuditLogs\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where InitiatedBy has_any ({quoted}) or TargetResources has_any ({quoted})\n"
            "| summarize Events=count(), Results=make_set(Result, 5), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by OperationName, Category\n| order by Events desc\n| take 25",
        ))
    if "AADUserRiskEvents" in schema_map and plat in ("auto", "entra", "entra_user"):
        legs.append((
            "AADUserRiskEvents",
            f"AADUserRiskEvents\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where UserPrincipalName in~ ({quoted}) or UserId in~ ({quoted})\n"
            "| project TimeGenerated, UserPrincipalName, RiskEventType, RiskLevel, RiskState, IpAddress, DetectionTimingType\n"
            "| order by TimeGenerated desc\n| take 20",
        ))

    # 5. Azure Control Plane & Data Plane (AzureActivity, AzureDiagnostics, StorageBlobLogs)
    if plat in ("auto", "azure", "entra_workload"):
        legs.append((
            "AzureActivity",
            f"AzureActivity\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where Caller in~ ({quoted}) or Caller has {q_first}\n"
            "| summarize Operations=count(), CallerIPs=make_set(CallerIpAddress, 8), Subscriptions=make_set(SubscriptionId, 5), "
            "SampleResources=make_set(_ResourceId, 5) by Caller, OperationNameValue, ActivityStatusValue\n"
            "| order by Operations desc\n| take 30",
        ))
    if "StorageBlobLogs" in schema_map and plat in ("auto", "azure", "m365"):
        cols_sb = {c["name"] for c in schema_map["StorageBlobLogs"].get("columns") or []}
        if "RequesterObjectId" in cols_sb:
            sb_where = f"AccountName in~ ({quoted}) or RequesterObjectId in~ ({quoted}) or CallerIpAddress in ({quoted})"
        else:
            sb_where = f"AccountName in~ ({quoted}) or CallerIpAddress in ({quoted})"
        legs.append((
            "StorageBlobLogs",
            f"StorageBlobLogs\n| where TimeGenerated > ago({kql_lb})\n| where {sb_where}\n"
            "| summarize Calls=count(), Bytes=sum(ResponseBodySize), CallerIPs=make_set(CallerIpAddress, 8) "
            "by AccountName, OperationName, StatusText\n| order by Calls desc\n| take 20",
        ))

    # 6. M365 OfficeActivity & CloudAppEvents
    if plat in ("auto", "m365", "entra_user"):
        legs.append((
            "OfficeActivity",
            f"OfficeActivity\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where UserId in~ ({quoted})\n"
            "| summarize Events=count(), ClientIPs=make_set(ClientIP, 10), SampleObjects=make_set(OfficeObjectId, 5) "
            "by UserId, OfficeWorkload, Operation\n| order by Events desc\n| take 30",
        ))
    if "CloudAppEvents" in schema_map and plat in ("auto", "m365", "entra_user", "saas"):
        legs.append((
            "CloudAppEvents",
            f"CloudAppEvents\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where AccountDisplayName in~ ({quoted}) or AccountId in~ ({quoted}) or AccountObjectId in~ ({quoted}) or RawEventData has {q_first}\n"
            "| summarize Events=count(), AccountObjectIds=make_set(AccountObjectId, 3), IPs=make_set(IPAddress, 8), Countries=make_set(CountryCode, 5), "
            "AdminOps=countif(IsAdminOperation == true), AnonProxy=countif(IsAnonymousProxy == true) "
            "by Application, ActionType\n| order by Events desc\n| take 25",
        ))

    # 7. Optional AWS & GCP cross-cloud check when platform='auto'
    if "AWSCloudTrail" in schema_map and plat == "auto":
        legs.append((
            "AWSCloudTrail",
            f"AWSCloudTrail\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where UserIdentityArn has_any ({quoted}) or SessionIssuerUserName has_any ({quoted}) or UserIdentityUserName has_any ({quoted})\n"
            "| summarize Calls=count(), SourceIPs=make_set(SourceIpAddress, 8), TopAPIs=make_set(EventName, 10) "
            "by UserIdentityType, Principal=coalesce(SessionIssuerUserName, UserIdentityUserName, UserIdentityArn)\n| take 15",
        ))
    if "GCPAuditLogs" in schema_map and plat in ("auto", "gcp"):
        legs.append((
            "GCPAuditLogs",
            f"GCPAuditLogs\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where PrincipalEmail in~ ({quoted}) or PrincipalEmail has {q_first}\n"
            "| summarize Calls=count(), CallerIPs=make_set(CallerIpAddress, 8) by PrincipalEmail, ServiceName, MethodName\n| take 20",
        ))

    sem = asyncio.Semaphore(5)

    async def _exec(lbl: str, q: str) -> tuple[str, dict[str, Any]]:
        async with sem:
            return lbl, await execute_guarded_kql(
                q,
                workspace_id=wid,
                timespan=iso_ts,
                max_rows=40,
                allow_paid_scan=False,
                purpose=f"Multi-platform identity profile ({lbl})",
            )

    results = await asyncio.gather(*(_exec(lbl, q) for lbl, q in legs))
    wl_checks = await asyncio.gather(*(check_watchlists(t, wid) for t in targets[:5]))

    planes: dict[str, list[dict[str, Any]]] = {}
    active_planes: list[str] = []
    total_events = 0
    scanned_mb = 0.0
    risk_flags: list[str] = []

    for lbl, res in results:
        if not res.get("ok"):
            continue
        scanned_mb += float(res.get("scanned_mb") or 0.0)
        rows = res.get("rows") or []
        if not rows:
            continue
        planes[lbl] = rows
        active_planes.append(lbl)
        for r in rows:
            for cnt_key in ("SignIns", "TokenRefreshes", "Calls", "Events", "Operations"):
                if isinstance(r.get(cnt_key), (int, float)):
                    total_events += int(r[cnt_key])
                    break
        if lbl == "AADUserRiskEvents":
            risk_flags.append(f"{len(rows)} Entra Identity Protection risk event(s) observed")
        if lbl == "CloudAppEvents" and any(int(r.get("AnonProxy") or 0) > 0 for r in rows):
            risk_flags.append("Anonymous proxy / Tor / VPN session observed in CloudAppEvents")
        if lbl == "OfficeActivity" and any(
            str(r.get("Operation") or "") in ("New-InboxRule", "Set-InboxRule", "Add-MailboxPermission", "Set-Mailbox", "MailItemsAccessed", "FileDownloaded")
            for r in rows
        ):
            risk_flags.append("Sensitive Exchange/SharePoint operation observed in OfficeActivity")
        if lbl == "AuditLogs" and any(
            any(k in str(r.get("OperationName") or "").lower() for k in ("password", "secret", "certificate", "consent", "role", "conditional access", "mfa"))
            for r in rows
        ):
            risk_flags.append("High-privilege directory/credential/consent change in Entra AuditLogs")

    wl_matches = [
        m
        for wl in wl_checks
        if wl.get("ok")
        for m in (wl.get("matches") or [])
    ]

    return {
        "ok": True,
        "workspace_id": wid,
        "principals_queried": targets,
        "platform_requested": plat,
        "active_telemetry_planes": active_planes,
        "total_correlated_events": total_events,
        "risk_highlights": risk_flags,
        "watchlist_matches": wl_matches[:15],
        "telemetry_by_table": planes,
        "scanned_mb": round(scanned_mb, 4),
        "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
    }


async def triage_email_and_saas_activity(
    target: str,
    *,
    lookback: str = "7d",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """One-call Defender for Office 365 + M365 + CloudAppEvents + Enterprise SaaS (`Salesforce`, `GitHub`, `SailPoint`) investigator."""
    started = time.perf_counter()
    wid = _resolve_wid(workspace_id)
    needle = refang_indicator(str(target or "").strip())
    if not needle:
        return {"ok": False, "workspace_id": wid, "error": "target (recipient/sender email, domain, URL, IP, or NetworkMessageId) is required."}

    _, itype = classify_indicator(needle)
    q_val = _kql_quote(needle)
    kql_lb, iso_ts = _normalize_lookback_iso(lookback, default_days=7)
    schemas = await get_workspace_schemas(wid)
    schema_map = {s["table_name"]: s for s in schemas if str(s.get("plan") or "Analytics") == "Analytics"}

    legs: list[tuple[str, str]] = []

    if "EmailEvents" in schema_map:
        if itype in ("ipv4", "ipv6"):
            ee_where = f"SenderIPv4 == {q_val} or SenderIPv6 == {q_val}"
        elif itype == "domain":
            ee_where = f"SenderFromDomain =~ {q_val} or SenderMailFromDomain =~ {q_val}"
        else:
            ee_where = (
                f"RecipientEmailAddress =~ {q_val} or SenderFromAddress =~ {q_val} "
                f"or SenderMailFromAddress =~ {q_val} or NetworkMessageId =~ {q_val} or Subject has {q_val}"
            )
        legs.append((
            "EmailEvents",
            f"EmailEvents\n| where TimeGenerated > ago({kql_lb})\n| where {ee_where}\n"
            "| project TimeGenerated, NetworkMessageId, SenderFromAddress, SenderIPv4, RecipientEmailAddress, "
            "Subject, DeliveryAction, DeliveryLocation, ThreatTypes, DetectionMethods, AttachmentCount, UrlCount\n"
            "| order by TimeGenerated desc\n| take 50",
        ))

    if "EmailUrlInfo" in schema_map and itype in ("domain", "url"):
        legs.append((
            "EmailUrlInfo",
            f"EmailUrlInfo\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where Url contains {q_val} or UrlDomain =~ {q_val}\n"
            "| summarize Messages=dcount(NetworkMessageId), SampleUrls=make_set(Url, 10), SampleMsgIds=make_set(NetworkMessageId, 10) by UrlDomain\n| take 25",
        ))

    if "UrlClickEvents" in schema_map:
        uc_where = (
            f"IPAddress == {q_val}" if itype in ("ipv4", "ipv6")
            else (f"Url contains {q_val}" if itype in ("domain", "url") else f"AccountUpn =~ {q_val} or NetworkMessageId =~ {q_val}")
        )
        legs.append((
            "UrlClickEvents",
            f"UrlClickEvents\n| where TimeGenerated > ago({kql_lb})\n| where {uc_where}\n"
            "| project TimeGenerated, AccountUpn, ActionType, Url, IPAddress, NetworkMessageId, IsClickedThrough\n"
            "| order by TimeGenerated desc\n| take 40",
        ))

    if "EmailPostDeliveryEvents" in schema_map and itype not in ("ipv4", "ipv6"):
        legs.append((
            "EmailPostDeliveryEvents",
            f"EmailPostDeliveryEvents\n| where TimeGenerated > ago({kql_lb})\n"
            f"| where RecipientEmailAddress =~ {q_val} or NetworkMessageId =~ {q_val}\n"
            "| project TimeGenerated, ActionType, ActionResult, ActionTrigger, RecipientEmailAddress, NetworkMessageId\n"
            "| order by TimeGenerated desc\n| take 30",
        ))

    # M365 OfficeActivity (Exchange, SharePoint, OneDrive, Teams)
    if itype in ("ipv4", "ipv6"):
        oa_where = f'ClientIP == {q_val} or ClientIP startswith strcat({q_val}, ":")'
    else:
        oa_where = f"UserId =~ {q_val} or OfficeObjectId contains {q_val}"
    legs.append((
        "OfficeActivity",
        f"OfficeActivity\n| where TimeGenerated > ago({kql_lb})\n| where {oa_where}\n"
        "| summarize Events=count(), ClientIPs=make_set(ClientIP, 8), SampleTargets=make_set(OfficeObjectId, 5), "
        "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by UserId, OfficeWorkload, Operation\n"
        "| order by Events desc\n| take 35",
    ))

    # Defender for Cloud Apps (MCAS)
    if "CloudAppEvents" in schema_map:
        ca_where = (
            f"IPAddress == {q_val}" if itype in ("ipv4", "ipv6")
            else f"AccountDisplayName =~ {q_val} or AccountId =~ {q_val} or ObjectName contains {q_val} or RawEventData has {q_val}"
        )
        legs.append((
            "CloudAppEvents",
            f"CloudAppEvents\n| where TimeGenerated > ago({kql_lb})\n| where {ca_where}\n"
            "| summarize Events=count(), IPs=make_set(IPAddress, 8), Objects=make_set(ObjectName, 6), "
            "AnonProxy=countif(IsAnonymousProxy == true) by Application, ActionType, AccountDisplayName\n"
            "| order by Events desc\n| take 30",
        ))

    # Enterprise SaaS _CL tables (Salesforce, GitHub, SailPoint) when populated
    if "SalesforceServiceCloudV3_CL" in schema_map:
        sf_where = (
            f"SourceIp == {q_val} or ClientIp == {q_val} or SrcIpAddr == {q_val}" if itype in ("ipv4", "ipv6")
            else f"UserName =~ {q_val}"
        )
        legs.append((
            "SalesforceServiceCloudV3_CL",
            f"SalesforceServiceCloudV3_CL\n| where TimeGenerated > ago({kql_lb})\n| where {sf_where}\n"
            "| summarize Events=count() by UserName=tostring(column_ifexists('UserName', '')), SourceIp=tostring(column_ifexists('SourceIp', ''))\n| take 20",
        ))
    if "GitHubAuditLogsV2_CL" in schema_map:
        gh_where = f"ActorIp == {q_val}" if itype in ("ipv4", "ipv6") else f"Actor =~ {q_val} or Email =~ {q_val} or Repo has {q_val}"
        legs.append((
            "GitHubAuditLogsV2_CL",
            f"GitHubAuditLogsV2_CL\n| where TimeGenerated > ago({kql_lb})\n| where {gh_where}\n"
            "| summarize Events=count(), Repos=make_set(Repo, 8), IPs=make_set(ActorIp, 5) by Actor, Action\n| take 20",
        ))

    sem = asyncio.Semaphore(5)

    async def _run(lbl: str, q: str) -> tuple[str, dict[str, Any]]:
        async with sem:
            return lbl, await execute_guarded_kql(
                q, workspace_id=wid, timespan=iso_ts, max_rows=50, allow_paid_scan=False, purpose=f"Email/SaaS triage ({lbl})"
            )

    results = await asyncio.gather(*(_run(lbl, q) for lbl, q in legs))
    findings_by_table: dict[str, list[dict[str, Any]]] = {}
    scanned_mb = 0.0
    clicked_through_users: list[str] = []
    suspicious_mail_rules: list[dict[str, Any]] = []

    for lbl, res in results:
        if not res.get("ok"):
            continue
        scanned_mb += float(res.get("scanned_mb") or 0.0)
        rows = res.get("rows") or []
        if not rows:
            continue
        findings_by_table[lbl] = rows
        if lbl == "UrlClickEvents":
            for r in rows:
                upn = str(r.get("AccountUpn") or "")
                if upn and (r.get("IsClickedThrough") or "allow" in str(r.get("ActionType") or "").lower()):
                    if upn not in clicked_through_users:
                        clicked_through_users.append(upn)
        if lbl == "OfficeActivity":
            for r in rows:
                if str(r.get("Operation") or "") in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Add-MailboxPermission", "Set-Mailbox"):
                    suspicious_mail_rules.append(r)

    return {
        "ok": True,
        "workspace_id": wid,
        "target": needle,
        "indicator_type": itype,
        "lookback": lookback,
        "tables_matched": list(findings_by_table.keys()),
        "clicked_through_users": clicked_through_users,
        "suspicious_mailbox_persistence": suspicious_mail_rules,
        "telemetry_by_table": findings_by_table,
        "scanned_mb": round(scanned_mb, 4),
        "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
    }


async def triage_enterprise_edr_and_erp(
    target: str = "",
    *,
    workspace_id: str | None = None,
    lookback: str = "7d",
) -> dict[str, Any]:
    """Read-only compound triage across SAP (`SAPBTPAuditLog_CL`), SailPoint, and SentinelOne EDR."""
    started = time.perf_counter()
    wid = _resolve_wid(workspace_id)
    kql_lb, iso_ts = _normalize_lookback_iso(lookback, default_days=7)
    needle = refang_indicator(target or "").strip()
    q_needle = _kql_quote(needle) if needle else ""

    schemas = await get_workspace_schemas(wid)
    known = {s["table_name"] for s in schemas}

    legs: list[tuple[str, str]] = []
    if "SAPBTPAuditLog_CL" in known:
        filt = f" and (SAPUser_s has {q_needle} or TerminalIp_s has {q_needle} or TransactionCode_s has {q_needle})" if needle else ""
        legs.append(("SAPBTPAuditLog_CL", f"SAPBTPAuditLog_CL\n| where TimeGenerated > ago({kql_lb}){filt}\n| take 30"))
    if "SailPointISC_Events_CL" in known:
        filt = f" and (ActorName_s has {q_needle} or TargetUpn_s has {q_needle} or SourceIp_s has {q_needle})" if needle else ""
        legs.append(("SailPointISC_Events_CL", f"SailPointISC_Events_CL\n| where TimeGenerated > ago({kql_lb}){filt}\n| take 30"))
    if "SentinelOneThreats_CL" in known:
        filt = f" and (AgentComputerName_s has {q_needle} or Sha256_s has {q_needle})" if needle else ""
        legs.append(("SentinelOneThreats_CL", f"SentinelOneThreats_CL\n| where TimeGenerated > ago({kql_lb}){filt}\n| take 30"))

    sem = asyncio.Semaphore(4)

    async def _run(lbl: str, q: str) -> tuple[str, dict[str, Any]]:
        async with sem:
            return lbl, await execute_guarded_kql(q, workspace_id=wid, timespan=iso_ts, max_rows=30, purpose=f"Enterprise EDR/ERP sweep ({lbl})")

    results = await asyncio.gather(*(_run(l, q) for l, q in legs))
    hits: dict[str, list[dict[str, Any]]] = {}
    total_mb = 0.0
    for lbl, res in results:
        if res.get("ok") and res.get("rows"):
            hits[lbl] = _scrub(res["rows"])
        total_mb += float(res.get("scanned_mb") or 0.0)

    return {
        "ok": True,
        "workspace_id": wid,
        "target": needle or "*",
        "tables_checked": [l for l, _ in legs],
        "tables_matched": list(hits.keys()),
        "findings_by_table": hits,
        "scanned_mb": round(total_mb, 4),
        "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
    }


async def audit_control_plane_ueba_and_functions(
    *,
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Read-only MCP summary of `SentinelHealth` failures, UEBA/Anomalies risk, SOC Optimization, and Custom KQL Functions."""
    from app.health.service import get_control_plane_health
    from app.sentinel_ops.service import list_native_hunting_and_functions
    from app.ueba.service import get_entity_risk_leaderboard

    wid = _resolve_wid(workspace_id)
    async with SessionLocal() as db:
        cp_health = await get_control_plane_health(db, workspace_id=wid, lookback_days=7)
        ueba_lb = await get_entity_risk_leaderboard(db, workspace_id=wid, lookback_days=7)
    native_hf = await list_native_hunting_and_functions(wid)
    return {
        "ok": True,
        "workspace_id": wid,
        "control_plane_health": {
            "hard_failure_events": cp_health.get("hard_failure_events", 0),
            "failing_rules_count": cp_health.get("failing_rules_count", 0),
            "failing_connectors_count": cp_health.get("failing_connectors_count", 0),
            "top_failures": (cp_health.get("failures") or [])[:10],
        },
        "ueba_and_anomalies": {
            "critical_entities_count": ueba_lb.get("critical_entities_count", 0),
            "top_risky_entities": (ueba_lb.get("entities") or [])[:10],
        },
        "custom_kql_functions_count": native_hf.get("kql_functions_count", 0),
        "custom_kql_functions": [
            {"alias": f.get("function_alias"), "category": f.get("category"), "display_name": f.get("display_name")}
            for f in (native_hf.get("kql_functions") or [])[:40]
        ],
        "bookmarks_count": native_hf.get("bookmarks_count", 0),
    }

