"""Connector Health & Silent Log Source anomaly radar (`Usage` + `Heartbeat` + `AWSCloudTrail`)."""
from __future__ import annotations

import asyncio
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.demo_catalog import DEMO_WORKSPACE_ID
from app.models import AuditLog, ConnectorHealthRun
from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.registry import resolve_workspace

CORE_CONNECTOR_TABLES: tuple[tuple[str, str, str, float], ...] = (
    ("SigninLogs", "Microsoft Entra ID SigninLogs", "entra", 8.0),
    ("DeviceProcessEvents", "Microsoft Defender for Endpoint", "defender_xdr", 8.0),
    ("CommonSecurityLog", "CEF / Perimeter Firewall & WAF", "syslog_cef", 8.0),
    ("OfficeActivity", "Microsoft 365 Unified Audit (Exchange/SharePoint/Teams)", "m365", 8.0),
    ("EmailEvents", "Microsoft Defender for Office 365 Email", "defender_xdr", 8.0),
    ("CloudAppEvents", "Microsoft Defender for Cloud Apps (MCAS)", "m365", 8.0),
    ("AzureActivity", "Azure Resource Manager Control Plane", "azure", 12.0),
    ("AZFWNetworkRule", "Azure Firewall Network Rules", "azure", 8.0),
    ("AWSVPCFlow", "AWS VPC Flow Logs (S3/SQS)", "aws", 8.0),
    ("AWSCloudTrail", "AWS CloudTrail Multi-Account", "aws", 8.0),
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _compute_anomaly_zscore(series_values: list[float]) -> tuple[float, float]:
    """Return ``(baseline_mean, latest_zscore)`` comparing latest point against prior baseline."""
    if len(series_values) < 4:
        mean_v = sum(series_values) / len(series_values) if series_values else 0.0
        return round(mean_v, 2), 0.0
    baseline = series_values[:-1]
    latest = series_values[-1]
    mean_b = sum(baseline) / float(len(baseline))
    variance = sum((v - mean_b) ** 2 for v in baseline) / float(len(baseline))
    std_b = math.sqrt(variance)
    if std_b < 1e-6:
        if mean_b > 5.0 and latest <= 0.01:
            return round(mean_b, 2), -10.0
        return round(mean_b, 2), 0.0
    z = (latest - mean_b) / std_b
    return round(mean_b, 2), round(z, 2)


def _diagnosis_for_source(
    source_kind: str,
    name: str,
    category: str = "",
    hours_silent: float = 0.0,
) -> tuple[str, str]:
    cat_low = category.lower()
    name_low = name.lower()
    if source_kind == "forwarder" or "syslog" in cat_low or "asa" in name_low or "cef" in cat_low:
        return (
            f"{category or 'Syslog / AMA Forwarder'} '{name}' stopped emitting Heartbeat and CEF/Syslog frames "
            f"~{round(hours_silent, 1)}h ago — commonly caused by a crashed azuremonitoragent/rsyslog daemon, "
            "expired TLS client certificate, or blocked TCP/443 egress to *.ods.opinsights.azure.com.",
            f"SSH to '{name}', run `systemctl status azuremonitoragent rsyslog`, verify local disk space on `/var/opt/microsoft`, "
            "and confirm the Data Collection Rule (DCR) association is still intact in Azure Monitor.",
        )
    if source_kind == "aws_account" or name_low.startswith("aws"):
        return (
            f"AWS S3/SQS connector '{name}' has ingested 0 events for ~{round(hours_silent, 1)}h — likely due to an "
            "IAM OIDC/AssumeRole trust policy change, KMS key permission revocation, or SQS dead-letter queue stall.",
            "Verify the Sentinel AWS AssumeRole ARN trust policy, S3 bucket EventBridge/SQS notification delivery, "
            "and KMS `kms:Decrypt` permissions on the CloudTrail/VPC Flow S3 bucket.",
        )
    if source_kind == "azure_subscription" or "azure subscription" in name_low:
        return (
            f"Azure Subscription '{name}' stopped emitting AzureActivity control-plane events ~{round(hours_silent, 1)}h ago — "
            "Activity Log Diagnostic Settings or Azure Policy assignment may have been detached.",
            "Open Azure Monitor -> Activity log -> Export Activity Logs and verify the subscription still routes Administrative/Security/Policy categories to this workspace.",
        )
    if source_kind == "m365_workload" or "office" in name_low or "m365" in name_low:
        return (
            f"Microsoft 365 workload '{name}' has emitted 0 OfficeActivity audit events for ~{round(hours_silent, 1)}h.",
            "Check the Microsoft Sentinel Microsoft 365 data connector and Purview Unified Audit Log ingestion status.",
        )
    if source_kind == "cef_vendor":
        return (
            f"CEF appliance vendor feed '{name}' stopped delivering CommonSecurityLog events ~{round(hours_silent, 1)}h ago.",
            "Verify firewall/WAF syslog forwarding target IPs, AMA CEF Data Collection Rule stream health, and rsyslog/syslog-ng listener status.",
        )
    if "signin" in name_low or "audit" in name_low or "aad" in name_low:
        return (
            f"Entra ID diagnostic stream '{name}' has been silent for ~{round(hours_silent, 1)}h — tenant Diagnostic Settings "
            "export or Sentinel Entra ID connector authorization may have been removed.",
            "Open Entra ID -> Diagnostic settings and verify SigninLogs / AuditLogs remain routed to this Log Analytics workspace.",
        )
    return (
        f"Log source '{name}' flatlined ~{round(hours_silent, 1)}h ago relative to its historical ingestion baseline.",
        f"Check the Microsoft Sentinel Data Connectors blade for '{name}' and inspect `Operation` table ingestion errors.",
    )


def _normalize_connector_entry(raw: dict[str, Any]) -> dict[str, Any]:
    c = dict(raw)
    spark_raw = c.get("sparkline")
    hourly_vals: list[float] = []
    if isinstance(c.get("hourly_mb_sparkline"), list) and c["hourly_mb_sparkline"]:
        hourly_vals = [round(float(v or 0.0), 2) for v in c["hourly_mb_sparkline"] if isinstance(v, (int, float))]
    elif isinstance(spark_raw, list):
        for pt in spark_raw:
            if isinstance(pt, (int, float)):
                hourly_vals.append(round(float(pt), 2))
            elif isinstance(pt, dict):
                if pt.get("mb") is not None:
                    hourly_vals.append(round(float(pt["mb"] or 0.0), 2))
                elif pt.get("heartbeats") is not None:
                    hourly_vals.append(round(float(pt["heartbeats"] or 0.0), 2))
    c["hourly_mb_sparkline"] = hourly_vals
    c["last_seen_utc"] = str(c.get("last_seen_utc") or c.get("last_event_utc") or "")
    c["hours_silent"] = round(float(c.get("hours_silent") or 0.0), 2)
    c["anomaly_score"] = round(float(c.get("anomaly_score") or 0.0), 2)
    src_type = str(c.get("source_type") or "table")
    c["source_type"] = src_type
    c["series_unit"] = (
        "beats_per_hour"
        if src_type == "forwarder"
        else ("events_7d" if src_type in ("aws_account", "azure_subscription", "m365_workload", "cef_vendor") else "mb_per_day")
    )
    if not c.get("detail"):
        if c.get("probable_cause"):
            c["detail"] = str(c["probable_cause"])
        elif src_type == "forwarder":
            hb_48 = int(c.get("heartbeats_48h") or 0)
            act_h = int(c.get("active_hours_48h") or 0)
            rate_part = f" · ~{round(hb_48 / max(1, act_h), 1)} beats/h ({act_h}h active)" if hb_48 > 0 else ""
            c["detail"] = f"{c.get('category') or 'Log Forwarder'} ({c.get('os_type') or c.get('computer_ip') or 'agent'}){rate_part}"
        elif src_type == "aws_account":
            c["detail"] = f"7d CloudTrail events: {int(c.get('events_7d') or 0):,}"
        else:
            base_mb = float(c.get("baseline_daily_mb") or 0.0)
            vol_str = f"{base_mb / 1024.0:,.1f} GB/d" if base_mb >= 1024.0 else f"{base_mb:,.1f} MB/d"
            c["detail"] = f"Baseline {vol_str} · EPS {float(c.get('current_eps') or 0.0):,.2f}"
    return c


def _normalize_silent_source(raw: dict[str, Any]) -> dict[str, Any]:
    s = dict(raw)
    name = str(s.get("source_name") or s.get("name") or s.get("table_name") or "Unknown Source")
    s["source_name"] = name
    s.setdefault("name", name)
    s["table_name"] = str(s.get("table_name") or s.get("table") or "")
    s["hours_silent"] = round(float(s.get("hours_silent") or 0.0), 2)
    s["last_seen_utc"] = str(s.get("last_seen_utc") or s.get("last_event_utc") or "")
    s["probable_cause"] = str(s.get("probable_cause") or s.get("detail") or "")
    s["recommended_fix"] = str(s.get("recommended_fix") or "")
    return s


def _is_legacy_truncated_table(raw: dict[str, Any], checked_at: datetime | None) -> bool:
    if raw.get("source_type") != "table" or checked_at is None:
        return False
    spark = raw.get("sparkline")
    if not isinstance(spark, list) or not spark or not isinstance(spark[-1], dict):
        return False
    last_day = str(spark[-1].get("timestamp") or "")[:10]
    last_dt = to_utc_datetime(last_day)
    chk_dt = to_utc_datetime(checked_at)
    if last_dt is None or chk_dt is None:
        return False
    return (chk_dt - last_dt).days >= 3


def _serialize_health_run(row: ConnectorHealthRun) -> dict[str, Any]:
    raw_connectors = [
        c
        for c in (row.connectors_json or [])
        if isinstance(c, dict)
        and not (c.get("source_type") == "forwarder" and float(c.get("hours_silent") or 0.0) > 48.0)
    ]
    connectors: list[dict[str, Any]] = []
    for raw_c in raw_connectors:
        norm_c = _normalize_connector_entry(raw_c)
        if str(norm_c.get("status") or "").lower() == "silent" and _is_legacy_truncated_table(raw_c, row.checked_at):
            norm_c["status"] = "healthy"
            norm_c["hours_silent"] = 0.0
        connectors.append(norm_c)

    silent_sources = [
        _normalize_silent_source(s)
        for s in (row.silent_sources_json or [])
        if isinstance(s, dict)
        and not (s.get("source_type") == "forwarder" and float(s.get("hours_silent") or 0.0) > 48.0)
        and not _is_legacy_truncated_table(s, row.checked_at)
    ]

    # Ensure every silent_source also appears in connectors so filter pills & KPI totals sum identically
    existing_conn_keys = {
        (str(c.get("source_type") or "table"), str(c.get("id") or c.get("name") or "").lower())
        for c in connectors
    }
    missing_silent_conns: list[dict[str, Any]] = []
    for s in silent_sources:
        s_type = str(s.get("source_type") or "table")
        s_key = str(s.get("id") or s.get("source_name") or s.get("table_name") or "").lower()
        if (s_type, s_key) not in existing_conn_keys:
            existing_conn_keys.add((s_type, s_key))
            missing_silent_conns.append(
                _normalize_connector_entry(
                    {
                        "id": s.get("id") or s.get("source_name") or s.get("table_name"),
                        "name": s.get("source_name") or s.get("name") or s.get("table_name"),
                        "table_name": s.get("table_name") or s.get("source_name") or "",
                        "connector_family": "custom_table" if s_type == "table" else s_type,
                        "source_type": s_type,
                        "status": "silent",
                        "last_seen_utc": s.get("last_seen_utc") or "",
                        "hours_silent": s.get("hours_silent") or 24.0,
                        "anomaly_score": s.get("anomaly_score") or -3.0,
                        "sparkline": s.get("sparkline") or [],
                        "detail": s.get("detail") or s.get("probable_cause") or "",
                        "probable_cause": s.get("probable_cause") or "",
                        "recommended_fix": s.get("recommended_fix") or "",
                    }
                )
            )
    if missing_silent_conns:
        connectors = missing_silent_conns + connectors

    healthy_n = sum(1 for c in connectors if str(c.get("status") or "").lower() in ("healthy", "ok", "connected"))
    degraded_n = sum(1 for c in connectors if str(c.get("status") or "").lower() in ("warning", "degraded"))
    silent_n = max(
        len(silent_sources),
        sum(1 for c in connectors if str(c.get("status") or "").lower() == "silent"),
    )
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "workspace_id": row.workspace_id,
        "checked_at": _iso(row.checked_at),
        "total_connectors": len(connectors),
        "healthy_count": healthy_n,
        "degraded_count": degraded_n,
        "silent_count": silent_n,
        "connectors": connectors,
        "silent_sources": silent_sources,
    }


async def check_connector_health(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    actor_id: str = "",
) -> dict[str, Any]:
    """Analyze `Usage` series, `Heartbeat` forwarder freshness, and `AWSCloudTrail` account freshness."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    now_utc = _now()
    schemas = await get_workspace_schemas(wid, db=db)
    schema_by_low = {s["table_name"].lower(): s for s in schemas}

    def _is_analytics_present(tname: str) -> bool:
        if is_demo or not schema_by_low:
            return True
        meta = schema_by_low.get(tname.lower())
        return bool(meta and str(meta.get("plan") or "Analytics") == "Analytics")

    core_table_literals = ", ".join(f'"{t[0]}"' for t in CORE_CONNECTOR_TABLES)
    core_usage_kql = (
        "Usage\n"
        "| where TimeGenerated > ago(14d)\n"
        f"| where DataType in ({core_table_literals})\n"
        "| summarize DailyMB = sum(Quantity) by Day = bin(TimeGenerated, 1d), DataType\n"
        "| order by Day asc"
    )
    other_usage_kql = (
        "Usage\n"
        "| where TimeGenerated > ago(8d) and IsBillable == true\n"
        f"| where DataType !in ({core_table_literals})\n"
        "| summarize DailyMB = sum(Quantity) by Day = bin(TimeGenerated, 1d), DataType\n"
        "| order by Day desc"
    )
    hb_where_clause = (
        '| where OSType =~ "Linux" or Category has_any ("Syslog", "Forwarder", "CEF", "Direct")\n'
        if is_demo
        else '| where (OSType =~ "Linux" or Category has_any ("Syslog", "Forwarder", "CEF")) and ActiveHours >= 18\n'
    )
    hb_summary_kql = (
        "Heartbeat\n"
        "| where TimeGenerated > ago(48h)\n"
        "| summarize LastHeartbeat = max(TimeGenerated), Heartbeats = count(), "
        "ActiveHours = dcount(bin(TimeGenerated, 1h)), "
        "ComputerIP = take_any(ComputerIP), OSType = take_any(OSType), "
        "Category = take_any(Category), Version = take_any(Version) by Computer\n"
        f"{hb_where_clause}"
        "| order by LastHeartbeat asc"
    )
    ct_accounts_kql = (
        "AWSCloudTrail\n"
        "| where TimeGenerated > ago(7d)\n"
        "| summarize LastEvent = max(TimeGenerated), Events = count() by RecipientAccountId"
    )
    fresh_tables = [t[0] for t in CORE_CONNECTOR_TABLES if _is_analytics_present(t[0])]
    freshness_kql = (
        "union isfuzzy=true\n"
        + ",\n".join(
            f'({t} | where TimeGenerated > ago(48h) | summarize LastEvent = max(TimeGenerated) by TableName = "{t}")'
            for t in fresh_tables
        )
        if fresh_tables
        else ""
    )

    # Sequential execution on the shared AsyncSession avoids concurrent session state conflicts
    core_usage_res = await execute_guarded_kql(
        core_usage_kql, workspace_id=wid, timespan="P14D", max_rows=200, purpose="Connector health core 14d Usage series", db=db
    )
    other_usage_res = await execute_guarded_kql(
        other_usage_kql, workspace_id=wid, timespan="P8D", max_rows=500, purpose="Connector health non-core Usage series", db=db
    )
    hb_res = (
        await execute_guarded_kql(
            hb_summary_kql, workspace_id=wid, timespan="P2D", max_rows=100, purpose="Forwarder Heartbeat freshness", db=db
        )
        if _is_analytics_present("Heartbeat")
        else {"ok": True, "rows": []}
    )
    top_hb_computers = [
        str(r.get("Computer") or "").strip()
        for r in (hb_res.get("rows") or [])[:20]
        if str(r.get("Computer") or "").strip()
    ]
    if _is_analytics_present("Heartbeat") and top_hb_computers:
        comp_literals = ", ".join(f'"{c.replace(chr(34), "")}"' for c in top_hb_computers)
        scoped_hb_hourly_kql = (
            "Heartbeat\n"
            "| where TimeGenerated > ago(25h)\n"
            f"| where Computer in ({comp_literals})\n"
            "| summarize Beats = count() by Hour = bin(TimeGenerated, 1h), Computer\n"
            "| order by Hour desc"
        )
        hb_hourly_res = await execute_guarded_kql(
            scoped_hb_hourly_kql,
            workspace_id=wid,
            timespan="P2D",
            max_rows=500,
            purpose="Forwarder 24h Heartbeat sparkline",
            db=db,
        )
    else:
        hb_hourly_res = {"ok": True, "rows": []}
    ct_res = (
        await execute_guarded_kql(
            ct_accounts_kql, workspace_id=wid, timespan="P7D", max_rows=50, purpose="AWSCloudTrail account freshness", db=db
        )
        if _is_analytics_present("AWSCloudTrail")
        else {"ok": True, "rows": []}
    )
    az_sub_res = (
        await execute_guarded_kql(
            "AzureActivity\n| where TimeGenerated > ago(7d)\n| where isnotempty(SubscriptionId)\n| summarize LastEvent = max(TimeGenerated), Events = count() by SubscriptionId\n| take 40",
            workspace_id=wid,
            timespan="P7D",
            max_rows=40,
            purpose="AzureActivity subscription freshness",
            db=db,
        )
        if not is_demo
        else {"ok": True, "rows": []}
    )
    m365_wl_res = (
        await execute_guarded_kql(
            "OfficeActivity\n| where TimeGenerated > ago(7d)\n| where isnotempty(OfficeWorkload)\n| summarize LastEvent = max(TimeGenerated), Events = count() by OfficeWorkload\n| take 20",
            workspace_id=wid,
            timespan="P7D",
            max_rows=20,
            purpose="OfficeActivity M365 workload freshness",
            db=db,
        )
        if not is_demo
        else {"ok": True, "rows": []}
    )
    cef_vendor_res = (
        await execute_guarded_kql(
            "CommonSecurityLog\n| where TimeGenerated > ago(24h)\n| where isnotempty(DeviceVendor)\n| summarize LastEvent = max(TimeGenerated), Events = count() by DeviceVendor, DeviceProduct\n| top 15 by Events desc",
            workspace_id=wid,
            timespan="P1D",
            max_rows=15,
            purpose="CommonSecurityLog vendor feed freshness",
            db=db,
        )
        if (not is_demo and _is_analytics_present("CommonSecurityLog"))
        else {"ok": True, "rows": []}
    )
    fresh_res = (
        await execute_guarded_kql(
            freshness_kql, workspace_id=wid, timespan="P2D", max_rows=20, purpose="Core table event freshness", db=db
        )
        if freshness_kql
        else {"ok": True, "rows": []}
    )
    usage_ok = bool(core_usage_res.get("ok") or other_usage_res.get("ok"))
    if not usage_ok and not hb_res.get("ok") and not fresh_res.get("ok"):
        raise HTTPException(
            status_code=502,
            detail=str(
                core_usage_res.get("error")
                or fresh_res.get("error")
                or "Connector health KQL queries failed (verify workspace token/credentials are valid)."
            ),
        )
    _ = asyncio  # keep module clean

    # 1. Organize Usage daily series per DataType (combining core 14d + non-core 8d without row-cap cutoff)
    usage_by_table: dict[str, dict[str, float]] = {}
    core_days_set: set[str] = set()
    other_days_set: set[str] = set()
    for r in core_usage_res.get("rows") or []:
        dtype = str(r.get("DataType") or "").strip()
        if not dtype:
            continue
        dt_d = to_utc_datetime(r.get("Day"))
        d_key = dt_d.strftime("%Y-%m-%d") if dt_d else str(r.get("Day") or "")[:10]
        mb_v = float(r.get("DailyMB") or 0.0)
        if d_key:
            core_days_set.add(d_key)
            usage_by_table.setdefault(dtype, {})[d_key] = usage_by_table.get(dtype, {}).get(d_key, 0.0) + mb_v

    for r in other_usage_res.get("rows") or []:
        dtype = str(r.get("DataType") or "").strip()
        if not dtype:
            continue
        dt_d = to_utc_datetime(r.get("Day"))
        d_key = dt_d.strftime("%Y-%m-%d") if dt_d else str(r.get("Day") or "")[:10]
        mb_v = float(r.get("DailyMB") or 0.0)
        if d_key:
            other_days_set.add(d_key)
            usage_by_table.setdefault(dtype, {})[d_key] = usage_by_table.get(dtype, {}).get(d_key, 0.0) + mb_v

    today_utc_key = now_utc.strftime("%Y-%m-%d")
    sorted_days = sorted(core_days_set | other_days_set)
    if not sorted_days:
        sorted_days = [(now_utc - timedelta(days=offset)).strftime("%Y-%m-%d") for offset in range(13, -1, -1)]
    # Exclude incomplete current UTC day from Z-score drop detection on live workspaces
    eval_days_core = [d for d in sorted_days if is_demo or d < today_utc_key] or sorted_days
    other_sorted = sorted(other_days_set) if other_days_set else sorted_days[-7:]
    if len(other_usage_res.get("rows") or []) >= 500 and len(other_sorted) > 2:
        other_sorted = other_sorted[1:]
    eval_days_other = [d for d in other_sorted if is_demo or d < today_utc_key] or other_sorted

    fresh_by_table: dict[str, dict[str, Any]] = {
        str(r.get("TableName") or ""): r for r in (fresh_res.get("rows") or [])
    }

    connectors: list[dict[str, Any]] = []
    silent_sources: list[dict[str, Any]] = []

    # 2. Evaluate Core Telemetry Tables (AWSVPCFlow, AWSCloudTrail, SigninLogs, DeviceProcessEvents, CommonSecurityLog)
    core_names = {t[0] for t in CORE_CONNECTOR_TABLES}
    for tbl_name, display_label, family, silent_threshold_h in CORE_CONNECTOR_TABLES:
        if not is_demo and schema_by_low and tbl_name.lower() not in schema_by_low:
            continue
        day_map = usage_by_table.get(tbl_name, {})
        sparkline: list[dict[str, Any]] = []
        for d_key in sorted_days:
            mb_val = round(float(day_map.get(d_key, 0.0)), 2)
            eps_val = round(((mb_val * 1024.0 * 1024.0) / 512.0) / 86400.0, 2)
            sparkline.append({"timestamp": d_key, "mb": mb_val, "eps": eps_val})

        mb_eval = [round(float(day_map.get(d, 0.0)), 2) for d in eval_days_core]
        baseline_mb, z_score = _compute_anomaly_zscore(mb_eval)
        was_probed = tbl_name in fresh_tables
        fr = fresh_by_table.get(tbl_name) or {}
        last_dt = to_utc_datetime(fr.get("LastEvent"))
        if last_dt is not None:
            hours_silent = round(max(0.0, (now_utc - last_dt).total_seconds() / 3600.0), 2)
        elif was_probed and fresh_res.get("ok") and sum(mb_eval) > 0:
            hours_silent = 48.0
        else:
            has_recent_usage = bool(day_map.get(today_utc_key, 0.0) > 0 or (mb_eval and mb_eval[-1] > 0))
            hours_silent = 0.2 if has_recent_usage else 0.0

        is_flatlined = (
            hours_silent >= silent_threshold_h
            and (last_dt is not None or (was_probed and bool(fresh_res.get("ok")) and sum(mb_eval) > 0))
        ) or (
            last_dt is None
            and baseline_mb > 5.0
            and z_score <= -2.5
            and (mb_eval[-1] if mb_eval else 0.0) <= 0.05
        )
        status = "silent" if is_flatlined else "healthy"
        prob_cause = ""
        rec_fix = ""
        if is_flatlined:
            prob_cause, rec_fix = _diagnosis_for_source("table", tbl_name, family, hours_silent)

        tbl_plan = str((schema_by_low.get(tbl_name.lower()) or {}).get("plan") or "Analytics")
        latest_complete_mb = mb_eval[-1] if mb_eval else (sparkline[-1]["mb"] if sparkline else 0.0)
        latest_eps = round(((latest_complete_mb * 1024.0 * 1024.0) / 512.0) / 86400.0, 2)
        conn_entry = {
            "id": tbl_name,
            "name": display_label,
            "table_name": tbl_name,
            "connector_family": family,
            "source_type": "table",
            "plan": tbl_plan,
            "status": status,
            "last_event_utc": _iso(last_dt) or (sparkline[-1]["timestamp"] if (sparkline and was_probed) else ""),
            "hours_silent": hours_silent,
            "baseline_daily_mb": baseline_mb,
            "latest_daily_mb": latest_complete_mb,
            "current_eps": latest_eps,
            "anomaly_score": z_score,
            "sparkline": sparkline,
            "probable_cause": prob_cause,
            "recommended_fix": rec_fix,
        }
        connectors.append(conn_entry)
        if is_flatlined:
            silent_sources.append(
                {
                    "id": tbl_name,
                    "name": display_label,
                    "table": tbl_name,
                    "table_name": tbl_name,
                    "source_type": "table",
                    "status": "silent",
                    "last_seen_utc": conn_entry["last_event_utc"],
                    "hours_silent": hours_silent,
                    "anomaly_score": z_score,
                    "detail": f"{display_label} flatlined {hours_silent}h ago (z={z_score})",
                    "probable_cause": prob_cause,
                    "recommended_fix": rec_fix,
                    "sparkline": sparkline,
                }
            )

    # Also check any non-core Usage table that abruptly flatlined to 0 MB on the latest complete day
    for dtype, day_map in usage_by_table.items():
        if dtype in core_names or dtype in ("Usage", "Heartbeat", "SecurityIncident", "SecurityAlert"):
            continue
        if len(eval_days_other) < 4:
            continue
        mb_series_other = [round(float(day_map.get(d, 0.0)), 2) for d in eval_days_other]
        baseline_mb, z_score = _compute_anomaly_zscore(mb_series_other)
        if baseline_mb > 5.0 and z_score <= -2.5 and mb_series_other[-1] <= 0.05:
            prob_cause, rec_fix = _diagnosis_for_source("table", dtype, "custom_table", 24.0)
            other_spark = [{"timestamp": d, "mb": round(float(day_map.get(d, 0.0)), 2), "eps": 0.0} for d in sorted_days]
            last_nonzero_days = [d for d in sorted_days if float(day_map.get(d, 0.0)) > 0.05]
            last_seen_day = last_nonzero_days[-1] if last_nonzero_days else sorted_days[-1]
            connectors.append(
                {
                    "id": dtype,
                    "name": dtype,
                    "table_name": dtype,
                    "connector_family": "custom_table",
                    "source_type": "table",
                    "plan": str((schema_by_low.get(dtype.lower()) or {}).get("plan") or "Analytics"),
                    "status": "silent",
                    "last_event_utc": last_seen_day,
                    "hours_silent": 24.0,
                    "baseline_daily_mb": baseline_mb,
                    "latest_daily_mb": mb_series_other[-1],
                    "current_eps": 0.0,
                    "anomaly_score": z_score,
                    "sparkline": other_spark,
                    "detail": f"Table {dtype} dropped to 0 MB (baseline {baseline_mb:,.1f} MB/day, z={z_score})",
                    "probable_cause": prob_cause,
                    "recommended_fix": rec_fix,
                }
            )
            silent_sources.append(
                {
                    "id": dtype,
                    "name": dtype,
                    "table": dtype,
                    "table_name": dtype,
                    "source_type": "table",
                    "status": "silent",
                    "last_seen_utc": last_seen_day,
                    "hours_silent": 24.0,
                    "anomaly_score": z_score,
                    "detail": f"Table {dtype} dropped to 0 MB (baseline {baseline_mb} MB/day, z={z_score})",
                    "probable_cause": prob_cause,
                    "recommended_fix": rec_fix,
                    "sparkline": other_spark,
                }
            )

    # 3. Evaluate AWSCloudTrail multi-account freshness (`RecipientAccountId`)
    for ct_row in ct_res.get("rows") or []:
        acct = str(ct_row.get("RecipientAccountId") or "").strip()
        if not acct:
            continue
        last_ct = to_utc_datetime(ct_row.get("LastEvent"))
        if last_ct is None:
            continue
        hrs = round(max(0.0, (now_utc - last_ct).total_seconds() / 3600.0), 2)
        acct_status = "silent" if hrs >= 6.0 else ("degraded" if hrs >= 3.0 else "healthy")
        prob_cause, rec_fix = ("", "")
        if acct_status != "healthy":
            prob_cause, rec_fix = _diagnosis_for_source("aws_account", f"AWS Account {acct}", "aws", hrs)
        connectors.append(
            {
                "id": f"aws-cloudtrail-{acct}",
                "name": f"AWS CloudTrail Account {acct}",
                "table_name": "AWSCloudTrail",
                "connector_family": "aws_account",
                "account_id": acct,
                "source_type": "aws_account",
                "status": acct_status,
                "last_event_utc": _iso(last_ct),
                "hours_silent": hrs,
                "events_7d": int(ct_row.get("Events") or 0),
                "sparkline": [],
                "probable_cause": prob_cause,
                "recommended_fix": rec_fix,
            }
        )
        if acct_status == "silent":
            silent_sources.append(
                {
                    "id": f"aws-cloudtrail-{acct}",
                    "name": f"AWS CloudTrail Account {acct}",
                    "table": "AWSCloudTrail",
                    "table_name": "AWSCloudTrail",
                    "account_id": acct,
                    "source_type": "aws_account",
                    "status": "silent",
                    "last_seen_utc": _iso(last_ct),
                    "hours_silent": hrs,
                    "detail": f"AWS account {acct} stopped delivering CloudTrail events {hrs}h ago",
                    "probable_cause": prob_cause,
                    "recommended_fix": rec_fix,
                    "sparkline": [],
                }
            )

    # 3b. Evaluate Azure Subscriptions (`AzureActivity`), M365 Workloads (`OfficeActivity`), and CEF Vendors (`CommonSecurityLog`)
    for az_row in az_sub_res.get("rows") or []:
        sub_id = str(az_row.get("SubscriptionId") or "").strip()
        last_az = to_utc_datetime(az_row.get("LastEvent"))
        ev_7d_az = int(az_row.get("Events") or 0)
        if not sub_id or last_az is None:
            continue
        # Skip dormant/sandbox subscriptions that only emit 1 daily Azure Policy heartbeat (<100 events/7d)
        # from generating false "silent" alerts; only flag active subscriptions (>=100 events/7d).
        hrs_az = round(max(0.0, (now_utc - last_az).total_seconds() / 3600.0), 2)
        if ev_7d_az < 100:
            if ev_7d_az < 20:
                continue
            st_az = "healthy"
        else:
            st_az = "silent" if hrs_az >= 24.0 else ("degraded" if hrs_az >= 12.0 else "healthy")
        pc_az, rf_az = _diagnosis_for_source("azure_subscription", sub_id, "azure", hrs_az) if st_az != "healthy" else ("", "")
        entry_az = {
            "id": f"azure-sub-{sub_id}",
            "name": f"Azure Subscription {sub_id[:8]}…",
            "table_name": "AzureActivity",
            "connector_family": "azure_subscription",
            "account_id": sub_id,
            "source_type": "azure_subscription",
            "status": st_az,
            "last_event_utc": _iso(last_az),
            "hours_silent": hrs_az,
            "events_7d": ev_7d_az,
            "sparkline": [],
            "probable_cause": pc_az,
            "recommended_fix": rf_az,
        }
        connectors.append(entry_az)
        if st_az == "silent":
            silent_sources.append({**entry_az, "table": "AzureActivity", "last_seen_utc": _iso(last_az), "detail": f"Azure subscription {sub_id} silent for {hrs_az}h"})

    for m365_row in m365_wl_res.get("rows") or []:
        wl_name = str(m365_row.get("OfficeWorkload") or "").strip()
        last_m365 = to_utc_datetime(m365_row.get("LastEvent"))
        if not wl_name or last_m365 is None:
            continue
        hrs_m = round(max(0.0, (now_utc - last_m365).total_seconds() / 3600.0), 2)
        st_m = "silent" if hrs_m >= 12.0 else ("degraded" if hrs_m >= 6.0 else "healthy")
        pc_m, rf_m = _diagnosis_for_source("m365_workload", wl_name, "m365", hrs_m) if st_m != "healthy" else ("", "")
        entry_m = {
            "id": f"m365-{wl_name.lower()}",
            "name": f"M365 · {wl_name}",
            "table_name": "OfficeActivity",
            "connector_family": "m365_workload",
            "account_id": wl_name,
            "source_type": "m365_workload",
            "status": st_m,
            "last_event_utc": _iso(last_m365),
            "hours_silent": hrs_m,
            "events_7d": int(m365_row.get("Events") or 0),
            "sparkline": [],
            "probable_cause": pc_m,
            "recommended_fix": rf_m,
        }
        connectors.append(entry_m)
        if st_m == "silent":
            silent_sources.append({**entry_m, "table": "OfficeActivity", "last_seen_utc": _iso(last_m365), "detail": f"M365 workload {wl_name} silent for {hrs_m}h"})

    for cef_row in cef_vendor_res.get("rows") or []:
        dv = str(cef_row.get("DeviceVendor") or "").strip()
        dp = str(cef_row.get("DeviceProduct") or "").strip()
        last_cef = to_utc_datetime(cef_row.get("LastEvent"))
        ev_24h_cef = int(cef_row.get("Events") or 0)
        if not dv or last_cef is None or ev_24h_cef < 50:
            continue
        hrs_c = round(max(0.0, (now_utc - last_cef).total_seconds() / 3600.0), 2)
        st_c = "silent" if hrs_c >= 6.0 else ("degraded" if hrs_c >= 2.0 else "healthy")
        label_c = f"CEF · {dv} {dp}".strip()
        pc_c, rf_c = _diagnosis_for_source("cef_vendor", label_c, "syslog_cef", hrs_c) if st_c != "healthy" else ("", "")
        entry_c = {
            "id": f"cef-{dv.lower()}-{dp.lower()}".replace(" ", "-"),
            "name": label_c,
            "table_name": "CommonSecurityLog",
            "connector_family": "cef_vendor",
            "account_id": f"{dv}/{dp}".strip("/"),
            "source_type": "cef_vendor",
            "status": st_c,
            "last_event_utc": _iso(last_cef),
            "hours_silent": hrs_c,
            "events_7d": int(cef_row.get("Events") or 0) * 7,
            "sparkline": [],
            "probable_cause": pc_c,
            "recommended_fix": rf_c,
        }
        connectors.append(entry_c)
        if st_c == "silent":
            silent_sources.append({**entry_c, "table": "CommonSecurityLog", "last_seen_utc": _iso(last_cef), "detail": f"{label_c} silent for {hrs_c}h"})

    # 4. Evaluate Heartbeat Log Forwarders & Agents (e.g. CiscoASA-Branch-EU silent ~19h)
    hb_hourly_map: dict[str, dict[str, int]] = {}
    for hr_row in hb_hourly_res.get("rows") or []:
        comp_name = str(hr_row.get("Computer") or "").strip()
        dt_h = to_utc_datetime(hr_row.get("Hour"))
        if comp_name and dt_h:
            h_key = dt_h.strftime("%Y-%m-%dT%H:00:00Z")
            hb_hourly_map.setdefault(comp_name, {})[h_key] = int(hr_row.get("Beats") or 0)

    hour_slots = [
        (now_utc.replace(minute=0, second=0, microsecond=0) - timedelta(hours=h)).strftime("%Y-%m-%dT%H:00:00Z")
        for h in range(23, -1, -1)
    ]

    for hb_row in hb_res.get("rows") or []:
        comp = str(hb_row.get("Computer") or "").strip()
        if not comp:
            continue
        last_hb = to_utc_datetime(hb_row.get("LastHeartbeat"))
        if last_hb is None:
            continue
        cat = str(hb_row.get("Category") or "Log Forwarder")
        cip = str(hb_row.get("ComputerIP") or "")
        os_type = str(hb_row.get("OSType") or "")
        hrs_silent = round(max(0.0, (now_utc - last_hb).total_seconds() / 3600.0), 1)
        mins_silent = round(max(0.0, (now_utc - last_hb).total_seconds() / 60.0), 1)

        comp_hours = hb_hourly_map.get(comp, {})
        hb_spark = (
            [
                {"timestamp": h_slot, "heartbeats": int(comp_hours.get(h_slot, 0)), "eps": round(int(comp_hours.get(h_slot, 0)) / 3600.0, 4)}
                for h_slot in hour_slots
            ]
            if comp_hours
            else []
        )
        hb_total_48h = int(hb_row.get("Heartbeats") or 0)
        hb_active_hrs = int(hb_row.get("ActiveHours") or 0)

        if hrs_silent >= 12.0:
            fw_status = "silent"
        elif hrs_silent >= 2.0 or mins_silent > 30.0:
            fw_status = "degraded"
        else:
            fw_status = "healthy"

        prob_cause, rec_fix = ("", "")
        if fw_status != "healthy":
            prob_cause, rec_fix = _diagnosis_for_source("forwarder", comp, cat, hrs_silent)

        connectors.append(
            {
                "id": comp,
                "name": comp,
                "computer": comp,
                "computer_ip": cip,
                "os_type": os_type,
                "category": cat,
                "table_name": "Heartbeat",
                "connector_family": "forwarder",
                "source_type": "forwarder",
                "status": fw_status,
                "last_event_utc": _iso(last_hb),
                "hours_silent": hrs_silent,
                "minutes_silent": mins_silent,
                "heartbeats_48h": hb_total_48h,
                "active_hours_48h": hb_active_hrs,
                "sparkline": hb_spark,
                "probable_cause": prob_cause,
                "recommended_fix": rec_fix,
            }
        )
        if fw_status == "silent":
            silent_sources.append(
                {
                    "id": comp,
                    "name": comp,
                    "computer": comp,
                    "computer_ip": cip,
                    "category": cat,
                    "table": comp,
                    "table_name": "Heartbeat",
                    "source_type": "forwarder",
                    "status": "silent",
                    "last_seen_utc": _iso(last_hb),
                    "hours_silent": hrs_silent,
                    "detail": f"{cat} '{comp}' ({cip}) flatlined {hrs_silent}h ago",
                    "probable_cause": prob_cause,
                    "recommended_fix": rec_fix,
                    "sparkline": hb_spark,
                }
            )

    silent_sources.sort(key=lambda s: -float(s.get("hours_silent") or 0.0))

    run = ConnectorHealthRun(
        tenant_id=tenant_id,
        workspace_id=wid,
        connectors_json=connectors,
        silent_sources_json=silent_sources,
        checked_at=now_utc,
    )
    db.add(run)
    if actor_id:
        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="connector_health.check",
                target=wid,
                metadata_json={
                    "total_connectors": len(connectors),
                    "silent_count": len(silent_sources),
                },
            )
        )
    await db.commit()
    await db.refresh(run)
    return _serialize_health_run(run)


async def get_latest_connector_health(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Return latest ``ConnectorHealthRun`` for ``workspace_id``, running check once if none exists."""
    from app.demo_catalog import is_demo_loaded

    ws = resolve_workspace(workspace_id)
    if ws is None and not workspace_id and not is_demo_loaded(tenant_id).get("loaded"):
        return {"run": None, "workspace_id": None}
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    row = (
        await db.execute(
            select(ConnectorHealthRun)
            .where(
                ConnectorHealthRun.tenant_id == tenant_id,
                ConnectorHealthRun.workspace_id == wid,
            )
            .order_by(ConnectorHealthRun.checked_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if row is not None:
        return _serialize_health_run(row)
    return await check_connector_health(db, tenant_id=tenant_id, workspace_id=wid)


def _control_plane_remediation(op_name: str, kind: str, status: str, reason: str) -> str:
    op_low = (op_name or "").lower()
    kind_low = (kind or "").lower()
    reason_low = (reason or "").lower()
    if "taxii" in kind_low or "data fetch" in op_low:
        return (
            "Verify TAXII/CCP API credentials, TLS endpoint reachability, and collection ID in Sentinel Data Connectors; "
            "expired OAuth secrets or rate-limiting silently halt indicator ingestion."
        )
    if "analytics rule" in op_low:
        if "timeout" in reason_low or "numerous attempts" in reason_low:
            return (
                "Open rule in AI KQL Rule Studio: push `where TimeGenerated` and selective string filters before `join`/`union`, "
                "or convert narrow detections to sub-minute NRT."
            )
        if status.lower() == "partialsuccess":
            return (
                "Rule executed with partial warnings (e.g., entity mapping truncation or fuzzy union missing table); "
                "inspect entityMappings and referenced `_CL` tables."
            )
        return "Inspect rule KQL syntax and workspace schema columns in AI KQL Rule Studio."
    if "automation" in op_low or "playbook" in op_low:
        return (
            "Check Sentinel Automation Rules & target Logic App state (ensure Logic App is Enabled and `Microsoft Sentinel Responder` RBAC is assigned)."
        )
    return "Inspect raw `SentinelHealth` ExtendedProperties in the KQL Workbench for error code details."


async def get_control_plane_health(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    lookback_days: int = 7,
) -> dict[str, Any]:
    """Read-only `SentinelHealth` & `SentinelAudit` control-plane failure and drift radar."""
    days = max(1, min(int(lookback_days or 7), 30))
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    schemas = await get_workspace_schemas(wid, db=db)
    known = {s["table_name"].lower() for s in schemas}

    has_health = is_demo or not known or ("sentinelhealth" in known)
    has_audit = is_demo or not known or ("sentinelaudit" in known)

    health_failures: list[dict[str, Any]] = []
    audit_events: list[dict[str, Any]] = []
    total_health_events = 0

    if has_health:
        totals_res = await execute_guarded_kql(
            f"SentinelHealth\n| where TimeGenerated > ago({days}d)\n| summarize Total=count()",
            workspace_id=wid,
            timespan=f"P{days}D",
            max_rows=5,
            purpose="SentinelHealth total event count",
            db=db,
        )
        if totals_res.get("ok") and totals_res.get("rows"):
            total_health_events = int(totals_res["rows"][0].get("Total") or 0)

        fail_kql = (
            "SentinelHealth\n"
            f"| where TimeGenerated > ago({days}d)\n"
            "| where Status !in ('Success', 'Informational')\n"
            "| summarize Failures=count(), LastFailureUtc=max(TimeGenerated), SampleReason=any(Description) "
            "by OperationName, SentinelResourceType, SentinelResourceKind, Status, SentinelResourceName\n"
            "| order by Failures desc"
        )
        fail_res = await execute_guarded_kql(
            fail_kql,
            workspace_id=wid,
            timespan=f"P{days}D",
            max_rows=100,
            purpose="SentinelHealth control-plane failure aggregation",
            db=db,
        )
        if not is_demo and not fail_res.get("ok"):
            # Fallback if SentinelResourceType column is absent in older SentinelHealth schemas
            fail_kql_compat = (
                "SentinelHealth\n"
                f"| where TimeGenerated > ago({days}d)\n"
                "| where Status !in ('Success', 'Informational')\n"
                "| summarize Failures=count(), LastFailureUtc=max(TimeGenerated), SampleReason=any(Description) "
                "by OperationName, SentinelResourceKind, Status, SentinelResourceName\n"
                "| order by Failures desc"
            )
            fail_res = await execute_guarded_kql(
                fail_kql_compat,
                workspace_id=wid,
                timespan=f"P{days}D",
                max_rows=100,
                purpose="SentinelHealth compat failure aggregation",
                db=db,
            )
        for row in fail_res.get("rows") or []:
            op_name = str(row.get("OperationName") or "").strip()
            res_kind = str(row.get("SentinelResourceKind") or "").strip()
            res_type = str(row.get("SentinelResourceType") or res_kind or "Resource").strip()
            status_val = str(row.get("Status") or "Failure").strip()
            res_name = str(row.get("SentinelResourceName") or "Unnamed Resource").strip()
            reason = str(row.get("SampleReason") or "").strip()
            cnt = int(row.get("Failures") or 0)
            last_dt = to_utc_datetime(row.get("LastFailureUtc"))
            severity = "high" if status_val.lower() == "failure" and cnt >= 5 else ("medium" if status_val.lower() == "failure" else "low")
            health_failures.append(
                {
                    "operation_name": op_name,
                    "resource_type": res_type,
                    "resource_kind": res_kind,
                    "resource_name": res_name,
                    "status": status_val,
                    "severity": severity,
                    "failure_count": cnt,
                    "last_failure_utc": _iso(last_dt),
                    "sample_reason": reason,
                    "recommended_action": _control_plane_remediation(op_name, res_kind, status_val, reason),
                    "drilldown_kql": (
                        f"SentinelHealth\n| where TimeGenerated > ago({days}d)\n"
                        f"| where SentinelResourceName == \"{res_name.replace(chr(34), '')}\" and Status !in ('Success', 'Informational')\n"
                        "| order by TimeGenerated desc\n| take 50"
                    ),
                }
            )

    if has_audit:
        audit_days = max(days, 14)
        audit_kql = (
            "SentinelAudit\n"
            f"| where TimeGenerated > ago({audit_days}d)\n"
            "| order by TimeGenerated desc\n"
            "| take 50"
        )
        audit_res = await execute_guarded_kql(
            audit_kql,
            workspace_id=wid,
            timespan=f"P{audit_days}D",
            max_rows=50,
            purpose="SentinelAudit configuration drift & tamper trail",
            db=db,
        )
        for row in audit_res.get("rows") or []:
            ts = to_utc_datetime(row.get("TimeGenerated"))
            ext = row.get("ExtendedProperties")
            if isinstance(ext, str):
                try:
                    import json as _json
                    ext = _json.loads(ext)
                except ValueError:
                    ext = {}
            orig_state = str((ext or {}).get("OriginalState") or "") if isinstance(ext, dict) else ""
            upd_state = str((ext or {}).get("UpdatedState") or "") if isinstance(ext, dict) else ""
            was_disabled = orig_state.lower() == "enabled" and upd_state.lower() == "disabled"
            audit_events.append(
                {
                    "timestamp_utc": _iso(ts),
                    "operation_name": str(row.get("OperationName") or "").strip(),
                    "resource_type": str(row.get("SentinelResourceType") or "").strip(),
                    "resource_name": str(row.get("SentinelResourceName") or "").strip(),
                    "caller": str(row.get("CallerName") or row.get("CallerIpAddress") or "System").strip(),
                    "caller_ip": str(row.get("CallerIpAddress") or "").strip(),
                    "status": str(row.get("Status") or "Success").strip(),
                    "description": str(row.get("Description") or "").strip(),
                    "rule_disabled_alert": was_disabled,
                }
            )

    hard_failures = sum(f["failure_count"] for f in health_failures if f["status"].lower() == "failure")
    failing_rules = [f for f in health_failures if "analytics rule" in f["operation_name"].lower() and f["status"].lower() == "failure"]
    failing_connectors = [f for f in health_failures if "fetch" in f["operation_name"].lower() or "connector" in f["resource_type"].lower()]
    failing_automations = [f for f in health_failures if "automation" in f["operation_name"].lower() or "playbook" in f["operation_name"].lower()]

    return {
        "workspace_id": wid,
        "lookback_days": days,
        "sentinel_health_available": has_health,
        "sentinel_audit_available": has_audit,
        "total_health_events": total_health_events,
        "hard_failure_events": hard_failures,
        "failing_rules_count": len(failing_rules),
        "failing_connectors_count": len(failing_connectors),
        "failing_automations_count": len(failing_automations),
        "disabled_rule_audit_alerts": sum(1 for a in audit_events if a["rule_disabled_alert"]),
        "failures": health_failures,
        "audit_events": audit_events,
        "checked_at": _iso(_now()),
    }

