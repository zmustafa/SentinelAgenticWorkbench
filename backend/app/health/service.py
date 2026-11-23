"""Connector Health & Silent Log Source anomaly radar (`Usage` + `Heartbeat` + `AWSCloudTrail`)."""
from __future__ import annotations

import asyncio
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.demo_catalog import DEMO_WORKSPACE_ID
from app.models import AuditLog, ConnectorHealthRun
from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.workspaces.registry import resolve_workspace

CORE_CONNECTOR_TABLES: tuple[tuple[str, str, str, float], ...] = (
    ("AWSVPCFlow", "AWS VPC Flow Logs (S3/SQS)", "aws", 8.0),
    ("AWSCloudTrail", "AWS CloudTrail Multi-Account", "aws", 8.0),
    ("SigninLogs", "Microsoft Entra ID SigninLogs", "entra", 8.0),
    ("DeviceProcessEvents", "Microsoft Defender for Endpoint", "defender_xdr", 8.0),
    ("CommonSecurityLog", "CEF / Palo Alto PAN-OS Syslog", "syslog_cef", 8.0),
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


def _serialize_health_run(row: ConnectorHealthRun) -> dict[str, Any]:
    connectors = list(row.connectors_json or [])
    silent_sources = list(row.silent_sources_json or [])
    healthy_n = sum(1 for c in connectors if str(c.get("status") or "").lower() in ("healthy", "ok", "connected"))
    degraded_n = sum(1 for c in connectors if str(c.get("status") or "").lower() in ("warning", "degraded"))
    silent_n = len(silent_sources)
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
    now_utc = _now()

    usage_kql = (
        "Usage\n"
        "| where TimeGenerated > ago(14d)\n"
        "| summarize DailyMB = sum(Quantity) by Day = bin(TimeGenerated, 1d), DataType, Solution\n"
        "| order by Day asc"
    )
    hb_summary_kql = (
        "Heartbeat\n"
        "| where TimeGenerated > ago(7d)\n"
        "| summarize LastHeartbeat = max(TimeGenerated), Heartbeats = count() "
        "by Computer, ComputerIP, OSType, Category, Version\n"
        "| order by LastHeartbeat asc"
    )
    hb_hourly_kql = (
        "Heartbeat\n"
        "| where TimeGenerated > ago(48h)\n"
        "| summarize Beats = count() by Hour = bin(TimeGenerated, 1h), Computer\n"
        "| order by Hour asc"
    )
    ct_accounts_kql = (
        "AWSCloudTrail\n"
        "| where TimeGenerated > ago(7d)\n"
        "| summarize LastEvent = max(TimeGenerated), Events = count() by RecipientAccountId"
    )
    freshness_kql = (
        "union isfuzzy=true\n"
        "(AWSVPCFlow | summarize LastEvent = max(TimeGenerated), RowCount = count() by TableName = \"AWSVPCFlow\"),\n"
        "(AWSCloudTrail | summarize LastEvent = max(TimeGenerated), RowCount = count() by TableName = \"AWSCloudTrail\"),\n"
        "(SigninLogs | summarize LastEvent = max(TimeGenerated), RowCount = count() by TableName = \"SigninLogs\"),\n"
        "(DeviceProcessEvents | summarize LastEvent = max(TimeGenerated), RowCount = count() by TableName = \"DeviceProcessEvents\"),\n"
        "(CommonSecurityLog | summarize LastEvent = max(TimeGenerated), RowCount = count() by TableName = \"CommonSecurityLog\")"
    )

    # Sequential execution on the shared AsyncSession avoids concurrent session state conflicts
    usage_res = await execute_guarded_kql(
        usage_kql, workspace_id=wid, timespan="P14D", max_rows=500, purpose="Connector health 14d Usage series", db=db
    )
    hb_res = await execute_guarded_kql(
        hb_summary_kql, workspace_id=wid, timespan="P7D", max_rows=100, purpose="Forwarder Heartbeat freshness", db=db
    )
    hb_hourly_res = await execute_guarded_kql(
        hb_hourly_kql, workspace_id=wid, timespan="P2D", max_rows=500, purpose="Forwarder 48h Heartbeat sparkline", db=db
    )
    ct_res = await execute_guarded_kql(
        ct_accounts_kql, workspace_id=wid, timespan="P7D", max_rows=50, purpose="AWSCloudTrail account freshness", db=db
    )
    fresh_res = await execute_guarded_kql(
        freshness_kql, workspace_id=wid, timespan="P7D", max_rows=20, purpose="Core table event freshness", db=db
    )
    _ = asyncio  # keep module clean

    # 1. Organize Usage 14d daily series per DataType
    usage_by_table: dict[str, dict[str, float]] = {}
    all_days_set: set[str] = set()
    for r in usage_res.get("rows") or []:
        dtype = str(r.get("DataType") or "").strip()
        if not dtype:
            continue
        dt_d = to_utc_datetime(r.get("Day"))
        d_key = dt_d.strftime("%Y-%m-%d") if dt_d else str(r.get("Day") or "")[:10]
        mb_v = float(r.get("DailyMB") or 0.0)
        if d_key:
            all_days_set.add(d_key)
            usage_by_table.setdefault(dtype, {})[d_key] = usage_by_table.get(dtype, {}).get(d_key, 0.0) + mb_v

    sorted_days = sorted(all_days_set)
    if not sorted_days:
        sorted_days = [(now_utc - timedelta(days=offset)).strftime("%Y-%m-%d") for offset in range(13, -1, -1)]

    fresh_by_table: dict[str, dict[str, Any]] = {
        str(r.get("TableName") or ""): r for r in (fresh_res.get("rows") or [])
    }

    connectors: list[dict[str, Any]] = []
    silent_sources: list[dict[str, Any]] = []

    # 2. Evaluate Core Telemetry Tables (AWSVPCFlow, AWSCloudTrail, SigninLogs, DeviceProcessEvents, CommonSecurityLog)
    core_names = {t[0] for t in CORE_CONNECTOR_TABLES}
    for tbl_name, display_label, family, silent_threshold_h in CORE_CONNECTOR_TABLES:
        day_map = usage_by_table.get(tbl_name, {})
        sparkline: list[dict[str, Any]] = []
        mb_series: list[float] = []
        for d_key in sorted_days:
            mb_val = round(float(day_map.get(d_key, 0.0)), 2)
            # Approximate average EPS from MB/day (~512 bytes/event)
            eps_val = round(((mb_val * 1024.0 * 1024.0) / 512.0) / 86400.0, 2)
            mb_series.append(mb_val)
            sparkline.append({"timestamp": d_key, "mb": mb_val, "eps": eps_val})

        baseline_mb, z_score = _compute_anomaly_zscore(mb_series)
        fr = fresh_by_table.get(tbl_name) or {}
        last_dt = to_utc_datetime(fr.get("LastEvent"))
        hours_silent = (
            round(max(0.0, (now_utc - last_dt).total_seconds() / 3600.0), 2)
            if last_dt is not None
            else (0.2 if mb_series and mb_series[-1] > 0 else 24.0)
        )

        is_flatlined = (hours_silent >= silent_threshold_h and (last_dt is not None or sum(mb_series) > 0)) or (
            baseline_mb > 5.0 and z_score <= -2.5 and (mb_series[-1] if mb_series else 0.0) <= 0.05
        )
        status = "silent" if is_flatlined else "healthy"
        prob_cause = ""
        rec_fix = ""
        if is_flatlined:
            prob_cause, rec_fix = _diagnosis_for_source("table", tbl_name, family, hours_silent)

        conn_entry = {
            "id": tbl_name,
            "name": display_label,
            "table_name": tbl_name,
            "connector_family": family,
            "source_type": "table",
            "status": status,
            "last_event_utc": _iso(last_dt) or _iso(now_utc),
            "hours_silent": hours_silent,
            "baseline_daily_mb": baseline_mb,
            "latest_daily_mb": mb_series[-1] if mb_series else 0.0,
            "current_eps": sparkline[-1]["eps"] if sparkline else 0.0,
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

    # Also check any non-core Usage table that abruptly flatlined to 0 MB on the latest day
    for dtype, day_map in usage_by_table.items():
        if dtype in core_names or dtype in ("Usage", "Heartbeat", "SecurityIncident", "SecurityAlert"):
            continue
        mb_series_other = [round(float(day_map.get(d, 0.0)), 2) for d in sorted_days]
        baseline_mb, z_score = _compute_anomaly_zscore(mb_series_other)
        if baseline_mb > 5.0 and z_score <= -2.5 and mb_series_other[-1] <= 0.05:
            prob_cause, rec_fix = _diagnosis_for_source("table", dtype, "custom_table", 24.0)
            silent_sources.append(
                {
                    "id": dtype,
                    "name": dtype,
                    "table": dtype,
                    "table_name": dtype,
                    "source_type": "table",
                    "status": "silent",
                    "last_seen_utc": sorted_days[-1],
                    "hours_silent": 24.0,
                    "anomaly_score": z_score,
                    "detail": f"Table {dtype} dropped to 0 MB (baseline {baseline_mb} MB/day, z={z_score})",
                    "probable_cause": prob_cause,
                    "recommended_fix": rec_fix,
                    "sparkline": [{"timestamp": d, "mb": float(day_map.get(d, 0.0)), "eps": 0.0} for d in sorted_days],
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
        hb_spark = [
            {"timestamp": h_slot, "heartbeats": int(comp_hours.get(h_slot, 0)), "eps": round(int(comp_hours.get(h_slot, 0)) / 3600.0, 4)}
            for h_slot in hour_slots
        ]

        if hrs_silent >= 2.0:
            fw_status = "silent"
        elif mins_silent > 30.0:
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
    ws = resolve_workspace(workspace_id)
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
