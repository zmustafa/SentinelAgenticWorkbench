"""Sentinel Ingestion FinOps profiler, Zombie Tables, Spike Forensics, and DCR KQL Wizard."""
from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.deep_agents import _is_llm_configured
from app.agent.factory import build_provider
from app.core.config import get_settings
from app.core.ingestion_pricing import (
    AUXILIARY_LOGS_USD_PER_GB,
    BASIC_LOGS_USD_PER_GB,
    BILLING_DAYS_PER_MONTH,
    DEFAULT_PAYG_USD_PER_GB,
    commitment_tier_discount,
    evaluate_commitment_tiers,
    parse_workspace_commitment_tier_gb,
    plan_rate_usd_per_gb,
)
from app.core.utils import safe_json_parse
from app.coverage.service import (
    ASIM_UNDERLYING_TABLES,
    fetch_workspace_analytics_rules,
    tokenize_rule_tables,
)
from app.demo_catalog import DEMO_WORKSPACE_ID, list_demo_hunting_queries
from app.models import AuditLog, FinOpsSnapshot
from app.sentinel_mcp.demo_kql_emulator import (
    split_top_level,
    strip_kql_comments,
    to_utc_datetime,
)
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workbooks import registry as workbook_registry
from app.workbooks.starters import STARTER_WORKBOOKS
from app.workspaces.credentials import discover_workspace_metadata_via_arm, get_workspace_arm_token
from app.workspaces.registry import resolve_workspace, upsert_workspace, workspace_arm_id

DCR_ALLOWED_OPERATORS: frozenset[str] = frozenset(
    {
        "where",
        "extend",
        "project",
        "project-away",
        "project-rename",
        "parse",
        "parse-where",
    }
)

DCR_FORBIDDEN_OPERATORS: frozenset[str] = frozenset(
    {
        "join",
        "lookup",
        "summarize",
        "union",
        "make-series",
        "evaluate",
        "mv-expand",
        "mv-apply",
        "top",
        "take",
        "limit",
        "order",
        "sort",
        "distinct",
        "count",
        "render",
        "externaldata",
        "search",
        "find",
        "scan",
        "sample",
        "invoke",
    }
)

_SYSTEM_NON_ZOMBIE_TABLES: frozenset[str] = frozenset(
    {
        "usage",
        "heartbeat",
        "securityincident",
        "securityalert",
        "watchlist",
        "threatintelindicators",
        "operation",
        "sentinelhealth",
        "sentinelaudit",
        "anomalies",
        "identityinfo",
    }
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _strip_literals(kql: str) -> str:
    out: list[str] = []
    i = 0
    n = len(kql)
    while i < n:
        ch = kql[i]
        if ch == "@" and i + 1 < n and kql[i + 1] in ('"', "'"):
            q = kql[i + 1]
            out.append("''")
            i += 2
            while i < n:
                if kql[i] == q:
                    if i + 1 < n and kql[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch in ('"', "'"):
            q = ch
            out.append("''")
            i += 1
            while i < n:
                if kql[i] == "\\":
                    i += 2
                    continue
                if kql[i] == q:
                    if i + 1 < n and kql[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


async def _fetch_saved_hunting_queries(ws: dict[str, Any] | None, wid: str) -> list[dict[str, Any]]:
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID or ws is None)
    if is_demo:
        return list_demo_hunting_queries()

    assert ws is not None
    arm_id = workspace_arm_id(ws)
    if not arm_id:
        return []
    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        return []

    url = f"https://management.azure.com{arm_id}/savedSearches"
    out: list[dict[str, Any]] = []
    from app.core.http_pool import shared_async_client

    try:
        async with shared_async_client(timeout=20.0, caller_httpx=httpx) as client:
            resp = await client.get(
                url,
                params={"api-version": "2020-08-01"},
                headers={"Authorization": f"Bearer {token}"},
            )
        if resp.status_code != 200:
            return []
        for item in (resp.json() or {}).get("value") or []:
            props = item.get("properties") or {}
            if props.get("query"):
                out.append(
                    {
                        "id": str(item.get("name") or ""),
                        "display_name": str(props.get("displayName") or item.get("name") or ""),
                        "query": str(props.get("query") or ""),
                    }
                )
    except Exception:  # noqa: BLE001
        return []
    return out


def _expand_asim_refs(tables: list[str], populated_lower: dict[str, str]) -> list[str]:
    expanded: list[str] = []
    for tbl in tables:
        low = tbl.lower()
        if low in ASIM_UNDERLYING_TABLES:
            for under in ASIM_UNDERLYING_TABLES[low]:
                if under.lower() in populated_lower and populated_lower[under.lower()] not in expanded:
                    expanded.append(populated_lower[under.lower()])
        else:
            canonical = populated_lower.get(low, tbl)
            if canonical not in expanded:
                expanded.append(canonical)
    return expanded


async def _drilldown_spike_forensics(
    db: AsyncSession,
    wid: str,
    table_name: str,
    recent_daily_gb: float,
    baseline_daily_gb: float,
) -> tuple[str, list[dict[str, Any]], str]:
    """Run table-specific KQL forensics to explain an ingestion spike and suggest a DCR filter."""
    delta_gb = round(max(0.0, recent_daily_gb - baseline_daily_gb), 2)
    ratio = round(recent_daily_gb / max(0.01, baseline_daily_gb), 2)

    if table_name == "CommonSecurityLog":
        res = await execute_guarded_kql(
            "CommonSecurityLog\n"
            "| where TimeGenerated > ago(3d)\n"
            "| summarize Events = count(), TotalSent = sum(SentBytes), TotalRecv = sum(ReceivedBytes) "
            "by Computer, DeviceVendor, Activity, DestinationPort\n"
            "| order by Events desc\n"
            "| take 5",
            workspace_id=wid,
            timespan="P3D",
            max_rows=5,
            purpose="FinOps spike drill-down on CommonSecurityLog",
            db=db,
        )
        rows = list(res.get("rows") or [])
        if rows:
            top = rows[0]
            comp = str(top.get("Computer") or "fw-dc-01")
            vendor = str(top.get("DeviceVendor") or "Firewall")
            act = str(top.get("Activity") or "allow")
            dport = top.get("DestinationPort")
            summary = (
                f"{table_name} surged {ratio}x (+{delta_gb} GB/day above {baseline_daily_gb} GB/day baseline) "
                f"driven by {vendor} forwarder '{comp}' emitting verbose '{act}' logs on UDP/TCP port {dport}."
            )
            dcr = (
                "source\n"
                f"| where not(Computer == \"{comp}\" and DestinationPort == {dport} and Activity == \"{act}\")\n"
                "| project-away RequestURL"
            )
            return summary, rows, dcr

    if table_name == "AWSVPCFlow":
        res = await execute_guarded_kql(
            "AWSVPCFlow\n"
            "| where TimeGenerated > ago(7d)\n"
            "| summarize Flows = count(), TotalBytes = sum(Bytes) by Action, InterfaceId\n"
            "| order by Flows desc\n"
            "| take 5",
            workspace_id=wid,
            timespan="P7D",
            max_rows=5,
            purpose="FinOps spike drill-down on AWSVPCFlow",
            db=db,
        )
        rows = list(res.get("rows") or [])
        summary = (
            f"{table_name} increased {ratio}x (+{delta_gb} GB/day) due to high-volume perimeter REJECT port scans."
        )
        dcr = (
            "source\n"
            "| where not(Action == \"REJECT\" and DstPortNumber in (23, 445, 1433, 3389))\n"
            "| project-away LogStatus"
        )
        return summary, rows, dcr

    summary = (
        f"{table_name} daily ingestion averaged {recent_daily_gb} GB/day over the last 3 days "
        f"({ratio}x vs {baseline_daily_gb} GB/day baseline; +{delta_gb} GB/day)."
    )
    dcr = "source\n| where isnotempty(TimeGenerated)"
    return summary, [], dcr


def _render_dcr_bicep_snippet(table_name: str, transform_kql: str, dcr_name: str = "dcr-sentinel-ingestion-filter") -> str:
    stream_name = f"Custom-{table_name}" if table_name.endswith("_CL") else f"Microsoft-{table_name}"
    single_line_kql = " ".join(line.strip() for line in (transform_kql or "").splitlines() if line.strip())
    escaped_bicep_kql = single_line_kql.replace("'", "''")
    safe_dcr_name = re.sub(r"[^A-Za-z0-9_-]+", "-", dcr_name).strip("-") or "dcr-sentinel-filter"
    return (
        f"param dcrName string = '{safe_dcr_name}'\n"
        "param location string = resourceGroup().location\n"
        "param workspaceResourceId string\n\n"
        "resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {\n"
        "  name: dcrName\n"
        "  location: location\n"
        "  properties: {\n"
        "    destinations: {\n"
        "      logAnalytics: [\n"
        "        {\n"
        "          name: 'sentinelWorkspace'\n"
        "          workspaceResourceId: workspaceResourceId\n"
        "        }\n"
        "      ]\n"
        "    }\n"
        "    dataFlows: [\n"
        "      {\n"
        f"        streams: ['{stream_name}']\n"
        "        destinations: ['sentinelWorkspace']\n"
        f"        transformKql: '{escaped_bicep_kql}'\n"
        f"        outputStream: '{stream_name}'\n"
        "      }\n"
        "    ]\n"
        "  }\n"
        "}\n"
    )


_MIN_ZOMBIE_DAILY_GB: float = 0.5
_NATIVE_ASIM_TABLES: frozenset[str] = frozenset(
    {
        "asimdnsactivitylogs",
        "asimnetworksessionlogs",
        "asimauthenticationeventlogs",
        "asimauditeventlogs",
        "asimprocesseventlogs",
        "asimwebsessionlogs",
        "asimfileeventlogs",
        "asimregistryeventlogs",
        "asimdhcpeventlogs",
        "asimuserseventylogs",
    }
)


def _resolve_effective_tier_gb(
    ws: dict[str, Any] | None,
    explicit_tier_gb: int | None,
    snapshot_row: FinOpsSnapshot | None = None,
) -> tuple[int, str, int]:
    """Return ``(effective_tier_gb, source_kind, detected_workspace_tier_gb)``."""
    detected_ws_tier = parse_workspace_commitment_tier_gb((ws or {}).get("pricing_tier"))
    if explicit_tier_gb is not None:
        clean_exp = max(0, int(explicit_tier_gb))
        if clean_exp == detected_ws_tier:
            return clean_exp, ("azure_sku" if detected_ws_tier > 0 else "default_payg"), detected_ws_tier
        return clean_exp, "override", detected_ws_tier
    if detected_ws_tier > 0:
        return detected_ws_tier, "azure_sku", detected_ws_tier
    snap_tier = int(getattr(snapshot_row, "current_tier_gb", 0) or 0) if snapshot_row is not None else 0
    if snap_tier > 0:
        return snap_tier, "snapshot", snap_tier
    return 0, "default_payg", 0


def _serialize_finops_snapshot(
    row: FinOpsSnapshot,
    *,
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
    current_tier_gb: int | None = None,
    daily_totals: list[float] | None = None,
) -> dict[str, Any]:
    eff_payg = max(0.01, float(payg_usd_per_gb or DEFAULT_PAYG_USD_PER_GB))
    ws = resolve_workspace(row.workspace_id) if row.workspace_id else None
    eff_tier_gb, tier_source, detected_ws_tier = _resolve_effective_tier_gb(ws, current_tier_gb, row)

    raw_tables = list(row.table_breakdown_json or [])
    persisted_series: list[float] | None = daily_totals
    cleaned_tables: list[dict[str, Any]] = []
    for idx, tbl in enumerate(raw_tables):
        if not isinstance(tbl, dict):
            continue
        t_copy = dict(tbl)
        if idx == 0 and persisted_series is None and isinstance(t_copy.get("_daily_totals_series"), list):
            persisted_series = [float(v or 0.0) for v in t_copy["_daily_totals_series"]]
        t_copy.pop("_daily_totals_series", None)
        cleaned_tables.append(t_copy)

    tier_eval = evaluate_commitment_tiers(
        persisted_series,
        avg_daily_gb=float(row.avg_daily_gb or 0.0),
        payg_usd_per_gb=eff_payg,
        current_tier_gb=eff_tier_gb,
    )

    tier_disc = commitment_tier_discount(eff_tier_gb)
    marginal_analytics_rate = round(eff_payg * (1.0 - tier_disc), 4)
    analytics_monthly_gb = sum(
        float(t.get("monthly_gb") or (float(t.get("daily_gb") or 0.0) * BILLING_DAYS_PER_MONTH))
        for t in cleaned_tables
        if str(t.get("plan") or "Analytics").lower() == "analytics"
    )
    blended_analytics_rate = (
        (float(tier_eval["current_monthly_usd"]) / analytics_monthly_gb)
        if eff_tier_gb > 0 and analytics_monthly_gb > 0.0
        else eff_payg
    )

    snap_saved_tier = int(getattr(row, "current_tier_gb", 0) or 0)
    needs_rate_rescale = (
        eff_tier_gb != snap_saved_tier
        or abs(eff_payg - DEFAULT_PAYG_USD_PER_GB) > 1e-4
    )
    tbl_marginal_usd_map: dict[str, float] = {}
    for tbl_item in cleaned_tables:
        tname_i = str(tbl_item.get("table_name") or tbl_item.get("table") or "")
        plan_i = str(tbl_item.get("plan") or "Analytics")
        d_gb_i = float(tbl_item.get("daily_gb") or tbl_item.get("avg_daily_gb") or 0.0)
        m_gb_i = float(tbl_item.get("monthly_gb") or (d_gb_i * BILLING_DAYS_PER_MONTH))
        stored_m_usd = float(tbl_item.get("monthly_usd") or 0.0)
        if not needs_rate_rescale and stored_m_usd > 0.0:
            tbl_item["monthly_usd"] = round(stored_m_usd, 2)
            tbl_marginal_usd_map[tname_i] = tbl_item["monthly_usd"]
        elif plan_i.lower() == "analytics":
            tbl_item["monthly_usd"] = round(m_gb_i * blended_analytics_rate, 2)
            tbl_marginal_usd_map[tname_i] = round(m_gb_i * marginal_analytics_rate, 2)
        else:
            p_rate = plan_rate_usd_per_gb(plan_i, payg_usd_per_gb=eff_payg)
            tbl_item["monthly_usd"] = round(m_gb_i * p_rate, 2)
            tbl_marginal_usd_map[tname_i] = tbl_item["monthly_usd"]

    cleaned_tables.sort(
        key=lambda t: (-float(t.get("monthly_usd") or 0.0), str(t.get("table_name") or ""))
    )

    raw_zombies = list(row.zombie_tables_json or [])
    zombies: list[dict[str, Any]] = []
    kept_zombie_low: set[str] = set()
    for z in raw_zombies:
        z_copy = dict(z)
        tname = str(z_copy.get("table_name") or z_copy.get("table") or "")
        t_low = tname.lower()
        d_gb = round(float(z_copy.get("daily_gb") or 0.0), 2)
        if d_gb < _MIN_ZOMBIE_DAILY_GB or t_low in _SYSTEM_NON_ZOMBIE_TABLES or t_low in _NATIVE_ASIM_TABLES:
            continue
        kept_zombie_low.add(t_low)
        m_gb = float(z_copy.get("monthly_gb") or (d_gb * BILLING_DAYS_PER_MONTH))
        z_monthly_usd = round(m_gb * marginal_analytics_rate, 2)
        basic_usd = round(m_gb * BASIC_LOGS_USD_PER_GB, 2)
        aux_usd = round(m_gb * AUXILIARY_LOGS_USD_PER_GB, 2)
        switch_sav = round(max(0.0, z_monthly_usd - basic_usd), 2)
        z_copy["table_name"] = tname
        z_copy["daily_gb"] = d_gb
        z_copy["monthly_usd"] = z_monthly_usd
        z_copy["basic_tier_monthly_usd"] = basic_usd
        z_copy["auxiliary_tier_monthly_usd"] = aux_usd
        z_copy["estimated_tier_switch_savings_usd"] = switch_sav
        base_summary = (
            f"'{tname}' ingests {d_gb:.1f} GB/day (${z_monthly_usd:,.2f}/mo) on the Analytics tier "
            "with 0 active Analytics Rules, Workbooks, or Hunting Queries referencing it."
        )
        z_copy["summary"] = base_summary
        extra_hint = (
            f" Switching '{tname}' from Analytics to Basic Logs saves ~${switch_sav:,.2f}/mo, or strip noise via DCR."
            if switch_sav > 0
            else " Author active detections, filter noise via DCR, or migrate to Basic/Auxiliary tier."
        )
        z_copy["recommendation"] = f"{base_summary}{extra_hint}".strip()
        zombies.append(z_copy)

    zombies.sort(key=lambda z: -float(z.get("estimated_tier_switch_savings_usd") or 0.0))

    for tbl_item in cleaned_tables:
        t_low = str(tbl_item.get("table_name") or tbl_item.get("table") or "").lower()
        if tbl_item.get("is_zombie") and t_low not in kept_zombie_low:
            tbl_item["is_zombie"] = False

    raw_spikes = list(row.spikes_json or [])
    spikes: list[dict[str, Any]] = []
    for sp in raw_spikes:
        sp_copy = dict(sp)
        tname = str(sp_copy.get("table_name") or sp_copy.get("table") or "")
        baseline_gb = round(float(sp_copy.get("baseline_daily_gb") or 0.0), 2)
        spike_gb = round(
            float(
                sp_copy.get("spike_daily_gb")
                if sp_copy.get("spike_daily_gb") is not None
                else (
                    sp_copy.get("peak_daily_gb")
                    if sp_copy.get("peak_daily_gb") is not None
                    else (sp_copy.get("recent_daily_gb") or sp_copy.get("gb") or 0.0)
                )
            ),
            2,
        )
        delta_gb = round(
            float(
                sp_copy.get("delta_gb")
                if sp_copy.get("delta_gb") is not None
                else max(0.0, spike_gb - baseline_gb)
            ),
            2,
        )
        root_cause = str(sp_copy.get("root_cause") or sp_copy.get("root_cause_summary") or "").strip()
        sp_copy["table_name"] = tname
        sp_copy["baseline_daily_gb"] = baseline_gb
        sp_copy["spike_daily_gb"] = spike_gb
        sp_copy["delta_gb"] = delta_gb
        sp_copy["extra_monthly_usd"] = round(
            max(0.0, float(sp_copy.get("recent_daily_gb") or spike_gb) - baseline_gb)
            * BILLING_DAYS_PER_MONTH
            * marginal_analytics_rate,
            2,
        )
        sp_copy["root_cause"] = root_cause
        sp_copy.setdefault("root_cause_summary", root_cause)
        spikes.append(sp_copy)

    raw_dcr = list(row.dcr_recommendations_json or [])
    dcr_recommendations: list[dict[str, Any]] = []
    for rec in raw_dcr:
        rec_copy = dict(rec)
        tname = str(rec_copy.get("table_name") or "CommonSecurityLog")
        if tname.lower() in _SYSTEM_NON_ZOMBIE_TABLES:
            continue
        tkql = str(rec_copy.get("transform_kql") or "source | where isnotempty(TimeGenerated)")
        red_pct = round(
            float(
                rec_copy.get("estimated_reduction_pct")
                if rec_copy.get("estimated_reduction_pct") is not None
                else (rec_copy.get("est_reduction_pct") or 0.0)
            ),
            1,
        )
        if red_pct > 0.0 and tbl_marginal_usd_map.get(tname, 0.0) > 0.0:
            sav_usd = round(tbl_marginal_usd_map[tname] * (red_pct / 100.0), 2)
        else:
            sav_usd = round(
                float(
                    rec_copy.get("estimated_monthly_savings_usd")
                    if rec_copy.get("estimated_monthly_savings_usd") is not None
                    else (rec_copy.get("est_monthly_savings_usd") or 0.0)
                ),
                2,
            )
        rec_copy["table_name"] = tname
        rec_copy["transform_kql"] = tkql
        rec_copy["estimated_reduction_pct"] = red_pct
        rec_copy["est_reduction_pct"] = red_pct
        rec_copy["estimated_monthly_savings_usd"] = sav_usd
        rec_copy["est_monthly_savings_usd"] = sav_usd
        if not rec_copy.get("bicep_snippet"):
            rec_copy["bicep_snippet"] = _render_dcr_bicep_snippet(
                tname,
                tkql,
                dcr_name=f"dcr-{tname.lower()}-filter",
            )
        dcr_recommendations.append(rec_copy)
    dcr_recommendations.sort(
        key=lambda r: (-float(r.get("est_monthly_savings_usd") or 0.0), -float(r.get("est_reduction_pct") or 0.0), str(r.get("table_name") or ""))
    )

    zombie_savings = round(
        sum(float(z.get("estimated_tier_switch_savings_usd") or z.get("monthly_usd") or 0.0) for z in zombies),
        2,
    )
    non_zombie_dcr_savings = round(
        sum(
            float(r.get("est_monthly_savings_usd") or 0.0)
            for r in dcr_recommendations
            if str(r.get("table_name") or "").lower() not in kept_zombie_low
        ),
        2,
    )
    created_iso = _iso(row.created_at)
    eff_monthly_usd = round(float(tier_eval["current_monthly_usd"]), 2)
    eff_potential_savings = round(
        float(tier_eval["monthly_savings_usd"]) + zombie_savings + non_zombie_dcr_savings,
        2,
    )
    cached_summary = getattr(row, "ai_summary_json", None)
    valid_ai_summary: dict[str, Any] | None = None
    if isinstance(cached_summary, dict):
        cached_rate = float(cached_summary.get("payg_usd_per_gb") or 0.0)
        cached_tier = cached_summary.get("current_tier_gb")
        if (
            abs(cached_rate - float(tier_eval["payg_usd_per_gb"])) <= 0.01
            and isinstance(cached_tier, int)
            and cached_tier == int(tier_eval["current_tier_gb"])
            and isinstance(cached_summary.get("spend_drivers"), list)
            and isinstance(cached_summary.get("savings_actions"), list)
        ):
            valid_ai_summary = cached_summary
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "workspace_id": row.workspace_id,
        "lookback_days": row.lookback_days,
        "payg_usd_per_gb": tier_eval["payg_usd_per_gb"],
        "current_tier_gb": tier_eval["current_tier_gb"],
        "current_tier_source": tier_source,
        "detected_workspace_tier_gb": detected_ws_tier,
        "active_tier_savings_vs_payg_usd": tier_eval["active_tier_savings_vs_payg_usd"],
        "total_billable_gb": round(float(row.total_billable_gb or 0.0), 2),
        "avg_daily_gb": round(float(row.avg_daily_gb or 0.0), 2),
        "p50_daily_gb": tier_eval["p50_daily_gb"],
        "p90_daily_gb": tier_eval["p90_daily_gb"],
        "estimated_monthly_usd": eff_monthly_usd,
        "recommended_tier_gb": int(tier_eval["recommended_tier_gb"]),
        "monthly_savings_usd": tier_eval["monthly_savings_usd"],
        "zombie_monthly_savings_usd": zombie_savings,
        "potential_monthly_savings_usd": eff_potential_savings,
        "tier_comparison": tier_eval["tier_comparison"],
        "table_breakdown": cleaned_tables,
        "zombie_tables": zombies,
        "spikes": spikes,
        "dcr_recommendations": dcr_recommendations,
        "ai_summary": valid_ai_summary,
        "analyzed_at": created_iso,
        "created_at": created_iso,
    }


async def analyze_finops(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    lookback_days: int = 30,
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
    current_tier_gb: int | None = None,
    actor_id: str = "",
) -> dict[str, Any]:
    """Profile 30d Sentinel `Usage`, Commitment Tiers, Zombie Tables, and Spike Forensics."""
    days = max(7, min(int(lookback_days or 30), 90))
    eff_payg = max(0.01, float(payg_usd_per_gb or DEFAULT_PAYG_USD_PER_GB))

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    # Refresh live workspace pricing_tier from Azure ARM SKU so Commitment Tier changes are detected live
    if not is_demo and ws is not None:
        try:
            arm_meta = await discover_workspace_metadata_via_arm(ws)
            discovered_tier = str(arm_meta.get("pricing_tier") or "").strip()
            if discovered_tier and discovered_tier != str(ws.get("pricing_tier") or "").strip():
                ws = upsert_workspace({"id": wid, "pricing_tier": discovered_tier})
        except Exception:  # noqa: BLE001
            pass

    eff_current_tier, _, _ = _resolve_effective_tier_gb(ws, current_tier_gb)

    schemas = await get_workspace_schemas(wid, db=db)
    schema_by_low = {s["table_name"].lower(): s for s in schemas}
    known_tables_lower = {s["table_name"].lower(): s["table_name"] for s in schemas}

    # 1) Exact per-table totals over lookback window (1 row per table -> never truncated by max_rows=500)
    table_totals_kql = (
        "Usage\n"
        f"| where TimeGenerated > ago({days}d) and IsBillable == true\n"
        "| summarize TotalMB = sum(Quantity), Solution = take_any(Solution) by DataType\n"
        "| order by TotalMB desc"
    )
    # 2) Exact workspace daily totals over lookback window (<= 91 rows -> never truncated)
    daily_totals_kql = (
        "Usage\n"
        f"| where TimeGenerated > ago({days}d) and IsBillable == true\n"
        "| summarize DailyMB = sum(Quantity) by Day = bin(TimeGenerated, 1d)\n"
        "| order by Day asc"
    )
    table_totals_res = await execute_guarded_kql(
        table_totals_kql,
        workspace_id=wid,
        timespan=f"P{days}D",
        max_rows=500,
        purpose=f"FinOps {days}d per-table billable Usage totals",
        db=db,
    )
    if not table_totals_res.get("ok"):
        raise HTTPException(
            status_code=502,
            detail=str(
                table_totals_res.get("error")
                or "Sentinel Usage query failed (verify workspace token/credentials are valid)."
            ),
        )
    daily_totals_res = await execute_guarded_kql(
        daily_totals_kql,
        workspace_id=wid,
        timespan=f"P{days}D",
        max_rows=100,
        purpose=f"FinOps {days}d workspace daily Usage series",
        db=db,
    )

    per_table_total_gb: dict[str, float] = {}
    table_solution: dict[str, str] = {}
    for r in table_totals_res.get("rows") or []:
        dtype = str(r.get("DataType") or "").strip()
        if not dtype:
            continue
        gb_val = float(r.get("TotalMB") or 0.0) / 1024.0
        sol = str(r.get("Solution") or "LogManagement")
        table_solution[dtype] = sol
        per_table_total_gb[dtype] = per_table_total_gb.get(dtype, 0.0) + gb_val

    daily_totals_by_day: dict[str, float] = {}
    for r in daily_totals_res.get("rows") or []:
        dt_obj = to_utc_datetime(r.get("Day"))
        day_key = dt_obj.strftime("%Y-%m-%d") if dt_obj else str(r.get("Day") or "")[:10]
        if day_key:
            daily_totals_by_day[day_key] = daily_totals_by_day.get(day_key, 0.0) + (
                float(r.get("DailyMB") or 0.0) / 1024.0
            )

    # 3) Recent 14d per-table daily series for top 30 spend tables (<= 450 rows -> zero truncation for spike forensics)
    per_table_days: dict[str, dict[str, float]] = {dtype: {} for dtype in per_table_total_gb}
    top_tables = sorted(per_table_total_gb.keys(), key=lambda t: -per_table_total_gb[t])[:30]
    spike_days = min(days, 14)
    if top_tables:
        top_literals = ", ".join(f'"{t}"' for t in top_tables)
        spike_series_kql = (
            "Usage\n"
            f"| where TimeGenerated > ago({spike_days}d) and IsBillable == true\n"
            f"| where DataType in ({top_literals})\n"
            "| summarize DailyMB = sum(Quantity) by Day = bin(TimeGenerated, 1d), DataType\n"
            "| order by Day desc"
        )
        spike_res = await execute_guarded_kql(
            spike_series_kql,
            workspace_id=wid,
            timespan=f"P{spike_days}D",
            max_rows=500,
            purpose=f"FinOps {spike_days}d top-table spike forensics",
            db=db,
        )
        for r in spike_res.get("rows") or []:
            dtype = str(r.get("DataType") or "").strip()
            if not dtype:
                continue
            dt_obj = to_utc_datetime(r.get("Day"))
            day_key = dt_obj.strftime("%Y-%m-%d") if dt_obj else str(r.get("Day") or "")[:10]
            if day_key:
                per_table_days.setdefault(dtype, {})
                per_table_days[dtype][day_key] = per_table_days[dtype].get(day_key, 0.0) + (
                    float(r.get("DailyMB") or 0.0) / 1024.0
                )

    for dtype in per_table_total_gb:
        known_tables_lower.setdefault(dtype.lower(), dtype)

    # Cross-scan Analytics Rules, Workbooks, and Saved Hunting Queries for Zombie Table Set-Difference
    rules = await fetch_workspace_analytics_rules(wid, tenant_id=tenant_id)
    rule_refs_by_table: dict[str, list[str]] = {}
    for rule in rules:
        if not bool(rule.get("enabled", True)):
            continue
        rname = str(rule.get("display_name") or rule.get("name") or "Rule")
        raw_tbls = tokenize_rule_tables(str(rule.get("query") or ""), known_tables_lower)
        for extra_t in rule.get("tables_referenced") or []:
            if str(extra_t) and str(extra_t) not in raw_tbls:
                raw_tbls.append(str(extra_t))
        for tbl in _expand_asim_refs(raw_tbls, known_tables_lower):
            bucket = rule_refs_by_table.setdefault(tbl.lower(), [])
            if rname not in bucket:
                bucket.append(rname)

    workbooks = workbook_registry.list_workbooks()
    if not workbooks:
        workbooks = list(STARTER_WORKBOOKS)
    wb_refs_by_table: dict[str, list[str]] = {}
    for wb in workbooks:
        if not bool(wb.get("enabled", True)) or str(wb.get("runtime", "kql")).lower() != "kql":
            continue
        wname = str(wb.get("name") or "Workbook")
        raw_tbls = tokenize_rule_tables(str(wb.get("body") or ""), known_tables_lower)
        for tbl in _expand_asim_refs(raw_tbls, known_tables_lower):
            bucket = wb_refs_by_table.setdefault(tbl.lower(), [])
            if wname not in bucket:
                bucket.append(wname)

    hunts = await _fetch_saved_hunting_queries(ws, wid)
    hunt_refs_by_table: dict[str, list[str]] = {}
    for hq in hunts:
        hname = str(hq.get("display_name") or hq.get("id") or "Hunt")
        raw_tbls = tokenize_rule_tables(str(hq.get("query") or ""), known_tables_lower)
        for tbl in _expand_asim_refs(raw_tbls, known_tables_lower):
            bucket = hunt_refs_by_table.setdefault(tbl.lower(), [])
            if hname not in bucket:
                bucket.append(hname)

    sorted_all_days = sorted(daily_totals_by_day.keys())
    today_utc_key = _now().strftime("%Y-%m-%d")
    complete_days = list(sorted_all_days)
    if not is_demo and len(complete_days) >= 4 and complete_days[-1] == today_utc_key:
        prior_vals = sorted(daily_totals_by_day[d] for d in complete_days[:-1])
        med_prior = prior_vals[len(prior_vals) // 2]
        if med_prior > 0 and daily_totals_by_day[today_utc_key] < (0.65 * med_prior):
            complete_days = complete_days[:-1]

    daily_totals_series = [daily_totals_by_day[d] for d in complete_days]
    num_observed_days = max(1, len(complete_days) or days)

    total_billable_gb = sum(per_table_total_gb.values())
    avg_daily_gb = (
        sum(daily_totals_series) / float(len(daily_totals_series))
        if daily_totals_series
        else (total_billable_gb / float(num_observed_days))
    )
    effective_divisor_days = max(1.0, total_billable_gb / avg_daily_gb) if avg_daily_gb > 0 else float(num_observed_days)

    tier_eval = evaluate_commitment_tiers(
        daily_totals_series,
        avg_daily_gb=avg_daily_gb,
        payg_usd_per_gb=eff_payg,
        current_tier_gb=eff_current_tier,
    )
    active_tier_disc = commitment_tier_discount(eff_current_tier)
    eff_analytics_rate = round(eff_payg * (1.0 - active_tier_disc), 4)

    table_breakdown: list[dict[str, Any]] = []
    zombie_tables: list[dict[str, Any]] = []
    spikes: list[dict[str, Any]] = []
    dcr_recommendations: list[dict[str, Any]] = []

    spike_eval_days = [d for d in sorted({dk for dm in per_table_days.values() for dk in dm}) if d in set(complete_days) or is_demo]

    for dtype, tbl_total_gb in per_table_total_gb.items():
        day_map = per_table_days.get(dtype, {})
        d_low = dtype.lower()
        sch = schema_by_low.get(d_low) or {}
        plan = str(sch.get("plan") or "Analytics")
        unit_rate = (
            eff_analytics_rate
            if plan.lower() == "analytics"
            else plan_rate_usd_per_gb(plan, payg_usd_per_gb=eff_payg)
        )

        tbl_avg_daily_gb = tbl_total_gb / float(effective_divisor_days)
        tbl_monthly_gb = tbl_avg_daily_gb * BILLING_DAYS_PER_MONTH
        tbl_monthly_usd = round(tbl_monthly_gb * unit_rate, 2)
        pct_total = round((tbl_total_gb / total_billable_gb) * 100.0, 2) if total_billable_gb > 0 else 0.0

        r_rules = rule_refs_by_table.get(d_low, [])
        r_wbs = wb_refs_by_table.get(d_low, [])
        r_hunts = hunt_refs_by_table.get(d_low, [])
        ref_count = len(r_rules) + len(r_wbs) + len(r_hunts)

        is_zombie = bool(
            plan == "Analytics"
            and tbl_avg_daily_gb >= _MIN_ZOMBIE_DAILY_GB
            and ref_count == 0
            and d_low not in _SYSTEM_NON_ZOMBIE_TABLES
            and d_low not in _NATIVE_ASIM_TABLES
        )

        entry = {
            "table": dtype,
            "table_name": dtype,
            "solution": table_solution.get(dtype, "LogManagement"),
            "plan": plan,
            "total_gb": round(tbl_total_gb, 2),
            "avg_daily_gb": round(tbl_avg_daily_gb, 2),
            "daily_gb": round(tbl_avg_daily_gb, 2),
            "monthly_gb": round(tbl_monthly_gb, 2),
            "monthly_usd": tbl_monthly_usd,
            "pct_of_total": pct_total,
            "referenced_by_count": ref_count,
            "referenced_by_rules": r_rules,
            "referenced_by_workbooks": r_wbs,
            "referenced_by_hunts": r_hunts,
            "is_zombie": is_zombie,
        }
        table_breakdown.append(entry)

        if is_zombie:
            basic_monthly_usd = round(tbl_monthly_gb * BASIC_LOGS_USD_PER_GB, 2)
            aux_monthly_usd = round(tbl_monthly_gb * AUXILIARY_LOGS_USD_PER_GB, 2)
            switch_savings = round(max(0.0, tbl_monthly_usd - basic_monthly_usd), 2)
            zombie_tables.append(
                {
                    "table": dtype,
                    "table_name": dtype,
                    "plan": plan,
                    "solution": entry["solution"],
                    "daily_gb": round(tbl_avg_daily_gb, 2),
                    "monthly_gb": round(tbl_monthly_gb, 2),
                    "monthly_usd": tbl_monthly_usd,
                    "basic_tier_monthly_usd": basic_monthly_usd,
                    "auxiliary_tier_monthly_usd": aux_monthly_usd,
                    "estimated_tier_switch_savings_usd": switch_savings,
                    "referenced_by_count": 0,
                    "recommended_actions": [
                        "switch_to_basic_or_auxiliary",
                        "build_dcr_filter",
                        "author_rule_in_studio",
                    ],
                    "summary": (
                        f"'{dtype}' ingests {round(tbl_avg_daily_gb, 1)} GB/day (${tbl_monthly_usd:,.2f}/mo) on the "
                        "Analytics tier with 0 active Analytics Rules, Workbooks, or Hunting Queries referencing it."
                    ),
                }
            )
            dcr_recommendations.append(
                {
                    "table_name": dtype,
                    "reason": "Zombie Table with high-volume CDN/status noise and zero active detections",
                    "transform_kql": (
                        "source\n"
                        "| where not(HttpStatus_d == 200 and Url_s has \"cdn-updates\")\n"
                        "| project-away UserAgent_s"
                        if dtype == "LegacyProxy_CL"
                        else "source | where isnotempty(TimeGenerated)"
                    ),
                    "estimated_reduction_pct": 68.0 if dtype == "LegacyProxy_CL" else 30.0,
                    "estimated_monthly_savings_usd": round(tbl_monthly_usd * (0.68 if dtype == "LegacyProxy_CL" else 0.30), 2),
                }
            )

        # Spike Forensics: recent 3-day rolling daily GB > 1.5x prior baseline
        if day_map and len(spike_eval_days) >= 6:
            recent_days = spike_eval_days[-3:]
            prior_days = spike_eval_days[:-3]
            recent_avg = sum(day_map.get(d, 0.0) for d in recent_days) / float(len(recent_days))
            baseline_avg = sum(day_map.get(d, 0.0) for d in prior_days) / float(len(prior_days))
            peak_day = max(recent_days, key=lambda d: day_map.get(d, 0.0))
            peak_gb = day_map.get(peak_day, recent_avg)
            if baseline_avg >= 0.2 and recent_avg > (1.5 * baseline_avg):
                root_summary, contributors, suggested_dcr = await _drilldown_spike_forensics(
                    db, wid, dtype, round(recent_avg, 2), round(baseline_avg, 2)
                )
                delta_gb = round(peak_gb - baseline_avg, 2)
                spikes.append(
                    {
                        "table": dtype,
                        "table_name": dtype,
                        "date": peak_day,
                        "baseline_daily_gb": round(baseline_avg, 2),
                        "recent_daily_gb": round(recent_avg, 2),
                        "peak_daily_gb": round(peak_gb, 2),
                        "delta_gb": delta_gb,
                        "gb": round(peak_gb, 2),
                        "ratio": round(recent_avg / baseline_avg, 2),
                        "extra_monthly_usd": round(max(0.0, recent_avg - baseline_avg) * BILLING_DAYS_PER_MONTH * unit_rate, 2),
                        "root_cause_summary": root_summary,
                        "top_contributors": contributors,
                        "suggested_dcr_kql": None if d_low in _SYSTEM_NON_ZOMBIE_TABLES else suggested_dcr,
                    }
                )
                if d_low not in _SYSTEM_NON_ZOMBIE_TABLES:
                    dcr_recommendations.append(
                        {
                            "table_name": dtype,
                            "reason": root_summary,
                            "transform_kql": suggested_dcr,
                            "estimated_reduction_pct": 62.0,
                            "estimated_monthly_savings_usd": round(max(0.0, peak_gb - baseline_avg) * BILLING_DAYS_PER_MONTH * unit_rate, 2),
                        }
                    )

    # Also inspect AWSVPCFlow for high REJECT chatter if populated and not already in DCR recs
    if "AWSVPCFlow" in per_table_total_gb and not any(r["table_name"] == "AWSVPCFlow" for r in dcr_recommendations):
        vpc_res = await execute_guarded_kql(
            "AWSVPCFlow | where TimeGenerated > ago(7d) | summarize Total=count(), Rejects=countif(Action == 'REJECT')",
            workspace_id=wid,
            timespan="P7D",
            max_rows=5,
            purpose="FinOps AWSVPCFlow REJECT noise ratio check",
            db=db,
        )
        v_rows = vpc_res.get("rows") or []
        if v_rows and int(v_rows[0].get("Total") or 0) > 0:
            tot_f = int(v_rows[0]["Total"])
            rej_f = int(v_rows[0].get("Rejects") or 0)
            rej_pct = round((rej_f / float(tot_f)) * 100.0, 1)
            if rej_pct >= 40.0:
                vpc_entry = next((t for t in table_breakdown if t["table_name"] == "AWSVPCFlow"), None)
                vpc_usd = float((vpc_entry or {}).get("monthly_usd") or 0.0)
                dcr_recommendations.append(
                    {
                        "table_name": "AWSVPCFlow",
                        "reason": f"{rej_pct}% of AWSVPCFlow records are perimeter REJECT scan probes on common ports.",
                        "transform_kql": (
                            "source\n"
                            "| where not(Action == \"REJECT\" and DstPortNumber in (21, 23, 445, 1433, 3389))\n"
                            "| project-away LogStatus"
                        ),
                        "estimated_reduction_pct": 38.0,
                        "estimated_monthly_savings_usd": round(vpc_usd * 0.38, 2),
                    }
                )

    table_breakdown.sort(key=lambda x: (-float(x["monthly_usd"]), x["table_name"]))
    if table_breakdown and daily_totals_series:
        table_breakdown[0] = {
            **table_breakdown[0],
            "_daily_totals_series": [round(v, 3) for v in daily_totals_series],
        }
    zombie_tables.sort(key=lambda x: -float(x["monthly_usd"]))
    spikes.sort(key=lambda x: -float(x["delta_gb"]))
    dcr_recommendations.sort(
        key=lambda x: (-float(x.get("estimated_monthly_savings_usd") or 0.0), str(x.get("table_name") or ""))
    )

    zombie_savings_total = sum(float(z["estimated_tier_switch_savings_usd"]) for z in zombie_tables)
    non_zombie_dcr_total = sum(
        float(r.get("estimated_monthly_savings_usd") or 0.0)
        for r in dcr_recommendations
        if str(r.get("table_name") or "").lower() not in {str(z["table_name"]).lower() for z in zombie_tables}
    )
    potential_savings = round(
        float(tier_eval["monthly_savings_usd"]) + zombie_savings_total + non_zombie_dcr_total,
        2,
    )

    snap = FinOpsSnapshot(
        tenant_id=tenant_id,
        workspace_id=wid,
        lookback_days=days,
        total_billable_gb=round(total_billable_gb, 3),
        avg_daily_gb=round(avg_daily_gb, 3),
        estimated_monthly_usd=float(tier_eval["current_monthly_usd"]),
        current_tier_gb=eff_current_tier,
        recommended_tier_gb=int(tier_eval["recommended_tier_gb"]),
        potential_monthly_savings_usd=potential_savings,
        table_breakdown_json=table_breakdown,
        spikes_json=spikes,
        zombie_tables_json=zombie_tables,
        dcr_recommendations_json=dcr_recommendations,
        created_at=_now(),
    )
    db.add(snap)
    if actor_id:
        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="finops.analyze",
                target=wid,
                metadata_json={
                    "lookback_days": days,
                    "avg_daily_gb": round(avg_daily_gb, 2),
                    "current_tier_gb": eff_current_tier,
                    "recommended_tier_gb": tier_eval["recommended_tier_gb"],
                    "zombie_tables_count": len(zombie_tables),
                    "spikes_count": len(spikes),
                },
            )
        )
    await db.commit()
    await db.refresh(snap)
    return _serialize_finops_snapshot(
        snap,
        payg_usd_per_gb=eff_payg,
        current_tier_gb=eff_current_tier,
        daily_totals=daily_totals_series,
    )


async def get_latest_finops(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
    current_tier_gb: int | None = None,
) -> dict[str, Any]:
    """Return latest ``FinOpsSnapshot`` for ``workspace_id``, analyzing once if none exists."""
    from app.demo_catalog import is_demo_loaded

    ws = resolve_workspace(workspace_id)
    if ws is None and not workspace_id and not is_demo_loaded(tenant_id).get("loaded"):
        return {"snapshot": None, "workspace_id": None}
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    row = (
        await db.execute(
            select(FinOpsSnapshot)
            .where(
                FinOpsSnapshot.tenant_id == tenant_id,
                FinOpsSnapshot.workspace_id == wid,
            )
            .order_by(FinOpsSnapshot.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if row is not None:
        return _serialize_finops_snapshot(
            row,
            payg_usd_per_gb=payg_usd_per_gb,
            current_tier_gb=current_tier_gb,
        )
    return await analyze_finops(
        db,
        tenant_id=tenant_id,
        workspace_id=wid,
        payg_usd_per_gb=payg_usd_per_gb,
        current_tier_gb=current_tier_gb,
    )


# --------------------------------------------------------------------------- DCR transformKql Validator & Generator
def validate_dcr_transform_kql(transform_kql: str) -> tuple[bool, list[str]]:
    """Validate that ``transform_kql`` is a legal Azure Monitor DCR streaming KQL transformation.

    Rules:
      1. Must start with ``source`` (the incoming DCR stream pseudo-table).
      2. May contain ONLY streaming row-level pipe operators:
         ``where``, ``extend``, ``project``, ``project-away``, ``project-rename``, ``parse`` (``parse-where``).
      3. Explicitly rejects stateful/multi-table/aggregation operators:
         ``join``, ``summarize``, ``union``, ``make-series``, ``evaluate``, etc.
    """
    errors: list[str] = []
    cleaned = strip_kql_comments(transform_kql or "").strip().rstrip(";")
    if not cleaned:
        return False, ["transform_kql must not be empty."]

    if cleaned.startswith("."):
        errors.append("Control dot-commands are forbidden in Azure Monitor DCR transformations.")
        return False, errors

    statements = [st.strip() for st in split_top_level(cleaned, ";") if st.strip()]
    for prefix_stmt in statements[:-1]:
        if not re.match(r"^let\s+[A-Za-z_][A-Za-z0-9_]*\s*=", prefix_stmt, re.IGNORECASE):
            errors.append(
                f"Invalid statement '{prefix_stmt[:60]}' before pipeline; only scalar 'let' bindings may precede 'source'."
            )
        elif "|" in _strip_literals(prefix_stmt):
            errors.append(
                "Tabular 'let' subqueries are not supported in Azure Monitor DCR streaming transformations."
            )

    pipeline = statements[-1]
    stages = [st.strip() for st in split_top_level(pipeline, "|") if st.strip()]
    if not stages:
        return False, ["transform_kql must begin with 'source'."]

    head = stages[0]
    if head.lower() != "source":
        head_op = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)", head)
        op_word = head_op.group(1).lower() if head_op else head
        if op_word in DCR_FORBIDDEN_OPERATORS:
            errors.append(
                f"Operator '{op_word}' is not supported in Azure Monitor DCR streaming transformations. "
                "DCR transformKql must start with 'source' and use only: "
                "where, extend, project, project-away, project-rename, parse."
            )
        else:
            errors.append(
                f"DCR transformKql must start with 'source' (found '{head[:40]}')."
            )

    if len(stages) < 2:
        errors.append(
            "DCR transformKql must include at least one streaming operator after 'source' "
            "(where, extend, project, project-away, project-rename, parse)."
        )

    for idx, st in enumerate(stages[1:], start=1):
        m_op = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)", st)
        if not m_op:
            errors.append(f"Pipe stage #{idx} ('{st[:40]}') does not start with a valid KQL operator.")
            continue
        op = m_op.group(1).lower()
        if op in DCR_FORBIDDEN_OPERATORS:
            errors.append(
                f"Operator '{op}' in stage #{idx} is rejected: Azure Monitor DCR transformations are "
                "stateless per-record streams and do not support join, summarize, union, make-series, or evaluate."
            )
        elif op not in DCR_ALLOWED_OPERATORS:
            errors.append(
                f"Unsupported DCR operator '{op}' in stage #{idx}. Allowed operators: "
                "where, extend, project, project-away, project-rename, parse."
            )

        skel = _strip_literals(st)
        for bad_fn in ("externaldata", "http_request", "sql_request", "cosmosdb_sql_request"):
            if re.search(rf"\b{bad_fn}\b", skel, re.IGNORECASE):
                errors.append(f"External plugin '{bad_fn}' is prohibited in DCR transformations.")

    return len(errors) == 0, errors


def _default_dcr_transform_for_table(table_name: str, goal: str = "") -> str:
    t_norm = (table_name or "CommonSecurityLog").strip()
    if t_norm == "CommonSecurityLog":
        return (
            "source\n"
            "| where not(DeviceAction == \"allow\" and DestinationPort == 53 and Activity == \"dns-allow-verbose\")\n"
            "| project-away RequestURL"
        )
    if t_norm == "AWSVPCFlow":
        return (
            "source\n"
            "| where not(Action == \"REJECT\" and DstPortNumber in (23, 445, 1433, 3389))\n"
            "| project-away LogStatus"
        )
    if t_norm == "LegacyProxy_CL":
        return (
            "source\n"
            "| where not(HttpStatus_d == 200 and Url_s has \"cdn-updates\")\n"
            "| project-away UserAgent_s"
        )
    if t_norm == "DeviceProcessEvents":
        return (
            "source\n"
            "| where not(FileName in~ (\"ama_agent.exe\", \"systemctl\") and InitiatingProcessFileName in~ (\"services.exe\", \"systemd\"))\n"
            "| project-away InitiatingProcessCommandLine"
        )
    _ = goal
    return "source\n| where isnotempty(TimeGenerated)"


def _dcr_stream_name(table_name: str) -> str:
    t = (table_name or "CommonSecurityLog").strip()
    if t.endswith("_CL"):
        return f"Custom-{t}"
    return f"Microsoft-{t}"


def _rewrite_dcr_for_sample_eval(transform_kql: str, table_name: str) -> str | None:
    """Convert ``source | ...`` into ``<TableName> | ...`` for 24h byte-reduction simulation."""
    cleaned = strip_kql_comments(transform_kql).strip().rstrip(";")
    statements = [st.strip() for st in split_top_level(cleaned, ";") if st.strip()]
    prefix = statements[:-1]
    stages = [st.strip() for st in split_top_level(statements[-1], "|") if st.strip()]
    if not stages or stages[0].lower() != "source":
        return None
    sim_stages: list[str] = [table_name]
    for st in stages[1:]:
        op = st.split()[0].lower()
        if op in ("where", "extend", "project", "project-away"):
            sim_stages.append(st)
        elif op == "project-rename":
            # project-rename NewCol = OldCol preserves byte size closely; skip rename for byte sizing
            continue
        elif op in ("parse", "parse-where"):
            continue
    rebuilt = "\n| ".join(sim_stages)
    return ";\n".join([*prefix, rebuilt]) if prefix else rebuilt


async def build_dcr_transform(
    db: AsyncSession,
    *,
    workspace_id: str | None = None,
    table_name: str = "CommonSecurityLog",
    transform_kql: str | None = None,
    goal: str = "",
    drop_columns: list[str] | None = None,
    dcr_name: str = "dcr-sentinel-ingestion-filter",
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
) -> dict[str, Any]:
    """Generate (if omitted) & strictly validate an Azure Monitor DCR ``transformKql`` filter."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    tname = (table_name or "CommonSecurityLog").strip()

    candidate_kql = (transform_kql or "").strip()
    generated_source = "user"
    if not candidate_kql:
        candidate_kql = _default_dcr_transform_for_table(tname, goal=goal)
        generated_source = "deterministic"
        if _is_llm_configured() and goal.strip():
            try:
                schemas = await get_workspace_schemas(wid, db=db)
                sch = next((s for s in schemas if s["table_name"].lower() == tname.lower()), None)
                cols = ", ".join(c["name"] for c in (sch or {}).get("columns", []))
                provider = build_provider(get_settings())
                prompt = (
                    "Return ONLY JSON {\"transform_kql\": \"source | where ...\"} for an Azure Monitor DCR "
                    f"targeting table {tname} (columns: {cols}). Goal: {goal}. "
                    "Allowed operators ONLY: where, extend, project, project-away, project-rename, parse."
                )
                buf = ""
                async with asyncio.timeout(25.0):
                    async for ev in provider.stream([{"role": "user", "content": prompt}], None, max_tokens=2048):
                        if ev.type == "token":
                            buf += ev.text
                parsed = safe_json_parse(buf.strip(), default=None)
                if isinstance(parsed, dict) and parsed.get("transform_kql"):
                    ok_llm, _ = validate_dcr_transform_kql(str(parsed["transform_kql"]))
                    if ok_llm:
                        candidate_kql = str(parsed["transform_kql"]).strip()
                        generated_source = "llm"
            except Exception:  # noqa: BLE001
                pass

    safe_drop_cols = [
        c.strip()
        for c in (drop_columns or [])
        if isinstance(c, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", c.strip())
    ]
    if safe_drop_cols and generated_source != "user":
        missing_drop = [c for c in safe_drop_cols if not re.search(rf"\b{re.escape(c)}\b", candidate_kql)]
        if missing_drop:
            candidate_kql = f"{candidate_kql.rstrip()}\n| project-away {', '.join(missing_drop)}"

    is_valid, validation_errors = validate_dcr_transform_kql(candidate_kql)

    schemas = await get_workspace_schemas(wid, db=db)
    sch_match = next((s for s in schemas if s["table_name"].lower() == tname.lower()), None)
    daily_gb = float((sch_match or {}).get("daily_gb_estimate") or 10.0)
    plan = str((sch_match or {}).get("plan") or "Analytics")
    unit_rate = plan_rate_usd_per_gb(plan, payg_usd_per_gb=payg_usd_per_gb)

    reduction_pct = 0.0
    before_sample_bytes = 0
    after_sample_bytes = 0

    if is_valid:
        before_res = await execute_guarded_kql(
            f"{tname} | take 200",
            workspace_id=wid,
            timespan="P7D",
            max_rows=200,
            purpose=f"DCR pre-filter byte sample on {tname}",
            db=db,
        )
        sim_kql = _rewrite_dcr_for_sample_eval(candidate_kql, tname)
        after_res = (
            await execute_guarded_kql(
                f"{sim_kql}\n| take 200",
                workspace_id=wid,
                timespan="P7D",
                max_rows=200,
                purpose=f"DCR post-filter byte sample on {tname}",
                db=db,
            )
            if sim_kql
            else {"ok": False}
        )
        if before_res.get("ok") and before_res.get("rows") and after_res.get("ok"):
            before_sample_bytes = len(json.dumps(before_res["rows"], default=str).encode("utf-8"))
            after_rows = after_res.get("rows") or []
            after_sample_bytes = len(json.dumps(after_rows, default=str).encode("utf-8")) if after_rows else 0
            if before_sample_bytes > 0:
                raw_red = (1.0 - (after_sample_bytes / float(before_sample_bytes))) * 100.0
                reduction_pct = round(max(0.0, min(98.0, raw_red)), 1)
        if reduction_pct == 0.0:
            # Conservative heuristic when table has 0 local sample rows or uses parse/project-rename only
            has_where = bool(re.search(r"\|\s*where\b", candidate_kql, re.IGNORECASE))
            has_drop = bool(re.search(r"\|\s*(?:project-away|project)\b", candidate_kql, re.IGNORECASE))
            reduction_pct = 35.0 if (has_where and has_drop) else (25.0 if has_where else 12.0)

    monthly_gb_saved = round(daily_gb * (reduction_pct / 100.0) * BILLING_DAYS_PER_MONTH, 2)
    monthly_usd_saved = round(monthly_gb_saved * unit_rate, 2)

    stream_name = _dcr_stream_name(tname)
    single_line_kql = " ".join(line.strip() for line in candidate_kql.splitlines() if line.strip())
    escaped_bicep_kql = single_line_kql.replace("'", "''")
    safe_dcr_name = re.sub(r"[^A-Za-z0-9_-]+", "-", dcr_name).strip("-") or "dcr-sentinel-filter"

    bicep_snippet = (
        f"param dcrName string = '{safe_dcr_name}'\n"
        "param location string = resourceGroup().location\n"
        "param workspaceResourceId string\n\n"
        "resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {\n"
        "  name: dcrName\n"
        "  location: location\n"
        "  properties: {\n"
        "    destinations: {\n"
        "      logAnalytics: [\n"
        "        {\n"
        "          name: 'sentinelWorkspace'\n"
        "          workspaceResourceId: workspaceResourceId\n"
        "        }\n"
        "      ]\n"
        "    }\n"
        "    dataFlows: [\n"
        "      {\n"
        f"        streams: ['{stream_name}']\n"
        "        destinations: ['sentinelWorkspace']\n"
        f"        transformKql: '{escaped_bicep_kql}'\n"
        f"        outputStream: '{stream_name}'\n"
        "      }\n"
        "    ]\n"
        "  }\n"
        "}\n"
    )

    arm_patch_json: dict[str, Any] = {
        "apiVersion": "2023-03-11",
        "type": "Microsoft.Insights/dataCollectionRules",
        "name": safe_dcr_name,
        "properties": {
            "dataFlows": [
                {
                    "streams": [stream_name],
                    "destinations": ["sentinelWorkspace"],
                    "transformKql": single_line_kql,
                    "outputStream": stream_name,
                }
            ]
        },
    }

    return {
        "ok": is_valid,
        "valid": is_valid,
        "validation_errors": validation_errors,
        "workspace_id": wid,
        "table_name": tname,
        "stream_name": stream_name,
        "dcr_name": safe_dcr_name,
        "transform_kql": candidate_kql,
        "source": generated_source,
        "before_sample_bytes": before_sample_bytes,
        "after_sample_bytes": after_sample_bytes,
        "current_daily_gb": round(daily_gb, 2),
        "estimated_reduction_pct": reduction_pct if is_valid else 0.0,
        "est_reduction_pct": reduction_pct if is_valid else 0.0,
        "estimated_monthly_gb_saved": monthly_gb_saved if is_valid else 0.0,
        "estimated_monthly_savings_usd": monthly_usd_saved if is_valid else 0.0,
        "est_monthly_savings_usd": monthly_usd_saved if is_valid else 0.0,
        "bicep_snippet": bicep_snippet if is_valid else "",
        "arm_patch_json": arm_patch_json if is_valid else {},
    }


# --------------------------------------------------------------------------- Ranked AI Spend & Savings Summary Engine
_LIVE_TABLE_HYGIENE_TEMPLATES: dict[str, tuple[float, str, str]] = {
    "azurediagnostics": (
        28.0,
        "Filter noisy Azure platform health/probe diagnostics via DCR and split resource-specific tables where supported.",
        "source\n| where not(Category in (\"FrontdoorHealthProbeLog\", \"ApplicationGatewayAccessLog\") and httpStatus_d == 200)\n| project-away properties_s",
    ),
    "securityevent": (
        24.0,
        "Drop benign Windows noise event IDs (e.g. machine-account 4624/4634 logoffs and verbose filtering-platform events) in AMA DCR.",
        "source\n| where not(EventID in (4634, 4647, 5156, 5158) or (EventID == 4624 and TargetUserName endswith \"$\"))\n| project-away EventData",
    ),
    "syslog": (
        25.0,
        "Strip informational daemon/cron keepalives via AMA DCR while preserving auth, sudo, and error facilities.",
        "source\n| where not(SeverityLevel in (\"info\", \"debug\") and Facility in (\"cron\", \"daemon\"))\n| project-away CollectorHostName",
    ),
    "aadnoninteractiveusersigninlogs": (
        30.0,
        "Move high-volume non-interactive token refresh logs to Basic Logs or filter repetitive 0-error service refresh chatter via DCR.",
        "source\n| where not(ResultType == \"0\" and AppDisplayName in (\"Azure Monitor Agent\", \"Microsoft Office\"))\n| project-away ProcessingTimeInMilliseconds",
    ),
    "signinlogs": (
        16.0,
        "Project-away bulky diagnostic/device-detail columns on routine interactive sign-ins while retaining all identity & Conditional Access fields.",
        "source\n| project-away ProcessingTimeInMilliseconds, NetworkLocationDetails",
    ),
    "deviceevents": (
        22.0,
        "Trim high-volume benign Defender endpoint informational events via workspace transformation DCR while keeping exploit/ASR/script telemetry.",
        "source\n| where ActionType !in (\"NamedPipeEvent\", \"BrowserLaunchedToOpenUrl\")\n| project-away AdditionalFields",
    ),
    "devicenetworkevents": (
        25.0,
        "Filter repetitive internal RFC1918 health/NTP/DNS chatter on endpoints while preserving external, failed, and privileged port connections.",
        "source\n| where not(ActionType == \"ConnectionSuccess\" and RemotePort in (123, 53) and RemoteIPType == \"Private\")",
    ),
    "deviceprocessevents": (
        20.0,
        "Drop trusted monitoring-agent child process heartbeats (`ama_agent`, `systemd`) via DCR while keeping all interactive and shell executions.",
        "source\n| where not(FileName in~ (\"ama_agent.exe\", \"systemctl\") and InitiatingProcessFileName in~ (\"services.exe\", \"systemd\"))",
    ),
    "containerlogv2": (
        45.0,
        "Migrate verbose Kubernetes stdout/stderr container logs from Analytics ($4.30/GB) to Basic Logs ($0.65/GB) or filter INFO probes.",
        "source\n| where LogLevel !in~ (\" debug\", \"debug\", \"trace\") and not(LogMessage has \"/healthz\")",
    ),
    "containerlog": (
        45.0,
        "Upgrade legacy ContainerLog to ContainerLogV2 on Basic Logs ($0.65/GB) and drop liveness/readiness `/healthz` lines.",
        "source\n| where not(LogEntry has \"/healthz\" or LogEntry has \"/readyz\")",
    ),
    "apptraces": (
        40.0,
        "Filter application debug/informational traces via DCR or move AppTraces to Basic Logs unless actively queried by Sentinel rules.",
        "source\n| where SeverityLevel >= 2",
    ),
    "commonsecuritylog": (
        35.0,
        "Filter firewall allow DNS port-53 chatter and strip oversized URL/payload columns while retaining all deny/threat/IPS events.",
        "source\n| where not(DeviceAction == \"allow\" and DestinationPort == 53)\n| project-away RequestURL",
    ),
}


def _extract_persisted_daily_series(row: FinOpsSnapshot) -> list[float] | None:
    raw_tables = list(row.table_breakdown_json or [])
    if raw_tables and isinstance(raw_tables[0], dict):
        series = raw_tables[0].get("_daily_totals_series")
        if isinstance(series, list) and series:
            return [float(v or 0.0) for v in series]
    return None


def _build_deterministic_finops_summary(
    snap: dict[str, Any],
    *,
    daily_series: list[float] | None = None,
) -> dict[str, Any]:
    """Compute telemetry-grounded ranked spend drivers, ranked savings actions, and deduplicated net math."""
    lookback_days = int(snap.get("lookback_days") or 30)
    payg_rate = float(snap.get("payg_usd_per_gb") or DEFAULT_PAYG_USD_PER_GB)
    current_tier_gb = int(snap.get("current_tier_gb") or 0)
    recommended_tier_gb = int(snap.get("recommended_tier_gb") or 0)
    total_gb = float(snap.get("total_billable_gb") or 0.0)
    avg_daily_gb = float(snap.get("avg_daily_gb") or 0.0)
    p50_daily_gb = float(snap.get("p50_daily_gb") or avg_daily_gb)
    p90_daily_gb = float(snap.get("p90_daily_gb") or avg_daily_gb)
    est_monthly_usd = float(snap.get("estimated_monthly_usd") or 0.0)
    tier_savings_usd = float(snap.get("monthly_savings_usd") or 0.0)

    tables = sorted(
        list(snap.get("table_breakdown") or []),
        key=lambda t: (-float(t.get("monthly_usd") or 0.0), str(t.get("table_name") or "")),
    )
    zombies = sorted(
        list(snap.get("zombie_tables") or []),
        key=lambda z: (
            -float(z.get("estimated_tier_switch_savings_usd") or z.get("monthly_usd") or 0.0),
            str(z.get("table_name") or ""),
        ),
    )
    spikes = sorted(
        list(snap.get("spikes") or []),
        key=lambda s: (-float(s.get("delta_gb") or 0.0), str(s.get("table_name") or "")),
    )
    dcr_recs = sorted(
        list(snap.get("dcr_recommendations") or []),
        key=lambda r: (
            -float(r.get("est_monthly_savings_usd") or r.get("estimated_monthly_savings_usd") or 0.0),
            str(r.get("table_name") or ""),
        ),
    )

    spikes_by_low = {str(s.get("table_name") or "").lower(): s for s in spikes if s.get("table_name")}
    zombies_by_low = {str(z.get("table_name") or "").lower(): z for z in zombies if z.get("table_name")}
    dcr_by_low = {str(r.get("table_name") or "").lower(): r for r in dcr_recs if r.get("table_name")}

    table_usd_sum = sum(float(t.get("monthly_usd") or 0.0) for t in tables)
    denom_usd = table_usd_sum if table_usd_sum > 0.0 else max(est_monthly_usd, 0.01)

    # 1) Ranked Spend Drivers (#1..#8)
    spend_drivers: list[dict[str, Any]] = []
    top_slice = tables[:8]
    for idx, t in enumerate(top_slice, start=1):
        tname = str(t.get("table_name") or "")
        t_low = tname.lower()
        plan = str(t.get("plan") or "Analytics")
        sol = str(t.get("solution") or "LogManagement")
        m_usd = round(float(t.get("monthly_usd") or 0.0), 2)
        d_gb = round(float(t.get("daily_gb") or 0.0), 2)
        t_gb = round(float(t.get("total_gb") or (d_gb * lookback_days)), 2)
        pct = round((m_usd / denom_usd) * 100.0, 1) if denom_usd > 0 else 0.0

        rules_list = [str(x) for x in (t.get("referenced_by_rules") or [])]
        wb_list = [str(x) for x in (t.get("referenced_by_workbooks") or [])]
        hunt_list = [str(x) for x in (t.get("referenced_by_hunts") or [])]
        ref_count = int(t.get("referenced_by_count") or (len(rules_list) + len(wb_list) + len(hunt_list)))
        is_zombie = bool(t.get("is_zombie")) or (t_low in zombies_by_low)

        sp = spikes_by_low.get(t_low)
        has_spike = sp is not None
        spike_delta = round(float(sp.get("delta_gb") or 0.0), 2) if sp else 0.0
        spike_ratio = round(float(sp.get("ratio") or 1.0), 2) if sp else 1.0
        spike_cause = str(sp.get("root_cause") or sp.get("root_cause_summary") or "").strip() if sp else ""

        if is_zombie:
            roi_status = "zombie"
            roi_note = (
                "0 active Analytics Rules, 0 Workbooks, and 0 Saved Hunts query this table — "
                "100% unmonitored Analytics-tier spend."
            )
        elif rules_list:
            roi_status = "high_roi"
            sample_rules = ", ".join(rules_list[:2])
            more_rules = f" +{len(rules_list) - 2} more" if len(rules_list) > 2 else ""
            roi_note = (
                f"Actively powers {len(rules_list)} Analytics Rule{'s' if len(rules_list) != 1 else ''} "
                f"({sample_rules}{more_rules})"
                + (f", {len(wb_list)} Workbook{'s' if len(wb_list) != 1 else ''}" if wb_list else "")
                + (f", and {len(hunt_list)} Saved Hunt{'s' if len(hunt_list) != 1 else ''}" if hunt_list else "")
                + "."
            )
        elif wb_list or hunt_list or ref_count > 0:
            roi_status = "hunt_or_workbook"
            roi_note = (
                f"0 scheduled Analytics Rules, but referenced by {len(wb_list)} Workbook(s) and "
                f"{len(hunt_list)} Saved Hunt(s) — candidate for Basic Logs or targeted DCR trimming."
            )
        elif t_low in _SYSTEM_NON_ZOMBIE_TABLES:
            roi_status = "platform"
            roi_note = "Core Sentinel/Log Analytics platform telemetry table."
        else:
            roi_status = "low_roi"
            roi_note = "Unreferenced by active scheduled rules; review whether full Analytics retention is required."

        spike_sentence = ""
        if has_spike and spike_delta > 0:
            spike_sentence = (
                f" Active surge: +{spike_delta:.1f} GB/day ({spike_ratio:.1f}× baseline)"
                + (f" — {spike_cause}" if spike_cause else ".")
            )

        spend_drivers.append(
            {
                "id": f"spend-{idx}",
                "rank": idx,
                "table_name": tname,
                "solution": sol,
                "plan": plan,
                "monthly_usd": m_usd,
                "daily_gb": d_gb,
                "total_gb": t_gb,
                "pct_of_total": pct,
                "rules_count": len(rules_list),
                "workbooks_count": len(wb_list),
                "hunts_count": len(hunt_list),
                "referenced_by_count": ref_count,
                "is_zombie": is_zombie,
                "has_spike": has_spike,
                "spike_delta_gb": spike_delta,
                "spike_ratio": spike_ratio,
                "roi_status": roi_status,
                "headline": f"{tname} drives ${m_usd:,.0f}/mo ({pct:.1f}% of bill · {d_gb:.1f} GB/day on {plan})",
                "detail": f"{roi_note}{spike_sentence}".strip(),
            }
        )

    if len(tables) > 8:
        tail = tables[8:]
        tail_usd = round(sum(float(t.get("monthly_usd") or 0.0) for t in tail), 2)
        if tail_usd > 0:
            tail_gb = round(sum(float(t.get("daily_gb") or 0.0) for t in tail), 2)
            tail_pct = round((tail_usd / denom_usd) * 100.0, 1) if denom_usd > 0 else 0.0
            tail_zombies = sum(1 for t in tail if t.get("is_zombie"))
            spend_drivers.append(
                {
                    "id": "spend-tail",
                    "rank": len(spend_drivers) + 1,
                    "table_name": f"Remaining {len(tail)} Billable Tables",
                    "solution": "Multi-Solution",
                    "plan": "Mixed",
                    "monthly_usd": tail_usd,
                    "daily_gb": tail_gb,
                    "total_gb": round(tail_gb * lookback_days, 2),
                    "pct_of_total": tail_pct,
                    "rules_count": 0,
                    "workbooks_count": 0,
                    "hunts_count": 0,
                    "referenced_by_count": 0,
                    "is_zombie": tail_zombies > 0,
                    "has_spike": False,
                    "spike_delta_gb": 0.0,
                    "spike_ratio": 1.0,
                    "roi_status": "platform",
                    "headline": f"{len(tail)} smaller long-tail tables combine for ${tail_usd:,.0f}/mo ({tail_pct:.1f}% · {tail_gb:.1f} GB/day)",
                    "detail": (
                        f"Distributed across {len(tail)} lower-volume tables"
                        + (
                            f", including {tail_zombies} unreferenced Zombie table(s) eligible for Basic Logs."
                            if tail_zombies > 0
                            else "."
                        )
                    ),
                }
            )

    # 2) Candidate Savings Actions (deduplicated per table, then ranked strictly by $ saved desc)
    raw_actions: list[dict[str, Any]] = []
    covered_table_low: set[str] = set()
    zombie_migrated_daily_gb = 0.0
    dcr_trimmed_daily_gb = 0.0

    # 2a) Commitment Tier Right-Sizing (ONLY when recommended_tier_gb differs from active current_tier_gb!)
    if tier_savings_usd > 0.0 and recommended_tier_gb != current_tier_gb:
        cur_label = (
            f"{current_tier_gb:,} GB/day Commitment Tier"
            if current_tier_gb > 0
            else f"Pay-As-You-Go (${payg_rate:.2f}/GB)"
        )
        rec_label = (
            f"{recommended_tier_gb:,} GB/day Commitment Tier"
            if recommended_tier_gb > 0
            else f"Pay-As-You-Go (${payg_rate:.2f}/GB)"
        )
        is_upgrade = recommended_tier_gb > current_tier_gb
        verb = "Upgrade" if is_upgrade else "Downsize"
        raw_actions.append(
            {
                "category": "commitment_tier",
                "table_name": None,
                "est_monthly_savings_usd": round(tier_savings_usd, 2),
                "est_reduction_pct": round((tier_savings_usd / max(est_monthly_usd, 0.01)) * 100.0, 1),
                "effort": "quick_win",
                "risk_level": "zero_detection_risk",
                "action_label": "Compare Commitment Tiers",
                "target_tab": "commitment-tiers",
                "suggested_kql": None,
                "headline": f"{verb} billing from {cur_label} to {rec_label}",
                "detail": (
                    f"Workspace averages {avg_daily_gb:.1f} GB/day (P50 {p50_daily_gb:.1f} GB/d · P90 {p90_daily_gb:.1f} GB/d), "
                    + (
                        f"clearing the {recommended_tier_gb:,} GB/day break-even floor and locking in an immediate "
                        f"${tier_savings_usd:,.0f}/mo unit-rate discount over your current {cur_label}."
                        if is_upgrade
                        else f"falling below your current {cur_label} floor; right-sizing to {rec_label} saves ${tier_savings_usd:,.0f}/mo in unused daily commitment."
                    )
                ),
                "risk_note": (
                    "Zero detection impact — pure Sentinel & Log Analytics billing tier change (31-day commitment window before downward tier changes)."
                    if is_upgrade
                    else "Zero detection impact — Azure enforces a 31-day wait after the last Commitment Tier increase before downsizing."
                ),
            }
        )

    # 2b) Per-table deduplicated choice between Zombie -> Basic Logs vs DCR Filter
    all_candidate_tables: list[str] = []
    for z in zombies:
        tn = str(z.get("table_name") or "")
        if tn and tn.lower() not in {x.lower() for x in all_candidate_tables}:
            all_candidate_tables.append(tn)
    for r in dcr_recs:
        tn = str(r.get("table_name") or "")
        if tn and tn.lower() not in {x.lower() for x in all_candidate_tables}:
            all_candidate_tables.append(tn)

    zombie_individual_actions: list[dict[str, Any]] = []
    for tn in all_candidate_tables:
        t_low = tn.lower()
        z_item = zombies_by_low.get(t_low)
        d_item = dcr_by_low.get(t_low)
        sp_item = spikes_by_low.get(t_low)
        tbl_row = next((t for t in tables if str(t.get("table_name") or "").lower() == t_low), None)
        t_daily_gb = float((tbl_row or z_item or {}).get("daily_gb") or 0.0)
        t_plan = str((tbl_row or z_item or {}).get("plan") or "Analytics")

        z_sav = float(z_item.get("estimated_tier_switch_savings_usd") or 0.0) if z_item else 0.0
        d_sav = (
            float(d_item.get("est_monthly_savings_usd") or d_item.get("estimated_monthly_savings_usd") or 0.0)
            if d_item
            else 0.0
        )

        # If unreferenced Zombie table saves more by re-tiering to Basic Logs than partial DCR filtering:
        if z_item is not None and z_sav >= d_sav and z_sav > 0:
            covered_table_low.add(t_low)
            if t_plan.lower() == "analytics":
                zombie_migrated_daily_gb += t_daily_gb
            alt_dcr = (
                f" Alternatively, keep in Analytics and apply a DCR filter to save ~${d_sav:,.0f}/mo."
                if d_item and d_sav > 0
                else ""
            )
            zombie_individual_actions.append(
                {
                    "category": "basic_logs_tier",
                    "table_name": tn,
                    "est_monthly_savings_usd": round(z_sav, 2),
                    "est_reduction_pct": round(
                        (z_sav / max(float(z_item.get("monthly_usd") or z_sav), 0.01)) * 100.0, 1
                    ),
                    "effort": "quick_win",
                    "risk_level": "zero_detection_risk",
                    "action_label": "Inspect Zombie Table",
                    "target_tab": "zombie-tables",
                    "suggested_kql": d_item.get("transform_kql") if d_item else None,
                    "headline": f"Re-tier Zombie table {tn} from Analytics to Basic Logs (${BASIC_LOGS_USD_PER_GB:.2f}/GB)",
                    "detail": (
                        f"Ingests {t_daily_gb:.1f} GB/day (${float(z_item.get('monthly_usd') or 0.0):,.0f}/mo) with "
                        f"0 active Analytics Rules, 0 Workbooks, and 0 Saved Hunts.{alt_dcr}"
                    ),
                    "risk_note": "0 scheduled detections affected; Basic Logs retain 8-day interactive KQL search + search jobs (small per-GB scan fee when queried).",
                }
            )
        elif d_item is not None and d_sav > 0:
            covered_table_low.add(t_low)
            red_pct = float(d_item.get("est_reduction_pct") or d_item.get("estimated_reduction_pct") or 30.0)
            if t_plan.lower() == "analytics":
                dcr_trimmed_daily_gb += t_daily_gb * min(0.95, max(0.0, red_pct / 100.0))
            reason = str(d_item.get("reason") or "High-volume repetitive noise eligible for ingestion-time filtering.").strip()
            spike_ctx = ""
            if sp_item and float(sp_item.get("delta_gb") or 0.0) > 0:
                spike_ctx = (
                    f" Stops active +{float(sp_item['delta_gb']):.1f} GB/day surge "
                    f"({float(sp_item.get('ratio') or 1.0):.1f}× baseline)."
                )
            raw_actions.append(
                {
                    "category": "spike_remediation" if sp_item else "dcr_filter",
                    "table_name": tn,
                    "est_monthly_savings_usd": round(d_sav, 2),
                    "est_reduction_pct": round(red_pct, 1),
                    "effort": "low_effort",
                    "risk_level": "low_risk",
                    "action_label": "Open in DCR Wizard",
                    "target_tab": "dcr-wizard",
                    "suggested_kql": str(d_item.get("transform_kql") or ""),
                    "headline": (
                        f"Deploy DCR transformKql on {tn} to drop ~{red_pct:.0f}% noise"
                        + (" & curb active spike" if sp_item else "")
                    ),
                    "detail": f"{reason}{spike_ctx}".strip(),
                    "risk_note": "Test transformKql in the DCR Wizard against 7-day sample rows to confirm active Analytics Rules keep all required columns and events.",
                }
            )

    # Keep top 5 individual Zombie actions + roll up remaining Zombie tables cleanly if >5
    zombie_individual_actions.sort(key=lambda a: -float(a["est_monthly_savings_usd"]))
    if len(zombie_individual_actions) <= 5:
        raw_actions.extend(zombie_individual_actions)
    else:
        raw_actions.extend(zombie_individual_actions[:4])
        rem_z = zombie_individual_actions[4:]
        rem_sav = round(sum(float(x["est_monthly_savings_usd"]) for x in rem_z), 2)
        rem_names = ", ".join(str(x["table_name"]) for x in rem_z[:4])
        more_s = f" +{len(rem_z) - 4} more" if len(rem_z) > 4 else ""
        raw_actions.append(
            {
                "category": "basic_logs_tier",
                "table_name": str(rem_z[0]["table_name"]),
                "est_monthly_savings_usd": rem_sav,
                "est_reduction_pct": 84.9,
                "effort": "quick_win",
                "risk_level": "zero_detection_risk",
                "action_label": "View All Zombie Tables",
                "target_tab": "zombie-tables",
                "suggested_kql": None,
                "headline": f"Batch-migrate {len(rem_z)} additional Zombie tables ({rem_names}{more_s}) to Basic/Auxiliary Logs",
                "detail": f"Combined unmonitored ingestion across {len(rem_z)} tables with 0 active rules, workbooks, or saved hunts.",
                "risk_note": "Zero scheduled rule impact; move archival-only compliance logs to Auxiliary ($0.15/GB) for maximum savings.",
            }
        )

    # 2c) Live-workspace table hygiene recommendations when fewer than 4 concrete levers fired
    if len(raw_actions) < 4:
        for t in tables:
            if len(raw_actions) >= 6:
                break
            tn = str(t.get("table_name") or "")
            t_low = tn.lower()
            m_usd = float(t.get("monthly_usd") or 0.0)
            d_gb = float(t.get("daily_gb") or 0.0)
            plan = str(t.get("plan") or "Analytics")
            if not tn or t_low in covered_table_low or m_usd < 5.0 or plan.lower() != "analytics":
                continue
            tmpl = _LIVE_TABLE_HYGIENE_TEMPLATES.get(t_low)
            if tmpl is None and tn.endswith("_CL"):
                tmpl = (
                    35.0,
                    f"Audit custom table {tn} for verbose debug fields (`project-away`) or switch to Basic Logs if used only for ad-hoc forensic lookups.",
                    "source\n| where isnotempty(TimeGenerated)",
                )
            if tmpl is not None:
                red_pct, advice, sample_kql = tmpl
                est_sav = round(m_usd * (red_pct / 100.0), 2)
                if est_sav < 2.0:
                    continue
                covered_table_low.add(t_low)
                dcr_trimmed_daily_gb += d_gb * (red_pct / 100.0)
                raw_actions.append(
                    {
                        "category": "dcr_filter",
                        "table_name": tn,
                        "est_monthly_savings_usd": est_sav,
                        "est_reduction_pct": red_pct,
                        "effort": "low_effort",
                        "risk_level": "low_risk",
                        "action_label": "Open in DCR Wizard",
                        "target_tab": "dcr-wizard",
                        "suggested_kql": sample_kql,
                        "headline": f"Trim ~{red_pct:.0f}% high-volume chatter in {tn} via DCR transformation",
                        "detail": f"{tn} currently costs ${m_usd:,.0f}/mo ({d_gb:.2f} GB/day). {advice}",
                        "risk_note": f"Verify against the {int(t.get('referenced_by_count') or 0)} rule/workbook reference(s) on {tn} before deploying DCR.",
                    }
                )

    # Always include retention/archive hygiene guidance if still sparse (e.g. tiny workspace)
    if not raw_actions and est_monthly_usd > 0:
        raw_actions.append(
            {
                "category": "retention_hygiene",
                "table_name": tables[0]["table_name"] if tables else None,
                "est_monthly_savings_usd": round(est_monthly_usd * 0.15, 2),
                "est_reduction_pct": 15.0,
                "effort": "low_effort",
                "risk_level": "low_risk",
                "action_label": "Open DCR Wizard",
                "target_tab": "dcr-wizard",
                "suggested_kql": None,
                "headline": "Apply column-slimming DCR `project-away` filters & cap interactive retention at 90 days",
                "detail": (
                    f"Workspace ingestion is {avg_daily_gb:.2f} GB/day (${est_monthly_usd:,.2f}/mo). "
                    "Sentinel includes 90 days of interactive retention free; move long-term compliance retention to Archive tier and strip bulky raw payload columns via DCR."
                ),
                "risk_note": "Stay on Pay-As-You-Go until sustained daily Analytics volume exceeds ~85 GB/day (100 GB/day Commitment Tier break-even).",
            }
        )

    # Sort savings_actions strictly highest $ -> lowest $ and assign 1-based ranks
    raw_actions.sort(
        key=lambda a: (-float(a.get("est_monthly_savings_usd") or 0.0), str(a.get("headline") or ""))
    )
    savings_actions: list[dict[str, Any]] = []
    for idx, act in enumerate(raw_actions[:8], start=1):
        savings_actions.append(
            {
                "id": f"save-{idx}",
                "rank": idx,
                **act,
            }
        )

    # 3) Deduplicated Net Combined Savings Math (re-evaluating Commitment Tier AFTER volume reductions)
    gross_actions_sum_usd = round(
        sum(float(a.get("est_monthly_savings_usd") or 0.0) for a in savings_actions), 2
    )
    analytics_daily_gb = sum(
        float(t.get("daily_gb") or 0.0)
        for t in tables
        if str(t.get("plan") or "Analytics").lower() == "analytics"
    )
    if analytics_daily_gb <= 0.0:
        analytics_daily_gb = avg_daily_gb
    non_analytics_monthly_usd = sum(
        float(t.get("monthly_usd") or 0.0)
        for t in tables
        if str(t.get("plan") or "Analytics").lower() != "analytics"
    )

    removed_analytics_daily_gb = min(analytics_daily_gb, zombie_migrated_daily_gb + dcr_trimmed_daily_gb)
    post_opt_analytics_daily_gb = max(0.0, analytics_daily_gb - removed_analytics_daily_gb)
    scale_factor = (
        (post_opt_analytics_daily_gb / analytics_daily_gb) if analytics_daily_gb > 0.0 else 1.0
    )
    scaled_series = (
        [max(0.0, g * scale_factor) for g in daily_series] if daily_series else None
    )
    post_tier_eval = evaluate_commitment_tiers(
        scaled_series,
        avg_daily_gb=post_opt_analytics_daily_gb,
        payg_usd_per_gb=payg_rate,
        current_tier_gb=current_tier_gb,
    )
    post_opt_tier_gb = int(post_tier_eval["recommended_tier_gb"])
    post_analytics_cost = float(
        post_tier_eval["recommended_monthly_usd"]
        if (tier_savings_usd > 0.0 or post_opt_tier_gb != current_tier_gb)
        else post_tier_eval["current_monthly_usd"]
    )
    post_opt_monthly_usd = round(
        post_analytics_cost
        + non_analytics_monthly_usd
        + (zombie_migrated_daily_gb * BILLING_DAYS_PER_MONTH * BASIC_LOGS_USD_PER_GB),
        2,
    )
    computed_net_savings = round(max(0.0, est_monthly_usd - post_opt_monthly_usd), 2)
    net_monthly_savings_usd = (
        min(gross_actions_sum_usd, computed_net_savings)
        if computed_net_savings > 0.0
        else gross_actions_sum_usd
    )
    net_savings_pct = (
        round((net_monthly_savings_usd / est_monthly_usd) * 100.0, 1)
        if est_monthly_usd > 0.0
        else 0.0
    )

    top3 = tables[:3]
    top3_usd = sum(float(t.get("monthly_usd") or 0.0) for t in top3)
    top3_pct = round((top3_usd / denom_usd) * 100.0, 1) if denom_usd > 0 and top3 else 0.0
    top3_names = ", ".join(str(t.get("table_name") or "") for t in top3)
    active_tier_sav_vs_payg = float(snap.get("active_tier_savings_vs_payg_usd") or 0.0)

    active_tier_clause = ""
    if current_tier_gb > 0 and recommended_tier_gb == current_tier_gb:
        active_tier_clause = (
            f" Your workspace is already optimally placed on the {current_tier_gb:,} GB/day Commitment Tier"
            + (
                f" (already saving ~${active_tier_sav_vs_payg:,.0f}/mo vs. Pay-As-You-Go)."
                if active_tier_sav_vs_payg > 0
                else "."
            )
        )
    elif current_tier_gb > 0:
        active_tier_clause = f" Active billing tier: {current_tier_gb:,} GB/day Commitment Tier."

    executive_headline = (
        f"Your top {len(top3)} table{'s' if len(top3) != 1 else ''} ({top3_names or 'N/A'}) drive "
        f"{top3_pct:.1f}% (${top3_usd:,.0f}/mo) of your ${est_monthly_usd:,.0f}/mo {lookback_days}-day Sentinel bill."
        f"{active_tier_clause} "
        f"Executing the {len(savings_actions)} ranked actions below can cut an additional "
        f"~${net_monthly_savings_usd:,.0f}/mo ({net_savings_pct:.1f}%) without reducing active detection coverage."
        if tables
        else "No billable ingestion rows were returned in the selected lookback window."
    )

    if gross_actions_sum_usd > net_monthly_savings_usd + 10.0:
        tier_shift_clause = (
            f" and shifts your optimal post-cleanup Commitment Tier to "
            f"{post_opt_tier_gb:,} GB/day"
            if post_opt_tier_gb > 0 and post_opt_tier_gb != recommended_tier_gb
            else (
                " and drops daily Analytics volume below Commitment Tier break-even (back to Pay-As-You-Go)"
                if post_opt_tier_gb == 0 and recommended_tier_gb > 0
                else ""
            )
        )
        reconciliation_note = (
            f"Standalone action savings sum to ${gross_actions_sum_usd:,.0f}/mo; after deduplicating volume "
            f"reductions ({removed_analytics_daily_gb:.1f} GB/day removed from Analytics){tier_shift_clause}, "
            f"true net combined savings is ${net_monthly_savings_usd:,.0f}/mo "
            f"(projected bill: ${est_monthly_usd:,.0f}/mo → ${max(0.0, est_monthly_usd - net_monthly_savings_usd):,.0f}/mo)."
        )
    elif current_tier_gb > 0 and recommended_tier_gb == current_tier_gb:
        overage_gb = max(0.0, avg_daily_gb - float(current_tier_gb))
        reconciliation_note = (
            f"Active {current_tier_gb:,} GB/day Commitment Tier is already optimal for your {avg_daily_gb:.1f} GB/day burn"
            + (
                f" (~{overage_gb:.1f} GB/day daily overage above your {current_tier_gb:,} GB/day floor); "
                if overage_gb > 0.5
                else "; "
            )
            + f"projected bill drops from ${est_monthly_usd:,.0f}/mo to "
            f"${max(0.0, est_monthly_usd - net_monthly_savings_usd):,.0f}/mo (~${net_monthly_savings_usd * 12:,.0f}/yr saved)."
        )
    elif avg_daily_gb < 85.0 and current_tier_gb == 0:
        reconciliation_note = (
            f"At {avg_daily_gb:.1f} GB/day, staying on Pay-As-You-Go (${payg_rate:.2f}/GB) is cheaper than the "
            f"100 GB/day Commitment Tier (break-even ~85 GB/day); focus on DCR filtering and Basic Logs tiering first."
        )
    else:
        reconciliation_note = (
            f"Projected net monthly spend drops from ${est_monthly_usd:,.0f}/mo to "
            f"${max(0.0, est_monthly_usd - net_monthly_savings_usd):,.0f}/mo "
            f"(~${net_monthly_savings_usd * 12:,.0f}/yr annualized savings)."
        )

    return {
        "snapshot_id": snap.get("id"),
        "workspace_id": snap.get("workspace_id"),
        "source": "deterministic",
        "provider": None,
        "model": None,
        "generated_at": _iso(_now()),
        "payg_usd_per_gb": round(payg_rate, 4),
        "current_tier_gb": current_tier_gb,
        "estimated_monthly_usd": round(est_monthly_usd, 2),
        "gross_actions_monthly_savings_usd": gross_actions_sum_usd,
        "net_monthly_savings_usd": net_monthly_savings_usd,
        "net_savings_pct": net_savings_pct,
        "post_optimization_daily_gb": round(post_opt_analytics_daily_gb, 2),
        "post_optimization_recommended_tier_gb": post_opt_tier_gb,
        "executive_headline": executive_headline,
        "reconciliation_note": reconciliation_note,
        "spend_drivers": spend_drivers,
        "savings_actions": savings_actions,
    }


async def generate_finops_ai_summary(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    snapshot_id: str | None = None,
    workspace_id: str | None = None,
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
    current_tier_gb: int | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Generate (or return cached) ranked AI Spend & Savings Executive Summary for a FinOpsSnapshot."""
    eff_payg = max(0.01, float(payg_usd_per_gb or DEFAULT_PAYG_USD_PER_GB))

    row: FinOpsSnapshot | None = None
    if snapshot_id:
        candidate = await db.get(FinOpsSnapshot, snapshot_id)
        if candidate is not None and candidate.tenant_id == tenant_id:
            row = candidate

    if row is None:
        ws = resolve_workspace(workspace_id)
        wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
        row = (
            await db.execute(
                select(FinOpsSnapshot)
                .where(
                    FinOpsSnapshot.tenant_id == tenant_id,
                    FinOpsSnapshot.workspace_id == wid,
                )
                .order_by(FinOpsSnapshot.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

    if row is None:
        raise HTTPException(status_code=404, detail="No FinOps snapshot found; run 30d ingestion analysis first.")

    serialized = _serialize_finops_snapshot(
        row,
        payg_usd_per_gb=eff_payg,
        current_tier_gb=current_tier_gb,
    )
    eff_tier = int(serialized["current_tier_gb"])
    if not force and isinstance(serialized.get("ai_summary"), dict):
        return {"ai_summary": serialized["ai_summary"], "snapshot_id": row.id}

    daily_series = _extract_persisted_daily_series(row)
    summary = _build_deterministic_finops_summary(serialized, daily_series=daily_series)

    if _is_llm_configured() and summary["spend_drivers"]:
        try:
            from app.core.llm_config import get_active

            active_cfg = get_active()
            provider_name = str(active_cfg.get("provider") or "")
            model_name = str(active_cfg.get("model") or "")
            provider = build_provider(get_settings())

            compact_ledger = {
                "lookback_days": serialized["lookback_days"],
                "estimated_monthly_usd": summary["estimated_monthly_usd"],
                "avg_daily_gb": serialized["avg_daily_gb"],
                "p50_daily_gb": serialized["p50_daily_gb"],
                "p90_daily_gb": serialized["p90_daily_gb"],
                "current_tier_gb": eff_tier,
                "recommended_tier_gb": serialized["recommended_tier_gb"],
                "active_tier_savings_vs_payg_usd": serialized.get("active_tier_savings_vs_payg_usd", 0.0),
                "net_monthly_savings_usd": summary["net_monthly_savings_usd"],
                "net_savings_pct": summary["net_savings_pct"],
                "post_optimization_recommended_tier_gb": summary["post_optimization_recommended_tier_gb"],
                "spend_drivers": [
                    {
                        "id": d["id"],
                        "rank": d["rank"],
                        "table_name": d["table_name"],
                        "plan": d["plan"],
                        "monthly_usd": d["monthly_usd"],
                        "pct_of_total": d["pct_of_total"],
                        "daily_gb": d["daily_gb"],
                        "rules_count": d["rules_count"],
                        "workbooks_count": d["workbooks_count"],
                        "hunts_count": d["hunts_count"],
                        "is_zombie": d["is_zombie"],
                        "has_spike": d["has_spike"],
                        "spike_delta_gb": d["spike_delta_gb"],
                        "baseline_detail": d["detail"],
                    }
                    for d in summary["spend_drivers"]
                ],
                "savings_actions": [
                    {
                        "id": a["id"],
                        "rank": a["rank"],
                        "category": a["category"],
                        "table_name": a["table_name"],
                        "est_monthly_savings_usd": a["est_monthly_savings_usd"],
                        "est_reduction_pct": a["est_reduction_pct"],
                        "baseline_headline": a["headline"],
                        "baseline_detail": a["detail"],
                        "baseline_risk_note": a["risk_note"],
                    }
                    for a in summary["savings_actions"]
                ],
            }

            prompt = (
                "You are a Principal Microsoft Sentinel FinOps & Detection Architect.\n"
                "Given the exact telemetry-grounded FinOps ledger JSON below, sharpen the executive briefing "
                "for a SOC Director. Keep ALL dollar figures, percentages, GB/day numbers, table names, and "
                "rule counts 100% faithful to the ledger — NEVER invent numbers or change the ranking order.\n"
                "CRITICAL: `current_tier_gb` is the Commitment Tier the workspace ALREADY HAS (`0` means Pay-As-You-Go). "
                "If `current_tier_gb > 0` and `current_tier_gb == recommended_tier_gb`, explicitly acknowledge that "
                "their active Commitment Tier is already optimal — NEVER tell them to buy or switch to the tier they already own.\n\n"
                "Return ONLY valid JSON matching this exact shape (no markdown fences):\n"
                "{\n"
                '  "executive_headline": "1-2 crisp sentences summarizing where spend goes and net monthly/annual savings",\n'
                '  "reconciliation_note": "1 sentence explaining deduplicated net savings and Commitment Tier interplay",\n'
                '  "spend_drivers": [{"id": "spend-1", "headline": "concise cost driver title", "detail": "specific why + detection ROI + spike impact"}],\n'
                '  "savings_actions": [{"id": "save-1", "headline": "specific action to take", "detail": "concrete how-to & dollar rationale", "risk_note": "detection safety / operational trade-off"}]\n'
                "}\n\n"
                f"FINOPS LEDGER:\n{json.dumps(compact_ledger, separators=(',', ':'))}"
            )

            async def _collect_llm() -> str:
                buf = ""
                async for ev in provider.stream(
                    [{"role": "user", "content": prompt}],
                    None,
                    max_tokens=4096,
                ):
                    if ev.type == "token":
                        buf += ev.text
                return buf

            raw_text = await asyncio.wait_for(_collect_llm(), timeout=45.0)
            cleaned_json = raw_text.strip()
            if cleaned_json.startswith("```"):
                cleaned_json = re.sub(r"^```(?:json)?\s*", "", cleaned_json, flags=re.IGNORECASE)
                cleaned_json = re.sub(r"\s*```$", "", cleaned_json)
            parsed = safe_json_parse(cleaned_json, default=None)
            if isinstance(parsed, dict):
                if isinstance(parsed.get("executive_headline"), str) and parsed["executive_headline"].strip():
                    summary["executive_headline"] = parsed["executive_headline"].strip()
                if isinstance(parsed.get("reconciliation_note"), str) and parsed["reconciliation_note"].strip():
                    summary["reconciliation_note"] = parsed["reconciliation_note"].strip()

                llm_spend_by_id = {
                    str(item.get("id")): item
                    for item in (parsed.get("spend_drivers") or [])
                    if isinstance(item, dict) and item.get("id")
                }
                for d in summary["spend_drivers"]:
                    ov = llm_spend_by_id.get(d["id"])
                    if ov:
                        if isinstance(ov.get("headline"), str) and ov["headline"].strip():
                            d["headline"] = ov["headline"].strip()
                        if isinstance(ov.get("detail"), str) and ov["detail"].strip():
                            d["detail"] = ov["detail"].strip()

                llm_save_by_id = {
                    str(item.get("id")): item
                    for item in (parsed.get("savings_actions") or [])
                    if isinstance(item, dict) and item.get("id")
                }
                for a in summary["savings_actions"]:
                    ov = llm_save_by_id.get(a["id"])
                    if ov:
                        if isinstance(ov.get("headline"), str) and ov["headline"].strip():
                            a["headline"] = ov["headline"].strip()
                        if isinstance(ov.get("detail"), str) and ov["detail"].strip():
                            a["detail"] = ov["detail"].strip()
                        if isinstance(ov.get("risk_note"), str) and ov["risk_note"].strip():
                            a["risk_note"] = ov["risk_note"].strip()

                summary["source"] = "ai"
                summary["provider"] = provider_name or "llm"
                summary["model"] = model_name or None
                summary["generated_at"] = _iso(_now())
        except Exception:  # noqa: BLE001
            # Fall back seamlessly to the deterministic grounded summary
            pass

    row.ai_summary_json = summary
    await db.commit()
    return {"ai_summary": summary, "snapshot_id": row.id}


_XDR_ADVANCED_HUNTING_TABLES: frozenset[str] = frozenset(
    {
        "deviceprocessevents",
        "devicenetworkevents",
        "devicefileevents",
        "deviceevents",
        "devicelogonevents",
        "deviceregistryevents",
        "deviceimageloadevents",
        "deviceinfo",
        "devicenetworkinfo",
        "devicefilecertificateinfo",
        "cloudappevents",
        "emailevents",
        "emailurlinfo",
        "emailattachmentinfo",
        "emailpostdeliveryevents",
        "urlclickevents",
        "identitylogonevents",
        "identityqueryevents",
        "identitydirectoryevents",
        "alertinfo",
        "alertevidence",
    }
)


def _classify_soc_rec(title: str, description: str) -> tuple[str, str]:
    t_low = (title or "").lower()
    d_low = (description or "").lower()
    m_stop = re.search(r"stop ingesting data into\s+([A-Za-z0-9_]+)", title or "", re.IGNORECASE)
    if m_stop:
        return "xdr_duplicate_ingestion", m_stop.group(1)
    m_cfg = re.search(r"configure data ingestion in your\s+([A-Za-z0-9_]+)\s+table", title or "", re.IGNORECASE)
    if m_cfg or "conditionalaccesspolicies" in d_low:
        tbl = m_cfg.group(1) if m_cfg else ("SigninLogs" if "signinlogs" in t_low else "")
        return "column_trim", tbl
    m_low = re.search(r"(?:low usage of|table)\s+([A-Za-z0-9_]+)\s+(?:table|wasn't queried)", title or "", re.IGNORECASE)
    if m_low:
        return "tier_migration", m_low.group(1)
    if "tuning" in t_low or "false positive" in d_low:
        return "detection_tuning", ""
    return "coverage_gap", ""


async def get_soc_optimization_advisor(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
) -> dict[str, Any]:
    """Read-only Microsoft Sentinel SOC Optimization (`recommendations`) + XDR dedup & column-trimmer advisor."""
    from app.core.http_pool import shared_async_client

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    unit_rate = max(0.5, float(payg_usd_per_gb or DEFAULT_PAYG_USD_PER_GB))

    # 1. Fetch 7d per-table billable GB/day from Usage (read-only KQL)
    usage_res = await execute_guarded_kql(
        "Usage\n| where TimeGenerated > ago(7d) and IsBillable == true\n"
        "| summarize AvgDailyGB = round(sum(Quantity) / 1024.0 / 7.0, 3) by DataType",
        workspace_id=wid,
        timespan="P7D",
        max_rows=300,
        purpose="SOC Optimization per-table daily GB correlation",
        db=db,
    )
    daily_gb_by_low: dict[str, float] = {}
    daily_gb_exact_name: dict[str, str] = {}
    for urow in usage_res.get("rows") or []:
        dt = str(urow.get("DataType") or "").strip()
        if dt:
            daily_gb_by_low[dt.lower()] = float(urow.get("AvgDailyGB") or 0.0)
            daily_gb_exact_name[dt.lower()] = dt

    items: list[dict[str, Any]] = []
    source_mode = "demo"

    if is_demo:
        from app.demo_sentinel_extensions import list_demo_soc_recommendations

        for raw in list_demo_soc_recommendations():
            tname = str(raw.get("table_name") or "").strip()
            d_gb = float(raw.get("daily_gb") or daily_gb_by_low.get(tname.lower(), 0.0))
            bucket = str(raw.get("bucket") or "coverage_gap")
            monthly_current = round(d_gb * BILLING_DAYS_PER_MONTH * unit_rate, 2)
            if bucket == "xdr_duplicate_ingestion":
                est_savings = round(monthly_current * 0.85, 2)
            elif bucket == "column_trim":
                est_savings = round(monthly_current * 0.45, 2)
            elif bucket == "tier_migration":
                basic_cost = d_gb * BILLING_DAYS_PER_MONTH * BASIC_LOGS_USD_PER_GB
                est_savings = round(max(0.0, monthly_current - basic_cost), 2)
            else:
                est_savings = 0.0
            items.append(
                {
                    **raw,
                    "daily_gb": round(d_gb, 2),
                    "monthly_current_usd": monthly_current,
                    "estimated_monthly_savings_usd": est_savings,
                }
            )
    else:
        arm_id = workspace_arm_id(ws) if ws else ""
        token, err = (await get_workspace_arm_token(ws)) if ws else (None, "No workspace")
        raw_recs: list[dict[str, Any]] = []
        if arm_id and token and not err:
            url = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights/recommendations?api-version=2024-01-01-preview"
            try:
                async with shared_async_client(timeout=20.0, caller_httpx=httpx) as client:
                    resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
                if resp.status_code == 200:
                    raw_recs = list((resp.json() or {}).get("value") or [])
                    source_mode = "live_arm"
            except Exception:  # noqa: BLE001
                raw_recs = []

        seen_dedup: set[tuple[str, str, str]] = set()
        for r in raw_recs:
            props = r.get("properties") or {}
            title = str(props.get("title") or r.get("name") or "").strip()
            state = str(props.get("state") or "Active").strip()
            desc = str(props.get("description") or "").strip()
            priority = str(props.get("priority") or "Medium").strip()
            cat = str(props.get("category") or "Optimization").strip()
            bucket, tbl = _classify_soc_rec(title, desc)
            dedup_key = (bucket, title.lower(), tbl.lower())
            if dedup_key in seen_dedup:
                continue
            seen_dedup.add(dedup_key)
            d_gb = daily_gb_by_low.get(tbl.lower(), 0.0) if tbl else 0.0
            monthly_current = round(d_gb * BILLING_DAYS_PER_MONTH * unit_rate, 2)
            transform_kql = None
            rec_action = ""
            if bucket == "xdr_duplicate_ingestion":
                est_savings = round(monthly_current * 0.85, 2)
                rec_action = (
                    f"{tbl} is already retained for 30d in Unified Defender XDR Advanced Hunting; "
                    "stop duplicate Analytics ingestion or apply a high-signal DCR filter."
                )
            elif bucket == "column_trim":
                est_savings = round(monthly_current * 0.45, 2)
                transform_kql = "source | project-away ConditionalAccessPolicies, AuthenticationProcessingDetails"
                rec_action = "Strip verbose ConditionalAccessPolicies JSON via workspace DCR transformKql."
            elif bucket == "tier_migration":
                basic_cost = d_gb * BILLING_DAYS_PER_MONTH * BASIC_LOGS_USD_PER_GB
                est_savings = round(max(0.0, monthly_current - basic_cost), 2)
                rec_action = (
                    f"Re-tier {tbl} from Analytics to Basic (${BASIC_LOGS_USD_PER_GB:.2f}/GB) "
                    f"or Auxiliary (${AUXILIARY_LOGS_USD_PER_GB:.2f}/GB)."
                )
            elif bucket == "detection_tuning":
                est_savings = 0.0
                rec_action = "Inspect high-benign closure patterns in SAW Rule Tuner."
            else:
                est_savings = 0.0
                rec_action = "Review recommended detection templates in SAW MITRE Coverage & Rule Studio."
            items.append(
                {
                    "id": str(r.get("name") or title)[:96],
                    "title": title,
                    "category": cat,
                    "bucket": bucket,
                    "priority": priority,
                    "state": state,
                    "table_name": daily_gb_exact_name.get(tbl.lower(), tbl),
                    "daily_gb": round(d_gb, 2),
                    "monthly_current_usd": monthly_current,
                    "estimated_monthly_savings_usd": est_savings,
                    "description": desc,
                    "recommended_action": rec_action,
                    "suggested_transform_kql": transform_kql,
                }
            )

        # Even if ARM recommendations didn't run or were empty, synthesize heuristic XDR & SigninLogs checks from live Usage
        existing_tables = {str(i.get("table_name") or "").lower() for i in items if i.get("state") == "Active"}
        for t_low, gb_val in daily_gb_by_low.items():
            if t_low in _XDR_ADVANCED_HUNTING_TABLES and gb_val >= 1.0 and t_low not in existing_tables:
                exact_t = daily_gb_exact_name.get(t_low, t_low)
                m_cur = round(gb_val * BILLING_DAYS_PER_MONTH * unit_rate, 2)
                items.append(
                    {
                        "id": f"heuristic-xdr-{t_low}",
                        "title": f"Evaluate Defender XDR Advanced Hunting overlap for {exact_t}",
                        "category": "CostOptimization",
                        "bucket": "xdr_duplicate_ingestion",
                        "priority": "High" if gb_val >= 10.0 else "Medium",
                        "state": "Active",
                        "table_name": exact_t,
                        "daily_gb": round(gb_val, 2),
                        "monthly_current_usd": m_cur,
                        "estimated_monthly_savings_usd": round(m_cur * 0.80, 2),
                        "description": f"{exact_t} is ingesting {gb_val:.2f} GB/day billable into Sentinel Analytics; verify whether Unified XDR 30d retention satisfies hunting needs.",
                        "recommended_action": "Filter noisy process/network events via DCR transformKql or rely on Defender XDR Advanced Hunting.",
                        "suggested_transform_kql": None,
                    }
                )

    items.sort(
        key=lambda x: (
            0 if str(x.get("state") or "").lower() == "active" else 1,
            -float(x.get("estimated_monthly_savings_usd") or 0.0),
            str(x.get("title") or ""),
        )
    )
    active_items = [i for i in items if str(i.get("state") or "").lower() == "active"]
    xdr_dup_savings = round(
        sum(float(i.get("estimated_monthly_savings_usd") or 0.0) for i in active_items if i["bucket"] == "xdr_duplicate_ingestion"),
        2,
    )
    col_trim_savings = round(
        sum(float(i.get("estimated_monthly_savings_usd") or 0.0) for i in active_items if i["bucket"] == "column_trim"),
        2,
    )
    tier_mig_savings = round(
        sum(float(i.get("estimated_monthly_savings_usd") or 0.0) for i in active_items if i["bucket"] == "tier_migration"),
        2,
    )

    return {
        "workspace_id": wid,
        "source": source_mode,
        "payg_usd_per_gb": unit_rate,
        "total_recommendations": len(items),
        "active_recommendations": len(active_items),
        "xdr_duplicate_monthly_savings_usd": xdr_dup_savings,
        "column_trim_monthly_savings_usd": col_trim_savings,
        "tier_migration_monthly_savings_usd": tier_mig_savings,
        "total_estimated_monthly_savings_usd": round(xdr_dup_savings + col_trim_savings + tier_mig_savings, 2),
        "recommendations": items,
        "checked_at": _iso(_now()),
    }


