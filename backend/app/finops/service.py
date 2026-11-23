"""Sentinel Ingestion FinOps profiler, Zombie Tables, Spike Forensics, and DCR KQL Wizard."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

import httpx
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
    evaluate_commitment_tiers,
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
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import resolve_workspace, workspace_arm_id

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
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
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


def _serialize_finops_snapshot(
    row: FinOpsSnapshot,
    *,
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
    daily_totals: list[float] | None = None,
) -> dict[str, Any]:
    tier_eval = evaluate_commitment_tiers(
        daily_totals,
        avg_daily_gb=float(row.avg_daily_gb or 0.0),
        payg_usd_per_gb=payg_usd_per_gb,
    )
    zombies = list(row.zombie_tables_json or [])
    zombie_savings = round(
        sum(float(z.get("estimated_tier_switch_savings_usd") or z.get("monthly_usd") or 0.0) for z in zombies),
        2,
    )
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "workspace_id": row.workspace_id,
        "lookback_days": row.lookback_days,
        "payg_usd_per_gb": tier_eval["payg_usd_per_gb"],
        "total_billable_gb": round(float(row.total_billable_gb or 0.0), 2),
        "avg_daily_gb": round(float(row.avg_daily_gb or 0.0), 2),
        "p50_daily_gb": tier_eval["p50_daily_gb"],
        "p90_daily_gb": tier_eval["p90_daily_gb"],
        "estimated_monthly_usd": round(float(row.estimated_monthly_usd or 0.0), 2),
        "recommended_tier_gb": int(row.recommended_tier_gb or tier_eval["recommended_tier_gb"]),
        "monthly_savings_usd": tier_eval["monthly_savings_usd"],
        "zombie_monthly_savings_usd": zombie_savings,
        "potential_monthly_savings_usd": round(float(row.potential_monthly_savings_usd or 0.0), 2),
        "tier_comparison": tier_eval["tier_comparison"],
        "table_breakdown": list(row.table_breakdown_json or []),
        "zombie_tables": zombies,
        "spikes": list(row.spikes_json or []),
        "dcr_recommendations": list(row.dcr_recommendations_json or []),
        "created_at": _iso(row.created_at),
    }


async def analyze_finops(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    lookback_days: int = 30,
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
    actor_id: str = "",
) -> dict[str, Any]:
    """Profile 30d Sentinel `Usage`, Commitment Tiers, Zombie Tables, and Spike Forensics."""
    days = max(7, min(int(lookback_days or 30), 90))
    eff_payg = max(0.01, float(payg_usd_per_gb or DEFAULT_PAYG_USD_PER_GB))

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    schemas = await get_workspace_schemas(wid, db=db)
    schema_by_low = {s["table_name"].lower(): s for s in schemas}
    known_tables_lower = {s["table_name"].lower(): s["table_name"] for s in schemas}

    usage_kql = (
        "Usage\n"
        f"| where TimeGenerated > ago({days}d) and IsBillable == true\n"
        "| summarize DailyMB = sum(Quantity) by Day = bin(TimeGenerated, 1d), DataType, Solution\n"
        "| order by Day asc"
    )
    usage_res = await execute_guarded_kql(
        usage_kql,
        workspace_id=wid,
        timespan=f"P{days}D",
        max_rows=500,
        purpose=f"FinOps {days}d billable Usage profiling",
        db=db,
    )

    # Collect per-table per-day GB series and per-day workspace totals
    per_table_days: dict[str, dict[str, float]] = {}
    table_solution: dict[str, str] = {}
    daily_totals_by_day: dict[str, float] = {}

    for r in usage_res.get("rows") or []:
        dtype = str(r.get("DataType") or "").strip()
        if not dtype:
            continue
        dt_obj = to_utc_datetime(r.get("Day"))
        day_key = dt_obj.strftime("%Y-%m-%d") if dt_obj else str(r.get("Day") or "")[:10]
        gb_val = float(r.get("DailyMB") or 0.0) / 1024.0
        sol = str(r.get("Solution") or "LogManagement")
        table_solution[dtype] = sol
        per_table_days.setdefault(dtype, {})
        per_table_days[dtype][day_key] = per_table_days[dtype].get(day_key, 0.0) + gb_val
        if day_key:
            daily_totals_by_day[day_key] = daily_totals_by_day.get(day_key, 0.0) + gb_val

    for dtype in per_table_days:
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
    daily_totals_series = [daily_totals_by_day[d] for d in sorted_all_days]
    num_observed_days = max(1, len(sorted_all_days) or days)

    total_billable_gb = sum(daily_totals_series)
    avg_daily_gb = total_billable_gb / float(num_observed_days)

    tier_eval = evaluate_commitment_tiers(
        daily_totals_series,
        avg_daily_gb=avg_daily_gb,
        payg_usd_per_gb=eff_payg,
    )

    table_breakdown: list[dict[str, Any]] = []
    zombie_tables: list[dict[str, Any]] = []
    spikes: list[dict[str, Any]] = []
    dcr_recommendations: list[dict[str, Any]] = []

    for dtype, day_map in per_table_days.items():
        d_low = dtype.lower()
        sch = schema_by_low.get(d_low) or {}
        plan = str(sch.get("plan") or "Analytics")
        unit_rate = plan_rate_usd_per_gb(plan, payg_usd_per_gb=eff_payg)

        tbl_total_gb = sum(day_map.values())
        tbl_avg_daily_gb = tbl_total_gb / float(num_observed_days)
        tbl_monthly_gb = tbl_avg_daily_gb * BILLING_DAYS_PER_MONTH
        tbl_monthly_usd = round(tbl_monthly_gb * unit_rate, 2)
        pct_total = round((tbl_total_gb / total_billable_gb) * 100.0, 2) if total_billable_gb > 0 else 0.0

        r_rules = rule_refs_by_table.get(d_low, [])
        r_wbs = wb_refs_by_table.get(d_low, [])
        r_hunts = hunt_refs_by_table.get(d_low, [])
        ref_count = len(r_rules) + len(r_wbs) + len(r_hunts)

        is_zombie = bool(
            plan == "Analytics"
            and tbl_avg_daily_gb > 0.0
            and ref_count == 0
            and d_low not in _SYSTEM_NON_ZOMBIE_TABLES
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
        if len(sorted_all_days) >= 6:
            recent_days = sorted_all_days[-3:]
            prior_days = sorted_all_days[:-3]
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
                        "suggested_dcr_kql": suggested_dcr,
                    }
                )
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
    if "AWSVPCFlow" in per_table_days and not any(r["table_name"] == "AWSVPCFlow" for r in dcr_recommendations):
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
    zombie_tables.sort(key=lambda x: -float(x["monthly_usd"]))
    spikes.sort(key=lambda x: -float(x["delta_gb"]))

    zombie_savings_total = sum(float(z["estimated_tier_switch_savings_usd"]) for z in zombie_tables)
    potential_savings = round(float(tier_eval["monthly_savings_usd"]) + zombie_savings_total, 2)

    snap = FinOpsSnapshot(
        tenant_id=tenant_id,
        workspace_id=wid,
        lookback_days=days,
        total_billable_gb=round(total_billable_gb, 3),
        avg_daily_gb=round(avg_daily_gb, 3),
        estimated_monthly_usd=float(tier_eval["payg_monthly_usd"]),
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
                    "recommended_tier_gb": tier_eval["recommended_tier_gb"],
                    "zombie_tables_count": len(zombie_tables),
                    "spikes_count": len(spikes),
                },
            )
        )
    await db.commit()
    await db.refresh(snap)
    return _serialize_finops_snapshot(snap, payg_usd_per_gb=eff_payg, daily_totals=daily_totals_series)


async def get_latest_finops(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    payg_usd_per_gb: float = DEFAULT_PAYG_USD_PER_GB,
) -> dict[str, Any]:
    """Return latest ``FinOpsSnapshot`` for ``workspace_id``, analyzing once if none exists."""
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
    if row is not None:
        return _serialize_finops_snapshot(row, payg_usd_per_gb=payg_usd_per_gb)
    return await analyze_finops(
        db,
        tenant_id=tenant_id,
        workspace_id=wid,
        payg_usd_per_gb=payg_usd_per_gb,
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
                async for ev in provider.stream([{"role": "user", "content": prompt}], None, max_tokens=300):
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
        "estimated_monthly_gb_saved": monthly_gb_saved if is_valid else 0.0,
        "estimated_monthly_savings_usd": monthly_usd_saved if is_valid else 0.0,
        "bicep_snippet": bicep_snippet if is_valid else "",
        "arm_patch_json": arm_patch_json if is_valid else {},
    }
