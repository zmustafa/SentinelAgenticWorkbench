"""Bundled Microsoft Sentinel MCP Server (`FastMCP("sentinel-mcp")`) & ToolCatalog bridge.

Exposes the 10 read-only discovery, hunting, incident context, watchlist, Threat Intel,
and cloud asset resolution tools BOTH as a standalone/in-process ``FastMCP("sentinel-mcp")``
server AND via ``register_sentinel_tools(...)`` into ``ConnectorToolset`` / ``ToolCatalog``
for Hunt Chat, Deep Investigations, Sub-Agents, Scheduled Automations, and Tool Inspector.
"""
from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from app.agent.provider import ToolSpec
from app.agent.tool_catalog import make_entry
from app.connectors.base import ConnectorTool, ConnectorToolset
from app.demo_catalog import DEMO_WORKSPACE_ID
from app.sentinel_mcp.asset_resolver import resolve_cloud_asset, trace_host_blast_radius
from app.sentinel_mcp.forensic_tools import (
    assess_cohort_for_agent,
    audit_control_plane_ueba_and_functions,
    get_analytics_rule_detail,
    get_proactive_posture_summary,
    hunt_fleet_command,
    plan_basic_log_query_for_agent,
    profile_aws_principal,
    profile_identity_or_principal,
    reconstruct_host_timeline,
    triage_email_and_saas_activity,
    triage_enterprise_edr_and_erp,
    validate_dcr_for_agent,
    warroom_and_graph_bridge,
)
from app.sentinel_mcp.incidents_arm import (
    check_watchlists,
    get_incident_context,
    list_incidents,
)
from app.sentinel_mcp.ioc_sweeper import sweep_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import search_workspace_tables
from app.sentinel_mcp.threat_intel import enrich_threat_intel
from app.workspaces.registry import public_workspaces, resolve_workspace

mcp = FastMCP("sentinel-mcp")

CORE_ALWAYS_AVAILABLE_TOOLS: frozenset[str] = frozenset({
    "sentinel_list_workspaces",
    "sentinel_search_tables",
    "sentinel_sweep_indicator",
    "sentinel_query_kql",
    "sentinel_enrich_ti",
    "sentinel_trace_host_blast_radius",
})

_SECRET_SCRUB_RE = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{12,}"
    r"|(?:password|secret|apikey|api_key|client_secret|sas|sig)\s*[=:]\s*[^\s,;\"']{6,})"
)


def _scrub_secrets(value: Any) -> Any:
    if isinstance(value, str):
        return _SECRET_SCRUB_RE.sub("[REDACTED]", value)
    if isinstance(value, dict):
        return {k: _scrub_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_secrets(v) for v in value]
    return value


def _has_permission(principal: Any, perm: str) -> bool:
    if principal is None:
        return False
    if getattr(principal, "is_admin", False):
        return True
    has_fn = getattr(principal, "has", None)
    return bool(callable(has_fn) and has_fn(perm))


def _default_ws_id(explicit_ws: Any, scoped_ws: str | None) -> str | None:
    val = str(explicit_ws or "").strip()
    if val:
        return val
    if scoped_ws:
        return scoped_ws
    ws = resolve_workspace(None)
    return ws["id"] if ws else DEMO_WORKSPACE_ID


def _extract_batch_targets(args: dict[str, Any], primary_key: str, *, max_items: int = 15) -> list[str]:
    """Collect deduplicated single + batch indicator strings while keeping backward compatibility."""
    items: list[str] = []
    seen: set[str] = set()
    primary = str(args.get(primary_key) or "").strip()
    if primary:
        seen.add(primary)
        items.append(primary)
    raw_list = args.get("indicators") or args.get("values") or []
    if isinstance(raw_list, str):
        raw_list = [s.strip() for s in raw_list.split(",") if s.strip()]
    if isinstance(raw_list, list):
        for entry in raw_list:
            val = str(entry or "").strip()
            if val and val not in seen:
                seen.add(val)
                items.append(val)
                if len(items) >= max_items:
                    break
    return items


async def _impl_list_workspaces() -> dict[str, Any]:
    workspaces = [w for w in public_workspaces() if not w.get("disabled")]
    return {
        "ok": True,
        "count": len(workspaces),
        "workspaces": workspaces,
    }


async def _impl_inspect_table_sample(
    table_name: str,
    workspace_id: str | None = None,
    sample_rows: int = 3,
) -> dict[str, Any]:
    tname = (table_name or "").strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tname):
        return {"ok": False, "error": f"Invalid table name '{table_name}'."}
    n = max(1, min(int(sample_rows or 3), 10))
    kql = f"{tname}\n| take {n}"
    res = await execute_guarded_kql(
        kql,
        workspace_id=workspace_id,
        timespan="P7D",
        max_rows=n,
        allow_paid_scan=False,
        purpose=f"Inspect sample rows for {tname}",
    )
    if not res.get("ok"):
        return res
    return {
        "ok": True,
        "workspace_id": res["workspace_id"],
        "table_name": tname,
        "sample_count": len(res.get("rows") or []),
        "columns": res.get("columns") or [],
        "sample_rows": _scrub_secrets(res.get("rows") or []),
    }


# --------------------------------------------------------------------------- FastMCP Tools
@mcp.tool(name="sentinel_list_workspaces", description="List connected Microsoft Sentinel workspaces, auth modes, and ingested cloud data sources.")
async def mcp_list_workspaces() -> str:
    return json.dumps(await _impl_list_workspaces(), default=str)


@mcp.tool(name="sentinel_search_tables", description="Search populated Sentinel / Log Analytics tables, plans (Analytics/Basic), retention, and exact column names + semantic roles.")
async def mcp_search_tables(
    query: str = "",
    workspace_id: str = "",
    only_populated: bool = True,
) -> str:
    tables = await search_workspace_tables(workspace_id or None, query=query, only_populated=only_populated)
    return json.dumps({"ok": True, "count": len(tables), "tables": tables}, default=str)


@mcp.tool(name="sentinel_inspect_table_sample", description="Fetch 1-10 secret-scrubbed sample rows from a Sentinel Analytics table to inspect dynamic JSON structure before writing KQL.")
async def mcp_inspect_table_sample(
    table_name: str,
    workspace_id: str = "",
    sample_rows: int = 3,
) -> str:
    return json.dumps(await _impl_inspect_table_sample(table_name, workspace_id or None, sample_rows), default=str)


@mcp.tool(name="sentinel_sweep_indicator", description="Fast schema-exact multi-table IOC locator across all populated Sentinel Analytics tables for one or more IPs, CIDRs, UPNs, hashes, domains, URLs, or cloud resource IDs.")
async def mcp_sweep_indicator(
    indicator: str = "",
    lookback: str = "7d",
    workspace_id: str = "",
    indicators: list[str] | None = None,
) -> str:
    targets = _extract_batch_targets({"indicator": indicator, "indicators": indicators or []}, "indicator")
    if not targets:
        return json.dumps({"ok": False, "error": "Provide 'indicator' or 'indicators'."}, default=str)
    if len(targets) == 1:
        return json.dumps(await sweep_indicator(targets[0], workspace_id=workspace_id or None, lookback=lookback), default=str)
    sem = asyncio.Semaphore(3)

    async def _one(t: str) -> dict[str, Any]:
        async with sem:
            return await sweep_indicator(t, workspace_id=workspace_id or None, lookback=lookback)

    results = await asyncio.gather(*(_one(t) for t in targets))
    return json.dumps({"ok": True, "batch_count": len(results), "results": results}, default=str)


@mcp.tool(name="sentinel_query_kql", description="Run a guarded, read-only KQL query against Microsoft Sentinel / Log Analytics with automatic row/time caps, surgical <6h Basic-log slicing, scan telemetry, and SEM0100 column repair hints.")
async def mcp_query_kql(
    kql: str,
    workspace_id: str = "",
    timespan: str = "P1D",
    max_rows: int = 200,
    purpose: str = "",
    start_utc: str = "",
    end_utc: str = "",
    allow_paid_scan: bool = False,
) -> str:
    res = await execute_guarded_kql(
        kql,
        workspace_id=workspace_id or None,
        timespan=timespan,
        max_rows=max_rows,
        allow_paid_scan=allow_paid_scan,
        purpose=purpose,
        start_utc=start_utc.strip() or None,
        end_utc=end_utc.strip() or None,
    )
    return json.dumps(res, default=str)


@mcp.tool(name="sentinel_list_incidents", description="List Microsoft Sentinel incidents filtered by status, severity, owner, and lookback window.")
async def mcp_list_incidents(
    workspace_id: str = "",
    status: str = "",
    severity: str = "",
    lookback: str = "14d",
    assigned_to: str = "",
) -> str:
    res = await list_incidents(
        workspace_id or None,
        status=status or None,
        severity=severity or None,
        lookback=lookback,
        assigned_to=assigned_to or None,
    )
    return json.dumps(res, default=str)


@mcp.tool(name="sentinel_get_incident_context", description="Retrieve a complete forensic bundle for a Sentinel Incident: metadata, linked SecurityAlerts, extracted Entities, Watchlist hits, and UEBA anomalies.")
async def mcp_get_incident_context(
    incident_number_or_id: str,
    workspace_id: str = "",
) -> str:
    return json.dumps(await get_incident_context(incident_number_or_id, workspace_id or None), default=str)


@mcp.tool(name="sentinel_check_watchlists", description="Check Sentinel Watchlists (VIPUsers, CrownJewelAssets, AuthorizedScanners, etc.) for one or more IPs, user UPNs, hosts, or resources.")
async def mcp_check_watchlists(
    entity_value: str = "",
    workspace_id: str = "",
    indicators: list[str] | None = None,
) -> str:
    targets = _extract_batch_targets({"entity_value": entity_value, "indicators": indicators or []}, "entity_value")
    if not targets:
        return json.dumps({"ok": False, "error": "Provide 'entity_value' or 'indicators'."}, default=str)
    if len(targets) == 1:
        return json.dumps(await check_watchlists(targets[0], workspace_id or None), default=str)
    results = await asyncio.gather(*(check_watchlists(t, workspace_id or None) for t in targets))
    return json.dumps({"ok": True, "batch_count": len(results), "results": results}, default=str)


@mcp.tool(name="sentinel_enrich_ti", description="Enrich one or more IPs, domains, URLs, or file hashes against Sentinel ThreatIntelIndicators, Watchlists, and configured BYO Threat Intel APIs (VirusTotal, AbuseIPDB, GreyNoise, Shodan, OTX).")
async def mcp_enrich_ti(
    indicator: str = "",
    indicator_type: str = "",
    workspace_id: str = "",
    indicators: list[str] | None = None,
) -> str:
    targets = _extract_batch_targets({"indicator": indicator, "indicators": indicators or []}, "indicator")
    if not targets:
        return json.dumps({"ok": False, "error": "Provide 'indicator' or 'indicators'."}, default=str)
    if len(targets) == 1:
        return json.dumps(
            await enrich_threat_intel(targets[0], indicator_type or None, workspace_id=workspace_id or None),
            default=str,
        )
    sem = asyncio.Semaphore(4)

    async def _one(t: str) -> dict[str, Any]:
        async with sem:
            return await enrich_threat_intel(t, indicator_type or None, workspace_id=workspace_id or None)

    results = await asyncio.gather(*(_one(t) for t in targets))
    return json.dumps({"ok": True, "batch_count": len(results), "results": results}, default=str)


@mcp.tool(name="sentinel_resolve_asset", description="Resolve one or more IP addresses, hostnames, EC2 Instance/ENI/Role ARNs, or Azure Resource IDs to cloud workload & owner context.")
async def mcp_resolve_asset(
    ip_or_resource_id: str = "",
    workspace_id: str = "",
    timestamp: str = "",
    indicators: list[str] | None = None,
) -> str:
    targets = _extract_batch_targets({"ip_or_resource_id": ip_or_resource_id, "indicators": indicators or []}, "ip_or_resource_id")
    if not targets:
        return json.dumps({"ok": False, "error": "Provide 'ip_or_resource_id' or 'indicators'."}, default=str)
    if len(targets) == 1:
        return json.dumps(
            await resolve_cloud_asset(targets[0], workspace_id or None, timestamp=timestamp or None),
            default=str,
        )
    results = await asyncio.gather(*(resolve_cloud_asset(t, workspace_id or None, timestamp=timestamp or None) for t in targets))
    return json.dumps({"ok": True, "batch_count": len(results), "results": results}, default=str)


@mcp.tool(
    name="sentinel_get_analytics_rule",
    description="Fetch Sentinel Analytics Rule KQL query, inline exclusions, MITRE mapping, and closed-incident TP/BP/FP precision stats by rule name, rule ID, or incident number.",
)
async def mcp_get_analytics_rule(
    rule_or_incident: str,
    workspace_id: str = "",
    lookback_days: int = 30,
) -> str:
    return json.dumps(
        await get_analytics_rule_detail(rule_or_incident, workspace_id=workspace_id or None, lookback_days=lookback_days),
        default=str,
    )


@mcp.tool(
    name="sentinel_assess_cohort_baseline",
    description="Assess up to 100 compromised accounts, IPs, hosts, or IAM roles across Pre-T0 baseline vs Incident Window vs Post-Containment.",
)
async def mcp_assess_cohort_baseline(
    indicators: list[str] | None = None,
    raw_text: str = "",
    anchor_time_local: str = "",
    timezone_name: str = "UTC",
    baseline_days: int = 14,
    incident_window_hours: int = 12,
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await assess_cohort_for_agent(
            indicators=indicators,
            raw_text=raw_text or None,
            anchor_time_local=anchor_time_local or None,
            timezone_name=timezone_name,
            baseline_days=baseline_days,
            incident_window_hours=incident_window_hours,
            workspace_id=workspace_id or None,
        ),
        default=str,
    )


@mcp.tool(
    name="sentinel_get_proactive_posture",
    description="Retrieve Sentinel FinOps 30d ingestion & Zombie Tables, MITRE ATT&CK Coverage & Broken Rules, and Connector Health silent/degraded feeds.",
)
async def mcp_get_proactive_posture(
    section: str = "all",
    refresh: bool = False,
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await get_proactive_posture_summary(section=section, refresh=refresh, workspace_id=workspace_id or None),
        default=str,
    )


@mcp.tool(
    name="sentinel_validate_dcr_kql",
    description="Validate or generate an Azure Monitor Data Collection Rule (DCR) streaming transformKql filter with 24h savings estimate and Bicep snippet.",
)
async def mcp_validate_dcr_kql(
    table_name: str = "CommonSecurityLog",
    transform_kql: str = "",
    goal: str = "",
    drop_columns: list[str] | None = None,
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await validate_dcr_for_agent(
            table_name=table_name,
            transform_kql=transform_kql,
            goal=goal,
            drop_columns=drop_columns,
            workspace_id=workspace_id or None,
        ),
        default=str,
    )


@mcp.tool(
    name="sentinel_plan_basic_log_query",
    description="Plan a <=6h surgical Basic/Auxiliary log query with exact GB/USD scan cost estimates and curated exfiltration templates.",
)
async def mcp_plan_basic_log_query(
    kql: str = "",
    template_id: str = "",
    center_utc: str = "",
    window_minutes: int = 30,
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await plan_basic_log_query_for_agent(
            kql=kql,
            template_id=template_id,
            center_utc=center_utc or None,
            window_minutes=window_minutes,
            workspace_id=workspace_id or None,
        ),
        default=str,
    )


@mcp.tool(
    name="sentinel_warroom_and_graph_context",
    description="Read persisted War Room reports/IOCs/Skeptic checks, read/build/expand Attack Graphs, or SHA-256 seal KQL into Evidence Locker.",
)
async def mcp_warroom_and_graph_context(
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
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await warroom_and_graph_bridge(
            action=action,
            incident_number=incident_number,
            indicator=indicator,
            graph_id=graph_id,
            warroom_run_id=warroom_run_id,
            node_id=node_id,
            case_id=case_id,
            seal_kql=seal_kql,
            seal_title=seal_title,
            lookback=lookback,
            workspace_id=workspace_id or None,
        ),
        default=str,
    )


@mcp.tool(
    name="sentinel_reconstruct_host_timeline",
    description="One-call VM/endpoint timeline across DeviceProcessEvents, SecurityEvent, Syslog, DeviceNetworkEvents, DeviceFileEvents, DeviceLogonEvents, and SecurityAlert with recursive multi-layer payload decoding and DB/egress pivot extraction.",
)
async def mcp_reconstruct_host_timeline(
    host_or_ip: str,
    start_utc: str = "",
    end_utc: str = "",
    lookback: str = "7d",
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await reconstruct_host_timeline(
            host_or_ip,
            start_utc=start_utc or None,
            end_utc=end_utc or None,
            lookback=lookback,
            workspace_id=workspace_id or None,
        ),
        default=str,
    )


@mcp.tool(
    name="sentinel_hunt_fleet_command",
    description="Hunt across all VMs/endpoints (DeviceProcessEvents, SecurityEvent, Syslog) for CLI/process/path markers while separating monitoring-agent noise from suspicious hosts.",
)
async def mcp_hunt_fleet_command(
    command_terms: list[str] | None = None,
    query_pattern: str = "",
    parent_process: str = "",
    exclude_benign_agents: bool = True,
    lookback: str = "7d",
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await hunt_fleet_command(
            command_terms=command_terms,
            query_pattern=query_pattern,
            parent_process=parent_process,
            exclude_benign_agents=exclude_benign_agents,
            lookback=lookback,
            workspace_id=workspace_id or None,
        ),
        default=str,
    )


@mcp.tool(
    name="sentinel_profile_aws_principal",
    description="One-call AWSCloudTrail + GuardDuty + Watchlist behavioral profiler for an AWS IAM Role, AssumedRole ARN, or Access Key ID.",
)
async def mcp_profile_aws_principal(
    principal_or_key: str,
    lookback: str = "14d",
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await profile_aws_principal(principal_or_key, lookback=lookback, workspace_id=workspace_id or None),
        default=str,
    )


@mcp.tool(
    name="sentinel_profile_identity_or_principal",
    description=(
        "One-call multi-platform behavioral profiler across Microsoft Entra ID (Workforce Users, Service Principals, "
        "Managed Identities, Risk Events, AuditLogs), Azure RBAC/Storage, M365/CloudAppEvents, AWS CloudTrail, and GCP Audit Logs."
    ),
)
async def mcp_profile_identity_or_principal(
    principal: str = "",
    principals: list[str] | None = None,
    platform: str = "auto",
    lookback: str = "14d",
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await profile_identity_or_principal(
            principal,
            principals=principals,
            platform=platform,
            lookback=lookback,
            workspace_id=workspace_id or None,
        ),
        default=str,
    )


@mcp.tool(
    name="sentinel_triage_email_and_saas_activity",
    description=(
        "One-call Defender for Office 365 (EmailEvents, EmailUrlInfo, UrlClickEvents, EmailPostDeliveryEvents), "
        "M365 OfficeActivity (Exchange/SharePoint/OneDrive/Teams), Defender for Cloud Apps (CloudAppEvents), and SaaS (_CL) investigator."
    ),
)
async def mcp_triage_email_and_saas_activity(
    target: str,
    lookback: str = "7d",
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await triage_email_and_saas_activity(target, lookback=lookback, workspace_id=workspace_id or None),
        default=str,
    )


@mcp.tool(
    name="sentinel_trace_host_blast_radius",
    description=(
        "Trace a VM or EC2 host's attached IAM Role / Managed Identity, credential exposures "
        "(IMDS 169.254.169.254, Secrets Manager GetSecretValue, Key Vault SecretGet, .env), "
        "environment tier (PROD/STAGE/TEST/DEV), and PROD-boundary reachability."
    ),
)
async def mcp_trace_host_blast_radius(
    host_or_id: str,
    workspace_id: str = "",
    lookback: str = "14d",
) -> str:
    return json.dumps(
        await trace_host_blast_radius(host_or_id, workspace_id=workspace_id or None, lookback=lookback),
        default=str,
    )


@mcp.tool(
    name="sentinel_propose_soar_action",
    description=(
        "Propose an approval-gated SOAR response or Sentinel writeback action "
        "(network_block_ip, entra_disable_user, entra_revoke_sessions, incident_update, "
        "incident_comment, watchlist_upsert, ti_create, rule_deploy, rule_update, playbook_trigger)."
    ),
)
async def mcp_propose_soar_action(
    action_type: str,
    target_id: str,
    workspace_id: str = "",
    case_id: str = "",
    incident_arm_id: str = "",
    rationale: str = "",
    params_json: str = "{}",
) -> str:
    from fastapi import HTTPException

    from app.core.db import SessionLocal
    from app.response import service as soar_service

    try:
        parsed_params = json.loads(params_json) if params_json else {}
    except ValueError:
        parsed_params = {}
    async with SessionLocal() as db:
        try:
            row = await soar_service.propose_action(
                db,
                tenant_id="default",
                requested_by="sentinel-mcp",
                action_type=action_type,
                target_id=target_id,
                workspace_id=workspace_id or None,
                case_id=case_id or None,
                incident_arm_id=incident_arm_id or None,
                params=parsed_params if isinstance(parsed_params, dict) else {},
                rationale=rationale,
            )
            return json.dumps({"ok": True, "action": soar_service.action_to_dict(row)}, default=str)
        except HTTPException as exc:
            return json.dumps({"ok": False, "blocked": True, "error": exc.detail}, default=str)


# --------------------------------------------------------------------------- ConnectorTool / ToolCatalog integration
def _tool_result(
    payload: dict[str, Any],
    summary: str,
    *,
    is_error: bool = False,
    kql_stats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "isError": is_error,
        "content": [json.dumps(payload, default=str, ensure_ascii=False)],
        "display_summary": summary,
    }
    if kql_stats is not None:
        out["kql_stats"] = kql_stats
    return out


async def _wrap_async_tool(coro: Any, summary: str) -> dict[str, Any]:
    res = await coro
    return _tool_result(res, summary, is_error=not bool(res.get("ok", True)))


def build_sentinel_connector_tools(
    *,
    principal: Any = None,
    workspace_id: str | None = None,
    allowed_tool_names: list[str] | None = None,
) -> list[ConnectorTool]:
    """Construct the ``sentinel_*`` ``ConnectorTool`` list for ``ConnectorToolset``."""
    allow = set(allowed_tool_names) if allowed_tool_names is not None else None

    async def _h_list_workspaces(_cfg: dict[str, Any], _args: dict[str, Any]) -> dict[str, Any]:
        res = await _impl_list_workspaces()
        return _tool_result(res, f"Listed {res['count']} Sentinel workspace(s)")

    async def _h_search_tables(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        q = str(args.get("query") or "")
        only_pop = bool(args.get("only_populated", True))
        tables = await search_workspace_tables(wid, query=q, only_populated=only_pop)
        payload = {"ok": True, "workspace_id": wid, "count": len(tables), "tables": tables}
        return _tool_result(payload, f"Found {len(tables)} table(s) in {wid}")

    async def _h_inspect_sample(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        tname = str(args.get("table_name") or "").strip()
        n = int(args.get("sample_rows") or 3)
        res = await _impl_inspect_table_sample(tname, wid, sample_rows=n)
        if not res.get("ok"):
            return _tool_result(res, f"Sample failed on {tname}", is_error=True)
        return _tool_result(res, f"Sampled {res['sample_count']} row(s) from {tname}")

    async def _h_sweep_indicator(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        targets = _extract_batch_targets(args, "indicator")
        if not targets:
            return _tool_result(
                {"ok": False, "error": "Provide 'indicator' or 'indicators'."},
                "Missing indicator",
                is_error=True,
            )
        lb = str(args.get("lookback") or "7d")
        if len(targets) == 1:
            res = await sweep_indicator(targets[0], workspace_id=wid, lookback=lb)
            stats = {
                "workspace_id": res.get("workspace_id", wid),
                "row_count": int(res.get("total_hits") or 0),
                "tables_matched": len(res.get("tables_matched") or []),
                "scanned_bytes": int(res.get("scanned_bytes") or 0),
                "scanned_mb": float(res.get("scanned_mb") or 0.0),
                "execution_ms": int(res.get("duration_ms") or 0),
                "truncated": False,
            }
            matched_n = len(res.get("tables_matched") or [])
            summary = (
                f"Swept {res['indicator']} ({res['indicator_type']}): "
                f"{res['total_hits']} hit(s) across {matched_n} table(s) · {stats['scanned_mb']} MB"
            )
            return _tool_result(res, summary, is_error=not res.get("ok", True), kql_stats=stats)

        sem = asyncio.Semaphore(3)

        async def _sweep_one(t: str) -> dict[str, Any]:
            async with sem:
                return await sweep_indicator(t, workspace_id=wid, lookback=lb)

        batch_res = await asyncio.gather(*(_sweep_one(t) for t in targets))
        total_hits = sum(int(r.get("total_hits") or 0) for r in batch_res)
        total_mb = round(sum(float(r.get("scanned_mb") or 0.0) for r in batch_res), 4)
        total_ms = max((int(r.get("duration_ms") or 0) for r in batch_res), default=0)
        payload = {"ok": True, "workspace_id": wid, "batch_count": len(batch_res), "total_hits": total_hits, "results": batch_res}
        stats = {
            "workspace_id": wid,
            "row_count": total_hits,
            "scanned_mb": total_mb,
            "execution_ms": total_ms,
            "truncated": False,
        }
        return _tool_result(payload, f"Batch-swept {len(batch_res)} indicator(s): {total_hits} total hit(s) · {total_mb} MB", kql_stats=stats)

    async def _h_query_kql(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        kql = str(args.get("kql") or "")
        timespan = str(args.get("timespan") or "P1D")
        max_rows = int(args.get("max_rows") or 200)
        purpose = str(args.get("purpose") or "")
        wants_paid = bool(args.get("allow_paid_scan", False))
        if wants_paid and principal is not None and not _has_permission(principal, "kql.paid_scan"):
            err_payload = {
                "ok": False,
                "error_code": "permission_denied",
                "error": "Caller lacks 'kql.paid_scan' permission required to query Basic/Auxiliary tables.",
            }
            return _tool_result(err_payload, "Blocked paid scan (missing kql.paid_scan)", is_error=True)

        start_utc = str(args.get("start_utc") or "").strip() or None
        end_utc = str(args.get("end_utc") or "").strip() or None
        res = await execute_guarded_kql(
            kql,
            workspace_id=wid,
            timespan=timespan,
            max_rows=max_rows,
            allow_paid_scan=wants_paid and (principal is None or _has_permission(principal, "kql.paid_scan")),
            purpose=purpose,
            start_utc=start_utc,
            end_utc=end_utc,
        )
        if not res.get("ok"):
            err_summary = str(res.get("error", "")).replace("\n", " — ")
            return _tool_result(
                res,
                f"KQL error ({res.get('error_code', 'error')}): {err_summary[:220]}",
                is_error=True,
            )
        stats = {
            "workspace_id": res["workspace_id"],
            "row_count": int(res["row_count"]),
            "scanned_bytes": int(res["scanned_bytes"]),
            "scanned_rows": int(res.get("scanned_rows") or 0),
            "scanned_mb": float(res["scanned_mb"]),
            "execution_ms": int(res["execution_ms"]),
            "truncated": bool(res["truncated"]),
            "portal_deeplink": res.get("portal_deeplink", ""),
        }
        if stats["scanned_mb"] >= 0.01:
            scan_suffix = f" · {stats['scanned_mb']:.2f} MB scanned"
        elif stats["scanned_rows"] > 0:
            scan_suffix = f" · {stats['scanned_rows']:,} rows scanned"
        elif stats["scanned_bytes"] > 0:
            scan_suffix = f" · {round(stats['scanned_bytes'] / 1024.0, 1)} KB scanned"
        else:
            scan_suffix = ""
        summary = f"KQL returned {stats['row_count']} row(s) in {stats['execution_ms']} ms{scan_suffix}"
        return _tool_result(res, summary, kql_stats=stats)

    async def _h_list_incidents(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        res = await list_incidents(
            wid,
            status=args.get("status") or None,
            severity=args.get("severity") or None,
            lookback=str(args.get("lookback") or "14d"),
            assigned_to=args.get("assigned_to") or None,
            limit=int(args.get("limit") or 50),
        )
        return _tool_result(res, f"Found {res['count']} Sentinel incident(s)")

    async def _h_get_incident_context(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        inc_ref = args.get("incident_number_or_id") or args.get("incident_number") or ""
        res = await get_incident_context(inc_ref, wid)
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Incident not found"), is_error=True)
        inc = res["incident"]
        summary = (
            f"Incident #{inc['incident_number']} ({inc['severity']}): "
            f"{len(res['alerts'])} alert(s), {len(res['watchlist_matches'])} watchlist hit(s)"
        )
        return _tool_result(res, summary)

    async def _h_check_watchlists(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        targets = _extract_batch_targets(args, "entity_value")
        if not targets:
            return _tool_result({"ok": False, "error": "Provide 'entity_value' or 'indicators'."}, "Missing entity_value", is_error=True)
        if len(targets) == 1:
            val = targets[0]
            res = await check_watchlists(val, wid)
            if not res.get("ok"):
                return _tool_result(res, str(res.get("error") or "Watchlist check failed"), is_error=True)
            return _tool_result(res, f"Watchlist check '{val}': {res['match_count']} match(es)")
        batch_res = await asyncio.gather(*(check_watchlists(t, wid) for t in targets))
        hits_n = sum(int(r.get("match_count") or 0) for r in batch_res)
        return _tool_result(
            {"ok": True, "workspace_id": wid, "batch_count": len(batch_res), "total_matches": hits_n, "results": batch_res},
            f"Checked {len(batch_res)} entities across Watchlists: {hits_n} match(es)",
        )

    async def _h_enrich_ti(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        targets = _extract_batch_targets(args, "indicator")
        if not targets:
            return _tool_result({"ok": False, "error": "Provide 'indicator' or 'indicators'."}, "Missing indicator", is_error=True)
        itype = str(args.get("indicator_type") or "").strip() or None
        if len(targets) == 1:
            res = await enrich_threat_intel(targets[0], itype, workspace_id=wid)
            summary = (
                f"TI {res['indicator']}: verdict={res['verdict']} "
                f"(confidence {res['confidence_score']}%)"
            )
            return _tool_result(res, summary)
        sem = asyncio.Semaphore(4)

        async def _ti_one(t: str) -> dict[str, Any]:
            async with sem:
                return await enrich_threat_intel(t, itype, workspace_id=wid)

        batch_res = await asyncio.gather(*(_ti_one(t) for t in targets))
        mal_n = sum(1 for r in batch_res if str(r.get("verdict") or "").lower() in ("malicious", "suspicious"))
        return _tool_result(
            {"ok": True, "workspace_id": wid, "batch_count": len(batch_res), "flagged_count": mal_n, "results": batch_res},
            f"Enriched {len(batch_res)} IOC(s): {mal_n} malicious/suspicious",
        )

    async def _h_resolve_asset(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        targets = _extract_batch_targets(args, "ip_or_resource_id")
        if not targets:
            return _tool_result({"ok": False, "error": "Provide 'ip_or_resource_id' or 'indicators'."}, "Missing target", is_error=True)
        ts = str(args.get("timestamp") or "").strip() or None
        if len(targets) == 1:
            target = targets[0]
            res = await resolve_cloud_asset(target, wid, timestamp=ts)
            if not res.get("ok"):
                return _tool_result(res, str(res.get("error") or "Asset resolution failed"), is_error=True)
            n_assets = len(res.get("assets") or [])
            return _tool_result(res, f"Resolved '{target}': {n_assets} asset record(s)")
        batch_res = await asyncio.gather(*(resolve_cloud_asset(t, wid, timestamp=ts) for t in targets))
        total_assets = sum(len(r.get("assets") or []) for r in batch_res)
        return _tool_result(
            {"ok": True, "workspace_id": wid, "batch_count": len(batch_res), "total_assets": total_assets, "results": batch_res},
            f"Resolved {len(batch_res)} target(s): {total_assets} asset record(s)",
        )

    async def _h_get_analytics_rule(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        ref = str(args.get("rule_or_incident") or "").strip()
        days = int(args.get("lookback_days") or 30)
        tid = str(getattr(principal, "tenant_id", None) or "default")
        res = await get_analytics_rule_detail(ref, workspace_id=wid, lookback_days=days, tenant_id=tid)
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Rule lookup failed"), is_error=True)
        hp = res.get("historical_precision") or {}
        prec = hp.get("precision_pct")
        prec_str = f", {prec}% TP precision" if prec is not None else ""
        summary = f"Analytics rule '{ref}': {res['matched_rule_count']} rule(s), {hp.get('total_incidents', 0)} incident(s) in {days}d{prec_str}"
        stats = {
            "workspace_id": wid,
            "row_count": int(hp.get("total_incidents") or 0),
            "scanned_mb": float(res.get("scanned_mb") or 0.0),
            "execution_ms": int(res.get("duration_ms") or 0),
        }
        return _tool_result(res, summary, kql_stats=stats)

    async def _h_assess_cohort_baseline(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        raw_inds = args.get("indicators")
        ind_list = [str(x) for x in raw_inds] if isinstance(raw_inds, list) else None
        res = await assess_cohort_for_agent(
            indicators=ind_list,
            raw_text=str(args.get("raw_text") or "").strip() or None,
            anchor_time_local=str(args.get("anchor_time_local") or "").strip() or None,
            timezone_name=str(args.get("timezone_name") or "UTC"),
            baseline_days=int(args.get("baseline_days") or 14),
            incident_window_hours=int(args.get("incident_window_hours") or 12),
            workspace_id=wid,
        )
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Cohort assessment failed"), is_error=True)
        s = res.get("summary") or {}
        summary = (
            f"Cohort T0 assessment ({s.get('total_assessed', 0)} entities): "
            f"{s.get('abused_in_window', 0)} abused in window, {s.get('active_post_containment', 0)} post-containment"
        )
        return _tool_result(res, summary)

    async def _h_get_proactive_posture(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        sec = str(args.get("section") or "all")
        refresh = bool(args.get("refresh", False))
        tid = str(getattr(principal, "tenant_id", None) or "default")
        res = await get_proactive_posture_summary(section=sec, refresh=refresh, workspace_id=wid, tenant_id=tid)
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Posture lookup failed"), is_error=True)
        parts: list[str] = []
        if "finops" in res:
            parts.append(f"{res['finops'].get('avg_daily_gb', 0)} GB/d ({res['finops'].get('zombie_table_count', 0)} zombie)")
        if "coverage" in res:
            parts.append(f"{res['coverage'].get('coverage_pct', 0)}% MITRE ({res['coverage'].get('broken_rules_count', 0)} broken)")
        if "health" in res:
            parts.append(f"{res['health'].get('silent_count', 0)} silent feed(s)")
        return _tool_result(res, f"Posture ({wid}): " + (", ".join(parts) or sec))

    async def _h_validate_dcr_kql(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        tname = str(args.get("table_name") or "CommonSecurityLog")
        raw_drops = args.get("drop_columns")
        drops = [str(c) for c in raw_drops] if isinstance(raw_drops, list) else None
        res = await validate_dcr_for_agent(
            table_name=tname,
            transform_kql=str(args.get("transform_kql") or ""),
            goal=str(args.get("goal") or ""),
            drop_columns=drops,
            workspace_id=wid,
        )
        valid = bool(res.get("valid", False))
        red = res.get("estimated_reduction_pct")
        summary = (
            f"DCR transformKql for {tname}: {'VALID' if valid else 'INVALID'}"
            + (f" (~{red}% byte reduction)" if valid and red is not None else "")
        )
        return _tool_result(res, summary, is_error=not valid)

    async def _h_plan_basic_log_query(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        res = await plan_basic_log_query_for_agent(
            kql=str(args.get("kql") or ""),
            template_id=str(args.get("template_id") or ""),
            center_utc=str(args.get("center_utc") or "").strip() or None,
            window_minutes=int(args.get("window_minutes") or 30),
            workspace_id=wid,
        )
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Basic-log plan failed"), is_error=True)
        if "templates" in res and "estimated_scan_gb" not in res:
            return _tool_result(res, f"Listed {len(res['templates'])} Basic-log exfiltration template(s)")
        return _tool_result(
            res,
            f"Surgical Basic-log plan: ~{res.get('estimated_scan_gb', 0)} GB / ~${res.get('estimated_cost_usd', 0)}",
        )

    async def _h_warroom_and_graph_context(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        act = str(args.get("action") or "summary").strip().lower()
        if act == "seal_evidence" and principal is not None and not _has_permission(principal, "evidence.write"):
            err_p = {"ok": False, "error_code": "permission_denied", "error": "Missing 'evidence.write' permission."}
            return _tool_result(err_p, "Blocked evidence seal (missing evidence.write)", is_error=True)
        inc_num_raw = args.get("incident_number")
        inc_num = int(inc_num_raw) if inc_num_raw is not None and str(inc_num_raw).strip().isdigit() else None
        tid = str(getattr(principal, "tenant_id", None) or "default")
        actor = str(getattr(principal, "email", None) or getattr(principal, "subject", None) or "agent")
        res = await warroom_and_graph_bridge(
            action=act,
            incident_number=inc_num,
            indicator=str(args.get("indicator") or ""),
            graph_id=str(args.get("graph_id") or ""),
            warroom_run_id=str(args.get("warroom_run_id") or ""),
            node_id=str(args.get("node_id") or ""),
            case_id=str(args.get("case_id") or ""),
            seal_kql=str(args.get("seal_kql") or ""),
            seal_title=str(args.get("seal_title") or ""),
            lookback=str(args.get("lookback") or "14d"),
            workspace_id=wid,
            tenant_id=tid,
            actor=actor,
        )
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "War Room / Graph operation failed"), is_error=True)
        if act == "seal_evidence":
            return _tool_result(res, f"Sealed KQL evidence ({res['row_count']} rows · SHA-256 {str(res['sha256_digest'])[:12]}…)")
        if act in ("build_graph", "expand_node"):
            g = res.get("graph") or {}
            return _tool_result(res, f"Attack Graph ({act}): {g.get('node_count', 0)} node(s), {g.get('edge_count', 0)} edge(s)")
        wr = res.get("warroom_run")
        gr = res.get("attack_graph")
        gr_label = f"{gr['node_count']}N/{gr['edge_count']}E" if gr else "none"
        return _tool_result(
            res,
            f"War Room={'found' if wr else 'none'} · Attack Graph={gr_label}",
        )

    async def _h_reconstruct_host_timeline(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        host = str(args.get("host_or_ip") or "").strip()
        res = await reconstruct_host_timeline(
            host,
            start_utc=str(args.get("start_utc") or "").strip() or None,
            end_utc=str(args.get("end_utc") or "").strip() or None,
            lookback=str(args.get("lookback") or "7d"),
            workspace_id=wid,
        )
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Host timeline failed"), is_error=True)
        stats = {
            "workspace_id": wid,
            "row_count": int(res.get("timeline_event_count") or 0),
            "scanned_mb": float(res.get("scanned_mb") or 0.0),
            "execution_ms": int(res.get("duration_ms") or 0),
        }
        summary = (
            f"Host timeline '{host}': {res['timeline_event_count']} event(s), "
            f"{res['decoded_payload_count']} decoded payload(s), "
            f"{len(res.get('db_and_lateral_pivots') or [])} DB/lateral pivot(s)"
        )
        return _tool_result(res, summary, kql_stats=stats)

    async def _h_hunt_fleet_command(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        raw_terms = args.get("command_terms")
        terms = [str(t) for t in raw_terms] if isinstance(raw_terms, list) else None
        res = await hunt_fleet_command(
            command_terms=terms,
            query_pattern=str(args.get("query_pattern") or ""),
            parent_process=str(args.get("parent_process") or ""),
            exclude_benign_agents=bool(args.get("exclude_benign_agents", True)),
            lookback=str(args.get("lookback") or "7d"),
            workspace_id=wid,
        )
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Fleet command hunt failed"), is_error=True)
        stats = {
            "workspace_id": wid,
            "row_count": int(res.get("suspicious_host_count") or 0),
            "scanned_mb": float(res.get("scanned_mb") or 0.0),
            "execution_ms": int(res.get("duration_ms") or 0),
        }
        suppressed = (res.get("benign_agent_noise_filtered") or {}).get("suppressed_event_count", 0)
        summary = (
            f"Fleet command hunt: {res.get('suspicious_host_count', 0)} suspicious host(s) across "
            f"{len(res.get('tables_searched') or [])} table(s) ({suppressed} agent-noise hits filtered)"
        )
        return _tool_result(res, summary, kql_stats=stats)

    async def _h_profile_aws_principal(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        target = str(args.get("principal_or_key") or "").strip()
        raw_principals = args.get("principals") or args.get("indicators")
        p_list = [str(p) for p in raw_principals] if isinstance(raw_principals, list) else None
        res = await profile_aws_principal(
            target,
            principals=p_list,
            lookback=str(args.get("lookback") or "14d"),
            workspace_id=wid,
        )
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "AWS principal profile failed"), is_error=True)
        stats = {
            "workspace_id": wid,
            "row_count": int(res.get("total_cloudtrail_events") or 0),
            "scanned_mb": float(res.get("scanned_mb") or 0.0),
            "execution_ms": int(res.get("duration_ms") or 0),
        }
        cls_list = ", ".join(res.get("runtime_classifications") or []) or "none"
        summary = (
            f"AWS profile '{res['principal_or_key']}': {res['total_cloudtrail_events']} CloudTrail event(s), "
            f"runtimes=[{cls_list}], {len(res.get('sensitive_api_calls') or [])} sensitive API(s)"
        )
        return _tool_result(res, summary, kql_stats=stats)

    async def _h_profile_identity_or_principal(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        target = str(args.get("principal") or args.get("principal_or_key") or "").strip()
        raw_list = args.get("principals") or args.get("indicators")
        p_list = [str(p) for p in raw_list] if isinstance(raw_list, list) else None
        res = await profile_identity_or_principal(
            target,
            principals=p_list,
            platform=str(args.get("platform") or "auto"),
            lookback=str(args.get("lookback") or "14d"),
            workspace_id=wid,
        )
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Identity/principal profile failed"), is_error=True)
        total_ev = int(res.get("total_correlated_events") or res.get("total_cloudtrail_events") or 0)
        stats = {
            "workspace_id": wid,
            "row_count": total_ev,
            "scanned_mb": float(res.get("scanned_mb") or 0.0),
            "execution_ms": int(res.get("duration_ms") or 0),
        }
        planes = ", ".join(res.get("active_telemetry_planes") or res.get("runtime_classifications") or []) or "none"
        label_str = target or (p_list[0] if p_list else "principal")
        return _tool_result(
            res,
            f"Identity/Principal profile '{label_str}': {total_ev} event(s) across [{planes}]",
            kql_stats=stats,
        )

    async def _h_triage_email_and_saas(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        target = str(args.get("target") or args.get("indicator") or "").strip()
        res = await triage_email_and_saas_activity(
            target,
            lookback=str(args.get("lookback") or "7d"),
            workspace_id=wid,
        )
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Email/SaaS triage failed"), is_error=True)
        tbls = res.get("tables_matched") or []
        stats = {
            "workspace_id": wid,
            "row_count": sum(len(v) for v in (res.get("telemetry_by_table") or {}).values()),
            "scanned_mb": float(res.get("scanned_mb") or 0.0),
            "execution_ms": int(res.get("duration_ms") or 0),
        }
        return _tool_result(
            res,
            f"Email/M365/SaaS triage '{target}': matched {len(tbls)} table(s) ({', '.join(tbls) or 'none'}), "
            f"{len(res.get('clicked_through_users') or [])} click-through user(s)",
            kql_stats=stats,
        )

    async def _h_trace_host_blast_radius(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        target = str(args.get("host_or_id") or "").strip()
        lb = str(args.get("lookback") or "14d")
        res = await trace_host_blast_radius(target, workspace_id=wid, lookback=lb)
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Host blast-radius trace failed"), is_error=True)
        pr = res.get("prod_reachability") or {}
        summary = (
            f"Traced '{res['host']}' ({res['environment_tier']}): "
            f"{len(res.get('attached_identities') or [])} identity(ies), "
            f"{len(res.get('credential_exposures') or [])} exposure(s), risk={pr.get('risk_level', 'low')}"
        )
        return _tool_result(res, summary)

    async def _h_propose_soar_action(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        from fastapi import HTTPException

        from app.core.db import SessionLocal
        from app.response import service as soar_service

        if principal is not None and not _has_permission(principal, "soar.propose"):
            err_payload = {
                "ok": False,
                "error_code": "permission_denied",
                "error": "Caller lacks 'soar.propose' permission required to stage SOAR actions.",
            }
            return _tool_result(err_payload, "Blocked SOAR proposal (missing soar.propose)", is_error=True)

        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        atype = str(args.get("action_type") or "").strip()
        target = str(args.get("target_id") or "").strip()
        raw_params = args.get("params")
        params_dict = dict(raw_params) if isinstance(raw_params, dict) else {}
        tid = str(getattr(principal, "tenant_id", None) or "default")
        req_by = str(getattr(principal, "subject", None) or "agent")
        op_email = str(getattr(principal, "email", None) or "")

        async with SessionLocal() as db:
            try:
                row = await soar_service.propose_action(
                    db,
                    tenant_id=tid,
                    requested_by=req_by,
                    operator_email=op_email,
                    action_type=atype,
                    target_id=target,
                    workspace_id=wid,
                    case_id=str(args.get("case_id") or "").strip() or None,
                    incident_arm_id=str(args.get("incident_arm_id") or "").strip() or None,
                    params=params_dict,
                    allow_internal_isolation=bool(args.get("allow_internal_isolation", False)),
                    rationale=str(args.get("rationale") or ""),
                )
            except HTTPException as exc:
                err_res = {"ok": False, "blocked": True, "error": str(exc.detail)}
                return _tool_result(err_res, f"SOAR safety block: {str(exc.detail)[:100]}", is_error=True)

            act_dict = soar_service.action_to_dict(row)
            return _tool_result(
                {"ok": True, "action": act_dict},
                f"Proposed SOAR action {atype} on {target} (awaiting approval)",
            )

    tools = [
        ConnectorTool(
            name="sentinel_list_workspaces",
            description=(
                "List connected Microsoft Sentinel workspaces, authentication modes, Lighthouse status, "
                "and ingested multi-cloud data sources (Azure, AWS, Entra ID, Defender, Firewall)."
            ),
            parameters={"type": "object", "properties": {}},
            kind="read",
            handler=_h_list_workspaces,
            always_available=True,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_search_tables",
            description=(
                "Search the workspace schema index for populated Sentinel / Log Analytics tables, "
                "returning daily GB, log tier (Analytics/Basic), retention, exact column names + types, "
                "and classified IP/user/host/hash/URL columns."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Keyword, cloud source (aws, entra, edr, asim), or column name."},
                    "workspace_id": {"type": "string", "description": "Optional Sentinel workspace ID (defaults to active workspace)."},
                    "only_populated": {"type": "boolean", "description": "Return only populated tables (default true)."},
                },
            },
            kind="read",
            handler=_h_search_tables,
            always_available=True,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_inspect_table_sample",
            description=(
                "Fetch up to 3 secret-scrubbed sample rows from a Sentinel Analytics table to inspect "
                "unfamiliar dynamic JSON columns (e.g. RequestParameters in AWSCloudTrail or custom _CL payloads)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "table_name": {"type": "string", "description": "Exact Sentinel table name, e.g. 'AWSCloudTrail'."},
                    "workspace_id": {"type": "string"},
                    "sample_rows": {"type": "integer", "minimum": 1, "maximum": 10},
                },
                "required": ["table_name"],
            },
            kind="read",
            handler=_h_inspect_sample,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_sweep_indicator",
            description=(
                "Fast multi-table IOC sweeper across all populated Analytics-tier Sentinel tables. "
                "Accepts a single 'indicator' or batch 'indicators' list (IPv4, CIDR, IPv6, UPN/email, "
                "SHA256/SHA1/MD5, domain, URL, or AWS/Azure resource IDs) and returns per-table hit counts, "
                "FirstSeen, LastSeen, sample peers, and shared-NAT high-volume warnings."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "indicator": {"type": "string", "description": "Single IOC to sweep (e.g. '198.51.100.77', 'alex@contoso.com', ARN, SHA256)."},
                    "indicators": {"type": "array", "items": {"type": "string"}, "description": "Optional batch of up to 15 IOCs to sweep concurrently."},
                    "lookback": {"type": "string", "description": "Lookback window such as '24h', '7d', '14d', '30d' (default '7d')."},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_sweep_indicator,
            always_available=True,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_query_kql",
            description=(
                "Execute a guarded read-only KQL query against Microsoft Sentinel / Log Analytics. "
                "Automatically enforces row/time bounds, blocks Basic-log scan surprises, returns scan MB/ms "
                "telemetry, and provides fuzzy column self-repair hints on SEM0100 errors."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "kql": {"type": "string", "description": "Read-only KQL query to execute."},
                    "workspace_id": {"type": "string"},
                    "timespan": {"type": "string", "description": "ISO-8601 or shorthand timespan, e.g. 'P1D', 'P7D', 'P14D' (default 'P1D')."},
                    "max_rows": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Row cap (max 500, default 200)."},
                    "allow_paid_scan": {"type": "boolean", "description": "Allow querying Basic/Auxiliary paid-scan tables (default false)."},
                    "purpose": {"type": "string", "description": "Short investigative purpose of this query."},
                    "start_utc": {"type": "string", "description": "Optional ISO-8601 UTC start for a <=6h surgical Basic-log slice."},
                    "end_utc": {"type": "string", "description": "Optional ISO-8601 UTC end for a <=6h surgical Basic-log slice."},
                },
                "required": ["kql"],
            },
            kind="read",
            handler=_h_query_kql,
            always_available=True,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_list_incidents",
            description="List Microsoft Sentinel incidents filtered by status, severity, owner, and lookback window.",
            parameters={
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                    "status": {"type": "string", "description": "Optional status filter: New, Active, Closed."},
                    "severity": {"type": "string", "description": "Optional severity filter: High, Medium, Low, Informational."},
                    "lookback": {"type": "string", "description": "Lookback window, e.g. '7d', '14d', '30d'."},
                    "assigned_to": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                },
            },
            kind="read",
            handler=_h_list_incidents,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_get_incident_context",
            description=(
                "One-shot Sentinel Incident forensic bundle: incident metadata, all linked SecurityAlerts, "
                "extracted Entities, matching Watchlist entries, and recent BehaviorAnalytics UEBA anomalies."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "incident_number_or_id": {"type": "string", "description": "Incident number (e.g. '4821') or incident ID."},
                    "workspace_id": {"type": "string"},
                },
                "required": ["incident_number_or_id"],
            },
            kind="read",
            handler=_h_get_incident_context,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_check_watchlists",
            description="Check all Sentinel Watchlists (VIPUsers, CrownJewelAssets, AuthorizedScanners, etc.) for one entity or a batch of 'indicators'.",
            parameters={
                "type": "object",
                "properties": {
                    "entity_value": {"type": "string", "description": "Single IP, UPN, hostname, or cloud resource ID."},
                    "indicators": {"type": "array", "items": {"type": "string"}, "description": "Optional batch of up to 15 entities to check concurrently."},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_check_watchlists,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_enrich_ti",
            description=(
                "Enrich one IOC ('indicator') or a batch ('indicators') of IPs, domains, URLs, or file hashes "
                "against Sentinel ThreatIntelIndicators, Watchlists, and BYO Threat Intel providers "
                "(VirusTotal, AbuseIPDB, GreyNoise, Shodan, OTX)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "indicator": {"type": "string", "description": "Single IOC value to enrich."},
                    "indicators": {"type": "array", "items": {"type": "string"}, "description": "Optional batch of up to 15 IOCs to enrich concurrently."},
                    "indicator_type": {"type": "string", "description": "Optional type hint: ipv4, ipv6, domain, url, sha256, sha1, md5."},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_enrich_ti,
            always_available=True,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_resolve_asset",
            description=(
                "Resolve one target ('ip_or_resource_id') or a batch ('indicators') of internal/public IPs, "
                "hostnames, EC2 instance/ENI/IAM Role ARNs, or Azure Resource IDs against Azure Resource Graph, "
                "Watchlists, and AWS/Defender telemetry."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "ip_or_resource_id": {"type": "string", "description": "Single IP address, hostname, AWS ID/ARN, or Azure Resource ID."},
                    "indicators": {"type": "array", "items": {"type": "string"}, "description": "Optional batch of up to 15 targets to resolve concurrently."},
                    "workspace_id": {"type": "string"},
                    "timestamp": {"type": "string", "description": "Optional ISO-8601 timestamp for ephemeral IP attribution."},
                },
            },
            kind="read",
            handler=_h_resolve_asset,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_get_analytics_rule",
            description=(
                "Fetch a Sentinel Analytics Rule's underlying KQL query, inline exclusions (!in / !has), "
                "MITRE tactics/techniques, and 30-day closed-incident TP/BP/FP precision stats by rule name, "
                "rule ID, or incident number."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "rule_or_incident": {"type": "string", "description": "Analytics rule display name, rule GUID/ARM ID, or incident number (e.g. '4821' or 'DET-10042')."},
                    "lookback_days": {"type": "integer", "minimum": 1, "maximum": 90, "description": "Lookback window in days for historical TP/FP precision (default 30)."},
                    "workspace_id": {"type": "string"},
                },
                "required": ["rule_or_incident"],
            },
            kind="read",
            handler=_h_get_analytics_rule,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_assess_cohort_baseline",
            description=(
                "Assess a cohort of up to 100 potentially compromised UPNs, accounts, IPs, hosts, or AWS IAM roles "
                "across Pre-T0 historical baseline vs Incident Window vs Post-Containment activity."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "indicators": {"type": "array", "items": {"type": "string"}, "description": "List of UPNs, usernames, IPs, hostnames, or IAM Role ARNs."},
                    "raw_text": {"type": "string", "description": "Optional newline/comma-separated indicator text."},
                    "anchor_time_local": {"type": "string", "description": "Optional T0 timestamp (e.g. '2026-04-06T08:00'); defaults to now minus incident_window_hours."},
                    "timezone_name": {"type": "string", "description": "IANA timezone for anchor_time_local (default 'UTC')."},
                    "baseline_days": {"type": "integer", "minimum": 1, "maximum": 90},
                    "incident_window_hours": {"type": "integer", "minimum": 1, "maximum": 720},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_assess_cohort_baseline,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_get_proactive_posture",
            description=(
                "Retrieve Sentinel proactive engineering posture: FinOps 30-day ingestion breakdown, Zombie Tables, "
                "and commitment tiers; MITRE ATT&CK coverage % and Broken/Untapped rules; and Connector Health silent/degraded feeds."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "section": {"type": "string", "enum": ["all", "finops", "coverage", "health"], "description": "Posture domain to inspect (default 'all')."},
                    "refresh": {"type": "boolean", "description": "Force a fresh workspace scan instead of reading latest snapshot (default false)."},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_get_proactive_posture,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_validate_dcr_kql",
            description=(
                "Validate or generate an Azure Monitor Data Collection Rule (DCR) streaming transformKql filter "
                "with 24h byte-reduction simulation, monthly USD savings estimate, and deployable Bicep snippet."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "table_name": {"type": "string", "description": "Target Sentinel table name (e.g. 'CommonSecurityLog', 'AWSVPCFlow')."},
                    "transform_kql": {"type": "string", "description": "Candidate DCR streaming KQL starting with 'source | ...' (leave empty to auto-generate)."},
                    "goal": {"type": "string", "description": "Filtering/cost-reduction goal when generating a DCR transform."},
                    "drop_columns": {"type": "array", "items": {"type": "string"}},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_validate_dcr_kql,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_plan_basic_log_query",
            description=(
                "Plan a <=6h surgical query against Basic/Auxiliary paid-scan tables (e.g. AWSVPCFlow, BasicContainerLogs_CL) "
                "returning exact start_utc, end_utc, estimated GB, and USD scan cost, or list curated exfiltration templates."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "kql": {"type": "string", "description": "Basic/Auxiliary KQL query to slice (optional if listing templates or using template_id)."},
                    "template_id": {"type": "string", "description": "Optional curated template ID (e.g. 'aws_vpc_exfil_bytes')."},
                    "center_utc": {"type": "string", "description": "ISO-8601 UTC timestamp around which to slice the surgical window."},
                    "window_minutes": {"type": "integer", "minimum": 5, "maximum": 360, "description": "Surgical slice width in minutes (default 30, max 360)."},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_plan_basic_log_query,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_warroom_and_graph_context",
            description=(
                "Read persisted SOC War Room multi-agent reports (verdict, Skeptic challenges, confirmed IOCs) "
                "and Attack Graphs (entities, chokepoints, edges), build/expand an Attack Graph, or SHA-256 seal KQL into Evidence Locker."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["summary", "build_graph", "expand_node", "seal_evidence"], "description": "Operation to perform (default 'summary')."},
                    "incident_number": {"type": "integer", "description": "Sentinel incident number to look up or build graph for."},
                    "indicator": {"type": "string", "description": "Seed indicator to match or build an Attack Graph from."},
                    "graph_id": {"type": "string"},
                    "warroom_run_id": {"type": "string"},
                    "node_id": {"type": "string", "description": "Node ID to expand when action='expand_node'."},
                    "case_id": {"type": "string"},
                    "seal_kql": {"type": "string", "description": "KQL query to execute and seal with SHA-256 when action='seal_evidence'."},
                    "seal_title": {"type": "string"},
                    "lookback": {"type": "string", "description": "Lookback window when building/expanding graphs (default '14d')."},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_warroom_and_graph_context,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_reconstruct_host_timeline",
            description=(
                "One-call compromised host / VM timeline across DeviceProcessEvents, SecurityEvent, Syslog, "
                "DeviceNetworkEvents, DeviceFileEvents, DeviceLogonEvents, and SecurityAlert. Automatically peels "
                "nested Base64/gzip/PowerShell/bash payloads and extracts staging paths, external egress, and DB/lateral pivots."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "host_or_ip": {"type": "string", "description": "Hostname, FQDN, or IP address of the VM/endpoint."},
                    "start_utc": {"type": "string", "description": "Optional ISO-8601 UTC start bound."},
                    "end_utc": {"type": "string", "description": "Optional ISO-8601 UTC end bound."},
                    "lookback": {"type": "string", "description": "Lookback window such as '24h', '7d', '14d' (default '7d')."},
                    "workspace_id": {"type": "string"},
                },
                "required": ["host_or_ip"],
            },
            kind="read",
            handler=_h_reconstruct_host_timeline,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_hunt_fleet_command",
            description=(
                "Fleet-wide VM & endpoint hunter across DeviceProcessEvents, Windows SecurityEvent (4688), and Linux Syslog "
                "for suspicious CLI patterns, staging paths (/dev/shm, /proc/self/cwd), or parent-child spawns (java->sh), "
                "automatically separating benign monitoring-agent noise from suspicious hosts."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "command_terms": {"type": "array", "items": {"type": "string"}, "description": "CLI/path tokens to match (e.g. ['/dev/shm', 'base64 -d', 'whoami'])."},
                    "query_pattern": {"type": "string", "description": "Single CLI/path substring when searching one pattern."},
                    "parent_process": {"type": "string", "description": "Optional parent process filter (e.g. 'java', 'w3wp.exe', 'nginx')."},
                    "exclude_benign_agents": {"type": "boolean", "description": "Suppress known monitoring agents like AMA/Qualys/MDE (default true)."},
                    "lookback": {"type": "string", "description": "Lookback window such as '24h', '7d', '14d' (default '7d')."},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_hunt_fleet_command,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_profile_aws_principal",
            description=(
                "One-call AWSCloudTrail + AWSGuardDuty + Watchlist behavioral profiler for one ('principal_or_key') "
                "or a batch ('principals') of AWS IAM Role names, AssumedRole ARNs, or Access Key IDs (AKIA/ASIA). "
                "Fingerprints AWS_Lambda/managed service vs offensive tooling vs external CLI callers, sensitive APIs, "
                "AccessDenied bursts, and Watchlist NAT IPs."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "principal_or_key": {"type": "string", "description": "Single IAM Role name, Role/AssumedRole ARN, username, or AKIA/ASIA Access Key ID."},
                    "principals": {"type": "array", "items": {"type": "string"}, "description": "Optional batch of up to 20 IAM Role names, ARNs, or Access Key IDs to profile in one pass."},
                    "lookback": {"type": "string", "description": "Lookback window such as '7d', '14d', '30d' (default '14d')."},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_profile_aws_principal,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_profile_identity_or_principal",
            description=(
                "One-call universal identity & cloud principal profiler across Microsoft Entra ID (Workforce UPNs, "
                "Service Principals, Managed Identities, Risk Events, AuditLogs), Azure RBAC/Storage, M365 OfficeActivity, "
                "Defender for Cloud Apps (CloudAppEvents), AWS CloudTrail, and GCP Audit Logs."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "principal": {"type": "string", "description": "UPN, ServicePrincipalName, AppId/ObjectId GUID, Azure Caller, AWS Role/Key, or GCP email."},
                    "principals": {"type": "array", "items": {"type": "string"}, "description": "Optional batch of up to 15 principals to profile concurrently."},
                    "platform": {"type": "string", "enum": ["auto", "entra", "entra_user", "entra_workload", "azure", "m365", "saas", "aws", "gcp"], "description": "Target identity plane (default 'auto')."},
                    "lookback": {"type": "string", "description": "Lookback window such as '7d', '14d', '30d' (default '14d')."},
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=_h_profile_identity_or_principal,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_triage_email_and_saas_activity",
            description=(
                "One-call Defender for Office 365 (EmailEvents, EmailUrlInfo, UrlClickEvents, EmailPostDeliveryEvents), "
                "M365 OfficeActivity (Exchange MailItemsAccessed/InboxRules, SharePoint/OneDrive FileDownloaded), "
                "Defender for Cloud Apps (CloudAppEvents), and SaaS (_CL: Salesforce, GitHub, SailPoint) investigator."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Recipient/sender email/UPN, phishing domain/URL, client IP, or NetworkMessageId."},
                    "lookback": {"type": "string", "description": "Lookback window such as '24h', '7d', '14d' (default '7d')."},
                    "workspace_id": {"type": "string"},
                },
                "required": ["target"],
            },
            kind="read",
            handler=_h_triage_email_and_saas,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_trace_host_blast_radius",
            description=(
                "Trace any Azure VM, Azure Arc server, Defender MDE endpoint, On-Prem jump/DC host, or AWS EC2 instance's "
                "attached Managed Identity / IAM Role / active users, environment tier (PROD/STAGE/TEST/DEV), credential "
                "exposures (IMDS 169.254.169.254, Key Vault SecretGet, Secrets Manager, .env), and PROD reachability."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "host_or_id": {"type": "string", "description": "Hostname, private IP, EC2 instance ID, or Azure VM resource ID."},
                    "workspace_id": {"type": "string"},
                    "lookback": {"type": "string", "description": "Lookback window such as '24h', '7d', '14d' (default '14d')."},
                },
                "required": ["host_or_id"],
            },
            kind="read",
            handler=_h_trace_host_blast_radius,
            always_available=True,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_propose_soar_action",
            description=(
                "Stage an approval-gated SOAR containment or Microsoft Sentinel writeback action "
                "(network_block_ip, entra_disable_user, entra_revoke_sessions, incident_update, "
                "incident_comment, watchlist_upsert, ti_create, rule_deploy, rule_update, playbook_trigger) "
                "with automated blast-radius safety checks."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action_type": {
                        "type": "string",
                        "enum": [
                            "incident_update",
                            "incident_comment",
                            "watchlist_upsert",
                            "ti_create",
                            "entra_revoke_sessions",
                            "entra_disable_user",
                            "entra_disable_service_principal",
                            "mde_isolate_device",
                            "s1_isolate_endpoint",
                            "network_block_ip",
                            "rule_deploy",
                            "rule_update",
                            "playbook_trigger",
                        ],
                    },
                    "target_id": {"type": "string", "description": "Target IP/CIDR, user UPN, incident number/ARM ID, rule ID, or indicator."},
                    "workspace_id": {"type": "string"},
                    "case_id": {"type": "string"},
                    "incident_arm_id": {"type": "string"},
                    "params": {"type": "object", "description": "Action-specific parameters (status, severity, classification, message, nsg_arm_id, etc.)."},
                    "allow_internal_isolation": {"type": "boolean"},
                    "rationale": {"type": "string", "description": "Evidence-grounded justification for the containment action."},
                },
                "required": ["action_type", "target_id"],
            },
            kind="write",
            handler=_h_propose_soar_action,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_triage_enterprise_edr_and_erp",
            description=(
                "Read-only compound sweep across SAP S/4HANA & BTP (`SAPBTPAuditLog_CL`), "
                "SailPoint (`SailPointISC_Events_CL`), and SentinelOne EDR (`SentinelOneThreats_CL`)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Optional hostname, IP, SAP user, UPN, or transaction code filter."},
                    "workspace_id": {"type": "string"},
                    "lookback": {"type": "string", "description": "Lookback window such as '24h', '7d', '14d'."},
                },
            },
            kind="read",
            handler=lambda _cfg, args: _wrap_async_tool(
                triage_enterprise_edr_and_erp(
                    str(args.get("target") or ""),
                    workspace_id=_default_ws_id(args.get("workspace_id"), workspace_id),
                    lookback=str(args.get("lookback") or "7d"),
                ),
                "Swept SAP, SailPoint & SentinelOne EDR tables",
            ),
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_audit_control_plane_and_ueba",
            description=(
                "Read-only audit of `SentinelHealth` failing rules/TAXII connectors, composite UEBA/Anomalies high-risk entities, "
                "and native Log Analytics Custom KQL Functions (`savedSearches`) & Bookmarks."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "workspace_id": {"type": "string"},
                },
            },
            kind="read",
            handler=lambda _cfg, args: _wrap_async_tool(
                audit_control_plane_ueba_and_functions(
                    workspace_id=_default_ws_id(args.get("workspace_id"), workspace_id),
                ),
                "Audited SentinelHealth, UEBA risk leaderboard & KQL functions",
            ),
            always_available=False,
            source="sentinel_mcp",
        ),
    ]

    if allow is not None:
        tools = [t for t in tools if t.name in allow]
    return tools


def register_sentinel_tools(
    target: Any,
    *,
    tenant_id: str = "default",
    principal: Any = None,
    workspace_id: str | None = None,
    connection: dict[str, Any] | None = None,
    allowed_tool_names: list[str] | None = None,
) -> list[ConnectorTool]:
    """Register ``sentinel_*`` tools into a ``ConnectorToolset``, ``ToolCatalog``, or entry list."""
    _ = (tenant_id, connection)
    tools = build_sentinel_connector_tools(
        principal=principal,
        workspace_id=workspace_id,
        allowed_tool_names=allowed_tool_names,
    )
    if not tools:
        return []

    if isinstance(target, ConnectorToolset) or hasattr(target, "add_connector"):
        target.add_connector({"type": "sentinel_mcp", "name": "Microsoft Sentinel MCP"}, tools)
        return tools

    entries = [
        make_entry(
            ToolSpec(
                name=t.name,
                description=t.description,
                parameters=t.parameters,
                kind=t.kind,
                source="sentinel_mcp",
                always_available=t.always_available,
            ),
            source_hint="sentinel_mcp",
            kind=t.kind,
        )
        for t in tools
    ]
    if isinstance(target, list):
        target.extend(entries)
    elif hasattr(target, "_entries") and isinstance(target._entries, dict):  # noqa: SLF001
        for entry in entries:
            target._entries[entry.name] = entry  # noqa: SLF001
    return tools


def sentinel_tool_catalog() -> list[dict[str, Any]]:
    """Return enriched public metadata for all bundled ``sentinel_*`` MCP tools."""
    out: list[dict[str, Any]] = []
    for t in build_sentinel_connector_tools():
        entry = make_entry(
            ToolSpec(
                name=t.name,
                description=t.description,
                parameters=t.parameters,
                kind=t.kind,
                source="sentinel_mcp",
                always_available=t.always_available,
            ),
            source_hint="sentinel_mcp",
            kind=t.kind,
        )
        out.append({
            **entry.public(),
            "always_available": t.always_available,
            "active": True,
            "disabled": False,
            "runtime_available": True,
            "unavailable_reason": "",
        })
    return out
