"""Bundled Microsoft Sentinel MCP Server (`FastMCP("sentinel-mcp")`) & ToolCatalog bridge.

Exposes the 10 read-only discovery, hunting, incident context, watchlist, Threat Intel,
and cloud asset resolution tools BOTH as a standalone/in-process ``FastMCP("sentinel-mcp")``
server AND via ``register_sentinel_tools(...)`` into ``ConnectorToolset`` / ``ToolCatalog``
for Hunt Chat, Deep Investigations, Sub-Agents, Scheduled Automations, and Tool Inspector.
"""
from __future__ import annotations

import json
import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from app.agent.provider import ToolSpec
from app.agent.tool_catalog import make_entry
from app.connectors.base import ConnectorTool, ConnectorToolset
from app.demo_catalog import DEMO_WORKSPACE_ID
from app.sentinel_mcp.asset_resolver import resolve_cloud_asset, trace_host_blast_radius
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


@mcp.tool(name="sentinel_sweep_indicator", description="Fast schema-exact multi-table IOC locator across all populated Sentinel Analytics tables for an IP, CIDR, UPN, SHA256/SHA1/MD5, domain, URL, or AWS/Azure resource ID.")
async def mcp_sweep_indicator(
    indicator: str,
    lookback: str = "7d",
    workspace_id: str = "",
) -> str:
    return json.dumps(await sweep_indicator(indicator, workspace_id=workspace_id or None, lookback=lookback), default=str)


@mcp.tool(name="sentinel_query_kql", description="Run a guarded, read-only KQL query against Microsoft Sentinel / Log Analytics with automatic row/time caps, scan telemetry, and SEM0100 column repair hints.")
async def mcp_query_kql(
    kql: str,
    workspace_id: str = "",
    timespan: str = "P1D",
    max_rows: int = 200,
    purpose: str = "",
) -> str:
    res = await execute_guarded_kql(
        kql,
        workspace_id=workspace_id or None,
        timespan=timespan,
        max_rows=max_rows,
        allow_paid_scan=False,
        purpose=purpose,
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


@mcp.tool(name="sentinel_check_watchlists", description="Check Sentinel Watchlists (VIPUsers, CrownJewelAssets, AuthorizedScanners, etc.) for an IP, user UPN, host, or resource.")
async def mcp_check_watchlists(
    entity_value: str,
    workspace_id: str = "",
) -> str:
    return json.dumps(await check_watchlists(entity_value, workspace_id or None), default=str)


@mcp.tool(name="sentinel_enrich_ti", description="Enrich an IP, domain, URL, or file hash against Sentinel ThreatIntelIndicators, Watchlists, and configured BYO Threat Intel APIs (VirusTotal, AbuseIPDB, GreyNoise, Shodan, OTX).")
async def mcp_enrich_ti(
    indicator: str,
    indicator_type: str = "",
    workspace_id: str = "",
) -> str:
    return json.dumps(
        await enrich_threat_intel(indicator, indicator_type or None, workspace_id=workspace_id or None),
        default=str,
    )


@mcp.tool(name="sentinel_resolve_asset", description="Resolve an IP address, hostname, EC2 Instance/ENI/Role ARN, or Azure Resource ID to cloud workload & owner context.")
async def mcp_resolve_asset(
    ip_or_resource_id: str,
    workspace_id: str = "",
    timestamp: str = "",
) -> str:
    return json.dumps(
        await resolve_cloud_asset(ip_or_resource_id, workspace_id or None, timestamp=timestamp or None),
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
        ioc = str(args.get("indicator") or "").strip()
        if not ioc:
            return _tool_result({"ok": False, "error": "indicator is required."}, "Missing indicator", is_error=True)
        lb = str(args.get("lookback") or "7d")
        res = await sweep_indicator(ioc, workspace_id=wid, lookback=lb)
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
            return _tool_result(
                res,
                f"KQL error ({res.get('error_code', 'error')}): {str(res.get('error', ''))[:100]}",
                is_error=True,
            )
        stats = {
            "workspace_id": res["workspace_id"],
            "row_count": int(res["row_count"]),
            "scanned_bytes": int(res["scanned_bytes"]),
            "scanned_mb": float(res["scanned_mb"]),
            "execution_ms": int(res["execution_ms"]),
            "truncated": bool(res["truncated"]),
            "portal_deeplink": res.get("portal_deeplink", ""),
        }
        summary = (
            f"KQL returned {stats['row_count']} row(s) in {stats['execution_ms']} ms "
            f"· {stats['scanned_mb']} MB scanned"
        )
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
        val = str(args.get("entity_value") or "").strip()
        res = await check_watchlists(val, wid)
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Watchlist check failed"), is_error=True)
        return _tool_result(res, f"Watchlist check '{val}': {res['match_count']} match(es)")

    async def _h_enrich_ti(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        ioc = str(args.get("indicator") or "").strip()
        itype = str(args.get("indicator_type") or "").strip() or None
        res = await enrich_threat_intel(ioc, itype, workspace_id=wid)
        summary = (
            f"TI {res['indicator']}: verdict={res['verdict']} "
            f"(confidence {res['confidence_score']}%)"
        )
        return _tool_result(res, summary)

    async def _h_resolve_asset(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        wid = _default_ws_id(args.get("workspace_id"), workspace_id)
        target = str(args.get("ip_or_resource_id") or "").strip()
        ts = str(args.get("timestamp") or "").strip() or None
        res = await resolve_cloud_asset(target, wid, timestamp=ts)
        if not res.get("ok"):
            return _tool_result(res, str(res.get("error") or "Asset resolution failed"), is_error=True)
        n_assets = len(res.get("assets") or [])
        return _tool_result(res, f"Resolved '{target}': {n_assets} asset record(s)")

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
                "Accepts IPv4, CIDR, IPv6, UPN/email, SHA256/SHA1/MD5, domain, URL, or AWS/Azure resource IDs "
                "and returns per-table hit counts, FirstSeen, LastSeen, and sample peer/context values."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "indicator": {"type": "string", "description": "IOC to sweep (e.g. '198.51.100.77', '198.51.100.0/24', 'alex@contoso.com', ARN, SHA256)."},
                    "lookback": {"type": "string", "description": "Lookback window such as '24h', '7d', '14d', '30d' (default '7d')."},
                    "workspace_id": {"type": "string"},
                },
                "required": ["indicator"],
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
            description="Check all Sentinel Watchlists (VIPUsers, CrownJewelAssets, AuthorizedScanners, etc.) for an entity.",
            parameters={
                "type": "object",
                "properties": {
                    "entity_value": {"type": "string", "description": "IP, UPN, hostname, or cloud resource ID."},
                    "workspace_id": {"type": "string"},
                },
                "required": ["entity_value"],
            },
            kind="read",
            handler=_h_check_watchlists,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_enrich_ti",
            description=(
                "Enrich an IP, domain, URL, or file hash against Sentinel ThreatIntelIndicators, Watchlists, "
                "and configured BYO Threat Intel providers (VirusTotal, AbuseIPDB, GreyNoise, Shodan, OTX)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "indicator": {"type": "string", "description": "IOC value to enrich."},
                    "indicator_type": {"type": "string", "description": "Optional type hint: ipv4, ipv6, domain, url, sha256, sha1, md5."},
                    "workspace_id": {"type": "string"},
                },
                "required": ["indicator"],
            },
            kind="read",
            handler=_h_enrich_ti,
            always_available=True,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_resolve_asset",
            description=(
                "Resolve an internal/public IP, hostname, EC2 instance/ENI/IAM Role ARN, or Azure Resource ID "
                "against Azure Resource Graph, Watchlists, and AWS/Defender telemetry."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "ip_or_resource_id": {"type": "string", "description": "IP address, hostname, AWS ID/ARN, or Azure Resource ID."},
                    "workspace_id": {"type": "string"},
                    "timestamp": {"type": "string", "description": "Optional ISO-8601 timestamp for ephemeral IP attribution."},
                },
                "required": ["ip_or_resource_id"],
            },
            kind="read",
            handler=_h_resolve_asset,
            always_available=False,
            source="sentinel_mcp",
        ),
        ConnectorTool(
            name="sentinel_trace_host_blast_radius",
            description=(
                "Trace a VM or EC2 host's attached IAM Role / Managed Identity, environment tier "
                "(PROD/STAGE/TEST/DEV), credential exposures (IMDS 169.254.169.254, Secrets Manager "
                "GetSecretValue, Key Vault SecretGet, .env), and PROD-boundary reachability."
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
