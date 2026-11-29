"""Interactive KQL Hunt Workbench & Indicator Sweep endpoints (`/api/hunt/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.permissions import accepted_permission_keys
from app.core.db import get_db
from app.core.security import Principal, get_principal, require_permission
from app.models import AuditLog
from app.sentinel_mcp.asset_resolver import trace_host_blast_radius
from app.sentinel_mcp.exfil_templates import build_surgical_basic_plan, list_exfil_templates
from app.sentinel_mcp.ioc_sweeper import sweep_indicator
from app.sentinel_mcp.kql_guard import KqlGuardError, execute_guarded_kql
from app.sentinel_mcp.schema_index import search_workspace_tables
from app.sentinel_mcp.threat_intel import enrich_threat_intel

router = APIRouter(prefix="/hunt", tags=["hunt"])

require_hunt_kql = require_permission("hunt.kql")
require_paid_scan = require_permission("kql.paid_scan")


async def require_hunt_or_chat(principal: Principal = Depends(get_principal)) -> Principal:
    if principal.is_admin:
        return principal
    for perm in ("hunt.kql", "chat.use"):
        if any(principal.has(k) for k in accepted_permission_keys(perm)):
            return principal
    raise HTTPException(status_code=403, detail="Missing permission: hunt.kql")


class HuntQueryIn(BaseModel):
    kql: str
    workspace_id: str | None = None
    timespan: str = "P1D"
    max_rows: int = Field(default=200, ge=1, le=500)
    allow_paid_scan: bool = False
    purpose: str = ""
    start_utc: str | None = None
    end_utc: str | None = None


class SurgicalBasicPlanIn(BaseModel):
    workspace_id: str | None = None
    kql: str
    center_utc: str | None = None
    window_minutes: int = Field(default=30, ge=1, le=360)


class HostBlastRadiusIn(BaseModel):
    workspace_id: str | None = None
    host_or_id: str
    lookback: str = "14d"


class HuntSweepIn(BaseModel):
    indicator: str
    workspace_id: str | None = None
    lookback: str = "7d"


class HuntEnrichTiIn(BaseModel):
    indicator: str
    indicator_type: str | None = None
    workspace_id: str | None = None


@router.post("/query")
async def hunt_query_endpoint(
    payload: HuntQueryIn,
    principal: Principal = Depends(require_hunt_kql),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if payload.allow_paid_scan:
        await require_paid_scan(principal=principal)

    result = await execute_guarded_kql(
        payload.kql,
        workspace_id=payload.workspace_id,
        timespan=payload.timespan,
        max_rows=payload.max_rows,
        allow_paid_scan=payload.allow_paid_scan,
        purpose=payload.purpose,
        start_utc=payload.start_utc,
        end_utc=payload.end_utc,
        db=db,
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="hunt.kql_query",
            target=str(result.get("workspace_id") or payload.workspace_id or ""),
            metadata_json={
                "ok": bool(result.get("ok")),
                "row_count": result.get("row_count", 0),
                "scanned_mb": result.get("scanned_mb", 0.0),
                "execution_ms": result.get("execution_ms", 0),
                "allow_paid_scan": payload.allow_paid_scan,
                "surgical_window": bool(result.get("surgical_window", False)),
            },
        )
    )
    await db.commit()
    return result


@router.post("/surgical-basic-plan")
async def hunt_surgical_basic_plan_endpoint(
    payload: SurgicalBasicPlanIn,
    _: Principal = Depends(require_hunt_kql),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        return await build_surgical_basic_plan(
            payload.kql,
            workspace_id=payload.workspace_id,
            center_utc=payload.center_utc,
            window_minutes=payload.window_minutes,
            db=db,
        )
    except KqlGuardError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/exfil-templates")
async def hunt_exfil_templates_endpoint(
    _: Principal = Depends(require_hunt_or_chat),
) -> dict[str, Any]:
    templates = list_exfil_templates()
    return {
        "ok": True,
        "count": len(templates),
        "templates": templates,
    }


@router.post("/host-blast-radius")
async def hunt_host_blast_radius_endpoint(
    payload: HostBlastRadiusIn,
    principal: Principal = Depends(require_hunt_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if not payload.host_or_id.strip():
        raise HTTPException(status_code=400, detail="host_or_id must not be empty.")
    result = await trace_host_blast_radius(
        payload.host_or_id,
        workspace_id=payload.workspace_id,
        lookback=payload.lookback,
        db=db,
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="hunt.host_blast_radius",
            target=str(result.get("host") or payload.host_or_id)[:512],
            metadata_json={
                "workspace_id": result.get("workspace_id"),
                "environment_tier": result.get("environment_tier"),
                "risk_level": (result.get("prod_reachability") or {}).get("risk_level"),
                "exposures": len(result.get("credential_exposures") or []),
            },
        )
    )
    await db.commit()
    return result


@router.post("/sweep")
async def hunt_sweep_endpoint(
    payload: HuntSweepIn,
    principal: Principal = Depends(require_hunt_kql),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if not payload.indicator.strip():
        raise HTTPException(status_code=400, detail="indicator must not be empty.")
    result = await sweep_indicator(
        payload.indicator,
        workspace_id=payload.workspace_id,
        lookback=payload.lookback,
        db=db,
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="hunt.ioc_sweep",
            target=str(result.get("indicator") or payload.indicator)[:512],
            metadata_json={
                "workspace_id": result.get("workspace_id"),
                "indicator_type": result.get("indicator_type"),
                "total_hits": result.get("total_hits", 0),
                "tables_matched": len(result.get("tables_matched") or []),
            },
        )
    )
    await db.commit()
    return result


@router.get("/tables/{workspace_id}")
async def hunt_tables_endpoint(
    workspace_id: str,
    query: str = "",
    only_populated: bool = True,
    _: Principal = Depends(require_hunt_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    tables = await search_workspace_tables(
        workspace_id,
        query=query,
        only_populated=only_populated,
        db=db,
    )
    return {
        "workspace_id": workspace_id,
        "count": len(tables),
        "tables": tables,
    }


@router.post("/enrich-ti")
async def hunt_enrich_ti_endpoint(
    payload: HuntEnrichTiIn,
    _: Principal = Depends(require_hunt_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if not payload.indicator.strip():
        raise HTTPException(status_code=400, detail="indicator must not be empty.")
    return await enrich_threat_intel(
        payload.indicator,
        payload.indicator_type,
        workspace_id=payload.workspace_id,
        db=db,
    )


class ArchiveSearchPlanIn(BaseModel):
    workspace_id: str | None = None
    table_name: str
    search_kql_filter: str = ""
    archive_days_span: int = Field(default=30, ge=1, le=365)
    mode: str = "search_job"  # search_job | restore


@router.get("/archive-tables")
async def hunt_list_archive_tables_endpoint(
    workspace_id: str | None = None,
    _: Principal = Depends(require_hunt_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Read-only inventory of Archive-retention tables, `_SRCH` Search Job tables, and `_RST` Restore tables."""
    import httpx
    from app.core.http_pool import shared_async_client
    from app.demo_catalog import DEMO_WORKSPACE_ID
    from app.sentinel_mcp.schema_index import get_workspace_schemas
    from app.workspaces.credentials import get_workspace_arm_token
    from app.workspaces.registry import resolve_workspace, workspace_arm_id

    ws_id_str = workspace_id if isinstance(workspace_id, str) and workspace_id else None
    ws = resolve_workspace(ws_id_str)
    wid = ws["id"] if ws else (ws_id_str or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    if is_demo:
        from app.demo_sentinel_extensions import list_demo_archive_and_search_tables

        data = list_demo_archive_and_search_tables()
        return {
            "workspace_id": wid,
            "source": "demo",
            "archive_tables_count": len(data["archive_tables"]),
            "search_job_tables_count": len(data["search_job_tables"]),
            "stale_search_tables_count": sum(1 for t in data["search_job_tables"] if t.get("is_temp_stale")),
            **data,
        }

    schemas = await get_workspace_schemas(wid, db=db)
    gb_by_low = {s["table_name"].lower(): round(float(s.get("total_gb_14d") or 0.0) / 14.0, 2) for s in schemas}

    arm_id = workspace_arm_id(ws) if ws else ""
    token, err = (await get_workspace_arm_token(ws)) if ws else (None, "No workspace")
    archive_tables: list[dict[str, Any]] = []
    search_tables: list[dict[str, Any]] = []
    restore_tables: list[str] = []

    if arm_id and token and not err:
        url = f"https://management.azure.com{arm_id}/tables?api-version=2023-09-01"
        try:
            async with shared_async_client(timeout=20.0, caller_httpx=httpx) as client:
                resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
            if resp.status_code == 200:
                for t in (resp.json() or {}).get("value") or []:
                    tname = str(t.get("name") or "")
                    props = t.get("properties") or {}
                    hot_ret = int(props.get("retentionInDays") or 0)
                    tot_ret = int(props.get("totalRetentionInDays") or hot_ret)
                    if tname.endswith("_SRCH"):
                        is_temp = tname.lower().startswith("temp")
                        search_tables.append(
                            {
                                "table_name": tname,
                                "created_days_ago": 0,
                                "estimated_gb": gb_by_low.get(tname.lower(), 0.0),
                                "is_temp_stale": is_temp,
                                "recommendation": (
                                    "Temporary _SRCH table detected — delete in portal when investigation closes to stop retention billing."
                                    if is_temp
                                    else "Active Search Job result table (`_SRCH`)."
                                ),
                            }
                        )
                    elif tname.endswith("_RST"):
                        restore_tables.append(tname)
                    elif tot_ret > hot_ret:
                        archive_tables.append(
                            {
                                "table_name": tname,
                                "plan": str(props.get("plan") or "Analytics"),
                                "hot_retention_days": hot_ret,
                                "total_retention_days": tot_ret,
                                "archive_days": tot_ret - hot_ret,
                                "avg_daily_gb": gb_by_low.get(tname.lower(), 0.0),
                            }
                        )
        except Exception:  # noqa: BLE001
            pass

    archive_tables.sort(key=lambda x: (-x["avg_daily_gb"], x["table_name"]))
    return {
        "workspace_id": wid,
        "source": "live_arm",
        "archive_tables_count": len(archive_tables),
        "search_job_tables_count": len(search_tables),
        "stale_search_tables_count": sum(1 for t in search_tables if t.get("is_temp_stale")),
        "archive_tables": archive_tables[:100],
        "search_job_tables": search_tables,
        "restore_tables": restore_tables,
    }


@router.post("/plan-archive-search")
async def hunt_plan_archive_search_endpoint(
    payload: ArchiveSearchPlanIn,
    _: Principal = Depends(require_hunt_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Read-only cost & dry-run planner for Sentinel Cold-Archive Search Jobs (`_SRCH`) and Restores (`_RST`)."""
    from app.demo_catalog import DEMO_WORKSPACE_ID
    from app.sentinel_mcp.schema_index import get_workspace_schemas
    from app.workspaces.registry import resolve_workspace

    ws = resolve_workspace(payload.workspace_id)
    wid = ws["id"] if ws else (payload.workspace_id or DEMO_WORKSPACE_ID)
    schemas = await get_workspace_schemas(wid, db=db)
    match = next((s for s in schemas if s["table_name"].lower() == payload.table_name.strip().lower()), None)
    daily_gb = max(0.5, round(float((match or {}).get("total_gb_14d") or 14.0) / 14.0, 2))
    scanned_gb = round(daily_gb * float(payload.archive_days_span), 2)
    # Azure Monitor Search Job rate ~$0.005/GB scanned; Restore ~$0.10/GB/day (min 2 TB, min 12h/1d)
    search_job_usd = round(scanned_gb * 0.005, 2)
    restore_billable_gb = max(2000.0, scanned_gb)
    restore_day_usd = round(restore_billable_gb * 0.10, 2)
    filt = payload.search_kql_filter.strip() or 'where isnotempty(TimeGenerated)'
    if not filt.lower().startswith("where "):
        filt = f"where {filt}"
    srch_table = f"{payload.table_name.strip()}_Audit_SRCH"
    return {
        "workspace_id": wid,
        "table_name": payload.table_name.strip(),
        "archive_days_span": payload.archive_days_span,
        "estimated_daily_gb": daily_gb,
        "estimated_scanned_gb": scanned_gb,
        "search_job_estimated_usd": search_job_usd,
        "restore_min_day_usd": restore_day_usd,
        "recommended_mode": "search_job" if search_job_usd <= restore_day_usd else "restore",
        "target_srch_table": srch_table,
        "search_job_kql": f"{payload.table_name.strip()}\n| {filt}",
        "az_cli_dry_run": (
            f"az monitor log-analytics workspace table search-job create "
            f"--workspace-name <workspace> --resource-group <rg> --name {srch_table} "
            f"--search-query \"{payload.table_name.strip()} | {filt}\" --limit 1000"
        ),
        "read_only_notice": "Dry-run cost & specification only — zero tables created or modified in Sentinel.",
    }

