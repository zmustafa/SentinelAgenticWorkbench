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
