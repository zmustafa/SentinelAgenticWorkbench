"""Unified Multi-Workspace Incidents Cockpit API (`/api/incidents/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.cases import _case_dict
from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.incidents import service

router = APIRouter(prefix="/incidents", tags=["incidents"])

read_dep = require_permission("incidents.read")
triage_dep = require_permission("incidents.triage")
case_write_dep = require_permission("cases.write")


class SyncIncidentsRequest(BaseModel):
    workspace_id: str | None = None
    lookback: str | None = None
    start_utc: str | None = None
    end_utc: str | None = None
    severity: str | None = None
    status: str | None = None
    q: str | None = None


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


def _opt_bool(val: Any) -> bool:
    return val if isinstance(val, bool) else False


@router.get("")
async def list_incidents_endpoint(
    workspace_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    lookback: str | None = Query(default=None),
    start_utc: str | None = Query(default=None),
    end_utc: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1, le=500),
    refresh: bool = Query(default=False),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_limit = limit if isinstance(limit, int) else None
    return await service.list_cached_incidents_with_meta(
        db,
        principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
        severity=_opt_str(severity),
        status=_opt_str(status),
        q=_opt_str(q),
        lookback=_opt_str(lookback),
        start_utc=_opt_str(start_utc),
        end_utc=_opt_str(end_utc),
        limit=eff_limit,
        refresh=_opt_bool(refresh),
    )


@router.post("/sync")
async def sync_incidents_endpoint(
    workspace_id: str | None = Query(default=None),
    lookback: str | None = Query(default=None),
    start_utc: str | None = Query(default=None),
    end_utc: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    payload: SyncIncidentsRequest | None = Body(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    req = payload if isinstance(payload, SyncIncidentsRequest) else None
    eff_ws = _opt_str(workspace_id) or (req.workspace_id if req else None)
    eff_lb = _opt_str(lookback) or (req.lookback if req else None) or "30d"
    eff_start = _opt_str(start_utc) or (req.start_utc if req else None)
    eff_end = _opt_str(end_utc) or (req.end_utc if req else None)
    eff_sev = _opt_str(severity) or (req.severity if req else None)
    eff_status = _opt_str(status) or (req.status if req else None)
    eff_q = _opt_str(q) or (req.q if req else None)
    return await service.sync_incidents(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=eff_ws,
        lookback=eff_lb,
        start_utc=eff_start,
        end_utc=eff_end,
        severity=eff_sev,
        status=eff_status,
        q=eff_q,
    )


@router.get("/{workspace_id}/{incident_number}")
async def get_incident_endpoint(
    workspace_id: str,
    incident_number: int,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.get_incident_detail(
        db,
        principal.tenant_id,
        workspace_id,
        incident_number,
    )


@router.post("/{workspace_id}/{incident_number}/triage")
async def triage_incident_endpoint(
    workspace_id: str,
    incident_number: int,
    principal: Principal = Depends(triage_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.triage_incident(
        db,
        workspace_id,
        incident_number,
        tenant_id=principal.tenant_id,
    )


@router.post("/{workspace_id}/{incident_number}/promote-case")
async def promote_incident_to_case_endpoint(
    workspace_id: str,
    incident_number: int,
    principal: Principal = Depends(case_write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await service.promote_to_case(
        db,
        principal,
        workspace_id,
        incident_number,
    )
    return {"case": _case_dict(case)}


@router.get("/{workspace_id}/{incident_number}/xdr-enrichment")
async def get_incident_xdr_enrichment_endpoint(
    workspace_id: str,
    incident_number: int,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.get_xdr_tasks_and_phishing_triage(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=workspace_id,
        incident_number=incident_number,
    )

