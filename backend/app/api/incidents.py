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


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


@router.get("")
async def list_incidents_endpoint(
    workspace_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    items = await service.list_cached_incidents(
        db,
        principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
        severity=_opt_str(severity),
        status=_opt_str(status),
        q=_opt_str(q),
    )
    return {"incidents": items}


@router.post("/sync")
async def sync_incidents_endpoint(
    workspace_id: str | None = Query(default=None),
    payload: SyncIncidentsRequest | None = Body(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_ws = _opt_str(workspace_id) or (payload.workspace_id if isinstance(payload, SyncIncidentsRequest) else None)
    return await service.sync_incidents(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=eff_ws,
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
