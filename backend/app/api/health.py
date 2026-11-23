"""Connector Health & Silent Log Source Radar API (`/api/connector-health/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.health import service

router = APIRouter(prefix="/connector-health", tags=["connector-health"])

read_dep = require_permission("health.read")


class ConnectorHealthCheckRequest(BaseModel):
    workspace_id: str | None = None


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


@router.get("/latest")
async def get_latest_connector_health_endpoint(
    workspace_id: str | None = Query(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.get_latest_connector_health(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
    )


@router.post("/check")
async def check_connector_health_endpoint(
    workspace_id: str | None = Query(default=None),
    payload: ConnectorHealthCheckRequest | None = Body(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_ws = _opt_str(workspace_id) or (
        payload.workspace_id if isinstance(payload, ConnectorHealthCheckRequest) else None
    )
    return await service.check_connector_health(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=eff_ws,
        actor_id=principal.subject,
    )
