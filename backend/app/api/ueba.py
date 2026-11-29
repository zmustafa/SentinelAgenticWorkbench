"""Entity Behavior (UEBA), ML Anomalies & Threat Intelligence Posture API (`/api/ueba/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.ueba import service

router = APIRouter(prefix="/ueba", tags=["ueba"])

read_dep = require_permission("coverage.read")


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


@router.get("/leaderboard")
async def get_ueba_leaderboard_endpoint(
    workspace_id: str | None = Query(default=None),
    lookback_days: int = Query(default=7, ge=1, le=30),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_days = lookback_days if isinstance(lookback_days, int) else 7
    return await service.get_entity_risk_leaderboard(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
        lookback_days=eff_days,
    )


@router.get("/anomalies")
async def get_anomalies_radar_endpoint(
    workspace_id: str | None = Query(default=None),
    lookback_days: int = Query(default=14, ge=1, le=30),
    _: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_days = lookback_days if isinstance(lookback_days, int) else 14
    return await service.get_anomalies_radar(
        db,
        workspace_id=_opt_str(workspace_id),
        lookback_days=eff_days,
    )


@router.get("/threat-intel-posture")
async def get_ti_posture_endpoint(
    workspace_id: str | None = Query(default=None),
    lookback_days: int = Query(default=14, ge=1, le=30),
    _: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_days = lookback_days if isinstance(lookback_days, int) else 14
    return await service.get_ti_feed_posture_and_retro_match(
        db,
        workspace_id=_opt_str(workspace_id),
        lookback_days=eff_days,
    )
