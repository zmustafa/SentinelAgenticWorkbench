"""Sentinel Ingestion FinOps, Zombie Tables & DCR KQL Wizard API (`/api/finops/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.ingestion_pricing import DEFAULT_PAYG_USD_PER_GB
from app.core.security import Principal, require_permission
from app.finops import service

router = APIRouter(prefix="/finops", tags=["finops"])

read_dep = require_permission("finops.read")
dcr_author_dep = require_permission("finops.dcr_author")


class FinOpsAnalyzeRequest(BaseModel):
    workspace_id: str | None = None
    lookback_days: int = Field(default=30, ge=7, le=90)
    payg_usd_per_gb: float = Field(default=DEFAULT_PAYG_USD_PER_GB, gt=0.0, le=50.0)


class DcrTransformRequest(BaseModel):
    workspace_id: str | None = None
    table_name: str = "CommonSecurityLog"
    transform_kql: str | None = None
    goal: str = ""
    dcr_name: str = "dcr-sentinel-ingestion-filter"
    payg_usd_per_gb: float = Field(default=DEFAULT_PAYG_USD_PER_GB, gt=0.0, le=50.0)


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


def _opt_float(val: Any, default: float) -> float:
    return float(val) if isinstance(val, (int, float)) else default


@router.get("/latest")
async def get_latest_finops_endpoint(
    workspace_id: str | None = Query(default=None),
    payg_usd_per_gb: float = Query(default=DEFAULT_PAYG_USD_PER_GB, gt=0.0, le=50.0),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.get_latest_finops(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
        payg_usd_per_gb=_opt_float(payg_usd_per_gb, DEFAULT_PAYG_USD_PER_GB),
    )


@router.post("/analyze")
async def analyze_finops_endpoint(
    workspace_id: str | None = Query(default=None),
    payload: FinOpsAnalyzeRequest | None = Body(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_ws = _opt_str(workspace_id) or (
        payload.workspace_id if isinstance(payload, FinOpsAnalyzeRequest) else None
    )
    eff_days = payload.lookback_days if isinstance(payload, FinOpsAnalyzeRequest) else 30
    eff_rate = (
        payload.payg_usd_per_gb
        if isinstance(payload, FinOpsAnalyzeRequest)
        else DEFAULT_PAYG_USD_PER_GB
    )
    return await service.analyze_finops(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=eff_ws,
        lookback_days=eff_days,
        payg_usd_per_gb=eff_rate,
        actor_id=principal.subject,
    )


@router.post("/dcr-transform")
async def build_dcr_transform_endpoint(
    payload: DcrTransformRequest,
    _: Principal = Depends(dcr_author_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.build_dcr_transform(
        db,
        workspace_id=payload.workspace_id,
        table_name=payload.table_name,
        transform_kql=payload.transform_kql,
        goal=payload.goal,
        dcr_name=payload.dcr_name,
        payg_usd_per_gb=payload.payg_usd_per_gb,
    )
