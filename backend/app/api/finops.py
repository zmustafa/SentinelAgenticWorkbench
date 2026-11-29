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
    payg_usd_per_gb: float | None = Field(default=None, gt=0.0, le=50.0)
    payg_rate_per_gb: float | None = Field(default=None, gt=0.0, le=50.0)
    current_tier_gb: int | None = Field(default=None, ge=0, le=50000)


class FinOpsAiSummaryRequest(BaseModel):
    snapshot_id: str | None = None
    workspace_id: str | None = None
    payg_usd_per_gb: float | None = Field(default=None, gt=0.0, le=50.0)
    payg_rate_per_gb: float | None = Field(default=None, gt=0.0, le=50.0)
    current_tier_gb: int | None = Field(default=None, ge=0, le=50000)
    force: bool = False


class DcrTransformRequest(BaseModel):
    workspace_id: str | None = None
    table_name: str = "CommonSecurityLog"
    transform_kql: str | None = None
    custom_transform_kql: str | None = None
    goal: str = ""
    drop_filter_hint: str | None = None
    drop_columns: list[str] | None = None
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
    current_tier_gb: int | None = Query(default=None, ge=0, le=50000),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_tier = current_tier_gb if isinstance(current_tier_gb, int) else None
    return await service.get_latest_finops(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
        payg_usd_per_gb=_opt_float(payg_usd_per_gb, DEFAULT_PAYG_USD_PER_GB),
        current_tier_gb=eff_tier,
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
    eff_rate = DEFAULT_PAYG_USD_PER_GB
    eff_tier: int | None = None
    if isinstance(payload, FinOpsAnalyzeRequest):
        eff_rate = float(payload.payg_usd_per_gb or payload.payg_rate_per_gb or DEFAULT_PAYG_USD_PER_GB)
        eff_tier = payload.current_tier_gb
    return await service.analyze_finops(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=eff_ws,
        lookback_days=eff_days,
        payg_usd_per_gb=eff_rate,
        current_tier_gb=eff_tier,
        actor_id=principal.subject,
    )


@router.post("/ai-summary")
async def generate_finops_ai_summary_endpoint(
    payload: FinOpsAiSummaryRequest | None = Body(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_rate = DEFAULT_PAYG_USD_PER_GB
    eff_tier: int | None = None
    snap_id: str | None = None
    ws_id: str | None = None
    force = False
    if isinstance(payload, FinOpsAiSummaryRequest):
        snap_id = _opt_str(payload.snapshot_id)
        ws_id = _opt_str(payload.workspace_id)
        eff_rate = float(payload.payg_usd_per_gb or payload.payg_rate_per_gb or DEFAULT_PAYG_USD_PER_GB)
        eff_tier = payload.current_tier_gb
        force = bool(payload.force)
    return await service.generate_finops_ai_summary(
        db,
        tenant_id=principal.tenant_id,
        snapshot_id=snap_id,
        workspace_id=ws_id,
        payg_usd_per_gb=eff_rate,
        current_tier_gb=eff_tier,
        force=force,
    )


@router.post("/dcr-transform")
async def build_dcr_transform_endpoint(
    payload: DcrTransformRequest,
    _: Principal = Depends(dcr_author_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_kql = payload.transform_kql or payload.custom_transform_kql
    eff_goal = payload.goal or payload.drop_filter_hint or ""
    return await service.build_dcr_transform(
        db,
        workspace_id=payload.workspace_id,
        table_name=payload.table_name,
        transform_kql=eff_kql,
        goal=eff_goal,
        drop_columns=payload.drop_columns,
        dcr_name=payload.dcr_name,
        payg_usd_per_gb=payload.payg_usd_per_gb,
    )


@router.get("/soc-optimization")
async def get_soc_optimization_endpoint(
    workspace_id: str | None = Query(default=None),
    payg_usd_per_gb: float = Query(default=DEFAULT_PAYG_USD_PER_GB, gt=0.0, le=50.0),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.get_soc_optimization_advisor(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
        payg_usd_per_gb=_opt_float(payg_usd_per_gb, DEFAULT_PAYG_USD_PER_GB),
    )

