"""Alert Fatigue & False-Positive Rule Tuner API (`/api/rule-tuning/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.permissions import accepted_permission_keys
from app.core.db import get_db
from app.core.security import Principal, get_principal, require_permission
from app.tuning import service

router = APIRouter(prefix="/rule-tuning", tags=["rule-tuning"])

propose_dep = require_permission("tuning.propose")


async def require_tuning_read_dep(principal: Principal = Depends(get_principal)) -> Principal:
    if principal.is_admin:
        return principal
    for perm in ("tuning.propose", "coverage.read", "incidents.read"):
        if any(principal.has(k) for k in accepted_permission_keys(perm)):
            return principal
    raise HTTPException(status_code=403, detail="Missing permission: coverage.read or tuning.propose")


class RuleTuningAnalyzeRequest(BaseModel):
    workspace_id: str | None = None
    lookback_days: int = Field(default=30, ge=7, le=90)
    min_closed: int = Field(default=5, ge=1, le=100)
    min_fp_rate_pct: float = Field(default=60.0, ge=10.0, le=100.0)


class StageTuningProposalRequest(BaseModel):
    force: bool = False
    rationale: str = ""


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


@router.get("/proposals")
async def get_tuning_proposals_endpoint(
    workspace_id: str | None = Query(default=None),
    principal: Principal = Depends(require_tuning_read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    items = await service.list_tuning_proposals(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
    )
    return {"proposals": items}


@router.post("/analyze")
async def analyze_noisy_rules_endpoint(
    workspace_id: str | None = Query(default=None),
    payload: RuleTuningAnalyzeRequest | None = Body(default=None),
    principal: Principal = Depends(propose_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_ws = _opt_str(workspace_id) or (
        payload.workspace_id if isinstance(payload, RuleTuningAnalyzeRequest) else None
    )
    eff_days = payload.lookback_days if isinstance(payload, RuleTuningAnalyzeRequest) else 30
    eff_min_closed = payload.min_closed if isinstance(payload, RuleTuningAnalyzeRequest) else 5
    eff_min_fp = payload.min_fp_rate_pct if isinstance(payload, RuleTuningAnalyzeRequest) else 60.0
    return await service.analyze_noisy_rules(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=eff_ws,
        lookback_days=eff_days,
        min_closed=eff_min_closed,
        min_fp_rate_pct=eff_min_fp,
        actor_id=principal.subject,
    )


@router.post("/proposals/{proposal_id}/stage")
async def stage_tuning_proposal_endpoint(
    proposal_id: str,
    payload: StageTuningProposalRequest | None = Body(default=None),
    principal: Principal = Depends(propose_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_force = payload.force if isinstance(payload, StageTuningProposalRequest) else False
    eff_rationale = payload.rationale if isinstance(payload, StageTuningProposalRequest) else ""
    return await service.stage_tuning_proposal(
        db,
        tenant_id=principal.tenant_id,
        requested_by=principal.subject,
        operator_email=principal.email,
        proposal_id=proposal_id,
        force=eff_force,
        rationale=eff_rationale,
    )
