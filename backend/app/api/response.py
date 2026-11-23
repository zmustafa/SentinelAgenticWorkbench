"""Approval-gated Safe SOAR API (`/api/response/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.response import service

router = APIRouter(prefix="/response", tags=["response"])

read_dep = require_permission("incidents.read")
propose_dep = require_permission("soar.propose")
approve_dep = require_permission("soar.approve")
rollback_dep = require_permission("soar.rollback")


class ProposeActionRequest(BaseModel):
    action_type: str
    target_id: str = ""
    target: str | None = None
    target_type: str | None = None
    workspace_id: str | None = None
    case_id: str | None = None
    incident_arm_id: str | None = None
    incident_number: int | None = None
    operation: str = "execute"
    risk: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    desired: dict[str, Any] | None = None
    allow_internal_isolation: bool = False
    rationale: str = ""


class ActionDecisionRequest(BaseModel):
    action_id: str | None = None
    reason: str = ""


def _wrap_action(action_dict: dict[str, Any]) -> dict[str, Any]:
    return {
        **action_dict,
        "action": action_dict,
    }


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


def _opt_int(val: Any, default: int = 100) -> int:
    return val if isinstance(val, int) else default


@router.get("/actions")
async def get_response_actions(
    workspace_id: str | None = Query(default=None),
    case_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    action_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    actions = await service.list_actions(
        db,
        principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
        case_id=_opt_str(case_id),
        status=_opt_str(status),
        action_type=_opt_str(action_type),
        limit=_opt_int(limit, 100),
    )
    return {
        "actions": actions,
        "approval_policy": service.current_approval_policy(),
    }


@router.post("/propose")
async def propose_response_action(
    payload: ProposeActionRequest,
    principal: Principal = Depends(propose_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    merged_params = dict(payload.desired or {})
    merged_params.update(payload.params or {})
    if payload.incident_number is not None and "incident_number" not in merged_params:
        merged_params["incident_number"] = payload.incident_number

    eff_target = (
        payload.target_id
        or payload.target
        or str(merged_params.get("ip") or merged_params.get("user_principal_name") or merged_params.get("upn") or "")
    )
    if not eff_target and payload.incident_number is not None:
        eff_target = str(payload.incident_number)

    row = await service.propose_action(
        db,
        tenant_id=principal.tenant_id,
        requested_by=principal.subject,
        operator_email=principal.email,
        action_type=payload.action_type,
        target_id=eff_target,
        target_type=payload.target_type,
        workspace_id=payload.workspace_id,
        case_id=payload.case_id,
        incident_arm_id=payload.incident_arm_id,
        operation=payload.operation,
        risk=payload.risk,
        params=merged_params,
        allow_internal_isolation=payload.allow_internal_isolation,
        rationale=payload.rationale,
    )
    return _wrap_action(service.action_to_dict(row))


@router.post("/approve")
async def approve_response_action_flat(
    payload: ActionDecisionRequest,
    principal: Principal = Depends(approve_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if not payload.action_id:
        from fastapi import HTTPException

        raise HTTPException(status_code=422, detail="action_id is required.")
    return await approve_response_action(payload.action_id, payload=payload, principal=principal, db=db)


@router.post("/actions/{action_id}/approve")
@router.post("/{action_id}/approve")
async def approve_response_action(
    action_id: str,
    payload: ActionDecisionRequest | None = Body(default=None),
    principal: Principal = Depends(approve_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_reason = payload.reason if isinstance(payload, ActionDecisionRequest) else ""
    row = await service.approve_action(
        db,
        principal=principal,
        action_id=action_id,
        reason=eff_reason,
    )
    return _wrap_action(service.action_to_dict(row))


@router.post("/actions/{action_id}/reject")
async def reject_response_action(
    action_id: str,
    payload: ActionDecisionRequest | None = Body(default=None),
    principal: Principal = Depends(approve_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_reason = payload.reason if isinstance(payload, ActionDecisionRequest) else ""
    row = await service.reject_action(
        db,
        principal=principal,
        action_id=action_id,
        reason=eff_reason,
    )
    return _wrap_action(service.action_to_dict(row))


@router.post("/rollback")
async def rollback_response_action_flat(
    payload: ActionDecisionRequest,
    principal: Principal = Depends(rollback_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if not payload.action_id:
        from fastapi import HTTPException

        raise HTTPException(status_code=422, detail="action_id is required.")
    return await rollback_response_action(payload.action_id, payload=payload, principal=principal, db=db)


@router.post("/actions/{action_id}/rollback")
@router.post("/{action_id}/rollback")
async def rollback_response_action(
    action_id: str,
    payload: ActionDecisionRequest | None = Body(default=None),
    principal: Principal = Depends(rollback_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_reason = payload.reason if isinstance(payload, ActionDecisionRequest) else ""
    row = await service.rollback_action(
        db,
        principal=principal,
        action_id=action_id,
        reason=eff_reason,
    )
    return _wrap_action(service.action_to_dict(row))
