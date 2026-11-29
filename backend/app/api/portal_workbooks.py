"""Native Azure Portal Sentinel Workbook (`Microsoft.Insights/workbooks`) Studio API (`/api/portal-workbooks/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.permissions import accepted_permission_keys
from app.core.db import get_db
from app.core.security import Principal, get_principal, require_permission
from app.portal_workbooks import service

router = APIRouter(prefix="/portal-workbooks", tags=["portal-workbooks"])

wb_read_dep = require_permission("workbooks.read")
wb_write_dep = require_permission("workbooks.write")
soar_propose_dep = require_permission("soar.propose")


async def require_hunt_or_chat(principal: Principal = Depends(get_principal)) -> Principal:
    if principal.is_admin:
        return principal
    for perm in ("hunt.kql", "chat.use"):
        if any(principal.has(k) for k in accepted_permission_keys(perm)):
            return principal
    raise HTTPException(status_code=403, detail="Missing permission: chat.use")


class KqlVariantsRequest(BaseModel):
    workspace_id: str | None = None
    scenario: str
    base_kql: str | None = None
    focus_entities: list[str] | None = None
    timezone_name: str | None = "America/Chicago"


class WorkbookPanelInput(BaseModel):
    model_config = {"extra": "allow"}

    title: str
    kql_query: str
    visualization: str | None = "table"
    size: int | None = 0


class CompileAndLintRequest(BaseModel):
    title: str = "Sentinel Investigation Workbook"
    description: str | None = ""
    workspace_id: str | None = None
    workspace_arm_id: str | None = None
    workbook_id_guid: str | None = None
    parameters: list[dict[str, Any]] | None = None
    panels: list[WorkbookPanelInput] = Field(default_factory=list)
    serialized_data_json: dict[str, Any] | str | None = None
    auto_fix: bool = False


class PatchEntitiesRequest(BaseModel):
    workspace_id: str | None = None
    workbook_arm_id: str | None = None
    notebook_json: dict[str, Any] | None = None
    add_hosts: list[str] | None = None
    add_accounts: list[str] | None = None
    add_ips: list[str] | None = None


class StageDeployRequest(BaseModel):
    workspace_id: str | None = None
    workbook_id_guid: str | None = None
    display_name: str = Field(..., min_length=1, max_length=256)
    notebook_json: dict[str, Any]
    rationale: str = ""


@router.post("/kql-variants")
async def generate_kql_variants_endpoint(
    payload: KqlVariantsRequest,
    _: Principal = Depends(require_hunt_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.generate_kql_variants(
        workspace_id=payload.workspace_id,
        scenario=payload.scenario,
        base_kql=payload.base_kql,
        focus_entities=payload.focus_entities,
        timezone_name=payload.timezone_name,
        db=db,
    )


@router.post("/compile-and-lint")
async def compile_and_lint_endpoint(
    payload: CompileAndLintRequest,
    _: Principal = Depends(wb_read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    panel_dicts = [p.model_dump(exclude_none=False) for p in payload.panels]
    return await service.compile_and_lint_workbook(
        title=payload.title,
        description=payload.description or "",
        workspace_id=payload.workspace_id,
        workspace_arm_id_override=payload.workspace_arm_id,
        workbook_id_guid=payload.workbook_id_guid,
        parameters=payload.parameters,
        panels=panel_dicts,
        serialized_data_json=payload.serialized_data_json,
        auto_fix=payload.auto_fix,
        db=db,
    )


@router.get("/live")
async def list_live_portal_workbooks_endpoint(
    workspace_id: str | None = None,
    principal: Principal = Depends(wb_read_dep),
) -> dict[str, Any]:
    ws_val = workspace_id if isinstance(workspace_id, str) and workspace_id else None
    return await service.list_live_portal_workbooks(
        tenant_id=principal.tenant_id,
        workspace_id=ws_val,
    )


@router.post("/patch-entities")
async def patch_workbook_entities_endpoint(
    payload: PatchEntitiesRequest,
    principal: Principal = Depends(wb_write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.patch_workbook_entities(
        tenant_id=principal.tenant_id,
        workspace_id=payload.workspace_id,
        workbook_arm_id=payload.workbook_arm_id,
        notebook_json=payload.notebook_json,
        add_hosts=payload.add_hosts,
        add_accounts=payload.add_accounts,
        add_ips=payload.add_ips,
        db=db,
    )


@router.post("/stage-deploy")
async def stage_portal_workbook_deploy_endpoint(
    payload: StageDeployRequest,
    principal: Principal = Depends(soar_propose_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.stage_workbook_deploy(
        db,
        tenant_id=principal.tenant_id,
        requested_by=principal.subject,
        operator_email=principal.email,
        workspace_id=payload.workspace_id,
        workbook_id_guid=payload.workbook_id_guid,
        display_name=payload.display_name,
        notebook_json=payload.notebook_json,
        rationale=payload.rationale,
    )


@router.get("/fleet-audit")
async def audit_portal_workbook_fleet_endpoint(
    workspace_id: str | None = None,
    principal: Principal = Depends(wb_read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws_val = workspace_id if isinstance(workspace_id, str) and workspace_id else None
    return await service.audit_portal_workbook_fleet(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=ws_val,
    )

