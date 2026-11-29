"""Telemetry-Grounded MITRE ATT&CK Coverage & AI KQL Rule Studio API (`/api/coverage/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.permissions import accepted_permission_keys
from app.core.db import get_db
from app.core.security import Principal, get_principal, require_permission
from app.coverage import service
from app.response.service import action_to_dict
from fastapi import HTTPException

router = APIRouter(prefix="/coverage", tags=["coverage"])

read_dep = require_permission("coverage.read")
author_dep = require_permission("rules.author")
backtest_dep = require_permission("rules.backtest")


async def require_stage_rule_dep(principal: Principal = Depends(get_principal)) -> Principal:
    if principal.is_admin:
        return principal
    for perm in ("rules.author", "rules.deploy", "soar.propose"):
        if any(principal.has(k) for k in accepted_permission_keys(perm)):
            return principal
    raise HTTPException(status_code=403, detail="Missing permission: rules.author or soar.propose")


class CoverageScanRequest(BaseModel):
    workspace_id: str | None = None


class RuleGenerateRequest(BaseModel):
    workspace_id: str | None = None
    technique_id: str | None = None
    table_name: str | None = None
    target_table: str | None = None
    scenario: str = ""
    intent: str = ""
    prompt: str = ""
    rule_kind: str = "Scheduled"
    severity: str | None = None


class RuleBacktestRequest(BaseModel):
    workspace_id: str | None = None
    rule_title: str = "Candidate Detection Rule"
    title: str | None = None
    kql_query: str = ""
    query: str | None = None
    lookback_days: int = Field(default=30, ge=1, le=90)


class RuleExportRequest(BaseModel):
    format: str = "bicep"
    title: str = "Sentinel Scheduled Detection Rule"
    rule_title: str | None = None
    kql_query: str = ""
    query: str | None = None
    description: str = ""
    severity: str = "Medium"
    query_frequency: str = "PT1H"
    query_period: str = "PT1H"
    tactics: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    entity_mappings: list[dict[str, Any]] = Field(default_factory=list)
    custom_details: dict[str, str] = Field(default_factory=dict)
    rule_kind: str = "Scheduled"


class RuleStageDeployRequest(BaseModel):
    workspace_id: str | None = None
    title: str = "Sentinel Scheduled Detection Rule"
    rule_title: str | None = None
    kql_query: str = ""
    query: str | None = None
    description: str = ""
    severity: str = "Medium"
    query_frequency: str = "PT1H"
    query_period: str = "PT1H"
    tactics: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    entity_mappings: list[dict[str, Any]] = Field(default_factory=list)
    rule_kind: str = "Scheduled"
    backtest_run_id: str | None = None
    rationale: str = ""


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


@router.get("/latest")
async def get_latest_coverage_endpoint(
    workspace_id: str | None = Query(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.get_latest_coverage(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
    )


@router.post("/scan")
async def scan_coverage_endpoint(
    workspace_id: str | None = Query(default=None),
    payload: CoverageScanRequest | None = Body(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_ws = _opt_str(workspace_id) or (
        payload.workspace_id if isinstance(payload, CoverageScanRequest) else None
    )
    return await service.scan_mitre_coverage(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=eff_ws,
        actor_id=principal.subject,
    )


@router.post("/rule-studio/generate")
async def generate_rule_endpoint(
    payload: RuleGenerateRequest,
    _: Principal = Depends(author_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_scenario = payload.scenario or payload.prompt or payload.intent
    eff_table = payload.table_name or payload.target_table
    return await service.generate_rule(
        db,
        workspace_id=payload.workspace_id,
        technique_id=payload.technique_id,
        table_name=eff_table,
        scenario=eff_scenario,
        rule_kind=payload.rule_kind,
        severity=payload.severity,
    )


@router.post("/rule-studio/backtest")
async def backtest_rule_endpoint(
    payload: RuleBacktestRequest,
    principal: Principal = Depends(backtest_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_title = payload.title or payload.rule_title or "Candidate Detection Rule"
    eff_kql = payload.kql_query or payload.query or ""
    return await service.backtest_rule(
        db,
        payload.workspace_id,
        eff_title,
        eff_kql,
        lookback_days=payload.lookback_days,
        tenant_id=principal.tenant_id,
        created_by=principal.subject,
    )


@router.post("/rule-studio/export")
async def export_rule_endpoint(
    payload: RuleExportRequest,
    _: Principal = Depends(author_dep),
) -> dict[str, Any]:
    eff_title = payload.rule_title or payload.title or "Sentinel Detection Rule"
    eff_kql = payload.kql_query or payload.query or ""
    if not eff_kql.strip():
        raise HTTPException(status_code=400, detail="kql_query must not be empty.")
    eff_tactics = payload.tactics or payload.mitre_tactics
    eff_techniques = payload.techniques or payload.mitre_techniques
    return service.export_rule(
        payload.format,
        title=eff_title,
        kql_query=eff_kql,
        description=payload.description,
        severity=payload.severity,
        query_frequency=payload.query_frequency,
        query_period=payload.query_period,
        tactics=eff_tactics,
        techniques=eff_techniques,
        entity_mappings=payload.entity_mappings,
        custom_details=payload.custom_details,
        rule_kind=payload.rule_kind,
    )


@router.post("/rule-studio/stage-deploy")
async def stage_rule_deploy_endpoint(
    payload: RuleStageDeployRequest,
    principal: Principal = Depends(require_stage_rule_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    eff_title = payload.rule_title or payload.title or "Sentinel Detection Rule"
    eff_kql = payload.kql_query or payload.query or ""
    if not eff_kql.strip():
        raise HTTPException(status_code=400, detail="kql_query must not be empty.")
    eff_tactics = payload.tactics or payload.mitre_tactics
    eff_techniques = payload.techniques or payload.mitre_techniques
    row = await service.stage_rule_deploy(
        db,
        tenant_id=principal.tenant_id,
        requested_by=principal.subject,
        operator_email=principal.email,
        workspace_id=payload.workspace_id,
        title=eff_title,
        kql_query=eff_kql,
        description=payload.description,
        severity=payload.severity,
        query_frequency=payload.query_frequency,
        query_period=payload.query_period,
        tactics=eff_tactics,
        techniques=eff_techniques,
        entity_mappings=payload.entity_mappings,
        rule_kind=payload.rule_kind,
        backtest_run_id=payload.backtest_run_id,
        rationale=payload.rationale,
    )
    act = action_to_dict(row)
    return {
        **act,
        "action": act,
        "soar_action": act,
    }


class NrtConvertRequest(BaseModel):
    title: str
    kql_query: str
    description: str = ""
    severity: str = "High"
    tactics: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)
    entity_mappings: list[dict[str, Any]] = Field(default_factory=list)


@router.get("/nrt-candidates")
async def get_nrt_candidates_endpoint(
    workspace_id: str | None = Query(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.analyze_nrt_candidates(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
    )


@router.post("/nrt-convert")
async def convert_rule_to_nrt_endpoint(
    payload: NrtConvertRequest,
    _: Principal = Depends(author_dep),
) -> dict[str, Any]:
    if not payload.kql_query.strip():
        raise HTTPException(status_code=400, detail="kql_query must not be empty.")
    return service.convert_rule_to_nrt(
        title=payload.title,
        kql_query=payload.kql_query,
        description=payload.description,
        severity=payload.severity,
        tactics=payload.tactics,
        techniques=payload.techniques,
        entity_mappings=payload.entity_mappings,
    )


@router.get("/content-hub")
async def get_content_hub_drift_endpoint(
    workspace_id: str | None = Query(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.get_content_hub_drift_and_templates(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
    )

