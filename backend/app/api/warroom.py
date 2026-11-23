"""SOC War Room API (`/api/warroom/*`)."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from app.agent.deep_agents import public_catalog
from app.auth.permissions import accepted_permission_keys
from app.core.db import get_db
from app.core.security import Principal, get_principal
from app.models import AuditLog
from app.warroom.orchestrator import get_warroom_run, list_warroom_runs, run_warroom


async def require_warroom_or_chat(principal: Principal = Depends(get_principal)) -> Principal:
    if principal.is_admin:
        return principal
    for perm in ("warroom.run", "chat.use"):
        if any(principal.has(k) for k in accepted_permission_keys(perm)):
            return principal
    raise HTTPException(status_code=403, detail="Missing permission: warroom.run")


router = APIRouter(
    prefix="/warroom",
    tags=["warroom"],
    dependencies=[Depends(require_warroom_or_chat)],
)


class WarRoomRunCreateIn(BaseModel):
    workspace_id: str | None = None
    seed_prompt: str = Field(default="", max_length=8000)
    incident_number: int | None = None
    case_id: str | None = None
    chat_id: str | None = None


@router.get("/specialists")
async def list_warroom_specialists(
    _: Principal = Depends(require_warroom_or_chat),
) -> dict[str, Any]:
    return {"specialists": public_catalog()}


@router.get("/runs")
async def list_runs_endpoint(
    workspace_id: str | None = Query(default=None),
    limit: int = Query(default=30, ge=1, le=200),
    principal: Principal = Depends(require_warroom_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    runs = await list_warroom_runs(
        tenant_id=principal.tenant_id,
        workspace_id=workspace_id,
        limit=limit,
        db=db,
    )
    return {"runs": runs}


@router.post("/runs")
async def create_run_endpoint(
    payload: WarRoomRunCreateIn,
    principal: Principal = Depends(require_warroom_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if not payload.seed_prompt.strip() and payload.incident_number is None:
        raise HTTPException(
            status_code=422,
            detail="Provide either seed_prompt or incident_number to launch a War Room run.",
        )

    result = await run_warroom(
        seed_prompt=payload.seed_prompt,
        workspace_id=payload.workspace_id,
        incident_number=payload.incident_number,
        case_id=payload.case_id,
        chat_id=payload.chat_id,
        tenant_id=principal.tenant_id,
        triggered_by=principal.email or principal.subject,
        db=db,
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="warroom.run",
            target=result["id"],
            metadata_json={
                "workspace_id": result["workspace_id"],
                "incident_number": result["incident_number"],
                "verdict": result["verdict"],
                "confidence_pct": result["confidence_pct"],
                "attack_graph_id": result["attack_graph_id"],
            },
        )
    )
    await db.commit()
    return result


@router.get("/runs/{run_id}")
async def get_run_endpoint(
    run_id: str,
    principal: Principal = Depends(require_warroom_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    run = await get_warroom_run(run_id, tenant_id=principal.tenant_id, db=db)
    if run is None:
        raise HTTPException(status_code=404, detail="War Room run not found.")
    return run


@router.get("/runs/{run_id}/stream")
async def stream_run_endpoint(
    run_id: str,
    principal: Principal = Depends(require_warroom_or_chat),
    db: AsyncSession = Depends(get_db),
) -> EventSourceResponse:
    run = await get_warroom_run(run_id, tenant_id=principal.tenant_id, db=db)
    if run is None:
        raise HTTPException(status_code=404, detail="War Room run not found.")

    async def _gen():
        yield {"event": "agents", "data": json.dumps({"agents": public_catalog()})}
        for sid, rep in (run.get("specialist_reports") or {}).items():
            yield {
                "event": "phase",
                "data": json.dumps({
                    "phase": sid,
                    "label": rep.get("specialist_name", sid),
                    "summary": rep.get("summary", ""),
                }),
            }
        yield {"event": "done", "data": json.dumps(run, default=str)}

    return EventSourceResponse(_gen())
