"""SOC War Room API (`/api/warroom/*`)."""
from __future__ import annotations

import asyncio
import json
from typing import Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from app.agent.deep_agents import public_catalog
from app.auth.permissions import accepted_permission_keys
from app.cases import exports as case_exports
from app.core.db import get_db
from app.core.security import Principal, get_principal
from app.models import AttackGraphRecord, AuditLog, WarRoomRun
from app.warroom.orchestrator import get_warroom_run, list_warroom_runs, run_warroom, serialize_warroom_run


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
    background: bool = False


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
        actor_id=principal.subject if payload.background else None,
        background=payload.background,
        db=db,
    )
    if not payload.background:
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


class WarRoomLinkCaseIn(BaseModel):
    case_id: str = Field(..., min_length=1, max_length=64)


@router.post("/runs/{run_id}/link-case")
async def link_run_case_endpoint(
    run_id: str,
    payload: WarRoomLinkCaseIn,
    principal: Principal = Depends(require_warroom_or_chat),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    row = (
        await db.execute(
            select(WarRoomRun).where(
                WarRoomRun.id == run_id,
                WarRoomRun.tenant_id == principal.tenant_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="War Room run not found.")
    row.case_id = payload.case_id
    await db.commit()
    await db.refresh(row)
    return serialize_warroom_run(row)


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
        emitted_completed: set[str] = set()
        current = run
        for _ in range(180):
            for sid, rep in (current.get("specialist_reports") or {}).items():
                rep_status = str(rep.get("status") or "").lower()
                if rep_status != "running" and sid not in emitted_completed:
                    emitted_completed.add(sid)
                    yield {
                        "event": "phase",
                        "data": json.dumps({
                            "phase": sid,
                            "label": rep.get("specialist_name", sid),
                            "summary": rep.get("summary", ""),
                        }),
                    }
            if str(current.get("status") or "").lower() not in ("running", "queued"):
                break
            yield {"event": "progress", "data": json.dumps(current, default=str)}
            await asyncio.sleep(0.75)
            refreshed = await get_warroom_run(run_id, tenant_id=principal.tenant_id)
            if refreshed is None:
                break
            current = refreshed
        yield {"event": "done", "data": json.dumps(current, default=str)}

    return EventSourceResponse(_gen())


class WarRoomExportHtmlIn(BaseModel):
    include_prompts: bool = True
    timezone_name: str = "America/Chicago"
    theme: Literal["dark", "light"] = "dark"


class WarRoomExportDocxIn(BaseModel):
    include_prompts: bool = True
    timezone_name: str = "America/Chicago"


@router.post("/runs/{run_id}/export-html")
async def export_warroom_run_html(
    run_id: str,
    payload: WarRoomExportHtmlIn | None = Body(default=None),
    principal: Principal = Depends(require_warroom_or_chat),
    db: AsyncSession = Depends(get_db),
) -> Response:
    run = await get_warroom_run(run_id, tenant_id=principal.tenant_id, db=db)
    if run is None:
        raise HTTPException(status_code=404, detail="War Room run not found.")

    opts = payload or WarRoomExportHtmlIn()
    attack_graph_dict: dict[str, Any] | None = None
    if run.get("attack_graph_id"):
        ag_row = (
            await db.execute(
                select(AttackGraphRecord).where(
                    AttackGraphRecord.id == run["attack_graph_id"],
                    AttackGraphRecord.tenant_id == principal.tenant_id,
                )
            )
        ).scalar_one_or_none()
        if ag_row is not None:
            attack_graph_dict = {
                "id": ag_row.id,
                "nodes": list(ag_row.nodes_json or []),
                "edges": list(ag_row.edges_json or []),
            }

    html_str = await asyncio.to_thread(
        case_exports.export_widescreen_html,
        run,
        soar_actions=run.get("proposed_soar_actions") or [],
        kill_chain=run.get("kill_chain") or [],
        skeptic_checks=run.get("skeptic_checks") or [],
        specialist_reports=run.get("specialist_reports") or {},
        attack_graph=attack_graph_dict,
        include_prompts=opts.include_prompts,
        timezone_name=opts.timezone_name,
        theme=opts.theme,
        report_kind="SOC War Room Multi-Specialist Briefing",
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="warroom.export_html",
            target=run_id,
            metadata_json={
                "size_bytes": len(html_str.encode("utf-8")),
                "include_prompts": opts.include_prompts,
                "theme": opts.theme,
            },
        )
    )
    await db.commit()
    return Response(
        content=html_str,
        media_type="text/html",
        headers={"Content-Disposition": f'attachment; filename="warroom-{run_id[:8]}-briefing.html"'},
    )


@router.post("/runs/{run_id}/export-docx")
async def export_warroom_run_docx(
    run_id: str,
    payload: WarRoomExportDocxIn | None = Body(default=None),
    principal: Principal = Depends(require_warroom_or_chat),
    db: AsyncSession = Depends(get_db),
) -> Response:
    run = await get_warroom_run(run_id, tenant_id=principal.tenant_id, db=db)
    if run is None:
        raise HTTPException(status_code=404, detail="War Room run not found.")

    opts = payload or WarRoomExportDocxIn()
    docx_bytes = await asyncio.to_thread(
        case_exports.export_case_or_warroom_docx,
        run,
        soar_actions=run.get("proposed_soar_actions") or [],
        kill_chain=run.get("kill_chain") or [],
        skeptic_checks=run.get("skeptic_checks") or [],
        include_prompts=opts.include_prompts,
        timezone_name=opts.timezone_name,
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="warroom.export_docx",
            target=run_id,
            metadata_json={
                "size_bytes": len(docx_bytes),
                "include_prompts": opts.include_prompts,
            },
        )
    )
    await db.commit()
    return Response(
        content=docx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="warroom-{run_id[:8]}-briefing.docx"'},
    )
