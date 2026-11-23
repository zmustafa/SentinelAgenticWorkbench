"""Durable Case File API — the persistent spine of an incident.

Replaces the fragile sessionStorage War Room handoff with a server-side case that
survives refreshes and reassignment, links findings → investigation → evidence →
remediation → verification, and keeps an append-only timeline. Tenant scoped; reads
need ``cases.read`` and mutations need ``cases.write``.
"""
from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.cases import exports, store
from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.models import AttackGraphRecord, AuditLog, Case, CaseEvent, Message, WarRoomRun

router = APIRouter(prefix="/cases", tags=["cases"])

read_dep = require_permission("cases.read")
write_dep = require_permission("cases.write")
soar_propose_dep = require_permission("soar.propose")


def _actor(p: Principal) -> str:
    return p.email or p.subject or ""


def _case_dict(c: Case) -> dict[str, Any]:
    return {
        "id": c.id,
        "title": c.title,
        "summary": c.summary or "",
        "status": c.status,
        "severity": c.severity,
        "verdict": c.verdict,
        "risk_score": c.risk_score,
        "confidence": c.confidence,
        "workspace_id": c.workspace_id or "",
        "workspace_name": c.workspace_name or "",
        "sentinel_incident_number": c.sentinel_incident_number,
        "sentinel_incident_arm_id": c.sentinel_incident_arm_id or "",
        "mitre_tactics_json": c.mitre_tactics_json or [],
        "mitre_techniques_json": c.mitre_techniques_json or [],
        "iocs_json": c.iocs_json or [],
        "workload_id": c.workload_id or "",
        "workload_name": c.workload_name or "",
        "connection_id": c.connection_id or "",
        "architecture_id": c.architecture_id or "",
        "principal_id": c.principal_id or "",
        "principal_name": c.principal_name or "",
        "principal_kind": c.principal_kind or "",
        "finding_uids": c.finding_uids or [],
        "change_event_ids": c.change_event_ids or [],
        "investigation_chat_id": c.investigation_chat_id or "",
        "investigation_message_id": c.investigation_message_id or "",
        "evidence_snapshot_ids": c.evidence_snapshot_ids or [],
        "remediation_task_id": c.remediation_task_id or "",
        "verification_json": c.verification_json,
        "assignee": c.assignee or "",
        "opened_by": c.opened_by or "",
        "opened_at": c.opened_at,
        "updated_at": c.updated_at,
        "resolved_at": c.resolved_at,
    }


def _event_dict(e: CaseEvent) -> dict[str, Any]:
    return {
        "id": e.id,
        "case_id": e.case_id,
        "kind": e.kind,
        "actor": e.actor or "",
        "message": e.message or "",
        "payload": e.payload_json or {},
        "created_at": e.created_at,
    }


class CaseCreate(BaseModel):
    title: str
    summary: str | None = None
    severity: str = "info"
    verdict: str | None = None
    workspace_id: str | None = None
    workspace_name: str | None = None
    sentinel_incident_number: int | None = None
    sentinel_incident_arm_id: str | None = None
    mitre_tactics_json: list[Any] | None = None
    mitre_techniques_json: list[Any] | None = None
    iocs_json: list[Any] | None = None
    workload_id: str | None = None
    workload_name: str | None = None
    connection_id: str | None = None
    architecture_id: str | None = None
    principal_id: str | None = None
    principal_name: str | None = None
    principal_kind: str | None = None
    investigation_chat_id: str | None = None
    investigation_message_id: str | None = None
    finding_uids: list[str] | None = None
    change_event_ids: list[str] | None = None
    risk_score: int | None = None
    confidence: int | None = None
    assignee: str | None = None


class CaseUpdate(BaseModel):
    title: str | None = None
    summary: str | None = None
    status: str | None = None
    severity: str | None = None
    verdict: str | None = None
    risk_score: int | None = None
    confidence: int | None = None
    assignee: str | None = None
    workspace_id: str | None = None
    workspace_name: str | None = None
    sentinel_incident_number: int | None = None
    sentinel_incident_arm_id: str | None = None
    mitre_tactics_json: list[Any] | None = None
    mitre_techniques_json: list[Any] | None = None
    iocs_json: list[Any] | None = None
    workload_id: str | None = None
    workload_name: str | None = None
    architecture_id: str | None = None
    principal_id: str | None = None
    principal_name: str | None = None
    principal_kind: str | None = None
    investigation_chat_id: str | None = None
    investigation_message_id: str | None = None
    remediation_task_id: str | None = None
    verification_json: dict[str, Any] | None = None


class CaseAttach(BaseModel):
    field: str  # finding_uids | change_event_ids | evidence_snapshot_ids
    values: list[str]
    label: str | None = None


class CaseNote(BaseModel):
    message: str
    kind: str = "note"


@router.get("/meta")
async def case_meta(_: Principal = Depends(read_dep)) -> dict:
    """Static enums for the UI (statuses + severities)."""
    return {"statuses": list(store.STATUSES), "severities": ["info", "warning", "error", "critical"]}


@router.get("")
async def list_cases(
    status: str | None = Query(None),
    workspace_id: str | None = Query(None),
    workload_id: str | None = Query(None),
    principal_id: str | None = Query(None),
    open_only: bool = Query(False),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict:
    cases = await store.list_cases(
        db, principal.tenant_id, status=status, workspace_id=workspace_id, workload_id=workload_id,
        principal_id=principal_id, include_resolved=not open_only,
    )
    open_count = sum(1 for c in cases if c.status in ("open", "investigating", "remediating", "verifying"))
    return {"cases": [_case_dict(c) for c in cases], "summary": {"total": len(cases), "open": open_count}}


@router.post("")
async def create_case(
    payload: CaseCreate,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict:
    if not payload.title.strip():
        raise HTTPException(status_code=400, detail="A case title is required.")
    case = await store.create_case(
        db, tenant_id=principal.tenant_id, actor=_actor(principal),
        title=payload.title, summary=payload.summary or "", severity=payload.severity,
        verdict=payload.verdict,
        workspace_id=payload.workspace_id, workspace_name=payload.workspace_name,
        sentinel_incident_number=payload.sentinel_incident_number,
        sentinel_incident_arm_id=payload.sentinel_incident_arm_id,
        mitre_tactics_json=payload.mitre_tactics_json,
        mitre_techniques_json=payload.mitre_techniques_json,
        iocs_json=payload.iocs_json,
        workload_id=payload.workload_id, workload_name=payload.workload_name,
        connection_id=payload.connection_id, architecture_id=payload.architecture_id,
        principal_id=payload.principal_id, principal_name=payload.principal_name,
        principal_kind=payload.principal_kind,
        investigation_chat_id=payload.investigation_chat_id,
        investigation_message_id=payload.investigation_message_id,
        finding_uids=payload.finding_uids, change_event_ids=payload.change_event_ids,
        risk_score=payload.risk_score, confidence=payload.confidence, assignee=payload.assignee,
    )
    return _case_dict(case)


@router.get("/{case_id}")
async def get_case(
    case_id: str,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    events = await store.list_events(db, principal.tenant_id, case_id)
    return {"case": _case_dict(case), "timeline": [_event_dict(e) for e in events]}


@router.patch("/{case_id}")
async def update_case(
    case_id: str,
    payload: CaseUpdate,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict:
    if payload.status and payload.status not in store.STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status '{payload.status}'.")
    case = await store.update_case(
        db, principal.tenant_id, case_id,
        fields=payload.model_dump(exclude_unset=True), actor=_actor(principal),
    )
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return _case_dict(case)


@router.post("/{case_id}/attach")
async def attach_to_case(
    case_id: str,
    payload: CaseAttach,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict:
    try:
        case = await store.attach(
            db, principal.tenant_id, case_id, field=payload.field,
            values=payload.values, actor=_actor(principal), label=payload.label or "",
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return _case_dict(case)


@router.post("/{case_id}/events")
async def add_case_note(
    case_id: str,
    payload: CaseNote,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    if not payload.message.strip():
        raise HTTPException(status_code=400, detail="A note message is required.")
    ev = await store.add_event(
        db, tenant_id=principal.tenant_id, case_id=case_id,
        kind=payload.kind or "note", actor=_actor(principal), message=payload.message.strip(),
    )
    return _event_dict(ev)


@router.delete("/{case_id}")
async def delete_case(
    case_id: str,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict:
    ok = await store.soft_delete(db, principal.tenant_id, case_id, actor=_actor(principal))
    if not ok:
        raise HTTPException(status_code=404, detail="Case not found.")
    return {"deleted": True}


# --------------------------------------------------------------------------- Forensic Exports & Sentinel Writeback
class SyncSentinelRequest(BaseModel):
    comment: str | None = None
    update_incident: bool = False
    status: str | None = None
    severity: str | None = None
    classification: str | None = None


@router.get("/{case_id}/export-stix")
async def export_case_stix(
    case_id: str,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    bundle = exports.build_case_stix_bundle(case)
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="case.export_stix",
            target=case.id,
            metadata_json={"object_count": len(bundle["objects"])},
        )
    )
    await db.commit()
    return bundle


class CaseExportHtmlRequest(BaseModel):
    include_prompts: bool = True
    timezone_name: str = "America/Chicago"
    theme: Literal["dark", "light"] = "dark"


class CaseExportDocxRequest(BaseModel):
    include_prompts: bool = True
    timezone_name: str = "America/Chicago"


async def _collect_case_export_context(
    db: AsyncSession,
    principal: Principal,
    case: Case,
) -> dict[str, Any]:
    from app.evidence import registry as ev_registry
    from app.response import service as soar_service

    events = await store.list_events(db, principal.tenant_id, case.id)
    timeline = [_event_dict(e) for e in events]
    soar_actions = await soar_service.list_actions(db, principal.tenant_id, case_id=case.id, limit=50)

    ev_by_id: dict[str, dict[str, Any]] = {}
    for ev_meta in ev_registry.list_snapshots(principal.tenant_id, case_id=case.id):
        ev_by_id[ev_meta["id"]] = ev_meta
    for sid in case.evidence_snapshot_ids or []:
        ev_meta = ev_registry.get_meta(principal.tenant_id, sid)
        if ev_meta is not None:
            ev_by_id[ev_meta["id"]] = ev_meta

    wr_stmt = select(WarRoomRun).where(WarRoomRun.tenant_id == principal.tenant_id)
    if case.sentinel_incident_number is not None:
        wr_stmt = wr_stmt.where(
            (WarRoomRun.case_id == case.id) | (WarRoomRun.incident_number == case.sentinel_incident_number)
        )
    else:
        wr_stmt = wr_stmt.where(WarRoomRun.case_id == case.id)
    wr_run = (
        await db.execute(wr_stmt.order_by(WarRoomRun.started_at.desc()).limit(1))
    ).scalar_one_or_none()

    kill_chain = list(wr_run.kill_chain_json or []) if wr_run is not None else []
    skeptic_checks = list(wr_run.skeptic_checks_json or []) if wr_run is not None else []
    spec_reports = dict(wr_run.specialist_reports_json or {}) if wr_run is not None else {}

    attack_graph_dict: dict[str, Any] | None = None
    if wr_run is not None and wr_run.attack_graph_id:
        ag_row = (
            await db.execute(
                select(AttackGraphRecord).where(
                    AttackGraphRecord.id == wr_run.attack_graph_id,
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

    prompts: list[dict[str, str]] = []
    if wr_run is not None and (wr_run.seed_prompt or "").strip():
        prompts.append({"label": "War Room Seed Prompt", "content": wr_run.seed_prompt.strip()})
    if case.investigation_chat_id:
        user_msgs = (
            await db.execute(
                select(Message)
                .where(Message.chat_id == case.investigation_chat_id, Message.role == "user")
                .order_by(Message.created_at.asc())
                .limit(15)
            )
        ).scalars().all()
        for idx, msg in enumerate(user_msgs, start=1):
            if (msg.content or "").strip():
                prompts.append({"label": f"Hunt Chat Prompt #{idx}", "content": msg.content.strip()})

    return {
        "timeline": timeline,
        "soar_actions": soar_actions,
        "evidence_items": list(ev_by_id.values()),
        "kill_chain": kill_chain,
        "skeptic_checks": skeptic_checks,
        "specialist_reports": spec_reports,
        "attack_graph": attack_graph_dict,
        "prompts": prompts,
    }


@router.post("/{case_id}/export-pdf")
async def export_case_pdf(
    case_id: str,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> Response:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    ctx = await _collect_case_export_context(db, principal, case)
    case_data = _case_dict(case)
    pdf_bytes = await asyncio.to_thread(
        exports.generate_case_pdf,
        case_data,
        timeline=ctx["timeline"],
        soar_actions=ctx["soar_actions"],
        evidence_items=ctx["evidence_items"],
        kill_chain=ctx["kill_chain"],
    )

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="case.export_pdf",
            target=case.id,
            metadata_json={"size_bytes": len(pdf_bytes), "evidence_count": len(ctx["evidence_items"])},
        )
    )
    await db.commit()
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="case-{case.id[:8]}-report.pdf"'},
    )


@router.post("/{case_id}/export-html")
async def export_case_html(
    case_id: str,
    payload: CaseExportHtmlRequest | None = Body(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> Response:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    opts = payload or CaseExportHtmlRequest()
    ctx = await _collect_case_export_context(db, principal, case)
    case_data = _case_dict(case)
    html_str = await asyncio.to_thread(
        exports.export_widescreen_html,
        case_data,
        timeline=ctx["timeline"],
        soar_actions=ctx["soar_actions"],
        evidence_items=ctx["evidence_items"],
        kill_chain=ctx["kill_chain"],
        skeptic_checks=ctx["skeptic_checks"],
        specialist_reports=ctx["specialist_reports"],
        attack_graph=ctx["attack_graph"],
        prompts=ctx["prompts"],
        include_prompts=opts.include_prompts,
        timezone_name=opts.timezone_name,
        theme=opts.theme,
        report_kind="Forensic Incident Case Report",
    )

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="case.export_html",
            target=case.id,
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
        headers={"Content-Disposition": f'attachment; filename="case-{case.id[:8]}-briefing.html"'},
    )


@router.post("/{case_id}/export-docx")
async def export_case_docx(
    case_id: str,
    payload: CaseExportDocxRequest | None = Body(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> Response:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    opts = payload or CaseExportDocxRequest()
    ctx = await _collect_case_export_context(db, principal, case)
    case_data = _case_dict(case)
    docx_bytes = await asyncio.to_thread(
        exports.export_case_or_warroom_docx,
        case_data,
        soar_actions=ctx["soar_actions"],
        evidence_items=ctx["evidence_items"],
        kill_chain=ctx["kill_chain"],
        skeptic_checks=ctx["skeptic_checks"],
        prompts=ctx["prompts"],
        include_prompts=opts.include_prompts,
        timezone_name=opts.timezone_name,
    )

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="case.export_docx",
            target=case.id,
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
        headers={"Content-Disposition": f'attachment; filename="case-{case.id[:8]}-briefing.docx"'},
    )


@router.post("/{case_id}/sync-sentinel")
async def sync_case_to_sentinel(
    case_id: str,
    payload: SyncSentinelRequest | None = Body(default=None),
    principal: Principal = Depends(soar_propose_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    from app.demo_catalog import DEMO_WORKSPACE_ID
    from app.response import service as soar_service

    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    wid = case.workspace_id or DEMO_WORKSPACE_ID
    inc_target = (
        str(case.sentinel_incident_number)
        if case.sentinel_incident_number is not None
        else (case.sentinel_incident_arm_id or case.id)
    )
    default_md = (
        f"### SAW Case File Update — {case.title}\n"
        f"- **Case ID:** `{case.id}`\n"
        f"- **Status / Verdict:** `{case.status}` / `{case.verdict or 'investigating'}`\n"
        f"- **Severity:** `{case.severity}`\n"
        f"- **Summary:** {case.summary or 'Updated from Sentinel Agentic Workbench.'}\n"
    )
    msg_body = (payload.comment if payload and payload.comment else default_md).strip()

    staged: list[dict[str, Any]] = []
    comment_row = await soar_service.propose_action(
        db,
        tenant_id=principal.tenant_id,
        requested_by=principal.subject,
        operator_email=principal.email,
        action_type="incident_comment",
        target_id=inc_target,
        workspace_id=wid,
        case_id=case.id,
        incident_arm_id=case.sentinel_incident_arm_id or None,
        params={
            "message": msg_body,
            **({"incident_number": case.sentinel_incident_number} if case.sentinel_incident_number is not None else {}),
        },
        rationale=f"Sync Case '{case.title}' summary to Microsoft Sentinel incident.",
    )
    staged.append(soar_service.action_to_dict(comment_row))

    wants_update = bool(
        payload
        and (payload.update_incident or payload.status or payload.severity or payload.classification)
    )
    if wants_update and payload is not None:
        upd_params: dict[str, Any] = {}
        if case.sentinel_incident_number is not None:
            upd_params["incident_number"] = case.sentinel_incident_number
        if payload.status:
            upd_params["status"] = payload.status
        elif case.status in ("resolved", "closed"):
            upd_params["status"] = "Closed"
        if payload.severity:
            upd_params["severity"] = payload.severity
        if payload.classification:
            upd_params["classification"] = payload.classification

        upd_row = await soar_service.propose_action(
            db,
            tenant_id=principal.tenant_id,
            requested_by=principal.subject,
            operator_email=principal.email,
            action_type="incident_update",
            target_id=inc_target,
            workspace_id=wid,
            case_id=case.id,
            incident_arm_id=case.sentinel_incident_arm_id or None,
            params=upd_params,
            rationale=f"Sync Case '{case.title}' status/classification to Microsoft Sentinel.",
        )
        staged.append(soar_service.action_to_dict(upd_row))

    await store.add_event(
        db,
        tenant_id=principal.tenant_id,
        case_id=case.id,
        kind="note",
        actor=_actor(principal),
        message=f"Staged {len(staged)} Sentinel writeback SOAR action(s) awaiting approval.",
        payload={"action_ids": [a["id"] for a in staged]},
    )
    return {
        "ok": True,
        "action": staged[0],
        "actions": staged,
    }
