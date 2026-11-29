"""Durable Case File API — the persistent spine of an incident.

Replaces the fragile sessionStorage War Room handoff with a server-side case that
survives refreshes and reassignment, links findings → investigation → evidence →
remediation → verification, and keeps an append-only timeline. Tenant scoped; reads
need ``cases.read`` and mutations need ``cases.write``.
"""
from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.cases import exports, hub, store
from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.core.uploads import read_upload_limited
from app.models import AttackGraphRecord, AuditLog, Case, CaseEvent, Message, WarRoomRun

router = APIRouter(prefix="/cases", tags=["cases"])

read_dep = require_permission("cases.read")
write_dep = require_permission("cases.write")
soar_propose_dep = require_permission("soar.propose")


def _actor(p: Principal) -> str:
    return p.email or p.subject or ""


def _case_dict(c: Case, counts: dict[str, int] | None = None) -> dict[str, Any]:
    cnt = counts or {}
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
        "linked_sentinel_incidents_json": c.linked_sentinel_incidents_json or [],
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
        "chat_count": cnt.get("chat_count", 1 if c.investigation_chat_id else 0),
        "query_count": cnt.get("query_count", 0),
        "pinned_query_count": cnt.get("pinned_query_count", 0),
        "file_count": cnt.get("file_count", 0),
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
    counts_by_id = await hub.get_hub_counts(db, principal.tenant_id, cases)
    open_count = sum(1 for c in cases if c.status in ("open", "investigating", "remediating", "verifying"))
    return {
        "cases": [_case_dict(c, counts_by_id.get(c.id)) for c in cases],
        "summary": {"total": len(cases), "open": open_count},
    }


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


class CreateCaseFromChatRequest(BaseModel):
    title: str | None = None
    summary: str | None = None
    severity: str = "warning"
    auto_harvest_queries: bool = True


@router.get("/queries")
async def search_global_incident_queries(
    q: str | None = Query(default=None),
    language: str | None = Query(default=None),
    table: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    workspace_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=300),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Cross-incident SOC Query Vault search across all Incident Workspaces in the tenant."""
    items = await hub.search_all_incident_queries(
        db,
        principal.tenant_id,
        q=q,
        language=language,
        table=table,
        outcome=outcome,
        workspace_id=workspace_id,
        limit=limit,
    )
    return {"queries": items, "count": len(items)}


@router.post("/from-chat/{chat_id}")
async def create_case_from_chat_endpoint(
    chat_id: str,
    payload: CreateCaseFromChatRequest | None = Body(default=None),
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    opts = payload or CreateCaseFromChatRequest()
    case, harvested_count = await hub.create_case_from_chat(
        db,
        principal=principal,
        chat_id=chat_id,
        title=opts.title,
        summary=opts.summary,
        severity=opts.severity,
        auto_harvest_queries=opts.auto_harvest_queries,
    )
    counts = await hub.get_hub_counts(db, principal.tenant_id, [case])
    return {
        "case": _case_dict(case, counts.get(case.id)),
        "harvested_queries": harvested_count,
    }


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
    counts = await hub.get_hub_counts(db, principal.tenant_id, [case])
    return {"case": _case_dict(case, counts.get(case.id)), "timeline": [_event_dict(e) for e in events]}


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

    linked_chats = await hub.list_case_chats(db, principal.tenant_id, case)
    saved_queries = await hub.list_case_queries(db, principal.tenant_id, case.id)
    uploaded_files = await hub.list_case_files(db, principal.tenant_id, case.id)

    prompts: list[dict[str, str]] = []
    if wr_run is not None and (wr_run.seed_prompt or "").strip():
        prompts.append({"label": "War Room Seed Prompt", "content": wr_run.seed_prompt.strip()})

    all_chat_ids = [c["id"] for c in linked_chats]
    if all_chat_ids:
        user_msgs = (
            await db.execute(
                select(Message)
                .where(Message.chat_id.in_(all_chat_ids), Message.role == "user")
                .order_by(Message.created_at.asc())
                .limit(25)
            )
        ).scalars().all()
        chat_title_by_id = {c["id"]: c.get("title") or "Hunt Chat" for c in linked_chats}
        for idx, msg in enumerate(user_msgs, start=1):
            if (msg.content or "").strip():
                ch_lbl = chat_title_by_id.get(msg.chat_id, "Hunt Chat")
                prompts.append({"label": f"{ch_lbl} · Prompt #{idx}", "content": msg.content.strip()})

    embedded_images: list[dict[str, str]] = []
    import base64
    for f_meta in uploaded_files:
        if f_meta.get("can_inline_image") and int(f_meta.get("size_bytes") or 0) <= 4 * 1024 * 1024:
            try:
                f_row = await hub.get_case_file_row(db, principal.tenant_id, case.id, f_meta["id"])
                dpath = hub.resolve_incident_file_disk_path(f_row)
                b64 = base64.b64encode(dpath.read_bytes()).decode("ascii")
                embedded_images.append({
                    "filename": f_row.filename,
                    "sha256": f_row.sha256,
                    "data_uri": f"data:{f_row.content_type};base64,{b64}",
                })
            except Exception:  # noqa: BLE001
                pass
            if len(embedded_images) >= 12:
                break

    return {
        "timeline": timeline,
        "soar_actions": soar_actions,
        "evidence_items": list(ev_by_id.values()),
        "kill_chain": kill_chain,
        "skeptic_checks": skeptic_checks,
        "specialist_reports": spec_reports,
        "attack_graph": attack_graph_dict,
        "prompts": prompts,
        "linked_chats": linked_chats,
        "saved_queries": saved_queries,
        "uploaded_files": uploaded_files,
        "embedded_images": embedded_images,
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
        saved_queries=ctx["saved_queries"],
        uploaded_files=ctx["uploaded_files"],
        linked_chats=ctx["linked_chats"],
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
        saved_queries=ctx["saved_queries"],
        uploaded_files=ctx["uploaded_files"],
        linked_chats=ctx["linked_chats"],
        embedded_images=ctx["embedded_images"],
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
        saved_queries=ctx["saved_queries"],
        uploaded_files=ctx["uploaded_files"],
        linked_chats=ctx["linked_chats"],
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


# --------------------------------------------------------------------------- Unified Incident Workspace Hub Endpoints


class LinkCaseChatRequest(BaseModel):
    chat_id: str
    auto_harvest_queries: bool = True


class IncidentQueryCreateRequest(BaseModel):
    title: str | None = None
    description: str | None = None
    language: str = "kql"
    query_text: str
    outcome: str = "unverified"
    pinned: bool = False
    tags: list[str] | None = None
    tables_touched: list[str] | None = None
    workspace_id: str | None = None
    origin_chat_id: str | None = None
    origin_message_id: str | None = None
    origin_tool_call_id: str | None = None
    evidence_snapshot_id: str | None = None
    last_row_count: int | None = None
    last_bytes_scanned: int | None = None
    last_duration_ms: int | None = None
    sample_rows: list[dict[str, Any]] | None = None


class IncidentQueryUpdateRequest(BaseModel):
    title: str | None = None
    description: str | None = None
    language: str | None = None
    query_text: str | None = None
    outcome: str | None = None
    pinned: bool | None = None
    tags: list[str] | None = None
    tables_touched: list[str] | None = None
    evidence_snapshot_id: str | None = None
    last_row_count: int | None = None
    last_bytes_scanned: int | None = None
    last_duration_ms: int | None = None
    sample_rows: list[dict[str, Any]] | None = None


@router.get("/{case_id}/hub")
async def get_case_hub_bundle(
    case_id: str,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Single round-trip workspace loader returning Case, Timeline, Linked Chats, Saved Queries, and Files."""
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    events = await store.list_events(db, principal.tenant_id, case_id)
    chats = await hub.list_case_chats(db, principal.tenant_id, case)
    queries = await hub.list_case_queries(db, principal.tenant_id, case_id)
    files = await hub.list_case_files(db, principal.tenant_id, case_id)
    counts = {
        "chat_count": len(chats),
        "query_count": len(queries),
        "pinned_query_count": sum(1 for q in queries if q.get("pinned")),
        "file_count": len(files),
    }
    return {
        "case": _case_dict(case, counts),
        "timeline": [_event_dict(e) for e in events],
        "chats": chats,
        "queries": queries,
        "files": files,
    }


@router.get("/{case_id}/chats")
async def list_case_chats_endpoint(
    case_id: str,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    chats = await hub.list_case_chats(db, principal.tenant_id, case)
    return {"chats": chats, "count": len(chats)}


@router.get("/{case_id}/chats/{chat_id}/messages")
async def get_case_chat_transcript_endpoint(
    case_id: str,
    chat_id: str,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return await hub.get_case_chat_transcript(db, principal.tenant_id, case, chat_id)


@router.post("/{case_id}/chats")
async def link_chat_to_case_endpoint(
    case_id: str,
    payload: LinkCaseChatRequest,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return await hub.link_chat_to_case(
        db,
        tenant_id=principal.tenant_id,
        case=case,
        chat_id=payload.chat_id,
        actor=_actor(principal),
        auto_harvest_queries=payload.auto_harvest_queries,
    )


@router.delete("/{case_id}/chats/{chat_id}")
async def unlink_chat_from_case_endpoint(
    case_id: str,
    chat_id: str,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return await hub.unlink_chat_from_case(
        db,
        tenant_id=principal.tenant_id,
        case=case,
        chat_id=chat_id,
        actor=_actor(principal),
    )


@router.get("/{case_id}/queries")
async def list_case_queries_endpoint(
    case_id: str,
    language: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    q: str | None = Query(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    items = await hub.list_case_queries(
        db, principal.tenant_id, case_id, language=language, outcome=outcome, q=q
    )
    return {"queries": items, "count": len(items)}


@router.post("/{case_id}/queries")
async def create_case_query_endpoint(
    case_id: str,
    payload: IncidentQueryCreateRequest,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    row = await hub.create_case_query(
        db,
        tenant_id=principal.tenant_id,
        case=case,
        actor=_actor(principal),
        title=payload.title,
        query_text=payload.query_text,
        language=payload.language,
        description=payload.description,
        outcome=payload.outcome,
        pinned=payload.pinned,
        tags=payload.tags,
        tables_touched=payload.tables_touched,
        workspace_id=payload.workspace_id,
        origin_chat_id=payload.origin_chat_id,
        origin_message_id=payload.origin_message_id,
        origin_tool_call_id=payload.origin_tool_call_id,
        evidence_snapshot_id=payload.evidence_snapshot_id,
        last_row_count=payload.last_row_count,
        last_bytes_scanned=payload.last_bytes_scanned,
        last_duration_ms=payload.last_duration_ms,
        sample_rows=payload.sample_rows,
    )
    return hub.query_to_dict(row)


@router.patch("/{case_id}/queries/{query_id}")
async def update_case_query_endpoint(
    case_id: str,
    query_id: str,
    payload: IncidentQueryUpdateRequest,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    row = await hub.update_case_query(
        db,
        tenant_id=principal.tenant_id,
        case=case,
        query_id=query_id,
        fields=payload.model_dump(exclude_unset=True),
    )
    return hub.query_to_dict(row)


@router.delete("/{case_id}/queries/{query_id}")
async def delete_case_query_endpoint(
    case_id: str,
    query_id: str,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    await hub.delete_case_query(
        db,
        tenant_id=principal.tenant_id,
        case=case,
        query_id=query_id,
        actor=_actor(principal),
    )
    return {"deleted": True}


@router.get("/{case_id}/files")
async def list_case_files_endpoint(
    case_id: str,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    files = await hub.list_case_files(db, principal.tenant_id, case_id)
    return {"files": files, "count": len(files)}


@router.post("/{case_id}/files")
async def upload_case_file_endpoint(
    case_id: str,
    file: UploadFile = File(...),
    category: str | None = Form(default=None),
    description: str | None = Form(default=None),
    tags: str | None = Form(default=None),
    origin_chat_id: str | None = Form(default=None),
    auto_extract_iocs: bool = Form(default=False),
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    raw_bytes = await read_upload_limited(file, max_bytes=hub.MAX_INCIDENT_FILE_BYTES)
    tag_list = [t.strip() for t in (tags or "").split(",") if t.strip()]
    row, extracted = await hub.upload_case_file(
        db,
        tenant_id=principal.tenant_id,
        case=case,
        actor=_actor(principal),
        filename=file.filename or "artifact.bin",
        content_type=file.content_type or "application/octet-stream",
        data=raw_bytes,
        category=category,
        description=description,
        tags=tag_list,
        origin_chat_id=origin_chat_id,
        auto_extract_iocs=auto_extract_iocs,
    )
    return {
        "file": hub.file_to_dict(row),
        "extracted_iocs": extracted,
        "extracted_iocs_count": len(extracted),
    }


@router.get("/{case_id}/files/{file_id}/download")
async def download_case_file_endpoint(
    case_id: str,
    file_id: str,
    inline: bool = Query(default=False),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> FileResponse:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    row = await hub.get_case_file_row(db, principal.tenant_id, case_id, file_id)
    disk_path = hub.resolve_incident_file_disk_path(row)

    allow_inline = (
        inline
        and not row.is_quarantined
        and (row.content_type or "").lower() in hub.INLINE_SAFE_IMAGE_TYPES
    )
    disposition = "inline" if allow_inline else "attachment"
    media_type = row.content_type if allow_inline else "application/octet-stream"
    return FileResponse(
        path=disk_path,
        media_type=media_type,
        headers={
            "Content-Disposition": f'{disposition}; filename="{row.filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
            "X-Content-SHA256": row.sha256,
        },
    )


@router.get("/{case_id}/files/{file_id}/preview-text")
async def preview_case_file_text_endpoint(
    case_id: str,
    file_id: str,
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    row = await hub.get_case_file_row(db, principal.tenant_id, case_id, file_id)
    if row.is_quarantined:
        raise HTTPException(status_code=400, detail="Quarantined artifacts cannot be previewed inline.")
    disk_path = hub.resolve_incident_file_disk_path(row)
    max_preview = 64 * 1024
    with disk_path.open("rb") as fh:
        snippet = fh.read(max_preview + 1)
    truncated = len(snippet) > max_preview
    text = snippet[:max_preview].decode("utf-8", errors="replace")
    return {
        "file_id": row.id,
        "filename": row.filename,
        "size_bytes": row.size_bytes,
        "sha256": row.sha256,
        "truncated": truncated,
        "text": text,
    }


@router.post("/{case_id}/files/{file_id}/extract-iocs")
async def extract_case_file_iocs_endpoint(
    case_id: str,
    file_id: str,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return await hub.extract_iocs_from_existing_file(
        db,
        tenant_id=principal.tenant_id,
        case=case,
        file_id=file_id,
        actor=_actor(principal),
    )


@router.delete("/{case_id}/files/{file_id}")
async def delete_case_file_endpoint(
    case_id: str,
    file_id: str,
    principal: Principal = Depends(write_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    await hub.delete_case_file(
        db,
        tenant_id=principal.tenant_id,
        case=case,
        file_id=file_id,
        actor=_actor(principal),
    )
    return {"deleted": True}


@router.get("/{case_id}/export-queries")
async def export_case_query_pack_endpoint(
    case_id: str,
    format: Literal["kql", "md", "json"] = Query(default="kql"),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> Response:
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    queries = await hub.list_case_queries(db, principal.tenant_id, case_id)
    case_data = _case_dict(case)
    content, media_type, filename = exports.build_query_pack_export(
        case_data, queries, fmt=format
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="case.export_queries",
            target=case.id,
            metadata_json={"format": format, "query_count": len(queries), "size_bytes": len(content)},
        )
    )
    await db.commit()
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{case_id}/export-bundle")
async def export_case_portable_bundle_endpoint(
    case_id: str,
    include_quarantined: bool = Query(default=False),
    timezone_name: str = Query(default="America/Chicago"),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export the complete portable Incident Evidence `.zip` Bundle with `SHA256SUMS.txt`."""
    case = await store.get_case(db, principal.tenant_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")

    ctx = await _collect_case_export_context(db, principal, case)
    counts = {
        "chat_count": len(ctx["linked_chats"]),
        "query_count": len(ctx["saved_queries"]),
        "pinned_query_count": sum(1 for q in ctx["saved_queries"] if q.get("pinned")),
        "file_count": len(ctx["uploaded_files"]),
    }
    case_data = _case_dict(case, counts)
    stix_bundle = exports.build_case_stix_bundle(case)

    chat_transcripts: list[dict[str, Any]] = []
    for ch in ctx["linked_chats"]:
        try:
            tr = await hub.get_case_chat_transcript(db, principal.tenant_id, case, ch["id"])
            chat_transcripts.append(tr)
        except HTTPException:
            pass

    file_entries: list[tuple[dict[str, Any], bytes | None]] = []
    for f_meta in ctx["uploaded_files"]:
        if f_meta.get("is_quarantined") and not include_quarantined:
            file_entries.append((f_meta, None))
            continue
        try:
            f_row = await hub.get_case_file_row(db, principal.tenant_id, case.id, f_meta["id"])
            dpath = hub.resolve_incident_file_disk_path(f_row)
            file_entries.append((f_meta, dpath.read_bytes()))
        except Exception:  # noqa: BLE001
            file_entries.append((f_meta, None))

    def _build_all() -> bytes:
        pdf_bytes = exports.generate_case_pdf(
            case_data,
            timeline=ctx["timeline"],
            soar_actions=ctx["soar_actions"],
            evidence_items=ctx["evidence_items"],
            kill_chain=ctx["kill_chain"],
            saved_queries=ctx["saved_queries"],
            uploaded_files=ctx["uploaded_files"],
            linked_chats=ctx["linked_chats"],
        )
        html_str = exports.export_widescreen_html(
            case_data,
            timeline=ctx["timeline"],
            soar_actions=ctx["soar_actions"],
            evidence_items=ctx["evidence_items"],
            kill_chain=ctx["kill_chain"],
            skeptic_checks=ctx["skeptic_checks"],
            specialist_reports=ctx["specialist_reports"],
            attack_graph=ctx["attack_graph"],
            prompts=ctx["prompts"],
            saved_queries=ctx["saved_queries"],
            uploaded_files=ctx["uploaded_files"],
            linked_chats=ctx["linked_chats"],
            embedded_images=ctx["embedded_images"],
            include_prompts=True,
            timezone_name=timezone_name,
            theme="dark",
            report_kind="Forensic Incident Case Report",
        )
        docx_bytes = exports.export_case_or_warroom_docx(
            case_data,
            soar_actions=ctx["soar_actions"],
            evidence_items=ctx["evidence_items"],
            kill_chain=ctx["kill_chain"],
            skeptic_checks=ctx["skeptic_checks"],
            prompts=ctx["prompts"],
            saved_queries=ctx["saved_queries"],
            uploaded_files=ctx["uploaded_files"],
            linked_chats=ctx["linked_chats"],
            include_prompts=True,
            timezone_name=timezone_name,
        )
        return exports.build_case_evidence_zip_bundle(
            case_dict=case_data,
            stix_bundle=stix_bundle,
            pdf_bytes=pdf_bytes,
            html_str=html_str,
            docx_bytes=docx_bytes,
            timeline=ctx["timeline"],
            queries=ctx["saved_queries"],
            chat_transcripts=chat_transcripts,
            file_entries=file_entries,
        )

    zip_bytes = await asyncio.to_thread(_build_all)
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="case.export_bundle",
            target=case.id,
            metadata_json={
                "size_bytes": len(zip_bytes),
                "chat_count": len(chat_transcripts),
                "query_count": len(ctx["saved_queries"]),
                "file_count": len(file_entries),
            },
        )
    )
    await db.commit()
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="incident-{case.id[:8]}-forensic-bundle.zip"',
            "X-Content-Type-Options": "nosniff",
        },
    )


