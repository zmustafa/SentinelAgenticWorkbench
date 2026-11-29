"""Chat + message endpoints, including the SSE streaming agent turn."""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from app.agent.factory import active_model, build_provider
from app.agent.orchestrator import Orchestrator
from app.core.ai_prompts import get_full_prompt, get_list
from app.core.config import get_settings
from app.core.db import SessionLocal, get_db
from app.core.security import Principal, get_principal, require_admin, require_permission
from app.core.utils import format_error, safe_json_parse
from app.mcp.client import build_mcp_client
from app.models import AuditLog, Case, CaseEvent, Chat, Message, ToolCall, Usage
from app.schemas import ChatCreate, ChatOut, MessageCreate, MessageOut

logger = logging.getLogger("app.chats")
router = APIRouter(
    prefix="/chats",
    tags=["chats"],
    dependencies=[Depends(require_permission("chat.use"))],
)
settings = get_settings()

# Bulk workload reviews create every durable chat immediately, but only this many reviews
# may execute at once. The remaining TurnRuns stay registered/visible in the sidebar and
# enter the investigation automatically as slots open, avoiding an 8-agents × N-workloads
# burst against the model provider, MCP sessions, and Azure APIs.
_DEEP_REVIEW_FLEET_CONCURRENCY = 2
_deep_review_fleet_gate = asyncio.Semaphore(_DEEP_REVIEW_FLEET_CONCURRENCY)
DEEP_SECURITY_REVIEW_PROMPT = (
    "Perform a multi-specialist SOC threat hunt and posture review across Sentinel incidents, "
    "Entra ID identity & Conditional Access, lateral movement, and log ingestion coverage, "
    "and identify the highest-priority security risk."
)


def _active_provider() -> str:
    """The globally-active provider id (for new chats / fallback)."""
    from app.core.llm_config import get_active

    return get_active().get("provider", "")


def _default_connection_id() -> str | None:
    """The default Azure connection id (tenant) for new chats, if any are configured."""
    from app.core.azure_connections import get_default_connection

    conn = get_default_connection()
    return conn["id"] if conn else None


async def _summarize_title(first_message: str) -> str:
    """Summarize the user's first message into a short chat title via the LLM.

    Falls back to a trimmed version of the message if the model call fails or
    returns nothing usable.
    """
    fallback = first_message.strip().splitlines()[0][:60] if first_message.strip() else "New Chat"
    try:
        provider = build_provider(settings)
        messages = [
            {"role": "system", "content": get_full_prompt("chat_title")},
            {"role": "user", "content": first_message[:2000]},
        ]
        text = ""
        async for ev in provider.stream(messages, None):
            if ev.type == "token":
                text += ev.text
        title = " ".join(text.split()).strip().strip('"').strip()
        if title:
            return title[:60]
    except Exception as exc:  # noqa: BLE001 - title is best-effort; fall back gracefully
        logger.warning("Auto-title generation failed: %s", format_error(exc))
    return fallback


async def _get_owned_chat(db: AsyncSession, principal: Principal, chat_id: str) -> Chat:
    chat = await db.get(Chat, chat_id)
    if (
        chat is None
        or chat.tenant_id != principal.tenant_id
        or chat.user_id != principal.subject
    ):
        raise HTTPException(status_code=404, detail="Chat not found")
    return chat


@router.get("", response_model=list[ChatOut])
async def list_chats(
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    # Order by last activity (newest message, falling back to chat creation) so a chat
    # the user just interacted with bubbles to the top of "Recents". Pinned chats first.
    last_msg = (
        select(Message.chat_id, func.max(Message.created_at).label("last_at"))
        .group_by(Message.chat_id)
        .subquery()
    )
    activity = func.coalesce(last_msg.c.last_at, Chat.created_at)
    result = await db.execute(
        select(Chat)
        .outerjoin(last_msg, last_msg.c.chat_id == Chat.id)
        .where(
            Chat.tenant_id == principal.tenant_id,
            Chat.user_id == principal.subject,
            Chat.archived.is_(False),
        )
        .order_by(Chat.pinned.desc(), activity.desc())
        # Cap the recents list: ordered newest-first, so the most recent 500 are what the
        # sidebar ever shows. Bounds memory/payload for power users with huge histories
        # (older chats remain searchable/openable by id; they're just not all listed).
        .limit(500)
    )
    return list(result.scalars().all())


@router.get("/active")
async def active_turns(
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Chat ids with an in-flight turn, scoped to the caller's own chats.

    This is the server's source of truth for "which chats are working right now", so
    the sidebar shows live spinners in EVERY browser tab/window — not just the one that
    started the turn. Returns only ids the caller owns (no cross-tenant leakage).
    """
    from app.agent.question_broker import broker as q_broker
    from app.agent.turn_runner import registry

    snap = await registry.live_snapshot(tenant_id=principal.tenant_id)
    active = list(snap.keys())
    if not active:
        return {"active": [], "awaiting_input": []}
    rows = list(
        (
            await db.execute(
                select(Chat.id).where(
                    Chat.id.in_(active),
                    Chat.tenant_id == principal.tenant_id,
                    Chat.user_id == principal.subject,
                )
            )
        ).scalars().all()
    )
    awaiting_owned = [
        cid
        for cid in rows
        if bool((snap.get(cid) or {}).get("awaiting_input"))
        or q_broker.has_pending_for_chat(principal.tenant_id, cid)
    ]
    return {"active": rows, "awaiting_input": awaiting_owned}


@router.get("/investigations")
async def list_investigations(
    limit: int = 30,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Recent deep investigations across the caller's chats, with a derived confidence
    score and hypothesis tallies — a single place to browse past root-cause analyses
    instead of reopening each chat. Tenant + owner scoped."""
    from app.agent.investigation_summary import investigation_digest

    limit = max(1, min(limit, 100))
    rows = (
        await db.execute(
            select(Message, Chat.title)
            .join(Chat, Chat.id == Message.chat_id)
            .where(
                Chat.tenant_id == principal.tenant_id,
                Chat.user_id == principal.subject,
                Message.investigation_json.is_not(None),
            )
            .order_by(Message.created_at.desc())
            .limit(limit)
        )
    ).all()

    out: list[dict[str, Any]] = []
    for msg, title in rows:
        digest = investigation_digest(msg.investigation_json)
        out.append(
            {
                "chat_id": msg.chat_id,
                "message_id": msg.id,
                "title": title or "Untitled",
                "created_at": msg.created_at,
                "provider": msg.provider,
                "model": msg.model,
                "duration_ms": msg.duration_ms,
                **digest,
            }
        )
    return {"investigations": out}


@router.get("/investigations/stats")
async def investigation_stats(
    since_days: int = 7,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Exact owner-scoped investigation count for dashboard time windows."""
    since_days = max(1, min(since_days, 365))
    cutoff = datetime.now(timezone.utc) - timedelta(days=since_days)
    count = await db.scalar(
        select(func.count(Message.id))
        .join(Chat, Chat.id == Message.chat_id)
        .where(
            Chat.tenant_id == principal.tenant_id,
            Chat.user_id == principal.subject,
            Chat.archived.is_(False),
            Message.investigation_json.is_not(None),
            Message.created_at >= cutoff,
        )
    )
    return {"count": int(count or 0), "since_days": since_days}


class SaveRcaIn(BaseModel):
    case_id: str | None = None
    title: str | None = None


@router.post("/investigations/{message_id}/save-rca")
async def save_investigation_rca(
    message_id: str,
    payload: SaveRcaIn,
    principal: Principal = Depends(require_permission("cases.write")),
    db: AsyncSession = Depends(get_db),
):
    """Persist a deep investigation's root-cause analysis into a forensic Case File."""
    from app.models import Case, CaseEvent

    row = (
        await db.execute(
            select(Message, Chat)
            .join(Chat, Chat.id == Message.chat_id)
            .where(
                Message.id == message_id,
                Chat.tenant_id == principal.tenant_id,
                Chat.user_id == principal.subject,
            )
        )
    ).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    msg, chat = row
    inv = msg.investigation_json
    if not isinstance(inv, dict):
        raise HTTPException(status_code=400, detail="This message has no investigation to save.")
    conclusion = inv.get("conclusion") or {}
    root_cause = str(conclusion.get("root_cause", "")).strip() if isinstance(conclusion, dict) else ""
    if not root_cause or root_cause.lower() == "inconclusive":
        raise HTTPException(
            status_code=400,
            detail="The investigation has no concrete root cause to save to a case.",
        )

    from app.agent.investigation_summary import confidence_score

    conf = confidence_score(inv)
    severity = str(conclusion.get("severity", "warning") or "warning").strip().lower()
    summary_text = str(conclusion.get("summary", "") or root_cause).strip()
    actor = principal.email or principal.subject

    target_case: Case | None = None
    if payload.case_id:
        target_case = await db.get(Case, payload.case_id.strip())
        if target_case is None or target_case.tenant_id != principal.tenant_id or target_case.deleted_at is not None:
            raise HTTPException(status_code=404, detail="Case not found.")
    else:
        existing = (
            await db.execute(
                select(Case).where(
                    Case.tenant_id == principal.tenant_id,
                    Case.investigation_message_id == message_id,
                    Case.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            return {
                "saved": True,
                "already_saved": True,
                "case_id": existing.id,
                "case_title": existing.title,
            }
        target_case = Case(
            tenant_id=principal.tenant_id,
            title=(payload.title or chat.title or root_cause)[:512],
            summary=summary_text,
            severity=severity,
            confidence=conf,
            workspace_id=chat.workspace_id,
            connection_id=chat.connection_id,
            investigation_chat_id=chat.id,
            investigation_message_id=message_id,
            opened_by=actor,
        )
        db.add(target_case)
        await db.flush()

    target_case.investigation_chat_id = chat.id
    target_case.investigation_message_id = message_id
    target_case.confidence = conf
    chat.case_id = target_case.id
    db.add(
        CaseEvent(
            tenant_id=principal.tenant_id,
            case_id=target_case.id,
            kind="investigation",
            actor=actor,
            message=f"Attached investigation conclusion: {root_cause[:240]}",
            payload_json={
                "chat_id": chat.id,
                "message_id": message_id,
                "root_cause": root_cause,
                "severity": severity,
                "confidence": conf,
            },
        )
    )
    await db.commit()
    return {
        "saved": True,
        "already_saved": False,
        "case_id": target_case.id,
        "case_title": target_case.title,
    }


@router.post("", response_model=ChatOut)
async def create_chat(
    payload: ChatCreate,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    target_case: Case | None = None
    if payload.case_id and payload.case_id.strip():
        target_case = await db.get(Case, payload.case_id.strip())
        if target_case is None or target_case.tenant_id != principal.tenant_id or target_case.deleted_at is not None:
            raise HTTPException(status_code=404, detail="Incident workspace not found.")

    eff_workspace_id = payload.workspace_id or (target_case.workspace_id if target_case else None)
    eff_incident_ref = payload.incident_ref
    if not eff_incident_ref and target_case is not None:
        eff_incident_ref = (
            f"INC-{target_case.sentinel_incident_number}"
            if target_case.sentinel_incident_number
            else f"CASE-{target_case.id[:8]}"
        )

    chat = Chat(
        tenant_id=principal.tenant_id,
        user_id=principal.subject,
        title=payload.title or "New Chat",
        system_prompt=payload.system_prompt,
        provider=payload.provider or _active_provider(),
        model=payload.model or active_model() or settings.llm_model,
        connection_id=payload.connection_id or (target_case.connection_id if target_case else None) or _default_connection_id(),
        workspace_id=eff_workspace_id,
        incident_ref=eff_incident_ref,
        case_id=target_case.id if target_case else None,
        folder_workspace_id=(payload.folder_workspace_id or "").strip() or None,
    )
    db.add(chat)
    await db.flush()
    if target_case is not None:
        if not target_case.investigation_chat_id:
            target_case.investigation_chat_id = chat.id
        db.add(
            CaseEvent(
                tenant_id=principal.tenant_id,
                case_id=target_case.id,
                kind="attach",
                actor=principal.email or principal.subject,
                message=f"Started linked hunt chat '{chat.title}'.",
                payload_json={"chat_id": chat.id, "chat_title": chat.title},
            )
        )
    await db.commit()
    await db.refresh(chat)
    return chat


@router.get("/{chat_id}/messages", response_model=list[MessageOut])
async def list_messages(
    chat_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    await _get_owned_chat(db, principal, chat_id)
    result = await db.execute(
        select(Message).where(Message.chat_id == chat_id).order_by(Message.created_at)
    )
    return [MessageOut.from_model(m) for m in result.scalars().all()]


# --------------------------------------------------------------------------- Send to ticketing

def _ticket_body(chat: Chat, messages: list[Message]) -> str:
    """Render the WHOLE conversation (start to finish) into a rich Markdown ticket body."""
    title = (chat.title or "Sentinel Agentic Workbench conversation").strip()
    lines: list[str] = [
        f"# {title}",
        "",
        f"*Exported from Sentinel Agentic Workbench on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}.*",
        "",
        "---",
        "",
    ]
    role_label = {"user": "🧑 User", "assistant": "🤖 Assistant", "system": "⚙️ System"}
    for m in messages:
        if m.role not in ("user", "assistant"):
            continue
        who = role_label.get(m.role, m.role.title())
        ts = m.created_at.strftime("%Y-%m-%d %H:%M UTC") if getattr(m, "created_at", None) else ""
        meta = f" · {m.model}" if (m.role == "assistant" and getattr(m, "model", "")) else ""
        lines.append(f"### {who}{(' · ' + ts) if ts else ''}{meta}")
        lines.append("")
        lines.append((m.content or "").strip() or "_(no text)_")
        lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("_Generated by Sentinel Agentic Workbench._")
    return "\n".join(lines)


class SendTicketRequest(BaseModel):
    connector_id: str


@router.get("/ticket-connectors")
async def ticket_connectors(principal: Principal = Depends(get_principal)):
    """Enabled ticketing connectors (ServiceNow / Jira / XSOAR) the user can send a chat to.
    Non-secret metadata only."""
    from app.connectors import tickets

    return {"connectors": tickets.ticket_connectors()}


@router.post("/{chat_id}/send-ticket")
async def send_ticket(
    chat_id: str,
    payload: SendTicketRequest,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Create a ticket in the chosen connector with the ENTIRE conversation as a rich body, and
    attach a PDF transcript of the whole chat. Returns the created ticket number + deep link."""
    from app.connectors import chat_pdf, tickets

    if not payload.connector_id:
        raise HTTPException(status_code=400, detail="connector_id is required.")
    chat = await _get_owned_chat(db, principal, chat_id)
    rows = (
        await db.execute(
            select(Message).where(Message.chat_id == chat_id).order_by(Message.created_at)
        )
    ).scalars().all()
    if not rows:
        raise HTTPException(status_code=400, detail="This chat has no messages to send.")

    title = (chat.title or "").strip()
    if not title:
        first_user = next((m for m in rows if m.role == "user"), None)
        title = (first_user.content if first_user else "Sentinel Agentic Workbench conversation").strip()
    title = title.splitlines()[0][:160] if title else "Sentinel Agentic Workbench conversation"
    body = _ticket_body(chat, list(rows))

    # Render the whole conversation to a PDF transcript to attach alongside the body. PDF
    # generation is best-effort: a failure must not block ticket creation.
    pdf_bytes: bytes | None = None
    try:
        msgs = [{"role": m.role, "content": m.content, "created_at": m.created_at,
                 "model": getattr(m, "model", "")} for m in rows]
        pdf_bytes = await asyncio.to_thread(chat_pdf.build_chat_pdf, (chat.title or title), msgs)
    except Exception as exc:  # noqa: BLE001
        safe_cid = str(chat_id).replace("\r", "").replace("\n", "")
        logger.warning("Chat PDF generation failed for %s: %s", safe_cid, type(exc).__name__)

    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", (chat.title or "conversation")).strip("-")[:60] or "conversation"
    result = await tickets.create_ticket(
        payload.connector_id, title, body, pdf_bytes=pdf_bytes, pdf_name=f"{safe}.pdf",
    )

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="chat.send_ticket",
            target=chat_id,
            metadata_json={
                "connector_id": payload.connector_id,
                "ok": bool(result.get("ok")),
                "ticket": result.get("number", ""),
                "connector_type": result.get("connector_type", ""),
                "attached": bool(result.get("attached")),
            },
        )
    )
    await db.commit()

    if not result.get("ok"):
        raise HTTPException(status_code=502, detail=result.get("error", "Ticket creation failed."))
    return result


class ChatExportRequest(BaseModel):
    format: str = "docx"  # "docx" | "pdf" | "md"
    scope: str = "message"  # "message" | "chat"
    message_id: str | None = None
    include_prompts: bool = True
    include_kql: bool = True
    include_tool_trace: bool = False
    include_metadata: bool = True
    defang_iocs: bool = False
    timezone_name: str = "America/Chicago"
    mermaid_images: dict[str, dict[str, Any]] | None = None


@router.post("/{chat_id}/export")
async def export_chat_report(
    chat_id: str,
    payload: ChatExportRequest,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export a single assistant response or the full chat as Word (.docx), PDF (.pdf), or Markdown (.md)."""
    from app.cases.chat_report_export import (
        collect_chat_export_bundle,
        render_chat_export_docx,
        render_chat_export_markdown,
        render_chat_export_pdf,
        safe_export_filename,
    )

    fmt = (payload.format or "docx").strip().lower()
    if fmt in ("word", "doc"):
        fmt = "docx"
    elif fmt == "markdown":
        fmt = "md"
    if fmt not in ("docx", "pdf", "md"):
        raise HTTPException(status_code=400, detail="Unsupported export format; expected 'docx', 'pdf', or 'md'.")

    chat = await _get_owned_chat(db, principal, chat_id)
    msg_rows = list(
        (
            await db.execute(
                select(Message).where(Message.chat_id == chat_id).order_by(Message.created_at)
            )
        ).scalars().all()
    )
    if not msg_rows:
        raise HTTPException(status_code=400, detail="This chat has no messages to export.")

    tc_rows = list(
        (
            await db.execute(
                select(ToolCall).where(ToolCall.chat_id == chat_id).order_by(ToolCall.created_at)
            )
        ).scalars().all()
    )

    bundle = collect_chat_export_bundle(
        chat,
        msg_rows,
        tc_rows,
        scope=payload.scope,
        message_id=payload.message_id,
        include_prompts=payload.include_prompts,
        include_kql=payload.include_kql,
        include_tool_trace=payload.include_tool_trace,
        include_metadata=payload.include_metadata,
        defang_iocs=payload.defang_iocs,
        timezone_name=payload.timezone_name or "America/Chicago",
        mermaid_images=payload.mermaid_images,
    )

    if fmt == "md":
        raw_bytes = render_chat_export_markdown(bundle)
        media_type = "text/markdown; charset=utf-8"
    elif fmt == "docx":
        raw_bytes = await asyncio.to_thread(render_chat_export_docx, bundle)
        media_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    else:
        raw_bytes = await asyncio.to_thread(render_chat_export_pdf, bundle)
        media_type = "application/pdf"

    filename = safe_export_filename(bundle.title, fmt, generated_at=bundle.generated_at)

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="chat.export",
            target=chat_id,
            metadata_json={
                "format": fmt,
                "scope": bundle.scope,
                "message_id": payload.message_id,
                "include_prompts": payload.include_prompts,
                "include_kql": payload.include_kql,
                "include_tool_trace": payload.include_tool_trace,
                "include_metadata": payload.include_metadata,
                "defang_iocs": payload.defang_iocs,
                "bytes": len(raw_bytes),
                "sha256": bundle.sha256_digest,
            },
        )
    )
    await db.commit()

    return Response(
        content=raw_bytes,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Export-Filename": filename,
            "X-Export-SHA256": bundle.sha256_digest,
        },
    )


class BreakoutRequest(BaseModel):
    up_to_message_id: str | None = None
    title_override: str | None = None


@router.post("/{chat_id}/breakout", response_model=ChatOut)
async def breakout_chat(
    chat_id: str,
    payload: BreakoutRequest,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Fork a chat into a new thread, copying the conversation up to (and including) a
    given message. The new chat inherits the source's model/tenant/workspace/system prompt."""
    src = await _get_owned_chat(db, principal, chat_id)
    rows = (
        await db.execute(
            select(Message).where(Message.chat_id == chat_id).order_by(Message.created_at)
        )
    ).scalars().all()

    # Copy up to and including the selected message (or everything if unspecified).
    cutoff = len(rows)
    if payload.up_to_message_id:
        for i, m in enumerate(rows):
            if m.id == payload.up_to_message_id:
                cutoff = i + 1
                break
    to_copy = rows[:cutoff]

    base_title = (src.title or "Chat").removeprefix("Breakout: ").removeprefix("Branch: ")
    chosen_title = (
        payload.title_override.strip()[:256]
        if (payload.title_override and payload.title_override.strip())
        else f"Breakout: {base_title}"[:256]
    )
    new_chat = Chat(
        tenant_id=principal.tenant_id,
        user_id=principal.subject,
        title=chosen_title,
        system_prompt=src.system_prompt,
        provider=src.provider,
        model=src.model,
        connection_id=src.connection_id,
        workspace_id=src.workspace_id,
        incident_ref=src.incident_ref,
        case_id=src.case_id,
        folder_workspace_id=src.folder_workspace_id,
        thinking_level=src.thinking_level,
        agent_id=src.agent_id,
    )
    db.add(new_chat)
    await db.flush()  # assign new_chat.id

    for m in to_copy:
        db.add(
            Message(
                chat_id=new_chat.id,
                role=m.role,
                content=m.content,
                token_count=m.token_count,
                activity_json=m.activity_json,
                images_json=m.images_json,
                provider=m.provider,
                model=m.model,
                duration_ms=m.duration_ms,
                investigation_json=m.investigation_json,
                created_at=m.created_at,
            )
        )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="chat.breakout",
            target=new_chat.id,
            metadata_json={"source_chat": chat_id, "messages": len(to_copy)},
        )
    )
    await db.commit()
    await db.refresh(new_chat)
    return new_chat


@router.delete("/{chat_id}/messages/from/{message_id}")
async def delete_messages_from(
    chat_id: str,
    message_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Delete the given message and every message after it (used to retry an earlier
    answer: truncate the conversation back to the preceding user turn)."""
    await _get_owned_chat(db, principal, chat_id)
    rows = (
        await db.execute(
            select(Message).where(Message.chat_id == chat_id).order_by(Message.created_at)
        )
    ).scalars().all()
    start = next((i for i, m in enumerate(rows) if m.id == message_id), None)
    if start is None:
        raise HTTPException(status_code=404, detail="Message not found.")
    for m in rows[start:]:
        await db.delete(m)
    await db.commit()
    return {"ok": True, "deleted": len(rows) - start}


@router.delete("/{chat_id}")
async def delete_chat(
    chat_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Soft-delete a chat: move it to Trash (archived). It can be restored or purged
    from the Trash view. Messages are kept until the chat is permanently deleted."""
    chat = await _get_owned_chat(db, principal, chat_id)
    chat.archived = True
    await db.commit()
    return {"ok": True}


@router.get("/trash", response_model=list[ChatOut])
async def list_trash(
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """List the current user's trashed (archived) chats, most-recently-active first."""
    last_msg = (
        select(Message.chat_id, func.max(Message.created_at).label("last_at"))
        .group_by(Message.chat_id)
        .subquery()
    )
    activity = func.coalesce(last_msg.c.last_at, Chat.created_at)
    result = await db.execute(
        select(Chat)
        .outerjoin(last_msg, last_msg.c.chat_id == Chat.id)
        .where(
            Chat.tenant_id == principal.tenant_id,
            Chat.user_id == principal.subject,
            Chat.archived.is_(True),
        )
        .order_by(activity.desc())
    )
    return list(result.scalars().all())


@router.post("/{chat_id}/restore", response_model=ChatOut)
async def restore_chat(
    chat_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Restore a trashed chat back into the active list."""
    chat = await _get_owned_chat(db, principal, chat_id)
    chat.archived = False
    await db.commit()
    await db.refresh(chat)
    return chat


@router.delete("/{chat_id}/purge")
async def purge_chat(
    chat_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Permanently delete a single trashed chat (and its messages). Irreversible."""
    chat = await _get_owned_chat(db, principal, chat_id)
    await db.delete(chat)
    await db.commit()
    from app.agent.file_artifacts import delete_chat as delete_chat_artifacts

    await asyncio.to_thread(delete_chat_artifacts, chat_id)
    return {"ok": True}


@router.post("/trash/empty")
async def empty_trash(
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Permanently delete ALL trashed chats for the current user. Irreversible."""
    result = await db.execute(
        select(Chat).where(
            Chat.tenant_id == principal.tenant_id,
            Chat.user_id == principal.subject,
            Chat.archived.is_(True),
        )
    )
    chats = list(result.scalars().all())
    for chat in chats:
        await db.delete(chat)
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="chats.empty_trash",
            target=None,
            metadata_json={"count": len(chats)},
        )
    )
    await db.commit()
    from app.agent.file_artifacts import delete_chat as delete_chat_artifacts

    await asyncio.gather(
        *(asyncio.to_thread(delete_chat_artifacts, chat.id) for chat in chats)
    )
    return {"ok": True, "deleted": len(chats)}


@router.get("/{chat_id}/artifacts/{artifact_id}")
async def download_chat_artifact(
    chat_id: str,
    artifact_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Download a generated tool artifact after verifying ownership of its chat."""
    await _get_owned_chat(db, principal, chat_id)
    from app.agent.file_artifacts import resolve

    try:
        path, metadata = await asyncio.to_thread(resolve, chat_id, artifact_id)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=404, detail="Artifact not found.") from exc
    return FileResponse(
        path,
        media_type=metadata["content_type"],
        filename=metadata["filename"],
        headers={"Cache-Control": "private, no-store"},
    )


class ChatPatch(BaseModel):
    title: str | None = None
    pinned: bool | None = None
    provider: str | None = None
    model: str | None = None
    connection_id: str | None = None
    workspace_id: str | None = None
    incident_ref: str | None = None
    case_id: str | None = None
    folder_workspace_id: str | None = None
    thinking_level: str | None = None
    agent_id: str | None = None


@router.patch("/{chat_id}", response_model=ChatOut)
async def update_chat(
    chat_id: str,
    payload: ChatPatch,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Rename, pin/unpin, or change the AI provider/model/workspace/tenant/incident for a chat."""
    chat = await _get_owned_chat(db, principal, chat_id)
    if payload.title is not None and payload.title.strip():
        chat.title = payload.title.strip()[:256]
    if payload.pinned is not None:
        chat.pinned = payload.pinned
    if payload.provider is not None:
        chat.provider = payload.provider
    if payload.model is not None:
        chat.model = payload.model
    if payload.connection_id is not None:
        chat.connection_id = payload.connection_id or None
    if payload.workspace_id is not None:
        chat.workspace_id = payload.workspace_id or None
    if payload.incident_ref is not None:
        chat.incident_ref = payload.incident_ref or None
    if payload.thinking_level is not None and payload.thinking_level in ("normal", "deep"):
        chat.thinking_level = payload.thinking_level
    if payload.agent_id is not None:
        # Empty string clears the agent (back to the default assistant).
        chat.agent_id = payload.agent_id or None
    if payload.folder_workspace_id is not None:
        fw_clean = payload.folder_workspace_id.strip()
        if not fw_clean:
            chat.folder_workspace_id = None
        else:
            from app.folder_workspaces import service as fw_service

            await fw_service.get_accessible_workspace(db, fw_clean, principal)
            chat.folder_workspace_id = fw_clean
    if payload.case_id is not None:
        from app.cases import hub as case_hub
        from app.cases import store as case_store

        cid_clean = payload.case_id.strip()
        actor = principal.email or principal.subject or ""
        if not cid_clean:
            if chat.case_id:
                prev_case = await case_store.get_case(db, principal.tenant_id, chat.case_id)
                if prev_case is not None:
                    await case_hub.unlink_chat_from_case(
                        db, tenant_id=principal.tenant_id, case=prev_case, chat_id=chat.id, actor=actor
                    )
                else:
                    chat.case_id = None
        else:
            target_case = await case_store.get_case(db, principal.tenant_id, cid_clean)
            if target_case is None:
                raise HTTPException(status_code=404, detail="Incident workspace not found.")
            await case_hub.link_chat_to_case(
                db,
                tenant_id=principal.tenant_id,
                case=target_case,
                chat_id=chat.id,
                actor=actor,
                auto_harvest_queries=True,
            )
    await db.commit()
    await db.refresh(chat)
    return chat


@router.delete("")
async def delete_all_chats(
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Soft-delete all of the current user's UNPINNED chats: move them to Trash, where
    they can be restored or permanently purged. Pinned chats are kept. Matches the
    single-chat Delete behavior (archive, not hard-delete) so bulk delete never loses
    data irrecoverably."""
    result = await db.execute(
        select(Chat).where(
            Chat.tenant_id == principal.tenant_id,
            Chat.user_id == principal.subject,
            Chat.pinned.isnot(True),
            Chat.archived.is_(False),
        )
    )
    chats = list(result.scalars().all())
    for chat in chats:
        chat.archived = True
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="chats.delete_all",
            target=None,
            metadata_json={"count": len(chats)},
        )
    )
    await db.commit()
    return {"ok": True, "deleted": len(chats)}


async def _history_for(db: AsyncSession, chat_id: str) -> list[dict[str, Any]]:
    result = await db.execute(
        select(Message).where(Message.chat_id == chat_id).order_by(Message.created_at)
    )
    msgs = result.scalars().all()
    history: list[dict[str, Any]] = []
    for m in msgs:
        images = (m.images_json or []) if m.role == "user" else []
        if images:
            parts: list[dict[str, Any]] = [{"type": "text", "text": m.content}]
            for url in images[:6]:
                if isinstance(url, str) and url.startswith("data:"):
                    parts.append({"type": "image_url", "image_url": {"url": url}})
            history.append({"role": m.role, "content": parts})
        else:
            history.append({"role": m.role, "content": m.content})
    return history


def _normalize_suggestion_items(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    seen_texts: set[str] = set()
    for entry in raw:
        if isinstance(entry, str):
            txt = entry.strip()
            if not txt or txt.lower() in seen_texts:
                continue
            seen_texts.add(txt.lower())
            out.append({
                "id": uuid.uuid4().hex[:10],
                "text": txt,
                "status": "open",
                "child_chat_id": None,
                "asked_message_id": None,
            })
        elif isinstance(entry, dict):
            txt = str(entry.get("text") or "").strip()
            if not txt or txt.lower() in seen_texts:
                continue
            seen_texts.add(txt.lower())
            st = str(entry.get("status") or "open").strip().lower()
            if st not in ("open", "asked", "dismissed"):
                st = "open"
            out.append({
                "id": str(entry.get("id") or uuid.uuid4().hex[:10]),
                "text": txt,
                "status": st,
                "child_chat_id": entry.get("child_chat_id") or None,
                "asked_message_id": entry.get("asked_message_id") or None,
            })
    return out


class SuggestionItemUpdate(BaseModel):
    id: str | None = None
    text: str | None = None
    status: str | None = None  # "open" | "asked" | "dismissed"
    child_chat_id: str | None = None
    asked_message_id: str | None = None


class SuggestionsPatchRequest(BaseModel):
    updates: list[SuggestionItemUpdate]


@router.get("/{chat_id}/suggestions")
async def get_suggestions(
    chat_id: str,
    message_id: str | None = None,
    append: bool = False,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Return clickable follow-up investigation leads persisted on the assistant message.

    Empty chat -> static starter prompts. Non-empty chat -> returns persisted leads on
    the target assistant message (or generates + persists 4 new leads; when ``append=True``,
    generates 4 fresh non-duplicate leads and appends them without hiding existing ones).
    """
    await _get_owned_chat(db, principal, chat_id)
    msg_rows = list(
        (
            await db.execute(
                select(Message).where(Message.chat_id == chat_id).order_by(Message.created_at)
            )
        ).scalars().all()
    )
    if not msg_rows:
        starters = get_list("chat_starter_suggestions")
        return {"suggestions": starters, "items": [], "message_id": None}

    from app.core.app_settings import load_settings

    if not load_settings().get("suggestions", True):
        return {"suggestions": [], "items": [], "message_id": None}

    target_msg: Message | None = None
    target_idx = len(msg_rows) - 1
    if message_id:
        for idx, m in enumerate(msg_rows):
            if m.id == message_id and m.role == "assistant":
                target_msg = m
                target_idx = idx
                break
    if target_msg is None:
        for idx in range(len(msg_rows) - 1, -1, -1):
            if msg_rows[idx].role == "assistant":
                target_msg = msg_rows[idx]
                target_idx = idx
                break

    existing_items = (
        _normalize_suggestion_items(target_msg.suggestions_json)
        if target_msg is not None
        else []
    )
    if existing_items and not append:
        return {
            "suggestions": [it["text"] for it in existing_items if it["status"] != "dismissed"],
            "items": existing_items,
            "message_id": target_msg.id if target_msg else None,
        }

    # Build bounded conversation context up to target_msg
    scoped_rows = msg_rows[: target_idx + 1]
    history = [
        {"role": r.role, "content": r.content or ""}
        for r in scoped_rows[-6:]
        if r.role in ("user", "assistant") and (r.content or "").strip()
    ]
    if not history:
        return {"suggestions": [], "items": existing_items, "message_id": target_msg.id if target_msg else None}

    existing_texts_low = {it["text"].lower() for it in existing_items}
    user_ask = "Suggest 4 follow-up actions."
    if existing_items:
        prior_bullets = "; ".join(it["text"] for it in existing_items[:12])
        user_ask = (
            "Suggest 4 NEW, distinct follow-up investigation actions that explore different "
            f"angles/tables/entities and do NOT repeat any of these existing leads: {prior_bullets}"
        )

    provider = build_provider(settings)
    messages = [
        {"role": "system", "content": get_full_prompt("chat_suggestions")},
        *history,
        {"role": "user", "content": user_ask},
    ]
    text = ""
    try:
        async for ev in provider.stream(messages, None):
            if ev.type == "token":
                text += ev.text
    except Exception as exc:  # noqa: BLE001 - suggestions are best-effort
        logger.warning("Suggestion generation failed: %s", format_error(exc))
        return {
            "suggestions": [it["text"] for it in existing_items if it["status"] != "dismissed"],
            "items": existing_items,
            "message_id": target_msg.id if target_msg else None,
        }

    fresh_lines = [
        line.strip(" -*•0123456789.)\t").strip()
        for line in text.splitlines()
        if line.strip()
    ]
    added_items: list[dict[str, Any]] = []
    for cand in fresh_lines:
        if not cand or cand.lower() in existing_texts_low:
            continue
        existing_texts_low.add(cand.lower())
        added_items.append({
            "id": uuid.uuid4().hex[:10],
            "text": cand,
            "status": "open",
            "child_chat_id": None,
            "asked_message_id": None,
        })
        if len(added_items) >= 4:
            break

    merged_items = [*existing_items, *added_items]
    if target_msg is not None and merged_items:
        target_msg.suggestions_json = merged_items
        await db.commit()

    return {
        "suggestions": [it["text"] for it in merged_items if it["status"] != "dismissed"],
        "items": merged_items,
        "message_id": target_msg.id if target_msg else None,
    }


@router.patch("/{chat_id}/messages/{message_id}/suggestions")
async def patch_message_suggestions(
    chat_id: str,
    message_id: str,
    payload: SuggestionsPatchRequest,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Update status (`open` | `asked` | `dismissed`) or `child_chat_id` on persisted follow-up leads."""
    await _get_owned_chat(db, principal, chat_id)
    msg = (
        await db.execute(
            select(Message).where(Message.id == message_id, Message.chat_id == chat_id)
        )
    ).scalar_one_or_none()
    if msg is None:
        raise HTTPException(status_code=404, detail="Message not found.")

    items = _normalize_suggestion_items(msg.suggestions_json)
    for upd in payload.updates:
        matched: dict[str, Any] | None = None
        if upd.id:
            matched = next((it for it in items if it["id"] == upd.id), None)
        if matched is None and upd.text:
            t_low = upd.text.strip().lower()
            matched = next((it for it in items if it["text"].lower() == t_low), None)
        if matched is None and upd.text and upd.text.strip():
            matched = {
                "id": upd.id or uuid.uuid4().hex[:10],
                "text": upd.text.strip(),
                "status": "open",
                "child_chat_id": None,
                "asked_message_id": None,
            }
            items.append(matched)
        if matched is not None:
            if upd.status in ("open", "asked", "dismissed"):
                matched["status"] = upd.status
            if upd.child_chat_id is not None:
                matched["child_chat_id"] = upd.child_chat_id or None
            if upd.asked_message_id is not None:
                matched["asked_message_id"] = upd.asked_message_id or None

    msg.suggestions_json = list(items)
    await db.commit()
    return {
        "ok": True,
        "message_id": msg.id,
        "items": items,
    }


async def _classify_scope(content: str, prompt: str) -> str:
    """Run a single-word scope classifier prompt; return the raw decision text."""
    provider = build_provider(settings)
    decision = ""
    try:
        async for ev in provider.stream(
            [
                {"role": "system", "content": prompt},
                {"role": "user", "content": content},
            ],
            None,
        ):
            if ev.type == "token":
                decision += ev.text
    except Exception as exc:  # noqa: BLE001 - scope hint is best-effort
        logger.warning("Scope classification failed: %s", format_error(exc))
        return ""
    return decision


async def _list_subscriptions(connection: dict | None = None) -> list[dict]:
    """Enumerate subscriptions for the active tenant.

    Prefers the selected connection's ARM token (works for any tenant, incl. pasted-
    token connections); falls back to the Azure MCP server's ``subscription_list``."""
    if connection:
        from app.azure.arm import list_subscriptions as arm_list_subs
        from app.azure.credentials import get_arm_token

        token, err = await get_arm_token(connection)
        if token and not err:
            subs, sub_err = await arm_list_subs(token)
            if not sub_err and subs:
                default_sub = connection.get("default_subscription", "")
                for s in subs:
                    s["is_default"] = s["id"] == default_sub
                return subs
    options: list[dict] = []
    client = None
    try:
        client = build_mcp_client(settings, connection=connection)
        result = await client.call_tool("subscription_list", {})
        for block in result.get("content", []):
            parsed = safe_json_parse(block)
            if parsed is None:
                continue
            subs = (parsed or {}).get("results", {}).get("subscriptions", [])
            for s in subs:
                options.append(
                    {
                        "id": s.get("subscriptionId", ""),
                        "name": s.get("displayName", s.get("subscriptionId", "")),
                        "is_default": bool(s.get("isDefault")),
                    }
                )
    except Exception as exc:  # noqa: BLE001 - discovery is best-effort
        logger.warning("Subscription discovery failed: %s", format_error(exc))
        return []
    finally:
        if client is not None:
            client.close()
    return options


async def _list_management_groups(connection: dict | None = None) -> list[dict]:
    """Enumerate management groups for the active tenant.

    Prefers the selected connection's ARM token (Microsoft.Management REST); falls back
    to shelling out to ``az account management-group list`` using the host identity.
    Returns [] on any failure so clarification never blocks the user.
    """
    if connection:
        from app.azure.arm import list_management_groups as arm_list_mgs
        from app.azure.credentials import get_arm_token

        token, err = await get_arm_token(connection)
        if token and not err:
            mgs, mg_err = await arm_list_mgs(token)
            if not mg_err and mgs:
                return mgs

    import asyncio
    import shutil
    import subprocess

    az = shutil.which("az")
    if not az:
        return []
    try:
        # Blocking subprocess in a worker thread so it works on any event loop
        # (the Windows SelectorEventLoop can't spawn asyncio subprocesses).
        result = await asyncio.to_thread(
            subprocess.run,
            [az, "account", "management-group", "list", "--output", "json"],
            capture_output=True,
            timeout=30,
        )
        out = result.stdout
    except subprocess.TimeoutExpired:
        logger.warning("Management-group discovery timed out")
        return []
    except Exception as exc:  # noqa: BLE001 - discovery is best-effort
        logger.warning("Management-group discovery failed: %s", format_error(exc))
        return []
    data = safe_json_parse(out.decode("utf-8", "ignore") or "[]", default=[])
    groups: list[dict] = []
    for g in data if isinstance(data, list) else []:
        gid = g.get("name", "")
        if not gid:
            continue
        groups.append({"id": gid, "name": g.get("displayName", gid)})
    return groups


@router.post("/{chat_id}/clarify")
async def clarify_scope(
    chat_id: str,
    payload: MessageCreate,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Pre-flight check: does this question need the user to pick a scope first?

    Returns {needs_subscription, options, needs_management_group, mg_options} WITHOUT
    persisting anything. The frontend shows the options; once the user picks (or skips),
    it calls the stream endpoint with the chosen scope. Subscription clarification takes
    precedence (narrower, most common scope); management-group clarification covers
    governance/policy/org-wide questions and is opt-in via settings.
    """
    await _get_owned_chat(db, principal, chat_id)
    content = payload.content.strip()
    empty = {
        "needs_subscription": False,
        "options": [],
        "needs_management_group": False,
        "mg_options": [],
    }
    if not content:
        return empty

    from app.core.app_settings import load_settings
    from app.core.azure_connections import resolve_connection

    cfg = load_settings()
    sub_on = bool(cfg.get("scope_clarification", False))
    mg_on = bool(cfg.get("mgmt_group_clarification", False))
    if not sub_on and not mg_on:
        return empty

    # Discover within the selected tenant (connection) when one is configured.
    chat = await _get_owned_chat(db, principal, chat_id)
    conn = resolve_connection(payload.connection_id or chat.connection_id)

    # 1) Subscription scope (most common) takes precedence.
    if sub_on:
        decision = await _classify_scope(content, get_full_prompt("chat_scope_subscription"))
        if "NEEDS_SUBSCRIPTION" in decision.upper():
            options = await _list_subscriptions(conn)
            if options:
                return {**empty, "needs_subscription": True, "options": options}

    # 2) Management-group scope for governance/policy/org-wide questions.
    if mg_on:
        decision = await _classify_scope(content, get_full_prompt("chat_scope_mgmt"))
        if "NEEDS_MANAGEMENT_GROUP" in decision.upper():
            mg_options = await _list_management_groups(conn)
            if mg_options:
                # When subscription clarification is also enabled, include the
                # subscription list so the frontend can chain a subscription pick
                # after the management-group pick (or skip) — drilling down from the
                # governance scope into a specific subscription.
                sub_options = await _list_subscriptions(conn) if sub_on else []
                return {
                    **empty,
                    "needs_management_group": True,
                    "mg_options": mg_options,
                    "options": sub_options,
                }

    return empty


class ProposeRequest(BaseModel):
    content: str
    candidates: list[str] = []


@router.post("/{chat_id}/propose")
async def propose_problems(
    chat_id: str,
    payload: ProposeRequest,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Propose up to 5 sharper problem statements for a vague first message.

    Matches the user's input against a catalog of common Azure problems (sent by the
    client from the built-in problem tree) and returns refined, first-person problem
    statements for the user to pick from. Returns an empty list (no LLM call) when the
    feature is disabled, so the client can always call this safely.
    """
    await _get_owned_chat(db, principal, chat_id)
    content = payload.content.strip()
    if not content:
        return {"suggestions": []}

    from app.core.app_settings import load_settings

    if not load_settings().get("propose_problems", False):
        return {"suggestions": []}

    # Bound the catalog so the prompt stays reasonable; the tree is already ordered
    # by relevance/volume so the head is the most useful slice.
    candidates = [c.strip() for c in payload.candidates if c and c.strip()][:600]
    if not candidates:
        return {"suggestions": []}

    catalog = "\n".join(candidates)
    user_block = f"Catalog:\n{catalog}\n\nUser message:\n{content}"
    provider = build_provider(settings)
    text = ""
    try:
        async for ev in provider.stream(
            [
                {"role": "system", "content": get_full_prompt("chat_propose_problems")},
                {"role": "user", "content": user_block},
            ],
            None,
        ):
            if ev.type == "token":
                text += ev.text
    except Exception as exc:  # noqa: BLE001 - proposal is best-effort
        logger.warning("Problem proposal failed: %s", format_error(exc))
        return {"suggestions": []}

    suggestions = [
        line.strip(" -*0123456789.\t").strip()
        for line in text.splitlines()
        if line.strip()
    ]
    # De-duplicate while preserving order, drop empties, cap at 5.
    seen: set[str] = set()
    out: list[str] = []
    for s in suggestions:
        key = s.lower()
        if s and key not in seen:
            seen.add(key)
            out.append(s)
    return {"suggestions": out[:5]}


class DeepAgentsRequest(BaseModel):
    content: str


@router.post("/{chat_id}/deep/agents")
async def deep_suggest_agents(
    chat_id: str,
    payload: DeepAgentsRequest,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Suggest which specialist investigation agents to dispatch for a deep investigation.

    Returns the full agent catalog, each annotated with ``recommended`` + ``reason`` so
    the launch popup can pre-select the relevant specialists.
    """
    chat = await _get_owned_chat(db, principal, chat_id)
    from app.agent.deep_agents import suggest_agents

    agents = await suggest_agents(
        payload.content.strip(), provider=chat.provider, model=chat.model
    )
    return {"agents": agents}


async def _start_message_turn(
    chat_id: str,
    payload: MessageCreate,
    principal: Principal,
    db: AsyncSession,
    *,
    worker_gate: asyncio.Semaphore | None = None,
):
    """Append a user message and start its disconnect-resilient background turn.

    The caller may subscribe to the returned TurnRun, or leave it running without an
    SSE connection (the bulk-review path). In either case it persists to completion.
    """
    from app.agent.turn_runner import TurnRun, registry

    chat = await _get_owned_chat(db, principal, chat_id)

    # Don't start a second turn while one is already running for this chat; just
    # attach to the in-flight one (defensive — the UI also guards against this).
    if await registry.is_active(chat_id, tenant_id=principal.tenant_id):
        run = await registry.get(chat_id, tenant_id=principal.tenant_id)
        assert run is not None
        return run

    if payload.regenerate:
        # Regenerate in place: drop the trailing assistant message (and any trailing
        # tool messages) so we re-run the turn from the existing last user message,
        # rather than appending a duplicate user turn.
        result = await db.execute(
            select(Message)
            .where(Message.chat_id == chat_id)
            .order_by(Message.created_at.desc())
        )
        msgs = list(result.scalars().all())
        for m in msgs:
            if m.role in ("assistant", "tool"):
                await db.delete(m)
            elif m.role == "user":
                break
        await db.commit()
    else:
        pinned_ws_refs = [
            {"kind": "pinned_input", "path": p.strip().lstrip("@")}
            for p in (payload.workspace_files or [])
            if isinstance(p, str) and p.strip()
        ]
        user_msg = Message(
            chat_id=chat_id,
            role="user",
            content=payload.content,
            images_json=payload.images or None,
            workspace_refs_json=pinned_ws_refs or None,
        )
        db.add(user_msg)
    # Auto-title from the first user message (if enabled): summarize the ask into a
    # short title rather than using the raw message text.
    from app.core.app_settings import load_settings

    if chat.title == "New Chat" and load_settings().get("auto_title", True):
        chat.title = await _summarize_title(payload.content)
    await db.commit()

    # Build a scope hint from the user's clarification choice, if any.
    scope_hint: str | None = None
    if payload.subscription_id and payload.management_group_id:
        sname = payload.subscription_name or payload.subscription_id
        mgname = payload.management_group_name or payload.management_group_id
        scope_hint = (
            "Scope constraint: the user chose to investigate ONLY the Azure "
            f"subscription '{sname}' (id: {payload.subscription_id}), which belongs to "
            f"the management group '{mgname}' (id: {payload.management_group_id}). Pass "
            "this subscription id to every Azure tool call, and scope any governance, "
            "policy, compliance or RBAC queries to this management group. Do not query "
            "other subscriptions or scopes unless the user explicitly asks."
        )
    elif payload.subscription_id:
        name = payload.subscription_name or payload.subscription_id
        scope_hint = (
            "Scope constraint: the user chose to investigate ONLY the Azure "
            f"subscription '{name}' (id: {payload.subscription_id}). Pass this "
            "subscription id to every Azure tool call and do not query other "
            "subscriptions unless the user explicitly asks."
        )
    elif payload.management_group_id:
        name = payload.management_group_name or payload.management_group_id
        scope_hint = (
            "Scope constraint: the user chose to investigate ONLY the Azure "
            f"management group '{name}' (id: {payload.management_group_id}). Scope "
            "governance, policy, compliance and RBAC queries to this management group, "
            "and when you need resource detail, enumerate the subscriptions under it "
            "and investigate those. Do not query scopes outside this management group "
            "unless the user explicitly asks."
        )
    elif payload.scope_all:
        scope_hint = (
            "Scope: the user chose to search ALL accessible subscriptions. "
            "Enumerate subscriptions and investigate across all of them."
        )

    # Resolve an optional custom agent for this turn (persona + tools + model + tenant).
    # Explicit payload.agent_id wins (empty string clears it), else the chat's saved
    # agent. Persisted on the chat so it sticks for subsequent messages.
    from app.automations import agents as _agents_registry

    turn_agent_id = chat.agent_id
    if payload.agent_id is not None:
        turn_agent_id = payload.agent_id or None  # "" explicitly clears the agent
    if chat.agent_id != turn_agent_id:
        chat.agent_id = turn_agent_id
        await db.commit()
    turn_agent = _agents_registry.get_agent(turn_agent_id) if turn_agent_id else None

    # Resolve Sentinel Workspace & Azure connection scope for this turn.
    from app.core.azure_connections import resolve_connection
    from app.models import WorkspaceTableSchema

    turn_workspace_id = chat.workspace_id
    if payload.workspace_id is not None:
        turn_workspace_id = payload.workspace_id or None
    if payload.incident_ref is not None and chat.incident_ref != (payload.incident_ref or None):
        chat.incident_ref = payload.incident_ref or None

    chosen_connection_id = (
        payload.connection_id or (turn_agent or {}).get("connection_id") or chat.connection_id
    )
    turn_connection = resolve_connection(chosen_connection_id)

    chat_scope_changed = False
    if chat.workspace_id != turn_workspace_id:
        chat.workspace_id = turn_workspace_id
        chat_scope_changed = True
    if turn_connection and not turn_agent and chat.connection_id != turn_connection["id"]:
        chat.connection_id = turn_connection["id"]
        chat_scope_changed = True
    if chat_scope_changed:
        await db.commit()

    if turn_connection:
        tenant_label = (
            payload.tenant_name
            or turn_connection.get("display_name")
            or turn_connection.get("tenant_id")
        )
        tenant_line = (
            f"Azure tenant context: you are operating in the '{tenant_label}' tenant "
            f"(tenant id: {turn_connection.get('tenant_id')}). All Azure and Sentinel tool "
            "calls use this tenant's identity; never assume telemetry from other tenants."
        )
        scope_hint = f"{tenant_line}\n\n{scope_hint}" if scope_hint else tenant_line

    if turn_workspace_id:
        ws_tables = (
            await db.execute(
                select(WorkspaceTableSchema.table_name)
                .where(WorkspaceTableSchema.workspace_id == turn_workspace_id)
                .order_by(WorkspaceTableSchema.total_gb_14d.desc())
                .limit(30)
            )
        ).scalars().all()
        ws_line = f"Sentinel Workspace scope: focus queries on workspace '{turn_workspace_id}'."
        if ws_tables:
            ws_line += f" Indexed tables include: {', '.join(ws_tables)}."
        if chat.incident_ref:
            ws_line += f" Linked incident reference: {chat.incident_ref}."
        scope_hint = f"{scope_hint}\n\n{ws_line}" if scope_hint else ws_line

    if chat.case_id:
        from app.cases.hub import build_incident_chat_briefing

        inc_briefing = await build_incident_chat_briefing(db, principal.tenant_id, chat.case_id)
        if inc_briefing:
            scope_hint = f"{scope_hint}\n\n{inc_briefing}" if scope_hint else inc_briefing

    # Resolve optional mounted Folder Workspace & @file pinned context for this turn.
    turn_folder_workspace_id = chat.folder_workspace_id
    if payload.folder_workspace_id is not None:
        turn_folder_workspace_id = payload.folder_workspace_id.strip() or None
        if chat.folder_workspace_id != turn_folder_workspace_id:
            chat.folder_workspace_id = turn_folder_workspace_id
            await db.commit()

    turn_folder_ws_write_policy = "auto_versioned"
    if turn_folder_workspace_id:
        from app.folder_workspaces import service as fw_service

        fw_obj, fw_context_block = await fw_service.build_agent_workspace_context(
            db,
            turn_folder_workspace_id,
            principal,
            pinned_paths=list(payload.workspace_files or []),
            message_text=payload.content,
        )
        if fw_obj is not None and fw_context_block:
            turn_folder_ws_write_policy = fw_obj.write_policy
            scope_hint = f"{scope_hint}\n\n{fw_context_block}" if scope_hint else fw_context_block
        elif fw_obj is None:
            turn_folder_workspace_id = None

    history = await _history_for(db, chat_id)

    turn_thinking = (payload.thinking_level or chat.thinking_level or "normal").lower()
    if turn_thinking not in ("normal", "deep"):
        turn_thinking = "normal"
    if chat.thinking_level != turn_thinking:
        chat.thinking_level = turn_thinking
        await db.commit()
    turn_deep_agents = [a for a in (payload.deep_agents or []) if isinstance(a, str)]
    turn_arch_memory = ""
    from app.core.llm_config import get_active

    agent_forced_model = bool(turn_agent and turn_agent.get("provider") and turn_agent.get("model"))
    if agent_forced_model:
        _active = get_active(turn_agent["provider"], turn_agent["model"])
    elif chat.provider and chat.model:
        _active = get_active(chat.provider, chat.model)
    else:
        _active = get_active()
    turn_provider = _active.get("provider", "")
    turn_model = _active.get("model", "") or active_model()

    if not agent_forced_model and (chat.provider != turn_provider or chat.model != turn_model):
        chat.provider = turn_provider
        chat.model = turn_model
        await db.commit()

    turn_extra_instructions: str | None = None
    turn_connector_toolset = None
    turn_write_override: str | None = None
    if turn_agent:
        from app.connectors.registry import build_toolset

        if turn_agent.get("instructions"):
            turn_extra_instructions = (
                f"You are running as the custom agent '{turn_agent.get('name', 'agent')}'. "
                f"Follow these instructions:\n{turn_agent['instructions']}"
            )
        turn_connector_toolset = build_toolset(turn_agent.get("connector_tools"))
        turn_write_override = "off" if turn_agent.get("run_mode") == "autonomous" else "gated"
    else:
        from app.connectors.registry import build_toolset

        turn_connector_toolset = build_toolset(include_connectors=False)

    _turn_tenant_id = str(
        (turn_connection or {}).get("tenant_id") or principal.tenant_id or "default"
    )

    if turn_connector_toolset is not None:
        from app.entra.agent_tool import register_entra_identity_tools
        from app.sentinel_mcp.server import register_sentinel_tools

        register_entra_identity_tools(
            turn_connector_toolset,
            tenant_id=_turn_tenant_id,
            principal=principal,
            connection=turn_connection,
        )
        register_sentinel_tools(
            turn_connector_toolset,
            tenant_id=_turn_tenant_id,
            principal=principal,
            workspace_id=turn_workspace_id,
            connection=turn_connection,
            allowed_tool_names=(turn_agent.get("connector_tools") if turn_agent and turn_agent.get("connector_tools") else None),
        )

    workspace_artifact_events: list[dict[str, Any]] = []
    question_events_by_id: dict[str, dict[str, Any]] = {}
    activity_ref: dict[str, list[dict[str, Any]]] = {"items": []}
    assistant_id_ref: dict[str, str | None] = {"id": None}
    turn_run_ref: dict[str, Any] = {"run": None}

    if turn_connector_toolset is not None and turn_folder_workspace_id:
        from app.folder_workspaces.agent_tools import register_folder_workspace_tools

        def _on_ws_file_event(evt: dict[str, Any]) -> None:
            workspace_artifact_events.append(dict(evt))
            active_r = turn_run_ref.get("run")
            if active_r is not None:
                active_r.emit("workspace_file_changed", evt)

        register_folder_workspace_tools(
            turn_connector_toolset,
            folder_workspace_id=turn_folder_workspace_id,
            principal=principal,
            sentinel_workspace_id=turn_workspace_id,
            chat_id=chat_id,
            assistant_message_id=None,
            write_policy=turn_folder_ws_write_policy,
            on_file_event=_on_ws_file_event,
        )

    is_autonomous_agent = bool(turn_agent and turn_agent.get("run_mode") == "autonomous")
    if (
        turn_connector_toolset is not None
        and turn_thinking != "deep"
        and bool(payload.interactive_questions)
        and not is_autonomous_agent
    ):
        from app.agent.question_broker import register_ask_user_tool

        def _on_question_event(evt_name: str, q_payload: dict[str, Any]) -> None:
            qid = str(q_payload.get("question_id") or "")
            if qid:
                question_events_by_id[qid] = dict(q_payload)
            for step in reversed(activity_ref["items"]):
                if step.get("kind") == "tool" and step.get("name") == "ask_user":
                    existing_q = step.get("question")
                    if existing_q is None or existing_q.get("question_id") == qid:
                        step["question"] = dict(q_payload)
                        if evt_name == "user_question_required":
                            step["status"] = "awaiting_input"
                        break
            active_r = turn_run_ref.get("run")
            if active_r is not None:
                active_r.emit(evt_name, q_payload)

        register_ask_user_tool(
            turn_connector_toolset,
            chat_id=chat_id,
            principal=principal,
            assistant_message_id_getter=lambda: assistant_id_ref.get("id"),
            on_question_event=_on_question_event,
        )

    if turn_agent is not None:
        turn_entra_enabled = bool(
            turn_agent.get("allow_all_entra", False)
            or turn_agent.get("entra_tools")
            or turn_agent.get("entra_bundles")
        )
        turn_azure_enabled = bool(turn_agent.get("allow_all_azure", True))
    else:
        from app.core.app_settings import load_settings as _load_app_settings

        turn_entra_enabled = bool(_load_app_settings().get("entra_mcp_enabled", False))
        turn_azure_enabled = True

    from app.entra.agent_tool import behavioural_graph_tools_blocked

    turn_entra_blocked = behavioural_graph_tools_blocked(principal)

    assistant_msg = Message(
        chat_id=chat_id,
        role="assistant",
        content="",
        provider=turn_provider,
        model=turn_model,
    )
    db.add(assistant_msg)
    await db.commit()
    await db.refresh(assistant_msg)
    assistant_id = assistant_msg.id
    assistant_id_ref["id"] = assistant_id

    tenant_id = principal.tenant_id
    actor_id = principal.subject
    fallback_model = chat.model or active_model() or settings.llm_model

    async def worker(run: "TurnRun") -> None:
        """Runs the whole turn with its OWN DB session; survives client disconnect."""
        import time as _time

        turn_run_ref["run"] = run
        turn_started = _time.perf_counter()
        deep = turn_thinking == "deep"
        if deep:
            from app.agent.deep_investigation import DeepInvestigator

            runner: Any = DeepInvestigator(
                settings,
                provider=turn_provider,
                model=turn_model,
                connection=turn_connection,
                connector_toolset=turn_connector_toolset,
                focus=turn_deep_agents,
                architecture_memory=turn_arch_memory or None,
                azure_enabled=turn_azure_enabled,
                azure_tools=(turn_agent or {}).get("azure_tools") or [],
                azure_bundles=(turn_agent or {}).get("azure_bundles") or [],
                chat_id=chat_id,
            )
        else:
            runner = Orchestrator(
                settings,
                provider=turn_provider,
                model=turn_model,
                connection=turn_connection,
                connector_toolset=turn_connector_toolset,
                extra_instructions=turn_extra_instructions,
                write_policy_override=turn_write_override,
                azure_enabled=turn_azure_enabled,
                entra_enabled=turn_entra_enabled,
                entra_blocked_tools=turn_entra_blocked,
                azure_tools=(turn_agent or {}).get("azure_tools") or [],
                azure_bundles=(turn_agent or {}).get("azure_bundles") or [],
                entra_tools=(turn_agent or {}).get("entra_tools") or [],
                entra_bundles=(turn_agent or {}).get("entra_bundles") or [],
                chat_id=chat_id,
                tenant_id=tenant_id,
                requested_by=actor_id,
                operator_email=principal.email,
                workspace_id=turn_workspace_id,
            )
        orchestrator = runner
        async with SessionLocal() as task_db:
            assistant = await task_db.get(Message, assistant_id)
            if assistant is None:  # pragma: no cover - shouldn't happen
                return

            assistant_text = ""
            usage = {"prompt_tokens": 0, "completion_tokens": 0}
            tool_routing: dict[str, Any] = {}
            activity: list[dict[str, Any]] = []
            activity_ref["items"] = activity
            pending_tool_rows_by_call_id: dict[str, ToolCall] = {}
            ordered_tool_rows: list[ToolCall] = []
            reasoning_buf = ""
            tokens_since_save = 0
            # Deep-investigation tree accumulated from phase/hypothesis events.
            investigation: dict[str, Any] = {"phases": [], "hypotheses": [], "conclusion": None, "agents": []}

            async def checkpoint() -> None:
                assistant.content = assistant_text
                # Assign fresh copies so SQLAlchemy detects the change on the JSON
                # columns. Re-assigning the SAME mutable object after the first commit
                # is identity-equal and silently dropped (no mutation tracking), which
                # would truncate the activity feed and the deep-investigation tree.
                assistant.activity_json = [dict(s) for s in activity] if activity else None
                assistant.workspace_refs_json = (
                    [dict(w) for w in workspace_artifact_events] if workspace_artifact_events else None
                )
                if deep:
                    assistant.investigation_json = {
                        "phases": [dict(p) for p in investigation.get("phases", [])],
                        "hypotheses": [dict(h) for h in investigation.get("hypotheses", [])],
                        "conclusion": investigation.get("conclusion"),
                        "agents": [dict(a) for a in investigation.get("agents", [])],
                        **({"research": investigation["research"]} if "research" in investigation else {}),
                    }
                await task_db.commit()

            try:
                async for ev in orchestrator.run(history, scope_hint=scope_hint):
                    if ev.type == "token":
                        assistant_text += ev.data["text"]
                        reasoning_buf += ev.data["text"]
                        tokens_since_save += 1
                        if tokens_since_save >= 40:
                            tokens_since_save = 0
                            await checkpoint()
                    elif ev.type == "done":
                        usage["prompt_tokens"] = ev.data.get("prompt_tokens", 0)
                        usage["completion_tokens"] = ev.data.get("completion_tokens", 0)
                        if ev.data.get("content"):
                            assistant_text = ev.data["content"] or assistant_text
                        if ev.data.get("investigation"):
                            # Keep the live event-accumulated tree; just fold in the
                            # research summary the runner reports at the end.
                            investigation["research"] = ev.data["investigation"].get("research")
                        if ev.data.get("tool_routing"):
                            tool_routing = dict(ev.data["tool_routing"])
                    elif ev.type == "routing":
                        tool_routing = dict(ev.data)

                    # Accumulate the deep-investigation structure for persistence.
                    if ev.type == "phase":
                        investigation.setdefault("phases", []).append(ev.data)
                    elif ev.type == "agents":
                        investigation["agents"] = ev.data.get("agents", [])
                    elif ev.type == "hypothesis":
                        investigation.setdefault("hypotheses", []).append(dict(ev.data))
                    elif ev.type == "hypothesis_status":
                        for h in investigation.get("hypotheses", []):
                            if h.get("id") == ev.data.get("id"):
                                h["status"] = ev.data.get("status")
                                h["evidence"] = ev.data.get("evidence", "")
                                break
                    elif ev.type == "conclusion":
                        investigation["conclusion"] = ev.data

                    if ev.type in ("tool_start", "approval_required"):
                        if reasoning_buf.strip():
                            activity.append({"kind": "reasoning", "text": reasoning_buf.strip()})
                            reasoning_buf = ""
                        # The text streamed before a tool call is pre-work narration
                        # (the model's understanding/plan), captured above as a reasoning
                        # step. It must NOT remain in the final answer, so reset the
                        # accumulator — only the post-final-tool answer should persist.
                        assistant_text = ""
                        activity.append(
                            {
                                "kind": "tool",
                                "tool_call_id": ev.data.get("tool_call_id"),
                                "name": ev.data["tool_name"],
                                "args": ev.data.get("arguments", {}),
                                "status": "awaiting_approval"
                                if ev.type == "approval_required"
                                else "running",
                            }
                        )
                        kind = "write" if ev.type == "approval_required" else "read"
                        status = (
                            "awaiting_approval" if ev.type == "approval_required" else "running"
                        )
                        if not ev.data.get("db_tool_call_id"):
                            tc_row = ToolCall(
                                chat_id=chat_id,
                                message_id=assistant_id,
                                tenant_id=tenant_id,
                                tool_name=ev.data["tool_name"],
                                arguments_json=ev.data.get("arguments", {}),
                                subscription_id=settings.azure_subscription_id or None,
                                kind=kind,
                                status=status,
                            )
                            task_db.add(tc_row)
                            ordered_tool_rows.append(tc_row)
                            tc_call_id = str(ev.data.get("tool_call_id") or "")
                            if tc_call_id:
                                pending_tool_rows_by_call_id[tc_call_id] = tc_row
                        task_db.add(
                            AuditLog(
                                tenant_id=tenant_id,
                                actor_id=actor_id,
                                action=f"tool.{ev.type}",
                                target=ev.data["tool_name"],
                                provider=turn_provider,
                                model=turn_model,
                                metadata_json={"chat_id": chat_id},
                            )
                        )
                        await checkpoint()

                    if ev.type == "tool_result":
                        is_tool_error = bool(ev.data.get("is_error"))
                        res_call_id = str(ev.data.get("tool_call_id") or "")
                        matched_tc: ToolCall | None = None
                        if ev.data.get("db_tool_call_id"):
                            matched_tc = await task_db.get(ToolCall, str(ev.data["db_tool_call_id"]))
                        elif res_call_id and res_call_id in pending_tool_rows_by_call_id:
                            matched_tc = pending_tool_rows_by_call_id.pop(res_call_id)
                        else:
                            for cand_tc in reversed(ordered_tool_rows):
                                if cand_tc.status == "running" and cand_tc.tool_name == ev.data.get("tool_name"):
                                    matched_tc = cand_tc
                                    break
                        if matched_tc is not None:
                            matched_tc.status = "failed" if is_tool_error else "succeeded"
                            if ev.data.get("duration_ms") is not None:
                                matched_tc.duration_ms = int(ev.data["duration_ms"])
                            matched_tc.result_json = {
                                "summary": ev.data.get("summary"),
                                "is_error": is_tool_error,
                            }
                        for step in reversed(activity):
                            same_call = (
                                ev.data.get("tool_call_id")
                                and step.get("tool_call_id") == ev.data.get("tool_call_id")
                            )
                            legacy_match = (
                                not ev.data.get("tool_call_id")
                                and step.get("name") == ev.data.get("tool_name")
                                and step.get("status") == "running"
                            )
                            if step.get("kind") == "tool" and (same_call or legacy_match):
                                step["status"] = "error" if is_tool_error else "done"
                                step["summary"] = ev.data.get("summary")
                                step["duration"] = ev.data.get("duration_ms")
                                if ev.data.get("artifacts"):
                                    step["artifacts"] = ev.data["artifacts"]
                                if isinstance(ev.data.get("kql_stats"), dict):
                                    step["kql_stats"] = ev.data["kql_stats"]
                                break
                        task_db.add(
                            AuditLog(
                                tenant_id=tenant_id,
                                actor_id=actor_id,
                                action="tool.result",
                                target=str(ev.data.get("tool_name") or "unknown")[:512],
                                provider=turn_provider,
                                model=turn_model,
                                metadata_json={
                                    "chat_id": chat_id,
                                    "error": is_tool_error,
                                    "duration_ms": ev.data.get("duration_ms"),
                                },
                            )
                        )
                        reasoning_buf = ""
                        await checkpoint()

                    run.emit(ev.type, ev.data)

                # Final, defensive strip of any ReAct protocol leakage and the
                # pre-work understanding/plan preamble before saving.
                from app.agent.tool_protocol import (
                    strip_plan_preamble,
                    strip_react_artifacts,
                )

                cleaned = strip_plan_preamble(strip_react_artifacts(assistant_text))
                if cleaned:
                    assistant_text = cleaned
                # Record how long the whole turn took to process.
                duration_ms = int((_time.perf_counter() - turn_started) * 1000)
                assistant.duration_ms = duration_ms
                await checkpoint()
                task_db.add(
                    Usage(
                        tenant_id=tenant_id,
                        user_id=actor_id,
                        chat_id=chat_id,
                        provider=chat.provider or turn_provider or None,
                        model=fallback_model,
                        prompt_tokens=usage["prompt_tokens"],
                        completion_tokens=usage["completion_tokens"],
                    )
                )
                task_db.add(
                    AuditLog(
                        tenant_id=tenant_id,
                        actor_id=actor_id,
                        action="chat.turn",
                        target=chat_id,
                        provider=turn_provider,
                        model=turn_model,
                        metadata_json={
                            "chat_id": chat_id,
                            "prompt_tokens": usage["prompt_tokens"],
                            "completion_tokens": usage["completion_tokens"],
                            "tool_routing": tool_routing,
                        },
                    )
                )
                await task_db.commit()
                run.emit("saved", {"id": assistant_id, "duration_ms": duration_ms})
            except asyncio.CancelledError:
                # The user stopped the turn (POST /chats/{id}/stop). Persist whatever
                # was produced so far and emit a final `done` so the client closes the
                # stream cleanly with the partial answer, then re-raise so the task is
                # properly marked cancelled.
                logger.info("Turn stopped by user (chat=%s)", chat_id)
                try:
                    from app.agent.tool_protocol import (
                        strip_plan_preamble,
                        strip_react_artifacts,
                    )

                    cleaned = strip_plan_preamble(strip_react_artifacts(assistant_text))
                    if cleaned:
                        assistant_text = cleaned
                    # Close out any tool step still marked "running" so the persisted
                    # activity feed doesn't show a stuck spinner.
                    for step in reversed(activity):
                        if step.get("kind") == "tool" and step.get("status") in ("running", "awaiting_input"):
                            step["status"] = "done"
                            step["summary"] = "Stopped by user"
                            break
                    for cand_tc in ordered_tool_rows:
                        if cand_tc.status == "running":
                            cand_tc.status = "failed"
                            cand_tc.result_json = {"summary": "Stopped by user", "is_error": True}
                    assistant.duration_ms = int((_time.perf_counter() - turn_started) * 1000)
                    # Shield the final persistence from the in-flight cancellation so the
                    # partial answer is committed before the task unwinds.
                    await asyncio.shield(checkpoint())
                except Exception:  # noqa: BLE001 - best-effort save on stop
                    pass
                run.emit("done", {"content": assistant_text, "stopped": True})
                raise
            except Exception as exc:  # noqa: BLE001 - surface + persist the error
                detail = format_error(exc, max_len=1500)
                logger.warning(
                    "Turn failed (provider=%s model=%s): %s",
                    turn_provider,
                    turn_model,
                    detail,
                )
                friendly = (
                    f"⚠️ The model could not complete this response.\n\n**{turn_provider} · "
                    f"{turn_model}** returned an error:\n\n```\n{detail}\n```\n\n"
                    "Try again, or switch models using the picker below."
                )
                try:
                    for cand_tc in ordered_tool_rows:
                        if cand_tc.status == "running":
                            cand_tc.status = "failed"
                            cand_tc.result_json = {"summary": "Turn failed", "is_error": True}
                    assistant.content = (
                        (assistant_text + "\n\n" + friendly)
                        if assistant_text.strip()
                        else friendly
                    )
                    await task_db.commit()
                except Exception:  # noqa: BLE001
                    pass
                run.emit("error", {"message": detail})
            finally:
                # Always release the per-turn MCP client (temp cert file, etc.).
                orchestrator.close()

    if worker_gate is not None:
        async def gated_worker(gated_run: "TurnRun") -> None:
            async with worker_gate:
                await worker(gated_run)

        turn_worker = gated_worker
    else:
        turn_worker = worker

    run = await registry.start(
        chat_id, assistant_id, turn_worker, tenant_id=principal.tenant_id
    )
    return run


@router.post("/{chat_id}/messages/stream")
async def stream_message(
    chat_id: str,
    payload: MessageCreate,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    run = await _start_message_turn(chat_id, payload, principal, db)
    return EventSourceResponse(_sse_from_run(run))


class DeepReviewFleetRequest(BaseModel):
    workspace_ids: list[str] = []
    workload_ids: list[str] = []
    connection_id: str | None = None


async def run_deep_review_workspace(
    *, workspace_id: str, principal: Principal, chat_id: str, connection_id: str | None = None,
) -> dict[str, Any]:
    """Run one durable-batch deep SOC review for a Sentinel workspace."""
    from app.agent.deep_agents import public_catalog
    from app.core.azure_connections import resolve_connection
    from app.core.db import SessionLocal

    agent_ids = [agent["id"] for agent in public_catalog()]
    connection = resolve_connection(connection_id)
    resolved_conn_id = str(connection.get("id")) if connection and connection.get("id") else None

    async with SessionLocal() as db:
        chat = await db.get(Chat, chat_id)
        regenerate = False
        if chat is not None and (chat.tenant_id != principal.tenant_id or chat.user_id != principal.subject):
            return {"ok": False, "chat_id": chat_id, "error": "Deep-review chat ownership mismatch."}
        if chat is None:
            chat = Chat(
                id=chat_id,
                tenant_id=principal.tenant_id,
                user_id=principal.subject,
                title=f"SOC Deep Review: {workspace_id}"[:256],
                provider=_active_provider(),
                model=active_model() or settings.llm_model,
                connection_id=resolved_conn_id,
                thinking_level="deep",
                workspace_id=workspace_id,
            )
            db.add(chat)
            await db.commit()
        else:
            existing_user = (
                await db.execute(
                    select(Message.id)
                    .where(Message.chat_id == chat.id, Message.role == "user")
                    .limit(1)
                )
            ).scalar_one_or_none()
            regenerate = existing_user is not None
        run = await _start_message_turn(
            chat.id,
            MessageCreate(
                content=DEEP_SECURITY_REVIEW_PROMPT,
                thinking_level="deep",
                deep_agents=agent_ids,
                workspace_id=workspace_id,
                connection_id=resolved_conn_id,
                interactive_questions=False,
                regenerate=regenerate,
            ),
            principal,
            db,
            worker_gate=_deep_review_fleet_gate,
        )
        await run.wait()
        assistant = (
            await db.execute(
                select(Message)
                .where(Message.chat_id == chat.id, Message.role == "assistant")
                .order_by(Message.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if assistant is None or not (assistant.content or "").strip():
            return {"ok": False, "chat_id": chat.id, "error": "Deep review produced no assistant result."}
        return {"ok": True, "chat_id": chat_id, "error": ""}


async def run_deep_review_workload(
    *, workload_id: str, principal: Principal, chat_id: str, connection_id: str | None = None,
) -> dict[str, Any]:
    return await run_deep_review_workspace(
        workspace_id=workload_id, principal=principal, chat_id=chat_id, connection_id=connection_id,
    )


@router.post("/deep-reviews/fleet")
async def launch_deep_review_fleet(
    payload: DeepReviewFleetRequest,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Queue one durable multi-specialist SOC deep review per selected Sentinel workspace."""
    from app.core import work_batches

    raw_ids = payload.workspace_ids or payload.workload_ids
    unique_ids = list(dict.fromkeys(wid.strip() for wid in raw_ids if wid.strip()))
    if not unique_ids:
        raise HTTPException(status_code=422, detail="Select at least one Sentinel workspace.")
    if len(unique_ids) > 20:
        raise HTTPException(status_code=422, detail="Deep review supports at most 20 workspaces per launch.")

    items = [
        {
            "item_key": wid,
            "workload_id": wid,
            "workload_name": wid,
            "connection_id": payload.connection_id or "",
        }
        for wid in unique_ids
    ]
    batch, _ = await work_batches.create_batch(
        tenant_id=principal.tenant_id,
        feature="deep_review",
        actor=principal.subject,
        idempotency_key=f"deep-review:{uuid.uuid4()}",
        items=items,
        config={},
        trigger="fleet",
        start_worker=False,
    )

    for item in batch["items"]:
        db.add(Chat(
            id=item["id"],
            tenant_id=principal.tenant_id,
            user_id=principal.subject,
            title=f"SOC Deep Review: {item['workload_name']}"[:256],
            provider=_active_provider(),
            model=active_model() or settings.llm_model,
            connection_id=item["connection_id"] or None,
            thinking_level="deep",
            workspace_id=item["workload_id"],
        ))

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="chats.deep_review_fleet",
            target=batch["id"],
            metadata_json={"workspace_ids": unique_ids},
        )
    )
    await db.commit()
    await work_batches.worker.ensure_running()
    results = [
        {
            "chat_id": item["id"],
            "workspace_id": item["workload_id"],
            "title": f"SOC Deep Review: {item['workload_name']}"[:256],
            "status": "queued",
            "error": None,
        }
        for item in batch["items"]
    ]
    return {"launched": len(results), "chats": results, "batch_id": batch["id"]}

async def _sse_from_run(run) -> Any:
    """Adapt a TurnRun's event stream to sse-starlette frames."""
    async for frame in run.subscribe():
        yield {"event": frame["event"], "data": json.dumps(frame["data"])}


@router.get("/{chat_id}/active")
async def turn_active(
    chat_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Whether an agent turn is currently running for this chat (for reconnect)."""
    from app.agent.turn_runner import registry

    await _get_owned_chat(db, principal, chat_id)
    return {"active": await registry.is_active(chat_id, tenant_id=principal.tenant_id)}


@router.post("/{chat_id}/stop")
async def stop_turn(
    chat_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Stop the in-flight agent turn for this chat.

    The turn runs in a background task decoupled from the SSE connection, so simply
    closing the client stream never stops the work. This cancels that task; the worker
    persists whatever it produced so far and emits a final `done` event. Owner-scoped.
    """
    from app.agent.question_broker import broker as q_broker
    from app.agent.turn_runner import registry

    await _get_owned_chat(db, principal, chat_id)
    q_broker.cancel_for_chat(principal.tenant_id, chat_id)
    stopped = await registry.cancel(chat_id, tenant_id=principal.tenant_id)
    return {"stopped": stopped}


class QuestionRespondRequest(BaseModel):
    action: str = "answer"  # answer | skip_use_default | cancel
    answers: dict[str, Any] = {}
    note: str = ""


@router.get("/{chat_id}/questions/pending")
async def list_pending_questions(
    chat_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Return active mid-turn `ask_user` question cards for this chat (auto-expiring orphaned rows)."""
    from app.agent.question_broker import broker as q_broker, serialize_agent_question
    from app.agent.turn_runner import registry
    from app.models import AgentQuestion

    await _get_owned_chat(db, principal, chat_id)
    is_live = await registry.is_active(chat_id, tenant_id=principal.tenant_id)
    rows = list(
        (
            await db.execute(
                select(AgentQuestion)
                .where(
                    AgentQuestion.tenant_id == principal.tenant_id,
                    AgentQuestion.chat_id == chat_id,
                    AgentQuestion.status == "pending",
                )
                .order_by(AgentQuestion.created_at.asc())
            )
        ).scalars().all()
    )
    out: list[dict[str, Any]] = []
    dirty = False
    for r in rows:
        if not is_live and not q_broker.has_pending_for_chat(principal.tenant_id, chat_id):
            r.status = "cancelled"
            r.summary_receipt = "Turn ended before clarification was answered"
            dirty = True
            continue
        out.append(serialize_agent_question(r))
    if dirty:
        await db.commit()
    return {"questions": out}


@router.post("/{chat_id}/questions/{question_id}/respond")
async def respond_to_question(
    chat_id: str,
    question_id: str,
    payload: QuestionRespondRequest,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Submit an analyst answer, 'skip_use_default', or 'cancel' to a mid-turn `ask_user` card."""
    from datetime import datetime, timezone

    from app.agent.question_broker import (
        broker as q_broker,
        coerce_and_validate_answers,
        compute_default_answers,
        format_decision_receipt,
        sanitize_plain_text,
        serialize_agent_question,
    )
    from app.agent.turn_runner import registry
    from app.models import AgentQuestion

    await _get_owned_chat(db, principal, chat_id)
    action = str(payload.action or "answer").strip().lower()
    if action not in ("answer", "skip_use_default", "cancel"):
        raise HTTPException(status_code=400, detail="Invalid action. Expected 'answer', 'skip_use_default', or 'cancel'.")

    q_row = await db.get(AgentQuestion, question_id)
    if q_row is None or q_row.tenant_id != principal.tenant_id or q_row.chat_id != chat_id:
        raise HTTPException(status_code=404, detail="Clarification prompt not found.")

    resolved_live = q_broker.resolve(
        principal.tenant_id,
        question_id,
        {
            "action": action,
            "answers": payload.answers or {},
            "note": payload.note or "",
            "answered_by": principal.email or principal.subject,
        },
    )
    if action == "cancel" and not resolved_live:
        await registry.cancel(chat_id, tenant_id=principal.tenant_id)

    if resolved_live:
        return {"ok": True, "resumed": "in_flight", "question_id": question_id}

    # Fallback if the background waiter already exited (e.g., after server restart or timeout):
    fields = list(q_row.fields_json or [])
    note = sanitize_plain_text(payload.note or "", max_len=500)
    if q_row.status == "pending":
        if action == "cancel":
            q_row.status = "cancelled"
            q_row.answers_json = {}
        elif action == "skip_use_default":
            q_row.status = "skipped"
            q_row.answers_json = compute_default_answers(fields)
        else:
            q_row.status = "answered"
            q_row.answers_json = coerce_and_validate_answers(fields, payload.answers)
        q_row.analyst_note = note
        q_row.summary_receipt = format_decision_receipt(
            fields, dict(q_row.answers_json or {}), status=q_row.status, note=note
        )
        q_row.answered_by = principal.email or principal.subject
        q_row.answered_at = datetime.now(timezone.utc)
        await db.commit()
        await db.refresh(q_row)

    return {
        "ok": True,
        "resumed": "offline_recorded",
        "continuation_prompt": q_row.summary_receipt,
        "question": serialize_agent_question(q_row),
    }


@router.get("/{chat_id}/stream")
async def reconnect_stream(
    chat_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    """Reconnect to an in-flight turn's SSE stream (replays buffered events first).

    Returns an empty, immediately-closed stream if no turn is running.
    """
    from app.agent.turn_runner import registry

    await _get_owned_chat(db, principal, chat_id)
    run = await registry.get(chat_id, tenant_id=principal.tenant_id)
    if run is None:
        async def _empty():
            if False:  # pragma: no cover - generator with no yields
                yield {}
            return

        return EventSourceResponse(_empty())
    return EventSourceResponse(_sse_from_run(run))


class CommandExec(BaseModel):
    command: str
    confirm: bool = False
    mode: str = "command"  # "command" (shell CLI) | "kql" (Azure Resource Graph query)


@router.post("/{chat_id}/exec/stream")
async def exec_command_stream(
    chat_id: str,
    payload: CommandExec,
    principal: Principal = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """Execute an allowlisted CLI command (or a KQL/Resource-Graph query) on the host,
    bound to the chat's Azure connection identity, streaming output live over SSE.
    Admin only.
    """
    from app.core.app_settings import load_settings
    from app.core.azure_connections import resolve_connection
    from app.exec.command_runner import run_command_stream, run_kql_stream

    chat = await _get_owned_chat(db, principal, chat_id)

    app_settings = load_settings()
    if not app_settings.get("command_execution_enabled", False):
        raise HTTPException(status_code=403, detail="Command execution is disabled.")

    conn = resolve_connection(chat.connection_id)
    mcp_read_only = bool(app_settings.get("mcp_read_only", True))
    read_only = bool(conn.get("read_only", mcp_read_only)) if conn else mcp_read_only

    tenant_id = principal.tenant_id
    actor_id = principal.subject
    command = payload.command
    confirm = payload.confirm
    is_kql = payload.mode == "kql"

    async def _gen():
        exit_code: int | None = None
        had_error = False
        if is_kql:
            runner = run_kql_stream(command, conn)
        else:
            runner = run_command_stream(command, conn, read_only=read_only, confirm=confirm)
        async for ev in runner:
            ev_type = ev.pop("type")
            if ev_type == "exit":
                exit_code = ev.get("code")
            elif ev_type == "error":
                had_error = True
            yield {"event": ev_type, "data": json.dumps(ev)}
        yield {"event": "done", "data": "{}"}
        # Audit the run (best-effort; a fresh session since the request one is closed).
        try:
            async with SessionLocal() as audit_db:
                audit_db.add(
                    AuditLog(
                        tenant_id=tenant_id,
                        actor_id=actor_id,
                        action="command.kql" if is_kql else "command.exec",
                        target=chat_id,
                        metadata_json={
                            "command": command[:500],
                            "exit_code": exit_code,
                            "error": had_error,
                            "connection_id": conn.get("id") if conn else None,
                        },
                    )
                )
                await audit_db.commit()
        except Exception:  # noqa: BLE001 - auditing must never break the response
            logger.exception("Failed to audit command execution")

    return EventSourceResponse(_gen())



