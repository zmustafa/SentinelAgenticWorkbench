"""Unified Incident Workspace Hub service (`app/cases/hub.py`).

Unifies multi-analyst Hunt Chats, saved KQL & multi-language Query Playbooks
(with cross-incident global search & auto-harvesting from chat tool calls),
and SHA-256-verified forensic file/screenshot uploads under a single `Case` spine.
"""
from __future__ import annotations

import hashlib
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from sqlalchemy import Integer, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.cases import store
from app.cohort.service import parse_cohort_upload_bytes
from app.core.security import Principal
from app.models import Case, CaseEvent, Chat, IncidentFile, IncidentQuery, Message, ToolCall
from app.sentinel_mcp.ioc_sweeper import classify_indicator

MAX_INCIDENT_FILE_BYTES = 100 * 1024 * 1024  # 100 MB per upload

ALLOWED_QUERY_LANGUAGES = frozenset({
    "kql",
    "sql",
    "cloudwatch",
    "splunk",
    "sigma",
    "powershell",
    "bash",
    "python",
    "osquery",
    "yara",
    "other",
})

ALLOWED_QUERY_OUTCOMES = frozenset({
    "hit",
    "negative_proof",
    "context",
    "unverified",
})

ALLOWED_FILE_CATEGORIES = frozenset({
    "screenshot",
    "log_export",
    "ioc_list",
    "pcap",
    "malware_sample",
    "report",
    "artifact",
})

INLINE_SAFE_IMAGE_TYPES = frozenset({
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
})

_QUARANTINE_EXTENSIONS = frozenset({
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse",
    ".hta", ".msi", ".ps1", ".psm1", ".jar", ".iso", ".img", ".lnk",
})

_TEXT_PREVIEW_EXTENSIONS = frozenset({
    ".txt", ".log", ".csv", ".tsv", ".json", ".jsonl", ".kql", ".sql",
    ".md", ".yaml", ".yml", ".xml", ".ndjson", ".conf", ".ini",
})

_KQL_TABLE_HEAD_RE = re.compile(
    r"(?:^|\b(?:union|join|lookup)\b(?:\s+kind\s*=\s*\w+)?\s+)([A-Z][A-Za-z0-9_]{2,63})\b",
    re.MULTILINE,
)
_KQL_KEYWORDS_SKIP = frozenset({
    "Project", "Extend", "Where", "Summarize", "Order", "Top", "Take", "Limit",
    "Count", "Distinct", "Parse", "MvExpand", "Evaluate", "Render", "Let",
    "Union", "Join", "Lookup", "Search", "Find", "Print", "Datatable",
    "TimeGenerated", "True", "False",
})

_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def incident_files_root() -> Path:
    override = os.environ.get("SAW_INCIDENT_FILES_DIR", "").strip()
    if override:
        root = Path(override).resolve()
    else:
        root = (Path(__file__).resolve().parents[2] / ".data" / "incident_files").resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _safe_segment(raw: str, fallback: str = "item") -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", (raw or "").strip()).strip("._")
    return (cleaned[:180] or fallback)


def _normalize_query_key(query_text: str) -> str:
    return re.sub(r"\s+", " ", (query_text or "").strip()).lower()


def extract_kql_tables(query_text: str, language: str = "kql") -> list[str]:
    if (language or "kql").lower() != "kql" or not query_text:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for match in _KQL_TABLE_HEAD_RE.finditer(query_text):
        cand = match.group(1)
        if cand in _KQL_KEYWORDS_SKIP or cand.lower() in seen:
            continue
        seen.add(cand.lower())
        found.append(cand)
    return found[:20]


def infer_file_category(filename: str, content_type: str, explicit_category: str | None = None) -> str:
    if explicit_category and explicit_category.strip().lower() in ALLOWED_FILE_CATEGORIES:
        return explicit_category.strip().lower()
    low_name = (filename or "").lower()
    low_ct = (content_type or "").lower()
    if low_ct in INLINE_SAFE_IMAGE_TYPES or low_name.endswith((".png", ".jpg", ".jpeg", ".webp", ".gif")):
        return "screenshot"
    if low_name.endswith((".pcap", ".pcapng", ".cap")):
        return "pcap"
    if low_name.endswith((".csv", ".tsv", ".xlsx")):
        return "ioc_list"
    if low_name.endswith((".log", ".jsonl", ".ndjson", ".evtx")):
        return "log_export"
    if low_name.endswith((".pdf", ".docx", ".html", ".md")):
        return "report"
    ext = Path(low_name).suffix
    if ext in _QUARANTINE_EXTENSIONS:
        return "malware_sample"
    return "artifact"


def query_to_dict(q: IncidentQuery, *, case_title: str = "", sentinel_incident_number: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": q.id,
        "case_id": q.case_id,
        "workspace_id": q.workspace_id or "",
        "title": q.title,
        "description": q.description or "",
        "language": q.language or "kql",
        "query_text": q.query_text or "",
        "origin_chat_id": q.origin_chat_id or "",
        "origin_message_id": q.origin_message_id or "",
        "origin_tool_call_id": q.origin_tool_call_id or "",
        "evidence_snapshot_id": q.evidence_snapshot_id or "",
        "outcome": q.outcome or "unverified",
        "pinned": bool(q.pinned),
        "tags": list(q.tags_json or []),
        "tables_touched": list(q.tables_touched_json or []),
        "last_row_count": q.last_row_count,
        "last_bytes_scanned": q.last_bytes_scanned,
        "last_duration_ms": q.last_duration_ms,
        "sample_rows": list(q.sample_rows_json or []),
        "saved_by": q.saved_by or "",
        "created_at": q.created_at,
        "updated_at": q.updated_at,
    }
    if case_title:
        out["case_title"] = case_title
    if sentinel_incident_number is not None:
        out["sentinel_incident_number"] = sentinel_incident_number
    return out


def file_to_dict(f: IncidentFile) -> dict[str, Any]:
    low_name = (f.filename or "").lower()
    ext = Path(low_name).suffix
    can_inline_image = (
        not f.is_quarantined
        and (f.content_type or "").lower() in INLINE_SAFE_IMAGE_TYPES
    )
    can_text_preview = (
        not f.is_quarantined
        and f.size_bytes <= 2 * 1024 * 1024
        and (ext in _TEXT_PREVIEW_EXTENSIONS or (f.content_type or "").lower().startswith("text/"))
    )
    can_extract_iocs = (
        not f.is_quarantined
        and f.size_bytes <= 25 * 1024 * 1024
        and (
            ext in _TEXT_PREVIEW_EXTENSIONS
            or ext in (".xlsx", ".ps1", ".sh", ".py")
            or (f.content_type or "").lower().startswith("text/")
        )
    )
    return {
        "id": f.id,
        "case_id": f.case_id,
        "filename": f.filename,
        "content_type": f.content_type or "application/octet-stream",
        "size_bytes": f.size_bytes,
        "sha256": f.sha256,
        "category": f.category or "artifact",
        "description": f.description or "",
        "tags": list(f.tags_json or []),
        "extracted_iocs_count": f.extracted_iocs_count or 0,
        "is_quarantined": bool(f.is_quarantined),
        "origin_chat_id": f.origin_chat_id or "",
        "uploaded_by": f.uploaded_by or "",
        "created_at": f.created_at,
        "can_inline_image": can_inline_image,
        "can_text_preview": can_text_preview,
        "can_extract_iocs": can_extract_iocs,
    }


async def get_hub_counts(
    db: AsyncSession,
    tenant_id: str,
    cases: list[Case],
) -> dict[str, dict[str, int]]:
    """Batch-load chat_count, query_count, pinned_query_count, and file_count for cases."""
    if not cases:
        return {}
    case_ids = [c.id for c in cases]
    counts: dict[str, dict[str, int]] = {
        cid: {"chat_count": 0, "query_count": 0, "pinned_query_count": 0, "file_count": 0}
        for cid in case_ids
    }

    chat_rows = (
        await db.execute(
            select(Chat.case_id, Chat.id)
            .where(
                Chat.tenant_id == tenant_id,
                Chat.archived.is_(False),
                Chat.case_id.in_(case_ids),
            )
        )
    ).all()
    chat_sets: dict[str, set[str]] = {cid: set() for cid in case_ids}
    for cid, ch_id in chat_rows:
        if cid in chat_sets:
            chat_sets[cid].add(ch_id)
    for c in cases:
        if c.investigation_chat_id:
            chat_sets[c.id].add(c.investigation_chat_id)
        counts[c.id]["chat_count"] = len(chat_sets[c.id])

    q_rows = (
        await db.execute(
            select(
                IncidentQuery.case_id,
                func.count(IncidentQuery.id),
                func.sum(func.cast(IncidentQuery.pinned, Integer)),
            )
            .where(IncidentQuery.tenant_id == tenant_id, IncidentQuery.case_id.in_(case_ids))
            .group_by(IncidentQuery.case_id)
        )
    ).all()
    for cid, q_total, q_pinned in q_rows:
        if cid in counts:
            counts[cid]["query_count"] = int(q_total or 0)
            counts[cid]["pinned_query_count"] = int(q_pinned or 0)

    f_rows = (
        await db.execute(
            select(IncidentFile.case_id, func.count(IncidentFile.id))
            .where(IncidentFile.tenant_id == tenant_id, IncidentFile.case_id.in_(case_ids))
            .group_by(IncidentFile.case_id)
        )
    ).all()
    for cid, f_total in f_rows:
        if cid in counts:
            counts[cid]["file_count"] = int(f_total or 0)

    return counts


# --------------------------------------------------------------------------- Hunt Chat Linking & Query Harvesting


async def harvest_chat_queries_to_case(
    db: AsyncSession,
    *,
    tenant_id: str,
    case: Case,
    chat: Chat,
    actor: str,
) -> list[IncidentQuery]:
    """Extract executed KQL / telemetry queries from a Chat's messages & ToolCalls into IncidentQuery."""
    existing_rows = (
        await db.execute(
            select(IncidentQuery.query_text).where(
                IncidentQuery.tenant_id == tenant_id,
                IncidentQuery.case_id == case.id,
            )
        )
    ).scalars().all()
    seen_keys = {_normalize_query_key(txt) for txt in existing_rows if txt}

    msgs = (
        await db.execute(
            select(Message)
            .where(Message.chat_id == chat.id)
            .order_by(Message.created_at.asc())
        )
    ).scalars().all()

    harvested: list[IncidentQuery] = []
    for msg in msgs:
        for step in msg.activity_json or []:
            if not isinstance(step, dict) or step.get("kind") != "tool":
                continue
            tool_name = str(step.get("name") or "")
            args = step.get("args") if isinstance(step.get("args"), dict) else {}
            kql_text = str(args.get("kql") or args.get("query") or "").strip()
            if not kql_text or len(kql_text) < 8:
                continue
            norm = _normalize_query_key(kql_text)
            if norm in seen_keys:
                continue
            seen_keys.add(norm)

            stats = step.get("kql_stats") if isinstance(step.get("kql_stats"), dict) else {}
            row_count = stats.get("row_count")
            if row_count is None and isinstance(step.get("summary"), str):
                m_rc = re.search(r"\b(\d+)\s+row", step["summary"], re.IGNORECASE)
                if m_rc:
                    row_count = int(m_rc.group(1))
            outcome = "unverified"
            if isinstance(row_count, int):
                outcome = "hit" if row_count > 0 else "negative_proof"

            tables = extract_kql_tables(kql_text, "kql")
            title_prefix = tables[0] if tables else (tool_name or "KQL")
            first_line = kql_text.splitlines()[0].strip()[:80]
            q_row = IncidentQuery(
                tenant_id=tenant_id,
                case_id=case.id,
                workspace_id=str(args.get("workspace_id") or chat.workspace_id or case.workspace_id or "") or None,
                title=f"{title_prefix}: {first_line}"[:256],
                description=f"Auto-harvested from hunt chat '{chat.title}'.",
                language="kql",
                query_text=kql_text,
                origin_chat_id=chat.id,
                origin_message_id=msg.id,
                outcome=outcome,
                pinned=outcome == "hit",
                tags_json=["auto-harvested", *(tables[:3])],
                tables_touched_json=tables,
                last_row_count=int(row_count) if isinstance(row_count, int) else None,
                last_bytes_scanned=int(stats["bytes_scanned"]) if isinstance(stats.get("bytes_scanned"), (int, float)) else None,
                last_duration_ms=int(float(step["duration"]) * 1000) if isinstance(step.get("duration"), (int, float)) else None,
                saved_by=actor,
            )
            db.add(q_row)
            harvested.append(q_row)

    # Also check ToolCall table in case any tool call wasn't mirrored in activity_json
    tc_rows = (
        await db.execute(
            select(ToolCall)
            .where(ToolCall.tenant_id == tenant_id, ToolCall.chat_id == chat.id)
            .order_by(ToolCall.created_at.asc())
        )
    ).scalars().all()
    for tc in tc_rows:
        args = tc.arguments_json if isinstance(tc.arguments_json, dict) else {}
        kql_text = str(args.get("kql") or args.get("query") or "").strip()
        if not kql_text or len(kql_text) < 8:
            continue
        norm = _normalize_query_key(kql_text)
        if norm in seen_keys:
            continue
        seen_keys.add(norm)
        res = tc.result_json if isinstance(tc.result_json, dict) else {}
        row_count = res.get("row_count")
        outcome = "hit" if isinstance(row_count, int) and row_count > 0 else (
            "negative_proof" if isinstance(row_count, int) and row_count == 0 else "unverified"
        )
        tables = extract_kql_tables(kql_text, "kql")
        sample_rows = list(res.get("rows") or [])[:5] if isinstance(res.get("rows"), list) else []
        title_prefix = tables[0] if tables else (tc.tool_name or "KQL")
        q_row = IncidentQuery(
            tenant_id=tenant_id,
            case_id=case.id,
            workspace_id=str(args.get("workspace_id") or chat.workspace_id or case.workspace_id or "") or None,
            title=f"{title_prefix}: {kql_text.splitlines()[0].strip()[:80]}"[:256],
            description=f"Auto-harvested from hunt chat '{chat.title}'.",
            language="kql",
            query_text=kql_text,
            origin_chat_id=chat.id,
            origin_tool_call_id=tc.id,
            outcome=outcome,
            pinned=outcome == "hit",
            tags_json=["auto-harvested", *(tables[:3])],
            tables_touched_json=tables,
            last_row_count=int(row_count) if isinstance(row_count, int) else None,
            last_bytes_scanned=int(res["bytes_scanned"]) if isinstance(res.get("bytes_scanned"), (int, float)) else None,
            last_duration_ms=tc.duration_ms,
            sample_rows_json=sample_rows,
            saved_by=actor,
        )
        db.add(q_row)
        harvested.append(q_row)

    return harvested


async def list_case_chats(
    db: AsyncSession,
    tenant_id: str,
    case: Case,
) -> list[dict[str, Any]]:
    """Return all Hunt Chats attached to an Incident Workspace across all analysts in the tenant."""
    conds = [Chat.case_id == case.id]
    if case.investigation_chat_id:
        conds.append(Chat.id == case.investigation_chat_id)
    chats = (
        await db.execute(
            select(Chat)
            .where(
                Chat.tenant_id == tenant_id,
                Chat.archived.is_(False),
                or_(*conds),
            )
            .order_by(Chat.created_at.desc())
        )
    ).scalars().all()
    if not chats:
        return []

    chat_ids = [c.id for c in chats]
    msgs = (
        await db.execute(
            select(Message)
            .where(Message.chat_id.in_(chat_ids))
            .order_by(Message.created_at.asc())
        )
    ).scalars().all()
    msgs_by_chat: dict[str, list[Message]] = {cid: [] for cid in chat_ids}
    for m in msgs:
        if m.chat_id in msgs_by_chat:
            msgs_by_chat[m.chat_id].append(m)

    out: list[dict[str, Any]] = []
    for ch in chats:
        ch_msgs = msgs_by_chat.get(ch.id, [])
        kql_runs = 0
        last_assistant = ""
        last_at = ch.created_at
        for m in ch_msgs:
            last_at = m.created_at or last_at
            if m.role == "assistant" and (m.content or "").strip():
                last_assistant = m.content.strip()
            for step in m.activity_json or []:
                if isinstance(step, dict) and step.get("kind") == "tool":
                    args = step.get("args") if isinstance(step.get("args"), dict) else {}
                    if args.get("kql") or args.get("query") or "kql" in str(step.get("name") or "").lower():
                        kql_runs += 1
        out.append({
            "id": ch.id,
            "title": ch.title,
            "analyst": ch.user_id,
            "provider": ch.provider or "",
            "model": ch.model or "",
            "workspace_id": ch.workspace_id or "",
            "incident_ref": ch.incident_ref or "",
            "thinking_level": ch.thinking_level or "normal",
            "message_count": len(ch_msgs),
            "kql_query_count": kql_runs,
            "latest_finding_preview": last_assistant[:320] if last_assistant else "",
            "is_primary": ch.id == case.investigation_chat_id,
            "created_at": ch.created_at,
            "last_activity_at": last_at,
        })
    out.sort(key=lambda item: item["last_activity_at"] or item["created_at"], reverse=True)
    return out


async def get_case_chat_transcript(
    db: AsyncSession,
    tenant_id: str,
    case: Case,
    chat_id: str,
) -> dict[str, Any]:
    """Read-only shared transcript view so SOC teammates can inspect any chat linked to the Incident."""
    chat = (
        await db.execute(
            select(Chat).where(
                Chat.id == chat_id,
                Chat.tenant_id == tenant_id,
                or_(Chat.case_id == case.id, Chat.id == case.investigation_chat_id),
            )
        )
    ).scalar_one_or_none()
    if chat is None:
        raise HTTPException(status_code=404, detail="Linked chat not found on this incident.")

    msgs = (
        await db.execute(
            select(Message)
            .where(Message.chat_id == chat.id)
            .order_by(Message.created_at.asc())
        )
    ).scalars().all()
    return {
        "chat": {
            "id": chat.id,
            "title": chat.title,
            "analyst": chat.user_id,
            "provider": chat.provider or "",
            "model": chat.model or "",
            "workspace_id": chat.workspace_id or "",
            "created_at": chat.created_at,
        },
        "messages": [
            {
                "id": m.id,
                "role": m.role,
                "content": m.content or "",
                "activity": m.activity_json or [],
                "model": m.model or "",
                "created_at": m.created_at,
            }
            for m in msgs
        ],
    }


async def link_chat_to_case(
    db: AsyncSession,
    *,
    tenant_id: str,
    case: Case,
    chat_id: str,
    actor: str,
    auto_harvest_queries: bool = True,
) -> dict[str, Any]:
    chat = (
        await db.execute(
            select(Chat).where(Chat.id == chat_id, Chat.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    if chat is None:
        raise HTTPException(status_code=404, detail="Chat not found.")

    already_linked = chat.case_id == case.id
    chat.case_id = case.id
    if not chat.workspace_id and case.workspace_id:
        chat.workspace_id = case.workspace_id
    if not chat.incident_ref:
        chat.incident_ref = (
            f"INC-{case.sentinel_incident_number}"
            if case.sentinel_incident_number
            else f"CASE-{case.id[:8]}"
        )
    if not case.investigation_chat_id:
        case.investigation_chat_id = chat.id
    if not case.workspace_id and chat.workspace_id:
        case.workspace_id = chat.workspace_id
    case.updated_at = _now()

    harvested: list[IncidentQuery] = []
    if auto_harvest_queries:
        harvested = await harvest_chat_queries_to_case(
            db, tenant_id=tenant_id, case=case, chat=chat, actor=actor
        )

    if not already_linked or harvested:
        db.add(
            CaseEvent(
                tenant_id=tenant_id,
                case_id=case.id,
                kind="attach",
                actor=actor,
                message=(
                    f"Attached hunt chat '{chat.title}'"
                    + (f" and harvested {len(harvested)} query(ies)." if harvested else ".")
                ),
                payload_json={
                    "chat_id": chat.id,
                    "chat_title": chat.title,
                    "harvested_queries": len(harvested),
                },
            )
        )
    await db.commit()
    return {
        "ok": True,
        "case_id": case.id,
        "chat_id": chat.id,
        "chat_title": chat.title,
        "harvested_queries": len(harvested),
    }


async def unlink_chat_from_case(
    db: AsyncSession,
    *,
    tenant_id: str,
    case: Case,
    chat_id: str,
    actor: str,
) -> dict[str, Any]:
    chat = (
        await db.execute(
            select(Chat).where(Chat.id == chat_id, Chat.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    if chat is None:
        raise HTTPException(status_code=404, detail="Chat not found.")
    if chat.case_id == case.id:
        chat.case_id = None
    if case.investigation_chat_id == chat.id:
        other = (
            await db.execute(
                select(Chat.id)
                .where(
                    Chat.tenant_id == tenant_id,
                    Chat.case_id == case.id,
                    Chat.id != chat.id,
                    Chat.archived.is_(False),
                )
                .order_by(Chat.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        case.investigation_chat_id = other
    case.updated_at = _now()
    db.add(
        CaseEvent(
            tenant_id=tenant_id,
            case_id=case.id,
            kind="note",
            actor=actor,
            message=f"Detached hunt chat '{chat.title}'.",
            payload_json={"chat_id": chat.id},
        )
    )
    await db.commit()
    return {"ok": True, "unlinked": True, "chat_id": chat.id}


async def create_case_from_chat(
    db: AsyncSession,
    *,
    principal: Principal,
    chat_id: str,
    title: str | None = None,
    summary: str | None = None,
    severity: str = "warning",
    auto_harvest_queries: bool = True,
) -> tuple[Case, int]:
    """Promote an ad-hoc Hunt Chat into a collaborative Incident Workspace in one click."""
    tenant_id = principal.tenant_id
    actor = principal.email or principal.subject or ""
    chat = (
        await db.execute(
            select(Chat).where(Chat.id == chat_id, Chat.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    if chat is None:
        raise HTTPException(status_code=404, detail="Chat not found.")

    if chat.case_id:
        existing = await store.get_case(db, tenant_id, chat.case_id)
        if existing is not None:
            harvested = (
                await harvest_chat_queries_to_case(
                    db, tenant_id=tenant_id, case=existing, chat=chat, actor=actor
                )
                if auto_harvest_queries
                else []
            )
            if harvested:
                await db.commit()
            return existing, len(harvested)

    msgs = (
        await db.execute(
            select(Message)
            .where(Message.chat_id == chat.id)
            .order_by(Message.created_at.asc())
        )
    ).scalars().all()

    derived_summary = (summary or "").strip()
    if not derived_summary:
        assistant_msgs = [m.content.strip() for m in msgs if m.role == "assistant" and (m.content or "").strip()]
        user_msgs = [m.content.strip() for m in msgs if m.role == "user" and (m.content or "").strip()]
        if assistant_msgs:
            derived_summary = assistant_msgs[-1][:1200]
        elif user_msgs:
            derived_summary = user_msgs[0][:600]

    # Auto-extract strong IOCs mentioned in user/assistant turns using prose-safe extractor
    combined_text = "\n".join((m.content or "")[:4000] for m in msgs[-10:])
    iocs: list[dict[str, Any]] = []
    detected_inc_num: int | None = None
    if combined_text.strip():
        from app.warroom.orchestrator import extract_seed_iocs

        extracted_list, detected_inc_num = extract_seed_iocs(combined_text)
        for item in extracted_list[:40]:
            iocs.append({
                "value": item["value"],
                "type": item["type"],
                "source": f"chat:{chat.id[:8]}",
            })

    inc_num: int | None = detected_inc_num
    if chat.incident_ref:
        m_num = re.search(r"(\d+)", chat.incident_ref)
        if m_num:
            inc_num = int(m_num.group(1))

    eff_title = (title or "").strip() or (
        chat.title if chat.title and chat.title != "New Chat" else "Incident Investigation"
    )
    case = await store.create_case(
        db,
        tenant_id=tenant_id,
        actor=actor,
        title=eff_title,
        summary=derived_summary,
        severity=severity or "warning",
        workspace_id=chat.workspace_id,
        connection_id=chat.connection_id,
        sentinel_incident_number=inc_num,
        iocs_json=iocs,
        investigation_chat_id=chat.id,
        assignee=actor,
    )
    case.status = "investigating"
    chat.case_id = case.id
    if not chat.incident_ref:
        chat.incident_ref = f"CASE-{case.id[:8]}"

    harvested_rows: list[IncidentQuery] = []
    if auto_harvest_queries:
        harvested_rows = await harvest_chat_queries_to_case(
            db, tenant_id=tenant_id, case=case, chat=chat, actor=actor
        )
    await db.commit()
    await db.refresh(case)
    return case, len(harvested_rows)


# --------------------------------------------------------------------------- Saved Query Playbook & Global Vault


async def list_case_queries(
    db: AsyncSession,
    tenant_id: str,
    case_id: str,
    *,
    language: str | None = None,
    outcome: str | None = None,
    q: str | None = None,
) -> list[dict[str, Any]]:
    stmt = select(IncidentQuery).where(
        IncidentQuery.tenant_id == tenant_id,
        IncidentQuery.case_id == case_id,
    )
    if language:
        stmt = stmt.where(IncidentQuery.language == language.strip().lower())
    if outcome:
        stmt = stmt.where(IncidentQuery.outcome == outcome.strip().lower())
    stmt = stmt.order_by(IncidentQuery.pinned.desc(), IncidentQuery.created_at.desc())
    rows = list((await db.execute(stmt)).scalars().all())
    if q and q.strip():
        needle = q.strip().lower()
        rows = [
            r for r in rows
            if needle in (r.title or "").lower()
            or needle in (r.description or "").lower()
            or needle in (r.query_text or "").lower()
            or any(needle in str(t).lower() for t in (r.tags_json or []))
            or any(needle in str(tb).lower() for tb in (r.tables_touched_json or []))
        ]
    return [query_to_dict(r) for r in rows]


async def search_all_incident_queries(
    db: AsyncSession,
    tenant_id: str,
    *,
    q: str | None = None,
    language: str | None = None,
    table: str | None = None,
    outcome: str | None = None,
    workspace_id: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Cross-incident SOC Query Vault search so analysts can reuse proven queries across cases."""
    stmt = (
        select(IncidentQuery, Case.title, Case.sentinel_incident_number)
        .join(Case, Case.id == IncidentQuery.case_id)
        .where(
            IncidentQuery.tenant_id == tenant_id,
            Case.tenant_id == tenant_id,
            Case.deleted_at.is_(None),
        )
    )
    if language:
        stmt = stmt.where(IncidentQuery.language == language.strip().lower())
    if outcome:
        stmt = stmt.where(IncidentQuery.outcome == outcome.strip().lower())
    if workspace_id:
        stmt = stmt.where(
            or_(IncidentQuery.workspace_id == workspace_id, Case.workspace_id == workspace_id)
        )
    stmt = stmt.order_by(IncidentQuery.pinned.desc(), IncidentQuery.created_at.desc()).limit(max(1, min(limit, 300)))
    pairs = (await db.execute(stmt)).all()

    out: list[dict[str, Any]] = []
    needle = (q or "").strip().lower()
    table_needle = (table or "").strip().lower()
    for q_row, c_title, inc_num in pairs:
        if table_needle and not any(table_needle == str(tb).lower() for tb in (q_row.tables_touched_json or [])):
            continue
        if needle:
            hay = " ".join([
                q_row.title or "",
                q_row.description or "",
                q_row.query_text or "",
                c_title or "",
                " ".join(str(t) for t in (q_row.tags_json or [])),
                " ".join(str(tb) for tb in (q_row.tables_touched_json or [])),
            ]).lower()
            if needle not in hay:
                continue
        out.append(query_to_dict(q_row, case_title=c_title or "", sentinel_incident_number=inc_num))
    return out


async def create_case_query(
    db: AsyncSession,
    *,
    tenant_id: str,
    case: Case,
    actor: str,
    title: str | None,
    query_text: str,
    language: str = "kql",
    description: str | None = None,
    outcome: str = "unverified",
    pinned: bool = False,
    tags: list[str] | None = None,
    tables_touched: list[str] | None = None,
    workspace_id: str | None = None,
    origin_chat_id: str | None = None,
    origin_message_id: str | None = None,
    origin_tool_call_id: str | None = None,
    evidence_snapshot_id: str | None = None,
    last_row_count: int | None = None,
    last_bytes_scanned: int | None = None,
    last_duration_ms: int | None = None,
    sample_rows: list[dict[str, Any]] | None = None,
) -> IncidentQuery:
    clean_query = (query_text or "").strip()
    if not clean_query:
        raise HTTPException(status_code=400, detail="Query text is required.")

    lang = (language or "kql").strip().lower()
    if lang not in ALLOWED_QUERY_LANGUAGES:
        lang = "other"

    eff_outcome = (outcome or "unverified").strip().lower()
    if eff_outcome not in ALLOWED_QUERY_OUTCOMES:
        eff_outcome = "unverified"
    if eff_outcome == "unverified" and isinstance(last_row_count, int):
        eff_outcome = "hit" if last_row_count > 0 else "negative_proof"

    eff_tables = list(dict.fromkeys(tables_touched or extract_kql_tables(clean_query, lang)))
    eff_title = (title or "").strip()
    if not eff_title:
        prefix = eff_tables[0] if eff_tables else lang.upper()
        eff_title = f"{prefix}: {clean_query.splitlines()[0].strip()[:80]}"

    row = IncidentQuery(
        tenant_id=tenant_id,
        case_id=case.id,
        workspace_id=(workspace_id or case.workspace_id or "").strip() or None,
        title=eff_title[:256],
        description=(description or "").strip() or None,
        language=lang,
        query_text=clean_query,
        origin_chat_id=origin_chat_id or None,
        origin_message_id=origin_message_id or None,
        origin_tool_call_id=origin_tool_call_id or None,
        evidence_snapshot_id=evidence_snapshot_id or None,
        outcome=eff_outcome,
        pinned=bool(pinned),
        tags_json=list(dict.fromkeys(str(t).strip() for t in (tags or []) if str(t).strip())),
        tables_touched_json=eff_tables,
        last_row_count=last_row_count,
        last_bytes_scanned=last_bytes_scanned,
        last_duration_ms=last_duration_ms,
        sample_rows_json=list(sample_rows or [])[:20],
        saved_by=actor,
    )
    db.add(row)
    case.updated_at = _now()
    await db.flush()
    db.add(
        CaseEvent(
            tenant_id=tenant_id,
            case_id=case.id,
            kind="query",
            actor=actor,
            message=f"Saved {lang.upper()} query '{row.title}' ({eff_outcome}).",
            payload_json={
                "query_id": row.id,
                "language": lang,
                "outcome": eff_outcome,
                "tables_touched": eff_tables,
                "origin_chat_id": origin_chat_id or "",
            },
        )
    )
    await db.commit()
    await db.refresh(row)
    return row


async def update_case_query(
    db: AsyncSession,
    *,
    tenant_id: str,
    case: Case,
    query_id: str,
    fields: dict[str, Any],
) -> IncidentQuery:
    row = (
        await db.execute(
            select(IncidentQuery).where(
                IncidentQuery.id == query_id,
                IncidentQuery.tenant_id == tenant_id,
                IncidentQuery.case_id == case.id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Saved query not found.")

    if "title" in fields and fields["title"] is not None and str(fields["title"]).strip():
        row.title = str(fields["title"]).strip()[:256]
    if "description" in fields and fields["description"] is not None:
        row.description = str(fields["description"]).strip() or None
    if "language" in fields and fields["language"] is not None:
        lang = str(fields["language"]).strip().lower()
        row.language = lang if lang in ALLOWED_QUERY_LANGUAGES else "other"
    if "query_text" in fields and fields["query_text"] is not None and str(fields["query_text"]).strip():
        row.query_text = str(fields["query_text"]).strip()
        if "tables_touched" not in fields:
            row.tables_touched_json = extract_kql_tables(row.query_text, row.language)
    if "outcome" in fields and fields["outcome"] is not None:
        oc = str(fields["outcome"]).strip().lower()
        if oc in ALLOWED_QUERY_OUTCOMES:
            row.outcome = oc
    if "pinned" in fields and fields["pinned"] is not None:
        row.pinned = bool(fields["pinned"])
    if "tags" in fields and isinstance(fields["tags"], list):
        row.tags_json = list(dict.fromkeys(str(t).strip() for t in fields["tags"] if str(t).strip()))
    if "tables_touched" in fields and isinstance(fields["tables_touched"], list):
        row.tables_touched_json = list(dict.fromkeys(str(t).strip() for t in fields["tables_touched"] if str(t).strip()))
    if "evidence_snapshot_id" in fields and fields["evidence_snapshot_id"] is not None:
        row.evidence_snapshot_id = str(fields["evidence_snapshot_id"]).strip() or None
    if "last_row_count" in fields and fields["last_row_count"] is not None:
        row.last_row_count = int(fields["last_row_count"])
    if "last_bytes_scanned" in fields and fields["last_bytes_scanned"] is not None:
        row.last_bytes_scanned = int(fields["last_bytes_scanned"])
    if "last_duration_ms" in fields and fields["last_duration_ms"] is not None:
        row.last_duration_ms = int(fields["last_duration_ms"])
    if "sample_rows" in fields and isinstance(fields["sample_rows"], list):
        row.sample_rows_json = fields["sample_rows"][:20]

    row.updated_at = _now()
    case.updated_at = _now()
    await db.commit()
    await db.refresh(row)
    return row


async def delete_case_query(
    db: AsyncSession,
    *,
    tenant_id: str,
    case: Case,
    query_id: str,
    actor: str,
) -> None:
    row = (
        await db.execute(
            select(IncidentQuery).where(
                IncidentQuery.id == query_id,
                IncidentQuery.tenant_id == tenant_id,
                IncidentQuery.case_id == case.id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Saved query not found.")
    q_title = row.title
    await db.delete(row)
    case.updated_at = _now()
    db.add(
        CaseEvent(
            tenant_id=tenant_id,
            case_id=case.id,
            kind="note",
            actor=actor,
            message=f"Removed saved query '{q_title}'.",
            payload_json={"query_id": query_id},
        )
    )
    await db.commit()


# --------------------------------------------------------------------------- Forensic File & Screenshot Vault


def resolve_incident_file_disk_path(file_row: IncidentFile) -> Path:
    root = incident_files_root()
    candidate = (root / file_row.storage_relpath).resolve()
    if not candidate.is_relative_to(root):
        raise HTTPException(status_code=400, detail="Invalid artifact storage path.")
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="Artifact file missing from storage.")
    return candidate


async def upload_case_file(
    db: AsyncSession,
    *,
    tenant_id: str,
    case: Case,
    actor: str,
    filename: str,
    content_type: str,
    data: bytes,
    category: str | None = None,
    description: str | None = None,
    tags: list[str] | None = None,
    origin_chat_id: str | None = None,
    auto_extract_iocs: bool = False,
) -> tuple[IncidentFile, list[str]]:
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    safe_name = _safe_segment(Path(filename or "artifact.bin").name, "artifact.bin")
    sha256_hex = hashlib.sha256(data).hexdigest()
    file_id = str(uuid.uuid4())
    eff_category = infer_file_category(safe_name, content_type, category)
    ext = Path(safe_name).suffix.lower()
    quarantined = eff_category == "malware_sample" or ext in _QUARANTINE_EXTENSIONS

    root = incident_files_root()
    rel_dir = Path(_safe_segment(tenant_id, "default")) / _safe_segment(case.id, "case")
    abs_dir = (root / rel_dir).resolve()
    if not abs_dir.is_relative_to(root):
        raise HTTPException(status_code=400, detail="Invalid tenant or case path.")
    abs_dir.mkdir(parents=True, exist_ok=True)

    disk_name = f"{file_id}_{safe_name}"
    abs_path = (abs_dir / disk_name).resolve()
    if not abs_path.is_relative_to(root):
        raise HTTPException(status_code=400, detail="Invalid destination path.")
    abs_path.write_bytes(data)

    rel_str = str(rel_dir / disk_name).replace("\\", "/")
    row = IncidentFile(
        id=file_id,
        tenant_id=tenant_id,
        case_id=case.id,
        filename=safe_name,
        content_type=(content_type or "application/octet-stream")[:128],
        size_bytes=len(data),
        sha256=sha256_hex,
        storage_relpath=rel_str,
        category=eff_category,
        description=(description or "").strip() or None,
        tags_json=list(dict.fromkeys(str(t).strip() for t in (tags or []) if str(t).strip())),
        is_quarantined=quarantined,
        origin_chat_id=origin_chat_id or None,
        uploaded_by=actor,
    )
    db.add(row)
    case.updated_at = _now()
    await db.flush()

    extracted_iocs: list[str] = []
    if auto_extract_iocs and not quarantined:
        extracted_iocs = _merge_extracted_iocs_into_case(case, safe_name, data, source_label=f"file:{safe_name}")
        row.extracted_iocs_count = len(extracted_iocs)

    db.add(
        CaseEvent(
            tenant_id=tenant_id,
            case_id=case.id,
            kind="file",
            actor=actor,
            message=(
                f"Uploaded {eff_category} '{safe_name}' ({len(data):,} bytes, SHA-256 {sha256_hex[:12]}…)"
                + (f" and extracted {len(extracted_iocs)} IOC(s)." if extracted_iocs else ".")
            ),
            payload_json={
                "file_id": row.id,
                "filename": safe_name,
                "size_bytes": len(data),
                "sha256": sha256_hex,
                "category": eff_category,
                "extracted_iocs_count": len(extracted_iocs),
            },
        )
    )
    await db.commit()
    await db.refresh(row)
    return row, extracted_iocs


def _merge_extracted_iocs_into_case(
    case: Case,
    filename: str,
    data: bytes,
    *,
    source_label: str,
) -> list[str]:
    low = filename.lower()
    indicators: list[str] = []
    if low.endswith((".csv", ".tsv", ".xlsx", ".list", ".txt")):
        try:
            parsed = parse_cohort_upload_bytes(filename, data)
            indicators = list(parsed.get("indicators") or [])
        except HTTPException:
            indicators = []
    else:
        from app.warroom.orchestrator import extract_seed_iocs

        prose_iocs, _ = extract_seed_iocs(data.decode("utf-8", errors="ignore"))
        indicators = [item["value"] for item in prose_iocs]
    if not indicators:
        return []

    existing_iocs = list(case.iocs_json or [])
    seen_vals = {
        str(item.get("value") if isinstance(item, dict) else item).strip().lower()
        for item in existing_iocs
        if item
    }
    added: list[str] = []
    for ind in indicators[:200]:
        clean_val, itype = classify_indicator(ind)
        if not clean_val or clean_val.lower() in seen_vals:
            continue
        seen_vals.add(clean_val.lower())
        existing_iocs.append({"value": clean_val, "type": itype, "source": source_label})
        added.append(clean_val)
    if added:
        case.iocs_json = existing_iocs
    return added


async def list_case_files(
    db: AsyncSession,
    tenant_id: str,
    case_id: str,
) -> list[dict[str, Any]]:
    rows = (
        await db.execute(
            select(IncidentFile)
            .where(IncidentFile.tenant_id == tenant_id, IncidentFile.case_id == case_id)
            .order_by(IncidentFile.created_at.desc())
        )
    ).scalars().all()
    return [file_to_dict(r) for r in rows]


async def get_case_file_row(
    db: AsyncSession,
    tenant_id: str,
    case_id: str,
    file_id: str,
) -> IncidentFile:
    row = (
        await db.execute(
            select(IncidentFile).where(
                IncidentFile.id == file_id,
                IncidentFile.tenant_id == tenant_id,
                IncidentFile.case_id == case_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Incident file not found.")
    return row


async def extract_iocs_from_existing_file(
    db: AsyncSession,
    *,
    tenant_id: str,
    case: Case,
    file_id: str,
    actor: str,
) -> dict[str, Any]:
    row = await get_case_file_row(db, tenant_id, case.id, file_id)
    if row.is_quarantined:
        raise HTTPException(status_code=400, detail="Quarantined files cannot be parsed inline.")
    disk_path = resolve_incident_file_disk_path(row)
    data = disk_path.read_bytes()
    if hashlib.sha256(data).hexdigest() != row.sha256:
        raise HTTPException(status_code=409, detail="SHA-256 integrity mismatch on stored artifact.")
    added = _merge_extracted_iocs_into_case(case, row.filename, data, source_label=f"file:{row.filename}")
    row.extracted_iocs_count = (row.extracted_iocs_count or 0) + len(added)
    case.updated_at = _now()
    if added:
        db.add(
            CaseEvent(
                tenant_id=tenant_id,
                case_id=case.id,
                kind="attach",
                actor=actor,
                message=f"Extracted {len(added)} new IOC(s) from '{row.filename}'.",
                payload_json={"file_id": row.id, "added_iocs": added[:30]},
            )
        )
    await db.commit()
    await db.refresh(case)
    return {
        "file_id": row.id,
        "added_count": len(added),
        "added_iocs": added,
        "total_case_iocs": len(case.iocs_json or []),
    }


async def delete_case_file(
    db: AsyncSession,
    *,
    tenant_id: str,
    case: Case,
    file_id: str,
    actor: str,
) -> None:
    row = await get_case_file_row(db, tenant_id, case.id, file_id)
    fname = row.filename
    sha = row.sha256
    try:
        disk_path = resolve_incident_file_disk_path(row)
        disk_path.unlink(missing_ok=True)
    except HTTPException:
        pass
    await db.delete(row)
    case.updated_at = _now()
    db.add(
        CaseEvent(
            tenant_id=tenant_id,
            case_id=case.id,
            kind="note",
            actor=actor,
            message=f"Deleted uploaded file '{fname}' (SHA-256 {sha[:12]}…).",
            payload_json={"file_id": file_id, "filename": fname, "sha256": sha},
        )
    )
    await db.commit()


# --------------------------------------------------------------------------- Shared Incident AI Context Briefing


async def build_incident_chat_briefing(
    db: AsyncSession,
    tenant_id: str,
    case_id: str,
) -> str:
    """Build a compact (<350 token) Incident Workspace briefing for linked AI Hunt Chats."""
    case = await store.get_case(db, tenant_id, case_id)
    if case is None:
        return ""

    lines: list[str] = [
        f"Linked Incident Workspace: '{case.title}' (ID: {case.id[:8]}, status: {case.status}, severity: {case.severity}"
        + (f", Sentinel Incident #{case.sentinel_incident_number}" if case.sentinel_incident_number else "")
        + ").",
    ]
    if case.summary:
        lines.append(f"Incident Summary: {case.summary[:320]}")

    ioc_vals: list[str] = []
    for item in (case.iocs_json or [])[:15]:
        if isinstance(item, dict) and item.get("value"):
            ioc_vals.append(f"{item['value']} ({item.get('type', 'ioc')})")
        elif isinstance(item, str):
            ioc_vals.append(item)
    if ioc_vals:
        lines.append(f"Confirmed Incident IOCs/Entities: {', '.join(ioc_vals)}.")

    saved_qs = (
        await db.execute(
            select(IncidentQuery)
            .where(IncidentQuery.tenant_id == tenant_id, IncidentQuery.case_id == case.id)
            .order_by(IncidentQuery.pinned.desc(), IncidentQuery.created_at.desc())
            .limit(8)
        )
    ).scalars().all()
    if saved_qs:
        q_summaries = [
            f"[{q.language.upper()} {q.outcome}"
            + (f", {q.last_row_count} rows" if q.last_row_count is not None else "")
            + f"] {q.title}"
            for q in saved_qs
        ]
        lines.append(
            "Saved Queries already executed by analysts on this Incident (reuse findings & avoid redundant scans): "
            + "; ".join(q_summaries)
        )

    return "\n".join(lines)
