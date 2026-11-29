"""Mid-turn structured `ask_user` broker & ConnectorTool for Hunt Chat.

Allows the LLM to pause an interactive investigation turn when genuine ambiguity arises
(entity disambiguation, business change authorization, expensive 30-90d scan scope, or
Folder Workspace overwrite deliverables), present a structured multi-field UI card, and
resume the exact in-flight turn as soon as the analyst responds (or auto-resolve with
recommended defaults on skip/timeout).
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.connectors.base import ConnectorTool, ConnectorToolset, err, ok
from app.core.db import SessionLocal
from app.core.security import Principal
from app.models import AgentQuestion

log = logging.getLogger("app.agent.question_broker")

DEFAULT_QUESTION_TIMEOUT_SECONDS = 300
MAX_QUESTIONS_PER_TURN = 2

_HTML_TAG_RE = re.compile(r"<[^>]{1,300}>")
_MD_LINK_RE = re.compile(r"\[([^\]]{1,200})\]\((?:https?:|javascript:|data:|vbscript:)[^)]{0,500}\)", re.IGNORECASE)
_RAW_SCHEME_RE = re.compile(r"\b(?:javascript|data|vbscript):[^\s]+", re.IGNORECASE)
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_-]")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def sanitize_plain_text(value: Any, *, max_len: int = 400) -> str:
    """Strip HTML tags, external markdown links, and control chars to block indirect prompt-injection UI spoofing."""
    if value is None:
        return ""
    text = str(value)
    text = _MD_LINK_RE.sub(r"\1", text)
    text = _HTML_TAG_RE.sub("", text)
    text = _RAW_SCHEME_RE.sub("[redacted-uri]", text)
    text = _CTRL_RE.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:max_len]


def _safe_field_id(raw_id: Any, idx: int) -> str:
    cleaned = _SAFE_ID_RE.sub("_", str(raw_id or "").strip())[:48].strip("_")
    return cleaned or f"q_{idx + 1}"


def normalize_question_fields(args: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize either `fields: [...]` or flat single-question arguments into up to 3 clean field specs."""
    raw_fields = args.get("fields")
    if not isinstance(raw_fields, list) or not raw_fields:
        # Support ergonomic flat call shape (`question`, `type`, `options`, `default_value`)
        raw_fields = [
            {
                "id": args.get("field_id") or "choice",
                "type": args.get("type") or ("single_select" if args.get("options") else "text"),
                "label": args.get("question") or args.get("title") or "How should I proceed?",
                "description": args.get("description") or "",
                "options": args.get("options") or [],
                "default_value": args.get("default_value"),
                "placeholder": args.get("placeholder") or "",
                "allow_custom": args.get("allow_custom", True),
            }
        ]

    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_fields[:3]):
        if not isinstance(item, dict):
            continue
        fid = _safe_field_id(item.get("id") or item.get("key") or item.get("name"), idx)
        if fid in seen_ids:
            fid = f"{fid}_{idx + 1}"
        seen_ids.add(fid)

        ftype = str(item.get("type") or "").strip().lower()
        raw_opts = item.get("options")
        if ftype not in ("single_select", "multi_select", "confirm", "text"):
            if isinstance(raw_opts, list) and len(raw_opts) > 0:
                ftype = "single_select"
            else:
                ftype = "text"

        label = sanitize_plain_text(
            item.get("label") or item.get("question") or item.get("title") or "Select an option",
            max_len=240,
        )
        desc = sanitize_plain_text(item.get("description") or item.get("help") or "", max_len=360)

        options: list[dict[str, Any]] = []
        if ftype in ("single_select", "multi_select") and isinstance(raw_opts, list):
            seen_vals: set[str] = set()
            for o_idx, opt in enumerate(raw_opts[:8]):
                if isinstance(opt, dict):
                    o_label = sanitize_plain_text(
                        opt.get("label") or opt.get("title") or opt.get("value") or f"Option {o_idx + 1}",
                        max_len=160,
                    )
                    o_val = sanitize_plain_text(opt.get("value") or o_label, max_len=160)
                    o_desc = sanitize_plain_text(opt.get("description") or "", max_len=240)
                    o_badge = sanitize_plain_text(opt.get("badge") or "", max_len=40)
                    o_rec = bool(opt.get("recommended", False))
                else:
                    o_label = sanitize_plain_text(opt, max_len=160)
                    o_val = o_label
                    o_desc = ""
                    o_badge = ""
                    o_rec = False
                if not o_val or o_val in seen_vals:
                    continue
                seen_vals.add(o_val)
                options.append({
                    "value": o_val,
                    "label": o_label or o_val,
                    "description": o_desc,
                    "badge": o_badge,
                    "recommended": o_rec,
                })
            if not options:
                # Degrade gracefully to text input if options array was empty/invalid
                ftype = "text"

        raw_default = item.get("default_value", item.get("default"))
        if ftype == "single_select":
            rec_opt = next((o for o in options if o["recommended"]), None)
            if isinstance(raw_default, str) and any(o["value"] == raw_default for o in options):
                default_val: Any = raw_default
                if rec_opt is None:
                    for o in options:
                        if o["value"] == raw_default:
                            o["recommended"] = True
            elif rec_opt is not None:
                default_val = rec_opt["value"]
            else:
                options[0]["recommended"] = True
                default_val = options[0]["value"]
        elif ftype == "multi_select":
            valid_set = {o["value"] for o in options}
            if isinstance(raw_default, list):
                default_val = [str(v) for v in raw_default if str(v) in valid_set]
            else:
                default_val = [o["value"] for o in options if o["recommended"]]
            if not default_val and options:
                default_val = [options[0]["value"]]
                options[0]["recommended"] = True
        elif ftype == "confirm":
            default_val = bool(True if raw_default is None else raw_default)
        else:
            default_val = sanitize_plain_text(raw_default or "", max_len=240)

        field_spec: dict[str, Any] = {
            "id": fid,
            "type": ftype,
            "label": label,
            "description": desc,
            "options": options,
            "default_value": default_val,
            "allow_custom": bool(item.get("allow_custom", True)) if ftype in ("single_select", "multi_select") else False,
            "placeholder": sanitize_plain_text(item.get("placeholder") or "", max_len=140),
        }
        if ftype == "confirm":
            field_spec["confirm_label"] = sanitize_plain_text(item.get("confirm_label") or "Yes, proceed", max_len=60)
            field_spec["deny_label"] = sanitize_plain_text(item.get("deny_label") or "No, skip", max_len=60)
        normalized.append(field_spec)

    if not normalized:
        normalized.append({
            "id": "choice",
            "type": "text",
            "label": sanitize_plain_text(args.get("title") or "Provide additional guidance", max_len=240),
            "description": "",
            "options": [],
            "default_value": "",
            "allow_custom": False,
            "placeholder": "Type your guidance…",
        })
    return normalized


def compute_default_answers(fields: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for f in fields:
        out[str(f["id"])] = f.get("default_value")
    return out


def coerce_and_validate_answers(
    fields: list[dict[str, Any]],
    raw_answers: dict[str, Any] | None,
) -> dict[str, Any]:
    provided = raw_answers if isinstance(raw_answers, dict) else {}
    cleaned: dict[str, Any] = {}
    for f in fields:
        fid = str(f["id"])
        ftype = f.get("type")
        val = provided.get(fid, f.get("default_value"))
        if ftype == "single_select":
            cleaned[fid] = sanitize_plain_text(val if val is not None else f.get("default_value"), max_len=300)
        elif ftype == "multi_select":
            if isinstance(val, list):
                cleaned[fid] = [sanitize_plain_text(v, max_len=200) for v in val[:12] if sanitize_plain_text(v, max_len=200)]
            elif isinstance(val, str) and val.strip():
                cleaned[fid] = [sanitize_plain_text(val, max_len=200)]
            else:
                cleaned[fid] = list(f.get("default_value") or [])
        elif ftype == "confirm":
            cleaned[fid] = bool(val)
        else:
            cleaned[fid] = sanitize_plain_text(val if val is not None else "", max_len=500)
    return cleaned


def format_decision_receipt(
    fields: list[dict[str, Any]],
    answers: dict[str, Any],
    *,
    status: str,
    note: str = "",
) -> str:
    if status == "cancelled":
        return "Stopped investigation from clarification prompt"
    prefix = (
        "Skipped (used recommended)"
        if status == "skipped"
        else "Timed out (used recommended)"
        if status == "timed_out"
        else "Answered"
    )
    parts: list[str] = []
    for f in fields:
        fid = str(f["id"])
        ans = answers.get(fid)
        opts_by_val = {str(o["value"]): str(o["label"]) for o in (f.get("options") or [])}
        if isinstance(ans, list):
            disp = ", ".join(opts_by_val.get(str(v), str(v)) for v in ans) or "None"
        elif isinstance(ans, bool):
            disp = str(f.get("confirm_label") or "Yes") if ans else str(f.get("deny_label") or "No")
        else:
            s_ans = str(ans or "").strip()
            disp = opts_by_val.get(s_ans, s_ans) or "(empty)"
        short_lbl = str(f.get("label") or fid)
        if len(short_lbl) > 42:
            short_lbl = short_lbl[:39] + "…"
        parts.append(f"{short_lbl} → {disp}")
    if note:
        parts.append(f"Note: {note[:80]}")
    joined = " · ".join(parts)
    return f"{prefix}: {joined}"[:480]


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


def serialize_agent_question(row: AgentQuestion) -> dict[str, Any]:
    return {
        "question_id": row.id,
        "chat_id": row.chat_id,
        "assistant_message_id": row.assistant_message_id,
        "tool_call_id": row.tool_call_id,
        "status": row.status,
        "title": row.title,
        "context_summary": row.context_summary,
        "fields": list(row.fields_json or []),
        "default_answers": compute_default_answers(list(row.fields_json or [])),
        "answers": dict(row.answers_json or {}),
        "analyst_note": row.analyst_note or "",
        "summary_receipt": row.summary_receipt or "",
        "answered_by": row.answered_by or "",
        "timeout_seconds": int(row.timeout_seconds or DEFAULT_QUESTION_TIMEOUT_SECONDS),
        "created_at": _iso_utc(row.created_at),
        "answered_at": _iso_utc(row.answered_at),
    }


class QuestionBroker:
    """Process-wide in-memory broker mapping pending `AgentQuestion` IDs to `asyncio.Future`s."""

    def __init__(self) -> None:
        self._waiters: dict[tuple[str, str], asyncio.Future[dict[str, Any]]] = {}
        self._chat_index: dict[tuple[str, str], set[str]] = {}

    def register(self, tenant_id: str, chat_id: str, question_id: str) -> asyncio.Future[dict[str, Any]]:
        tid = tenant_id or "default"
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._waiters[(tid, question_id)] = fut
        self._chat_index.setdefault((tid, chat_id), set()).add(question_id)
        return fut

    def pop(self, tenant_id: str, chat_id: str, question_id: str) -> None:
        tid = tenant_id or "default"
        self._waiters.pop((tid, question_id), None)
        qset = self._chat_index.get((tid, chat_id))
        if qset is not None:
            qset.discard(question_id)
            if not qset:
                self._chat_index.pop((tid, chat_id), None)

    def has_pending_for_chat(self, tenant_id: str, chat_id: str) -> bool:
        tid = tenant_id or "default"
        qset = self._chat_index.get((tid, chat_id)) or set()
        return any(
            (tid, qid) in self._waiters and not self._waiters[(tid, qid)].done()
            for qid in qset
        )

    def resolve(self, tenant_id: str, question_id: str, payload: dict[str, Any]) -> bool:
        tid = tenant_id or "default"
        fut = self._waiters.get((tid, question_id))
        if fut is None or fut.done():
            return False
        fut.set_result(payload)
        return True

    def cancel_for_chat(self, tenant_id: str, chat_id: str) -> int:
        tid = tenant_id or "default"
        qids = list(self._chat_index.pop((tid, chat_id), set()))
        cancelled = 0
        for qid in qids:
            fut = self._waiters.pop((tid, qid), None)
            if fut is not None and not fut.done():
                fut.cancel()
                cancelled += 1
        return cancelled

    def cancel_for_tenant(self, tenant_id: str) -> int:
        tid = tenant_id or "default"
        total = 0
        for t_key, c_key in list(self._chat_index.keys()):
            if t_key == tid:
                total += self.cancel_for_chat(t_key, c_key)
        return total


# Singleton broker instance
broker = QuestionBroker()


def register_ask_user_tool(
    toolset: ConnectorToolset,
    *,
    chat_id: str,
    principal: Principal,
    assistant_message_id_getter: Callable[[], str | None] | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    on_question_event: Callable[[str, dict[str, Any]], None] | None = None,
    timeout_seconds: int = DEFAULT_QUESTION_TIMEOUT_SECONDS,
    max_questions_per_turn: int = MAX_QUESTIONS_PER_TURN,
) -> None:
    """Register the `ask_user` structured clarification tool for interactive Hunt Chat turns."""
    maker = session_factory or SessionLocal
    turn_state = {"asked": 0}
    eff_timeout = max(5, min(900, int(timeout_seconds)))
    eff_cap = max(1, min(5, int(max_questions_per_turn)))

    def _emit(event_name: str, data: dict[str, Any]) -> None:
        if on_question_event is not None:
            try:
                on_question_event(event_name, data)
            except Exception:  # noqa: BLE001
                pass

    async def _ask_user_handler(_cfg: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        fields = normalize_question_fields(args or {})
        defaults = compute_default_answers(fields)

        if turn_state["asked"] >= eff_cap:
            return ok(
                json.dumps({
                    "status": "cap_reached_proceed_with_defaults",
                    "message": (
                        f"You have already asked {eff_cap} clarification(s) in this turn. "
                        "Proceed autonomously using the recommended defaults below without asking further questions."
                    ),
                    "answers": defaults,
                }),
                display_summary="Auto-proceeded using recommended defaults (clarification cap reached)",
            )

        turn_state["asked"] += 1
        title = sanitize_plain_text(
            (args or {}).get("title") or fields[0].get("label") or "Clarification needed",
            max_len=240,
        )
        context_summary = sanitize_plain_text(
            (args or {}).get("context_summary") or (args or {}).get("context") or "",
            max_len=600,
        )
        asst_id = assistant_message_id_getter() if assistant_message_id_getter else None

        # 1. Persist pending AgentQuestion row in a short-lived transaction (closed before awaiting!)
        async with maker() as db:
            q_row = AgentQuestion(
                tenant_id=principal.tenant_id,
                chat_id=chat_id,
                assistant_message_id=asst_id,
                tool_call_id="",
                status="pending",
                title=title,
                context_summary=context_summary,
                fields_json=fields,
                answers_json={},
                timeout_seconds=eff_timeout,
                created_at=_now(),
            )
            db.add(q_row)
            await db.commit()
            await db.refresh(q_row)
            qid = q_row.id
            serialized_pending = serialize_agent_question(q_row)

        fut = broker.register(principal.tenant_id, chat_id, qid)
        _emit("user_question_required", serialized_pending)

        try:
            resolution = await asyncio.wait_for(fut, timeout=float(eff_timeout))
        except asyncio.TimeoutError:
            broker.pop(principal.tenant_id, chat_id, qid)
            receipt = format_decision_receipt(fields, defaults, status="timed_out")
            async with maker() as db:
                row = await db.get(AgentQuestion, qid)
                if row is not None and row.status == "pending":
                    row.status = "timed_out"
                    row.answers_json = defaults
                    row.summary_receipt = receipt
                    row.answered_at = _now()
                    await db.commit()
                    await db.refresh(row)
                    serialized_done = serialize_agent_question(row)
                else:
                    serialized_done = {
                        **serialized_pending,
                        "status": "timed_out",
                        "answers": defaults,
                        "summary_receipt": receipt,
                    }
            _emit("user_question_resolved", serialized_done)
            return ok(
                json.dumps({
                    "status": "timed_out_using_defaults",
                    "question_id": qid,
                    "answers": defaults,
                    "note": "Analyst did not respond within timeout; proceed with these recommended defaults.",
                }),
                display_summary=receipt,
            )
        except asyncio.CancelledError:
            broker.pop(principal.tenant_id, chat_id, qid)
            receipt = format_decision_receipt(fields, {}, status="cancelled")
            try:
                async with maker() as db:
                    row = await db.get(AgentQuestion, qid)
                    if row is not None and row.status == "pending":
                        row.status = "cancelled"
                        row.summary_receipt = receipt
                        row.answered_at = _now()
                        await db.commit()
                        await db.refresh(row)
                        _emit("user_question_resolved", serialize_agent_question(row))
            except Exception:  # noqa: BLE001
                pass
            raise
        finally:
            broker.pop(principal.tenant_id, chat_id, qid)

        action = str(resolution.get("action") or "answer").strip().lower()
        analyst_note = sanitize_plain_text(resolution.get("note") or "", max_len=500)
        actor = str(resolution.get("answered_by") or principal.email or principal.subject)

        if action == "cancel":
            receipt = format_decision_receipt(fields, {}, status="cancelled")
            async with maker() as db:
                row = await db.get(AgentQuestion, qid)
                if row is not None:
                    row.status = "cancelled"
                    row.analyst_note = analyst_note
                    row.summary_receipt = receipt
                    row.answered_by = actor
                    row.answered_at = _now()
                    await db.commit()
                    await db.refresh(row)
                    _emit("user_question_resolved", serialize_agent_question(row))
            raise asyncio.CancelledError("Analyst cancelled turn from question card.")

        final_status = "skipped" if action == "skip_use_default" else "answered"
        final_answers = (
            defaults
            if action == "skip_use_default"
            else coerce_and_validate_answers(fields, resolution.get("answers"))
        )
        receipt = format_decision_receipt(fields, final_answers, status=final_status, note=analyst_note)

        async with maker() as db:
            row = await db.get(AgentQuestion, qid)
            if row is not None:
                row.status = final_status
                row.answers_json = final_answers
                row.analyst_note = analyst_note
                row.summary_receipt = receipt
                row.answered_by = actor
                row.answered_at = _now()
                await db.commit()
                await db.refresh(row)
                serialized_resolved = serialize_agent_question(row)
            else:
                serialized_resolved = {
                    **serialized_pending,
                    "status": final_status,
                    "answers": final_answers,
                    "analyst_note": analyst_note,
                    "summary_receipt": receipt,
                }

        _emit("user_question_resolved", serialized_resolved)
        return ok(
            json.dumps({
                "status": final_status,
                "question_id": qid,
                "answers": final_answers,
                **({"analyst_note": analyst_note} if analyst_note else {}),
            }),
            display_summary=receipt,
        )

    tool = ConnectorTool(
        name="ask_user",
        description=(
            "Pause the turn and present a structured interactive clarification card to the SOC analyst "
            "ONLY when genuine ambiguity materially alters the investigation or deliverable (e.g., disambiguating "
            "multiple discovered accounts/hosts, checking whether suspicious activity belongs to an authorized "
            "change window, confirming an expensive 30-90 day multi-table scan after a 24h check returned 0 hits, "
            "or choosing which files/reports to write in a Folder Workspace). Always run fast read-only discovery "
            "FIRST so you populate concrete options and mark one option `recommended: true`."
        ),
        kind="read",
        always_available=True,
        source="interactive_question",
        parameters={
            "type": "object",
            "properties": {
                "title": {
                    "type": "string",
                    "description": "Concise card header (e.g., 'Multiple matching Alex accounts found').",
                },
                "context_summary": {
                    "type": "string",
                    "description": "1-2 sentences summarizing what evidence you already checked and why this choice matters.",
                },
                "fields": {
                    "type": "array",
                    "description": "1 to 3 structured decision fields presented together in one card.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string", "description": "Short key such as 'target_upn' or 'lookback'."},
                            "type": {
                                "type": "string",
                                "enum": ["single_select", "multi_select", "confirm", "text"],
                                "description": "Control type (prefer 'single_select' or 'multi_select' with concrete options).",
                            },
                            "label": {"type": "string", "description": "Question prompt for this field."},
                            "description": {"type": "string", "description": "Optional helper note."},
                            "options": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "value": {"type": "string"},
                                        "label": {"type": "string"},
                                        "description": {"type": "string"},
                                        "badge": {"type": "string", "description": "Optional short tag e.g. 'Tier-0 Admin' or 'Fast'."},
                                        "recommended": {"type": "boolean"},
                                    },
                                    "required": ["value", "label"],
                                },
                            },
                            "default_value": {
                                "description": "Recommended default value (string, array of strings, or boolean).",
                            },
                            "placeholder": {"type": "string"},
                        },
                        "required": ["id", "type", "label"],
                    },
                },
            },
            "required": ["title", "fields"],
        },
        handler=_ask_user_handler,
    )
    toolset.add_connector({"type": "interactive_question", "id": f"ask_user:{chat_id}"}, [tool])
