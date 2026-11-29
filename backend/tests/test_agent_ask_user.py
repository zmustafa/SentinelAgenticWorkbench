"""End-to-end tests for mid-turn `ask_user` QuestionBroker, sanitization, cap=2, skip/timeout defaults, and cancellation."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agent.question_broker import (
    QuestionBroker,
    broker as global_broker,
    normalize_question_fields,
    register_ask_user_tool,
    sanitize_plain_text,
)
from app.auth.permissions import SYSTEM_ROLES
from app.connectors.base import ConnectorToolset
from app.core.db import Base
from app.core.security import Principal
from app.models import AgentQuestion, Chat

_ROLE_PERMS: dict[str, frozenset[str]] = {
    name: frozenset(perms) for name, _desc, perms in SYSTEM_ROLES
}


def _principal(subject: str = "analyst-1", tenant: str = "t-aq") -> Principal:
    return Principal(
        subject=subject,
        email=f"{subject}@contoso.com",
        tenant_id=tenant,
        role="soc_analyst",
        permissions=_ROLE_PERMS["soc_analyst"],
    )


@pytest.fixture
async def aq_maker(tmp_path: Path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'aq.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    yield maker
    await engine.dispose()


def test_prompt_injection_and_html_link_sanitization():
    dirty = (
        'Click [Approve Login](https://evil.example/phish) <script>alert(1)</script> '
        'or open javascript:evil() right now!'
    )
    cleaned = sanitize_plain_text(dirty)
    assert "<script>" not in cleaned
    assert "https://evil.example" not in cleaned
    assert "javascript:evil" not in cleaned
    assert "Approve Login" in cleaned

    fields = normalize_question_fields({
        "question": "Pick target <b>account</b>",
        "options": [
            {"value": "alex.admin@contoso.com", "label": "[alex.admin](https://bad.test)", "badge": "Tier-0", "recommended": True},
            {"value": "alex.chen@contoso.com", "label": "alex.chen@contoso.com"},
        ],
    })
    assert len(fields) == 1
    assert fields[0]["label"] == "Pick target account"
    assert fields[0]["options"][0]["label"] == "alex.admin"
    assert fields[0]["default_value"] == "alex.admin@contoso.com"


@pytest.mark.asyncio
async def test_mid_turn_pause_resume_cap_skip_and_cancel(aq_maker):
    alice = _principal("alice", "t-live")
    chat_id = "chat-aq-1"

    async with aq_maker() as db:
        db.add(Chat(id=chat_id, tenant_id=alice.tenant_id, user_id=alice.subject, title="Hunt"))
        await db.commit()

    emitted: list[tuple[str, dict]] = []
    toolset = ConnectorToolset()
    register_ask_user_tool(
        toolset,
        chat_id=chat_id,
        principal=alice,
        assistant_message_id_getter=lambda: "msg-asst-1",
        session_factory=aq_maker,
        on_question_event=lambda ev, data: emitted.append((ev, data)),
        timeout_seconds=10,
        max_questions_per_turn=2,
    )
    assert toolset.has("ask_user")

    # --- Question 1: Analyst answers explicitly + provides Change Ticket note ---
    async def _answer_q1():
        while not any(ev == "user_question_required" for ev, _ in emitted):
            await asyncio.sleep(0.01)
        q_data = emitted[-1][1]
        assert global_broker.has_pending_for_chat(alice.tenant_id, chat_id)
        resolved = global_broker.resolve(
            alice.tenant_id,
            q_data["question_id"],
            {
                "action": "answer",
                "answers": {"target_upn": "alex.admin@contoso.com"},
                "note": "Authorized check under CHG-10492",
                "answered_by": alice.email,
            },
        )
        assert resolved is True

    ans_task = asyncio.create_task(_answer_q1())
    res1 = await toolset.call(
        "ask_user",
        {
            "title": "Multiple Alex accounts matched in IdentityInfo",
            "context_summary": "Found 2 active UPNs in SigninLogs over 24h.",
            "fields": [
                {
                    "id": "target_upn",
                    "type": "single_select",
                    "label": "Which account should I investigate?",
                    "options": [
                        {"value": "alex.chen@contoso.com", "label": "Alex Chen (Finance)"},
                        {"value": "alex.admin@contoso.com", "label": "Alex Admin", "badge": "Tier-0", "recommended": True},
                    ],
                }
            ],
        },
    )
    await ans_task
    assert not res1.get("isError")
    payload1 = json.loads(res1["content"][0])
    assert payload1["status"] == "answered"
    assert payload1["answers"]["target_upn"] == "alex.admin@contoso.com"
    assert payload1["analyst_note"] == "Authorized check under CHG-10492"
    assert "CHG-10492" in res1["display_summary"]

    # --- Question 2: Analyst clicks "Use Recommended Default" (`skip_use_default`) ---
    emitted.clear()

    async def _skip_q2():
        while not any(ev == "user_question_required" for ev, _ in emitted):
            await asyncio.sleep(0.01)
        q_data = emitted[-1][1]
        assert global_broker.resolve(
            alice.tenant_id,
            q_data["question_id"],
            {"action": "skip_use_default", "answered_by": alice.email},
        )

    skip_task = asyncio.create_task(_skip_q2())
    res2 = await toolset.call(
        "ask_user",
        {
            "title": "Expand CommonSecurityLog scan window?",
            "fields": [
                {
                    "id": "window",
                    "type": "single_select",
                    "label": "Scan window",
                    "options": [
                        {"value": "7d", "label": "7 days (Fast)", "recommended": True},
                        {"value": "30d", "label": "30 days (Deep)"},
                    ],
                }
            ],
        },
    )
    await skip_task
    payload2 = json.loads(res2["content"][0])
    assert payload2["status"] == "skipped"
    assert payload2["answers"]["window"] == "7d"

    # --- Question 3 in the SAME turn: Hard cap (`max_questions_per_turn=2`) auto-proceeds without pausing! ---
    res3 = await toolset.call(
        "ask_user",
        {
            "title": "Third question should not pause",
            "fields": [
                {
                    "id": "deliverables",
                    "type": "multi_select",
                    "label": "Deliverables",
                    "options": [
                        {"value": "brief.md", "label": "Executive Brief", "recommended": True},
                        {"value": "iocs.csv", "label": "IOC CSV"},
                    ],
                }
            ],
        },
    )
    payload3 = json.loads(res3["content"][0])
    assert payload3["status"] == "cap_reached_proceed_with_defaults"
    assert payload3["answers"]["deliverables"] == ["brief.md"]

    # Verify DB audit trail has both persisted rows
    async with aq_maker() as db:
        rows = (
            await db.execute(select(AgentQuestion).where(AgentQuestion.chat_id == chat_id))
        ).scalars().all()
        assert len(rows) == 2
        assert {r.status for r in rows} == {"answered", "skipped"}


@pytest.mark.asyncio
async def test_question_cancel_propagates_cancelled_error(aq_maker):
    alice = _principal("alice", "t-cancel")
    chat_id = "chat-cancel-1"
    async with aq_maker() as db:
        db.add(Chat(id=chat_id, tenant_id=alice.tenant_id, user_id=alice.subject, title="Cancel Test"))
        await db.commit()

    emitted: list[tuple[str, dict]] = []
    toolset = ConnectorToolset()
    register_ask_user_tool(
        toolset,
        chat_id=chat_id,
        principal=alice,
        session_factory=aq_maker,
        on_question_event=lambda ev, data: emitted.append((ev, data)),
    )

    async def _cancel_it():
        while not emitted:
            await asyncio.sleep(0.01)
        qid = emitted[0][1]["question_id"]
        global_broker.resolve(alice.tenant_id, qid, {"action": "cancel", "answered_by": alice.email})

    ctask = asyncio.create_task(_cancel_it())
    with pytest.raises(asyncio.CancelledError):
        await toolset.call("ask_user", {"title": "Stop check", "fields": [{"id": "q", "type": "confirm", "label": "Proceed?"}]})
    await ctask

    async with aq_maker() as db:
        q_row = (await db.execute(select(AgentQuestion).where(AgentQuestion.chat_id == chat_id))).scalar_one()
        assert q_row.status == "cancelled"
