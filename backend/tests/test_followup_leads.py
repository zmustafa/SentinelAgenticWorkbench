"""Tests for persistent per-message Follow-up Investigation Leads, append mode, status PATCH, and workspace-preserving breakout."""
from __future__ import annotations

from pathlib import Path
from typing import AsyncIterator

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.agent.provider import LLMProvider, StreamEvent, ToolSpec
from app.auth.permissions import SYSTEM_ROLES
from app.core.db import Base, get_db
from app.core.security import Principal, get_principal
from app.main import app
from app.models import Chat, Message

_ROLE_PERMS: dict[str, frozenset[str]] = {
    row[0]: frozenset(row[2]) for row in SYSTEM_ROLES
}


class _FakeSuggestionProvider(LLMProvider):
    name = "fake"
    model = "fake-suggestions"

    def __init__(self, batches: list[list[str]]) -> None:
        self._batches = list(batches)
        self.calls: list[list[dict]] = []

    async def stream(
        self,
        messages: list[dict],
        tools: list[ToolSpec] | None = None,
    ) -> AsyncIterator[StreamEvent]:
        self.calls.append(messages)
        batch = self._batches.pop(0) if self._batches else ["Fallback lead"]
        for idx, line in enumerate(batch, start=1):
            yield StreamEvent(type="token", text=f"{idx}. {line}\n")
        yield StreamEvent(type="done", prompt_tokens=10, completion_tokens=10)


@pytest.fixture
async def leads_db(tmp_path: Path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'leads.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


@pytest.mark.asyncio
async def test_persistent_followup_leads_append_patch_and_breakout_workspace_inheritance(
    leads_db, monkeypatch: pytest.MonkeyPatch
):
    analyst = Principal(
        subject="analyst-1",
        email="analyst@contoso.com",
        tenant_id="t-leads",
        role="soc_analyst",
        permissions=_ROLE_PERMS["soc_analyst"],
    )

    fake_provider = _FakeSuggestionProvider(
        [
            [
                "Compare root-parent and non-root-parent cmdLauncher findings in AWSGuardDuty",
                "Correlate affected ECS task ARNs with AWSCloudTrail activity",
                "Hunt affected task IPs for anomalous AWSVPCFlow connections",
                "Hunt AWSGuardDuty for cmdLauncher hash and image digest deviations",
            ],
            [
                # Include one duplicate to prove deduplication on append
                "Correlate affected ECS task ARNs with AWSCloudTrail activity",
                "Pivot from ECS task IAM roles into GuardDuty S3 data events",
                "Check container image registry pull history in ECR CloudTrail logs",
            ],
        ]
    )
    monkeypatch.setattr("app.api.chats.build_provider", lambda *_a, **_kw: fake_provider)

    async with leads_db() as db:
        db.add(
            Chat(
                id="chat-ecs-1",
                tenant_id="t-leads",
                user_id="analyst-1",
                title="ECS GuardDuty Hunt",
                workspace_id="contoso-secops-prod",
                incident_ref="INC-4821",
                case_id="case-99",
                thinking_level="normal",
            )
        )
        db.add(
            Message(
                id="m-user-1",
                chat_id="chat-ecs-1",
                role="user",
                content="Triage cmdLauncher findings across ECS tasks",
            )
        )
        db.add(
            Message(
                id="m-asst-1",
                chat_id="chat-ecs-1",
                role="assistant",
                content="Found 4 ECS tasks executing cmdLauncher under root and non-root parents.",
            )
        )
        await db.commit()

    async def _override_db():
        async with leads_db() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_principal] = lambda: analyst
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Initial GET generates & persists 4 structured items on m-asst-1
            r1 = await client.get("/api/chats/chat-ecs-1/suggestions")
            assert r1.status_code == 200
            body1 = r1.json()
            assert body1["message_id"] == "m-asst-1"
            assert len(body1["suggestions"]) == 4
            assert len(body1["items"]) == 4
            assert all(it["status"] == "open" for it in body1["items"])
            assert len(fake_provider.calls) == 1

            # 2. Second GET without append=true returns persisted items WITHOUT calling LLM again
            r2 = await client.get("/api/chats/chat-ecs-1/suggestions")
            assert r2.status_code == 200
            assert len(fake_provider.calls) == 1
            assert [it["id"] for it in r2.json()["items"]] == [it["id"] for it in body1["items"]]

            # 3. GET /messages includes persisted suggestions on MessageOut
            msgs_r = await client.get("/api/chats/chat-ecs-1/messages")
            assert msgs_r.status_code == 200
            asst_out = next(m for m in msgs_r.json() if m["id"] == "m-asst-1")
            assert len(asst_out["suggestions"]) == 4

            # 4. Clicking lead #1 marks it "asked" while keeping leads #2-#4 "open"
            lead_1_id = body1["items"][0]["id"]
            lead_2 = body1["items"][1]
            lead_4_id = body1["items"][3]["id"]
            patch_r = await client.patch(
                "/api/chats/chat-ecs-1/messages/m-asst-1/suggestions",
                json={
                    "updates": [
                        {"id": lead_1_id, "status": "asked"},
                        {"id": lead_4_id, "status": "dismissed"},
                    ]
                },
            )
            assert patch_r.status_code == 200
            by_id = {it["id"]: it for it in patch_r.json()["items"]}
            assert by_id[lead_1_id]["status"] == "asked"
            assert by_id[lead_2["id"]]["status"] == "open"
            assert by_id[lead_4_id]["status"] == "dismissed"

            # 5. Breakout (↗ Branch) preserves Sentinel workspace_id, incident_ref, case_id & custom title
            brk_r = await client.post(
                "/api/chats/chat-ecs-1/breakout",
                json={
                    "up_to_message_id": "m-asst-1",
                    "title_override": f"Branch: {lead_2['text']}",
                },
            )
            assert brk_r.status_code == 200
            forked_chat = brk_r.json()
            assert forked_chat["workspace_id"] == "contoso-secops-prod"
            assert forked_chat["incident_ref"] == "INC-4821"
            assert forked_chat["case_id"] == "case-99"
            assert forked_chat["title"].startswith("Branch: Correlate affected ECS task ARNs")

            # Link child_chat_id onto lead #2
            patch_branch = await client.patch(
                "/api/chats/chat-ecs-1/messages/m-asst-1/suggestions",
                json={
                    "updates": [
                        {
                            "id": lead_2["id"],
                            "status": "asked",
                            "child_chat_id": forked_chat["id"],
                        }
                    ]
                },
            )
            assert patch_branch.status_code == 200
            assert (
                next(it for it in patch_branch.json()["items"] if it["id"] == lead_2["id"])[
                    "child_chat_id"
                ]
                == forked_chat["id"]
            )

            # 6. Append mode (?append=true) adds new deduplicated leads without erasing prior ones
            r_more = await client.get("/api/chats/chat-ecs-1/suggestions?append=true")
            assert r_more.status_code == 200
            merged = r_more.json()["items"]
            assert len(merged) == 6  # 4 original + 2 unique new leads (1 duplicate skipped)
            merged_by_id = {it["id"]: it for it in merged}
            assert merged_by_id[lead_1_id]["status"] == "asked"
            assert merged_by_id[lead_2["id"]]["child_chat_id"] == forked_chat["id"]
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_principal, None)
