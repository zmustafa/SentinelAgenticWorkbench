"""Tests for Fresh Start & Selective Data Reset (`/api/admin/reset/*`)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.admin_reset import service as reset_service
from app.auth.permissions import SYSTEM_ROLES
from app.core import jsonstore
from app.core.db import Base, get_db
from app.core.security import Principal, get_principal
from app.main import app
from app.models import (
    Approval,
    AttackGraphRecord,
    AuditLog,
    Case,
    CaseEvent,
    Chat,
    DurableJob,
    DurableJobSlot,
    IncidentFile,
    IncidentQuery,
    Message,
    MitreCoverageRun,
    Notification,
    RecentItem,
    Role,
    ScheduledTask,
    SentinelIncidentCache,
    SoarAction,
    TiCache,
    ToolCall,
    Usage,
    User,
    WarRoomRun,
    WorkspaceTableSchema,
)

_ROLE_PERMS: dict[str, frozenset[str]] = {
    row[0]: frozenset(row[2]) for row in SYSTEM_ROLES
}


def _principal(role: str, tenant_id: str = "t-reset-test") -> Principal:
    return Principal(
        subject=f"{role}-sub",
        email=f"{role}@contoso.com",
        tenant_id=tenant_id,
        role=role,
        permissions=_ROLE_PERMS[role],
    )


@pytest.fixture
async def reset_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    inc_files_dir = data_dir / "incident_files"
    inc_files_dir.mkdir(parents=True, exist_ok=True)

    # Isolate all disk stores to tmp_path so real .data/ is never touched
    monkeypatch.setattr(reset_service, "DATA_DIR", data_dir)
    monkeypatch.setattr("app.cases.hub.incident_files_root", lambda: inc_files_dir)
    monkeypatch.setattr(
        reset_service,
        "unload_demo_workspace",
        lambda *_a, **_kw: {"purged_evidence_ids": []},
    )

    ws_path = data_dir / "sentinel_workspaces.json"
    llm_path = data_dir / "llm_config.json"
    conn_path = data_dir / "connectors.json"
    secret_path = data_dir / "secret.key"

    ws_payload = {
        "workspaces": {
            "prod-ws-1": {
                "id": "prod-ws-1",
                "display_name": "Prod Sentinel",
                "workspace_name": "ProdSentinelWS",
                "auth_mode": "bearer_token",
                "bearer_token": "encrypted-live-bearer-token-xyz",
            }
        }
    }
    llm_payload = {
        "active_provider": "openai",
        "providers": {"openai": {"api_key": "sk-secret-keep-me", "model": "gpt-6-astra", "enabled": True}},
    }
    conn_payload = {
        "connectors": {"teams-soc": {"id": "teams-soc", "name": "SOC Teams", "type": "teams", "webhook": "https://example.test"}}
    }
    jsonstore.write_json(ws_path, ws_payload)
    jsonstore.write_json(llm_path, llm_payload)
    jsonstore.write_json(conn_path, conn_payload)
    secret_path.write_text("fernet-secret-key-do-not-delete", encoding="utf-8")

    monkeypatch.setattr("app.workspaces.registry._PATH", ws_path)
    monkeypatch.setattr("app.core.llm_config._CONFIG_PATH", llm_path)
    monkeypatch.setattr("app.connectors.registry._PATH", conn_path, raising=False)

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'reset_test.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker, data_dir, ws_path, llm_path, conn_path, secret_path
    await engine.dispose()


@pytest.mark.asyncio
async def test_selective_and_fresh_start_reset_preserves_tokens_connections_and_rbac(
    reset_env, monkeypatch: pytest.MonkeyPatch
):
    maker, data_dir, ws_path, llm_path, conn_path, secret_path = reset_env
    tid = "t-reset-test"
    now = datetime.now(timezone.utc)

    ws_bytes_before = ws_path.read_bytes()
    llm_bytes_before = llm_path.read_bytes()
    conn_bytes_before = conn_path.read_bytes()
    secret_bytes_before = secret_path.read_bytes()

    # Seed disk artifacts (evidence snapshot, live watch, case uploaded file, insight run)
    ev_id = "ev-snap-1"
    jsonstore.write_json(
        data_dir / "evidence_locker.json",
        {"snapshots": {ev_id: {"id": ev_id, "tenant_id": tid, "title": "Evidence 1"}}},
    )
    (data_dir / "evidence").mkdir(parents=True, exist_ok=True)
    (data_dir / "evidence" / f"{ev_id}.json").write_text('{"rows":[]}', encoding="utf-8")

    jsonstore.write_json(
        data_dir / "live_watch_campaigns.json",
        {"campaigns": {"camp-1": {"id": "camp-1", "tenant_id": tid, "name": "Watch 1"}}},
    )
    case_disk_file = data_dir / "incident_files" / tid / "case-1" / "artifact.txt"
    case_disk_file.parent.mkdir(parents=True, exist_ok=True)
    case_disk_file.write_text("forensic artifact", encoding="utf-8")

    (data_dir / "insight_runs").mkdir(parents=True, exist_ok=True)
    jsonstore.write_json(data_dir / "insight_runs" / f"{tid}.json", [{"id": "ir-1"}])

    # Seed SQLite operational + protected rows
    async with maker() as db:
        db.add(User(id="u-1", email="admin@contoso.com", username="admin", display_name="Admin"))
        db.add(Role(id="r-1", tenant_id=tid, name="admin", description="Admin", is_system=True, permissions_json=["*"]))

        db.add(Chat(id="chat-1", tenant_id=tid, user_id="u-1", title="Hunt 1"))
        db.add(Message(id="msg-1", chat_id="chat-1", role="user", content="Investigate host"))
        db.add(ToolCall(id="tc-1", message_id="msg-1", chat_id="chat-1", tenant_id=tid, tool_name="sentinel_query_kql", kind="read", status="succeeded"))
        db.add(
            DurableJob(
                id="job-1",
                tenant_id=tid,
                feature="chat-turn",
                job_key="chat-1",
                status="completed",
                owner_id="w1",
            )
        )
        db.add(
            DurableJobSlot(
                tenant_id=tid,
                feature="chat-turn",
                job_key="chat-1",
                current_job_id="job-1",
                lease_owner="w1",
            )
        )

        db.add(
            SentinelIncidentCache(
                tenant_id=tid,
                workspace_id="prod-ws-1",
                workspace_name="Prod Sentinel",
                incident_number=5001,
                incident_arm_id="/inc/5001",
                etag='"1"',
                title="Suspicious login",
                severity="High",
                status="Active",
                ai_triage_score=85,
                created_time_utc=now,
                last_modified_utc=now,
                synced_at=now,
            )
        )
        db.add(WorkspaceTableSchema(workspace_id="prod-ws-1", table_name="SigninLogs", plan="Analytics"))
        db.add(TiCache(cache_key="ip:1.2.3.4", indicator="1.2.3.4", indicator_type="ipv4", provider_type="gn", verdict="malicious", expires_at=now))

        db.add(Case(id="case-1", tenant_id=tid, title="Case 1", status="open", severity="High"))
        db.add(CaseEvent(id="ce-1", tenant_id=tid, case_id="case-1", kind="note", actor="admin", message="opened"))
        db.add(IncidentQuery(id="iq-1", tenant_id=tid, case_id="case-1", workspace_id="prod-ws-1", title="Q1", query_text="SigninLogs | take 5"))
        db.add(IncidentFile(id="if-1", tenant_id=tid, case_id="case-1", filename="artifact.txt", content_type="text/plain", size_bytes=17, storage_relpath=f"{tid}/case-1/artifact.txt", sha256="abc"))

        db.add(WarRoomRun(id="wr-1", tenant_id=tid, workspace_id="prod-ws-1", status="completed", seed_prompt="seed"))
        db.add(AttackGraphRecord(id="ag-1", tenant_id=tid, workspace_id="prod-ws-1", title="Graph 1"))

        db.add(SoarAction(id="sa-1", tenant_id=tid, workspace_id="prod-ws-1", action_type="network_block_ip", target_type="ip", target_id="198.51.100.9", operation="block", status="proposed", risk="medium", requested_by="admin"))
        db.add(Approval(id="ap-1", tool_call_id="tc-1", tenant_id=tid, requested_by="admin", decision="pending"))

        db.add(MitreCoverageRun(id="mc-1", tenant_id=tid, workspace_id="prod-ws-1"))
        db.add(Notification(id="nf-1", tenant_id=tid, type="alert", source="soc", severity="high", title="Alert"))
        db.add(RecentItem(tenant_id=tid, user_id="u-1", kind="chat", item_key="chat-1", title="Hunt 1", route="/c/chat-1"))
        db.add(Usage(tenant_id=tid, user_id="u-1", chat_id="chat-1", provider="openai", model="gpt-6-astra", prompt_tokens=10, completion_tokens=20))
        db.add(AuditLog(tenant_id=tid, actor_id="u-1", action="chat.send", target="chat-1"))
        db.add(ScheduledTask(id="st-1", tenant_id=tid, name="Hourly Sweep", instructions="Sweep IOCs"))
        await db.commit()

    active_principal = {"p": _principal("soc_analyst", tid)}

    async def _override_db():
        async with maker() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_principal] = lambda: active_principal["p"]
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Non-admin gets 403
            r_403 = await client.get("/api/admin/reset/preview")
            assert r_403.status_code == 403

            # Switch to admin
            active_principal["p"] = _principal("admin", tid)

            # 2. Preview shows accurate counts & protected summary
            prev_r = await client.get("/api/admin/reset/preview")
            assert prev_r.status_code == 200
            prev = prev_r.json()
            by_cat = {c["id"]: c for c in prev["categories"]}
            assert by_cat["chats"]["count"] == 1
            assert by_cat["incidents_cache"]["count"] == 3
            assert by_cat["cases"]["count"] == 3
            assert by_cat["warroom_and_graphs"]["count"] == 2
            assert by_cat["evidence_locker"]["count"] == 1
            assert by_cat["soar_and_approvals"]["count"] == 2
            assert by_cat["live_watch"]["count"] == 1
            assert by_cat["automation_definitions"]["default_fresh_start"] is False
            assert prev["protected"]["sentinel_workspaces_count"] == 1
            assert "Prod Sentinel" in prev["protected"]["sentinel_workspace_names"]

            # 3. Destructive reset without confirm_token="RESET" is rejected with 400
            bad_r = await client.post("/api/admin/reset/execute", json={"categories": ["chats"]})
            assert bad_r.status_code == 400

            # 4. Cache-only selective clear succeeds WITHOUT typing RESET and leaves chats/cases untouched
            cache_r = await client.post(
                "/api/admin/reset/execute",
                json={"categories": ["incidents_cache"]},
            )
            assert cache_r.status_code == 200
            assert cache_r.json()["deleted_counts"]["incidents_cache"] == 3

            async with maker() as db:
                assert (await db.scalar(select(func.count()).select_from(SentinelIncidentCache))) == 0
                assert (await db.scalar(select(func.count()).select_from(Chat))) == 1
                assert (await db.scalar(select(func.count()).select_from(Case))) == 1

            # 5. Selective destructive delete of ONLY chats leaves cases & evidence untouched
            chat_r = await client.post(
                "/api/admin/reset/execute",
                json={"categories": ["chats"], "confirm_token": "RESET"},
            )
            assert chat_r.status_code == 200
            async with maker() as db:
                assert (await db.scalar(select(func.count()).select_from(Chat))) == 0
                assert (await db.scalar(select(func.count()).select_from(Message))) == 0
                assert (await db.scalar(select(func.count()).select_from(ToolCall))) == 0
                assert (await db.scalar(select(func.count()).select_from(DurableJob))) == 0
                assert (await db.scalar(select(func.count()).select_from(Case))) == 1
            assert (data_dir / "evidence" / f"{ev_id}.json").exists()

            # 6. Seed demo_workspace loaded state too so demo_workspace + chats run together in one Fresh Start without SQLite lock contention
            monkeypatch.setattr(reset_service, "is_demo_loaded", lambda *_a, **_kw: {"loaded": True})
            async with maker() as db:
                db.add(Chat(id="chat-after-demo", tenant_id=tid, user_id="u-1", title="Hunt With Demo Active"))
                await db.commit()

            # Full Fresh Start wipes all default operational categories while preserving tokens, LLM, connectors, users, roles & schedules
            default_fresh_ids = [c["id"] for c in prev["categories"] if c["default_fresh_start"]]
            fresh_r = await client.post(
                "/api/admin/reset/execute",
                json={"categories": default_fresh_ids, "confirm_token": "RESET"},
            )
            assert fresh_r.status_code == 200

            async with maker() as db:
                for model_cls in (
                    Case,
                    CaseEvent,
                    IncidentQuery,
                    IncidentFile,
                    WarRoomRun,
                    AttackGraphRecord,
                    SoarAction,
                    Approval,
                    MitreCoverageRun,
                    Notification,
                    RecentItem,
                    Usage,
                ):
                    assert (await db.scalar(select(func.count()).select_from(model_cls))) == 0, model_cls.__name__

                # Protected & opt-in rows remain intact
                assert (await db.scalar(select(func.count()).select_from(User))) == 1
                assert (await db.scalar(select(func.count()).select_from(Role))) == 1
                assert (await db.scalar(select(func.count()).select_from(ScheduledTask))) == 1
                # Exactly 1 fresh audit log entry recording the workspace reset itself
                audit_rows = list((await db.execute(select(AuditLog))).scalars().all())
                assert len(audit_rows) == 1
                assert audit_rows[0].action == "admin.workspace.reset"

            assert not (data_dir / "evidence" / f"{ev_id}.json").exists()
            assert not case_disk_file.exists()

            # Byte-for-byte verification that tokens, Sentinel workspaces, LLM keys, connectors & encryption key were untouched
            assert ws_path.read_bytes() == ws_bytes_before
            assert llm_path.read_bytes() == llm_bytes_before
            assert conn_path.read_bytes() == conn_bytes_before
            assert secret_path.read_bytes() == secret_bytes_before
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_principal, None)
