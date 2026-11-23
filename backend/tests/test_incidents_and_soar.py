"""M3 tests for Unified Incidents Cockpit, Composite Triage Score, Safe SOAR, RBAC, Hard Blocks & Rollback."""
from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.agent.orchestrator import Orchestrator
from app.agent.provider import LLMProvider, StreamEvent, ToolCallRequest, ToolSpec
from app.api import incidents as inc_api
from app.api import response as resp_api
from app.auth.permissions import SYSTEM_ROLES
from app.connectors.base import ConnectorToolset
from app.core.config import get_settings
from app.core.crypto import is_encrypted
from app.core.db import Base
from app.core.security import Principal
from app.demo_catalog import ATTACKER_IP, DEMO_WORKSPACE_ID, SCANNER_IP, VICTIM_AWS_IP, VICTIM_UPN
from app.models import Approval, AuditLog, SoarAction, ToolCall
from app.response.blast_radius import GLOBAL_ADMIN_ROLE_TEMPLATE_ID
from app.response.service import get_demo_soar_state
from app.sentinel_mcp.server import build_sentinel_connector_tools, register_sentinel_tools

_ROLE_PERMS: dict[str, frozenset[str]] = {
    name: frozenset(perms) for name, _desc, perms in SYSTEM_ROLES
}


def _role_principal(role: str, subject: str | None = None, email: str | None = None, tenant: str = "t-m3-soar") -> Principal:
    sub = subject or f"{role}-user"
    mail = email or f"{sub}@contoso.com"
    return Principal(
        subject=sub,
        email=mail,
        tenant_id=tenant,
        role=role,
        permissions=_ROLE_PERMS[role],
    )


@pytest.fixture
async def m3_soar_db(tmp_path: Path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'm3_soar.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


@pytest.mark.asyncio
async def test_incidents_sync_deterministic_triage_score_and_promote_to_case(m3_soar_db):
    analyst = _role_principal("soc_analyst", tenant="t-inc-1")

    async with m3_soar_db() as db:
        # 1. Sync deduplicated incidents into SentinelIncidentCache
        synced = await inc_api.sync_incidents_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=None,
            principal=analyst,
            db=db,
        )
        assert synced["synced_count"] >= 14
        by_num = {i["incident_number"]: i for i in synced["incidents"]}

        # #4821: High(45) + VIP/CrownJewel(+20) + Malicious TI(+15) + UEBA>=7(+15) = 95
        assert by_num[4821]["ai_triage_score"] == 95
        # #4819: Medium(25) + no watchlist/TI/high-UEBA = 25
        assert by_num[4819]["ai_triage_score"] == 25
        # #4818: Low(10) + AuthorizedScanners & GreyNoise riot=True (no TI bonus) = 10
        assert by_num[4818]["ai_triage_score"] == 10
        # #4815: Low(10) - 20 (Suspicious AWS S3 Enumeration FP rate >= 80%) = clamped to 0
        assert by_num[4815]["ai_triage_score"] == 0

        # 2. Filter GET /api/incidents
        high_only = await inc_api.list_incidents_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            severity="High",
            status="Active",
            q="CloudPivot",
            principal=analyst,
            db=db,
        )
        assert [x["incident_number"] for x in high_only["incidents"]] == [4821]

        # 3. AI / Evidence Triage on #4821
        triaged = await inc_api.triage_incident_endpoint(
            DEMO_WORKSPACE_ID,
            4821,
            principal=analyst,
            db=db,
        )
        assert "4821" in triaged["ai_summary"]
        rec_types = {a["action_type"] for a in triaged["recommended_actions"]}
        assert "network_block_ip" in rec_types
        assert "entra_revoke_sessions" in rec_types

        # 4. Promote #4821 to Forensic Case
        promoted = await inc_api.promote_incident_to_case_endpoint(
            DEMO_WORKSPACE_ID,
            4821,
            principal=analyst,
            db=db,
        )
        case = promoted["case"]
        assert case["workspace_id"] == DEMO_WORKSPACE_ID
        assert case["sentinel_incident_number"] == 4821
        assert case["sentinel_incident_arm_id"].endswith("00000000-0000-4000-8000-000000004821")
        assert "CredentialAccess" in case["mitre_tactics_json"]
        assert "T1552.005" in case["mitre_techniques_json"]
        ioc_vals = {x["value"] for x in case["iocs_json"]}
        assert ATTACKER_IP in ioc_vals
        assert VICTIM_UPN in ioc_vals

        # 5. Full Incident Detail includes alerts, entities, watchlist_tags, ueba_anomalies, linked_cases
        detail = await inc_api.get_incident_endpoint(
            DEMO_WORKSPACE_ID,
            4821,
            principal=analyst,
            db=db,
        )
        assert len(detail["alerts"]) == 6
        assert len(detail["entities"]) >= 4
        assert {"VIPUsers", "CrownJewelAssets"} <= set(detail["watchlist_tags"])
        assert any(int(u["InvestigationPriority"]) >= 7 for u in detail["ueba_anomalies"])
        assert any(c["id"] == case["id"] for c in detail["linked_cases"])


@pytest.mark.asyncio
async def test_soar_blast_radius_hard_blocks(m3_soar_db):
    analyst = _role_principal("soc_analyst", subject="op-self", email="operator-self@contoso.com", tenant="t-blocks")

    blocked_cases = [
        ("network_block_ip", "169.254.169.254", {}, "169.254"),
        ("network_block_ip", "168.63.129.16", {}, "168.63.129.16"),
        ("network_block_ip", "127.0.0.1", {}, "Loopback"),
        ("network_block_ip", VICTIM_AWS_IP, {}, "RFC1918"),
        ("network_block_ip", "198.51.0.0/16", {}, "/24"),
        ("network_block_ip", SCANNER_IP, {}, "AuthorizedScanners"),
        ("entra_disable_user", "breakglass@contoso.com", {}, "break-glass"),
        ("entra_disable_user", "bg-emergency-01@contoso.com", {}, "break-glass"),
        ("entra_disable_user", "alice@contoso.com", {}, GLOBAL_ADMIN_ROLE_TEMPLATE_ID),
        (
            "entra_disable_user",
            "exec-admin@contoso.com",
            {"role_template_ids": [GLOBAL_ADMIN_ROLE_TEMPLATE_ID]},
            GLOBAL_ADMIN_ROLE_TEMPLATE_ID,
        ),
        ("entra_disable_user", "operator-self@contoso.com", {}, "own account"),
    ]

    async with m3_soar_db() as db:
        for action_type, target_id, params, expected_substr in blocked_cases:
            with pytest.raises(HTTPException) as exc:
                await resp_api.propose_response_action(
                    resp_api.ProposeActionRequest(
                        action_type=action_type,
                        target_id=target_id,
                        workspace_id=DEMO_WORKSPACE_ID,
                        params=params,
                    ),
                    principal=analyst,
                    db=db,
                )
            assert exc.value.status_code == 400, f"{action_type} on {target_id} did not return 400"
            assert expected_substr.lower() in str(exc.value.detail).lower()

        # RFC1918 internal isolation explicitly permitted when allow_internal_isolation=True
        internal_ok = await resp_api.propose_response_action(
            resp_api.ProposeActionRequest(
                action_type="network_block_ip",
                target_id=VICTIM_AWS_IP,
                workspace_id=DEMO_WORKSPACE_ID,
                allow_internal_isolation=True,
                rationale="Emergency East-West isolation of compromised EC2 worker.",
            ),
            principal=analyst,
            db=db,
        )
        assert internal_ok["status"] == "proposed"


@pytest.mark.asyncio
async def test_soar_rbac_separation_and_full_approve_rollback_lifecycle(m3_soar_db):
    tenant = "t-lifecycle"
    analyst = _role_principal("soc_analyst", subject="tier1-analyst", tenant=tenant)
    commander = _role_principal("soc_commander", subject="inc-commander", tenant=tenant)
    approve_guard = resp_api.approve_dep
    rollback_guard = resp_api.rollback_dep

    # Verify RBAC guard: soc_analyst lacks soar.approve and soar.rollback (HTTP 403)
    with pytest.raises(HTTPException) as exc_app:
        await approve_guard(principal=analyst)
    assert exc_app.value.status_code == 403

    with pytest.raises(HTTPException) as exc_rb:
        await rollback_guard(principal=analyst)
    assert exc_rb.value.status_code == 403

    # soc_commander passes both soar.approve and soar.rollback
    assert await approve_guard(principal=commander) is commander
    assert await rollback_guard(principal=commander) is commander

    async with m3_soar_db() as db:
        # Sync incidents first so #4821 starts in Active state
        await inc_api.sync_incidents_endpoint(workspace_id=DEMO_WORKSPACE_ID, payload=None, principal=analyst, db=db)

        # --------------------------------------------------------- Lifecycle 1: network_block_ip on 198.51.100.77
        proposed_ip = await resp_api.propose_response_action(
            resp_api.ProposeActionRequest(
                action_type="network_block_ip",
                target_id=ATTACKER_IP,
                workspace_id=DEMO_WORKSPACE_ID,
                rationale="Block active C2 & credential exfiltration source.",
            ),
            principal=analyst,
            db=db,
        )
        ip_action_id = proposed_ip["id"]
        assert proposed_ip["status"] == "proposed"
        assert proposed_ip["reversible"] is True

        # Approve & execute as soc_commander (default single_approver policy)
        applied_ip = await resp_api.approve_response_action(
            ip_action_id,
            resp_api.ActionDecisionRequest(reason="Confirmed true positive C2 IP."),
            principal=commander,
            db=db,
        )
        assert applied_ip["status"] == "applied"
        assert applied_ip["has_before_state"] is True
        assert applied_ip["has_after_state"] is True
        assert ATTACKER_IP in get_demo_soar_state(tenant, DEMO_WORKSPACE_ID)["blocked_ips"]

        # Verify DB ciphertexts are encrypted at rest
        db_row = await db.get(SoarAction, ip_action_id)
        assert db_row is not None
        assert is_encrypted(db_row.desired_encrypted)
        assert is_encrypted(db_row.before_encrypted)
        assert is_encrypted(db_row.after_encrypted)

        # 1-Click Rollback restores exact prior state (unblocked)
        rolled_ip = await resp_api.rollback_response_action(
            ip_action_id,
            resp_api.ActionDecisionRequest(reason="Change window reverted."),
            principal=commander,
            db=db,
        )
        assert rolled_ip["status"] == "rolled_back"
        assert ATTACKER_IP not in get_demo_soar_state(tenant, DEMO_WORKSPACE_ID)["blocked_ips"]

        # --------------------------------------------------------- Lifecycle 2: incident_update on #4821
        before_inc = await inc_api.get_incident_endpoint(DEMO_WORKSPACE_ID, 4821, principal=analyst, db=db)
        assert before_inc["status"] == "Active"
        assert before_inc["classification"] is None

        prop_inc = await resp_api.propose_response_action(
            resp_api.ProposeActionRequest(
                action_type="incident_update",
                target_id="4821",
                workspace_id=DEMO_WORKSPACE_ID,
                incident_number=4821,
                params={"status": "Closed", "classification": "TruePositive"},
            ),
            principal=analyst,
            db=db,
        )
        app_inc = await resp_api.approve_response_action(
            prop_inc["id"],
            resp_api.ActionDecisionRequest(reason="Contained and documented."),
            principal=commander,
            db=db,
        )
        assert app_inc["status"] == "applied"
        closed_inc = await inc_api.get_incident_endpoint(DEMO_WORKSPACE_ID, 4821, principal=analyst, db=db)
        assert closed_inc["status"] == "Closed"
        assert closed_inc["classification"] == "TruePositive"

        rb_inc = await resp_api.rollback_response_action(
            prop_inc["id"],
            resp_api.ActionDecisionRequest(reason="Reopen for secondary sweep."),
            principal=commander,
            db=db,
        )
        assert rb_inc["status"] == "rolled_back"
        restored_inc = await inc_api.get_incident_endpoint(DEMO_WORKSPACE_ID, 4821, principal=analyst, db=db)
        assert restored_inc["status"] == "Active"
        assert restored_inc["classification"] is None

        # AuditLog verification
        audits = list(
            (await db.execute(select(AuditLog.action).where(AuditLog.tenant_id == tenant))).scalars().all()
        )
        assert {"soar.propose", "soar.approve", "soar.rollback"} <= set(audits)


@pytest.mark.asyncio
async def test_soar_dual_control_policies_and_irreversible_guard(m3_soar_db, monkeypatch):
    tenant = "t-dual"
    cmd1 = _role_principal("soc_commander", subject="commander-1", tenant=tenant)
    cmd2 = _role_principal("admin", subject="commander-2", tenant=tenant)

    cfg = get_settings()
    monkeypatch.setattr(cfg, "soar_approval_policy", "tiered_dual_control")

    async with m3_soar_db() as db:
        listed = await resp_api.get_response_actions(principal=cmd1, db=db)
        assert listed["approval_policy"] == "tiered_dual_control"

        # High-impact network_block_ip requires 2 distinct approvers under tiered_dual_control
        prop = await resp_api.propose_response_action(
            resp_api.ProposeActionRequest(
                action_type="network_block_ip",
                target_id=ATTACKER_IP,
                workspace_id=DEMO_WORKSPACE_ID,
            ),
            principal=cmd1,
            db=db,
        )
        assert prop["requires_dual_approval"] is True

        first = await resp_api.approve_response_action(prop["id"], principal=cmd1, db=db)
        assert first["status"] == "awaiting_second_approval"

        # Same approver cannot provide second approval
        with pytest.raises(HTTPException) as same_exc:
            await resp_api.approve_response_action(prop["id"], principal=cmd1, db=db)
        assert same_exc.value.status_code == 403

        # Second distinct approver executes the action
        second = await resp_api.approve_response_action(prop["id"], principal=cmd2, db=db)
        assert second["status"] == "applied"
        assert second["second_approver"] == "commander-2"

        # Irreversible action (`entra_revoke_sessions`) cannot be rolled back
        monkeypatch.setattr(cfg, "soar_approval_policy", "single_approver")
        rev_prop = await resp_api.propose_response_action(
            resp_api.ProposeActionRequest(
                action_type="entra_revoke_sessions",
                target_id=VICTIM_UPN,
                workspace_id=DEMO_WORKSPACE_ID,
            ),
            principal=cmd1,
            db=db,
        )
        assert rev_prop["reversible"] is False
        rev_app = await resp_api.approve_response_action(rev_prop["id"], principal=cmd1, db=db)
        assert rev_app["status"] == "applied"

        with pytest.raises(HTTPException) as irrev_exc:
            await resp_api.rollback_response_action(rev_prop["id"], principal=cmd1, db=db)
        assert irrev_exc.value.status_code == 400


class _ScriptedSoarWriteProvider(LLMProvider):
    def __init__(self, target_ip: str) -> None:
        self.target_ip = target_ip
        self.turn = 0

    async def stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec] | None = None,
        max_tokens: int | None = None,
    ):
        _ = (messages, tools, max_tokens)
        self.turn += 1
        if self.turn == 1:
            yield StreamEvent(
                type="tool_calls",
                tool_calls=[
                    ToolCallRequest(
                        id="call-soar-1",
                        name="sentinel_propose_soar_action",
                        arguments={
                            "action_type": "network_block_ip",
                            "target_id": self.target_ip,
                            "workspace_id": DEMO_WORKSPACE_ID,
                            "rationale": "Automated containment proposal from Hunt Chat.",
                        },
                    )
                ],
            )
            yield StreamEvent(type="done", prompt_tokens=12, completion_tokens=8)
        else:
            yield StreamEvent(type="token", text="Staged containment proposal awaiting human approval.")
            yield StreamEvent(type="done", prompt_tokens=15, completion_tokens=10)


class _EmptyMcp:
    async def list_tools(self):
        return []

    async def call_tool(self, name: str, arguments: dict[str, Any]):
        return {"isError": False, "content": ["{}"]}

    def close(self) -> None:
        pass


@pytest.mark.asyncio
async def test_mcp_write_tool_and_orchestrator_approval_required_creates_soar_and_approval(m3_soar_db, monkeypatch):
    # 1. Verify sentinel_propose_soar_action is registered with kind == "write"
    tools = {t.name: t for t in build_sentinel_connector_tools()}
    assert "sentinel_propose_soar_action" in tools
    assert tools["sentinel_propose_soar_action"].kind == "write"

    # 2. Verify Orchestrator gated write branch persists real SoarAction + Approval + ToolCall
    monkeypatch.setattr(
        "app.agent.orchestrator.build_provider_for",
        lambda *_: _ScriptedSoarWriteProvider(ATTACKER_IP),
    )
    monkeypatch.setattr(
        "app.agent.orchestrator.build_mcp_client",
        lambda *_a, **_kw: cast(Any, _EmptyMcp()),
    )

    toolset = ConnectorToolset()
    register_sentinel_tools(toolset, workspace_id=DEMO_WORKSPACE_ID)

    orch = Orchestrator(
        get_settings(),
        connector_toolset=toolset,
        chat_id="chat-m3-soar",
        tenant_id="t-orch-soar",
        requested_by="analyst-chat",
        workspace_id=DEMO_WORKSPACE_ID,
        session_factory=m3_soar_db,
    )
    events = [
        ev
        async for ev in orch.run(
            [{"role": "user", "content": f"Block IP {ATTACKER_IP} via SOAR containment"}]
        )
    ]
    app_ev = next(ev for ev in events if ev.type == "approval_required")
    soar_id = app_ev.data["soar_action_id"]
    approval_id = app_ev.data["approval_id"]
    assert soar_id and approval_id

    async with m3_soar_db() as db:
        soar_row = await db.get(SoarAction, soar_id)
        approval_row = await db.get(Approval, approval_id)
        assert soar_row is not None and soar_row.status == "proposed"
        assert soar_row.action_type == "network_block_ip"
        assert soar_row.target_id == ATTACKER_IP
        assert approval_row is not None and approval_row.decision == "pending"
        assert soar_row.tool_call_id == approval_row.tool_call_id
        tc_row = await db.get(ToolCall, soar_row.tool_call_id)
        assert tc_row is not None and tc_row.status == "awaiting_approval"


@pytest.mark.asyncio
async def test_m3_http_routes_rbac_reject_and_strict_dual_control(m3_soar_db, monkeypatch):
    import httpx

    from app.core.db import get_db
    from app.core.security import get_principal
    from app.main import app

    async def _override_db():
        async with m3_soar_db() as session:
            yield session

    transport = httpx.ASGITransport(app=app)

    # 1. Unauthenticated callers receive 401 across all M3 endpoints
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as anon:
        for method, path, body in (
            ("GET", "/api/incidents", None),
            ("POST", "/api/incidents/sync", {}),
            ("GET", "/api/response/actions", None),
            ("POST", "/api/response/propose", {"action_type": "network_block_ip", "target_id": ATTACKER_IP}),
            ("POST", "/api/evidence/capture-kql", {"workspace_id": DEMO_WORKSPACE_ID, "kql_query": "SigninLogs | take 1"}),
        ):
            r = await anon.request(method, path, json=body)
            assert r.status_code in (401, 403), f"{method} {path} returned {r.status_code}"

    # 2. Full HTTP RBAC enforcement (soc_analyst propose=200, approve=403; commander approve/reject/rollback=200)
    active_principal = {"p": _role_principal("soc_analyst", subject="http-analyst", tenant="t-http-m3")}
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_principal] = lambda: active_principal["p"]
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            prop_r = await client.post(
                "/api/response/propose",
                json={
                    "action_type": "network_block_ip",
                    "target_id": ATTACKER_IP,
                    "workspace_id": DEMO_WORKSPACE_ID,
                },
            )
            assert prop_r.status_code == 200
            act_id = prop_r.json()["id"]

            # Hard block over HTTP returns 400
            blk_r = await client.post(
                "/api/response/propose",
                json={
                    "action_type": "network_block_ip",
                    "target_id": "169.254.169.254",
                    "workspace_id": DEMO_WORKSPACE_ID,
                },
            )
            assert blk_r.status_code == 400

            # soc_analyst gets 403 on approve and reject
            app_403 = await client.post(f"/api/response/actions/{act_id}/approve", json={"reason": "try"})
            assert app_403.status_code == 403
            rej_403 = await client.post(f"/api/response/actions/{act_id}/reject", json={"reason": "try"})
            assert rej_403.status_code == 403

            # Switch to soc_commander -> approve & rollback succeed; reject works on a second proposal
            active_principal["p"] = _role_principal("soc_commander", subject="http-cmd-1", tenant="t-http-m3")
            app_200 = await client.post(f"/api/response/actions/{act_id}/approve", json={"reason": "approved"})
            assert app_200.status_code == 200
            assert app_200.json()["status"] == "applied"

            rb_200 = await client.post(f"/api/response/actions/{act_id}/rollback", json={"reason": "revert"})
            assert rb_200.status_code == 200
            assert rb_200.json()["status"] == "rolled_back"

            # Reject flow + strict_dual_control on low-risk incident_comment
            prop2 = await client.post(
                "/api/response/propose",
                json={"action_type": "incident_comment", "target_id": "4821", "workspace_id": DEMO_WORKSPACE_ID},
            )
            rej_200 = await client.post(
                f"/api/response/actions/{prop2.json()['id']}/reject",
                json={"reason": "not needed"},
            )
            assert rej_200.status_code == 200
            assert rej_200.json()["status"] == "rejected"

            monkeypatch.setattr(get_settings(), "soar_approval_policy", "strict_dual_control")
            prop3 = await client.post(
                "/api/response/propose",
                json={"action_type": "incident_comment", "target_id": "4821", "workspace_id": DEMO_WORKSPACE_ID},
            )
            sid3 = prop3.json()["id"]
            first_strict = await client.post(f"/api/response/actions/{sid3}/approve", json={})
            assert first_strict.status_code == 200
            assert first_strict.json()["status"] == "awaiting_second_approval"

            active_principal["p"] = _role_principal("admin", subject="http-admin-2", tenant="t-http-m3")
            second_strict = await client.post(f"/api/response/actions/{sid3}/approve", json={})
            assert second_strict.status_code == 200
            assert second_strict.json()["status"] == "applied"
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_principal, None)

