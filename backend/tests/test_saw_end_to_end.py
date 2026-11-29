"""Comprehensive Milestone M5 End-to-End ASGI Integration & Starter Catalog Tests.

Exercises the complete Sentinel Agentic Workbench (`SAW`) journey in-process via
`httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver")`
with isolated SQLite + `.data` registries and zero live Azure/LLM network calls.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import ASGITransport
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.auth.passwords import hash_password
from app.auth.service import seed_admin
from app.automations import agents as agents_reg
from app.connectors import registry as conn_reg
from app.core import app_settings, config as cfg_mod, db as db_mod, llm_config, netaccess
from app.core.db import Base, get_db
from app.demo_catalog import ATTACKER_IP, DEMO_WORKSPACE_ID, VICTIM_UPN
from app.evidence import registry as ev_reg
from app.insights import registry as ins_reg, runs as ins_runs, snapshots as ins_snaps
from app.insights import sources as ins_sources
from app.main import app
from app.models.auth import Role, User, UserRole
from app.playbooks import registry as pb_reg
from app.response import service as soar_service
from app.workbooks import registry as wb_reg
from app.workspaces import registry as ws_reg, ti_registry as ti_reg


@pytest.fixture
async def saw_e2e_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolate DB, `.data` JSON stores, network access, and ambient LLM state per test."""
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    db_file = data_dir / "saw_e2e.db"
    async_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    # Redirect JSON-backed registries to isolated tmp_path files
    monkeypatch.setattr(ws_reg, "_PATH", data_dir / "sentinel_workspaces.json")
    monkeypatch.setattr(ti_reg, "_PATH", data_dir / "ti_providers.json")
    monkeypatch.setattr("app.demo_catalog._STATE_PATH", data_dir / "demo_workspace.json")
    monkeypatch.setattr(ev_reg, "_INDEX", data_dir / "evidence_locker.json")
    monkeypatch.setattr(ev_reg, "_BLOB_DIR", data_dir / "evidence_blobs")
    monkeypatch.setattr(conn_reg, "_PATH", data_dir / "connectors.json")
    monkeypatch.setattr(agents_reg, "_PATH", data_dir / "custom_agents.json")
    monkeypatch.setattr(wb_reg, "_PATH", data_dir / "workbooks.json")
    monkeypatch.setattr(pb_reg, "_PATH", data_dir / "playbooks.json")
    monkeypatch.setattr(ins_reg, "_PATH", data_dir / "insight_packs.json")
    monkeypatch.setattr(ins_runs, "_DIR", data_dir / "insight_runs")
    monkeypatch.setattr(ins_snaps, "_PATH", data_dir / "insight_snapshots.json")
    monkeypatch.setattr("app.live_watch.service._PATH", data_dir / "live_watch_campaigns.json")
    monkeypatch.setattr("app.core.azure_connections._PATH", data_dir / "azure_connections.json")
    monkeypatch.setenv("SAW_INCIDENT_FILES_DIR", str(data_dir / "incident_files"))
    entra_dir = data_dir / "entra"
    monkeypatch.setattr("app.entra.cache._ROOT", entra_dir)
    monkeypatch.setattr("app.entra.cache._INDEX", entra_dir / "index.json")
    from app.entra import cache as entra_cache, snapshot as entra_snap

    entra_cache.clear_memo()
    entra_snap._analysis_memo.clear()
    monkeypatch.setattr(app_settings, "_PATH", data_dir / "app_settings.json")
    monkeypatch.setattr(llm_config, "_CONFIG_PATH", data_dir / "llm_config.json")
    monkeypatch.setattr("app.auth.settings._PATH", data_dir / "auth_settings.json")
    monkeypatch.setattr(netaccess, "effective_mode", lambda: "off")

    # Deterministic offline execution (no ambient developer LLM calls)
    monkeypatch.setattr("app.coverage.service._is_llm_configured", lambda: False)
    monkeypatch.setattr("app.finops.service._is_llm_configured", lambda: False)
    monkeypatch.setattr("app.warroom.orchestrator._is_llm_configured", lambda: False)

    async def _stub_aify_complete(_messages: list[dict[str, Any]]) -> str:
        return (
            '{"narrative": "Deterministic KQL workbook summary.", '
            '"severity": "warning", '
            f'"structured": {{"indicator": "{ATTACKER_IP}", "count": 5}}}}'
        )

    monkeypatch.setattr("app.workbooks.aify._complete", _stub_aify_complete)

    # Isolate settings & SQLAlchemy engine / SessionLocal
    live_settings = cfg_mod.get_settings()
    monkeypatch.setattr(live_settings, "database_url", async_url)
    monkeypatch.setattr(live_settings, "dev_auth", False)
    monkeypatch.setattr(live_settings, "environment", "local")
    monkeypatch.setattr("app.core.security.settings", live_settings)
    monkeypatch.setattr("app.api.auth.settings", live_settings)

    engine = create_async_engine(async_url, connect_args={"timeout": 30})
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    monkeypatch.setattr(db_mod, "SessionLocal", maker)

    async def _override_get_db():
        async with maker() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db

    # Reset in-memory demo SOAR overlay for clean before/after assertions
    soar_service._DEMO_SOAR_STATE.clear()

    # Seed system roles, bootstrap admin, and a Tier-1 soc_analyst account
    async with maker() as db:
        await seed_admin(db)
        from sqlalchemy import select

        analyst_role = (
            await db.execute(select(Role).where(Role.name == "soc_analyst"))
        ).scalar_one()
        analyst_user = User(
            email="tier1@contoso.com",
            username="tier1",
            display_name="Tier-1 SOC Analyst",
            password_hash=hash_password("AnalystPass123!"),
            status="active",
            auth_source="local",
            must_change_password=False,
            tenant_id="default",
        )
        db.add(analyst_user)
        await db.flush()
        db.add(UserRole(user_id=analyst_user.id, role_id=analyst_role.id))
        await db.commit()

    try:
        yield {"maker": maker, "data_dir": data_dir}
    finally:
        app.dependency_overrides.pop(get_db, None)
        soar_service._DEMO_SOAR_STATE.clear()
        await engine.dispose()


async def _login_admin_client(client: httpx.AsyncClient) -> None:
    """Authenticate bootstrap admin and complete forced first-login password rotation."""
    r_login = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "admin"},
    )
    assert r_login.status_code == 200, r_login.text
    r_pw = await client.post(
        "/api/auth/change-password",
        json={"current_password": "admin", "new_password": "SawAdminStrongPassword9!"},
    )
    assert r_pw.status_code == 200, r_pw.text


@pytest.mark.asyncio
async def test_m5_seeders_agents_playbooks_and_insight_packs(saw_e2e_env):
    """Verify M5 SOC Agent Studio categories/specialists, Hunting Playbooks & Insight Packs."""
    _ = saw_e2e_env

    # 1. Verify the 7 SOC Agent Studio categories (+ general fallback) & specialist seed
    cat_ids = [c["id"] for c in agents_reg.AGENT_CATEGORIES]
    assert cat_ids == [
        "network_cloud",
        "identity_ueba",
        "phishing_email",
        "endpoint_host",
        "threat_intel",
        "detection_eng",
        "siem_finops",
        "general",
    ]
    seeded_agents = agents_reg.seed_if_empty()
    assert seeded_agents >= 6
    assert agents_reg.seed_if_empty() == 0  # idempotent

    agents = agents_reg.list_agents()
    names = {a["name"] for a in agents}
    assert {
        "External IP Multi-Cloud Hunter",
        "Multi-Cloud & Firewall Network Forensics",
        "Entra Token & UEBA Investigator",
        "Phishing & URL Triage",
        "MITRE Detection Engineer",
        "Sentinel FinOps & Zombie-Table Auditor",
    } <= names
    for agent in agents:
        assert agent["category"] in set(cat_ids) - {"general"}
        tools = agent["connector_tools"]
        assert any(t.startswith("sentinel_") for t in tools)
        # Read-only specialist posture: SOAR containment tool withheld by default
        assert "sentinel_propose_soar_action" not in tools

    # 2. Seed starter KQL Workbooks & 3 multi-step Hunting Playbooks
    seeded_wbs = wb_reg.seed_if_empty()
    assert seeded_wbs >= 6
    seeded_pbs = pb_reg.seed_if_empty()
    assert seeded_pbs == 3
    assert pb_reg.seed_if_empty() == 0  # idempotent

    playbooks = pb_reg.list_playbooks()
    pb_names = {p["name"]: p for p in playbooks}
    assert set(pb_names) == {
        "External Threat Actor IP Full Sweep",
        "Compromised Cloud IAM & Entra Pivot",
        "Daily Silent Connector & Zombie Table Audit",
    }
    valid_wb_ids = {w["id"] for w in wb_reg.list_workbooks()}
    for pb in playbooks:
        assert len(pb["steps"]) == 3
        for step in pb["steps"]:
            assert step["workbook_id"] in valid_wb_ids

    # 3. Seed Morning SOC Shift Briefing & Weekly FinOps/Coverage Digest Insight Packs
    seeded_packs = ins_reg.seed_if_empty()
    assert seeded_packs >= 2
    assert ins_reg.seed_if_empty() == 0  # idempotent
    packs_by_id = {p["id"]: p for p in ins_reg.list_packs()}
    assert "morning-soc-shift-briefing" in packs_by_id
    assert packs_by_id["morning-soc-shift-briefing"]["name"] == "Morning SOC Shift Briefing"
    assert "weekly-sentinel-finops-coverage-digest" in packs_by_id
    assert (
        packs_by_id["weekly-sentinel-finops-coverage-digest"]["name"]
        == "Weekly Sentinel FinOps & Coverage Digest"
    )

    # 4. Verify ASGI endpoints + playbook execution + out-of-the-box Insight Pack gather
    transport = ASGITransport(app=app)
    headers = {"Origin": "http://testserver"}
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver", headers=headers
    ) as client:
        await _login_admin_client(client)

        r_demo = await client.post("/api/admin/demo/load", json={})
        assert r_demo.status_code == 200

        r_ag = await client.get("/api/admin/automations/agents")
        assert r_ag.status_code == 200
        assert len(r_ag.json()["agents"]) == seeded_agents
        assert [c["id"] for c in r_ag.json()["categories"]] == cat_ids

        r_pb = await client.get("/api/playbooks")
        assert r_pb.status_code == 200
        assert len(r_pb.json()["playbooks"]) == 3

        # Execute all 3 seeded Hunting Playbooks end-to-end against Demo Workspace
        for pb_title in (
            "External Threat Actor IP Full Sweep",
            "Compromised Cloud IAM & Entra Pivot",
            "Daily Silent Connector & Zombie Table Audit",
        ):
            pb_id = pb_names[pb_title]["id"]
            r_run = await client.post(f"/api/playbooks/{pb_id}/run", json={})
            assert r_run.status_code == 200, f"{pb_title} failed: {r_run.text}"
            pb_result = r_run.json()["result"]
            assert pb_result["status"] == "succeeded", f"{pb_title}: {pb_result}"
            assert len(pb_result["steps"]) == 3
            assert all(s.get("status") == "succeeded" for s in pb_result["steps"])

        r_packs = await client.get("/api/insights/packs")
        assert r_packs.status_code == 200
        pack_ids = {p["id"] for p in r_packs.json()["packs"]}
        assert {
            "morning-soc-shift-briefing",
            "weekly-sentinel-finops-coverage-digest",
        } <= pack_ids

        # Out-of-the-box source gather populates active incidents, silent sources & zombie tables
        gathered = await ins_sources.gather(
            ["active_incidents", "ConnectorHealth", "FinOpsSpikes"],
            {"mode": "workspace", "workspace_id": DEMO_WORKSPACE_ID},
            tenant_id="default",
            lookback_hours=24,
            filters={"min_risk": "low"},
        )
        by_source = {b["source"]: b for b in gathered}
        assert by_source["active_incidents"]["ok"] is True
        assert "high_severity_incident" in by_source["active_incidents"]["flag_codes"]
        assert by_source["ConnectorHealth"]["ok"] is True
        assert "silent_log_source" in by_source["ConnectorHealth"]["flag_codes"]
        assert by_source["FinOpsSpikes"]["ok"] is True
        assert {"ingestion_spike", "zombie_table"} <= by_source["FinOpsSpikes"]["flag_codes"]


@pytest.mark.asyncio
async def test_saw_complete_end_to_end_asgi_journey(saw_e2e_env):
    """Exercise all 8 stages of the Sentinel Agentic Workbench journey over ASGITransport."""
    _ = saw_e2e_env
    transport = ASGITransport(app=app)
    headers = {"Origin": "http://testserver"}

    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver", headers=headers
    ) as client:
        await _login_admin_client(client)

        # ------------------------------------------------------------------
        # 1. POST /api/admin/demo/load loads `contoso-global-sec-ws`
        # ------------------------------------------------------------------
        r_load = await client.post("/api/admin/demo/load", json={})
        assert r_load.status_code == 200, r_load.text
        load_json = r_load.json()
        assert load_json["ok"] is True
        assert load_json["workspace_id"] == DEMO_WORKSPACE_ID
        assert load_json["status"]["loaded"] is True
        assert not load_json["errors"]

        # ------------------------------------------------------------------
        # 2. GET /api/dashboard/soc-overview returns KPIs, 198.51.100.77 & CiscoASA-Branch-EU
        # ------------------------------------------------------------------
        r_dash = await client.get("/api/dashboard/soc-overview")
        assert r_dash.status_code == 200, r_dash.text
        dash = r_dash.json()
        assert dash["workspace_id"] == DEMO_WORKSPACE_ID
        kpis = dash["kpis"]
        assert kpis["active_incidents"] >= 2
        assert kpis["high_severity_incidents"] >= 1
        assert kpis["billable_gb_24h"] > 0
        assert kpis["zombie_tables_count"] >= 1
        assert kpis["silent_connectors_count"] >= 1
        assert kpis["connected_workspaces"] >= 1
        assert any(g["ip"] == ATTACKER_IP for g in dash["geo_threats"])
        silent_conns = {
            c["id"]: c for c in dash["connector_strip"] if c["status"] == "silent"
        }
        assert "CiscoASA-Branch-EU" in silent_conns

        # ------------------------------------------------------------------
        # 3. POST /api/hunt/sweep on 198.51.100.77 matches multi-cloud tables
        # ------------------------------------------------------------------
        r_sweep = await client.post(
            "/api/hunt/sweep",
            json={
                "indicator": ATTACKER_IP,
                "workspace_id": DEMO_WORKSPACE_ID,
                "lookback": "14d",
            },
        )
        assert r_sweep.status_code == 200, r_sweep.text
        sweep = r_sweep.json()
        assert sweep["ok"] is True
        assert sweep["indicator"] == ATTACKER_IP
        assert sweep["total_hits"] > 1000
        matched_tables = {
            str(m.get("table_name") or m.get("table")) if isinstance(m, dict) else str(m)
            for m in sweep["tables_matched"]
        }
        assert {"AWSVPCFlow", "AWSCloudTrail", "SigninLogs"} <= matched_tables

        # ------------------------------------------------------------------
        # 4. POST /api/hunt/query executes KQL, blocks .drop, & emits SEM0100 SrcIpAddr hint
        # ------------------------------------------------------------------
        r_kql_ok = await client.post(
            "/api/hunt/query",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "kql": f'AWSVPCFlow | where SrcIpAddr == "{ATTACKER_IP}" and Action == "ACCEPT" | take 10',
                "timespan": "P7D",
            },
        )
        assert r_kql_ok.status_code == 200, r_kql_ok.text
        kql_ok = r_kql_ok.json()
        assert kql_ok["ok"] is True
        assert kql_ok["row_count"] == 10
        assert kql_ok["scanned_bytes"] > 0

        r_kql_drop = await client.post(
            "/api/hunt/query",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "kql": ".drop table AWSVPCFlow",
            },
        )
        assert r_kql_drop.status_code == 200
        kql_drop = r_kql_drop.json()
        assert kql_drop["ok"] is False
        assert kql_drop["error_code"] == "forbidden_command"

        r_kql_sem = await client.post(
            "/api/hunt/query",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "kql": f'AWSVPCFlow | where SrcIP == "{ATTACKER_IP}"',
                "timespan": "P7D",
            },
        )
        assert r_kql_sem.status_code == 200
        kql_sem = r_kql_sem.json()
        assert kql_sem["ok"] is False
        assert kql_sem["error_code"] == "SEM0100"
        assert "SrcIpAddr" in kql_sem["error_hint"]

        # ------------------------------------------------------------------
        # 5. POST /api/warroom/runs on 198.51.100.77 + AttackGraph get & expand-node
        # ------------------------------------------------------------------
        r_wr = await client.post(
            "/api/warroom/runs",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "seed_prompt": f"Investigate suspected CloudPivot intrusion from {ATTACKER_IP}",
                "incident_number": 4821,
            },
        )
        assert r_wr.status_code == 200, r_wr.text
        wr = r_wr.json()
        assert wr["verdict"] == "true_positive"
        assert len(wr["kill_chain_json"]) >= 5
        assert {"T1595", "T1552.005", "T1078.004"} <= {
            step["mitre_technique_id"] for step in wr["kill_chain_json"]
        }
        assert len(wr["skeptic_checks_json"]) >= 2
        assert any(c["outcome"] == "refuted" for c in wr["skeptic_checks_json"])

        graph_id = wr["attack_graph_id"]
        assert graph_id
        r_graph = await client.get(f"/api/attack-graph/{graph_id}")
        assert r_graph.status_code == 200, r_graph.text
        graph_data = r_graph.json()["graph"]
        assert graph_data["id"] == graph_id
        assert graph_data["node_count"] >= 6
        assert graph_data["edge_count"] >= 5

        target_node_id = next(
            (
                n["id"]
                for n in graph_data["nodes"]
                if ATTACKER_IP in str(n.get("label") or n.get("id") or "")
            ),
            graph_data["nodes"][0]["id"],
        )
        r_expand = await client.post(
            f"/api/attack-graph/{graph_id}/expand-node",
            json={"node_id": target_node_id, "lookback": "14d"},
        )
        assert r_expand.status_code == 200, r_expand.text
        assert r_expand.json()["graph"]["id"] == graph_id

        # ------------------------------------------------------------------
        # 6. Incidents sync/triage/promote-case + SHA-256 Evidence + STIX & PDF (%PDF-)
        # ------------------------------------------------------------------
        r_sync = await client.post(
            "/api/incidents/sync",
            json={"workspace_id": DEMO_WORKSPACE_ID},
        )
        assert r_sync.status_code == 200, r_sync.text
        synced_by_num = {
            inc["incident_number"]: inc for inc in r_sync.json()["incidents"]
        }
        assert 4821 in synced_by_num
        assert synced_by_num[4821]["ai_triage_score"] >= 90

        r_triage = await client.post(
            f"/api/incidents/{DEMO_WORKSPACE_ID}/4821/triage",
            json={},
        )
        assert r_triage.status_code == 200, r_triage.text
        triage = r_triage.json()
        assert "4821" in triage["ai_summary"]
        assert any(
            a["action_type"] == "network_block_ip"
            for a in triage["recommended_actions"]
        )

        r_promote = await client.post(
            f"/api/incidents/{DEMO_WORKSPACE_ID}/4821/promote-case",
            json={},
        )
        assert r_promote.status_code == 200, r_promote.text
        case = r_promote.json()["case"]
        case_id = case["id"]
        assert case["sentinel_incident_number"] == 4821

        r_cap = await client.post(
            "/api/evidence/capture-kql",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "case_id": case_id,
                "title": "Operation CloudPivot SigninLogs Proof",
                "kql_query": (
                    f'SigninLogs | where IPAddress == "{ATTACKER_IP}" '
                    "| summarize Hits=count() by UserPrincipalName"
                ),
                "timespan": "P7D",
            },
        )
        assert r_cap.status_code == 200, r_cap.text
        ev_item = r_cap.json()["item"]
        ev_digest = r_cap.json()["sha256_digest"]
        assert len(ev_digest) == 64

        r_verify = await client.post(
            f"/api/evidence/{ev_item['id']}/verify-sha256",
            json={},
        )
        assert r_verify.status_code == 200, r_verify.text
        ver = r_verify.json()
        assert ver["verified"] is True
        assert ver["expected_sha256"] == ev_digest
        assert ver["computed_sha256"] == ev_digest

        r_verify_flat = await client.post(
            "/api/evidence/verify-sha256",
            json={"item_id": ev_item["id"]},
        )
        assert r_verify_flat.status_code == 200
        assert r_verify_flat.json()["verified"] is True

        r_stix = await client.get(f"/api/cases/{case_id}/export-stix")
        assert r_stix.status_code == 200, r_stix.text
        stix = r_stix.json()
        assert stix["type"] == "bundle"
        assert ATTACKER_IP in str(stix["objects"])
        assert VICTIM_UPN in str(stix["objects"])

        r_pdf = await client.post(f"/api/cases/{case_id}/export-pdf", json={})
        assert r_pdf.status_code == 200
        assert r_pdf.headers["content-type"].startswith("application/pdf")
        assert r_pdf.content.startswith(b"%PDF-")

        # ------------------------------------------------------------------
        # 7. Safe SOAR: reject IMDS & break-glass, enforce RBAC, approve & rollback 198.51.100.77
        # ------------------------------------------------------------------
        r_imds = await client.post(
            "/api/response/propose",
            json={
                "action_type": "network_block_ip",
                "target_id": "169.254.169.254",
                "workspace_id": DEMO_WORKSPACE_ID,
            },
        )
        assert r_imds.status_code == 400
        assert "169.254" in r_imds.json()["detail"]

        r_bg = await client.post(
            "/api/response/propose",
            json={
                "action_type": "entra_disable_user",
                "target_id": "breakglass@contoso.com",
                "workspace_id": DEMO_WORKSPACE_ID,
            },
        )
        assert r_bg.status_code == 400
        assert "break-glass" in r_bg.json()["detail"].lower()

        # Tier-1 analyst proposes containment on 198.51.100.77, cannot self-approve (403)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver", headers=headers
        ) as analyst_client:
            r_al = await analyst_client.post(
                "/api/auth/login",
                json={"username": "tier1", "password": "AnalystPass123!"},
            )
            assert r_al.status_code == 200
            r_prop = await analyst_client.post(
                "/api/response/propose",
                json={
                    "action_type": "network_block_ip",
                    "target_id": ATTACKER_IP,
                    "workspace_id": DEMO_WORKSPACE_ID,
                    "case_id": case_id,
                    "rationale": "Block active Operation CloudPivot C2 egress/ingress.",
                },
            )
            assert r_prop.status_code == 200, r_prop.text
            action_id = r_prop.json()["action"]["id"]
            assert r_prop.json()["status"] == "proposed"

            r_unauth_app = await analyst_client.post(
                f"/api/response/actions/{action_id}/approve",
                json={"reason": "Attempted Tier-1 self-approval"},
            )
            assert r_unauth_app.status_code == 403

        # Admin / approver executes approval -> verifies blocked -> rolls back cleanly
        r_approve = await client.post(
            f"/api/response/actions/{action_id}/approve",
            json={"reason": "Confirmed multi-cloud intrusion in Case #4821."},
        )
        assert r_approve.status_code == 200, r_approve.text
        assert r_approve.json()["status"] == "applied"
        assert ATTACKER_IP in soar_service.get_demo_soar_state("default", DEMO_WORKSPACE_ID)["blocked_ips"]

        r_rollback = await client.post(
            f"/api/response/actions/{action_id}/rollback",
            json={"reason": "Post-containment rollback verification."},
        )
        assert r_rollback.status_code == 200, r_rollback.text
        assert r_rollback.json()["status"] == "rolled_back"
        assert ATTACKER_IP not in soar_service.get_demo_soar_state("default", DEMO_WORKSPACE_ID)["blocked_ips"]

        # ------------------------------------------------------------------
        # 8. Proactive SOC Hub: Coverage, Rule Studio, FinOps, DCR, Health & Rule Tuner
        # ------------------------------------------------------------------
        r_cov = await client.post(
            "/api/coverage/scan",
            json={"workspace_id": DEMO_WORKSPACE_ID},
        )
        assert r_cov.status_code == 200, r_cov.text
        cov = r_cov.json()
        assert {c["status"] for c in cov["matrix"]} == {
            "covered",
            "broken_rule",
            "untapped_telemetry",
            "telemetry_gap",
        }

        r_gen = await client.post(
            "/api/coverage/rule-studio/generate",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "technique_id": "T1552.005",
                "table_name": "AWSCloudTrail",
                "scenario": "Detect stolen EC2 AssumedRole STS credentials used outside AWS.",
            },
        )
        assert r_gen.status_code == 200, r_gen.text
        draft_rule = r_gen.json()
        assert "EventName" in draft_rule["kql_query"]
        assert "UserIdentityArn" in draft_rule["kql_query"]

        r_bt = await client.post(
            "/api/coverage/rule-studio/backtest",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "rule_title": draft_rule["title"],
                "kql_query": draft_rule["kql_query"],
                "lookback_days": 30,
            },
        )
        assert r_bt.status_code == 200, r_bt.text
        bt = r_bt.json()
        assert len(bt["daily_buckets"]) >= 30
        assert bt["total_simulated_hits"] >= 14

        r_fin = await client.post(
            "/api/finops/analyze",
            json={"workspace_id": DEMO_WORKSPACE_ID, "lookback_days": 30},
        )
        assert r_fin.status_code == 200, r_fin.text
        fin = r_fin.json()
        zombies = {z["table_name"]: z for z in fin["zombie_tables"]}
        assert "LegacyProxy_CL" in zombies
        assert zombies["LegacyProxy_CL"]["daily_gb"] == 42.0
        assert zombies["LegacyProxy_CL"]["referenced_by_count"] == 0

        r_dcr = await client.post(
            "/api/finops/dcr-transform",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "table_name": "CommonSecurityLog",
                "transform_kql": (
                    'source | where not(Computer == "fw-dc-01" and DestinationPort == 53) '
                    "| project-away RequestURL"
                ),
                "dcr_name": "dcr-panos-dns-filter",
            },
        )
        assert r_dcr.status_code == 200, r_dcr.text
        dcr = r_dcr.json()
        assert dcr["valid"] is True
        assert dcr["estimated_monthly_savings_usd"] > 1000.0

        r_health = await client.post(
            "/api/connector-health/check",
            json={"workspace_id": DEMO_WORKSPACE_ID},
        )
        assert r_health.status_code == 200, r_health.text
        silent_sources = {s["name"]: s for s in r_health.json()["silent_sources"]}
        assert "CiscoASA-Branch-EU" in silent_sources
        assert silent_sources["CiscoASA-Branch-EU"]["hours_silent"] >= 18.0

        r_tune = await client.post(
            "/api/rule-tuning/analyze",
            json={"workspace_id": DEMO_WORKSPACE_ID},
        )
        assert r_tune.status_code == 200, r_tune.text
        proposals = r_tune.json()["proposals"]
        assert len(proposals) >= 1
        s3_prop = next(
            p for p in proposals if p["rule_name"] == "Suspicious AWS S3 Enumeration"
        )
        assert s3_prop["tp_retention_pct"] == 100.0
        assert s3_prop["backtest_reduction_pct"] >= 80.0


@pytest.mark.asyncio
async def test_demo_load_full_activity_and_clean_unload_preserves_live_data(saw_e2e_env):
    """Verify generating demo data, exercising all SOC surfaces, and removing it leaves zero demo residue while preserving live records."""
    from sqlalchemy import func, select

    from app.models import (
        AttackGraphRecord,
        Case,
        Chat,
        ConnectorHealthRun,
        FinOpsSnapshot,
        MitreCoverageRun,
        RecentItem,
        RuleBacktestRun,
        RuleTuningProposal,
        SentinelIncidentCache,
        SoarAction,
        WarRoomRun,
        WorkspaceTableSchema,
    )

    maker = saw_e2e_env["maker"]
    transport = ASGITransport(app=app)
    headers = {"Origin": "http://testserver"}

    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver", headers=headers
    ) as client:
        await _login_admin_client(client)

        # ------------------------------------------------------------------
        # 1. Cold state (0 workspaces, no demo): read/sync endpoints must NOT synthesize demo data
        # ------------------------------------------------------------------
        r_status0 = await client.get("/api/admin/demo/status")
        assert r_status0.status_code == 200
        assert r_status0.json()["loaded"] is False

        r_dash_cold = await client.get("/api/dashboard/soc-overview")
        assert r_dash_cold.status_code == 200
        dash_cold = r_dash_cold.json()
        assert dash_cold["demo_loaded"] is False
        assert dash_cold["workspace_id"] is None
        assert dash_cold["kpis"]["connected_workspaces"] == 0
        assert dash_cold["kpis"]["active_incidents"] == 0
        assert dash_cold["geo_threats"] == []
        assert dash_cold["connector_strip"] == []

        assert (await client.get("/api/coverage/latest")).json()["run"] is None
        assert (await client.get("/api/finops/latest")).json()["snapshot"] is None
        assert (await client.get("/api/connector-health/latest")).json()["run"] is None
        assert (await client.post("/api/incidents/sync", json={})).json()["synced_count"] == 0
        assert (await client.get("/api/entra/posture")).json()["meta"]["loaded"] is False

        # ------------------------------------------------------------------
        # 2. Create real/live workspace, Case, Chat, and Evidence snapshot that must survive purge
        # ------------------------------------------------------------------
        r_live_ws = await client.post(
            "/api/workspaces",
            json={
                "id": "live-prod-sentinel-ws",
                "display_name": "Live Prod Sentinel",
                "workspace_name": "live-prod-sentinel-ws",
                "customer_id": "11111111-2222-4333-8444-555555555555",
                "subscription_id": "22222222-3333-4444-8555-666666666666",
                "resource_group": "rg-live-secops",
                "auth_mode": "azure_cli",
                "pricing_tier": "PerGB2018",
                "is_default": True,
            },
        )
        assert r_live_ws.status_code == 200, r_live_ws.text

        r_live_case = await client.post(
            "/api/cases",
            json={
                "title": "Live Production Investigation",
                "severity": "high",
                "workspace_id": "live-prod-sentinel-ws",
            },
        )
        assert r_live_case.status_code == 200, r_live_case.text
        live_case_body = r_live_case.json()
        live_case_id = (live_case_body.get("case") or live_case_body)["id"]

        r_live_chat = await client.post(
            "/api/chats",
            json={"title": "Live Prod Hunt", "workspace_id": "live-prod-sentinel-ws"},
        )
        assert r_live_chat.status_code == 200, r_live_chat.text
        live_chat_id = r_live_chat.json()["id"]

        live_snap = ev_reg.create_snapshot(
            tenant_id="default",
            name="Live Forensic Bundle",
            scope={"kind": "workspace", "id": "live-prod-sentinel-ws", "workspace_id": "live-prod-sentinel-ws"},
            included=["findings"],
            retention_class="audit",
            tags=["live-audit"],
            content={"findings": {"items": [{"check_id": "live_1", "status": "fail"}]}},
            created_by="admin",
            demo=False,
        )

        # ------------------------------------------------------------------
        # 3. Load Demo Data and verify all 5 subsystems + Entra + idempotent Evidence seed
        # ------------------------------------------------------------------
        r_load = await client.post("/api/admin/demo/load", json={})
        assert r_load.status_code == 200, r_load.text
        load_body = r_load.json()
        assert load_body["ok"] is True
        assert not load_body["errors"]
        assert load_body["status"]["loaded"] is True
        assert load_body["status"]["present"] == {
            "workspace": True,
            "evidence_locker": True,
            "connectors": True,
            "live_watch": True,
            "entra": True,
        }
        assert {
            "table_schemas",
            "incident_cache",
            "cases",
            "chats",
            "warroom_runs",
            "attack_graphs",
            "soar_actions",
            "proactive_snapshots",
            "insight_runs",
        } <= set(load_body["seeded"])

        # Entra posture now works out-of-the-box via demo-entra-tenant
        r_entra = await client.get("/api/entra/posture")
        assert r_entra.status_code == 200, r_entra.text
        assert r_entra.json()["meta"]["loaded"] is True
        assert r_entra.json()["score"]["score"] > 0

        # Live Watch campaign seeded even when another workspace exists
        r_lw = await client.get(f"/api/live-watch/campaigns?workspace_id={DEMO_WORKSPACE_ID}")
        assert r_lw.status_code == 200
        assert any(c["is_demo"] for c in r_lw.json()["campaigns"])

        # Evidence demo seed endpoint is idempotent (no duplicate demo pairs)
        r_ev_reseed = await client.post("/api/evidence/demo/seed", json={})
        assert r_ev_reseed.status_code == 200
        demo_snaps = [
            s for s in ev_reg.list_snapshots("default", include_deleted=True) if s.get("demo")
        ]
        assert len(demo_snaps) == 2

        # Incident triage score matches sync_incidents deterministically (4821 -> 95)
        r_incs = await client.get(f"/api/incidents?workspace_id={DEMO_WORKSPACE_ID}")
        assert r_incs.status_code == 200
        inc_4821 = next(i for i in r_incs.json()["incidents"] if i["incident_number"] == 4821)
        assert inc_4821["ai_triage_score"] == 95

        # ------------------------------------------------------------------
        # 4. Generate user-driven artifacts across every demo surface
        # ------------------------------------------------------------------
        r_wr = await client.post(
            "/api/warroom/runs",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "seed_prompt": f"Investigate {ATTACKER_IP}",
                "incident_number": 4821,
            },
        )
        assert r_wr.status_code == 200
        wr_id = r_wr.json()["id"]

        assert (await client.post("/api/coverage/scan", json={"workspace_id": DEMO_WORKSPACE_ID})).status_code == 200
        assert (
            await client.post(
                "/api/coverage/rule-studio/backtest",
                json={
                    "workspace_id": DEMO_WORKSPACE_ID,
                    "rule_title": "Demo Backtest",
                    "kql_query": f'AWSVPCFlow | where SrcIpAddr == "{ATTACKER_IP}"',
                    "lookback_days": 14,
                },
            )
        ).status_code == 200
        assert (await client.post("/api/finops/analyze", json={"workspace_id": DEMO_WORKSPACE_ID})).status_code == 200
        assert (await client.post("/api/connector-health/check", json={"workspace_id": DEMO_WORKSPACE_ID})).status_code == 200
        assert (await client.post("/api/rule-tuning/analyze", json={"workspace_id": DEMO_WORKSPACE_ID})).status_code == 200

        r_demo_case = await client.post(f"/api/incidents/{DEMO_WORKSPACE_ID}/4821/promote-case", json={})
        assert r_demo_case.status_code == 200
        demo_case_id = r_demo_case.json()["case"]["id"]

        r_cap = await client.post(
            "/api/evidence/capture-kql",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "case_id": demo_case_id,
                "title": "Demo KQL Envelope",
                "kql_query": f'SigninLogs | where IPAddress == "{ATTACKER_IP}"',
                "timespan": "P7D",
            },
        )
        assert r_cap.status_code == 200
        assert r_cap.json()["item"]["demo"] is True

        # Demo chats created via workspace_id AND via legacy connection_id handoff
        r_demo_chat_ws = await client.post(
            "/api/chats",
            json={"title": "Demo Hunt (workspace_id)", "workspace_id": DEMO_WORKSPACE_ID},
        )
        assert r_demo_chat_ws.status_code == 200
        demo_chat_ws_id = r_demo_chat_ws.json()["id"]

        r_demo_chat_conn = await client.post(
            "/api/chats",
            json={"title": "Demo Hunt (connection_id)", "connection_id": DEMO_WORKSPACE_ID},
        )
        assert r_demo_chat_conn.status_code == 200

        # Recent item pointing to demo War Room run
        r_ri = await client.put(
            "/api/dashboard/recent-items",
            json={
                "kind": "warroom",
                "item_key": wr_id,
                "title": "Demo War Room #4821",
                "route": f"/warroom/{wr_id}",
                "workspace_id": DEMO_WORKSPACE_ID,
            },
        )
        assert r_ri.status_code == 200

        # Stage & apply a Demo SOAR containment action (mutating _DEMO_SOAR_STATE)
        r_prop = await client.post(
            "/api/response/propose",
            json={
                "action_type": "watchlist_upsert",
                "target_id": ATTACKER_IP,
                "workspace_id": DEMO_WORKSPACE_ID,
                "params": {"watchlist_alias": "HighRiskIPs"},
            },
        )
        assert r_prop.status_code == 200
        soar_id = r_prop.json()["action"]["id"]
        r_app = await client.post(f"/api/response/actions/{soar_id}/approve", json={"reason": "Demo test"})
        assert r_app.status_code == 200
        assert soar_service.get_demo_soar_state("default", DEMO_WORKSPACE_ID)["watchlists"]

        # ------------------------------------------------------------------
        # 5. Unload Demo Data and assert 100% clean removal + live preservation
        # ------------------------------------------------------------------
        r_unload = await client.post("/api/admin/demo/unload", json={})
        assert r_unload.status_code == 200, r_unload.text
        unload_body = r_unload.json()
        assert unload_body["ok"] is True
        assert not unload_body["errors"]
        assert unload_body["status"]["loaded"] is False
        assert not any(unload_body["status"]["present"].values())

        # In-memory Demo SOAR state cleared
        assert not soar_service.get_demo_soar_state("default", DEMO_WORKSPACE_ID)["watchlists"]

        # Entra returns to cold state since no live Azure connection was collected
        assert (await client.get("/api/entra/posture")).json()["meta"]["loaded"] is False

        # Live Watch demo campaign removed
        assert (await client.get("/api/live-watch/campaigns")).json()["campaigns"] == []

        # Zero demo rows remain in any DB table
        async with maker() as check_db:
            for model_cls in (
                WorkspaceTableSchema,
                SentinelIncidentCache,
                WarRoomRun,
                AttackGraphRecord,
                MitreCoverageRun,
                RuleBacktestRun,
                FinOpsSnapshot,
                ConnectorHealthRun,
                RuleTuningProposal,
                SoarAction,
                Case,
                Chat,
                RecentItem,
            ):
                cnt = await check_db.scalar(
                    select(func.count()).select_from(model_cls).where(
                        model_cls.workspace_id == DEMO_WORKSPACE_ID
                    )
                )
                assert cnt == 0, f"{model_cls.__tablename__} still has {cnt} demo row(s)"
            conn_chat_cnt = await check_db.scalar(
                select(func.count()).select_from(Chat).where(Chat.connection_id == DEMO_WORKSPACE_ID)
            )
            assert conn_chat_cnt == 0
            assert await check_db.get(Chat, demo_chat_ws_id) is None

            # Live DB records are untouched
            assert await check_db.get(Case, live_case_id) is not None
            assert await check_db.get(Chat, live_chat_id) is not None

        # Live workspace & live Evidence snapshot remain untouched; all demo snapshots purged
        ws_ids = [w["id"] for w in (await client.get("/api/workspaces")).json()["workspaces"]]
        assert ws_ids == ["live-prod-sentinel-ws"]
        remaining_snaps = ev_reg.list_snapshots("default", include_deleted=True)
        assert [s["id"] for s in remaining_snaps] == [live_snap["id"]]
        assert conn_reg.list_connectors() == []

        # ------------------------------------------------------------------
        # 6. Deleting contoso-global-sec-ws via DELETE /api/workspaces/{id} also purges demo state
        # ------------------------------------------------------------------
        assert (await client.post("/api/admin/demo/load", json={})).json()["status"]["loaded"] is True
        r_del_ws = await client.delete(f"/api/workspaces/{DEMO_WORKSPACE_ID}")
        assert r_del_ws.status_code == 200
        assert (await client.get("/api/admin/demo/status")).json()["loaded"] is False

