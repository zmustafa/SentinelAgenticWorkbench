"""Tests for Workspaces CRUD, BYO Threat Intel registry, `/api/hunt/*`, and Orchestrator KQL telemetry."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient

from app.agent.orchestrator import Orchestrator
from app.agent.provider import LLMProvider, StreamEvent, ToolCallRequest, ToolSpec
from app.auth.permissions import ALL_PERMISSIONS
from app.connectors.base import ConnectorToolset
from app.core.config import get_settings
from app.core.security import Principal, get_principal
from app.demo_catalog import ATTACKER_IP, DEMO_CUSTOMER_ID, DEMO_WORKSPACE_ID
from app.exec.command_runner import run_kql_capture
from app.main import app
from app.sentinel_mcp.server import register_sentinel_tools
from app.workspaces import credentials as ws_creds
from app.workspaces import registry as ws_reg
from app.workspaces import ti_registry as ti_reg


def _make_principal(role: str = "admin", perms: list[str] | None = None) -> Principal:
    effective = ALL_PERMISSIONS if perms is None else perms
    return Principal(
        subject="u-test",
        email="analyst@contoso.com",
        tenant_id="default",
        role=role,
        permissions=frozenset(effective),
        display_name="Test Analyst",
    )


def test_workspace_and_ti_registries_encrypt_secrets_at_rest(tmp_path: Path, monkeypatch):
    ws_file = tmp_path / "sentinel_workspaces.json"
    ti_file = tmp_path / "ti_providers.json"
    monkeypatch.setattr(ws_reg, "_PATH", ws_file)
    monkeypatch.setattr(ti_reg, "_PATH", ti_file)

    # All 6 TI providers exist and default to enabled=False with no API key
    initial_ti = ti_reg.public_ti_providers()
    assert [p["provider_type"] for p in initial_ti] == [
        "virustotal",
        "abuseipdb",
        "greynoise",
        "shodan",
        "otx",
        "defender_ti",
    ]
    assert all(p["enabled"] is False and p["has_api_key"] is False for p in initial_ti)

    # Save TI key -> encrypted on disk, never returned in public view
    ti_reg.upsert_ti_provider("abuseipdb", {"enabled": True, "api_key": "super-secret-abuse-key-9999"})
    raw_ti_disk = ti_file.read_text(encoding="utf-8")
    assert "super-secret-abuse-key-9999" not in raw_ti_disk
    assert "enc:v1:" in raw_ti_disk

    pub_abuse = ti_reg.public_ti_provider(ti_reg.get_ti_provider("abuseipdb") or {})
    assert pub_abuse["enabled"] is True
    assert pub_abuse["has_api_key"] is True
    assert "api_key" not in pub_abuse
    assert "super-secret-abuse-key-9999" not in json.dumps(pub_abuse)

    # Blank api_key on subsequent update preserves existing stored key
    ti_reg.upsert_ti_provider("abuseipdb", {"rate_limit_per_min": 45})
    assert (ti_reg.get_ti_provider("abuseipdb") or {})["api_key"] == "super-secret-abuse-key-9999"

    # Workspace CRUD + encryption of client_secret and client_certificate_pem
    saved = ws_reg.upsert_workspace({
        "id": "ws-lighthouse-01",
        "display_name": "Customer Lighthouse Prod",
        "workspace_name": "law-customer-prod",
        "customer_id": "11111111-2222-4333-8444-555555555555",
        "subscription_id": "22222222-3333-4444-8555-666666666666",
        "resource_group": "rg-sec",
        "azure_tenant_id": "33333333-4444-4555-8666-777777777777",
        "auth_mode": "service_principal",
        "is_lighthouse": True,
        "lighthouse_managing_tenant_id": "44444444-5555-4666-8777-888888888888",
        "client_id": "55555555-6666-4777-8888-999999999999",
        "client_secret": "very-secret-spn-credential-value",
        "client_certificate_pem": "-----BEGIN CERTIFICATE-----\nFAKECERT\n-----END CERTIFICATE-----",
    })
    assert saved["client_secret"] == "very-secret-spn-credential-value"
    raw_ws_disk = ws_file.read_text(encoding="utf-8")
    assert "very-secret-spn-credential-value" not in raw_ws_disk
    assert "FAKECERT" not in raw_ws_disk
    assert "enc:v1:" in raw_ws_disk

    pub_ws = ws_reg.public_workspace(saved)
    assert pub_ws["has_client_secret"] is True
    assert pub_ws["has_client_certificate"] is True
    assert "client_secret" not in pub_ws
    assert "client_certificate_pem" not in pub_ws


@pytest.mark.asyncio
async def test_workspace_credentials_lighthouse_and_modes():
    sp_cred, sp_err = ws_creds.build_async_credential({
        "auth_mode": "service_principal",
        "azure_tenant_id": "cust-tenant",
        "is_lighthouse": True,
        "lighthouse_managing_tenant_id": "msp-home-tenant",
        "client_id": "cid-1",
        "client_secret": "sec-1",
    })
    assert sp_err is None and sp_cred is not None
    await sp_cred.close()

    mi_cred, mi_err = ws_creds.build_async_credential({
        "auth_mode": "managed_identity",
        "client_id": "uami-client-id",
    })
    assert mi_err is None and mi_cred is not None
    await mi_cred.close()

    cli_cred, cli_err = ws_creds.build_async_credential({
        "auth_mode": "azure_cli",
        "azure_tenant_id": "cli-tenant",
    })
    assert cli_err is None and cli_cred is not None
    await cli_cred.close()

    demo_cred, demo_err = ws_creds.build_async_credential({"auth_mode": "demo", "is_demo": True})
    assert demo_cred is None and demo_err is not None


def test_bearer_token_workspace_mode_and_arm_kql_proxy(tmp_path: Path, monkeypatch):
    import base64
    import time

    ws_file = tmp_path / "sentinel_workspaces.json"
    monkeypatch.setattr(ws_reg, "_PATH", ws_file)

    claims = {
        "aud": "https://management.core.windows.net/",
        "tid": "11111111-1111-4111-8111-111111111111",
        "upn": "secops@contoso.com",
        "exp": int(time.time()) + 3600,
    }
    b64_claims = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    fake_jwt = f"eyJhbGciOiJSUzI1NiJ9.{b64_claims}.fakesig"

    saved = ws_reg.upsert_workspace({
        "id": "ws-token-test",
        "display_name": "Token Auth Sentinel",
        "workspace_name": "law-token-test",
        "subscription_id": "22222222-2222-4222-8222-222222222222",
        "resource_group": "rg-sentinel",
        "auth_mode": "bearer_token",
        "bearer_token": json.dumps({"accessToken": fake_jwt}),
    })
    assert saved["bearer_token"] == fake_jwt
    assert saved["azure_tenant_id"] == "11111111-1111-4111-8111-111111111111"
    assert fake_jwt not in ws_file.read_text(encoding="utf-8")
    assert ws_creds.uses_arm_kql_proxy(saved) is True

    pub = ws_reg.public_workspace(saved)
    assert pub["has_bearer_token"] is True
    assert pub["token_expired"] is False
    assert pub["token_upn"] == "secops@contoso.com"
    assert "bearer_token" not in pub


def test_api_workspaces_ti_hunt_and_admin_mcp_routes(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(ws_reg, "_PATH", tmp_path / "api_workspaces.json")
    monkeypatch.setattr(ti_reg, "_PATH", tmp_path / "api_ti.json")

    app.dependency_overrides[get_principal] = lambda: _make_principal("admin")
    try:
        with TestClient(app) as client:
            # 1. Create Demo Workspace via POST /api/workspaces
            create_r = client.post(
                "/api/workspaces",
                json={
                    "id": DEMO_WORKSPACE_ID,
                    "display_name": "Contoso Demo SecOps",
                    "workspace_name": DEMO_WORKSPACE_ID,
                    "customer_id": DEMO_CUSTOMER_ID,
                    "auth_mode": "demo",
                    "clouds_summary": ["Azure", "AWS", "Entra ID"],
                },
            )
            assert create_r.status_code == 200
            assert create_r.json()["workspace"]["id"] == DEMO_WORKSPACE_ID

            # 2. List on /api/workspaces AND bridged /api/azure/connections
            list_r = client.get("/api/workspaces")
            assert list_r.status_code == 200
            assert any(w["id"] == DEMO_WORKSPACE_ID for w in list_r.json()["workspaces"])

            az_conn_r = client.get("/api/azure/connections")
            assert az_conn_r.status_code == 200
            assert any(c["id"] == DEMO_WORKSPACE_ID for c in az_conn_r.json()["connections"])

            # 3. Test & Sync Schema on /api/workspaces/{id}/test and /sync-schema
            test_r = client.post(f"/api/workspaces/{DEMO_WORKSPACE_ID}/test")
            assert test_r.status_code == 200
            assert test_r.json()["ok"] is True

            sync_r = client.post(f"/api/workspaces/{DEMO_WORKSPACE_ID}/sync-schema")
            assert sync_r.status_code == 200
            assert sync_r.json()["ok"] is True
            assert sync_r.json()["table_count"] >= 20

            # 4. BYO TI Providers GET/PUT & SSRF guard on /test
            ti_get = client.get("/api/ti-providers")
            assert ti_get.status_code == 200
            assert len(ti_get.json()["providers"]) == 6

            ti_put = client.put(
                "/api/ti-providers",
                json={
                    "provider_type": "greynoise",
                    "enabled": True,
                    "api_key": "gn-secret-key-test",
                    "base_url": "http://169.254.169.254/latest/meta-data",
                },
            )
            assert ti_put.status_code == 200
            gn_pub = next(p for p in ti_put.json()["providers"] if p["provider_type"] == "greynoise")
            assert gn_pub["has_api_key"] is True
            assert "gn-secret-key-test" not in json.dumps(gn_pub)

            ti_test = client.post("/api/ti-providers/greynoise/test")
            assert ti_test.status_code == 200
            assert ti_test.json()["ok"] is False  # Blocked by https + SSRF check

            # 5. Interactive Hunt endpoints (/api/hunt/*)
            tables_r = client.get(f"/api/hunt/tables/{DEMO_WORKSPACE_ID}?query=aws")
            assert tables_r.status_code == 200
            assert any(t["table_name"] == "AWSVPCFlow" for t in tables_r.json()["tables"])

            q_r = client.post(
                "/api/hunt/query",
                json={
                    "workspace_id": DEMO_WORKSPACE_ID,
                    "kql": f'SigninLogs | where IPAddress == "{ATTACKER_IP}" | summarize Hits=count()',
                    "timespan": "P7D",
                },
            )
            assert q_r.status_code == 200
            assert q_r.json()["ok"] is True
            assert q_r.json()["rows"][0]["Hits"] == 19

            sweep_r = client.post(
                "/api/hunt/sweep",
                json={"workspace_id": DEMO_WORKSPACE_ID, "indicator": ATTACKER_IP, "lookback": "14d"},
            )
            assert sweep_r.status_code == 200
            assert sweep_r.json()["total_hits"] >= 1450

            ti_enrich_r = client.post(
                "/api/hunt/enrich-ti",
                json={"workspace_id": DEMO_WORKSPACE_ID, "indicator": ATTACKER_IP},
            )
            assert ti_enrich_r.status_code == 200
            assert ti_enrich_r.json()["verdict"] == "malicious"

            # 6. RBAC enforcement on allow_paid_scan without kql.paid_scan
            app.dependency_overrides[get_principal] = lambda: _make_principal(
                "soc_analyst", ["hunt.kql", "chat.use"]
            )
            paid_denied = client.post(
                "/api/hunt/query",
                json={
                    "workspace_id": DEMO_WORKSPACE_ID,
                    "kql": "BasicContainerLogs_CL | take 5",
                    "allow_paid_scan": True,
                },
            )
            assert paid_denied.status_code == 403

            # 7. Admin Tool Inspector (/api/admin/mcp/tools) exposes sentinel_* tools
            app.dependency_overrides[get_principal] = lambda: _make_principal("admin")
            mcp_tools_r = client.get("/api/admin/mcp/tools")
            assert mcp_tools_r.status_code == 200
            tool_names = {t["name"] for t in mcp_tools_r.json()["tools"]}
            assert {
                "sentinel_list_workspaces",
                "sentinel_search_tables",
                "sentinel_sweep_indicator",
                "sentinel_query_kql",
                "sentinel_enrich_ti",
            } <= tool_names
    finally:
        app.dependency_overrides.pop(get_principal, None)


class _ScriptedKqlProvider(LLMProvider):
    def __init__(self) -> None:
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
                        id="call-kql-1",
                        name="sentinel_query_kql",
                        arguments={
                            "workspace_id": DEMO_WORKSPACE_ID,
                            "kql": f'AWSVPCFlow | where SrcIpAddr == "{ATTACKER_IP}" | summarize Hits=count()',
                            "timespan": "P7D",
                        },
                    )
                ],
            )
            yield StreamEvent(type="done", prompt_tokens=10, completion_tokens=5)
        else:
            yield StreamEvent(type="token", text="Found 1,420 flows from 198.51.100.77.")
            yield StreamEvent(type="done", prompt_tokens=20, completion_tokens=10)


class _NoopMcp:
    async def list_tools(self):
        return []

    async def call_tool(self, name: str, arguments: dict[str, Any]):
        return {"isError": False, "content": ["{}"]}

    def close(self) -> None:
        pass


@pytest.mark.asyncio
async def test_orchestrator_emits_kql_stats_and_command_runner_bridges_sentinel(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(ws_reg, "_PATH", tmp_path / "orch_ws.json")
    ws_reg.upsert_workspace({
        "id": DEMO_WORKSPACE_ID,
        "workspace_name": DEMO_WORKSPACE_ID,
        "customer_id": DEMO_CUSTOMER_ID,
        "auth_mode": "demo",
        "is_default": True,
    })

    # Verify command_runner.run_kql_capture bridges to sentinel_mcp for Workbooks & Evidence Locker
    cap = await run_kql_capture(
        f'SigninLogs | where IPAddress == "{ATTACKER_IP}" | summarize Hits=count()',
        None,
        output="json",
    )
    assert cap.ok is True
    assert json.loads(cap.stdout)[0]["Hits"] == 19

    # Verify Orchestrator attaches kql_stats on tool_result SSE events
    monkeypatch.setattr("app.agent.orchestrator.build_provider_for", lambda *_: _ScriptedKqlProvider())
    monkeypatch.setattr("app.agent.orchestrator.build_mcp_client", lambda *_a, **_kw: cast(Any, _NoopMcp()))

    toolset = ConnectorToolset()
    register_sentinel_tools(toolset, workspace_id=DEMO_WORKSPACE_ID)
    orch = Orchestrator(get_settings(), connector_toolset=toolset)
    events = [ev async for ev in orch.run([{"role": "user", "content": "Investigate 198.51.100.77 in AWSVPCFlow"}])]

    tool_res = next(ev for ev in events if ev.type == "tool_result" and ev.data["tool_name"] == "sentinel_query_kql")
    assert "kql_stats" in tool_res.data
    assert tool_res.data["kql_stats"]["workspace_id"] == DEMO_WORKSPACE_ID
    assert tool_res.data["kql_stats"]["row_count"] == 1
    assert tool_res.data["kql_stats"]["scanned_mb"] > 0


def test_default_workspace_prefers_healthy_over_errored_and_ioc_prose_guard(tmp_path: Path, monkeypatch):
    from app.cohort.service import parse_cohort_upload_bytes
    from app.sentinel_mcp.ioc_sweeper import classify_indicator
    from app.warroom.orchestrator import _dedup_soar_actions

    monkeypatch.setattr(ws_reg, "_PATH", tmp_path / "healthy_pref_ws.json")
    ws_reg.upsert_workspace({
        "id": "stale-token-ws",
        "workspace_name": "stale-token-ws",
        "auth_mode": "bearer_token",
        "is_default": False,
        "status": "ok",
    })
    ws_reg.upsert_workspace({
        "id": DEMO_WORKSPACE_ID,
        "workspace_name": DEMO_WORKSPACE_ID,
        "customer_id": DEMO_CUSTOMER_ID,
        "auth_mode": "demo",
        "is_default": False,
        "status": "ok",
    })
    chosen = ws_reg.get_default_workspace()
    assert chosen is not None and chosen["id"] == DEMO_WORKSPACE_ID

    # Bare English prose words must not classify as hostnames; real hostnames still do.
    for prose_word in ("server", "laptop", "workstation", "jump", "bastion"):
        _, itype = classify_indicator(prose_word)
        assert itype != "hostname", f"prose word {prose_word!r} misclassified as hostname"
    for real_host in ("web-server-01", "server01", "vm-jump-01", "corp-laptop-9"):
        _, itype = classify_indicator(real_host)
        assert itype == "hostname", f"real host {real_host!r} classified as {itype!r}"

    parsed = parse_cohort_upload_bytes(
        "iocs.csv",
        b"indicator,notes\n198.51.100.99,C2 server on laptop\nalex@contoso.com,Bastion jump workstation\n",
    )
    assert parsed["indicators"] == ["198.51.100.99", "alex@contoso.com"]

    # War Room SOAR action deduplication removes duplicate (action_type, target) entries.
    deduped = _dedup_soar_actions([
        {"action_type": "revoke_entra_sessions", "target": "alex@contoso.com", "title": "Revoke 1"},
        {"action_type": "revoke_entra_sessions", "target": "ALEX@contoso.com", "title": "Revoke 2"},
        {"action_type": "block_external_ip", "target": "198.51.100.77", "title": "Block IP"},
    ])
    assert len(deduped) == 2
    assert [d["target"] for d in deduped] == ["alex@contoso.com", "198.51.100.77"]

