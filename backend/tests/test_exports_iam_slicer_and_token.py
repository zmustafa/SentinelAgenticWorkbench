"""Tests for Improvements #4, #5, #6, and #7:
  - #4: Widescreen Executive HTML (with inline SVGs & Mermaid->SVG), Word (.docx), and Bookmarked PDF
  - #5: VM / EC2 IAM Blast-Radius, Prod-Boundary & Credential-Exposure Tracer
  - #6: Surgical Basic-Log Window Slicer & Curated Exfiltration KQL Templates
  - #7: Lightweight Bearer Token Refresh & Countdown API
"""
from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import time
import zipfile

import httpx
import pypdf
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.auth.permissions import ALL_PERMISSIONS
from app.cases import store as case_store
from app.cases.svg_diagrams import (
    render_killchain_svg,
    render_mermaid_to_inline_svg,
    replace_mermaid_fences_with_svg,
)
from app.core.db import Base, get_db
from app.core.security import Principal, get_principal
from app.demo_catalog import ATTACKER_IP, DEMO_WORKSPACE_ID, VICTIM_HOST, VICTIM_ROLE_ARN, VICTIM_UPN
from app.main import app
from app.models import AuditLog
from app.sentinel_mcp.asset_resolver import infer_environment_tier
from app.sentinel_mcp.kql_guard import (
    KqlGuardError,
    execute_guarded_kql,
    validate_and_rewrite_kql,
)
from app.sentinel_mcp.server import CORE_ALWAYS_AVAILABLE_TOOLS, build_sentinel_connector_tools
from app.workspaces import registry as ws_reg


def _make_principal(
    role: str = "admin",
    perms: list[str] | None = None,
    tenant_id: str = "t-imp-suite",
) -> Principal:
    effective = ALL_PERMISSIONS if perms is None else perms
    return Principal(
        subject="analyst-imp",
        email="analyst@contoso.test",
        tenant_id=tenant_id,
        role=role,
        permissions=frozenset(effective),
        display_name="SOC Lead Analyst",
    )


def _mint_fake_jwt(*, exp_offset_sec: int = 3600, upn: str = "secops@contoso.test") -> str:
    header_b64 = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode("ascii").rstrip("=")
    payload = {
        "aud": "https://management.azure.com/",
        "tid": "00000000-0000-4000-8000-000000007e9a",
        "upn": upn,
        "exp": int(time.time()) + exp_offset_sec,
    }
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{header_b64}.{payload_b64}.fakesignature"


@pytest.fixture
async def isolated_api_env(tmp_path: Path, monkeypatch):
    ws_file = tmp_path / "sentinel_workspaces.json"
    monkeypatch.setattr(ws_reg, "_PATH", ws_file)

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'imp_test.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    monkeypatch.setattr("app.core.db.SessionLocal", session_factory)
    monkeypatch.setattr("app.warroom.orchestrator.SessionLocal", session_factory)
    monkeypatch.setattr("app.warroom.orchestrator._is_llm_configured", lambda: False)

    state = {"principal": _make_principal("admin")}

    async def _override_db():
        async with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_principal] = lambda: state["principal"]
    try:
        yield session_factory, state, ws_file
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_principal, None)
        await engine.dispose()


def test_svg_diagrams_escape_xss_and_render_mermaid_fences():
    kc_svg = render_killchain_svg(
        [
            {
                "timestamp_utc": "2026-11-22T20:10:00Z",
                "mitre_tactic": "Credential Access",
                "mitre_technique_id": "T1552.005",
                "mitre_technique_name": "Cloud Instance Metadata API",
                "summary": 'Spawned curl <script>alert("xss")</script> to 169.254.169.254',
                "entities_involved": [VICTIM_HOST, "169.254.169.254"],
            }
        ],
        theme="dark",
    )
    assert kc_svg.startswith("<svg")
    assert "T1552.005" in kc_svg
    assert "<script>" not in kc_svg
    assert "&lt;script&gt;" in kc_svg

    flow_svg = render_mermaid_to_inline_svg(
        'flowchart LR\n  A[Attacker 198.51.100.77] -->|TCP 8443| B(prod-api-worker-02)\n  B --> C{ProdWorkerRole}',
        theme="light",
    )
    assert flow_svg.startswith("<svg")
    assert "TCP 8443" in flow_svg
    assert "ProdWorkerRole" in flow_svg

    seq_svg = render_mermaid_to_inline_svg(
        "sequenceDiagram\n  participant Attacker\n  participant IMDS\n  Attacker->>IMDS: GET /security-credentials/ProdWorkerRole",
        theme="dark",
    )
    assert seq_svg.startswith("<svg")
    assert "ProdWorkerRole" in seq_svg

    md_with_fences = (
        "### Attack Flow\n"
        "```mermaid\n"
        "graph LR\n"
        "  X[Scanner] --> Y(Worker)\n"
        "```\n"
        "```mermaid\n"
        "sequenceDiagram\n"
        "  Worker->>Vault: SecretGet\n"
        "```\n"
    )
    replaced = replace_mermaid_fences_with_svg(md_with_fences, theme="dark")
    assert "```mermaid" not in replaced.lower()
    assert replaced.count("<svg") == 2


@pytest.mark.asyncio
async def test_widescreen_html_docx_and_bookmarked_pdf_exports(isolated_api_env):
    session_factory, _state, _ws_file = isolated_api_env
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Run a War Room investigation so we have full kill-chain, skeptic checks & seed_prompt
        wr_resp = await client.post(
            "/api/warroom/runs",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "seed_prompt": (
                    f"UNIQUE_SEED_PROMPT_MARKER Investigate {ATTACKER_IP} touching {VICTIM_HOST}.\n"
                    "```mermaid\n"
                    "flowchart LR\n"
                    "  Attacker[198.51.100.77] -->|Exploit| Worker(prod-api-worker-02)\n"
                    "```"
                ),
                "incident_number": 4821,
            },
        )
        assert wr_resp.status_code == 200
        run_data = wr_resp.json()
        run_id = run_data["id"]

        # 2. Create a linked Case with a Markdown summary containing a Mermaid block + IOCs
        async with session_factory() as db:
            case = await case_store.create_case(
                db,
                tenant_id="t-imp-suite",
                actor="analyst@contoso.test",
                title="Operation CloudPivot Executive Case",
                summary=(
                    "Confirmed AWS EC2 IMDSv1 credential theft and Entra pivot.\n\n"
                    "```mermaid\n"
                    "sequenceDiagram\n"
                    "  Attacker->>EC2: Exploit 8443\n"
                    "  EC2->>IMDS: Fetch ProdWorkerRole\n"
                    "```"
                ),
                severity="critical",
                verdict="true_positive",
                confidence=96,
                workspace_id=DEMO_WORKSPACE_ID,
                sentinel_incident_number=4821,
                iocs_json=[
                    {"value": ATTACKER_IP, "type": "ipv4", "confidence": 95},
                    {"value": VICTIM_UPN, "type": "upn", "confidence": 90},
                ],
            )
            case_id = case.id

        # 3. Case Widescreen HTML export (include_prompts=True, America/Chicago + UTC)
        html_r = await client.post(
            f"/api/cases/{case_id}/export-html",
            json={"include_prompts": True, "timezone_name": "America/Chicago", "theme": "dark"},
        )
        assert html_r.status_code == 200
        assert html_r.headers["content-type"].startswith("text/html")
        html_body = html_r.text
        assert "max-width: 1680px" in html_body
        assert "<svg" in html_body
        assert "```mermaid" not in html_body.lower()
        assert "198[.]51[.]100[.]77" in html_body
        assert "UTC" in html_body
        assert ("CST" in html_body or "CDT" in html_body)
        assert "UNIQUE_SEED_PROMPT_MARKER" in html_body

        # 4. include_prompts=False omits the prompt section completely
        html_no_prompts = await client.post(
            f"/api/cases/{case_id}/export-html",
            json={"include_prompts": False, "timezone_name": "America/Chicago", "theme": "light"},
        )
        assert html_no_prompts.status_code == 200
        assert "UNIQUE_SEED_PROMPT_MARKER" not in html_no_prompts.text
        assert 'data-theme="light"' in html_no_prompts.text
        assert "```mermaid" not in html_no_prompts.text.lower()

        # 5. War Room Widescreen HTML & DOCX exports
        wr_html_r = await client.post(
            f"/api/warroom/runs/{run_id}/export-html",
            json={"include_prompts": False, "timezone_name": "America/Chicago"},
        )
        assert wr_html_r.status_code == 200
        assert "max-width: 1680px" in wr_html_r.text
        assert "<svg" in wr_html_r.text
        assert "UNIQUE_SEED_PROMPT_MARKER" not in wr_html_r.text

        wr_docx_r = await client.post(
            f"/api/warroom/runs/{run_id}/export-docx",
            json={"include_prompts": True, "timezone_name": "America/Chicago"},
        )
        assert wr_docx_r.status_code == 200
        assert wr_docx_r.headers["content-type"].startswith(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )

        # 6. Case Word (.docx) export validation (valid OOXML ZIP + title + defanged IOCs)
        docx_r = await client.post(
            f"/api/cases/{case_id}/export-docx",
            json={"include_prompts": False, "timezone_name": "America/Chicago"},
        )
        assert docx_r.status_code == 200
        with zipfile.ZipFile(io.BytesIO(docx_r.content), "r") as zf:
            names = set(zf.namelist())
            assert {"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml"} <= names
            doc_xml = zf.read("word/document.xml").decode("utf-8")
            assert "Operation CloudPivot Executive Case" in doc_xml
            assert "198[.]51[.]100[.]77" in doc_xml
            assert "alex[@]contoso[.]com" in doc_xml
            assert "UNIQUE_SEED_PROMPT_MARKER" not in doc_xml

        # 7. Bookmarked PDF export validation via pypdf.PdfReader
        pdf_r = await client.post(f"/api/cases/{case_id}/export-pdf")
        assert pdf_r.status_code == 200
        assert pdf_r.content.startswith(b"%PDF-")
        reader = pypdf.PdfReader(io.BytesIO(pdf_r.content))
        assert reader.outline, "Expected non-empty PDF bookmarks outline"
        outline_titles = [item.title for item in reader.outline if hasattr(item, "title")]
        assert {
            "Cover & Verdict",
            "Executive Summary",
            "MITRE Kill-Chain",
            "Confirmed IOCs",
            "Forensic Evidence Manifest",
        } <= set(outline_titles)
        assert reader.page_mode == "/UseOutlines"


@pytest.mark.asyncio
async def test_host_blast_radius_tracer_and_mcp_registration(isolated_api_env):
    # Verify MCP registration contract
    assert "sentinel_trace_host_blast_radius" in CORE_ALWAYS_AVAILABLE_TOOLS
    tools_by_name = {t.name: t for t in build_sentinel_connector_tools()}
    assert "sentinel_trace_host_blast_radius" in tools_by_name
    tracer_tool = tools_by_name["sentinel_trace_host_blast_radius"]
    assert tracer_tool.always_available is True
    assert tracer_tool.kind == "read"

    # Verify environment tier inference patterns
    assert infer_environment_tier("prod-api-worker-02", {}) == "PROD"
    assert infer_environment_tier("payments01p", {}) == "PROD"
    assert infer_environment_tier("checkout02s", {}) == "STAGE"
    assert infer_environment_tier("billing03t", {}) == "TEST"
    assert infer_environment_tier("sandbox04d", {}) == "DEV"
    assert infer_environment_tier("kv-app", {"resource_group": "rg-contoso-nonprod"}) == "STAGE"

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.post(
            "/api/hunt/host-blast-radius",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "host_or_id": VICTIM_HOST,
                "lookback": "14d",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["workspace_id"] == DEMO_WORKSPACE_ID
        assert body["host"] == VICTIM_HOST
        assert body["environment_tier"] == "PROD"

        ident_values = {i["identity"] for i in body["attached_identities"]}
        ident_names = {i["name"] for i in body["attached_identities"]}
        assert VICTIM_ROLE_ARN in ident_values or "ProdWorkerRole" in ident_names

        exposures = body["credential_exposures"]
        assert exposures
        assert any("169.254.169.254" in e["summary"] or "169.254.169.254" in e["target"] for e in exposures)
        assert any(e["category"] == "secrets_manager_access" for e in exposures)

        prod_reach = body["prod_reachability"]
        assert prod_reach["can_reach_prod"] is True
        assert prod_reach["confirmed_prod_crossover"] is True
        assert prod_reach["risk_level"] in ("critical", "high")
        assert prod_reach["evidence_rows"]
        assert "AWSCloudTrail" in prod_reach["proof_kql"]
        assert len(body["proof_queries"]) >= 3


@pytest.mark.asyncio
async def test_surgical_basic_log_slicer_and_exfil_templates(isolated_api_env):
    _session_factory, state, _ws_file = isolated_api_env

    # 1. Verify paid_scan_blocked metadata includes surgical_30m_est_gb & surgical_30m_est_usd
    #    (600 GB/day Basic table -> 30m = 12.5 GB, ~$0.08 USD)
    with pytest.raises(KqlGuardError) as g_exc:
        validate_and_rewrite_kql(
            "AWSVPCFlow | where Action == 'ACCEPT'",
            timespan="P7D",
            allow_paid_scan=False,
            table_schemas={
                "AWSVPCFlow": {
                    "table_name": "AWSVPCFlow",
                    "plan": "Basic",
                    "daily_gb_estimate": 600.0,
                }
            },
        )
    assert g_exc.value.code == "paid_scan_blocked"
    assert g_exc.value.metadata["surgical_30m_est_gb"] == 12.5
    assert g_exc.value.metadata["surgical_30m_est_usd"] == 0.08

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 2. GET /api/hunt/exfil-templates returns all 11 curated multi-domain templates
        tpl_resp = await client.get("/api/hunt/exfil-templates")
        assert tpl_resp.status_code == 200
        tpl_ids = [t["id"] for t in tpl_resp.json()["templates"]]
        assert tpl_ids == [
            "aws_vpc_exfil_bytes",
            "sql_db_exfil_audit",
            "firewall_egress_spike",
            "waf_suricata_exploit_headers",
            "imds_cred_theft_hunt",
            "m365_sharepoint_exchange_exfil",
            "azure_storage_blob_exfil",
            "azfw_dns_beaconing_hunt",
            "entra_spn_oauth_abuse_hunt",
            "defender_phish_click_chain",
            "webshell_child_process_hunt",
        ]

        # 3. POST /api/hunt/surgical-basic-plan on BasicContainerLogs_CL (85 GB/day)
        plan_resp = await client.post(
            "/api/hunt/surgical-basic-plan",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "kql": "BasicContainerLogs_CL | where Namespace_s == 'prod-workloads'",
                "window_minutes": 30,
            },
        )
        assert plan_resp.status_code == 200
        plan = plan_resp.json()
        assert plan["table_name"] == "BasicContainerLogs_CL"
        assert plan["window_minutes"] == 30
        assert "TimeGenerated between (datetime(" in plan["rewritten_kql"]
        assert plan["surgical_est_gb"] == 1.77
        assert 0 < plan["surgical_est_usd"] <= 0.05
        assert plan["surgical_est_usd"] < plan["full_window_est_usd"]

        # 4. Execute guarded KQL with start_utc + end_utc + allow_paid_scan=True
        exec_res = await execute_guarded_kql(
            "BasicContainerLogs_CL | where Namespace_s == 'prod-workloads' | take 5",
            workspace_id=DEMO_WORKSPACE_ID,
            allow_paid_scan=True,
            start_utc=plan["start_utc"],
            end_utc=plan["end_utc"],
        )
        assert exec_res["ok"] is True
        assert exec_res["surgical_window"] is True
        assert exec_res["effective_timespan"] == f"{plan['start_utc']}/{plan['end_utc']}"
        assert "TimeGenerated between (datetime(" in exec_res["executed_kql"]
        assert exec_res["row_count"] >= 1

        # 5. POST /api/hunt/query enforces kql.paid_scan when allow_paid_scan=True
        state["principal"] = _make_principal("soc_analyst", ["hunt.kql", "chat.use"])
        denied = await client.post(
            "/api/hunt/query",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "kql": "BasicContainerLogs_CL | take 5",
                "allow_paid_scan": True,
                "start_utc": plan["start_utc"],
                "end_utc": plan["end_utc"],
            },
        )
        assert denied.status_code == 403

        state["principal"] = _make_principal("hunter_engineer", ["hunt.kql", "kql.paid_scan"])
        allowed = await client.post(
            "/api/hunt/query",
            json={
                "workspace_id": DEMO_WORKSPACE_ID,
                "kql": "BasicContainerLogs_CL | where Namespace_s == 'prod-workloads' | take 5",
                "allow_paid_scan": True,
                "start_utc": plan["start_utc"],
                "end_utc": plan["end_utc"],
            },
        )
        assert allowed.status_code == 200
        assert allowed.json()["ok"] is True
        assert allowed.json()["surgical_window"] is True


@pytest.mark.asyncio
async def test_workspace_refresh_token_and_countdown_api(isolated_api_env):
    session_factory, state, ws_file = isolated_api_env
    state["principal"] = _make_principal("admin")

    ws_reg.upsert_workspace({
        "id": "ws-refresh-01",
        "display_name": "Bearer Token Sentinel Prod",
        "workspace_name": "law-secops-prod",
        "subscription_id": "00000000-0000-4000-8000-00000000a1b2",
        "resource_group": "rg-secops",
        "auth_mode": "bearer_token",
    })

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Reject malformed token with HTTP 400
        bad_r = await client.post(
            "/api/workspaces/ws-refresh-01/refresh-token",
            json={"bearer_token": "not-a-valid-jwt"},
        )
        assert bad_r.status_code == 400

        # 2. Reject already-expired token with HTTP 400
        expired_jwt = _mint_fake_jwt(exp_offset_sec=-300)
        exp_r = await client.post(
            "/api/workspaces/ws-refresh-01/refresh-token",
            json={"bearer_token": expired_jwt},
        )
        assert exp_r.status_code == 400
        assert "expired" in exp_r.json()["detail"].lower()

        # 3. Refresh with a valid 45-minute token (supports pasted 'Bearer <jwt>' wrapper)
        fresh_jwt = _mint_fake_jwt(exp_offset_sec=45 * 60, upn="commander@contoso.test")
        ok_r = await client.post(
            "/api/workspaces/ws-refresh-01/refresh-token",
            json={"bearer_token": f"Bearer {fresh_jwt}"},
        )
        assert ok_r.status_code == 200
        data = ok_r.json()
        assert data["ok"] is True
        assert data["token_upn"] == "commander@contoso.test"
        assert data["token_expires_at"]
        assert isinstance(data["token_minutes_remaining"], int)
        assert 40 <= data["token_minutes_remaining"] <= 46
        assert data["workspace"]["status"] == "ok"
        assert data["workspace"]["token_minutes_remaining"] == data["token_minutes_remaining"]

        # Verify encrypted at rest on disk (never plaintext JWT)
        disk_raw = ws_file.read_text(encoding="utf-8")
        assert fresh_jwt not in disk_raw
        assert "enc:v1:" in disk_raw

        # Verify GET /api/workspaces exposes token_minutes_remaining
        list_r = await client.get("/api/workspaces")
        assert list_r.status_code == 200
        ws_entry = next(w for w in list_r.json()["workspaces"] if w["id"] == "ws-refresh-01")
        assert ws_entry["token_minutes_remaining"] is not None
        assert ws_entry["token_minutes_remaining"] > 0

        # Verify AuditLog("workspace.refresh_token") recorded
        async with session_factory() as db:
            actions = list(
                (
                    await db.execute(
                        select(AuditLog.action).where(AuditLog.target == "ws-refresh-01")
                    )
                ).scalars().all()
            )
        assert "workspace.refresh_token" in actions
