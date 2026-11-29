"""Comprehensive tests for Improvements #1 (Live Watch), #2 (Cohort Assessment), and #3 (Portal Workbooks Studio)."""
from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import httpx
import openpyxl
import pytest
from fastapi import HTTPException, UploadFile
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from starlette.datastructures import Headers

from app.api import cohort as cohort_api
from app.api import live_watch as lw_api
from app.api import portal_workbooks as pwb_api
from app.api import response as resp_api
from app.auth.permissions import SYSTEM_ROLES
from app.core.db import Base, get_db
from app.core.security import Principal, get_principal
from app.demo_catalog import (
    ATTACKER_IP,
    BACKUP_ROLE_ARN,
    DEMO_WORKSPACE_ID,
    JUMP_HOST,
    VICTIM_HOST,
    VICTIM_INSTANCE_ID,
    VICTIM_ROLE_ARN,
    VICTIM_UPN,
)
from app.live_watch import service as lw_service
from app.main import app
from app.portal_workbooks import lint_notebook
from app.response.service import get_demo_soar_state
from app.sentinel_mcp.ioc_sweeper import classify_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql

_ROLE_PERMS: dict[str, frozenset[str]] = {
    name: frozenset(perms) for name, _desc, perms in SYSTEM_ROLES
}


def _principal(role: str, subject: str | None = None, tenant: str = "t-improvements") -> Principal:
    sub = subject or f"{role}-tester"
    return Principal(
        subject=sub,
        email=f"{sub}@contoso.com",
        tenant_id=tenant,
        role=role,
        permissions=_ROLE_PERMS[role],
    )


@pytest.fixture
async def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolate SQLite DB and JSON registries completely inside pytest tmp_path."""
    import app.demo_catalog as demo_cat

    monkeypatch.setattr(lw_service, "_PATH", tmp_path / "live_watch_campaigns.json")
    monkeypatch.setattr(demo_cat, "_STATE_PATH", tmp_path / "demo_workspace.json")

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'improvements_test.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


# ===========================================================================
# 1. Improvement #1 — Live Campaign & Wave Monitor
# ===========================================================================
@pytest.mark.asyncio
async def test_live_watch_demo_autoseed_crud_rbac_and_delta_poll(isolated_env):
    analyst = _principal("soc_analyst", tenant="t-lw-1")
    viewer = _principal("user", tenant="t-lw-1")

    # Auto-seed default Demo Campaign when workspace_id=contoso-global-sec-ws
    listed = await lw_api.list_live_watch_campaigns(
        workspace_id=DEMO_WORKSPACE_ID,
        principal=viewer,
    )
    assert len(listed["campaigns"]) == 1
    seeded = listed["campaigns"][0]
    assert seeded["name"] == "Operation CloudPivot — Active Wave Watch"
    assert seeded["workspace_id"] == DEMO_WORKSPACE_ID
    assert seeded["watched_hosts"] == [VICTIM_HOST, JUMP_HOST, VICTIM_INSTANCE_ID]
    assert seeded["watched_accounts"] == [VICTIM_UPN, VICTIM_ROLE_ARN]
    assert seeded["watched_ips"] == [ATTACKER_IP]

    # RBAC check: viewer has chat.use (can read/poll) but lacks cases.write (cannot create)
    create_dep = lw_api.write_dep
    with pytest.raises(HTTPException) as exc_info:
        await create_dep(principal=viewer)
    assert exc_info.value.status_code == 403

    async with isolated_env() as db:
        # Poll seeded campaign (first poll defaults to 360m lookback -> catches Operation CloudPivot wave!)
        poll_res = await lw_api.poll_live_watch_campaign(
            seeded["id"],
            payload=None,
            principal=viewer,
            db=db,
        )
        assert poll_res["campaign_id"] == seeded["id"]
        assert poll_res["workspace_id"] == DEMO_WORKSPACE_ID
        assert poll_res["status"] == "critical_wave"
        assert poll_res["total_events"] >= 20
        assert set(poll_res["checked_tables"]) >= {
            "DeviceProcessEvents",
            "SecurityAlert",
            "SigninLogs",
            "AADNonInteractiveUserSignInLogs",
            "AWSCloudTrail",
            "AzureActivity",
            "CommonSecurityLog",
        }

        by_table = {f["source_table"]: f for f in poll_res["findings"]}
        assert {"DeviceProcessEvents", "AWSCloudTrail", "SigninLogs", "SecurityAlert"} <= set(by_table.keys())
        for finding in poll_res["findings"]:
            assert finding["proof_kql"].strip()
            assert finding["row_count"] >= 1
            assert len(finding["sample_rows"]) >= 1

        # Create custom campaign, update it, poll >10 times to verify history cap, then delete
        created_resp = await lw_api.create_live_watch_campaign(
            lw_api.CampaignCreateRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                name="Quiet Canary Wave Monitor",
                description="Monitors untouched canary host",
                watched_hosts=["vm-canary-untouched-99"],
                watched_accounts=["canary-unused@contoso.com"],
                watched_ips=["203.0.113.254"],
                poll_interval_sec=120,
            ),
            principal=analyst,
            db=db,
        )
        cid = created_resp["campaign"]["id"]

        updated_resp = await lw_api.update_live_watch_campaign(
            cid,
            lw_api.CampaignUpdateRequest(poll_interval_sec=90, description="Updated canary watch"),
            principal=analyst,
            db=db,
        )
        assert updated_resp["campaign"]["poll_interval_sec"] == 90
        assert updated_resp["campaign"]["description"] == "Updated canary watch"

        for _ in range(12):
            quiet_poll = await lw_api.poll_live_watch_campaign(
                cid,
                payload=lw_api.CampaignPollRequest(window_minutes=15),
                principal=analyst,
                db=db,
            )
            assert quiet_poll["status"] == "quiet"
            assert quiet_poll["total_events"] == 0

        refreshed = lw_service.get_campaign(analyst.tenant_id, cid)
        assert refreshed is not None
        assert refreshed["last_status"] == "quiet"
        assert refreshed["last_polled_at_utc"] is not None
        assert len(refreshed["history"]) == 10  # Capped to last 10 polls!

        del_resp = await lw_api.delete_live_watch_campaign(cid, principal=analyst, db=db)
        assert del_resp == {"ok": True}
        assert lw_service.get_campaign(analyst.tenant_id, cid) is None


# ===========================================================================
# 2. Improvement #2 — Bulk Compromised-Cohort Assessment
# ===========================================================================
@pytest.mark.asyncio
async def test_cohort_indicator_classification_and_upload_parsers():
    assert classify_indicator("svc-sync") == ("svc-sync", "account")
    assert classify_indicator("00824575p") == ("00824575p", "account")
    assert classify_indicator("alex@contoso.com") == ("alex@contoso.com", "upn")
    assert classify_indicator("2601:84:8d83:15b0::1") == ("2601:84:8d83:15b0::1", "ipv6")
    assert classify_indicator(VICTIM_HOST) == (VICTIM_HOST, "hostname")
    assert classify_indicator(VICTIM_ROLE_ARN) == (VICTIM_ROLE_ARN, "cloud_id")

    # 1. CSV upload parsing (with headers + duplicate rows)
    csv_text = (
        "Indicator,Type,Notes\n"
        f"{VICTIM_UPN},upn,VIP Cloud Admin\n"
        "svc-sync,account,Sync service account\n"
        "00824575p,account,Contractor short ID\n"
        f"{ATTACKER_IP},ipv4,Primary C2\n"
        "2601:84:8d83:15b0::1,ipv6,Residential IPv6 relay\n"
        f"{VICTIM_HOST},host,Compromised EC2 worker\n"
        f"{VICTIM_ROLE_ARN},arn,Stolen IAM role\n"
        f"{VICTIM_UPN.upper()},upn,Duplicate case-insensitive\n"
    )
    csv_upload = UploadFile(
        filename="compromised_cohort.csv",
        file=io.BytesIO(csv_text.encode("utf-8")),
        headers=Headers({"content-type": "text/csv"}),
    )
    analyst = _principal("soc_analyst")
    csv_parsed = await cohort_api.parse_cohort_upload_endpoint(file=csv_upload, _=analyst)
    assert csv_parsed["count"] == 7
    assert set(csv_parsed["indicators"]) == {
        VICTIM_UPN,
        "svc-sync",
        "00824575p",
        ATTACKER_IP,
        "2601:84:8d83:15b0::1",
        VICTIM_HOST,
        VICTIM_ROLE_ARN,
    }
    assert csv_parsed["by_type"]["account"] == 2
    assert csv_parsed["by_type"]["ipv6"] == 1
    assert csv_parsed["by_type"]["upn"] == 1

    # 2. XLSX upload parsing via openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.append(["Username", "Source IP", "Hostname"])
    ws.append([VICTIM_UPN, ATTACKER_IP, VICTIM_HOST])
    ws.append(["00824575p", "2601:84:8d83:15b0::1", JUMP_HOST])
    ws.append(["svc-sync", "", VICTIM_ROLE_ARN])
    xlsx_buf = io.BytesIO()
    wb.save(xlsx_buf)
    wb.close()
    xlsx_buf.seek(0)

    xlsx_upload = UploadFile(
        filename="wave_cohort.xlsx",
        file=xlsx_buf,
        headers=Headers({"content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}),
    )
    xlsx_parsed = await cohort_api.parse_cohort_upload_endpoint(file=xlsx_upload, _=analyst)
    assert xlsx_parsed["count"] == 8
    assert {"00824575p", "svc-sync", "2601:84:8d83:15b0::1", JUMP_HOST} <= set(xlsx_parsed["indicators"])


@pytest.mark.asyncio
async def test_cohort_t0_chicago_conversion_and_four_state_assessment(isolated_env):
    analyst = _principal("soc_analyst", tenant="t-cohort-1")

    async with isolated_env() as db:
        # Verify exact America/Chicago CST (-06:00) -> UTC conversion on fixed date 2026-11-22T10:00
        fixed_res = await cohort_api.assess_cohort_endpoint(
            cohort_api.CohortAssessRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                indicators=["svc-sync", "2601:84:8d83:15b0::1"],
                anchor_time_local="2026-11-22T10:00",
                timezone_name="America/Chicago",
                baseline_days=14,
                incident_window_hours=12,
            ),
            principal=analyst,
            db=db,
        )
        assert fixed_res["ok"] is True
        assert fixed_res["timezone_name"] == "America/Chicago"
        assert fixed_res["t0_utc"] == "2026-11-22T16:00:00Z"
        assert fixed_res["window_end_utc"] == "2026-11-23T04:00:00Z"

        # Dynamic T0 = 4 hours ago in America/Chicago with 12h window:
        # CloudPivot wave (-3h35m .. -1h30m) falls inside [T0, WindowEnd] -> abused_in_window!
        # BackupRole (-1d .. -10d) falls strictly before T0 -> baseline_only!
        # svc-sync, 00824575p, 2601:84:8d83:15b0::1 -> dormant_untouched!
        chicago_tz = ZoneInfo("America/Chicago")
        t0_local_4h_ago = (datetime.now(timezone.utc) - timedelta(hours=4)).astimezone(chicago_tz)
        anchor_4h_str = t0_local_4h_ago.strftime("%Y-%m-%dT%H:%M:%S")

        wave_res = await cohort_api.assess_cohort_endpoint(
            cohort_api.CohortAssessRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                indicators=[
                    VICTIM_UPN,
                    ATTACKER_IP,
                    VICTIM_HOST,
                    VICTIM_ROLE_ARN,
                    BACKUP_ROLE_ARN,
                ],
                raw_text="svc-sync, 00824575p\n2601:84:8d83:15b0::1",
                anchor_time_local=anchor_4h_str,
                timezone_name="America/Chicago",
                baseline_days=14,
                incident_window_hours=12,
            ),
            principal=analyst,
            db=db,
        )
        assert wave_res["summary"]["total_assessed"] == 8
        assert wave_res["summary"]["abused_in_window"] == 4
        assert wave_res["summary"]["baseline_only"] == 1
        assert wave_res["summary"]["dormant_untouched"] == 3
        assert wave_res["summary"]["prod_crossover_count"] >= 3

        rows_by_ind = {r["indicator"]: r for r in wave_res["rows"]}
        assert rows_by_ind[VICTIM_UPN]["status"] == "abused_in_window"
        assert rows_by_ind[VICTIM_UPN]["window_hits"] > 0
        assert rows_by_ind[VICTIM_UPN]["pre_t0_hits"] > 0
        assert rows_by_ind[VICTIM_UPN]["prod_crossover"] is True
        assert ATTACKER_IP in rows_by_ind[VICTIM_UPN]["source_ips"]

        assert rows_by_ind[ATTACKER_IP]["status"] == "abused_in_window"
        assert rows_by_ind[VICTIM_HOST]["status"] == "abused_in_window"
        assert rows_by_ind[VICTIM_ROLE_ARN]["status"] == "abused_in_window"
        assert rows_by_ind[BACKUP_ROLE_ARN]["status"] == "baseline_only"
        assert rows_by_ind["svc-sync"]["status"] == "dormant_untouched"
        assert rows_by_ind["00824575p"]["status"] == "dormant_untouched"
        assert rows_by_ind["2601:84:8d83:15b0::1"]["status"] == "dormant_untouched"

        # T0 = 24 hours ago with 12h incident window -> WindowEnd was 12h ago, so -3h activity is active_post_containment!
        t0_local_24h_ago = (datetime.now(timezone.utc) - timedelta(hours=24)).astimezone(chicago_tz)
        post_res = await cohort_api.assess_cohort_endpoint(
            cohort_api.CohortAssessRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                indicators=[ATTACKER_IP, "svc-sync"],
                anchor_time_local=t0_local_24h_ago.strftime("%Y-%m-%dT%H:%M:%S"),
                timezone_name="America/Chicago",
                baseline_days=14,
                incident_window_hours=12,
            ),
            principal=analyst,
            db=db,
        )
        post_by_ind = {r["indicator"]: r for r in post_res["rows"]}
        assert post_by_ind[ATTACKER_IP]["status"] == "active_post_containment"
        assert post_by_ind[ATTACKER_IP]["post_t0_hits"] > 0


# ===========================================================================
# 3. Improvement #3 — Native Azure Portal Sentinel Workbook Studio & SOAR
# ===========================================================================
@pytest.mark.asyncio
async def test_portal_workbook_five_kql_variants_execute_cleanly(isolated_env):
    analyst = _principal("soc_analyst", tenant="t-pwb-1")

    async with isolated_env() as db:
        res = await pwb_api.generate_kql_variants_endpoint(
            pwb_api.KqlVariantsRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                scenario="Operation CloudPivot Executive Briefing",
                focus_entities=[VICTIM_UPN, ATTACKER_IP, VICTIM_HOST],
                timezone_name="America/Chicago",
            ),
            _=analyst,
            db=db,
        )
        assert res["ok"] is True
        assert res["timezone_name"] == "America/Chicago"
        variants = res["variants"]
        assert len(variants) == 5
        assert [v["id"] for v in variants] == [
            "executive_timeline",
            "forensic_proof_table",
            "account_host_attribution",
            "volume_exfil_rollup",
            "negative_boundary_proof",
        ]
        assert [v["flavor_number"] for v in variants] == [1, 2, 3, 4, 5]

        # Execute every generated KQL variant against the guarded Demo KQL engine!
        for v in variants:
            assert "datetime_utc_to_local" in v["kql_query"]
            kql_exec = await execute_guarded_kql(
                v["kql_query"],
                workspace_id=DEMO_WORKSPACE_ID,
                timespan="P14D",
                max_rows=200,
                db=db,
            )
            assert kql_exec["ok"] is True, f"Variant {v['id']} failed KQL execution: {kql_exec.get('error')}"
            if v["id"] == "negative_boundary_proof":
                assert kql_exec["rows"][0]["UnauthorizedHits"] == 0


@pytest.mark.asyncio
async def test_workbook_filter_linter_entity_patch_and_soar_deploy_rollback(isolated_env):
    hunter = _principal("hunter_engineer", tenant="t-pwb-soar")
    commander = _principal("soc_commander", subject="commander-1", tenant="t-pwb-soar")

    # 1. Lint broken serializedData catching undefined_parameter, unused_filter_parameter, and missing_time_binding
    broken_notebook = {
        "version": "Notebook/1.0",
        "items": [
            {
                "type": 9,
                "content": {
                    "version": "KqlParameterItem/1.0",
                    "parameters": [
                        {"name": "TimeRange", "type": 4, "value": {"durationMs": 86400000}},
                        {"name": "HostFilter", "type": 2, "jsonData": '["*"]', "value": ["*"]},
                        {"name": "AccountFilter", "type": 2, "jsonData": '["*"]', "value": ["*"]},
                    ],
                },
                "name": "params",
            },
            {
                "type": 3,
                "content": {
                    "version": "KqlItem/1.0",
                    "title": "Process Summary Panel",
                    "query": (
                        "DeviceProcessEvents\n"
                        '| where FileName != "{UndefinedDropdown}" or "{HostFilter:label}" != ""\n'
                        "| summarize Events = count() by DeviceName"
                    ),
                    "visualization": "table",
                    # Deliberately missing timeContextFromParameter: "TimeRange"
                    # Uses {HostFilter:label} (valid base name) + {UndefinedDropdown} (error) + forgets {AccountFilter} (warning)
                },
                "name": "q1",
            },
        ],
    }

    _, raw_issues = lint_notebook(broken_notebook, auto_fix=False)
    codes = {i["code"] for i in raw_issues}
    assert codes == {"undefined_parameter", "unused_filter_parameter", "missing_time_binding"}

    async with isolated_env() as db:
        # 2. Compile & auto-fix a fixable multi-panel workbook via API
        unfixed_res = await pwb_api.compile_and_lint_endpoint(
            pwb_api.CompileAndLintRequest(
                title="CloudPivot Live Triage Workbook",
                workspace_id=DEMO_WORKSPACE_ID,
                panels=[
                    pwb_api.WorkbookPanelInput(
                        title="Endpoint Processes",
                        kql_query="DeviceProcessEvents\n| summarize ProcessCount = count() by DeviceName",
                        visualization="barchart",
                        timeContextFromParameter="",
                    ),
                    pwb_api.WorkbookPanelInput(
                        title="Entra Sign-Ins",
                        kql_query="SigninLogs\n| summarize SignInCount = count() by UserPrincipalName",
                        visualization="table",
                    ),
                ],
                auto_fix=False,
            ),
            _=hunter,
            db=db,
        )
        assert unfixed_res["valid"] is False
        assert any(i["code"] == "unused_filter_parameter" for i in unfixed_res["issues"])
        assert any(i["code"] == "missing_time_binding" for i in unfixed_res["issues"])

        fixed_res = await pwb_api.compile_and_lint_endpoint(
            pwb_api.CompileAndLintRequest(
                title="CloudPivot Live Triage Workbook",
                workspace_id=DEMO_WORKSPACE_ID,
                panels=[
                    pwb_api.WorkbookPanelInput(
                        title="Endpoint Processes",
                        kql_query="DeviceProcessEvents\n| summarize ProcessCount = count() by DeviceName",
                        visualization="barchart",
                        timeContextFromParameter="",
                    ),
                    pwb_api.WorkbookPanelInput(
                        title="Entra Sign-Ins",
                        kql_query="SigninLogs\n| summarize SignInCount = count() by UserPrincipalName",
                        visualization="table",
                    ),
                ],
                auto_fix=True,
            ),
            _=hunter,
            db=db,
        )
        assert fixed_res["valid"] is True
        assert all(i["auto_fixed"] is True for i in fixed_res["issues"])

        q_items = [it for it in fixed_res["notebook_json"]["items"] if it.get("type") == 3]
        proc_q = q_items[0]["content"]["query"]
        signin_q = q_items[1]["content"]["query"]
        assert q_items[0]["content"]["timeContextFromParameter"] == "TimeRange"
        # Injected BEFORE | summarize using each table's actual columns!
        assert '"*" in ({HostFilter}) or DeviceName has_any ({HostFilter})' in proc_q
        assert proc_q.index("{HostFilter}") < proc_q.index("| summarize")
        assert '"*" in ({AccountFilter}) or UserPrincipalName has_any ({AccountFilter})' in signin_q
        assert '"*" in ({IpFilter}) or IPAddress has_any ({IpFilter})' in signin_q

        arm_res = fixed_res["arm_template_json"]["resources"][0]
        assert arm_res["type"] == "Microsoft.Insights/workbooks"
        assert arm_res["apiVersion"] == "2023-06-01"
        assert arm_res["kind"] == "shared"
        assert arm_res["properties"]["category"] == "sentinel"

        # 3. Live demo workbooks + entity patching
        live_before = await pwb_api.list_live_portal_workbooks_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=hunter,
        )
        assert live_before["count"] >= 2
        target_wb = live_before["workbooks"][0]

        patched = await pwb_api.patch_workbook_entities_endpoint(
            pwb_api.PatchEntitiesRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                workbook_arm_id=target_wb["id"],
                add_hosts=["vm-wave2-pivot-03"],
                add_accounts=["svc-sync@contoso.com"],
                add_ips=["2601:84:8d83:15b0::1"],
            ),
            principal=hunter,
            db=db,
        )
        assert patched["lint_issues"] == []
        assert "vm-wave2-pivot-03" in patched["diff_summary"]["added_hosts"]
        assert "svc-sync@contoso.com" in patched["diff_summary"]["added_accounts"]
        assert "2601:84:8d83:15b0::1" in patched["diff_summary"]["added_ips"]
        serialized_patched = str(patched["updated_notebook_json"])
        assert "vm-wave2-pivot-03" in serialized_patched
        assert "2601:84:8d83:15b0::1" in serialized_patched

        # 4. Stage reversible sentinel_workbook_upsert SOAR action -> approve -> verify -> rollback
        new_guid = "00000000-0000-4000-8000-00000000b899"
        staged = await pwb_api.stage_portal_workbook_deploy_endpoint(
            pwb_api.StageDeployRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                workbook_id_guid=new_guid,
                display_name="Wave-2 Patched Command Workbook",
                notebook_json=patched["updated_notebook_json"],
                rationale="Deploy wave-2 entity patch to Sentinel Portal Workbook",
            ),
            principal=hunter,
            db=db,
        )
        assert staged["ok"] is True
        assert staged["action_type"] == "sentinel_workbook_upsert"
        assert staged["status"] == "proposed"
        assert staged["reversible"] is True
        action_id = staged["id"]

        approved = await resp_api.approve_response_action(
            action_id,
            payload=resp_api.ActionDecisionRequest(reason="Approved for Sentinel Portal deployment"),
            principal=commander,
            db=db,
        )
        assert approved["status"] == "applied"
        assert new_guid in get_demo_soar_state(commander.tenant_id, DEMO_WORKSPACE_ID)["portal_workbooks"]

        live_after_apply = await pwb_api.list_live_portal_workbooks_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=hunter,
        )
        assert any(w["name"] == new_guid for w in live_after_apply["workbooks"])

        rolled_back = await resp_api.rollback_response_action(
            action_id,
            payload=resp_api.ActionDecisionRequest(reason="Rollback test"),
            principal=commander,
            db=db,
        )
        assert rolled_back["status"] == "rolled_back"
        assert new_guid not in get_demo_soar_state(commander.tenant_id, DEMO_WORKSPACE_ID)["portal_workbooks"]


# ===========================================================================
# 4. FastAPI Router Wiring Smoke Test (`app/main.py`)
# ===========================================================================
@pytest.mark.asyncio
async def test_fastapi_main_router_wiring(isolated_env):
    analyst = _principal("soc_analyst", tenant="t-http-wire")

    async def _override_db():
        async with isolated_env() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_principal] = lambda: analyst
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_lw = await client.get(f"/api/live-watch/campaigns?workspace_id={DEMO_WORKSPACE_ID}")
            assert r_lw.status_code == 200
            assert len(r_lw.json()["campaigns"]) == 1

            r_wb = await client.get(f"/api/portal-workbooks/live?workspace_id={DEMO_WORKSPACE_ID}")
            assert r_wb.status_code == 200
            assert r_wb.json()["ok"] is True

            r_cohort = await client.post(
                "/api/cohort/assess",
                headers={"Origin": "http://testserver"},
                json={
                    "workspace_id": DEMO_WORKSPACE_ID,
                    "indicators": ["svc-sync", "2601:84:8d83:15b0::1"],
                    "anchor_time_local": "2026-11-22T10:00",
                    "timezone_name": "America/Chicago",
                },
            )
            assert r_cohort.status_code == 200
            assert r_cohort.json()["t0_utc"] == "2026-11-22T16:00:00Z"
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_principal, None)


@pytest.mark.asyncio
async def test_txt_upload_100_cap_and_live_arm_workbook_soar_roundtrip(isolated_env, monkeypatch: pytest.MonkeyPatch):
    from app.cohort.service import parse_raw_indicators
    from app.portal_workbooks import service as pwb_service
    from app.response import service as soar_service
    from app.workspaces import registry as ws_reg

    analyst = _principal("soc_analyst", tenant="t-live-arm")
    commander = _principal("soc_commander", subject="cmd-arm", tenant="t-live-arm")

    # 1. TXT upload + 100-indicator ceiling
    txt_body = f"# Compromised wave indicators\n{VICTIM_UPN}\nsvc-sync; 00824575p, 2601:84:8d83:15b0::1\n{VICTIM_HOST}\n"
    txt_upload = UploadFile(
        filename="indicators.txt",
        file=io.BytesIO(txt_body.encode("utf-8")),
        headers=Headers({"content-type": "text/plain"}),
    )
    txt_parsed = await cohort_api.parse_cohort_upload_endpoint(file=txt_upload, _=analyst)
    assert txt_parsed["count"] == 5

    many_raw = "\n".join(f"user{idx:03d}@contoso.com" for idx in range(135))
    capped = parse_raw_indicators(raw_text=many_raw)
    assert len(capped) == 100

    # 2. Register synthetic non-demo Contoso workspace & stub ARM calls
    ws_reg.upsert_workspace({
        "id": "contoso-prod-sentinel-ws",
        "display_name": "Contoso Prod Sentinel",
        "workspace_name": "contoso-prod-sentinel-ws",
        "customer_id": "00000000-0000-4000-8000-00000000c200",
        "subscription_id": "00000000-0000-4000-8000-00000000a200",
        "resource_group": "rg-contoso-prod-sec",
        "auth_mode": "service_principal",
        "is_demo": False,
        "is_default": True,
    })

    async def _fake_arm_token(_ws):
        return "fake-arm-token-contoso", None

    monkeypatch.setattr(pwb_service, "get_workspace_arm_token", _fake_arm_token)
    monkeypatch.setattr(soar_service, "get_workspace_arm_token", _fake_arm_token)

    arm_store: dict[str, dict] = {}
    recorded_calls: list[tuple[str, str]] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        recorded_calls.append((request.method, str(request.url)))
        path = request.url.path
        if request.method == "GET" and path.endswith("/providers/Microsoft.Insights/workbooks"):
            return httpx.Response(200, json={"value": list(arm_store.values())})
        if request.method == "GET" and "/providers/Microsoft.Insights/workbooks/" in path:
            if path in arm_store:
                return httpx.Response(200, json=arm_store[path])
            return httpx.Response(404, json={"error": {"code": "ResourceNotFound"}})
        if request.method == "PUT" and "/providers/Microsoft.Insights/workbooks/" in path:
            import json as _json

            body = _json.loads(request.content.decode("utf-8"))
            doc = {
                "id": path,
                "name": path.rsplit("/", 1)[-1],
                "type": "Microsoft.Insights/workbooks",
                **body,
            }
            arm_store[path] = doc
            return httpx.Response(200, json=doc)
        if request.method == "DELETE" and "/providers/Microsoft.Insights/workbooks/" in path:
            arm_store.pop(path, None)
            return httpx.Response(200, json={})
        return httpx.Response(404, json={})

    orig_async_client = httpx.AsyncClient

    def _patched_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(_mock_handler)
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _patched_client)

    async with isolated_env() as db:
        wb_guid = "00000000-0000-4000-8000-00000000b950"
        staged = await pwb_api.stage_portal_workbook_deploy_endpoint(
            pwb_api.StageDeployRequest(
                workspace_id="contoso-prod-sentinel-ws",
                workbook_id_guid=wb_guid,
                display_name="Contoso Prod Wave Workbook",
                notebook_json={"version": "Notebook/1.0", "items": [], "isLocked": False},
            ),
            principal=analyst,
            db=db,
        )
        approved = await resp_api.approve_response_action(
            staged["id"],
            payload=resp_api.ActionDecisionRequest(reason="Deploy to live ARM"),
            principal=commander,
            db=db,
        )
        assert approved["status"] == "applied"

        live_list = await pwb_api.list_live_portal_workbooks_endpoint(
            workspace_id="contoso-prod-sentinel-ws",
            principal=analyst,
        )
        assert live_list["is_demo"] is False
        assert live_list["count"] == 1
        assert live_list["workbooks"][0]["display_name"] == "Contoso Prod Wave Workbook"

        rb = await resp_api.rollback_response_action(
            staged["id"],
            payload=resp_api.ActionDecisionRequest(reason="Rollback live ARM"),
            principal=commander,
            db=db,
        )
        assert rb["status"] == "rolled_back"
        assert arm_store == {}

