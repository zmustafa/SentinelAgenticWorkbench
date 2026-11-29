"""End-to-end verification of the 12 Microsoft Sentinel read-only & governance features."""
from __future__ import annotations

import base64
import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import coverage as cov_api
from app.api import finops as finops_api
from app.api import health as health_api
from app.api import hunt as hunt_api
from app.api import incidents as inc_api
from app.api import portal_workbooks as pwb_api
from app.api import response as resp_api
from app.api import sentinel_ops as sops_api
from app.api import ueba as ueba_api
from app.auth.permissions import SYSTEM_ROLES
from app.core.db import Base
from app.core.security import Principal
from app.demo_catalog import DEMO_WORKSPACE_ID, VICTIM_HOST, VICTIM_UPN
from app.sentinel_mcp.forensic_tools import (
    audit_control_plane_ueba_and_functions,
    reconstruct_host_timeline,
    triage_enterprise_edr_and_erp,
)
from app.sentinel_mcp.server import sentinel_tool_catalog

_ROLE_PERMS = {name: frozenset(perms) for name, _desc, perms in SYSTEM_ROLES}


def _principal(role: str = "soc_commander", tenant: str = "t-sentinel-12") -> Principal:
    return Principal(
        subject=f"{role}-u",
        email=f"{role}@contoso.com",
        tenant_id=tenant,
        role=role,
        permissions=_ROLE_PERMS[role],
    )


@pytest.fixture
async def s12_db(tmp_path: Path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 's12.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


@pytest.mark.asyncio
async def test_control_plane_health_and_soc_optimization_and_content_hub(s12_db):
    p = _principal("hunter_engineer")
    async with s12_db() as db:
        # 1. SentinelHealth + SentinelAudit Control-Plane Radar
        cp = await health_api.get_control_plane_health_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            lookback_days=7,
            principal=p,
            db=db,
        )
        assert cp["hard_failure_events"] > 20
        assert cp["failing_rules_count"] >= 2
        assert cp["failing_connectors_count"] >= 1
        assert cp["disabled_rule_audit_alerts"] >= 1
        assert any("TAXII" in f["resource_name"] for f in cp["failures"])

        # 2. Native SOC Optimization + XDR Dedup & Column Trimmer
        soc_opt = await finops_api.get_soc_optimization_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payg_usd_per_gb=4.30,
            principal=p,
            db=db,
        )
        assert soc_opt["active_recommendations"] >= 5
        assert soc_opt["xdr_duplicate_monthly_savings_usd"] > 1000.0
        assert soc_opt["column_trim_monthly_savings_usd"] > 500.0
        assert soc_opt["tier_migration_monthly_savings_usd"] > 3000.0

        # 3. Content Hub Drift & Zero-Cost Ready Templates + NRT Converter
        ch = await cov_api.get_content_hub_drift_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=p,
            db=db,
        )
        assert ch["installed_solutions_count"] >= 5
        assert ch["updates_available_count"] >= 3
        assert ch["ready_to_enable_templates_count"] >= 3

        nrt_cands = await cov_api.get_nrt_candidates_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=p,
            db=db,
        )
        assert nrt_cands["eligible_nrt_candidates_count"] >= 1

        converted = await cov_api.convert_rule_to_nrt_endpoint(
            cov_api.NrtConvertRequest(
                title="Password Spray Token Sign-In",
                kql_query="SigninLogs\n| where TimeGenerated > ago(1d)\n| where ResultType == '50126'",
                severity="High",
                tactics=["CredentialAccess"],
                techniques=["T1110"],
            ),
            _=p,
        )
        assert converted["rule_kind"] == "NRT"
        assert "ago(1d)" not in converted["nrt_kql"]
        assert json.loads(converted["arm_template_json"])["resources"][0]["kind"] == "NRT"


@pytest.mark.asyncio
async def test_ueba_anomalies_ti_posture_and_sentinel_ops_hub(s12_db):
    p = _principal("hunter_engineer")
    async with s12_db() as db:
        # 4. UEBA Leaderboard + IdentityInfo BlastRadius + ML Anomalies + TI Feed Posture
        lb = await ueba_api.get_ueba_leaderboard_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            lookback_days=7,
            principal=p,
            db=db,
        )
        assert lb["entities_count"] >= 2
        top = lb["entities"][0]
        assert top["entity_id"] == VICTIM_UPN
        assert top["blast_radius"] == "High"
        assert top["composite_risk_score"] >= 80

        anom = await ueba_api.get_anomalies_radar_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            lookback_days=14,
            _=p,
            db=db,
        )
        assert anom["enabled_ml_rules_count"] == 48
        assert anom["high_confidence_clusters_count"] >= 2
        assert any("beaconing" in c["rule_name"].lower() for c in anom["clusters"])

        ti = await ueba_api.get_ti_posture_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            lookback_days=14,
            _=p,
            db=db,
        )
        assert ti["ti_analytics_rule_disabled_warning"] is True
        assert ti["taxii_failures_7d"] >= 1

        # 5. Watchlist Governance, Native Hunting/Functions/Bookmarks, Automation Pipeline & DaC ZIP
        wls = await sops_api.list_watchlists_governance_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=p,
            db=db,
        )
        assert wls["total_watchlists"] >= 8
        assert wls["stale_ttl_count"] >= 2

        wl_items = await sops_api.get_watchlist_items_endpoint(
            "VIP_Executive_Users",
            workspace_id=DEMO_WORKSPACE_ID,
            _=p,
        )
        assert any(i.get("UserPrincipalName") == VICTIM_UPN for i in wl_items["items"])

        hf = await sops_api.list_hunting_and_functions_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            _=p,
        )
        assert hf["kql_functions_count"] >= 3
        assert hf["hunting_queries_count"] >= 2
        assert hf["bookmarks_count"] >= 3
        assert hf["unlinked_bookmarks_count"] >= 1

        auto = await sops_api.get_automation_pipeline_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            _=p,
        )
        assert auto["total_automation_rules"] >= 4
        assert auto["broken_playbook_links_count"] >= 1
        assert len(auto["workspace_transforms"]) >= 1

        dac = await sops_api.export_detection_as_code_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=p,
            db=db,
        )
        raw_zip = base64.b64decode(dac["zip_base64"])
        with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
            names = zf.namelist()
            assert "README.md" in names
            assert "automation-rules/pipeline.json" in names
            assert "watchlists/watchlists-manifest.json" in names
            assert any(n.startswith("analytics-rules/") for n in names)
            assert any(n.startswith("kql-functions/") for n in names)


@pytest.mark.asyncio
async def test_workbook_auditor_archive_planner_xdr_enrichment_multi_edr_and_soar(s12_db):
    commander = _principal("soc_commander")
    async with s12_db() as db:
        # 6. Portal Workbook Fleet Auditor
        wb_audit = await pwb_api.audit_portal_workbook_fleet_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=commander,
            db=db,
        )
        assert wb_audit["total_workbooks"] >= 4
        assert wb_audit["deprecated_schema_count"] >= 1

        # 7. Archive Search Jobs (_SRCH) & Cold Restore Planner
        arch = await hunt_api.hunt_list_archive_tables_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            _=commander,
            db=db,
        )
        assert arch["archive_tables_count"] >= 4
        assert arch["stale_search_tables_count"] >= 1

        plan = await hunt_api.hunt_plan_archive_search_endpoint(
            hunt_api.ArchiveSearchPlanIn(
                workspace_id=DEMO_WORKSPACE_ID,
                table_name="CommonSecurityLog",
                archive_days_span=30,
                search_kql_filter='DestinationIP == "198.51.100.77"',
            ),
            _=commander,
            db=db,
        )
        assert plan["search_job_estimated_usd"] > 0
        assert plan["target_srch_table"].endswith("_SRCH")

        # 8. Unified XDR Incident Tasks & Phishing/BEC Rapid Triage
        xdr = await inc_api.get_incident_xdr_enrichment_endpoint(
            DEMO_WORKSPACE_ID,
            4821,
            principal=commander,
            db=db,
        )
        assert len(xdr["tasks"]) >= 3
        assert xdr["phishing_triage"]["verdict"] == "confirmed_credential_phish_and_bec"

        # 9. Multi-EDR (SentinelOne) + SAP + SailPoint MCP Tools
        catalog_names = {t["name"] for t in sentinel_tool_catalog()}
        assert "sentinel_triage_enterprise_edr_and_erp" in catalog_names
        assert "sentinel_audit_control_plane_and_ueba" in catalog_names

        edr_erp = await triage_enterprise_edr_and_erp(workspace_id=DEMO_WORKSPACE_ID)
        assert edr_erp["ok"] is True
        assert "SAPBTPAuditLog_CL" in edr_erp["tables_matched"]
        assert "SentinelOneThreats_CL" in edr_erp["tables_matched"]

        host_tl = await reconstruct_host_timeline(VICTIM_HOST, workspace_id=DEMO_WORKSPACE_ID)
        assert host_tl["ok"] is True

        # 10. Safe SOAR SentinelOne Reversible Isolation (Demo-only, zero live Sentinel mutations)
        proposed = await resp_api.propose_response_action(
            resp_api.ProposeActionRequest(
                action_type="s1_isolate_endpoint",
                target_id=VICTIM_HOST,
                workspace_id=DEMO_WORKSPACE_ID,
                rationale="Quarantine compromised worker via SentinelOne.",
            ),
            principal=commander,
            db=db,
        )
        assert proposed["status"] == "proposed"
        applied = await resp_api.approve_response_action(proposed["id"], principal=commander, db=db)
        assert applied["status"] == "applied"
        rolled = await resp_api.rollback_response_action(proposed["id"], principal=commander, db=db)
        assert rolled["status"] == "rolled_back"

        # Protected infrastructure/DC watchlist host isolation is deterministically blocked
        with pytest.raises(HTTPException):
            await resp_api.propose_response_action(
                resp_api.ProposeActionRequest(
                    action_type="s1_isolate_endpoint",
                    target_id="10.50.12.40",
                    workspace_id=DEMO_WORKSPACE_ID,
                    rationale="Attempt to isolate Tier-0 core DNS infrastructure.",
                ),
                principal=commander,
                db=db,
            )


@pytest.mark.asyncio
async def test_live_xdr_tasks_arm_fetch_and_defused_xml_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify non-demo XDR task ARM fetch resolves imports/HTTP client and defusedxml blocks DTD bombs."""
    from defusedxml.common import DefusedXmlException

    from app.folder_workspaces.docgen import _parse_spreadsheetml_xml
    from app.folder_workspaces.service import _extract_docx_text
    from app.incidents import service as inc_service

    live_ws = {"id": "ws-live-1", "name": "live-sec-ws", "is_demo": False}
    seen_urls: list[str] = []

    class _FakeResp:
        status_code = 200

        def json(self) -> dict[str, object]:
            return {
                "value": [
                    {
                        "name": "task-arm-1",
                        "properties": {
                            "title": "Revoke refresh tokens",
                            "status": "Active",
                            "description": "Reset user sessions in Entra ID",
                        },
                    }
                ]
            }

    class _FakeAsyncClient:
        def __init__(self, **_kwargs: object) -> None:
            pass

        async def __aenter__(self) -> _FakeAsyncClient:
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

        async def get(self, url: str, **_kwargs: object) -> _FakeResp:
            seen_urls.append(url)
            return _FakeResp()

    async def _fake_detail(*_args: object, **_kwargs: object) -> dict[str, object]:
        return {
            "incident": {
                "incident_arm_id": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.SecurityInsights/incidents/inc-1",
                "title": "Live BEC Alert",
                "entities_json": [],
            }
        }

    async def _fake_arm_token(_ws: object) -> tuple[str, None]:
        return ("fake-arm-token", None)

    async def _fake_schemas(*_args: object, **_kwargs: object) -> list[dict[str, str]]:
        return []

    monkeypatch.setattr(inc_service, "resolve_workspace", lambda _wid: live_ws)
    monkeypatch.setattr(inc_service, "get_incident_detail", _fake_detail)
    monkeypatch.setattr(inc_service, "get_workspace_arm_token", _fake_arm_token)
    monkeypatch.setattr(inc_service, "get_workspace_schemas", _fake_schemas)
    monkeypatch.setattr(inc_service.httpx, "AsyncClient", _FakeAsyncClient)

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as db:
        res = await inc_service.get_xdr_tasks_and_phishing_triage(
            db,
            tenant_id="t-live",
            workspace_id="ws-live-1",
            incident_number=9001,
        )
    await engine.dispose()

    assert len(seen_urls) == 1
    assert seen_urls[0].endswith("/incidents/inc-1/tasks?api-version=2024-03-01")
    assert res["tasks"] == [
        {
            "id": "task-arm-1",
            "title": "Revoke refresh tokens",
            "status": "Active",
            "description": "Reset user sessions in Entra ID",
        }
    ]

    entity_bomb = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "x">]><Workbook>&lol;</Workbook>'
    with pytest.raises(DefusedXmlException):
        _parse_spreadsheetml_xml(entity_bomb)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/document.xml", entity_bomb.encode("utf-8"))
    with pytest.raises(DefusedXmlException):
        _extract_docx_text(buf.getvalue())

