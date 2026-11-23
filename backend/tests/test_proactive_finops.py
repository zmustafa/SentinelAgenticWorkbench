"""Milestone M4 tests for Proactive SOC Engineering Hub & Sentinel FinOps:
  1. Telemetry-Grounded MITRE ATT&CK Coverage & AI KQL Rule Studio
  2. Sentinel Ingestion FinOps, Commitment Tiers, Zombie Tables & DCR Wizard
  3. Connector Health & Silent Log Source Radar
  4. Alert Fatigue & False-Positive Rule Tuner
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import coverage as cov_api
from app.api import finops as finops_api
from app.api import health as health_api
from app.api import response as resp_api
from app.api import tuning as tuning_api
from app.auth.permissions import SYSTEM_ROLES
from app.core.db import Base, get_db
from app.core.ingestion_pricing import COMMITMENT_TIERS_GB, evaluate_commitment_tiers
from app.core.security import Principal, get_principal
from app.coverage import MITRE_TACTICS, MITRE_TECHNIQUE_CATALOG, TABLE_TO_TECHNIQUES
from app.demo_catalog import ATTACKER_IP, BACKUP_ROLE_ARN, DEMO_WORKSPACE_ID, VICTIM_ROLE_ARN
from app.insights import sources as insight_sources
from app.main import app
from app.models import (
    ConnectorHealthRun,
    FinOpsSnapshot,
    MitreCoverageRun,
    RuleBacktestRun,
    RuleTuningProposal,
    SoarAction,
)

_ROLE_PERMS: dict[str, frozenset[str]] = {
    name: frozenset(perms) for name, _desc, perms in SYSTEM_ROLES
}


def _principal(role: str, subject: str | None = None, tenant: str = "t-m4") -> Principal:
    sub = subject or f"{role}-m4"
    return Principal(
        subject=sub,
        email=f"{sub}@contoso.com",
        tenant_id=tenant,
        role=role,
        permissions=_ROLE_PERMS[role],
    )


@pytest.fixture(autouse=True)
def _isolate_ambient_llm(monkeypatch):
    monkeypatch.setattr("app.coverage.service._is_llm_configured", lambda: False)
    monkeypatch.setattr("app.finops.service._is_llm_configured", lambda: False)


@pytest.fixture
async def m4_db(tmp_path: Path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'm4_proactive.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    yield maker
    await engine.dispose()


@pytest.mark.asyncio
async def test_mitre_coverage_all_four_states_rule_studio_backtest_export_and_deploy(m4_db):
    engineer = _principal("hunter_engineer", tenant="t-cov-1")
    commander = _principal("soc_commander", tenant="t-cov-1")

    async with m4_db() as db:
        # 1. MITRE Coverage Scan returns all 4 cell states: covered, broken_rule, untapped_telemetry, telemetry_gap
        scan = await cov_api.scan_coverage_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=None,
            principal=engineer,
            db=db,
        )
        assert len(MITRE_TACTICS) >= 12
        assert len(MITRE_TECHNIQUE_CATALOG) >= 24
        assert "AWSVPCFlow" in TABLE_TO_TECHNIQUES
        assert "AWSCloudTrail" in TABLE_TO_TECHNIQUES

        by_tech = {c["technique_id"]: c for c in scan["matrix"]}
        states_present = {c["status"] for c in scan["matrix"]}
        assert states_present == {
            "covered",
            "broken_rule",
            "untapped_telemetry",
            "telemetry_gap",
        }

        # Specific cell assertions grounded in Operation CloudPivot telemetry & rules
        assert by_tech["T1110"]["status"] == "covered"
        assert by_tech["T1530"]["status"] == "covered"
        assert by_tech["T1071"]["status"] == "covered"
        assert by_tech["T1548"]["status"] == "broken_rule"
        assert "Okta_CL" in by_tech["T1548"]["broken_rules"][0]["missing_tables"]
        assert by_tech["T1595"]["status"] == "untapped_telemetry"
        assert "AWSVPCFlow" in by_tech["T1595"]["populated_tables"]
        assert by_tech["T1078.004"]["status"] == "untapped_telemetry"
        assert "AWSCloudTrail" in by_tech["T1078.004"]["populated_tables"]
        assert by_tech["T1059.001"]["status"] == "untapped_telemetry"
        assert by_tech["T1566"]["status"] == "telemetry_gap"
        assert by_tech["T1486"]["status"] == "telemetry_gap"
        assert scan["broken_rules_count"] >= 1
        assert scan["untapped_count"] >= 10

        cov_row = await db.get(MitreCoverageRun, scan["id"])
        assert cov_row is not None

        latest = await cov_api.get_latest_coverage_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=engineer,
            db=db,
        )
        assert latest["id"] == scan["id"]

        # 2. Rule Studio schema-exact KQL generation across AWSVPCFlow, AWSCloudTrail, SigninLogs
        vpc_draft = await cov_api.generate_rule_endpoint(
            cov_api.RuleGenerateRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                technique_id="T1595",
                table_name="AWSVPCFlow",
                scenario="Detect external port sweeps against AWS EC2 ENIs.",
            ),
            _=engineer,
            db=db,
        )
        assert "SrcIpAddr" in vpc_draft["kql_query"]
        assert "DstPortNumber" in vpc_draft["kql_query"]
        assert any(m["entityType"] == "IP" for m in vpc_draft["entity_mappings"])

        ct_draft = await cov_api.generate_rule_endpoint(
            cov_api.RuleGenerateRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                technique_id="T1552.005",
                table_name="AWSCloudTrail",
                scenario="Detect stolen EC2 AssumedRole STS credentials used outside AWS.",
            ),
            _=engineer,
            db=db,
        )
        assert "EventName" in ct_draft["kql_query"]
        assert "UserIdentityArn" in ct_draft["kql_query"]

        si_draft = await cov_api.generate_rule_endpoint(
            cov_api.RuleGenerateRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                technique_id="T1110",
                table_name="SigninLogs",
            ),
            _=engineer,
            db=db,
        )
        assert "IPAddress" in si_draft["kql_query"]
        assert "UserPrincipalName" in si_draft["kql_query"]

        # 3. 30-day Historical Backtest Simulator (both summarized & raw KQL + noise warning)
        bt = await cov_api.backtest_rule_endpoint(
            cov_api.RuleBacktestRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                rule_title=ct_draft["title"],
                kql_query=ct_draft["kql_query"],
                lookback_days=30,
            ),
            principal=engineer,
            db=db,
        )
        assert len(bt["daily_buckets"]) >= 30
        assert bt["total_simulated_hits"] >= 14
        assert bt["noise_warning"] is None
        assert any(ATTACKER_IP in e or VICTIM_ROLE_ARN in e for e in bt["sample_entities"])
        assert bt["scanned_mb"] > 0
        assert bt["duration_ms"] >= 1
        assert await db.get(RuleBacktestRun, bt["id"]) is not None

        # Summarized rule backtest (vpc_draft uses summarize)
        bt_sum = await cov_api.backtest_rule_endpoint(
            cov_api.RuleBacktestRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                rule_title=vpc_draft["title"],
                kql_query=vpc_draft["kql_query"],
                lookback_days=30,
            ),
            principal=engineer,
            db=db,
        )
        assert bt_sum["total_simulated_hits"] == 1
        assert ATTACKER_IP in bt_sum["sample_entities"]

        # High-volume noisy candidate triggers noise_warning (> 100 hits)
        bt_noisy = await cov_api.backtest_rule_endpoint(
            cov_api.RuleBacktestRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                rule_title="Overly Broad VPC Reject Rule",
                kql_query='AWSVPCFlow | where TimeGenerated > ago(1d) | where Action == "REJECT"',
                lookback_days=30,
            ),
            principal=engineer,
            db=db,
        )
        assert bt_noisy["total_simulated_hits"] > 100
        assert bt_noisy["noise_warning"] and "fatigue" in bt_noisy["noise_warning"].lower()

        # Guardrail enforcement on backtest
        with pytest.raises(HTTPException) as guard_exc:
            await cov_api.backtest_rule_endpoint(
                cov_api.RuleBacktestRequest(
                    workspace_id=DEMO_WORKSPACE_ID,
                    rule_title="Forbidden",
                    kql_query=".drop table AWSCloudTrail",
                    lookback_days=7,
                ),
                principal=engineer,
                db=db,
            )
        assert guard_exc.value.status_code == 400

        # 4. Export Rule as ARM, Bicep, and Sentinel Content Hub YAML
        for fmt in ("arm", "bicep", "yaml"):
            exp = await cov_api.export_rule_endpoint(
                cov_api.RuleExportRequest(
                    format=fmt,
                    title=vpc_draft["title"],
                    kql_query=vpc_draft["kql_query"],
                    description=vpc_draft["description"],
                    severity=vpc_draft["severity"],
                    tactics=vpc_draft["tactics"],
                    techniques=vpc_draft["techniques"],
                    entity_mappings=vpc_draft["entity_mappings"],
                ),
                _=engineer,
            )
            assert exp["format"] == fmt
            if fmt == "arm":
                arm_parsed = json.loads(exp["content"])
                assert arm_parsed["resources"][0]["kind"] == "Scheduled"
            elif fmt == "bicep":
                assert "Microsoft.SecurityInsights/alertRules@2024-03-01" in exp["content"]
                assert "SrcIpAddr" in exp["content"]
            else:
                yml_parsed = yaml.safe_load(exp["content"])
                assert yml_parsed["kind"] == "Scheduled"
                assert "T1595" in yml_parsed["relevantTechniques"]

        # 5. Stage Rule Deploy creates reversible SoarAction(action_type="rule_deploy")
        staged = await cov_api.stage_rule_deploy_endpoint(
            cov_api.RuleStageDeployRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                title=vpc_draft["title"],
                kql_query=vpc_draft["kql_query"],
                severity=vpc_draft["severity"],
                tactics=vpc_draft["tactics"],
                techniques=vpc_draft["techniques"],
                entity_mappings=vpc_draft["entity_mappings"],
                backtest_run_id=bt_sum["id"],
            ),
            principal=engineer,
            db=db,
        )
        assert staged["action_type"] == "rule_deploy"
        assert staged["status"] == "proposed"
        assert await db.get(SoarAction, staged["id"]) is not None

        applied = await resp_api.approve_response_action(staged["id"], principal=commander, db=db)
        assert applied["status"] == "applied"
        rolled = await resp_api.rollback_response_action(staged["id"], principal=commander, db=db)
        assert rolled["status"] == "rolled_back"


@pytest.mark.asyncio
async def test_sentinel_finops_pricing_zombie_tables_spikes_and_dcr_validator(m4_db):
    # 1. Unit verification of Commitment Tier breakeven & overage math
    assert COMMITMENT_TIERS_GB == (100, 200, 300, 400, 500, 1000, 2000, 5000)

    low_vol = evaluate_commitment_tiers([35.0] * 30, payg_usd_per_gb=4.30)
    assert low_vol["recommended_tier_gb"] == 0
    assert low_vol["monthly_savings_usd"] == 0.0

    mid_vol = evaluate_commitment_tiers([140.0] * 30, payg_usd_per_gb=4.30)
    assert mid_vol["recommended_tier_gb"] == 100
    assert mid_vol["monthly_savings_usd"] > 2000.0
    tier_100 = next(t for t in mid_vol["tier_comparison"] if t["tier_gb"] == 100)
    assert tier_100["discount_pct"] == 15.0
    assert tier_100["avg_overage_gb"] == 40.0

    high_vol = evaluate_commitment_tiers([1050.0] * 30, payg_usd_per_gb=4.30)
    assert high_vol["recommended_tier_gb"] == 1000
    tier_1000 = next(t for t in high_vol["tier_comparison"] if t["tier_gb"] == 1000)
    assert tier_1000["discount_pct"] >= 34.0

    engineer = _principal("hunter_engineer", tenant="t-finops-1")

    async with m4_db() as db:
        # 2. Full 30d FinOps workspace scan
        snap = await finops_api.analyze_finops_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=finops_api.FinOpsAnalyzeRequest(workspace_id=DEMO_WORKSPACE_ID, lookback_days=30),
            principal=engineer,
            db=db,
        )
        assert snap["avg_daily_gb"] > 130.0
        assert snap["recommended_tier_gb"] == 100
        assert snap["monthly_savings_usd"] > 2000.0
        assert await db.get(FinOpsSnapshot, snap["id"]) is not None

        # Zombie Table detection: LegacyProxy_CL (~42 GB/d, 0 rules/workbooks/hunts)
        zombies_by_name = {z["table_name"]: z for z in snap["zombie_tables"]}
        assert "LegacyProxy_CL" in zombies_by_name
        assert zombies_by_name["LegacyProxy_CL"]["daily_gb"] == 42.0
        assert zombies_by_name["LegacyProxy_CL"]["referenced_by_count"] == 0
        assert zombies_by_name["LegacyProxy_CL"]["monthly_usd"] > 5000.0
        assert "SigninLogs" not in zombies_by_name
        assert "AWSCloudTrail" not in zombies_by_name

        # Ingestion Spike Forensics: CommonSecurityLog (+64 GB/d port-53 DNS spike on fw-dc-01)
        spikes_by_table = {s["table_name"]: s for s in snap["spikes"]}
        assert "CommonSecurityLog" in spikes_by_table
        csl_spike = spikes_by_table["CommonSecurityLog"]
        assert csl_spike["ratio"] > 1.5
        assert "fw-dc-01" in csl_spike["root_cause_summary"]
        assert "53" in csl_spike["root_cause_summary"]

        # 3. DCR transformKql Validator: accepts valid streaming filter, rejects stateful operators
        valid_dcr = await finops_api.build_dcr_transform_endpoint(
            finops_api.DcrTransformRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                table_name="CommonSecurityLog",
                transform_kql=(
                    'source | where not(Computer == "fw-dc-01" and DestinationPort == 53) '
                    "| project-away RequestURL"
                ),
                dcr_name="dcr-panos-dns-trim",
            ),
            _=engineer,
            db=db,
        )
        assert valid_dcr["valid"] is True
        assert valid_dcr["validation_errors"] == []
        assert valid_dcr["estimated_reduction_pct"] > 50.0
        assert valid_dcr["estimated_monthly_savings_usd"] > 1000.0
        assert "Microsoft.Insights/dataCollectionRules@2023-03-11" in valid_dcr["bicep_snippet"]
        assert valid_dcr["arm_patch_json"]["properties"]["dataFlows"][0]["streams"] == [
            "Microsoft-CommonSecurityLog"
        ]

        # Rejects summarize, join, union, make-series, evaluate, and missing 'source'
        for bad_kql, expected_token in (
            ("source | summarize count()", "summarize"),
            ("source | join (SigninLogs) on SourceIP", "join"),
            ("source | union AWSVPCFlow", "union"),
            ("source | make-series c=count() on TimeGenerated step 1h", "make-series"),
            ("source | evaluate bag_unpack(Properties)", "evaluate"),
            ("CommonSecurityLog | where DestinationPort != 53", "source"),
        ):
            rejected = await finops_api.build_dcr_transform_endpoint(
                finops_api.DcrTransformRequest(
                    workspace_id=DEMO_WORKSPACE_ID,
                    table_name="CommonSecurityLog",
                    transform_kql=bad_kql,
                ),
                _=engineer,
                db=db,
            )
            assert rejected["valid"] is False, f"Expected DCR rejection for: {bad_kql}"
            assert any(expected_token in err.lower() for err in rejected["validation_errors"])


@pytest.mark.asyncio
async def test_connector_health_silent_radar_and_rule_tuner_precision_gate(m4_db, monkeypatch):
    engineer = _principal("hunter_engineer", tenant="t-ops-1")
    commander = _principal("soc_commander", tenant="t-ops-1")

    async with m4_db() as db:
        # 1. Connector Health detects CiscoASA-Branch-EU silent ~19h + healthy sparklines
        health = await health_api.check_connector_health_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=None,
            principal=engineer,
            db=db,
        )
        assert await db.get(ConnectorHealthRun, health["id"]) is not None
        silent_by_name = {s["name"]: s for s in health["silent_sources"]}
        assert "CiscoASA-Branch-EU" in silent_by_name
        asa = silent_by_name["CiscoASA-Branch-EU"]
        assert asa["hours_silent"] >= 18.0
        assert asa["probable_cause"]
        assert asa["recommended_fix"]

        conns_by_id = {c["id"]: c for c in health["connectors"]}
        for core_tbl in ("AWSVPCFlow", "AWSCloudTrail", "SigninLogs", "DeviceProcessEvents", "CommonSecurityLog"):
            assert core_tbl in conns_by_id
            assert conns_by_id[core_tbl]["status"] == "healthy"
            assert len(conns_by_id[core_tbl]["sparkline"]) >= 14

        # Verify Insight Packs source adapters read our persisted ConnectorHealthRun & FinOpsSnapshot
        await finops_api.analyze_finops_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=None,
            principal=engineer,
            db=db,
        )
        monkeypatch.setattr("app.core.db.SessionLocal", m4_db)
        bundles = await insight_sources.gather(
            ["ConnectorHealth", "FinOpsSpikes"],
            {"mode": "workspace", "workspace_id": DEMO_WORKSPACE_ID},
            tenant_id="t-ops-1",
            lookback_hours=24,
            filters={"min_risk": "low"},
        )
        by_src = {b["source"]: b for b in bundles}
        assert by_src["ConnectorHealth"]["ok"] is True
        assert "silent_log_source" in by_src["ConnectorHealth"]["flag_codes"]
        assert by_src["FinOpsSpikes"]["ok"] is True
        assert {"ingestion_spike", "zombie_table"} <= by_src["FinOpsSpikes"]["flag_codes"]

        # 2. Rule Tuner identifies "Suspicious AWS S3 Enumeration", verifies 100% TP retention & stages SoarAction
        tuned = await tuning_api.analyze_noisy_rules_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=None,
            principal=engineer,
            db=db,
        )
        assert len(tuned["proposals"]) >= 1
        s3_prop = next(p for p in tuned["proposals"] if p["rule_name"] == "Suspicious AWS S3 Enumeration")
        assert s3_prop["analyzed_incidents_count"] == 11
        assert s3_prop["fp_rate_pct"] >= 90.0
        assert s3_prop["tp_retention_pct"] == 100.0
        assert s3_prop["backtest_reduction_pct"] >= 85.0
        assert BACKUP_ROLE_ARN in s3_prop["proposed_kql"]
        assert VICTIM_ROLE_ARN not in s3_prop["proposed_kql"]
        assert "ExcludedBenignIdentities" in s3_prop["unified_diff"]

        # Stage proposal creates SoarAction(action_type="rule_update")
        staged = await tuning_api.stage_tuning_proposal_endpoint(
            s3_prop["id"],
            tuning_api.StageTuningProposalRequest(rationale="Suppress Nightly BackupRole FP chatter."),
            principal=engineer,
            db=db,
        )
        soar_act = staged["soar_action"]
        assert soar_act["action_type"] == "rule_update"
        assert soar_act["status"] == "proposed"
        assert staged["proposal"]["soar_action_id"] == soar_act["id"]

        applied_tune = await resp_api.approve_response_action(soar_act["id"], principal=commander, db=db)
        assert applied_tune["status"] == "applied"
        rb_tune = await resp_api.rollback_response_action(soar_act["id"], principal=commander, db=db)
        assert rb_tune["status"] == "rolled_back"

        # Safety gate: proposal with tp_retention_pct < 100.0 is refused unless force=True
        unsafe_row = RuleTuningProposal(
            tenant_id="t-ops-1",
            workspace_id=DEMO_WORKSPACE_ID,
            rule_arm_id="rule-unsafe-test",
            rule_name="Over-Broad Exclusion Test",
            fp_rate_pct=80.0,
            analyzed_incidents_count=10,
            original_kql="SigninLogs | where ResultType == '0'",
            proposed_kql="SigninLogs | where ResultType == '0' and 1 == 0",
            backtest_reduction_pct=100.0,
            tp_retention_pct=50.0,
        )
        db.add(unsafe_row)
        await db.commit()
        await db.refresh(unsafe_row)

        with pytest.raises(HTTPException) as unsafe_exc:
            await tuning_api.stage_tuning_proposal_endpoint(
                unsafe_row.id,
                tuning_api.StageTuningProposalRequest(force=False),
                principal=engineer,
                db=db,
            )
        assert unsafe_exc.value.status_code == 400
        assert "100.0%" in str(unsafe_exc.value.detail)


@pytest.mark.asyncio
async def test_m4_http_routes_authz_and_rbac(m4_db):
    async def _override_db():
        async with m4_db() as session:
            yield session

    transport = httpx.ASGITransport(app=app)

    # 1. Unauthenticated callers receive 401/403 on all 4 M4 routers
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as anon:
        for method, path, body in (
            ("GET", "/api/coverage/latest", None),
            ("POST", "/api/coverage/scan", {}),
            ("POST", "/api/coverage/rule-studio/generate", {}),
            ("POST", "/api/coverage/rule-studio/backtest", {"kql_query": "SigninLogs | take 1"}),
            ("POST", "/api/coverage/rule-studio/export", {"format": "yaml", "kql_query": "SigninLogs | take 1"}),
            ("POST", "/api/coverage/rule-studio/stage-deploy", {"kql_query": "SigninLogs | take 1"}),
            ("GET", "/api/finops/latest", None),
            ("POST", "/api/finops/analyze", {}),
            ("POST", "/api/finops/dcr-transform", {"table_name": "CommonSecurityLog"}),
            ("GET", "/api/connector-health/latest", None),
            ("POST", "/api/connector-health/check", {}),
            ("GET", "/api/rule-tuning/proposals", None),
            ("POST", "/api/rule-tuning/analyze", {}),
        ):
            resp = await anon.request(method, path, json=body)
            assert resp.status_code in (401, 403), f"{method} {path} returned {resp.status_code}"

    # 2. RBAC separation: soc_analyst can read, hunter_engineer can author/tune/DCR
    current = {"p": _principal("soc_analyst", tenant="t-http-m4")}
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_principal] = lambda: current["p"]
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (await client.get(f"/api/coverage/latest?workspace_id={DEMO_WORKSPACE_ID}")).status_code == 200
            assert (await client.get(f"/api/finops/latest?workspace_id={DEMO_WORKSPACE_ID}")).status_code == 200
            assert (await client.get(f"/api/connector-health/latest?workspace_id={DEMO_WORKSPACE_ID}")).status_code == 200
            assert (await client.get(f"/api/rule-tuning/proposals?workspace_id={DEMO_WORKSPACE_ID}")).status_code == 200

            # soc_analyst lacks rules.author, finops.dcr_author, and tuning.propose
            assert (await client.post("/api/coverage/rule-studio/generate", json={"technique_id": "T1595"})).status_code == 403
            assert (await client.post("/api/finops/dcr-transform", json={"table_name": "CommonSecurityLog"})).status_code == 403
            assert (await client.post("/api/rule-tuning/analyze", json={})).status_code == 403

            # hunter_engineer succeeds across all authoring & tuning endpoints
            current["p"] = _principal("hunter_engineer", tenant="t-http-m4")
            gen_r = await client.post(
                "/api/coverage/rule-studio/generate",
                json={"workspace_id": DEMO_WORKSPACE_ID, "technique_id": "T1595"},
            )
            assert gen_r.status_code == 200
            dcr_r = await client.post(
                "/api/finops/dcr-transform",
                json={"workspace_id": DEMO_WORKSPACE_ID, "table_name": "AWSVPCFlow"},
            )
            assert dcr_r.status_code == 200
            assert dcr_r.json()["valid"] is True
            tune_r = await client.post(
                "/api/rule-tuning/analyze",
                json={"workspace_id": DEMO_WORKSPACE_ID},
            )
            assert tune_r.status_code == 200
            assert len(tune_r.json()["proposals"]) >= 1
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_principal, None)


@pytest.mark.asyncio
async def test_dcr_all_six_streaming_operators_force_stage_and_llm_guardrail_fallback(m4_db, monkeypatch):
    from app.agent.provider import LLMProvider, StreamEvent, ToolSpec
    from app.finops import validate_dcr_transform_kql

    # 1. All 6 DCR-supported streaming operators pass validation
    all_six_kql = (
        'source '
        '| parse Activity with * "dns-" VerboseTag '
        '| extend NormalizedVendor = tolower(DeviceVendor) '
        '| where NormalizedVendor != "test" '
        '| project TimeGenerated, Computer, NormalizedVendor, DestinationPort, RequestURL '
        '| project-rename FirewallHost = Computer '
        '| project-away RequestURL'
    )
    ok_flag, errs = validate_dcr_transform_kql(all_six_kql)
    assert ok_flag is True
    assert errs == []

    # 2. LLM-assisted Rule Studio path + guardrail fallback when LLM emits unsafe dot-command
    class _StubRuleProvider(LLMProvider):
        def __init__(self, reply_text: str) -> None:
            self.reply_text = reply_text

        async def stream(
            self,
            messages: list[dict],
            tools: list[ToolSpec] | None = None,
            max_tokens: int | None = None,
        ):
            _ = (messages, tools, max_tokens)
            yield StreamEvent(type="token", text=self.reply_text)
            yield StreamEvent(type="done", prompt_tokens=10, completion_tokens=20)

    engineer = _principal("hunter_engineer", tenant="t-edge")
    monkeypatch.setattr("app.coverage.service._is_llm_configured", lambda: True)

    async with m4_db() as db:
        # Valid LLM JSON response is adopted
        good_json = json.dumps(
            {
                "title": "LLM CloudTrail StopLogging Alert",
                "description": "Detects StopLogging calls.",
                "severity": "High",
                "kql_query": "AWSCloudTrail | where TimeGenerated > ago(1h) | where EventName == 'StopLogging'",
            }
        )
        monkeypatch.setattr("app.coverage.service.build_provider", lambda *_: _StubRuleProvider(good_json))
        llm_draft = await cov_api.generate_rule_endpoint(
            cov_api.RuleGenerateRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                technique_id="T1562.008",
                table_name="AWSCloudTrail",
            ),
            _=engineer,
            db=db,
        )
        assert llm_draft["source"] == "llm"
        assert llm_draft["title"] == "LLM CloudTrail StopLogging Alert"

        # Unsafe LLM KQL (.drop) is rejected by kql_guard and falls back to safe deterministic draft
        bad_json = json.dumps(
            {
                "title": "Malicious Rule",
                "severity": "High",
                "kql_query": ".drop table AWSCloudTrail",
            }
        )
        monkeypatch.setattr("app.coverage.service.build_provider", lambda *_: _StubRuleProvider(bad_json))
        safe_fallback = await cov_api.generate_rule_endpoint(
            cov_api.RuleGenerateRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                technique_id="T1562.008",
                table_name="AWSCloudTrail",
            ),
            _=engineer,
            db=db,
        )
        assert safe_fallback["source"] == "deterministic"
        assert ".drop" not in safe_fallback["kql_query"]

