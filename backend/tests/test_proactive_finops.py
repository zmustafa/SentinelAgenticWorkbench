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

        # Summarized rule backtest (vpc_draft uses summarize; may span 1 or 2 UTC day buckets across midnight)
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
        assert bt_sum["total_simulated_hits"] in (1, 2)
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
            ("POST", "/api/finops/ai-summary", {}),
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


@pytest.mark.asyncio
async def test_frontend_contract_fields_and_failed_kql_snapshot_protection(m4_db, monkeypatch):
    """Ensure FinOps/Coverage/Health/RuleTuning serialize UI-required fields and never overwrite cached snapshots on auth error."""
    engineer = _principal("hunter_engineer", tenant="t-ui-contract")

    async with m4_db() as db:
        snap = await finops_api.analyze_finops_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=finops_api.FinOpsAnalyzeRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                lookback_days=30,
                payg_rate_per_gb=4.30,
                current_tier_gb=100,
            ),
            principal=engineer,
            db=db,
        )
        assert snap["current_tier_gb"] == 100
        assert snap["analyzed_at"]
        assert all(isinstance(t["monthly_usd"], (int, float)) for t in snap["tier_comparison"])
        assert all(isinstance(t["savings_usd"], (int, float)) for t in snap["tier_comparison"])
        assert len(snap["spikes"]) >= 1
        for sp in snap["spikes"]:
            assert isinstance(sp["spike_daily_gb"], (int, float)) and sp["spike_daily_gb"] > 0
            assert sp["root_cause"]
        for z in snap["zombie_tables"]:
            assert z["recommendation"]
        for rec in snap["dcr_recommendations"]:
            assert isinstance(rec["est_reduction_pct"], (int, float))
            assert isinstance(rec["est_monthly_savings_usd"], (int, float))
            assert "Microsoft.Insights/dataCollectionRules" in rec["bicep_snippet"]

        dcr_custom = await finops_api.build_dcr_transform_endpoint(
            finops_api.DcrTransformRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                table_name="AWSVPCFlow",
                drop_filter_hint="Drop perimeter scan noise",
                drop_columns=["SrcPortNumber"],
            ),
            _=engineer,
            db=db,
        )
        assert dcr_custom["valid"] is True
        assert "SrcPortNumber" in dcr_custom["transform_kql"]
        assert dcr_custom["est_reduction_pct"] > 0

        cov = await cov_api.scan_coverage_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=None,
            principal=engineer,
            db=db,
        )
        assert isinstance(cov["covered_count"], int)
        assert isinstance(cov["telemetry_gap_count"], int)
        assert cov["scanned_at"]
        assert all("available_tables" in c and "recommended_kql_hint" in c for c in cov["matrix"])

        health = await health_api.check_connector_health_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=None,
            principal=engineer,
            db=db,
        )
        assert all(isinstance(c["anomaly_score"], (int, float)) for c in health["connectors"])
        assert all(isinstance(c["hourly_mb_sparkline"], list) for c in health["connectors"])
        assert all(s["source_name"] for s in health["silent_sources"])

        tuned = await tuning_api.analyze_noisy_rules_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=None,
            principal=engineer,
            db=db,
        )
        assert len(tuned["proposals"]) >= 1
        for prop in tuned["proposals"]:
            assert prop["total_closed"] > 0
            assert prop["fp_count"] >= 0
            assert prop["tp_count"] >= 0

        # Expired token / failed KQL must raise 502 instead of writing a 0.0 GB snapshot over valid cache
        async def _fake_failed_kql(*_a, **_kw):
            return {"ok": False, "error": "401 Unauthorized: Bearer token expired"}

        monkeypatch.setattr("app.finops.service.execute_guarded_kql", _fake_failed_kql)
        with pytest.raises(HTTPException) as auth_err:
            await finops_api.analyze_finops_endpoint(
                workspace_id=DEMO_WORKSPACE_ID,
                payload=None,
                principal=engineer,
                db=db,
            )
        assert auth_err.value.status_code == 502
        latest_after_fail = await finops_api.get_latest_finops_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=engineer,
            db=db,
        )
        assert latest_after_fail["total_billable_gb"] > 0


@pytest.mark.asyncio
async def test_dashboard_strip_never_fakes_silent_from_stale_schema_sync_and_health_excludes_partial_day(
    m4_db, monkeypatch: pytest.MonkeyPatch
):
    """Regression: failed/timed-out live freshness KQL must not treat 19h-old schema sync as SILENT 19h,
    and Connector Health must not truncate core Usage series or flag today's partial UTC day."""
    from datetime import datetime, timedelta, timezone

    from app.api import dashboard as dash_api
    from app.health import service as health_svc
    from app.models import WorkspaceTableSchema
    from app.workspaces import registry as ws_reg

    ws_reg.upsert_workspace(
        {
            "id": "live-regression-ws",
            "display_name": "Live Regression Sentinel",
            "workspace_name": "live-regression-ws",
            "customer_id": "99999999-8888-4777-8666-555555555555",
            "subscription_id": "11111111-2222-4333-8444-555555555555",
            "resource_group": "rg-live",
            "auth_mode": "azure_cli",
            "pricing_tier": "PerGB2018",
            "is_default": True,
        }
    )
    engineer = _principal("hunter_engineer", tenant="t-strip-reg")
    now_utc = datetime.now(timezone.utc)
    nineteen_h_ago = now_utc - timedelta(hours=19, minutes=30)

    async with m4_db() as db:
        for tname, gb in (("AWSCloudTrail", 1450.0), ("SigninLogs", 20.0), ("DeviceProcessEvents", 590.0)):
            db.add(
                WorkspaceTableSchema(
                    workspace_id="live-regression-ws",
                    table_name=tname,
                    plan="Analytics",
                    retention_days=90,
                    total_gb_14d=gb,
                    last_ingested_at=nineteen_h_ago,
                    indexed_at=nineteen_h_ago,
                    columns_json=[{"name": "TimeGenerated", "type": "datetime"}],
                )
            )
        await db.commit()

        # 1) Simulate expired token / timed-out freshness KQL on live workspace:
        #    pills must report "unknown" (UNVERIFIED), NEVER "silent" from 19h-old schema sync.
        async def _failed_live_kql(*_a, **_kw):
            return {"ok": False, "error": "KQL query timed out or token expired", "rows": []}

        monkeypatch.setattr("app.sentinel_mcp.kql_guard.execute_guarded_kql", _failed_live_kql)
        dash_api.invalidate_soc_overview_cache("live-regression-ws")
        ov_unverified = await dash_api.soc_overview(
            workspace_id="live-regression-ws",
            refresh=True,
            principal=engineer,
            db=db,
        )
        assert ov_unverified["kpis"]["silent_connectors_count"] == 0
        assert all(c["status"] == "unknown" for c in ov_unverified["connector_strip"])

        # 2) Simulate healthy live workspace where today's UTC partial bucket has only 1% of daily MB:
        #    Connector Health must evaluate complete days + live LastEvent and report 0 silent anomalies.
        today_iso = now_utc.replace(hour=0, minute=0, second=0, microsecond=0).isoformat().replace("+00:00", "Z")

        async def _healthy_live_kql(kql: str, **_kw):
            if "Usage" in kql and "DataType in" in kql:
                rows = []
                for d_off in range(7, 0, -1):
                    d_str = (now_utc - timedelta(days=d_off)).replace(hour=0, minute=0, second=0, microsecond=0).isoformat().replace("+00:00", "Z")
                    for tn in ("AWSCloudTrail", "SigninLogs", "DeviceProcessEvents"):
                        rows.append({"Day": d_str, "DataType": tn, "DailyMB": 50000.0})
                # Partial current UTC day (tiny MB so far today)
                for tn in ("AWSCloudTrail", "SigninLogs", "DeviceProcessEvents"):
                    rows.append({"Day": today_iso, "DataType": tn, "DailyMB": 10.0})
                return {"ok": True, "rows": rows}
            if "union isfuzzy=true" in kql:
                fresh_ts = (now_utc - timedelta(minutes=2)).isoformat().replace("+00:00", "Z")
                return {
                    "ok": True,
                    "rows": [
                        {"TableName": "AWSCloudTrail", "LastEvent": fresh_ts},
                        {"TableName": "SigninLogs", "LastEvent": fresh_ts},
                        {"TableName": "DeviceProcessEvents", "LastEvent": fresh_ts},
                    ],
                }
            return {"ok": True, "rows": []}

        monkeypatch.setattr(health_svc, "execute_guarded_kql", _healthy_live_kql)
        run_res = await health_svc.check_connector_health(
            db,
            tenant_id=engineer.tenant_id,
            workspace_id="live-regression-ws",
        )
        assert run_res["silent_count"] == 0
        assert all(c["status"] == "healthy" for c in run_res["connectors"])


@pytest.mark.asyncio
async def test_value_accuracy_regressions_coverage_finops_dashboard_health_warroom(
    m4_db, monkeypatch: pytest.MonkeyPatch
):
    """Regression suite for value-level accuracy across Coverage, FinOps, Dashboard, Health, and War Room."""
    from datetime import datetime, timedelta, timezone

    from app.agent.orchestrator import _summarize_result
    from app.api import dashboard as dash_api
    from app.coverage.service import tokenize_rule_tables
    from app.models import SentinelIncidentCache, WarRoomRun, WorkspaceTableSchema
    from app.warroom.orchestrator import serialize_warroom_run
    from app.workspaces import registry as ws_reg

    # 1. Coverage KQL tokenizer: _GetWatchlist, toscalar, workspace(), externaldata must NOT be missing tables
    known_low = {"signinlogs": "SigninLogs", "watchlist": "Watchlist", "threatintelindicators": "ThreatIntelIndicators"}
    q_watchlist = (
        "let HighRisk = _GetWatchlist('HighRiskCountries') | project Country;\n"
        "let Baseline = toscalar(SigninLogs | where TimeGenerated > ago(14d) | summarize count());\n"
        "workspace('sec-ws').SigninLogs | where Location in (HighRisk) and Baseline > 0"
    )
    toks = tokenize_rule_tables(q_watchlist, known_low)
    assert "SigninLogs" in toks
    assert "Watchlist" in toks
    for forbidden in ("_GetWatchlist", "toscalar", "workspace", "externaldata"):
        assert forbidden not in toks

    # 2. Orchestrator error summary extracts real JSON error instead of slicing at 140 chars
    long_err_json = json.dumps(
        {
            "ok": False,
            "workspace_id": "contoso-secops-prod",
            "row_count": 0,
            "truncated": False,
            "execution_ms": 0,
            "scanned_bytes": 0,
            "scanned_mb": 0.0,
            "error": "Bearer token expired at 2026-11-23T22:13:42+00:00. Paste a fresh token.",
        }
    )
    err_sum = _summarize_result({"isError": True, "content": [long_err_json]})
    assert "Bearer token expired" in err_sum

    # 3. FinOps 90-table x 30-day workspace (> 500 table-day combinations) + reload p50/p90 + Zombie floor
    ws_reg.upsert_workspace(
        {
            "id": "finops-90tbl-ws",
            "display_name": "FinOps 90-Table Workspace",
            "workspace_name": "finops-90tbl-ws",
            "customer_id": "77777777-8888-4777-8666-555555555555",
            "subscription_id": "11111111-2222-4333-8444-555555555555",
            "resource_group": "rg-finops",
            "auth_mode": "azure_cli",
            "pricing_tier": "PerGB2018",
        }
    )
    engineer = _principal("hunter_engineer", tenant="t-val-reg")
    now_utc = datetime.now(timezone.utc)

    async with m4_db() as db:
        for i in range(90):
            tname = "ASimDnsActivityLogs" if i == 0 else (f"Trickle_{i}_CL" if i == 1 else f"AppTable_{i}_CL")
            db.add(
                WorkspaceTableSchema(
                    workspace_id="finops-90tbl-ws",
                    table_name=tname,
                    plan="Analytics",
                    retention_days=90,
                    total_gb_14d=100.0,
                    indexed_at=now_utc,
                    columns_json=[{"name": "TimeGenerated", "type": "datetime"}],
                )
            )
        await db.commit()

        async def _mock_90tbl_usage(kql: str, **_kw):
            if "summarize TotalMB = sum(Quantity)" in kql:
                rows = [
                    {"DataType": "ASimDnsActivityLogs", "TotalMB": 15.0 * 30 * 1024.0, "Solution": "SecurityInsights"},
                    {"DataType": "Trickle_1_CL", "TotalMB": 0.12 * 30 * 1024.0, "Solution": "CustomLogs"},
                ]
                for idx in range(2, 90):
                    rows.append({"DataType": f"AppTable_{idx}_CL", "TotalMB": 2.0 * 30 * 1024.0, "Solution": "CustomLogs"})
                return {"ok": True, "rows": rows}
            if "by Day = bin(TimeGenerated, 1d)\n" in kql:
                d_rows = []
                for d in range(30, 0, -1):
                    day_iso = (now_utc - timedelta(days=d)).strftime("%Y-%m-%dT00:00:00Z")
                    # Vary daily volume so p50 != p90
                    gb = 180.0 + (25.0 if d <= 5 else 0.0)
                    d_rows.append({"Day": day_iso, "DailyMB": gb * 1024.0})
                return {"ok": True, "rows": d_rows}
            return {"ok": True, "rows": []}

        monkeypatch.setattr("app.finops.service.execute_guarded_kql", _mock_90tbl_usage)
        monkeypatch.setattr("app.finops.service.fetch_workspace_analytics_rules", lambda *_a, **_k: _async_val([]))

        snap = await finops_api.analyze_finops_endpoint(
            workspace_id="finops-90tbl-ws",
            payload=finops_api.FinOpsAnalyzeRequest(workspace_id="finops-90tbl-ws", lookback_days=30),
            principal=engineer,
            db=db,
        )
        # Full 30 days captured across all 90 tables (~5,733.6 GB, NOT 6-day truncated!)
        assert snap["total_billable_gb"] > 5000.0
        assert snap["p90_daily_gb"] > snap["p50_daily_gb"]
        zombie_names = {z["table_name"] for z in snap["zombie_tables"]}
        assert "ASimDnsActivityLogs" not in zombie_names
        assert "Trickle_1_CL" not in zombie_names
        assert "AppTable_2_CL" in zombie_names

        # Reloaded snapshot preserves distinct p50 vs p90
        reloaded = await finops_api.get_latest_finops_endpoint(
            workspace_id="finops-90tbl-ws",
            principal=engineer,
            db=db,
        )
        assert reloaded["p90_daily_gb"] == snap["p90_daily_gb"]
        assert reloaded["p50_daily_gb"] == snap["p50_daily_gb"]

        # 4. Dashboard active_incidents counts all 69 open incidents even when > 50 incidents exist
        for num in range(1, 84):
            is_open = num <= 69
            db.add(
                SentinelIncidentCache(
                    tenant_id=engineer.tenant_id,
                    workspace_id="finops-90tbl-ws",
                    workspace_name="FinOps 90-Table Workspace",
                    incident_number=450000 + num,
                    incident_arm_id=f"/inc/{num}",
                    title=f"Incident {num}",
                    severity="High" if num <= 3 else "Medium",
                    status="New" if num <= 44 else ("Active" if is_open else "Closed"),
                    alert_count=1,
                    ai_triage_score=45,
                    entities_json=[{"Type": "ip", "Address": "140.82.115.158"}] if num == 1 else [],
                    created_time_utc=now_utc - timedelta(hours=num),
                    last_modified_utc=now_utc - timedelta(minutes=num),
                )
            )
        # Legacy ConnectorHealthRun with 168h offline laptop must normalize to 0 silent sources
        db.add(
            ConnectorHealthRun(
                tenant_id=engineer.tenant_id,
                workspace_id="finops-90tbl-ws",
                checked_at=now_utc,
                connectors_json=[
                    {"id": "LAPTOP-01", "name": "LAPTOP-01", "source_type": "forwarder", "status": "silent", "hours_silent": 168.0},
                ],
                silent_sources_json=[
                    {"id": "LAPTOP-01", "name": "LAPTOP-01", "source_type": "forwarder", "hours_silent": 168.0},
                ],
            )
        )
        wr_row = WarRoomRun(
            tenant_id=engineer.tenant_id,
            workspace_id="finops-90tbl-ws",
            incident_number=450001,
            seed_prompt="Investigate 24.249.215.245",
            seed_indicators_json=["24.249.215.245"],
            status="completed",
            verdict="true_positive",
            confidence_pct=88,
            confirmed_iocs_json=[
                {"indicator": "user1@example.com", "type": "upn", "verdict": "compromised_account", "confidence": "94"},
                {"indicator": "USER1@example.com", "type": "upn", "verdict": "compromised_account", "confidence": "94"},
            ],
            proposed_soar_actions_json=[{"action_type": "revoke_entra_sessions", "target": "user1@example.com"}],
        )
        db.add(wr_row)
        await db.commit()
        await db.refresh(wr_row)

        wr_serialized = serialize_warroom_run(wr_row)
        assert len(wr_serialized["confirmed_iocs"]) == 1
        assert len(wr_serialized["confirmed_iocs_json"]) == 1
        assert len(wr_serialized["proposed_soar_actions_json"]) == 1

        latest_health = await health_api.get_latest_connector_health_endpoint(
            workspace_id="finops-90tbl-ws",
            principal=engineer,
            db=db,
        )
        assert latest_health["silent_count"] == 0

        monkeypatch.setattr("app.sentinel_mcp.kql_guard.execute_guarded_kql", lambda *_a, **_k: _async_val({"ok": False, "rows": []}))
        dash_api.invalidate_soc_overview_cache("finops-90tbl-ws")
        ov = await dash_api.soc_overview(
            workspace_id="finops-90tbl-ws",
            refresh=True,
            principal=engineer,
            db=db,
        )
        assert ov["kpis"]["active_incidents"] == 69
        assert ov["kpis"]["high_severity_incidents"] == 3
        assert ov["kpis"]["zombie_tables_count"] == len(snap["zombie_tables"])
        assert any(g["ip"] in ("24.249.215.245", "140.82.115.158") for g in ov["geo_threats"])


async def _async_val(val):
    return val


@pytest.mark.asyncio
async def test_finops_ai_summary_ranking_dedup_persistence_and_llm_enrichment(m4_db, monkeypatch):
    """Verify POST /api/finops/ai-summary produces ranked spend & savings bullets, deduplicates net savings,
    persists on FinOpsSnapshot, invalidates when pricing assumptions change, and preserves exact math under LLM enrichment."""
    from app.agent.provider import LLMProvider, StreamEvent, ToolSpec

    analyst = _principal("soc_analyst", tenant="t-finops-ai")

    async with m4_db() as db:
        snap = await finops_api.analyze_finops_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payload=finops_api.FinOpsAnalyzeRequest(
                workspace_id=DEMO_WORKSPACE_ID,
                lookback_days=30,
                payg_rate_per_gb=4.30,
                current_tier_gb=0,
            ),
            principal=analyst,
            db=db,
        )
        assert snap["ai_summary"] is None

        # 1. Deterministic fallback produces strictly ranked spend_drivers and savings_actions
        res = await finops_api.generate_finops_ai_summary_endpoint(
            finops_api.FinOpsAiSummaryRequest(snapshot_id=snap["id"], payg_rate_per_gb=4.30, current_tier_gb=0),
            principal=analyst,
            db=db,
        )
        summary = res["ai_summary"]
        assert res["snapshot_id"] == snap["id"]
        assert summary["source"] == "deterministic"
        assert summary["executive_headline"]
        assert summary["reconciliation_note"]

        drivers = summary["spend_drivers"]
        actions = summary["savings_actions"]
        assert len(drivers) >= 3
        assert [d["rank"] for d in drivers] == list(range(1, len(drivers) + 1))
        # Excluding any optional "Remaining N Billable Tables" rollup at the end, individual tables are non-increasing
        non_rollup_drivers = [d for d in drivers if d["id"] != "spend-tail"]
        assert [d["monthly_usd"] for d in non_rollup_drivers] == sorted(
            (d["monthly_usd"] for d in non_rollup_drivers), reverse=True
        )

        assert len(actions) >= 2
        assert [a["rank"] for a in actions] == list(range(1, len(actions) + 1))
        assert [a["est_monthly_savings_usd"] for a in actions] == sorted(
            (a["est_monthly_savings_usd"] for a in actions), reverse=True
        )
        # Commitment tier action points to valid "/finops/commitment-tiers" tab id
        for act in actions:
            if act["category"] == "commitment_tier":
                assert act["target_tab"] == "commitment-tiers"

        assert 0 < summary["net_monthly_savings_usd"] <= summary["gross_actions_monthly_savings_usd"]

        # 2. Persisted on FinOpsSnapshot and returned by GET /finops/latest for matching rate, invalidated on rate change
        latest_same_rate = await finops_api.get_latest_finops_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payg_usd_per_gb=4.30,
            principal=analyst,
            db=db,
        )
        assert latest_same_rate["ai_summary"] is not None
        assert latest_same_rate["ai_summary"]["net_monthly_savings_usd"] == summary["net_monthly_savings_usd"]

        latest_diff_rate = await finops_api.get_latest_finops_endpoint(
            workspace_id=DEMO_WORKSPACE_ID,
            payg_usd_per_gb=6.00,
            principal=analyst,
            db=db,
        )
        assert latest_diff_rate["ai_summary"] is None

        # 3. Force regenerate with LLM configured adopts narrative text while preserving exact financial numbers
        class _StubFinOpsProvider(LLMProvider):
            async def stream(
                self,
                messages: list[dict],
                tools: list[ToolSpec] | None = None,
                max_tokens: int | None = None,
            ):
                _ = (messages, tools, max_tokens)
                payload = json.dumps(
                    {
                        "executive_headline": "AI Executive Brief: Top firewall and flow tables dominate 30d spend.",
                        "reconciliation_note": "AI Reconciliation: Post-DCR volume lowers optimal Commitment Tier.",
                        "spend_drivers": [
                            {
                                "id": "spend-1",
                                "headline": "AI #1 Spend Driver Headline",
                                "detail": "AI detailed ROI & spike context.",
                            }
                        ],
                        "savings_actions": [
                            {
                                "id": "save-1",
                                "headline": "AI #1 Savings Action Headline",
                                "detail": "AI detailed rollout rationale.",
                                "risk_note": "AI verified zero detection loss.",
                            }
                        ],
                    }
                )
                yield StreamEvent(type="token", text=f"```json\n{payload}\n```")
                yield StreamEvent(type="done", prompt_tokens=50, completion_tokens=80)

        monkeypatch.setattr("app.finops.service._is_llm_configured", lambda: True)
        monkeypatch.setattr("app.finops.service.build_provider", lambda *_: _StubFinOpsProvider())
        monkeypatch.setattr(
            "app.core.llm_config.get_active",
            lambda *_a, **_k: {"provider": "github_copilot", "model": "gpt-4.1"},
        )

        llm_res = await finops_api.generate_finops_ai_summary_endpoint(
            finops_api.FinOpsAiSummaryRequest(
                snapshot_id=snap["id"],
                payg_rate_per_gb=4.30,
                current_tier_gb=0,
                force=True,
            ),
            principal=analyst,
            db=db,
        )
        llm_sum = llm_res["ai_summary"]
        assert llm_sum["source"] == "ai"
        assert llm_sum["provider"] == "github_copilot"
        assert llm_sum["model"] == "gpt-4.1"
        assert llm_sum["executive_headline"].startswith("AI Executive Brief:")
        assert llm_sum["spend_drivers"][0]["headline"] == "AI #1 Spend Driver Headline"
        assert llm_sum["spend_drivers"][0]["monthly_usd"] == drivers[0]["monthly_usd"]
        assert llm_sum["savings_actions"][0]["headline"] == "AI #1 Savings Action Headline"
        assert llm_sum["savings_actions"][0]["est_monthly_savings_usd"] == actions[0]["est_monthly_savings_usd"]
        assert llm_sum["net_monthly_savings_usd"] == summary["net_monthly_savings_usd"]


@pytest.mark.asyncio
async def test_live_1000gb_commitment_tier_autodetected_and_never_recommended_to_rebuy(
    m4_db, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Regression: live workspace on 1,000 GB/day Commitment Tier must auto-detect current_tier_gb=1000,
    price monthly spend at the discounted tier rate, never recommend buying 1,000 GB/day again,
    and never emit DCR drop recommendations on ThreatIntelIndicators."""
    from datetime import datetime, timedelta, timezone

    from app.core.ingestion_pricing import parse_workspace_commitment_tier_gb
    from app.models import WorkspaceTableSchema
    from app.workspaces import registry as ws_reg

    assert parse_workspace_commitment_tier_gb("1000 GB/day Commitment Tier") == 1000
    assert parse_workspace_commitment_tier_gb("1,000 GB/month") == 1000
    assert parse_workspace_commitment_tier_gb("CapacityReservation 500") == 500
    assert parse_workspace_commitment_tier_gb("PerGB2018") == 0
    assert parse_workspace_commitment_tier_gb("Standalone") == 0
    assert parse_workspace_commitment_tier_gb("") == 0

    monkeypatch.setattr(ws_reg, "_PATH", tmp_path / "isolated_workspaces.json")
    ws_reg.upsert_workspace(
        {
            "id": "synth-1000gb-tier-ws",
            "display_name": "Synthetic 1000GB Tier Workspace",
            "workspace_name": "synth-1000gb-tier-ws",
            "customer_id": "22222222-3333-4444-8555-666666666666",
            "subscription_id": "33333333-4444-4555-8666-777777777777",
            "resource_group": "rg-synth-secops",
            "auth_mode": "bearer_token",
            "bearer_token": "synthetic-test-token",
            "pricing_tier": "1000 GB/day Commitment Tier",
            "is_default": True,
        }
    )

    async def _mock_arm_meta(_ws):
        return {"pricing_tier": "1000 GB/day Commitment Tier"}

    monkeypatch.setattr("app.finops.service.discover_workspace_metadata_via_arm", _mock_arm_meta)
    monkeypatch.setattr("app.finops.service.fetch_workspace_analytics_rules", lambda *_a, **_k: _async_val([]))

    now_utc = datetime.now(timezone.utc)
    analyst = _principal("soc_analyst", tenant="t-tier-1000")

    async with m4_db() as db:
        for tname in ("SecurityEvent", "AZFWNetworkRule", "ThreatIntelIndicators"):
            db.add(
                WorkspaceTableSchema(
                    workspace_id="synth-1000gb-tier-ws",
                    table_name=tname,
                    plan="Analytics",
                    retention_days=90,
                    total_gb_14d=500.0,
                    indexed_at=now_utc,
                    columns_json=[{"name": "TimeGenerated", "type": "datetime"}],
                )
            )
        await db.commit()

        async def _mock_1970gb_usage(kql: str, **_kw):
            if "summarize TotalMB = sum(Quantity)" in kql:
                return {
                    "ok": True,
                    "rows": [
                        {"DataType": "SecurityEvent", "TotalMB": 1930.0 * 30 * 1024.0, "Solution": "SecurityInsights"},
                        {"DataType": "AZFWNetworkRule", "TotalMB": 25.0 * 30 * 1024.0, "Solution": "AzureFirewall"},
                        {"DataType": "ThreatIntelIndicators", "TotalMB": 18.0 * 30 * 1024.0, "Solution": "SecurityInsights"},
                    ],
                }
            if "by Day = bin(TimeGenerated, 1d)\n" in kql:
                return {
                    "ok": True,
                    "rows": [
                        {
                            "Day": (now_utc - timedelta(days=d)).strftime("%Y-%m-%dT00:00:00Z"),
                            "DailyMB": (1920.0 if d > 5 else 2100.0) * 1024.0,
                        }
                        for d in range(30, 0, -1)
                    ],
                }
            if "by Day = bin(TimeGenerated, 1d), DataType" in kql:
                rows = []
                for d in range(14, 0, -1):
                    day_iso = (now_utc - timedelta(days=d)).strftime("%Y-%m-%dT00:00:00Z")
                    rows.append({"Day": day_iso, "DataType": "SecurityEvent", "DailyMB": 1930.0 * 1024.0})
                    rows.append({"Day": day_iso, "DataType": "AZFWNetworkRule", "DailyMB": 25.0 * 1024.0})
                    # Surge ThreatIntelIndicators in the last 3 days
                    ti_gb = 42.0 if d <= 3 else 10.0
                    rows.append({"Day": day_iso, "DataType": "ThreatIntelIndicators", "DailyMB": ti_gb * 1024.0})
                return {"ok": True, "rows": rows}
            return {"ok": True, "rows": []}

        monkeypatch.setattr("app.finops.service.execute_guarded_kql", _mock_1970gb_usage)

        # Analyze WITHOUT specifying current_tier_gb -> must auto-detect 1000 GB/day from workspace
        snap = await finops_api.analyze_finops_endpoint(
            workspace_id="synth-1000gb-tier-ws",
            payload=finops_api.FinOpsAnalyzeRequest(workspace_id="synth-1000gb-tier-ws", lookback_days=30),
            principal=analyst,
            db=db,
        )
        assert snap["current_tier_gb"] == 1000
        assert snap["detected_workspace_tier_gb"] == 1000
        assert snap["current_tier_source"] == "azure_sku"
        assert snap["recommended_tier_gb"] == 1000
        assert snap["monthly_savings_usd"] == 0.0
        assert snap["active_tier_savings_vs_payg_usd"] > 80000.0
        # Priced at 1,000 GB/day 34% discount (~$168k/mo), NOT $254k/mo PAYG
        assert 160000.0 < snap["estimated_monthly_usd"] < 175000.0
        # ThreatIntelIndicators spike is visible in spikes, NEVER in dcr_recommendations
        assert any(s["table_name"] == "ThreatIntelIndicators" for s in snap["spikes"])
        assert all(r["table_name"] != "ThreatIntelIndicators" for r in snap["dcr_recommendations"])

        # GET /finops/latest preserves current_tier_gb=1000
        latest = await finops_api.get_latest_finops_endpoint(
            workspace_id="synth-1000gb-tier-ws",
            principal=analyst,
            db=db,
        )
        assert latest["current_tier_gb"] == 1000

        # AI Summary with no current_tier_gb override NEVER recommends buying 1,000 GB/day tier
        ai_res = await finops_api.generate_finops_ai_summary_endpoint(
            finops_api.FinOpsAiSummaryRequest(snapshot_id=snap["id"]),
            principal=analyst,
            db=db,
        )
        ai_sum = ai_res["ai_summary"]
        assert ai_sum["current_tier_gb"] == 1000
        assert "1,000 GB/day Commitment Tier" in ai_sum["executive_headline"]
        assert all(a["category"] != "commitment_tier" for a in ai_sum["savings_actions"])
        assert all(a.get("table_name") != "ThreatIntelIndicators" for a in ai_sum["savings_actions"])






