"""Regression tests for performance, guardrails, SSE streaming, ARM stats, and FinOps sorting."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx
import pytest

from app.demo_catalog import DEMO_WORKSPACE_ID
from app.finops.service import _serialize_finops_snapshot
from app.main import _SafeGZip
from app.models import FinOpsSnapshot
from app.sentinel_mcp.incidents_arm import check_watchlists_batch
from app.sentinel_mcp.kql_guard import (
    KqlGuardError,
    extract_referenced_tables,
    validate_and_rewrite_kql,
)
from app.workspaces import credentials as ws_creds


def test_extract_referenced_tables_catches_search_and_find_in_clauses() -> None:
    """B1: `search in (AWSVPCFlow, ...)` and `find in (...)` must not bypass paid-scan gating."""
    tables_search = extract_referenced_tables(
        'search in (AWSVPCFlow, SigninLogs) "198.51.100.42" | where TimeGenerated > ago(24h)'
    )
    assert "AWSVPCFlow" in tables_search
    assert "SigninLogs" in tables_search

    tables_find = extract_referenced_tables(
        'find in (AuxiliaryFirewall_CL, SecurityEvent) where TimeGenerated > ago(1h) and IpAddress == "1.2.3.4"'
    )
    assert "AuxiliaryFirewall_CL" in tables_find
    assert "SecurityEvent" in tables_find

    # Validate that Basic-plan table inside `search in (...)` raises KqlGuardError(paid_scan_blocked)
    with pytest.raises(KqlGuardError) as exc:
        validate_and_rewrite_kql(
            'search in (AWSVPCFlow, SigninLogs) "198.51.100.42" | where TimeGenerated > ago(24h)',
            table_schemas={
                "AWSVPCFlow": {"table_name": "AWSVPCFlow", "plan": "Basic", "daily_gb_estimate": 45.0},
                "SigninLogs": {"table_name": "SigninLogs", "plan": "Analytics", "daily_gb_estimate": 5.0},
            },
            allow_paid_scan=False,
        )
    assert exc.value.code == "paid_scan_blocked"


@pytest.mark.asyncio
async def test_safe_gzip_bypasses_stream_paths_without_accept_header() -> None:
    """B2: `/stream` endpoints must never be buffered by GZip even if Accept omits event-stream."""
    captured_inner_app_type: list[str] = []

    async def dummy_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        captured_inner_app_type.append("direct")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"data: ok\n\n"})

    mw = _SafeGZip(dummy_app, minimum_size=10)
    sent_messages: list[dict[str, Any]] = []

    async def fake_send(msg: dict[str, Any]) -> None:
        sent_messages.append(msg)

    async def fake_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b""}

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/chats/abc-123/messages/stream",
        "headers": [(b"accept", b"*/*"), (b"accept-encoding", b"gzip, deflate")],
    }
    await mw(scope, fake_receive, fake_send)

    start_headers = dict(sent_messages[0].get("headers") or [])
    assert b"content-encoding" not in start_headers


@pytest.mark.asyncio
async def test_execute_arm_workspace_kql_requests_statistics_and_parses_scanned_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B5: ARM KQL proxy must request `ai.include-statistics=true` and extract `bytesScanned`."""
    seen_headers: dict[str, str] = {}

    class _FakeResp:
        status_code = 200

        def json(self) -> dict[str, Any]:
            return {
                "tables": [
                    {
                        "name": "PrimaryResult",
                        "columns": [{"name": "IpAddress", "type": "string"}],
                        "rows": [["198.51.100.10"]],
                    }
                ],
                "statistics": {
                    "query": {
                        "executionTime": 0.12,
                        "datasetStatistics": [{"tableRowCount": 1, "bytesScanned": 5_242_880}],
                    }
                },
            }

    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: Any) -> None:
            return None

        async def post(self, url: str, *, params: Any = None, json: Any = None, headers: Any = None) -> _FakeResp:
            seen_headers.update(headers or {})
            return _FakeResp()

    async def _fake_token(ws: dict[str, Any]) -> tuple[str, str]:
        return "fake-arm-token", ""

    monkeypatch.setattr(ws_creds, "get_workspace_arm_token", _fake_token)
    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)

    out = await ws_creds.execute_arm_workspace_kql(
        {
            "subscription_id": "00000000-0000-0000-0000-000000000000",
            "resource_group": "rg-test",
            "workspace_name": "ws-test",
        },
        "SigninLogs | where TimeGenerated > ago(1h) | take 1",
        timespan="PT1H",
    )
    assert out["ok"] is True
    assert "ai.include-statistics=true" in seen_headers.get("Prefer", "")
    assert out["scanned_bytes"] == 5_242_880


@pytest.mark.asyncio
async def test_check_watchlists_batch_evaluates_multiple_entities_in_one_pass() -> None:
    """Batch watchlist lookup must evaluate multiple entities in one KQL pass without N+1 queries."""
    hits = await check_watchlists_batch(
        ["ciso@contoso.com", "nonexistent-entity.invalid"],
        workspace_id=DEMO_WORKSPACE_ID,
    )
    assert isinstance(hits, list)
    assert any("ciso@contoso.com" in str(h) for h in hits)


def test_serialize_finops_snapshot_sorts_dcr_recommendations_by_savings_desc() -> None:
    """FinOps DCR recommendations must compute fallback savings from table spend and sort highest-savings first."""
    snap = FinOpsSnapshot(
        id="snap-test-1",
        tenant_id="default",
        workspace_id="demo-sentinel-ws",
        lookback_days=30,
        total_billable_gb=3000.0,
        avg_daily_gb=100.0,
        estimated_monthly_usd=12900.0,
        recommended_tier_gb=100,
        potential_monthly_savings_usd=3500.0,
        table_breakdown_json=[
            {"table_name": "TinyTail_CL", "monthly_usd": 10.0, "daily_gb": 0.08, "total_gb": 2.4, "plan": "Analytics", "referenced_by_count": 0, "is_zombie": True},
            {"table_name": "BigFirewall", "monthly_usd": 8000.0, "daily_gb": 62.0, "total_gb": 1860.0, "plan": "Analytics", "referenced_by_count": 0, "is_zombie": True},
        ],
        spikes_json=[],
        zombie_tables_json=[],
        dcr_recommendations_json=[
            {"table_name": "TinyTail_CL", "reason": "Tail noise", "transform_kql": "source | where true", "estimated_reduction_pct": 30.0, "estimated_monthly_savings_usd": 0.0},
            {"table_name": "BigFirewall", "reason": "Verbose allow chatter", "transform_kql": "source | where true", "estimated_reduction_pct": 50.0, "estimated_monthly_savings_usd": 0.0},
        ],
        created_at=datetime.now(timezone.utc),
    )
    out = _serialize_finops_snapshot(snap)
    recs = out["dcr_recommendations"]
    assert len(recs) == 2
    assert recs[0]["table_name"] == "BigFirewall"
    assert recs[0]["est_monthly_savings_usd"] == 4000.0
    assert recs[1]["table_name"] == "TinyTail_CL"
    assert recs[1]["est_monthly_savings_usd"] == 3.0


def test_warroom_extract_seed_iocs_detects_enterprise_hostnames_and_fqdns() -> None:
    """B3: War Room seed extractor must detect real enterprise VM names and internal FQDNs."""
    from app.warroom.orchestrator import extract_seed_iocs

    iocs1, _ = extract_seed_iocs("webportal97p vm was compromised on Friday/Saturday")
    assert any(i["type"] == "host" and i["value"].lower() == "webportal97p" for i in iocs1)

    iocs2, _ = extract_seed_iocs("Investigate lateral SSH on appnode04.corp.internal")
    assert any(i["type"] == "host" and i["value"].lower() == "appnode04.corp.internal" for i in iocs2)


@pytest.mark.asyncio
async def test_rule_tuner_exact_count_prevents_false_zero_reduction_above_500_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B5: Rules with >500 hits before & after must use exact `| count` rather than capped len(rows)."""
    from app.core.db import SessionLocal
    from app.tuning import service as tuning_svc

    async def _fake_kql(kql: str, **kwargs: Any) -> dict[str, Any]:
        if "| count" in kql:
            cnt = 600 if "ExcludedBenign" in kql else 4000
            return {"ok": True, "rows": [{"Count": cnt}]}
        # Both sample queries hit the 500-row ceiling
        return {"ok": True, "rows": [{"UserPrincipalName": "u@example.com"}] * 500}

    monkeypatch.setattr(tuning_svc, "execute_guarded_kql", _fake_kql)
    async with SessionLocal() as db:
        red_pct, tp_ret, orig_h, prop_h = await tuning_svc._verify_precision_and_tp_retention(
            db,
            "demo-workspace",
            "SigninLogs | where ResultType != '0'",
            "let ExcludedBenign = dynamic(['svc']);\nSigninLogs | where not(UserPrincipalName in (ExcludedBenign))",
            [{"identities": {"u@example.com"}, "ips": set(), "hosts": set()}],
            30,
        )
    assert orig_h == 4000
    assert prop_h == 600
    assert red_pct == 85.0
    assert tp_ret == 100.0


@pytest.mark.asyncio
async def test_mitre_coverage_probes_repeated_missing_table_only_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1: Missing tables referenced across many rules must be probed at most once."""
    from app.core.db import SessionLocal
    from app.coverage import service as cov_svc

    probed_tables: list[str] = []

    async def _fake_schemas(wid: str, db: Any = None) -> list[dict[str, Any]]:
        return [
            {"table_name": "SigninLogs", "plan": "Analytics", "total_gb_14d": 12.5, "columns": []},
        ]

    async def _fake_rules(wid: str, tenant_id: str = "default") -> list[dict[str, Any]]:
        return [
            {
                "id": f"rule-{i}",
                "name": f"rule-{i}",
                "display_name": f"Rule {i}",
                "enabled": True,
                "severity": "High",
                "query": "CustomMissing_CL | where TimeGenerated > ago(1h)",
                "tactics": ["InitialAccess"],
                "techniques": ["T1078"],
            }
            for i in range(12)
        ]

    async def _fake_kql(kql: str, **kwargs: Any) -> dict[str, Any]:
        tbl = kql.split()[0]
        probed_tables.append(tbl)
        return {"ok": True, "rows": [], "row_count": 0}

    monkeypatch.setattr(cov_svc, "get_workspace_schemas", _fake_schemas)
    monkeypatch.setattr(cov_svc, "fetch_workspace_analytics_rules", _fake_rules)
    monkeypatch.setattr(cov_svc, "execute_guarded_kql", _fake_kql)

    async with SessionLocal() as db:
        res = await cov_svc.scan_mitre_coverage(db, workspace_id="unit-ws")
    assert res["broken_rules_count"] == 12
    assert probed_tables.count("CustomMissing_CL") == 1


@pytest.mark.asyncio
async def test_sync_incidents_builds_arm_id_with_real_workspace_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B1: `incident_arm_id` must use `workspace_name` (ARM resource name), never SAW's internal `id` slug."""
    from app.core.db import SessionLocal
    from app.incidents import service as inc_svc

    fake_ws = {
        "id": "prod-slug-id",
        "workspace_name": "ActualSentinelWorkspaceArmName",
        "display_name": "Prod Sentinel",
        "subscription_id": "00000000-0000-0000-0000-000000000001",
        "resource_group": "rg-secops",
        "is_demo": False,
    }

    async def _fake_schemas(wid: str, db: Any = None) -> list[dict[str, Any]]:
        return [{"table_name": "SecurityIncident", "plan": "Analytics", "total_gb_14d": 1.0}]

    async def _fake_kql(kql: str, **kwargs: Any) -> dict[str, Any]:
        if kql.startswith("SecurityIncident"):
            return {
                "ok": True,
                "rows": [
                    {
                        "IncidentNumber": 99101,
                        "IncidentName": "aaaa-bbbb-cccc",
                        "Title": "Suspicious SSH",
                        "Severity": "High",
                        "Status": "Active",
                        "AlertIds": [],
                    }
                ],
            }
        return {"ok": True, "rows": []}

    monkeypatch.setattr(inc_svc, "_target_workspaces", lambda _wid: [fake_ws])
    monkeypatch.setattr(inc_svc, "get_workspace_schemas", _fake_schemas)
    monkeypatch.setattr(inc_svc, "execute_guarded_kql", _fake_kql)

    async with SessionLocal() as db:
        out = await inc_svc.sync_incidents(db, workspace_id="prod-slug-id")
    assert out["synced_count"] == 1
    arm_id = out["incidents"][0]["incident_arm_id"]
    assert "/workspaces/ActualSentinelWorkspaceArmName/" in arm_id
    assert "/workspaces/prod-slug-id/" not in arm_id

