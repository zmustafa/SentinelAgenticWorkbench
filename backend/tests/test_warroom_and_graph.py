"""M2 tests for SOC War Room, Devil's Advocate (`skeptic`), Attack Graph, and SOC Overview."""
from __future__ import annotations

import json

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.agent.deep_agents import DEEP_AGENTS, get_agents, public_catalog, suggest_agents
from app.agent.provider import StreamEvent
from app.api import attack_graph as ag_api
from app.api import dashboard as dash_api
from app.api import warroom as wr_api
from app.attack_graph.builder import GraphAccumulator
from app.core.db import Base
from app.core.security import Principal
from app.demo_catalog import ATTACKER_IP, DEMO_WORKSPACE_ID, SCANNER_IP, VICTIM_UPN
from app.models import Case, SoarAction


def _principal(
    subject: str = "analyst-1",
    tenant: str = "t-m2",
    *perms: str,
) -> Principal:
    default_perms = (
        "warroom.run",
        "chat.use",
        "graph.read",
        "incidents.read",
        "cases.read",
        "finops.read",
        "health.read",
        "connections.read",
    )
    return Principal(
        subject=subject,
        email=f"{subject}@contoso.test",
        tenant_id=tenant,
        role="soc_analyst",
        permissions=frozenset(perms or default_perms),
    )


@pytest.fixture
async def m2_session_factory(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'm2_warroom.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.mark.asyncio
async def test_deep_agents_soc_specialist_catalog_contracts():
    expected_ids = [
        "scout",
        "network_cloud",
        "identity_ueba",
        "endpoint_host",
        "threat_intel",
        "skeptic",
    ]
    catalog = public_catalog()
    assert [a["id"] for a in catalog] == expected_ids
    assert len(DEEP_AGENTS) == 6
    for entry in catalog:
        assert set(entry.keys()) == {"id", "name", "icon", "domain"}
        assert entry["icon"] and entry["domain"]

    picked = get_agents(["skeptic", "scout", "skeptic", "nonexistent"])
    assert [p["id"] for p in picked] == ["skeptic", "scout"]

    suggested = await suggest_agents(
        f"Investigate suspected intrusion from {ATTACKER_IP} touching AWS CloudTrail and {VICTIM_UPN}"
    )
    assert [s["id"] for s in suggested] == expected_ids
    rec_ids = {s["id"] for s in suggested if s["recommended"]}
    assert {"scout", "network_cloud", "identity_ueba", "threat_intel", "skeptic"} <= rec_ids


@pytest.mark.asyncio
async def test_warroom_true_positive_cloudpivot_and_incident_4821(m2_session_factory):
    principal = _principal()

    async with m2_session_factory() as db:
        run_res = await wr_api.create_run_endpoint(
            wr_api.WarRoomRunCreateIn(
                workspace_id=DEMO_WORKSPACE_ID,
                seed_prompt=(
                    f"Suspected multi-cloud threat at {ATTACKER_IP} in Incident #4821; "
                    "investigate AWS VPC, CloudTrail, IMDS, and Entra ID."
                ),
                incident_number=4821,
            ),
            principal=principal,
            db=db,
        )

        assert run_res["status"] == "completed"
        assert run_res["verdict"] == "true_positive"
        assert run_res["confidence_pct"] >= 85
        assert run_res["severity_recommendation"] == "High"
        assert run_res["incident_number"] == 4821
        assert ATTACKER_IP in run_res["seed_indicators"]

        # All 6 SOC specialists executed and reported findings
        spec_reports = run_res["specialist_reports"]
        assert set(spec_reports.keys()) == {
            "scout",
            "network_cloud",
            "identity_ueba",
            "endpoint_host",
            "threat_intel",
            "skeptic",
        }
        assert any("169.254.169.254" in f for f in spec_reports["endpoint_host"]["findings"])

        # Chronological MITRE ATT&CK kill chain includes key CloudPivot techniques
        kc = run_res["kill_chain"]
        assert len(kc) >= 5
        technique_ids = {step["mitre_technique_id"] for step in kc}
        assert {"T1595", "T1552.005", "T1078.004"} <= technique_ids
        timestamps = [step["timestamp_utc"] for step in kc]
        assert timestamps == sorted(timestamps)

        # Devil's Advocate (`skeptic`) refuted benign explanations
        skeptic_checks = run_res["skeptic_checks"]
        assert len(skeptic_checks) >= 2
        assert any(c["outcome"] == "refuted" for c in skeptic_checks)

        # Linked AttackGraphRecord persisted and retrievable
        graph_id = run_res["attack_graph_id"]
        assert graph_id
        fetched_run = await wr_api.get_run_endpoint(run_res["id"], principal=principal, db=db)
        assert fetched_run["id"] == run_res["id"]
        assert fetched_run["attack_graph_id"] == graph_id

        listed = await wr_api.list_runs_endpoint(
            workspace_id=DEMO_WORKSPACE_ID, limit=10, principal=principal, db=db
        )
        assert any(r["id"] == run_res["id"] for r in listed["runs"])

        graph_wrap = await ag_api.get_graph_endpoint(graph_id, principal=principal, db=db)
        assert graph_wrap["graph"]["warroom_run_id"] == run_res["id"]
        assert graph_wrap["graph"]["node_count"] >= 6
        assert graph_wrap["graph"]["edge_count"] >= 5


@pytest.mark.asyncio
async def test_warroom_authorized_scanner_calibrated_benign_by_skeptic(m2_session_factory):
    principal = _principal()

    async with m2_session_factory() as db:
        scanner_run = await wr_api.create_run_endpoint(
            wr_api.WarRoomRunCreateIn(
                workspace_id=DEMO_WORKSPACE_ID,
                seed_prompt=f"External port scanning observed from {SCANNER_IP} against AWS EC2 and firewall.",
            ),
            principal=principal,
            db=db,
        )

        assert scanner_run["status"] == "completed"
        assert scanner_run["verdict"] in ("benign_positive", "false_positive")
        assert scanner_run["verdict"] == "benign_positive"
        assert scanner_run["confidence_pct"] >= 90
        assert scanner_run["severity_recommendation"] == "Informational"

        skeptic_checks = scanner_run["skeptic_checks"]
        assert any(
            c["outcome"] == "confirmed_benign" and "AuthorizedScanners" in c["explanation"]
            for c in skeptic_checks
        )
        assert scanner_run["confirmed_iocs"] == []


@pytest.mark.asyncio
async def test_warroom_uses_configured_llm_when_enabled(m2_session_factory, monkeypatch):
    class _StubWarRoomLLM:
        async def stream(self, messages, tools=None, max_tokens=None):
            _ = (messages, tools, max_tokens)
            payload = {
                "verdict": "true_positive",
                "confidence_pct": 97,
                "severity_recommendation": "High",
                "executive_summary": "LLM-synthesized CloudPivot verdict.",
                "kill_chain": [],
                "confirmed_iocs": [{"indicator": ATTACKER_IP, "type": "ipv4"}],
                "blast_radius_assets": [{"asset": "prod-api-worker-02", "cloud": "AWS"}],
                "skeptic_checks": [],
                "missing_telemetry": [],
                "proposed_soar_actions": [],
            }
            yield StreamEvent(type="token", text=json.dumps(payload))
            yield StreamEvent(type="done", prompt_tokens=10, completion_tokens=20)

    from app.agent import factory as agent_factory

    monkeypatch.setattr(agent_factory, "build_provider", lambda *_a, **_kw: _StubWarRoomLLM())

    async with m2_session_factory() as db:
        res = await wr_api.create_run_endpoint(
            wr_api.WarRoomRunCreateIn(
                workspace_id=DEMO_WORKSPACE_ID,
                seed_prompt=f"Investigate {ATTACKER_IP}",
            ),
            principal=_principal(),
            db=db,
        )
        assert res["verdict"] == "true_positive"
        assert res["confidence_pct"] == 97
        assert res["executive_summary"] == "LLM-synthesized CloudPivot verdict."
        # Deterministic kill_chain and skeptic_checks preserved when LLM returns empty lists
        assert len(res["kill_chain"]) >= 3
        assert len(res["skeptic_checks"]) >= 2


@pytest.mark.asyncio
async def test_attack_graph_deduplication_time_bounds_and_expand_node(m2_session_factory):
    # 1. Unit check on GraphAccumulator canonical deduplication & time bounds
    acc = GraphAccumulator()
    n1 = acc.upsert_node("198.51.100.77", risk_level="medium", first_seen_utc="2026-11-22T15:00:00Z")
    n2 = acc.upsert_node("198[.]51[.]100[.]77", risk_level="critical", last_seen_utc="2026-11-22T17:00:00Z")
    assert n1 == n2 == "external_ip:198.51.100.77"

    kv1 = acc.upsert_node(
        "/subscriptions/00000000-0000-4000-8000-00000000a1b2/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-contoso-nonprod"
    )
    kv2 = acc.upsert_node("kv-contoso-nonprod", kind="cloud_resource")
    assert kv1 == kv2 == "cloud_resource:kv-contoso-nonprod"
    nodes, _, t_min, t_max = acc.finalize()
    assert len(nodes) == 2
    assert t_min is not None and t_max is not None and t_min < t_max

    # 2. Full API build + expand-node + /api/graph compatibility
    principal = _principal()
    async with m2_session_factory() as db:
        built = await ag_api.build_graph_endpoint(
            ag_api.AttackGraphBuildIn(
                workspace_id=DEMO_WORKSPACE_ID,
                indicator=ATTACKER_IP,
                title="CloudPivot Seed Graph",
            ),
            principal=principal,
            db=db,
        )
        graph = built["graph"]
        gid = graph["id"]
        node_ids = [n["id"] for n in graph["nodes"]]
        assert len(node_ids) == len(set(node_ids)), "Duplicate node IDs found in AttackGraph"
        assert "external_ip:198.51.100.77" in node_ids
        assert "internal_ip:10.24.8.19" in node_ids
        assert "user:alex@contoso.com" in node_ids
        assert graph["time_min_utc"] is not None
        assert graph["time_max_utc"] is not None
        assert graph["time_min_utc"] <= graph["time_max_utc"]

        ext_node = next(n for n in graph["nodes"] if n["id"] == "external_ip:198.51.100.77")
        assert ext_node["geo"]["country_iso2"] == "NL"
        assert isinstance(ext_node["geo"]["lat"], float)

        edge_ts = [e["timestamp_utc"] for e in graph["edges"]]
        assert edge_ts == sorted(edge_ts)

        # Expand user:alex@contoso.com -> discovers AuditLogs SPN (`contoso-entra-sync`) & peer corporate IPs
        expanded = await ag_api.expand_node_endpoint(
            gid,
            ag_api.ExpandNodeIn(node_id="user:alex@contoso.com", lookback="7d"),
            principal=principal,
            db=db,
        )
        assert expanded["added_nodes"] >= 1
        assert expanded["added_edges"] >= 1
        exp_ids = [n["id"] for n in expanded["graph"]["nodes"]]
        assert len(exp_ids) == len(set(exp_ids))
        assert "service_principal:contoso-entra-sync" in exp_ids

        # Second expansion on the same node is idempotent (0 duplicate nodes added)
        expanded_again = await ag_api.compat_expand_node_endpoint(
            gid,
            ag_api.ExpandNodeIn(node_id="user:alex@contoso.com", lookback="7d"),
            principal=principal,
            db=db,
        )
        assert expanded_again["added_nodes"] == 0

        compat_listed = await ag_api.compat_list_graphs_endpoint(
            workspace_id=DEMO_WORKSPACE_ID, limit=10, principal=principal, db=db
        )
        assert any(g["id"] == gid for g in compat_listed["graphs"])

        # Permission enforcement check
        unprivileged = Principal(
            subject="viewer",
            email="viewer@contoso.test",
            tenant_id="t-m2",
            role="custom",
            permissions=frozenset({"incidents.read"}),
        )
        with pytest.raises(HTTPException) as exc_ag:
            await ag_api.require_graph_read(principal=unprivileged)
        assert exc_ag.value.status_code == 403

        with pytest.raises(HTTPException) as exc_wr:
            await wr_api.require_warroom_or_chat(principal=unprivileged)
        assert exc_wr.value.status_code == 403


@pytest.mark.asyncio
async def test_dashboard_soc_overview_endpoint(m2_session_factory):
    principal = _principal()

    async with m2_session_factory() as db:
        db.add(
            Case(
                tenant_id=principal.tenant_id,
                title="Case: Operation CloudPivot",
                status="investigating",
                severity="critical",
                workspace_id=DEMO_WORKSPACE_ID,
            )
        )
        db.add(
            SoarAction(
                tenant_id=principal.tenant_id,
                workspace_id=DEMO_WORKSPACE_ID,
                action_type="revoke_entra_sessions",
                target_type="user",
                target_id=VICTIM_UPN,
                status="proposed",
                requested_by=principal.subject,
            )
        )
        await db.commit()

        await wr_api.create_run_endpoint(
            wr_api.WarRoomRunCreateIn(
                workspace_id=DEMO_WORKSPACE_ID,
                seed_prompt=f"Triage {ATTACKER_IP}",
                incident_number=4821,
            ),
            principal=principal,
            db=db,
        )

        overview = await dash_api.soc_overview(
            workspace_id=DEMO_WORKSPACE_ID,
            principal=principal,
            db=db,
        )

        kpis = overview["kpis"]
        assert {
            "active_incidents",
            "high_severity_incidents",
            "open_cases",
            "pending_soar_approvals",
            "billable_gb_24h",
            "zombie_tables_count",
            "silent_connectors_count",
            "connected_workspaces",
        } <= set(kpis.keys())
        assert kpis["active_incidents"] >= 2
        assert kpis["high_severity_incidents"] >= 1
        assert kpis["open_cases"] == 1
        assert kpis["pending_soar_approvals"] == 1
        assert kpis["billable_gb_24h"] > 100.0
        assert kpis["zombie_tables_count"] >= 1
        assert kpis["silent_connectors_count"] >= 1
        assert kpis["connected_workspaces"] >= 1

        # Geo-IP threats include attacker IP with coordinates & exclude authorized scanner
        geo_ips = {g["ip"]: g for g in overview["geo_threats"]}
        assert ATTACKER_IP in geo_ips
        assert SCANNER_IP not in geo_ips
        attacker_geo = geo_ips[ATTACKER_IP]
        assert attacker_geo["country_iso2"] == "NL"
        assert attacker_geo["risk_level"] == "critical"
        assert attacker_geo["hits"] >= 1400
        assert attacker_geo["target_assets"]

        # Active incidents & War Room summaries
        inc_nums = [i["incident_number"] for i in overview["recent_incidents"]]
        assert 4821 in inc_nums
        assert len(overview["recent_warroom_runs"]) == 1
        assert overview["recent_warroom_runs"][0]["verdict"] == "true_positive"

        # Connector strip includes core tables + silent CiscoASA-Branch-EU warning
        by_conn = {c["id"]: c for c in overview["connector_strip"]}
        assert {
            "AWSVPCFlow",
            "AWSCloudTrail",
            "SigninLogs",
            "DeviceProcessEvents",
            "CommonSecurityLog",
            "CiscoASA-Branch-EU",
        } <= set(by_conn.keys())
        assert by_conn["CiscoASA-Branch-EU"]["status"] == "silent"
        assert "Silent warning" in by_conn["CiscoASA-Branch-EU"]["detail"]


@pytest.mark.asyncio
async def test_warroom_ip_only_prompt_discovers_full_cloudpivot_chain(m2_session_factory):
    """Even without an incident_number, a bare IP prompt pivots across AWS, IMDS & Entra."""
    async with m2_session_factory() as db:
        res = await wr_api.create_run_endpoint(
            wr_api.WarRoomRunCreateIn(
                workspace_id=DEMO_WORKSPACE_ID,
                seed_prompt=f"We have a suspected threat at IP {ATTACKER_IP}. Search across our Sentinel workspace.",
            ),
            principal=_principal(),
            db=db,
        )
        assert res["verdict"] == "true_positive"
        techs = {s["mitre_technique_id"] for s in res["kill_chain"]}
        assert {"T1595", "T1552.005", "T1078.004"} <= techs
        assert res["attack_graph_id"]


@pytest.mark.asyncio
async def test_m2_routes_mounted_and_require_authentication():
    import httpx

    from app.main import app

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        for method, url, body in (
            ("GET", "/api/warroom/runs", None),
            ("POST", "/api/warroom/runs", {"seed_prompt": "198.51.100.77"}),
            ("GET", "/api/warroom/runs/test-run-id", None),
            ("GET", "/api/attack-graph", None),
            ("POST", "/api/attack-graph/build", {"indicator": "198.51.100.77"}),
            ("GET", "/api/attack-graph/test-graph-id", None),
            ("POST", "/api/attack-graph/test-graph-id/expand-node", {"node_id": "external_ip:198.51.100.77"}),
            ("GET", "/api/graph", None),
            ("POST", "/api/graph/build", {"indicator": "198.51.100.77"}),
            ("GET", "/api/dashboard/soc-overview", None),
        ):
            resp = await client.request(method, url, json=body)
            # Mounted routes return 401/403 without session; unmounted routes would return 404.
            assert resp.status_code in (401, 403), f"{method} {url} returned {resp.status_code}"


@pytest.mark.asyncio
async def test_attack_graph_lifecycle_merge_stix_and_sweep_diagnostics(m2_session_factory):
    """Verify rename, prune-stubs, cross-incident merge with shared pivot tagging, STIX 2.1 export, and sweep diagnostics."""
    principal = _principal()

    async with m2_session_factory() as db:
        g1 = await ag_api.build_graph_endpoint(
            ag_api.AttackGraphBuildIn(
                workspace_id=DEMO_WORKSPACE_ID,
                indicator=ATTACKER_IP,
                title="Graph A",
            ),
            principal=principal,
            db=db,
        )
        g2 = await ag_api.build_graph_endpoint(
            ag_api.AttackGraphBuildIn(
                workspace_id=DEMO_WORKSPACE_ID,
                indicator=VICTIM_UPN,
                title="Graph B",
            ),
            principal=principal,
            db=db,
        )
        stub = await ag_api.build_graph_endpoint(
            ag_api.AttackGraphBuildIn(
                workspace_id=DEMO_WORKSPACE_ID,
                indicator="203.0.113.222",
                title="Empty Stub Graph",
            ),
            principal=principal,
            db=db,
        )
        assert stub["graph"]["edge_count"] == 0

        # 1. GET /{id} includes sweep_diagnostics
        got = await ag_api.get_graph_endpoint(g1["graph"]["id"], principal=principal, db=db)
        assert "sweep_diagnostics" in got["graph"]
        assert "AWSCloudTrail" in got["graph"]["sweep_diagnostics"]["analytics_tables_swept"]

        # 2. Rename via PATCH
        renamed = await ag_api.update_graph_endpoint(
            g1["graph"]["id"],
            ag_api.UpdateAttackGraphIn(title="Operation CloudPivot Primary"),
            principal=principal,
            db=db,
        )
        assert renamed["graph"]["title"] == "Operation CloudPivot Primary"

        # 3. Prune 1N/0E stubs deletes only the empty stub graph
        pruned = await ag_api.prune_stubs_endpoint(
            ag_api.PruneStubsIn(workspace_id=DEMO_WORKSPACE_ID),
            principal=principal,
            db=db,
        )
        assert pruned["deleted_count"] == 1
        assert stub["graph"]["id"] in pruned["deleted_ids"]

        # 4. Merge 2 graphs tags shared cross-incident pivot entities & deduplicates
        merged = await ag_api.merge_graphs_endpoint(
            ag_api.MergeAttackGraphsIn(
                graph_ids=[g1["graph"]["id"], g2["graph"]["id"]],
                title="Unified Campaign Topology",
            ),
            principal=principal,
            db=db,
        )
        assert merged["graph"]["title"] == "Unified Campaign Topology"
        assert len(merged["shared_node_ids"]) >= 1
        shared_id = merged["shared_node_ids"][0]
        shared_node = next(n for n in merged["graph"]["nodes"] if n["id"] == shared_id)
        assert any("Shared across" in b for b in shared_node["badges"])

        # 5. Export STIX 2.1 bundle
        stix = await ag_api.export_graph_stix_endpoint(
            merged["graph"]["id"],
            principal=principal,
            db=db,
        )
        assert stix["type"] == "bundle"
        obj_types = {o["type"] for o in stix["objects"]}
        assert {"report", "ipv4-addr", "user-account", "relationship"} <= obj_types

        # 6. Delete merged graph
        deleted = await ag_api.delete_graph_endpoint(
            merged["graph"]["id"],
            principal=principal,
            db=db,
        )
        assert deleted["deleted"] is True


@pytest.mark.asyncio
async def test_attack_graph_parses_json_serialized_dynamic_make_set_columns(monkeypatch):
    """Live Log Analytics REST returns KQL make_set(...) dynamic arrays as JSON strings.
    Verify _collect_telemetry_into_graph decodes Apps, Locations, and Ports lists rather than indexing '['."""
    import app.attack_graph.builder as ag_builder

    async def _fake_kql(kql: str, **_kw):
        if kql.startswith("AWSVPCFlow\n"):
            return {
                "rows": [
                    {
                        "SrcIpAddr": "198.51.100.88",
                        "DstIpAddr": "10.20.30.40",
                        "Action": "ACCEPT",
                        "Flows": 12,
                        "TotalBytes": 1048576,
                        "Ports": '["443","22"]',
                        "InstanceId": "",
                        "InterfaceId": "",
                        "FirstSeen": "2026-11-22T10:00:00Z",
                        "LastSeen": "2026-11-22T10:05:00Z",
                    }
                ]
            }
        if kql.startswith("SigninLogs\n"):
            return {
                "rows": [
                    {
                        "UserPrincipalName": "jordan@contoso.com",
                        "IPAddress": "198.51.100.88",
                        "Failed": 1,
                        "Succeeded": 1,
                        "Apps": '["Office 365 Exchange Online"]',
                        "Locations": '["BR"]',
                        "FirstSeen": "2026-11-22T10:01:00Z",
                        "LastSeen": "2026-11-22T10:06:00Z",
                    }
                ]
            }
        return {"rows": []}

    async def _fake_resolve(*_a, **_kw):
        return {"assets": []}

    async def _fake_schemas(*_a, **_kw):
        return []

    async def _fake_enrich_ip(*_a, **_kw):
        return None

    async def _fake_watchlists(*_a, **_kw):
        return []

    monkeypatch.setattr(ag_builder, "execute_guarded_kql", _fake_kql)
    monkeypatch.setattr(ag_builder, "resolve_cloud_asset", _fake_resolve)
    monkeypatch.setattr(ag_builder, "get_workspace_schemas", _fake_schemas)
    monkeypatch.setattr(ag_builder, "_enrich_ip_into_graph", _fake_enrich_ip)
    monkeypatch.setattr(ag_builder, "check_watchlists_batch", _fake_watchlists)

    acc = GraphAccumulator()

    async def _with_db(fn, *args, **kwargs):
        return await fn(*args, db=None, **kwargs)

    await ag_builder._collect_telemetry_into_graph(
        acc,
        wid="ws-live",
        with_db=_with_db,
        ips={"198.51.100.88"},
        users=set(),
        hosts=set(),
        roles=set(),
        resources=set(),
        lookback="7d",
    )
    nodes, edges, _, _ = acc.finalize()
    signin_edge = next(e for e in edges if e["source_table"] == "SigninLogs")
    assert "Office 365 Exchange Online" in signin_edge["volume_label"]
    assert not signin_edge["volume_label"].endswith("· [")

    vpc_edge = next(e for e in edges if e["source_table"] == "AWSVPCFlow")
    assert "2 ports" in vpc_edge["volume_label"]

    ext_node = next(n for n in nodes if n["id"] == "external_ip:198.51.100.88")
    assert ext_node["geo"]["country_iso2"] == "BR"


@pytest.mark.asyncio
async def test_warroom_background_launch_returns_running_then_completes(m2_session_factory):
    """background=True returns immediately with status='running' and finishes asynchronously in DB."""
    import asyncio

    principal = _principal()
    async with m2_session_factory() as db:
        started = await wr_api.create_run_endpoint(
            wr_api.WarRoomRunCreateIn(
                workspace_id=DEMO_WORKSPACE_ID,
                incident_number=4821,
                seed_prompt=f"Investigate Incident #4821 ({ATTACKER_IP})",
                background=True,
            ),
            principal=principal,
            db=db,
        )
        assert started["id"]
        assert started["status"] == "running"
        assert started["specialist_reports"]["scout"]["status"] == "running"

    run_id = started["id"]
    completed_run = None
    for _ in range(80):
        await asyncio.sleep(0.1)
        async with m2_session_factory() as poll_db:
            cur = await wr_api.get_run_endpoint(run_id, principal=principal, db=poll_db)
            if cur["status"] in ("completed", "failed"):
                completed_run = cur
                break

    assert completed_run is not None
    assert completed_run["status"] == "completed"
    assert completed_run["verdict"] == "true_positive"
    assert completed_run["attack_graph_id"]


@pytest.mark.asyncio
async def test_live_incident_with_zero_entities_never_hijacks_other_incident_or_demo_ip(
    m2_session_factory, monkeypatch
):
    """Regression: when a live Sentinel incident has 0 entity mappings (and/or CompromisedEntity='N/A'),
    build_attack_graph must NOT overwrite incident_number with another active incident, must NOT inject
    DEMO ATTACKER_IP, must NOT substring-search ExtendedProperties on live SecurityAlert, and must NOT
    create a fake 'host_vm:n/a' node."""
    import app.attack_graph.builder as ag_builder
    from app.workspaces import registry as ws_reg

    ws_reg.upsert_workspace({
        "id": "live-secops-ws",
        "workspace_name": "live-secops-ws",
        "customer_id": "11111111-2222-4333-8444-555555555555",
        "auth_mode": "azure_cli",
        "is_demo": False,
        "status": "ok",
    })

    hijacked_list_called = False
    executed_kqls: list[str] = []

    async def _fake_list_incidents(*_a, **_kw):
        nonlocal hijacked_list_called
        hijacked_list_called = True
        return {"incidents": [{"incident_number": 900999}]}

    async def _fake_get_inc_ctx(inc_num, **_kw):
        assert int(inc_num) == 900100, f"Unexpected incident context lookup for #{inc_num}"
        return {
            "ok": True,
            "incident": {
                "incident_number": 900100,
                "title": "Failed App Sign-In Alert Without Mapped Entities",
                "severity": "High",
                "status": "Closed",
                "alert_ids": ["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"],
                "created_time_utc": "2026-11-20T06:25:18Z",
            },
            "alerts": [
                {
                    "SystemAlertId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                    "AlertName": "Multiple Failed User Log On attempts",
                    "AlertSeverity": "High",
                    "ProductName": "Microsoft XDR",
                    "CompromisedEntity": "N/A",
                    "TimeGenerated": "2026-11-20T06:25:00Z",
                }
            ],
            "entity_summary": {"ips": [], "users": [], "hosts": [], "cloud_resources": []},
        }

    async def _fake_schemas(*_a, **_kw):
        return [{"table_name": "SecurityAlert", "plan": "Analytics", "total_gb_14d": 1.0}]

    async def _fake_kql(kql: str, **_kw):
        executed_kqls.append(kql)
        return {"ok": True, "rows": []}

    monkeypatch.setattr(ag_builder, "list_incidents", _fake_list_incidents)
    monkeypatch.setattr(ag_builder, "get_incident_context", _fake_get_inc_ctx)
    monkeypatch.setattr(ag_builder, "get_workspace_schemas", _fake_schemas)
    monkeypatch.setattr("app.sentinel_mcp.schema_index.get_workspace_schemas", _fake_schemas)
    monkeypatch.setattr(ag_builder, "execute_guarded_kql", _fake_kql)

    async with m2_session_factory() as db:
        built = await ag_builder.build_attack_graph(
            workspace_id="live-secops-ws",
            indicators=[],
            incident_number=900100,
            title="War Room Graph — Incident #900100",
            db=db,
        )

    assert hijacked_list_called is False
    assert all("ExtendedProperties has" not in q for q in executed_kqls)
    node_ids = {n["id"] for n in built["nodes"]}
    assert f"external_ip:{ATTACKER_IP}" not in node_ids
    assert "host_vm:n/a" not in node_ids
    assert "alert:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" in node_ids
    assert "cloud_resource:incident-900100" in node_ids
    assert len(built["edges"]) == 1




@pytest.mark.asyncio
async def test_attack_graph_short_account_device_logon_and_alert_entity_edges(monkeypatch):
    """Short non-UPN accounts (e.g. opsadmin) must stay kind='user', correlate DeviceLogonEvents,
    and link to SecurityAlert nodes even when CompromisedEntity is empty."""
    import app.attack_graph.builder as ag_builder

    async def _fake_kql(kql: str, **_kw):
        if kql.startswith("DeviceLogonEvents\n"):
            return {
                "rows": [
                    {
                        "AccountName": "opsadmin",
                        "AccountUpn": "",
                        "DeviceName": "app-ops-srv01",
                        "RemoteIP": "198.51.100.91",
                        "Failed": 6,
                        "Succeeded": 1,
                        "LogonTypes": '["RemoteInteractive"]',
                        "FirstSeen": "2026-11-25T14:00:00Z",
                        "LastSeen": "2026-11-25T14:15:00Z",
                    }
                ]
            }
        if kql.startswith("SecurityAlert\n"):
            return {
                "rows": [
                    {
                        "SystemAlertId": "00000000-0000-4000-8000-00000000a101",
                        "AlertName": "DET-10042: Failed Followed by Successful Account Authentication",
                        "AlertSeverity": "High",
                        "ProductName": "Azure Sentinel",
                        "Tactics": "CredentialAccess",
                        "CompromisedEntity": "",
                        "TimeGenerated": "2026-11-25T14:16:37Z",
                        "Entities": '[{"$id":"3","Name":"opsadmin","AccountName":"opsadmin","Type":"account"}]',
                    }
                ]
            }
        return {"rows": []}

    async def _fake_empty_list(*_a, **_kw):
        return []

    async def _fake_empty_assets(*_a, **_kw):
        return {"assets": []}

    monkeypatch.setattr(ag_builder, "execute_guarded_kql", _fake_kql)
    monkeypatch.setattr(ag_builder, "get_workspace_schemas", _fake_empty_list)
    monkeypatch.setattr(ag_builder, "resolve_cloud_asset", _fake_empty_assets)

    acc = GraphAccumulator()
    ips: set[str] = set()
    users: set[str] = set()
    hosts: set[str] = set()
    roles: set[str] = set()
    resources: set[str] = set()
    ag_builder._seed_bucket_add(
        "opsadmin",
        ips=ips,
        users=users,
        hosts=hosts,
        roles=roles,
        resources=resources,
        acc=acc,
        hint_kind="user",
    )
    assert "opsadmin" in users
    assert "user:opsadmin" in acc.nodes
    assert "host_vm:opsadmin" not in acc.nodes

    async def _with_db(fn, *args, **kwargs):
        return await fn(*args, db=None, **kwargs)

    await ag_builder._collect_telemetry_into_graph(
        acc,
        wid="contoso-secops-prod",
        with_db=_with_db,
        ips=ips,
        users=users,
        hosts=hosts,
        roles=roles,
        resources=resources,
        incident_number=10402,
        lookback="14d",
    )
    nodes, edges, _, _ = acc.finalize()
    node_ids = {n["id"] for n in nodes}
    assert {
        "user:opsadmin",
        "external_ip:198.51.100.91",
        "host_vm:app-ops-srv01",
        "alert:00000000-0000-4000-8000-00000000a101",
    } <= node_ids
    edge_pairs = {(e["source"], e["verb"], e["target"]) for e in edges}
    assert ("external_ip:198.51.100.91", "signed_in_as", "user:opsadmin") in edge_pairs
    assert ("user:opsadmin", "authenticated_on", "host_vm:app-ops-srv01") in edge_pairs
    assert ("user:opsadmin", "triggered_alert", "alert:00000000-0000-4000-8000-00000000a101") in edge_pairs




