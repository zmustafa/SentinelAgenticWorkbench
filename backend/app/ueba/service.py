"""Read-only Entity Behavior (UEBA), ML `Anomalies`, and Threat Intelligence Feed Health engine."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.http_pool import shared_async_client
from app.demo_catalog import DEMO_WORKSPACE_ID
from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import resolve_workspace, workspace_arm_id


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _ensure_obj(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str):
        s = val.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except ValueError:
                return val
    return val


async def get_entity_risk_leaderboard(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    lookback_days: int = 7,
) -> dict[str, Any]:
    """Build a composite Entity Risk Leaderboard joining `BehaviorAnalytics`, `IdentityInfo`, and `Anomalies`."""
    days = max(1, min(int(lookback_days or 7), 30))
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    schemas = await get_workspace_schemas(wid, db=db)
    known = {s["table_name"].lower() for s in schemas}

    has_ueba = is_demo or not known or ("behavioranalytics" in known)
    has_id_info = is_demo or not known or ("identityinfo" in known)
    has_anomalies = is_demo or not known or ("anomalies" in known)

    entity_map: dict[str, dict[str, Any]] = {}

    if has_ueba:
        ueba_kql = (
            "BehaviorAnalytics\n"
            f"| where TimeGenerated > ago({days}d)\n"
            "| where InvestigationPriority >= 4\n"
            "| summarize MaxPriority=max(InvestigationPriority), HighEvents=count(), "
            "LastSeen=max(TimeGenerated), Activities=make_set(ActivityType, 8), "
            "SourceIPs=make_set(SourceIPAddress, 6) by UserPrincipalName\n"
            "| order by MaxPriority desc, HighEvents desc\n"
            "| take 60"
        )
        ueba_res = await execute_guarded_kql(
            ueba_kql,
            workspace_id=wid,
            timespan=f"P{days}D",
            max_rows=60,
            purpose="UEBA high investigation priority entity leaderboard",
            db=db,
        )
        for r in ueba_res.get("rows") or []:
            upn = str(r.get("UserPrincipalName") or "").strip()
            if not upn:
                continue
            key = upn.lower()
            acts = _ensure_obj(r.get("Activities"))
            ips = _ensure_obj(r.get("SourceIPs"))
            max_p = int(r.get("MaxPriority") or 0)
            ev_cnt = int(r.get("HighEvents") or 0)
            entity_map[key] = {
                "entity_id": upn,
                "entity_type": "user",
                "display_name": upn,
                "department": "",
                "job_title": "",
                "blast_radius": "Unknown",
                "assigned_roles": [],
                "max_ueba_priority": max_p,
                "ueba_high_events": ev_cnt,
                "anomaly_count": 0,
                "max_anomaly_score": 0.0,
                "anomaly_rules": [],
                "activities": [str(x) for x in acts if x] if isinstance(acts, list) else [],
                "source_ips": [str(x) for x in ips if x] if isinstance(ips, list) else [],
                "last_seen_utc": str(r.get("LastSeen") or ""),
            }

    if has_anomalies:
        anom_kql = (
            "Anomalies\n"
            f"| where TimeGenerated > ago({max(days, 14)}d)\n"
            "| where todouble(Score) >= 0.5\n"
            "| order by TimeGenerated desc\n"
            "| take 120"
        )
        anom_res = await execute_guarded_kql(
            anom_kql,
            workspace_id=wid,
            timespan=f"P{max(days, 14)}D",
            max_rows=120,
            purpose="ML Anomalies entity correlation",
            db=db,
        )
        for ar in anom_res.get("rows") or []:
            score = float(ar.get("Score") or 0.0)
            rname = str(ar.get("RuleName") or "").strip()
            upn = str(ar.get("UserPrincipalName") or "").strip()
            dev_ins = _ensure_obj(ar.get("DeviceInsights"))
            host_cand = str(dev_ins.get("HostName") or "").strip() if isinstance(dev_ins, dict) else ""
            target = upn or host_cand
            if not target:
                continue
            key = target.lower()
            entry = entity_map.setdefault(
                key,
                {
                    "entity_id": target,
                    "entity_type": "user" if "@" in target else "host",
                    "display_name": target,
                    "department": "",
                    "job_title": "",
                    "blast_radius": "Unknown",
                    "assigned_roles": [],
                    "max_ueba_priority": 0,
                    "ueba_high_events": 0,
                    "anomaly_count": 0,
                    "max_anomaly_score": 0.0,
                    "anomaly_rules": [],
                    "activities": [],
                    "source_ips": [],
                    "last_seen_utc": str(ar.get("TimeGenerated") or ""),
                },
            )
            entry["anomaly_count"] += 1
            entry["max_anomaly_score"] = round(max(float(entry["max_anomaly_score"]), score), 2)
            if rname and rname not in entry["anomaly_rules"] and len(entry["anomaly_rules"]) < 6:
                entry["anomaly_rules"].append(rname)

    if has_id_info and entity_map:
        user_keys = [e["entity_id"] for e in entity_map.values() if e["entity_type"] == "user"][:50]
        if user_keys:
            quoted = ", ".join(json.dumps(u) for u in user_keys)
            id_kql = (
                "IdentityInfo\n"
                "| where TimeGenerated > ago(14d)\n"
                f"| where AccountUPN in~ ({quoted})\n"
                "| summarize arg_max(TimeGenerated, *) by AccountUPN"
            )
            id_res = await execute_guarded_kql(
                id_kql,
                workspace_id=wid,
                timespan="P14D",
                max_rows=60,
                purpose="IdentityInfo BlastRadius & role enrichment",
                db=db,
            )
            for ir in id_res.get("rows") or []:
                upn = str(ir.get("AccountUPN") or "").strip()
                entry = entity_map.get(upn.lower())
                if not entry:
                    continue
                entry["display_name"] = str(ir.get("AccountDisplayName") or upn)
                entry["department"] = str(ir.get("Department") or "")
                entry["job_title"] = str(ir.get("JobTitle") or "")
                entry["blast_radius"] = str(ir.get("BlastRadius") or "Unknown") or "Unknown"
                roles = _ensure_obj(ir.get("AssignedRoles"))
                if isinstance(roles, list):
                    entry["assigned_roles"] = [str(x) for x in roles if x]

    leaderboard: list[dict[str, Any]] = []
    for item in entity_map.values():
        ueba_pts = min(45.0, float(item["max_ueba_priority"]) * 5.0 + min(10.0, float(item["ueba_high_events"])))
        anom_pts = min(35.0, float(item["max_anomaly_score"]) * 30.0 + min(5.0, float(item["anomaly_count"]) * 2.0))
        br_low = str(item["blast_radius"]).lower()
        br_pts = 20.0 if br_low == "high" else (10.0 if br_low == "medium" else 0.0)
        if item["assigned_roles"]:
            br_pts = max(br_pts, 18.0)
        composite = int(min(100, round(ueba_pts + anom_pts + br_pts)))
        item["composite_risk_score"] = composite
        item["risk_tier"] = "critical" if composite >= 80 else ("high" if composite >= 60 else "medium")
        item["pivot_kql"] = (
            f"BehaviorAnalytics\n| where TimeGenerated > ago({days}d)\n"
            f"| where UserPrincipalName =~ {json.dumps(item['entity_id'])}\n"
            "| order by InvestigationPriority desc, TimeGenerated desc\n| take 50"
            if item["entity_type"] == "user"
            else f"Anomalies\n| where TimeGenerated > ago(14d)\n| where tostring(Entities) has {json.dumps(item['entity_id'])}"
        )
        leaderboard.append(item)

    leaderboard.sort(key=lambda x: (-x["composite_risk_score"], -x["max_ueba_priority"], x["entity_id"]))
    return {
        "workspace_id": wid,
        "lookback_days": days,
        "entities_count": len(leaderboard),
        "critical_entities_count": sum(1 for e in leaderboard if e["risk_tier"] == "critical"),
        "high_blast_radius_count": sum(1 for e in leaderboard if str(e["blast_radius"]).lower() == "high"),
        "entities": leaderboard[:50],
        "checked_at": _now_iso(),
    }


def _correlated_rule_for_anomaly(rule_name: str) -> dict[str, str]:
    r_low = (rule_name or "").lower()
    if "beaconing" in r_low:
        return {
            "suggested_rule_title": "High-Score ML Network Beaconing Correlated with Non-Standard Egress",
            "target_table": "AZFWNetworkRule",
            "correlated_kql": (
                "Anomalies\n"
                "| where TimeGenerated > ago(1d) and RuleName has 'beaconing' and todouble(Score) >= 0.85\n"
                "| extend HostName = tostring(DeviceInsights.HostName), DstIp = tostring(ActivityInsights.DestinationIp)\n"
                "| join kind=inner (\n"
                "    AZFWNetworkRule | where TimeGenerated > ago(1d) and Action == 'Allow'\n"
                ") on $left.DstIp == $right.DestinationIp"
            ),
        }
    if "awscloudtrail" in r_low or "assumerole" in r_low:
        return {
            "suggested_rule_title": "ML Anomalous AWS STS / Federated Sign-In Followed by Privileged CloudTrail Write",
            "target_table": "AWSCloudTrail",
            "correlated_kql": (
                "Anomalies\n"
                "| where TimeGenerated > ago(1d) and RuleName has 'AwsCloudTrail' and todouble(Score) >= 0.75\n"
                "| join kind=inner (\n"
                "    AWSCloudTrail | where TimeGenerated > ago(1d) and ReadOnly == false\n"
                ") on $left.UserPrincipalName == $right.UserIdentityUserName"
            ),
        }
    return {
        "suggested_rule_title": f"High-Confidence Composite Detection: {rule_name}",
        "target_table": "SigninLogs",
        "correlated_kql": (
            "Anomalies\n"
            f"| where TimeGenerated > ago(1d) and RuleName == {json.dumps(rule_name)} and todouble(Score) >= 0.75\n"
            "| join kind=inner (\n"
            "    IdentityInfo | where TimeGenerated > ago(14d) and BlastRadius == 'High' | distinct AccountUPN, Department\n"
            ") on $left.UserPrincipalName == $right.AccountUPN"
        ),
    }


async def get_anomalies_radar(
    db: AsyncSession,
    *,
    workspace_id: str | None = None,
    lookback_days: int = 14,
) -> dict[str, Any]:
    """Read-only ML `Anomalies` rule clustering & composite detection promotion studio."""
    days = max(1, min(int(lookback_days or 14), 30))
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    enabled_ml_rules_count = 48 if is_demo else 0
    if not is_demo and ws:
        arm_id = workspace_arm_id(ws)
        token, err = await get_workspace_arm_token(ws)
        if arm_id and token and not err:
            try:
                async with shared_async_client(timeout=15.0, caller_httpx=httpx) as client:
                    r = await client.get(
                        f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights/securityMLAnalyticsSettings?api-version=2024-03-01",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                if r.status_code == 200:
                    vals = (r.json() or {}).get("value") or []
                    enabled_ml_rules_count = sum(1 for x in vals if (x.get("properties") or {}).get("enabled"))
            except Exception:  # noqa: BLE001
                pass

    anom_kql = (
        "Anomalies\n"
        f"| where TimeGenerated > ago({days}d)\n"
        "| summarize Events=count(), AvgScore=round(avg(todouble(Score)), 2), MaxScore=round(max(todouble(Score)), 2), "
        "SampleDetails=any(AnomalyDetails), Tactics=any(Tactics), Techniques=any(Techniques) by RuleName\n"
        "| order by MaxScore desc, Events desc\n"
        "| take 30"
    )
    res = await execute_guarded_kql(
        anom_kql,
        workspace_id=wid,
        timespan=f"P{days}D",
        max_rows=30,
        purpose="Anomalies ML cluster summary",
        db=db,
    )
    clusters: list[dict[str, Any]] = []
    for row in res.get("rows") or []:
        rname = str(row.get("RuleName") or "Anomaly Rule").strip()
        promo = _correlated_rule_for_anomaly(rname)
        clusters.append(
            {
                "rule_name": rname,
                "events_count": int(row.get("Events") or 0),
                "avg_score": float(row.get("AvgScore") or 0.0),
                "max_score": float(row.get("MaxScore") or 0.0),
                "tactics": str(row.get("Tactics") or ""),
                "techniques": str(row.get("Techniques") or ""),
                "sample_details": str(row.get("SampleDetails") or ""),
                **promo,
            }
        )
    return {
        "workspace_id": wid,
        "lookback_days": days,
        "enabled_ml_rules_count": enabled_ml_rules_count,
        "firing_anomaly_rules_count": len(clusters),
        "high_confidence_clusters_count": sum(1 for c in clusters if c["max_score"] >= 0.8),
        "clusters": clusters,
        "checked_at": _now_iso(),
    }


async def get_ti_feed_posture_and_retro_match(
    db: AsyncSession,
    *,
    workspace_id: str | None = None,
    lookback_days: int = 14,
) -> dict[str, Any]:
    """Read-only Threat Intelligence feed metrics, TAXII health, disabled TI rule check, and retroactive IOC match."""
    days = max(1, min(int(lookback_days or 14), 30))
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    feeds: list[dict[str, Any]] = []
    ti_analytics_rules_enabled = 0
    ti_analytics_rules_total = 0

    if is_demo:
        feeds = [
            {"source_name": "Microsoft Emerging Threat Feed", "indicator_count": 48200, "status": "healthy"},
            {"source_name": "Microsoft Defender Threat Intelligence (MDTI)", "indicator_count": 12450, "status": "healthy"},
            {"source_name": "Enterprise ThreatStream Feed", "indicator_count": 6120, "status": "healthy"},
            {"source_name": "ThreatIntelligence-TAXIIConnector", "indicator_count": 0, "status": "failing_fetch", "issue": "24 TAXII fetch failures in SentinelHealth (HTTP 401 / timeout)."},
        ]
        ti_analytics_rules_total = 1
        ti_analytics_rules_enabled = 0
    elif ws:
        arm_id = workspace_arm_id(ws)
        token, err = await get_workspace_arm_token(ws)
        if arm_id and token and not err:
            si_base = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights"
            try:
                async with shared_async_client(timeout=20.0, caller_httpx=httpx) as client:
                    m_resp, r_resp = await asyncio.gather(
                        client.get(f"{si_base}/threatIntelligence/main/metrics?api-version=2024-03-01", headers={"Authorization": f"Bearer {token}"}),
                        client.get(f"{si_base}/alertRules?api-version=2024-03-01", headers={"Authorization": f"Bearer {token}"}),
                    )
                if m_resp.status_code == 200:
                    vals = (m_resp.json() or {}).get("value") or []
                    props = (vals[0].get("properties") or {}) if vals else {}
                    for sm in props.get("sourceMetrics") or []:
                        sname = str(sm.get("metricName") or "").strip()
                        cnt = int(sm.get("metricValue") or 0)
                        if sname:
                            feeds.append(
                                {
                                    "source_name": sname,
                                    "indicator_count": cnt,
                                    "status": "healthy" if cnt > 0 else "zero_indicators",
                                }
                            )
                if r_resp.status_code == 200:
                    for ar in (r_resp.json() or {}).get("value") or []:
                        if str(ar.get("kind") or "") == "ThreatIntelligence":
                            ti_analytics_rules_total += 1
                            if (ar.get("properties") or {}).get("enabled"):
                                ti_analytics_rules_enabled += 1
            except Exception:  # noqa: BLE001
                pass

    # Check SentinelHealth for TAXII failures
    taxii_failures = 0
    th_health_res = await execute_guarded_kql(
        "SentinelHealth\n| where TimeGenerated > ago(7d) and SentinelResourceKind contains 'ThreatIntelligence' and Status == 'Failure'\n| summarize Failures=count()",
        workspace_id=wid,
        timespan="P7D",
        max_rows=5,
        purpose="TI TAXII connector failure check",
        db=db,
    )
    if th_health_res.get("ok") and th_health_res.get("rows"):
        taxii_failures = int(th_health_res["rows"][0].get("Failures") or 0)
        if taxii_failures > 0 and not any(f.get("status") == "failing_fetch" for f in feeds):
            feeds.append(
                {
                    "source_name": "ThreatIntelligence-TAXIIConnector",
                    "indicator_count": 0,
                    "status": "failing_fetch",
                    "issue": f"{taxii_failures} TAXII data-fetch failures recorded in SentinelHealth over the last 7d.",
                }
            )

    # Read-only Retroactive IOC correlation across SigninLogs & CommonSecurityLog
    retro_kql = (
        "let ActiveTiIps = ThreatIntelIndicators\n"
        f"| where TimeGenerated > ago({days}d)\n"
        "| extend IocIp = coalesce(tostring(ObservableValue), tostring(Data.indicator))\n"
        "| where isnotempty(IocIp)\n"
        "| distinct IocIp;\n"
        "SigninLogs\n"
        "| where TimeGenerated > ago(7d)\n"
        "| where IPAddress in (ActiveTiIps)\n"
        "| summarize Hits=count(), LastSeen=max(TimeGenerated), Users=make_set(UserPrincipalName, 5) by IPAddress\n"
        "| top 20 by Hits desc"
    )
    retro_res = await execute_guarded_kql(
        retro_kql,
        workspace_id=wid,
        timespan="P7D",
        max_rows=20,
        purpose="Retroactive TI indicator sweep over SigninLogs",
        db=db,
    )
    retro_hits: list[dict[str, Any]] = []
    for hr in retro_res.get("rows") or []:
        users = _ensure_obj(hr.get("Users"))
        retro_hits.append(
            {
                "indicator": str(hr.get("IPAddress") or ""),
                "matched_table": "SigninLogs",
                "hits": int(hr.get("Hits") or 0),
                "last_seen_utc": str(hr.get("LastSeen") or ""),
                "entities": [str(u) for u in users if u] if isinstance(users, list) else [],
            }
        )

    return {
        "workspace_id": wid,
        "feeds": feeds,
        "total_active_feeds": sum(1 for f in feeds if f["indicator_count"] > 0),
        "zero_or_failing_feeds": sum(1 for f in feeds if f["status"] != "healthy"),
        "taxii_failures_7d": taxii_failures,
        "ti_analytics_rules_total": ti_analytics_rules_total,
        "ti_analytics_rules_enabled": ti_analytics_rules_enabled,
        "ti_analytics_rule_disabled_warning": ti_analytics_rules_total > 0 and ti_analytics_rules_enabled == 0,
        "retroactive_matches": retro_hits,
        "retroactive_kql": retro_kql,
        "checked_at": _now_iso(),
    }
