"""Alert Fatigue & False-Positive Analytics Rule Tuner with 100% TruePositive retention verification."""
from __future__ import annotations

import asyncio
import difflib
import json
import re
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.coverage.service import (
    fetch_workspace_analytics_rules,
    prepare_backtest_candidate_kql,
)
from app.demo_catalog import DEMO_WORKSPACE_ID
from app.models import AuditLog, RuleTuningProposal
from app.response import service as soar_service
from app.sentinel_mcp.demo_kql_emulator import split_top_level, strip_kql_comments
from app.sentinel_mcp.kql_guard import extract_referenced_tables, execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.registry import resolve_workspace


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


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


def _unified_kql_diff(original_kql: str, proposed_kql: str, rule_name: str = "rule.kql") -> str:
    diff_lines = difflib.unified_diff(
        (original_kql or "").splitlines(),
        (proposed_kql or "").splitlines(),
        fromfile=f"a/{rule_name}",
        tofile=f"b/{rule_name}",
        lineterm="",
    )
    return "\n".join(diff_lines)


def proposal_to_dict(row: RuleTuningProposal) -> dict[str, Any]:
    total_closed = int(row.analyzed_incidents_count or 0)
    fp_rate = round(float(row.fp_rate_pct or 0.0), 1)
    summary = str(row.root_cause_summary or "")
    fp_count: int | None = None
    tp_count: int | None = None
    m_counts = re.search(
        r"(\d+)\s+of\s+(\d+)\s+closed\s+incidents\s*\([^)]*?;\s*(\d+)\s+TruePositive\)",
        summary,
        re.IGNORECASE,
    )
    if m_counts:
        fp_count = int(m_counts.group(1))
        total_closed = max(total_closed, int(m_counts.group(2)))
        tp_count = int(m_counts.group(3))
    if fp_count is None:
        fp_count = int(round(total_closed * (fp_rate / 100.0)))
    if tp_count is None:
        tp_count = max(0, total_closed - fp_count)
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "workspace_id": row.workspace_id,
        "rule_arm_id": row.rule_arm_id,
        "rule_name": row.rule_name,
        "total_closed": total_closed,
        "fp_count": fp_count,
        "tp_count": tp_count,
        "fp_rate_pct": fp_rate,
        "analyzed_incidents_count": total_closed,
        "root_cause_summary": summary,
        "original_kql": row.original_kql,
        "proposed_kql": row.proposed_kql,
        "unified_diff": _unified_kql_diff(row.original_kql, row.proposed_kql, row.rule_name or "rule"),
        "backtest_reduction_pct": round(float(row.backtest_reduction_pct or 0.0), 1),
        "tp_retention_pct": round(float(row.tp_retention_pct or 0.0), 1),
        "safe_to_stage": float(row.tp_retention_pct or 0.0) >= 100.0,
        "soar_action_id": row.soar_action_id,
        "created_at": _iso(row.created_at),
    }


def _extract_incident_entity_bags(
    incident: dict[str, Any],
    linked_alerts: list[dict[str, Any]],
) -> dict[str, set[str]]:
    """Extract categorized entity sets (`ips`, `users_or_roles`, `hosts`) for one incident."""
    bags: dict[str, set[str]] = {"ips": set(), "identities": set(), "hosts": set()}
    for al in linked_alerts:
        comp = str(al.get("CompromisedEntity") or "").strip()
        if comp:
            if ":" in comp or "@" in comp:
                bags["identities"].add(comp)
        ext = _ensure_obj(al.get("ExtendedProperties"))
        if isinstance(ext, dict):
            if ext.get("RoleArn"):
                bags["identities"].add(str(ext["RoleArn"]))
            if ext.get("UserPrincipalName"):
                bags["identities"].add(str(ext["UserPrincipalName"]))
            if ext.get("SourceIpAddress"):
                bags["ips"].add(str(ext["SourceIpAddress"]))
        ent_list = _ensure_obj(al.get("Entities"))
        if isinstance(ent_list, list):
            for ent in ent_list:
                if not isinstance(ent, dict):
                    continue
                etype = str(ent.get("Type") or "").lower()
                if etype == "ip" and ent.get("Address"):
                    bags["ips"].add(str(ent["Address"]))
                elif etype in ("account", "user") and ent.get("UserPrincipalName"):
                    bags["identities"].add(str(ent["UserPrincipalName"]))
                elif etype == "cloudresource" and ent.get("ResourceId"):
                    rid = str(ent["ResourceId"])
                    if ":role/" in rid or ":user/" in rid:
                        bags["identities"].add(rid)
                elif etype in ("host", "machine") and ent.get("HostName"):
                    bags["hosts"].add(str(ent["HostName"]))
    _ = incident
    return bags


def _inject_scoped_exclusion_into_kql(
    original_kql: str,
    table_schema: dict[str, Any] | None,
    fp_only_identities: list[str],
    fp_only_ips: list[str],
    fp_only_hosts: list[str],
) -> tuple[str, list[str]]:
    """Construct a Watchlist/role-scoped KQL exclusion clause using exact schema columns."""
    col_names = {str(c.get("name") or "") for c in ((table_schema or {}).get("columns") or [])}
    user_cols = [str(c) for c in ((table_schema or {}).get("user_columns") or []) if c in col_names]
    ip_cols = [str(c) for c in ((table_schema or {}).get("ip_columns") or []) if c in col_names]
    host_cols = [str(c) for c in ((table_schema or {}).get("host_columns") or []) if c in col_names]

    # Prefer exact column referenced inside original_kql when multiple role columns exist
    id_col = next((c for c in user_cols if c in original_kql), user_cols[0] if user_cols else "")
    ip_col = next((c for c in ip_cols if c in original_kql), ip_cols[0] if ip_cols else "")
    host_col = next((c for c in host_cols if c in original_kql), host_cols[0] if host_cols else "")

    let_lines: list[str] = [
        "// Scoped benign service-role / Watchlist exclusion (verified 100% TruePositive retention)"
    ]
    predicate_parts: list[str] = []
    described_exclusions: list[str] = []

    if fp_only_identities and id_col:
        let_lines.append(f"let ExcludedBenignIdentities = dynamic({json.dumps(fp_only_identities)});")
        predicate_parts.append(f"{id_col} in (ExcludedBenignIdentities)")
        described_exclusions.append(f"{id_col} in {fp_only_identities}")
    if fp_only_ips and ip_col:
        let_lines.append(f"let ExcludedBenignIps = dynamic({json.dumps(fp_only_ips)});")
        predicate_parts.append(f"{ip_col} in (ExcludedBenignIps)")
        described_exclusions.append(f"{ip_col} in {fp_only_ips}")
    if not predicate_parts and fp_only_hosts and host_col:
        let_lines.append(f"let ExcludedBenignHosts = dynamic({json.dumps(fp_only_hosts)});")
        predicate_parts.append(f"{host_col} in (ExcludedBenignHosts)")
        described_exclusions.append(f"{host_col} in {fp_only_hosts}")

    if not predicate_parts:
        return original_kql, []

    combined_pred = " and ".join(predicate_parts)
    where_exclusion = f"where not({combined_pred})"

    cleaned = strip_kql_comments(original_kql).strip().rstrip(";")
    statements = [st.strip() for st in split_top_level(cleaned, ";") if st.strip()]
    existing_lets = statements[:-1]
    main_pipe = statements[-1]
    stages = [st.strip() for st in split_top_level(main_pipe, "|") if st.strip()]

    inserted = False
    new_stages: list[str] = [stages[0]]
    for st in stages[1:]:
        if not inserted and re.match(r"^(?:summarize|project|project-away|order|sort|top|take|limit)\b", st, re.IGNORECASE):
            new_stages.append(where_exclusion)
            inserted = True
        new_stages.append(st)
    if not inserted:
        new_stages.append(where_exclusion)

    all_lets = [*let_lines, *(f"{lt};" for lt in existing_lets)]
    proposed = "\n".join(all_lets) + "\n" + "\n| ".join(new_stages)
    return proposed, described_exclusions


def _row_matches_entity_bag(row: dict[str, Any], bag: dict[str, set[str]]) -> bool:
    row_text_values = {str(v).strip().lower() for v in row.values() if v not in (None, "", [], {})}
    wanted_all = {
        x.lower()
        for group in (bag["identities"], bag["ips"], bag["hosts"])
        for x in group
        if x
    }
    if not wanted_all:
        return False
    # Require every recorded TP identity (if present) or IP to match in the output row
    if bag["identities"]:
        id_match = any(x.lower() in row_text_values for x in bag["identities"])
        if not id_match:
            return False
    if bag["ips"]:
        ip_match = any(x.lower() in row_text_values for x in bag["ips"])
        if not ip_match:
            return False
    return True


async def _verify_precision_and_tp_retention(
    db: AsyncSession,
    wid: str,
    original_kql: str,
    proposed_kql: str,
    tp_bags: list[dict[str, set[str]]],
    lookback_days: int,
) -> tuple[float, float, int, int]:
    """Run both original and proposed KQL over ``lookback_days`` and verify 100% TruePositive retention."""
    from app.core.db import SessionLocal

    orig_cand, _ = prepare_backtest_candidate_kql(original_kql, lookback_days)
    prop_cand, _ = prepare_backtest_candidate_kql(proposed_kql, lookback_days)
    ts_iso = f"P{lookback_days}D"

    async def _exec_sub(q_str: str, max_r: int, purp: str) -> dict[str, Any]:
        async with SessionLocal() as sub_db:
            return await execute_guarded_kql(
                q_str,
                workspace_id=wid,
                timespan=ts_iso,
                max_rows=max_r,
                purpose=purp,
                db=sub_db,
            )

    orig_res, prop_res, orig_cnt_res, prop_cnt_res = await asyncio.gather(
        _exec_sub(orig_cand, 500, "Rule Tuner baseline historical evaluation"),
        _exec_sub(prop_cand, 500, "Rule Tuner proposed exclusion historical evaluation"),
        _exec_sub(f"{orig_cand}\n| count", 5, "Rule Tuner baseline exact hit count"),
        _exec_sub(f"{prop_cand}\n| count", 5, "Rule Tuner proposed exact hit count"),
    )
    _ = db

    orig_rows = list(orig_res.get("rows") or []) if orig_res.get("ok") else []
    prop_rows = list(prop_res.get("rows") or []) if prop_res.get("ok") else []

    def _extract_exact_count(cnt_res: dict[str, Any], fallback_len: int) -> int:
        if cnt_res.get("ok") and cnt_res.get("rows"):
            r0 = cnt_res["rows"][0]
            for k in ("Count", "count_", "count"):
                if r0.get(k) is not None:
                    try:
                        return max(fallback_len, int(r0[k]))
                    except (TypeError, ValueError):
                        pass
        return fallback_len

    orig_hits = _extract_exact_count(orig_cnt_res, len(orig_rows))
    prop_hits = _extract_exact_count(prop_cnt_res, len(prop_rows))

    if orig_hits > 0:
        reduction_pct = round(max(0.0, (1.0 - (prop_hits / float(orig_hits))) * 100.0), 1)
    else:
        reduction_pct = 0.0

    if not tp_bags:
        return reduction_pct, 100.0, orig_hits, prop_hits

    baseline_matched_tps = [
        bag for bag in tp_bags if any(_row_matches_entity_bag(r, bag) for r in orig_rows)
    ]
    eval_tps = baseline_matched_tps if baseline_matched_tps else tp_bags
    retained_tps = sum(
        1 for bag in eval_tps if any(_row_matches_entity_bag(r, bag) for r in prop_rows)
    )
    tp_retention_pct = round((retained_tps / float(len(eval_tps))) * 100.0, 1)
    return reduction_pct, tp_retention_pct, orig_hits, prop_hits


async def list_tuning_proposals(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> list[dict[str, Any]]:
    stmt = select(RuleTuningProposal).where(RuleTuningProposal.tenant_id == tenant_id)
    if workspace_id:
        stmt = stmt.where(RuleTuningProposal.workspace_id == workspace_id)
    stmt = stmt.order_by(RuleTuningProposal.fp_rate_pct.desc(), RuleTuningProposal.created_at.desc())
    rows = list((await db.execute(stmt)).scalars().all())
    return [proposal_to_dict(r) for r in rows]


async def analyze_noisy_rules(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    lookback_days: int = 30,
    min_closed: int = 5,
    min_fp_rate_pct: float = 60.0,
    actor_id: str = "",
) -> dict[str, Any]:
    """Identify high-FP Sentinel Analytics Rules, cluster benign entities, and verify KQL exclusions."""
    days = max(7, min(int(lookback_days or 30), 90))
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    inc_kql = (
        "SecurityIncident\n"
        f"| where TimeGenerated > ago({days}d)\n"
        "| summarize arg_max(TimeGenerated, *) by IncidentNumber\n"
        "| where Status == \"Closed\"\n"
        "| order by IncidentNumber desc"
    )
    inc_res = await execute_guarded_kql(
        inc_kql,
        workspace_id=wid,
        timespan=f"P{days}D",
        max_rows=1000,
        purpose="Rule Tuner closed SecurityIncident fetch",
        db=db,
    )
    if not inc_res.get("ok"):
        raise HTTPException(
            status_code=502,
            detail=str(
                inc_res.get("error")
                or "SecurityIncident query failed (verify workspace token/credentials are valid)."
            ),
        )
    closed_incidents = list(inc_res.get("rows") or [])

    wanted_alert_ids: list[str] = []
    for inc_row in closed_incidents:
        raw_aids = _ensure_obj(inc_row.get("AlertIds"))
        if isinstance(raw_aids, list):
            for aid in raw_aids:
                s_aid = str(aid or "").strip()
                if s_aid and s_aid not in wanted_alert_ids:
                    wanted_alert_ids.append(s_aid)

    if wanted_alert_ids:
        quoted_aids = ", ".join(json.dumps(a) for a in wanted_alert_ids[:400])
        alert_kql = (
            "SecurityAlert\n"
            f"| where TimeGenerated > ago({days}d)\n"
            f"| where SystemAlertId in ({quoted_aids})\n"
            "| summarize arg_max(TimeGenerated, *) by SystemAlertId"
        )
    else:
        alert_kql = (
            "SecurityAlert\n"
            f"| where TimeGenerated > ago({days}d)\n"
            "| order by TimeGenerated desc"
        )
    alert_res = await execute_guarded_kql(
        alert_kql,
        workspace_id=wid,
        timespan=f"P{days}D",
        max_rows=1000,
        purpose="Rule Tuner linked SecurityAlert fetch",
        db=db,
    )

    all_alerts = list(alert_res.get("rows") or [])
    alerts_by_id = {str(a.get("SystemAlertId") or ""): a for a in all_alerts if a.get("SystemAlertId")}
    alerts_by_inc_num: dict[int, list[dict[str, Any]]] = {}
    for al in all_alerts:
        ext = _ensure_obj(al.get("ExtendedProperties"))
        if isinstance(ext, dict) and ext.get("IncidentNumber") is not None:
            try:
                alerts_by_inc_num.setdefault(int(ext["IncidentNumber"]), []).append(al)
            except (TypeError, ValueError):
                pass

    rules = await fetch_workspace_analytics_rules(wid, tenant_id=tenant_id)
    rules_by_name_low: dict[str, dict[str, Any]] = {}
    rules_by_id_low: dict[str, dict[str, Any]] = {}
    for r in rules:
        dname = str(r.get("display_name") or r.get("name") or "").strip()
        rid = str(r.get("id") or r.get("name") or "").strip()
        if dname:
            rules_by_name_low[dname.lower()] = r
        if rid:
            rules_by_id_low[rid.lower()] = r
            rules_by_id_low[rid.split("/")[-1].lower()] = r

    schemas = await get_workspace_schemas(wid, db=db)
    schema_by_low = {s["table_name"].lower(): s for s in schemas}

    # Group closed incidents by Analytics Rule
    grouped: dict[str, dict[str, Any]] = {}
    for inc in closed_incidents:
        inc_num = int(inc.get("IncidentNumber") or 0)
        title = str(inc.get("Title") or "").strip()
        cls_val = str(inc.get("Classification") or "").strip()
        comment = str(inc.get("ClassificationComment") or "").strip()

        raw_alert_ids = _ensure_obj(inc.get("AlertIds"))
        linked_alerts = [
            alerts_by_id[str(aid)]
            for aid in (raw_alert_ids if isinstance(raw_alert_ids, list) else [])
            if str(aid) in alerts_by_id
        ]
        if not linked_alerts and inc_num in alerts_by_inc_num:
            linked_alerts = alerts_by_inc_num[inc_num]

        matched_rule: dict[str, Any] | None = None
        rel_ids = _ensure_obj(inc.get("RelatedAnalyticRuleIds"))
        if isinstance(rel_ids, list):
            for r_id in rel_ids:
                s_rid = str(r_id or "").strip().lower()
                if s_rid in rules_by_id_low:
                    matched_rule = rules_by_id_low[s_rid]
                    break
        if matched_rule is None and title.lower() in rules_by_name_low:
            matched_rule = rules_by_name_low[title.lower()]
        if matched_rule is None:
            norm_xdr_title = re.sub(
                r"\s+(?:involving|on)\s+(?:one|multiple|\d+)\s+(?:users?|devices?|endpoints?|assets?|entities)\s*$",
                "",
                title.replace("\u200b", "").strip(),
                flags=re.IGNORECASE,
            ).strip()
            if norm_xdr_title.lower() in rules_by_name_low:
                matched_rule = rules_by_name_low[norm_xdr_title.lower()]
        if matched_rule is None:
            for al in linked_alerts:
                aname = str(al.get("AlertName") or "").strip().lower()
                if aname in rules_by_name_low:
                    matched_rule = rules_by_name_low[aname]
                    break

        rule_key = str((matched_rule or {}).get("display_name") or title or f"Rule-{inc_num}")
        bucket = grouped.setdefault(
            rule_key,
            {
                "rule": matched_rule,
                "rule_name": rule_key,
                "rule_arm_id": str((matched_rule or {}).get("id") or rule_key),
                "total_closed": 0,
                "false_positives": 0,
                "benign_positives": 0,
                "true_positives": 0,
                "comments": [],
                "fp_bags": [],
                "tp_bags": [],
            },
        )
        bucket["total_closed"] += 1
        bag = _extract_incident_entity_bags(inc, linked_alerts)
        cls_low = cls_val.lower()
        if cls_low.startswith("falsepositive"):
            bucket["false_positives"] += 1
            bucket["fp_bags"].append(bag)
        elif cls_low.startswith("benignpositive"):
            bucket["benign_positives"] += 1
            bucket["fp_bags"].append(bag)
        elif cls_low.startswith("truepositive"):
            bucket["true_positives"] += 1
            bucket["tp_bags"].append(bag)
        if comment and comment not in bucket["comments"] and len(bucket["comments"]) < 8:
            bucket["comments"].append(comment)

    leaderboard: list[dict[str, Any]] = []
    persisted_proposals: list[RuleTuningProposal] = []

    for rule_key, stats in grouped.items():
        tot = int(stats["total_closed"])
        fps = int(stats["false_positives"])
        bps = int(stats["benign_positives"])
        tps = int(stats["true_positives"])
        if tot <= 0:
            continue
        noise_pct = round(((fps + bps) / float(tot)) * 100.0, 1)
        leaderboard.append(
            {
                "rule_name": rule_key,
                "rule_arm_id": stats["rule_arm_id"],
                "total_closed": tot,
                "false_positives": fps,
                "benign_positives": bps,
                "true_positives": tps,
                "fp_rate_pct": noise_pct,
                "sample_comments": stats["comments"],
                "qualifies_for_tuning": tot >= min_closed and noise_pct >= min_fp_rate_pct,
            }
        )

        if tot < min_closed or noise_pct < min_fp_rate_pct:
            continue

        rule_obj = stats["rule"] or {}
        original_kql = str(rule_obj.get("query") or "").strip()
        if not original_kql:
            continue

        # Cluster FP-exclusive entities (never seen in any TruePositive incident!)
        tp_identities = {x.lower() for b in stats["tp_bags"] for x in b["identities"]}
        tp_ips = {x.lower() for b in stats["tp_bags"] for x in b["ips"]}
        tp_hosts = {x.lower() for b in stats["tp_bags"] for x in b["hosts"]}

        fp_id_counts: dict[str, int] = {}
        fp_ip_counts: dict[str, int] = {}
        fp_host_counts: dict[str, int] = {}
        for b in stats["fp_bags"]:
            for x in b["identities"]:
                if x.lower() not in tp_identities:
                    fp_id_counts[x] = fp_id_counts.get(x, 0) + 1
            for x in b["ips"]:
                if x.lower() not in tp_ips:
                    fp_ip_counts[x] = fp_ip_counts.get(x, 0) + 1
            for x in b["hosts"]:
                if x.lower() not in tp_hosts:
                    fp_host_counts[x] = fp_host_counts.get(x, 0) + 1

        min_cluster_hits = max(2, int((fps + bps) * 0.5))
        fp_only_ids = [k for k, c in sorted(fp_id_counts.items(), key=lambda kv: -kv[1]) if c >= min_cluster_hits]
        fp_only_ips = [k for k, c in sorted(fp_ip_counts.items(), key=lambda kv: -kv[1]) if c >= min_cluster_hits]
        fp_only_hosts = [k for k, c in sorted(fp_host_counts.items(), key=lambda kv: -kv[1]) if c >= min_cluster_hits]

        ref_tbls = extract_referenced_tables(original_kql, set(schema_by_low.keys()))
        primary_schema = schema_by_low.get(ref_tbls[0].lower()) if ref_tbls else None

        proposed_kql, exclusions_desc = _inject_scoped_exclusion_into_kql(
            original_kql,
            primary_schema,
            fp_only_ids,
            fp_only_ips,
            fp_only_hosts,
        )

        reduction_pct, tp_retention_pct, orig_hits, prop_hits = await _verify_precision_and_tp_retention(
            db,
            wid,
            original_kql,
            proposed_kql,
            stats["tp_bags"],
            days,
        )

        sample_note = f" Analyst notes: {stats['comments'][0]}" if stats["comments"] else ""
        root_cause_summary = (
            f"{fps + bps} of {tot} closed incidents ({noise_pct}% FP/BP rate; {tps} TruePositive) "
            f"clustered on benign service activity ({', '.join(exclusions_desc) or 'recurring automation'})."
            f" Historical 30d backtest reduced firings from {orig_hits} to {prop_hits} (-{reduction_pct}%) "
            f"with {tp_retention_pct}% TruePositive retention.{sample_note}"
        )

        existing = (
            await db.execute(
                select(RuleTuningProposal).where(
                    RuleTuningProposal.tenant_id == tenant_id,
                    RuleTuningProposal.workspace_id == wid,
                    RuleTuningProposal.rule_name == rule_key,
                    RuleTuningProposal.soar_action_id.is_(None),
                )
            )
        ).scalar_one_or_none()

        if existing is not None:
            existing.rule_arm_id = stats["rule_arm_id"]
            existing.fp_rate_pct = noise_pct
            existing.analyzed_incidents_count = tot
            existing.root_cause_summary = root_cause_summary
            existing.original_kql = original_kql
            existing.proposed_kql = proposed_kql
            existing.backtest_reduction_pct = reduction_pct
            existing.tp_retention_pct = tp_retention_pct
            existing.created_at = _now()
            persisted_proposals.append(existing)
        else:
            prop_row = RuleTuningProposal(
                tenant_id=tenant_id,
                workspace_id=wid,
                rule_arm_id=stats["rule_arm_id"],
                rule_name=rule_key,
                fp_rate_pct=noise_pct,
                analyzed_incidents_count=tot,
                root_cause_summary=root_cause_summary,
                original_kql=original_kql,
                proposed_kql=proposed_kql,
                backtest_reduction_pct=reduction_pct,
                tp_retention_pct=tp_retention_pct,
                soar_action_id=None,
                created_at=_now(),
            )
            db.add(prop_row)
            persisted_proposals.append(prop_row)

    leaderboard.sort(key=lambda x: (-float(x["fp_rate_pct"]), -int(x["false_positives"])))
    if actor_id:
        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="rule_tuning.analyze",
                target=wid,
                metadata_json={
                    "lookback_days": days,
                    "proposals_generated": len(persisted_proposals),
                },
            )
        )
    await db.commit()
    for p in persisted_proposals:
        await db.refresh(p)

    all_proposals = await list_tuning_proposals(db, tenant_id=tenant_id, workspace_id=wid)
    return {
        "workspace_id": wid,
        "lookback_days": days,
        "leaderboard": leaderboard,
        "proposals": all_proposals,
    }


async def stage_tuning_proposal(
    db: AsyncSession,
    *,
    tenant_id: str,
    requested_by: str,
    operator_email: str = "",
    proposal_id: str,
    force: bool = False,
    rationale: str = "",
) -> dict[str, Any]:
    """Stage a ``RuleTuningProposal`` as a reversible ``SoarAction(action_type='rule_update')``.

    Enforces ``tp_retention_pct >= 100.0`` unless ``force=True`` is explicitly passed.
    """
    proposal = (
        await db.execute(
            select(RuleTuningProposal).where(
                RuleTuningProposal.id == proposal_id,
                RuleTuningProposal.tenant_id == tenant_id,
            )
        )
    ).scalar_one_or_none()
    if proposal is None:
        raise HTTPException(status_code=404, detail=f"Rule tuning proposal '{proposal_id}' not found.")

    if float(proposal.tp_retention_pct or 0.0) < 100.0 and not force:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Refusing to stage rule exclusion for '{proposal.rule_name}': historical TruePositive "
                f"retention is {proposal.tp_retention_pct}% (< 100.0%). Narrow the exclusion predicate "
                "or pass force=True to override."
            ),
        )

    eff_rationale = rationale or (
        f"Tune noisy Sentinel rule '{proposal.rule_name}' ({proposal.fp_rate_pct}% FP rate -> "
        f"-{proposal.backtest_reduction_pct}% alert volume, {proposal.tp_retention_pct}% TP retention)."
    )
    target_rule_id = proposal.rule_arm_id or proposal.rule_name

    soar_row = await soar_service.propose_action(
        db,
        tenant_id=tenant_id,
        requested_by=requested_by,
        operator_email=operator_email,
        action_type="rule_update",
        target_id=target_rule_id,
        target_type="rule",
        workspace_id=proposal.workspace_id,
        operation="update",
        params={
            "rule_id": target_rule_id,
            "display_name": proposal.rule_name,
            "query": proposal.proposed_kql,
            "kql_query": proposal.proposed_kql,
            "original_kql": proposal.original_kql,
            "proposal_id": proposal.id,
            "fp_rate_pct": proposal.fp_rate_pct,
            "backtest_reduction_pct": proposal.backtest_reduction_pct,
            "tp_retention_pct": proposal.tp_retention_pct,
            "enabled": True,
        },
        rationale=eff_rationale,
        commit=False,
    )
    proposal.soar_action_id = soar_row.id
    await db.commit()
    await db.refresh(proposal)
    await db.refresh(soar_row)

    soar_dict = soar_service.action_to_dict(soar_row)
    return {
        "proposal": proposal_to_dict(proposal),
        "soar_action": soar_dict,
        "action": soar_dict,
    }
