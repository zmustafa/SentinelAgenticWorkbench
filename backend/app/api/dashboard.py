"""Dashboard personalization and cache-only summary endpoints."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, get_principal
from app.models import (
    Approval,
    Case,
    Chat,
    ConnectorHealthRun,
    FinOpsSnapshot,
    RecentItem,
    SentinelIncidentCache,
    SoarAction,
    WarRoomRun,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

_MAX_STORED = 50
_RETENTION_DAYS = 90

# A recent item never grants access. This registry is both an internal-route allowlist
# and the permission that must still be held when the history is read later.
_KIND_RULES: dict[str, tuple[str, str]] = {
    "chat": ("/c", "chat.use"),
    "workspace": ("/workspaces", "connections.read"),
    "incident": ("/incidents", "incidents.read"),
    "warroom": ("/warroom", "warroom.run"),
    "case": ("/cases", "cases.read"),
    "insight": ("/insights", "insights.read"),
    "evidence": ("/evidence", "evidence.read"),
    "graph": ("/graph", "graph.read"),
    "attack-graph": ("/attack-graph", "graph.read"),
    "entra": ("/entra", "entra.read"),
    "coverage": ("/coverage", "coverage.read"),
    "rules": ("/rules", "rules.author"),
    "finops": ("/finops", "finops.read"),
    "health": ("/health", "health.read"),
    "tuning": ("/tuning", "tuning.propose"),
    "monitor": ("/monitor", "monitor.view"),
    "stats": ("/stats", "monitor.view"),
    "automation": ("/automations", "tasks.read"),
    "workbook": ("/workbooks", "workbooks.read"),
    "playbook": ("/playbooks", "playbooks.read"),
}
_DB_ENTITY_MODELS = {
    "chat": Chat,
    "case": Case,
    "warroom": WarRoomRun,
}


class RecentItemTouch(BaseModel):
    kind: str = Field(min_length=1, max_length=48)
    item_key: str = Field(min_length=1, max_length=256)
    title: str = Field(min_length=1, max_length=256)
    subtitle: str = Field(default="", max_length=256)
    route: str = Field(min_length=1, max_length=1024)
    connection_id: str | None = Field(default=None, max_length=128)
    workspace_id: str | None = Field(default=None, max_length=128)
    workload_id: str | None = Field(default=None, max_length=128)


class PinRequest(BaseModel):
    pinned: bool


def _clean_text(value: str) -> str:
    return " ".join(value.split()).strip()


def _permission_and_route(kind: str, route: str) -> tuple[str, str]:
    rule = _KIND_RULES.get(kind)
    if rule is None:
        raise HTTPException(status_code=422, detail="Unsupported recent-item kind.")
    if any(ord(char) < 32 for char in route) or "\\" in route or route.startswith("//"):
        raise HTTPException(status_code=422, detail="Recent-item route is not a safe internal route.")
    parsed = urlsplit(route)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/") or parsed.fragment:
        raise HTTPException(status_code=422, detail="Recent-item route must be an internal application path.")
    prefix, permission = rule
    if parsed.path != prefix and not parsed.path.startswith(f"{prefix}/"):
        raise HTTPException(status_code=422, detail="Recent-item route does not match its kind.")
    normalized = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return permission, normalized


def _public(row: RecentItem, permission: str) -> dict:
    return {
        "id": row.id,
        "kind": row.kind,
        "item_key": row.item_key,
        "title": row.title,
        "subtitle": row.subtitle,
        "route": row.route,
        "permission": permission,
        "connection_id": row.connection_id,
        "workspace_id": row.workspace_id,
        "workload_id": row.workload_id,
        "pinned": row.pinned,
        "visit_count": row.visit_count,
        "last_visited_at": row.last_visited_at.isoformat(),
    }


async def _existing_entity_keys(
    db: AsyncSession, principal: Principal, rows: list[RecentItem],
) -> dict[str, set[str]]:
    """Resolve DB-owned entities in batches; file-backed/scoped destinations remain valid."""
    found: dict[str, set[str]] = {}
    for kind, model in _DB_ENTITY_MODELS.items():
        keys = {row.item_key for row in rows if row.kind == kind}
        if not keys:
            continue
        identity_column = model.id
        statement = select(identity_column).where(
            identity_column.in_(keys), model.tenant_id == principal.tenant_id,
        )
        if kind == "chat":
            statement = statement.where(model.user_id == principal.subject, model.archived.is_(False))
        elif hasattr(model, "deleted_at"):
            statement = statement.where(model.deleted_at.is_(None))
        found[kind] = set((await db.execute(statement)).scalars().all())
    return found


async def _prune(db: AsyncSession, principal: Principal) -> None:
    # Keep the store bounded even when a user pins every destination. Pinned items
    # win over unpinned history, then recency decides which rows survive. If pinned
    # history alone exceeds the cap, its oldest row is evicted rather than allowing
    # this personalization table to grow without limit.
    overflow = (
        await db.execute(
            select(RecentItem.id)
            .where(
                RecentItem.tenant_id == principal.tenant_id,
                RecentItem.user_id == principal.subject,
            )
            .order_by(RecentItem.pinned.desc(), RecentItem.last_visited_at.desc())
            .offset(_MAX_STORED)
        )
    ).scalars().all()
    if overflow:
        await db.execute(delete(RecentItem).where(RecentItem.id.in_(overflow)))


@router.get("/recent-items")
async def list_recent_items(
    limit: int = Query(default=8, ge=1, le=20),
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    cutoff = datetime.now(timezone.utc) - timedelta(days=_RETENTION_DAYS)
    rows = list((await db.execute(
        select(RecentItem)
        .where(
            RecentItem.tenant_id == principal.tenant_id,
            RecentItem.user_id == principal.subject,
            RecentItem.last_visited_at >= cutoff,
        )
        .order_by(RecentItem.pinned.desc(), RecentItem.last_visited_at.desc())
        .limit(_MAX_STORED)
    )).scalars().all())
    existing = await _existing_entity_keys(db, principal, rows)
    visible: list[dict] = []
    for row in rows:
        rule = _KIND_RULES.get(row.kind)
        if rule is None or not principal.has(rule[1]):
            continue
        if row.kind in existing and row.item_key not in existing[row.kind]:
            continue
        visible.append(_public(row, rule[1]))
        if len(visible) >= limit:
            break
    return {"items": visible}


@router.put("/recent-items")
async def touch_recent_item(
    payload: RecentItemTouch,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    permission, route = _permission_and_route(payload.kind, payload.route)
    if not principal.has(permission):
        raise HTTPException(status_code=403, detail="This destination is outside your current access.")
    title = _clean_text(payload.title)
    if not title:
        raise HTTPException(status_code=422, detail="Recent-item title cannot be blank.")
    item_key = payload.item_key.strip()
    now = datetime.now(timezone.utc)
    where = (
        RecentItem.tenant_id == principal.tenant_id,
        RecentItem.user_id == principal.subject,
        RecentItem.kind == payload.kind,
        RecentItem.item_key == item_key,
    )
    row = (await db.execute(select(RecentItem).where(*where))).scalar_one_or_none()
    if row is None:
        row = RecentItem(
            tenant_id=principal.tenant_id,
            user_id=principal.subject,
            kind=payload.kind,
            item_key=item_key,
            title=title,
            subtitle=_clean_text(payload.subtitle),
            route=route,
            connection_id=payload.connection_id or None,
            workspace_id=payload.workspace_id or None,
            workload_id=payload.workload_id or None,
            last_visited_at=now,
        )
        db.add(row)
    else:
        row.title = title
        row.subtitle = _clean_text(payload.subtitle)
        row.route = route
        row.connection_id = payload.connection_id or None
        row.workspace_id = payload.workspace_id or None
        row.workload_id = payload.workload_id or None
        row.last_visited_at = now
        row.visit_count += 1
    await db.flush()
    await _prune(db, principal)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        row = (await db.execute(select(RecentItem).where(*where))).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=409, detail="Recent history changed; retry the visit.")
        row.title = title
        row.subtitle = _clean_text(payload.subtitle)
        row.route = route
        row.connection_id = payload.connection_id or None
        row.workspace_id = payload.workspace_id or None
        row.workload_id = payload.workload_id or None
        row.last_visited_at = now
        row.visit_count += 1
        await db.commit()
    await db.refresh(row)
    return {"item": _public(row, permission)}


@router.patch("/recent-items/{item_id}/pin")
async def pin_recent_item(
    item_id: str,
    payload: PinRequest,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    row = (await db.execute(select(RecentItem).where(
        RecentItem.id == item_id,
        RecentItem.tenant_id == principal.tenant_id,
        RecentItem.user_id == principal.subject,
    ))).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Recent item not found.")
    rule = _KIND_RULES.get(row.kind)
    if rule is None or not principal.has(rule[1]):
        raise HTTPException(status_code=403, detail="This destination is outside your current access.")
    row.pinned = payload.pinned
    await db.commit()
    return {"ok": True, "pinned": row.pinned}


@router.delete("/recent-items/{item_id}")
async def remove_recent_item(
    item_id: str,
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(delete(RecentItem).where(
        RecentItem.id == item_id,
        RecentItem.tenant_id == principal.tenant_id,
        RecentItem.user_id == principal.subject,
    ))
    await db.commit()
    if not result.rowcount:
        raise HTTPException(status_code=404, detail="Recent item not found.")
    return {"ok": True}


@router.delete("/recent-items")
async def clear_recent_items(
    include_pinned: bool = Query(default=False),
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
):
    conditions = [
        RecentItem.tenant_id == principal.tenant_id,
        RecentItem.user_id == principal.subject,
    ]
    if not include_pinned:
        conditions.append(RecentItem.pinned.is_(False))
    result = await db.execute(delete(RecentItem).where(*conditions))
    await db.commit()
    return {"ok": True, "deleted": int(result.rowcount or 0)}


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def _iso_utc(val: object) -> str | None:
    from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime

    dt = to_utc_datetime(val)
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@router.get("/soc-overview")
async def soc_overview(
    workspace_id: str | None = Query(default=None),
    principal: Principal = Depends(get_principal),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Unified SOC Command Overview: KPIs, Geo-IP threats, incidents, War Room runs & connectors."""
    import asyncio

    from app.attack_graph.builder import (
        _make_sub_db_runner,
        is_internal_ip,
        is_valid_ip,
        resolve_ip_geo,
    )
    from app.demo_catalog import (
        DEMO_TABLE_METADATA,
        DEMO_WORKSPACE_ID,
        list_demo_analytics_rules,
    )
    from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime
    from app.sentinel_mcp.incidents_arm import list_incidents
    from app.sentinel_mcp.kql_guard import execute_guarded_kql
    from app.sentinel_mcp.schema_index import get_workspace_schemas
    from app.workspaces.registry import public_workspaces, resolve_workspace

    enabled_ws = [w for w in public_workspaces() if not w.get("disabled")]
    resolved_ws = resolve_workspace(workspace_id)
    wid = resolved_ws["id"] if resolved_ws else (workspace_id or DEMO_WORKSPACE_ID)
    connected_workspaces = len(enabled_ws) if enabled_ws else (1 if wid == DEMO_WORKSPACE_ID else 0)
    await get_workspace_schemas(wid, db=db)
    with_db = _make_sub_db_runner(db)

    # 1. Open Cases & Pending SOAR Approvals (DB-scoped to caller's tenant)
    open_cases = int(
        await db.scalar(
            select(func.count(Case.id)).where(
                Case.tenant_id == principal.tenant_id,
                Case.deleted_at.is_(None),
                Case.status.in_(("open", "investigating", "remediating", "verifying")),
            )
        )
        or 0
    )
    pending_soar_rows = list(
        (
            await db.execute(
                select(SoarAction.tool_call_id).where(
                    SoarAction.tenant_id == principal.tenant_id,
                    SoarAction.status == "proposed",
                )
            )
        )
        .scalars()
        .all()
    )
    soar_tc_ids = {tc for tc in pending_soar_rows if tc}
    pending_approval_rows = list(
        (
            await db.execute(
                select(Approval.tool_call_id).where(
                    Approval.tenant_id == principal.tenant_id,
                    Approval.decision == "pending",
                )
            )
        )
        .scalars()
        .all()
    )
    extra_approvals = sum(1 for tc in pending_approval_rows if tc not in soar_tc_ids)
    pending_soar_approvals = len(pending_soar_rows) + extra_approvals

    # 2. Recent Incidents (SentinelIncidentCache with live/demo KQL fallback)
    inc_stmt = select(SentinelIncidentCache).where(
        SentinelIncidentCache.tenant_id == principal.tenant_id
    )
    if workspace_id:
        inc_stmt = inc_stmt.where(SentinelIncidentCache.workspace_id == wid)
    cached_incs = list(
        (await db.execute(inc_stmt.order_by(SentinelIncidentCache.incident_number.desc()).limit(50)))
        .scalars()
        .all()
    )

    normalized_incidents: list[dict] = []
    if cached_incs:
        for row in cached_incs:
            normalized_incidents.append({
                "workspace_id": row.workspace_id,
                "workspace_name": row.workspace_name,
                "incident_number": row.incident_number,
                "title": row.title,
                "severity": row.severity,
                "status": row.status,
                "classification": row.classification or "",
                "owner_upn": row.owner_upn or "",
                "alert_count": row.alert_count,
                "tactics": list(row.mitre_tactics_json or []),
                "techniques": list(row.mitre_techniques_json or []),
                "watchlist_tags": list(row.watchlist_tags_json or []),
                "ai_triage_score": row.ai_triage_score,
                "created_time_utc": _iso_utc(row.created_time_utc),
                "last_modified_utc": _iso_utc(row.last_modified_utc),
            })
    else:
        live_inc = await with_db(list_incidents, wid, lookback="30d", limit=50)
        for inc in live_inc.get("incidents") or []:
            sev = str(inc.get("severity") or "Medium")
            normalized_incidents.append({
                "workspace_id": inc.get("workspace_id", wid),
                "workspace_name": (resolved_ws or {}).get("display_name", wid),
                "incident_number": inc.get("incident_number"),
                "title": inc.get("title", ""),
                "severity": sev,
                "status": inc.get("status", "New"),
                "classification": inc.get("classification", ""),
                "owner_upn": inc.get("owner_upn", ""),
                "alert_count": inc.get("alert_count", 1),
                "tactics": list(inc.get("tactics") or []),
                "techniques": list(inc.get("techniques") or []),
                "watchlist_tags": list(inc.get("labels") or []),
                "ai_triage_score": 94 if inc.get("incident_number") == 4821 else (72 if sev == "Medium" else 35),
                "created_time_utc": _iso_utc(inc.get("created_time_utc")),
                "last_modified_utc": _iso_utc(inc.get("last_modified_utc")),
            })

    active_list = [
        inc for inc in normalized_incidents
        if str(inc.get("status") or "").lower() in ("new", "active")
    ]
    active_list.sort(
        key=lambda i: (
            -_SEV_RANK.get(str(i.get("severity") or "").lower(), 1),
            -int(i.get("incident_number") or 0),
        )
    )
    active_incidents_count = len(active_list)
    high_sev_count = sum(
        1 for i in active_list if str(i.get("severity") or "").lower() in ("high", "critical")
    )
    recent_incidents = active_list[:6]

    # 3. Latest 5 WarRoomRun summaries
    wr_stmt = select(WarRoomRun).where(WarRoomRun.tenant_id == principal.tenant_id)
    if workspace_id:
        wr_stmt = wr_stmt.where(WarRoomRun.workspace_id == wid)
    wr_rows = list(
        (await db.execute(wr_stmt.order_by(WarRoomRun.started_at.desc()).limit(5)))
        .scalars()
        .all()
    )
    recent_warroom_runs = [
        {
            "id": r.id,
            "workspace_id": r.workspace_id,
            "incident_number": r.incident_number,
            "seed_prompt": r.seed_prompt,
            "seed_indicators": list(r.seed_indicators_json or []),
            "status": r.status,
            "verdict": r.verdict,
            "confidence_pct": r.confidence_pct,
            "severity_recommendation": r.severity_recommendation,
            "executive_summary": r.executive_summary,
            "attack_graph_id": r.attack_graph_id,
            "started_at": _iso_utc(r.started_at),
            "completed_at": _iso_utc(r.completed_at),
        }
        for r in wr_rows
    ]

    # 4. FinOps (billable_gb_24h + zombie_tables_count), Connector Strip & Geo-IP Threats
    finops_row = (
        await db.execute(
            select(FinOpsSnapshot)
            .where(FinOpsSnapshot.tenant_id == principal.tenant_id, FinOpsSnapshot.workspace_id == wid)
            .order_by(FinOpsSnapshot.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    health_row = (
        await db.execute(
            select(ConnectorHealthRun)
            .where(ConnectorHealthRun.tenant_id == principal.tenant_id, ConnectorHealthRun.workspace_id == wid)
            .order_by(ConnectorHealthRun.checked_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    usage_kql = (
        "Usage\n"
        "| where TimeGenerated > ago(1d) and IsBillable == true\n"
        "| summarize TotalMB=sum(Quantity)"
    )
    hb_kql = (
        "Heartbeat\n"
        "| where TimeGenerated > ago(7d)\n"
        "| summarize LastSeen=max(TimeGenerated) by Computer, Category"
    )
    wl_scanners_kql = (
        "Watchlist\n"
        "| where IsDeleted == false and WatchlistAlias == \"AuthorizedScanners\""
    )
    vpc_ext_kql = (
        "AWSVPCFlow\n"
        "| where TimeGenerated > ago(7d)\n"
        "| summarize Hits=count(), Targets=make_set(DstIpAddr, 5) by SrcIpAddr\n"
        "| order by Hits desc\n"
        "| take 10"
    )
    si_ext_kql = (
        "SigninLogs\n"
        "| where TimeGenerated > ago(7d)\n"
        "| summarize Hits=count(), Failed=countif(ResultType != \"0\"), Users=make_set(UserPrincipalName, 5), "
        "Locations=make_set(Location, 3) by IPAddress"
    )
    ti_ip_kql = (
        "ThreatIntelIndicators\n"
        "| where IsActive == true and isnotempty(NetworkIP)\n"
        "| take 8"
    )
    table_freshness_kql = (
        "union isfuzzy=true\n"
        "(AWSVPCFlow | summarize LastSeen=max(TimeGenerated), Events=count() by TableName=\"AWSVPCFlow\"),\n"
        "(AWSCloudTrail | summarize LastSeen=max(TimeGenerated), Events=count() by TableName=\"AWSCloudTrail\"),\n"
        "(SigninLogs | summarize LastSeen=max(TimeGenerated), Events=count() by TableName=\"SigninLogs\"),\n"
        "(DeviceProcessEvents | summarize LastSeen=max(TimeGenerated), Events=count() by TableName=\"DeviceProcessEvents\"),\n"
        "(CommonSecurityLog | summarize LastSeen=max(TimeGenerated), Events=count() by TableName=\"CommonSecurityLog\")"
    )

    usage_res, hb_res, wl_res, vpc_res, si_res, ti_res, fresh_res = await asyncio.gather(
        with_db(execute_guarded_kql, usage_kql, workspace_id=wid, timespan="P2D", max_rows=5, purpose="24h billable GB"),
        with_db(execute_guarded_kql, hb_kql, workspace_id=wid, timespan="P7D", max_rows=30, purpose="Agent heartbeats"),
        with_db(execute_guarded_kql, wl_scanners_kql, workspace_id=wid, timespan="P30D", max_rows=50, purpose="Authorized scanners"),
        with_db(execute_guarded_kql, vpc_ext_kql, workspace_id=wid, timespan="P7D", max_rows=15, purpose="External VPC flow sources"),
        with_db(execute_guarded_kql, si_ext_kql, workspace_id=wid, timespan="P7D", max_rows=20, purpose="External sign-in IPs"),
        with_db(execute_guarded_kql, ti_ip_kql, workspace_id=wid, timespan="P90D", max_rows=10, purpose="Active TI IP indicators"),
        with_db(execute_guarded_kql, table_freshness_kql, workspace_id=wid, timespan="P7D", max_rows=10, purpose="Connector table freshness"),
    )

    if finops_row is not None and finops_row.avg_daily_gb > 0:
        billable_gb_24h = round(float(finops_row.avg_daily_gb), 2)
    else:
        u_rows = usage_res.get("rows") or []
        total_mb = float((u_rows[0] or {}).get("TotalMB") or 0.0) if u_rows else 0.0
        billable_gb_24h = round(total_mb / 1024.0, 2)

    if finops_row is not None and finops_row.zombie_tables_json is not None:
        zombie_tables_count = len(finops_row.zombie_tables_json)
    else:
        referenced = {
            t.lower()
            for r in list_demo_analytics_rules()
            for t in (r.get("tables_referenced") or [])
        }
        zombie_tables_count = sum(
            1
            for tname, meta in DEMO_TABLE_METADATA.items()
            if tname.endswith("_CL")
            and meta.get("plan") == "Analytics"
            and meta.get("is_billable")
            and float(meta.get("daily_gb") or 0.0) >= 5.0
            and tname.lower() not in referenced
        )

    # Connector strip
    now_utc = datetime.now(timezone.utc)
    fresh_by_table = {
        str(r.get("TableName") or ""): r for r in (fresh_res.get("rows") or [])
    }
    connector_specs = [
        ("AWSVPCFlow", "AWS VPC Flow Logs", 18.5, "AWS us-east-1 ENI traffic telemetry"),
        ("AWSCloudTrail", "AWS CloudTrail", 3.4, "AWS STS, IAM, S3 & Secrets Manager audit"),
        ("SigninLogs", "Microsoft Entra ID SigninLogs", 4.2, "Interactive & CLI workforce authentication"),
        ("DeviceProcessEvents", "Defender for Endpoint", 12.0, "Cross-cloud Linux & Windows process trees"),
        ("CommonSecurityLog", "Palo Alto PAN-OS (CEF)", 92.0, "Perimeter firewall (+64 GB/d DNS port-53 spike on fw-dc-01)"),
    ]
    connector_strip: list[dict] = []
    for tbl_key, label, daily_gb, desc in connector_specs:
        fr = fresh_by_table.get(tbl_key) or {}
        last_dt = to_utc_datetime(fr.get("LastSeen"))
        hrs = round(max(0.0, (now_utc - last_dt).total_seconds() / 3600.0), 1) if last_dt else None
        status = "warning" if tbl_key == "CommonSecurityLog" else ("healthy" if (hrs is None or hrs < 12.0) else "silent")
        connector_strip.append({
            "id": tbl_key,
            "name": label,
            "table_name": tbl_key,
            "status": status,
            "daily_gb": daily_gb,
            "last_seen_utc": _iso_utc(last_dt),
            "hours_since_last_event": hrs,
            "detail": desc,
        })

    # Inspect Heartbeat for silent log forwarders (e.g. CiscoASA-Branch-EU flatlined 19h ago)
    for hb in hb_res.get("rows") or []:
        comp = str(hb.get("Computer") or "")
        last_dt = to_utc_datetime(hb.get("LastSeen"))
        if not comp or last_dt is None:
            continue
        hrs_silent = round(max(0.0, (now_utc - last_dt).total_seconds() / 3600.0), 1)
        if hrs_silent >= 12.0:
            connector_strip.append({
                "id": comp,
                "name": comp,
                "table_name": "Heartbeat",
                "status": "silent",
                "daily_gb": 0.0,
                "last_seen_utc": _iso_utc(last_dt),
                "hours_since_last_event": hrs_silent,
                "detail": f"Silent warning: {hb.get('Category') or 'Log Forwarder'} flatlined {hrs_silent}h ago",
            })

    if health_row is not None and health_row.silent_sources_json:
        silent_connectors_count = len(health_row.silent_sources_json)
    else:
        silent_connectors_count = sum(1 for c in connector_strip if c["status"] == "silent")

    # Geo-IP threat aggregation across VPC flows, SigninLogs, and ThreatIntelIndicators
    scanner_ips = {
        str(r.get("SearchKey") or "").lower() for r in (wl_res.get("rows") or [])
    }
    corp_benign_prefixes = ("203.0.113.", "52.94.133.", "20.60.128.")
    threat_map: dict[str, dict] = {}

    def _ensure_geo_entry(ip_addr: str, loc_hint: str | None = None) -> dict | None:
        if not is_valid_ip(ip_addr) or is_internal_ip(ip_addr):
            return None
        if ip_addr.lower() in scanner_ips or ip_addr.startswith(corp_benign_prefixes):
            return None
        existing = threat_map.get(ip_addr)
        if existing is not None:
            return existing
        geo = resolve_ip_geo(ip_addr, country_iso2=loc_hint)
        if geo is None:
            return None
        entry = {
            "ip": ip_addr,
            "country_iso2": geo["country_iso2"],
            "country_name": geo["country_name"],
            "lat": geo["lat"],
            "lon": geo["lon"],
            "asn": geo["asn"],
            "hits": 0,
            "risk_level": "medium",
            "summary": f"External threat activity observed from {ip_addr}",
            "target_assets": [],
        }
        threat_map[ip_addr] = entry
        return entry

    for ti_r in ti_res.get("rows") or []:
        ip_v = str(ti_r.get("NetworkIP") or ti_r.get("ObservableValue") or "").strip()
        ent = _ensure_geo_entry(ip_v)
        if ent is None:
            continue
        conf = int(ti_r.get("ConfidenceScore") or 75)
        ent["risk_level"] = "critical" if conf >= 90 else ("high" if conf >= 80 else "medium")
        ent["summary"] = str(ti_r.get("Description") or ti_r.get("ThreatType") or ent["summary"])

    for vr in vpc_res.get("rows") or []:
        ip_v = str(vr.get("SrcIpAddr") or "").strip()
        ent = _ensure_geo_entry(ip_v)
        if ent is None:
            continue
        ent["hits"] += int(vr.get("Hits") or 0)
        for tgt in vr.get("Targets") or []:
            if tgt and tgt not in ent["target_assets"]:
                ent["target_assets"].append(str(tgt))

    for sr in si_res.get("rows") or []:
        ip_v = str(sr.get("IPAddress") or "").strip()
        locs = sr.get("Locations") or []
        ent = _ensure_geo_entry(ip_v, loc_hint=str(locs[0]) if locs else None)
        if ent is None:
            continue
        ent["hits"] += int(sr.get("Hits") or 0)
        if int(sr.get("Failed") or 0) >= 5:
            ent["risk_level"] = "critical"
        for u in sr.get("Users") or []:
            if u and u not in ent["target_assets"]:
                ent["target_assets"].append(str(u))
        if ip_v == "198.51.100.204":
            ent["summary"] = "Impossible travel sign-in anomaly targeting marcus@contoso.com (Incident #4819)"

    risk_weight = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    geo_threats = sorted(
        threat_map.values(),
        key=lambda g: (-risk_weight.get(str(g["risk_level"]), 1), -int(g["hits"]), str(g["ip"])),
    )[:8]

    return {
        "workspace_id": wid,
        "kpis": {
            "active_incidents": active_incidents_count,
            "high_severity_incidents": high_sev_count,
            "open_cases": open_cases,
            "pending_soar_approvals": pending_soar_approvals,
            "billable_gb_24h": billable_gb_24h,
            "zombie_tables_count": zombie_tables_count,
            "silent_connectors_count": silent_connectors_count,
            "connected_workspaces": connected_workspaces,
        },
        "geo_threats": geo_threats,
        "recent_incidents": recent_incidents,
        "recent_warroom_runs": recent_warroom_runs,
        "connector_strip": connector_strip,
    }


__all__ = ["router"]
