"""Gather stage — SOC source adapters that pull structured telemetry for an Insight Pack run.

Each adapter is keyed by a source id (``active_incidents``, ``ConnectorHealth``,
``FinOpsSpikes``, ``EntraPosture``) and returns a normalized bundle the reason stage
interprets:

    {
      "source": "active_incidents",
      "ok": bool,
      "note": str,
      "events": [ {time, workload, change, risk, risk_rank, category, operation,
                   actor, resource, resource_type, flags:[code], ...} ],
      "flag_codes": set[str],
      "counts": {total, critical, high, medium, low},
    }

Adapters are deterministic and read-only — they inspect local cached/synced Sentinel & Entra
snapshots and never execute arbitrary LLM-constructed cloud calls.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

log = logging.getLogger("app.insights.sources")

SOURCE_CATALOG: list[dict[str, Any]] = [
    {
        "id": "active_incidents",
        "label": "Active Sentinel Incidents",
        "icon": "🛡️",
        "description": "Open High/Medium/Critical Microsoft Sentinel incidents, MITRE tactics, and unassigned alerts.",
    },
    {
        "id": "ConnectorHealth",
        "label": "Connector Health & Silent Sources",
        "icon": "📡",
        "description": "Sentinel data connector health, EPS drops, and silent log source anomalies.",
    },
    {
        "id": "FinOpsSpikes",
        "label": "Sentinel Ingestion FinOps Spikes",
        "icon": "💰",
        "description": "Billable Log Analytics GB spikes, commitment-tier drift, and Zombie Tables.",
    },
    {
        "id": "EntraPosture",
        "label": "Entra ID Identity Posture",
        "icon": "🔐",
        "description": "Standing Tier-0 directory admins, MFA gaps, Conditional Access blind spots, and expiring app secrets.",
    },
]

_RISK_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def _rank(risk: str) -> int:
    return _RISK_RANK.get(str(risk or "low").lower(), 0)


def source_label(source_id: str) -> str:
    for s in SOURCE_CATALOG:
        if s["id"] == source_id:
            return s["label"]
    return source_id


def scope_label(scope: dict[str, Any]) -> str:
    """Human-readable label for a workspace, subscription, or tenant scope."""
    mode = (scope or {}).get("mode", "workspace")
    if mode == "tenant":
        return "the whole tenant"
    if mode == "subscription":
        return scope.get("subscription_name") or f"subscription {str(scope.get('subscription_id', ''))[:8]}…"
    names = [str(n) for n in (scope.get("workspace_names") or scope.get("workload_names") or []) if n]
    ws_ids = (
        scope.get("workspace_ids")
        or ([scope["workspace_id"]] if scope.get("workspace_id") else [])
        or scope.get("workload_ids")
        or ([scope["workload_id"]] if scope.get("workload_id") else [])
    )
    if names:
        return names[0] if len(names) == 1 else f"{names[0]} +{len(names) - 1} more"
    if ws_ids:
        return str(ws_ids[0]) if len(ws_ids) == 1 else f"{len(ws_ids)} workspace(s)"
    return "all Sentinel workspaces"


def resolve_scope_names(scope: dict[str, Any]) -> dict[str, Any]:
    """Normalize scope labels without requiring legacy workload registries."""
    if not scope:
        return {}
    out = dict(scope)
    ws_ids = (
        out.get("workspace_ids")
        or ([out["workspace_id"]] if out.get("workspace_id") else [])
        or out.get("workload_ids")
        or ([out["workload_id"]] if out.get("workload_id") else [])
    )
    if ws_ids and not out.get("workspace_names"):
        out["workspace_names"] = [str(w) for w in ws_ids]
    return out


def _workspace_filter(scope: dict[str, Any]) -> set[str] | None:
    mode = (scope or {}).get("mode", "workspace")
    if mode == "tenant":
        return None
    ws_ids = (
        scope.get("workspace_ids")
        or ([scope["workspace_id"]] if scope.get("workspace_id") else [])
        or scope.get("workload_ids")
        or ([scope["workload_id"]] if scope.get("workload_id") else [])
    )
    cleaned = {str(w).strip() for w in ws_ids if str(w).strip()}
    return cleaned or None


def _passes_risk(ev: dict[str, Any], filters: dict[str, Any]) -> bool:
    min_risk = filters.get("min_risk", "low")
    return _rank(ev.get("risk", "low")) >= _RISK_RANK.get(min_risk, 0)


def _mk(
    events: list[dict[str, Any]],
    *,
    source: str,
    ok: bool = True,
    note: str = "",
    flag_codes: set[str] | None = None,
) -> dict[str, Any]:
    events.sort(key=lambda x: (-x.get("risk_rank", 0), x.get("time", "")))
    counts = {"total": len(events), "critical": 0, "high": 0, "medium": 0, "low": 0}
    for e in events:
        r = str(e.get("risk", "low")).lower()
        if r in counts:
            counts[r] += 1
    return {
        "source": source,
        "ok": ok,
        "note": note[:300],
        "events": events,
        "flag_codes": flag_codes or set(),
        "counts": counts,
    }


def _unavailable(source: str, note: str) -> dict[str, Any]:
    return {
        "source": source,
        "ok": False,
        "note": note[:300],
        "events": [],
        "flag_codes": set(),
        "counts": {},
    }


async def gather(
    sources: list[str],
    scope: dict[str, Any],
    *,
    tenant_id: str,
    lookback_hours: int,
    filters: dict[str, Any],
    pack_id: str = "",
    on_source: Any = None,
) -> list[dict[str, Any]]:
    from app.insights import snapshots

    adapters = {
        "active_incidents": _gather_active_incidents,
        "ConnectorHealth": _gather_connector_health,
        "connector_health": _gather_connector_health,
        "FinOpsSpikes": _gather_finops_spikes,
        "finops_spikes": _gather_finops_spikes,
        "EntraPosture": _gather_entra_posture,
        "entra_posture": _gather_entra_posture,
    }
    bundles: list[dict[str, Any]] = []
    for idx, sid in enumerate(sources):
        fn = adapters.get(sid)
        if fn is None:
            bundle = {
                "source": sid,
                "ok": False,
                "note": f"Source '{sid}' is not available.",
                "events": [],
                "flag_codes": set(),
                "counts": {},
            }
        else:
            try:
                bundle = await fn(
                    scope,
                    tenant_id=tenant_id,
                    lookback_hours=lookback_hours,
                    filters=filters,
                    source_id=sid,
                )
            except Exception as exc:  # noqa: BLE001
                log.warning("Source '%s' gather failed: %s", sid, exc)
                bundle = {
                    "source": sid,
                    "ok": False,
                    "note": f"{sid} unavailable: {exc}"[:300],
                    "events": [],
                    "flag_codes": set(),
                    "counts": {},
                }
        bundles.append(bundle)
        if on_source is not None:
            try:
                on_source(idx, len(sources), bundle)
            except Exception:  # noqa: BLE001
                log.debug("on_source progress callback failed", exc_info=True)

    _apply_day_over_day(bundles, tenant_id=tenant_id, pack_id=pack_id, scope=scope, snapshots=snapshots)
    return bundles


def _apply_day_over_day(
    bundles: list[dict[str, Any]],
    *,
    tenant_id: str,
    pack_id: str,
    scope: dict[str, Any],
    snapshots: Any,
) -> None:
    if not pack_id:
        return
    prior = snapshots.load(tenant_id, pack_id, scope)
    current: dict[str, list[str]] = {}
    for b in bundles:
        if not b.get("ok"):
            continue
        src = b.get("source", "?")
        seen_before = set(prior.get(src) or [])
        ids: list[str] = []
        new_count = 0
        for e in b.get("events") or []:
            eid = str(e.get("_id") or "")
            if eid:
                ids.append(eid)
                if seen_before and eid not in seen_before:
                    e["new"] = True
                    new_count += 1
        current[src] = ids
        if seen_before and new_count:
            extra = f"{new_count} new since last run"
            b["note"] = f"{b['note']}; {extra}" if b.get("note") else extra
        b.setdefault("counts", {})["new"] = new_count
    snapshots.save(tenant_id, pack_id, scope, current)


def _candidate_workspace_ids(ws_filter: set[str] | None) -> list[str]:
    """Return configured/explicit Sentinel workspace IDs eligible for on-demand gather."""
    if ws_filter:
        return sorted(ws_filter)
    from app.workspaces.registry import public_workspaces

    return [str(w["id"]) for w in public_workspaces() if not w.get("disabled") and w.get("id")]


async def _gather_active_incidents(
    scope: dict[str, Any],
    *,
    tenant_id: str,
    lookback_hours: int,
    filters: dict[str, Any],
    source_id: str = "active_incidents",
) -> dict[str, Any]:
    from sqlalchemy import select

    from app.core.db import SessionLocal
    from app.models import SentinelIncidentCache

    ws_filter = _workspace_filter(scope)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max(1, lookback_hours))

    async with SessionLocal() as db:
        stmt = select(SentinelIncidentCache).where(
            SentinelIncidentCache.tenant_id == tenant_id,
            SentinelIncidentCache.last_modified_utc >= cutoff,
        )
        if ws_filter:
            stmt = stmt.where(SentinelIncidentCache.workspace_id.in_(ws_filter))
        stmt = stmt.order_by(SentinelIncidentCache.last_modified_utc.desc()).limit(250)
        rows = list((await db.execute(stmt)).scalars().all())
        if not rows:
            cands = _candidate_workspace_ids(ws_filter)
            if cands:
                from app.incidents.service import sync_incidents

                for wid in cands[:5]:
                    await sync_incidents(db, tenant_id=tenant_id, workspace_id=wid)
                rows = list((await db.execute(stmt)).scalars().all())

    sev_map = {"high": "high", "critical": "critical", "medium": "medium", "low": "low", "informational": "low"}
    events: list[dict[str, Any]] = []
    flag_codes: set[str] = set()
    for inc in rows:
        if str(inc.status or "").lower() == "closed":
            continue
        risk = sev_map.get(str(inc.severity or "medium").lower(), "medium")
        codes: list[str] = []
        if risk in ("critical", "high"):
            codes.append("high_severity_incident")
        if not inc.owner_upn:
            codes.append("unassigned_incident")
        tactics = ", ".join(inc.mitre_tactics_json or [])
        change_txt = f"Incident #{inc.incident_number}: {inc.title}"
        if tactics:
            change_txt += f" [{tactics}]"
        norm = {
            "time": inc.last_modified_utc.isoformat() if inc.last_modified_utc else "",
            "workload": inc.workspace_name or inc.workspace_id,
            "change": change_txt,
            "risk": risk,
            "risk_rank": _rank(risk),
            "category": "incident",
            "operation": str(inc.status or "New"),
            "actor": inc.owner_upn or "unassigned",
            "resource": f"Incident #{inc.incident_number}",
            "resource_type": "SentinelIncident",
            "_id": f"inc:{inc.workspace_id}:{inc.incident_number}",
            "flags": codes,
        }
        if _passes_risk(norm, filters):
            flag_codes.update(codes)
            events.append(norm)
    note = f"{len(events)} active Sentinel incident(s) in window"
    return _mk(events, source=source_id, note=note, flag_codes=flag_codes)


async def _gather_connector_health(
    scope: dict[str, Any],
    *,
    tenant_id: str,
    lookback_hours: int,
    filters: dict[str, Any],
    source_id: str = "ConnectorHealth",
) -> dict[str, Any]:
    _ = lookback_hours
    from sqlalchemy import select

    from app.core.db import SessionLocal
    from app.models import ConnectorHealthRun

    ws_filter = _workspace_filter(scope)
    async with SessionLocal() as db:
        stmt = select(ConnectorHealthRun).where(ConnectorHealthRun.tenant_id == tenant_id)
        if ws_filter:
            stmt = stmt.where(ConnectorHealthRun.workspace_id.in_(ws_filter))
        stmt = stmt.order_by(ConnectorHealthRun.checked_at.desc()).limit(20)
        runs = list((await db.execute(stmt)).scalars().all())
        if not runs:
            cands = _candidate_workspace_ids(ws_filter)
            if cands:
                from app.health.service import check_connector_health

                for wid in cands[:5]:
                    await check_connector_health(db, tenant_id=tenant_id, workspace_id=wid)
                runs = list((await db.execute(stmt)).scalars().all())

    if not runs:
        return _unavailable(source_id, "No Connector Health scan recorded yet.")

    seen_ws: set[str] = set()
    events: list[dict[str, Any]] = []
    flag_codes: set[str] = set()
    for r in runs:
        if r.workspace_id in seen_ws:
            continue
        seen_ws.add(r.workspace_id)
        checked_iso = r.checked_at.isoformat() if r.checked_at else ""
        for silent in r.silent_sources_json or []:
            if not isinstance(silent, dict):
                continue
            src_name = str(silent.get("table") or silent.get("name") or "LogSource")
            norm = {
                "time": checked_iso,
                "workload": r.workspace_id,
                "change": f"Silent log source detected: {src_name} ({silent.get('detail') or '0 EPS'})",
                "risk": "high",
                "risk_rank": _rank("high"),
                "category": "connector_health",
                "operation": "silent_source",
                "actor": "sentinel",
                "resource": src_name,
                "resource_type": "DataConnector",
                "_id": f"silent:{r.workspace_id}:{src_name}",
                "flags": ["silent_log_source"],
            }
            if _passes_risk(norm, filters):
                flag_codes.add("silent_log_source")
                events.append(norm)
        for conn in r.connectors_json or []:
            if not isinstance(conn, dict):
                continue
            status = str(conn.get("status") or "").lower()
            if status in ("connected", "healthy", "ok", ""):
                continue
            cname = str(conn.get("name") or conn.get("id") or "Connector")
            norm = {
                "time": checked_iso,
                "workload": r.workspace_id,
                "change": f"Connector '{cname}' status is {status}",
                "risk": "medium",
                "risk_rank": _rank("medium"),
                "category": "connector_health",
                "operation": status,
                "actor": "sentinel",
                "resource": cname,
                "resource_type": "DataConnector",
                "_id": f"conn:{r.workspace_id}:{cname}",
                "flags": ["connector_degraded"],
            }
            if _passes_risk(norm, filters):
                flag_codes.add("connector_degraded")
                events.append(norm)
    return _mk(events, source=source_id, note=f"Checked {len(seen_ws)} workspace(s)", flag_codes=flag_codes)


async def _gather_finops_spikes(
    scope: dict[str, Any],
    *,
    tenant_id: str,
    lookback_hours: int,
    filters: dict[str, Any],
    source_id: str = "FinOpsSpikes",
) -> dict[str, Any]:
    _ = lookback_hours
    from sqlalchemy import select

    from app.core.db import SessionLocal
    from app.models import FinOpsSnapshot

    ws_filter = _workspace_filter(scope)
    async with SessionLocal() as db:
        stmt = select(FinOpsSnapshot).where(FinOpsSnapshot.tenant_id == tenant_id)
        if ws_filter:
            stmt = stmt.where(FinOpsSnapshot.workspace_id.in_(ws_filter))
        stmt = stmt.order_by(FinOpsSnapshot.created_at.desc()).limit(20)
        snaps = list((await db.execute(stmt)).scalars().all())
        if not snaps:
            cands = _candidate_workspace_ids(ws_filter)
            if cands:
                from app.finops.service import analyze_finops

                for wid in cands[:5]:
                    await analyze_finops(db, tenant_id=tenant_id, workspace_id=wid)
                snaps = list((await db.execute(stmt)).scalars().all())

    if not snaps:
        return _unavailable(source_id, "No Sentinel FinOps snapshot recorded yet.")

    seen_ws: set[str] = set()
    events: list[dict[str, Any]] = []
    flag_codes: set[str] = set()
    total_savings = 0.0
    for snap in snaps:
        if snap.workspace_id in seen_ws:
            continue
        seen_ws.add(snap.workspace_id)
        total_savings += float(snap.potential_monthly_savings_usd or 0.0)
        created_iso = snap.created_at.isoformat() if snap.created_at else ""
        for sp in snap.spikes_json or []:
            if not isinstance(sp, dict):
                continue
            tname = str(sp.get("table") or "Table")
            gb = sp.get("gb") or sp.get("delta_gb") or 0
            norm = {
                "time": str(sp.get("date") or created_iso),
                "workload": snap.workspace_id,
                "change": f"Ingestion spike on {tname} ({gb} GB)",
                "risk": "high",
                "risk_rank": _rank("high"),
                "category": "finops",
                "operation": "ingestion_spike",
                "actor": "log_analytics",
                "resource": tname,
                "resource_type": "LogAnalyticsTable",
                "_id": f"spike:{snap.workspace_id}:{tname}:{sp.get('date', '')}",
                "flags": ["ingestion_spike"],
            }
            if _passes_risk(norm, filters):
                flag_codes.add("ingestion_spike")
                events.append(norm)
        for zt in snap.zombie_tables_json or []:
            if not isinstance(zt, dict):
                continue
            tname = str(zt.get("table") or "Table")
            norm = {
                "time": created_iso,
                "workload": snap.workspace_id,
                "change": f"Zombie Table '{tname}' ingesting billable data with zero Analytics Rules",
                "risk": "medium",
                "risk_rank": _rank("medium"),
                "category": "finops",
                "operation": "zombie_table",
                "actor": "log_analytics",
                "resource": tname,
                "resource_type": "LogAnalyticsTable",
                "_id": f"zombie:{snap.workspace_id}:{tname}",
                "flags": ["zombie_table"],
            }
            if _passes_risk(norm, filters):
                flag_codes.add("zombie_table")
                events.append(norm)
    note = f"~${total_savings:,.0f}/mo potential savings" if total_savings else ""
    return _mk(events, source=source_id, note=note, flag_codes=flag_codes)


async def _gather_entra_posture(
    scope: dict[str, Any],
    *,
    tenant_id: str,
    lookback_hours: int,
    filters: dict[str, Any],
    source_id: str = "EntraPosture",
) -> dict[str, Any]:
    _ = lookback_hours
    from app.demo_catalog import DEMO_WORKSPACE_ID, is_demo_loaded
    from app.entra import demo as entra_demo, snapshot as entra_snapshot

    snap = entra_snapshot.analyze(tenant_id)
    generated_at = str(snap.get("generated_at") or "")
    if not generated_at and entra_demo.is_seeded():
        ws_filt = _workspace_filter(scope)
        if ws_filt == {DEMO_WORKSPACE_ID} or is_demo_loaded(tenant_id).get("loaded"):
            snap = entra_snapshot.analyze(entra_demo.DEMO_TENANT)
            generated_at = str(snap.get("generated_at") or "")
    if not generated_at:
        return _unavailable(source_id, "No Entra ID posture snapshot collected yet.")

    analysis = snap.get("_analysis") or {}
    findings = analysis.get("findings") or []
    sev_map = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}

    events: list[dict[str, Any]] = []
    flag_codes: set[str] = set()
    for f in findings[:250]:
        if not isinstance(f, dict):
            continue
        sev = sev_map.get(str(f.get("severity") or "medium").lower(), "medium")
        sig_id = str(f.get("signal_id") or "").lower()
        codes: list[str] = []
        if "mfa" in sig_id:
            codes.append("mfa_gap")
        if "tier0" in sig_id or "standing" in sig_id:
            codes.append("tier0_standing_admin")
        if sig_id.startswith("ca"):
            codes.append("ca_exclusion_gap")
        if "secret" in sig_id or "cert" in sig_id or "cred" in sig_id:
            codes.append("cred_expiring")
        if "pim" in sig_id or "activation" in sig_id:
            codes.append("pim_unjustified_activation")
        norm = {
            "time": generated_at,
            "workload": "Entra ID",
            "change": f"{f.get('title') or sig_id}: {f.get('object_name') or f.get('object_id') or ''}".strip(": "),
            "risk": sev,
            "risk_rank": _rank(sev),
            "category": str(f.get("domain") or "identity"),
            "operation": sig_id or "posture_finding",
            "actor": str(f.get("object_name") or "directory"),
            "resource": str(f.get("object_name") or f.get("object_id") or "Entra object"),
            "resource_type": str(f.get("object_type") or "DirectoryObject"),
            "_id": f"entra:{f.get('id') or sig_id}:{f.get('object_id') or ''}",
            "flags": codes,
        }
        if _passes_risk(norm, filters):
            flag_codes.update(codes)
            events.append(norm)
    score = (analysis.get("score") or {}).get("overall")
    note = f"Entra posture score {score}/100" if score is not None else f"Snapshot {generated_at[:19]}"
    return _mk(events, source=source_id, note=note, flag_codes=flag_codes)
