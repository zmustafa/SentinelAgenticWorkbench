"""Gather scoped forensic content for an Evidence Locker snapshot at capture time.

Honors the include-toggles and the scope (``workspace`` / ``case`` / ``subscription`` /
``resources`` / ``identity``). Every section is a self-contained, read-only payload. All
external reads are best-effort: a section that cannot be gathered (no connection, command
exec disabled, empty) is recorded with an explanatory note rather than failing capture.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

log = logging.getLogger("app.evidence.collector")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_rows(stdout: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(stdout or "[]")
    except (json.JSONDecodeError, TypeError):
        from app.exec.command_runner import parse_kql_rows

        return parse_kql_rows(stdout)
    if isinstance(data, dict):
        data = data.get("data") or data.get("value") or []
    return data if isinstance(data, list) else []


def _esc(v: str) -> str:
    return (v or "").replace("'", "''")


async def _scope_predicate(scope: dict[str, Any], connection: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
    """Return (ARG KQL predicate, resolved-scope-info) for workspace / case / subscription / resource / identity scopes."""
    _ = connection
    kind = str(scope.get("kind") or "workspace")
    ws_id = str(scope.get("workspace_id") or (scope.get("id") if kind == "workspace" else "") or "")
    case_id = str(scope.get("case_id") or (scope.get("id") if kind == "case" else "") or "")

    if kind == "workspace":
        return "", {"workspace_id": ws_id}
    if kind == "case":
        return "", {"case_id": case_id, "workspace_id": ws_id}
    if kind == "subscription":
        return f"subscriptionId =~ '{_esc(scope.get('id', ''))}'", {}
    if kind == "resources":
        ids = scope.get("resource_ids") or []
        if not ids:
            return "", {"error": "No resource ids."}
        joined = ", ".join(f"'{_esc(i)}'" for i in ids)
        return f"id in~ ({joined})", {}
    if kind == "identity":
        return "", {"principal_id": scope.get("id", ""), "identity": True}
    return "", {"scope_kind": kind, "scope_id": scope.get("id", "")}


async def _kql_section(scope: dict[str, Any], connection: dict[str, Any] | None) -> dict[str, Any]:
    from app.exec.command_runner import run_kql_capture

    ws_id = str(scope.get("workspace_id") or (scope.get("id") if scope.get("kind") == "workspace" else "") or "")
    kql_query = str(scope.get("kql_query") or "").strip()
    if not kql_query:
        return {
            "workspace_id": ws_id,
            "query": "",
            "row_count": 0,
            "rows": [],
            "note": "No KQL query provided in scope.",
            "captured_at": _now(),
        }
    cap = await run_kql_capture(kql_query, connection, output="json", workspace_id=ws_id or None)
    if not cap.ok:
        return {
            "workspace_id": ws_id,
            "query": kql_query,
            "row_count": 0,
            "rows": [],
            "note": f"KQL capture unavailable: {(cap.error or '')[:200]}",
            "captured_at": _now(),
        }
    rows = _parse_rows(cap.stdout)
    return {
        "workspace_id": ws_id,
        "query": kql_query,
        "row_count": len(rows),
        "rows": rows,
        "captured_at": _now(),
    }


async def _inventory_section(predicate: str, connection: dict[str, Any] | None, *, full_properties: bool) -> dict[str, Any]:
    from app.exec.command_runner import run_kql_capture

    if not predicate:
        return {"note": "No resolvable resource predicate for inventory.", "resources": []}
    proj = "id, name, type, resourceGroup, subscriptionId, location, tags"
    if full_properties:
        proj += ", properties, sku, kind"
    kql = f"Resources | where {predicate} | project {proj} | order by type asc, name asc | take 1000"
    cap = await run_kql_capture(kql, connection, output="json")
    if not cap.ok:
        return {"note": f"Inventory query failed: {(cap.error or '')[:200]}", "resources": []}
    return {"resources": _parse_rows(cap.stdout), "captured_at": _now()}


async def _changes_section(predicate: str, connection: dict[str, Any] | None, *, days: int = 14) -> dict[str, Any]:
    from app.exec.command_runner import run_kql_capture

    if not predicate:
        return {"note": "No resource predicate for changes.", "changes": []}
    kql = (
        "resourcechanges "
        "| extend ts=todatetime(properties.changeAttributes.timestamp), "
        "ct=tostring(properties.changeType), targetId=tostring(properties.targetResourceId) "
        f"| where ts > ago({int(days)}d) "
        "| project ts, ct, targetId, changes=properties.changes "
        "| order by ts desc | take 200"
    )
    cap = await run_kql_capture(kql, connection, output="json")
    if not cap.ok:
        return {"note": f"resourcechanges query unavailable: {(cap.error or '')[:160]}", "changes": []}
    return {"changes": _parse_rows(cap.stdout), "window_days": days, "captured_at": _now()}


async def _findings_section(tenant_id: str, scope: dict[str, Any]) -> dict[str, Any]:
    """Capture active Sentinel incidents and linked Case File findings for the workspace/case scope."""
    from sqlalchemy import select

    from app.core.db import SessionLocal
    from app.models import Case, SentinelIncidentCache

    ws_id = str(scope.get("workspace_id") or (scope.get("id") if scope.get("kind") == "workspace" else "") or "")
    case_id = str(scope.get("case_id") or (scope.get("id") if scope.get("kind") == "case" else "") or "")

    incidents_out: list[dict[str, Any]] = []
    case_out: dict[str, Any] | None = None
    async with SessionLocal() as db:
        if case_id:
            c = await db.get(Case, case_id)
            if c is not None and c.tenant_id == tenant_id and c.deleted_at is None:
                case_out = {
                    "id": c.id,
                    "title": c.title,
                    "status": c.status,
                    "severity": c.severity,
                    "verdict": c.verdict,
                    "workspace_id": c.workspace_id,
                    "sentinel_incident_number": c.sentinel_incident_number,
                    "mitre_tactics": c.mitre_tactics_json or [],
                    "mitre_techniques": c.mitre_techniques_json or [],
                    "iocs": c.iocs_json or [],
                }
                if not ws_id and c.workspace_id:
                    ws_id = c.workspace_id

        stmt = select(SentinelIncidentCache).where(SentinelIncidentCache.tenant_id == tenant_id)
        if ws_id:
            stmt = stmt.where(SentinelIncidentCache.workspace_id == ws_id)
        stmt = stmt.order_by(SentinelIncidentCache.last_modified_utc.desc()).limit(50)
        rows = (await db.execute(stmt)).scalars().all()
        for inc in rows:
            incidents_out.append({
                "incident_number": inc.incident_number,
                "workspace_id": inc.workspace_id,
                "title": inc.title,
                "severity": inc.severity,
                "status": inc.status,
                "ai_triage_score": inc.ai_triage_score,
                "mitre_tactics": inc.mitre_tactics_json or [],
                "mitre_techniques": inc.mitre_techniques_json or [],
            })

    return {
        "workspace_id": ws_id,
        "case": case_out,
        "incidents": incidents_out,
        "items": incidents_out,
        "captured_at": _now(),
    }


async def _metrics_section(predicate: str, connection: dict[str, Any] | None) -> dict[str, Any]:
    _ = (predicate, connection)
    from app.core.app_settings import load_settings

    if not load_settings().get("command_execution_enabled", False):
        return {"note": "Metrics capture needs command execution enabled (Admin → General).", "metrics": []}
    return {"note": "Metrics window capture is opportunistic.", "metrics": []}


async def collect_content(
    *,
    tenant_id: str,
    scope: dict[str, Any],
    included: list[str],
    connection: dict[str, Any] | None,
    full_properties: bool = True,
) -> dict[str, Any]:
    """Build the snapshot content dict for the selected sections. Never raises."""
    predicate, scope_info = await _scope_predicate(scope, connection)
    content: dict[str, Any] = {
        "_meta": {
            "scope": scope,
            "scope_info": scope_info,
            "connection_configured": connection is not None,
            "captured_at": _now(),
        }
    }
    inc = set(included)

    if "kql" in inc:
        content["kql"] = await _kql_section(scope, connection)
    if "inventory" in inc or "properties" in inc:
        content["inventory"] = await _inventory_section(
            predicate, connection, full_properties=("properties" in inc) and full_properties
        )
    if "changes" in inc:
        content["changes"] = await _changes_section(predicate, connection)
    if "findings" in inc or "incidents" in inc or "case" in inc:
        content["findings"] = await _findings_section(tenant_id, scope)
    if "metrics" in inc:
        content["metrics"] = await _metrics_section(predicate, connection)
    if "identity" in inc:
        content["identity"] = await _identity_section(tenant_id, scope)
    return content


async def _identity_section(tenant_id: str, scope: dict[str, Any]) -> dict[str, Any]:
    """Freeze an identity investigation exactly as the screen composed it."""
    principal_id = str(scope.get("id") or "")
    if not principal_id:
        return {"note": "No principal id in scope.", "principal": None, "sections": {}}
    try:
        from app.entra import investigate, snapshot as snapshot_mod

        snap = snapshot_mod.analyze(tenant_id)
        env, sections = await investigate.build_dossier(snap, tenant_id, principal_id)
        return {
            "principal": env["principal"],
            "capabilities": env["capabilities"],
            "notes": env["notes"],
            "sections": sections,
            "directory_generated_at": snap.get("generated_at", ""),
        }
    except Exception as exc:  # noqa: BLE001 - evidence collection is best-effort by design
        log.warning("evidence: identity section failed: %s", exc)
        return {
            "note": f"Identity investigation could not be captured: {exc}",
            "principal": None,
            "sections": {},
        }
