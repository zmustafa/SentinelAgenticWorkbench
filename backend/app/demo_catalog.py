"""SAW Demo Workspace catalog (`contoso-global-sec-ws`).

Provides clean, idempotent status/load/unload helpers for the synthetic multi-cloud
security operations demo workspace (expanded with full kill-chain fixtures in Milestone M5).
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core import jsonstore

DEMO_WORKSPACE_ID = "contoso-global-sec-ws"
DEMO_WORKSPACE_NAME = "Contoso Global Security Workspace (Demo)"

_STATE_PATH = Path(__file__).resolve().parents[1] / ".data" / "demo_workspace.json"


def all_demo_ids() -> list[str]:
    return [DEMO_WORKSPACE_ID]


def _read_state() -> dict[str, Any]:
    raw = jsonstore.read_json(_STATE_PATH, {"tenants": {}})
    return raw if isinstance(raw, dict) else {"tenants": {}}


def is_demo_loaded(tenant_id: str = "default") -> dict[str, Any]:
    """Return whether the synthetic demo workspace (`contoso-global-sec-ws`) is loaded."""
    from app.connectors import demo as conn_demo
    from app.connectors.registry import get_connector
    from app.evidence import registry as ev_reg

    tid = tenant_id or "default"
    state = _read_state()
    tenant_entry = (state.get("tenants") or {}).get(tid) or {}
    ws_loaded = bool(tenant_entry.get("loaded"))
    ev_loaded = bool(ev_reg.list_snapshots(tid, tag="demo", include_deleted=False))
    conn_loaded = any(get_connector(cid) is not None for cid in conn_demo.DEMO_CONNECTOR_IDS)

    present = {
        "workspace": ws_loaded,
        "evidence_locker": ev_loaded,
        "connectors": conn_loaded,
    }
    return {
        "loaded": any(present.values()),
        "workspace_id": DEMO_WORKSPACE_ID,
        "workspace_name": DEMO_WORKSPACE_NAME,
        "loaded_at": tenant_entry.get("loaded_at"),
        "present": present,
    }


def load_demo_workspace(tenant_id: str = "default") -> dict[str, Any]:
    """Seed the `contoso-global-sec-ws` demo workspace state, demo evidence, and demo connectors."""
    from app.connectors import demo as conn_demo
    from app.evidence import demo as ev_demo
    from app.evidence import registry as ev_reg

    tid = tenant_id or "default"
    seeded: list[str] = []
    errors: dict[str, str] = {}

    try:
        for snap in ev_reg.list_snapshots(tid, tag="demo", include_deleted=True):
            ev_reg.purge(tid, snap["id"])
        ev_demo.seed_demo(tenant_id=tid)
        seeded.append("evidence_locker")
    except Exception as exc:  # noqa: BLE001
        errors["evidence_locker"] = str(exc)[:200]

    try:
        conn_demo.seed_demo()
        seeded.append("connectors")
    except Exception as exc:  # noqa: BLE001
        errors["connectors"] = str(exc)[:200]

    now_iso = datetime.now(timezone.utc).isoformat()

    def _mark_loaded(data: dict[str, Any]) -> None:
        tenants = data.setdefault("tenants", {})
        tenants[tid] = {
            "loaded": True,
            "workspace_id": DEMO_WORKSPACE_ID,
            "workspace_name": DEMO_WORKSPACE_NAME,
            "loaded_at": now_iso,
        }

    jsonstore.mutate_json(_STATE_PATH, {"tenants": {}}, _mark_loaded)
    seeded.insert(0, "workspace")
    return {
        "workspace_id": DEMO_WORKSPACE_ID,
        "workspace_name": DEMO_WORKSPACE_NAME,
        "seeded": seeded,
        "errors": errors,
    }


def unload_demo_workspace(tenant_id: str = "default") -> dict[str, Any]:
    """Purge only synthetic demo entries for `contoso-global-sec-ws`; real data is untouched."""
    from app.connectors import demo as conn_demo
    from app.evidence import registry as ev_reg

    tid = tenant_id or "default"
    removed: dict[str, Any] = {}
    errors: dict[str, str] = {}

    try:
        snaps = ev_reg.list_snapshots(tid, tag="demo", include_deleted=True)
        purged = 0
        for s in snaps:
            if ev_reg.purge(tid, s["id"]):
                purged += 1
        removed["evidence_locker"] = purged
    except Exception as exc:  # noqa: BLE001
        errors["evidence_locker"] = str(exc)[:200]

    try:
        removed["connectors"] = conn_demo.purge_demo()
    except Exception as exc:  # noqa: BLE001
        errors["connectors"] = str(exc)[:200]

    was_loaded = False

    def _mark_unloaded(data: dict[str, Any]) -> None:
        nonlocal was_loaded
        tenants = data.setdefault("tenants", {})
        if tid in tenants:
            was_loaded = bool((tenants.pop(tid) or {}).get("loaded"))

    jsonstore.mutate_json(_STATE_PATH, {"tenants": {}}, _mark_unloaded)
    removed["workspace"] = was_loaded
    return {
        "workspace_id": DEMO_WORKSPACE_ID,
        "removed": removed,
        "errors": errors,
    }
