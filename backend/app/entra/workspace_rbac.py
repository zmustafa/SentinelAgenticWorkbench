"""Sentinel Workspace RBAC helper & lightweight access-cache bridge for Entra investigation.

Provides:
  * Built-in Microsoft Sentinel & Log Analytics Workspace RBAC role GUID recognition.
  * Safe workspace-scoped / empty stubs replacing the former ``app.iam`` estate scanner.
  * Bounded worker-thread offload (``run_cpu`` / ``run``) for heavy dossier/workbook builds.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Callable, TypeVar

from app.entra import cache as entra_cache

log = logging.getLogger("app.entra.workspace_rbac")

T = TypeVar("T")

# Surfaces & principal resolution existence states.
SURFACE_ENTRA = "entra"
SURFACE_AZURE = "azure"
SURFACE_SENTINEL = "sentinel_workspace"

EXISTS_TRUE = "true"
EXISTS_FALSE = "false"
EXISTS_UNKNOWN = "unknown"

# Built-in Microsoft Sentinel & Log Analytics RBAC role definition GUIDs.
SENTINEL_READER_ROLE_ID = "8d289c81-5878-46d4-8554-54e1e3d8b5cb"
SENTINEL_RESPONDER_ROLE_ID = "3e150937-b8fe-4cfb-8069-0eaf05ecd056"
SENTINEL_CONTRIBUTOR_ROLE_ID = "ab8e14d6-4a74-4a29-9ba8-549422addade"
LOG_ANALYTICS_READER_ROLE_ID = "73c42c96-874c-492b-b04d-ab87d138a893"

SENTINEL_ROLE_DEFINITIONS: dict[str, dict[str, Any]] = {
    SENTINEL_READER_ROLE_ID: {
        "id": SENTINEL_READER_ROLE_ID,
        "name": "Microsoft Sentinel Reader",
        "short_name": "Sentinel Reader",
        "privileged": False,
        "can_write": False,
    },
    SENTINEL_RESPONDER_ROLE_ID: {
        "id": SENTINEL_RESPONDER_ROLE_ID,
        "name": "Microsoft Sentinel Responder",
        "short_name": "Sentinel Responder",
        "privileged": True,
        "can_write": True,
    },
    SENTINEL_CONTRIBUTOR_ROLE_ID: {
        "id": SENTINEL_CONTRIBUTOR_ROLE_ID,
        "name": "Microsoft Sentinel Contributor",
        "short_name": "Sentinel Contributor",
        "privileged": True,
        "can_write": True,
    },
    LOG_ANALYTICS_READER_ROLE_ID: {
        "id": LOG_ANALYTICS_READER_ROLE_ID,
        "name": "Log Analytics Reader",
        "short_name": "Log Analytics Reader",
        "privileged": False,
        "can_write": False,
    },
}

POWERFUL_WORKSPACE_ROLES = {
    "owner",
    "contributor",
    "user access administrator",
    "role based access control administrator",
    "security admin",
    "microsoft sentinel contributor",
    "microsoft sentinel responder",
    "sentinel contributor",
    "sentinel responder",
    "log analytics contributor",
}

_STATE_NAME = "workspace_rbac"
_CPU_SEM = asyncio.Semaphore(4)


def extract_role_guid(role_definition_id: str) -> str:
    """Extract trailing GUID from an ARM roleDefinitionId path or bare GUID."""
    raw = (role_definition_id or "").strip().rstrip("/")
    if "/" in raw:
        raw = raw.rsplit("/", 1)[-1]
    return raw.lower()


def resolve_sentinel_role(role_definition_id_or_name: str) -> dict[str, Any] | None:
    """Recognize Sentinel / Log Analytics workspace RBAC roles by GUID or display name."""
    guid = extract_role_guid(role_definition_id_or_name)
    if guid in SENTINEL_ROLE_DEFINITIONS:
        return dict(SENTINEL_ROLE_DEFINITIONS[guid])
    norm = (role_definition_id_or_name or "").strip().lower()
    for meta in SENTINEL_ROLE_DEFINITIONS.values():
        if norm in (meta["name"].lower(), meta["short_name"].lower()):
            return dict(meta)
    return None


def is_privileged_workspace_role(role_name_or_id: str) -> bool:
    meta = resolve_sentinel_role(role_name_or_id)
    if meta is not None:
        return bool(meta["privileged"])
    return (role_name_or_id or "").strip().lower() in POWERFUL_WORKSPACE_ROLES


async def run(fn: Callable[..., T], *args: Any, label: str = "", **kwargs: Any) -> T:
    """Execute CPU-bound dossier/workbook serialization off the event loop with bounded concurrency."""
    _ = label
    async with _CPU_SEM:
        return await asyncio.to_thread(fn, *args, **kwargs)


run_cpu = run


def _read_store(tenant_id: str = "default") -> dict[str, Any]:
    raw = entra_cache.read_state(tenant_id or "default", _STATE_NAME, default=None)
    return raw if isinstance(raw, dict) else {}


def cache_version(tenant_id: str = "default") -> str:
    store = _read_store(tenant_id)
    return str(store.get("generated_at") or store.get("version") or "0")


def read_directory(tenant_id: str = "default") -> dict[str, Any]:
    store = _read_store(tenant_id)
    directory = store.get("directory")
    if isinstance(directory, dict):
        directory.setdefault("groups", {})
        return directory
    return {"groups": {}}


def build_master_rows(tenant_id: str = "default") -> list[dict[str, Any]]:
    """Return cached Sentinel workspace RBAC rows if present, normalizing known role GUIDs."""
    store = _read_store(tenant_id)
    raw_rows = store.get("rows")
    if not isinstance(raw_rows, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_rows:
        if not isinstance(item, dict):
            continue
        row = dict(item)
        role_meta = resolve_sentinel_role(
            str(row.get("roleDefinitionId") or row.get("roleId") or row.get("roleName") or "")
        )
        if role_meta is not None:
            row.setdefault("roleName", role_meta["name"])
            row.setdefault("roleDefinitionGuid", role_meta["id"])
            row.setdefault("roleIsPrivileged", role_meta["privileged"])
            row.setdefault("sentinelCanWrite", role_meta["can_write"])
        out.append(row)
    return out


def compute_overview(tenant_id: str = "default") -> dict[str, Any]:
    store = _read_store(tenant_id)
    rows = build_master_rows(tenant_id)
    return {
        "generated_at": str(store.get("generated_at") or ""),
        "total_assignments": len(rows),
        "privileged_assignments": sum(1 for r in rows if r.get("roleIsPrivileged")),
    }


async def list_runs(tenant_id: str = "default", limit: int = 30) -> list[dict[str, Any]]:
    store = _read_store(tenant_id)
    runs = store.get("runs")
    if not isinstance(runs, list):
        return []
    return [r for r in runs if isinstance(r, dict)][: max(1, limit)]


def timeline_for(principal_id: str, runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    pid = (principal_id or "").strip().lower()
    if not pid or not runs:
        return []
    events: list[dict[str, Any]] = []
    for run_entry in runs:
        if not isinstance(run_entry, dict):
            continue
        for ev in run_entry.get("events") or []:
            if isinstance(ev, dict) and str(ev.get("principal_id") or "").strip().lower() == pid:
                events.append(ev)
    return events
