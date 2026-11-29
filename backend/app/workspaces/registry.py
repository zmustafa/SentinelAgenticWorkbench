"""Runtime registry of Microsoft Sentinel Workspace connections (encrypted at rest).

Persisted to ``backend/.data/sentinel_workspaces.json`` via :mod:`app.core.jsonstore`
with Fernet encryption from :mod:`app.core.crypto` for ``client_secret`` and
``client_certificate_pem``. Supports ``azure_cli``, ``managed_identity``,
``service_principal``, and synthetic ``demo`` workspaces, plus Azure Lighthouse
cross-tenant delegation.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core import jsonstore
from app.core.crypto import decrypt, encrypt

_PATH = Path(__file__).resolve().parents[2] / ".data" / "sentinel_workspaces.json"

AUTH_MODES = (
    "azure_cli",
    "managed_identity",
    "service_principal",
    "bearer_token",
    "az_cli_token",
    "device_code_oauth",
    "demo",
)

_SECRET_FIELDS = (
    "client_secret",
    "client_certificate_pem",
    "bearer_token",
    "log_analytics_token",
    "refresh_token",
)

_DEFAULTS: dict[str, Any] = {
    "display_name": "",
    "workspace_name": "",
    "customer_id": "",
    "subscription_id": "",
    "resource_group": "",
    "azure_tenant_id": "",
    "azure_cloud": "AzureCloud",
    "auth_mode": "azure_cli",
    "is_lighthouse": False,
    "lighthouse_managing_tenant_id": "",
    "is_demo": False,
    "is_default": False,
    "disabled": False,
    "read_only": True,
    "client_id": "",
    "client_secret": "",
    "client_certificate_pem": "",
    "bearer_token": "",
    "log_analytics_token": "",
    "refresh_token": "",
    "pricing_tier": "",
    "linked_entra_connection_id": "",
    "arg_enabled": True,
    "hosted_mcp_enabled": False,
    "environment_tag": "prod",
    "clouds_summary": [],
    "status": "unknown",
    "status_detail": "",
    "last_tested": "",
    "last_schema_sync": "",
    "table_count": 0,
    "created_at": "",
    "updated_at": "",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read() -> dict[str, Any]:
    data = jsonstore.read_json(_PATH, {"workspaces": {}})
    return data if isinstance(data, dict) else {"workspaces": {}}


def _merge_defaults(ws: dict[str, Any]) -> dict[str, Any]:
    merged = dict(_DEFAULTS)
    merged.update(ws or {})
    merged["clouds_summary"] = list(merged.get("clouds_summary") or [])
    if merged.get("auth_mode") == "demo":
        merged["is_demo"] = True
    if not merged.get("display_name") and merged.get("workspace_name"):
        merged["display_name"] = merged["workspace_name"]
    return merged


def _mask(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 10:
        return "••••"
    return value[:4] + "…" + value[-4:]


def list_workspaces() -> list[dict[str, Any]]:
    """Return all configured Sentinel workspaces with decrypted secrets (internal only)."""
    data = _read()
    out: list[dict[str, Any]] = []
    for wid, raw in (data.get("workspaces") or {}).items():
        merged = _merge_defaults(raw)
        merged["id"] = wid
        for field in _SECRET_FIELDS:
            merged[field] = decrypt(merged.get(field, ""))
        out.append(merged)
    out.sort(
        key=lambda w: (
            not bool(w.get("is_default")),
            bool(w.get("is_demo")),
            str(w.get("display_name") or w.get("workspace_name") or "").lower(),
        )
    )
    return out


def get_workspace(workspace_id: str) -> dict[str, Any] | None:
    """Look up a workspace by id, workspace_name, or Log Analytics customer_id."""
    needle = (workspace_id or "").strip()
    if not needle:
        return None
    needle_low = needle.lower()
    all_ws = list_workspaces()
    for ws in all_ws:
        if ws["id"] == needle:
            return ws
    for ws in all_ws:
        if (
            str(ws.get("workspace_name") or "").lower() == needle_low
            or str(ws.get("customer_id") or "").lower() == needle_low
        ):
            return ws
    return None


def _has_usable_credentials(ws: dict[str, Any]) -> bool:
    if ws.get("status") == "error":
        return False
    if str(ws.get("auth_mode") or "") in ("bearer_token", "az_cli_token", "device_code_oauth"):
        if ws.get("refresh_token"):
            return True
        from app.workspaces.credentials import inspect_jwt_claims

        btok = str(ws.get("bearer_token") or "")
        if not btok or bool(inspect_jwt_claims(btok).get("expired")):
            return False
    return True


def get_default_workspace() -> dict[str, Any] | None:
    enabled = [w for w in list_workspaces() if not w.get("disabled")]
    if not enabled:
        return None
    for ws in enabled:
        if ws.get("is_default"):
            return ws
    for ws in enabled:
        if _has_usable_credentials(ws):
            return ws
    return enabled[0]


def resolve_workspace(workspace_id: str | None = None) -> dict[str, Any] | None:
    """Resolve explicit workspace_id (never falling through to a different workspace), or default when omitted."""
    if workspace_id:
        ws = get_workspace(workspace_id)
        if ws:
            return None if ws.get("disabled") else ws
        if workspace_id == "contoso-global-sec-ws":
            return _merge_defaults({
                "id": "contoso-global-sec-ws",
                "display_name": "Contoso Global Security (Demo)",
                "workspace_name": "contoso-global-sec-ws",
                "customer_id": "00000000-0000-4000-8000-00000000c10d",
                "subscription_id": "00000000-0000-4000-8000-00000000a1b2",
                "resource_group": "rg-contoso-secops-demo",
                "auth_mode": "demo",
                "is_demo": True,
            }) | {"id": "contoso-global-sec-ws"}
        return None
    return get_default_workspace()


def upsert_workspace(ws: dict[str, Any]) -> dict[str, Any]:
    """Create or update a Sentinel workspace connection with encrypted credentials."""
    wid = str(ws.get("id") or "").strip() or str(uuid.uuid4())
    stored_result: dict[str, Any] = {}

    def _mutate(data: dict[str, Any]) -> None:
        workspaces = data.setdefault("workspaces", {})
        existing = workspaces.get(wid, {})
        merged = _merge_defaults(existing)

        for key in _DEFAULTS:
            if key in ws and ws[key] is not None:
                merged[key] = ws[key]

        if merged.get("auth_mode") == "demo":
            merged["is_demo"] = True
        if not merged.get("display_name") and merged.get("workspace_name"):
            merged["display_name"] = merged["workspace_name"]
        if not merged.get("workspace_name") and merged.get("display_name"):
            merged["workspace_name"] = merged["display_name"]

        clear_secrets = bool(ws.get("clear_secrets"))
        from app.workspaces.credentials import inspect_jwt_claims, normalize_raw_bearer_token

        for field in _SECRET_FIELDS:
            incoming = ws.get(field)
            if clear_secrets and not incoming:
                merged[field] = ""
            elif incoming:
                cleaned = (
                    normalize_raw_bearer_token(str(incoming))
                    if field in ("bearer_token", "log_analytics_token")
                    else str(incoming)
                )
                if field == "bearer_token" and cleaned and not merged.get("azure_tenant_id"):
                    claims = inspect_jwt_claims(cleaned)
                    if claims.get("tid"):
                        merged["azure_tenant_id"] = str(claims["tid"])
                merged[field] = encrypt(cleaned)
            else:
                merged[field] = existing.get(field, "")

        if not workspaces and "is_default" not in ws:
            merged["is_default"] = True

        merged["created_at"] = existing.get("created_at") or _now()
        merged["updated_at"] = _now()
        merged.pop("id", None)
        workspaces[wid] = merged

        if merged.get("is_default"):
            for other_id, other in workspaces.items():
                if other_id != wid:
                    other["is_default"] = False

        stored_result.update(merged)

    jsonstore.mutate_json(_PATH, {"workspaces": {}}, _mutate)
    from app.workspaces.credentials import clear_workspace_token_cache

    clear_workspace_token_cache(wid)
    result = _merge_defaults(stored_result)
    result["id"] = wid
    for field in _SECRET_FIELDS:
        result[field] = decrypt(result.get(field, ""))
    return result


def delete_workspace(workspace_id: str) -> bool:
    deleted = False

    def _mutate(data: dict[str, Any]) -> None:
        nonlocal deleted
        workspaces = data.get("workspaces") or {}
        if workspace_id in workspaces:
            was_default = bool(workspaces[workspace_id].get("is_default"))
            del workspaces[workspace_id]
            deleted = True
            if was_default and workspaces:
                first_key = next(iter(workspaces))
                workspaces[first_key]["is_default"] = True

    jsonstore.mutate_json(_PATH, {"workspaces": {}}, _mutate)
    if deleted:
        from app.sentinel_mcp.schema_index import invalidate_schema_cache
        from app.workspaces.credentials import clear_workspace_token_cache

        clear_workspace_token_cache(workspace_id)
        invalidate_schema_cache(workspace_id)
    return deleted


def set_default_workspace(workspace_id: str) -> bool:
    updated = False

    def _mutate(data: dict[str, Any]) -> None:
        nonlocal updated
        workspaces = data.get("workspaces") or {}
        if workspace_id not in workspaces:
            return
        for wid, stored in workspaces.items():
            stored["is_default"] = wid == workspace_id
        updated = True

    jsonstore.mutate_json(_PATH, {"workspaces": {}}, _mutate)
    return updated


def update_workspace_status(
    workspace_id: str,
    status: str,
    detail: str = "",
    *,
    tested: bool = True,
    schema_synced: bool = False,
    table_count: int | None = None,
) -> None:
    def _mutate(data: dict[str, Any]) -> None:
        workspaces = data.get("workspaces") or {}
        if workspace_id not in workspaces:
            return
        entry = workspaces[workspace_id]
        entry["status"] = status
        entry["status_detail"] = detail
        if tested:
            entry["last_tested"] = _now()
        if schema_synced:
            entry["last_schema_sync"] = _now()
        if table_count is not None:
            entry["table_count"] = int(table_count)
        entry["updated_at"] = _now()

    jsonstore.mutate_json(_PATH, {"workspaces": {}}, _mutate)


def workspace_arm_id(ws: dict[str, Any]) -> str:
    sub = str(ws.get("subscription_id") or "").strip()
    rg = str(ws.get("resource_group") or "").strip()
    name = str(ws.get("workspace_name") or "").strip()
    if sub and rg and name:
        return (
            f"/subscriptions/{sub}/resourceGroups/{rg}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{name}"
        )
    return ""


def public_workspace(ws: dict[str, Any]) -> dict[str, Any]:
    """Safe, secret-scrubbed representation of a Sentinel workspace connection."""
    from app.workspaces.credentials import inspect_jwt_claims

    btok = str(ws.get("bearer_token") or "")
    claims = inspect_jwt_claims(btok) if btok else {}
    return {
        "id": ws["id"],
        "display_name": ws.get("display_name") or ws.get("workspace_name") or "",
        "workspace_name": ws.get("workspace_name", ""),
        "customer_id": ws.get("customer_id", ""),
        "subscription_id": ws.get("subscription_id", ""),
        "resource_group": ws.get("resource_group", ""),
        "azure_tenant_id": ws.get("azure_tenant_id", ""),
        "azure_cloud": ws.get("azure_cloud", "AzureCloud"),
        "auth_mode": ws.get("auth_mode", "azure_cli"),
        "is_lighthouse": bool(ws.get("is_lighthouse", False)),
        "lighthouse_managing_tenant_id": ws.get("lighthouse_managing_tenant_id", ""),
        "is_demo": bool(ws.get("is_demo", False)),
        "is_default": bool(ws.get("is_default", False)),
        "disabled": bool(ws.get("disabled", False)),
        "read_only": bool(ws.get("read_only", True)),
        "client_id": ws.get("client_id", ""),
        "has_client_secret": bool(ws.get("client_secret")),
        "has_client_certificate": bool(ws.get("client_certificate_pem")),
        "client_secret_hint": _mask(ws.get("client_secret", "")),
        "has_bearer_token": bool(btok),
        "has_log_analytics_token": bool(ws.get("log_analytics_token")),
        "has_refresh_token": bool(ws.get("refresh_token")),
        "bearer_token_hint": _mask(btok),
        "token_expires_at": claims.get("expires_at") or None,
        "token_expired": bool(claims.get("expired")) if btok else False,
        "token_upn": claims.get("upn") or None,
        "token_audience": claims.get("aud") or None,
        "pricing_tier": ws.get("pricing_tier", ""),
        "linked_entra_connection_id": ws.get("linked_entra_connection_id", ""),
        "arg_enabled": bool(ws.get("arg_enabled", True)),
        "hosted_mcp_enabled": bool(ws.get("hosted_mcp_enabled", False)),
        "environment_tag": str(ws.get("environment_tag") or ("demo" if ws.get("is_demo") else "prod")),
        "clouds_summary": list(ws.get("clouds_summary") or []),
        "arm_id": workspace_arm_id(ws),
        "status": ws.get("status", "unknown"),
        "status_detail": ws.get("status_detail", ""),
        "last_tested": ws.get("last_tested", ""),
        "last_schema_sync": ws.get("last_schema_sync", ""),
        "last_schema_sync_at": ws.get("last_schema_sync") or None,
        "table_count": int(ws.get("table_count") or 0),
        "created_at": ws.get("created_at", ""),
        "updated_at": ws.get("updated_at", ""),
    }


def public_workspaces() -> list[dict[str, Any]]:
    return [public_workspace(w) for w in list_workspaces()]
