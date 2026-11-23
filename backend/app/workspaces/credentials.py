"""Azure Log Analytics & ARM token acquisition for Sentinel Workspace connections.

Uses :mod:`azure.identity.aio` (``AzureCliCredential``, ``ManagedIdentityCredential``,
``ClientSecretCredential``, ``CertificateCredential``) and supports Azure Lighthouse
cross-tenant delegation cleanly by authenticating against the managing home tenant
with ``additionally_allowed_tenants=["*"]``.
"""
from __future__ import annotations

import base64
import json
import os
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from azure.core.credentials import AccessToken
from azure.identity.aio import (
    AzureCliCredential,
    CertificateCredential,
    ClientSecretCredential,
    ManagedIdentityCredential,
)

# Compatibility alias for callers referencing ClientCertificateCredential by name.
ClientCertificateCredential = CertificateCredential

LOG_ANALYTICS_SCOPE = "https://api.loganalytics.io/.default"
LOG_ANALYTICS_APP_ID = "ca7f3f0b-7d91-482c-8e09-c5d840d0eac5"
ARM_SCOPE = "https://management.azure.com/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"


def normalize_raw_bearer_token(raw: str) -> str:
    """Normalize a pasted token (supports raw JWT, 'Bearer <jwt>', or az JSON output)."""
    s = (raw or "").strip()
    if not s:
        return ""
    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                cand = obj.get("accessToken") or obj.get("access_token") or obj.get("token") or obj.get("secret")
                if isinstance(cand, str) and cand.strip():
                    s = cand.strip()
        except ValueError:
            pass
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    return s.strip('"').strip("'").strip()


def inspect_jwt_claims(token: str) -> dict[str, Any]:
    """Decode non-secret metadata (aud, exp, tid, upn) from a JWT payload for diagnostics."""
    tok = normalize_raw_bearer_token(token)
    parts = tok.split(".")
    if len(parts) < 2:
        return {}
    payload_b64 = parts[1]
    pad = "=" * ((4 - len(payload_b64) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8", errors="ignore")
        claims = json.loads(decoded)
        if not isinstance(claims, dict):
            return {}
        exp_raw = claims.get("exp")
        expires_at = ""
        expired = False
        if isinstance(exp_raw, (int, float)) and exp_raw > 0:
            exp_dt = datetime.fromtimestamp(float(exp_raw), tz=timezone.utc)
            expires_at = exp_dt.isoformat()
            expired = exp_dt <= datetime.now(timezone.utc)
        return {
            "aud": str(claims.get("aud") or ""),
            "tid": str(claims.get("tid") or ""),
            "upn": str(claims.get("upn") or claims.get("unique_name") or claims.get("appid") or ""),
            "exp": int(exp_raw) if isinstance(exp_raw, (int, float)) else 0,
            "expires_at": expires_at,
            "expired": expired,
        }
    except Exception:  # noqa: BLE001
        return {}


def is_log_analytics_audience(aud: str) -> bool:
    low = (aud or "").strip().lower().rstrip("/")
    return "loganalytics.io" in low or low == LOG_ANALYTICS_APP_ID


def is_arm_audience(aud: str) -> bool:
    low = (aud or "").strip().lower().rstrip("/")
    return "management.azure.com" in low or "management.core.windows.net" in low


class _StaticBearerTokenCredential:
    """Async credential wrapper over a pre-minted bearer token."""

    def __init__(self, token: str, exp: int = 0) -> None:
        self._token = token
        self._exp = exp or int(time.time()) + 1800

    async def get_token(self, *_scopes: str, **_kwargs: Any) -> AccessToken:
        return AccessToken(self._token, self._exp)

    async def close(self) -> None:
        return None


def uses_arm_kql_proxy(ws: dict[str, Any] | None) -> bool:
    """True when KQL should execute through ARM ``.../workspaces/{ws}/api/query`` using an ARM bearer token."""
    if not ws:
        return False
    mode = str(ws.get("auth_mode") or "").strip().lower()
    if mode not in ("bearer_token", "az_cli_token"):
        return False
    la_tok = normalize_raw_bearer_token(str(ws.get("log_analytics_token") or ""))
    if la_tok:
        la_claims = inspect_jwt_claims(la_tok)
        if not la_claims.get("expired"):
            return False
    btok = normalize_raw_bearer_token(str(ws.get("bearer_token") or ""))
    if not btok:
        return False
    claims = inspect_jwt_claims(btok)
    if is_log_analytics_audience(claims.get("aud", "")):
        return False
    return bool(ws.get("subscription_id") and ws.get("resource_group") and ws.get("workspace_name"))


def build_azure_async_transport() -> Any:
    """Return AioHttpTransport when aiohttp is installed, else AsyncioRequestsTransport."""
    try:
        import aiohttp as _aiohttp  # noqa: F401
        from azure.core.pipeline.transport import AioHttpTransport

        return AioHttpTransport()
    except ImportError:
        from azure.core.pipeline.transport import AsyncioRequestsTransport

        return AsyncioRequestsTransport()


def _effective_auth_tenant(ws: dict[str, Any]) -> str:
    """Resolve the Entra tenant ID used to mint tokens.

    For Azure Lighthouse delegated customer workspaces, authenticate against the MSP's
    home ``lighthouse_managing_tenant_id`` (when provided); Azure Lighthouse projects
    that token's delegated Sentinel Reader/Responder permissions onto the customer's
    subscription and Log Analytics workspace automatically.
    """
    if ws.get("is_lighthouse") and str(ws.get("lighthouse_managing_tenant_id") or "").strip():
        return str(ws["lighthouse_managing_tenant_id"]).strip()
    return str(ws.get("azure_tenant_id") or "").strip()


def build_async_credential(ws: dict[str, Any]) -> tuple[Any | None, str | None]:
    """Construct an ``azure.identity.aio`` credential for ``ws``.

    Returns ``(credential, error)``. Caller must ``await credential.close()`` when done.
    """
    if ws is None:
        return None, "No Sentinel workspace is configured."
    mode = str(ws.get("auth_mode") or "azure_cli").strip().lower()
    if mode == "demo" or ws.get("is_demo"):
        return None, "Synthetic Demo Workspace does not mint live Azure tokens."

    tenant_id = _effective_auth_tenant(ws)

    if mode == "service_principal":
        client_id = str(ws.get("client_id") or "").strip()
        secret = str(ws.get("client_secret") or "").strip()
        cert_pem = str(ws.get("client_certificate_pem") or "").strip()
        if not tenant_id or not client_id:
            return None, "Service principal mode requires azure_tenant_id and client_id."
        if secret:
            return (
                ClientSecretCredential(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    client_secret=secret,
                    additionally_allowed_tenants=["*"],
                    transport=build_azure_async_transport(),
                ),
                None,
            )
        if cert_pem:
            return (
                CertificateCredential(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    certificate_data=cert_pem.encode("utf-8"),
                    additionally_allowed_tenants=["*"],
                    transport=build_azure_async_transport(),
                ),
                None,
            )
        return None, "Service principal mode requires client_secret or client_certificate_pem."

    if mode == "managed_identity":
        client_id = str(ws.get("client_id") or os.environ.get("AZURE_CLIENT_ID") or "").strip()
        kwargs: dict[str, Any] = {"transport": build_azure_async_transport()}
        if client_id:
            kwargs["client_id"] = client_id
        return ManagedIdentityCredential(**kwargs), None

    if mode in ("bearer_token", "az_cli_token"):
        la_tok = normalize_raw_bearer_token(str(ws.get("log_analytics_token") or ""))
        if la_tok:
            la_claims = inspect_jwt_claims(la_tok)
            if la_claims.get("expired"):
                return None, f"Log Analytics bearer token expired at {la_claims.get('expires_at')}."
            return _StaticBearerTokenCredential(la_tok, int(la_claims.get("exp") or 0)), None

        btok = normalize_raw_bearer_token(str(ws.get("bearer_token") or ""))
        if not btok:
            return None, "Bearer token mode requires a pasted bearer_token."
        claims = inspect_jwt_claims(btok)
        if claims.get("expired"):
            return None, f"Bearer token expired at {claims.get('expires_at')}. Paste a fresh token."
        return _StaticBearerTokenCredential(btok, int(claims.get("exp") or 0)), None

    if mode == "azure_cli":
        kwargs_cli: dict[str, Any] = {"additionally_allowed_tenants": ["*"]}
        if tenant_id:
            kwargs_cli["tenant_id"] = tenant_id
        return AzureCliCredential(**kwargs_cli), None

    return None, f"Unsupported workspace auth_mode '{mode}'."


async def acquire_workspace_token(ws: dict[str, Any] | None, scope: str) -> tuple[str | None, str | None]:
    """Acquire a bearer token for ``scope`` using the workspace's configured auth_mode."""
    if ws and str(ws.get("auth_mode") or "").strip().lower() in ("bearer_token", "az_cli_token"):
        la_tok = normalize_raw_bearer_token(str(ws.get("log_analytics_token") or ""))
        btok = normalize_raw_bearer_token(str(ws.get("bearer_token") or ""))
        if scope == LOG_ANALYTICS_SCOPE and la_tok:
            la_claims = inspect_jwt_claims(la_tok)
            if la_claims.get("expired"):
                return None, f"Log Analytics bearer token expired at {la_claims.get('expires_at')}."
            return la_tok, None
        if not btok:
            return None, "No bearer_token configured for this workspace."
        claims = inspect_jwt_claims(btok)
        if claims.get("expired"):
            return None, f"Bearer token expired at {claims.get('expires_at')}. Paste a fresh token."
        return btok, None

    cred, err = build_async_credential(ws or {})
    if err or cred is None:
        return None, err or "Unable to construct Azure credential."
    try:
        access_token = await cred.get_token(scope)
        if not access_token or not access_token.token:
            return None, f"Empty token returned for scope {scope}."
        return access_token.token, None
    except Exception as exc:  # noqa: BLE001
        return None, f"Azure authentication failed ({ws.get('auth_mode') if ws else 'unknown'}): {str(exc)[:300]}"
    finally:
        try:
            await cred.close()
        except Exception:  # noqa: BLE001
            pass


async def get_workspace_log_analytics_token(ws: dict[str, Any] | None) -> tuple[str | None, str | None]:
    """Acquire ``https://api.loganalytics.io/.default`` bearer token (or ARM proxy token)."""
    return await acquire_workspace_token(ws, LOG_ANALYTICS_SCOPE)


async def get_workspace_arm_token(ws: dict[str, Any] | None) -> tuple[str | None, str | None]:
    """Acquire ``https://management.azure.com/.default`` bearer token."""
    return await acquire_workspace_token(ws, ARM_SCOPE)


def _arm_host(ws: dict[str, Any]) -> str:
    cloud = str(ws.get("azure_cloud") or "AzureCloud")
    if cloud == "AzureUSGovernment":
        return "https://management.usgovcloudapi.net"
    if cloud == "AzureChinaCloud":
        return "https://management.chinacloudapi.cn"
    return "https://management.azure.com"


async def discover_workspace_metadata_via_arm(ws: dict[str, Any]) -> dict[str, Any]:
    """Resolve ``customer_id`` and ``pricing_tier`` via ARM OperationalInsights GET."""
    sub = str(ws.get("subscription_id") or "").strip()
    rg = str(ws.get("resource_group") or "").strip()
    name = str(ws.get("workspace_name") or "").strip()
    if not (sub and rg and name):
        return {}
    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        return {}
    url = (
        f"{_arm_host(ws)}/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{name}"
    )
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(
                url,
                params={"api-version": "2023-09-01"},
                headers={"Authorization": f"Bearer {token}"},
            )
        if resp.status_code != 200:
            return {}
        body = resp.json() or {}
        props = body.get("properties") or {}
        sku = (props.get("sku") or {}).get("name") or ""
        cap = props.get("sku", {}).get("capacityReservationLevel")
        tier_label = f"{cap} GB/day Commitment Tier" if cap else str(sku)
        return {
            "customer_id": str(props.get("customerId") or "").strip(),
            "pricing_tier": tier_label,
            "location": str(body.get("location") or ""),
        }
    except Exception:  # noqa: BLE001
        return {}


async def execute_arm_workspace_kql(
    ws: dict[str, Any],
    query: str,
    *,
    timespan: str = "P1D",
    timeout_s: float = 60.0,
) -> dict[str, Any]:
    """Execute a KQL query through ARM ``.../workspaces/{ws}/api/query`` using an ARM bearer token."""
    sub = str(ws.get("subscription_id") or "").strip()
    rg = str(ws.get("resource_group") or "").strip()
    name = str(ws.get("workspace_name") or "").strip()
    if not (sub and rg and name):
        return {
            "ok": False,
            "error": "ARM KQL query requires subscription_id, resource_group, and workspace_name.",
        }
    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        return {"ok": False, "error": err or "Could not obtain ARM bearer token."}

    url = (
        f"{_arm_host(ws)}/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{name}/api/query"
    )
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            resp = await client.post(
                url,
                params={"api-version": "2020-08-01"},
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Prefer": "include-statistics=true,wait=60",
                },
                json={"query": query, "timespan": timespan},
            )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"ARM Log Analytics HTTP error: {exc}"}

    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    try:
        payload = resp.json() or {}
    except ValueError:
        payload = {}

    if resp.status_code != 200:
        err_obj = payload.get("error") if isinstance(payload, dict) else {}
        if not isinstance(err_obj, dict):
            err_obj = {}
        inner = err_obj.get("innererror") if isinstance(err_obj.get("innererror"), dict) else {}
        inner2 = inner.get("innererror") if isinstance(inner.get("innererror"), dict) else {}
        parts = [
            str(err_obj.get("code") or ""),
            str(err_obj.get("message") or ""),
            str(inner.get("code") or ""),
            str(inner.get("message") or ""),
            str(inner2.get("code") or ""),
            str(inner2.get("message") or ""),
        ]
        msg = " — ".join(dict.fromkeys(p for p in parts if p)) or resp.text[:400]
        return {"ok": False, "error": msg, "status_code": resp.status_code, "execution_ms": elapsed_ms}

    tables = payload.get("Tables") or payload.get("tables") or []
    cols_out: list[dict[str, str]] = []
    rows_out: list[dict[str, Any]] = []
    scanned_bytes = 0

    if tables and isinstance(tables, list):
        primary = tables[0] or {}
        raw_cols = primary.get("Columns") or primary.get("columns") or []
        col_names: list[str] = []
        for col in raw_cols:
            if isinstance(col, dict):
                cname = str(col.get("ColumnName") or col.get("name") or "")
                ctype = str(col.get("ColumnType") or col.get("type") or col.get("DataType") or "string").lower()
            else:
                cname = str(col)
                ctype = "string"
            col_names.append(cname)
            cols_out.append({"name": cname, "type": ctype})
        for r in (primary.get("Rows") or primary.get("rows") or []):
            if isinstance(r, list):
                rows_out.append(dict(zip(col_names, r, strict=False)))

        for aux in tables[1:]:
            if not isinstance(aux, dict):
                continue
            for r in (aux.get("Rows") or aux.get("rows") or []):
                if isinstance(r, list):
                    for cell in r:
                        if isinstance(cell, str) and "bytesScanned" in cell:
                            try:
                                stat_j = json.loads(cell)
                                sb = (
                                    stat_j.get("inputDatasetStatistics", {}).get("table", {}).get("bytesScanned")
                                    or stat_j.get("bytesScanned")
                                )
                                if isinstance(sb, (int, float)) and sb > 0:
                                    scanned_bytes = max(scanned_bytes, int(sb))
                            except ValueError:
                                pass

    return {
        "ok": True,
        "columns": cols_out,
        "rows": rows_out,
        "execution_ms": elapsed_ms,
        "scanned_bytes": scanned_bytes,
    }
