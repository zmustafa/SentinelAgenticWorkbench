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
from urllib.parse import urlsplit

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


def _extract_audience_host(aud: str) -> str:
    low = (aud or "").strip().lower().rstrip("/")
    if not low:
        return ""
    parsed = urlsplit(low if "://" in low else f"https://{low}")
    return (parsed.hostname or "").lower()


def is_log_analytics_audience(aud: str) -> bool:
    low = (aud or "").strip().lower().rstrip("/")
    if low == LOG_ANALYTICS_APP_ID:
        return True
    host = _extract_audience_host(low)
    return host == "loganalytics.io" or host.endswith(".loganalytics.io")


def is_arm_audience(aud: str) -> bool:
    host = _extract_audience_host(aud)
    return host in ("management.azure.com", "management.core.windows.net")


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
    if mode not in ("bearer_token", "az_cli_token", "device_code_oauth"):
        return False
    la_tok = normalize_raw_bearer_token(str(ws.get("log_analytics_token") or ""))
    if la_tok:
        la_claims = inspect_jwt_claims(la_tok)
        if not la_claims.get("expired"):
            return False
    btok = normalize_raw_bearer_token(str(ws.get("bearer_token") or ""))
    if not btok and not ws.get("refresh_token"):
        return False
    if btok:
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


# In-memory OAuth token cache for SPN / Managed Identity / Azure CLI workspace credentials:
# (ws_id, auth_mode, tenant_id, client_id, scope) -> (access_token, expires_on_epoch)
_OAUTH_TOKEN_CACHE: dict[tuple[str, str, str, str, str], tuple[str, float]] = {}


def clear_workspace_token_cache(workspace_id: str | None = None) -> None:
    if workspace_id is None:
        _OAUTH_TOKEN_CACHE.clear()
        return
    stale_keys = [k for k in _OAUTH_TOKEN_CACHE if k[0] == workspace_id]
    for k in stale_keys:
        _OAUTH_TOKEN_CACHE.pop(k, None)


AZURE_PUBLIC_CLI_APP_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"


def _login_host(cloud: str = "AzureCloud") -> str:
    if cloud == "AzureUSGovernment":
        return "https://login.microsoftonline.us"
    if cloud == "AzureChinaCloud":
        return "https://login.chinacloudapi.cn"
    return "https://login.microsoftonline.com"


async def start_device_code_oauth(
    tenant_id: str = "organizations",
    azure_cloud: str = "AzureCloud",
) -> dict[str, Any]:
    """Initiate a delegated Entra Device-Code OAuth flow for seamless token refresh."""
    from app.core.http_pool import shared_async_client

    tid = (tenant_id or "").strip() or "organizations"
    url = f"{_login_host(azure_cloud)}/{tid}/oauth2/v2.0/devicecode"
    arm_scope = "https://management.azure.com/.default offline_access"
    async with shared_async_client(timeout=15.0, caller_httpx=httpx) as client:
        resp = await client.post(
            url,
            data={"client_id": AZURE_PUBLIC_CLI_APP_ID, "scope": arm_scope},
        )
    if resp.status_code != 200:
        return {"ok": False, "error": f"Entra device-code initiation failed ({resp.status_code}): {resp.text[:240]}"}
    body = resp.json() or {}
    return {
        "ok": True,
        "user_code": body.get("user_code"),
        "device_code": body.get("device_code"),
        "verification_uri": body.get("verification_uri") or "https://microsoft.com/devicelogin",
        "expires_in": int(body.get("expires_in") or 900),
        "interval": int(body.get("interval") or 5),
        "message": body.get("message") or "",
    }


async def poll_device_code_oauth(
    device_code: str,
    tenant_id: str = "organizations",
    azure_cloud: str = "AzureCloud",
) -> dict[str, Any]:
    """Poll Entra OAuth token endpoint once for a pending Device-Code authorization."""
    from app.core.http_pool import shared_async_client

    tid = (tenant_id or "").strip() or "organizations"
    url = f"{_login_host(azure_cloud)}/{tid}/oauth2/v2.0/token"
    async with shared_async_client(timeout=15.0, caller_httpx=httpx) as client:
        resp = await client.post(
            url,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": AZURE_PUBLIC_CLI_APP_ID,
                "device_code": device_code,
            },
        )
    body = resp.json() if resp.content else {}
    if resp.status_code == 200 and body.get("access_token"):
        return {
            "ok": True,
            "status": "authorized",
            "access_token": str(body["access_token"]),
            "refresh_token": str(body.get("refresh_token") or ""),
            "expires_in": int(body.get("expires_in") or 3600),
        }
    err_code = str(body.get("error") or "unknown_error")
    if err_code in ("authorization_pending", "slow_down"):
        return {"ok": True, "status": "pending", "error": err_code}
    return {"ok": False, "status": "failed", "error": str(body.get("error_description") or err_code)[:260]}


async def _refresh_delegated_token(ws: dict[str, Any], scope: str) -> tuple[str | None, str | None]:
    """Exchange encrypted `refresh_token` for a fresh access token and persist silently."""
    from app.core.http_pool import shared_async_client
    from app.workspaces.registry import upsert_workspace

    rtok = str(ws.get("refresh_token") or "").strip()
    if not rtok:
        return None, "No refresh_token stored for workspace."
    tid = _effective_auth_tenant(ws) or "organizations"
    cloud = str(ws.get("azure_cloud") or "AzureCloud")
    url = f"{_login_host(cloud)}/{tid}/oauth2/v2.0/token"
    try:
        async with shared_async_client(timeout=15.0, caller_httpx=httpx) as client:
            resp = await client.post(
                url,
                data={
                    "grant_type": "refresh_token",
                    "client_id": str(ws.get("client_id") or AZURE_PUBLIC_CLI_APP_ID),
                    "refresh_token": rtok,
                    "scope": f"{scope} offline_access",
                },
            )
        if resp.status_code != 200:
            return None, f"OAuth refresh_token renewal failed ({resp.status_code})."
        body = resp.json() or {}
        new_access = str(body.get("access_token") or "").strip()
        new_refresh = str(body.get("refresh_token") or rtok).strip()
        if not new_access:
            return None, "Empty access_token returned during OAuth refresh."
        if ws.get("id"):
            patch: dict[str, Any] = {"id": ws["id"], "refresh_token": new_refresh}
            if scope == LOG_ANALYTICS_SCOPE:
                patch["log_analytics_token"] = new_access
            else:
                patch["bearer_token"] = new_access
            upsert_workspace(patch)
        return new_access, None
    except Exception as exc:  # noqa: BLE001
        return None, f"OAuth token refresh error: {str(exc)[:200]}"


async def acquire_workspace_token(ws: dict[str, Any] | None, scope: str) -> tuple[str | None, str | None]:
    """Acquire a bearer token for ``scope`` using the workspace's configured auth_mode."""
    mode = str((ws or {}).get("auth_mode") or "").strip().lower()
    if ws and mode in ("bearer_token", "az_cli_token", "device_code_oauth"):
        la_tok = normalize_raw_bearer_token(str(ws.get("log_analytics_token") or ""))
        btok = normalize_raw_bearer_token(str(ws.get("bearer_token") or ""))
        if scope == LOG_ANALYTICS_SCOPE and la_tok:
            la_claims = inspect_jwt_claims(la_tok)
            if not la_claims.get("expired"):
                return la_tok, None
        if btok and (scope != LOG_ANALYTICS_SCOPE or uses_arm_kql_proxy(ws)):
            claims = inspect_jwt_claims(btok)
            if not claims.get("expired"):
                return btok, None
        if ws.get("refresh_token"):
            target_scope = ARM_SCOPE if (scope != LOG_ANALYTICS_SCOPE or uses_arm_kql_proxy(ws)) else LOG_ANALYTICS_SCOPE
            refreshed, r_err = await _refresh_delegated_token(ws, target_scope)
            if refreshed and not r_err:
                return refreshed, None
        if scope == LOG_ANALYTICS_SCOPE and la_tok:
            la_claims = inspect_jwt_claims(la_tok)
            if la_claims.get("expired"):
                return None, f"Log Analytics bearer token expired at {la_claims.get('expires_at')}."
            return la_tok, None
        if not btok:
            return None, "No bearer_token configured for this workspace."
        claims = inspect_jwt_claims(btok)
        if claims.get("expired"):
            return None, f"Bearer token expired at {claims.get('expires_at')}. Paste a fresh token or authorize Device-Code OAuth."
        return btok, None

    cache_key = (
        str((ws or {}).get("id") or ""),
        mode,
        str((ws or {}).get("azure_tenant_id") or ""),
        str((ws or {}).get("client_id") or ""),
        scope,
    )
    now_epoch = time.time()
    cached_entry = _OAUTH_TOKEN_CACHE.get(cache_key)
    if cached_entry is not None and cached_entry[1] - 120.0 > now_epoch:
        return cached_entry[0], None

    cred, err = build_async_credential(ws or {})
    if err or cred is None:
        return None, err or "Unable to construct Azure credential."
    try:
        access_token = await cred.get_token(scope)
        if not access_token or not access_token.token:
            return None, f"Empty token returned for scope {scope}."
        exp_epoch = float(getattr(access_token, "expires_on", 0) or (now_epoch + 1800.0))
        if exp_epoch - 120.0 > now_epoch:
            _OAUTH_TOKEN_CACHE[cache_key] = (access_token.token, exp_epoch)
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
    from app.core.http_pool import shared_async_client

    try:
        async with shared_async_client(timeout=20.0, caller_httpx=httpx) as client:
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
    use_search_api: bool = False,
) -> dict[str, Any]:
    """Execute a KQL query through ARM ``.../workspaces/{ws}/api/query`` (or ``/api/search`` for Basic Logs)."""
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

    base_ws_url = (
        f"{_arm_host(ws)}/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{name}"
    )
    from app.core.http_pool import shared_async_client

    async def _post_arm_kql( client: httpx.AsyncClient, search_mode: bool ) -> httpx.Response:
        endpoint = f"{base_ws_url}/api/search" if search_mode else f"{base_ws_url}/api/query"
        api_ver = "2017-01-01-preview" if search_mode else "2020-08-01"
        return await client.post(
            endpoint,
            params={"api-version": api_ver},
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Prefer": "include-statistics=true,ai.include-statistics=true,wait=60",
            },
            json={"query": query, "timespan": timespan},
        )

    started = time.perf_counter()
    used_search = bool(use_search_api)
    try:
        async with shared_async_client(timeout=timeout_s, caller_httpx=httpx) as client:
            resp = await _post_arm_kql(client, used_search)
            if (
                not used_search
                and resp.status_code == 400
                and ("Basic Logs" in resp.text or "UnsupportedApiQueryValidationError" in resp.text)
            ):
                used_search = True
                resp = await _post_arm_kql(client, True)
    except Exception as exc:  # noqa: BLE001
        detail = str(exc).strip()
        err_msg = (
            f"ARM Log Analytics {type(exc).__name__}: {detail}"
            if detail
            else f"ARM Log Analytics {type(exc).__name__}: query timed out after {timeout_s:.0f}s"
        )
        return {"ok": False, "error": err_msg}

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
        if used_search and any(op in query.lower() for op in ("summarize", "order by", "| top ", "| join ")):
            msg += (
                "\nHint: Azure Basic Logs tables (/api/search) only support row-level operators: "
                "where, extend, project, project-away, project-rename, project-keep, parse, and take/limit "
                "(summarize, order by, top, join, and union are not supported on Basic Logs — fetch filtered rows with `| project ... | take 200` and aggregate in memory)."
            )
        return {"ok": False, "error": msg, "status_code": resp.status_code, "execution_ms": elapsed_ms}

    tables = payload.get("Tables") or payload.get("tables") or []
    cols_out: list[dict[str, str]] = []
    rows_out: list[dict[str, Any]] = []
    scanned_bytes = 0
    scanned_rows = 0

    def _extract_kusto_stats(obj: Any) -> tuple[int, int]:
        if isinstance(obj, str):
            if not any(
                k in obj
                for k in (
                    "bytesScanned",
                    "scannedBytes",
                    "scanned_values_size",
                    "scannedValuesSize",
                    "table_size",
                    "tableSize",
                    "input_dataset_statistics",
                    "inputDatasetStatistics",
                )
            ):
                return 0, 0
            try:
                obj = json.loads(obj)
            except ValueError:
                return 0, 0
        if isinstance(obj, dict):
            direct_b = 0
            for k in (
                "bytesScanned",
                "scannedBytes",
                "scanned_values_size",
                "scannedValuesSize",
                "table_size",
                "tableSize",
            ):
                v = obj.get(k)
                if isinstance(v, (int, float)) and v > 0:
                    direct_b = max(direct_b, int(v))
            direct_r = 0
            rows_block = obj.get("rows")
            if isinstance(rows_block, dict) and isinstance(rows_block.get("scanned"), (int, float)):
                direct_r = max(direct_r, int(rows_block["scanned"]))
            for rk in ("scannedRows", "scanned_rows"):
                rv = obj.get(rk)
                if isinstance(rv, (int, float)) and rv > 0:
                    direct_r = max(direct_r, int(rv))
            for sub_v in obj.values():
                if isinstance(sub_v, (dict, list, str)):
                    sb, sr = _extract_kusto_stats(sub_v)
                    direct_b = max(direct_b, sb)
                    direct_r = max(direct_r, sr)
            return direct_b, direct_r
        if isinstance(obj, list):
            best_b = 0
            best_r = 0
            for it in obj:
                sb, sr = _extract_kusto_stats(it)
                best_b = max(best_b, sb)
                best_r = max(best_r, sr)
            return best_b, best_r
        return 0, 0

    if isinstance(payload.get("statistics"), (dict, str)):
        sb, sr = _extract_kusto_stats(payload["statistics"])
        scanned_bytes = max(scanned_bytes, sb)
        scanned_rows = max(scanned_rows, sr)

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
            if isinstance(aux, dict):
                sb, sr = _extract_kusto_stats(aux.get("Rows") or aux.get("rows") or [])
                scanned_bytes = max(scanned_bytes, sb)
                scanned_rows = max(scanned_rows, sr)

    return {
        "ok": True,
        "columns": cols_out,
        "rows": rows_out,
        "execution_ms": elapsed_ms,
        "scanned_bytes": scanned_bytes,
        "scanned_rows": scanned_rows,
    }
