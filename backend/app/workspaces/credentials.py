"""Azure Log Analytics & ARM token acquisition for Sentinel Workspace connections.

Uses :mod:`azure.identity.aio` (``AzureCliCredential``, ``ManagedIdentityCredential``,
``ClientSecretCredential``, ``CertificateCredential``) and supports Azure Lighthouse
cross-tenant delegation cleanly by authenticating against the managing home tenant
with ``additionally_allowed_tenants=["*"]``.
"""
from __future__ import annotations

import os
from typing import Any

from azure.identity.aio import (
    AzureCliCredential,
    CertificateCredential,
    ClientSecretCredential,
    ManagedIdentityCredential,
)

# Compatibility alias for callers referencing ClientCertificateCredential by name.
ClientCertificateCredential = CertificateCredential

LOG_ANALYTICS_SCOPE = "https://api.loganalytics.io/.default"
ARM_SCOPE = "https://management.azure.com/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"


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

    if mode == "azure_cli":
        kwargs_cli: dict[str, Any] = {"additionally_allowed_tenants": ["*"]}
        if tenant_id:
            kwargs_cli["tenant_id"] = tenant_id
        return AzureCliCredential(**kwargs_cli), None

    return None, f"Unsupported workspace auth_mode '{mode}'."


async def acquire_workspace_token(ws: dict[str, Any] | None, scope: str) -> tuple[str | None, str | None]:
    """Acquire a bearer token for ``scope`` using the workspace's configured auth_mode."""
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
    """Acquire ``https://api.loganalytics.io/.default`` bearer token."""
    return await acquire_workspace_token(ws, LOG_ANALYTICS_SCOPE)


async def get_workspace_arm_token(ws: dict[str, Any] | None) -> tuple[str | None, str | None]:
    """Acquire ``https://management.azure.com/.default`` bearer token."""
    return await acquire_workspace_token(ws, ARM_SCOPE)
