"""REST endpoints for Microsoft Sentinel Workspaces & BYO Threat Intelligence providers."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.models import AuditLog, SentinelIncidentCache, WorkspaceTableSchema
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import sync_workspace_schema
from app.sentinel_mcp.threat_intel import test_ti_provider
from app.workspaces.credentials import (
    get_workspace_arm_token,
    get_workspace_log_analytics_token,
    inspect_jwt_claims,
    normalize_raw_bearer_token,
)
from app.workspaces.registry import (
    AUTH_MODES,
    delete_workspace,
    get_workspace,
    public_workspace,
    public_workspaces,
    set_default_workspace,
    update_workspace_status,
    upsert_workspace,
)
from app.workspaces.ti_registry import (
    TI_PROVIDER_TYPES,
    get_ti_provider,
    public_ti_provider,
    public_ti_providers,
    upsert_ti_provider,
)

router = APIRouter(tags=["workspaces"])

require_conn_read = require_permission("connections.read")
require_conn_manage = require_permission("connections.manage")
require_ti_manage = require_permission("ti.manage")


class WorkspaceUpsertIn(BaseModel):
    id: str | None = None
    display_name: str | None = None
    workspace_name: str = ""
    customer_id: str = ""
    subscription_id: str = ""
    resource_group: str = ""
    azure_tenant_id: str = ""
    azure_cloud: Literal["AzureCloud", "AzureUSGovernment", "AzureChinaCloud"] = "AzureCloud"
    auth_mode: str = "azure_cli"
    is_lighthouse: bool = False
    lighthouse_managing_tenant_id: str = ""
    is_demo: bool | None = None
    is_default: bool | None = None
    disabled: bool | None = None
    read_only: bool | None = None
    client_id: str | None = None
    client_secret: str | None = None
    client_certificate_pem: str | None = None
    bearer_token: str | None = None
    log_analytics_token: str | None = None
    pricing_tier: str | None = None
    clear_secrets: bool = False
    linked_entra_connection_id: str | None = None
    arg_enabled: bool = True
    hosted_mcp_enabled: bool = False
    environment_tag: str | None = None
    clouds_summary: list[str] = Field(default_factory=list)


class TiProviderUpdateIn(BaseModel):
    provider_type: str | None = None
    enabled: bool | None = None
    api_key: str | None = None
    clear_api_key: bool = False
    base_url: str | None = None
    tier: str | None = None
    rate_limit_per_min: int | None = None
    rate_limit_rpm: int | None = None
    ttl_seconds: int | None = None
    cache_ttl_seconds: int | None = None


class TiProvidersBatchIn(BaseModel):
    providers: list[TiProviderUpdateIn] | None = None
    provider_type: str | None = None
    enabled: bool | None = None
    api_key: str | None = None
    clear_api_key: bool = False
    base_url: str | None = None
    tier: str | None = None
    rate_limit_per_min: int | None = None
    rate_limit_rpm: int | None = None
    ttl_seconds: int | None = None
    cache_ttl_seconds: int | None = None


class WorkspaceRefreshTokenIn(BaseModel):
    bearer_token: str
    log_analytics_token: str | None = None


def _compute_token_minutes_remaining(expires_at: Any) -> int | None:
    if not expires_at or not str(expires_at).strip():
        return None
    s = str(expires_at).strip().replace("Z", "+00:00")
    try:
        exp_dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if exp_dt.tzinfo is None:
        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    delta_sec = (exp_dt.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds()
    if delta_sec <= 0:
        return 0
    return max(1, int(delta_sec // 60))


def _enrich_public_workspace(pub: dict[str, Any]) -> dict[str, Any]:
    enriched = dict(pub)
    enriched["token_minutes_remaining"] = _compute_token_minutes_remaining(
        enriched.get("token_expires_at")
    )
    return enriched


def _enrich_public_workspaces() -> list[dict[str, Any]]:
    return [_enrich_public_workspace(w) for w in public_workspaces()]


def _validate_jwt_token(raw_token: str, field_label: str = "bearer_token") -> tuple[str, dict[str, Any]]:
    cleaned = normalize_raw_bearer_token(raw_token)
    if not cleaned:
        raise HTTPException(status_code=400, detail=f"{field_label} must not be empty.")
    if len(cleaned.split(".")) < 3:
        raise HTTPException(
            status_code=400,
            detail=f"Malformed {field_label}: expected a three-part JWT token.",
        )
    claims = inspect_jwt_claims(cleaned)
    if not claims or not claims.get("exp"):
        raise HTTPException(
            status_code=400,
            detail=f"Malformed {field_label}: unable to decode valid JWT payload/exp claim.",
        )
    if claims.get("expired"):
        raise HTTPException(
            status_code=400,
            detail=f"{field_label} is already expired ({claims.get('expires_at')}).",
        )
    return cleaned, claims


@router.get("/workspaces")
async def list_workspaces_endpoint(_: Principal = Depends(require_conn_read)) -> dict[str, Any]:
    return {
        "workspaces": _enrich_public_workspaces(),
        "auth_modes": list(AUTH_MODES),
    }


@router.get("/workspaces/{workspace_id}")
async def get_workspace_endpoint(
    workspace_id: str,
    _: Principal = Depends(require_conn_read),
) -> dict[str, Any]:
    ws = get_workspace(workspace_id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Sentinel workspace not found.")
    return {"workspace": _enrich_public_workspace(public_workspace(ws))}


async def _save_workspace(
    payload: WorkspaceUpsertIn,
    principal: Principal,
    db: AsyncSession,
    explicit_id: str | None = None,
) -> dict[str, Any]:
    if payload.auth_mode not in AUTH_MODES:
        raise HTTPException(status_code=400, detail=f"Unknown auth_mode '{payload.auth_mode}'.")
    data = payload.model_dump(exclude_none=True)
    if explicit_id:
        data["id"] = explicit_id
    saved = upsert_workspace(data)
    if not saved.get("is_demo") and (not saved.get("customer_id") or not saved.get("pricing_tier")):
        from app.workspaces.credentials import discover_workspace_metadata_via_arm

        discovered = await discover_workspace_metadata_via_arm(saved)
        if discovered:
            patch: dict[str, Any] = {"id": saved["id"]}
            if discovered.get("customer_id") and not saved.get("customer_id"):
                patch["customer_id"] = discovered["customer_id"]
            if discovered.get("pricing_tier"):
                patch["pricing_tier"] = discovered["pricing_tier"]
            if len(patch) > 1:
                saved = upsert_workspace(patch)
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="workspace.upsert",
            target=saved["id"],
            metadata_json={
                "workspace_name": saved.get("workspace_name"),
                "auth_mode": saved.get("auth_mode"),
                "is_lighthouse": saved.get("is_lighthouse"),
            },
        )
    )
    await db.commit()
    pub_ws = _enrich_public_workspace(public_workspace(saved))
    return {"ok": True, "workspace": pub_ws, **pub_ws}


@router.post("/workspaces")
async def create_workspace_endpoint(
    payload: WorkspaceUpsertIn,
    principal: Principal = Depends(require_conn_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _save_workspace(payload, principal, db)


@router.put("/workspaces")
async def upsert_workspace_root_endpoint(
    payload: WorkspaceUpsertIn,
    principal: Principal = Depends(require_conn_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _save_workspace(payload, principal, db)


@router.put("/workspaces/{workspace_id}")
async def update_workspace_endpoint(
    workspace_id: str,
    payload: WorkspaceUpsertIn,
    principal: Principal = Depends(require_conn_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _save_workspace(payload, principal, db, explicit_id=workspace_id)


@router.delete("/workspaces/{workspace_id}")
async def delete_workspace_endpoint(
    workspace_id: str,
    principal: Principal = Depends(require_conn_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    import asyncio

    from app.demo_catalog import (
        DEMO_WORKSPACE_ID,
        purge_demo_db_records_async,
        unload_demo_workspace,
    )

    if workspace_id == DEMO_WORKSPACE_ID:
        tenant_id = principal.tenant_id or "default"
        result = await asyncio.to_thread(unload_demo_workspace, tenant_id, skip_db=True)
        if not result["removed"].get("workspace_registry") and not result["removed"].get("workspace"):
            raise HTTPException(status_code=404, detail="Sentinel workspace not found.")
        await purge_demo_db_records_async(
            db,
            tenant_id,
            extra_evidence_ids=result.get("purged_evidence_ids"),
        )
        db.add(
            AuditLog(
                tenant_id=principal.tenant_id,
                actor_id=principal.subject,
                action="workspace.delete",
                target=workspace_id,
            )
        )
        await db.commit()
        return {"ok": True}

    if not delete_workspace(workspace_id):
        raise HTTPException(status_code=404, detail="Sentinel workspace not found.")
    await db.execute(
        delete(WorkspaceTableSchema).where(WorkspaceTableSchema.workspace_id == workspace_id)
    )
    await db.execute(
        delete(SentinelIncidentCache).where(SentinelIncidentCache.workspace_id == workspace_id)
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="workspace.delete",
            target=workspace_id,
        )
    )
    await db.commit()
    return {"ok": True}


@router.post("/workspaces/{workspace_id}/default")
async def set_default_workspace_endpoint(
    workspace_id: str,
    _: Principal = Depends(require_conn_manage),
) -> dict[str, Any]:
    if not set_default_workspace(workspace_id):
        raise HTTPException(status_code=404, detail="Sentinel workspace not found.")
    return {"ok": True, "workspaces": _enrich_public_workspaces()}


@router.post("/workspaces/{workspace_id}/refresh-token")
async def refresh_workspace_token_endpoint(
    workspace_id: str,
    payload: WorkspaceRefreshTokenIn,
    principal: Principal = Depends(require_conn_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = get_workspace(workspace_id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Sentinel workspace not found.")

    cleaned_btok, _claims = _validate_jwt_token(payload.bearer_token, "bearer_token")
    patch: dict[str, Any] = {
        "id": ws["id"],
        "bearer_token": cleaned_btok,
    }
    if payload.log_analytics_token is not None and payload.log_analytics_token.strip():
        cleaned_la, _la_claims = _validate_jwt_token(
            payload.log_analytics_token,
            "log_analytics_token",
        )
        patch["log_analytics_token"] = cleaned_la

    upsert_workspace(patch)
    update_workspace_status(ws["id"], "ok", "Bearer token refreshed", tested=True)
    refreshed = get_workspace(ws["id"]) or ws
    pub_ws = _enrich_public_workspace(public_workspace(refreshed))

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="workspace.refresh_token",
            target=ws["id"],
            metadata_json={
                "token_upn": pub_ws.get("token_upn"),
                "token_expires_at": pub_ws.get("token_expires_at"),
                "token_minutes_remaining": pub_ws.get("token_minutes_remaining"),
            },
        )
    )
    await db.commit()
    return {
        "ok": True,
        "workspace": pub_ws,
        "token_expires_at": pub_ws.get("token_expires_at"),
        "token_minutes_remaining": pub_ws.get("token_minutes_remaining"),
        "token_upn": pub_ws.get("token_upn"),
    }


@router.post("/workspaces/{workspace_id}/test")
async def test_workspace_endpoint(
    workspace_id: str,
    principal: Principal = Depends(require_conn_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = get_workspace(workspace_id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Sentinel workspace not found.")

    if ws.get("is_demo") or ws.get("auth_mode") == "demo":
        probe = await execute_guarded_kql(
            "SecurityIncident | summarize Incidents=count()",
            workspace_id=ws["id"],
            timespan="P30D",
            db=db,
        )
        ok_flag = bool(probe.get("ok"))
        detail = "Demo workspace healthy (Operation CloudPivot ready)" if ok_flag else str(probe.get("error") or "Demo check failed")
        update_workspace_status(ws["id"], "ok" if ok_flag else "error", detail, tested=True)
        return {
            "ok": ok_flag,
            "detail": detail,
            "message": detail,
            "capabilities": {
                "log_analytics_kql": ok_flag,
                "sentinel_incidents": ok_flag,
                "resource_graph": True,
            },
            "workspace": _enrich_public_workspace(public_workspace(get_workspace(ws["id"]) or ws)),
        }

    la_tok, la_err = await get_workspace_log_analytics_token(ws)
    if la_err or not la_tok:
        msg = la_err or "Could not acquire Log Analytics token."
        update_workspace_status(ws["id"], "error", msg, tested=True)
        return {
            "ok": False,
            "detail": msg,
            "message": msg,
            "capabilities": {"log_analytics_kql": False, "sentinel_incidents": False, "resource_graph": False},
        }

    arm_ok = True
    arm_note = ""
    if ws.get("subscription_id"):
        arm_tok, arm_err = await get_workspace_arm_token(ws)
        if arm_err or not arm_tok:
            arm_ok = False
            arm_note = f" (ARM warning: {arm_err})"

    probe = await execute_guarded_kql(
        "Usage | where TimeGenerated > ago(1d) | summarize Tables=dcount(DataType)",
        workspace_id=ws["id"],
        timespan="P1D",
        db=db,
    )
    if not probe.get("ok"):
        err_msg = str(probe.get("error") or "Log Analytics query failed.")
        update_workspace_status(ws["id"], "error", err_msg, tested=True)
        return {
            "ok": False,
            "detail": err_msg,
            "message": err_msg,
            "capabilities": {"log_analytics_kql": False, "sentinel_incidents": arm_ok, "resource_graph": arm_ok},
        }

    detail = f"Log Analytics query succeeded ({probe.get('execution_ms', 0)} ms){arm_note}"
    update_workspace_status(ws["id"], "ok", detail, tested=True)
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="workspace.test",
            target=ws["id"],
            metadata_json={"ok": True, "arm_ok": arm_ok},
        )
    )
    await db.commit()
    return {
        "ok": True,
        "detail": detail,
        "message": detail,
        "capabilities": {
            "log_analytics_kql": True,
            "sentinel_incidents": arm_ok,
            "resource_graph": bool(ws.get("arg_enabled", True) and arm_ok),
        },
        "workspace": _enrich_public_workspace(public_workspace(get_workspace(ws["id"]) or ws)),
    }


@router.post("/workspaces/{workspace_id}/sync-schema")
async def sync_workspace_schema_endpoint(
    workspace_id: str,
    principal: Principal = Depends(require_conn_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = get_workspace(workspace_id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Sentinel workspace not found.")
    result = await sync_workspace_schema(ws["id"], db=db)
    if not result.get("ok"):
        raise HTTPException(status_code=502, detail=str(result.get("error") or "Schema sync failed."))
    result.setdefault("tables_indexed", int(result.get("table_count") or 0))
    result.setdefault("populated_tables", int(result.get("analytics_tables") or result.get("table_count") or 0))
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="workspace.sync_schema",
            target=ws["id"],
            metadata_json={"table_count": result.get("table_count", 0)},
        )
    )
    await db.commit()
    tcount = int(result.get("table_count") or 0)
    pop_count = int(result.get("analytics_tables") or tcount)
    return {
        **result,
        "tables_indexed": tcount,
        "populated_tables": pop_count,
        "workspace": _enrich_public_workspace(public_workspace(get_workspace(ws["id"]) or ws)),
    }


# --------------------------------------------------------------------------- BYO Threat Intel Providers
@router.get("/ti-providers")
async def get_ti_providers_endpoint(_: Principal = Depends(require_conn_read)) -> dict[str, Any]:
    return {"providers": public_ti_providers()}


@router.put("/ti-providers")
async def update_ti_providers_endpoint(
    payload: TiProvidersBatchIn,
    principal: Principal = Depends(require_ti_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    items: list[TiProviderUpdateIn] = []
    if payload.providers:
        items.extend(payload.providers)
    elif payload.provider_type:
        items.append(
            TiProviderUpdateIn(
                provider_type=payload.provider_type,
                enabled=payload.enabled,
                api_key=payload.api_key,
                clear_api_key=payload.clear_api_key,
                base_url=payload.base_url,
                tier=payload.tier,
                rate_limit_per_min=payload.rate_limit_per_min,
                ttl_seconds=payload.ttl_seconds,
            )
        )
    else:
        raise HTTPException(status_code=400, detail="Supply 'provider_type' or 'providers' list.")

    updated_types: list[str] = []
    for item in items:
        ptype = (item.provider_type or "").strip().lower()
        if ptype not in TI_PROVIDER_TYPES:
            raise HTTPException(status_code=400, detail=f"Unsupported TI provider '{item.provider_type}'.")
        upsert_ti_provider(ptype, item.model_dump(exclude_none=True))
        updated_types.append(ptype)

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="ti_provider.upsert",
            target=",".join(updated_types),
            metadata_json={"providers": updated_types},
        )
    )
    await db.commit()
    return {"ok": True, "providers": public_ti_providers()}


@router.put("/ti-providers/{provider_type}")
async def update_single_ti_provider_endpoint(
    provider_type: str,
    payload: TiProviderUpdateIn,
    principal: Principal = Depends(require_ti_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ptype = provider_type.strip().lower()
    if ptype not in TI_PROVIDER_TYPES:
        raise HTTPException(status_code=400, detail=f"Unsupported TI provider '{provider_type}'.")
    saved = upsert_ti_provider(ptype, payload.model_dump(exclude_none=True))
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="ti_provider.upsert",
            target=ptype,
            metadata_json={"enabled": saved.get("enabled")},
        )
    )
    await db.commit()
    pub_prov = public_ti_provider(saved)
    return {"ok": True, "provider": pub_prov, **pub_prov}


@router.post("/ti-providers/{provider_type}/test")
async def test_ti_provider_endpoint(
    provider_type: str,
    _: Principal = Depends(require_ti_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ptype = provider_type.strip().lower()
    if get_ti_provider(ptype) is None:
        raise HTTPException(status_code=404, detail=f"Unknown Threat Intel provider '{provider_type}'.")
    res = await test_ti_provider(ptype, db=db)
    prov = get_ti_provider(ptype)
    return {
        **res,
        "message": str(res.get("detail") or ""),
        **({"provider": public_ti_provider(prov)} if prov else {}),
    }


class DeviceCodePollIn(BaseModel):
    device_code: str


@router.post("/workspaces/{workspace_id}/oauth/device-code")
async def start_workspace_device_code_endpoint(
    workspace_id: str,
    _: Principal = Depends(require_conn_manage),
) -> dict[str, Any]:
    from app.workspaces.credentials import start_device_code_oauth

    ws = get_workspace(workspace_id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Sentinel workspace not found.")
    res = await start_device_code_oauth(
        tenant_id=str(ws.get("azure_tenant_id") or "organizations"),
        azure_cloud=str(ws.get("azure_cloud") or "AzureCloud"),
    )
    if not res.get("ok"):
        raise HTTPException(status_code=502, detail=str(res.get("error") or "Device-code start failed."))
    return res


@router.post("/workspaces/{workspace_id}/oauth/poll")
async def poll_workspace_device_code_endpoint(
    workspace_id: str,
    payload: DeviceCodePollIn,
    principal: Principal = Depends(require_conn_manage),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    from app.workspaces.credentials import poll_device_code_oauth

    ws = get_workspace(workspace_id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Sentinel workspace not found.")
    res = await poll_device_code_oauth(
        device_code=payload.device_code,
        tenant_id=str(ws.get("azure_tenant_id") or "organizations"),
        azure_cloud=str(ws.get("azure_cloud") or "AzureCloud"),
    )
    if res.get("status") == "authorized" and res.get("access_token"):
        saved = upsert_workspace(
            {
                "id": ws["id"],
                "auth_mode": "device_code_oauth",
                "bearer_token": res["access_token"],
                "refresh_token": res.get("refresh_token") or "",
                "status": "ok",
                "status_detail": "Delegated OAuth authorized with auto-renewing refresh_token.",
            }
        )
        db.add(
            AuditLog(
                tenant_id=principal.tenant_id,
                actor_id=principal.subject,
                action="workspace.oauth_device_code",
                target=ws["id"],
                metadata_json={"has_refresh_token": bool(res.get("refresh_token"))},
            )
        )
        await db.commit()
        return {"ok": True, "status": "authorized", "workspace": _enrich_public_workspace(public_workspace(saved))}
    return res

