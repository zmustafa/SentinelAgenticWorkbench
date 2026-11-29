"""Admin: load / remove the SAW Demo Workspace (`contoso-global-sec-ws`).

Seeds or purges synthetic demo data cleanly via ``app.demo_catalog``. Purge only touches
entries scoped to ``contoso-global-sec-ws`` or tagged ``demo``, leaving real workspaces,
investigations, and platform configuration untouched.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.demo_catalog import (
    DEMO_WORKSPACE_ID,
    is_demo_loaded,
    load_demo_workspace,
    purge_demo_db_records_async,
    seed_demo_db_records_async,
    seed_demo_workbench_artifacts_async,
    unload_demo_workspace,
)
from app.models import AuditLog

router = APIRouter(prefix="/admin/demo", tags=["admin"])

require_admin = require_permission("demo.manage")
log = logging.getLogger("app.api.admin_demo")


@router.get("/status")
async def demo_status(principal: Principal = Depends(require_admin)) -> dict[str, Any]:
    return await asyncio.to_thread(is_demo_loaded, principal.tenant_id or "default")


@router.post("/seed")
@router.post("/load")
async def demo_seed(
    principal: Principal = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Load or refresh the `contoso-global-sec-ws` demo workspace dataset."""
    tenant_id = principal.tenant_id or "default"
    result = await asyncio.to_thread(load_demo_workspace, tenant_id, skip_db=True)
    try:
        counts = await seed_demo_db_records_async(db, tenant_id)
        await db.commit()
        wb_counts = await seed_demo_workbench_artifacts_async(
            db,
            tenant_id,
            actor_id=principal.subject,
            actor_email=principal.email,
        )
        from app.api.dashboard import invalidate_soc_overview_cache
        from app.sentinel_mcp.schema_index import invalidate_schema_cache

        invalidate_schema_cache(DEMO_WORKSPACE_ID)
        invalidate_soc_overview_cache(DEMO_WORKSPACE_ID)
        if counts.get("schemas"):
            result["seeded"].append("table_schemas")
        if counts.get("incidents"):
            result["seeded"].append("incident_cache")
        for k, v in wb_counts.items():
            if v:
                result["seeded"].append(k)
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        result["errors"]["db_cache"] = str(exc)[:200]
        log.warning("demo seed db_cache failed: %s", exc, exc_info=True)
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="admin.demo.seed",
            target=DEMO_WORKSPACE_ID,
            metadata_json={"seeded": result["seeded"], "errors": list(result["errors"].keys())},
        )
    )
    await db.commit()
    status = await asyncio.to_thread(is_demo_loaded, tenant_id)
    return {"ok": True, **result, "status": status}


@router.post("/purge")
@router.post("/unload")
async def demo_purge(
    principal: Principal = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Remove all `contoso-global-sec-ws` demo workspace data; real data is untouched."""
    tenant_id = principal.tenant_id or "default"
    result = await asyncio.to_thread(unload_demo_workspace, tenant_id, skip_db=True)
    purged_ev_ids = result.pop("purged_evidence_ids", None)
    try:
        db_counts = await purge_demo_db_records_async(
            db,
            tenant_id,
            extra_evidence_ids=purged_ev_ids,
        )
        from app.api.dashboard import invalidate_soc_overview_cache
        from app.sentinel_mcp.schema_index import invalidate_schema_cache

        invalidate_schema_cache(DEMO_WORKSPACE_ID)
        invalidate_soc_overview_cache(DEMO_WORKSPACE_ID)
        result["removed"]["db_cache"] = db_counts
        result["removed"]["chats"] = db_counts.get("chats", 0)
        for k, v in db_counts.items():
            if k not in ("schemas", "incidents", "chats") and v:
                result["removed"][k] = v
    except Exception as exc:  # noqa: BLE001
        await db.rollback()
        result["errors"]["db_cache"] = str(exc)[:200]
        log.warning("demo purge db_cache failed: %s", exc)
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="admin.demo.purge",
            target=DEMO_WORKSPACE_ID,
            metadata_json={"removed": result["removed"], "errors": list(result["errors"].keys())},
        )
    )
    await db.commit()
    status = await asyncio.to_thread(is_demo_loaded, tenant_id)
    return {"ok": True, **result, "status": status}
