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
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.demo_catalog import (
    DEMO_WORKSPACE_ID,
    is_demo_loaded,
    load_demo_workspace,
    unload_demo_workspace,
)
from app.models import AuditLog, Chat

router = APIRouter(prefix="/admin/demo", tags=["admin"])

require_admin = require_permission("demo.manage")
log = logging.getLogger("app.api.admin_demo")


async def _purge_demo_chats(tenant_id: str, db: AsyncSession) -> int:
    result = await db.execute(
        select(Chat).where(
            Chat.tenant_id == tenant_id,
            Chat.workspace_id == DEMO_WORKSPACE_ID,
        )
    )
    chats = list(result.scalars().all())
    for chat in chats:
        await db.delete(chat)
    if chats:
        await db.commit()
    return len(chats)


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
    result = await asyncio.to_thread(load_demo_workspace, tenant_id)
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
    result = await asyncio.to_thread(unload_demo_workspace, tenant_id)
    try:
        result["removed"]["chats"] = await _purge_demo_chats(tenant_id, db)
    except Exception as exc:  # noqa: BLE001
        result["errors"]["chats"] = str(exc)[:200]
        log.info("demo purge chats failed: %s", exc)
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
