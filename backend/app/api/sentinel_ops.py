"""Sentinel Operations & Governance Hub API (`/api/sentinel-ops/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.sentinel_ops import service
from app.workbooks import registry as workbook_registry

router = APIRouter(prefix="/sentinel-ops", tags=["sentinel-ops"])

read_dep = require_permission("coverage.read")
wb_write_dep = require_permission("workbooks.write")


class ImportHuntToWorkbookRequest(BaseModel):
    display_name: str
    category: str = "Portal Hunting Sync"
    query: str
    workspace_id: str | None = None


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


@router.get("/watchlists")
async def list_watchlists_governance_endpoint(
    workspace_id: str | None = Query(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.list_watchlists_governance(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
    )


@router.get("/watchlists/{watchlist_alias}/items")
async def get_watchlist_items_endpoint(
    watchlist_alias: str,
    workspace_id: str | None = Query(default=None),
    _: Principal = Depends(read_dep),
) -> dict[str, Any]:
    return await service.get_watchlist_items_preview(_opt_str(workspace_id), watchlist_alias)


@router.get("/hunting-and-functions")
async def list_hunting_and_functions_endpoint(
    workspace_id: str | None = Query(default=None),
    _: Principal = Depends(read_dep),
) -> dict[str, Any]:
    return await service.list_native_hunting_and_functions(_opt_str(workspace_id))


@router.post("/import-hunt-workbook")
async def import_hunt_to_local_workbook_endpoint(
    payload: ImportHuntToWorkbookRequest,
    principal: Principal = Depends(wb_write_dep),
) -> dict[str, Any]:
    """Import a read-only Sentinel Portal Hunting Query into SAW's local KQL Workbooks registry."""
    if not payload.query.strip():
        raise HTTPException(status_code=400, detail="Query must not be empty.")
    created = workbook_registry.upsert_workbook(
        {
            "name": payload.display_name.strip() or "Imported Sentinel Hunt",
            "description": f"Imported read-only from Sentinel Saved Searches ({payload.category}).",
            "tenant_id": principal.tenant_id,
            "runtime": "kql",
            "body": payload.query.strip(),
            "tags": [payload.category or "Portal Hunting Sync", "sentinel-sync"],
            "connection_id": payload.workspace_id or "",
            "created_by": principal.subject,
        }
    )
    return {"ok": True, "workbook": created}


@router.get("/automation-pipeline")
async def get_automation_pipeline_endpoint(
    workspace_id: str | None = Query(default=None),
    _: Principal = Depends(read_dep),
) -> dict[str, Any]:
    return await service.get_automation_pipeline(_opt_str(workspace_id))


@router.post("/detection-as-code/export")
async def export_detection_as_code_endpoint(
    workspace_id: str | None = Query(default=None),
    principal: Principal = Depends(read_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await service.build_detection_as_code_bundle(
        db,
        tenant_id=principal.tenant_id,
        workspace_id=_opt_str(workspace_id),
    )
