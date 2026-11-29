"""Interactive Attack & Blast-Radius Graph REST API (`/api/attack-graph` & `/api/graph`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.attack_graph.builder import (
    build_attack_graph,
    build_stix_bundle_for_graph,
    delete_attack_graph,
    expand_node,
    get_attack_graph,
    list_attack_graphs,
    merge_attack_graphs,
    prune_stub_attack_graphs,
    update_attack_graph,
)
from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.models import AuditLog

require_graph_read = require_permission("graph.read")

router = APIRouter(
    prefix="/attack-graph",
    tags=["attack-graph"],
    dependencies=[Depends(require_graph_read)],
)

# Compatibility alias router at /api/graph/* (matches dashboard route prefix `/graph`)
compat_router = APIRouter(
    prefix="/graph",
    tags=["attack-graph"],
    dependencies=[Depends(require_graph_read)],
)


class AttackGraphBuildIn(BaseModel):
    workspace_id: str | None = None
    indicator: str | None = None
    indicators: list[str] = Field(default_factory=list)
    incident_number: int | None = None
    title: str | None = None
    case_id: str | None = None
    chat_id: str | None = None
    lookback: str = "14d"


class ExpandNodeIn(BaseModel):
    node_id: str = Field(min_length=1, max_length=512)
    lookback: str = "7d"


class ExpandNodeWithGraphIn(BaseModel):
    graph_id: str = Field(min_length=1, max_length=64)
    node_id: str = Field(min_length=1, max_length=512)
    lookback: str = "7d"


class UpdateAttackGraphIn(BaseModel):
    title: str | None = Field(default=None, max_length=256)
    case_id: str | None = Field(default=None, max_length=64)


class MergeAttackGraphsIn(BaseModel):
    graph_ids: list[str] = Field(min_length=2, max_length=12)
    title: str | None = Field(default=None, max_length=256)


class PruneStubsIn(BaseModel):
    workspace_id: str | None = None


async def _handle_list(
    workspace_id: str | None,
    limit: int,
    principal: Principal,
    db: AsyncSession,
) -> dict[str, Any]:
    graphs = await list_attack_graphs(
        tenant_id=principal.tenant_id,
        workspace_id=workspace_id,
        limit=limit,
        db=db,
    )
    return {"graphs": graphs}


async def _handle_build(
    payload: AttackGraphBuildIn,
    principal: Principal,
    db: AsyncSession,
) -> dict[str, Any]:
    graph = await build_attack_graph(
        workspace_id=payload.workspace_id,
        indicator=payload.indicator,
        indicators=payload.indicators,
        incident_number=payload.incident_number,
        title=payload.title,
        case_id=payload.case_id,
        chat_id=payload.chat_id,
        lookback=payload.lookback,
        tenant_id=principal.tenant_id,
        db=db,
    )
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="attack_graph.build",
            target=graph["id"],
            metadata_json={
                "workspace_id": graph["workspace_id"],
                "indicator": payload.indicator,
                "incident_number": payload.incident_number,
                "node_count": graph["node_count"],
                "edge_count": graph["edge_count"],
            },
        )
    )
    await db.commit()
    return {"graph": graph}


async def _handle_get(
    graph_id: str,
    principal: Principal,
    db: AsyncSession,
) -> dict[str, Any]:
    graph = await get_attack_graph(graph_id, tenant_id=principal.tenant_id, db=db)
    if graph is None:
        raise HTTPException(status_code=404, detail="Attack graph not found.")
    return {"graph": graph}


async def _handle_expand(
    graph_id: str,
    node_id: str,
    lookback: str,
    principal: Principal,
    db: AsyncSession,
) -> dict[str, Any]:
    try:
        res = await expand_node(
            graph_id,
            node_id,
            lookback=lookback,
            tenant_id=principal.tenant_id,
            db=db,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="attack_graph.expand_node",
            target=graph_id,
            metadata_json={
                "node_id": node_id,
                "lookback": lookback,
                "added_nodes": res["added_nodes"],
                "added_edges": res["added_edges"],
            },
        )
    )
    await db.commit()
    return res


@router.get("")
async def list_graphs_endpoint(
    workspace_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_list(workspace_id, limit, principal, db)


@router.post("/build")
async def build_graph_endpoint(
    payload: AttackGraphBuildIn,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_build(payload, principal, db)


@router.post("/expand-node")
async def expand_node_flat_endpoint(
    payload: ExpandNodeWithGraphIn,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_expand(
        payload.graph_id, payload.node_id, payload.lookback, principal, db
    )


@router.post("/prune-stubs")
@compat_router.post("/prune-stubs")
async def prune_stubs_endpoint(
    payload: PruneStubsIn | None = None,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    wid = payload.workspace_id if payload else None
    res = await prune_stub_attack_graphs(
        workspace_id=wid,
        tenant_id=principal.tenant_id,
        db=db,
    )
    if res["deleted_count"] > 0:
        db.add(
            AuditLog(
                tenant_id=principal.tenant_id,
                actor_id=principal.subject,
                action="attack_graph.prune_stubs",
                target=wid or "all",
                metadata_json=res,
            )
        )
        await db.commit()
    return res


@router.post("/merge")
@compat_router.post("/merge")
async def merge_graphs_endpoint(
    payload: MergeAttackGraphsIn,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        merged = await merge_attack_graphs(
            payload.graph_ids,
            title=payload.title,
            tenant_id=principal.tenant_id,
            db=db,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="attack_graph.merge",
            target=merged["id"],
            metadata_json={
                "source_graph_ids": payload.graph_ids,
                "shared_node_ids": merged.get("shared_node_ids", []),
            },
        )
    )
    await db.commit()
    return {"graph": merged, "shared_node_ids": merged.get("shared_node_ids", [])}


@router.get("/{graph_id}")
async def get_graph_endpoint(
    graph_id: str,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_get(graph_id, principal, db)


@router.patch("/{graph_id}")
@compat_router.patch("/{graph_id}")
async def update_graph_endpoint(
    graph_id: str,
    payload: UpdateAttackGraphIn,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        updated = await update_attack_graph(
            graph_id,
            title=payload.title,
            case_id=payload.case_id,
            tenant_id=principal.tenant_id,
            db=db,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"graph": updated}


@router.delete("/{graph_id}")
@compat_router.delete("/{graph_id}")
async def delete_graph_endpoint(
    graph_id: str,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ok = await delete_attack_graph(graph_id, tenant_id=principal.tenant_id, db=db)
    if not ok:
        raise HTTPException(status_code=404, detail="Attack graph not found.")
    db.add(
        AuditLog(
            tenant_id=principal.tenant_id,
            actor_id=principal.subject,
            action="attack_graph.delete",
            target=graph_id,
            metadata_json={},
        )
    )
    await db.commit()
    return {"deleted": True, "id": graph_id}


@router.get("/{graph_id}/export-stix")
@compat_router.get("/{graph_id}/export-stix")
async def export_graph_stix_endpoint(
    graph_id: str,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    graph = await get_attack_graph(graph_id, tenant_id=principal.tenant_id, db=db)
    if graph is None:
        raise HTTPException(status_code=404, detail="Attack graph not found.")
    return build_stix_bundle_for_graph(graph)


@router.post("/{graph_id}/expand-node")
async def expand_node_endpoint(
    graph_id: str,
    payload: ExpandNodeIn,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_expand(graph_id, payload.node_id, payload.lookback, principal, db)


# /api/graph/* compatibility mirrors
@compat_router.get("")
async def compat_list_graphs_endpoint(
    workspace_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_list(workspace_id, limit, principal, db)


@compat_router.post("/build")
async def compat_build_graph_endpoint(
    payload: AttackGraphBuildIn,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_build(payload, principal, db)


@compat_router.post("/expand-node")
async def compat_expand_node_flat_endpoint(
    payload: ExpandNodeWithGraphIn,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_expand(
        payload.graph_id, payload.node_id, payload.lookback, principal, db
    )


@compat_router.get("/{graph_id}")
async def compat_get_graph_endpoint(
    graph_id: str,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_get(graph_id, principal, db)


@compat_router.post("/{graph_id}/expand-node")
async def compat_expand_node_endpoint(
    graph_id: str,
    payload: ExpandNodeIn,
    principal: Principal = Depends(require_graph_read),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await _handle_expand(graph_id, payload.node_id, payload.lookback, principal, db)
