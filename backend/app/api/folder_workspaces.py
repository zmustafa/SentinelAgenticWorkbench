"""REST API for Folder Workspaces (`/api/folder-workspaces/*`)."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.core.security import Principal, require_permission
from app.core.uploads import read_upload_limited
from app.folder_workspaces import service

router = APIRouter(prefix="/folder-workspaces", tags=["folder-workspaces"])

ws_dep = require_permission("chat.use")

_SAFE_ATTACHMENT_MIMES: dict[str, str] = {
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".pdf": "application/pdf",
    ".csv": "text/csv; charset=utf-8",
    ".tsv": "text/tab-separated-values; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".jsonl": "application/x-ndjson; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".kql": "text/plain; charset=utf-8",
}


class CreateFolderWorkspaceIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    icon: str = Field(default="📁", max_length=16)
    color: str = Field(default="indigo", max_length=32)
    visibility: str = Field(default="tenant")
    write_policy: str = Field(default="auto_versioned")
    linked_case_id: str | None = None
    sentinel_workspace_id: str | None = None


class UpdateFolderWorkspaceIn(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    icon: str | None = Field(default=None, max_length=16)
    color: str | None = Field(default=None, max_length=32)
    visibility: str | None = None
    write_policy: str | None = None
    pinned: bool | None = None
    linked_case_id: str | None = None
    sentinel_workspace_id: str | None = None


class CreateFolderNodeIn(BaseModel):
    path: str = Field(min_length=1, max_length=240)


class WriteTextFileIn(BaseModel):
    path: str = Field(min_length=1, max_length=240)
    content: str = ""
    mode: str = "overwrite"  # overwrite | create | append
    change_summary: str = Field(default="", max_length=500)
    source_chat_id: str | None = None
    source_message_id: str | None = None


class SurgicalEditFileIn(BaseModel):
    path: str = Field(min_length=1, max_length=240)
    old_str: str = Field(min_length=1)
    new_str: str = ""
    change_summary: str = Field(default="", max_length=500)


class MoveNodeIn(BaseModel):
    path: str = Field(min_length=1, max_length=240)
    dest_path: str = Field(min_length=1, max_length=240)
    on_conflict: str = "error"  # error | rename | overwrite


class CopyNodesIn(BaseModel):
    paths: list[str] = Field(min_length=1, max_length=200)
    target_dir: str = Field(default="", max_length=240)
    dest_path: str = Field(default="", max_length=240)
    source_workspace_id: str | None = None
    on_conflict: str = "rename"  # rename | overwrite | error


class BatchNodesIn(BaseModel):
    action: str  # move | delete
    paths: list[str] = Field(min_length=1, max_length=200)
    target_dir: str = Field(default="", max_length=240)
    on_conflict: str = "error"  # error | rename | overwrite


class SearchWorkspaceIn(BaseModel):
    query: str = Field(min_length=1, max_length=300)
    mode: str = "hybrid"
    path_glob: str = ""
    context_lines: int = 2
    max_results: int = 40


class TabularQueryIn(BaseModel):
    path: str = Field(min_length=1, max_length=240)
    sql_query: str = Field(default="SELECT * FROM data LIMIT 50", max_length=2000)
    sheet_name: str = ""
    max_rows: int = 200


class RestoreVersionIn(BaseModel):
    path: str = Field(min_length=1, max_length=240)
    version_num: int = Field(ge=1)


@router.get("")
async def list_folder_workspaces_endpoint(
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    items = await service.list_workspaces_for_principal(db, principal)
    return {"workspaces": items}


@router.post("")
async def create_folder_workspace_endpoint(
    body: CreateFolderWorkspaceIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.create_folder_workspace(
        db,
        principal,
        name=body.name,
        description=body.description,
        icon=body.icon,
        color=body.color,
        visibility=body.visibility,
        write_policy=body.write_policy,
        linked_case_id=body.linked_case_id,
        sentinel_workspace_id=body.sentinel_workspace_id,
    )
    return {"workspace": service.serialize_workspace(ws)}


@router.get("/{workspace_id}")
async def get_folder_workspace_detail_endpoint(
    workspace_id: str,
    folder: str = Query(default=""),
    glob: str = Query(default=""),
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal)
    files = await service.list_workspace_files(db, ws, folder=folder, glob_pattern=glob)
    return {
        "workspace": service.serialize_workspace(ws),
        "files": files,
    }


@router.patch("/{workspace_id}")
async def update_folder_workspace_endpoint(
    workspace_id: str,
    body: UpdateFolderWorkspaceIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    if body.name is not None and body.name.strip():
        ws.name = body.name.strip()[:200]
    if body.description is not None:
        ws.description = body.description.strip()[:2000]
    if body.icon is not None and body.icon.strip():
        ws.icon = body.icon.strip()[:16]
    if body.color is not None and body.color.strip():
        ws.color = body.color.strip()[:32]
    if body.visibility in service.VALID_VISIBILITIES:
        ws.visibility = body.visibility
    if body.write_policy in service.VALID_WRITE_POLICIES:
        ws.write_policy = body.write_policy
    if body.pinned is not None:
        ws.pinned = bool(body.pinned)
    if body.linked_case_id is not None:
        ws.linked_case_id = body.linked_case_id.strip() or None
    if body.sentinel_workspace_id is not None:
        ws.sentinel_workspace_id = body.sentinel_workspace_id.strip() or None
    ws.updated_at = service._now()
    await db.commit()
    await db.refresh(ws)
    return {"workspace": service.serialize_workspace(ws)}


@router.delete("/{workspace_id}")
async def delete_folder_workspace_endpoint(
    workspace_id: str,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    if ws.owner_user_id != principal.subject and principal.role != "admin":
        raise HTTPException(status_code=403, detail="Only the workspace owner or an administrator can delete this workspace.")
    from sqlalchemy import text as sql_text, update

    from app.models import Chat

    await db.execute(
        update(Chat).where(Chat.folder_workspace_id == ws.id).values(folder_workspace_id=None)
    )
    if service._is_sqlite_session(db):
        try:
            await db.execute(
                sql_text("DELETE FROM folder_workspace_fts WHERE workspace_id = :wid"),
                {"wid": ws.id},
            )
        except Exception:  # noqa: BLE001
            pass
    await db.execute(delete(service.FolderWorkspaceFileVersion).where(service.FolderWorkspaceFileVersion.workspace_id == ws.id))
    await db.execute(delete(service.FolderWorkspaceFile).where(service.FolderWorkspaceFile.workspace_id == ws.id))
    await db.delete(ws)
    await db.commit()
    return {"deleted": True, "id": workspace_id}


@router.post("/{workspace_id}/folders")
async def create_folder_endpoint(
    workspace_id: str,
    body: CreateFolderNodeIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    node = await service.create_folder_node(db, ws, body.path, actor_kind="user", actor_id=principal.subject)
    return {
        "folder": service.serialize_file_node(node),
        "workspace": service.serialize_workspace(ws),
    }


@router.post("/{workspace_id}/upload")
async def upload_files_endpoint(
    workspace_id: str,
    files: list[UploadFile] = File(...),
    paths: list[str] = Form(default=[]),
    target_dir: str = Form(default=""),
    unpack_zip: bool = Form(default=False),
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    prefix = service.normalize_virtual_path(target_dir, allow_empty=True)
    uploaded_out: list[dict[str, Any]] = []

    for idx, up in enumerate(files):
        raw_bytes = await read_upload_limited(up, service.MAX_SINGLE_FILE_BYTES)
        rel = (paths[idx] if idx < len(paths) and paths[idx].strip() else (up.filename or f"file_{idx + 1}.txt")).strip()
        rel = rel.replace("\\", "/").lstrip("/")
        if unpack_zip and rel.lower().endswith(".zip"):
            unpacked = await service.unpack_zip_into_workspace(
                db, ws, raw_bytes, target_prefix=prefix, actor_id=principal.subject
            )
            uploaded_out.extend(unpacked)
            continue

        dest_path = f"{prefix}/{rel}" if prefix else rel
        frow, action = await service.upsert_file_bytes(
            db,
            ws,
            dest_path,
            raw_bytes,
            content_type=up.content_type,
            mode="overwrite",
            actor_kind="user",
            actor_id=principal.subject,
            change_summary="Uploaded via Workspace Explorer",
            commit=False,
        )
        uploaded_out.append({**service.serialize_file_node(frow), "action": action})

    await db.commit()
    await db.refresh(ws)
    return {
        "uploaded_count": len(uploaded_out),
        "files": uploaded_out,
        "workspace": service.serialize_workspace(ws),
    }


@router.put("/{workspace_id}/file")
async def write_text_file_endpoint(
    workspace_id: str,
    body: WriteTextFileIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    mode = body.mode if body.mode in ("overwrite", "create", "append") else "overwrite"
    frow, action = await service.upsert_file_bytes(
        db,
        ws,
        body.path,
        (body.content or "").encode("utf-8"),
        mode=mode,
        actor_kind="user",
        actor_id=principal.subject,
        source_chat_id=body.source_chat_id,
        source_message_id=body.source_message_id,
        change_summary=body.change_summary or "Saved in Workspace Editor",
    )
    return {
        "action": action,
        "file": service.serialize_file_node(frow, include_text_preview=True),
        "workspace": service.serialize_workspace(ws),
    }


@router.post("/{workspace_id}/file/edit")
async def surgical_edit_file_endpoint(
    workspace_id: str,
    body: SurgicalEditFileIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    frow, diff_meta = await service.edit_text_file_surgical(
        db,
        ws,
        body.path,
        old_str=body.old_str,
        new_str=body.new_str,
        actor_kind="user",
        actor_id=principal.subject,
        change_summary=body.change_summary,
    )
    return {
        "file": service.serialize_file_node(frow, include_text_preview=True),
        "diff": diff_meta,
        "workspace": service.serialize_workspace(ws),
    }


@router.get("/{workspace_id}/file")
async def read_file_endpoint(
    workspace_id: str,
    path: str = Query(...),
    start_line: int = Query(default=1, ge=1),
    end_line: int = Query(default=1000, ge=1, le=5000),
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal)
    return await service.read_file_lines(db, ws, path, start_line=start_line, end_line=end_line)


class ConvertFileIn(BaseModel):
    source_path: str
    target_format: str  # xlsx | docx | pdf | csv | md
    dest_path: str = ""


@router.post("/{workspace_id}/convert")
async def convert_file_endpoint(
    workspace_id: str,
    body: ConvertFileIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    frow, action = await service.convert_workspace_file(
        db,
        ws,
        body.source_path,
        body.target_format,
        dest_raw_path=body.dest_path,
        actor_kind="user",
        actor_id=principal.subject,
    )
    return {
        "action": action,
        "file": service.serialize_file_node(frow, include_text_preview=True),
        "workspace": service.serialize_workspace(ws),
    }


@router.post("/{workspace_id}/move")
async def move_node_endpoint(
    workspace_id: str,
    body: MoveNodeIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    conflict_mode = body.on_conflict if body.on_conflict in ("error", "rename", "overwrite") else "error"
    mv = await service.move_or_rename_node(
        db,
        ws,
        body.path,
        body.dest_path,
        on_conflict=conflict_mode,
        actor_kind="user",
        actor_id=principal.subject,
    )
    await db.refresh(ws)
    return {**mv, "workspace": service.serialize_workspace(ws)}


@router.post("/{workspace_id}/copy")
async def copy_nodes_endpoint(
    workspace_id: str,
    body: CopyNodesIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    dest_ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    src_ws = (
        await service.get_accessible_workspace(db, body.source_workspace_id, principal, require_write=False)
        if body.source_workspace_id and body.source_workspace_id != workspace_id
        else dest_ws
    )
    conflict_mode = body.on_conflict if body.on_conflict in ("rename", "overwrite", "error") else "rename"
    cp = await service.copy_nodes(
        db,
        dest_ws,
        body.paths,
        target_dir=body.target_dir,
        dest_path=body.dest_path,
        source_ws=src_ws,
        on_conflict=conflict_mode,
        actor_kind="user",
        actor_id=principal.subject,
    )
    return {**cp, "workspace": service.serialize_workspace(dest_ws)}


@router.post("/{workspace_id}/batch")
async def batch_nodes_endpoint(
    workspace_id: str,
    body: BatchNodesIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    act = (body.action or "").strip().lower()
    if act == "move":
        conflict_mode = body.on_conflict if body.on_conflict in ("error", "rename", "overwrite") else "error"
        mv = await service.batch_move_nodes(
            db,
            ws,
            body.paths,
            body.target_dir,
            on_conflict=conflict_mode,
            actor_kind="user",
            actor_id=principal.subject,
        )
        return {**mv, "workspace": service.serialize_workspace(ws)}
    if act == "delete":
        deleted_count = await service.batch_delete_nodes(db, ws, body.paths)
        return {"deleted_count": deleted_count, "workspace": service.serialize_workspace(ws)}
    raise HTTPException(status_code=400, detail="Unsupported batch action. Expected 'move' or 'delete'.")


@router.delete("/{workspace_id}/node")
async def delete_node_endpoint(
    workspace_id: str,
    path: str = Query(...),
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    deleted_count = await service.delete_node_by_path(db, ws, path)
    return {"deleted_count": deleted_count, "workspace": service.serialize_workspace(ws)}


@router.get("/{workspace_id}/download")
async def download_file_endpoint(
    workspace_id: str,
    path: str = Query(...),
    inline: bool = Query(default=False),
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> Response:
    ws = await service.get_accessible_workspace(db, workspace_id, principal)
    vpath = service.normalize_virtual_path(path)
    from sqlalchemy import select as sql_select

    f = (
        await db.execute(
            sql_select(service.FolderWorkspaceFile).where(
                service.FolderWorkspaceFile.workspace_id == ws.id,
                service.FolderWorkspaceFile.path == vpath,
                service.FolderWorkspaceFile.is_folder.is_(False),
            )
        )
    ).scalar_one_or_none()
    if f is None:
        raise HTTPException(status_code=404, detail=f"File '{vpath}' not found.")
    raw = service.read_blob_bytes(f.storage_blob_key)
    safe_inline = inline and f.extension in service.INLINE_IMAGE_EXTENSIONS and f.parse_status != "quarantined"
    disp_mode = "inline" if safe_inline else "attachment"
    encoded_name = quote(f.name)
    dl_mime = (
        f.mime_type
        if safe_inline
        else _SAFE_ATTACHMENT_MIMES.get((f.extension or "").lower(), "application/octet-stream")
    )
    return Response(
        content=raw,
        media_type=dl_mime,
        headers={
            "Content-Disposition": f"{disp_mode}; filename*=UTF-8''{encoded_name}",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{workspace_id}/export-zip")
async def export_workspace_zip_endpoint(
    workspace_id: str,
    folder: str = Query(default=""),
    paths: list[str] = Query(default=[]),
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> Response:
    ws = await service.get_accessible_workspace(db, workspace_id, principal)
    zip_bytes = await service.build_workspace_zip_bytes(
        db,
        ws,
        folder_prefix=folder,
        selected_paths=paths or None,
    )
    base_slug = ws.slug or "workspace"
    if folder.strip():
        leaf = re.sub(r"[^a-zA-Z0-9._-]+", "-", folder.strip().strip("/").split("/")[-1]).strip("-") or "folder"
        fname = f"{base_slug}-{leaf}.zip"
    elif paths:
        fname = f"{base_slug}-selection.zip"
    else:
        fname = f"{base_slug}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f"attachment; filename=\"{fname}\"",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/{workspace_id}/search")
async def search_workspace_endpoint(
    workspace_id: str,
    body: SearchWorkspaceIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal)
    return await service.search_workspace_files(
        db,
        ws,
        body.query,
        mode=body.mode,
        path_glob=body.path_glob,
        context_lines=body.context_lines,
        max_results=body.max_results,
    )


@router.post("/{workspace_id}/tabular-query")
async def tabular_query_endpoint(
    workspace_id: str,
    body: TabularQueryIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal)
    return await service.query_tabular_file(
        db,
        ws,
        body.path,
        sql_query=body.sql_query,
        sheet_name=body.sheet_name,
        max_rows=body.max_rows,
    )


@router.get("/{workspace_id}/versions")
async def list_versions_endpoint(
    workspace_id: str,
    path: str = Query(...),
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal)
    vers = await service.list_file_versions(db, ws, path)
    return {"path": path, "versions": vers}


@router.get("/{workspace_id}/diff")
async def diff_versions_endpoint(
    workspace_id: str,
    path: str = Query(...),
    from_version: int = Query(..., ge=1),
    to_version: int | None = Query(default=None, ge=1),
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal)
    return await service.diff_file_versions(
        db, ws, path, from_version=from_version, to_version=to_version
    )


@router.post("/{workspace_id}/restore")
async def restore_version_endpoint(
    workspace_id: str,
    body: RestoreVersionIn,
    principal: Principal = Depends(ws_dep),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws = await service.get_accessible_workspace(db, workspace_id, principal, require_write=True)
    restored = await service.restore_file_version(
        db, ws, body.path, body.version_num, actor_id=principal.subject
    )
    return {
        "file": service.serialize_file_node(restored, include_text_preview=True),
        "workspace": service.serialize_workspace(ws),
    }
