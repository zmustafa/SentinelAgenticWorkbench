import { API_BASE, downloadBlob, http, httpBlob, httpUpload } from "../../api/http";

export type WorkspaceWritePolicy = "auto_versioned" | "confirm_overwrite" | "read_only";
export type WorkspaceVisibility = "tenant" | "private";

export interface FolderWorkspaceSummary {
  id: string;
  tenant_id: string;
  owner_user_id: string;
  owner_email: string;
  name: string;
  slug: string;
  description: string;
  icon: string;
  color: string;
  visibility: WorkspaceVisibility;
  write_policy: WorkspaceWritePolicy;
  linked_case_id?: string | null;
  sentinel_workspace_id?: string | null;
  pinned: boolean;
  is_demo: boolean;
  file_count: number;
  folder_count: number;
  total_bytes: number;
  created_at: string | null;
  updated_at: string | null;
}

export interface FolderWorkspaceColumn {
  name: string;
  type: string;
}

export interface FolderWorkspaceIocs {
  ips?: string[];
  users?: string[];
  sha256?: string[];
  cves?: string[];
  mitre_techniques?: string[];
}

export interface FolderWorkspaceFileNode {
  id: string;
  workspace_id: string;
  path: string;
  parent_dir: string;
  name: string;
  is_folder: boolean;
  mime_type: string;
  extension: string;
  size_bytes: number;
  sha256: string;
  parse_status: string;
  line_count: number;
  row_count: number;
  page_count: number;
  columns: FolderWorkspaceColumn[];
  extracted_iocs: FolderWorkspaceIocs;
  summary_hint: string;
  created_by_kind: string;
  created_by_id: string;
  source_chat_id?: string | null;
  source_message_id?: string | null;
  version_num: number;
  created_at: string | null;
  updated_at: string | null;
  content_preview?: string;
}

export interface FolderWorkspaceFileReadResponse extends FolderWorkspaceFileNode {
  start_line: number;
  end_line: number;
  total_lines: number;
  truncated?: boolean;
  numbered_content: string;
  raw_slice: string;
  note?: string;
}

export interface FolderWorkspaceSearchMatch {
  file_id: string;
  path: string;
  line: number;
  match_type: string;
  line_text: string;
  snippet: string;
}

export interface FolderWorkspaceVersionItem {
  id: string;
  version_num: number;
  path: string;
  size_bytes: number;
  sha256: string;
  actor_kind: string;
  actor_id: string;
  change_summary: string;
  created_at: string | null;
}

export interface FolderWorkspaceDiffResponse {
  path: string;
  from_version: number;
  to_version: number;
  added_lines: number;
  removed_lines: number;
  unified_diff: string;
}

export interface FolderWorkspaceTabularResponse {
  path: string;
  table_name?: string;
  source_total_rows?: number;
  column_mapping: Record<string, string>;
  columns: string[];
  row_count: number;
  truncated?: boolean;
  available_sheets: string[];
  rows: Record<string, unknown>[];
}

export interface MessageWorkspaceRef {
  kind: string; // pinned_input | created | updated | appended | edited | kql_export | mkdir | moved
  workspace_id?: string;
  workspace_name?: string;
  file_id?: string;
  path: string;
  version_num?: number;
  size_bytes?: number;
  line_count?: number;
  row_count?: number;
  added_lines?: number;
  removed_lines?: number;
}

export const fwApi = {
  listWorkspaces: () =>
    http<{ workspaces: FolderWorkspaceSummary[] }>("/folder-workspaces"),

  createWorkspace: (body: {
    name: string;
    description?: string;
    icon?: string;
    color?: string;
    visibility?: WorkspaceVisibility;
    write_policy?: WorkspaceWritePolicy;
    linked_case_id?: string | null;
    sentinel_workspace_id?: string | null;
  }) =>
    http<{ workspace: FolderWorkspaceSummary }>("/folder-workspaces", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  getWorkspaceDetail: (workspaceId: string) =>
    http<{ workspace: FolderWorkspaceSummary; files: FolderWorkspaceFileNode[] }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}`,
    ),

  updateWorkspace: (
    workspaceId: string,
    body: Partial<{
      name: string;
      description: string;
      icon: string;
      color: string;
      visibility: WorkspaceVisibility;
      write_policy: WorkspaceWritePolicy;
      pinned: boolean;
      linked_case_id: string | null;
      sentinel_workspace_id: string | null;
    }>,
  ) =>
    http<{ workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}`,
      { method: "PATCH", body: JSON.stringify(body) },
    ),

  deleteWorkspace: (workspaceId: string) =>
    http<{ deleted: boolean; id: string }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}`,
      { method: "DELETE" },
    ),

  setChatFolderWorkspace: (chatId: string, folderWorkspaceId: string | null) =>
    http(`/chats/${encodeURIComponent(chatId)}`, {
      method: "PATCH",
      body: JSON.stringify({ folder_workspace_id: folderWorkspaceId ?? "" }),
    }),

  createFolder: (workspaceId: string, path: string) =>
    http<{ folder: FolderWorkspaceFileNode; workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/folders`,
      { method: "POST", body: JSON.stringify({ path }) },
    ),

  uploadFiles: (
    workspaceId: string,
    items: Array<{ file: File; relativePath?: string }>,
    opts?: { targetDir?: string; unpackZip?: boolean },
  ) => {
    const form = new FormData();
    for (const it of items) {
      form.append("files", it.file);
      form.append("paths", it.relativePath || it.file.webkitRelativePath || it.file.name);
    }
    if (opts?.targetDir) form.append("target_dir", opts.targetDir);
    if (opts?.unpackZip) form.append("unpack_zip", "true");
    return httpUpload<{
      uploaded_count: number;
      files: Array<FolderWorkspaceFileNode & { action: string }>;
      workspace: FolderWorkspaceSummary;
    }>(`/folder-workspaces/${encodeURIComponent(workspaceId)}/upload`, form);
  },

  writeFile: (
    workspaceId: string,
    body: {
      path: string;
      content: string;
      mode?: "overwrite" | "create" | "append";
      change_summary?: string;
      source_chat_id?: string | null;
      source_message_id?: string | null;
    },
  ) =>
    http<{ action: string; file: FolderWorkspaceFileNode; workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/file`,
      { method: "PUT", body: JSON.stringify(body) },
    ),

  readFile: (workspaceId: string, path: string, startLine = 1, endLine = 2000) =>
    http<FolderWorkspaceFileReadResponse>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/file?path=${encodeURIComponent(path)}&start_line=${startLine}&end_line=${endLine}`,
    ),

  moveNode: (
    workspaceId: string,
    path: string,
    destPath: string,
    onConflict: "error" | "rename" | "overwrite" = "error",
  ) =>
    http<{ moved_count: number; path: string; workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/move`,
      { method: "POST", body: JSON.stringify({ path, dest_path: destPath, on_conflict: onConflict }) },
    ),

  copyNodes: (
    workspaceId: string,
    body: {
      paths: string[];
      target_dir?: string;
      dest_path?: string;
      source_workspace_id?: string;
      on_conflict?: "rename" | "overwrite" | "error";
    },
  ) =>
    http<{ copied_count: number; paths: string[]; workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/copy`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  batchMoveNodes: (
    workspaceId: string,
    paths: string[],
    targetDir: string,
    onConflict: "error" | "rename" | "overwrite" = "error",
  ) =>
    http<{ moved_count: number; paths: string[]; workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/batch`,
      {
        method: "POST",
        body: JSON.stringify({ action: "move", paths, target_dir: targetDir, on_conflict: onConflict }),
      },
    ),

  batchDeleteNodes: (workspaceId: string, paths: string[]) =>
    http<{ deleted_count: number; workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/batch`,
      { method: "POST", body: JSON.stringify({ action: "delete", paths }) },
    ),

  convertFile: (
    workspaceId: string,
    body: { source_path: string; target_format: "xlsx" | "docx" | "pdf" | "csv" | "md"; dest_path?: string },
  ) =>
    http<{ action: string; file: FolderWorkspaceFileNode; workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/convert`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  deleteNode: (workspaceId: string, path: string) =>
    http<{ deleted_count: number; workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/node?path=${encodeURIComponent(path)}`,
      { method: "DELETE" },
    ),

  searchWorkspace: (
    workspaceId: string,
    body: { query: string; mode?: "hybrid" | "regex" | "fts"; path_glob?: string },
  ) =>
    http<{ query: string; total_matches: number; matches: FolderWorkspaceSearchMatch[] }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/search`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  queryTabular: (
    workspaceId: string,
    body: { path: string; sql_query: string; sheet_name?: string; max_rows?: number },
  ) =>
    http<FolderWorkspaceTabularResponse>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/tabular-query`,
      { method: "POST", body: JSON.stringify(body) },
    ),

  listVersions: (workspaceId: string, path: string) =>
    http<{ path: string; versions: FolderWorkspaceVersionItem[] }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/versions?path=${encodeURIComponent(path)}`,
    ),

  diffVersions: (workspaceId: string, path: string, fromVersion: number, toVersion?: number) => {
    const qs = new URLSearchParams({ path, from_version: String(fromVersion) });
    if (toVersion !== undefined) qs.set("to_version", String(toVersion));
    return http<FolderWorkspaceDiffResponse>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/diff?${qs.toString()}`,
    );
  },

  restoreVersion: (workspaceId: string, path: string, versionNum: number) =>
    http<{ file: FolderWorkspaceFileNode; workspace: FolderWorkspaceSummary }>(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/restore`,
      { method: "POST", body: JSON.stringify({ path, version_num: versionNum }) },
    ),

  downloadFile: async (workspaceId: string, path: string, filename: string) => {
    const blob = await httpBlob(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/download?path=${encodeURIComponent(path)}`,
    );
    downloadBlob(blob, filename);
  },

  exportZip: async (workspaceId: string, slug: string, folder = "", paths?: string[]) => {
    const qs = new URLSearchParams();
    if (folder) qs.set("folder", folder);
    if (paths && paths.length > 0) {
      for (const p of paths) qs.append("paths", p);
    }
    const qStr = qs.toString();
    const blob = await httpBlob(
      `/folder-workspaces/${encodeURIComponent(workspaceId)}/export-zip${qStr ? `?${qStr}` : ""}`,
    );
    const base = slug || "workspace";
    const fname = folder
      ? `${base}-${folder.split("/").pop() || "folder"}.zip`
      : paths && paths.length > 0
        ? `${base}-selection.zip`
        : `${base}.zip`;
    downloadBlob(blob, fname);
  },

  inlineImageUrl: (workspaceId: string, path: string) =>
    `${API_BASE}/folder-workspaces/${encodeURIComponent(workspaceId)}/download?path=${encodeURIComponent(path)}&inline=true`,
};
