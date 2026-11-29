import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "../AuthContext";
import { CopyButton } from "../CopyButton";
import { Markdown } from "../LazyMarkdown";
import { PageIntro } from "../PageIntro";
import { formatError, formatTimestamp } from "../../utils/format";
import {
  fwApi,
  type FolderWorkspaceFileNode,
  type FolderWorkspaceSummary,
  type MessageWorkspaceRef,
  type WorkspaceVisibility,
  type WorkspaceWritePolicy,
} from "./folderWorkspaceApi";

export const FW_DRAG_MIME = "application/x-saw-ws-nodes";
export const FW_MENTION_MIME = "application/x-saw-ws-mention";
const FW_CLIPBOARD_KEY = "saw.fw.clipboard.v1";
const FW_CLIPBOARD_EVENT = "saw-fw-clipboard-change";
const FW_SIDEBAR_TREE_H_KEY = "saw.fw.sidebarTreeHeight";
const FW_FULLPAGE_TREE_W_KEY = "saw.fw.fullPageTreeWidth";

type WorkspaceClipboard = {
  sourceWorkspaceId: string;
  sourceWorkspaceName?: string;
  paths: string[];
  mode: "cut" | "copy";
};

function readWorkspaceClipboard(): WorkspaceClipboard | null {
  try {
    const raw = sessionStorage.getItem(FW_CLIPBOARD_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as WorkspaceClipboard;
    if (
      parsed &&
      typeof parsed.sourceWorkspaceId === "string" &&
      Array.isArray(parsed.paths) &&
      parsed.paths.length > 0 &&
      (parsed.mode === "cut" || parsed.mode === "copy")
    ) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function writeWorkspaceClipboard(clip: WorkspaceClipboard | null): void {
  try {
    if (!clip || clip.paths.length === 0) {
      sessionStorage.removeItem(FW_CLIPBOARD_KEY);
    } else {
      sessionStorage.setItem(FW_CLIPBOARD_KEY, JSON.stringify(clip));
    }
    window.dispatchEvent(new CustomEvent(FW_CLIPBOARD_EVENT));
  } catch {
    /* ignore storage failures */
  }
}

function dedupeTopLevelPaths(paths: string[]): string[] {
  const unique = Array.from(new Set(paths.map((p) => p.trim()).filter(Boolean)));
  unique.sort((a, b) => a.split("/").length - b.split("/").length || a.localeCompare(b));
  const out: string[] = [];
  for (const p of unique) {
    if (out.some((anc) => p === anc || p.startsWith(`${anc}/`))) continue;
    out.push(p);
  }
  return out;
}

function hasInternalDrag(dt: DataTransfer | null): boolean {
  if (!dt) return false;
  return Array.from(dt.types || []).includes(FW_DRAG_MIME);
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function fileIcon(node: FolderWorkspaceFileNode): string {
  if (node.is_folder) return "📁";
  const ext = (node.extension || "").toLowerCase();
  if (ext === ".md" || ext === ".markdown") return "📝";
  if (ext === ".kql" || ext === ".sql") return "⚡";
  if (ext === ".csv" || ext === ".tsv" || ext === ".xlsx" || ext === ".jsonl") return "📊";
  if (ext === ".pdf") return "📕";
  if (ext === ".docx") return "📘";
  if (ext === ".json" || ext === ".yaml" || ext === ".yml") return "🧩";
  if (ext === ".py" || ext === ".ps1" || ext === ".sh" || ext === ".ts" || ext === ".js") return "💻";
  if ([".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg"].includes(ext)) return "🖼️";
  if (node.parse_status === "quarantined") return "☣️";
  return "📄";
}

// Recursively traverse dropped FileSystemEntry items (supports dragging whole local OS folders!)
async function collectDroppedItems(dataTransfer: DataTransfer): Promise<Array<{ file: File; relativePath: string }>> {
  const out: Array<{ file: File; relativePath: string }> = [];
  const items = Array.from(dataTransfer.items || []);

  async function walkEntry(entry: any, prefix: string): Promise<void> {
    if (!entry) return;
    if (entry.isFile) {
      await new Promise<void>((resolve) => {
        entry.file(
          (f: File) => {
            out.push({ file: f, relativePath: prefix ? `${prefix}/${f.name}` : f.name });
            resolve();
          },
          () => resolve(),
        );
      });
    } else if (entry.isDirectory) {
      const dirReader = entry.createReader();
      const entries: any[] = [];
      while (true) {
        // readEntries returns batches of up to 100 entries in Chromium
        const batch: any[] = await new Promise((resolve) => {
          dirReader.readEntries((res: any[]) => resolve(res || []), () => resolve([]));
        });
        if (!batch.length) break;
        entries.push(...batch);
      }
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      for (const child of entries) {
        await walkEntry(child, nextPrefix);
      }
    }
  }

  const webkitEntries = items
    .map((it) => (typeof (it as any).webkitGetAsEntry === "function" ? (it as any).webkitGetAsEntry() : null))
    .filter(Boolean);

  if (webkitEntries.length > 0) {
    for (const ent of webkitEntries) {
      await walkEntry(ent, "");
    }
    if (out.length > 0) return out;
  }

  for (const f of Array.from(dataTransfer.files || [])) {
    out.push({ file: f, relativePath: f.webkitRelativePath || f.name });
  }
  return out;
}

type TreeEntry = {
  node: FolderWorkspaceFileNode;
  depth: number;
  isLastChild: boolean;
  ancestorContinues: boolean[];
  ancestorPaths: string[];
};

function buildVisibleTree(
  files: FolderWorkspaceFileNode[],
  collapsedDirs: Set<string>,
  filterText: string,
): TreeEntry[] {
  const q = filterText.trim().toLowerCase();
  const sorted = [...files].sort((a, b) => {
    if (a.parent_dir === b.parent_dir && a.is_folder !== b.is_folder) {
      return a.is_folder ? -1 : 1;
    }
    return a.path.localeCompare(b.path);
  });

  // Sort hierarchically: parent folders immediately followed by their children (folders first, then files)
  const childrenByParent = new Map<string, FolderWorkspaceFileNode[]>();
  for (const f of sorted) {
    const p = f.parent_dir || "";
    const arr = childrenByParent.get(p) ?? [];
    arr.push(f);
    childrenByParent.set(p, arr);
  }
  for (const arr of childrenByParent.values()) {
    arr.sort((a, b) => {
      if (a.is_folder !== b.is_folder) return a.is_folder ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
  }

  const out: TreeEntry[] = [];
  function walk(parent: string, depth: number, ancestorContinues: boolean[], ancestorPaths: string[]) {
    const rawKids = childrenByParent.get(parent) ?? [];
    const visibleKids = q
      ? rawKids.filter((k) => {
          const matchesSelf = k.path.toLowerCase().includes(q);
          const hasMatchingDescendant =
            k.is_folder && files.some((x) => x.path.startsWith(`${k.path}/`) && x.path.toLowerCase().includes(q));
          return matchesSelf || hasMatchingDescendant;
        })
      : rawKids;

    visibleKids.forEach((k, idx) => {
      const isLastChild = idx === visibleKids.length - 1;
      out.push({
        node: k,
        depth,
        isLastChild,
        ancestorContinues,
        ancestorPaths,
      });
      if (k.is_folder && (q || !collapsedDirs.has(k.path))) {
        walk(
          k.path,
          depth + 1,
          [...ancestorContinues, !isLastChild],
          [...ancestorPaths, k.path],
        );
      }
    });
  }
  walk("", 0, [], []);
  return out;
}

// ----------------------------------------------------------------- 1. Chat Header Workspace Pill
export function FolderWorkspaceHeaderControl({
  activeChatId,
  activeWorkspaceId,
  drawerOpen,
  onSelectWorkspace,
  onToggleDrawer,
  defaultSentinelWorkspaceId,
}: {
  activeChatId: string | null;
  activeWorkspaceId: string | null;
  drawerOpen: boolean;
  onSelectWorkspace: (wsId: string | null) => void;
  onToggleDrawer: () => void;
  defaultSentinelWorkspaceId?: string | null;
}) {
  const qc = useQueryClient();
  const [menuOpen, setMenuOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState("");
  const popRef = useRef<HTMLDivElement | null>(null);

  const listQ = useQuery({
    queryKey: ["folderWorkspaces"],
    queryFn: fwApi.listWorkspaces,
    staleTime: 30_000,
  });
  const workspaces = listQ.data?.workspaces ?? [];
  const currentWs = workspaces.find((w) => w.id === activeWorkspaceId) ?? null;

  useEffect(() => {
    if (!menuOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (popRef.current && !popRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, [menuOpen]);

  async function pickWorkspace(wsId: string | null) {
    onSelectWorkspace(wsId);
    setMenuOpen(false);
    if (activeChatId) {
      try {
        await fwApi.setChatFolderWorkspace(activeChatId, wsId);
        void qc.invalidateQueries({ queryKey: ["chats"] });
      } catch {
        /* ignore */
      }
    }
  }

  async function handleQuickCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!newName.trim() || creating) return;
    setCreating(true);
    try {
      const res = await fwApi.createWorkspace({
        name: newName.trim(),
        sentinel_workspace_id: defaultSentinelWorkspaceId || null,
      });
      await qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
      setNewName("");
      await pickWorkspace(res.workspace.id);
      if (!drawerOpen) onToggleDrawer();
    } finally {
      setCreating(false);
    }
  }

  return (
    <div ref={popRef} className="relative inline-flex items-center gap-1">
      <button
        type="button"
        onClick={() => setMenuOpen((v) => !v)}
        title="Mount or switch a Folder Workspace for this Hunt Chat"
        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-semibold transition ${
          currentWs
            ? "border-indigo-300 bg-indigo-50 text-indigo-900 hover:bg-indigo-100"
            : "border-gray-200 bg-gray-50 text-gray-700 hover:bg-gray-100"
        }`}
      >
        <span>{currentWs?.icon || "📁"}</span>
        <span className="max-w-[155px] truncate">
          {currentWs ? currentWs.name : "Folder Workspace"}
        </span>
        {currentWs && (
          <span className="rounded-full bg-indigo-200/70 px-1.5 py-0.2 font-mono text-[10px] text-indigo-900">
            {currentWs.file_count}
          </span>
        )}
        <span className="text-[10px] opacity-60">▾</span>
      </button>

      {currentWs && (
        <button
          type="button"
          onClick={onToggleDrawer}
          aria-pressed={drawerOpen}
          title={drawerOpen ? "Hide Workspace Explorer split pane" : "Open Workspace Explorer split pane"}
          className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-xs font-semibold transition ${
            drawerOpen
              ? "border-gray-900 bg-gray-900 text-white"
              : "border-gray-200 bg-white text-gray-700 hover:bg-gray-50"
          }`}
        >
          <span>🗂️</span>
          <span className="hidden sm:inline">{drawerOpen ? "Explorer On" : "Explorer"}</span>
        </button>
      )}

      {menuOpen && (
        <div className="absolute right-0 top-full z-50 mt-1.5 w-80 rounded-xl border border-gray-200 bg-white p-2.5 text-xs shadow-xl">
          <div className="mb-1.5 flex items-center justify-between px-1">
            <span className="font-semibold text-gray-900">📁 Mount Folder Workspace</span>
            {currentWs && (
              <button
                type="button"
                onClick={() => void pickWorkspace(null)}
                className="text-[11px] font-medium text-rose-600 hover:underline"
              >
                Unmount
              </button>
            )}
          </div>
          <p className="mb-2 px-1 text-[11px] leading-snug text-gray-500">
            Give this chat read, search, SQL, and file-creation access to a persistent folder tree.
          </p>

          <div className="max-h-48 space-y-1 overflow-y-auto pr-0.5">
            {workspaces.length === 0 ? (
              <div className="rounded-lg border border-dashed border-gray-200 px-3 py-3 text-center text-[11px] text-gray-400">
                No Folder Workspaces yet — create one below.
              </div>
            ) : (
              workspaces.map((w) => {
                const active = w.id === activeWorkspaceId;
                return (
                  <button
                    key={w.id}
                    type="button"
                    onClick={() => {
                      void pickWorkspace(w.id);
                      if (!drawerOpen) onToggleDrawer();
                    }}
                    className={`flex w-full items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-left transition ${
                      active
                        ? "border-indigo-300 bg-indigo-50 text-indigo-950"
                        : "border-gray-100 bg-gray-50/70 text-gray-800 hover:bg-gray-100"
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 font-semibold">
                        <span>{w.icon || "📁"}</span>
                        <span className="truncate">{w.name}</span>
                      </div>
                      <div className="text-[10px] text-gray-500">
                        {w.file_count} file(s) · {formatBytes(w.total_bytes)} ·{" "}
                        {w.write_policy === "read_only" ? "Read-only" : "Read/Write"}
                      </div>
                    </div>
                    {active && <span className="font-bold text-indigo-700">✓</span>}
                  </button>
                );
              })
            )}
          </div>

          <form onSubmit={(e) => void handleQuickCreate(e)} className="mt-2.5 flex gap-1.5 border-t pt-2.5">
            <input
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="New folder workspace name…"
              className="min-w-0 flex-1 rounded-lg border border-gray-300 px-2.5 py-1.5 text-xs focus:border-indigo-500 focus:outline-hidden"
            />
            <button
              type="submit"
              disabled={!newName.trim() || creating}
              className="shrink-0 rounded-lg bg-indigo-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              {creating ? "…" : "+ Create"}
            </button>
          </form>
        </div>
      )}
    </div>
  );
}

// ----------------------------------------------------------------- 2. Composer @file / @folder Mention Bar & + Attach Menu
type AutocompleteItem = {
  key: string;
  insertPath: string;
  label: string;
  kind: "root" | "folder" | "file";
  icon: string;
  meta: string;
};

const IGNORED_UPLOAD_SEGMENTS = new Set([
  ".git",
  "node_modules",
  "__pycache__",
  ".venv",
  "venv",
  ".next",
  "dist",
]);

function shouldSkipLocalUploadPath(relPath: string): boolean {
  const parts = relPath.replace(/\\/g, "/").split("/").filter(Boolean);
  if (parts.length === 0) return true;
  const base = parts[parts.length - 1].toLowerCase();
  if (base === ".ds_store" || base === "thumbs.db") return true;
  return parts.slice(0, -1).some((seg) => IGNORED_UPLOAD_SEGMENTS.has(seg.toLowerCase()));
}

export function ComposerWorkspaceBar({
  workspaceId,
  input,
  pinnedFiles,
  onChangePinnedFiles,
  onInsertMentionInInput,
  onOpenExplorer,
}: {
  workspaceId: string | null;
  input: string;
  pinnedFiles: string[];
  onChangePinnedFiles: (next: string[]) => void;
  onInsertMentionInInput: (newInput: string, path: string) => void;
  onOpenExplorer: (focusPath?: string) => void;
}) {
  const [highlightIdx, setHighlightIdx] = useState<number>(0);
  const [dismissedAtInput, setDismissedAtInput] = useState<string | null>(null);

  const detailQ = useQuery({
    queryKey: ["folderWorkspaceDetail", workspaceId],
    queryFn: () => fwApi.getWorkspaceDetail(workspaceId!),
    enabled: Boolean(workspaceId),
    staleTime: 20_000,
  });

  const rawEntries = detailQ.data?.files ?? [];
  const allFiles = useMemo(() => rawEntries.filter((f) => !f.is_folder), [rawEntries]);

  const folderSummaries = useMemo(() => {
    const dirSet = new Set<string>();
    for (const f of rawEntries) {
      if (f.is_folder && f.path) dirSet.add(f.path);
      if (!f.is_folder && f.path.includes("/")) {
        const parts = f.path.split("/");
        for (let i = 1; i < parts.length; i += 1) {
          dirSet.add(parts.slice(0, i).join("/"));
        }
      }
    }
    return Array.from(dirSet)
      .sort((a, b) => a.localeCompare(b))
      .map((dirPath) => {
        const descendants = allFiles.filter((nf) => nf.path.startsWith(`${dirPath}/`));
        const totalBytes = descendants.reduce((acc, nf) => acc + (nf.size_bytes || 0), 0);
        return {
          path: dirPath,
          name: dirPath.split("/").pop() || dirPath,
          fileCount: descendants.length,
          totalBytes,
        };
      });
  }, [allFiles, rawEntries]);

  const folderCountByPath = useMemo(() => {
    const m = new Map<string, number>();
    for (const d of folderSummaries) m.set(d.path.toLowerCase(), d.fileCount);
    return m;
  }, [folderSummaries]);

  // Detect trailing `@query` token in composer input for fuzzy @folder / @file completion
  const mentionQuery = useMemo(() => {
    if (!workspaceId) return null;
    if (dismissedAtInput !== null && dismissedAtInput === input) return null;
    const m = /(?:^|\s)@([A-Za-z0-9_./()-]*)$/.exec(input);
    return m ? m[1] : null;
  }, [dismissedAtInput, input, workspaceId]);

  const wsName = detailQ.data?.workspace.name || "Workspace";

  const matchingEntries = useMemo<AutocompleteItem[]>(() => {
    if (mentionQuery === null) return [];
    const q = mentionQuery.toLowerCase().replace(/^\/+/, "");
    const out: AutocompleteItem[] = [];

    // 1. Entire Workspace Root option (`@/`)
    if (
      allFiles.length > 0 &&
      (!mentionQuery || mentionQuery === "/" || wsName.toLowerCase().includes(q))
    ) {
      const rootBytes = allFiles.reduce((acc, f) => acc + (f.size_bytes || 0), 0);
      out.push({
        key: "root:/",
        insertPath: "/",
        label: `/ (${wsName} — entire workspace)`,
        kind: "root",
        icon: "🗂️",
        meta: `${allFiles.length} file${allFiles.length === 1 ? "" : "s"} · ${formatBytes(rootBytes)}`,
      });
    }

    // 2. Matching Folders first
    for (const d of folderSummaries) {
      const dLow = d.path.toLowerCase();
      if (!q || dLow.includes(q) || `${dLow}/`.includes(q) || d.name.toLowerCase().includes(q)) {
        out.push({
          key: `dir:${d.path}`,
          insertPath: `${d.path}/`,
          label: `${d.path}/`,
          kind: "folder",
          icon: "📁",
          meta: `Folder · ${d.fileCount} file${d.fileCount === 1 ? "" : "s"}${
            d.totalBytes > 0 ? ` · ${formatBytes(d.totalBytes)}` : ""
          }`,
        });
      }
    }

    // 3. Matching Files
    for (const f of allFiles) {
      if (!q || f.path.toLowerCase().includes(q) || f.name.toLowerCase().includes(q)) {
        out.push({
          key: `file:${f.id}`,
          insertPath: f.path,
          label: f.path,
          kind: "file",
          icon: fileIcon(f),
          meta: f.row_count ? `${f.row_count} rows` : formatBytes(f.size_bytes),
        });
      }
    }

    return out.slice(0, 12);
  }, [allFiles, folderSummaries, mentionQuery, wsName]);

  useEffect(() => {
    setHighlightIdx(0);
  }, [mentionQuery]);

  const selectAutocompleteEntry = useCallback(
    (entry: AutocompleteItem) => {
      const replaced = input.replace(
        /(^|\s)@([A-Za-z0-9_./()-]*)$/,
        `$1@${entry.insertPath} `,
      );
      if (!pinnedFiles.includes(entry.insertPath)) {
        onChangePinnedFiles([...pinnedFiles, entry.insertPath]);
      }
      onInsertMentionInInput(replaced, entry.insertPath);
    },
    [input, onChangePinnedFiles, onInsertMentionInInput, pinnedFiles],
  );

  useEffect(() => {
    if (mentionQuery === null || matchingEntries.length === 0) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const activeTag = (document.activeElement as HTMLElement | null)?.tagName;
      if (activeTag !== "TEXTAREA") return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        e.stopPropagation();
        setHighlightIdx((i) => (i + 1) % matchingEntries.length);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        e.stopPropagation();
        setHighlightIdx((i) => (i - 1 + matchingEntries.length) % matchingEntries.length);
      } else if ((e.key === "Enter" && !e.shiftKey) || e.key === "Tab") {
        const chosen = matchingEntries[Math.min(highlightIdx, matchingEntries.length - 1)];
        if (chosen) {
          e.preventDefault();
          e.stopPropagation();
          selectAutocompleteEntry(chosen);
        }
      } else if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setDismissedAtInput(input);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [highlightIdx, input, matchingEntries, mentionQuery, selectAutocompleteEntry]);

  if (!workspaceId) return null;

  const safeHighlight = Math.min(highlightIdx, Math.max(0, matchingEntries.length - 1));

  return (
    <div className="relative mb-2">
      {/* Fuzzy @folder / @file popup above composer */}
      {mentionQuery !== null && matchingEntries.length > 0 && (
        <div className="absolute bottom-full left-0 z-40 mb-2 w-full max-w-lg rounded-xl border border-indigo-200 bg-white p-1.5 text-xs shadow-xl">
          <div className="flex items-center justify-between border-b border-gray-100 px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-gray-400">
            <span>Pin @folder or @file from 📁 {wsName}</span>
            <span>↑↓ · Enter / Click</span>
          </div>
          <div className="max-h-60 overflow-y-auto pt-1">
            {matchingEntries.map((entry, idx) => {
              const active = idx === safeHighlight;
              const isDir = entry.kind === "folder" || entry.kind === "root";
              return (
                <button
                  key={entry.key}
                  type="button"
                  onMouseEnter={() => setHighlightIdx(idx)}
                  onClick={() => selectAutocompleteEntry(entry)}
                  className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left transition ${
                    active ? "bg-indigo-50 text-indigo-950" : "hover:bg-indigo-50/70"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <span>{entry.icon}</span>
                    <span
                      className={`truncate font-mono font-semibold ${
                        isDir ? "text-indigo-900" : "text-gray-900"
                      }`}
                    >
                      {entry.label}
                    </span>
                  </div>
                  <span
                    className={`shrink-0 rounded-md px-1.5 py-0.2 text-[10px] ${
                      isDir
                        ? "bg-indigo-100/80 font-semibold text-indigo-800"
                        : "text-gray-400"
                    }`}
                  >
                    {entry.meta}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Active Workspace & Pinned @folder / @file Chips Strip */}
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => onOpenExplorer()}
          title="Click to open Workspace Explorer, or type @ in the message box to attach a folder or file"
          className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50/80 px-2.5 py-0.5 text-[11px] font-medium text-indigo-800 hover:bg-indigo-100"
        >
          <span>📁</span>
          <span>{wsName}</span>
          <span className="text-indigo-500">· type @ to pin file or folder</span>
        </button>

        {pinnedFiles.map((p) => {
          const clean = p.replace(/^@/, "").replace(/\/+$/, "");
          const isRoot = p === "/" || p === "@/";
          const isFolder = isRoot || p.endsWith("/") || folderCountByPath.has(clean.toLowerCase());
          const count = isRoot
            ? allFiles.length
            : folderCountByPath.get(clean.toLowerCase());
          return (
            <span
              key={p}
              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                isFolder
                  ? "border-indigo-300 bg-indigo-50 text-indigo-950"
                  : "border-sky-200 bg-sky-50 text-sky-900"
              }`}
            >
              <button
                type="button"
                onClick={() => onOpenExplorer(isRoot ? undefined : clean)}
                className="inline-flex items-center gap-1 hover:underline"
                title={isFolder ? "Inspect folder in Explorer" : "Inspect file in Explorer"}
              >
                <span>{isFolder ? "📁" : "📄"}</span>
                <span>@{p}</span>
                {isFolder && count !== undefined && (
                  <span className="font-sans text-[10px] font-normal text-indigo-700">
                    ({count} file{count === 1 ? "" : "s"})
                  </span>
                )}
              </button>
              <button
                type="button"
                onClick={() => onChangePinnedFiles(pinnedFiles.filter((x) => x !== p))}
                className="ml-0.5 rounded-full px-1 text-sky-700 hover:bg-sky-200/70"
                title={isFolder ? "Unpin folder" : "Unpin file"}
              >
                ×
              </button>
            </span>
          );
        })}
      </div>
    </div>
  );
}

export function ComposerAttachMenuButton({
  activeChatId,
  activeWorkspaceId,
  defaultSentinelWorkspaceId,
  onSelectWorkspace,
  onAddImageFiles,
  onPinPaths,
  onTriggerAtPicker,
}: {
  activeChatId: string | null;
  activeWorkspaceId: string | null;
  defaultSentinelWorkspaceId?: string | null;
  onSelectWorkspace: (workspaceId: string) => void;
  onAddImageFiles: (files: FileList) => void;
  onPinPaths: (paths: string[]) => void;
  onTriggerAtPicker: () => void;
}) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [uploadingLabel, setUploadingLabel] = useState<string>("");
  const [uploadError, setUploadError] = useState<string>("");
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const imgInputRef = useRef<HTMLInputElement | null>(null);
  const filesInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onDocDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocDown);
    return () => document.removeEventListener("mousedown", onDocDown);
  }, [open]);

  async function ensureMountedWorkspace(suggestedName: string): Promise<string> {
    if (activeWorkspaceId) return activeWorkspaceId;
    const created = await fwApi.createWorkspace({
      name: suggestedName.slice(0, 80) || "Attached Folder",
      sentinel_workspace_id: defaultSentinelWorkspaceId || null,
    });
    const newId = created.workspace.id;
    onSelectWorkspace(newId);
    if (activeChatId) {
      try {
        await fwApi.setChatFolderWorkspace(activeChatId, newId);
        void qc.invalidateQueries({ queryKey: ["chats"] });
      } catch {
        /* ignore */
      }
    }
    await qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
    return newId;
  }

  async function uploadAndPinLocalItems(
    rawList: FileList,
    mode: "files" | "folder",
  ) {
    const items = Array.from(rawList)
      .map((file) => ({
        file,
        relativePath: (mode === "folder" ? file.webkitRelativePath || file.name : file.name).replace(
          /\\/g,
          "/",
        ),
      }))
      .filter((it) => !shouldSkipLocalUploadPath(it.relativePath));

    if (items.length === 0) return;

    const topFolder =
      mode === "folder" && items[0].relativePath.includes("/")
        ? items[0].relativePath.split("/")[0]
        : "";

    setUploadError("");
    setUploadingLabel(
      mode === "folder"
        ? `Uploading 📁 ${topFolder || "folder"} (${items.length} file${items.length === 1 ? "" : "s"})…`
        : `Uploading ${items.length} file${items.length === 1 ? "" : "s"}…`,
    );
    try {
      const wsId = await ensureMountedWorkspace(topFolder || items[0].file.name || "Chat Uploads");
      const batchSize = 25;
      const uploadedPaths: string[] = [];
      for (let i = 0; i < items.length; i += batchSize) {
        const slice = items.slice(i, i + batchSize);
        const res = await fwApi.uploadFiles(wsId, slice);
        for (const f of res.files || []) {
          if (!f.is_folder) uploadedPaths.push(f.path);
        }
      }
      await qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", wsId] });
      await qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });

      if (mode === "folder" && topFolder) {
        onPinPaths([`${topFolder}/`]);
      } else if (uploadedPaths.length > 0) {
        onPinPaths(uploadedPaths.slice(0, 6));
      }
    } catch (err) {
      setUploadError(formatError(err));
    } finally {
      setUploadingLabel("");
    }
  }

  return (
    <div ref={wrapRef} className="relative inline-flex items-center gap-1.5">
      <input
        ref={imgInputRef}
        type="file"
        accept="image/*"
        multiple
        className="hidden"
        onChange={(e) => {
          if (e.target.files && e.target.files.length > 0) {
            onAddImageFiles(e.target.files);
          }
          e.target.value = "";
        }}
      />
      <input
        ref={filesInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          if (e.target.files && e.target.files.length > 0) {
            void uploadAndPinLocalItems(e.target.files, "files");
          }
          e.target.value = "";
        }}
      />
      <input
        ref={(el) => {
          folderInputRef.current = el;
          if (el) {
            el.setAttribute("webkitdirectory", "");
            el.setAttribute("directory", "");
          }
        }}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          if (e.target.files && e.target.files.length > 0) {
            void uploadAndPinLocalItems(e.target.files, "folder");
          }
          e.target.value = "";
        }}
      />

      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        title="Attach folder, files, or images"
        aria-label="Attach folder, files, or images"
        className="flex h-9 w-9 items-center justify-center rounded-full text-gray-500 transition hover:bg-gray-100"
      >
        <svg className="h-5 w-5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M10 4.5v11M4.5 10h11" strokeLinecap="round" />
        </svg>
      </button>

      {uploadingLabel && (
        <span className="inline-flex items-center gap-1.5 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-[11px] font-medium text-indigo-800">
          <span className="inline-block h-2 w-2 animate-ping rounded-full bg-indigo-500" />
          {uploadingLabel}
        </span>
      )}
      {uploadError && (
        <span className="rounded-full border border-rose-200 bg-rose-50 px-2.5 py-0.5 text-[11px] text-rose-700">
          {uploadError}
        </span>
      )}

      {open && (
        <div className="absolute bottom-full left-0 z-50 mb-2 w-64 rounded-xl border border-gray-200 bg-white p-1.5 text-xs shadow-xl">
          <button
            type="button"
            onClick={() => {
              setOpen(false);
              folderInputRef.current?.click();
            }}
            className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left font-medium text-gray-800 hover:bg-indigo-50 hover:text-indigo-950"
          >
            <span className="text-sm">📁</span>
            <div>
              <div className="font-semibold">Attach Folder</div>
              <div className="text-[10px] text-gray-500">
                Upload a local folder &amp; pin @folder/
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => {
              setOpen(false);
              filesInputRef.current?.click();
            }}
            className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left font-medium text-gray-800 hover:bg-indigo-50 hover:text-indigo-950"
          >
            <span className="text-sm">📄</span>
            <div>
              <div className="font-semibold">Attach Files</div>
              <div className="text-[10px] text-gray-500">
                Upload .kql, .csv, .xlsx, .pdf, .docx, logs…
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => {
              setOpen(false);
              imgInputRef.current?.click();
            }}
            className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left font-medium text-gray-800 hover:bg-gray-100"
          >
            <span className="text-sm">🖼️</span>
            <div>
              <div className="font-semibold">Attach Images</div>
              <div className="text-[10px] text-gray-500">
                Screenshots &amp; diagrams for vision analysis
              </div>
            </div>
          </button>

          {activeWorkspaceId && (
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onTriggerAtPicker();
              }}
              className="mt-1 flex w-full items-center gap-2.5 border-t border-gray-100 px-2.5 pt-2 pb-1.5 text-left font-medium text-indigo-800 hover:bg-indigo-50 rounded-b-lg"
            >
              <span className="text-sm">🗂️</span>
              <div>
                <div className="font-semibold">Pin from Mounted Workspace</div>
                <div className="text-[10px] text-indigo-600/80">
                  Pick an existing @folder/ or @file
                </div>
              </div>
            </button>
          )}
        </div>
      )}
    </div>
  );
}

// ----------------------------------------------------------------- 3. Message Artifact Strip & Save-to-Workspace Action
export function MessageWorkspaceRefsStrip({
  refs,
  onOpenFile,
}: {
  refs?: MessageWorkspaceRef[] | null;
  onOpenFile: (workspaceId: string | undefined, path: string, openDiff?: boolean) => void;
}) {
  if (!Array.isArray(refs) || refs.length === 0) return null;
  return (
    <div className="mt-2 flex flex-wrap gap-1.5">
      {refs.map((r, idx) => {
        const isEdit = r.kind === "edited";
        const isPinned = r.kind === "pinned_input";
        const labelPrefix =
          r.kind === "created"
            ? "📄 Created"
            : r.kind === "edited"
              ? "✏️ Edited"
              : r.kind === "kql_export"
                ? "📊 Exported KQL →"
                : r.kind === "mkdir"
                  ? "📁 Folder"
                  : isPinned
                    ? r.path === "/" || r.path.endsWith("/")
                      ? "📁 @Pinned Folder"
                      : "📎 @Pinned"
                    : "📄 Updated";
        return (
          <button
            key={`${r.path}-${idx}`}
            type="button"
            onClick={() => onOpenFile(r.workspace_id, r.path, isEdit)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium shadow-2xs transition ${
              isPinned
                ? "border-sky-200 bg-sky-50 text-sky-900 hover:bg-sky-100"
                : "border-emerald-200 bg-emerald-50/80 text-emerald-900 hover:bg-emerald-100"
            }`}
          >
            <span>{labelPrefix}</span>
            <code className="font-mono font-bold">{r.path}</code>
            {r.version_num && <span className="text-[10px] opacity-75">v{r.version_num}</span>}
            {isEdit && (r.added_lines !== undefined || r.removed_lines !== undefined) && (
              <span className="font-mono text-[10px]">
                (+{r.added_lines ?? 0} / -{r.removed_lines ?? 0})
              </span>
            )}
            {r.row_count !== undefined && r.kind === "kql_export" && (
              <span className="text-[10px] opacity-80">({r.row_count} rows)</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function SaveMessageToWorkspaceButton({
  activeWorkspaceId,
  chatId,
  messageId,
  content,
  suggestedSlug,
  onSaved,
}: {
  activeWorkspaceId: string | null;
  chatId: string | null;
  messageId: string;
  content: string;
  suggestedSlug?: string;
  onSaved?: (workspaceId: string, path: string) => void;
}) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [targetWsId, setTargetWsId] = useState<string>(activeWorkspaceId || "");
  const [pathInput, setPathInput] = useState<string>(
    () => `reports/${(suggestedSlug || "hunt-note").replace(/[^a-z0-9_-]+/gi, "-").toLowerCase().slice(0, 40)}.md`,
  );
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");

  const listQ = useQuery({
    queryKey: ["folderWorkspaces"],
    queryFn: fwApi.listWorkspaces,
    enabled: open,
    staleTime: 30_000,
  });
  const workspaces = listQ.data?.workspaces ?? [];

  useEffect(() => {
    if (activeWorkspaceId) setTargetWsId(activeWorkspaceId);
    else if (!targetWsId && workspaces[0]?.id) setTargetWsId(workspaces[0].id);
  }, [activeWorkspaceId, targetWsId, workspaces]);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!targetWsId || !pathInput.trim() || busy) return;
    setBusy(true);
    setMsg("");
    try {
      const res = await fwApi.writeFile(targetWsId, {
        path: pathInput.trim(),
        content,
        mode: "overwrite",
        change_summary: "Saved assistant response from Hunt Chat",
        source_chat_id: chatId,
        source_message_id: messageId,
      });
      await qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", targetWsId] });
      await qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
      setOpen(false);
      onSaved?.(targetWsId, res.file.path);
    } catch (err) {
      setMsg(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="relative inline-block">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        title="Save this response into a Folder Workspace"
        className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-gray-500 transition hover:bg-gray-100 hover:text-gray-800"
      >
        <span>📁</span>
        <span>Save to Workspace</span>
      </button>
      {open && (
        <form
          onSubmit={(e) => void handleSave(e)}
          className="absolute bottom-full left-0 z-50 mb-1.5 w-72 space-y-2 rounded-xl border border-gray-200 bg-white p-3 text-xs shadow-xl"
        >
          <div className="flex items-center justify-between font-semibold text-gray-900">
            <span>📁 Save Response to Workspace</span>
            <button type="button" onClick={() => setOpen(false)} className="text-gray-400 hover:text-gray-700">
              ✕
            </button>
          </div>
          <select
            value={targetWsId}
            onChange={(e) => setTargetWsId(e.target.value)}
            className="w-full rounded-lg border border-gray-300 bg-white px-2 py-1.5 text-xs"
          >
            {workspaces.length === 0 ? (
              <option value="">Create a Folder Workspace first</option>
            ) : (
              workspaces.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.icon} {w.name}
                </option>
              ))
            )}
          </select>
          <div className="flex items-center gap-1">
            {(
              [
                [".md", "📝 Markdown"],
                [".docx", "📘 Word"],
                [".pdf", "📕 PDF"],
                [".xlsx", "📊 Excel"],
              ] as const
            ).map(([ext, lbl]) => {
              const active = pathInput.trim().toLowerCase().endsWith(ext);
              return (
                <button
                  key={ext}
                  type="button"
                  onClick={() =>
                    setPathInput((prev) => {
                      const trimmed = prev.trim() || "reports/summary.md";
                      const replaced = trimmed.replace(/\.[a-z0-9]+$/i, "");
                      return `${replaced}${ext}`;
                    })
                  }
                  className={`flex-1 rounded-md border px-1.5 py-1 text-[10px] font-semibold transition ${
                    active
                      ? "border-indigo-600 bg-indigo-50 text-indigo-800"
                      : "border-gray-200 bg-gray-50 text-gray-600 hover:bg-gray-100"
                  }`}
                >
                  {lbl}
                </button>
              );
            })}
          </div>
          <input
            value={pathInput}
            onChange={(e) => setPathInput(e.target.value)}
            placeholder="reports/summary.docx"
            className="w-full rounded-lg border border-gray-300 px-2.5 py-1.5 font-mono text-xs"
          />
          {msg && <div className="text-[11px] text-rose-600">{msg}</div>}
          <button
            type="submit"
            disabled={!targetWsId || !pathInput.trim() || busy}
            className="w-full rounded-lg bg-indigo-600 py-1.5 font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            {busy ? "Saving…" : "Save File"}
          </button>
        </form>
      )}
    </div>
  );
}

// ----------------------------------------------------------------- 4. Core Workspace Explorer + File/SQL/Diff Workbench
export function FolderWorkspaceSplitDrawer({
  workspaceId,
  focusPath,
  initialOpenDiff = false,
  embeddedFullPage = false,
  onClose,
  onPinToChat,
  onAskInChat,
  onOpenInKqlWorkbench,
}: {
  workspaceId: string;
  focusPath?: string | null;
  initialOpenDiff?: boolean;
  embeddedFullPage?: boolean;
  onClose?: () => void;
  onPinToChat?: (path: string) => void;
  onAskInChat?: (prompt: string) => void;
  onOpenInKqlWorkbench?: (kql: string) => void;
}) {
  const qc = useQueryClient();
  const { user } = useAuth();
  const [navTab, setNavTab] = useState<"tree" | "search" | "settings">("tree");
  const [treeFilter, setTreeFilter] = useState("");
  const [collapsedDirs, setCollapsedDirs] = useState<Set<string>>(() => new Set());
  const [selectedPath, setSelectedPath] = useState<string>(focusPath || "");
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(() =>
    focusPath ? new Set([focusPath]) : new Set(),
  );
  const [lastClickedPath, setLastClickedPath] = useState<string>(focusPath || "");
  const [activeFolderContext, setActiveFolderContext] = useState<string>("");
  const [clipboard, setClipboard] = useState<WorkspaceClipboard | null>(() => readWorkspaceClipboard());
  const [renamingPath, setRenamingPath] = useState<string>("");
  const [renameInput, setRenameInput] = useState<string>("");
  const [contextMenu, setContextMenu] = useState<{
    x: number;
    y: number;
    targetNode: FolderWorkspaceFileNode | null;
    targetFolder: string;
    actionPaths: string[];
  } | null>(null);
  const [moveModal, setMoveModal] = useState<{
    paths: string[];
    destDir: string;
    newSubfolder: string;
  } | null>(null);
  const [conflictModal, setConflictModal] = useState<{
    title: string;
    detail: string;
    onResolve: (strategy: "rename" | "overwrite") => void;
  } | null>(null);
  const [dropTargetDir, setDropTargetDir] = useState<string | null>(null);
  const [sidebarTreeHeight, setSidebarTreeHeight] = useState<number>(() => {
    try {
      const n = Number(localStorage.getItem(FW_SIDEBAR_TREE_H_KEY));
      return Number.isFinite(n) && n >= 120 && n <= 560 ? n : 250;
    } catch {
      return 250;
    }
  });
  const [fullPageTreeWidth, setFullPageTreeWidth] = useState<number>(() => {
    try {
      const n = Number(localStorage.getItem(FW_FULLPAGE_TREE_W_KEY));
      return Number.isFinite(n) && n >= 220 && n <= 640 ? n : 310;
    } catch {
      return 310;
    }
  });
  const [fileTab, setFileTab] = useState<"preview" | "edit" | "history">("preview");
  const [editorDraft, setEditorDraft] = useState<string>("");
  const [commitNote, setCommitNote] = useState<string>("");
  const [dragOver, setDragOver] = useState(false);
  const [unpackZipOnUpload, setUnpackZipOnUpload] = useState(true);
  const [banner, setBanner] = useState<{ text: string; ok: boolean } | null>(null);

  // Quick New File / New Folder inline prompt
  const [creatingKind, setCreatingKind] = useState<"" | "file" | "folder">("");
  const [newPathInput, setNewPathInput] = useState("");

  // Search state
  const [searchQuery, setSearchQuery] = useState("");
  const [searchMode, setSearchMode] = useState<"hybrid" | "regex" | "fts">("hybrid");

  // Tabular SQL state
  const [sqlInput, setSqlInput] = useState("SELECT * FROM data LIMIT 50");
  const [activeSql, setActiveSql] = useState("SELECT * FROM data LIMIT 50");
  const [selectedSheet, setSelectedSheet] = useState("");

  // Version diff selection
  const [diffFromVer, setDiffFromVer] = useState<number | null>(null);

  const fileUploadRef = useRef<HTMLInputElement | null>(null);
  const folderUploadRef = useRef<HTMLInputElement | null>(null);
  const renameInputRef = useRef<HTMLInputElement | null>(null);
  const contextMenuRef = useRef<HTMLDivElement | null>(null);
  const dragExpandTimerRef = useRef<number | null>(null);
  const uploadTargetDirRef = useRef<string>("");
  const treeScrollRef = useRef<HTMLDivElement | null>(null);
  const previewScrollRef = useRef<HTMLDivElement | null>(null);

  const detailQ = useQuery({
    queryKey: ["folderWorkspaceDetail", workspaceId],
    queryFn: () => fwApi.getWorkspaceDetail(workspaceId),
    enabled: Boolean(workspaceId),
    staleTime: 10_000,
  });

  const ws = detailQ.data?.workspace;
  const files = detailQ.data?.files ?? [];

  useEffect(() => {
    if (focusPath) {
      setSelectedPath(focusPath);
      setFileTab(initialOpenDiff ? "history" : "preview");
    }
  }, [focusPath, initialOpenDiff]);

  useEffect(() => {
    if (!selectedPath && files.length > 0) {
      const firstFile = files.find((f) => !f.is_folder);
      if (firstFile) setSelectedPath(firstFile.path);
    }
  }, [files, selectedPath]);

  const selectedNode = useMemo(
    () => files.find((f) => f.path === selectedPath && !f.is_folder) ?? null,
    [files, selectedPath],
  );

  const fileReadQ = useQuery({
    queryKey: ["folderWorkspaceFile", workspaceId, selectedNode?.path, selectedNode?.version_num],
    queryFn: () => fwApi.readFile(workspaceId, selectedNode!.path, 1, 3000),
    enabled: Boolean(selectedNode && !selectedNode.is_folder),
    staleTime: 15_000,
  });

  useEffect(() => {
    if (fileReadQ.data?.raw_slice !== undefined) {
      setEditorDraft(fileReadQ.data.raw_slice);
    }
  }, [fileReadQ.data?.raw_slice, selectedNode?.path, selectedNode?.version_num]);

  useEffect(() => {
    setSqlInput("SELECT * FROM data LIMIT 50");
    setActiveSql("SELECT * FROM data LIMIT 50");
    setSelectedSheet("");
    setDiffFromVer(null);
    if (previewScrollRef.current) {
      previewScrollRef.current.scrollTop = 0;
    }
    if (selectedNode && [".xlsx", ".docx", ".pdf"].includes(selectedNode.extension) && fileTab === "edit") {
      setFileTab("preview");
    }
  }, [selectedNode?.path]);

  const isTabular = selectedNode?.parse_status === "tabular";

  const tabularQ = useQuery({
    queryKey: [
      "folderWorkspaceTabular",
      workspaceId,
      selectedNode?.path,
      selectedNode?.version_num,
      activeSql,
      selectedSheet,
    ],
    queryFn: () =>
      fwApi.queryTabular(workspaceId, {
        path: selectedNode!.path,
        sql_query: activeSql,
        sheet_name: selectedSheet || undefined,
        max_rows: 150,
      }),
    enabled: Boolean(isTabular && selectedNode && fileTab === "preview"),
    retry: false,
  });

  const versionsQ = useQuery({
    queryKey: ["folderWorkspaceVersions", workspaceId, selectedNode?.path, selectedNode?.version_num],
    queryFn: () => fwApi.listVersions(workspaceId, selectedNode!.path),
    enabled: Boolean(selectedNode && fileTab === "history"),
  });

  const versions = versionsQ.data?.versions ?? [];
  const effectiveFromVer =
    diffFromVer ?? (versions.length >= 2 ? versions[1].version_num : versions[0]?.version_num ?? null);

  const diffQ = useQuery({
    queryKey: ["folderWorkspaceDiff", workspaceId, selectedNode?.path, effectiveFromVer, selectedNode?.version_num],
    queryFn: () =>
      fwApi.diffVersions(workspaceId, selectedNode!.path, effectiveFromVer!, selectedNode!.version_num),
    enabled: Boolean(
      selectedNode &&
        fileTab === "history" &&
        effectiveFromVer !== null &&
        effectiveFromVer !== selectedNode.version_num,
    ),
  });

  const searchMut = useMutation({
    mutationFn: () => fwApi.searchWorkspace(workspaceId, { query: searchQuery, mode: searchMode }),
  });

  const uploadMut = useMutation({
    mutationFn: (payload: { items: Array<{ file: File; relativePath?: string }>; targetDir?: string }) =>
      fwApi.uploadFiles(workspaceId, payload.items, {
        targetDir: payload.targetDir || undefined,
        unpackZip: unpackZipOnUpload,
      }),
    onSuccess: (res, vars) => {
      const destLabel = vars.targetDir ? ` into /${vars.targetDir}` : "";
      setBanner({ text: `Uploaded & indexed ${res.uploaded_count} file(s)${destLabel}.`, ok: true });
      void qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", workspaceId] });
      void qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
      if (res.files[0]?.path) {
        setSelectedPath(res.files[0].path);
        setSelectedPaths(new Set([res.files[0].path]));
      }
    },
    onError: (err) => setBanner({ text: formatError(err), ok: false }),
  });

  const saveEditMut = useMutation({
    mutationFn: () =>
      fwApi.writeFile(workspaceId, {
        path: selectedNode!.path,
        content: editorDraft,
        mode: "overwrite",
        change_summary: commitNote.trim() || "Edited in Workspace Explorer",
      }),
    onSuccess: (res) => {
      setCommitNote("");
      setBanner({ text: `Saved ${res.file.path} (v${res.file.version_num}).`, ok: true });
      setFileTab("preview");
      void qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", workspaceId] });
      void qc.invalidateQueries({ queryKey: ["folderWorkspaceFile", workspaceId, res.file.path] });
      void qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
    },
    onError: (err) => setBanner({ text: formatError(err), ok: false }),
  });

  const createNodeMut = useMutation({
    mutationFn: async () => {
      const p = newPathInput.trim();
      if (creatingKind === "folder") {
        await fwApi.createFolder(workspaceId, p);
        return { path: p, isFolder: true };
      }
      const res = await fwApi.writeFile(workspaceId, {
        path: p,
        content: p.endsWith(".md") ? `# ${p.split("/").pop()}\n\n` : "",
        mode: "create",
        change_summary: "Created in Workspace Explorer",
      });
      return { path: res.file.path, isFolder: false };
    },
    onSuccess: (res) => {
      setCreatingKind("");
      setNewPathInput("");
      void qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", workspaceId] });
      void qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
      if (!res.isFolder) {
        setSelectedPath(res.path);
        setFileTab("edit");
      }
    },
    onError: (err) => setBanner({ text: formatError(err), ok: false }),
  });

  const restoreMut = useMutation({
    mutationFn: (ver: number) => fwApi.restoreVersion(workspaceId, selectedNode!.path, ver),
    onSuccess: (res) => {
      setBanner({ text: `Restored ${res.file.path} → v${res.file.version_num}.`, ok: true });
      void qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", workspaceId] });
      void qc.invalidateQueries({ queryKey: ["folderWorkspaceVersions", workspaceId, res.file.path] });
    },
    onError: (err) => setBanner({ text: formatError(err), ok: false }),
  });

  const visibleTree = useMemo(
    () => buildVisibleTree(files, collapsedDirs, treeFilter),
    [collapsedDirs, files, treeFilter],
  );

  const canWrite = useMemo(() => {
    if (!ws) return true;
    if (ws.write_policy !== "read_only") return true;
    return Boolean(user && (user.subject === ws.owner_user_id || user.role === "admin"));
  }, [user, ws]);

  const allFolders = useMemo(
    () => files.filter((f) => f.is_folder).sort((a, b) => a.path.localeCompare(b.path)),
    [files],
  );

  const fileByPath = useMemo(() => {
    const m = new Map<string, FolderWorkspaceFileNode>();
    for (const f of files) m.set(f.path, f);
    return m;
  }, [files]);

  // Sync cross-tab / cross-drawer clipboard updates
  useEffect(() => {
    const sync = () => setClipboard(readWorkspaceClipboard());
    window.addEventListener(FW_CLIPBOARD_EVENT, sync);
    return () => window.removeEventListener(FW_CLIPBOARD_EVENT, sync);
  }, []);

  // Close context menu on outside click, scroll, or Escape
  useEffect(() => {
    if (!contextMenu) return;
    function onDown(ev: MouseEvent) {
      if (contextMenuRef.current && !contextMenuRef.current.contains(ev.target as Node)) {
        setContextMenu(null);
      }
    }
    function onKey(ev: KeyboardEvent) {
      if (ev.key === "Escape") setContextMenu(null);
    }
    document.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [contextMenu]);

  useEffect(() => {
    return () => {
      if (dragExpandTimerRef.current !== null) {
        window.clearTimeout(dragExpandTimerRef.current);
      }
    };
  }, []);

  const refreshWorkspaceQueries = useCallback(
    async (extraWsId?: string) => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", workspaceId] }),
        ...(extraWsId && extraWsId !== workspaceId
          ? [qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", extraWsId] })]
          : []),
        qc.invalidateQueries({ queryKey: ["folderWorkspaces"] }),
      ]);
    },
    [qc, workspaceId],
  );

  const effectiveActionPaths = useCallback(
    (fallbackPath?: string): string[] => {
      if (fallbackPath) {
        if (selectedPaths.has(fallbackPath) && selectedPaths.size > 0) {
          return dedupeTopLevelPaths(Array.from(selectedPaths));
        }
        return [fallbackPath];
      }
      if (selectedPaths.size > 0) return dedupeTopLevelPaths(Array.from(selectedPaths));
      if (selectedPath) return [selectedPath];
      return [];
    },
    [selectedPath, selectedPaths],
  );

  const defaultTargetDir = useMemo(() => {
    if (activeFolderContext && fileByPath.get(activeFolderContext)?.is_folder) {
      return activeFolderContext;
    }
    if (selectedNode?.parent_dir) return selectedNode.parent_dir;
    return "";
  }, [activeFolderContext, fileByPath, selectedNode?.parent_dir]);

  function startInlineRename(path: string) {
    if (!canWrite) return;
    const node = fileByPath.get(path);
    if (!node) return;
    setContextMenu(null);
    setRenamingPath(node.path);
    setRenameInput(node.name);
    window.requestAnimationFrame(() => {
      const el = renameInputRef.current;
      if (!el) return;
      el.focus();
      if (!node.is_folder && node.extension && node.name.length > node.extension.length) {
        el.setSelectionRange(0, node.name.length - node.extension.length);
      } else {
        el.select();
      }
    });
  }

  async function commitInlineRename(oldPath: string, rawNewName: string) {
    const node = fileByPath.get(oldPath);
    setRenamingPath("");
    const trimmed = rawNewName.trim().replace(/^\/+|\/+$/g, "");
    if (!node || !trimmed || trimmed === node.name) return;
    const destPath = trimmed.includes("/")
      ? trimmed
      : node.parent_dir
        ? `${node.parent_dir}/${trimmed}`
        : trimmed;
    if (destPath === oldPath) return;
    try {
      const res = await fwApi.moveNode(workspaceId, oldPath, destPath, "error");
      if (selectedPath === oldPath) {
        setSelectedPath(res.path);
      } else if (selectedPath.startsWith(`${oldPath}/`)) {
        setSelectedPath(`${res.path}${selectedPath.slice(oldPath.length)}`);
      }
      setSelectedPaths(new Set([res.path]));
      setBanner({ text: `Renamed to ${res.path}.`, ok: true });
      await refreshWorkspaceQueries();
    } catch (err) {
      const msg = formatError(err);
      if (/already exists|409/i.test(msg)) {
        setConflictModal({
          title: "Destination name already exists",
          detail: `"${destPath}" already exists in this workspace.`,
          onResolve: (strategy) => {
            setConflictModal(null);
            void fwApi
              .moveNode(workspaceId, oldPath, destPath, strategy)
              .then(async (res) => {
                if (selectedPath === oldPath) setSelectedPath(res.path);
                setSelectedPaths(new Set([res.path]));
                setBanner({ text: `Renamed to ${res.path}.`, ok: true });
                await refreshWorkspaceQueries();
              })
              .catch((e2) => setBanner({ text: formatError(e2), ok: false }));
          },
        });
      } else {
        setBanner({ text: msg, ok: false });
      }
    }
  }

  function stageClipboard(paths: string[], mode: "cut" | "copy") {
    const clean = dedupeTopLevelPaths(paths);
    if (!clean.length) return;
    if (mode === "cut" && !canWrite) return;
    writeWorkspaceClipboard({
      sourceWorkspaceId: workspaceId,
      sourceWorkspaceName: ws?.name,
      paths: clean,
      mode,
    });
    setBanner({
      text: `${mode === "cut" ? "Cut" : "Copied"} ${clean.length} item(s) to clipboard — right-click any folder or press Ctrl+V to paste.`,
      ok: true,
    });
  }

  async function executeMovePaths(
    paths: string[],
    targetDir: string,
    conflictStrategy: "error" | "rename" | "overwrite" = "error",
  ) {
    const clean = dedupeTopLevelPaths(paths);
    if (!clean.length || !canWrite) return;
    // Prevent moving a folder into itself or its own descendant
    for (const p of clean) {
      const n = fileByPath.get(p);
      if (n?.is_folder && (targetDir === p || targetDir.startsWith(`${p}/`))) {
        setBanner({ text: `Cannot move folder "${n.name}" inside itself.`, ok: false });
        return;
      }
    }
    // Skip items already inside targetDir
    const actionable = clean.filter((p) => {
      const curParent = p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "";
      return curParent !== targetDir;
    });
    if (actionable.length === 0) return;

    try {
      const res = await fwApi.batchMoveNodes(workspaceId, actionable, targetDir, conflictStrategy);
      if (selectedPath) {
        const movedIdx = actionable.findIndex(
          (src) => selectedPath === src || selectedPath.startsWith(`${src}/`),
        );
        if (movedIdx >= 0 && res.paths[movedIdx]) {
          const src = actionable[movedIdx];
          const dst = res.paths[movedIdx];
          setSelectedPath(selectedPath === src ? dst : `${dst}${selectedPath.slice(src.length)}`);
        }
      }
      if (targetDir) {
        setCollapsedDirs((prev) => {
          const next = new Set(prev);
          next.delete(targetDir);
          return next;
        });
      }
      setSelectedPaths(new Set(res.paths));
      setBanner({
        text: `Moved ${actionable.length} item(s) to ${targetDir ? `/${targetDir}` : "workspace root"}.`,
        ok: true,
      });
      await refreshWorkspaceQueries();
    } catch (err) {
      const msg = formatError(err);
      if (conflictStrategy === "error" && /already exists|409/i.test(msg)) {
        setConflictModal({
          title: "Item already exists in destination",
          detail: msg,
          onResolve: (strategy) => {
            setConflictModal(null);
            void executeMovePaths(actionable, targetDir, strategy);
          },
        });
      } else {
        setBanner({ text: msg, ok: false });
      }
    }
  }

  async function executePaste(targetDir: string) {
    const clip = readWorkspaceClipboard();
    if (!clip || clip.paths.length === 0 || !canWrite) return;
    try {
      if (clip.mode === "cut") {
        if (clip.sourceWorkspaceId === workspaceId) {
          await executeMovePaths(clip.paths, targetDir, "error");
          writeWorkspaceClipboard(null);
        } else {
          const res = await fwApi.copyNodes(workspaceId, {
            paths: clip.paths,
            target_dir: targetDir,
            source_workspace_id: clip.sourceWorkspaceId,
            on_conflict: "rename",
          });
          try {
            await fwApi.batchDeleteNodes(clip.sourceWorkspaceId, clip.paths);
          } catch {
            /* source workspace may be read-only; keep copied items */
          }
          writeWorkspaceClipboard(null);
          setSelectedPaths(new Set(res.paths));
          if (res.paths[0] && !fileByPath.get(res.paths[0])?.is_folder) {
            setSelectedPath(res.paths[0]);
          }
          setBanner({
            text: `Moved ${res.paths.length} item(s) from ${clip.sourceWorkspaceName || "workspace"} into ${targetDir ? `/${targetDir}` : "root"}.`,
            ok: true,
          });
          await refreshWorkspaceQueries(clip.sourceWorkspaceId);
        }
      } else {
        const res = await fwApi.copyNodes(workspaceId, {
          paths: clip.paths,
          target_dir: targetDir,
          source_workspace_id: clip.sourceWorkspaceId,
          on_conflict: "rename",
        });
        if (targetDir) {
          setCollapsedDirs((prev) => {
            const next = new Set(prev);
            next.delete(targetDir);
            return next;
          });
        }
        setSelectedPaths(new Set(res.paths));
        if (res.paths.length === 1) {
          const single = res.paths[0];
          const srcFirst = fileByPath.get(clip.paths[0]);
          if (!srcFirst?.is_folder) setSelectedPath(single);
        }
        setBanner({
          text: `Pasted ${res.paths.length} item(s) into ${targetDir ? `/${targetDir}` : "workspace root"}.`,
          ok: true,
        });
        await refreshWorkspaceQueries();
      }
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  async function executeDuplicate(paths: string[]) {
    const clean = dedupeTopLevelPaths(paths);
    if (!clean.length || !canWrite) return;
    try {
      // Duplicate each item into its own parent folder with auto-rename (`(copy)`)
      const createdAll: string[] = [];
      for (const p of clean) {
        const parent = p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "";
        const res = await fwApi.copyNodes(workspaceId, {
          paths: [p],
          target_dir: parent,
          on_conflict: "rename",
        });
        createdAll.push(...res.paths);
      }
      setSelectedPaths(new Set(createdAll));
      if (createdAll.length === 1 && !fileByPath.get(clean[0])?.is_folder) {
        setSelectedPath(createdAll[0]);
      }
      setBanner({ text: `Duplicated ${createdAll.length} item(s).`, ok: true });
      await refreshWorkspaceQueries();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  async function executeDownloadPaths(paths: string[]) {
    const clean = dedupeTopLevelPaths(paths);
    if (!clean.length || !ws) return;
    try {
      if (clean.length === 1) {
        const single = fileByPath.get(clean[0]);
        if (single && !single.is_folder) {
          await fwApi.downloadFile(workspaceId, single.path, single.name);
          return;
        }
        if (single && single.is_folder) {
          await fwApi.exportZip(workspaceId, ws.slug, single.path);
          return;
        }
      }
      await fwApi.exportZip(workspaceId, ws.slug, "", clean);
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  async function handleDeletePaths(paths: string[]) {
    const clean = dedupeTopLevelPaths(paths);
    if (!clean.length || !canWrite) return;
    const hasFolder = clean.some((p) => fileByPath.get(p)?.is_folder);
    if ((clean.length > 1 || hasFolder) && typeof window !== "undefined") {
      const ok = window.confirm(
        clean.length === 1
          ? `Delete folder "${clean[0]}" and all files inside it?`
          : `Delete ${clean.length} selected items from ${ws?.name || "this workspace"}?`,
      );
      if (!ok) return;
    }
    try {
      if (clean.length === 1) {
        await fwApi.deleteNode(workspaceId, clean[0]);
      } else {
        await fwApi.batchDeleteNodes(workspaceId, clean);
      }
      if (clean.some((p) => selectedPath === p || selectedPath.startsWith(`${p}/`))) {
        setSelectedPath("");
      }
      setSelectedPaths((prev) => {
        const next = new Set(prev);
        for (const p of clean) {
          for (const k of Array.from(next)) {
            if (k === p || k.startsWith(`${p}/`)) next.delete(k);
          }
        }
        return next;
      });
      setBanner({ text: `Deleted ${clean.length} item(s).`, ok: true });
      await refreshWorkspaceQueries();
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  async function onDropZone(e: React.DragEvent, explicitTargetDir = "") {
    e.preventDefault();
    setDragOver(false);
    setDropTargetDir(null);
    if (dragExpandTimerRef.current !== null) {
      window.clearTimeout(dragExpandTimerRef.current);
      dragExpandTimerRef.current = null;
    }

    if (hasInternalDrag(e.dataTransfer)) {
      e.stopPropagation();
      if (!canWrite) return;
      try {
        const payload = JSON.parse(e.dataTransfer.getData(FW_DRAG_MIME) || "{}") as {
          workspaceId?: string;
          paths?: string[];
        };
        const dragPaths = Array.isArray(payload.paths) ? payload.paths : [];
        if (!dragPaths.length) return;
        const isCopy = e.altKey || e.ctrlKey || (payload.workspaceId && payload.workspaceId !== workspaceId);
        if (isCopy) {
          const res = await fwApi.copyNodes(workspaceId, {
            paths: dragPaths,
            target_dir: explicitTargetDir,
            source_workspace_id: payload.workspaceId || workspaceId,
            on_conflict: "rename",
          });
          setSelectedPaths(new Set(res.paths));
          setBanner({
            text: `Copied ${res.paths.length} item(s) into ${explicitTargetDir ? `/${explicitTargetDir}` : "workspace root"}.`,
            ok: true,
          });
          await refreshWorkspaceQueries(payload.workspaceId);
        } else {
          await executeMovePaths(dragPaths, explicitTargetDir, "error");
        }
      } catch (err) {
        setBanner({ text: formatError(err), ok: false });
      }
      return;
    }

    const collected = await collectDroppedItems(e.dataTransfer);
    if (collected.length > 0) {
      uploadMut.mutate({ items: collected, targetDir: explicitTargetDir });
    }
  }

  function startSidebarTreeResize(e: React.MouseEvent) {
    e.preventDefault();
    const startY = e.clientY;
    const startH = sidebarTreeHeight;
    function onMove(ev: MouseEvent) {
      const next = Math.max(120, Math.min(540, startH + (ev.clientY - startY)));
      setSidebarTreeHeight(next);
      try {
        localStorage.setItem(FW_SIDEBAR_TREE_H_KEY, String(next));
      } catch {
        /* ignore */
      }
    }
    function onUp() {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    }
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  }

  function startFullPageTreeResize(e: React.MouseEvent) {
    e.preventDefault();
    const startX = e.clientX;
    const startW = fullPageTreeWidth;
    function onMove(ev: MouseEvent) {
      const next = Math.max(220, Math.min(640, startW + (ev.clientX - startX)));
      setFullPageTreeWidth(next);
      try {
        localStorage.setItem(FW_FULLPAGE_TREE_W_KEY, String(next));
      } catch {
        /* ignore */
      }
    }
    function onUp() {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    }
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  }

  function scrollTreeRowIntoView(path: string) {
    window.requestAnimationFrame(() => {
      const container = treeScrollRef.current;
      if (!container) return;
      const escaped =
        typeof CSS !== "undefined" && CSS.escape
          ? CSS.escape(path)
          : path.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
      const rowEl = container.querySelector<HTMLElement>(`[data-tree-path="${escaped}"]`);
      rowEl?.scrollIntoView({ block: "nearest" });
    });
  }

  function revealActiveFileInTree() {
    if (!selectedPath) return;
    const parts = selectedPath.split("/");
    if (parts.length > 1) {
      setCollapsedDirs((prev) => {
        const next = new Set(prev);
        let cur = "";
        for (let i = 0; i < parts.length - 1; i += 1) {
          cur = cur ? `${cur}/${parts[i]}` : parts[i];
          next.delete(cur);
        }
        return next;
      });
    }
    scrollTreeRowIntoView(selectedPath);
  }

  const allFoldersCollapsed =
    allFolders.length > 0 && allFolders.every((f) => collapsedDirs.has(f.path));

  function toggleCollapseExpandAll() {
    if (allFoldersCollapsed) {
      setCollapsedDirs(new Set());
    } else {
      setCollapsedDirs(new Set(allFolders.map((f) => f.path)));
    }
  }

  function onTreeKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    const tag = (e.target as HTMLElement | null)?.tagName?.toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select") return;
    const mod = e.ctrlKey || e.metaKey;
    if (!mod && (e.key === "ArrowDown" || e.key === "ArrowUp") && visibleTree.length > 0) {
      e.preventDefault();
      const anchor = lastClickedPath || selectedPath || visibleTree[0].node.path;
      const curIdx = visibleTree.findIndex((t) => t.node.path === anchor);
      const delta = e.key === "ArrowDown" ? 1 : -1;
      const nextIdx =
        curIdx < 0
          ? 0
          : Math.max(0, Math.min(visibleTree.length - 1, curIdx + delta));
      const nextNode = visibleTree[nextIdx].node;
      setSelectedPaths(new Set([nextNode.path]));
      setLastClickedPath(nextNode.path);
      setActiveFolderContext(nextNode.is_folder ? nextNode.path : nextNode.parent_dir || "");
      if (!nextNode.is_folder) {
        setSelectedPath(nextNode.path);
      }
      scrollTreeRowIntoView(nextNode.path);
      return;
    }
    if (!mod && (e.key === "ArrowLeft" || e.key === "ArrowRight") && visibleTree.length > 0) {
      const anchor = lastClickedPath || selectedPath;
      const curNode = anchor ? fileByPath.get(anchor) : undefined;
      if (curNode?.is_folder) {
        e.preventDefault();
        setCollapsedDirs((prev) => {
          const next = new Set(prev);
          if (e.key === "ArrowLeft") next.add(curNode.path);
          else next.delete(curNode.path);
          return next;
        });
        return;
      }
      if (e.key === "ArrowLeft" && curNode?.parent_dir) {
        e.preventDefault();
        setSelectedPaths(new Set([curNode.parent_dir]));
        setLastClickedPath(curNode.parent_dir);
        setActiveFolderContext(curNode.parent_dir);
        scrollTreeRowIntoView(curNode.parent_dir);
        return;
      }
    }
    if (mod && e.key.toLowerCase() === "a") {
      e.preventDefault();
      setSelectedPaths(new Set(visibleTree.map((t) => t.node.path)));
      return;
    }
    if (mod && e.key.toLowerCase() === "c") {
      const paths = effectiveActionPaths();
      if (paths.length) {
        e.preventDefault();
        stageClipboard(paths, "copy");
      }
      return;
    }
    if (mod && e.key.toLowerCase() === "x") {
      const paths = effectiveActionPaths();
      if (paths.length && canWrite) {
        e.preventDefault();
        stageClipboard(paths, "cut");
      }
      return;
    }
    if (mod && e.key.toLowerCase() === "v") {
      if (clipboard && clipboard.paths.length > 0 && canWrite) {
        e.preventDefault();
        void executePaste(defaultTargetDir);
      }
      return;
    }
    if (mod && e.key.toLowerCase() === "d") {
      const paths = effectiveActionPaths();
      if (paths.length && canWrite) {
        e.preventDefault();
        void executeDuplicate(paths);
      }
      return;
    }
    if (e.key === "F2") {
      const paths = effectiveActionPaths();
      if (paths.length === 1 && canWrite) {
        e.preventDefault();
        startInlineRename(paths[0]);
      }
      return;
    }
    if (e.key === "Delete") {
      const paths = effectiveActionPaths();
      if (paths.length && canWrite) {
        e.preventDefault();
        void handleDeletePaths(paths);
      }
      return;
    }
    if (e.key === "Escape") {
      if (selectedPaths.size > 1) {
        setSelectedPaths(selectedPath ? new Set([selectedPath]) : new Set());
      } else if (clipboard?.mode === "cut") {
        writeWorkspaceClipboard(null);
      }
    }
  }

  async function handleUpdatePolicy(patch: {
    write_policy?: WorkspaceWritePolicy;
    visibility?: WorkspaceVisibility;
  }) {
    try {
      await fwApi.updateWorkspace(workspaceId, patch);
      void qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", workspaceId] });
      void qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
      setBanner({ text: "Updated workspace settings.", ok: true });
    } catch (err) {
      setBanner({ text: formatError(err), ok: false });
    }
  }

  const containerCls = embeddedFullPage
    ? "flex h-full min-h-0 w-full flex-col rounded-2xl border border-gray-200 bg-white shadow-2xs overflow-hidden"
    : "flex h-full w-full max-w-[540px] shrink-0 flex-col border-l border-gray-200 bg-white shadow-xl sm:w-[500px] xl:w-[560px]";

  return (
    <aside
      className={containerCls}
      onDragOver={(e) => {
        if (hasInternalDrag(e.dataTransfer)) return;
        e.preventDefault();
        setDragOver(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragOver(false);
      }}
      onDrop={(e) => void onDropZone(e, "")}
    >
      {/* Hidden File & Recursive Directory Inputs */}
      <input
        ref={fileUploadRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          const list = Array.from(e.target.files || []).map((f) => ({ file: f, relativePath: f.name }));
          const tDir = uploadTargetDirRef.current;
          uploadTargetDirRef.current = "";
          if (list.length) uploadMut.mutate({ items: list, targetDir: tDir });
          e.target.value = "";
        }}
      />
      <input
        ref={(el) => {
          folderUploadRef.current = el;
          if (el) {
            el.setAttribute("webkitdirectory", "");
            el.setAttribute("directory", "");
          }
        }}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          const list = Array.from(e.target.files || []).map((f) => ({
            file: f,
            relativePath: f.webkitRelativePath || f.name,
          }));
          const tDir = uploadTargetDirRef.current;
          uploadTargetDirRef.current = "";
          if (list.length) uploadMut.mutate({ items: list, targetDir: tDir });
          e.target.value = "";
        }}
      />

      {/* Explorer Header */}
      <div className="border-b border-gray-200 bg-gray-50 px-4 py-3 text-gray-900">
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-base">{ws?.icon || "📁"}</span>
              <h2 className="truncate text-sm font-semibold text-gray-900">
                {ws?.name || "Folder Workspace"}
              </h2>
              {ws && (
                <span className="rounded-full border border-gray-200 bg-white px-2 py-0.5 font-mono text-[10px] text-gray-600">
                  {ws.file_count} files · {formatBytes(ws.total_bytes)}
                </span>
              )}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-500">
              Workspace Explorer · Drag &amp; drop files or folders · Search, SQL &amp; AI Read/Write
            </div>
          </div>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close Workspace Explorer"
              className="rounded-lg p-1.5 text-gray-400 hover:bg-gray-200/70 hover:text-gray-800"
            >
              ✕
            </button>
          )}
        </div>

        {/* Mode Tabs & Upload Actions */}
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-gray-200 pt-2.5 text-xs">
          <div className="inline-flex rounded-lg border border-gray-200 bg-white p-0.5">
            {(
              [
                ["tree", "📂 Explorer"],
                ["search", "🔎 Search"],
                ["settings", "⚙️ Policy"],
              ] as const
            ).map(([id, lbl]) => (
              <button
                key={id}
                type="button"
                onClick={() => setNavTab(id)}
                className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
                  navTab === id ? "bg-indigo-600 text-white shadow-2xs" : "text-gray-600 hover:text-gray-900"
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1">
            {canWrite && (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setCreatingKind("file");
                    setNewPathInput(defaultTargetDir ? `${defaultTargetDir}/new-note.md` : "notes/new-note.md");
                  }}
                  title="Create new text/markdown/KQL file"
                  className="rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-100"
                >
                  + File
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setCreatingKind("folder");
                    setNewPathInput(defaultTargetDir ? `${defaultTargetDir}/subfolder` : "logs");
                  }}
                  title="Create subfolder"
                  className="rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-100"
                >
                  + Folder
                </button>
                <button
                  type="button"
                  onClick={() => {
                    uploadTargetDirRef.current = defaultTargetDir;
                    fileUploadRef.current?.click();
                  }}
                  disabled={uploadMut.isPending}
                  className="rounded-md bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
                >
                  {uploadMut.isPending ? "Uploading…" : "⬆ Files/.zip"}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    uploadTargetDirRef.current = defaultTargetDir;
                    folderUploadRef.current?.click();
                  }}
                  disabled={uploadMut.isPending}
                  title="Upload an entire local folder hierarchy"
                  className="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-1 text-[11px] font-semibold text-indigo-700 hover:bg-indigo-100"
                >
                  📂 Folder
                </button>
              </>
            )}
            {ws && (
              <button
                type="button"
                onClick={() => void fwApi.exportZip(ws.id, ws.slug)}
                title="Download entire workspace as .zip"
                className="rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-100"
              >
                ⬇ .zip
              </button>
            )}
          </div>
        </div>
      </div>

      {dragOver && (
        <div className="border-b-2 border-indigo-500 bg-indigo-50 px-4 py-3 text-center text-xs font-semibold text-indigo-800">
          📥 Drop files, `.zip` archives, or entire folders here to index into {ws?.name}
        </div>
      )}

      {banner && (
        <div
          className={`flex items-center justify-between px-3.5 py-2 text-xs ${
            banner.ok ? "bg-emerald-50 text-emerald-800 border-b border-emerald-200" : "bg-rose-50 text-rose-700 border-b border-rose-200"
          }`}
        >
          <span>{banner.text}</span>
          <button type="button" onClick={() => setBanner(null)} className="opacity-60 hover:opacity-100">
            ✕
          </button>
        </div>
      )}

      {creatingKind && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (newPathInput.trim()) createNodeMut.mutate();
          }}
          className="flex items-center gap-1.5 border-b bg-gray-50 px-3 py-2 text-xs"
        >
          <span className="font-semibold text-gray-700">
            {creatingKind === "folder" ? "📁 New Folder:" : "📄 New File:"}
          </span>
          <input
            autoFocus
            value={newPathInput}
            onChange={(e) => setNewPathInput(e.target.value)}
            placeholder={creatingKind === "folder" ? "e.g. evidence/aws" : "e.g. reports/findings.md"}
            className="min-w-0 flex-1 rounded-md border border-gray-300 bg-white px-2 py-1 font-mono text-xs"
          />
          <button
            type="submit"
            disabled={!newPathInput.trim() || createNodeMut.isPending}
            className="rounded-md bg-gray-900 px-2.5 py-1 font-semibold text-white"
          >
            Create
          </button>
          <button
            type="button"
            onClick={() => setCreatingKind("")}
            className="rounded-md px-2 py-1 text-gray-500 hover:bg-gray-200"
          >
            Cancel
          </button>
        </form>
      )}

      {/* Main Explorer Content */}
      {navTab === "settings" && ws ? (
        <div className="flex-1 space-y-4 overflow-y-auto p-4 text-xs">
          <div className="rounded-xl border bg-gray-50 p-3.5 space-y-3">
            <div>
              <div className="font-semibold text-gray-900">Agent Write Policy</div>
              <p className="text-[11px] text-gray-500">
                Controls how Hunt Chat AI tools (`ws_write_file`, `ws_edit_file`, `ws_save_kql_results`) modify files.
              </p>
              <select
                value={ws.write_policy}
                onChange={(e) => void handleUpdatePolicy({ write_policy: e.target.value as WorkspaceWritePolicy })}
                className="mt-1.5 w-full rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs font-medium"
              >
                <option value="auto_versioned">Auto-save with Version History &amp; Undo (Recommended)</option>
                <option value="confirm_overwrite">Allow New Files; Protect Existing Files from Overwrite</option>
                <option value="read_only">Read-Only Knowledge Base (Disable AI Writes)</option>
              </select>
            </div>

            <div>
              <div className="font-semibold text-gray-900">Workspace Visibility</div>
              <select
                value={ws.visibility}
                onChange={(e) => void handleUpdatePolicy({ visibility: e.target.value as WorkspaceVisibility })}
                className="mt-1.5 w-full rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs font-medium"
              >
                <option value="tenant">Shared with SOC Team (Tenant)</option>
                <option value="private">Private (Only Me)</option>
              </select>
            </div>

            <label className="flex items-center gap-2 pt-1">
              <input
                type="checkbox"
                checked={unpackZipOnUpload}
                onChange={(e) => setUnpackZipOnUpload(e.target.checked)}
                className="rounded-sm"
              />
              <span className="text-gray-700">Automatically unpack `.zip` archives into folder tree on upload</span>
            </label>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => void fwApi.exportZip(ws.id, ws.slug)}
              className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 font-semibold text-gray-800 hover:bg-gray-50"
            >
              ⬇ Download Entire Workspace (.zip)
            </button>
          </div>
        </div>
      ) : navTab === "search" ? (
        <div className="flex flex-1 flex-col overflow-hidden p-3 text-xs">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (searchQuery.trim()) searchMut.mutate();
            }}
            className="flex gap-1.5"
          >
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search regex, IP, UPN, CVE, or keywords across all files…"
              className="min-w-0 flex-1 rounded-lg border border-gray-300 px-3 py-1.5 font-mono text-xs focus:border-indigo-500 focus:outline-hidden"
            />
            <select
              value={searchMode}
              onChange={(e) => setSearchMode(e.target.value as "hybrid" | "regex" | "fts")}
              className="rounded-lg border border-gray-200 bg-gray-50 px-2 py-1.5 text-[11px]"
            >
              <option value="hybrid">Hybrid</option>
              <option value="regex">Regex</option>
              <option value="fts">BM25</option>
            </select>
            <button
              type="submit"
              disabled={!searchQuery.trim() || searchMut.isPending}
              className="rounded-lg bg-indigo-600 px-3 py-1.5 font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              {searchMut.isPending ? "…" : "Search"}
            </button>
          </form>

          <div className="mt-3 flex-1 space-y-2 overflow-y-auto">
            {searchMut.data?.matches.map((m, idx) => (
              <div
                key={`${m.file_id}-${m.line}-${idx}`}
                onClick={() => {
                  setSelectedPath(m.path);
                  setNavTab("tree");
                  setFileTab("preview");
                }}
                className="cursor-pointer rounded-xl border border-gray-200 bg-white p-2.5 hover:border-indigo-400"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-indigo-700">
                    {m.path}:{m.line}
                  </span>
                  <span className="rounded-full bg-gray-100 px-2 py-0.5 text-[10px] text-gray-600">
                    {m.match_type}
                  </span>
                </div>
                <pre className="mt-1.5 overflow-x-auto rounded-md border border-gray-200 bg-gray-50 p-2 font-mono text-[10px] text-gray-800">
                  {m.snippet}
                </pre>
              </div>
            ))}
            {searchMut.isSuccess && searchMut.data.matches.length === 0 && (
              <div className="py-8 text-center text-gray-400">No matches found across indexed files.</div>
            )}
          </div>
        </div>
      ) : (
        <div
          className={
            embeddedFullPage
              ? "flex min-h-0 flex-1 flex-col overflow-hidden md:flex-row"
              : "flex min-h-0 flex-1 flex-col overflow-hidden"
          }
        >
          {/* Top / Left Collapsible File Tree (independently scrollable) */}
          <div
            tabIndex={0}
            onKeyDown={onTreeKeyDown}
            style={
              embeddedFullPage
                ? ({ "--fw-tree-w": `${fullPageTreeWidth}px` } as React.CSSProperties)
                : { height: `${sidebarTreeHeight}px` }
            }
            className={
              embeddedFullPage
                ? "flex h-64 min-h-0 w-full shrink-0 flex-col overflow-hidden border-b border-gray-200 bg-gray-50/70 focus:outline-hidden md:h-full md:w-(--fw-tree-w) md:border-r md:border-b-0"
                : "flex shrink-0 flex-col overflow-hidden border-b border-gray-200 bg-gray-50/70 focus:outline-hidden"
            }
          >
            <div className="sticky top-0 z-10 space-y-1.5 border-b border-gray-200/80 bg-gray-50 px-2.5 py-1.5">
              <div className="flex items-center gap-1">
                <input
                  value={treeFilter}
                  onChange={(e) => setTreeFilter(e.target.value)}
                  placeholder="Filter files by name or path…"
                  className="min-w-0 flex-1 rounded-md border border-gray-200 bg-white px-2.5 py-1 text-xs focus:border-indigo-500 focus:outline-hidden"
                />
                {selectedPath && (
                  <button
                    type="button"
                    onClick={revealActiveFileInTree}
                    title="Reveal & scroll to active file in tree"
                    className="shrink-0 rounded-md border border-gray-200 bg-white px-1.5 py-1 text-[11px] text-gray-600 hover:bg-gray-100 hover:text-gray-900"
                  >
                    🎯
                  </button>
                )}
                {allFolders.length > 0 && (
                  <button
                    type="button"
                    onClick={toggleCollapseExpandAll}
                    title={allFoldersCollapsed ? "Expand all folders" : "Collapse all folders"}
                    className="shrink-0 rounded-md border border-gray-200 bg-white px-1.5 py-1 font-mono text-[11px] font-bold text-gray-600 hover:bg-gray-100 hover:text-gray-900"
                  >
                    {allFoldersCollapsed ? "⊞" : "⊟"}
                  </button>
                )}
              </div>

              {/* Multi-Selection Quick Toolbar */}
              {selectedPaths.size > 1 && (
                <div className="flex flex-wrap items-center justify-between gap-1 rounded-lg border border-indigo-200 bg-indigo-50/90 px-2 py-1 text-[10px] font-semibold text-indigo-950">
                  <span>{selectedPaths.size} selected</span>
                  <div className="flex flex-wrap items-center gap-1">
                    {canWrite && (
                      <button
                        type="button"
                        onClick={() => stageClipboard(Array.from(selectedPaths), "cut")}
                        title="Cut selection (Ctrl+X)"
                        className="rounded bg-white px-1.5 py-0.5 text-gray-800 shadow-2xs hover:bg-gray-100"
                      >
                        ✂ Cut
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => stageClipboard(Array.from(selectedPaths), "copy")}
                      title="Copy selection (Ctrl+C)"
                      className="rounded bg-white px-1.5 py-0.5 text-gray-800 shadow-2xs hover:bg-gray-100"
                    >
                      📋 Copy
                    </button>
                    {canWrite && (
                      <button
                        type="button"
                        onClick={() =>
                          setMoveModal({
                            paths: dedupeTopLevelPaths(Array.from(selectedPaths)),
                            destDir: defaultTargetDir,
                            newSubfolder: "",
                          })
                        }
                        title="Move selection to folder"
                        className="rounded bg-white px-1.5 py-0.5 text-gray-800 shadow-2xs hover:bg-gray-100"
                      >
                        📂 Move
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void executeDownloadPaths(Array.from(selectedPaths))}
                      title="Download selection (.zip)"
                      className="rounded bg-white px-1.5 py-0.5 text-gray-800 shadow-2xs hover:bg-gray-100"
                    >
                      ⬇ .zip
                    </button>
                    {canWrite && (
                      <button
                        type="button"
                        onClick={() => void handleDeletePaths(Array.from(selectedPaths))}
                        title="Delete selected items"
                        className="rounded bg-rose-50 px-1.5 py-0.5 text-rose-700 hover:bg-rose-100"
                      >
                        🗑
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setSelectedPaths(selectedPath ? new Set([selectedPath]) : new Set())}
                      title="Clear multi-selection"
                      className="px-1 text-indigo-700 hover:text-indigo-950"
                    >
                      ✕
                    </button>
                  </div>
                </div>
              )}

              {/* Active Clipboard Paste Strip */}
              {clipboard && clipboard.paths.length > 0 && canWrite && (
                <div className="flex items-center justify-between gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-2 py-1 text-[10px] font-semibold text-amber-950">
                  <span className="truncate">
                    {clipboard.mode === "cut" ? "✂ Cut" : "📋 Copied"} {clipboard.paths.length} item
                    {clipboard.paths.length === 1 ? "" : "s"}
                  </span>
                  <div className="flex shrink-0 items-center gap-1">
                    <button
                      type="button"
                      onClick={() => void executePaste(defaultTargetDir)}
                      className="rounded bg-amber-600 px-2 py-0.5 font-bold text-white hover:bg-amber-700"
                    >
                      📥 Paste {defaultTargetDir ? `→ /${defaultTargetDir.split("/").pop()}` : "→ /root"}
                    </button>
                    <button
                      type="button"
                      onClick={() => writeWorkspaceClipboard(null)}
                      title="Clear clipboard"
                      className="px-1 text-amber-800 hover:text-amber-950"
                    >
                      ✕
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div
              ref={treeScrollRef}
              className={`min-h-0 flex-1 overflow-x-auto overflow-y-auto p-1.5 transition ${
                dropTargetDir === "__root__" ? "bg-indigo-50/70 ring-2 ring-inset ring-indigo-400" : ""
              }`}
              onContextMenu={(e) => {
                if (e.target !== e.currentTarget) return;
                e.preventDefault();
                setContextMenu({
                  x: e.clientX,
                  y: e.clientY,
                  targetNode: null,
                  targetFolder: "",
                  actionPaths: [],
                });
              }}
              onDragOver={(e) => {
                if (!canWrite) return;
                if (e.target === e.currentTarget) {
                  e.preventDefault();
                  e.stopPropagation();
                  e.dataTransfer.dropEffect = e.altKey || e.ctrlKey ? "copy" : "move";
                  setDropTargetDir("__root__");
                }
              }}
              onDragLeave={(e) => {
                if (e.target === e.currentTarget && dropTargetDir === "__root__") {
                  setDropTargetDir(null);
                }
              }}
              onDrop={(e) => {
                if (e.target === e.currentTarget) {
                  void onDropZone(e, "");
                }
              }}
            >
              {visibleTree.length === 0 ? (
                <div className="rounded-xl border border-dashed border-gray-300 bg-white m-1 p-4 text-center text-xs text-gray-500">
                  <div className="text-lg">📂</div>
                  <div className="mt-1 font-semibold text-gray-800">Drop files or folders here</div>
                  <div className="mt-0.5 text-[11px] text-gray-400">
                    Supports `.csv`, `.xlsx`, `.pdf`, `.docx`, `.md`, `.kql`, `.json`, `.log`, `.py`, `.zip`, and screenshots.
                  </div>
                </div>
              ) : (
                <>
                  {visibleTree.map(({ node, depth, isLastChild, ancestorContinues, ancestorPaths }) => {
                    const isPrimarySelected = !node.is_folder && node.path === selectedPath;
                    const isMultiSelected = selectedPaths.has(node.path);
                    const isSelected = isPrimarySelected || isMultiSelected;
                    const isCollapsed = node.is_folder && collapsedDirs.has(node.path);
                    const isRenaming = renamingPath === node.path;
                    const isCutItem =
                      clipboard?.mode === "cut" &&
                      clipboard.sourceWorkspaceId === workspaceId &&
                      clipboard.paths.some((p) => node.path === p || node.path.startsWith(`${p}/`));
                    const rowDropFolder = node.is_folder ? node.path : node.parent_dir || "";
                    const isFolderDropActive = node.is_folder && dropTargetDir === node.path;
                    const activeBranchFolder =
                      dropTargetDir && dropTargetDir !== "__root__"
                        ? dropTargetDir
                        : selectedNode?.parent_dir || activeFolderContext;
                    const isParentBranchActive =
                      Boolean(node.parent_dir) && node.parent_dir === activeBranchFolder;
                    const iocCount =
                      (node.extracted_iocs?.ips?.length ?? 0) +
                      (node.extracted_iocs?.cves?.length ?? 0) +
                      (node.extracted_iocs?.users?.length ?? 0);

                    function openRowContextMenu(clientX: number, clientY: number) {
                      const nextPaths = selectedPaths.has(node.path)
                        ? dedupeTopLevelPaths(Array.from(selectedPaths))
                        : [node.path];
                      if (!selectedPaths.has(node.path)) {
                        setSelectedPaths(new Set([node.path]));
                        setLastClickedPath(node.path);
                        if (!node.is_folder) setSelectedPath(node.path);
                      }
                      setActiveFolderContext(rowDropFolder);
                      setContextMenu({
                        x: clientX,
                        y: clientY,
                        targetNode: node,
                        targetFolder: rowDropFolder,
                        actionPaths: nextPaths,
                      });
                    }

                    return (
                      <div
                        key={node.id}
                        data-tree-path={node.path}
                        draggable={!isRenaming}
                        onDragStart={(e) => {
                          const dragList = selectedPaths.has(node.path)
                            ? dedupeTopLevelPaths(Array.from(selectedPaths))
                            : [node.path];
                          if (!selectedPaths.has(node.path)) {
                            setSelectedPaths(new Set([node.path]));
                          }
                          const mentionList = dragList.map((p) =>
                            fileByPath.get(p)?.is_folder ? `${p}/` : p,
                          );
                          e.dataTransfer.effectAllowed = "copyMove";
                          e.dataTransfer.setData(
                            FW_DRAG_MIME,
                            JSON.stringify({ workspaceId, paths: dragList }),
                          );
                          e.dataTransfer.setData(
                            FW_MENTION_MIME,
                            JSON.stringify({ workspaceId, paths: mentionList }),
                          );
                          e.dataTransfer.setData(
                            "text/plain",
                            mentionList.map((p) => `@${p}`).join(" "),
                          );
                        }}
                        onDragEnd={() => {
                          setDropTargetDir(null);
                          if (dragExpandTimerRef.current !== null) {
                            window.clearTimeout(dragExpandTimerRef.current);
                            dragExpandTimerRef.current = null;
                          }
                        }}
                        onDragOver={(e) => {
                          if (!canWrite) return;
                          e.preventDefault();
                          e.stopPropagation();
                          e.dataTransfer.dropEffect = e.altKey || e.ctrlKey ? "copy" : "move";
                          const targetDirKey = rowDropFolder || "__root__";
                          if (dropTargetDir !== targetDirKey) {
                            setDropTargetDir(targetDirKey);
                          }
                          if (node.is_folder && isCollapsed && dragExpandTimerRef.current === null) {
                            dragExpandTimerRef.current = window.setTimeout(() => {
                              setCollapsedDirs((prev) => {
                                const next = new Set(prev);
                                next.delete(node.path);
                                return next;
                              });
                              dragExpandTimerRef.current = null;
                            }, 500);
                          }
                        }}
                        onDragLeave={() => {
                          if (dragExpandTimerRef.current !== null) {
                            window.clearTimeout(dragExpandTimerRef.current);
                            dragExpandTimerRef.current = null;
                          }
                        }}
                        onDrop={(e) => void onDropZone(e, rowDropFolder)}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          openRowContextMenu(e.clientX, e.clientY);
                        }}
                        onClick={(e) => {
                          if (isRenaming) return;
                          const mod = e.ctrlKey || e.metaKey;
                          if (e.shiftKey && lastClickedPath) {
                            const visiblePaths = visibleTree.map((t) => t.node.path);
                            const i1 = visiblePaths.indexOf(lastClickedPath);
                            const i2 = visiblePaths.indexOf(node.path);
                            if (i1 >= 0 && i2 >= 0) {
                              const [lo, hi] = i1 <= i2 ? [i1, i2] : [i2, i1];
                              setSelectedPaths(new Set(visiblePaths.slice(lo, hi + 1)));
                              if (!node.is_folder) setSelectedPath(node.path);
                              return;
                            }
                          }
                          if (mod) {
                            setSelectedPaths((prev) => {
                              const next = new Set(prev);
                              if (next.has(node.path)) next.delete(node.path);
                              else next.add(node.path);
                              return next;
                            });
                            setLastClickedPath(node.path);
                            if (!node.is_folder) setSelectedPath(node.path);
                            setActiveFolderContext(rowDropFolder);
                            return;
                          }
                          setSelectedPaths(new Set([node.path]));
                          setLastClickedPath(node.path);
                          setActiveFolderContext(rowDropFolder);
                          if (node.is_folder) {
                            setCollapsedDirs((prev) => {
                              const next = new Set(prev);
                              if (next.has(node.path)) next.delete(node.path);
                              else next.add(node.path);
                              return next;
                            });
                          } else {
                            setSelectedPath(node.path);
                          }
                        }}
                        className="group flex cursor-pointer select-none items-stretch pl-1 text-xs"
                      >
                        {/* Left Tree Connector Gutter (│ ancestor rails + ├─ / └─ rounded elbows) */}
                        {depth > 0 && (
                          <div className="flex shrink-0 select-none items-stretch" aria-hidden>
                            {ancestorContinues.slice(0, depth - 1).map((continues, colIdx) => {
                              const ancFolder = ancestorPaths[colIdx] || "";
                              const ancActive = Boolean(ancFolder) && ancFolder === activeBranchFolder;
                              return (
                                <span
                                  key={colIdx}
                                  title={ancFolder ? `Collapse /${ancFolder}` : undefined}
                                  onClick={(ev) => {
                                    if (!ancFolder) return;
                                    ev.stopPropagation();
                                    setCollapsedDirs((prev) => new Set(prev).add(ancFolder));
                                  }}
                                  className="relative w-[18px] shrink-0"
                                >
                                  {continues && (
                                    <span
                                      className={`absolute inset-y-0 left-[9px] w-px transition-colors ${
                                        ancActive ? "bg-indigo-400" : "bg-slate-300/90"
                                      }`}
                                    />
                                  )}
                                </span>
                              );
                            })}

                            {/* Immediate Parent Tee (├─) or Last-Child Rounded Elbow (└─) */}
                            <span className="relative w-[18px] shrink-0">
                              {isLastChild ? (
                                <span
                                  className={`absolute top-0 left-[9px] right-0.5 h-[calc(50%+1px)] rounded-bl-[5px] border-b border-l transition-colors ${
                                    isParentBranchActive ? "border-indigo-400" : "border-slate-300/90"
                                  }`}
                                />
                              ) : (
                                <>
                                  <span
                                    className={`absolute inset-y-0 left-[9px] w-px transition-colors ${
                                      isParentBranchActive ? "bg-indigo-400" : "bg-slate-300/90"
                                    }`}
                                  />
                                  <span
                                    className={`absolute top-1/2 left-[9px] right-0.5 h-px transition-colors ${
                                      isParentBranchActive ? "bg-indigo-400" : "bg-slate-300/90"
                                    }`}
                                  />
                                </>
                              )}
                            </span>
                          </div>
                        )}

                        {/* Right Item Pill (sits cleanly to the right of tree connector rails) */}
                        <div
                          className={`my-px flex min-w-0 flex-1 items-center justify-between gap-1.5 rounded-lg py-1 pr-1.5 pl-1 transition ${
                            isFolderDropActive
                              ? "bg-indigo-100 font-semibold text-indigo-950 ring-2 ring-indigo-500"
                              : isPrimarySelected
                                ? "bg-indigo-600 font-semibold text-white shadow-2xs"
                                : isSelected
                                  ? "bg-indigo-100/90 font-semibold text-indigo-950 ring-1 ring-indigo-300"
                                  : "text-gray-800 hover:bg-gray-200/70"
                          } ${isCutItem ? "border border-dashed border-amber-400 opacity-55" : ""}`}
                        >
                          <div className="flex min-w-0 flex-1 items-center gap-1.5">
                            {node.is_folder && (
                              <span className="flex w-[14px] shrink-0 items-center justify-center text-[10px] opacity-75">
                                {isCollapsed ? "▸" : "▾"}
                              </span>
                            )}
                            <span className="shrink-0">{fileIcon(node)}</span>

                            {isRenaming ? (
                              <input
                                ref={renameInputRef}
                                value={renameInput}
                                onClick={(e) => e.stopPropagation()}
                                onChange={(e) => setRenameInput(e.target.value)}
                                onBlur={() => void commitInlineRename(node.path, renameInput)}
                                onKeyDown={(e) => {
                                  e.stopPropagation();
                                  if (e.key === "Enter") {
                                    e.preventDefault();
                                    void commitInlineRename(node.path, renameInput);
                                  } else if (e.key === "Escape") {
                                    e.preventDefault();
                                    setRenamingPath("");
                                  }
                                }}
                                className="min-w-0 flex-1 rounded border border-indigo-400 bg-white px-1.5 py-0.5 font-mono text-[11px] font-normal text-gray-900 focus:outline-hidden"
                              />
                            ) : (
                              <span className="truncate font-mono text-[11px]">{node.name}</span>
                            )}

                            {!isRenaming && isCutItem && (
                              <span className="shrink-0 rounded-sm bg-amber-100 px-1 text-[9px] font-bold text-amber-900">
                                ✂
                              </span>
                            )}
                            {!isRenaming && !node.is_folder && node.created_by_kind === "assistant" && (
                              <span
                                className={`shrink-0 rounded-sm px-1 text-[9px] font-bold ${
                                  isPrimarySelected ? "bg-white/20 text-white" : "bg-violet-100 text-violet-800"
                                }`}
                              >
                                AI
                              </span>
                            )}
                            {!isRenaming && !node.is_folder && node.created_by_kind === "kql_export" && (
                              <span
                                className={`shrink-0 rounded-sm px-1 text-[9px] font-bold ${
                                  isPrimarySelected ? "bg-white/20 text-white" : "bg-emerald-100 text-emerald-800"
                                }`}
                              >
                                KQL
                              </span>
                            )}
                            {!isRenaming && !node.is_folder && node.version_num > 1 && (
                              <span className={`shrink-0 text-[9px] ${isPrimarySelected ? "text-indigo-100" : "text-gray-400"}`}>
                                v{node.version_num}
                              </span>
                            )}
                          </div>

                          {!isRenaming && (
                            <div className="flex shrink-0 items-center gap-0.5">
                              {!node.is_folder && iocCount > 0 && (
                                <span
                                  title="Auto-extracted IOCs in file"
                                  className={`rounded-full px-1.5 text-[9px] font-semibold ${
                                    isPrimarySelected ? "bg-white/20 text-white" : "bg-rose-50 text-rose-700"
                                  }`}
                                >
                                  🎯{iocCount}
                                </span>
                              )}
                              {!node.is_folder && onPinToChat && (
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onPinToChat(node.path);
                                  }}
                                  title="Pin @file into Chat composer"
                                  className={`hidden rounded px-1 text-[10px] font-bold group-hover:inline-block ${
                                    isPrimarySelected ? "hover:bg-white/20 text-white" : "border border-indigo-200 bg-white text-indigo-700"
                                  }`}
                                >
                                  +@
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void executeDownloadPaths([node.path]);
                                }}
                                title={node.is_folder ? `Download ${node.name}.zip` : `Download ${node.name}`}
                                className={`hidden rounded px-1 text-[10px] group-hover:inline-block ${
                                  isPrimarySelected ? "hover:bg-white/20 text-white" : "text-gray-600 hover:bg-white"
                                }`}
                              >
                                ⬇
                              </button>
                              <button
                                type="button"
                                aria-label={`Actions for ${node.name}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
                                  openRowContextMenu(rect.right, rect.bottom + 4);
                                }}
                                title="Cut, Copy, Paste, Rename, Move, Download, Delete…"
                                className={`rounded px-1 text-[11px] font-bold opacity-0 transition group-hover:opacity-100 focus:opacity-100 ${
                                  isPrimarySelected ? "opacity-90 text-white hover:bg-white/20" : "text-gray-600 hover:bg-white"
                                }`}
                              >
                                ⋯
                              </button>
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}

                  {/* Root Drop Zone Strip for moving nested items back to Workspace Root */}
                  <div
                    onDragOver={(e) => {
                      if (!canWrite) return;
                      e.preventDefault();
                      e.stopPropagation();
                      e.dataTransfer.dropEffect = e.altKey || e.ctrlKey ? "copy" : "move";
                      if (dropTargetDir !== "__root__") setDropTargetDir("__root__");
                    }}
                    onDrop={(e) => void onDropZone(e, "")}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      setContextMenu({
                        x: e.clientX,
                        y: e.clientY,
                        targetNode: null,
                        targetFolder: "",
                        actionPaths: [],
                      });
                    }}
                    className={`mt-1 min-h-6 rounded-lg px-2 py-1 text-center text-[10px] transition ${
                      dropTargetDir === "__root__"
                        ? "border border-dashed border-indigo-400 bg-indigo-50 font-semibold text-indigo-800"
                        : "text-transparent hover:text-gray-400"
                    }`}
                  >
                    {dropTargetDir === "__root__"
                      ? "📥 Drop here to place in Workspace Root (/)"
                      : "Right-click for workspace actions · Drag items to move"}
                  </div>
                </>
              )}
            </div>
          </div>

          {/* Draggable Vertical Splitter in Full-Page Mode */}
          {embeddedFullPage && (
            <div
              role="separator"
              aria-orientation="vertical"
              title="Drag to resize file tree width"
              onMouseDown={startFullPageTreeResize}
              className="hidden w-1.5 shrink-0 cursor-col-resize items-center justify-center bg-gray-100/80 transition hover:bg-indigo-200 md:flex"
            >
              <span className="h-8 w-0.5 rounded-full bg-gray-300" />
            </div>
          )}

          {/* Draggable Horizontal Splitter in Chat Sidebar Mode */}
          {!embeddedFullPage && (
            <div
              role="separator"
              aria-orientation="horizontal"
              title="Drag to resize file tree"
              onMouseDown={startSidebarTreeResize}
              className="flex h-1.5 shrink-0 cursor-row-resize items-center justify-center bg-gray-100 transition hover:bg-indigo-200"
            >
              <span className="h-0.5 w-8 rounded-full bg-gray-300" />
            </div>
          )}

          {/* Bottom / Right Multi-Mode File Workbench */}
          <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-white">
            {!selectedNode ? (
              <div className="flex flex-1 items-center justify-center p-6 text-center text-xs text-gray-400">
                Select any file above to inspect, query with SQL, edit inline, or compare version diffs.
              </div>
            ) : (
              <>
                {/* File Tab & Action Bar */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2 text-xs">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span>{fileIcon(selectedNode)}</span>
                      <span className="truncate font-mono font-bold text-gray-900" title={selectedNode.path}>
                        {selectedNode.path}
                      </span>
                      <span className="rounded-full bg-gray-100 px-1.5 py-0.5 font-mono text-[10px] text-gray-600">
                        v{selectedNode.version_num}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate text-[10px] text-gray-500">
                      {formatBytes(selectedNode.size_bytes)}
                      {selectedNode.summary_hint ? ` · ${selectedNode.summary_hint}` : ""}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1">
                    <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5 text-[11px]">
                      <button
                        type="button"
                        onClick={() => setFileTab("preview")}
                        className={`rounded-md px-2 py-0.5 font-semibold ${
                          fileTab === "preview" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-500"
                        }`}
                      >
                        {isTabular ? "📊 SQL Grid" : "👁️ View"}
                      </button>
                      {selectedNode.parse_status !== "binary" &&
                        selectedNode.parse_status !== "quarantined" &&
                        ![".xlsx", ".docx", ".pdf"].includes(selectedNode.extension) && (
                          <button
                            type="button"
                            onClick={() => setFileTab("edit")}
                            className={`rounded-md px-2 py-0.5 font-semibold ${
                              fileTab === "edit" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-500"
                            }`}
                          >
                            ✏️ Edit
                          </button>
                        )}
                      <button
                        type="button"
                        onClick={() => setFileTab("history")}
                        className={`rounded-md px-2 py-0.5 font-semibold ${
                          fileTab === "history" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-500"
                        }`}
                      >
                        🕒 v{selectedNode.version_num}
                      </button>
                    </div>

                    {[".csv", ".tsv", ".jsonl", ".ndjson", ".xml"].includes(selectedNode.extension) && (
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            const r = await fwApi.convertFile(workspaceId, {
                              source_path: selectedNode.path,
                              target_format: "xlsx",
                            });
                            setBanner({ text: `Converted to native Excel: ${r.file.path}`, ok: true });
                            await qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", workspaceId] });
                            await qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
                            setSelectedPath(r.file.path);
                          } catch (err) {
                            setBanner({ text: formatError(err), ok: false });
                          }
                        }}
                        title="Convert into a real native multi-sheet Microsoft Excel (.xlsx) workbook"
                        className="rounded-md border border-emerald-200 bg-emerald-50 px-2 py-1 text-[11px] font-semibold text-emerald-800 hover:bg-emerald-100"
                      >
                        📊 → .xlsx
                      </button>
                    )}

                    {[".md", ".markdown", ".txt", ".csv", ".xml"].includes(selectedNode.extension) && (
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            const r = await fwApi.convertFile(workspaceId, {
                              source_path: selectedNode.path,
                              target_format: "docx",
                            });
                            setBanner({ text: `Converted to native Word: ${r.file.path}`, ok: true });
                            await qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", workspaceId] });
                            await qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
                            setSelectedPath(r.file.path);
                          } catch (err) {
                            setBanner({ text: formatError(err), ok: false });
                          }
                        }}
                        title="Compile into a native Microsoft Word (.docx) document"
                        className="rounded-md border border-blue-200 bg-blue-50 px-2 py-1 text-[11px] font-semibold text-blue-800 hover:bg-blue-100"
                      >
                        📘 → .docx
                      </button>
                    )}

                    {onAskInChat && (
                      <button
                        type="button"
                        onClick={() =>
                          onAskInChat(
                            `Analyze @${selectedNode.path} in the mounted Folder Workspace and correlate any indicators or findings with our Sentinel telemetry.`,
                          )
                        }
                        className="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-1 text-[11px] font-semibold text-indigo-800 hover:bg-indigo-100"
                      >
                        💬 Ask AI
                      </button>
                    )}
                    {selectedNode.extension === ".kql" && onOpenInKqlWorkbench && fileReadQ.data?.raw_slice && (
                      <button
                        type="button"
                        onClick={() => onOpenInKqlWorkbench(fileReadQ.data!.raw_slice)}
                        className="rounded-md border border-emerald-200 bg-emerald-50 px-2 py-1 text-[11px] font-semibold text-emerald-800 hover:bg-emerald-100"
                      >
                        ⚡ Run KQL
                      </button>
                    )}
                    {canWrite && (
                      <>
                        <button
                          type="button"
                          onClick={() => startInlineRename(selectedNode.path)}
                          title="Rename file (F2)"
                          className="rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                        >
                          ✏️ Rename
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            setMoveModal({
                              paths: [selectedNode.path],
                              destDir: selectedNode.parent_dir || "",
                              newSubfolder: "",
                            })
                          }
                          title="Move file to another folder"
                          className="rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                        >
                          📂 Move…
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      onClick={() => void fwApi.downloadFile(workspaceId, selectedNode.path, selectedNode.name)}
                      title={`Download ${selectedNode.name}`}
                      className="rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                    >
                      ⬇{[".xlsx", ".docx", ".pdf"].includes(selectedNode.extension) ? ` ${selectedNode.extension}` : ""}
                    </button>
                  </div>
                </div>

                {/* Auto-Extracted IOC Strip */}
                {selectedNode.extracted_iocs &&
                  Object.keys(selectedNode.extracted_iocs).length > 0 &&
                  fileTab === "preview" && (
                    <div className="flex flex-wrap items-center gap-1 border-b bg-amber-50/50 px-3 py-1.5 text-[10px]">
                      <span className="font-semibold text-amber-900">🎯 Extracted IOCs:</span>
                      {(selectedNode.extracted_iocs.ips ?? []).slice(0, 5).map((ip) => (
                        <span key={ip} className="rounded-sm border border-rose-200 bg-white px-1.5 py-0.2 font-mono text-rose-800">
                          {ip}
                        </span>
                      ))}
                      {(selectedNode.extracted_iocs.users ?? []).slice(0, 3).map((u) => (
                        <span key={u} className="rounded-sm border border-indigo-200 bg-white px-1.5 py-0.2 font-mono text-indigo-800">
                          {u}
                        </span>
                      ))}
                      {(selectedNode.extracted_iocs.mitre_techniques ?? []).slice(0, 4).map((t) => (
                        <span key={t} className="rounded-sm border border-slate-200 bg-slate-100 px-1.5 py-0.2 font-mono text-slate-700">
                          {t}
                        </span>
                      ))}
                    </div>
                  )}

                {/* File Body */}
                <div ref={previewScrollRef} className="min-h-0 flex-1 overflow-y-auto p-3 text-xs">
                  {fileTab === "edit" ? (
                    <div className="flex h-full flex-col gap-2">
                      <textarea
                        value={editorDraft}
                        onChange={(e) => setEditorDraft(e.target.value)}
                        spellCheck={false}
                        className="min-h-[260px] flex-1 rounded-xl border border-gray-300 bg-gray-50 p-3 font-mono text-xs leading-relaxed text-gray-900 focus:border-indigo-500 focus:outline-hidden"
                      />
                      <div className="flex items-center gap-2">
                        <input
                          value={commitNote}
                          onChange={(e) => setCommitNote(e.target.value)}
                          placeholder="Optional version note (e.g. Added containment step 5)…"
                          className="min-w-0 flex-1 rounded-lg border border-gray-300 px-2.5 py-1.5 text-xs"
                        />
                        <button
                          type="button"
                          onClick={() => saveEditMut.mutate()}
                          disabled={saveEditMut.isPending}
                          className="rounded-lg bg-indigo-600 px-3.5 py-1.5 font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
                        >
                          {saveEditMut.isPending ? "Saving…" : `Save v${selectedNode.version_num + 1}`}
                        </button>
                      </div>
                    </div>
                  ) : fileTab === "history" ? (
                    <div className="space-y-3">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-gray-500">
                        Revision Timeline ({versions.length})
                      </div>
                      <div className="space-y-1.5">
                        {versions.map((v) => (
                          <div
                            key={v.id}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-gray-200 bg-gray-50 px-3 py-2"
                          >
                            <div>
                              <div className="flex items-center gap-1.5 font-semibold text-gray-900">
                                <span className="font-mono">v{v.version_num}</span>
                                <span
                                  className={`rounded-full px-1.5 py-0.2 text-[10px] ${
                                    v.actor_kind === "assistant"
                                      ? "bg-violet-100 text-violet-800"
                                      : "bg-sky-100 text-sky-800"
                                  }`}
                                >
                                  {v.actor_kind === "assistant" ? "✨ AI Agent" : "👤 User"}
                                </span>
                                <span>{v.change_summary}</span>
                              </div>
                              <div className="text-[10px] text-gray-500">
                                {formatBytes(v.size_bytes)} · {v.created_at ? formatTimestamp(v.created_at) : ""}
                              </div>
                            </div>

                            <div className="flex items-center gap-1.5">
                              {v.version_num !== selectedNode.version_num && (
                                <>
                                  <button
                                    type="button"
                                    onClick={() => setDiffFromVer(v.version_num)}
                                    className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                                      effectiveFromVer === v.version_num
                                        ? "border-indigo-600 bg-indigo-600 text-white"
                                        : "border-gray-300 bg-white text-gray-700"
                                    }`}
                                  >
                                    Diff → v{selectedNode.version_num}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => restoreMut.mutate(v.version_num)}
                                    disabled={restoreMut.isPending}
                                    className="rounded-md border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] font-semibold text-amber-900 hover:bg-amber-100"
                                  >
                                    ↺ Restore
                                  </button>
                                </>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>

                      {diffQ.data && (
                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between text-[11px] font-semibold text-gray-700">
                            <span>
                              Unified Diff: v{diffQ.data.from_version} → v{diffQ.data.to_version}
                            </span>
                            <span className="font-mono">
                              <span className="text-emerald-700">+{diffQ.data.added_lines}</span>{" "}
                              <span className="text-rose-700">-{diffQ.data.removed_lines}</span>
                            </span>
                          </div>
                          <pre className="max-h-72 overflow-auto rounded-xl border border-gray-200 bg-gray-50 p-3 font-mono text-[11px] leading-relaxed">
                            {(diffQ.data.unified_diff || "No text differences.").split("\n").map((ln, i) => (
                              <div
                                key={i}
                                className={
                                  ln.startsWith("+") && !ln.startsWith("+++")
                                    ? "bg-emerald-100/70 text-emerald-900"
                                    : ln.startsWith("-") && !ln.startsWith("---")
                                      ? "bg-rose-100/70 text-rose-900"
                                      : ln.startsWith("@@")
                                        ? "font-semibold text-indigo-700"
                                        : "text-gray-700"
                                }
                              >
                                {ln}
                              </div>
                            ))}
                          </pre>
                        </div>
                      )}
                    </div>
                  ) : isTabular ? (
                    <div className="space-y-2.5">
                      {tabularQ.data?.available_sheets && tabularQ.data.available_sheets.length > 1 && (
                        <div className="flex flex-wrap items-center gap-1 border-b border-gray-100 pb-2">
                          <span className="mr-1 text-[10px] font-semibold uppercase tracking-wide text-gray-400">
                            Sheets:
                          </span>
                          {tabularQ.data.available_sheets.map((sh, sIdx) => {
                            const activeSh = selectedSheet
                              ? selectedSheet === sh
                              : sIdx === 0;
                            return (
                              <button
                                key={sh}
                                type="button"
                                onClick={() => setSelectedSheet(sh)}
                                className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                                  activeSh
                                    ? "border-emerald-600 bg-emerald-600 text-white shadow-2xs"
                                    : "border-gray-200 bg-white text-gray-700 hover:bg-gray-50"
                                }`}
                              >
                                📊 {sh}
                              </button>
                            );
                          })}
                        </div>
                      )}
                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          setActiveSql(sqlInput);
                        }}
                        className="flex gap-1.5"
                      >
                        <input
                          value={sqlInput}
                          onChange={(e) => setSqlInput(e.target.value)}
                          className="min-w-0 flex-1 rounded-lg border border-gray-300 bg-gray-50 px-2.5 py-1.5 font-mono text-[11px] text-gray-900"
                        />
                        <button
                          type="submit"
                          className="shrink-0 rounded-lg bg-emerald-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-emerald-700"
                        >
                          ▶ Run SQL
                        </button>
                      </form>
                      {tabularQ.isError && (
                        <div className="rounded-lg border border-rose-200 bg-rose-50 p-2 text-[11px] text-rose-700">
                          {formatError(tabularQ.error)}
                        </div>
                      )}
                      {tabularQ.data && (
                        <div className="overflow-x-auto rounded-xl border border-gray-200">
                          <table className="min-w-full divide-y divide-gray-200 text-[11px]">
                            <thead className="bg-gray-50">
                              <tr>
                                {tabularQ.data.columns.map((c) => (
                                  <th key={c} className="px-2.5 py-1.5 text-left font-mono font-semibold text-gray-700">
                                    {c}
                                  </th>
                                ))}
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-gray-100 bg-white font-mono">
                              {tabularQ.data.rows.map((r, ri) => (
                                <tr key={ri} className="hover:bg-gray-50">
                                  {tabularQ.data.columns.map((c) => (
                                    <td key={c} className="max-w-[220px] truncate px-2.5 py-1 text-gray-800">
                                      {r[c] === null || r[c] === undefined ? "" : String(r[c])}
                                    </td>
                                  ))}
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  ) : [".png", ".jpg", ".jpeg", ".webp", ".gif"].includes(selectedNode.extension) ? (
                    <div className="flex justify-center rounded-xl border bg-gray-50 p-3">
                      <img
                        src={fwApi.inlineImageUrl(workspaceId, selectedNode.path)}
                        alt={selectedNode.name}
                        className="max-h-[420px] rounded-lg object-contain"
                      />
                    </div>
                  ) : [".md", ".markdown", ".docx"].includes(selectedNode.extension) ? (
                    <div className="prose-chat rounded-xl border border-gray-100 bg-gray-50/40 p-3.5 text-xs text-gray-800">
                      <Markdown>{fileReadQ.data?.raw_slice || ""}</Markdown>
                    </div>
                  ) : (
                    <div className="relative">
                      {fileReadQ.data?.raw_slice && (
                        <div className="mb-1.5 flex justify-end">
                          <CopyButton
                            content={fileReadQ.data.raw_slice}
                            label="Copy File"
                            className="rounded-md border border-gray-200 bg-gray-50 px-2 py-0.5 text-[11px] text-gray-700 hover:bg-gray-100"
                          />
                        </div>
                      )}
                      <pre className="overflow-x-auto rounded-xl border border-gray-200 bg-gray-50 p-3 font-mono text-[11px] leading-relaxed text-gray-800">
                        {fileReadQ.data?.numbered_content || fileReadQ.data?.note || "Loading file…"}
                      </pre>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* Portal Right-Click / Actions Context Menu (never clipped by parent overflow) */}
      {contextMenu &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={contextMenuRef}
            role="menu"
            style={{
              left: `${Math.max(8, Math.min(contextMenu.x, window.innerWidth - 244))}px`,
              top: `${Math.max(8, Math.min(contextMenu.y, window.innerHeight - 380))}px`,
            }}
            className="fixed z-80 w-58 rounded-xl border border-gray-200 bg-white p-1.5 text-xs text-gray-800 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="truncate border-b border-gray-100 px-2.5 py-1 font-mono text-[10px] font-semibold text-gray-500">
              {contextMenu.actionPaths.length > 1
                ? `${contextMenu.actionPaths.length} items selected`
                : contextMenu.targetNode
                  ? contextMenu.targetNode.path
                  : `Workspace Root (/)`}
            </div>

            {/* Chat-specific actions when mounted inside Hunt Chat sidebar */}
            {contextMenu.targetNode && (onPinToChat || onAskInChat || onOpenInKqlWorkbench) && (
              <div className="border-b border-gray-100 py-1">
                {onPinToChat && (
                  <button
                    type="button"
                    onClick={() => {
                      for (const p of contextMenu.actionPaths) {
                        const n = fileByPath.get(p);
                        onPinToChat(n?.is_folder ? `${p}/` : p);
                      }
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left font-medium text-indigo-700 hover:bg-indigo-50"
                  >
                    <span>
                      📌 {contextMenu.targetNode.is_folder ? "Pin @folder/ to Chat" : "Pin @file to Chat"}
                    </span>
                  </button>
                )}
                {onAskInChat && contextMenu.actionPaths.length === 1 && (
                  <button
                    type="button"
                    onClick={() => {
                      const n = contextMenu.targetNode!;
                      const p = n.is_folder ? `${n.path}/` : n.path;
                      setContextMenu(null);
                      onAskInChat(
                        n.is_folder
                          ? `Analyze all files in @${p} in the mounted Folder Workspace and correlate any indicators or findings with our Sentinel telemetry.`
                          : `Analyze @${p} in the mounted Folder Workspace and correlate any indicators or findings with our Sentinel telemetry.`,
                      );
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left font-medium text-gray-800 hover:bg-gray-100"
                  >
                    <span>
                      💬 {contextMenu.targetNode.is_folder ? "Ask AI about folder" : "Ask AI about file"}
                    </span>
                  </button>
                )}
                {onOpenInKqlWorkbench &&
                  !contextMenu.targetNode.is_folder &&
                  contextMenu.targetNode.extension === ".kql" &&
                  contextMenu.actionPaths.length === 1 && (
                    <button
                      type="button"
                      onClick={() => {
                        const targetP = contextMenu.targetNode!.path;
                        setContextMenu(null);
                        void fwApi.readFile(workspaceId, targetP, 1, 1000).then((r) => {
                          if (r.raw_slice) onOpenInKqlWorkbench(r.raw_slice);
                        });
                      }}
                      className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left font-medium text-emerald-800 hover:bg-emerald-50"
                    >
                      <span>⚡ Open in KQL Workbench</span>
                    </button>
                  )}
              </div>
            )}

            {/* Create inside folder */}
            {canWrite && (
              <div className="border-b border-gray-100 py-1">
                <button
                  type="button"
                  onClick={() => {
                    const dir = contextMenu.targetFolder;
                    setContextMenu(null);
                    setCreatingKind("file");
                    setNewPathInput(dir ? `${dir}/new-note.md` : "new-note.md");
                  }}
                  className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100"
                >
                  <span>📄 New File Here…</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const dir = contextMenu.targetFolder;
                    setContextMenu(null);
                    setCreatingKind("folder");
                    setNewPathInput(dir ? `${dir}/new-folder` : "new-folder");
                  }}
                  className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100"
                >
                  <span>📁 New Folder Here…</span>
                </button>
              </div>
            )}

            {/* Cut / Copy / Paste / Duplicate */}
            <div className="border-b border-gray-100 py-1">
              {contextMenu.actionPaths.length > 0 && canWrite && (
                <button
                  type="button"
                  onClick={() => {
                    stageClipboard(contextMenu.actionPaths, "cut");
                    setContextMenu(null);
                  }}
                  className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100"
                >
                  <span>✂️ Cut</span>
                  <kbd className="font-mono text-[10px] text-gray-400">Ctrl+X</kbd>
                </button>
              )}
              {contextMenu.actionPaths.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    stageClipboard(contextMenu.actionPaths, "copy");
                    setContextMenu(null);
                  }}
                  className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100"
                >
                  <span>📋 Copy</span>
                  <kbd className="font-mono text-[10px] text-gray-400">Ctrl+C</kbd>
                </button>
              )}
              {canWrite && (
                <button
                  type="button"
                  disabled={!clipboard || clipboard.paths.length === 0}
                  onClick={() => {
                    const dir = contextMenu.targetFolder;
                    setContextMenu(null);
                    void executePaste(dir);
                  }}
                  className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <span className="truncate">
                    📥 Paste {contextMenu.targetFolder ? `into /${contextMenu.targetFolder.split("/").pop()}` : "to /root"}
                    {clipboard?.paths.length ? ` (${clipboard.paths.length})` : ""}
                  </span>
                  <kbd className="font-mono text-[10px] text-gray-400">Ctrl+V</kbd>
                </button>
              )}
              {contextMenu.actionPaths.length > 0 && canWrite && (
                <button
                  type="button"
                  onClick={() => {
                    const paths = contextMenu.actionPaths;
                    setContextMenu(null);
                    void executeDuplicate(paths);
                  }}
                  className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100"
                >
                  <span>📑 Duplicate</span>
                  <kbd className="font-mono text-[10px] text-gray-400">Ctrl+D</kbd>
                </button>
              )}
            </div>

            {/* Rename / Move / Download / Copy Path / Delete */}
            {contextMenu.actionPaths.length > 0 && (
              <div className="pt-1">
                {contextMenu.actionPaths.length === 1 && canWrite && (
                  <button
                    type="button"
                    onClick={() => startInlineRename(contextMenu.actionPaths[0])}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100"
                  >
                    <span>✏️ Rename…</span>
                    <kbd className="font-mono text-[10px] text-gray-400">F2</kbd>
                  </button>
                )}
                {canWrite && (
                  <button
                    type="button"
                    onClick={() => {
                      const paths = contextMenu.actionPaths;
                      setContextMenu(null);
                      setMoveModal({
                        paths,
                        destDir: contextMenu.targetFolder,
                        newSubfolder: "",
                      });
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100"
                  >
                    <span>📂 Move to…</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    const paths = contextMenu.actionPaths;
                    setContextMenu(null);
                    void executeDownloadPaths(paths);
                  }}
                  className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100"
                >
                  <span>
                    ⬇️ Download
                    {contextMenu.actionPaths.length > 1 || contextMenu.targetNode?.is_folder ? " (.zip)" : ""}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const txt = contextMenu.actionPaths.join("\n");
                    setContextMenu(null);
                    void navigator.clipboard?.writeText(txt);
                    setBanner({ text: `Copied path: ${txt}`, ok: true });
                  }}
                  className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left hover:bg-gray-100"
                >
                  <span>🔗 Copy Relative Path</span>
                </button>
                {canWrite && (
                  <button
                    type="button"
                    onClick={() => {
                      const paths = contextMenu.actionPaths;
                      setContextMenu(null);
                      void handleDeletePaths(paths);
                    }}
                    className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left font-medium text-rose-700 hover:bg-rose-50"
                  >
                    <span>🗑️ Delete</span>
                    <kbd className="font-mono text-[10px] text-rose-400">Del</kbd>
                  </button>
                )}
              </div>
            )}
          </div>,
          document.body,
        )}

      {/* Portal "Move to Folder" Picker Modal */}
      {moveModal &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="fixed inset-0 z-85 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-[1px]"
            onClick={() => setMoveModal(null)}
          >
            <div
              className="w-full max-w-md rounded-2xl border border-gray-200 bg-white p-4 text-xs text-gray-800 shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center justify-between border-b pb-2.5">
                <div>
                  <h3 className="text-sm font-bold text-gray-900">Move {moveModal.paths.length} item(s)</h3>
                  <p className="mt-0.5 truncate font-mono text-[11px] text-gray-500">
                    {moveModal.paths.join(", ")}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setMoveModal(null)}
                  className="rounded-lg p-1 text-gray-400 hover:bg-gray-100 hover:text-gray-700"
                >
                  ✕
                </button>
              </div>

              <div className="mt-3 space-y-2">
                <div className="text-[11px] font-semibold text-gray-700">Destination Folder</div>
                <div className="max-h-52 space-y-1 overflow-y-auto rounded-xl border border-gray-200 bg-gray-50 p-1.5">
                  <button
                    type="button"
                    onClick={() => setMoveModal((m) => (m ? { ...m, destDir: "", newSubfolder: "" } : null))}
                    className={`flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left font-mono text-xs ${
                      moveModal.destDir === "" && !moveModal.newSubfolder
                        ? "bg-indigo-600 font-semibold text-white"
                        : "text-gray-800 hover:bg-gray-200/70"
                    }`}
                  >
                    <span>🏠</span>
                    <span>/ (Workspace Root)</span>
                  </button>
                  {allFolders.map((folder) => {
                    const invalidSelf = moveModal.paths.some(
                      (p) => folder.path === p || folder.path.startsWith(`${p}/`),
                    );
                    const selectedDest = moveModal.destDir === folder.path && !moveModal.newSubfolder;
                    return (
                      <button
                        key={folder.id}
                        type="button"
                        disabled={invalidSelf}
                        onClick={() =>
                          setMoveModal((m) => (m ? { ...m, destDir: folder.path, newSubfolder: "" } : null))
                        }
                        className={`flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left font-mono text-xs ${
                          selectedDest
                            ? "bg-indigo-600 font-semibold text-white"
                            : "text-gray-800 hover:bg-gray-200/70"
                        } disabled:cursor-not-allowed disabled:opacity-40`}
                      >
                        <span>📁</span>
                        <span className="truncate">/{folder.path}</span>
                      </button>
                    );
                  })}
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-medium text-gray-600">
                    Or type a new / custom folder path:
                  </label>
                  <input
                    value={moveModal.newSubfolder}
                    onChange={(e) =>
                      setMoveModal((m) => (m ? { ...m, newSubfolder: e.target.value } : null))
                    }
                    placeholder="e.g. archive/incident-4821"
                    className="w-full rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 font-mono text-xs focus:border-indigo-500 focus:outline-hidden"
                  />
                </div>
              </div>

              <div className="mt-4 flex items-center justify-end gap-2 border-t pt-3">
                <button
                  type="button"
                  onClick={() => setMoveModal(null)}
                  className="rounded-lg border border-gray-200 px-3 py-1.5 font-medium text-gray-600 hover:bg-gray-50"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const target = moveModal.newSubfolder.trim().replace(/^\/+|\/+$/g, "") || moveModal.destDir;
                    const paths = moveModal.paths;
                    setMoveModal(null);
                    void executeMovePaths(paths, target, "error");
                  }}
                  className="rounded-lg bg-indigo-600 px-3.5 py-1.5 font-semibold text-white hover:bg-indigo-700"
                >
                  Move Here
                </button>
              </div>
            </div>
          </div>,
          document.body,
        )}

      {/* Portal Destination Collision Resolution Modal */}
      {conflictModal &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="fixed inset-0 z-90 flex items-center justify-center bg-slate-900/45 p-4 backdrop-blur-[1px]"
            onClick={() => setConflictModal(null)}
          >
            <div
              className="w-full max-w-md rounded-2xl border border-amber-200 bg-white p-4 text-xs text-gray-800 shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <h3 className="text-sm font-bold text-gray-900">⚠ {conflictModal.title}</h3>
              <p className="mt-1.5 text-xs text-gray-600">{conflictModal.detail}</p>
              <div className="mt-4 flex flex-wrap items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setConflictModal(null)}
                  className="rounded-lg border border-gray-200 px-3 py-1.5 font-medium text-gray-600 hover:bg-gray-50"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => conflictModal.onResolve("rename")}
                  className="rounded-lg border border-indigo-300 bg-indigo-50 px-3 py-1.5 font-semibold text-indigo-900 hover:bg-indigo-100"
                >
                  Keep Both (Auto-Rename)
                </button>
                <button
                  type="button"
                  onClick={() => conflictModal.onResolve("overwrite")}
                  className="rounded-lg bg-amber-600 px-3 py-1.5 font-semibold text-white hover:bg-amber-700"
                >
                  Replace Existing
                </button>
              </div>
            </div>
          </div>,
          document.body,
        )}
    </aside>
  );
}

// ----------------------------------------------------------------- 5. Full-Page /folder-workspaces Studio View
export function FolderWorkspacesPanel() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [selectedWsId, setSelectedWsId] = useState<string>("");
  const [nameInput, setNameInput] = useState("");
  const [descInput, setDescInput] = useState("");
  const [creating, setCreating] = useState(false);

  const listQ = useQuery({
    queryKey: ["folderWorkspaces"],
    queryFn: fwApi.listWorkspaces,
    staleTime: 15_000,
  });
  const workspaces = listQ.data?.workspaces ?? [];
  const activeId = selectedWsId || workspaces[0]?.id || "";

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!nameInput.trim() || creating) return;
    setCreating(true);
    try {
      const res = await fwApi.createWorkspace({
        name: nameInput.trim(),
        description: descInput.trim(),
      });
      await qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
      setNameInput("");
      setDescInput("");
      setSelectedWsId(res.workspace.id);
    } finally {
      setCreating(false);
    }
  }

  function openHuntChatWithWorkspace(ws: FolderWorkspaceSummary, customPrompt?: string) {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          folderWorkspaceId: ws.id,
          connectionId: ws.sentinel_workspace_id || undefined,
          prompt:
            customPrompt ||
            `Inspect our mounted Folder Workspace "${ws.name}" using ws_list_files and summarize the key artifacts, logs, and recommended investigation pivots.`,
          thinkingLevel: "normal",
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  const currentWs = workspaces.find((w) => w.id === activeId) ?? null;

  return (
    <div className="flex h-full min-h-0 flex-col overflow-hidden bg-gray-50 p-4 lg:px-6 lg:py-4">
      <div className="flex shrink-0 flex-col gap-3 pb-3">
        <PageIntro
          icon="📁"
          title="Folder Workspaces & Shared Knowledge Trees"
          blurb="Upload logs, spreadsheets (.csv/.xlsx), PDFs, runbooks, and scripts into persistent folder trees. Mount any Folder Workspace in Hunt Chat so the AI can search, run SQL queries over files, and save new reports & KQL exports directly into your tree."
          storageKey="folderWorkspaces"
        />

        {/* Workspace Switcher & Quick-Create Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-2xl border bg-white px-4 py-2.5 shadow-2xs">
          <div className="flex flex-wrap items-center gap-2">
            {workspaces.map((w) => {
              const on = w.id === activeId;
              return (
                <button
                  key={w.id}
                  type="button"
                  onClick={() => setSelectedWsId(w.id)}
                  className={`inline-flex items-center gap-2 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                    on
                      ? "border-indigo-600 bg-indigo-600 text-white shadow-2xs"
                      : "border-gray-200 bg-gray-50 text-gray-800 hover:bg-gray-100"
                  }`}
                >
                  <span>{w.icon || "📁"}</span>
                  <span>{w.name}</span>
                  <span
                    className={`rounded-full px-1.5 py-0.2 font-mono text-[10px] ${
                      on ? "bg-white/20 text-white" : "bg-gray-200 text-gray-700"
                    }`}
                  >
                    {w.file_count}
                  </span>
                </button>
              );
            })}
          </div>

          <form onSubmit={(e) => void handleCreate(e)} className="flex flex-wrap items-center gap-2">
            <input
              value={nameInput}
              onChange={(e) => setNameInput(e.target.value)}
              placeholder="New workspace name (e.g. IR-2026-Audit)…"
              className="w-56 rounded-lg border border-gray-300 px-3 py-1.5 text-xs focus:border-indigo-500 focus:outline-hidden"
            />
            <button
              type="submit"
              disabled={!nameInput.trim() || creating}
              className="rounded-lg bg-gray-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-black disabled:opacity-50"
            >
              {creating ? "Creating…" : "+ New Folder Workspace"}
            </button>
            {currentWs && (
              <button
                type="button"
                onClick={() => openHuntChatWithWorkspace(currentWs)}
                className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand/90"
              >
                💬 Open in Hunt Chat →
              </button>
            )}
          </form>
        </div>
      </div>

      <div className="min-h-0 flex-1">
        {currentWs ? (
          <FolderWorkspaceSplitDrawer
            workspaceId={currentWs.id}
            embeddedFullPage
            onAskInChat={(prompt) => openHuntChatWithWorkspace(currentWs, prompt)}
          />
        ) : (
          <div className="rounded-2xl border bg-white p-10 text-center text-xs text-gray-500 shadow-2xs">
            Create your first Folder Workspace above to upload files, folders, or `.zip` bundles and mount them in Hunt Chat.
          </div>
        )}
      </div>
    </div>
  );
}
