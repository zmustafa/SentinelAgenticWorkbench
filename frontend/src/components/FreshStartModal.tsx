import { useEffect, useMemo, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type ResetCategoryItem,
  type ResetExecuteResponse,
} from "../api";
import { formatError } from "../utils/format";
import {
  CONNECTION_KEY,
  PRIMARY_WORKSPACE_KEY,
  syncDemoClientState,
} from "../utils/persistedState";

const PROTECTED_LOCAL_STORAGE_KEYS = new Set<string>([
  CONNECTION_KEY,
  PRIMARY_WORKSPACE_KEY,
  "saw.attackGraph.theme",
  "saw.focusView",
  "saw.exportPrefs",
]);

const GROUP_META: { id: string; title: string; subtitle: string }[] = [
  {
    id: "investigations",
    title: "Investigations, Cases & Forensic Artifacts",
    subtitle: "Permanent investigation threads, graphs, pinned snapshots, and SOAR history.",
  },
  {
    id: "caches",
    title: "Local Caches, Posture Snapshots & UI State",
    subtitle: "Safe to clear anytime — live Microsoft Sentinel & Azure data in the cloud is never modified.",
  },
  {
    id: "telemetry",
    title: "Usage & Audit Telemetry",
    subtitle: "Historical token metrics and prior audit rows (a fresh reset audit record is always written).",
  },
  {
    id: "optional_definitions",
    title: "Optional Authoring Definitions (Unchecked in Standard Fresh Start)",
    subtitle: "Keep unchecked to preserve custom schedules, alert routing rules, and custom sub-agents.",
  },
];

function clearTransientBrowserState(clearUiPrefs: boolean) {
  try {
    sessionStorage.removeItem("saw.chatHandoff");
  } catch {
    /* ignore */
  }
  if (!clearUiPrefs) return;
  try {
    const keysToRemove: string[] = [];
    for (let i = 0; i < localStorage.length; i += 1) {
      const k = localStorage.key(i);
      if (k && k.startsWith("saw.") && !PROTECTED_LOCAL_STORAGE_KEYS.has(k)) {
        keysToRemove.push(k);
      }
    }
    for (const k of keysToRemove) {
      localStorage.removeItem(k);
    }
  } catch {
    /* ignore */
  }
}

export function FreshStartContent({
  onCompleted,
  compact = false,
}: {
  onCompleted?: (res: ResetExecuteResponse) => void;
  compact?: boolean;
}) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();

  const previewQ = useQuery({
    queryKey: ["adminResetPreview"],
    queryFn: api.resetPreview,
    staleTime: 0,
    refetchOnMount: "always",
    retry: false,
  });

  const categories = previewQ.data?.categories ?? [];
  const prot = previewQ.data?.protected;

  const [selected, setSelected] = useState<Set<string> | null>(null);
  const [confirmText, setConfirmText] = useState("");
  const [resultBanner, setResultBanner] = useState<{ text: string; ok: boolean } | null>(null);

  // Initialize default Fresh Start selection once preview loads
  const activeSet = useMemo<Set<string>>(() => {
    if (selected !== null) return selected;
    return new Set(categories.filter((c) => c.default_fresh_start).map((c) => c.id));
  }, [selected, categories]);

  const selectedItems = useMemo(
    () => categories.filter((c) => activeSet.has(c.id)),
    [categories, activeSet],
  );

  const requiresResetToken = useMemo(
    () => selectedItems.some((c) => c.destructive),
    [selectedItems],
  );

  const totalSelectedRecords = useMemo(
    () => selectedItems.reduce((acc, item) => acc + (item.count || 0), 0),
    [selectedItems],
  );

  const canSubmit =
    selectedItems.length > 0 &&
    (!requiresResetToken || confirmText.trim().toUpperCase() === "RESET");

  const activePreset = useMemo(() => {
    if (categories.length === 0) return "fresh_start";
    if (activeSet.size === 0) return "none";
    if (activeSet.size === categories.length) return "all";
    const eq = (ids: string[]) =>
      ids.length === activeSet.size && ids.every((id) => activeSet.has(id));
    if (eq(categories.filter((c) => c.default_fresh_start).map((c) => c.id))) {
      return "fresh_start";
    }
    if (eq(categories.filter((c) => c.group === "investigations").map((c) => c.id))) {
      return "investigations";
    }
    if (eq(categories.filter((c) => c.group === "caches").map((c) => c.id))) {
      return "caches";
    }
    return "custom";
  }, [categories, activeSet]);

  function applyPreset(mode: "fresh_start" | "investigations" | "caches" | "all" | "none") {
    setResultBanner(null);
    if (mode === "none") {
      setSelected(new Set());
      return;
    }
    if (mode === "all") {
      setSelected(new Set(categories.map((c) => c.id)));
      return;
    }
    if (mode === "fresh_start") {
      setSelected(new Set(categories.filter((c) => c.default_fresh_start).map((c) => c.id)));
      return;
    }
    if (mode === "investigations") {
      setSelected(
        new Set(
          categories
            .filter((c) => c.group === "investigations")
            .map((c) => c.id),
        ),
      );
      return;
    }
    setSelected(
      new Set(
        categories
          .filter((c) => c.group === "caches")
          .map((c) => c.id),
      ),
    );
  }

  function toggleCategory(id: string) {
    setResultBanner(null);
    const next = new Set(activeSet);
    if (next.has(id)) {
      next.delete(id);
    } else {
      next.add(id);
    }
    setSelected(next);
  }

  const execMut = useMutation({
    mutationFn: () =>
      api.resetExecute({
        categories: Array.from(activeSet),
        confirm_token: requiresResetToken ? confirmText.trim() : "RESET",
      }),
    onSuccess: (res) => {
      const deletedSet = new Set(res.categories);
      clearTransientBrowserState(deletedSet.has("notifications_and_recents"));
      if (deletedSet.has("demo_workspace")) {
        void syncDemoClientState(qc, "unload");
      }

      // Immediately update UI state without blocking on background refetches
      setConfirmText("");
      setResultBanner({
        text: `Reset complete — cleared ${res.total_deleted.toLocaleString()} item(s) across ${res.categories.length} category(ies). Tokens, Sentinel workspaces, and LLM providers were preserved.`,
        ok: true,
      });

      // Drop unmounted stale queries and trigger immediate refetch on all active mounted observers (sidebar chats, SOAR badge, notifications, preview)
      qc.removeQueries({
        type: "inactive",
        predicate: (q) => {
          const root = String(q.queryKey[0] ?? "");
          return !["me", "activeLlm", "workspaces", "adminResetPreview"].includes(root);
        },
      });
      if (deletedSet.has("chats")) {
        qc.setQueryData(["chats"], []);
      }
      void qc.invalidateQueries();

      const p = location.pathname;
      if (deletedSet.has("chats") && p.startsWith("/c/")) {
        navigate("/chat", { replace: true });
      } else if (deletedSet.has("cases") && p.startsWith("/cases/")) {
        navigate("/cases", { replace: true });
      } else if (
        deletedSet.has("warroom_and_graphs") &&
        (p.startsWith("/warroom/") || p.startsWith("/graph/"))
      ) {
        navigate("/dashboard", { replace: true });
      }

      onCompleted?.(res);
    },
    onError: (err) => {
      setResultBanner({
        text: `Reset failed: ${formatError(err)}`,
        ok: false,
      });
    },
  });

  const groupedCategories = useMemo(() => {
    const map = new Map<string, ResetCategoryItem[]>();
    for (const c of categories) {
      const list = map.get(c.group) ?? [];
      list.push(c);
      map.set(c.group, list);
    }
    return GROUP_META.map((g) => ({
      ...g,
      items: map.get(g.id) ?? [],
    })).filter((g) => g.items.length > 0);
  }, [categories]);

  return (
    <div className={compact ? "flex min-h-0 flex-1 flex-col" : "space-y-5"}>
      <div className={compact ? "min-h-0 flex-1 space-y-4 overflow-y-auto p-5" : "space-y-5"}>
      {/* Protected Vault Banner */}
      <div className="rounded-xl border border-emerald-200 bg-emerald-50/75 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-900">
            <span>🛡️</span>
            <span>Protected Vault — Never Deleted by Fresh Start</span>
          </div>
          <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
            100% Preserved
          </span>
        </div>
        <div className="mt-2 flex flex-wrap gap-1.5 text-[11px] text-emerald-900">
          <span className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-white px-2 py-1 font-medium">
            <span>🔑</span>
            <span>
              {prot
                ? `${prot.sentinel_workspaces_count} Sentinel Workspace(s) & Tokens${
                    prot.sentinel_workspace_names.length
                      ? ` (${prot.sentinel_workspace_names.join(", ")})`
                      : ""
                  }`
                : "Sentinel Workspaces & Live Bearer/CLI Tokens"}
            </span>
          </span>
          <span className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-white px-2 py-1 font-medium">
            <span>🧠</span>
            <span>
              {prot?.active_llm_provider
                ? `LLM Connections (${prot.active_llm_provider}${
                    prot.active_llm_model ? ` · ${prot.active_llm_model}` : ""
                  }, ${prot.configured_llm_providers_count} configured)`
                : "AI / LLM Provider Keys & OAuth"}
            </span>
          </span>
          <span className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-white px-2 py-1 font-medium">
            <span>🔌</span>
            <span>
              {prot
                ? `${prot.connectors_count} Integration Connector(s) & Threat Intel Keys`
                : "External Connectors & TI Keys"}
            </span>
          </span>
          <span className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-white px-2 py-1 font-medium">
            <span>👤</span>
            <span>
              {prot
                ? `${prot.users_count} User(s) · ${prot.roles_count} Role(s) · Active Sign-In`
                : "Users, Roles & Active Session"}
            </span>
          </span>
        </div>
      </div>

      {/* Mode Presets */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-gray-200 bg-gray-50/80 px-3.5 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[11px] font-semibold text-gray-500">Quick Select:</span>
          {(
            [
              ["fresh_start", "✨ Fresh Start (Recommended)"],
              ["investigations", "💬 Investigations Only"],
              ["caches", "🗄️ Caches Only"],
              ["all", "Select All"],
              ["none", "Clear Selection"],
            ] as const
          ).map(([id, label]) => {
            const isAct = activePreset === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => applyPreset(id)}
                className={`rounded-full border px-2.5 py-1 text-xs transition ${
                  isAct
                    ? "border-indigo-600 bg-indigo-600 font-semibold text-white shadow-2xs"
                    : "border-gray-300 bg-white font-medium text-gray-700 hover:bg-gray-100"
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>
        <button
          type="button"
          onClick={() => void previewQ.refetch()}
          disabled={previewQ.isFetching}
          className="text-xs font-medium text-gray-500 hover:text-gray-800 disabled:opacity-50"
        >
          {previewQ.isFetching ? "Refreshing counts…" : "↻ Refresh counts"}
        </button>
      </div>

      {/* Category Checklist */}
      {previewQ.isLoading ? (
        <div className="space-y-2">
          {[0, 1, 2, 3].map((idx) => (
            <div key={idx} className="h-14 animate-pulse rounded-xl border bg-gray-50" />
          ))}
        </div>
      ) : previewQ.isError ? (
        <div className="rounded-xl border border-red-200 bg-red-50 p-4 text-xs text-red-700">
          Failed to inspect workspace reset counts: {formatError(previewQ.error)}
        </div>
      ) : (
        <div className="space-y-4">
          {groupedCategories.map((grp) => (
            <div key={grp.id} className="space-y-2">
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wide text-gray-600">
                  {grp.title}
                </h4>
                <p className="text-[11px] text-gray-400">{grp.subtitle}</p>
              </div>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {grp.items.map((item) => {
                  const checked = activeSet.has(item.id);
                  return (
                    <label
                      key={item.id}
                      className={`flex cursor-pointer items-start gap-3 rounded-xl border p-3 transition ${
                        checked
                          ? item.destructive
                            ? "border-rose-300 bg-rose-50/40 ring-1 ring-rose-200"
                            : "border-indigo-300 bg-indigo-50/40 ring-1 ring-indigo-200"
                          : "border-gray-200 bg-white hover:bg-gray-50/70"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleCategory(item.id)}
                        className="mt-0.5 h-4 w-4 rounded-sm border-gray-300 text-indigo-600 focus:ring-indigo-500"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-1.5">
                          <span className="text-xs font-semibold text-gray-900">
                            {item.icon} {item.label}
                          </span>
                          <span
                            className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                              item.count > 0
                                ? "bg-gray-900 text-white"
                                : "bg-gray-100 text-gray-400"
                            }`}
                          >
                            {item.count.toLocaleString()}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[11px] font-medium text-gray-600">
                          {item.count_detail}
                        </div>
                        <p className="mt-0.5 text-[11px] leading-snug text-gray-400">
                          {item.description}
                        </p>
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Result Banner */}
      {resultBanner && (
        <div
          className={`rounded-xl border px-3.5 py-2.5 text-xs font-medium ${
            resultBanner.ok
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : "border-red-200 bg-red-50 text-red-700"
          }`}
        >
          {resultBanner.text}
        </div>
      )}
      </div>

      {/* Confirmation & Execute Footer */}
      <div
        className={
          compact
            ? "flex shrink-0 flex-wrap items-center justify-between gap-3 border-t border-slate-200 bg-slate-50 px-5 py-3.5"
            : "flex flex-wrap items-center justify-between gap-3 rounded-xl border border-gray-200 bg-gray-50 p-3.5"
        }
      >
        <div className="min-w-0 flex-1">
          {selectedItems.length === 0 ? (
            <span className="text-xs text-gray-500">
              Select one or more categories above to clear or reset.
            </span>
          ) : requiresResetToken ? (
            <div className="flex flex-wrap items-center gap-2.5">
              <label
                htmlFor="fresh-start-confirm-input"
                className="text-xs font-medium text-gray-700"
              >
                Type <code className="rounded-sm bg-rose-100 px-1.5 py-0.5 font-mono font-bold text-rose-800">RESET</code> to confirm deleting{" "}
                <strong>{selectedItems.length}</strong> category(ies) ({totalSelectedRecords.toLocaleString()} item(s)):
              </label>
              <input
                id="fresh-start-confirm-input"
                type="text"
                value={confirmText}
                onChange={(e) => setConfirmText(e.target.value)}
                placeholder="RESET"
                autoComplete="off"
                className="w-28 rounded-lg border border-gray-300 bg-white px-2.5 py-1 font-mono text-xs font-bold uppercase tracking-wider text-gray-900 focus:border-rose-500 focus:outline-hidden"
              />
            </div>
          ) : (
            <span className="text-xs text-gray-700">
              Ready to clear <strong>{selectedItems.length}</strong> non-destructive cache category(ies) ({totalSelectedRecords.toLocaleString()} item(s)).
            </span>
          )}
        </div>

        <button
          type="button"
          disabled={!canSubmit || execMut.isPending}
          onClick={() => execMut.mutate()}
          className={`inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold text-white shadow-xs transition disabled:cursor-not-allowed disabled:opacity-50 ${
            requiresResetToken
              ? "bg-rose-600 hover:bg-rose-700"
              : "bg-indigo-600 hover:bg-indigo-700"
          }`}
        >
          <span>🧹</span>
          <span>
            {execMut.isPending
              ? "Resetting…"
              : requiresResetToken
                ? `Delete Selected (${selectedItems.length})`
                : `Clear Selected Caches (${selectedItems.length})`}
          </span>
        </button>
      </div>
    </div>
  );
}

export function FreshStartPanel() {
  return (
    <div className="space-y-4">
      <div className="rounded-xl border bg-white p-5 shadow-xs">
        <div className="mb-4 flex items-start justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-gray-900">
              🧹 Fresh Start & Selective Data Reset
            </h2>
            <p className="mt-1 text-xs text-gray-500">
              Start fresh or selectively clear investigations, caches, cases, War Room runs, and Attack Graphs while keeping your Azure/Sentinel tokens, workspace connections, LLM providers, and RBAC accounts intact.
            </p>
          </div>
        </div>
        <FreshStartContent />
      </div>
    </div>
  );
}

export default function FreshStartModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  useEffect(() => {
    if (!open) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/55 p-4 backdrop-blur-[1px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby="fresh-start-modal-title"
    >
      <div
        className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white text-slate-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-rose-100 text-base">
              🧹
            </span>
            <div>
              <h2 id="fresh-start-modal-title" className="text-sm font-bold text-slate-900">
                Fresh Start & Selective Data Reset
              </h2>
              <p className="text-[11px] text-slate-500">
                Delete operational data selectively or reset to a clean slate — tokens, workspaces & LLM connections stay untouched.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Fresh Start modal"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700"
          >
            ✕
          </button>
        </div>

        <FreshStartContent compact />
      </div>
    </div>
  );
}
