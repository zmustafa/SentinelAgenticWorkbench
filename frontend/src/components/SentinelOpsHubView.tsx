import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api";
import { CopyButton } from "./CopyButton";
import { PageIntro } from "./PageIntro";
import { usePersistedState, useWorkspaceDeepLink } from "../utils/persistedState";
import { formatError } from "../utils/format";

type OpsTab = "watchlists" | "hunting" | "automation" | "dac";

export function SentinelOpsHubPanel() {
  const qc = useQueryClient();
  const [activeTab, setActiveTab] = useState<OpsTab>("watchlists");
  const [workspaceId, setWorkspaceId] = usePersistedState<string>(
    "saw.dashboard.primaryWorkspace",
    "",
  );
  useWorkspaceDeepLink(setWorkspaceId);
  const [search, setSearch] = useState("");
  const [selectedAlias, setSelectedAlias] = useState<string | null>(null);
  const [importedMsg, setImportedMsg] = useState("");

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const workspaces = workspacesQ.data?.workspaces ?? [];
  const effectiveWs = useMemo(() => {
    if (workspaceId && workspaces.some((w) => w.id === workspaceId)) return workspaceId;
    const def = workspaces.find((w) => w.is_default) ?? workspaces[0];
    return def?.id ?? "";
  }, [workspaceId, workspaces]);
  const wsParam = effectiveWs || undefined;

  const watchlistsQ = useQuery({
    queryKey: ["sentinelOpsWatchlists", wsParam ?? "default"],
    queryFn: () => api.sentinelOpsWatchlists(wsParam),
    staleTime: 60_000,
    retry: false,
  });

  const watchlistItemsQ = useQuery({
    queryKey: ["sentinelOpsWatchlistItems", wsParam ?? "default", selectedAlias ?? ""],
    queryFn: () => api.sentinelOpsWatchlistItems(selectedAlias!, wsParam),
    enabled: Boolean(selectedAlias),
    staleTime: 60_000,
    retry: false,
  });

  const huntingQ = useQuery({
    queryKey: ["sentinelOpsHunting", wsParam ?? "default"],
    queryFn: () => api.sentinelOpsHuntingAndFunctions(wsParam),
    enabled: activeTab === "hunting" || activeTab === "dac",
    staleTime: 60_000,
    retry: false,
  });

  const automationQ = useQuery({
    queryKey: ["sentinelOpsAutomation", wsParam ?? "default"],
    queryFn: () => api.sentinelOpsAutomationPipeline(wsParam),
    enabled: activeTab === "automation" || activeTab === "dac",
    staleTime: 60_000,
    retry: false,
  });

  const importMut = useMutation({
    mutationFn: (item: { display_name: string; category: string; query: string }) =>
      api.sentinelOpsImportHuntWorkbook({
        ...item,
        workspace_id: wsParam,
      }),
    onSuccess: (_res, vars) => {
      setImportedMsg(`Imported "${vars.display_name}" into SAW local KQL Workbooks.`);
      void qc.invalidateQueries({ queryKey: ["workbooks"] });
    },
  });

  const dacExportMut = useMutation({
    mutationFn: () => api.sentinelOpsExportDetectionAsCode(wsParam),
    onSuccess: (bundle) => {
      const bin = atob(bundle.zip_base64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const blob = new Blob([bytes], { type: "application/zip" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = bundle.filename;
      a.click();
      URL.revokeObjectURL(url);
    },
  });

  const filteredWatchlists = useMemo(() => {
    const list = watchlistsQ.data?.watchlists ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (w) =>
        w.alias.toLowerCase().includes(q) ||
        w.display_name.toLowerCase().includes(q) ||
        w.category.toLowerCase().includes(q),
    );
  }, [watchlistsQ.data, search]);

  return (
    <div className="flex h-full flex-col overflow-y-auto bg-slate-50/70 p-4 sm:p-6">
      <div className="mx-auto w-full max-w-7xl space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="text-xl font-bold text-slate-900">
              Sentinel Operations & Content Governance Hub
            </h1>
            <p className="mt-1 text-xs text-slate-600">
              100% read-only governance across Sentinel Watchlists, Native Saved Searches & KQL Parsers, Hunting Bookmarks, Automation Rules / Playbooks, and Detection-as-Code Git bundles.
            </p>
          </div>
          {workspaces.length > 0 && (
            <select
              value={effectiveWs}
              onChange={(e) => setWorkspaceId(e.target.value)}
              aria-label="Select Sentinel workspace"
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 shadow-xs"
            >
              {workspaces.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.display_name || w.workspace_name}
                </option>
              ))}
            </select>
          )}
        </div>

        <PageIntro
          title="Sentinel Operations & Content Governance Hub"
          blurb="Audit Watchlist TTLs and rule dependencies, sync Custom KQL Functions & Bookmarks, inspect ordered Automation Rule pipelines, and export Detection-as-Code Git bundles."
          icon="📋"
          storageKey="sentinel-ops-hub"
        />

        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-xs">
            <div className="text-[11px] font-medium uppercase text-slate-500">Watchlists</div>
            <div className="mt-1 text-2xl font-bold text-slate-900">
              {watchlistsQ.data?.total_watchlists ?? 0}
            </div>
            <div className="text-[11px] text-amber-700">
              {watchlistsQ.data?.stale_ttl_count ?? 0} stale TTL exception list(s)
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-xs">
            <div className="text-[11px] font-medium uppercase text-slate-500">
              Custom KQL Functions
            </div>
            <div className="mt-1 text-2xl font-bold text-indigo-700">
              {huntingQ.data?.kql_functions_count ?? "—"}
            </div>
            <div className="text-[11px] text-slate-500">
              + {huntingQ.data?.hunting_queries_count ?? "—"} Portal Hunting queries
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-xs">
            <div className="text-[11px] font-medium uppercase text-slate-500">
              Hunting Bookmarks
            </div>
            <div className="mt-1 text-2xl font-bold text-sky-700">
              {huntingQ.data?.bookmarks_count ?? "—"}
            </div>
            <div className="text-[11px] text-slate-500">
              {huntingQ.data?.unlinked_bookmarks_count ?? 0} unlinked to an Incident
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-xs">
            <div className="text-[11px] font-medium uppercase text-slate-500">
              Automation Pipeline
            </div>
            <div className="mt-1 text-2xl font-bold text-emerald-700">
              {automationQ.data?.total_automation_rules ?? "—"} Rules
            </div>
            <div className="text-[11px] text-rose-700">
              {(automationQ.data?.broken_playbook_links_count ?? 0) > 0
                ? `${automationQ.data?.broken_playbook_links_count} broken Disabled-Playbook link(s)`
                : `${automationQ.data?.total_playbooks ?? 0} Logic App playbooks`}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2">
          {(
            [
              ["watchlists", "📋 Watchlist Studio & TTL Audit"],
              ["hunting", "🏹 Native Hunts, KQL Functions & Bookmarks"],
              ["automation", "⚡ Automation Rules & Playbooks Pipeline"],
              ["dac", "📦 Detection-as-Code (Repositories) Export"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setActiveTab(id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                activeTab === id
                  ? "bg-indigo-600 text-white shadow-xs"
                  : "bg-white text-slate-700 hover:bg-slate-100"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {importedMsg && (
          <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-xs text-emerald-800">
            ✓ {importedMsg}
          </div>
        )}

        {activeTab === "watchlists" && (
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="space-y-3 lg:col-span-2">
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search Watchlist alias, category (SAP, VIP, Infrastructure, Allowlist)…"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-800"
              />
              <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs">
                <table className="min-w-full divide-y divide-slate-200 text-xs">
                  <thead className="bg-slate-50 text-left font-semibold text-slate-600">
                    <tr>
                      <th className="px-3 py-2.5">Watchlist Alias & Category</th>
                      <th className="px-3 py-2.5">Search Key</th>
                      <th className="px-3 py-2.5">TTL / Governance</th>
                      <th className="px-3 py-2.5">Rule Refs</th>
                      <th className="px-3 py-2.5 text-right">Inspect</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredWatchlists.map((w) => (
                      <tr key={w.alias} className="hover:bg-slate-50/80">
                        <td className="px-3 py-2.5">
                          <div className="font-mono font-semibold text-slate-900">{w.alias}</div>
                          <div className="text-[11px] text-slate-500">
                            {w.display_name} · {w.category}
                          </div>
                          {w.governance_finding && (
                            <div className="mt-1 text-[11px] font-medium text-amber-800">
                              ⚠️ {w.governance_finding}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700">
                          {w.search_key || "—"}
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={`inline-block rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                              w.governance_status === "stale_ttl_expired"
                                ? "bg-amber-100 text-amber-900"
                                : w.governance_status === "protected"
                                  ? "bg-indigo-100 text-indigo-800"
                                  : "bg-emerald-100 text-emerald-800"
                            }`}
                          >
                            {w.governance_status === "stale_ttl_expired"
                              ? `Stale (${w.days_since_update}d)`
                              : w.governance_status === "protected"
                                ? "Protected Infra"
                                : `Healthy (${w.days_since_update}d)`}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-slate-700">
                          {w.referenced_by_rules.length} rule(s)
                        </td>
                        <td className="px-3 py-2.5 text-right">
                          <button
                            type="button"
                            onClick={() => setSelectedAlias(w.alias)}
                            className="rounded bg-slate-100 px-2 py-1 text-[11px] font-semibold text-slate-800 hover:bg-slate-200"
                          >
                            Preview Items
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900">
                {selectedAlias ? `Items: ${selectedAlias}` : "Watchlist Item Preview"}
              </h3>
              {!selectedAlias ? (
                <p className="mt-2 text-xs text-slate-500">
                  Click <strong>Preview Items</strong> on any Watchlist to inspect its live entries and KQL{" "}
                  <code className="font-mono">_GetWatchlist(...)</code> macro.
                </p>
              ) : (
                <div className="mt-3 space-y-2">
                  <div className="flex items-center justify-between rounded bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-100">
                    <span>{`_GetWatchlist('${selectedAlias}')`}</span>
                    <CopyButton content={`_GetWatchlist('${selectedAlias}') | take 50`} label="Copy" />
                  </div>
                  {watchlistItemsQ.isLoading && (
                    <p className="text-xs text-slate-500">Loading items…</p>
                  )}
                  <div className="max-h-96 space-y-2 overflow-y-auto">
                    {(watchlistItemsQ.data?.items ?? []).map((row, idx) => (
                      <pre
                        key={idx}
                        className="overflow-x-auto rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[11px] text-slate-800"
                      >
                        {JSON.stringify(row, null, 2)}
                      </pre>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === "hunting" && (
          <div className="space-y-5">
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900">
                Workspace Custom KQL Functions & Parsers ({huntingQ.data?.kql_functions_count ?? 0})
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                Automatically exposed to Hunt Chat AI via <code className="font-mono">sentinel_audit_control_plane_and_ueba</code>.
              </p>
              <div className="mt-3 grid gap-3 md:grid-cols-2">
                {(huntingQ.data?.kql_functions ?? []).slice(0, 24).map((fn) => (
                  <div key={fn.id} className="rounded-lg border border-slate-200 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-bold text-indigo-700">
                        {fn.function_alias}()
                      </span>
                      <span className="rounded bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600">
                        {fn.category}
                      </span>
                    </div>
                    <div className="mt-1 text-xs font-medium text-slate-800">{fn.display_name}</div>
                    <pre className="mt-2 max-h-28 overflow-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-100">
                      {fn.query}
                    </pre>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900">
                Portal Threat Hunting & Live Stream Queries ({huntingQ.data?.hunting_queries_count ?? 0})
              </h3>
              <div className="mt-3 space-y-2.5">
                {(huntingQ.data?.hunting_queries ?? []).slice(0, 30).map((hq) => (
                  <div key={hq.id} className="rounded-lg border border-slate-200 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="text-xs font-bold text-slate-900">{hq.display_name}</span>
                        <span className="ml-2 rounded bg-sky-50 px-1.5 py-0.5 text-[10px] font-semibold text-sky-700">
                          {hq.category}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <CopyButton content={hq.query} label="Copy KQL" />
                        <button
                          type="button"
                          onClick={() =>
                            importMut.mutate({
                              display_name: hq.display_name,
                              category: hq.category,
                              query: hq.query,
                            })
                          }
                          className="rounded bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-700"
                        >
                          + Import to Local Workbooks
                        </button>
                      </div>
                    </div>
                    <pre className="mt-2 max-h-24 overflow-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-100">
                      {hq.query}
                    </pre>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900">
                Sentinel Hunting Bookmarks ({huntingQ.data?.bookmarks_count ?? 0})
              </h3>
              <div className="mt-3 divide-y divide-slate-100 text-xs">
                {(huntingQ.data?.bookmarks ?? []).slice(0, 25).map((bm) => (
                  <div key={bm.id} className="py-2.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900">{bm.display_name}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          bm.incident_number
                            ? "bg-emerald-100 text-emerald-800"
                            : "bg-amber-100 text-amber-900"
                        }`}
                      >
                        {bm.incident_number ? `Linked Incident #${bm.incident_number}` : "Unlinked Finding"}
                      </span>
                    </div>
                    {bm.notes && <p className="mt-1 text-slate-600">{bm.notes}</p>}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === "automation" && (
          <div className="space-y-4">
            {(automationQ.data?.workspace_transforms ?? []).map((wt) => (
              <div
                key={wt.dcr_name}
                className="rounded-xl border border-indigo-200 bg-indigo-50/70 p-3.5 text-xs text-indigo-950"
              >
                <strong>🧬 Active Ingestion-Time WorkspaceTransform DCR:</strong>{" "}
                <code className="font-mono font-semibold">{wt.dcr_name}</code> on{" "}
                <code className="font-mono">{wt.stream}</code> — {wt.summary}
              </div>
            ))}

            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
              <h3 className="text-sm font-bold text-slate-900">
                Ordered Incident Automation Execution Chain
              </h3>
              <div className="mt-3 space-y-2.5">
                {(automationQ.data?.automation_rules ?? []).map((ar) => (
                  <div
                    key={ar.id}
                    className={`rounded-lg border p-3 text-xs ${
                      ar.health_status === "broken_target_disabled"
                        ? "border-rose-300 bg-rose-50/40"
                        : ar.enabled
                          ? "border-slate-200 bg-white"
                          : "border-slate-200 bg-slate-50 opacity-75"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[11px] font-bold text-white">
                          #{ar.order}
                        </span>
                        <span className="font-bold text-slate-900">{ar.display_name}</span>
                        <span className="text-[11px] text-slate-500">
                          ({ar.triggers_on} · {ar.triggers_when})
                        </span>
                      </div>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          ar.health_status === "broken_target_disabled"
                            ? "bg-rose-100 text-rose-800"
                            : ar.enabled
                              ? "bg-emerald-100 text-emerald-800"
                              : "bg-slate-200 text-slate-700"
                        }`}
                      >
                        {ar.health_status === "broken_target_disabled"
                          ? "Broken Target Playbook"
                          : ar.enabled
                            ? "Enabled"
                            : "Disabled"}
                      </span>
                    </div>
                    <div className="mt-1.5 text-[11px] text-slate-600">
                      Conditions: {ar.conditions_summary} · Actions:{" "}
                      {ar.actions
                        .map((a) => (a.playbook_name ? `RunPlaybook(${a.playbook_name})` : `${a.type}: ${a.detail}`))
                        .join(" → ")}
                    </div>
                    {ar.issue && (
                      <div className="mt-1.5 font-medium text-rose-700">⚠️ {ar.issue}</div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === "dac" && (
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  Detection-as-Code Git Bundle Exporter (Read-Only Snapshot)
                </h3>
                <p className="mt-1 text-xs text-slate-600">
                  Packages your workspace Analytics Rules (<code className="font-mono">.yaml</code>), Custom KQL Functions (<code className="font-mono">.kql</code>), Portal Hunting Queries, Automation Pipeline (<code className="font-mono">.json</code>), and Watchlists Manifest into a secret-scrubbed Git repository archive — without changing Sentinel Repositories settings.
                </p>
              </div>
              <button
                type="button"
                disabled={dacExportMut.isPending}
                onClick={() => dacExportMut.mutate()}
                className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white shadow-xs hover:bg-indigo-700 disabled:opacity-50"
              >
                {dacExportMut.isPending ? "Packaging ZIP…" : "⬇ Export Detection-as-Code .ZIP"}
              </button>
            </div>
            {dacExportMut.isError && (
              <p className="mt-3 text-xs text-rose-700">{formatError(dacExportMut.error)}</p>
            )}
            {dacExportMut.data && (
              <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs">
                <div className="font-semibold text-slate-900">
                  ✓ Exported {dacExportMut.data.filename} ({dacExportMut.data.total_files} files ·{" "}
                  {(dacExportMut.data.total_bytes / 1024).toFixed(1)} KB)
                </div>
                <div className="mt-2 max-h-56 overflow-y-auto font-mono text-[11px] text-slate-600">
                  {dacExportMut.data.files.map((f) => (
                    <div key={f.path}>
                      {f.path} ({f.bytes} B)
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
