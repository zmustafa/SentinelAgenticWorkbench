import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { CopyButton } from "./CopyButton";
import { PageIntro } from "./PageIntro";
import { usePersistedState, useWorkspaceDeepLink } from "../utils/persistedState";
import { formatError } from "../utils/format";

type UebaTab = "leaderboard" | "anomalies" | "ti-posture";

export function UebaThreatIntelPanel() {
  const [activeTab, setActiveTab] = useState<UebaTab>("leaderboard");
  const [workspaceId, setWorkspaceId] = usePersistedState<string>(
    "saw.dashboard.primaryWorkspace",
    "",
  );
  useWorkspaceDeepLink(setWorkspaceId);
  const [search, setSearch] = useState("");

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

  const leaderboardQ = useQuery({
    queryKey: ["uebaLeaderboard", wsParam ?? "default"],
    queryFn: () => api.uebaLeaderboard(wsParam, 7),
    staleTime: 45_000,
    retry: false,
  });

  const anomaliesQ = useQuery({
    queryKey: ["uebaAnomalies", wsParam ?? "default"],
    queryFn: () => api.uebaAnomalies(wsParam, 14),
    enabled: activeTab === "anomalies" || activeTab === "leaderboard",
    staleTime: 45_000,
    retry: false,
  });

  const tiPostureQ = useQuery({
    queryKey: ["uebaTiPosture", wsParam ?? "default"],
    queryFn: () => api.uebaThreatIntelPosture(wsParam, 14),
    enabled: activeTab === "ti-posture" || activeTab === "leaderboard",
    staleTime: 45_000,
    retry: false,
  });

  const entities = useMemo(() => {
    const raw = leaderboardQ.data?.entities ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return raw;
    return raw.filter(
      (e) =>
        e.entity_id.toLowerCase().includes(q) ||
        e.display_name.toLowerCase().includes(q) ||
        e.department.toLowerCase().includes(q) ||
        e.anomaly_rules.some((r) => r.toLowerCase().includes(q)),
    );
  }, [leaderboardQ.data, search]);

  return (
    <div className="flex h-full flex-col overflow-y-auto bg-slate-50/70 p-4 sm:p-6">
      <div className="mx-auto w-full max-w-7xl space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="text-xl font-bold text-slate-900">
              Entity Behavior (UEBA), ML Anomalies & Threat Intel Hub
            </h1>
            <p className="mt-1 text-xs text-slate-600">
              Read-only composite risk scoring across{" "}
              <code className="rounded bg-slate-200/70 px-1 py-0.5 font-mono">BehaviorAnalytics</code>,{" "}
              <code className="rounded bg-slate-200/70 px-1 py-0.5 font-mono">IdentityInfo</code>,{" "}
              <code className="rounded bg-slate-200/70 px-1 py-0.5 font-mono">Anomalies</code>, and{" "}
              <code className="rounded bg-slate-200/70 px-1 py-0.5 font-mono">ThreatIntelIndicators</code>{" "}
              — zero changes made to Sentinel settings.
            </p>
          </div>
          <div className="flex items-center gap-2">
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
            <button
              type="button"
              onClick={() => {
                void leaderboardQ.refetch();
                void anomaliesQ.refetch();
                void tiPostureQ.refetch();
              }}
              className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
            >
              ↻ Refresh Read-Only Telemetry
            </button>
          </div>
        </div>

        <PageIntro
          title="Entity Behavior (UEBA), ML Anomalies & Threat Intel Hub"
          blurb="Composite entity risk scoring across BehaviorAnalytics, IdentityInfo BlastRadius, ML Anomalies clusters, and ThreatIntelIndicators feed posture."
          icon="🎯"
          storageKey="ueba-hub"
        />

        {/* KPI Cards */}
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-xs">
            <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              Critical UEBA Entities
            </div>
            <div className="mt-1 text-2xl font-bold text-rose-700">
              {leaderboardQ.data?.critical_entities_count ?? 0}
            </div>
            <div className="text-[11px] text-slate-500">
              of {leaderboardQ.data?.entities_count ?? 0} prioritized entities (7d)
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-xs">
            <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              High Blast-Radius Users
            </div>
            <div className="mt-1 text-2xl font-bold text-amber-700">
              {leaderboardQ.data?.high_blast_radius_count ?? 0}
            </div>
            <div className="text-[11px] text-slate-500">Enriched via Defender IdentityInfo</div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-xs">
            <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              High-Score ML Anomalies
            </div>
            <div className="mt-1 text-2xl font-bold text-indigo-700">
              {anomaliesQ.data?.high_confidence_clusters_count ?? 0}
            </div>
            <div className="text-[11px] text-slate-500">
              {anomaliesQ.data?.enabled_ml_rules_count ?? 0} ML Anomaly rules enabled
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-xs">
            <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              TI Feeds & TAXII Health
            </div>
            <div className="mt-1 text-2xl font-bold text-emerald-700">
              {tiPostureQ.data?.total_active_feeds ?? 0} Active
            </div>
            <div className="text-[11px] text-rose-600">
              {(tiPostureQ.data?.taxii_failures_7d ?? 0) > 0
                ? `${tiPostureQ.data?.taxii_failures_7d} TAXII fetch failures (7d)`
                : "0 TAXII failures"}
            </div>
          </div>
        </div>

        {/* Sub-Tabs */}
        <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2">
          {(
            [
              ["leaderboard", "👤 Composite Entity Risk Leaderboard"],
              ["anomalies", "📈 ML Anomalies & Rule Promotion"],
              ["ti-posture", "🎯 Threat Intel Feed Health & Retro-Match"],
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

        {activeTab === "leaderboard" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-2">
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by UPN, hostname, department, or anomaly rule…"
                className="w-full max-w-md rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-800"
              />
            </div>
            {leaderboardQ.isError && (
              <div className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
                {formatError(leaderboardQ.error)}
              </div>
            )}
            <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs">
              <table className="min-w-full divide-y divide-slate-200 text-xs">
                <thead className="bg-slate-50 text-left font-semibold text-slate-600">
                  <tr>
                    <th className="px-3.5 py-2.5">Composite Risk</th>
                    <th className="px-3.5 py-2.5">Entity & Identity Context</th>
                    <th className="px-3.5 py-2.5">Blast Radius & Roles</th>
                    <th className="px-3.5 py-2.5">UEBA & ML Signals</th>
                    <th className="px-3.5 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {entities.map((ent) => (
                    <tr key={ent.entity_id} className="hover:bg-slate-50/80">
                      <td className="px-3.5 py-3">
                        <span
                          className={`inline-flex items-center rounded-full px-2.5 py-0.5 font-mono text-xs font-bold ${
                            ent.risk_tier === "critical"
                              ? "bg-rose-100 text-rose-800"
                              : ent.risk_tier === "high"
                                ? "bg-amber-100 text-amber-900"
                                : "bg-sky-100 text-sky-800"
                          }`}
                        >
                          {ent.composite_risk_score} / 100
                        </span>
                      </td>
                      <td className="px-3.5 py-3">
                        <div className="font-semibold text-slate-900">{ent.display_name}</div>
                        <div className="font-mono text-[11px] text-slate-500">{ent.entity_id}</div>
                        {ent.department && (
                          <div className="mt-0.5 text-[11px] text-slate-500">
                            {ent.department} {ent.job_title ? `· ${ent.job_title}` : ""}
                          </div>
                        )}
                      </td>
                      <td className="px-3.5 py-3">
                        <span
                          className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-medium ${
                            ent.blast_radius.toLowerCase() === "high"
                              ? "border-rose-200 bg-rose-50 text-rose-800"
                              : "border-slate-200 bg-slate-100 text-slate-700"
                          }`}
                        >
                          BlastRadius: {ent.blast_radius}
                        </span>
                        {ent.assigned_roles.length > 0 && (
                          <div className="mt-1 text-[11px] text-indigo-700">
                            {ent.assigned_roles.slice(0, 2).join(", ")}
                          </div>
                        )}
                      </td>
                      <td className="px-3.5 py-3">
                        <div className="text-slate-800">
                          UEBA Max Priority: <strong>{ent.max_ueba_priority}</strong> ({ent.ueba_high_events} events)
                        </div>
                        {ent.anomaly_count > 0 && (
                          <div className="mt-0.5 text-[11px] text-indigo-700">
                            ML Anomalies: {ent.anomaly_count} (max score {ent.max_anomaly_score}) ·{" "}
                            {ent.anomaly_rules.slice(0, 2).join("; ")}
                          </div>
                        )}
                      </td>
                      <td className="px-3.5 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <CopyButton content={ent.pivot_kql} label="Copy KQL" />
                          <Link
                            to={`/warroom?seed=${encodeURIComponent(ent.entity_id)}`}
                            className="rounded-md bg-indigo-50 px-2 py-1 text-[11px] font-semibold text-indigo-700 hover:bg-indigo-100"
                          >
                            🕵️ War Room
                          </Link>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {entities.length === 0 && !leaderboardQ.isLoading && (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                        No high-priority UEBA or Anomaly entities matched in the selected window.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === "anomalies" && (
          <div className="space-y-3">
            {(anomaliesQ.data?.clusters ?? []).map((cl) => (
              <div
                key={cl.rule_name}
                className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="rounded-full bg-indigo-100 px-2 py-0.5 font-mono text-[11px] font-bold text-indigo-800">
                        Max Score {cl.max_score.toFixed(2)}
                      </span>
                      <h3 className="text-sm font-bold text-slate-900">{cl.rule_name}</h3>
                    </div>
                    <p className="mt-1 text-xs text-slate-600">{cl.sample_details}</p>
                    {cl.tactics && (
                      <div className="mt-1 text-[11px] text-slate-500">
                        MITRE: {cl.tactics} {cl.techniques ? `(${cl.techniques})` : ""} ·{" "}
                        {cl.events_count.toLocaleString()} events (14d)
                      </div>
                    )}
                  </div>
                  <Link
                    to={`/rule-studio?table=${encodeURIComponent(cl.target_table)}`}
                    className="rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-xs font-semibold text-indigo-700 hover:bg-indigo-100"
                  >
                    📐 Promote in Rule Studio
                  </Link>
                </div>
                <div className="mt-3 rounded-lg bg-slate-900 p-3 text-[11px] text-slate-100">
                  <div className="mb-1.5 flex items-center justify-between text-slate-400">
                    <span>Correlated High-Precision Detection KQL ({cl.suggested_rule_title})</span>
                    <CopyButton content={cl.correlated_kql} label="Copy KQL" />
                  </div>
                  <pre className="overflow-x-auto font-mono whitespace-pre-wrap">
                    {cl.correlated_kql}
                  </pre>
                </div>
              </div>
            ))}
          </div>
        )}

        {activeTab === "ti-posture" && (
          <div className="space-y-4">
            {tiPostureQ.data?.ti_analytics_rule_disabled_warning && (
              <div className="rounded-xl border border-amber-300 bg-amber-50 p-3.5 text-xs text-amber-900">
                <strong>⚠️ Disabled Threat Intelligence Analytics Rule Detected:</strong> Your workspace has{" "}
                {tiPostureQ.data.ti_analytics_rules_total} built-in{" "}
                <code className="font-mono">ThreatIntelligence</code> rule(s), but{" "}
                <strong>0 are currently enabled</strong>. Use the retroactive KQL sweep below to match active indicators without mutating Sentinel settings.
              </div>
            )}
            <div className="grid gap-3 md:grid-cols-2">
              {(tiPostureQ.data?.feeds ?? []).map((f) => (
                <div
                  key={f.source_name}
                  className={`rounded-xl border bg-white p-3.5 shadow-xs ${
                    f.status === "failing_fetch"
                      ? "border-rose-300 bg-rose-50/30"
                      : f.status === "zero_indicators"
                        ? "border-amber-200"
                        : "border-slate-200"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-slate-900">{f.source_name}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                        f.status === "healthy"
                          ? "bg-emerald-100 text-emerald-800"
                          : f.status === "failing_fetch"
                            ? "bg-rose-100 text-rose-800"
                            : "bg-amber-100 text-amber-900"
                      }`}
                    >
                      {f.indicator_count.toLocaleString()} IOCs
                    </span>
                  </div>
                  {f.issue && <p className="mt-1.5 text-[11px] text-rose-700">{f.issue}</p>}
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-slate-900">
                  Live Retroactive Threat Intel Matches (SigninLogs · 7d)
                </h3>
                {tiPostureQ.data?.retroactive_kql && (
                  <CopyButton content={tiPostureQ.data.retroactive_kql} label="Copy Retro-Sweep KQL" />
                )}
              </div>
              <div className="mt-3 divide-y divide-slate-100 text-xs">
                {(tiPostureQ.data?.retroactive_matches ?? []).map((m) => (
                  <div key={m.indicator} className="flex items-center justify-between py-2">
                    <div>
                      <span className="font-mono font-bold text-rose-700">{m.indicator}</span>
                      <span className="ml-2 text-slate-600">
                        {m.hits} hit(s) in {m.matched_table} · Users: {m.entities.join(", ") || "—"}
                      </span>
                    </div>
                    <Link
                      to={`/warroom?seed=${encodeURIComponent(m.indicator)}`}
                      className="rounded bg-rose-50 px-2 py-1 text-[11px] font-semibold text-rose-700 hover:bg-rose-100"
                    >
                      Investigate IOC
                    </Link>
                  </div>
                ))}
                {(tiPostureQ.data?.retroactive_matches ?? []).length === 0 && (
                  <p className="py-3 text-slate-500">
                    0 retroactive SigninLogs matches against active ThreatIntelIndicators in the last 7 days.
                  </p>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
