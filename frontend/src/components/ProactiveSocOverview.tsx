import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../api";
import { useAuth } from "./AuthContext";
import { PROACTIVE_NAV, type ProactiveSocSection } from "./navConfig";
import { filterPermissionedGroups } from "../utils/accessControl";
import { usePersistedState, useWorkspaceDeepLink } from "../utils/persistedState";
import { formatError } from "../utils/format";

type SummaryPill = {
  label: string;
  tone: "emerald" | "rose" | "amber" | "sky" | "indigo" | "slate";
  pulse?: boolean;
};

type QuickSubLink = {
  label: string;
  to: string;
};

const PILL_TONE_CLASSES: Record<SummaryPill["tone"], string> = {
  emerald: "border-emerald-200 bg-emerald-50 text-emerald-800",
  rose: "border-rose-200 bg-rose-50 text-rose-800",
  amber: "border-amber-200 bg-amber-50 text-amber-900",
  sky: "border-sky-200 bg-sky-50 text-sky-800",
  indigo: "border-indigo-200 bg-indigo-50 text-indigo-800",
  slate: "border-slate-200 bg-slate-100 text-slate-700",
};

const CARD_TITLES: Record<ProactiveSocSection, string> = {
  insights: "SOC Insight Packs",
  coverage: "MITRE ATT&CK Coverage & Content Hub",
  "rule-studio": "AI KQL Rule Studio & NRT Converter",
  "portal-workbooks": "Sentinel Portal Workbooks & Fleet Auditor",
  ueba: "UEBA, ML Anomalies & Threat Intel Hub",
  "sentinel-ops": "Watchlists, Native Hunts, Automation & Git Export",
  finops: "Sentinel FinOps & SOC Optimization",
  "connector-health": "Connector & SentinelHealth Control-Plane Radar",
  "rule-tuning": "False-Positive Rule Tuner",
  entra: "Entra ID Identity Posture",
};

function formatUsdCompact(usd: number): string {
  if (!Number.isFinite(usd)) return "$0";
  if (usd >= 10_000) return `$${(usd / 1000).toFixed(1)}k`;
  return `$${Math.round(usd).toLocaleString()}`;
}

export function ProactiveSocOverviewPanel() {
  const { user, has, isAdmin } = useAuth();
  const qc = useQueryClient();
  const [q, setQ] = useState("");
  const [workspaceId, setWorkspaceId] = usePersistedState<string>(
    "saw.dashboard.primaryWorkspace",
    "",
  );
  useWorkspaceDeepLink(setWorkspaceId);
  const [scanningAll, setScanningAll] = useState(false);
  const [scanError, setScanError] = useState("");

  const canInsights = isAdmin || has("insights.read");
  const canCoverage = isAdmin || has("coverage.read");
  const canCoverageManage = isAdmin || has("coverage.manage") || has("rules.author") || has("coverage.read");
  const canFinOps = isAdmin || has("finops.read");
  const canHealth = isAdmin || has("health.read");
  const canRuleTuning = isAdmin || has("coverage.read") || has("tuning.propose");
  const canEntra = isAdmin || has("entra.read");

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });

  const workspaces = workspacesQ.data?.workspaces ?? [];
  const effectiveWorkspaceId = useMemo(() => {
    if (workspaceId && workspaces.some((w) => w.id === workspaceId)) return workspaceId;
    const def = workspaces.find((w) => w.is_default) ?? workspaces[0];
    return def?.id ?? (workspacesQ.isSuccess ? "" : workspaceId);
  }, [workspaceId, workspaces, workspacesQ.isSuccess]);

  const wsParam = effectiveWorkspaceId || undefined;

  const coverageQ = useQuery({
    queryKey: ["coverageLatest", wsParam ?? "default"],
    queryFn: () => api.coverageLatest(wsParam),
    enabled: canCoverage,
    staleTime: 30_000,
    retry: false,
  });

  const finopsQ = useQuery({
    queryKey: ["finopsLatest", wsParam ?? "default"],
    queryFn: () => api.finopsLatest(wsParam),
    enabled: canFinOps,
    staleTime: 30_000,
    retry: false,
  });

  const healthQ = useQuery({
    queryKey: ["connectorHealthLatest", wsParam ?? "default"],
    queryFn: () => api.connectorHealthLatest(wsParam),
    enabled: canHealth,
    staleTime: 30_000,
    retry: false,
  });

  const tuningQ = useQuery({
    queryKey: ["ruleTuningProposals", wsParam ?? "default"],
    queryFn: () => api.ruleTuningProposals(wsParam),
    enabled: canRuleTuning,
    staleTime: 30_000,
    retry: false,
  });

  const insightsQ = useQuery({
    queryKey: ["insightPacks"],
    queryFn: () => api.insightPacks(),
    enabled: canInsights,
    staleTime: 60_000,
    retry: false,
  });

  const entraQ = useQuery({
    queryKey: ["entraPostureSummary", wsParam ?? "default"],
    queryFn: () => api.entraPosture(wsParam ?? null),
    enabled: canEntra,
    staleTime: 60_000,
    retry: false,
  });

  async function refreshProactiveSignals() {
    setScanningAll(true);
    setScanError("");
    try {
      const tasks: Promise<unknown>[] = [];
      if (canCoverage && canCoverageManage) {
        tasks.push(api.coverageScan(wsParam ? { workspace_id: wsParam } : {}));
      }
      if (canFinOps) {
        tasks.push(api.finopsAnalyze(wsParam ? { workspace_id: wsParam } : {}));
      }
      if (canHealth) {
        tasks.push(api.connectorHealthCheck(wsParam ? { workspace_id: wsParam } : {}));
      }
      if (canRuleTuning) {
        tasks.push(api.ruleTuningAnalyze(wsParam ? { workspace_id: wsParam } : {}));
      }
      await Promise.allSettled(tasks);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["coverageLatest"] }),
        qc.invalidateQueries({ queryKey: ["finopsLatest"] }),
        qc.invalidateQueries({ queryKey: ["connectorHealthLatest"] }),
        qc.invalidateQueries({ queryKey: ["ruleTuningProposals"] }),
      ]);
    } catch (err) {
      setScanError(formatError(err));
    } finally {
      setScanningAll(false);
    }
  }

  const coverageRun = coverageQ.data?.run ?? null;
  const finopsSnap = finopsQ.data?.snapshot ?? null;
  const healthRun = healthQ.data?.run ?? null;
  const tuningProposals = tuningQ.data?.proposals ?? [];
  const insightPacks = insightsQ.data?.packs ?? [];
  const entraScore = entraQ.data?.score ?? null;

  const cardMetadata = useMemo((): Record<
    ProactiveSocSection,
    { pills: SummaryPill[]; subLinks?: QuickSubLink[] }
  > => {
    const scheduledPacks = insightPacks.filter(
      (p) => Boolean((p as unknown as Record<string, unknown>).schedule_cron || (p as unknown as Record<string, unknown>).enabled),
    ).length;
    const insightPills: SummaryPill[] = insightPacks.length
      ? [
          { label: `${insightPacks.length} Briefing Packs`, tone: "indigo" },
          ...(scheduledPacks > 0
            ? [{ label: `${scheduledPacks} Active Watchers`, tone: "emerald" as const }]
            : [{ label: "Materiality-Gated", tone: "slate" as const }]),
        ]
      : [{ label: "Shift Handover & Daily Digests", tone: "slate" }];

    const coveragePills: SummaryPill[] = coverageRun
      ? [
          { label: `${coverageRun.covered_count ?? 0} Covered`, tone: "emerald" },
          ...((coverageRun.broken_rules_count ?? 0) > 0
            ? [{ label: `${coverageRun.broken_rules_count} Broken / Blind`, tone: "rose" as const, pulse: true }]
            : []),
          ...((coverageRun.untapped_count ?? 0) > 0
            ? [{ label: `${coverageRun.untapped_count} Untapped Telemetry`, tone: "amber" as const }]
            : []),
          { label: `${coverageRun.telemetry_gap_count ?? 0} Gaps`, tone: "slate" },
        ]
      : [{ label: "Telemetry-Grounded Matrix · Ready to Scan", tone: "sky" }];

    const actionableGaps = coverageRun
      ? coverageRun.broken_rules_count + coverageRun.untapped_count
      : 0;
    const ruleStudioPills: SummaryPill[] = coverageRun
      ? [
          ...(actionableGaps > 0
            ? [{ label: `${actionableGaps} Gaps Ready to Author`, tone: "amber" as const }]
            : [{ label: "Schema-Exact KQL", tone: "emerald" as const }]),
          { label: `${coverageRun.populated_tables_count} Populated Tables`, tone: "sky" },
          { label: "30d Backtest + Bicep/YAML", tone: "slate" },
        ]
      : [
          { label: "Schema-Exact KQL Generator", tone: "indigo" },
          { label: "30d Backtest Simulator", tone: "slate" },
        ];

    const zombieCount = finopsSnap?.zombie_tables?.length ?? 0;
    const spikeCount = finopsSnap?.spikes?.length ?? 0;
    const finopsPills: SummaryPill[] = finopsSnap
      ? [
          {
            label: `${formatUsdCompact(finopsSnap.estimated_monthly_usd)}/mo (${finopsSnap.avg_daily_gb.toFixed(1)} GB/d)`,
            tone: "indigo",
          },
          ...(finopsSnap.potential_monthly_savings_usd > 0
            ? [
                {
                  label: `Save ${formatUsdCompact(finopsSnap.potential_monthly_savings_usd)}/mo`,
                  tone: "emerald" as const,
                },
              ]
            : []),
          ...(zombieCount > 0
            ? [{ label: `${zombieCount} Zombie Table${zombieCount === 1 ? "" : "s"}`, tone: "amber" as const }]
            : []),
          ...(spikeCount > 0
            ? [{ label: `${spikeCount} Ingestion Spike${spikeCount === 1 ? "" : "s"}`, tone: "rose" as const }]
            : []),
        ]
      : [{ label: "30d Billable GB · DCR & Tier Optimizer", tone: "sky" }];

    const healthPills: SummaryPill[] = healthRun
      ? [
          ...(healthRun.silent_count > 0
            ? [{ label: `${healthRun.silent_count} Silent Source${healthRun.silent_count === 1 ? "" : "s"}`, tone: "rose" as const, pulse: true }]
            : []),
          ...(healthRun.degraded_count > 0
            ? [{ label: `${healthRun.degraded_count} Degraded`, tone: "amber" as const }]
            : []),
          { label: `${healthRun.healthy_count} Healthy Feeds`, tone: "emerald" },
        ]
      : [{ label: "EPS Sparklines & Flatline Radar", tone: "sky" }];

    const topFpRate = tuningProposals.reduce((m, p) => Math.max(m, p.fp_rate_pct ?? 0), 0);
    const stagedProposals = tuningProposals.filter((p) => Boolean(p.soar_action_id)).length;
    const tuningPills: SummaryPill[] = tuningProposals.length > 0
      ? [
          {
            label: `${tuningProposals.length} Noisy Rule${tuningProposals.length === 1 ? "" : "s"}`,
            tone: "amber",
          },
          {
            label: `Up to ${topFpRate.toFixed(0)}% FP Rate`,
            tone: topFpRate >= 75 ? "rose" : "amber",
          },
          { label: "100% TP Retention Gate", tone: "emerald" },
          ...(stagedProposals > 0
            ? [{ label: `${stagedProposals} Staged`, tone: "sky" as const }]
            : []),
        ]
      : [{ label: "FP Leaderboard & KQL Diff Verifier", tone: "slate" }];

    const entraPills: SummaryPill[] =
      entraScore && typeof entraScore.score === "number" && entraScore.measured_signals > 0
        ? [
            {
              label: `Posture ${Math.round(entraScore.score)}/100${entraScore.grade ? ` (${entraScore.grade})` : ""}`,
              tone: entraScore.score >= 80 ? "emerald" : entraScore.score >= 60 ? "amber" : "rose",
            },
            {
              label: `${entraScore.findings_total ?? 0} Findings`,
              tone: (entraScore.findings_total ?? 0) > 0 ? "amber" : "emerald",
            },
          ]
        : [
            { label: "CA Simulator · PIM · SPN Hygiene", tone: "indigo" },
            { label: "10-Tab Identity Workbench", tone: "slate" },
          ];

    return {
      insights: { pills: insightPills },
      coverage: {
        pills: coveragePills,
        subLinks: [{ label: "Author Rule →", to: "/rule-studio" }],
      },
      "rule-studio": {
        pills: ruleStudioPills,
        subLinks: [{ label: "SOAR Approvals →", to: "/approvals" }],
      },
      "portal-workbooks": {
        pills: [
          { label: "5 Leadership KQL Flavors", tone: "indigo" },
          { label: "Notebook/1.0 Filter Linter", tone: "emerald" },
        ],
        subLinks: [{ label: "SOAR Approvals →", to: "/approvals" }],
      },
      finops: {
        pills: finopsPills,
        subLinks: [
          { label: "Zombie Tables", to: "/finops/zombie-tables" },
          { label: "Spike Forensics", to: "/finops/spikes" },
          { label: "DCR Wizard", to: "/finops/dcr-wizard" },
          { label: "SOC Optimization", to: "/finops/soc-optimization" },
          { label: "Tiers", to: "/finops/commitment-tiers" },
        ],
      },
      ueba: {
        pills: [
          { label: "Entity Risk Leaderboard", tone: "rose" },
          { label: "ML Anomalies & TI Health", tone: "indigo" },
        ],
        subLinks: [{ label: "War Room →", to: "/warroom" }],
      },
      "sentinel-ops": {
        pills: [
          { label: "Watchlists & TTL Audit", tone: "amber" },
          { label: "KQL Functions · Automation · Git ZIP", tone: "emerald" },
        ],
        subLinks: [{ label: "KQL Workbooks →", to: "/automations/workbooks" }],
      },
      "connector-health": { pills: healthPills },
      "rule-tuning": {
        pills: tuningPills,
        subLinks: [{ label: "SOAR Gate →", to: "/approvals" }],
      },
      entra: {
        pills: entraPills,
        subLinks: [
          { label: "Conditional Access", to: "/entra/conditional-access" },
          { label: "Privileged Access", to: "/entra/privileged" },
        ],
      },
    };
  }, [coverageRun, entraScore, finopsSnap, healthRun, insightPacks, tuningProposals]);

  const term = q.trim().toLowerCase();
  const visibleItems = filterPermissionedGroups(PROACTIVE_NAV, user);
  const groups: { name: string; items: typeof visibleItems }[] = [];
  for (const item of visibleItems) {
    if (item.group || groups.length === 0) {
      groups.push({ name: item.group ?? "Proactive SOC", items: [] });
    }
    groups[groups.length - 1].items.push(item);
  }

  const matches = (item: (typeof visibleItems)[number]) => {
    if (!term) return true;
    const displayTitle = CARD_TITLES[item.id] ?? item.label;
    const pillsText = (cardMetadata[item.id]?.pills ?? []).map((p) => p.label).join(" ");
    return (
      displayTitle.toLowerCase().includes(term) ||
      item.label.toLowerCase().includes(term) ||
      (item.desc ?? "").toLowerCase().includes(term) ||
      pillsText.toLowerCase().includes(term)
    );
  };

  const filteredGroups = groups
    .map((g) => ({ ...g, items: g.items.filter(matches) }))
    .filter((g) => g.items.length > 0);

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-6 p-6 lg:p-8">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-3xl">
            <div className="inline-flex items-center gap-1.5 rounded-full border border-brand/20 bg-brand/5 px-2.5 py-0.5 text-[11px] font-semibold text-brand">
              <span>🛡️</span>
              <span>Day-2 Detection Engineering, SIEM FinOps &amp; Telemetry Posture</span>
            </div>
            <h1 className="mt-2 text-xl font-semibold text-gray-900">
              Proactive SOC Engineering Hub
            </h1>
            <p className="mt-1 text-sm text-gray-500">
              Shift briefings, telemetry-grounded MITRE ATT&amp;CK coverage, AI KQL detection authoring,
              Sentinel ingestion FinOps, silent log-source radar, false-positive rule tuning, and Entra ID identity posture.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {workspaces.length > 0 && (
              <select
                aria-label="Sentinel Workspace"
                value={effectiveWorkspaceId}
                onChange={(e) => setWorkspaceId(e.target.value)}
                className="rounded-lg border border-gray-300 bg-white px-3 py-2 text-xs font-medium text-gray-700 focus:border-brand focus:outline-hidden"
              >
                {workspaces.map((ws) => {
                  const wsLabel = ws.display_name || ws.workspace_name;
                  return (
                    <option key={ws.id} value={ws.id}>
                      {wsLabel}
                      {ws.is_demo && !/\(demo\)/i.test(wsLabel) ? " (Demo)" : ""}
                    </option>
                  );
                })}
              </select>
            )}
            <button
              type="button"
              onClick={() => void refreshProactiveSignals()}
              disabled={scanningAll}
              className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3.5 py-2 text-xs font-medium text-white shadow-xs transition hover:bg-brand/90 disabled:opacity-60"
            >
              <span className={scanningAll ? "animate-spin" : ""}>↻</span>
              <span>{scanningAll ? "Scanning Workspace Posture…" : "Scan Posture & FinOps"}</span>
            </button>
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Filter SOC capabilities…"
              className="w-56 rounded-lg border border-gray-300 bg-white px-3 py-2 text-xs focus:border-brand focus:outline-hidden"
            />
          </div>
        </div>

        {scanError && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
            {scanError}
          </div>
        )}

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <Link
            to="/coverage"
            className="rounded-xl border bg-white p-4 shadow-xs transition hover:border-brand/40"
          >
            <div className="flex items-center justify-between text-xs font-medium text-gray-500">
              <span>MITRE ATT&amp;CK Gaps</span>
              <span>🧬</span>
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold text-gray-900">
                {coverageRun ? coverageRun.broken_rules_count + coverageRun.untapped_count : "—"}
              </span>
              <span className="text-xs text-gray-500">
                {coverageRun
                  ? `${coverageRun.broken_rules_count} blind · ${coverageRun.untapped_count} untapped`
                  : "Run coverage scan"}
              </span>
            </div>
          </Link>

          <Link
            to="/finops"
            className="rounded-xl border bg-white p-4 shadow-xs transition hover:border-brand/40"
          >
            <div className="flex items-center justify-between text-xs font-medium text-gray-500">
              <span>Monthly Sentinel Savings</span>
              <span>💰</span>
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold text-emerald-700">
                {finopsSnap
                  ? formatUsdCompact(finopsSnap.potential_monthly_savings_usd)
                  : "—"}
              </span>
              <span className="text-xs text-gray-500">
                {finopsSnap
                  ? `of ${formatUsdCompact(finopsSnap.estimated_monthly_usd)}/mo spend`
                  : "Run FinOps profiler"}
              </span>
            </div>
          </Link>

          <Link
            to="/connector-health"
            className="rounded-xl border bg-white p-4 shadow-xs transition hover:border-brand/40"
          >
            <div className="flex items-center justify-between text-xs font-medium text-gray-500">
              <span>Silent Log Sources</span>
              <span>📡</span>
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span
                className={`text-xl font-bold ${
                  (healthRun?.silent_count ?? 0) > 0 ? "text-rose-600" : "text-gray-900"
                }`}
              >
                {healthRun ? healthRun.silent_count : "—"}
              </span>
              <span className="text-xs text-gray-500">
                {healthRun
                  ? `${healthRun.healthy_count} healthy · ${healthRun.degraded_count} degraded`
                  : "Check feed heartbeats"}
              </span>
            </div>
          </Link>

          <Link
            to="/rule-tuning"
            className="rounded-xl border bg-white p-4 shadow-xs transition hover:border-brand/40"
          >
            <div className="flex items-center justify-between text-xs font-medium text-gray-500">
              <span>Noisy Rules to Tune</span>
              <span>🎛️</span>
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold text-amber-700">
                {tuningQ.isSuccess ? tuningProposals.length : "—"}
              </span>
              <span className="text-xs text-gray-500">
                {tuningProposals.length > 0
                  ? "100% TP retention verified"
                  : "Analyze closed FP incidents"}
              </span>
            </div>
          </Link>
        </div>

        {filteredGroups.length === 0 ? (
          <p className="rounded-xl border border-dashed bg-white p-10 text-center text-sm text-gray-400">
            No Proactive SOC capabilities match “{q}”.
          </p>
        ) : (
          filteredGroups.map((g) => (
            <div key={g.name} className="space-y-2.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-gray-500">
                {g.name}
              </div>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
                {g.items.map((item) => {
                  const title = CARD_TITLES[item.id] ?? item.label;
                  const meta = cardMetadata[item.id] ?? { pills: [] };
                  return (
                    <div
                      key={item.id}
                      className="group flex flex-col justify-between rounded-xl border bg-white p-5 shadow-xs transition hover:border-brand/50 hover:shadow-sm"
                    >
                      <div>
                        <Link to={item.to} className="flex items-start gap-3.5">
                          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-gray-100 text-xl transition group-hover:bg-brand/10">
                            {item.icon}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-semibold text-gray-900 group-hover:text-brand">
                                {title}
                              </span>
                              <span className="text-xs text-gray-400 transition group-hover:translate-x-0.5 group-hover:text-brand">
                                →
                              </span>
                            </div>
                            {item.desc && (
                              <p className="mt-1 text-xs leading-relaxed text-gray-500">
                                {item.desc}
                              </p>
                            )}
                          </div>
                        </Link>

                        {meta.pills.length > 0 && (
                          <div className="mt-3.5 flex flex-wrap items-center gap-1.5">
                            {meta.pills.map((pill, idx) => (
                              <span
                                key={`${item.id}-pill-${idx}`}
                                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${PILL_TONE_CLASSES[pill.tone]}`}
                              >
                                {pill.pulse && (
                                  <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-rose-600" />
                                )}
                                <span>{pill.label}</span>
                              </span>
                            ))}
                          </div>
                        )}
                      </div>

                      {meta.subLinks && meta.subLinks.length > 0 && (
                        <div className="mt-4 flex flex-wrap items-center gap-1.5 border-t border-gray-100 pt-3">
                          {meta.subLinks.map((sub) => (
                            <Link
                              key={sub.to}
                              to={sub.to}
                              className="rounded-md bg-gray-50 px-2 py-1 text-[11px] font-medium text-gray-600 transition hover:bg-brand/10 hover:text-brand"
                            >
                              {sub.label}
                            </Link>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export default ProactiveSocOverviewPanel;
