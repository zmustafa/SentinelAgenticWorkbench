import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  api,
  downloadBlob,
  type FinOpsAiSummary,
  type FinOpsDcrRecommendationItem,
  type FinOpsDcrTransformResult,
  type FinOpsSavingsActionItem,
  type FinOpsSnapshotDetail,
  type FinOpsTierComparisonItem,
} from "../api";
import { FinOpsVisualizationsGrid } from "./FinOpsVisualizationsGrid";
import { FINOPS_NAV, FINOPS_TAB_IDS, type FinOpsTab } from "./navConfig";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { PageIntro } from "./PageIntro";
import { usePersistedState, useWorkspaceDeepLink } from "../utils/persistedState";
import { formatError, formatTimestamp } from "../utils/format";

function formatUsd(val: number | undefined | null): string {
  if (typeof val !== "number" || !Number.isFinite(val)) return "$0";
  return `$${val.toLocaleString(undefined, {
    minimumFractionDigits: val < 100 && val % 1 !== 0 ? 2 : 0,
    maximumFractionDigits: val < 100 ? 2 : 0,
  })}`;
}

function safeNum(val: unknown, fallback = 0): number {
  const n = typeof val === "number" ? val : Number(val);
  return Number.isFinite(n) ? n : fallback;
}

function planBadgeCls(plan: string): string {
  const p = (plan || "Analytics").toLowerCase();
  if (p.includes("basic")) return "border-teal-200 bg-teal-50 text-teal-800";
  if (p.includes("aux")) return "border-slate-200 bg-slate-100 text-slate-700";
  return "border-indigo-200 bg-indigo-50 text-indigo-800";
}

function parseWorkspacePricingTierGb(pricingTier?: string): number {
  const raw = (pricingTier || "").trim().toLowerCase().replace(/,/g, "");
  if (!raw || raw.startsWith("pergb") || raw === "standalone" || raw === "free" || raw.startsWith("pay")) {
    return 0;
  }
  const m = /(\d{2,5})\s*(?:gb|commitment|capacity|tier)|(?:capacityreservation|commitment|tier)[^\d]{0,20}(\d{2,5})/.exec(
    raw,
  );
  if (!m) return 0;
  const n = Number(m[1] || m[2]);
  return Number.isFinite(n) && n !== 2018 && n >= 50 ? n : 0;
}

function formatFinOpsSummaryMarkdown(summary: FinOpsAiSummary): string {
  const lines: string[] = [
    "## Microsoft Sentinel FinOps — Ranked Spend & Savings Summary",
    "",
    summary.executive_headline,
    "",
    "### Where You Are Spending Money (Ranked)",
  ];
  for (const d of summary.spend_drivers) {
    lines.push(
      `${d.rank}. **${d.table_name}** (${d.plan}) — **${formatUsd(d.monthly_usd)}/mo** (${d.pct_of_total.toFixed(1)}% · ${d.daily_gb.toFixed(1)} GB/day): ${d.headline}. ${d.detail}`,
    );
  }
  lines.push("", "### What To Do To Save Money (Ranked by Monthly Impact)");
  for (const a of summary.savings_actions) {
    lines.push(
      `${a.rank}. **Save ${formatUsd(a.est_monthly_savings_usd)}/mo** — **${a.headline}**: ${a.detail} _(Safety: ${a.risk_note})_`,
    );
  }
  lines.push(
    "",
    `**Net Deduplicated Monthly Savings:** ${formatUsd(summary.net_monthly_savings_usd)}/mo (${summary.net_savings_pct.toFixed(1)}% reduction)`,
    summary.reconciliation_note,
  );
  return lines.join("\n");
}

function TierCostTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: { payload?: FinOpsTierComparisonItem }[];
}) {
  if (!active || !payload || !payload.length || !payload[0]?.payload) return null;
  const row = payload[0].payload;
  return (
    <div className="rounded-xl border border-gray-200 bg-white/95 p-3 text-xs shadow-md">
      <div className="font-semibold text-gray-900">{row.label}</div>
      <div className="mt-1 space-y-0.5 text-gray-600">
        <div>
          Projected Monthly Bill: <strong className="text-gray-900">{formatUsd(row.monthly_usd)}</strong>
        </div>
        <div>
          Net Monthly Delta:{" "}
          <strong className={row.savings_usd > 0 ? "text-emerald-700" : "text-gray-700"}>
            {row.savings_usd > 0 ? `Save ${formatUsd(row.savings_usd)}/mo` : formatUsd(row.savings_usd)}
          </strong>
        </div>
      </div>
    </div>
  );
}

export function SentinelFinOpsPanel({ tab }: { tab?: FinOpsTab }) {
  const navigate = useNavigate();
  const params = useParams<{ tab?: string }>();
  const [searchParams] = useSearchParams();
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();
  const canChat = isAdmin || has("chat.use");
  const canAuthorDcr = isAdmin || has("finops.dcr_author") || has("finops.read");
  const canAuthorRules = isAdmin || has("rules.author") || has("coverage.read");

  const resolvedTabCandidate = (params.tab ?? tab ?? "overview") as FinOpsTab;
  const activeTab: FinOpsTab = FINOPS_TAB_IDS.has(resolvedTabCandidate)
    ? resolvedTabCandidate
    : "overview";

  const [workspaceId, setWorkspaceId] = usePersistedState<string>(
    "saw.dashboard.primaryWorkspace",
    "",
  );
  useWorkspaceDeepLink(setWorkspaceId);

  // Analyzer config state (`tierOverrideGb === null` means auto-detect active SKU from Azure workspace)
  const [lookbackDays, setLookbackDays] = useState<number>(30);
  const [paygRateInput, setPaygRateInput] = useState<string>("4.30");
  const [tierOverrideGb, setTierOverrideGb] = useState<number | null>(null);

  // DCR Wizard state
  const queryTableParam = searchParams.get("table") ?? "";
  const queryHintParam = searchParams.get("hint") ?? "";
  const [dcrTableName, setDcrTableName] = useState<string>(queryTableParam || "CommonSecurityLog");
  const [dcrDropHint, setDcrDropHint] = useState<string>(
    queryHintParam ||
      "Drop verbose firewall allow DNS port-53 chatter and strip noisy payload columns while keeping threat/deny events",
  );
  const [dcrDropColumns, setDcrDropColumns] = useState<string>("");
  const [dcrCustomKql, setDcrCustomKql] = useState<string>("");
  const [dcrResult, setDcrResult] = useState<FinOpsDcrTransformResult | null>(null);
  const [dcrPatchTab, setDcrPatchTab] = useState<"bicep" | "arm">("bicep");

  useEffect(() => {
    if (queryTableParam) setDcrTableName(queryTableParam);
    if (queryHintParam) setDcrDropHint(queryHintParam);
  }, [queryHintParam, queryTableParam]);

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

  const selectedWorkspace = useMemo(
    () => workspaces.find((w) => w.id === effectiveWorkspaceId) ?? null,
    [effectiveWorkspaceId, workspaces],
  );

  useEffect(() => {
    setTierOverrideGb(null);
  }, [effectiveWorkspaceId]);

  const wsParam = effectiveWorkspaceId || undefined;

  const latestQ = useQuery({
    queryKey: ["finopsLatest", wsParam ?? "default"],
    queryFn: () => api.finopsLatest(wsParam),
    staleTime: 30_000,
    retry: false,
  });

  const socOptQ = useQuery({
    queryKey: ["finopsSocOptimization", wsParam ?? "default", paygRateInput],
    queryFn: () => api.finopsSocOptimization(wsParam, Number(paygRateInput) || 4.3),
    enabled: activeTab === "soc-optimization",
    staleTime: 45_000,
    retry: false,
  });

  const [summaryCollapsed, setSummaryCollapsed] = useState<boolean>(false);
  const [summaryBySnapId, setSummaryBySnapId] = useState<Record<string, FinOpsAiSummary>>({});
  const autoSummarizedIdsRef = useRef<Set<string>>(new Set());

  const aiSummaryMut = useMutation({
    mutationFn: (vars: { snapshotId: string; force?: boolean; overrideTierGb?: number | null }) => {
      const parsedRate = Number(paygRateInput);
      const effOverride = vars.overrideTierGb !== undefined ? vars.overrideTierGb : tierOverrideGb;
      return api.finopsAiSummary({
        snapshot_id: vars.snapshotId,
        workspace_id: wsParam,
        payg_rate_per_gb: Number.isFinite(parsedRate) && parsedRate > 0 ? parsedRate : undefined,
        current_tier_gb: effOverride !== null ? effOverride : undefined,
        force: Boolean(vars.force),
      });
    },
    onSuccess: (res) => {
      if (res?.snapshot_id && res?.ai_summary) {
        setSummaryBySnapId((prev) => ({ ...prev, [res.snapshot_id]: res.ai_summary }));
        qc.setQueryData(
          ["finopsLatest", wsParam ?? "default"],
          (old: { snapshot: FinOpsSnapshotDetail | null } | undefined) =>
            old?.snapshot && old.snapshot.id === res.snapshot_id
              ? { snapshot: { ...old.snapshot, ai_summary: res.ai_summary } }
              : old,
        );
      }
    },
  });

  const analyzeMut = useMutation({
    mutationFn: (opts?: { overrideTierGb?: number | null }) => {
      const parsedRate = Number(paygRateInput);
      const effOverride = opts && "overrideTierGb" in opts ? opts.overrideTierGb : tierOverrideGb;
      return api.finopsAnalyze({
        workspace_id: wsParam,
        lookback_days: lookbackDays,
        payg_rate_per_gb: Number.isFinite(parsedRate) && parsedRate > 0 ? parsedRate : undefined,
        current_tier_gb: effOverride !== null && effOverride !== undefined ? effOverride : undefined,
      });
    },
    onSuccess: (data, opts) => {
      qc.setQueryData(["finopsLatest", wsParam ?? "default"], data);
      void qc.invalidateQueries({ queryKey: ["finopsLatest"] });
      if (data?.snapshot?.id) {
        setSummaryCollapsed(false);
        autoSummarizedIdsRef.current.add(data.snapshot.id);
        const effOverride = opts && "overrideTierGb" in opts ? opts.overrideTierGb : tierOverrideGb;
        aiSummaryMut.mutate({ snapshotId: data.snapshot.id, force: true, overrideTierGb: effOverride });
      }
    },
  });

  const dcrMut = useMutation({
    mutationFn: () => {
      const cols = dcrDropColumns
        .split(",")
        .map((c) => c.trim())
        .filter(Boolean);
      return api.finopsDcrTransform({
        workspace_id: wsParam,
        table_name: dcrTableName.trim() || "CommonSecurityLog",
        drop_filter_hint: dcrDropHint.trim() || undefined,
        drop_columns: cols.length > 0 ? cols : undefined,
        custom_transform_kql: dcrCustomKql.trim() || undefined,
      });
    },
    onSuccess: (res) => {
      setDcrResult(res);
    },
  });

  const freshAnalyzedSnap =
    analyzeMut.data?.snapshot &&
    (!effectiveWorkspaceId || analyzeMut.data.snapshot.workspace_id === effectiveWorkspaceId)
      ? analyzeMut.data.snapshot
      : null;

  const snapshot: FinOpsSnapshotDetail | null =
    freshAnalyzedSnap ?? latestQ.data?.snapshot ?? null;

  const detectedTierGb = useMemo(() => {
    if (snapshot?.detected_workspace_tier_gb && snapshot.detected_workspace_tier_gb > 0) {
      return snapshot.detected_workspace_tier_gb;
    }
    return parseWorkspacePricingTierGb(selectedWorkspace?.pricing_tier);
  }, [selectedWorkspace?.pricing_tier, snapshot?.detected_workspace_tier_gb]);

  const effectiveCurrentTierGb =
    tierOverrideGb ?? snapshot?.current_tier_gb ?? detectedTierGb;

  const activeAiSummary: FinOpsAiSummary | null = snapshot
    ? (summaryBySnapId[snapshot.id] ?? snapshot.ai_summary ?? null)
    : null;

  useEffect(() => {
    if (!snapshot?.id || activeAiSummary || aiSummaryMut.isPending) return;
    if (autoSummarizedIdsRef.current.has(snapshot.id)) return;
    autoSummarizedIdsRef.current.add(snapshot.id);
    aiSummaryMut.mutate({ snapshotId: snapshot.id, force: false });
  }, [snapshot?.id, activeAiSummary, aiSummaryMut]);

  // High-scale search & pagination for Zombie Tables & DCR Recommendations
  const [zombieSearch, setZombieSearch] = useState<string>("");
  const [zombiePage, setZombiePage] = useState<number>(1);
  const [dcrRecSearch, setDcrRecSearch] = useState<string>("");
  const [dcrRecPage, setDcrRecPage] = useState<number>(1);

  const sortedTables = useMemo(() => {
    return [...(snapshot?.table_breakdown ?? [])].sort((a, b) => b.monthly_usd - a.monthly_usd);
  }, [snapshot]);

  const filteredZombies = useMemo(() => {
    const q = zombieSearch.trim().toLowerCase();
    const list = snapshot?.zombie_tables ?? [];
    if (!q) return list;
    return list.filter(
      (z) =>
        z.table_name.toLowerCase().includes(q) ||
        (z.recommendation || "").toLowerCase().includes(q) ||
        (z.solution || "").toLowerCase().includes(q),
    );
  }, [snapshot?.zombie_tables, zombieSearch]);

  const zombiesPerPage = 12;
  const totalZombiePages = Math.max(1, Math.ceil(filteredZombies.length / zombiesPerPage));
  const clampedZombiePage = Math.min(zombiePage, totalZombiePages);
  const pagedZombies = useMemo(() => {
    const start = (clampedZombiePage - 1) * zombiesPerPage;
    return filteredZombies.slice(start, start + zombiesPerPage);
  }, [filteredZombies, clampedZombiePage]);

  const filteredDcrRecs = useMemo(() => {
    const q = dcrRecSearch.trim().toLowerCase();
    const list = snapshot?.dcr_recommendations ?? [];
    if (!q) return list;
    return list.filter(
      (r) =>
        r.table_name.toLowerCase().includes(q) ||
        (r.reason || "").toLowerCase().includes(q) ||
        (r.transform_kql || "").toLowerCase().includes(q),
    );
  }, [snapshot?.dcr_recommendations, dcrRecSearch]);

  const dcrRecsPerPage = 9;
  const totalDcrRecPages = Math.max(1, Math.ceil(filteredDcrRecs.length / dcrRecsPerPage));
  const clampedDcrRecPage = Math.min(dcrRecPage, totalDcrRecPages);
  const pagedDcrRecs = useMemo(() => {
    const start = (clampedDcrRecPage - 1) * dcrRecsPerPage;
    return filteredDcrRecs.slice(start, start + dcrRecsPerPage);
  }, [filteredDcrRecs, clampedDcrRecPage]);

  const tableOptions = useMemo(() => {
    const names = new Set<string>();
    for (const t of sortedTables) names.add(t.table_name);
    for (const z of snapshot?.zombie_tables ?? []) names.add(z.table_name);
    for (const sp of snapshot?.spikes ?? []) names.add(sp.table_name);
    for (const d of snapshot?.dcr_recommendations ?? []) names.add(d.table_name);
    for (const def of ["CommonSecurityLog", "AWSVPCFlow", "LegacyProxy_CL", "SecurityEvent", "Syslog"]) {
      names.add(def);
    }
    return Array.from(names);
  }, [snapshot, sortedTables]);

  function openDcrWizardForTable(tableName: string, reasonHint?: string) {
    setDcrTableName(tableName);
    if (reasonHint) setDcrDropHint(reasonHint);
    const matchingRec = snapshot?.dcr_recommendations?.find((r) => r.table_name === tableName);
    if (matchingRec) {
      loadRecommendationIntoBuilder(matchingRec);
    }
    const qs = new URLSearchParams();
    qs.set("table", tableName);
    if (reasonHint) qs.set("hint", reasonHint);
    navigate(`/finops/dcr-wizard?${qs.toString()}`);
  }

  function loadRecommendationIntoBuilder(rec: FinOpsDcrRecommendationItem) {
    setDcrTableName(rec.table_name);
    setDcrDropHint(rec.reason);
    setDcrCustomKql(rec.transform_kql);
    setDcrResult({
      table_name: rec.table_name,
      valid: true,
      transform_kql: rec.transform_kql,
      est_reduction_pct: rec.est_reduction_pct,
      est_monthly_savings_usd: rec.est_monthly_savings_usd,
      bicep_snippet: rec.bicep_snippet,
      arm_patch_json: {
        properties: {
          dataFlows: [
            {
              streams: [`Custom-${rec.table_name}`],
              transformKql: rec.transform_kql,
            },
          ],
        },
      },
      validation_errors: [],
    });
  }

  function handleExecuteSummaryAction(act: FinOpsSavingsActionItem) {
    if (act.target_tab === "dcr-wizard") {
      if (act.table_name) {
        if (act.suggested_kql) {
          setDcrCustomKql(act.suggested_kql);
        }
        openDcrWizardForTable(act.table_name, act.detail);
      } else {
        navigate("/finops/dcr-wizard");
      }
      return;
    }
    if (act.target_tab === "zombie-tables") {
      if (act.table_name && !act.table_name.startsWith("Remaining ")) {
        setZombieSearch(act.table_name);
        setZombiePage(1);
      }
      navigate("/finops/zombie-tables");
      return;
    }
    if (act.target_tab === "spikes") {
      navigate("/finops/spikes");
      return;
    }
    navigate("/finops/commitment-tiers");
  }

  function askFinOpsAgent(customPrompt?: string) {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          prompt:
            customPrompt ||
            "Analyze Microsoft Sentinel 30-day billable ingestion: identify top table cost drivers, Zombie Tables with zero detection coverage, ingestion spikes, and safe DCR transformKql savings.",
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  const snapshotTime = snapshot?.analyzed_at ?? snapshot?.created_at;

  return (
    <div className="h-full overflow-x-hidden overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-5 p-6">
        <PageIntro
          icon="💰"
          title="Microsoft Sentinel Ingestion FinOps"
          blurb="Eliminate wasted SIEM spend: profile per-table Analytics vs. Basic volumes, uncover Zombie Tables with zero detection coverage, diagnose sudden ingestion spikes, optimize Commitment Tiers, and build validated DCR transformKql filters."
          storageKey="sentinel-finops"
        />

        {/* Workspace & Analyzer Control Strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white p-4 shadow-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            {workspaces.length > 0 && (
              <select
                aria-label="Sentinel Workspace"
                value={effectiveWorkspaceId}
                onChange={(e) => setWorkspaceId(e.target.value)}
                className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 focus:border-brand focus:outline-hidden"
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
              onClick={() => {
                setTierOverrideGb(null);
                analyzeMut.mutate({ overrideTierGb: null });
              }}
              disabled={analyzeMut.isPending}
              className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-brand/90 disabled:opacity-60"
            >
              <span className={analyzeMut.isPending ? "animate-spin" : ""}>↻</span>
              <span>
                {analyzeMut.isPending
                  ? "Profiling 30-Day Billable Ingestion…"
                  : "Analyze 30d Ingestion & Costs"}
              </span>
            </button>

            {snapshotTime && (
              <span className="text-xs text-gray-500">
                Snapshot: {formatTimestamp(snapshotTime)}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {canChat && (
              <button
                type="button"
                onClick={() => askFinOpsAgent()}
                className="rounded-lg border border-brand/30 bg-brand/5 px-3 py-1.5 text-xs font-medium text-brand hover:bg-brand/10"
              >
                💬 Analyze in Hunt Chat
              </button>
            )}
          </div>
        </div>

        {analyzeMut.isError && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
            FinOps analysis failed: {formatError(analyzeMut.error)}
          </div>
        )}

        {/* 5-Card Executive KPI Strip */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
          <div className="min-w-0 rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">
              {snapshot?.lookback_days ?? 30}d Billable GB
            </div>
            <div className="mt-1.5 truncate text-xl font-bold text-gray-900 2xl:text-2xl">
              {snapshot
                ? `${snapshot.total_billable_gb.toLocaleString(undefined, {
                    maximumFractionDigits: 1,
                  })} GB`
                : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-400">
              IsBillable == true across DataTypes
            </div>
          </div>

          <div className="min-w-0 rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Avg Daily GB</div>
            <div className="mt-1.5 truncate text-xl font-bold text-gray-900 2xl:text-2xl">
              {snapshot ? `${snapshot.avg_daily_gb.toFixed(1)} GB/d` : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-400">
              {snapshot ? `${sortedTables.length} billable tables` : "Awaiting snapshot"}
            </div>
          </div>

          <div className="min-w-0 rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Est. Monthly Spend ($)</div>
            <div className="mt-1.5 truncate text-xl font-bold text-indigo-700 2xl:text-2xl">
              {snapshot ? `${formatUsd(snapshot.estimated_monthly_usd)}/mo` : "—"}
            </div>
            <div className="mt-0.5 truncate text-[11px] text-gray-500">
              Current tier:{" "}
              {snapshot ? (
                snapshot.current_tier_gb > 0 ? (
                  <span className="font-semibold text-indigo-800">
                    {snapshot.current_tier_gb.toLocaleString()} GB/d
                    {snapshot.current_tier_source === "override" ? " (What-If)" : " (Active)"}
                  </span>
                ) : (
                  "Pay-As-You-Go"
                )
              ) : detectedTierGb > 0 ? (
                <span className="font-semibold text-indigo-800">
                  {detectedTierGb.toLocaleString()} GB/d (Detected)
                </span>
              ) : (
                "—"
              )}
            </div>
          </div>

          <div className="min-w-0 rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Recommended Commitment Tier</div>
            <div className="mt-1.5 truncate text-xl font-bold text-gray-900">
              {snapshot
                ? snapshot.recommended_tier_gb > 0
                  ? `${snapshot.recommended_tier_gb.toLocaleString()} GB/day`
                  : "Pay-As-You-Go"
                : "—"}
            </div>
            <div className="mt-0.5 truncate text-[11px]">
              {snapshot &&
              snapshot.current_tier_gb > 0 &&
              snapshot.current_tier_gb === snapshot.recommended_tier_gb ? (
                <span className="font-semibold text-emerald-700">
                  ✓ Already on optimal tier
                  {(snapshot.active_tier_savings_vs_payg_usd ?? 0) > 0
                    ? ` (saves ${formatUsd(snapshot.active_tier_savings_vs_payg_usd)}/mo vs PAYG)`
                    : ""}
                </span>
              ) : (
                <span className="text-gray-400">Optimal unit-cost break-even tier</span>
              )}
            </div>
          </div>

          <div className="min-w-0 rounded-xl border border-emerald-200 bg-emerald-50/50 p-4 shadow-xs">
            <div className="text-xs font-semibold text-emerald-800">
              Potential Monthly Savings ($)
            </div>
            <div className="mt-1.5 truncate text-xl font-bold text-emerald-700 2xl:text-2xl">
              {snapshot ? `${formatUsd(snapshot.potential_monthly_savings_usd)}/mo` : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-emerald-700/80">
              Tier right-sizing + DCR + Zombie cleanup
            </div>
          </div>
        </div>

        {/* Ranked AI Spend & Savings Executive Summary (auto-refreshed on live analyze) */}
        {snapshot && (activeAiSummary || aiSummaryMut.isPending || aiSummaryMut.isError) && (
          <section
            aria-label="AI Spend and Savings Executive Summary"
            className="rounded-2xl border border-indigo-200/80 bg-white shadow-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-gray-100 bg-gradient-to-r from-indigo-50/70 via-white to-emerald-50/60 px-5 py-3.5 rounded-t-2xl">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <span className="text-base">✨</span>
                <h2 className="text-sm font-bold text-gray-900">
                  AI Spend &amp; Savings Executive Summary
                </h2>
                {aiSummaryMut.isPending ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-800">
                    <span className="inline-block h-2 w-2 animate-ping rounded-full bg-indigo-500" />
                    Synthesizing live telemetry…
                  </span>
                ) : activeAiSummary ? (
                  <>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                        activeAiSummary.source === "ai"
                          ? "border-indigo-200 bg-indigo-50 text-indigo-800"
                          : "border-slate-200 bg-slate-100 text-slate-700"
                      }`}
                    >
                      {activeAiSummary.source === "ai"
                        ? `AI · ${activeAiSummary.provider || "LLM"}${
                            activeAiSummary.model ? ` (${activeAiSummary.model})` : ""
                          }`
                        : "Telemetry-Grounded Engine"}
                    </span>
                    {activeAiSummary.net_monthly_savings_usd > 0 && (
                      <span className="rounded-full border border-emerald-300 bg-emerald-100/80 px-2.5 py-0.5 text-[11px] font-bold text-emerald-900">
                        Net Savings: {formatUsd(activeAiSummary.net_monthly_savings_usd)}/mo (
                        {activeAiSummary.net_savings_pct.toFixed(1)}%)
                      </span>
                    )}
                  </>
                ) : null}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {activeAiSummary && (
                  <CopyButton
                    content={() => formatFinOpsSummaryMarkdown(activeAiSummary)}
                    label="Copy Brief"
                    title="Copy ranked Spend & Savings Markdown brief"
                    className="inline-flex items-center gap-1 rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                  />
                )}
                <button
                  type="button"
                  onClick={() => {
                    setSummaryCollapsed(false);
                    aiSummaryMut.mutate({ snapshotId: snapshot.id, force: true });
                  }}
                  disabled={aiSummaryMut.isPending}
                  className="inline-flex items-center gap-1 rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50"
                >
                  <span className={aiSummaryMut.isPending ? "animate-spin" : ""}>↻</span>
                  <span>Regenerate</span>
                </button>
                <button
                  type="button"
                  onClick={() => setSummaryCollapsed((v) => !v)}
                  className="rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-600 hover:bg-gray-50"
                >
                  {summaryCollapsed ? "Expand ▾" : "Collapse ▴"}
                </button>
              </div>
            </div>

            {!summaryCollapsed && (
              <div className="space-y-4 p-5">
                {aiSummaryMut.isError && !activeAiSummary && (
                  <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
                    Failed to generate AI FinOps summary: {formatError(aiSummaryMut.error)}
                  </div>
                )}

                {aiSummaryMut.isPending && !activeAiSummary && (
                  <div className="space-y-2.5 rounded-xl border border-dashed border-indigo-200 bg-indigo-50/30 p-4 text-xs text-indigo-900">
                    <div className="font-semibold">
                      Ranking your 30-day table spend drivers, active spikes, Zombie tables, and deduplicated savings levers…
                    </div>
                    <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                      <div className="h-24 animate-pulse rounded-xl bg-indigo-100/50" />
                      <div className="h-24 animate-pulse rounded-xl bg-emerald-100/50" />
                    </div>
                  </div>
                )}

                {activeAiSummary && (
                  <>
                    {/* Executive Headline Banner */}
                    <div className="rounded-xl border border-indigo-100 bg-indigo-50/40 px-4 py-3 text-xs leading-relaxed text-gray-800">
                      <span className="font-semibold text-indigo-950">Bottom Line: </span>
                      {activeAiSummary.executive_headline}
                    </div>

                    {/* Two-Column Ranked Bullet Grid */}
                    <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
                      {/* Left Column: Ranked Spend Drivers */}
                      <div className="flex flex-col rounded-xl border border-gray-200 bg-gray-50/50 p-4">
                        <div className="mb-3 flex items-center justify-between gap-2 border-b border-gray-200/80 pb-2.5">
                          <div>
                            <h3 className="text-xs font-bold uppercase tracking-wide text-gray-900">
                              💸 Ranked: Where You Are Spending Money
                            </h3>
                            <p className="mt-0.5 text-[11px] text-gray-500">
                              Ordered highest-to-lowest monthly cost with detection ROI &amp; active surge impact
                            </p>
                          </div>
                          <span className="shrink-0 rounded-md bg-indigo-100 px-2 py-0.5 font-mono text-[11px] font-bold text-indigo-900">
                            {formatUsd(activeAiSummary.estimated_monthly_usd)}/mo
                          </span>
                        </div>

                        <ol className="space-y-2.5">
                          {activeAiSummary.spend_drivers.map((item) => (
                            <li
                              key={item.id}
                              className="rounded-xl border border-gray-200/90 bg-white p-3 shadow-2xs"
                            >
                              <div className="flex flex-wrap items-start justify-between gap-2">
                                <div className="flex min-w-0 items-center gap-2">
                                  <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-gray-900 font-mono text-[10px] font-bold text-white">
                                    #{item.rank}
                                  </span>
                                  <span className="truncate font-mono text-xs font-bold text-gray-900">
                                    {item.table_name}
                                  </span>
                                  <span
                                    className={`rounded-full border px-2 py-0.2 text-[10px] font-semibold ${planBadgeCls(
                                      item.plan,
                                    )}`}
                                  >
                                    {item.plan}
                                  </span>
                                  {item.is_zombie && (
                                    <span className="rounded-full border border-amber-300 bg-amber-100 px-2 py-0.2 text-[10px] font-bold text-amber-900">
                                      🧟 0 Rules
                                    </span>
                                  )}
                                  {item.has_spike && (
                                    <span className="rounded-full border border-rose-300 bg-rose-100 px-2 py-0.2 text-[10px] font-bold text-rose-800">
                                      📈 +{item.spike_delta_gb.toFixed(1)} GB/d
                                    </span>
                                  )}
                                </div>

                                <div className="shrink-0 text-right">
                                  <span className="font-mono text-xs font-bold text-indigo-700">
                                    {formatUsd(item.monthly_usd)}/mo
                                  </span>
                                  <span className="ml-1.5 font-mono text-[11px] text-gray-500">
                                    ({item.pct_of_total.toFixed(1)}% · {item.daily_gb.toFixed(1)} GB/d)
                                  </span>
                                </div>
                              </div>

                              <div className="mt-1.5 text-xs font-semibold text-gray-800">
                                {item.headline}
                              </div>
                              <p className="mt-0.5 text-[11px] leading-relaxed text-gray-600">
                                {item.detail}
                              </p>
                            </li>
                          ))}
                        </ol>
                      </div>

                      {/* Right Column: Ranked Savings Actions */}
                      <div className="flex flex-col rounded-xl border border-emerald-200/80 bg-emerald-50/25 p-4">
                        <div className="mb-3 flex items-center justify-between gap-2 border-b border-emerald-200/70 pb-2.5">
                          <div>
                            <h3 className="text-xs font-bold uppercase tracking-wide text-emerald-950">
                              🎯 Ranked: What Can Be Done To Save Money
                            </h3>
                            <p className="mt-0.5 text-[11px] text-emerald-900/75">
                              Prioritized by largest monthly dollar impact with detection-safety guardrails
                            </p>
                          </div>
                          <span className="shrink-0 rounded-md bg-emerald-100 px-2 py-0.5 font-mono text-[11px] font-bold text-emerald-900">
                            Save {formatUsd(activeAiSummary.net_monthly_savings_usd)}/mo
                          </span>
                        </div>

                        <ol className="space-y-2.5">
                          {activeAiSummary.savings_actions.map((act) => (
                            <li
                              key={act.id}
                              className="rounded-xl border border-emerald-200/80 bg-white p-3 shadow-2xs"
                            >
                              <div className="flex flex-wrap items-start justify-between gap-2">
                                <div className="flex min-w-0 items-center gap-2">
                                  <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-emerald-700 font-mono text-[10px] font-bold text-white">
                                    #{act.rank}
                                  </span>
                                  <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.2 text-[10px] font-semibold text-emerald-900">
                                    {act.effort === "quick_win"
                                      ? "⚡ Quick Win"
                                      : act.category === "dcr_filter" || act.category === "spike_remediation"
                                        ? "🪄 DCR Filter"
                                        : "🔧 Optimization"}
                                  </span>
                                  {act.table_name && (
                                    <span className="truncate font-mono text-[11px] font-semibold text-gray-700">
                                      {act.table_name}
                                    </span>
                                  )}
                                </div>

                                <span className="shrink-0 rounded-lg bg-emerald-50 px-2 py-0.5 font-mono text-xs font-bold text-emerald-800">
                                  Save {formatUsd(act.est_monthly_savings_usd)}/mo
                                  {act.est_reduction_pct > 0
                                    ? ` (-${act.est_reduction_pct.toFixed(0)}%)`
                                    : ""}
                                </span>
                              </div>

                              <div className="mt-1.5 text-xs font-semibold text-gray-900">
                                {act.headline}
                              </div>
                              <p className="mt-0.5 text-[11px] leading-relaxed text-gray-600">
                                {act.detail}
                              </p>

                              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-2">
                                <span className="text-[11px] text-gray-500">
                                  🛡️ {act.risk_note}
                                </span>
                                <div className="flex shrink-0 items-center gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() => handleExecuteSummaryAction(act)}
                                    className="rounded-lg border border-emerald-300 bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-900 hover:bg-emerald-100"
                                  >
                                    {act.action_label || "Open Tool"} →
                                  </button>
                                  {canChat && act.table_name && (
                                    <button
                                      type="button"
                                      onClick={() =>
                                        askFinOpsAgent(
                                          `Create a step-by-step safe rollout plan for FinOps recommendation #${act.rank}: "${act.headline}" on ${act.table_name} (estimated savings ${formatUsd(act.est_monthly_savings_usd)}/mo). Verify active rule column dependencies first.`,
                                        )
                                      }
                                      className="rounded-lg border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                                    >
                                      💬 Ask AI
                                    </button>
                                  )}
                                </div>
                              </div>
                            </li>
                          ))}
                        </ol>
                      </div>
                    </div>

                    {/* Deduplicated Net Reconciliation Footer */}
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-gray-200 bg-gray-50 px-4 py-2.5 text-[11px] text-gray-700">
                      <div>
                        <span className="font-semibold text-gray-900">
                          Deduplicated Savings Math:{" "}
                        </span>
                        {activeAiSummary.reconciliation_note}
                      </div>
                      <span className="font-mono font-semibold text-emerald-800">
                        Annualized Impact: ~{formatUsd(activeAiSummary.net_monthly_savings_usd * 12)}/yr
                      </span>
                    </div>
                  </>
                )}
              </div>
            )}
          </section>
        )}

        {/* URL-Persisted Sub-Tab Strip */}
        <div className="flex flex-wrap items-center gap-1 rounded-xl border bg-white p-1.5 shadow-xs">
          {FINOPS_NAV.map((item) => {
            const to = item.id === "overview" ? "/finops" : `/finops/${item.id}`;
            const isActive = activeTab === item.id;
            const badgeCount =
              item.id === "zombie-tables"
                ? snapshot?.zombie_tables?.length
                : item.id === "spikes"
                  ? snapshot?.spikes?.length
                  : item.id === "dcr-wizard"
                    ? snapshot?.dcr_recommendations?.length
                    : undefined;
            return (
              <Link
                key={item.id}
                to={to}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium transition ${
                  isActive
                    ? "bg-gray-900 text-white shadow-2xs"
                    : "text-gray-600 hover:bg-gray-100 hover:text-gray-900"
                }`}
              >
                <span>{item.icon}</span>
                <span>{item.label}</span>
                {typeof badgeCount === "number" && badgeCount > 0 && (
                  <span
                    className={`rounded-full px-1.5 py-0.2 text-[10px] font-semibold ${
                      isActive ? "bg-white/20 text-white" : "bg-amber-100 text-amber-900"
                    }`}
                  >
                    {badgeCount}
                  </span>
                )}
              </Link>
            );
          })}
        </div>

        {/* Empty State (except DCR Wizard which can always be used interactively) */}
        {!snapshot && activeTab !== "dcr-wizard" && activeTab !== "soc-optimization" ? (
          <div className="rounded-2xl border bg-white p-8 text-center shadow-xs">
            <div className="mx-auto max-w-xl space-y-3">
              <div className="text-3xl">💰</div>
              <h2 className="text-base font-semibold text-gray-900">
                {latestQ.isLoading
                  ? "Loading Sentinel FinOps Snapshot…"
                  : "No 30-Day Sentinel FinOps Snapshot Yet"}
              </h2>
              <p className="text-xs leading-relaxed text-gray-600">
                Run the 30-day Sentinel FinOps Analyzer to profile billable GB per table, identify
                Zombie Tables with zero active detections, investigate sudden ingestion spikes, and
                compute Commitment Tier &amp; DCR savings.
              </p>
              {!latestQ.isLoading && (
                <div className="flex flex-wrap items-center justify-center gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => analyzeMut.mutate({ overrideTierGb: null })}
                    disabled={analyzeMut.isPending}
                    className="rounded-lg bg-brand px-4 py-2 text-xs font-semibold text-white shadow-xs hover:bg-brand/90 disabled:opacity-60"
                  >
                    {analyzeMut.isPending
                      ? "Analyzing…"
                      : "↻ Analyze 30d Ingestion & Costs"}
                  </button>
                  <Link
                    to="/finops/dcr-wizard"
                    className="rounded-lg border px-4 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
                  >
                    🪄 Open DCR Filter Wizard
                  </Link>
                </div>
              )}
            </div>
          </div>
        ) : null}

        {/* TAB 1: OVERVIEW & 16-VISUALIZATION ANALYTICS SUITE */}
        {snapshot && activeTab === "overview" && (
          <FinOpsVisualizationsGrid
            snapshot={snapshot}
            canAuthorRules={canAuthorRules}
            onOpenDcrWizard={openDcrWizardForTable}
            onAskAgent={askFinOpsAgent}
          />
        )}

        {/* TAB 2: ZOMBIE TABLES */}
        {snapshot && activeTab === "zombie-tables" && (
          <div className="space-y-4">
            <div className="rounded-2xl border border-amber-200 bg-amber-50/70 p-4 text-xs text-amber-950">
              <div className="font-semibold">
                🧟 Zombie Table Set-Difference Analysis:{" "}
                <code className="font-mono">
                  PopulatedBillableAnalyticsTables − (ActiveRuleTables ∪ SavedHuntTables ∪ WorkbookQueriedTables)
                </code>
              </div>
              <p className="mt-1 text-amber-900/90">
                These tables incur full Microsoft Sentinel Analytics-tier ingestion charges every day,
                yet <strong>0</strong> enabled Analytics Rules, Hunting Queries, or Workbooks reference
                them. Either author detections immediately, filter verbose rows via DCR, or switch the
                table plan to <code className="font-mono">Basic</code> /{" "}
                <code className="font-mono">Auxiliary</code>.
              </p>
            </div>

            {snapshot.zombie_tables.length > 6 && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white px-4 py-2.5 shadow-xs">
                <input
                  type="search"
                  value={zombieSearch}
                  onChange={(e) => {
                    setZombieSearch(e.target.value);
                    setZombiePage(1);
                  }}
                  placeholder={`Search ${snapshot.zombie_tables.length} Zombie Tables…`}
                  className="w-full max-w-xs rounded-lg border border-gray-300 px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
                />
                <div className="flex items-center gap-2 text-xs text-gray-600">
                  <span>
                    Showing <strong>{filteredZombies.length}</strong> Zombie tables ·{" "}
                    <strong className="text-rose-700">
                      {formatUsd(filteredZombies.reduce((s, z) => s + z.monthly_usd, 0))}/mo
                    </strong>{" "}
                    wasted
                  </span>
                  {totalZombiePages > 1 && (
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        disabled={clampedZombiePage <= 1}
                        onClick={() => setZombiePage((p) => Math.max(1, p - 1))}
                        className="rounded border px-2 py-0.5 text-[11px] hover:bg-gray-50 disabled:opacity-40"
                      >
                        ‹ Prev
                      </button>
                      <span className="font-mono text-[11px]">
                        {clampedZombiePage}/{totalZombiePages}
                      </span>
                      <button
                        type="button"
                        disabled={clampedZombiePage >= totalZombiePages}
                        onClick={() => setZombiePage((p) => Math.min(totalZombiePages, p + 1))}
                        className="rounded border px-2 py-0.5 text-[11px] hover:bg-gray-50 disabled:opacity-40"
                      >
                        Next ›
                      </button>
                    </div>
                  )}
                </div>
              </div>
            )}

            {snapshot.zombie_tables.length === 0 ? (
              <div className="rounded-2xl border bg-white p-8 text-center text-xs text-emerald-700 shadow-xs">
                ✓ Zero Zombie Tables found — every populated Analytics-tier table is referenced by at
                least one active detection, hunt, or workbook!
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                {pagedZombies.map((z) => {
                  const breakdownRow = sortedTables.find((t) => t.table_name === z.table_name);
                  return (
                    <div
                      key={z.table_name}
                      className="flex flex-col justify-between rounded-2xl border border-amber-200 bg-white p-5 shadow-xs"
                    >
                      <div>
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div>
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-sm font-bold text-gray-900">
                                {z.table_name}
                              </span>
                              <span className="rounded-full border border-rose-200 bg-rose-50 px-2 py-0.5 text-[10px] font-bold text-rose-800">
                                0 Rules / Workbooks / Hunts
                              </span>
                              {breakdownRow && (
                                <span
                                  className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${planBadgeCls(
                                    breakdownRow.plan,
                                  )}`}
                                >
                                  {breakdownRow.plan}
                                </span>
                              )}
                            </div>
                          </div>
                          <div className="text-right">
                            <div className="text-lg font-bold text-rose-700">
                              {formatUsd(z.monthly_usd)}/mo
                            </div>
                            <div className="font-mono text-[11px] text-gray-500">
                              {z.daily_gb.toFixed(2)} GB/day wasted
                            </div>
                          </div>
                        </div>

                        <div className="mt-3 rounded-xl border border-gray-100 bg-gray-50 p-3 text-xs leading-relaxed text-gray-700">
                          <span className="font-semibold text-gray-900">FinOps Recommendation: </span>
                          {z.recommendation}
                        </div>
                      </div>

                      <div className="mt-4 flex flex-wrap items-center gap-2 border-t pt-3">
                        <button
                          type="button"
                          onClick={() => openDcrWizardForTable(z.table_name, z.recommendation)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-gray-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-gray-800"
                        >
                          <span>🪄 Build DCR Filter</span>
                        </button>
                        {canAuthorRules && (
                          <Link
                            to={`/rule-studio?table=${encodeURIComponent(z.table_name)}`}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand/90"
                          >
                            <span>📐 Author Rule</span>
                          </Link>
                        )}
                        {canChat && (
                          <button
                            type="button"
                            onClick={() =>
                              askFinOpsAgent(
                                `Inspect Zombie Table ${z.table_name} (${z.daily_gb.toFixed(1)} GB/day, ${formatUsd(z.monthly_usd)}/mo with 0 rules): sample rows to decide whether to switch to Basic Logs, drop noise via DCR, or author detections.`,
                              )
                            }
                            className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
                          >
                            💬 Inspect Sample in Chat
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* TAB 3: INGESTION SPIKE FORENSICS */}
        {snapshot && activeTab === "spikes" && (
          <div className="space-y-4">
            <div className="rounded-2xl border bg-white p-4 text-xs text-gray-600 shadow-xs">
              Detects <code className="font-mono">DataType</code> tables whose rolling daily GB
              exceeded <code className="font-mono">1.5×</code> their 21-day baseline and runs
              automated KQL drill-downs (<code className="font-mono">estimate_data_size(*)</code> by
              vendor/port/action/EventID) to isolate the exact noisy culprit.
            </div>

            {snapshot.spikes.length === 0 ? (
              <div className="rounded-2xl border bg-white p-8 text-center text-xs text-emerald-700 shadow-xs">
                ✓ No abnormal daily GB ingestion spikes detected over the current lookback window.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                {snapshot.spikes.map((sp, idx) => {
                  const baseGb = safeNum(sp.baseline_daily_gb);
                  const spikeGb = safeNum(
                    sp.spike_daily_gb ?? sp.peak_daily_gb ?? sp.recent_daily_gb,
                  );
                  const deltaGb = safeNum(sp.delta_gb, Math.max(0, spikeGb - baseGb));
                  const rootCause =
                    sp.root_cause ||
                    sp.root_cause_summary ||
                    `${sp.table_name} surged +${deltaGb.toFixed(1)} GB/day above its 21-day baseline.`;
                  const multiplier =
                    baseGb > 0 ? (spikeGb / baseGb).toFixed(1) : "∞";
                  return (
                    <div
                      key={`${sp.table_name}-${idx}`}
                      className="flex flex-col justify-between rounded-2xl border border-rose-200 bg-white p-5 shadow-xs"
                    >
                      <div>
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div>
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-sm font-bold text-gray-900">
                                {sp.table_name}
                              </span>
                              <span className="rounded-full border border-rose-300 bg-rose-100 px-2 py-0.5 text-[10px] font-bold text-rose-800">
                                📈 {multiplier}× Baseline Surge
                              </span>
                            </div>
                          </div>
                          <span className="rounded-lg bg-rose-50 px-2.5 py-1 font-mono text-xs font-bold text-rose-700">
                            +{deltaGb.toFixed(1)} GB/day
                          </span>
                        </div>

                        <div className="mt-3 grid grid-cols-3 gap-2 rounded-xl border border-gray-100 bg-gray-50 p-3 text-center">
                          <div>
                            <div className="text-[10px] uppercase text-gray-400">21d Baseline</div>
                            <div className="mt-0.5 font-mono text-xs font-semibold text-gray-700">
                              {baseGb.toFixed(1)} GB/d
                            </div>
                          </div>
                          <div>
                            <div className="text-[10px] uppercase text-gray-400">Spike Volume</div>
                            <div className="mt-0.5 font-mono text-xs font-bold text-rose-700">
                              {spikeGb.toFixed(1)} GB/d
                            </div>
                          </div>
                          <div>
                            <div className="text-[10px] uppercase text-gray-400">Excess Delta</div>
                            <div className="mt-0.5 font-mono text-xs font-bold text-amber-800">
                              +{deltaGb.toFixed(1)} GB/d
                            </div>
                          </div>
                        </div>

                        <div className="mt-3 rounded-xl border border-rose-100 bg-rose-50/40 p-3.5 text-xs leading-relaxed text-gray-800">
                          <div className="font-semibold text-rose-900">
                            🔍 Automated Root-Cause Forensics
                          </div>
                          <p className="mt-1">{rootCause}</p>
                        </div>
                      </div>

                      <div className="mt-4 flex flex-wrap items-center gap-2 border-t pt-3">
                        <button
                          type="button"
                          onClick={() => openDcrWizardForTable(sp.table_name, rootCause)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand/90"
                        >
                          <span>🪄 Build DCR Filter for Spike</span>
                        </button>
                        {canChat && (
                          <button
                            type="button"
                            onClick={() =>
                              askFinOpsAgent(
                                `Investigate the +${deltaGb.toFixed(1)} GB/day ingestion spike in ${sp.table_name} (root cause: ${rootCause}). Verify no attacker activity is hidden inside the volume surge before filtering.`,
                              )
                            }
                            className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
                          >
                            💬 Pivot Spike in Hunt Chat
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* TAB 4: AI DCR TRANSFORMKQL BUILDER WIZARD */}
        {activeTab === "dcr-wizard" && (
          <div className="space-y-5">
            {snapshot && snapshot.dcr_recommendations.length > 0 && (
              <div className="rounded-2xl border bg-white p-5 shadow-xs">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-semibold text-gray-900">
                      Recommended Ingestion-Time DCR Filters ({filteredDcrRecs.length} of{" "}
                      {snapshot.dcr_recommendations.length})
                    </h2>
                    <p className="text-xs text-gray-500">
                      Ranked by highest monthly dollar savings. Click any recommendation to load its{" "}
                      <code className="font-mono">transformKql</code> and Bicep patch into the builder.
                    </p>
                  </div>

                  {snapshot.dcr_recommendations.length > 6 && (
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="search"
                        value={dcrRecSearch}
                        onChange={(e) => {
                          setDcrRecSearch(e.target.value);
                          setDcrRecPage(1);
                        }}
                        placeholder="Search DCR tables…"
                        className="rounded-lg border border-gray-300 px-3 py-1 text-xs focus:border-brand focus:outline-hidden"
                      />
                      {totalDcrRecPages > 1 && (
                        <div className="inline-flex items-center gap-1 text-xs">
                          <button
                            type="button"
                            disabled={clampedDcrRecPage <= 1}
                            onClick={() => setDcrRecPage((p) => Math.max(1, p - 1))}
                            className="rounded border px-2 py-0.5 text-[11px] hover:bg-gray-50 disabled:opacity-40"
                          >
                            ‹ Prev
                          </button>
                          <span className="font-mono text-[11px] text-gray-600">
                            {clampedDcrRecPage}/{totalDcrRecPages}
                          </span>
                          <button
                            type="button"
                            disabled={clampedDcrRecPage >= totalDcrRecPages}
                            onClick={() =>
                              setDcrRecPage((p) => Math.min(totalDcrRecPages, p + 1))
                            }
                            className="rounded border px-2 py-0.5 text-[11px] hover:bg-gray-50 disabled:opacity-40"
                          >
                            Next ›
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                  {pagedDcrRecs.map((rec, idx) => (
                    <button
                      key={`${rec.table_name}-${idx}`}
                      type="button"
                      onClick={() => loadRecommendationIntoBuilder(rec)}
                      className="flex flex-col justify-between rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 text-left transition hover:border-brand hover:bg-white"
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-xs font-bold text-gray-900">
                            {rec.table_name}
                          </span>
                          <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[10px] font-bold text-emerald-800">
                            −{rec.est_reduction_pct}% · Save {formatUsd(rec.est_monthly_savings_usd)}/mo
                          </span>
                        </div>
                        <p className="mt-1.5 line-clamp-2 text-xs text-gray-600">{rec.reason}</p>
                      </div>
                      <div className="mt-2 truncate font-mono text-[11px] text-brand">
                        {rec.transform_kql}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
              {/* Left: Interactive DCR Builder Form */}
              <div className="space-y-4 rounded-2xl border bg-white p-5 shadow-xs xl:col-span-5">
                <div>
                  <h2 className="text-sm font-semibold text-gray-900">
                    🪄 Interactive AI DCR <code className="font-mono">transformKql</code> Builder
                  </h2>
                  <p className="mt-0.5 text-xs text-gray-500">
                    Validates Azure Monitor DCR stream operators (<code className="font-mono">where</code>,{" "}
                    <code className="font-mono">extend</code>,{" "}
                    <code className="font-mono">project</code>,{" "}
                    <code className="font-mono">project-away</code>,{" "}
                    <code className="font-mono">parse</code> — blocking unsupported{" "}
                    <code className="font-mono">join</code> /{" "}
                    <code className="font-mono">summarize</code>) and estimates monthly byte savings.
                  </p>
                </div>

                <div>
                  <label className="block text-xs font-semibold uppercase tracking-wide text-gray-500">
                    Target Table / Stream
                  </label>
                  <input
                    list="saw-finops-dcr-tables"
                    value={dcrTableName}
                    onChange={(e) => setDcrTableName(e.target.value)}
                    disabled={!canAuthorDcr}
                    placeholder="e.g. CommonSecurityLog, AWSVPCFlow, LegacyProxy_CL"
                    className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                  />
                  <datalist id="saw-finops-dcr-tables">
                    {tableOptions.map((t) => (
                      <option key={t} value={t} />
                    ))}
                  </datalist>
                </div>

                <div>
                  <label className="block text-xs font-semibold uppercase tracking-wide text-gray-500">
                    Noise Drop Filter Hint
                  </label>
                  <textarea
                    rows={3}
                    value={dcrDropHint}
                    onChange={(e) => setDcrDropHint(e.target.value)}
                    disabled={!canAuthorDcr}
                    placeholder="Describe benign rows to drop before billing (e.g. firewall port 53 DNS allow chatter or perimeter REJECT noise)…"
                    className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-xs focus:border-brand focus:outline-hidden"
                  />
                </div>

                <div>
                  <label className="block text-xs font-semibold uppercase tracking-wide text-gray-500">
                    Columns to Strip (<code className="font-mono">project-away</code>, comma-separated)
                  </label>
                  <input
                    value={dcrDropColumns}
                    onChange={(e) => setDcrDropColumns(e.target.value)}
                    disabled={!canAuthorDcr}
                    placeholder="e.g. AdditionalExtensions, FlexString1, RawPayload"
                    className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                  />
                </div>

                <div>
                  <label className="block text-xs font-semibold uppercase tracking-wide text-gray-500">
                    Optional Custom <code className="font-mono">transformKql</code> Override
                  </label>
                  <textarea
                    rows={3}
                    value={dcrCustomKql}
                    onChange={(e) => setDcrCustomKql(e.target.value)}
                    disabled={!canAuthorDcr}
                    spellCheck={false}
                    placeholder="source | where not(Action == 'REJECT' and DstPortNumber in (23, 445, 1433))"
                    className="mt-1 w-full rounded-lg border border-gray-800 bg-gray-950 p-2.5 font-mono text-xs text-emerald-300 focus:border-brand focus:outline-hidden"
                  />
                </div>

                <button
                  type="button"
                  onClick={() => dcrMut.mutate()}
                  disabled={!canAuthorDcr || !dcrTableName.trim() || dcrMut.isPending}
                  className="flex w-full items-center justify-center gap-2 rounded-xl bg-brand px-4 py-2.5 text-xs font-semibold text-white shadow-xs transition hover:bg-brand/90 disabled:opacity-60"
                >
                  <span>🪄</span>
                  <span>
                    {dcrMut.isPending
                      ? "Validating DCR Stream Operators & Estimating Savings…"
                      : "Generate & Validate DCR transformKql"}
                  </span>
                </button>

                {dcrMut.isError && (
                  <div className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs text-rose-800">
                    {formatError(dcrMut.error)}
                  </div>
                )}
              </div>

              {/* Right: Validation Status, Savings & Bicep / ARM JSON Patches */}
              <div className="space-y-4 rounded-2xl border bg-white p-5 shadow-xs xl:col-span-7">
                {!dcrResult ? (
                  <div className="flex h-full min-h-64 flex-col items-center justify-center rounded-xl border border-dashed border-gray-200 p-8 text-center">
                    <div className="text-2xl">🪄</div>
                    <div className="mt-2 text-sm font-semibold text-gray-800">
                      Generate a Validated Azure Monitor DCR Patch
                    </div>
                    <p className="mt-1 max-w-md text-xs text-gray-500">
                      Choose a high-cost table on the left (or click a pre-computed recommendation
                      above) to validate DCR operator compatibility and generate ready-to-apply
                      Bicep &amp; ARM JSON patches.
                    </p>
                  </div>
                ) : (
                  <>
                    {/* Operator Validation Banner + Savings Pills */}
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-2">
                        {dcrResult.valid ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-300 bg-emerald-50 px-3 py-1 text-xs font-bold text-emerald-800">
                            <span>✓</span>
                            <span>Valid DCR Stream KQL ({dcrResult.table_name})</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-300 bg-rose-50 px-3 py-1 text-xs font-bold text-rose-800">
                            <span>✕</span>
                            <span>DCR Operator Validation Failed</span>
                          </span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded-full border border-indigo-200 bg-indigo-50 px-3 py-1 text-xs font-bold text-indigo-800">
                          Est. Reduction: −{dcrResult.est_reduction_pct}%
                        </span>
                        <span className="rounded-full border border-emerald-300 bg-emerald-100 px-3 py-1 text-xs font-bold text-emerald-900">
                          Est. Savings: {formatUsd(dcrResult.est_monthly_savings_usd)}/mo
                        </span>
                      </div>
                    </div>

                    {dcrResult.validation_errors?.length > 0 && (
                      <div className="rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-xs text-rose-900">
                        <div className="font-semibold">
                          Unsupported DCR Stream Operators / Errors:
                        </div>
                        <ul className="mt-1 list-disc space-y-0.5 pl-5">
                          {dcrResult.validation_errors.map((err, i) => (
                            <li key={i}>{err}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* transformKql Box */}
                    <div>
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                          Validated <code className="font-mono">transformKql</code> Expression
                        </span>
                        <CopyButton
                          content={dcrResult.transform_kql}
                          label="Copy KQL"
                          className="inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50"
                        />
                      </div>
                      <pre className="mt-1.5 overflow-x-auto rounded-xl border border-gray-800 bg-gray-950 p-3.5 font-mono text-xs leading-relaxed text-emerald-300">
                        {dcrResult.transform_kql}
                      </pre>
                    </div>

                    {/* Bicep & ARM JSON Patch Tabs */}
                    <div>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5">
                          <button
                            type="button"
                            onClick={() => setDcrPatchTab("bicep")}
                            className={`rounded-md px-3 py-1 text-xs font-semibold transition ${
                              dcrPatchTab === "bicep"
                                ? "bg-white text-brand shadow-2xs"
                                : "text-gray-600 hover:text-gray-900"
                            }`}
                          >
                            Bicep Patch
                          </button>
                          <button
                            type="button"
                            onClick={() => setDcrPatchTab("arm")}
                            className={`rounded-md px-3 py-1 text-xs font-semibold transition ${
                              dcrPatchTab === "arm"
                                ? "bg-white text-brand shadow-2xs"
                                : "text-gray-600 hover:text-gray-900"
                            }`}
                          >
                            ARM JSON Patch
                          </button>
                        </div>

                        {(() => {
                          const patchText =
                            dcrPatchTab === "bicep"
                              ? dcrResult.bicep_snippet
                              : JSON.stringify(dcrResult.arm_patch_json ?? {}, null, 2);
                          const ext = dcrPatchTab === "bicep" ? "bicep" : "json";
                          const filename = `dcr-${dcrResult.table_name.toLowerCase()}-filter.${ext}`;
                          return (
                            <div className="flex items-center gap-2">
                              <CopyButton
                                content={patchText}
                                label={`Copy ${dcrPatchTab === "bicep" ? "Bicep" : "ARM JSON"}`}
                                className="inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50"
                              />
                              <button
                                type="button"
                                onClick={() =>
                                  downloadBlob(
                                    new Blob([patchText], {
                                      type: "text/plain;charset=utf-8",
                                    }),
                                    filename,
                                  )
                                }
                                className="rounded-md bg-gray-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-gray-800"
                              >
                                ⬇ {filename}
                              </button>
                            </div>
                          );
                        })()}
                      </div>

                      <pre className="mt-2 max-h-72 overflow-auto rounded-xl border border-gray-800 bg-gray-950 p-3.5 font-mono text-xs leading-relaxed text-sky-300">
                        {dcrPatchTab === "bicep"
                          ? dcrResult.bicep_snippet
                          : JSON.stringify(dcrResult.arm_patch_json ?? {}, null, 2)}
                      </pre>
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>
        )}

        {/* TAB 5: COMMITMENT TIERS */}
        {snapshot && activeTab === "commitment-tiers" && (
          <div className="space-y-5">
            {/* Interactive Pricing Parameters Bar */}
            <div className="flex flex-wrap items-end justify-between gap-4 rounded-2xl border bg-white p-5 shadow-xs">
              <div className="flex flex-wrap items-end gap-4">
                <div>
                  <label htmlFor="finops-lookback-days" className="block text-xs font-medium text-gray-600">
                    Lookback Window (Days)
                  </label>
                  <select
                    id="finops-lookback-days"
                    aria-label="Lookback Window (Days)"
                    value={lookbackDays}
                    onChange={(e) => setLookbackDays(Number(e.target.value))}
                    className="mt-1 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium"
                  >
                    <option value={14}>14 days</option>
                    <option value={30}>30 days</option>
                    <option value={60}>60 days</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-gray-600">
                    Effective PAYG Rate ($/GB)
                  </label>
                  <input
                    type="number"
                    step="0.05"
                    min="0.5"
                    value={paygRateInput}
                    onChange={(e) => setPaygRateInput(e.target.value)}
                    className="mt-1 w-28 rounded-lg border border-gray-300 px-3 py-1.5 font-mono text-xs"
                  />
                </div>

                <div>
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor="finops-current-tier" className="block text-xs font-medium text-gray-600">
                      Current Commitment Tier
                    </label>
                    {tierOverrideGb !== null && tierOverrideGb !== detectedTierGb && (
                      <button
                        type="button"
                        onClick={() => {
                          setTierOverrideGb(null);
                          analyzeMut.mutate({ overrideTierGb: null });
                        }}
                        className="text-[10px] font-semibold text-indigo-700 hover:underline"
                      >
                        Reset to Detected ({detectedTierGb > 0 ? `${detectedTierGb} GB/d` : "PAYG"})
                      </button>
                    )}
                  </div>
                  <select
                    id="finops-current-tier"
                    aria-label="Current Commitment Tier"
                    value={effectiveCurrentTierGb}
                    onChange={(e) => setTierOverrideGb(Number(e.target.value))}
                    className="mt-1 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium"
                  >
                    <option value={0}>
                      Pay-As-You-Go (0 GB/d){detectedTierGb === 0 ? " · Detected" : ""}
                    </option>
                    {[100, 200, 300, 400, 500, 1000, 2000, 5000].map((t) => (
                      <option key={t} value={t}>
                        {t.toLocaleString()} GB/day Tier{detectedTierGb === t ? " · Detected on Azure" : ""}
                      </option>
                    ))}
                  </select>
                </div>

                <button
                  type="button"
                  onClick={() => analyzeMut.mutate({ overrideTierGb: effectiveCurrentTierGb })}
                  disabled={analyzeMut.isPending}
                  className="rounded-lg bg-brand px-4 py-1.5 text-xs font-semibold text-white hover:bg-brand/90 disabled:opacity-60"
                >
                  {analyzeMut.isPending ? "Recalculating…" : "Recalculate Break-Even"}
                </button>
              </div>

              <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2 text-xs text-emerald-900">
                Optimal Tier:{" "}
                <strong>
                  {snapshot.recommended_tier_gb > 0
                    ? `${snapshot.recommended_tier_gb} GB/day Commitment`
                    : "Pay-As-You-Go"}
                </strong>{" "}
                at <strong>{snapshot.avg_daily_gb.toFixed(1)} GB/day</strong> average burn
              </div>
            </div>

            {/* Recharts Tier Breakeven BarChart */}
            <div className="rounded-2xl border bg-white p-5 shadow-xs">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-gray-900">
                    Pay-As-You-Go vs. 100–5,000 GB/day Commitment Tier Breakeven Chart
                  </h2>
                  <p className="text-xs text-gray-500">
                    Includes committed daily base cost plus overage GB charges above each tier
                    threshold. Emerald bar marks the lowest total monthly spend.
                  </p>
                </div>
              </div>

              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={snapshot.tier_comparison}
                    margin={{ top: 8, right: 16, left: 8, bottom: 4 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                    <XAxis dataKey="label" tick={{ fontSize: 11 }} />
                    <YAxis
                      tick={{ fontSize: 11 }}
                      width={64}
                      tickFormatter={(v) => `$${Number(v).toLocaleString()}`}
                    />
                    <Tooltip content={<TierCostTooltip />} />
                    <Bar dataKey="monthly_usd" radius={[6, 6, 0, 0]}>
                      {snapshot.tier_comparison.map((t) => {
                        const isRecommended = t.tier_gb === snapshot.recommended_tier_gb;
                        const isCurrent = t.tier_gb === snapshot.current_tier_gb;
                        const fill = isRecommended
                          ? "#10b981"
                          : isCurrent
                            ? "#6366f1"
                            : "#94a3b8";
                        return <Cell key={t.label} fill={fill} />;
                      })}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Commitment Tier Comparison Table */}
            <div className="overflow-x-auto rounded-2xl border bg-white shadow-xs">
              <table className="w-full text-left text-xs">
                <thead className="border-b bg-gray-50 text-[11px] font-semibold uppercase tracking-wide text-gray-500">
                  <tr>
                    <th className="px-4 py-3">Pricing Tier</th>
                    <th className="px-4 py-3 text-right">Committed Capacity</th>
                    <th className="px-4 py-3 text-right">Projected Monthly Spend</th>
                    <th className="px-4 py-3 text-right">Monthly Savings</th>
                    <th className="px-4 py-3">Recommendation Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100">
                  {snapshot.tier_comparison.map((t) => {
                    const isRecommended = t.tier_gb === snapshot.recommended_tier_gb;
                    const isCurrent = t.tier_gb === snapshot.current_tier_gb;
                    return (
                      <tr
                        key={`${t.tier_gb}-${t.label}`}
                        className={isRecommended ? "bg-emerald-50/50" : "hover:bg-gray-50/70"}
                      >
                        <td className="px-4 py-3 font-semibold text-gray-900">{t.label}</td>
                        <td className="px-4 py-3 text-right font-mono text-gray-700">
                          {t.tier_gb === 0 ? "0 GB/d (Elastic)" : `${t.tier_gb.toLocaleString()} GB/day`}
                        </td>
                        <td className="px-4 py-3 text-right font-mono font-bold text-gray-900">
                          {formatUsd(t.monthly_usd)}/mo
                        </td>
                        <td
                          className={`px-4 py-3 text-right font-mono font-semibold ${
                            t.savings_usd > 0
                              ? "text-emerald-700"
                              : t.savings_usd < 0
                                ? "text-rose-600"
                                : "text-gray-500"
                          }`}
                        >
                          {t.savings_usd > 0
                            ? `+${formatUsd(t.savings_usd)}/mo saved`
                            : t.savings_usd < 0
                              ? `${formatUsd(t.savings_usd)}/mo`
                              : "$0"}
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {isRecommended && (
                              <span className="rounded-full border border-emerald-300 bg-emerald-100 px-2.5 py-0.5 text-[11px] font-bold text-emerald-900">
                                ★ Optimal Breakeven Tier
                              </span>
                            )}
                            {isCurrent && (
                              <span className="rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-800">
                                Current Active Tier
                              </span>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 6: NATIVE SOC OPTIMIZATION & DEFENDER XDR DE-DUPLICATION */}
        {activeTab === "soc-optimization" && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <div className="rounded-2xl border bg-white p-4 shadow-xs">
                <div className="text-[11px] font-semibold uppercase text-gray-500">
                  Total Est. Savings
                </div>
                <div className="mt-1 text-2xl font-bold text-emerald-700">
                  {formatUsd(socOptQ.data?.total_estimated_monthly_savings_usd ?? 0)}/mo
                </div>
                <div className="text-[11px] text-gray-500">
                  {socOptQ.data?.active_recommendations ?? 0} active recommendations
                </div>
              </div>
              <div className="rounded-2xl border bg-white p-4 shadow-xs">
                <div className="text-[11px] font-semibold uppercase text-gray-500">
                  XDR Duplicate Tables
                </div>
                <div className="mt-1 text-2xl font-bold text-rose-700">
                  {formatUsd(socOptQ.data?.xdr_duplicate_monthly_savings_usd ?? 0)}/mo
                </div>
                <div className="text-[11px] text-gray-500">Double-ingested MDE/XDR tables</div>
              </div>
              <div className="rounded-2xl border bg-white p-4 shadow-xs">
                <div className="text-[11px] font-semibold uppercase text-gray-500">
                  CA JSON Column Trim
                </div>
                <div className="mt-1 text-2xl font-bold text-indigo-700">
                  {formatUsd(socOptQ.data?.column_trim_monthly_savings_usd ?? 0)}/mo
                </div>
                <div className="text-[11px] text-gray-500">SigninLogs / NonInteractive bloat</div>
              </div>
              <div className="rounded-2xl border bg-white p-4 shadow-xs">
                <div className="text-[11px] font-semibold uppercase text-gray-500">
                  Basic / Auxiliary Re-Tier
                </div>
                <div className="mt-1 text-2xl font-bold text-amber-700">
                  {formatUsd(socOptQ.data?.tier_migration_monthly_savings_usd ?? 0)}/mo
                </div>
                <div className="text-[11px] text-gray-500">0-detection Analytics tables</div>
              </div>
            </div>

            <div className="space-y-3">
              {(socOptQ.data?.recommendations ?? []).map((rec) => (
                <div key={rec.id} className="rounded-2xl border bg-white p-4 shadow-xs">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 text-[11px] font-bold text-indigo-800">
                          {rec.bucket.replace(/_/g, " ")}
                        </span>
                        {rec.table_name && (
                          <code className="rounded bg-gray-100 px-1.5 py-0.5 font-mono text-xs font-semibold text-gray-900">
                            {rec.table_name}
                          </code>
                        )}
                        <span className="text-sm font-bold text-gray-900">{rec.title}</span>
                      </div>
                      <p className="mt-1 text-xs text-gray-600">{rec.description}</p>
                      <p className="mt-1 text-xs font-medium text-indigo-700">
                        Recommended Action: {rec.recommended_action}
                      </p>
                    </div>
                    <div className="text-right">
                      {rec.estimated_monthly_savings_usd > 0 && (
                        <div className="font-mono text-sm font-bold text-emerald-700">
                          Save ~{formatUsd(rec.estimated_monthly_savings_usd)}/mo
                        </div>
                      )}
                      {rec.daily_gb > 0 && (
                        <div className="text-[11px] text-gray-500">{rec.daily_gb} GB/day</div>
                      )}
                      {rec.table_name && (
                        <Link
                          to={`/finops/dcr-wizard?table=${encodeURIComponent(rec.table_name)}`}
                          className="mt-1 inline-block rounded bg-gray-900 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-gray-800"
                        >
                          🪄 Open in DCR Wizard
                        </Link>
                      )}
                    </div>
                  </div>
                  {rec.suggested_transform_kql && (
                    <div className="mt-2.5 flex items-center justify-between rounded-lg bg-gray-900 px-3 py-2 font-mono text-[11px] text-emerald-300">
                      <span className="truncate">{rec.suggested_transform_kql}</span>
                      <CopyButton content={rec.suggested_transform_kql} label="Copy DCR KQL" />
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default SentinelFinOpsPanel;

