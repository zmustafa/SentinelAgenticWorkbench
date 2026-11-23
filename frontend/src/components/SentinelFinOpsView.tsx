import { useEffect, useMemo, useState } from "react";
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
  type FinOpsDcrRecommendationItem,
  type FinOpsDcrTransformResult,
  type FinOpsSnapshotDetail,
  type FinOpsTableBreakdownItem,
  type FinOpsTierComparisonItem,
} from "../api";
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

function planBadgeCls(plan: string): string {
  const p = (plan || "Analytics").toLowerCase();
  if (p.includes("basic")) return "border-teal-200 bg-teal-50 text-teal-800";
  if (p.includes("aux")) return "border-slate-200 bg-slate-100 text-slate-700";
  return "border-indigo-200 bg-indigo-50 text-indigo-800";
}

function TableCostTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: { payload?: FinOpsTableBreakdownItem }[];
}) {
  if (!active || !payload || !payload.length || !payload[0]?.payload) return null;
  const row = payload[0].payload;
  return (
    <div className="rounded-xl border border-gray-200 bg-white/95 p-3 text-xs shadow-md">
      <div className="flex items-center gap-2 font-mono font-bold text-gray-900">
        <span>{row.table_name}</span>
        {row.is_zombie && (
          <span className="rounded-full bg-amber-100 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-amber-900">
            🧟 Zombie
          </span>
        )}
      </div>
      <div className="mt-1 space-y-0.5 text-gray-600">
        <div>
          Plan: <strong className="text-gray-800">{row.plan}</strong>
        </div>
        <div>
          Monthly Spend: <strong className="text-gray-900">{formatUsd(row.monthly_usd)}/mo</strong>
        </div>
        <div>
          Volume: <strong>{row.daily_gb.toFixed(2)} GB/day</strong> ({row.total_gb.toFixed(1)} GB total)
        </div>
        <div>
          Referenced by Rules/Hunts: <strong>{row.referenced_by_count}</strong>
        </div>
      </div>
    </div>
  );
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

  // Analyzer config state
  const [lookbackDays, setLookbackDays] = useState<number>(30);
  const [paygRateInput, setPaygRateInput] = useState<string>("4.30");
  const [currentTierGbInput, setCurrentTierGbInput] = useState<number>(0);

  // DCR Wizard state
  const queryTableParam = searchParams.get("table") ?? "";
  const queryHintParam = searchParams.get("hint") ?? "";
  const [dcrTableName, setDcrTableName] = useState<string>(queryTableParam || "AWSVPCFlow");
  const [dcrDropHint, setDcrDropHint] = useState<string>(
    queryHintParam ||
      "Drop rejected internet background scan flows on ports 23, 445, 1433, 3389 and strip verbose metadata columns",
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
    return def?.id ?? workspaceId;
  }, [workspaceId, workspaces]);

  const wsParam = effectiveWorkspaceId || undefined;

  const latestQ = useQuery({
    queryKey: ["finopsLatest", wsParam ?? "default"],
    queryFn: () => api.finopsLatest(wsParam),
    staleTime: 30_000,
    retry: false,
  });

  const analyzeMut = useMutation({
    mutationFn: () => {
      const parsedRate = Number(paygRateInput);
      return api.finopsAnalyze({
        workspace_id: wsParam,
        lookback_days: lookbackDays,
        payg_rate_per_gb: Number.isFinite(parsedRate) && parsedRate > 0 ? parsedRate : undefined,
        current_tier_gb: currentTierGbInput >= 0 ? currentTierGbInput : undefined,
      });
    },
    onSuccess: (data) => {
      qc.setQueryData(["finopsLatest", wsParam ?? "default"], data);
      void qc.invalidateQueries({ queryKey: ["finopsLatest"] });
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

  const snapshot: FinOpsSnapshotDetail | null =
    analyzeMut.data?.snapshot ?? latestQ.data?.snapshot ?? null;

  const sortedTables = useMemo(() => {
    return [...(snapshot?.table_breakdown ?? [])].sort((a, b) => b.monthly_usd - a.monthly_usd);
  }, [snapshot]);

  const totalMonthlyTableSpend = useMemo(() => {
    const s = sortedTables.reduce((acc, r) => acc + (r.monthly_usd || 0), 0);
    return s > 0 ? s : 1;
  }, [sortedTables]);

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
    <div className="h-full overflow-y-auto bg-gray-50">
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
                {workspaces.map((ws) => (
                  <option key={ws.id} value={ws.id}>
                    {ws.display_name || ws.workspace_name}
                    {ws.is_demo ? " (Demo)" : ""}
                  </option>
                ))}
              </select>
            )}

            <button
              type="button"
              onClick={() => analyzeMut.mutate()}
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
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">
              {snapshot?.lookback_days ?? 30}d Billable GB
            </div>
            <div className="mt-1.5 text-2xl font-bold text-gray-900">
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

          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Avg Daily GB</div>
            <div className="mt-1.5 text-2xl font-bold text-gray-900">
              {snapshot ? `${snapshot.avg_daily_gb.toFixed(1)} GB/d` : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-400">
              {snapshot ? `${sortedTables.length} billable tables` : "Awaiting snapshot"}
            </div>
          </div>

          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Est. Monthly Spend ($)</div>
            <div className="mt-1.5 text-2xl font-bold text-indigo-700">
              {snapshot ? `${formatUsd(snapshot.estimated_monthly_usd)}/mo` : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-400">
              Current tier:{" "}
              {snapshot
                ? snapshot.current_tier_gb > 0
                  ? `${snapshot.current_tier_gb} GB/d`
                  : "Pay-As-You-Go"
                : "—"}
            </div>
          </div>

          <div className="rounded-xl border bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-gray-500">Recommended Commitment Tier</div>
            <div className="mt-1.5 text-xl font-bold text-gray-900">
              {snapshot
                ? snapshot.recommended_tier_gb > 0
                  ? `${snapshot.recommended_tier_gb} GB/day`
                  : "Pay-As-You-Go"
                : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-400">
              Optimal unit-cost break-even tier
            </div>
          </div>

          <div className="rounded-xl border border-emerald-200 bg-emerald-50/50 p-4 shadow-xs">
            <div className="text-xs font-semibold text-emerald-800">
              Potential Monthly Savings ($)
            </div>
            <div className="mt-1.5 text-2xl font-bold text-emerald-700">
              {snapshot ? `${formatUsd(snapshot.potential_monthly_savings_usd)}/mo` : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-emerald-700/80">
              Tier right-sizing + DCR + Zombie cleanup
            </div>
          </div>
        </div>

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
        {!snapshot && activeTab !== "dcr-wizard" ? (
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
                    onClick={() => analyzeMut.mutate()}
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

        {/* TAB 1: OVERVIEW & TREEMAP */}
        {snapshot && activeTab === "overview" && (
          <div className="space-y-5">
            <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
              {/* Recharts Per-Table Monthly USD BarChart */}
              <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-7">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-semibold text-gray-900">
                      Per-Table Monthly Billable Spend ($)
                    </h2>
                    <p className="text-xs text-gray-500">
                      Amber bars indicate Zombie Tables (billable Analytics ingestion with 0 rules or hunts).
                    </p>
                  </div>
                  <div className="flex items-center gap-2 text-[11px]">
                    <span className="inline-flex items-center gap-1 text-indigo-700">
                      <span className="h-2.5 w-2.5 rounded-xs bg-indigo-600" /> Analytics
                    </span>
                    <span className="inline-flex items-center gap-1 text-teal-700">
                      <span className="h-2.5 w-2.5 rounded-xs bg-teal-500" /> Basic
                    </span>
                    <span className="inline-flex items-center gap-1 text-amber-800">
                      <span className="h-2.5 w-2.5 rounded-xs bg-amber-500" /> Zombie
                    </span>
                  </div>
                </div>

                <div className="h-72 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={sortedTables.slice(0, 12)}
                      layout="vertical"
                      margin={{ top: 4, right: 20, left: 20, bottom: 4 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                      <XAxis
                        type="number"
                        tick={{ fontSize: 11 }}
                        tickFormatter={(v) => `$${Number(v).toLocaleString()}`}
                      />
                      <YAxis
                        type="category"
                        dataKey="table_name"
                        width={150}
                        tick={{ fontSize: 11 }}
                      />
                      <Tooltip content={<TableCostTooltip />} />
                      <Bar dataKey="monthly_usd" radius={[0, 4, 4, 0]}>
                        {sortedTables.slice(0, 12).map((entry) => {
                          const fill = entry.is_zombie
                            ? "#f59e0b"
                            : entry.plan.toLowerCase().includes("basic")
                              ? "#14b8a6"
                              : "#4f46e5";
                          return <Cell key={entry.table_name} fill={fill} />;
                        })}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* Proportional Cost Treemap Mosaic */}
              <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-5">
                <div className="mb-3">
                  <h2 className="text-sm font-semibold text-gray-900">
                    Proportional Cost &amp; Plan Treemap
                  </h2>
                  <p className="text-xs text-gray-500">
                    Click any tile to build an ingestion-time DCR filter for that table.
                  </p>
                </div>

                <div className="flex flex-wrap gap-2">
                  {sortedTables.map((tbl) => {
                    const sharePct = Math.max(
                      12,
                      Math.round((tbl.monthly_usd / totalMonthlyTableSpend) * 100),
                    );
                    const tileTone = tbl.is_zombie
                      ? "border-amber-300 bg-amber-50/80 hover:border-amber-500"
                      : tbl.plan.toLowerCase().includes("basic")
                        ? "border-teal-200 bg-teal-50/60 hover:border-teal-400"
                        : "border-indigo-200 bg-indigo-50/50 hover:border-indigo-400";
                    return (
                      <button
                        key={tbl.table_name}
                        type="button"
                        onClick={() => openDcrWizardForTable(tbl.table_name)}
                        style={{ flexBasis: `${Math.min(100, Math.max(28, sharePct * 1.6))}%`, flexGrow: 1 }}
                        className={`rounded-xl border p-3 text-left transition ${tileTone}`}
                      >
                        <div className="flex items-center justify-between gap-1.5">
                          <span className="truncate font-mono text-xs font-bold text-gray-900">
                            {tbl.table_name}
                          </span>
                          <span
                            className={`shrink-0 rounded-full border px-1.5 py-0.2 text-[10px] font-semibold ${planBadgeCls(
                              tbl.plan,
                            )}`}
                          >
                            {tbl.plan}
                          </span>
                        </div>
                        <div className="mt-1.5 flex items-baseline justify-between gap-2">
                          <span className="text-sm font-bold text-gray-900">
                            {formatUsd(tbl.monthly_usd)}/mo
                          </span>
                          <span className="text-[11px] text-gray-600">
                            {tbl.daily_gb.toFixed(1)} GB/d
                          </span>
                        </div>
                        {tbl.is_zombie && (
                          <div className="mt-1 text-[10px] font-semibold text-amber-800">
                            🧟 0 rules/hunts — Zombie Table
                          </div>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Detailed Table Breakdown */}
            <div className="overflow-x-auto rounded-2xl border bg-white shadow-xs">
              <div className="border-b px-5 py-3.5">
                <h3 className="text-sm font-semibold text-gray-900">
                  Workspace Table Cost &amp; Detection Utilization ({sortedTables.length} tables)
                </h3>
              </div>
              <table className="w-full text-left text-xs">
                <thead className="border-b bg-gray-50 text-[11px] font-semibold uppercase tracking-wide text-gray-500">
                  <tr>
                    <th className="px-4 py-2.5">Table Name</th>
                    <th className="px-4 py-2.5">Tier Plan</th>
                    <th className="px-4 py-2.5 text-right">30d Volume</th>
                    <th className="px-4 py-2.5 text-right">Daily Avg</th>
                    <th className="px-4 py-2.5 text-right">Est. Monthly Cost</th>
                    <th className="px-4 py-2.5 text-center">Rules / Hunts</th>
                    <th className="px-4 py-2.5">Utilization</th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100">
                  {sortedTables.map((row) => (
                    <tr key={row.table_name} className="hover:bg-gray-50/80">
                      <td className="px-4 py-3 font-mono font-semibold text-gray-900">
                        {row.table_name}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${planBadgeCls(
                            row.plan,
                          )}`}
                        >
                          {row.plan}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-gray-700">
                        {row.total_gb.toFixed(1)} GB
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-gray-700">
                        {row.daily_gb.toFixed(2)} GB/d
                      </td>
                      <td className="px-4 py-3 text-right font-semibold text-gray-900">
                        {formatUsd(row.monthly_usd)}/mo
                      </td>
                      <td className="px-4 py-3 text-center font-mono">
                        {row.referenced_by_count}
                      </td>
                      <td className="px-4 py-3">
                        {row.is_zombie ? (
                          <span className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] font-semibold text-amber-900">
                            🧟 Zombie (0 refs)
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-800">
                            ✓ Active ({row.referenced_by_count})
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => openDcrWizardForTable(row.table_name)}
                            className="rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:border-brand hover:text-brand"
                          >
                            🪄 DCR Filter
                          </button>
                          {canAuthorRules && (
                            <Link
                              to={`/rule-studio?table=${encodeURIComponent(row.table_name)}`}
                              className="rounded-md border border-brand/20 bg-brand/5 px-2 py-1 text-[11px] font-medium text-brand hover:bg-brand/10"
                            >
                              📐 Author Rule
                            </Link>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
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

            {snapshot.zombie_tables.length === 0 ? (
              <div className="rounded-2xl border bg-white p-8 text-center text-xs text-emerald-700 shadow-xs">
                ✓ Zero Zombie Tables found — every populated Analytics-tier table is referenced by at
                least one active detection, hunt, or workbook!
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                {snapshot.zombie_tables.map((z) => {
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
                  const multiplier =
                    sp.baseline_daily_gb > 0
                      ? (sp.spike_daily_gb / sp.baseline_daily_gb).toFixed(1)
                      : "∞";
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
                            +{sp.delta_gb.toFixed(1)} GB/day
                          </span>
                        </div>

                        <div className="mt-3 grid grid-cols-3 gap-2 rounded-xl border border-gray-100 bg-gray-50 p-3 text-center">
                          <div>
                            <div className="text-[10px] uppercase text-gray-400">21d Baseline</div>
                            <div className="mt-0.5 font-mono text-xs font-semibold text-gray-700">
                              {sp.baseline_daily_gb.toFixed(1)} GB/d
                            </div>
                          </div>
                          <div>
                            <div className="text-[10px] uppercase text-gray-400">Spike Volume</div>
                            <div className="mt-0.5 font-mono text-xs font-bold text-rose-700">
                              {sp.spike_daily_gb.toFixed(1)} GB/d
                            </div>
                          </div>
                          <div>
                            <div className="text-[10px] uppercase text-gray-400">Excess Delta</div>
                            <div className="mt-0.5 font-mono text-xs font-bold text-amber-800">
                              +{sp.delta_gb.toFixed(1)} GB/d
                            </div>
                          </div>
                        </div>

                        <div className="mt-3 rounded-xl border border-rose-100 bg-rose-50/40 p-3.5 text-xs leading-relaxed text-gray-800">
                          <div className="font-semibold text-rose-900">
                            🔍 Automated Root-Cause Forensics
                          </div>
                          <p className="mt-1">{sp.root_cause}</p>
                        </div>
                      </div>

                      <div className="mt-4 flex flex-wrap items-center gap-2 border-t pt-3">
                        <button
                          type="button"
                          onClick={() => openDcrWizardForTable(sp.table_name, sp.root_cause)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand/90"
                        >
                          <span>🪄 Build DCR Filter for Spike</span>
                        </button>
                        {canChat && (
                          <button
                            type="button"
                            onClick={() =>
                              askFinOpsAgent(
                                `Investigate the +${sp.delta_gb.toFixed(1)} GB/day ingestion spike in ${sp.table_name} (root cause: ${sp.root_cause}). Verify no attacker activity is hidden inside the volume surge before filtering.`,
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
                <div className="mb-3 flex items-center justify-between">
                  <div>
                    <h2 className="text-sm font-semibold text-gray-900">
                      Recommended Ingestion-Time DCR Filters ({snapshot.dcr_recommendations.length})
                    </h2>
                    <p className="text-xs text-gray-500">
                      Click any recommendation to load its <code className="font-mono">transformKql</code>{" "}
                      and Bicep patch into the interactive builder below.
                    </p>
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                  {snapshot.dcr_recommendations.map((rec, idx) => (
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
                  <label className="block text-xs font-medium text-gray-600">
                    Lookback Window (Days)
                  </label>
                  <select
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
                  <label className="block text-xs font-medium text-gray-600">
                    Current Commitment Tier
                  </label>
                  <select
                    value={currentTierGbInput}
                    onChange={(e) => setCurrentTierGbInput(Number(e.target.value))}
                    className="mt-1 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium"
                  >
                    <option value={0}>Pay-As-You-Go (0 GB/d)</option>
                    {[100, 200, 300, 400, 500, 1000, 2000, 5000].map((t) => (
                      <option key={t} value={t}>
                        {t} GB/day Tier
                      </option>
                    ))}
                  </select>
                </div>

                <button
                  type="button"
                  onClick={() => analyzeMut.mutate()}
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
      </div>
    </div>
  );
}

export default SentinelFinOpsPanel;

