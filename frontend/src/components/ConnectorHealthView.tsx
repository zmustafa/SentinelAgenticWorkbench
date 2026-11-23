import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Area, AreaChart, ResponsiveContainer, Tooltip } from "recharts";
import {
  api,
  type ConnectorHealthItem,
  type ConnectorHealthResult,
  type ConnectorHealthStatus,
  type SilentSourceItem,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { PageIntro } from "./PageIntro";
import { usePersistedState, useWorkspaceDeepLink } from "../utils/persistedState";
import { formatError, formatRelativeFromNow, formatTimestamp } from "../utils/format";

type HealthFilter = "all" | ConnectorHealthStatus;

const STATUS_STYLE: Record<
  ConnectorHealthStatus,
  {
    label: string;
    badgeCls: string;
    cardBorderCls: string;
    dotCls: string;
    strokeHex: string;
    fillHex: string;
  }
> = {
  healthy: {
    label: "Healthy",
    badgeCls: "border-emerald-200 bg-emerald-100 text-emerald-800",
    cardBorderCls: "border-gray-200 hover:border-emerald-300",
    dotCls: "bg-emerald-500",
    strokeHex: "#10b981",
    fillHex: "#d1fae5",
  },
  silent: {
    label: "Silent",
    badgeCls: "border-rose-300 bg-rose-100 text-rose-800",
    cardBorderCls: "border-rose-300 bg-rose-50/20 hover:border-rose-400",
    dotCls: "bg-rose-600 animate-pulse",
    strokeHex: "#e11d48",
    fillHex: "#ffe4e6",
  },
  degraded: {
    label: "Degraded",
    badgeCls: "border-amber-300 bg-amber-100 text-amber-900",
    cardBorderCls: "border-amber-300 bg-amber-50/20 hover:border-amber-400",
    dotCls: "bg-amber-500",
    strokeHex: "#f59e0b",
    fillHex: "#fef3c7",
  },
};

function SparkTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: { value?: unknown; payload?: { hourLabel?: string } }[];
}) {
  if (!active || !payload || !payload.length) return null;
  const v = typeof payload[0]?.value === "number" ? payload[0].value : 0;
  const hr = payload[0]?.payload?.hourLabel ?? "";
  return (
    <div className="rounded-md border border-gray-200 bg-gray-900 px-2 py-1 text-[11px] text-white shadow-sm">
      {hr ? `${hr}: ` : ""}
      <strong>{v.toFixed(1)} MB/h</strong>
    </div>
  );
}

function ConnectorSparkline({
  values,
  status,
  idKey,
}: {
  values: number[];
  status: ConnectorHealthStatus;
  idKey: string;
}) {
  const style = STATUS_STYLE[status] ?? STATUS_STYLE.healthy;
  const chartData = useMemo(() => {
    const len = values?.length ?? 0;
    return (values ?? []).map((v, idx) => ({
      idx,
      hourLabel: `-${len - idx}h`,
      mb: typeof v === "number" && Number.isFinite(v) ? v : 0,
    }));
  }, [values]);

  if (chartData.length === 0) {
    return (
      <div className="flex h-16 items-center justify-center rounded-lg bg-gray-50 text-[11px] text-gray-400">
        No hourly series sampled
      </div>
    );
  }

  const gradId = `saw-conn-grad-${idKey.replace(/[^a-zA-Z0-9_-]/g, "")}`;

  return (
    <div className="h-16 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={chartData} margin={{ top: 4, right: 2, left: 2, bottom: 2 }}>
          <defs>
            <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={style.strokeHex} stopOpacity={0.35} />
              <stop offset="95%" stopColor={style.strokeHex} stopOpacity={0.04} />
            </linearGradient>
          </defs>
          <Tooltip content={<SparkTooltip />} />
          <Area
            type="monotone"
            dataKey="mb"
            stroke={style.strokeHex}
            strokeWidth={2}
            fill={`url(#${gradId})`}
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function ConnectorHealthPanel() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();
  const canChat = isAdmin || has("chat.use");

  const [workspaceId, setWorkspaceId] = usePersistedState<string>(
    "saw.dashboard.primaryWorkspace",
    "",
  );
  useWorkspaceDeepLink(setWorkspaceId);

  const [statusFilter, setStatusFilter] = useState<HealthFilter>("all");
  const [searchTerm, setSearchTerm] = useState<string>("");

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
    queryKey: ["connectorHealthLatest", wsParam ?? "default"],
    queryFn: () => api.connectorHealthLatest(wsParam),
    staleTime: 30_000,
    retry: false,
  });

  const checkMut = useMutation({
    mutationFn: () => api.connectorHealthCheck(wsParam ? { workspace_id: wsParam } : {}),
    onSuccess: (data) => {
      qc.setQueryData(["connectorHealthLatest", wsParam ?? "default"], data);
      void qc.invalidateQueries({ queryKey: ["connectorHealthLatest"] });
    },
  });

  const run: ConnectorHealthResult | null = checkMut.data?.run ?? latestQ.data?.run ?? null;

  const filteredConnectors = useMemo((): ConnectorHealthItem[] => {
    const list = run?.connectors ?? [];
    const q = searchTerm.trim().toLowerCase();
    const statusOrder: Record<string, number> = { silent: 0, degraded: 1, healthy: 2 };
    return [...list]
      .filter((c) => {
        if (statusFilter !== "all" && c.status !== statusFilter) return false;
        if (!q) return true;
        return (
          c.name.toLowerCase().includes(q) ||
          c.table_name.toLowerCase().includes(q) ||
          (c.detail ?? "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) => (statusOrder[a.status] ?? 9) - (statusOrder[b.status] ?? 9));
  }, [run, searchTerm, statusFilter]);

  function runHealthHunt(customPrompt?: string) {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          prompt:
            customPrompt ||
            "Audit Microsoft Sentinel data connector health across Usage, Heartbeat, CommonSecurityLog, and AWSCloudTrail; diagnose any silent forwarders or ingestion lag spikes.",
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  function diagnoseSilentSource(src: SilentSourceItem) {
    runHealthHunt(
      `Diagnose silent log source "${src.source_name}" feeding table ${src.table_name} (flatlined ${src.hours_silent}h, last seen ${src.last_seen_utc}; probable cause: ${src.probable_cause}). Check Heartbeat, collector errors, and list any Sentinel Analytics Rules currently blinded.`,
    );
  }

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-5 p-6">
        <PageIntro
          icon="📡"
          title="Connector Health & Silent Log Source Radar"
          blurb="Continuously monitors hourly ingestion throughput and collector Heartbeat telemetry with Kusto seasonal anomaly decomposition (series_decompose_anomalies) so silent forwarders never masquerade as a quiet night."
          storageKey="connector-health"
        />

        {/* Workspace & Action Strip */}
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
              onClick={() => checkMut.mutate()}
              disabled={checkMut.isPending}
              className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-brand/90 disabled:opacity-60"
            >
              <span className={checkMut.isPending ? "animate-spin" : ""}>↻</span>
              <span>
                {checkMut.isPending
                  ? "Running Time-Series Health Check…"
                  : "Run Connector Health Check"}
              </span>
            </button>

            {run?.checked_at && (
              <span className="text-xs text-gray-500">
                Checked {formatTimestamp(run.checked_at)} ({formatRelativeFromNow(run.checked_at)})
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {canChat && (
              <button
                type="button"
                onClick={() => runHealthHunt()}
                className="rounded-lg border border-brand/30 bg-brand/5 px-3 py-1.5 text-xs font-medium text-brand hover:bg-brand/10"
              >
                💬 Audit Silent Sources in Chat
              </button>
            )}
            <Link
              to="/coverage"
              className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
            >
              🧬 Blind Rules Matrix →
            </Link>
          </div>
        </div>

        {checkMut.isError && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
            Connector health check failed: {formatError(checkMut.error)}
          </div>
        )}

        {/* 4-Card KPI Strip */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <button
            type="button"
            onClick={() => setStatusFilter((p) => (p === "silent" ? "all" : "silent"))}
            className={`rounded-xl border p-4 text-left shadow-xs transition ${
              statusFilter === "silent"
                ? "border-rose-500 bg-rose-50 ring-2 ring-rose-500/20"
                : "border-rose-200 bg-white hover:border-rose-400"
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-rose-800">Silent Sources</span>
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  (run?.silent_count ?? 0) > 0 ? "animate-pulse bg-rose-600" : "bg-slate-300"
                }`}
              />
            </div>
            <div className="mt-1.5 text-2xl font-bold text-rose-700">
              {run ? run.silent_count : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-500">Drop-to-zero flatlines detected</div>
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter((p) => (p === "degraded" ? "all" : "degraded"))}
            className={`rounded-xl border p-4 text-left shadow-xs transition ${
              statusFilter === "degraded"
                ? "border-amber-500 bg-amber-50 ring-2 ring-amber-500/20"
                : "border-amber-200 bg-white hover:border-amber-400"
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-amber-900">Degraded / Lagging</span>
              <span className="h-2.5 w-2.5 rounded-full bg-amber-500" />
            </div>
            <div className="mt-1.5 text-2xl font-bold text-amber-700">
              {run ? run.degraded_count : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-500">EPS anomaly or ingestion delay</div>
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter((p) => (p === "healthy" ? "all" : "healthy"))}
            className={`rounded-xl border p-4 text-left shadow-xs transition ${
              statusFilter === "healthy"
                ? "border-emerald-500 bg-emerald-50 ring-2 ring-emerald-500/20"
                : "border-emerald-200 bg-white hover:border-emerald-400"
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-emerald-800">Healthy Connectors</span>
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" />
            </div>
            <div className="mt-1.5 text-2xl font-bold text-emerald-700">
              {run ? run.healthy_count : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-500">Within seasonal hourly baseline</div>
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter("all")}
            className="rounded-xl border bg-white p-4 text-left shadow-xs transition hover:border-gray-300"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-gray-600">Total Monitored Feeds</span>
              <span>📡</span>
            </div>
            <div className="mt-1.5 text-2xl font-bold text-gray-900">
              {run ? run.connectors.length : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-500">Cloud, Defender, AMA &amp; Syslog</div>
          </button>
        </div>

        {/* Silent Source Alert Banners */}
        {run && run.silent_sources && run.silent_sources.length > 0 && (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-rose-700">
              <span className="h-2 w-2 animate-pulse rounded-full bg-rose-600" />
              <span>
                Active Silent Log Source Alerts ({run.silent_sources.length})
              </span>
            </div>

            {run.silent_sources.map((src, idx) => (
              <div
                key={`${src.source_name}-${idx}`}
                className="rounded-2xl border-2 border-rose-300 bg-rose-50/75 p-5 shadow-xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-md bg-rose-600 px-2 py-0.5 text-[11px] font-bold uppercase text-white">
                        🚨 Flatlined {src.hours_silent}h
                      </span>
                      <span className="text-sm font-bold text-rose-950">{src.source_name}</span>
                      <span className="rounded-md border border-rose-300 bg-white px-2 py-0.5 font-mono text-xs font-semibold text-rose-900">
                        {src.table_name}
                      </span>
                    </div>
                    <div className="mt-1 text-xs text-rose-800">
                      Last event ingested:{" "}
                      <strong>{formatTimestamp(src.last_seen_utc) || src.last_seen_utc}</strong>
                      {src.last_seen_utc ? ` (${formatRelativeFromNow(src.last_seen_utc)})` : ""}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {canChat && (
                      <button
                        type="button"
                        onClick={() => diagnoseSilentSource(src)}
                        className="rounded-lg bg-rose-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-800"
                      >
                        💬 Diagnose {src.source_name} in Chat
                      </button>
                    )}
                    <CopyButton
                      content={src.recommended_fix}
                      label="Copy Fix"
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-300 bg-white px-2.5 py-1.5 text-xs font-medium text-rose-900 hover:bg-rose-100"
                    />
                  </div>
                </div>

                <div className="mt-3.5 grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="rounded-xl border border-rose-200 bg-white/90 p-3 text-xs">
                    <div className="font-semibold uppercase tracking-wide text-rose-800 text-[10px]">
                      Probable Root Cause
                    </div>
                    <p className="mt-1 leading-relaxed text-gray-800">{src.probable_cause}</p>
                  </div>
                  <div className="rounded-xl border border-emerald-200 bg-white/90 p-3 text-xs">
                    <div className="font-semibold uppercase tracking-wide text-emerald-800 text-[10px]">
                      Recommended Remediation
                    </div>
                    <p className="mt-1 leading-relaxed text-gray-800">{src.recommended_fix}</p>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Filter Bar + Connector Sparkline Grid */}
        {!run ? (
          <div className="rounded-2xl border bg-white p-8 text-center shadow-xs">
            <div className="mx-auto max-w-xl space-y-3">
              <div className="text-3xl">📡</div>
              <h2 className="text-base font-semibold text-gray-900">
                {latestQ.isLoading
                  ? "Loading Connector Health Telemetry…"
                  : "No Connector Health Check Recorded Yet"}
              </h2>
              <p className="text-xs leading-relaxed text-gray-600">
                Run a Connector Health Check to evaluate 24h/14d hourly throughput sparklines across{" "}
                <code className="font-mono">SigninLogs</code>,{" "}
                <code className="font-mono">CommonSecurityLog</code>,{" "}
                <code className="font-mono">AWSCloudTrail</code>,{" "}
                <code className="font-mono">AWSVPCFlow</code>,{" "}
                <code className="font-mono">DeviceProcessEvents</code>, and forwarder{" "}
                <code className="font-mono">Heartbeat</code> agents.
              </p>
              {!latestQ.isLoading && (
                <div className="pt-2">
                  <button
                    type="button"
                    onClick={() => checkMut.mutate()}
                    disabled={checkMut.isPending}
                    className="rounded-lg bg-brand px-4 py-2 text-xs font-semibold text-white shadow-xs hover:bg-brand/90 disabled:opacity-60"
                  >
                    {checkMut.isPending ? "Checking Feeds…" : "↻ Run Connector Health Check"}
                  </button>
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-white px-4 py-3 shadow-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    ["all", "All Feeds", run.connectors.length],
                    ["silent", "Silent", run.silent_count],
                    ["degraded", "Degraded", run.degraded_count],
                    ["healthy", "Healthy", run.healthy_count],
                  ] as [HealthFilter, string, number][]
                ).map(([id, label, count]) => {
                  const active = statusFilter === id;
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setStatusFilter(id)}
                      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${
                        active
                          ? "border-gray-900 bg-gray-900 text-white"
                          : "border-gray-200 bg-gray-50 text-gray-700 hover:bg-gray-100"
                      }`}
                    >
                      <span>{label}</span>
                      <span
                        className={`rounded-full px-1.5 py-0.2 text-[10px] ${
                          active ? "bg-white/20 text-white" : "bg-white text-gray-600"
                        }`}
                      >
                        {count}
                      </span>
                    </button>
                  );
                })}
              </div>

              <input
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter connector or table…"
                className="w-60 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
              />
            </div>

            {filteredConnectors.length === 0 ? (
              <div className="rounded-xl border border-dashed bg-white p-8 text-center text-xs text-gray-400">
                No connectors match the active filter.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
                {filteredConnectors.map((conn, idx) => {
                  const style = STATUS_STYLE[conn.status] ?? STATUS_STYLE.healthy;
                  const spark = conn.hourly_mb_sparkline ?? [];
                  const latestMb = spark.length > 0 ? spark[spark.length - 1] : 0;
                  const peakMb = spark.length > 0 ? Math.max(...spark) : 0;

                  return (
                    <div
                      key={`${conn.name}-${conn.table_name}-${idx}`}
                      className={`flex flex-col justify-between rounded-2xl border bg-white p-4 shadow-xs transition ${style.cardBorderCls}`}
                    >
                      <div>
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="truncate text-sm font-semibold text-gray-900" title={conn.name}>
                              {conn.name}
                            </div>
                            <span className="mt-1 inline-block rounded-md border border-gray-200 bg-gray-50 px-2 py-0.5 font-mono text-[11px] text-gray-700">
                              {conn.table_name}
                            </span>
                          </div>
                          <span
                            className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${style.badgeCls}`}
                          >
                            <span className={`h-1.5 w-1.5 rounded-full ${style.dotCls}`} />
                            <span>{style.label}</span>
                          </span>
                        </div>

                        <div className="mt-3 rounded-xl border border-gray-100 bg-gray-50/60 p-2.5">
                          <div className="mb-1 flex items-center justify-between text-[10px] font-medium text-gray-500">
                            <span>Hourly Volume Sparkline ({spark.length}h)</span>
                            <span className="font-mono text-gray-700">
                              Now {latestMb.toFixed(1)} MB/h · Peak {peakMb.toFixed(1)} MB/h
                            </span>
                          </div>
                          <ConnectorSparkline
                            values={spark}
                            status={conn.status}
                            idKey={`${conn.table_name}-${idx}`}
                          />
                        </div>

                        {conn.detail && (
                          <p className="mt-2.5 text-xs leading-relaxed text-gray-600">
                            {conn.detail}
                          </p>
                        )}
                      </div>

                      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-2.5 text-[11px] text-gray-500">
                        <span>
                          Last seen:{" "}
                          <strong className="text-gray-700">
                            {conn.last_seen_utc
                              ? formatRelativeFromNow(conn.last_seen_utc) ||
                                formatTimestamp(conn.last_seen_utc)
                              : "—"}
                          </strong>
                        </span>
                        <span className="font-mono">
                          {conn.hours_silent > 0 ? (
                            <strong className="text-rose-700">Silent {conn.hours_silent}h</strong>
                          ) : (
                            <span>Anomaly {conn.anomaly_score.toFixed(2)}</span>
                          )}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export default ConnectorHealthPanel;

