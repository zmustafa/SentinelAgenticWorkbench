import { Fragment, useEffect, useMemo, useState } from "react";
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

type HealthFilter = "all" | "issues" | ConnectorHealthStatus;
type CategoryFilter = "all" | "table" | "aws_account" | "forwarder";
type SortBy = "priority" | "stale" | "volume" | "name";
type ViewModePref = "auto" | "table" | "cards";

const STATUS_STYLE: Record<
  ConnectorHealthStatus,
  {
    label: string;
    badgeCls: string;
    cardBorderCls: string;
    rowBgCls: string;
    dotCls: string;
    strokeHex: string;
    fillHex: string;
  }
> = {
  healthy: {
    label: "Healthy",
    badgeCls: "border-emerald-200 bg-emerald-100 text-emerald-800",
    cardBorderCls: "border-gray-200 hover:border-emerald-300",
    rowBgCls: "hover:bg-slate-50/80",
    dotCls: "bg-emerald-500",
    strokeHex: "#10b981",
    fillHex: "#d1fae5",
  },
  silent: {
    label: "Silent",
    badgeCls: "border-rose-300 bg-rose-100 text-rose-800",
    cardBorderCls: "border-rose-300 bg-rose-50/20 hover:border-rose-400",
    rowBgCls: "bg-rose-50/40 hover:bg-rose-50/70",
    dotCls: "bg-rose-600 animate-pulse",
    strokeHex: "#e11d48",
    fillHex: "#ffe4e6",
  },
  degraded: {
    label: "Degraded",
    badgeCls: "border-amber-300 bg-amber-100 text-amber-900",
    cardBorderCls: "border-amber-300 bg-amber-50/20 hover:border-amber-400",
    rowBgCls: "bg-amber-50/35 hover:bg-amber-50/65",
    dotCls: "bg-amber-500",
    strokeHex: "#f59e0b",
    fillHex: "#fef3c7",
  },
};

function renderInlineCodeText(text: string) {
  return text.split(/(`[^`]+`)/g).map((part, idx) =>
    part.startsWith("`") && part.endsWith("`") && part.length > 2 ? (
      <code
        key={idx}
        className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[11px] text-slate-900"
      >
        {part.slice(1, -1)}
      </code>
    ) : (
      <span key={idx}>{part}</span>
    ),
  );
}

function formatDailyMb(mb: number): string {
  if (!Number.isFinite(mb) || mb <= 0) return "0 MB/d";
  if (mb >= 1024) {
    const gb = mb / 1024;
    return `${gb >= 100 ? gb.toFixed(0) : gb.toFixed(1)} GB/d`;
  }
  return `${mb >= 100 ? mb.toFixed(0) : mb.toFixed(1)} MB/d`;
}

function formatCompactCount(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0";
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(Math.round(n));
}

function normalizeSourceType(conn: ConnectorHealthItem): "table" | "aws_account" | "forwarder" {
  const st = (conn.source_type || "").toLowerCase();
  if (st === "aws_account" || st === "azure_subscription" || st === "m365_workload" || st === "cef_vendor") {
    return "aws_account";
  }
  if (st === "forwarder") return "forwarder";
  return "table";
}

function getConnectorVolumeRank(conn: ConnectorHealthItem): number {
  const st = normalizeSourceType(conn);
  if (st === "table") {
    const spark = conn.hourly_mb_sparkline ?? [];
    const last = spark.length > 0 ? spark[spark.length - 1] : 0;
    return (conn.latest_daily_mb ?? conn.baseline_daily_mb ?? last ?? 0) * 1000;
  }
  if (st === "aws_account") {
    return (conn.events_7d ?? 0) / 1000;
  }
  const hb48 = conn.heartbeats_48h ?? 0;
  if (hb48 > 0) return hb48;
  const spark = conn.hourly_mb_sparkline ?? [];
  return spark.reduce((acc, v) => acc + (Number.isFinite(v) ? v : 0), 0);
}

function formatThroughputMetric(conn: ConnectorHealthItem): {
  primary: string;
  secondary: string;
  chartTitle: string;
  nowPeakLabel: string;
} {
  const st = normalizeSourceType(conn);
  const spark = conn.hourly_mb_sparkline ?? [];
  const latest = spark.length > 0 ? spark[spark.length - 1] : 0;
  const peak = spark.length > 0 ? Math.max(...spark) : 0;

  if (st === "forwarder") {
    const hb48 = conn.heartbeats_48h ?? 0;
    const actH = conn.active_hours_48h ?? 0;
    const avgRate = hb48 > 0 ? hb48 / Math.max(1, actH || 48) : latest;
    const isLagging = conn.status !== "healthy" && spark.length > 0 && latest === 0 && avgRate > 0;
    return {
      primary: isLagging
        ? `0/h (avg ${avgRate.toFixed(0)}/h)`
        : avgRate > 0
          ? `${avgRate.toFixed(1)} beats/h`
          : spark.length > 0
            ? `${latest.toFixed(0)} beats/h`
            : "Heartbeat agent",
      secondary: actH > 0 ? `${actH}/48h active · ${hb48.toLocaleString()} beats` : (conn.os_type || conn.category || "AMA / Agent"),
      chartTitle: spark.length > 0 ? `Hourly Heartbeats (${spark.length}h)` : "48h Heartbeat Cadence",
      nowPeakLabel:
        spark.length > 0
          ? `Now ${latest.toFixed(0)}/h · Peak ${peak.toFixed(0)}/h`
          : avgRate > 0
            ? `Avg ${avgRate.toFixed(1)} beats/h`
            : "Steady-state agent",
    };
  }

  if (st === "aws_account") {
    const rawKind = (conn.source_type || "").toLowerCase();
    const ev7d = conn.events_7d ?? 0;
    const avgDay = ev7d / 7;
    const feedBadge =
      rawKind === "azure_subscription"
        ? "Azure Subscription · Activity"
        : rawKind === "m365_workload"
          ? "Microsoft 365 · Unified Audit"
          : rawKind === "cef_vendor"
            ? "CEF Appliance · CommonSecurityLog"
            : "Multi-account AWS · CloudTrail";
    return {
      primary: ev7d > 0 ? `${formatCompactCount(ev7d)} events` : feedBadge,
      secondary: ev7d > 0 ? `7d total (~${formatCompactCount(avgDay)}/d)` : feedBadge,
      chartTitle: "7-Day Sub-Feed Activity",
      nowPeakLabel: ev7d > 0 ? `${ev7d.toLocaleString()} events (7d)` : "Active sub-feed",
    };
  }

  const dailyMb = conn.latest_daily_mb ?? conn.baseline_daily_mb ?? latest;
  const eps = conn.current_eps ?? 0;
  return {
    primary: formatDailyMb(dailyMb),
    secondary: eps > 0 ? `${eps >= 100 ? Math.round(eps).toLocaleString() : eps.toFixed(1)} EPS${conn.plan && conn.plan !== "Analytics" ? ` · ${conn.plan}` : ""}` : (conn.plan || "Analytics tier"),
    chartTitle: `Daily Ingestion (${spark.length || 14}d)`,
    nowPeakLabel: `Latest ${formatDailyMb(latest)} · Peak ${formatDailyMb(peak)}`,
  };
}

function formatLastSeenDisplay(conn: ConnectorHealthItem): string {
  if (!conn.last_seen_utc) {
    if (normalizeSourceType(conn) === "table" && conn.status === "healthy") {
      return "Today (Daily Usage)";
    }
    return "—";
  }
  // Date-only bucket (YYYY-MM-DD) from daily Usage table
  if (/^\d{4}-\d{2}-\d{2}$/.test(conn.last_seen_utc.trim())) {
    return conn.status === "healthy" ? `Usage ${conn.last_seen_utc}` : conn.last_seen_utc;
  }
  return formatRelativeFromNow(conn.last_seen_utc) || formatTimestamp(conn.last_seen_utc) || conn.last_seen_utc;
}

/** Zero-overhead pure SVG sparkline for dense table rows (avoids mounting 100+ Recharts ResizeObservers). */
function MiniSvgSparkline({
  values,
  status,
  width = 96,
  height = 24,
}: {
  values: number[];
  status: ConnectorHealthStatus;
  width?: number;
  height?: number;
}) {
  const style = STATUS_STYLE[status] ?? STATUS_STYLE.healthy;
  if (!values || values.length < 2) {
    return <span className="text-[11px] text-gray-400">—</span>;
  }
  const clean = values.map((v) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0));
  const max = Math.max(...clean, 0.0001);
  const min = Math.min(...clean, 0);
  const span = Math.max(max - min, max * 0.1, 0.0001);
  const padY = 2.5;
  const innerH = height - padY * 2;
  const stepX = width / Math.max(1, clean.length - 1);

  const pts = clean.map((v, i) => {
    const x = Number((i * stepX).toFixed(1));
    const norm = max <= 0.0001 ? 0 : (v - min) / span;
    const y = Number((padY + innerH * (1 - norm)).toFixed(1));
    return `${x},${y}`;
  });
  const linePath = `M ${pts.join(" L ")}`;
  const areaPath = `${linePath} L ${width},${height} L 0,${height} Z`;

  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      className="overflow-visible"
      aria-hidden="true"
    >
      <path d={areaPath} fill={style.fillHex} opacity={0.7} />
      <path
        d={linePath}
        fill="none"
        stroke={style.strokeHex}
        strokeWidth={1.75}
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function SparkTooltip({
  active,
  payload,
  unit,
}: {
  active?: boolean;
  payload?: { value?: unknown; payload?: { pointLabel?: string } }[];
  unit: "table" | "aws_account" | "forwarder";
}) {
  if (!active || !payload || !payload.length) return null;
  const v = typeof payload[0]?.value === "number" ? payload[0].value : 0;
  const lbl = payload[0]?.payload?.pointLabel ?? "";
  const formatted =
    unit === "forwarder" ? `${v.toFixed(0)} beats/h` : formatDailyMb(v);
  return (
    <div className="rounded-md border border-gray-200 bg-gray-900 px-2 py-1 text-[11px] text-white shadow-sm">
      {lbl ? `${lbl}: ` : ""}
      <strong>{formatted}</strong>
    </div>
  );
}

function ConnectorSparkline({
  conn,
  idKey,
}: {
  conn: ConnectorHealthItem;
  idKey: string;
}) {
  const srcType = normalizeSourceType(conn);
  const values = conn.hourly_mb_sparkline ?? [];
  const style = STATUS_STYLE[conn.status] ?? STATUS_STYLE.healthy;

  const chartData = useMemo(() => {
    const len = values.length;
    return values.map((v, idx) => ({
      idx,
      pointLabel: srcType === "forwarder" ? `-${len - idx}h` : `Day -${len - 1 - idx}`,
      val: typeof v === "number" && Number.isFinite(v) ? v : 0,
    }));
  }, [srcType, values]);

  if (chartData.length === 0) {
    if (srcType === "aws_account") {
      const ev = conn.events_7d ?? 0;
      return (
        <div className="flex h-14 flex-col justify-center rounded-lg bg-white/80 px-3 py-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-[11px] text-gray-500">7-Day CloudTrail Volume</span>
            <span className="font-mono font-semibold text-gray-800">{ev.toLocaleString()} events</span>
          </div>
          <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-emerald-100">
            <div className="h-full rounded-full bg-emerald-500" style={{ width: ev > 0 ? "100%" : "8%" }} />
          </div>
        </div>
      );
    }
    const hb48 = conn.heartbeats_48h ?? 0;
    const actH = conn.active_hours_48h ?? 0;
    return (
      <div className="flex h-14 items-center justify-between rounded-lg bg-white/80 px-3 text-xs text-gray-600">
        <span>48h Heartbeat Continuity</span>
        <span className="font-mono font-semibold text-gray-800">
          {hb48 > 0 ? `${hb48.toLocaleString()} beats · ${actH}/48h active` : "Steady-state agent"}
        </span>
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
          <Tooltip content={<SparkTooltip unit={srcType} />} />
          <Area
            type="monotone"
            dataKey="val"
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
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>("all");
  const [sortBy, setSortBy] = useState<SortBy>("priority");
  const [viewModePref, setViewModePref] = useState<ViewModePref>("auto");
  const [pageSize, setPageSize] = useState<number>(25);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [expandedRowKey, setExpandedRowKey] = useState<string | null>(null);
  const [expandedSilentAlerts, setExpandedSilentAlerts] = useState<Record<string, boolean>>({});
  const [showAllSilentAlerts, setShowAllSilentAlerts] = useState<boolean>(false);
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
    return def?.id ?? (workspacesQ.isSuccess ? "" : workspaceId);
  }, [workspaceId, workspaces, workspacesQ.isSuccess]);

  const wsParam = effectiveWorkspaceId || undefined;

  const latestQ = useQuery({
    queryKey: ["connectorHealthLatest", wsParam ?? "default"],
    queryFn: () => api.connectorHealthLatest(wsParam),
    staleTime: 30_000,
    retry: false,
  });

  const controlPlaneQ = useQuery({
    queryKey: ["connectorHealthControlPlane", wsParam ?? "default"],
    queryFn: () => api.connectorHealthControlPlane(wsParam, 7),
    staleTime: 45_000,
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

  const categoryCounts = useMemo(() => {
    const list = run?.connectors ?? [];
    let table = 0;
    let aws_account = 0;
    let forwarder = 0;
    for (const c of list) {
      const st = normalizeSourceType(c);
      if (st === "aws_account") aws_account++;
      else if (st === "forwarder") forwarder++;
      else table++;
    }
    return { all: list.length, table, aws_account, forwarder };
  }, [run?.connectors]);

  const categoryScopedList = useMemo(() => {
    const list = run?.connectors ?? [];
    if (categoryFilter === "all") return list;
    return list.filter((c) => normalizeSourceType(c) === categoryFilter);
  }, [categoryFilter, run?.connectors]);

  const statusCountsInCategory = useMemo(() => {
    let silent = 0;
    let degraded = 0;
    let healthy = 0;
    for (const c of categoryScopedList) {
      if (c.status === "silent") silent++;
      else if (c.status === "degraded") degraded++;
      else healthy++;
    }
    return {
      all: categoryScopedList.length,
      issues: silent + degraded,
      silent,
      degraded,
      healthy,
    };
  }, [categoryScopedList]);

  const maxAwsEvents = useMemo(() => {
    let maxEv = 0;
    for (const c of run?.connectors ?? []) {
      if (normalizeSourceType(c) === "aws_account" && (c.events_7d ?? 0) > maxEv) {
        maxEv = c.events_7d ?? 0;
      }
    }
    return Math.max(maxEv, 1);
  }, [run?.connectors]);

  const filteredConnectors = useMemo((): ConnectorHealthItem[] => {
    const q = searchTerm.trim().toLowerCase();
    const statusOrder: Record<string, number> = { silent: 0, degraded: 1, healthy: 2 };
    const typeOrder: Record<string, number> = { table: 0, aws_account: 1, forwarder: 2 };

    return [...categoryScopedList]
      .filter((c) => {
        if (statusFilter === "issues") {
          if (c.status !== "silent" && c.status !== "degraded") return false;
        } else if (statusFilter !== "all" && c.status !== statusFilter) {
          return false;
        }
        if (!q) return true;
        return (
          c.name.toLowerCase().includes(q) ||
          c.table_name.toLowerCase().includes(q) ||
          (c.os_type ?? "").toLowerCase().includes(q) ||
          (c.category ?? "").toLowerCase().includes(q) ||
          (c.computer_ip ?? "").toLowerCase().includes(q) ||
          (c.detail ?? "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        if (sortBy === "stale") {
          return (b.hours_silent ?? 0) - (a.hours_silent ?? 0);
        }
        if (sortBy === "volume") {
          return getConnectorVolumeRank(b) - getConnectorVolumeRank(a);
        }
        if (sortBy === "name") {
          return a.name.localeCompare(b.name);
        }
        const stDiff = (statusOrder[a.status] ?? 9) - (statusOrder[b.status] ?? 9);
        if (stDiff !== 0) return stDiff;
        if (a.status !== "healthy") {
          return (b.hours_silent ?? 0) - (a.hours_silent ?? 0);
        }
        const tpDiff = (typeOrder[normalizeSourceType(a)] ?? 9) - (typeOrder[normalizeSourceType(b)] ?? 9);
        if (tpDiff !== 0) return tpDiff;
        return getConnectorVolumeRank(b) - getConnectorVolumeRank(a);
      });
  }, [categoryScopedList, searchTerm, sortBy, statusFilter]);

  useEffect(() => {
    setCurrentPage(1);
    setExpandedRowKey(null);
  }, [statusFilter, categoryFilter, searchTerm, sortBy, pageSize, effectiveWorkspaceId]);

  const effectiveViewMode: "table" | "cards" =
    viewModePref === "auto"
      ? filteredConnectors.length > 18
        ? "table"
        : "cards"
      : viewModePref;

  const effectiveLimit = effectiveViewMode === "cards" ? Math.min(pageSize, 18) : pageSize;
  const totalPages = Math.max(1, Math.ceil(filteredConnectors.length / effectiveLimit));
  const safePage = Math.min(currentPage, totalPages);
  const pageStartIdx = (safePage - 1) * effectiveLimit;
  const pagedConnectors = useMemo(
    () => filteredConnectors.slice(pageStartIdx, pageStartIdx + effectiveLimit),
    [effectiveLimit, filteredConnectors, pageStartIdx],
  );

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
            onClick={() => {
              setCategoryFilter("all");
              setStatusFilter((p) => (p === "silent" ? "all" : "silent"));
            }}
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
            <div className="mt-1.5 text-2xl font-bold tabular-nums text-rose-700">
              {run ? run.silent_count : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-500">Drop-to-zero flatlines detected</div>
          </button>

          <button
            type="button"
            onClick={() => {
              setCategoryFilter("all");
              setStatusFilter((p) => (p === "degraded" ? "all" : "degraded"));
            }}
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
            <div className="mt-1.5 text-2xl font-bold tabular-nums text-amber-700">
              {run ? run.degraded_count : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-500">Heartbeat or ingestion delay</div>
          </button>

          <button
            type="button"
            onClick={() => {
              setCategoryFilter("all");
              setStatusFilter((p) => (p === "healthy" ? "all" : "healthy"));
            }}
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
            <div className="mt-1.5 text-2xl font-bold tabular-nums text-emerald-700">
              {run ? run.healthy_count : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-500">Within seasonal baseline</div>
          </button>

          <button
            type="button"
            onClick={() => {
              setCategoryFilter("all");
              setStatusFilter("all");
            }}
            className={`rounded-xl border p-4 text-left shadow-xs transition ${
              statusFilter === "all" && categoryFilter === "all"
                ? "border-slate-400 bg-slate-50/70"
                : "bg-white hover:border-gray-300"
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-gray-600">Total Monitored Feeds</span>
              <span>📡</span>
            </div>
            <div className="mt-1.5 text-2xl font-bold tabular-nums text-gray-900">
              {run ? run.connectors.length : "—"}
            </div>
            <div className="mt-0.5 text-[11px] text-gray-500">
              {run
                ? `${categoryCounts.table} tables · ${categoryCounts.aws_account} cloud · ${categoryCounts.forwarder} agents`
                : "Cloud, Defender, AMA & Syslog"}
            </div>
          </button>
        </div>

        {/* Compact / Collapsible Silent Source Alert Banners */}
        {run && run.silent_sources && run.silent_sources.length > 0 && (() => {
          const totalSilents = run.silent_sources.length;
          const defaultExpanded = totalSilents <= 2;
          const visibleSilents = showAllSilentAlerts ? run.silent_sources : run.silent_sources.slice(0, 4);
          return (
            <div className="rounded-2xl border border-rose-300 bg-rose-50/60 p-4 shadow-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-rose-800">
                  <span className="h-2 w-2 animate-pulse rounded-full bg-rose-600" />
                  <span>Active Silent Log Source Alerts ({totalSilents})</span>
                </div>
                {totalSilents > 4 && (
                  <button
                    type="button"
                    onClick={() => setShowAllSilentAlerts((v) => !v)}
                    className="rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-rose-800 hover:bg-rose-50"
                  >
                    {showAllSilentAlerts ? "Show Top 4" : `Show All ${totalSilents} Alerts`}
                  </button>
                )}
              </div>

              <div className="mt-3 space-y-2.5">
                {visibleSilents.map((src, idx) => {
                  const key = `${src.source_name}-${idx}`;
                  const isOpen = expandedSilentAlerts[key] ?? defaultExpanded;
                  return (
                    <div
                      key={key}
                      className="rounded-xl border border-rose-200 bg-white p-3.5 shadow-2xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex min-w-0 flex-wrap items-center gap-2">
                          <span className="rounded-md bg-rose-600 px-2 py-0.5 text-[11px] font-bold uppercase text-white">
                            🚨 Flatlined {src.hours_silent}h
                          </span>
                          <span className="text-sm font-bold text-rose-950">{src.source_name}</span>
                          {src.table_name && src.table_name !== src.source_name && (
                            <span className="rounded-md border border-rose-200 bg-rose-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-900">
                              {src.table_name}
                            </span>
                          )}
                          <span className="text-xs text-gray-500">
                            · Last seen{" "}
                            <strong className="text-gray-700">
                              {/^\d{4}-\d{2}-\d{2}$/.test(src.last_seen_utc)
                                ? src.last_seen_utc
                                : formatTimestamp(src.last_seen_utc) || src.last_seen_utc || "—"}
                            </strong>
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                          {canChat && (
                            <button
                              type="button"
                              onClick={() => diagnoseSilentSource(src)}
                              className="rounded-lg bg-rose-700 px-2.5 py-1 text-xs font-semibold text-white hover:bg-rose-800"
                            >
                              💬 Diagnose in Chat
                            </button>
                          )}
                          <CopyButton
                            content={src.recommended_fix}
                            label="Copy Fix"
                            className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-xs font-medium text-rose-900 hover:bg-rose-50"
                          />
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedSilentAlerts((prev) => ({ ...prev, [key]: !isOpen }))
                            }
                            className="rounded-lg border border-gray-200 bg-gray-50 px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-100"
                          >
                            {isOpen ? "Hide ▴" : "Remediation ▾"}
                          </button>
                        </div>
                      </div>

                      {isOpen && (
                        <div className="mt-3 grid grid-cols-1 gap-2.5 border-t border-rose-100 pt-2.5 md:grid-cols-2">
                          <div className="rounded-lg border border-rose-100 bg-rose-50/40 p-2.5 text-xs">
                            <div className="text-[10px] font-semibold uppercase tracking-wide text-rose-800">
                              Probable Root Cause
                            </div>
                            <p className="mt-1 leading-relaxed text-gray-800">{src.probable_cause}</p>
                          </div>
                          <div className="rounded-lg border border-emerald-200 bg-emerald-50/40 p-2.5 text-xs">
                            <div className="text-[10px] font-semibold uppercase tracking-wide text-emerald-800">
                              Recommended Remediation
                            </div>
                            <p className="mt-1 leading-relaxed text-gray-800">
                              {renderInlineCodeText(src.recommended_fix)}
                            </p>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })()}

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
          <div className="space-y-3">
            {/* Category Tabs + Filter/Sort/View Toolbar */}
            <div className="rounded-2xl border bg-white p-3.5 shadow-xs space-y-3">
              {/* Row 1: Source-Type Category Tabs + View Switcher */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-100 pb-3">
                <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Feed source categories">
                  {(
                    [
                      ["all", "All Feeds", "📡", categoryCounts.all],
                      ["table", "Log Tables", "📊", categoryCounts.table],
                      ["aws_account", "Cloud & Sub-Feeds", "☁️", categoryCounts.aws_account],
                      ["forwarder", "Forwarder Agents", "🖥️", categoryCounts.forwarder],
                    ] as [CategoryFilter, string, string, number][]
                  ).map(([catId, label, icon, count]) => {
                    if (catId !== "all" && count === 0) return null;
                    const active = categoryFilter === catId;
                    return (
                      <button
                        key={catId}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setCategoryFilter(catId)}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                          active
                            ? "border-brand bg-brand/10 text-brand"
                            : "border-gray-200 bg-white text-gray-700 hover:bg-gray-50"
                        }`}
                      >
                        <span aria-hidden>{icon}</span>
                        <span>{label}</span>
                        <span
                          className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                            active ? "bg-brand text-white" : "bg-gray-100 text-gray-600"
                          }`}
                        >
                          {count}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {/* View Mode Toggle + Page Size */}
                <div className="flex flex-wrap items-center gap-2">
                  <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => setViewModePref("table")}
                      className={`rounded-md px-2.5 py-1 font-medium transition ${
                        effectiveViewMode === "table"
                          ? "bg-white text-gray-900 shadow-2xs"
                          : "text-gray-600 hover:text-gray-900"
                      }`}
                    >
                      ☰ Table
                    </button>
                    <button
                      type="button"
                      onClick={() => setViewModePref("cards")}
                      className={`rounded-md px-2.5 py-1 font-medium transition ${
                        effectiveViewMode === "cards"
                          ? "bg-white text-gray-900 shadow-2xs"
                          : "text-gray-600 hover:text-gray-900"
                      }`}
                    >
                      ⊞ Cards
                    </button>
                  </div>
                </div>
              </div>

              {/* Row 2: Status Filter Pills + Sort + Search */}
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  {(
                    [
                      ["all", "All", statusCountsInCategory.all],
                      ...(statusCountsInCategory.issues > 0
                        ? ([["issues", "⚠ Issues Only", statusCountsInCategory.issues]] as [HealthFilter, string, number][])
                        : []),
                      ["silent", "Silent", statusCountsInCategory.silent],
                      ["degraded", "Degraded", statusCountsInCategory.degraded],
                      ["healthy", "Healthy", statusCountsInCategory.healthy],
                    ] as [HealthFilter, string, number][]
                  ).map(([id, label, count]) => {
                    const active = statusFilter === id;
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => setStatusFilter(id)}
                        className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition ${
                          active
                            ? "border-gray-900 bg-gray-900 text-white"
                            : "border-gray-200 bg-gray-50 text-gray-700 hover:bg-gray-100"
                        }`}
                      >
                        <span>{label}</span>
                        <span
                          className={`rounded-full px-1.5 py-0.2 font-mono text-[10px] ${
                            active ? "bg-white/20 text-white" : "bg-white text-gray-600"
                          }`}
                        >
                          {count}
                        </span>
                      </button>
                    );
                  })}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Sort feeds by"
                    value={sortBy}
                    onChange={(e) => setSortBy(e.target.value as SortBy)}
                    className="rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs text-gray-700 focus:border-brand focus:outline-hidden"
                  >
                    <option value="priority">Sort: Priority (Issues First)</option>
                    <option value="stale">Sort: Most Stale (Lag ↓)</option>
                    <option value="volume">Sort: Throughput / Volume ↓</option>
                    <option value="name">Sort: Name (A → Z)</option>
                  </select>

                  <div className="relative">
                    <input
                      value={searchTerm}
                      onChange={(e) => setSearchTerm(e.target.value)}
                      placeholder="Search feed, table, host, account…"
                      className="w-60 rounded-lg border border-gray-300 bg-white py-1.5 pr-7 pl-3 text-xs focus:border-brand focus:outline-hidden"
                    />
                    {searchTerm && (
                      <button
                        type="button"
                        aria-label="Clear search"
                        onClick={() => setSearchTerm("")}
                        className="absolute top-1/2 right-2 -translate-y-1/2 text-xs text-gray-400 hover:text-gray-700"
                      >
                        ✕
                      </button>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {filteredConnectors.length === 0 ? (
              <div className="rounded-xl border border-dashed bg-white p-8 text-center text-xs text-gray-500">
                <p>No monitored feeds match the current filters.</p>
                {(statusFilter !== "all" || categoryFilter !== "all" || searchTerm) && (
                  <button
                    type="button"
                    onClick={() => {
                      setStatusFilter("all");
                      setCategoryFilter("all");
                      setSearchTerm("");
                    }}
                    className="mt-2 rounded-lg border border-gray-300 bg-white px-3 py-1 text-xs font-semibold text-gray-700 hover:bg-gray-50"
                  >
                    Reset Filters
                  </button>
                )}
              </div>
            ) : effectiveViewMode === "table" ? (
              /* ==================== COMPACT HIGH-SCALE TABLE VIEW ==================== */
              <div className="overflow-hidden rounded-2xl border border-gray-200 bg-white shadow-xs">
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead className="border-b border-gray-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wider text-slate-600">
                      <tr>
                        <th className="px-3.5 py-2.5">Status</th>
                        <th className="px-3.5 py-2.5">Feed / Source</th>
                        <th className="hidden px-3 py-2.5 md:table-cell">Type</th>
                        <th className="px-3.5 py-2.5">Throughput / Volume</th>
                        <th className="hidden px-3 py-2.5 sm:table-cell">Trend</th>
                        <th className="px-3.5 py-2.5">Freshness</th>
                        <th className="px-3.5 py-2.5 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-100">
                      {pagedConnectors.map((conn, idx) => {
                        const rowKey = `${conn.id || conn.name}-${conn.table_name}-${pageStartIdx + idx}`;
                        const isExpanded = expandedRowKey === rowKey;
                        const style = STATUS_STYLE[conn.status] ?? STATUS_STYLE.healthy;
                        const srcType = normalizeSourceType(conn);
                        const metric = formatThroughputMetric(conn);
                        const spark = conn.hourly_mb_sparkline ?? [];
                        const rawSt = (conn.source_type || "").toLowerCase();
                        const typeBadge =
                          rawSt === "azure_subscription"
                            ? { icon: "☁️", text: "Azure Sub" }
                            : rawSt === "m365_workload"
                              ? { icon: "📧", text: "M365 Workload" }
                              : rawSt === "cef_vendor"
                                ? { icon: "🛡️", text: "CEF Vendor" }
                                : srcType === "aws_account"
                                  ? { icon: "☁️", text: "AWS Account" }
                                  : srcType === "forwarder"
                                    ? { icon: "🖥️", text: conn.os_type ? `${conn.os_type} Agent` : "Forwarder" }
                                    : { icon: "📊", text: conn.plan && conn.plan !== "Analytics" ? `${conn.plan} Table` : "Log Table" };

                        return (
                          <Fragment key={rowKey}>
                            <tr
                              onClick={() => setExpandedRowKey((p) => (p === rowKey ? null : rowKey))}
                              className={`cursor-pointer transition ${style.rowBgCls}`}
                            >
                              <td className="whitespace-nowrap px-3.5 py-2.5">
                                <span
                                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${style.badgeCls}`}
                                >
                                  <span className={`h-1.5 w-1.5 rounded-full ${style.dotCls}`} />
                                  <span>{style.label}</span>
                                </span>
                              </td>

                              <td className="max-w-[300px] px-3.5 py-2.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="truncate font-semibold text-gray-900" title={conn.name}>
                                    {conn.name}
                                  </span>
                                  {conn.table_name && conn.table_name !== conn.name && (
                                    <span className="rounded border border-gray-200 bg-gray-50 px-1.5 py-0.2 font-mono text-[10px] text-gray-600">
                                      {conn.table_name}
                                    </span>
                                  )}
                                </div>
                                {(conn.computer_ip || (conn.status !== "healthy" && conn.probable_cause)) && (
                                  <div className="mt-0.5 truncate text-[11px] text-gray-500">
                                    {conn.computer_ip ? `${conn.computer_ip} · ` : ""}
                                    {conn.status !== "healthy" ? conn.probable_cause || conn.detail : ""}
                                  </div>
                                )}
                              </td>

                              <td className="hidden whitespace-nowrap px-3 py-2.5 text-gray-600 md:table-cell">
                                <span className="inline-flex items-center gap-1 rounded-md bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700">
                                  <span aria-hidden>{typeBadge.icon}</span>
                                  <span>{typeBadge.text}</span>
                                </span>
                              </td>

                              <td className="whitespace-nowrap px-3.5 py-2.5">
                                <div className="font-mono font-semibold text-gray-900">{metric.primary}</div>
                                <div className="text-[10px] text-gray-500">{metric.secondary}</div>
                              </td>

                              <td className="hidden whitespace-nowrap px-3 py-2.5 sm:table-cell">
                                {spark.length >= 2 ? (
                                  <MiniSvgSparkline values={spark} status={conn.status} />
                                ) : srcType === "aws_account" && (conn.events_7d ?? 0) > 0 ? (
                                  <div className="w-24">
                                    <div className="h-2 w-full overflow-hidden rounded-full bg-emerald-100">
                                      <div
                                        className="h-full rounded-full bg-emerald-500"
                                        style={{
                                          width: `${Math.max(8, Math.round(((conn.events_7d ?? 0) / maxAwsEvents) * 100))}%`,
                                        }}
                                      />
                                    </div>
                                    <div className="mt-0.5 font-mono text-[9px] text-gray-400">7d share</div>
                                  </div>
                                ) : (
                                  <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700">
                                    {conn.active_hours_48h ? `${conn.active_hours_48h}/48h steady` : "Active"}
                                  </span>
                                )}
                              </td>

                              <td className="whitespace-nowrap px-3.5 py-2.5">
                                <div className="font-medium text-gray-800">{formatLastSeenDisplay(conn)}</div>
                                <div className="font-mono text-[10px]">
                                  {conn.status === "silent" ? (
                                    <span className="font-bold text-rose-700">
                                      Silent {(conn.hours_silent ?? 0).toFixed(1)}h
                                    </span>
                                  ) : conn.status === "degraded" ? (
                                    <span className="font-semibold text-amber-700">
                                      Lag {(conn.hours_silent ?? 0).toFixed(1)}h
                                    </span>
                                  ) : srcType === "table" ? (
                                    <span className="text-gray-400">z={(conn.anomaly_score ?? 0).toFixed(2)}</span>
                                  ) : null}
                                </div>
                              </td>

                              <td
                                className="whitespace-nowrap px-3.5 py-2.5 text-right"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <div className="inline-flex items-center gap-1.5">
                                  {canChat && conn.status !== "healthy" && (
                                    <button
                                      type="button"
                                      onClick={() =>
                                        runHealthHunt(
                                          `Diagnose ${conn.status} Sentinel feed "${conn.name}" (table ${conn.table_name}, lag ${conn.hours_silent}h). ${conn.probable_cause || conn.detail}`,
                                        )
                                      }
                                      className="rounded-md border border-brand/30 bg-brand/5 px-2 py-1 text-[11px] font-semibold text-brand hover:bg-brand/10"
                                    >
                                      💬 Diagnose
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    onClick={() => setExpandedRowKey((p) => (p === rowKey ? null : rowKey))}
                                    className="rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                                  >
                                    {isExpanded ? "Close ▴" : "Inspect ▾"}
                                  </button>
                                </div>
                              </td>
                            </tr>

                            {isExpanded && (
                              <tr className="bg-slate-50/90">
                                <td colSpan={7} className="px-4 py-3.5">
                                  <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
                                    <div className="rounded-xl border border-gray-200 bg-white p-3 lg:col-span-5">
                                      <div className="mb-1 flex items-center justify-between text-[11px] font-medium text-gray-600">
                                        <span>{metric.chartTitle}</span>
                                        <span className="font-mono text-gray-800">{metric.nowPeakLabel}</span>
                                      </div>
                                      <ConnectorSparkline conn={conn} idKey={`exp-${rowKey}`} />
                                    </div>

                                    <div className="flex flex-col justify-between rounded-xl border border-gray-200 bg-white p-3 text-xs lg:col-span-7">
                                      <div className="space-y-2">
                                        <div className="flex flex-wrap items-center justify-between gap-2">
                                          <span className="font-semibold text-gray-900">
                                            Diagnostic Summary · <code className="font-mono">{conn.table_name}</code>
                                          </span>
                                          {conn.last_seen_utc && (
                                            <span className="font-mono text-[11px] text-gray-500">
                                              UTC: {formatTimestamp(conn.last_seen_utc) || conn.last_seen_utc}
                                            </span>
                                          )}
                                        </div>
                                        <p className="leading-relaxed text-gray-700">
                                          {conn.probable_cause || conn.detail || "Telemetry stream operating within normal parameters."}
                                        </p>
                                        {conn.recommended_fix && (
                                          <div className="rounded-lg border border-emerald-200 bg-emerald-50/50 p-2.5">
                                            <div className="text-[10px] font-semibold uppercase tracking-wide text-emerald-800">
                                              Recommended Remediation
                                            </div>
                                            <p className="mt-0.5 leading-relaxed text-gray-800">
                                              {renderInlineCodeText(conn.recommended_fix)}
                                            </p>
                                          </div>
                                        )}
                                      </div>

                                      <div className="mt-3 flex flex-wrap items-center justify-end gap-2 border-t border-gray-100 pt-2">
                                        {conn.recommended_fix && (
                                          <CopyButton
                                            content={conn.recommended_fix}
                                            label="Copy Remediation"
                                            className="inline-flex items-center gap-1 rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                                          />
                                        )}
                                        {canChat && (
                                          <button
                                            type="button"
                                            onClick={() =>
                                              runHealthHunt(
                                                `Inspect Microsoft Sentinel feed "${conn.name}" (table ${conn.table_name}, status ${conn.status}, lag ${conn.hours_silent}h) and verify recent ingestion events.`,
                                              )
                                            }
                                            className="rounded-lg bg-brand px-3 py-1 text-[11px] font-semibold text-white hover:bg-brand/90"
                                          >
                                            💬 Investigate in Hunt Chat
                                          </button>
                                        )}
                                      </div>
                                    </div>
                                  </div>
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : (
              /* ==================== PAGINATED SPARKLINE CARDS VIEW ==================== */
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
                {pagedConnectors.map((conn, idx) => {
                  const style = STATUS_STYLE[conn.status] ?? STATUS_STYLE.healthy;
                  const metric = formatThroughputMetric(conn);

                  return (
                    <div
                      key={`${conn.name}-${conn.table_name}-${pageStartIdx + idx}`}
                      className={`flex flex-col justify-between rounded-2xl border bg-white p-4 shadow-xs transition ${style.cardBorderCls}`}
                    >
                      <div>
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="truncate text-sm font-semibold text-gray-900" title={conn.name}>
                              {conn.name}
                            </div>
                            <div className="mt-1 flex flex-wrap items-center gap-1.5">
                              <span className="inline-block rounded-md border border-gray-200 bg-gray-50 px-2 py-0.5 font-mono text-[11px] text-gray-700">
                                {conn.table_name}
                              </span>
                              <span className="font-mono text-[11px] font-semibold text-gray-700">
                                {metric.primary}
                              </span>
                            </div>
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
                            <span>{metric.chartTitle}</span>
                            <span className="font-mono text-gray-700">{metric.nowPeakLabel}</span>
                          </div>
                          <ConnectorSparkline
                            conn={conn}
                            idKey={`${conn.table_name}-${pageStartIdx + idx}`}
                          />
                        </div>

                        {conn.detail && (
                          <p
                            className="mt-2.5 line-clamp-2 text-xs leading-relaxed text-gray-600"
                            title={conn.detail}
                          >
                            {conn.detail}
                          </p>
                        )}
                      </div>

                      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-2.5 text-[11px] text-gray-500">
                        <span>
                          Last seen:{" "}
                          <strong className="text-gray-700">{formatLastSeenDisplay(conn)}</strong>
                        </span>
                        <span className="font-mono">
                          {conn.status === "silent" ? (
                            <strong className="text-rose-700">
                              Silent {(conn.hours_silent ?? 0).toFixed(1)}h
                            </strong>
                          ) : conn.status === "degraded" ? (
                            <strong className="text-amber-700">
                              Lagging {(conn.hours_silent ?? 0).toFixed(1)}h
                            </strong>
                          ) : normalizeSourceType(conn) === "table" ? (
                            <span>Anomaly {(conn.anomaly_score ?? 0).toFixed(2)}</span>
                          ) : (
                            <span className="text-emerald-700">{metric.secondary}</span>
                          )}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Pagination Footer */}
            {filteredConnectors.length > effectiveLimit && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-gray-200 bg-white px-4 py-2.5 text-xs text-gray-600 shadow-2xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span>
                    Showing{" "}
                    <strong className="font-semibold text-gray-900">
                      {pageStartIdx + 1}–{Math.min(filteredConnectors.length, pageStartIdx + effectiveLimit)}
                    </strong>{" "}
                    of <strong className="font-semibold text-gray-900">{filteredConnectors.length}</strong> feeds
                  </span>
                  {effectiveViewMode === "table" && (
                    <select
                      aria-label="Rows per page"
                      value={pageSize}
                      onChange={(e) => setPageSize(Number(e.target.value))}
                      className="rounded-md border border-gray-300 bg-white px-2 py-1 text-xs text-gray-700"
                    >
                      <option value={25}>25 / page</option>
                      <option value={50}>50 / page</option>
                      <option value={100}>100 / page</option>
                    </select>
                  )}
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                    className="rounded-lg border border-gray-200 bg-white px-2.5 py-1 font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-40"
                  >
                    ← Prev
                  </button>
                  <span className="px-2 font-mono text-[11px] text-gray-600">
                    Page <strong>{safePage}</strong> / {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                    className="rounded-lg border border-gray-200 bg-white px-2.5 py-1 font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-40"
                  >
                    Next →
                  </button>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Control-Plane Health & Drift Radar (SentinelHealth + SentinelAudit) */}
        {controlPlaneQ.data && (
          <section className="mt-6 space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-slate-900">
                  🩺 SIEM Control-Plane Health &amp; Audit Radar (<code className="font-mono">SentinelHealth</code> &amp; <code className="font-mono">SentinelAudit</code>)
                </h2>
                <p className="text-xs text-slate-500">
                  Surfaces silent Scheduled/NRT rule execution failures, TAXII/CCP data-fetch errors, broken Playbook triggers, and rule disablement drift over the last 7–14 days.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded-full bg-rose-100 px-2.5 py-0.5 font-semibold text-rose-800">
                  {controlPlaneQ.data.hard_failure_events} Hard Failure Events
                </span>
                <span className="rounded-full bg-amber-100 px-2.5 py-0.5 font-semibold text-amber-900">
                  {controlPlaneQ.data.failing_rules_count} Failing Rules · {controlPlaneQ.data.failing_connectors_count} Failing Connectors
                </span>
              </div>
            </div>

            {controlPlaneQ.data.failures.length > 0 && (
              <div className="overflow-x-auto rounded-xl border border-slate-200">
                <table className="min-w-full divide-y divide-slate-200 text-xs">
                  <thead className="bg-slate-50 text-left font-semibold text-slate-600">
                    <tr>
                      <th className="px-3 py-2">Resource &amp; Operation</th>
                      <th className="px-3 py-2">Status &amp; Count</th>
                      <th className="px-3 py-2">Sample Reason &amp; Recommended Fix</th>
                      <th className="px-3 py-2 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {controlPlaneQ.data.failures.slice(0, 15).map((f, idx) => (
                      <tr key={`${f.resource_name}-${idx}`} className="hover:bg-slate-50/70">
                        <td className="px-3 py-2.5">
                          <div className="font-semibold text-slate-900">{f.resource_name}</div>
                          <div className="text-[11px] text-slate-500">
                            {f.operation_name} · {f.resource_kind}
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={`inline-block rounded-full px-2 py-0.5 text-[11px] font-bold ${
                              f.status.toLowerCase() === "failure"
                                ? "bg-rose-100 text-rose-800"
                                : "bg-amber-100 text-amber-900"
                            }`}
                          >
                            {f.status} ({f.failure_count}×)
                          </span>
                        </td>
                        <td className="px-3 py-2.5">
                          <div className="text-slate-800">{f.sample_reason}</div>
                          <div className="mt-0.5 text-[11px] text-indigo-700">{f.recommended_action}</div>
                        </td>
                        <td className="px-3 py-2.5 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <CopyButton content={f.drilldown_kql} label="Copy KQL" />
                            {f.operation_name.toLowerCase().includes("analytics rule") && (
                              <Link
                                to={`/rule-studio?prompt=${encodeURIComponent(`Optimize and repair failing Sentinel Analytics Rule: ${f.resource_name}`)}`}
                                className="rounded bg-indigo-50 px-2 py-1 text-[11px] font-semibold text-indigo-700 hover:bg-indigo-100"
                              >
                                Fix in Studio
                              </Link>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {controlPlaneQ.data.audit_events.length > 0 && (
              <div className="space-y-1.5">
                <h3 className="text-xs font-bold uppercase tracking-wide text-slate-500">
                  Recent Control-Plane Configuration Audit (<code className="font-mono">SentinelAudit</code>)
                </h3>
                {controlPlaneQ.data.audit_events.slice(0, 8).map((a, idx) => (
                  <div
                    key={idx}
                    className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${
                      a.rule_disabled_alert
                        ? "border-rose-300 bg-rose-50/50 text-rose-900"
                        : "border-slate-200 bg-slate-50/70 text-slate-700"
                    }`}
                  >
                    <div>
                      <strong>{a.resource_name}</strong> · {a.description || a.operation_name}
                      {a.rule_disabled_alert && (
                        <span className="ml-2 rounded bg-rose-200 px-1.5 py-0.5 text-[10px] font-bold text-rose-900">
                          RULE DISABLED
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">
                      {a.caller} {a.timestamp_utc ? `· ${formatTimestamp(a.timestamp_utc)}` : ""}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}
      </div>
    </div>
  );
}

export default ConnectorHealthPanel;

