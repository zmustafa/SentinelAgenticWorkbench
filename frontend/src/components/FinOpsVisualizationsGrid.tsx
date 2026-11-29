import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Area,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ComposedChart,
  Legend,
  Line,
  Pie,
  PieChart,
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ReferenceLine,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  Treemap,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";
import type {
  FinOpsSnapshotDetail,
  FinOpsTableBreakdownItem,
} from "../api";

export type FinOpsPlanFilter =
  | "all"
  | "analytics"
  | "basic"
  | "auxiliary"
  | "zombies"
  | "active"
  | "hunt_only"
  | "custom_cl";

export type FinOpsVisualLens =
  | "all"
  | "concentration"
  | "mix"
  | "roi"
  | "savings";

const SYSTEM_TABLES = new Set([
  "usage",
  "heartbeat",
  "securityincident",
  "securityalert",
  "watchlist",
  "threatintelindicators",
  "operation",
]);

export function classifyTelemetryDomain(
  tableName: string,
  rawSolution?: string,
): string {
  const t = tableName.toLowerCase();
  const s = (rawSolution || "").toLowerCase();
  if (t.endsWith("_cl")) return "Custom Logs (*_CL)";
  if (
    t.startsWith("device") ||
    t.startsWith("email") ||
    t.startsWith("cloudapp") ||
    t.startsWith("alert")
  ) {
    return "Defender XDR";
  }
  if (
    t.includes("signin") ||
    t.startsWith("aad") ||
    t.includes("identity") ||
    t.includes("auditlogs") ||
    s.includes("behavioranalytics") ||
    t.includes("behavior")
  ) {
    return "Identity & UEBA";
  }
  if (
    t.startsWith("aws") ||
    t.startsWith("gcp") ||
    t.startsWith("azureactivity") ||
    t.startsWith("azurediagnostics") ||
    t.startsWith("officeactivity")
  ) {
    return "Cloud & SaaS";
  }
  if (
    t.includes("commonsecuritylog") ||
    t.includes("azfw") ||
    t.includes("firewall") ||
    t.includes("network") ||
    t.includes("dns") ||
    t.includes("vpc")
  ) {
    return "Network & Firewall";
  }
  if (
    t === "securityevent" ||
    t === "event" ||
    t === "syslog" ||
    t.includes("windows") ||
    t.includes("linux") ||
    s.includes("antimalware") ||
    s.includes("update")
  ) {
    return "Host & OS Events";
  }
  if (
    s.includes("container") ||
    s.includes("vm") ||
    s.includes("servicemap") ||
    t === "perf" ||
    t.includes("insights") ||
    t.includes("kube")
  ) {
    return "Infra & Containers";
  }
  return "SecOps & Platform";
}

function formatUsd(val: number | undefined | null): string {
  if (typeof val !== "number" || !Number.isFinite(val)) return "$0";
  return `$${val.toLocaleString(undefined, {
    minimumFractionDigits: val < 100 && val % 1 !== 0 ? 2 : 0,
    maximumFractionDigits: val < 100 ? 2 : 0,
  })}`;
}

function formatCompactUsd(val: number): string {
  if (!Number.isFinite(val)) return "$0";
  const abs = Math.abs(val);
  const sign = val < 0 ? "-" : "";
  if (abs >= 1_000_000) return `${sign}$${(abs / 1_000_000).toFixed(1)}M`;
  if (abs >= 1_000) return `${sign}$${(abs / 1_000).toFixed(abs >= 10_000 ? 0 : 1)}k`;
  return `${sign}$${Math.round(abs)}`;
}

function shortTableLabel(name: string, maxLen = 24): string {
  if (name.length <= maxLen) return name;
  return `${name.slice(0, maxLen - 1)}…`;
}

function planColor(row: {
  plan?: string;
  is_zombie?: boolean;
  isLongTail?: boolean;
}): string {
  if (row.isLongTail) return "#64748b";
  if (row.is_zombie) return "#f59e0b";
  const p = (row.plan || "Analytics").toLowerCase();
  if (p.includes("basic")) return "#14b8a6";
  if (p.includes("aux")) return "#94a3b8";
  return "#4f46e5";
}

function planBadgeCls(plan: string): string {
  const p = (plan || "Analytics").toLowerCase();
  if (p.includes("basic")) return "border-teal-200 bg-teal-50 text-teal-800";
  if (p.includes("aux")) return "border-slate-200 bg-slate-100 text-slate-700";
  return "border-indigo-200 bg-indigo-50 text-indigo-800";
}

interface RankedBarRow extends FinOpsTableBreakdownItem {
  isLongTail?: boolean;
  tailCount?: number;
  switchSavingsUsd: number;
  domain: string;
  rulesCount: number;
  huntsCount: number;
  workbooksCount: number;
}

interface CustomTreemapContentProps {
  x?: number;
  y?: number;
  width?: number;
  height?: number;
  name?: string;
  monthly_usd?: number;
  daily_gb?: number;
  plan?: string;
  is_zombie?: boolean;
  isLongTail?: boolean;
  tailCount?: number;
  onSelectTable?: (tableName: string, isLongTail?: boolean) => void;
}

function FinOpsTreemapCell(props: CustomTreemapContentProps) {
  const {
    x = 0,
    y = 0,
    width = 0,
    height = 0,
    name = "",
    monthly_usd = 0,
    daily_gb = 0,
    plan = "Analytics",
    is_zombie = false,
    isLongTail = false,
    onSelectTable,
  } = props;

  if (width <= 4 || height <= 4) return null;
  const fill = isLongTail
    ? "#475569"
    : is_zombie
      ? "#d97706"
      : plan.toLowerCase().includes("basic")
        ? "#0d9488"
        : plan.toLowerCase().includes("aux")
          ? "#64748b"
          : "#4338ca";

  const showTitle = width >= 54 && height >= 26;
  const showPrice = width >= 68 && height >= 44;
  const showVolume = width >= 92 && height >= 60;
  const maxChars = Math.max(5, Math.floor((width - 12) / 6.6));
  const displayTitle =
    name.length > maxChars ? `${name.slice(0, Math.max(4, maxChars - 1))}…` : name;

  return (
    <g
      onClick={() => {
        if (name && onSelectTable) onSelectTable(name, isLongTail);
      }}
      style={{ cursor: "pointer" }}
    >
      <rect
        x={x + 1.5}
        y={y + 1.5}
        width={Math.max(0, width - 3)}
        height={Math.max(0, height - 3)}
        rx={6}
        ry={6}
        fill={fill}
        fillOpacity={isLongTail ? 0.88 : 0.92}
        stroke="#ffffff"
        strokeWidth={1.5}
      />
      {showTitle && (
        <text
          x={x + 8}
          y={y + 17}
          fill="#ffffff"
          fontSize={11}
          fontWeight={700}
          fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
        >
          {is_zombie ? `🧟 ${displayTitle}` : displayTitle}
        </text>
      )}
      {showPrice && (
        <text
          x={x + 8}
          y={y + 33}
          fill="#e2e8f0"
          fontSize={11}
          fontWeight={600}
        >
          {formatCompactUsd(monthly_usd)}/mo
        </text>
      )}
      {showVolume && (
        <text x={x + 8} y={y + 48} fill="#cbd5e1" fontSize={10}>
          {daily_gb.toFixed(1)} GB/d · {isLongTail ? "Click to expand" : plan}
        </text>
      )}
    </g>
  );
}

export interface FinOpsVisualizationsGridProps {
  snapshot: FinOpsSnapshotDetail;
  canAuthorRules: boolean;
  onOpenDcrWizard: (tableName: string, reasonHint?: string) => void;
  onAskAgent: (prompt: string) => void;
}

export function FinOpsVisualizationsGrid({
  snapshot,
  canAuthorRules,
  onOpenDcrWizard,
  onAskAgent,
}: FinOpsVisualizationsGridProps) {
  // Global filter & high-scale controls
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [planFilter, setPlanFilter] = useState<FinOpsPlanFilter>("all");
  const [domainFilter, setDomainFilter] = useState<string>("all");
  const [topN, setTopN] = useState<number>(15);
  const [rollupLongTail, setRollupLongTail] = useState<boolean>(true);
  const [visualLens, setVisualLens] = useState<FinOpsVisualLens>("all");

  // Upgraded Chart #1 & #2 local view controls
  const [barMetric, setBarMetric] = useState<"monthly_usd" | "daily_gb" | "switchSavingsUsd">(
    "monthly_usd",
  );
  const [barPage, setBarPage] = useState<number>(1);
  const [treemapMode, setTreemapMode] = useState<"area" | "domain" | "tiles">("area");
  const [tilePage, setTilePage] = useState<number>(1);
  const [spikeOrTierSubView, setSpikeOrTierSubView] = useState<"spikes" | "tier_curve">(
    snapshot.spikes.length > 0 ? "spikes" : "tier_curve",
  );

  // High-scale Table Explorer state
  const [explorerSortKey, setExplorerSortKey] = useState<
    | "monthly_usd"
    | "daily_gb"
    | "total_gb"
    | "referenced_by_count"
    | "switchSavingsUsd"
    | "costPerRef"
    | "table_name"
  >("monthly_usd");
  const [explorerSortDir, setExplorerSortDir] = useState<"asc" | "desc">("desc");
  const [explorerPageSize, setExplorerPageSize] = useState<number>(20);
  const [explorerPage, setExplorerPage] = useState<number>(1);
  const [expandedTable, setExpandedTable] = useState<string | null>(null);

  const enrichedAllTables: RankedBarRow[] = useMemo(() => {
    return [...(snapshot.table_breakdown ?? [])]
      .map((t) => {
        const rulesCount = t.referenced_by_rules?.length ?? 0;
        const huntsCount = t.referenced_by_hunts?.length ?? 0;
        const workbooksCount = t.referenced_by_workbooks?.length ?? 0;
        const isAnalytics = (t.plan || "Analytics").toLowerCase().includes("analytics");
        const basicCost = (t.daily_gb || 0) * 30 * 0.65;
        const switchSavingsUsd = isAnalytics ? Math.max(0, (t.monthly_usd || 0) - basicCost) : 0;
        return {
          ...t,
          domain: classifyTelemetryDomain(t.table_name, t.solution),
          switchSavingsUsd: Math.round(switchSavingsUsd * 100) / 100,
          rulesCount,
          huntsCount,
          workbooksCount,
        };
      })
      .sort((a, b) => b.monthly_usd - a.monthly_usd);
  }, [snapshot.table_breakdown]);

  const availableDomains = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of enrichedAllTables) {
      counts.set(r.domain, (counts.get(r.domain) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [enrichedAllTables]);

  const filterCounts = useMemo(() => {
    let analytics = 0;
    let basic = 0;
    let auxiliary = 0;
    let zombies = 0;
    let active = 0;
    let huntOnly = 0;
    let customCl = 0;
    for (const t of enrichedAllTables) {
      const p = (t.plan || "Analytics").toLowerCase();
      if (p.includes("basic")) basic++;
      else if (p.includes("aux")) auxiliary++;
      else analytics++;
      if (t.is_zombie) zombies++;
      if (t.referenced_by_count > 0) active++;
      if (p.includes("analytics") && t.rulesCount === 0 && t.huntsCount + t.workbooksCount > 0) {
        huntOnly++;
      }
      if (t.table_name.toLowerCase().endsWith("_cl")) customCl++;
    }
    return {
      total: enrichedAllTables.length,
      analytics,
      basic,
      auxiliary,
      zombies,
      active,
      huntOnly,
      customCl,
    };
  }, [enrichedAllTables]);

  const filteredTables = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return enrichedAllTables.filter((t) => {
      if (domainFilter !== "all" && t.domain !== domainFilter) return false;
      const p = (t.plan || "Analytics").toLowerCase();
      if (planFilter === "analytics" && !p.includes("analytics")) return false;
      if (planFilter === "basic" && !p.includes("basic")) return false;
      if (planFilter === "auxiliary" && !p.includes("aux")) return false;
      if (planFilter === "zombies" && !t.is_zombie) return false;
      if (planFilter === "active" && t.referenced_by_count <= 0) return false;
      if (
        planFilter === "hunt_only" &&
        !(p.includes("analytics") && t.rulesCount === 0 && t.huntsCount + t.workbooksCount > 0)
      ) {
        return false;
      }
      if (planFilter === "custom_cl" && !t.table_name.toLowerCase().endsWith("_cl")) return false;
      if (q) {
        const hay = `${t.table_name} ${t.solution || ""} ${t.domain} ${(
          t.referenced_by_rules || []
        ).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [enrichedAllTables, domainFilter, planFilter, searchQuery]);

  // Reset pagination whenever filters change
  const safeResetPages = () => {
    setBarPage(1);
    setTilePage(1);
    setExplorerPage(1);
  };

  // --- Viz 1: Ranked Bar Chart rows (handles 100+ tables cleanly) ---
  const metricSortedTables = useMemo(() => {
    return [...filteredTables].sort((a, b) => (b[barMetric] || 0) - (a[barMetric] || 0));
  }, [filteredTables, barMetric]);

  const barPageSize = topN === 0 ? 25 : topN;
  const totalBarPages = Math.max(1, Math.ceil(metricSortedTables.length / barPageSize));
  const clampedBarPage = Math.min(barPage, totalBarPages);

  const rankedBarData = useMemo(() => {
    if (topN > 0 && rollupLongTail && clampedBarPage === 1 && metricSortedTables.length > topN) {
      const head = metricSortedTables.slice(0, topN);
      const tail = metricSortedTables.slice(topN);
      const tailUsd = tail.reduce((s, r) => s + r.monthly_usd, 0);
      const tailDailyGb = tail.reduce((s, r) => s + r.daily_gb, 0);
      const tailTotalGb = tail.reduce((s, r) => s + r.total_gb, 0);
      const tailSwitch = tail.reduce((s, r) => s + r.switchSavingsUsd, 0);
      const tailRefs = tail.reduce((s, r) => s + r.referenced_by_count, 0);
      const tailRow: RankedBarRow = {
        table_name: `+${tail.length} Long-Tail Tables`,
        plan: "Mixed",
        domain: "Long Tail",
        total_gb: Math.round(tailTotalGb * 10) / 10,
        daily_gb: Math.round(tailDailyGb * 100) / 100,
        monthly_usd: Math.round(tailUsd * 100) / 100,
        referenced_by_count: tailRefs,
        is_zombie: false,
        isLongTail: true,
        tailCount: tail.length,
        switchSavingsUsd: Math.round(tailSwitch * 100) / 100,
        rulesCount: 0,
        huntsCount: 0,
        workbooksCount: 0,
      };
      return [...head, tailRow];
    }
    const start = (clampedBarPage - 1) * barPageSize;
    return metricSortedTables.slice(start, start + barPageSize);
  }, [metricSortedTables, topN, rollupLongTail, clampedBarPage, barPageSize]);

  // --- Viz 2: True 2D Area Treemap & Domain-Grouped Treemap ---
  const treemapData = useMemo(() => {
    const positive = filteredTables.filter((t) => t.monthly_usd > 0 || t.daily_gb > 0);
    if (treemapMode === "domain") {
      const byDom = new Map<
        string,
        { name: string; monthly_usd: number; daily_gb: number; count: number; zombies: number }
      >();
      for (const r of positive) {
        const cur = byDom.get(r.domain) ?? {
          name: r.domain,
          monthly_usd: 0,
          daily_gb: 0,
          count: 0,
          zombies: 0,
        };
        cur.monthly_usd += r.monthly_usd;
        cur.daily_gb += r.daily_gb;
        cur.count += 1;
        if (r.is_zombie) cur.zombies += 1;
        byDom.set(r.domain, cur);
      }
      return Array.from(byDom.values())
        .sort((a, b) => b.monthly_usd - a.monthly_usd)
        .map((d) => ({
          name: `${d.name} (${d.count})`,
          rawDomain: d.name,
          size: Math.max(1, Math.round(d.monthly_usd)),
          monthly_usd: Math.round(d.monthly_usd * 100) / 100,
          daily_gb: Math.round(d.daily_gb * 100) / 100,
          plan: d.zombies > 0 ? `${d.zombies} zombies` : "Domain",
          is_zombie: d.zombies > d.count / 2,
          isLongTail: false,
        }));
    }

    const cap = topN === 0 ? 30 : Math.min(Math.max(topN, 12), 35);
    const head = positive.slice(0, cap);
    const tail = positive.slice(cap);
    const nodes = head.map((t) => ({
      name: t.table_name,
      size: Math.max(1, Math.round(t.monthly_usd || t.daily_gb * 10)),
      monthly_usd: t.monthly_usd,
      daily_gb: t.daily_gb,
      plan: t.plan,
      is_zombie: t.is_zombie,
      isLongTail: false,
    }));
    if (rollupLongTail && tail.length > 0) {
      const tailUsd = tail.reduce((s, r) => s + r.monthly_usd, 0);
      const tailGb = tail.reduce((s, r) => s + r.daily_gb, 0);
      if (tailUsd > 0 || tailGb > 0) {
        nodes.push({
          name: `+${tail.length} Long-Tail Tables`,
          size: Math.max(1, Math.round(tailUsd || tailGb * 10)),
          monthly_usd: Math.round(tailUsd * 100) / 100,
          daily_gb: Math.round(tailGb * 100) / 100,
          plan: `${tail.length} tables`,
          is_zombie: false,
          isLongTail: true,
        });
      }
    }
    return nodes;
  }, [filteredTables, treemapMode, topN, rollupLongTail]);

  const tilesPerPage = 16;
  const totalTilePages = Math.max(1, Math.ceil(filteredTables.length / tilesPerPage));
  const clampedTilePage = Math.min(tilePage, totalTilePages);
  const pagedTiles = useMemo(() => {
    const start = (clampedTilePage - 1) * tilesPerPage;
    return filteredTables.slice(start, start + tilesPerPage);
  }, [filteredTables, clampedTilePage]);

  // --- Viz 3: Cumulative Spend Pareto (80/20 Concentration) ---
  const paretoSummary = useMemo(() => {
    const totalUsd = filteredTables.reduce((s, t) => s + t.monthly_usd, 0) || 1;
    let running = 0;
    let tablesFor80 = 0;
    let reached80 = false;
    const allPoints = filteredTables.map((t, idx) => {
      running += t.monthly_usd;
      const cumPct = Math.min(100, Math.round((running / totalUsd) * 1000) / 10);
      if (!reached80 && cumPct >= 80) {
        tablesFor80 = idx + 1;
        reached80 = true;
      }
      return {
        rank: idx + 1,
        table_name: shortTableLabel(t.table_name, 18),
        full_name: t.table_name,
        monthly_usd: Math.round(t.monthly_usd),
        cum_pct: cumPct,
        is_zombie: t.is_zombie,
      };
    });
    if (!reached80) tablesFor80 = filteredTables.length;
    const limit = Math.min(allPoints.length, Math.max(15, topN || 25));
    const chartPoints = allPoints.slice(0, limit);
    if (allPoints.length > limit) {
      const remUsd = allPoints.slice(limit).reduce((s, p) => s + p.monthly_usd, 0);
      chartPoints.push({
        rank: limit + 1,
        table_name: `+${allPoints.length - limit} Tail`,
        full_name: `Remaining ${allPoints.length - limit} long-tail tables`,
        monthly_usd: Math.round(remUsd),
        cum_pct: 100,
        is_zombie: false,
      });
    }
    return { chartPoints, tablesFor80, totalCount: filteredTables.length, totalUsd };
  }, [filteredTables, topN]);

  // --- Viz 4: Log-Scale Spend Distribution Histogram ---
  const spendHistogramData = useMemo(() => {
    const brackets = [
      { bucket: "<$100", min: 0, max: 100, count: 0, zombieCount: 0, spendUsd: 0 },
      { bucket: "$100–$500", min: 100, max: 500, count: 0, zombieCount: 0, spendUsd: 0 },
      { bucket: "$500–$2.5k", min: 500, max: 2500, count: 0, zombieCount: 0, spendUsd: 0 },
      { bucket: "$2.5k–$10k", min: 2500, max: 10000, count: 0, zombieCount: 0, spendUsd: 0 },
      { bucket: "$10k–$25k", min: 10000, max: 25000, count: 0, zombieCount: 0, spendUsd: 0 },
      { bucket: ">$25k/mo", min: 25000, max: Infinity, count: 0, zombieCount: 0, spendUsd: 0 },
    ];
    for (const t of filteredTables) {
      const u = t.monthly_usd || 0;
      const b =
        brackets.find((br, i) =>
          i === brackets.length - 1 ? u >= br.min : u >= br.min && u < br.max,
        ) ?? brackets[0];
      b.count += 1;
      if (t.is_zombie) b.zombieCount += 1;
      b.spendUsd = Math.round(b.spendUsd + u);
    }
    return brackets.map((b) => ({
      ...b,
      activeCount: b.count - b.zombieCount,
    }));
  }, [filteredTables]);

  // --- Viz 5: Plan Tier Dollar Share vs. Volume Share ---
  const planMixData = useMemo(() => {
    const map = new Map<
      string,
      { name: string; monthly_usd: number; daily_gb: number; tables: number; color: string }
    >();
    for (const t of filteredTables) {
      const p = (t.plan || "Analytics").toLowerCase();
      const key = p.includes("basic")
        ? "Basic"
        : p.includes("aux")
          ? "Auxiliary"
          : "Analytics";
      const color =
        key === "Basic" ? "#14b8a6" : key === "Auxiliary" ? "#94a3b8" : "#4f46e5";
      const cur = map.get(key) ?? {
        name: key,
        monthly_usd: 0,
        daily_gb: 0,
        tables: 0,
        color,
      };
      cur.monthly_usd += t.monthly_usd;
      cur.daily_gb += t.daily_gb;
      cur.tables += 1;
      map.set(key, cur);
    }
    return Array.from(map.values()).map((d) => ({
      ...d,
      monthly_usd: Math.round(d.monthly_usd),
      daily_gb: Math.round(d.daily_gb * 10) / 10,
      effRate: d.daily_gb > 0 ? d.monthly_usd / (d.daily_gb * 30) : 0,
    }));
  }, [filteredTables]);

  // --- Viz 6 & Viz 8: Telemetry Domain Breakdown + Cost-vs-Detection Radar ---
  const domainAnalyticsData = useMemo(() => {
    const map = new Map<
      string,
      {
        domain: string;
        activeUsd: number;
        zombieUsd: number;
        totalUsd: number;
        dailyGb: number;
        refs: number;
        tables: number;
      }
    >();
    for (const t of enrichedAllTables) {
      const cur = map.get(t.domain) ?? {
        domain: t.domain,
        activeUsd: 0,
        zombieUsd: 0,
        totalUsd: 0,
        dailyGb: 0,
        refs: 0,
        tables: 0,
      };
      if (t.is_zombie) cur.zombieUsd += t.monthly_usd;
      else cur.activeUsd += t.monthly_usd;
      cur.totalUsd += t.monthly_usd;
      cur.dailyGb += t.daily_gb;
      cur.refs += t.referenced_by_count;
      cur.tables += 1;
      map.set(t.domain, cur);
    }
    const rows = Array.from(map.values()).sort((a, b) => b.totalUsd - a.totalUsd);
    const grandUsd = rows.reduce((s, r) => s + r.totalUsd, 0) || 1;
    const grandRefs = rows.reduce((s, r) => s + r.refs, 0) || 1;
    return rows.map((r) => ({
      ...r,
      activeUsd: Math.round(r.activeUsd),
      zombieUsd: Math.round(r.zombieUsd),
      totalUsd: Math.round(r.totalUsd),
      dailyGb: Math.round(r.dailyGb * 10) / 10,
      spendSharePct: Math.round((r.totalUsd / grandUsd) * 1000) / 10,
      detectionSharePct: Math.round((r.refs / grandRefs) * 1000) / 10,
    }));
  }, [enrichedAllTables]);

  // --- Viz 7: Custom Logs (*_CL) vs. Native Tables Footprint ---
  const customVsNativeData = useMemo(() => {
    const acc = {
      custom: { label: "Custom Logs (*_CL)", tables: 0, dailyGb: 0, monthlyUsd: 0, zombieUsd: 0, zombies: 0 },
      native: { label: "Native Connectors", tables: 0, dailyGb: 0, monthlyUsd: 0, zombieUsd: 0, zombies: 0 },
    };
    for (const t of filteredTables) {
      const bucket = t.table_name.toLowerCase().endsWith("_cl") ? acc.custom : acc.native;
      bucket.tables += 1;
      bucket.dailyGb += t.daily_gb;
      bucket.monthlyUsd += t.monthly_usd;
      if (t.is_zombie) {
        bucket.zombies += 1;
        bucket.zombieUsd += t.monthly_usd;
      }
    }
    return [acc.native, acc.custom].map((b) => ({
      ...b,
      dailyGb: Math.round(b.dailyGb * 10) / 10,
      monthlyUsd: Math.round(b.monthlyUsd),
      activeUsd: Math.round(b.monthlyUsd - b.zombieUsd),
      zombieUsd: Math.round(b.zombieUsd),
      zombiePct: b.tables > 0 ? Math.round((b.zombies / b.tables) * 100) : 0,
    }));
  }, [filteredTables]);

  // --- Viz 9: Detection Utilization ROI Donut ---
  const roiSplitData = useMemo(() => {
    let highRoiUsd = 0;
    let lightRoiUsd = 0;
    let huntOnlyUsd = 0;
    let zombieUsd = 0;
    let basicOrSysUsd = 0;
    for (const t of filteredTables) {
      const p = (t.plan || "Analytics").toLowerCase();
      const isSys = SYSTEM_TABLES.has(t.table_name.toLowerCase());
      if (!p.includes("analytics") || isSys) {
        basicOrSysUsd += t.monthly_usd;
      } else if (t.is_zombie) {
        zombieUsd += t.monthly_usd;
      } else if (t.rulesCount === 0 && t.huntsCount + t.workbooksCount > 0) {
        huntOnlyUsd += t.monthly_usd;
      } else if (t.referenced_by_count >= 5) {
        highRoiUsd += t.monthly_usd;
      } else {
        lightRoiUsd += t.monthly_usd;
      }
    }
    return [
      { name: "High-ROI Rules (5+ refs)", value: Math.round(highRoiUsd), color: "#4f46e5" },
      { name: "Light Rule Coverage (1–4)", value: Math.round(lightRoiUsd), color: "#6366f1" },
      { name: "Hunt/Workbook Only (0 rules)", value: Math.round(huntOnlyUsd), color: "#8b5cf6" },
      { name: "Zombie Waste (0 refs)", value: Math.round(zombieUsd), color: "#f59e0b" },
      { name: "Basic / System Tier", value: Math.round(basicOrSysUsd), color: "#14b8a6" },
    ].filter((d) => d.value > 0);
  }, [filteredTables]);

  // --- Viz 10: Detection Value Quadrant Scatter (Spend vs. References) ---
  const scatterData = useMemo(() => {
    return filteredTables
      .filter((t) => t.monthly_usd > 0 || t.referenced_by_count > 0)
      .slice(0, 80)
      .map((t) => ({
        table_name: t.table_name,
        refs: t.referenced_by_count,
        monthly_usd: Math.round(t.monthly_usd),
        daily_gb: Math.max(0.2, Math.round(t.daily_gb * 10) / 10),
        plan: t.plan,
        is_zombie: t.is_zombie,
        rulesCount: t.rulesCount,
        huntsCount: t.huntsCount,
      }));
  }, [filteredTables]);

  // --- Viz 11: Cost-per-Detection Inefficiency Leaderboard ($ / Reference) ---
  const costPerDetectionData = useMemo(() => {
    return filteredTables
      .filter(
        (t) =>
          (t.plan || "Analytics").toLowerCase().includes("analytics") &&
          t.referenced_by_count > 0 &&
          t.monthly_usd >= 50,
      )
      .map((t) => ({
        table_name: shortTableLabel(t.table_name, 22),
        full_name: t.table_name,
        costPerRef: Math.round(t.monthly_usd / Math.max(1, t.referenced_by_count)),
        monthly_usd: Math.round(t.monthly_usd),
        refs: t.referenced_by_count,
        rulesCount: t.rulesCount,
        huntsOnly: t.rulesCount === 0,
      }))
      .sort((a, b) => b.costPerRef - a.costPerRef)
      .slice(0, 12);
  }, [filteredTables]);

  // --- Viz 12: Detection Reference Mix (Rules vs. Hunts vs. Workbooks) ---
  const refMixData = useMemo(() => {
    return [...filteredTables]
      .filter((t) => t.referenced_by_count > 0 || t.monthly_usd > 500)
      .slice(0, 14)
      .map((t) => ({
        table_name: shortTableLabel(t.table_name, 20),
        full_name: t.table_name,
        Rules: t.rulesCount,
        Hunts: t.huntsCount,
        Workbooks: t.workbooksCount,
        monthly_usd: Math.round(t.monthly_usd),
      }));
  }, [filteredTables]);

  // --- Viz 13: Monthly SIEM Cost-Optimization Waterfall Bridge ---
  const waterfallData = useMemo(() => {
    const currentUsd = Math.round(snapshot.estimated_monthly_usd || 0);
    const tierSav = Math.round(
      snapshot.monthly_savings_usd ??
        Math.max(
          0,
          ...snapshot.tier_comparison.map((t) => t.savings_usd || 0),
        ),
    );
    const zombieSwitchSav = Math.round(
      snapshot.zombie_tables.reduce(
        (s, z) =>
          s +
          (z.estimated_tier_switch_savings_usd ??
            Math.max(0, z.monthly_usd - z.daily_gb * 30 * 0.65)),
        0,
      ),
    );
    const zombieNames = new Set(snapshot.zombie_tables.map((z) => z.table_name));
    const nonZombieDcrSav = Math.round(
      snapshot.dcr_recommendations
        .filter((r) => !zombieNames.has(r.table_name))
        .reduce((s, r) => s + (r.est_monthly_savings_usd || 0), 0),
    );
    const huntOnlySwitchSav = Math.round(
      enrichedAllTables
        .filter(
          (t) =>
            !t.is_zombie &&
            (t.plan || "Analytics").toLowerCase().includes("analytics") &&
            t.rulesCount === 0 &&
            t.huntsCount + t.workbooksCount > 0,
        )
        .reduce((s, t) => s + t.switchSavingsUsd * 0.5, 0),
    );
    const totalReduction = Math.min(
      Math.round(currentUsd * 0.85),
      tierSav + zombieSwitchSav + nonZombieDcrSav + huntOnlySwitchSav,
    );
    const targetUsd = Math.max(0, currentUsd - totalReduction);

    return [
      { step: "Current Spend", amount: currentUsd, kind: "total", fill: "#4f46e5" },
      { step: "Tier Right-Size", amount: tierSav, kind: "saving", fill: "#10b981" },
      { step: "Zombie → Basic", amount: zombieSwitchSav, kind: "saving", fill: "#f59e0b" },
      { step: "Active DCR Trim", amount: nonZombieDcrSav, kind: "saving", fill: "#0ea5e9" },
      { step: "Hunt-Only Tiering", amount: huntOnlySwitchSav, kind: "saving", fill: "#8b5cf6" },
      { step: "Optimized Bill", amount: targetUsd, kind: "target", fill: "#059669" },
    ];
  }, [snapshot, enrichedAllTables]);

  // --- Viz 14: Analytics vs. Basic vs. Auxiliary Tier Arbitrage ---
  const arbitrageCandidates = useMemo(() => {
    const candidates = enrichedAllTables.filter(
      (t) =>
        (t.plan || "Analytics").toLowerCase().includes("analytics") &&
        (t.is_zombie || t.rulesCount === 0) &&
        t.daily_gb > 0,
    );
    const source = candidates.length > 0 ? candidates : enrichedAllTables.slice(0, 10);
    return source.slice(0, 10).map((t) => ({
      table_name: shortTableLabel(t.table_name, 18),
      full_name: t.table_name,
      Analytics: Math.round(t.monthly_usd),
      Basic: Math.round(t.daily_gb * 30 * 0.65),
      Auxiliary: Math.round(t.daily_gb * 30 * 0.15),
      savingsToBasic: Math.round(Math.max(0, t.monthly_usd - t.daily_gb * 30 * 0.65)),
    }));
  }, [enrichedAllTables]);

  // --- Viz 15: Top DCR Filter Monthly Savings Chart ---
  const topDcrChartData = useMemo(() => {
    const withSavings = snapshot.dcr_recommendations.filter(
      (r) => r.est_monthly_savings_usd > 0,
    );
    if (withSavings.length > 0) {
      return withSavings.slice(0, 12).map((r) => ({
        table_name: shortTableLabel(r.table_name, 20),
        full_name: r.table_name,
        savings_usd: Math.round(r.est_monthly_savings_usd),
        reduction_pct: r.est_reduction_pct,
        reason: r.reason,
      }));
    }
    return enrichedAllTables.slice(0, 10).map((t) => ({
      table_name: shortTableLabel(t.table_name, 20),
      full_name: t.table_name,
      savings_usd: Math.round(t.monthly_usd * 0.25),
      reduction_pct: 25,
      reason: "Estimated 25% verbose column & benign chatter DCR reduction",
    }));
  }, [snapshot.dcr_recommendations, enrichedAllTables]);

  // --- Viz 16: Spike Surge vs. Baseline & Tier Breakeven Sensitivity Curve ---
  const spikeChartData = useMemo(() => {
    return snapshot.spikes.slice(0, 12).map((sp) => ({
      table_name: shortTableLabel(sp.table_name, 18),
      full_name: sp.table_name,
      baseline_gb: sp.baseline_daily_gb,
      spike_gb: sp.spike_daily_gb,
      extra_usd: Math.round(sp.extra_monthly_usd ?? sp.delta_gb * 30 * 4.3),
      root_cause: sp.root_cause,
    }));
  }, [snapshot.spikes]);

  const tierCurveData = useMemo(() => {
    return snapshot.tier_comparison.map((t) => ({
      label: t.tier_gb === 0 ? "PAYG" : `${t.tier_gb}G`,
      full_label: t.label,
      tier_gb: t.tier_gb,
      monthly_usd: Math.round(t.monthly_usd),
      savings_usd: Math.round(t.savings_usd),
      eff_usd_per_gb:
        snapshot.avg_daily_gb > 0
          ? Math.round((t.monthly_usd / (snapshot.avg_daily_gb * 30)) * 100) / 100
          : 4.3,
    }));
  }, [snapshot.tier_comparison, snapshot.avg_daily_gb]);

  // --- High-Scale Table Explorer sorting + pagination + CSV export ---
  const sortedExplorerRows = useMemo(() => {
    const dir = explorerSortDir === "asc" ? 1 : -1;
    return [...filteredTables].sort((a, b) => {
      if (explorerSortKey === "table_name") {
        return a.table_name.localeCompare(b.table_name) * dir;
      }
      if (explorerSortKey === "costPerRef") {
        const ca = a.referenced_by_count > 0 ? a.monthly_usd / a.referenced_by_count : a.monthly_usd * 2;
        const cb = b.referenced_by_count > 0 ? b.monthly_usd / b.referenced_by_count : b.monthly_usd * 2;
        return (ca - cb) * dir;
      }
      return ((a[explorerSortKey] || 0) - (b[explorerSortKey] || 0)) * dir;
    });
  }, [filteredTables, explorerSortKey, explorerSortDir]);

  const totalExplorerPages = Math.max(
    1,
    Math.ceil(sortedExplorerRows.length / explorerPageSize),
  );
  const clampedExplorerPage = Math.min(explorerPage, totalExplorerPages);
  const pagedExplorerRows = useMemo(() => {
    const start = (clampedExplorerPage - 1) * explorerPageSize;
    return sortedExplorerRows.slice(start, start + explorerPageSize);
  }, [sortedExplorerRows, clampedExplorerPage, explorerPageSize]);

  function toggleExplorerSort(
    key:
      | "monthly_usd"
      | "daily_gb"
      | "total_gb"
      | "referenced_by_count"
      | "switchSavingsUsd"
      | "costPerRef"
      | "table_name",
  ) {
    if (explorerSortKey === key) {
      setExplorerSortDir((d) => (d === "desc" ? "asc" : "desc"));
    } else {
      setExplorerSortKey(key);
      setExplorerSortDir(key === "table_name" ? "asc" : "desc");
    }
    setExplorerPage(1);
  }

  function exportFilteredCsv() {
    const headers = [
      "TableName",
      "Domain",
      "Solution",
      "Plan",
      "Total30dGB",
      "DailyAvgGB",
      "EstMonthlyUSD",
      "BasicSwitchSavingsUSD",
      "TotalRefs",
      "ActiveRules",
      "HuntingQueries",
      "Workbooks",
      "IsZombie",
    ];
    const lines = [headers.join(",")];
    for (const r of sortedExplorerRows) {
      const cols = [
        `"${r.table_name.replace(/"/g, '""')}"`,
        `"${r.domain.replace(/"/g, '""')}"`,
        `"${(r.solution || "").replace(/"/g, '""')}"`,
        `"${r.plan}"`,
        r.total_gb.toFixed(2),
        r.daily_gb.toFixed(2),
        r.monthly_usd.toFixed(2),
        r.switchSavingsUsd.toFixed(2),
        String(r.referenced_by_count),
        String(r.rulesCount),
        String(r.huntsCount),
        String(r.workbooksCount),
        String(r.is_zombie),
      ];
      lines.push(cols.join(","));
    }
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel-finops-tables-${snapshot.workspace_id || "workspace"}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const showConcentration = visualLens === "all" || visualLens === "concentration";
  const showMix = visualLens === "all" || visualLens === "mix";
  const showRoi = visualLens === "all" || visualLens === "roi";
  const showSavings = visualLens === "all" || visualLens === "savings";

  const dynamicBarChartHeight = Math.max(290, rankedBarData.length * 28 + 42);

  return (
    <div className="space-y-5">
      {/* HIGH-SCALE FILTER, TOP-N & VISUAL LENS CONTROL BAR */}
      <div className="space-y-3 rounded-2xl border bg-white p-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-1 flex-wrap items-center gap-2.5">
            <div className="relative min-w-[230px] flex-1 sm:max-w-xs">
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  safeResetPages();
                }}
                placeholder={`Search ${filterCounts.total} tables, domains, or rules…`}
                className="w-full rounded-lg border border-gray-300 bg-gray-50/60 px-3 py-1.5 text-xs text-gray-800 placeholder:text-gray-400 focus:border-brand focus:bg-white focus:outline-hidden"
              />
            </div>

            <select
              aria-label="Filter by Telemetry Domain"
              value={domainFilter}
              onChange={(e) => {
                setDomainFilter(e.target.value);
                safeResetPages();
              }}
              className="rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs font-medium text-gray-700 focus:border-brand focus:outline-hidden"
            >
              <option value="all">All Telemetry Domains ({availableDomains.length})</option>
              {availableDomains.map(([dom, cnt]) => (
                <option key={dom} value={dom}>
                  {dom} ({cnt})
                </option>
              ))}
            </select>

            <div className="inline-flex items-center gap-1.5 rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1 text-xs">
              <span className="text-[11px] font-medium text-gray-500">Chart Scale:</span>
              {([10, 15, 25, 50, 0] as const).map((n) => (
                <button
                  key={n}
                  type="button"
                  onClick={() => {
                    setTopN(n);
                    setBarPage(1);
                  }}
                  className={`rounded-md px-1.5 py-0.5 text-[11px] font-semibold transition ${
                    topN === n
                      ? "bg-gray-900 text-white"
                      : "text-gray-600 hover:bg-gray-200/70"
                  }`}
                >
                  {n === 0 ? "Paged All" : `Top ${n}`}
                </button>
              ))}
            </div>

            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-gray-600 select-none">
              <input
                type="checkbox"
                checked={rollupLongTail}
                onChange={(e) => setRollupLongTail(e.target.checked)}
                className="rounded border-gray-300 text-brand focus:ring-brand"
              />
              <span>Roll up Long Tail (+other tables)</span>
            </label>
          </div>

          {/* Visual Analytics Lens Switcher */}
          <div className="inline-flex flex-wrap rounded-lg border border-gray-200 bg-gray-50 p-0.5 text-[11px]">
            {(
              [
                ["all", "All 16 Charts"],
                ["concentration", "Scale & Pareto (4)"],
                ["mix", "Plan & Domains (4)"],
                ["roi", "Detection ROI (4)"],
                ["savings", "Savings & Spikes (4)"],
              ] as [FinOpsVisualLens, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setVisualLens(id)}
                className={`rounded-md px-2.5 py-1 font-semibold transition ${
                  visualLens === id
                    ? "bg-white text-brand shadow-2xs"
                    : "text-gray-600 hover:text-gray-900"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Plan & Utilization Quick-Filter Chips */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-2.5">
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            {(
              [
                ["all", `All (${filterCounts.total})`],
                ["analytics", `Analytics (${filterCounts.analytics})`],
                ["basic", `Basic (${filterCounts.basic})`],
                ...(filterCounts.auxiliary > 0
                  ? ([["auxiliary", `Auxiliary (${filterCounts.auxiliary})`]] as [
                      FinOpsPlanFilter,
                      string,
                    ][])
                  : []),
                ["zombies", `🧟 Zombies (${filterCounts.zombies})`],
                ["hunt_only", `🔎 Hunt-Only / 0 Rules (${filterCounts.huntOnly})`],
                ["active", `✓ Active (${filterCounts.active})`],
                ...(filterCounts.customCl > 0
                  ? ([["custom_cl", `Custom *_CL (${filterCounts.customCl})`]] as [
                      FinOpsPlanFilter,
                      string,
                    ][])
                  : []),
              ] as [FinOpsPlanFilter, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setPlanFilter(id);
                  safeResetPages();
                }}
                className={`rounded-full border px-2.5 py-0.5 font-medium transition ${
                  planFilter === id
                    ? "border-gray-900 bg-gray-900 text-white"
                    : "border-gray-200 bg-white text-gray-600 hover:border-gray-300 hover:bg-gray-50"
                }`}
              >
                {label}
              </button>
            ))}
            {(searchQuery || planFilter !== "all" || domainFilter !== "all") && (
              <button
                type="button"
                onClick={() => {
                  setSearchQuery("");
                  setPlanFilter("all");
                  setDomainFilter("all");
                  safeResetPages();
                }}
                className="ml-1 text-[11px] font-semibold text-rose-600 hover:underline"
              >
                Reset filters ({filteredTables.length}/{filterCounts.total} shown)
              </button>
            )}
          </div>

          <div className="text-[11px] text-gray-500">
            Showing <strong>{filteredTables.length}</strong> of{" "}
            <strong>{filterCounts.total}</strong> tables ·{" "}
            <strong>
              {formatUsd(filteredTables.reduce((s, r) => s + r.monthly_usd, 0))}/mo
            </strong>
          </div>
        </div>
      </div>

      {/* ========================================================================
          SECTION 1: SCALE, RANKED SPEND, 2D TREEMAP, PARETO & HISTOGRAM (4 CHARTS)
         ======================================================================== */}
      {showConcentration && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            {/* CHART 1: High-Scale Ranked Horizontal BarChart (Zero Skipped Labels!) */}
            <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-7">
              <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-gray-900">
                    1. Per-Table Ranked {barMetric === "monthly_usd" ? "Monthly Spend ($)" : barMetric === "daily_gb" ? "Daily Ingestion (GB/d)" : "Basic-Tier Switch Savings ($)"}
                  </h2>
                  <p className="text-xs text-gray-500">
                    Every bar label rendered (<code className="font-mono">interval=0</code>) with scrollable viewport for dozens of tables. Click any bar for DCR filtering.
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5 text-[11px]">
                    {(
                      [
                        ["monthly_usd", "$/mo"],
                        ["daily_gb", "GB/d"],
                        ["switchSavingsUsd", "Save $"],
                      ] as const
                    ).map(([m, lbl]) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => setBarMetric(m)}
                        className={`rounded-md px-2 py-0.5 font-semibold ${
                          barMetric === m ? "bg-white text-brand shadow-2xs" : "text-gray-600"
                        }`}
                      >
                        {lbl}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex items-center gap-3">
                  <span className="inline-flex items-center gap-1 text-indigo-700">
                    <span className="h-2.5 w-2.5 rounded-xs bg-indigo-600" /> Analytics
                  </span>
                  <span className="inline-flex items-center gap-1 text-teal-700">
                    <span className="h-2.5 w-2.5 rounded-xs bg-teal-500" /> Basic
                  </span>
                  <span className="inline-flex items-center gap-1 text-amber-800">
                    <span className="h-2.5 w-2.5 rounded-xs bg-amber-500" /> Zombie
                  </span>
                  <span className="inline-flex items-center gap-1 text-slate-600">
                    <span className="h-2.5 w-2.5 rounded-xs bg-slate-500" /> Long Tail
                  </span>
                </div>

                {metricSortedTables.length > barPageSize && (
                  <div className="inline-flex items-center gap-1.5">
                    <button
                      type="button"
                      disabled={clampedBarPage <= 1}
                      onClick={() => setBarPage((p) => Math.max(1, p - 1))}
                      className="rounded border px-2 py-0.5 text-[11px] font-medium text-gray-600 hover:bg-gray-50 disabled:opacity-40"
                    >
                      ‹ Prev
                    </button>
                    <span className="font-mono text-[11px] text-gray-500">
                      Page {clampedBarPage}/{totalBarPages}
                    </span>
                    <button
                      type="button"
                      disabled={clampedBarPage >= totalBarPages}
                      onClick={() => setBarPage((p) => Math.min(totalBarPages, p + 1))}
                      className="rounded border px-2 py-0.5 text-[11px] font-medium text-gray-600 hover:bg-gray-50 disabled:opacity-40"
                    >
                      Next ›
                    </button>
                  </div>
                )}
              </div>

              <div className="max-h-[410px] overflow-y-auto pr-1">
                <div style={{ height: `${dynamicBarChartHeight}px`, width: "100%" }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={rankedBarData}
                      layout="vertical"
                      margin={{ top: 4, right: 24, left: 8, bottom: 4 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                      <XAxis
                        type="number"
                        tick={{ fontSize: 11 }}
                        tickFormatter={(v) =>
                          barMetric === "daily_gb"
                            ? `${Number(v).toLocaleString()}G`
                            : formatCompactUsd(Number(v))
                        }
                      />
                      <YAxis
                        type="category"
                        dataKey="table_name"
                        interval={0}
                        width={185}
                        tick={{ fontSize: 11 }}
                        tickFormatter={(v) => shortTableLabel(String(v), 25)}
                      />
                      <Tooltip
                        formatter={(val: unknown) =>
                          barMetric === "daily_gb"
                            ? [`${Number(val).toFixed(2)} GB/day`, "Daily Volume"]
                            : [
                                `${formatUsd(Number(val))}/mo`,
                                barMetric === "monthly_usd"
                                  ? "Est. Monthly Spend"
                                  : "Basic-Tier Switch Savings",
                              ]
                        }
                      />
                      <Bar
                        dataKey={barMetric}
                        radius={[0, 4, 4, 0]}
                        onClick={(entry: unknown) => {
                          const row = entry as RankedBarRow | undefined;
                          if (!row) return;
                          if (row.isLongTail) {
                            setBarPage(2);
                            setRollupLongTail(false);
                          } else {
                            onOpenDcrWizard(row.table_name);
                          }
                        }}
                        style={{ cursor: "pointer" }}
                      >
                        {rankedBarData.map((entry) => (
                          <Cell key={entry.table_name} fill={planColor(entry)} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>

            {/* CHART 2: True 2D Area-Proportional Treemap + Domain / Paginated Tile Switcher */}
            <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-5">
              <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-gray-900">
                    2. Proportional Cost &amp; Plan 2D Treemap
                  </h2>
                  <p className="text-xs text-gray-500">
                    Area-accurate spend mosaic ({filteredTables.length} tables). Click any tile for DCR Wizard or Long-Tail drill-in.
                  </p>
                </div>

                <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5 text-[11px]">
                  {(
                    [
                      ["area", "2D Treemap"],
                      ["domain", "By Domain"],
                      ["tiles", "Paged Cards"],
                    ] as const
                  ).map(([mode, lbl]) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => setTreemapMode(mode)}
                      className={`rounded-md px-2 py-0.5 font-semibold ${
                        treemapMode === mode ? "bg-white text-brand shadow-2xs" : "text-gray-600"
                      }`}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
              </div>

              {treemapMode !== "tiles" ? (
                <div className="h-[410px] w-full">
                  {treemapData.length === 0 ? (
                    <div className="flex h-full items-center justify-center text-xs text-gray-400">
                      No matching tables in current filter.
                    </div>
                  ) : (
                    <ResponsiveContainer width="100%" height="100%">
                      <Treemap
                        data={treemapData}
                        dataKey="size"
                        nameKey="name"
                        aspectRatio={4 / 3}
                        isAnimationActive={false}
                        content={
                          <FinOpsTreemapCell
                            onSelectTable={(name, isLongTail) => {
                              if (isLongTail) {
                                setTreemapMode("tiles");
                                setTilePage(2);
                              } else if (treemapMode === "domain") {
                                const matched = availableDomains.find(([d]) =>
                                  name.startsWith(d),
                                );
                                if (matched) {
                                  setDomainFilter(matched[0]);
                                  setTreemapMode("area");
                                }
                              } else {
                                onOpenDcrWizard(name);
                              }
                            }}
                          />
                        }
                      >
                        <Tooltip
                          formatter={(_val: unknown, _name: unknown, item: { payload?: { monthly_usd?: number; daily_gb?: number; plan?: string } }) => {
                            const p = item?.payload;
                            return [
                              `${formatUsd(p?.monthly_usd ?? 0)}/mo · ${(p?.daily_gb ?? 0).toFixed(1)} GB/d (${p?.plan ?? "Analytics"})`,
                              "Spend & Volume",
                            ];
                          }}
                        />
                      </Treemap>
                    </ResponsiveContainer>
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex items-center justify-between text-[11px] text-gray-500">
                    <span>
                      Tiles {(clampedTilePage - 1) * tilesPerPage + 1}–
                      {Math.min(filteredTables.length, clampedTilePage * tilesPerPage)} of{" "}
                      {filteredTables.length}
                    </span>
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={clampedTilePage <= 1}
                        onClick={() => setTilePage((p) => Math.max(1, p - 1))}
                        className="rounded border px-2 py-0.5 font-medium hover:bg-gray-50 disabled:opacity-40"
                      >
                        ‹ Prev
                      </button>
                      <span className="font-mono">
                        {clampedTilePage}/{totalTilePages}
                      </span>
                      <button
                        type="button"
                        disabled={clampedTilePage >= totalTilePages}
                        onClick={() => setTilePage((p) => Math.min(totalTilePages, p + 1))}
                        className="rounded border px-2 py-0.5 font-medium hover:bg-gray-50 disabled:opacity-40"
                      >
                        Next ›
                      </button>
                    </div>
                  </div>
                  <div className="grid max-h-[375px] grid-cols-1 gap-2 overflow-y-auto pr-1 sm:grid-cols-2">
                    {pagedTiles.map((tbl) => (
                      <button
                        key={tbl.table_name}
                        type="button"
                        onClick={() => onOpenDcrWizard(tbl.table_name)}
                        className={`rounded-xl border p-2.5 text-left transition ${
                          tbl.is_zombie
                            ? "border-amber-300 bg-amber-50/80 hover:border-amber-500"
                            : tbl.plan.toLowerCase().includes("basic")
                              ? "border-teal-200 bg-teal-50/60 hover:border-teal-400"
                              : "border-indigo-200 bg-indigo-50/40 hover:border-indigo-400"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1">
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
                        <div className="mt-1 flex items-baseline justify-between">
                          <span className="text-xs font-bold text-gray-900">
                            {formatUsd(tbl.monthly_usd)}/mo
                          </span>
                          <span className="text-[11px] text-gray-500">
                            {tbl.daily_gb.toFixed(1)} GB/d
                          </span>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            {/* CHART 3: Cumulative Spend Pareto Curve (80/20 Concentration) */}
            <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-7">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-gray-900">
                    3. Cumulative Spend Pareto Curve (80/20 Table Concentration)
                  </h2>
                  <p className="text-xs text-gray-500">
                    Pinpoints how few tables drive 80% of your SIEM bill vs. the long tail.
                  </p>
                </div>
                <span className="rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-[11px] font-bold text-indigo-900">
                  Top {paretoSummary.tablesFor80} of {paretoSummary.totalCount} tables = 80%+ spend
                </span>
              </div>

              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart
                    data={paretoSummary.chartPoints}
                    margin={{ top: 8, right: 12, left: 4, bottom: 28 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                    <XAxis
                      dataKey="table_name"
                      angle={-30}
                      textAnchor="end"
                      interval={0}
                      height={54}
                      tick={{ fontSize: 10 }}
                    />
                    <YAxis
                      yAxisId="usd"
                      tick={{ fontSize: 11 }}
                      width={52}
                      tickFormatter={(v) => formatCompactUsd(Number(v))}
                    />
                    <YAxis
                      yAxisId="pct"
                      orientation="right"
                      domain={[0, 100]}
                      width={42}
                      tick={{ fontSize: 11 }}
                      tickFormatter={(v) => `${v}%`}
                    />
                    <Tooltip
                      formatter={(val: unknown, name: unknown) =>
                        String(name) === "cum_pct"
                          ? [`${val}%`, "Cumulative Spend Share"]
                          : [`${formatUsd(Number(val))}/mo`, "Table Spend"]
                      }
                    />
                    <ReferenceLine
                      yAxisId="pct"
                      y={80}
                      stroke="#ef4444"
                      strokeDasharray="4 4"
                      label={{ value: "80% Spend", position: "insideTopRight", fontSize: 10, fill: "#dc2626" }}
                    />
                    <Bar yAxisId="usd" dataKey="monthly_usd" radius={[4, 4, 0, 0]} fill="#4f46e5" />
                    <Line
                      yAxisId="pct"
                      type="monotone"
                      dataKey="cum_pct"
                      stroke="#10b981"
                      strokeWidth={2.5}
                      dot={{ r: 2.5 }}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* CHART 4: Table Spend Distribution Histogram (Log-Scale Brackets) */}
            <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-5">
              <div className="mb-3">
                <h2 className="text-sm font-semibold text-gray-900">
                  4. Table Spend Distribution Histogram (Long-Tail vs. Whales)
                </h2>
                <p className="text-xs text-gray-500">
                  Table count (stacked Active + Zombie) vs. total monthly dollars per spend bracket.
                </p>
              </div>

              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart
                    data={spendHistogramData}
                    margin={{ top: 8, right: 12, left: 0, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                    <XAxis dataKey="bucket" tick={{ fontSize: 10 }} />
                    <YAxis yAxisId="cnt" tick={{ fontSize: 11 }} width={34} />
                    <YAxis
                      yAxisId="usd"
                      orientation="right"
                      width={52}
                      tick={{ fontSize: 11 }}
                      tickFormatter={(v) => formatCompactUsd(Number(v))}
                    />
                    <Tooltip
                      formatter={(val: unknown, name: unknown) => {
                        const key = String(name);
                        if (key === "spendUsd") return [`${formatUsd(Number(val))}/mo`, "Bracket Total Spend"];
                        if (key === "zombieCount") return [`${val} tables`, "Zombie Tables"];
                        return [`${val} tables`, "Active Tables"];
                      }}
                    />
                    <Bar yAxisId="cnt" dataKey="activeCount" stackId="t" fill="#6366f1" radius={[0, 0, 0, 0]} />
                    <Bar yAxisId="cnt" dataKey="zombieCount" stackId="t" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                    <Line
                      yAxisId="usd"
                      type="monotone"
                      dataKey="spendUsd"
                      stroke="#0f766e"
                      strokeWidth={2.5}
                      dot={{ r: 3 }}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ========================================================================
          SECTION 2: PLAN TIER, TELEMETRY DOMAIN & CUSTOM (*_CL) MIX (4 CHARTS)
         ======================================================================== */}
      {showMix && (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          {/* CHART 5: Log Tier Plan Dollar vs. Volume Dual Ring */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2 flex items-start justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-gray-900">
                  5. Plan Tier Dollar Share ($) vs. Volume Share (GB/d)
                </h2>
                <p className="text-xs text-gray-500">
                  Outer ring = Monthly Spend ($); Inner ring = Daily Volume (GB/d) across Analytics, Basic &amp; Auxiliary.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 items-center gap-3 sm:grid-cols-12">
              <div className="h-56 sm:col-span-6">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={planMixData}
                      dataKey="daily_gb"
                      nameKey="name"
                      innerRadius={24}
                      outerRadius={50}
                    >
                      {planMixData.map((d) => (
                        <Cell key={`gb-${d.name}`} fill={d.color} fillOpacity={0.65} />
                      ))}
                    </Pie>
                    <Pie
                      data={planMixData}
                      dataKey="monthly_usd"
                      nameKey="name"
                      innerRadius={58}
                      outerRadius={82}
                    >
                      {planMixData.map((d) => (
                        <Cell key={`usd-${d.name}`} fill={d.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      formatter={(val: unknown, _name: unknown, item: { dataKey?: unknown; payload?: { name?: string } }) =>
                        String(item?.dataKey) === "daily_gb"
                          ? [`${Number(val).toFixed(1)} GB/day`, `${item?.payload?.name} Volume`]
                          : [`${formatUsd(Number(val))}/mo`, `${item?.payload?.name} Spend`]
                      }
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>

              <div className="space-y-2 sm:col-span-6">
                {planMixData.map((p) => (
                  <div
                    key={p.name}
                    className="flex items-center justify-between rounded-xl border border-gray-100 bg-gray-50/70 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className="h-3 w-3 rounded-full"
                        style={{ backgroundColor: p.color }}
                      />
                      <div>
                        <div className="font-semibold text-gray-900">
                          {p.name} ({p.tables} tables)
                        </div>
                        <div className="text-[11px] text-gray-500">
                          {p.daily_gb.toFixed(1)} GB/d · Eff. ${p.effRate.toFixed(2)}/GB
                        </div>
                      </div>
                    </div>
                    <div className="font-mono font-bold text-gray-900">
                      {formatUsd(p.monthly_usd)}/mo
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* CHART 6: Spend & Zombie Waste by Security Telemetry Domain */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2 flex items-start justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-gray-900">
                  6. Spend &amp; Zombie Waste by Telemetry Domain
                </h2>
                <p className="text-xs text-gray-500">
                  Aggregates all {filterCounts.total} tables into security domains (click a bar to filter).
                </p>
              </div>
            </div>

            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={domainAnalyticsData}
                  layout="vertical"
                  margin={{ top: 4, right: 18, left: 8, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                  <XAxis
                    type="number"
                    tick={{ fontSize: 11 }}
                    tickFormatter={(v) => formatCompactUsd(Number(v))}
                  />
                  <YAxis
                    type="category"
                    dataKey="domain"
                    interval={0}
                    width={145}
                    tick={{ fontSize: 11 }}
                  />
                  <Tooltip
                    formatter={(val: unknown, name: unknown) => [
                      `${formatUsd(Number(val))}/mo`,
                      String(name) === "zombieUsd" ? "Zombie Waste" : "Active Spend",
                    ]}
                  />
                  <Bar
                    dataKey="activeUsd"
                    stackId="dom"
                    fill="#4f46e5"
                    onClick={(d: unknown) => {
                      const row = d as { domain?: string } | undefined;
                      if (row?.domain) {
                        setDomainFilter((cur) => (cur === row.domain ? "all" : row.domain!));
                        safeResetPages();
                      }
                    }}
                    style={{ cursor: "pointer" }}
                  />
                  <Bar
                    dataKey="zombieUsd"
                    stackId="dom"
                    fill="#f59e0b"
                    radius={[0, 4, 4, 0]}
                    onClick={(d: unknown) => {
                      const row = d as { domain?: string } | undefined;
                      if (row?.domain) {
                        setDomainFilter((cur) => (cur === row.domain ? "all" : row.domain!));
                        safeResetPages();
                      }
                    }}
                    style={{ cursor: "pointer" }}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* CHART 7: Custom Logs (*_CL) vs. Native Connector Footprint */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2">
              <h2 className="text-sm font-semibold text-gray-900">
                7. Custom Logs (<code className="font-mono">*_CL</code>) vs. Native Connector Tables
              </h2>
              <p className="text-xs text-gray-500">
                Custom ingestion pipelines often carry unparsed JSON columns and elevated Zombie rates.
              </p>
            </div>

            <div className="grid grid-cols-1 items-center gap-4 sm:grid-cols-12">
              <div className="h-52 sm:col-span-7">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={customVsNativeData} margin={{ top: 8, right: 12, left: 4, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                    <XAxis dataKey="label" tick={{ fontSize: 11 }} />
                    <YAxis
                      tick={{ fontSize: 11 }}
                      width={52}
                      tickFormatter={(v) => formatCompactUsd(Number(v))}
                    />
                    <Tooltip
                      formatter={(val: unknown, name: unknown) => [
                        `${formatUsd(Number(val))}/mo`,
                        String(name) === "zombieUsd" ? "Zombie Waste" : "Active Spend",
                      ]}
                    />
                    <Bar dataKey="activeUsd" stackId="cn" fill="#0ea5e9" />
                    <Bar dataKey="zombieUsd" stackId="cn" fill="#f59e0b" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-2.5 sm:col-span-5">
                {customVsNativeData.map((row) => (
                  <div key={row.label} className="rounded-xl border bg-gray-50/70 p-3 text-xs">
                    <div className="font-semibold text-gray-900">{row.label}</div>
                    <div className="mt-1 flex justify-between text-gray-600">
                      <span>{row.tables} tables</span>
                      <span className="font-mono font-bold text-gray-900">
                        {formatUsd(row.monthlyUsd)}/mo
                      </span>
                    </div>
                    <div className="mt-0.5 flex justify-between text-[11px] text-gray-500">
                      <span>{row.dailyGb} GB/d</span>
                      <span className={row.zombiePct > 30 ? "font-semibold text-amber-700" : ""}>
                        {row.zombies} zombies ({row.zombiePct}%)
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* CHART 8: Domain Cost Share vs. Detection Share Balance Radar */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2">
              <h2 className="text-sm font-semibold text-gray-900">
                8. Telemetry Spend Share (%) vs. Detection Share (%) Radar
              </h2>
              <p className="text-xs text-gray-500">
                Exposes domains consuming disproportionate budget relative to active rule/hunt coverage.
              </p>
            </div>

            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={domainAnalyticsData.slice(0, 7)} outerRadius="72%">
                  <PolarGrid stroke="#e2e8f0" />
                  <PolarAngleAxis dataKey="domain" tick={{ fontSize: 10 }} />
                  <PolarRadiusAxis tick={{ fontSize: 9 }} />
                  <Radar
                    name="% of Monthly Spend"
                    dataKey="spendSharePct"
                    stroke="#ef4444"
                    fill="#ef4444"
                    fillOpacity={0.25}
                  />
                  <Radar
                    name="% of Detections"
                    dataKey="detectionSharePct"
                    stroke="#4f46e5"
                    fill="#4f46e5"
                    fillOpacity={0.25}
                  />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Tooltip formatter={(val: unknown) => `${val}%`} />
                </RadarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {/* ========================================================================
          SECTION 3: DETECTION UTILIZATION & ROI FORENSICS (4 CHARTS)
         ======================================================================== */}
      {showRoi && (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          {/* CHART 9: Detection ROI Spend Split Donut */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-5">
            <div className="mb-2">
              <h2 className="text-sm font-semibold text-gray-900">
                9. SIEM Spend by Detection ROI Tier
              </h2>
              <p className="text-xs text-gray-500">
                Separates high-ROI rule-backed spend from Hunt-Only (Basic candidate) and Zombie waste.
              </p>
            </div>

            <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-12">
              <div className="h-56 sm:col-span-6">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={roiSplitData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={45}
                      outerRadius={78}
                      paddingAngle={2}
                    >
                      {roiSplitData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip formatter={(val: unknown) => `${formatUsd(Number(val))}/mo`} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-1.5 sm:col-span-6">
                {roiSplitData.map((item) => (
                  <div
                    key={item.name}
                    className="flex items-center justify-between rounded-lg border border-gray-100 px-2.5 py-1.5 text-[11px]"
                  >
                    <span className="inline-flex items-center gap-1.5 truncate text-gray-700">
                      <span
                        className="h-2.5 w-2.5 shrink-0 rounded-full"
                        style={{ backgroundColor: item.color }}
                      />
                      <span className="truncate">{item.name}</span>
                    </span>
                    <span className="ml-2 shrink-0 font-mono font-bold text-gray-900">
                      {formatCompactUsd(item.value)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* CHART 10: Detection Value Quadrant Matrix (Spend vs. Rule/Hunt Refs) */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-7">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-gray-900">
                  10. Detection Value Quadrant Matrix (Spend $/mo vs. Active References)
                </h2>
                <p className="text-xs text-gray-500">
                  Top-left points (high spend, 0–2 refs) are prime DCR &amp; Basic-Logs candidates. Click any bubble.
                </p>
              </div>
            </div>

            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <ScatterChart margin={{ top: 10, right: 18, left: 6, bottom: 10 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                  <XAxis
                    type="number"
                    dataKey="refs"
                    name="References"
                    tick={{ fontSize: 11 }}
                    label={{ value: "Rules + Hunts + Workbooks", position: "insideBottom", offset: -4, fontSize: 10 }}
                  />
                  <YAxis
                    type="number"
                    dataKey="monthly_usd"
                    name="Monthly Spend"
                    width={54}
                    tick={{ fontSize: 11 }}
                    tickFormatter={(v) => formatCompactUsd(Number(v))}
                  />
                  <ZAxis type="number" dataKey="daily_gb" range={[45, 380]} name="Daily GB" />
                  <ReferenceLine x={3} stroke="#cbd5e1" strokeDasharray="4 4" />
                  <Tooltip
                    cursor={{ strokeDasharray: "3 3" }}
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const p = payload[0]?.payload as (typeof scatterData)[number] | undefined;
                      if (!p) return null;
                      return (
                        <div className="rounded-xl border bg-white/95 p-2.5 text-xs shadow-md">
                          <div className="font-mono font-bold text-gray-900">{p.table_name}</div>
                          <div className="mt-1 text-gray-600">
                            Spend: <strong>{formatUsd(p.monthly_usd)}/mo</strong> ({p.daily_gb} GB/d)
                          </div>
                          <div className="text-gray-600">
                            Detections: <strong>{p.refs}</strong> ({p.rulesCount} rules, {p.huntsCount} hunts)
                          </div>
                        </div>
                      );
                    }}
                  />
                  <Scatter
                    data={scatterData}
                    onClick={(pt: unknown) => {
                      const p = pt as { table_name?: string } | undefined;
                      if (p?.table_name) onOpenDcrWizard(p.table_name);
                    }}
                    style={{ cursor: "pointer" }}
                  >
                    {scatterData.map((pt) => (
                      <Cell key={pt.table_name} fill={planColor(pt)} fillOpacity={0.82} />
                    ))}
                  </Scatter>
                </ScatterChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* CHART 11: Cost-per-Detection Inefficiency Leaderboard ($ / Reference) */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2">
              <h2 className="text-sm font-semibold text-gray-900">
                11. Cost-per-Detection Inefficiency Leaderboard ($/Ref)
              </h2>
              <p className="text-xs text-gray-500">
                Surfaces expensive &ldquo;near-zombie&rdquo; Analytics tables paying thousands per single rule/hunt.
              </p>
            </div>

            <div className="h-60 w-full">
              {costPerDetectionData.length === 0 ? (
                <div className="flex h-full items-center justify-center text-xs text-gray-400">
                  No referenced Analytics tables match the current filter.
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={costPerDetectionData}
                    layout="vertical"
                    margin={{ top: 4, right: 18, left: 8, bottom: 4 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                    <XAxis
                      type="number"
                      tick={{ fontSize: 11 }}
                      tickFormatter={(v) => formatCompactUsd(Number(v))}
                    />
                    <YAxis
                      type="category"
                      dataKey="table_name"
                      interval={0}
                      width={155}
                      tick={{ fontSize: 11 }}
                    />
                    <Tooltip
                      formatter={(val: unknown, _n: unknown, item: { payload?: { full_name?: string; refs?: number; monthly_usd?: number } }) => [
                        `${formatUsd(Number(val))}/ref (${item?.payload?.refs ?? 1} refs · ${formatUsd(item?.payload?.monthly_usd ?? 0)}/mo)`,
                        item?.payload?.full_name ?? "Cost / Detection",
                      ]}
                    />
                    <Bar
                      dataKey="costPerRef"
                      radius={[0, 4, 4, 0]}
                      onClick={(d: unknown) => {
                        const r = d as { full_name?: string } | undefined;
                        if (r?.full_name) onOpenDcrWizard(r.full_name);
                      }}
                      style={{ cursor: "pointer" }}
                    >
                      {costPerDetectionData.map((r) => (
                        <Cell
                          key={r.full_name}
                          fill={r.huntsOnly ? "#8b5cf6" : "#ec4899"}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>

          {/* CHART 12: Detection Reference Mix (Scheduled Rules vs. Hunts vs. Workbooks) */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2">
              <h2 className="text-sm font-semibold text-gray-900">
                12. Detection Consumer Mix (Scheduled Rules vs. Hunts vs. Workbooks)
              </h2>
              <p className="text-xs text-gray-500">
                Tables consumed only by ad-hoc Hunts (violet) with 0 Scheduled Rules (indigo) can move to Basic Logs.
              </p>
            </div>

            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={refMixData}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 8, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                  <XAxis type="number" tick={{ fontSize: 11 }} />
                  <YAxis
                    type="category"
                    dataKey="table_name"
                    interval={0}
                    width={150}
                    tick={{ fontSize: 11 }}
                  />
                  <Tooltip />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="Rules" stackId="ref" fill="#4f46e5" />
                  <Bar dataKey="Hunts" stackId="ref" fill="#8b5cf6" />
                  <Bar dataKey="Workbooks" stackId="ref" fill="#0ea5e9" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {/* ========================================================================
          SECTION 4: SAVINGS BRIDGE, TIER ARBITRAGE, DCR & SPIKES (4 CHARTS)
         ======================================================================== */}
      {showSavings && (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          {/* CHART 13: Monthly SIEM Cost-Optimization Waterfall Bridge */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2 flex items-start justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-gray-900">
                  13. Monthly SIEM Cost-Optimization Bridge (Current → Target Bill)
                </h2>
                <p className="text-xs text-gray-500">
                  Decomposes achievable monthly savings across Commitment Tiers, Zombie Basic-tiering, and DCR filters.
                </p>
              </div>
            </div>

            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={waterfallData} margin={{ top: 8, right: 12, left: 6, bottom: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                  <XAxis dataKey="step" tick={{ fontSize: 10 }} interval={0} />
                  <YAxis
                    tick={{ fontSize: 11 }}
                    width={54}
                    tickFormatter={(v) => formatCompactUsd(Number(v))}
                  />
                  <Tooltip
                    formatter={(val: unknown, _n: unknown, item: { payload?: { kind?: string } }) => [
                      `${formatUsd(Number(val))}/mo`,
                      item?.payload?.kind === "saving" ? "Monthly Lever Savings" : "Monthly Run-Rate",
                    ]}
                  />
                  <Bar dataKey="amount" radius={[6, 6, 0, 0]}>
                    {waterfallData.map((w) => (
                      <Cell key={w.step} fill={w.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* CHART 14: Analytics ($4.30) vs. Basic ($0.65) vs. Auxiliary ($0.15) Tier Arbitrage */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2">
              <h2 className="text-sm font-semibold text-gray-900">
                14. Analytics vs. Basic vs. Auxiliary Tier-Switch Arbitrage
              </h2>
              <p className="text-xs text-gray-500">
                Monthly cost comparison for top Zombie / 0-rule tables across Azure Monitor ingestion plans.
              </p>
            </div>

            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={arbitrageCandidates}
                  margin={{ top: 8, right: 12, left: 6, bottom: 28 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                  <XAxis
                    dataKey="table_name"
                    angle={-25}
                    textAnchor="end"
                    interval={0}
                    height={52}
                    tick={{ fontSize: 10 }}
                  />
                  <YAxis
                    tick={{ fontSize: 11 }}
                    width={52}
                    tickFormatter={(v) => formatCompactUsd(Number(v))}
                  />
                  <Tooltip formatter={(val: unknown) => `${formatUsd(Number(val))}/mo`} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="Analytics" fill="#4f46e5" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="Basic" fill="#14b8a6" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="Auxiliary" fill="#94a3b8" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* CHART 15: Top DCR transformKql Monthly Savings Opportunities */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2">
              <h2 className="text-sm font-semibold text-gray-900">
                15. Top Ingestion-Time DCR <code className="font-mono">transformKql</code> Savings ($)
              </h2>
              <p className="text-xs text-gray-500">
                Click any bar to load its pre-validated Bicep &amp; KQL stream filter in the DCR Wizard.
              </p>
            </div>

            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topDcrChartData}
                  layout="vertical"
                  margin={{ top: 4, right: 18, left: 8, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                  <XAxis
                    type="number"
                    tick={{ fontSize: 11 }}
                    tickFormatter={(v) => formatCompactUsd(Number(v))}
                  />
                  <YAxis
                    type="category"
                    dataKey="table_name"
                    interval={0}
                    width={155}
                    tick={{ fontSize: 11 }}
                  />
                  <Tooltip
                    formatter={(val: unknown, _n: unknown, item: { payload?: { reduction_pct?: number; full_name?: string } }) => [
                      `Save ${formatUsd(Number(val))}/mo (−${item?.payload?.reduction_pct ?? 0}% volume)`,
                      item?.payload?.full_name ?? "DCR Filter",
                    ]}
                  />
                  <Bar
                    dataKey="savings_usd"
                    fill="#10b981"
                    radius={[0, 4, 4, 0]}
                    onClick={(d: unknown) => {
                      const r = d as { full_name?: string; reason?: string } | undefined;
                      if (r?.full_name) onOpenDcrWizard(r.full_name, r.reason);
                    }}
                    style={{ cursor: "pointer" }}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* CHART 16: Spike Surge Forensics & Commitment Tier Unit-Cost Curve */}
          <div className="rounded-2xl border bg-white p-5 shadow-xs xl:col-span-6">
            <div className="mb-2 flex flex-wrap items-start justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-gray-900">
                  {spikeOrTierSubView === "spikes"
                    ? "16. Ingestion Spike Surge (21d Baseline vs. Peak GB/d)"
                    : "16. Commitment Tier Effective $/GB & Breakeven Curve"}
                </h2>
                <p className="text-xs text-gray-500">
                  {spikeOrTierSubView === "spikes"
                    ? "Compares 21-day baseline vs. recent surge GB/d and excess monthly burn ($)."
                    : `Effective $/GB and total bill across 0–5,000 GB/d tiers at ${snapshot.avg_daily_gb.toFixed(1)} GB/d burn.`}
                </p>
              </div>
              <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setSpikeOrTierSubView("spikes")}
                  className={`rounded-md px-2 py-0.5 font-semibold ${
                    spikeOrTierSubView === "spikes"
                      ? "bg-white text-brand shadow-2xs"
                      : "text-gray-600"
                  }`}
                >
                  Spikes ({snapshot.spikes.length})
                </button>
                <button
                  type="button"
                  onClick={() => setSpikeOrTierSubView("tier_curve")}
                  className={`rounded-md px-2 py-0.5 font-semibold ${
                    spikeOrTierSubView === "tier_curve"
                      ? "bg-white text-brand shadow-2xs"
                      : "text-gray-600"
                  }`}
                >
                  Tier $/GB Curve
                </button>
              </div>
            </div>

            <div className="h-60 w-full">
              {spikeOrTierSubView === "spikes" && spikeChartData.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart
                    data={spikeChartData}
                    margin={{ top: 8, right: 12, left: 4, bottom: 24 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                    <XAxis
                      dataKey="table_name"
                      angle={-20}
                      textAnchor="end"
                      interval={0}
                      height={48}
                      tick={{ fontSize: 10 }}
                    />
                    <YAxis
                      yAxisId="gb"
                      tick={{ fontSize: 11 }}
                      width={46}
                      tickFormatter={(v) => `${v}G`}
                    />
                    <YAxis
                      yAxisId="usd"
                      orientation="right"
                      tick={{ fontSize: 11 }}
                      width={52}
                      tickFormatter={(v) => formatCompactUsd(Number(v))}
                    />
                    <Tooltip />
                    <Bar yAxisId="gb" dataKey="baseline_gb" name="21d Baseline GB/d" fill="#94a3b8" />
                    <Bar yAxisId="gb" dataKey="spike_gb" name="Spike Peak GB/d" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                    <Line
                      yAxisId="usd"
                      type="monotone"
                      dataKey="extra_usd"
                      name="Excess $/mo"
                      stroke="#b91c1c"
                      strokeWidth={2}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart
                    data={tierCurveData}
                    margin={{ top: 8, right: 12, left: 4, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                    <XAxis dataKey="label" tick={{ fontSize: 11 }} />
                    <YAxis
                      yAxisId="usd"
                      tick={{ fontSize: 11 }}
                      width={54}
                      tickFormatter={(v) => formatCompactUsd(Number(v))}
                    />
                    <YAxis
                      yAxisId="rate"
                      orientation="right"
                      tick={{ fontSize: 11 }}
                      width={46}
                      tickFormatter={(v) => `$${v}`}
                    />
                    <Tooltip
                      formatter={(val: unknown, name: unknown) =>
                        String(name) === "eff_usd_per_gb"
                          ? [`$${Number(val).toFixed(2)}/GB`, "Effective Unit Rate"]
                          : [`${formatUsd(Number(val))}/mo`, "Projected Monthly Bill"]
                      }
                    />
                    <Area
                      yAxisId="usd"
                      type="monotone"
                      dataKey="monthly_usd"
                      fill="#6366f1"
                      fillOpacity={0.14}
                      stroke="#4f46e5"
                      strokeWidth={2}
                    />
                    <Line
                      yAxisId="rate"
                      type="monotone"
                      dataKey="eff_usd_per_gb"
                      stroke="#10b981"
                      strokeWidth={2.5}
                      dot={{ r: 3 }}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ========================================================================
          HIGH-SCALE PAGINATED, SORTABLE & EXPANDABLE TABLE EXPLORER (100+ TABLES)
         ======================================================================== */}
      <div className="overflow-hidden rounded-2xl border bg-white shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-3.5">
          <div>
            <h3 className="text-sm font-semibold text-gray-900">
              Workspace Table Cost &amp; Detection Utilization Explorer ({sortedExplorerRows.length} tables)
            </h3>
            <p className="text-xs text-gray-500">
              Click column headers to sort, or click any table name to inspect exact Analytics Rules, Hunts &amp; Workbooks referencing it.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-1.5 text-xs text-gray-600">
              <span>Rows:</span>
              <select
                value={explorerPageSize}
                onChange={(e) => {
                  setExplorerPageSize(Number(e.target.value));
                  setExplorerPage(1);
                }}
                className="rounded-md border border-gray-300 bg-white px-2 py-1 text-xs font-medium"
              >
                {[15, 20, 30, 50, 100].map((sz) => (
                  <option key={sz} value={sz}>
                    {sz} / page
                  </option>
                ))}
              </select>
            </label>

            <button
              type="button"
              onClick={exportFilteredCsv}
              className="rounded-lg border border-gray-300 bg-white px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50"
            >
              ⬇ Export CSV ({sortedExplorerRows.length})
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b bg-gray-50 text-[11px] font-semibold uppercase tracking-wide text-gray-500">
              <tr>
                <th className="px-4 py-2.5">
                  <button
                    type="button"
                    onClick={() => toggleExplorerSort("table_name")}
                    className="inline-flex items-center gap-1 hover:text-gray-900"
                  >
                    Table Name {explorerSortKey === "table_name" ? (explorerSortDir === "asc" ? "↑" : "↓") : ""}
                  </button>
                </th>
                <th className="px-3 py-2.5">Domain</th>
                <th className="px-3 py-2.5">Plan</th>
                <th className="px-3 py-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => toggleExplorerSort("total_gb")}
                    className="inline-flex items-center gap-1 hover:text-gray-900"
                  >
                    30d GB {explorerSortKey === "total_gb" ? (explorerSortDir === "asc" ? "↑" : "↓") : ""}
                  </button>
                </th>
                <th className="px-3 py-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => toggleExplorerSort("daily_gb")}
                    className="inline-flex items-center gap-1 hover:text-gray-900"
                  >
                    Daily Avg {explorerSortKey === "daily_gb" ? (explorerSortDir === "asc" ? "↑" : "↓") : ""}
                  </button>
                </th>
                <th className="px-3 py-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => toggleExplorerSort("monthly_usd")}
                    className="inline-flex items-center gap-1 hover:text-gray-900"
                  >
                    Monthly Cost {explorerSortKey === "monthly_usd" ? (explorerSortDir === "asc" ? "↑" : "↓") : ""}
                  </button>
                </th>
                <th className="px-3 py-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => toggleExplorerSort("switchSavingsUsd")}
                    className="inline-flex items-center gap-1 hover:text-gray-900"
                  >
                    Basic Save {explorerSortKey === "switchSavingsUsd" ? (explorerSortDir === "asc" ? "↑" : "↓") : ""}
                  </button>
                </th>
                <th className="px-3 py-2.5 text-center">
                  <button
                    type="button"
                    onClick={() => toggleExplorerSort("referenced_by_count")}
                    className="inline-flex items-center gap-1 hover:text-gray-900"
                  >
                    R / H / W {explorerSortKey === "referenced_by_count" ? (explorerSortDir === "asc" ? "↑" : "↓") : ""}
                  </button>
                </th>
                <th className="px-3 py-2.5">Utilization</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {pagedExplorerRows.map((row) => {
                const isExpanded = expandedTable === row.table_name;
                return (
                  <tr key={row.table_name} className="group hover:bg-gray-50/80">
                    <td className="px-4 py-2.5">
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedTable((cur) =>
                            cur === row.table_name ? null : row.table_name,
                          )
                        }
                        className="text-left font-mono font-semibold text-gray-900 hover:text-brand"
                      >
                        <span className="mr-1 text-[10px] text-gray-400">
                          {isExpanded ? "▼" : "▶"}
                        </span>
                        {row.table_name}
                      </button>
                      {isExpanded && (
                        <div className="mt-2 max-w-md space-y-1.5 rounded-xl border border-gray-200 bg-gray-50 p-2.5 font-sans text-[11px] text-gray-700">
                          <div>
                            <strong>Solution:</strong> {row.solution || "LogManagement"}
                          </div>
                          <div>
                            <strong>Scheduled Rules ({row.rulesCount}):</strong>{" "}
                            {row.referenced_by_rules?.length
                              ? row.referenced_by_rules.slice(0, 6).join(", ") +
                                (row.referenced_by_rules.length > 6
                                  ? ` (+${row.referenced_by_rules.length - 6} more)`
                                  : "")
                              : "None"}
                          </div>
                          <div>
                            <strong>Hunting Queries ({row.huntsCount}):</strong>{" "}
                            {row.referenced_by_hunts?.length
                              ? row.referenced_by_hunts.slice(0, 6).join(", ") +
                                (row.referenced_by_hunts.length > 6
                                  ? ` (+${row.referenced_by_hunts.length - 6} more)`
                                  : "")
                              : "None"}
                          </div>
                          {row.workbooksCount > 0 && (
                            <div>
                              <strong>Workbooks ({row.workbooksCount}):</strong>{" "}
                              {row.referenced_by_workbooks?.join(", ")}
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-[11px] text-gray-600">{row.domain}</td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${planBadgeCls(
                          row.plan,
                        )}`}
                      >
                        {row.plan}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-gray-700">
                      {row.total_gb.toFixed(1)} GB
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-gray-700">
                      {row.daily_gb.toFixed(2)} GB/d
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono font-semibold text-gray-900">
                      {formatUsd(row.monthly_usd)}/mo
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-emerald-700">
                      {row.switchSavingsUsd > 0 ? `${formatUsd(row.switchSavingsUsd)}/mo` : "—"}
                    </td>
                    <td
                      className="px-3 py-2.5 text-center font-mono text-[11px] text-gray-700"
                      title={`${row.rulesCount} rules · ${row.huntsCount} hunts · ${row.workbooksCount} workbooks`}
                    >
                      {row.rulesCount} / {row.huntsCount} / {row.workbooksCount}
                    </td>
                    <td className="px-3 py-2.5">
                      {row.is_zombie ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-900">
                          🧟 Zombie
                        </span>
                      ) : row.rulesCount === 0 && row.huntsCount + row.workbooksCount > 0 ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-violet-200 bg-violet-50 px-2 py-0.5 text-[10px] font-medium text-violet-800">
                          🔎 Hunt-Only ({row.referenced_by_count})
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[10px] font-medium text-emerald-800">
                          ✓ Active ({row.referenced_by_count})
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => onOpenDcrWizard(row.table_name)}
                          className="rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-700 hover:border-brand hover:text-brand"
                        >
                          🪄 DCR
                        </button>
                        {canAuthorRules && (
                          <Link
                            to={`/rule-studio?table=${encodeURIComponent(row.table_name)}`}
                            className="rounded-md border border-brand/20 bg-brand/5 px-2 py-1 text-[11px] font-medium text-brand hover:bg-brand/10"
                          >
                            📐 Rule
                          </Link>
                        )}
                        <button
                          type="button"
                          onClick={() =>
                            onAskAgent(
                              `Profile Sentinel table ${row.table_name} (${row.daily_gb.toFixed(2)} GB/d, ${formatUsd(row.monthly_usd)}/mo on ${row.plan}, ${row.rulesCount} rules / ${row.huntsCount} hunts): sample top noisy columns/event types and recommend safe DCR filtering or Basic Logs migration.`,
                            )
                          }
                          title="Inspect table in Hunt Chat"
                          className="rounded-md border border-gray-200 bg-white px-1.5 py-1 text-[11px] text-gray-600 hover:bg-gray-50"
                        >
                          💬
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Explorer Footer Pagination */}
        {totalExplorerPages > 1 && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t bg-gray-50/60 px-5 py-2.5 text-xs text-gray-600">
            <span>
              Showing {(clampedExplorerPage - 1) * explorerPageSize + 1}–
              {Math.min(
                sortedExplorerRows.length,
                clampedExplorerPage * explorerPageSize,
              )}{" "}
              of {sortedExplorerRows.length} tables
            </span>
            <div className="inline-flex items-center gap-1.5">
              <button
                type="button"
                disabled={clampedExplorerPage <= 1}
                onClick={() => setExplorerPage(1)}
                className="rounded border bg-white px-2 py-1 text-[11px] font-medium hover:bg-gray-50 disabled:opacity-40"
              >
                « First
              </button>
              <button
                type="button"
                disabled={clampedExplorerPage <= 1}
                onClick={() => setExplorerPage((p) => Math.max(1, p - 1))}
                className="rounded border bg-white px-2.5 py-1 text-[11px] font-medium hover:bg-gray-50 disabled:opacity-40"
              >
                ‹ Prev
              </button>
              <span className="px-2 font-mono text-xs font-semibold text-gray-800">
                Page {clampedExplorerPage} / {totalExplorerPages}
              </span>
              <button
                type="button"
                disabled={clampedExplorerPage >= totalExplorerPages}
                onClick={() => setExplorerPage((p) => Math.min(totalExplorerPages, p + 1))}
                className="rounded border bg-white px-2.5 py-1 text-[11px] font-medium hover:bg-gray-50 disabled:opacity-40"
              >
                Next ›
              </button>
              <button
                type="button"
                disabled={clampedExplorerPage >= totalExplorerPages}
                onClick={() => setExplorerPage(totalExplorerPages)}
                className="rounded border bg-white px-2 py-1 text-[11px] font-medium hover:bg-gray-50 disabled:opacity-40"
              >
                Last »
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
