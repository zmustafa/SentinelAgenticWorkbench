import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { feature } from "topojson-client";
import worldCountries110m from "world-atlas/countries-110m.json";
import {
  api,
  type RecentItem,
  type SocConnectorHealthPill,
  type SocGeoThreat,
  type SocIncidentPreview,
  type SocOverviewKpis,
  type WarRoomRunSummary,
} from "../api";
import { syncDemoClientState, usePersistedState } from "../utils/persistedState";
import { queryKeys } from "../queryKeys";
import { useAuth } from "./AuthContext";
import { announceRecentChanged, recentItemIcon, useRecentItems } from "./RecentItems";
import { roleLabel } from "../utils/roleLabel";
import { formatError } from "../utils/format";

const PROVIDER_LABELS: Record<string, string> = {
  openai: "OpenAI",
  openai_eu: "OpenAI (EU)",
  azure_openai: "Azure OpenAI",
  azure_foundry: "Azure Foundry",
  github: "GitHub Models",
  github_copilot: "GitHub Copilot",
  chatgpt: "ChatGPT OAuth",
  claude: "Claude API",
  claude_oauth: "Claude OAuth",
  gemini: "Google Gemini",
  grok: "Grok (xAI)",
  mistral: "Mistral",
  openrouter: "OpenRouter",
  ollama: "Ollama (local)",
  lmstudio: "LM Studio (local)",
};

const MAP_WIDTH = 960;
const MAP_HEIGHT = 440;
const MAP_MAX_LAT = 84;
const MAP_MIN_LAT = -58;
// Defended multi-cloud hub (US-East / Azure East US + AWS us-east-1)
const DEFENDED_HUB_LON_LAT: [number, number] = [-77.48, 39.04];

function projectLonLat(lon: number, lat: number): [number, number] {
  const clampedLon = Math.max(-180, Math.min(180, Number.isFinite(lon) ? lon : 0));
  const clampedLat = Math.max(MAP_MIN_LAT, Math.min(MAP_MAX_LAT, Number.isFinite(lat) ? lat : 0));
  const x = ((clampedLon + 180) / 360) * MAP_WIDTH;
  const y = ((MAP_MAX_LAT - clampedLat) / (MAP_MAX_LAT - MAP_MIN_LAT)) * MAP_HEIGHT;
  return [x, y];
}

type GeoPosition = number[];
type GeoGeometry =
  | { type: "Polygon"; coordinates: GeoPosition[][] }
  | { type: "MultiPolygon"; coordinates: GeoPosition[][][] }
  | { type: string; coordinates?: unknown };

function ringToSvgPath(ring: GeoPosition[]): string {
  if (!Array.isArray(ring) || ring.length < 2) return "";
  let d = "";
  let prevLon: number | null = null;

  for (let i = 0; i < ring.length; i++) {
    const pt = ring[i];
    if (!Array.isArray(pt) || pt.length < 2) continue;
    const lon = Number(pt[0]);
    const lat = Number(pt[1]);
    if (!Number.isFinite(lon) || !Number.isFinite(lat)) continue;
    const [x, y] = projectLonLat(lon, lat);
    // Break subpaths when crossing the ±180° antimeridian so polygons never streak horizontally.
    const crossedAntimeridian = prevLon !== null && Math.abs(lon - prevLon) > 170;
    const cmd = i === 0 || crossedAntimeridian ? "M" : "L";
    d += `${cmd}${x.toFixed(1)},${y.toFixed(1)}`;
    prevLon = lon;
  }
  return d ? `${d}Z` : "";
}

function geometryToSvgPath(geom: GeoGeometry | null | undefined): string {
  if (!geom) return "";
  if (geom.type === "Polygon" && Array.isArray(geom.coordinates)) {
    return geom.coordinates.map(ringToSvgPath).join(" ");
  }
  if (geom.type === "MultiPolygon" && Array.isArray(geom.coordinates)) {
    return geom.coordinates
      .map((poly) => (Array.isArray(poly) ? poly.map(ringToSvgPath).join(" ") : ""))
      .join(" ");
  }
  return "";
}

let _cachedWorldSvgPaths: string[] | null = null;
function getWorldCountrySvgPaths(): string[] {
  if (_cachedWorldSvgPaths) return _cachedWorldSvgPaths;
  try {
    const topo = worldCountries110m as unknown as Parameters<typeof feature>[0] & {
      objects?: Record<string, Parameters<typeof feature>[1]>;
    };
    const obj = topo?.objects?.countries ?? topo?.objects?.land;
    if (!obj) {
      _cachedWorldSvgPaths = [];
      return _cachedWorldSvgPaths;
    }
    const geo = feature(topo, obj) as unknown as {
      type: string;
      features?: Array<{ geometry?: GeoGeometry }>;
      geometry?: GeoGeometry;
    };
    if (geo.type === "FeatureCollection" && Array.isArray(geo.features)) {
      _cachedWorldSvgPaths = geo.features
        .map((f) => geometryToSvgPath(f.geometry))
        .filter(Boolean);
    } else if (geo.geometry) {
      const single = geometryToSvgPath(geo.geometry);
      _cachedWorldSvgPaths = single ? [single] : [];
    } else {
      _cachedWorldSvgPaths = [];
    }
  } catch {
    _cachedWorldSvgPaths = [];
  }
  return _cachedWorldSvgPaths;
}

function humanize(id: string): string {
  return id
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim();
}

function providerLabel(id: string): string {
  return PROVIDER_LABELS[id] ?? humanize(id);
}

function pickKpiNumber(
  kpis: Partial<SocOverviewKpis> | undefined,
  keys: string[],
  fallback = 0,
): number {
  if (!kpis) return fallback;
  for (const key of keys) {
    const val = kpis[key];
    if (typeof val === "number" && Number.isFinite(val)) return val;
    if (typeof val === "string" && val.trim() !== "" && Number.isFinite(Number(val))) {
      return Number(val);
    }
  }
  return fallback;
}

function threatRiskColor(threat: SocGeoThreat): {
  hex: string;
  badgeCls: string;
  label: string;
} {
  const r = (threat.risk_level ?? threat.severity ?? threat.verdict ?? "medium").toLowerCase();
  if (r.includes("crit") || r.includes("high") || r.includes("malicious") || r === "true_positive") {
    return {
      hex: "#e11d48",
      badgeCls: "border-rose-300 bg-rose-50 text-rose-800",
      label: "HIGH RISK",
    };
  }
  if (r.includes("benign") || r.includes("scan") || r.includes("low")) {
    return {
      hex: "#0284c7",
      badgeCls: "border-sky-300 bg-sky-50 text-sky-800",
      label: r.includes("scan") ? "SCANNER" : "BENIGN / LOW",
    };
  }
  return {
    hex: "#d97706",
    badgeCls: "border-amber-300 bg-amber-50 text-amber-900",
    label: "SUSPICIOUS",
  };
}

function connectorPillMeta(pill: SocConnectorHealthPill): {
  isSilent: boolean;
  isWarning: boolean;
  isUnknown: boolean;
  badgeText: string;
  cls: string;
  dotCls: string;
} {
  const st = (pill.status ?? "").toLowerCase();
  const hours = pill.silent_hours ?? pill.hours_since_last_event ?? pill.last_seen_hours_ago;
  const isUnknown = st === "unknown" || st === "unverified";
  const isExplicitHealthy = st === "healthy" || st === "ok" || st === "connected";
  const isSilent =
    !isUnknown &&
    (st.includes("silent") ||
      st.includes("dead") ||
      st.includes("offline") ||
      (!isExplicitHealthy && hours != null && hours >= 12));
  const isWarning = !isSilent && !isUnknown && (st.includes("degrad") || st.includes("warn") || st.includes("stale"));

  if (isUnknown) {
    const unknownLabel =
      pill.status_label ||
      pill.badge ||
      (pill.daily_gb != null && pill.daily_gb > 0 ? `UNVERIFIED · ${pill.daily_gb.toFixed(1)} GB/d` : "UNVERIFIED");
    return {
      isSilent: false,
      isWarning: false,
      isUnknown: true,
      badgeText: unknownLabel,
      cls: "border-slate-300 bg-slate-50 text-slate-700 hover:border-slate-400",
      dotCls: "bg-slate-400",
    };
  }

  if (isSilent) {
    const label =
      pill.status_label ||
      pill.badge ||
      (hours != null ? `SILENT ${Math.round(hours)}h` : "SILENT");
    return {
      isSilent: true,
      isWarning: false,
      isUnknown: false,
      badgeText: label,
      cls: "border-rose-300 bg-rose-50 text-rose-900 ring-1 ring-rose-200",
      dotCls: "bg-rose-500 animate-ping",
    };
  }
  if (isWarning) {
    const warnDetail =
      pill.status_label ||
      pill.badge ||
      (pill.daily_gb != null ? `SPIKE · ${pill.daily_gb.toFixed(1)} GB/d` : "WARNING");
    return {
      isSilent: false,
      isWarning: true,
      isUnknown: false,
      badgeText: warnDetail,
      cls: "border-amber-300 bg-amber-50 text-amber-900",
      dotCls: "bg-amber-500",
    };
  }
  const metaParts: string[] = [];
  if (pill.status_label || pill.badge) metaParts.push(String(pill.status_label ?? pill.badge));
  else if (pill.eps != null) metaParts.push(`${pill.eps} EPS`);
  else if (pill.daily_gb != null && pill.daily_gb > 0) metaParts.push(`LIVE · ${pill.daily_gb.toFixed(1)} GB/d`);
  else metaParts.push("LIVE");

  return {
    isSilent: false,
    isWarning: false,
    isUnknown: false,
    badgeText: metaParts[0],
    cls: "border-emerald-200 bg-emerald-50/70 text-slate-800 hover:border-emerald-300",
    dotCls: "bg-emerald-500",
  };
}

function formatIncidentSeverityCls(sev: string): string {
  const s = sev.toLowerCase();
  if (s === "high" || s === "critical") {
    return "border-rose-200 bg-rose-100 text-rose-800";
  }
  if (s === "medium") {
    return "border-amber-200 bg-amber-100 text-amber-900";
  }
  if (s === "low") {
    return "border-sky-200 bg-sky-100 text-sky-800";
  }
  return "border-slate-200 bg-slate-100 text-slate-700";
}

function formatWarRoomVerdictBadge(verdict: string | null | undefined): {
  label: string;
  cls: string;
} {
  const v = (verdict ?? "").toLowerCase();
  if (v === "true_positive") {
    return { label: "TRUE POSITIVE", cls: "border-rose-200 bg-rose-100 text-rose-800" };
  }
  if (v === "benign_positive") {
    return { label: "BENIGN POSITIVE", cls: "border-sky-200 bg-sky-100 text-sky-800" };
  }
  if (v === "false_positive") {
    return { label: "FALSE POSITIVE", cls: "border-emerald-200 bg-emerald-100 text-emerald-800" };
  }
  return {
    label: verdict ? verdict.replace(/_/g, " ").toUpperCase() : "RUNNING",
    cls: "border-violet-200 bg-violet-100 text-violet-800",
  };
}

function extractIncidentEntityStrings(inc: SocIncidentPreview): string[] {
  const raw = inc.entities ?? inc.entities_json ?? [];
  if (!Array.isArray(raw)) {
    if (raw && typeof raw === "object") {
      const vals: string[] = [];
      for (const v of Object.values(raw as Record<string, unknown>)) {
        if (Array.isArray(v)) {
          for (const item of v) {
            if (typeof item === "string" && item.trim()) vals.push(item.trim());
          }
        }
      }
      return Array.from(new Set(vals));
    }
    return [];
  }
  const out: string[] = [];
  for (const e of raw) {
    if (!e) continue;
    if (typeof e === "string") {
      if (e.trim()) out.push(e.trim());
      continue;
    }
    const rec = e as Record<string, unknown>;
    if ("$ref" in rec && !("Type" in rec) && !("type" in rec)) continue;
    const cand = String(
      rec.value ??
        rec.address ??
        rec.Address ??
        rec.upn ??
        rec.UserPrincipalName ??
        rec.HostName ??
        rec.ResourceName ??
        rec.AccountName ??
        rec.name ??
        rec.Name ??
        "",
    ).trim();
    if (cand && !out.includes(cand)) out.push(cand);
  }
  return out;
}

export function DashboardPanel() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { user, has, isAdmin } = useAuth();

  const canChat = isAdmin || has("chat.use");
  const canWarRoom = isAdmin || has("warroom.run");
  const canIncidents = isAdmin || has("incidents.read");
  const canGraph = isAdmin || has("graph.read");
  const canCases = isAdmin || has("cases.read");
  const canEvidence = isAdmin || has("evidence.read");
  const canCoverage = isAdmin || has("coverage.read");
  const canFinOps = isAdmin || has("finops.read");
  const canHealth = isAdmin || has("health.read");
  const canEntra = isAdmin || has("entra.read");
  const canManageConnections = isAdmin || has("connections.manage");
  const canDemo = isAdmin || has("demo.manage") || has("connections.manage");

  const [selectedWorkspaceId, setSelectedWorkspaceId] = usePersistedState<string>(
    "saw.dashboard.primaryWorkspace",
    "",
  );
  const [selectedThreatIp, setSelectedThreatIp] = useState<string | null>(null);
  const [loadingDemo, setLoadingDemo] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [demoError, setDemoError] = useState<string>("");

  const activeLlmQ = useQuery({
    queryKey: ["activeLlm"],
    queryFn: api.activeLlm,
    staleTime: 60_000,
    retry: false,
  });

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });

  const demoStatusQ = useQuery({
    queryKey: ["demoStatus"],
    queryFn: api.demoStatus,
    enabled: canDemo,
    staleTime: 60_000,
    retry: false,
  });

  const socOverviewQ = useQuery({
    queryKey: ["socOverview", selectedWorkspaceId || "default"],
    queryFn: () => api.socOverview(selectedWorkspaceId || undefined),
    staleTime: 20_000,
    retry: false,
  });

  const recentItemsQ = useRecentItems(8);

  const workspaces = workspacesQ.data?.workspaces ?? [];
  const demoLoaded =
    Boolean(socOverviewQ.data?.demo_loaded) ||
    Boolean(demoStatusQ.data?.loaded) ||
    workspaces.some((w) => w.is_demo);

  useEffect(() => {
    if (!workspacesQ.isSuccess) return;
    if (workspaces.length === 0) {
      if (selectedWorkspaceId) setSelectedWorkspaceId("");
      return;
    }
    if (!selectedWorkspaceId || !workspaces.some((w) => w.id === selectedWorkspaceId)) {
      const def =
        workspaces.find((w) => w.is_default) ??
        workspaces.find((w) => w.is_demo) ??
        workspaces[0];
      if (def) setSelectedWorkspaceId(def.id);
    }
  }, [workspacesQ.isSuccess, selectedWorkspaceId, workspaces, setSelectedWorkspaceId]);

  const overview = socOverviewQ.data;
  const kpis = overview?.kpis;
  const geoThreats: SocGeoThreat[] = useMemo(
    () => (Array.isArray(overview?.geo_threats) ? overview.geo_threats : []),
    [overview?.geo_threats],
  );
  const recentIncidents: SocIncidentPreview[] = useMemo(
    () => (Array.isArray(overview?.recent_incidents) ? overview.recent_incidents : []),
    [overview?.recent_incidents],
  );
  const recentWarRoomRuns: WarRoomRunSummary[] = useMemo(
    () => (Array.isArray(overview?.recent_warroom_runs) ? overview.recent_warroom_runs : []),
    [overview?.recent_warroom_runs],
  );
  const connectorStrip: SocConnectorHealthPill[] = useMemo(
    () => (Array.isArray(overview?.connector_strip) ? overview.connector_strip : []),
    [overview?.connector_strip],
  );

  // Auto-focus the highest-priority Geo-IP threat marker
  useEffect(() => {
    if (geoThreats.length === 0) {
      setSelectedThreatIp(null);
      return;
    }
    if (!selectedThreatIp || !geoThreats.some((g) => (g.ip || g.indicator) === selectedThreatIp)) {
      const firstKey = geoThreats[0].ip || geoThreats[0].indicator || null;
      setSelectedThreatIp(firstKey);
    }
  }, [geoThreats, selectedThreatIp]);

  const selectedThreat = useMemo(
    () =>
      geoThreats.find((g) => (g.ip || g.indicator) === selectedThreatIp) ??
      geoThreats[0] ??
      null,
    [geoThreats, selectedThreatIp],
  );

  const worldSvgPaths = useMemo(() => getWorldCountrySvgPaths(), []);
  const [hubX, hubY] = useMemo(
    () => projectLonLat(DEFENDED_HUB_LON_LAT[0], DEFENDED_HUB_LON_LAT[1]),
    [],
  );

  // 8 Canonical SOC KPI values
  const connectedWorkspacesCount = pickKpiNumber(
    kpis,
    ["connected_workspaces", "workspaces_count", "workspaces"],
    workspaces.length,
  );
  const activeIncidentsCount = pickKpiNumber(kpis, ["active_incidents", "incidents_active"], 0);
  const highSeverityIncidentsCount = pickKpiNumber(
    kpis,
    ["high_severity_incidents", "high_incidents", "critical_high_incidents"],
    0,
  );
  const openCasesCount = pickKpiNumber(kpis, ["open_cases", "cases_open"], 0);
  const pendingSoarCount = pickKpiNumber(
    kpis,
    ["pending_soar_approvals", "pending_approvals", "soar_pending"],
    0,
  );
  const ingestion24hGb = pickKpiNumber(
    kpis,
    ["billable_ingestion_24h_gb", "ingestion_24h_gb", "daily_billable_gb", "billable_gb_24h"],
    0,
  );
  const zombieTablesCount = pickKpiNumber(
    kpis,
    ["zombie_tables_found", "zombie_tables", "zombie_tables_count"],
    0,
  );
  const silentConnectorsCount = pickKpiNumber(
    kpis,
    ["silent_connectors", "silent_connectors_count", "silent_sources"],
    0,
  );

  const noWorkspacesYet =
    !workspacesQ.isLoading && workspaces.length === 0 && !demoLoaded;

  const userName =
    (user?.display_name && user.display_name.trim()) ||
    (user?.email ? user.email.split("@")[0] : "") ||
    "Commander";
  const effectiveProvider = activeLlmQ.data?.provider ?? "";
  const effectiveModel = activeLlmQ.data?.model ?? "";

  async function handleLoadDemo() {
    if (loadingDemo) return;
    setLoadingDemo(true);
    setDemoError("");
    try {
      const res = await api.loadDemoWorkspace();
      if (res.workspace_id) setSelectedWorkspaceId(res.workspace_id);
      await syncDemoClientState(qc, "load", res.workspace_id);
    } catch (err) {
      setDemoError(formatError(err));
    } finally {
      setLoadingDemo(false);
    }
  }

  async function handleRefresh() {
    setRefreshing(true);
    try {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["socOverview"] }),
        qc.invalidateQueries({ queryKey: ["workspaces"] }),
        qc.invalidateQueries({ queryKey: ["demoStatus"] }),
        qc.invalidateQueries({ queryKey: queryKeys.dashboard.recentItems }),
      ]);
    } finally {
      setRefreshing(false);
    }
  }

  function launchHuntChat(prompt: string, wsId?: string | null) {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          connectionId: wsId || selectedWorkspaceId || undefined,
          prompt,
          thinkingLevel: "normal",
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  async function launchWarRoomForLead(
    prompt: string,
    incidentNumber?: number | null,
    wsId?: string | null,
  ) {
    const targetWs = wsId || selectedWorkspaceId || undefined;
    if (canWarRoom) {
      try {
        const created = await api.createWarRoomRun({
          workspace_id: targetWs,
          ...(incidentNumber != null ? { incident_number: incidentNumber } : {}),
          seed_prompt: prompt,
          background: true,
        });
        qc.setQueryData(["warroomRun", created.id], created);
        qc.setQueryData<{ runs: Array<Record<string, unknown>> }>(["warroomRuns"], (prev) => {
          const rest = (prev?.runs ?? []).filter((r) => r.id !== created.id);
          return { runs: [created as unknown as Record<string, unknown>, ...rest] };
        });
        void qc.invalidateQueries({ queryKey: ["warroomRuns"] });
        navigate(`/warroom/${encodeURIComponent(created.id)}`);
        return;
      } catch {
        /* fall back to query-string launcher below */
      }
    }
    const q = new URLSearchParams();
    q.set("seed", prompt);
    if (incidentNumber != null) q.set("incident", String(incidentNumber));
    if (targetWs) q.set("workspace", targetWs);
    navigate(`/warroom?${q.toString()}`);
  }

  async function changeRecent(item: RecentItem, action: "pin" | "remove") {
    if (action === "pin") await api.pinRecentItem(item.id, !item.pinned);
    else await api.removeRecentItem(item.id);
    await qc.invalidateQueries({ queryKey: queryKeys.dashboard.recentItems });
    announceRecentChanged();
  }

  async function clearRecent() {
    await api.clearRecentItems(false);
    await qc.invalidateQueries({ queryKey: queryKeys.dashboard.recentItems });
    announceRecentChanged();
  }

  return (
    <div className="h-full overflow-y-auto bg-slate-100/80">
      <div className="mx-auto w-full max-w-[1600px] space-y-5 p-5 lg:p-6">
        {/* Top SOC Command Header */}
        <section className="rounded-2xl border border-slate-200 bg-linear-to-r from-white via-indigo-50/40 to-sky-50/60 p-5 text-slate-900 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex min-w-0 items-center gap-3.5">
              <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-indigo-200 bg-indigo-50 text-2xl">
                🛡️
              </span>
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="truncate text-xl font-bold tracking-tight text-slate-900">
                    SOC Command Center · {userName}
                  </h1>
                  <span className="rounded-full border border-slate-200 bg-white px-2.5 py-0.5 text-[11px] font-semibold text-slate-700">
                    {roleLabel(user?.active_role || user?.role) || "SOC Analyst"}
                  </span>
                  {demoLoaded && (
                    <span className="rounded-full border border-emerald-300 bg-emerald-50 px-2.5 py-0.5 text-[11px] font-bold text-emerald-800">
                      🎬 Operation CloudPivot Active
                    </span>
                  )}
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-600">
                  {effectiveProvider && (
                    <span className="font-medium text-slate-700">
                      🧠 {providerLabel(effectiveProvider)}
                      {effectiveModel ? ` · ${effectiveModel}` : ""}
                    </span>
                  )}
                  {workspaces.length > 0 && (
                    <>
                      <span className="text-slate-400">•</span>
                      <label className="inline-flex items-center gap-1.5">
                        <span className="font-medium text-slate-600">Workspace:</span>
                        <select
                          aria-label="Active Sentinel Workspace"
                          value={selectedWorkspaceId}
                          onChange={(e) => setSelectedWorkspaceId(e.target.value)}
                          className="rounded-lg border border-slate-300 bg-white px-2 py-0.5 text-xs font-semibold text-slate-900 focus:border-indigo-500 focus:outline-hidden"
                        >
                          {workspaces.map((ws) => (
                            <option key={ws.id} value={ws.id}>
                              {ws.display_name || ws.workspace_name}
                            </option>
                          ))}
                        </select>
                      </label>
                    </>
                  )}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {canWarRoom && (
                <Link
                  to="/warroom"
                  className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-bold text-white shadow-xs transition hover:bg-indigo-700"
                >
                  <span aria-hidden>🕵️</span>
                  <span>Launch SOC War Room</span>
                </Link>
              )}
              {canChat && (
                <Link
                  to="/chat"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-50"
                >
                  <span aria-hidden>💬</span>
                  <span>New Hunt Chat</span>
                </Link>
              )}
              {canGraph && (
                <Link
                  to="/graph"
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50"
                >
                  <span aria-hidden>🕸️</span>
                  <span>Attack Graph</span>
                </Link>
              )}
              <button
                type="button"
                onClick={() => void handleRefresh()}
                disabled={refreshing}
                className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:opacity-50"
              >
                {refreshing ? "⟳ Refreshing…" : "⟳ Refresh"}
              </button>
            </div>
          </div>
        </section>

        {/* 1-Click Load Operation CloudPivot Demo CTA when zero workspaces exist */}
        {noWorkspacesYet && (
          <section className="rounded-2xl border-2 border-emerald-200 bg-emerald-50/70 p-5 text-slate-900 shadow-xs">
            <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
              <div className="space-y-1">
                <div className="inline-flex items-center gap-1.5 rounded-full border border-emerald-300 bg-emerald-100 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-emerald-900">
                  🎬 Zero-Credential Synthetic Multi-Cloud Breach Lab
                </div>
                <h2 className="text-base font-bold text-slate-900">
                  No Microsoft Sentinel Workspaces Connected Yet — Load Operation CloudPivot in 1 Click
                </h2>
                <p className="max-w-3xl text-xs leading-relaxed text-slate-700">
                  Populate <code className="rounded bg-white px-1 text-emerald-900">contoso-global-sec-ws</code> with synthetic AWS VPC Flow, AWS CloudTrail STS theft (<code className="rounded bg-white px-1 text-indigo-900">198.51.100.77</code> → <code className="rounded bg-white px-1 text-indigo-900">ProdWorkerRole</code>), Entra ID <code className="rounded bg-white px-1 text-indigo-900">SigninLogs</code>, Key Vault exfiltration, Zombie Tables, and Silent Connector telemetry — or onboard a live workspace.
                </p>
                {demoError && (
                  <p className="text-xs font-medium text-rose-800" role="alert">
                    ⚠ {demoError}
                  </p>
                )}
              </div>

              <div className="flex shrink-0 flex-wrap items-center gap-2.5">
                {canDemo && (
                  <button
                    type="button"
                    onClick={() => void handleLoadDemo()}
                    disabled={loadingDemo}
                    className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-xs font-extrabold text-white shadow-sm transition hover:bg-emerald-700 disabled:opacity-50"
                  >
                    <span aria-hidden>🎬</span>
                    <span>
                      {loadingDemo
                        ? "Loading Operation CloudPivot…"
                        : "Load Operation CloudPivot Demo"}
                    </span>
                  </button>
                )}
                {canManageConnections && (
                  <Link
                    to="/admin/tenants"
                    className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-4 py-2.5 text-xs font-semibold text-slate-800 hover:bg-slate-50"
                  >
                    <span>🏢 Connect Live Workspace</span>
                  </Link>
                )}
              </div>
            </div>
          </section>
        )}

        {/* 8 SOC KPI Cards */}
        <section aria-label="SOC Key Performance Indicators">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 2xl:grid-cols-8">
            <SocKpiCard
              to={canIncidents ? "/incidents" : "/dashboard"}
              icon="🚨"
              label="Active Incidents"
              value={String(activeIncidentsCount)}
              tone={activeIncidentsCount > 0 ? "amber" : "neutral"}
              loading={socOverviewQ.isLoading}
            />
            <SocKpiCard
              to={canIncidents ? "/incidents" : "/dashboard"}
              icon="🔥"
              label="High-Severity"
              value={String(highSeverityIncidentsCount)}
              tone={highSeverityIncidentsCount > 0 ? "crimson" : "neutral"}
              loading={socOverviewQ.isLoading}
            />
            <SocKpiCard
              to={canCases ? "/cases" : "/dashboard"}
              icon="🗂️"
              label="Open Cases"
              value={String(openCasesCount)}
              tone={openCasesCount > 0 ? "sky" : "neutral"}
              loading={socOverviewQ.isLoading}
            />
            <SocKpiCard
              to={canIncidents ? "/approvals" : "/dashboard"}
              icon="✅"
              label="Pending SOAR"
              value={String(pendingSoarCount)}
              tone={pendingSoarCount > 0 ? "violet" : "neutral"}
              loading={socOverviewQ.isLoading}
            />
            <SocKpiCard
              to={canFinOps ? "/finops" : "/dashboard"}
              icon="📊"
              label="24h Ingestion"
              value={`${ingestion24hGb.toFixed(1)} GB`}
              tone="neutral"
              loading={socOverviewQ.isLoading}
            />
            <SocKpiCard
              to={canFinOps ? "/finops/zombie-tables" : "/dashboard"}
              icon="🧟"
              label="Zombie Tables"
              value={String(zombieTablesCount)}
              tone={zombieTablesCount > 0 ? "amber" : "neutral"}
              loading={socOverviewQ.isLoading}
            />
            <SocKpiCard
              to={canHealth ? "/connector-health" : "/dashboard"}
              icon="📡"
              label="Silent Sources"
              value={String(silentConnectorsCount)}
              tone={silentConnectorsCount > 0 ? "crimson" : "emerald"}
              loading={socOverviewQ.isLoading}
            />
            <SocKpiCard
              to={canManageConnections ? "/admin/tenants" : "/incidents"}
              icon="🏢"
              label="Workspaces"
              value={String(connectedWorkspacesCount)}
              sub={demoLoaded ? "Demo active" : undefined}
              tone={connectedWorkspacesCount > 0 ? "emerald" : "neutral"}
              loading={socOverviewQ.isLoading}
            />
          </div>
        </section>

        {/* Connector Health Strip */}
        <section className="rounded-2xl border border-slate-200 bg-white px-4 py-3.5 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-sm">📡</span>
              <h2 className="text-xs font-bold uppercase tracking-wider text-slate-800">
                Live Telemetry &amp; Connector Health Strip
              </h2>
              {silentConnectorsCount > 0 && (
                <span className="rounded-full border border-rose-200 bg-rose-100 px-2 py-0.5 text-[10px] font-extrabold text-rose-800">
                  {silentConnectorsCount} Silent {silentConnectorsCount === 1 ? "Anomaly" : "Anomalies"}
                </span>
              )}
            </div>
            {canHealth && (
              <Link
                to="/connector-health"
                className="text-xs font-semibold text-brand hover:underline"
              >
                Open Silent Source Radar →
              </Link>
            )}
          </div>

          {connectorStrip.length === 0 ? (
            <p className="mt-2 text-xs text-slate-500">
              {socOverviewQ.isLoading
                ? "Checking workspace table heartbeats…"
                : "Connect a Sentinel workspace or load the Operation CloudPivot demo to monitor live ingestion heartbeats."}
            </p>
          ) : (
            <div className="mt-2.5 flex flex-wrap items-center gap-2">
              {connectorStrip.map((pill, idx) => {
                const label = pill.id || pill.name || pill.table_name || pill.connector || pill.source || `Source ${idx + 1}`;
                const meta = connectorPillMeta(pill);
                return (
                  <button
                    key={`${label}-${idx}`}
                    type="button"
                    onClick={() => {
                      if (meta.isSilent && canChat) {
                        launchHuntChat(
                          `Investigate silent connector "${label}" (${meta.badgeText}) across Heartbeat and ingestion tables to determine when telemetry flatlined.`,
                        );
                      } else if (canHealth) {
                        navigate("/connector-health");
                      }
                    }}
                    title={
                      pill.detail ||
                      (meta.isSilent
                        ? `Click to investigate silent log source ${label}`
                        : `${label} ingestion healthy`)
                    }
                    className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs transition ${meta.cls}`}
                  >
                    <span className="relative flex h-2.5 w-2.5 items-center justify-center">
                      <span className={`inline-block h-2 w-2 rounded-full ${meta.dotCls}`} />
                    </span>
                    <span className="font-mono font-semibold">{label}</span>
                    <span
                      className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] font-extrabold ${
                        meta.isSilent
                          ? "bg-rose-600 text-white"
                          : meta.isWarning
                            ? "bg-amber-200 text-amber-950"
                            : meta.isUnknown
                              ? "bg-slate-200 text-slate-700"
                              : "bg-emerald-100 text-emerald-800"
                      }`}
                    >
                      {meta.badgeText}
                    </span>
                  </button>
                );
              })}
              {(() => {
                const shownSilent = connectorStrip.filter((p) => connectorPillMeta(p).isSilent).length;
                const extraSilent = silentConnectorsCount - shownSilent;
                if (extraSilent <= 0 || !canHealth) return null;
                return (
                  <Link
                    to="/connector-health"
                    className="inline-flex items-center gap-1 rounded-full border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 transition hover:bg-rose-100"
                  >
                    <span>+{extraSilent} silent {extraSilent === 1 ? "source" : "sources"} →</span>
                  </Link>
                );
              })()}
            </div>
          )}
        </section>

        {/* Global Threat Origin Map (SVG Geo-IP TopoJSON + Threat Inspector) */}
        <section className="overflow-hidden rounded-2xl border border-slate-200 bg-white text-slate-900 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50/70 px-5 py-3.5">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-900">
                <span aria-hidden>🌍</span>
                <span>Global Threat Origin &amp; Geo-IP Telemetry Map</span>
              </h2>
              <p className="text-xs text-slate-500">
                External threat origins correlated across AWSVPCFlow, AWSCloudTrail, SigninLogs &amp; Threat Intel — click any marker to launch War Room or Hunt Chat.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-[11px] font-medium text-slate-700">
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block h-2.5 w-2.5 rounded-full bg-rose-600" />
                Active Intrusion / High Risk
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block h-2.5 w-2.5 rounded-full bg-amber-500" />
                Suspicious Probe
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block h-2.5 w-2.5 rounded-full bg-sky-500" />
                Known Scanner / Benign
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12">
            {/* SVG World Map */}
            <div className="relative bg-slate-50/40 p-3 xl:col-span-8">
              <svg
                viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
                className="h-auto w-full rounded-xl border border-slate-200 bg-[#eff6ff]"
                role="img"
                aria-label="Global Geo-IP Threat Origin Map"
              >
                {/* Tactical Graticule Lines */}
                {[-120, -60, 0, 60, 120].map((lon) => {
                  const [x] = projectLonLat(lon, 0);
                  return (
                    <line
                      key={`lon-${lon}`}
                      x1={x}
                      y1={0}
                      x2={x}
                      y2={MAP_HEIGHT}
                      stroke="rgba(71, 85, 105, 0.14)"
                      strokeDasharray="3 4"
                    />
                  );
                })}
                {[-30, 0, 30, 60].map((lat) => {
                  const [, y] = projectLonLat(0, lat);
                  return (
                    <line
                      key={`lat-${lat}`}
                      x1={0}
                      y1={y}
                      x2={MAP_WIDTH}
                      y2={y}
                      stroke="rgba(71, 85, 105, 0.14)"
                      strokeDasharray="3 4"
                    />
                  );
                })}

                {/* World Landmasses from world-atlas + topojson-client */}
                <g fill="#dbeafe" stroke="#94a3b8" strokeWidth="0.7">
                  {worldSvgPaths.map((d, idx) => (
                    <path key={idx} d={d} />
                  ))}
                </g>

                {/* Defended Multi-Cloud SOC Hub */}
                <g transform={`translate(${hubX}, ${hubY})`}>
                  <circle r="8" fill="rgba(5, 150, 105, 0.22)" />
                  <circle r="4" fill="#059669" stroke="#ffffff" strokeWidth="1.4" />
                </g>

                {/* Curved Attack Trajectory Arcs */}
                {geoThreats.map((t, idx) => {
                  const key = t.ip || t.indicator || `arc-${idx}`;
                  const [sx, sy] = projectLonLat(t.lon, t.lat);
                  const midX = (sx + hubX) / 2;
                  const midY = Math.min(sy, hubY) - Math.min(95, Math.hypot(hubX - sx, hubY - sy) * 0.24);
                  const colorMeta = threatRiskColor(t);
                  const isSel = selectedThreat && (selectedThreat.ip || selectedThreat.indicator) === (t.ip || t.indicator);
                  return (
                    <path
                      key={key}
                      d={`M ${sx.toFixed(1)} ${sy.toFixed(1)} Q ${midX.toFixed(1)} ${midY.toFixed(1)} ${hubX.toFixed(1)} ${hubY.toFixed(1)}`}
                      fill="none"
                      stroke={colorMeta.hex}
                      strokeWidth={isSel ? 2.2 : 1.35}
                      strokeDasharray="5 4"
                      opacity={isSel ? 0.95 : 0.55}
                    />
                  );
                })}

                {/* Pulsing Geo-IP Threat Origin Pins */}
                {(() => {
                  const placedLabels: [number, number][] = [];
                  return geoThreats.map((t, idx) => {
                    const rawIp = t.ip || t.indicator || "";
                    const ipKey = rawIp || `pin-${idx}`;
                    const [cx, cy] = projectLonLat(t.lon, t.lat);
                    const colorMeta = threatRiskColor(t);
                    const isSel =
                      selectedThreat &&
                      (selectedThreat.ip || selectedThreat.indicator) === rawIp;
                    const compactLabel =
                      rawIp.length > 18 ? `${rawIp.slice(0, 9)}…${rawIp.slice(-4)}` : rawIp;
                    const collides = placedLabels.some(
                      ([px, py]) => Math.abs(px - cx) < 92 && Math.abs(py - cy) < 16,
                    );
                    const showTextLabel = Boolean(isSel || !collides);
                    if (showTextLabel) {
                      placedLabels.push([cx, cy]);
                    }

                    return (
                      <g
                        key={ipKey}
                        transform={`translate(${cx}, ${cy})`}
                        onClick={() => setSelectedThreatIp(ipKey)}
                        className="cursor-pointer"
                      >
                        <title>{rawIp}</title>
                        <circle r={isSel ? 17 : 12} fill={colorMeta.hex} opacity={0.22}>
                          <animate
                            attributeName="r"
                            values={isSel ? "9;21;9" : "7;16;7"}
                            dur="2.2s"
                            repeatCount="indefinite"
                          />
                          <animate
                            attributeName="opacity"
                            values="0.45;0.08;0.45"
                            dur="2.2s"
                            repeatCount="indefinite"
                          />
                        </circle>
                        {isSel && (
                          <circle
                            r="10"
                            fill="none"
                            stroke={colorMeta.hex}
                            strokeWidth="1.6"
                            opacity="0.85"
                          />
                        )}
                        <circle
                          r={isSel ? 5.5 : 4.5}
                          fill={colorMeta.hex}
                          stroke="#ffffff"
                          strokeWidth="1.6"
                        />
                        {showTextLabel && (
                          <text
                            x={8}
                            y={-7}
                            fill="#0f172a"
                            stroke="#ffffff"
                            strokeWidth="2.6"
                            paintOrder="stroke"
                            fontSize="10"
                            fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                            fontWeight="800"
                          >
                            {compactLabel}
                          </text>
                        )}
                      </g>
                    );
                  });
                })()}
              </svg>
            </div>

            {/* Threat Origin Feed & 1-Click War Room / Hunt Launcher */}
            <div className="flex flex-col justify-between border-t border-slate-200 bg-white p-4 text-slate-900 xl:col-span-4 xl:border-l xl:border-t-0">
              {geoThreats.length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center rounded-xl border border-dashed border-slate-200 bg-slate-50 p-6 text-center">
                  <span className="text-2xl">🛰️</span>
                  <p className="mt-2 text-xs font-semibold text-slate-700">
                    No External Geo-IP Threat Origins Plotted Yet
                  </p>
                  <p className="mt-1 text-[11px] text-slate-500">
                    {workspaces.length > 0
                      ? "No external routable adversary IPs found in current telemetry or cached incidents. Refresh workspace credentials in Admin → Workspaces to run live 7-day Geo-IP sweeps."
                      : "Load Operation CloudPivot or connect a Sentinel workspace to plot external adversary infrastructure on the world map."}
                  </p>
                </div>
              ) : (
                <>
                  {selectedThreat && (() => {
                    const ipVal = selectedThreat.ip || selectedThreat.indicator || "";
                    const meta = threatRiskColor(selectedThreat);
                    const rawTables =
                      selectedThreat.tables_matched ??
                      selectedThreat.tables ??
                      selectedThreat.target_assets ??
                      [];
                    // Guard against legacy character-split JSON strings e.g. ["[","\"","u","s","e","r",...]
                    const tables: string[] = (() => {
                      if (!Array.isArray(rawTables) || rawTables.length === 0) return [];
                      if (rawTables.length > 2 && rawTables[0] === "[" && rawTables.every((x) => typeof x === "string" && x.length === 1)) {
                        try {
                          const joined = rawTables.join("");
                          const parsed = JSON.parse(joined);
                          if (Array.isArray(parsed)) return parsed.map(String).filter(Boolean);
                        } catch {
                          return [];
                        }
                      }
                      const out: string[] = [];
                      for (const item of rawTables) {
                        const s = String(item ?? "").trim();
                        if (!s) continue;
                        if (s.startsWith("[") && s.endsWith("]")) {
                          try {
                            const parsed = JSON.parse(s);
                            if (Array.isArray(parsed)) {
                              out.push(...parsed.map(String).filter(Boolean));
                              continue;
                            }
                          } catch {
                            /* keep literal */
                          }
                        }
                        out.push(s);
                      }
                      return Array.from(new Set(out));
                    })();
                    const hitsCount =
                      selectedThreat.hits ?? selectedThreat.event_count ?? selectedThreat.flows;
                    return (
                      <div className="rounded-xl border border-slate-200 bg-slate-50/85 p-3.5">
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-extrabold ${meta.badgeCls}`}
                          >
                            {meta.label}
                          </span>
                          {hitsCount != null && (
                            <span className="font-mono text-[11px] font-semibold text-slate-600">
                              {hitsCount.toLocaleString()} events
                            </span>
                          )}
                        </div>

                        <div className="mt-2 font-mono text-base font-bold text-slate-900">{ipVal}</div>
                        <div className="mt-0.5 text-xs text-slate-600">
                          {[
                            selectedThreat.city,
                            selectedThreat.country_name || selectedThreat.country_iso2 || selectedThreat.country,
                            selectedThreat.asn ? `ASN ${String(selectedThreat.asn).replace(/^AS/i, "")}` : "",
                            selectedThreat.org,
                          ]
                            .filter(Boolean)
                            .join(" · ")}
                        </div>

                        {(selectedThreat.summary || selectedThreat.label || selectedThreat.description) && (
                          <p className="mt-2 text-xs leading-relaxed text-slate-700">
                            {selectedThreat.summary || selectedThreat.label || selectedThreat.description}
                          </p>
                        )}

                        {tables.length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1">
                            {tables.map((tbl) => (
                              <span
                                key={tbl}
                                className="rounded-sm border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-900"
                              >
                                {tbl}
                              </span>
                            ))}
                          </div>
                        )}

                        <div className="mt-3 grid grid-cols-2 gap-2">
                          {canWarRoom && (
                            <button
                              type="button"
                              onClick={() =>
                                void launchWarRoomForLead(
                                  `Investigate external IP ${ipVal} across all populated Sentinel tables (Entra ID, Defender XDR, M365, Azure, Firewall & Cloud)`,
                                  selectedThreat.incident_number,
                                )
                              }
                              className="rounded-lg bg-indigo-600 px-3 py-2 text-xs font-bold text-white transition hover:bg-indigo-700"
                            >
                              🕵️ Launch War Room
                            </button>
                          )}
                          {canChat && (
                            <button
                              type="button"
                              onClick={() =>
                                launchHuntChat(
                                  `Sweep external IP ${ipVal} across all populated Sentinel tables (SigninLogs, OfficeActivity, CloudAppEvents, DeviceNetworkEvents, Firewall, Azure & Cloud) and summarize all touched assets and identities.`,
                                )
                              }
                              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-100"
                            >
                              💬 Hunt Chat
                            </button>
                          )}
                        </div>
                        {canGraph && (
                          <Link
                            to={
                              selectedThreat.attack_graph_id
                                ? `/graph/${encodeURIComponent(selectedThreat.attack_graph_id)}`
                                : `/graph?indicator=${encodeURIComponent(ipVal)}`
                            }
                            className="mt-2 block w-full rounded-lg border border-indigo-200 bg-indigo-50 py-1.5 text-center text-[11px] font-bold text-indigo-800 hover:bg-indigo-100"
                          >
                            🕸️ Open Blast-Radius Attack Graph →
                          </Link>
                        )}
                      </div>
                    );
                  })()}

                  <div className="mt-3 flex-1 space-y-1.5 overflow-y-auto max-h-48 pr-0.5">
                    <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">
                      Tracked Threat Origins ({geoThreats.length})
                    </div>
                    {geoThreats.map((t, idx) => {
                      const ipVal = t.ip || t.indicator || `ip-${idx}`;
                      const active =
                        selectedThreat &&
                        (selectedThreat.ip || selectedThreat.indicator) === (t.ip || t.indicator);
                      const meta = threatRiskColor(t);
                      return (
                        <button
                          key={ipVal}
                          type="button"
                          onClick={() => setSelectedThreatIp(ipVal)}
                          className={`flex w-full items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-left text-xs transition ${
                            active
                              ? "border-indigo-400 bg-indigo-50 text-indigo-950 font-semibold"
                              : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
                          }`}
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className="inline-block h-2 w-2 shrink-0 rounded-full"
                              style={{ backgroundColor: meta.hex }}
                            />
                            <span className="truncate font-mono font-semibold">{ipVal}</span>
                            <span className="text-[10px] text-slate-500">
                              {t.country_iso2 || t.country || ""}
                            </span>
                          </div>
                          <span className="shrink-0 font-mono text-[10px] font-semibold text-slate-600">
                            {(t.hits ?? t.event_count ?? 0) > 0
                              ? `${t.hits ?? t.event_count} hits`
                              : meta.label}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </>
              )}
            </div>
          </div>
        </section>

        {/* Active High-Priority Incidents & Recent War Room Runs */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {/* Active High-Priority Incidents */}
          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="mb-3 flex items-center justify-between gap-2">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-900">
                  <span aria-hidden>🚨</span>
                  <span>Active High-Priority Incidents</span>
                </h2>
                <p className="text-xs text-slate-500">
                  Composite AI triage priority across Sentinel workspaces with 1-click War Room escalation.
                </p>
              </div>
              {canIncidents && (
                <Link to="/incidents" className="text-xs font-semibold text-brand hover:underline">
                  Full Queue →
                </Link>
              )}
            </div>

            {recentIncidents.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-6 text-center text-xs text-slate-500">
                No active high-priority incidents in cache.
              </div>
            ) : (
              <div className="space-y-3">
                {recentIncidents.slice(0, 5).map((inc) => {
                  const entities = extractIncidentEntityStrings(inc);
                  const tags = inc.watchlist_tags ?? inc.watchlist_tags_json ?? [];
                  const score = inc.ai_triage_score ?? inc.priority_score;
                  return (
                    <div
                      key={`${inc.workspace_id ?? "ws"}-${inc.incident_number}`}
                      className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 transition hover:border-slate-300 hover:bg-white"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-extrabold uppercase ${formatIncidentSeverityCls(
                              inc.severity || "Medium",
                            )}`}
                          >
                            {inc.severity || "Medium"}
                          </span>
                          <span className="font-mono text-xs font-bold text-slate-900">
                            #{inc.incident_number}
                          </span>
                          <span className="rounded-full bg-slate-200/80 px-2 py-0.5 text-[10px] font-medium text-slate-700">
                            {inc.status || "Active"}
                          </span>
                        </div>

                        {score != null && (
                          <span className="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-[11px] font-bold text-indigo-800">
                            Priority {score}/100
                          </span>
                        )}
                      </div>

                      <div className="mt-1.5 text-sm font-bold text-slate-900">{inc.title}</div>

                      {(entities.length > 0 || tags.length > 0) && (
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {tags.map((tag) => (
                            <span
                              key={tag}
                              className="rounded-md border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[10px] font-bold text-amber-900"
                            >
                              🏷️ {tag}
                            </span>
                          ))}
                          {entities.slice(0, 4).map((ent) => (
                            <span
                              key={ent}
                              className="rounded-md border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                            >
                              {ent}
                            </span>
                          ))}
                        </div>
                      )}

                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        {canWarRoom && (
                          <button
                            type="button"
                            onClick={() =>
                              void launchWarRoomForLead(
                                `Investigate Sentinel Incident #${inc.incident_number}: ${inc.title}`,
                                inc.incident_number,
                                inc.workspace_id,
                              )
                            }
                            className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                          >
                            🕵️ War Room
                          </button>
                        )}
                        {canChat && (
                          <button
                            type="button"
                            onClick={() =>
                              launchHuntChat(
                                `Triage Microsoft Sentinel Incident #${inc.incident_number} ("${inc.title}") and pivot across all involved entities.`,
                                inc.workspace_id,
                              )
                            }
                            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100"
                          >
                            💬 Hunt Chat
                          </button>
                        )}
                        {canGraph && (
                          <Link
                            to={`/graph?incident=${inc.incident_number}`}
                            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:border-brand hover:text-brand"
                          >
                            🕸️ Graph
                          </Link>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Recent War Room Runs */}
          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="mb-3 flex items-center justify-between gap-2">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-900">
                  <span aria-hidden>🕵️</span>
                  <span>Recent SOC War Room Runs</span>
                </h2>
                <p className="text-xs text-slate-500">
                  Multi-agent investigations calibrated by the Devil&apos;s Advocate Skeptic.
                </p>
              </div>
              {canWarRoom && (
                <Link to="/warroom" className="text-xs font-semibold text-brand hover:underline">
                  Open War Room →
                </Link>
              )}
            </div>

            {recentWarRoomRuns.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-6 text-center">
                <p className="text-xs text-slate-500">
                  No SOC War Room runs recorded yet. Launch a 6-agent investigation on external IP{" "}
                  <code className="font-mono text-slate-700">198.51.100.77</code> or any active incident!
                </p>
                {canWarRoom && (
                  <Link
                    to="/warroom"
                    className="mt-3 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand/90"
                  >
                    <span>🕵️ Launch First War Room</span>
                  </Link>
                )}
              </div>
            ) : (
              <div className="space-y-3">
                {recentWarRoomRuns.slice(0, 5).map((run) => {
                  const vBadge = formatWarRoomVerdictBadge(run.verdict);
                  return (
                    <div
                      key={run.id}
                      className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 transition hover:border-slate-300 hover:bg-white"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-extrabold ${vBadge.cls}`}
                          >
                            {vBadge.label}
                          </span>
                          {run.confidence_pct != null && (
                            <span className="rounded-md bg-slate-900 px-2 py-0.5 font-mono text-[10px] font-bold text-cyan-200">
                              {run.confidence_pct}% confidence
                            </span>
                          )}
                          {run.severity_recommendation && (
                            <span className="rounded-full bg-slate-200/80 px-2 py-0.5 text-[10px] font-semibold text-slate-700">
                              {run.severity_recommendation}
                            </span>
                          )}
                          {run.incident_number != null && (
                            <span className="font-mono text-[11px] font-semibold text-slate-600">
                              #{run.incident_number}
                            </span>
                          )}
                        </div>
                        <span className="text-[11px] text-slate-400">
                          {formatRelative(run.started_at)}
                        </span>
                      </div>

                      <div className="mt-1.5 line-clamp-2 text-xs font-semibold text-slate-900">
                        {run.seed_prompt}
                      </div>

                      {run.executive_summary && (
                        <p className="mt-1 line-clamp-2 text-xs text-slate-600">
                          {run.executive_summary}
                        </p>
                      )}

                      <div className="mt-2.5 flex flex-wrap items-center gap-2">
                        <Link
                          to={`/warroom/${encodeURIComponent(run.id)}`}
                          className="rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand/90"
                        >
                          Inspect War Room Dossier →
                        </Link>
                        {run.attack_graph_id && canGraph && (
                          <Link
                            to={`/graph/${encodeURIComponent(run.attack_graph_id)}`}
                            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100"
                          >
                            🕸️ Attack Graph
                          </Link>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>

        {/* Recently Visited History */}
        <RecentlyVisited
          items={recentItemsQ.data?.items ?? []}
          loading={recentItemsQ.isLoading}
          failed={recentItemsQ.isError}
          onChange={changeRecent}
          onClear={clearRecent}
        />

        {/* Permission-Aware SOC Workbench Quick Capabilities */}
        <section>
          <h2 className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-500">
            SOC Workbench Capabilities
          </h2>
          <div className="flex flex-wrap gap-2">
            {canChat && <QuickLink to="/chat" icon="💬" label="Hunt Chat" />}
            {canWarRoom && <QuickLink to="/warroom" icon="🕵️" label="6-Agent War Room" />}
            {canIncidents && <QuickLink to="/incidents" icon="🚨" label="Incidents Queue" />}
            {canGraph && <QuickLink to="/graph" icon="🕸️" label="Attack Graph" />}
            {canCases && <QuickLink to="/cases" icon="🗂️" label="Case Files" />}
            {canEvidence && <QuickLink to="/evidence" icon="🗄️" label="Evidence Locker" />}
            {canIncidents && <QuickLink to="/approvals" icon="✅" label="SOAR Approvals" />}
            {canCoverage && <QuickLink to="/coverage" icon="🧬" label="MITRE Coverage" />}
            {canCoverage && <QuickLink to="/rule-studio" icon="📐" label="AI KQL Rule Studio" />}
            {canFinOps && <QuickLink to="/finops" icon="💰" label="Sentinel FinOps" />}
            {canHealth && <QuickLink to="/connector-health" icon="📡" label="Connector Health" />}
            {canCoverage && <QuickLink to="/rule-tuning" icon="🎛️" label="Rule Tuner" />}
            {canEntra && <QuickLink to="/entra" icon="🆔" label="Entra ID" />}
          </div>
        </section>
      </div>
    </div>
  );
}

function SocKpiCard({
  to,
  icon,
  label,
  value,
  sub,
  tone,
  loading,
}: {
  to: string;
  icon: string;
  label: string;
  value: string;
  sub?: string;
  tone: "crimson" | "amber" | "emerald" | "sky" | "violet" | "neutral";
  loading?: boolean;
}) {
  const toneStyles: Record<typeof tone, { card: string; val: string }> = {
    crimson: {
      card: "border-rose-200 bg-white hover:border-rose-400",
      val: "text-rose-700",
    },
    amber: {
      card: "border-amber-200 bg-white hover:border-amber-400",
      val: "text-amber-800",
    },
    emerald: {
      card: "border-emerald-200 bg-white hover:border-emerald-400",
      val: "text-emerald-800",
    },
    sky: {
      card: "border-sky-200 bg-white hover:border-sky-400",
      val: "text-sky-800",
    },
    violet: {
      card: "border-violet-200 bg-white hover:border-violet-400",
      val: "text-violet-800",
    },
    neutral: {
      card: "border-slate-200 bg-white hover:border-brand/50",
      val: "text-slate-900",
    },
  };
  const s = toneStyles[tone];

  return (
    <Link
      to={to}
      className={`flex flex-col justify-between rounded-2xl border p-3.5 shadow-xs transition hover:shadow-md ${s.card}`}
    >
      <div className="flex items-center justify-between gap-1.5">
        <span className="truncate text-[11px] font-semibold text-slate-500">{label}</span>
        <span className="text-base" aria-hidden>
          {icon}
        </span>
      </div>
      {loading ? (
        <div className="mt-2 h-6 w-14 animate-pulse rounded-md bg-slate-100" />
      ) : (
        <div className={`mt-1.5 font-mono text-xl font-extrabold tracking-tight ${s.val}`}>
          {value}
        </div>
      )}
      {sub && <div className="mt-0.5 truncate text-[10px] font-medium text-emerald-700">{sub}</div>}
    </Link>
  );
}

function RecentlyVisited({
  items,
  loading,
  failed,
  onChange,
  onClear,
}: {
  items: RecentItem[];
  loading: boolean;
  failed: boolean;
  onChange: (item: RecentItem, action: "pin" | "remove") => Promise<void>;
  onClear: () => Promise<void>;
}) {
  const [busyId, setBusyId] = useState("");
  const [message, setMessage] = useState("");

  async function act(item: RecentItem, action: "pin" | "remove") {
    setBusyId(item.id);
    setMessage("");
    try {
      await onChange(item, action);
    } catch {
      setMessage("Could not update recently visited items. Try again.");
    } finally {
      setBusyId("");
    }
  }

  async function clear() {
    if (!window.confirm("Clear all unpinned recently visited items?")) return;
    setBusyId("clear");
    setMessage("");
    try {
      await onClear();
    } catch {
      setMessage("Could not clear recently visited items. Try again.");
    } finally {
      setBusyId("");
    }
  }

  if (!loading && !failed && items.length === 0) return null;

  return (
    <section aria-labelledby="recently-visited-heading">
      <div className="mb-2 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h2
            id="recently-visited-heading"
            className="text-xs font-bold uppercase tracking-wider text-slate-500"
          >
            Continue Where You Left Off
          </h2>
          {items.length > 0 && (
            <span className="rounded-full bg-slate-200 px-2 py-0.5 text-[10px] text-slate-600">
              {items.length}
            </span>
          )}
        </div>
        {items.some((item) => !item.pinned) && (
          <button
            type="button"
            onClick={() => void clear()}
            disabled={busyId === "clear"}
            className="text-[11px] text-slate-500 hover:text-rose-600 disabled:opacity-50"
          >
            Clear unpinned
          </button>
        )}
      </div>

      {loading ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {Array.from({ length: 4 }).map((_, index) => (
            <div key={index} className="h-14 animate-pulse rounded-xl border bg-white" />
          ))}
        </div>
      ) : failed ? null : (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {items.map((item) => (
            <div
              key={item.id}
              className="group flex min-w-0 items-center gap-2 rounded-xl border border-slate-200 bg-white p-2.5 shadow-xs hover:border-brand/40"
            >
              <Link
                to={item.route}
                className="flex min-w-0 flex-1 items-center gap-2"
                title={`${item.title}${item.subtitle ? ` · ${item.subtitle}` : ""}`}
              >
                <span className="text-lg" aria-hidden>
                  {recentItemIcon(item.kind)}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-xs font-semibold text-slate-800">
                    {item.title}
                  </span>
                  <span className="block truncate text-[10px] text-slate-500">
                    {item.subtitle || humanize(item.kind)} · {formatRelative(item.last_visited_at)}
                  </span>
                </span>
              </Link>
              <button
                type="button"
                onClick={() => void act(item, "pin")}
                disabled={busyId === item.id}
                className={`rounded-sm p-1 text-xs hover:bg-slate-100 disabled:opacity-40 ${
                  item.pinned ? "text-brand" : "text-slate-300 group-hover:text-slate-500"
                }`}
                aria-label={item.pinned ? `Unpin ${item.title}` : `Pin ${item.title}`}
                aria-pressed={item.pinned}
              >
                {item.pinned ? "★" : "☆"}
              </button>
              <button
                type="button"
                onClick={() => void act(item, "remove")}
                disabled={busyId === item.id}
                className="rounded-sm p-1 text-xs text-slate-300 hover:bg-rose-50 hover:text-rose-600 disabled:opacity-40"
                aria-label={`Remove ${item.title} from recently visited`}
              >
                ×
              </button>
            </div>
          ))}
        </div>
      )}
      {message && (
        <p className="mt-2 text-xs text-rose-600" role="alert">
          {message}
        </p>
      )}
    </section>
  );
}

function formatRelative(iso: string): string {
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return "";
  const diff = Date.now() - t;
  const m = Math.round(diff / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.round(h / 24);
  if (d < 30) return `${d}d ago`;
  const mo = Math.round(d / 30);
  return `${mo}mo ago`;
}

function QuickLink({ to, icon, label }: { to: string; icon: string; label: string }) {
  return (
    <Link
      to={to}
      className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-2xs transition hover:border-brand/40 hover:text-brand"
    >
      <span className="text-sm">{icon}</span>
      <span>{label}</span>
    </Link>
  );
}

export default DashboardPanel;

