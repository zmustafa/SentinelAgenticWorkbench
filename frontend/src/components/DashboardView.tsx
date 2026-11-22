import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type RecentItem } from "../api";
import { usePersistedState } from "../utils/persistedState";
import { queryKeys } from "../queryKeys";
import { useAuth } from "./AuthContext";
import { announceRecentChanged, recentItemIcon, useRecentItems } from "./RecentItems";
import { roleLabel } from "../utils/roleLabel";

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
// Providers that authenticate without an API key (OAuth or keyless local servers).
const KEYLESS_OK = new Set(["chatgpt", "github_copilot", "ollama", "lmstudio"]);

const AUTH_METHOD_LABELS: Record<string, string> = {
  service_principal: "Service principal",
  service_principal_secret: "Service principal (secret)",
  service_principal_cert: "Service principal (certificate)",
  client_secret: "Service principal (secret)",
  certificate: "Service principal (certificate)",
  azure_cli: "Azure CLI sign-in",
  cli: "Azure CLI sign-in",
  az_cli: "Azure CLI sign-in",
  az_cli_token: "Azure CLI sign-in",
  managed_identity: "Managed identity",
  access_token: "Access token",
  device_code: "Device-code sign-in",
};

const CONNECTOR_ICONS: Record<string, string> = {
  teams: "\uD83D\uDCAC", slack: "\uD83D\uDCAC", outlook: "\uD83D\uDCE7", email: "\uD83D\uDCE7", smtp: "\uD83D\uDCE7",
  jira: "\uD83E\uDEB2", grafana: "\uD83D\uDCC8", webhook: "\uD83D\uDD17", servicenow: "\uD83E\uDDFE", pagerduty: "\uD83D\uDCDF",
};

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

// Turn an unknown snake_case / kebab-case id into a readable Title Case label, so
// providers/auth-methods added on the backend still render nicely before their
// friendly name is added to the maps above (instead of showing the raw id).
function humanize(id: string): string {
  return id.replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()).trim();
}
function providerLabel(id: string): string {
  return PROVIDER_LABELS[id] ?? humanize(id);
}
function authLabel(method: string): string {
  return AUTH_METHOD_LABELS[method] ?? humanize(method);
}

// Map a free-form status string to a tri-state health indicator.
function statusOk(status?: string): boolean | undefined {
  if (!status) return undefined;
  const s = status.toLowerCase();
  if (["connected", "ok", "ready", "valid", "success", "active", "healthy"].includes(s)) return true;
  if (["error", "failed", "invalid", "expired", "unauthorized", "disconnected"].includes(s)) return false;
  return undefined;
}

export function DashboardPanel() {
  const { user, has } = useAuth();
  const canChat = has("chat.use");
  const canSettings = has("settings.read");
  const canManageConnections = has("connections.manage");
  const canManageConnectors = has("connectors.manage");
  const canIncidents = has("incidents.read");
  const canGraph = has("graph.read");
  const canCases = has("cases.read");
  const canEvidence = has("evidence.read");
  const canCoverage = has("coverage.read");
  const canFinOps = has("finops.read");
  const canHealth = has("health.read");
  const canEntra = has("entra.read");
  const canAgents = has("agents.read");
  const canNotifications = has("notifications.read");
  const canInsights = has("insights.read");
  const canTasks = has("tasks.read");
  const canDemo = has("demo.manage");

  const [hiddenSections, setHiddenSections] = usePersistedState<string[]>("saw.dashboard.hidden", []);
  const isHidden = (key: string) => hiddenSections.includes(key);
  const [loadSecondary, setLoadSecondary] = useState(false);
  useEffect(() => {
    const timer = window.setTimeout(() => setLoadSecondary(true), 200);
    return () => window.clearTimeout(timer);
  }, []);

  const llmQ = useQuery({ queryKey: ["llmConfig"], queryFn: api.llmConfig, enabled: canSettings, retry: false });
  const activeLlmQ = useQuery({ queryKey: ["activeLlm"], queryFn: api.activeLlm, retry: false });
  const connQ = useQuery({ queryKey: ["azureConnections"], queryFn: api.azureConnections, retry: false });
  const adminConnQ = useQuery({ queryKey: ["adminConnections"], queryFn: api.adminConnections, enabled: canManageConnections, retry: false });
  const connectorsQ = useQuery({ queryKey: ["connectors"], queryFn: api.connectors, enabled: canManageConnectors, retry: false });
  const agentsQ = useQuery({ queryKey: ["customAgents"], queryFn: api.customAgents, enabled: canAgents, retry: false });
  const demoQ = useQuery({ queryKey: ["demoStatus"], queryFn: api.demoStatus, enabled: canDemo, retry: false, staleTime: 60_000 });
  const casesQ = useQuery({ queryKey: ["cases", { openOnly: true }], queryFn: () => api.cases({ openOnly: true }), enabled: canCases && loadSecondary, retry: false, staleTime: 30_000 });
  const unreadQ = useQuery({
    queryKey: ["notificationsUnread"],
    queryFn: api.notificationsUnread,
    enabled: canNotifications,
    retry: false,
    staleTime: 60_000,
  });
  const recentInvQ = useQuery({
    queryKey: ["recentDeepInvestigations"],
    queryFn: () => api.deepInvestigations(5),
    enabled: canChat,
    retry: false,
    staleTime: 2 * 60_000,
  });
  const investigationStatsQ = useQuery({
    queryKey: ["dashboard", "investigation-stats", 7],
    queryFn: () => api.investigationStats(7),
    enabled: canChat,
    retry: false,
    staleTime: 2 * 60_000,
  });
  const insightLatestQ = useQuery({
    queryKey: ["insightLatestDashboard"],
    queryFn: () => api.insightLatest(),
    enabled: canInsights && !isHidden("insights") && loadSecondary,
    retry: false,
    staleTime: 2 * 60_000,
  });
  const tasksQ = useQuery({
    queryKey: ["dashScheduledTasks"],
    queryFn: api.scheduledTasks,
    enabled: canTasks && !isHidden("scheduled") && loadSecondary,
    retry: false,
    staleTime: 60_000,
  });
  const recentItemsQ = useRecentItems(8);

  const [selectedWorkspaceId, setSelectedWorkspaceId] = usePersistedState<string>("saw.dashboard.primaryWorkspace", "");

  const activeProvider = llmQ.data?.active_provider ?? "";
  const activeCfg = activeProvider ? llmQ.data?.providers?.[activeProvider] : undefined;
  const effectiveProvider = activeProvider || activeLlmQ.data?.provider || "";
  const effectiveModel = activeCfg?.model || activeLlmQ.data?.model || "";

  const aiReady: boolean | undefined = canSettings
    ? (llmQ.isSuccess ? (activeCfg ? activeCfg.has_key || KEYLESS_OK.has(activeProvider) : false) : undefined)
    : (activeLlmQ.isSuccess ? !!activeLlmQ.data?.provider : undefined);

  const configuredProviders = useMemo(() => {
    const entries = Object.entries(llmQ.data?.providers ?? {});
    return entries
      .filter(([id, c]) => c.has_key || KEYLESS_OK.has(id) || id === activeProvider)
      .sort((a, b) => {
        if (a[0] === activeProvider) return -1;
        if (b[0] === activeProvider) return 1;
        return providerLabel(a[0]).localeCompare(providerLabel(b[0]));
      });
  }, [llmQ.data, activeProvider]);

  const tenantOptions = connQ.data?.connections ?? [];
  const conns = useMemo(() => {
    const rich = adminConnQ.data?.connections;
    if (rich && rich.length) {
      return rich.map((c) => ({
        id: c.id, name: c.display_name, tenant_id: c.tenant_id, status: c.status,
        is_default: c.is_default, read_only: c.read_only, disabled: c.disabled,
        auth_method: c.auth_method as string | undefined, default_subscription: c.default_subscription as string | undefined,
        status_detail: c.status_detail as string | undefined,
      }));
    }
    return tenantOptions.map((c) => ({
      id: c.id, name: c.display_name, tenant_id: c.tenant_id, status: c.status,
      is_default: c.is_default, read_only: c.read_only, disabled: false,
      auth_method: undefined as string | undefined, default_subscription: undefined as string | undefined,
      status_detail: undefined as string | undefined,
    }));
  }, [adminConnQ.data, tenantOptions]);

  useEffect(() => {
    if (!selectedWorkspaceId && conns.length > 0) {
      const def = conns.find((c) => c.is_default) ?? conns[0];
      setSelectedWorkspaceId(def.id);
    }
  }, [selectedWorkspaceId, conns, setSelectedWorkspaceId]);

  const connectors = connectorsQ.data?.connectors ?? [];
  const connectorTypes = connectorsQ.data?.types ?? [];
  const connectorTypeLabel = (t: string) => connectorTypes.find((m) => m.id === t)?.label ?? t;

  const demoLoaded = demoQ.data?.loaded ?? false;
  const workspaceReady = conns.length > 0 || demoLoaded;
  const agents = agentsQ.data?.agents ?? [];
  const openCasesCount = casesQ.data?.cases?.length ?? 0;

  type Step = { id: string; title: string; desc: string; done: boolean | undefined; detail?: string; bullets?: string[]; cta: string; to: string; allowed: boolean };
  const steps: Step[] = useMemo(() => [
    {
      id: "ai",
      title: "Connect a BYO AI provider",
      desc: "Configure Azure OpenAI, OpenAI, Claude, Gemini, GitHub Copilot, or local Ollama / LM Studio — zero SCU licensing required.",
      done: aiReady,
      detail: aiReady && effectiveProvider
        ? (canSettings
            ? `${plural(configuredProviders.length, "provider")} configured · Default: ${providerLabel(effectiveProvider)}${effectiveModel ? ` · ${effectiveModel}` : ""}`
            : `Default: ${providerLabel(effectiveProvider)}${effectiveModel ? ` · ${effectiveModel}` : ""}`)
        : undefined,
      bullets: [
        "🧠 15+ providers supported with per-chat model overrides",
        "🔒 Every provider defaults to disabled until explicitly configured",
        "📊 Built-in token usage and cost accounting per model",
      ],
      cta: canSettings ? "Configure AI" : "Ask an admin",
      to: "/admin/providers",
      allowed: canSettings,
    },
    {
      id: "workspace",
      title: "Connect a Microsoft Sentinel Workspace (or Load Breach Demo)",
      desc: "Onboard standard Log Analytics / Microsoft Sentinel workspaces (including Azure Lighthouse) or load contoso-global-sec-ws.",
      done: workspaceReady,
      detail: demoLoaded
        ? "Demo Workspace Active · contoso-global-sec-ws"
        : conns.length > 0
          ? `${plural(conns.length, "workspace connection")}: ${conns.slice(0, 3).map((c) => c.name).join(", ")}`
          : undefined,
      bullets: [
        "🛡️ Read-only by default — queries native, ASIM, AWS/GCP, and custom *_CL tables",
        "🎬 1-click synthetic Operation CloudPivot dataset available in Settings → Demo Data",
        "🔑 Credentials and Threat Intel keys are Fernet-encrypted at rest",
      ],
      cta: canManageConnections ? "Connect Workspace" : "Ask an admin",
      to: "/admin/tenants",
      allowed: canManageConnections,
    },
    {
      id: "warroom",
      title: "Run a Multi-Table Hunt or SOC War Room Investigation",
      desc: "Sweep indicators across heterogeneous schemas or dispatch 6 parallel specialists + the Devil's Advocate Skeptic.",
      done: (investigationStatsQ.data?.count ?? 0) > 0,
      detail: (investigationStatsQ.data?.count ?? 0) > 0 ? `${plural(investigationStatsQ.data?.count ?? 0, "investigation")} run in the last 7 days` : undefined,
      bullets: [
        "🕵️ Parallel Scout, Network/CloudTrail, Identity/UEBA, Endpoint & Threat Intel specialists",
        "⚖️ Devil's Advocate Skeptic tests benign explanations to suppress false positives",
        "🗄️ Seal KQL evidence snapshots with canonical SHA-256 digests",
      ],
      cta: "Open Hunt Chat",
      to: "/chat",
      allowed: canChat,
    },
    {
      id: "proactive",
      title: "Explore Proactive SOC Engineering & Sentinel FinOps",
      desc: "Map telemetry-grounded MITRE ATT&CK gaps, backtest AI KQL rules, uncover Zombie Tables, and generate DCR filters.",
      done: workspaceReady && aiReady === true ? true : false,
      cta: "Open Proactive SOC Hub",
      to: "/proactive",
      allowed: canCoverage || canFinOps || canHealth || canEntra,
    },
  ], [aiReady, workspaceReady, demoLoaded, canSettings, canManageConnections, canChat, canCoverage, canFinOps, canHealth, canEntra, conns, effectiveProvider, effectiveModel, configuredProviders.length, investigationStatsQ.data?.count]);

  const known = steps.filter((s) => s.done !== undefined);
  const doneCount = known.filter((s) => s.done).length;
  const pct = known.length ? Math.round((doneCount / known.length) * 100) : 0;
  const allDone = known.length > 0 && doneCount === known.length;

  const [expandedSteps, setExpandedSteps] = useState<Record<string, boolean>>({});
  const [setupGuideOpen, setSetupGuideOpen] = useState<boolean>(false);

  const renderSetupCards = (forceExpanded: boolean, visibleSteps: Step[] = steps) => (
    <div className="space-y-2">
      {visibleSteps.map((s, i) => {
        const blocked = !s.allowed;
        const expanded = expandedSteps[s.id] ?? forceExpanded;
        return (
          <div key={s.id} className={`flex items-start gap-3 rounded-xl border bg-white p-4 shadow-xs ${s.done ? "border-green-200" : ""}`}>
            <span className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-bold ${
              s.done === true ? "bg-green-500 text-white" : s.done === false ? "bg-gray-200 text-gray-500" : "bg-amber-100 text-amber-600"
            }`}>
              {s.done === true ? "✓" : s.done === undefined ? "?" : i + 1}
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold text-gray-800">{s.title}</span>
                {s.done === true && <span className="rounded-full bg-green-100 px-1.5 py-0.5 text-[10px] font-medium text-green-700">done</span>}
                {s.done === undefined && <span className="rounded-full bg-gray-100 px-1.5 py-0.5 text-[10px] font-medium text-gray-500">admin-managed</span>}
                {s.bullets && s.bullets.length > 0 && (
                  <button
                    onClick={() => setExpandedSteps((m) => ({ ...m, [s.id]: !expanded }))}
                    aria-expanded={expanded}
                    className="ml-auto rounded-md border px-1.5 py-0.5 text-[10px] text-gray-500 hover:bg-gray-50"
                  >
                    {expanded ? "Hide details" : "Learn more"}
                  </button>
                )}
              </div>
              <p className="mt-0.5 text-xs text-gray-500">{s.desc}</p>
              {expanded && s.bullets && (
                <ul className="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-2">
                  {s.bullets.map((b, bi) => (
                    <li key={bi} className="text-[11px] leading-snug text-gray-600">{b}</li>
                  ))}
                </ul>
              )}
              {s.detail && (
                <p className="mt-1 inline-flex items-center gap-1 rounded-md bg-gray-50 px-2 py-0.5 text-[11px] text-gray-600">
                  <span className="text-green-500">●</span>{s.detail}
                </p>
              )}
            </div>
            {blocked ? (
              <span className="shrink-0 self-center rounded-lg border px-3 py-1.5 text-xs text-gray-400">Ask an admin</span>
            ) : (
              <Link to={s.to} className={`shrink-0 self-center rounded-lg px-3 py-1.5 text-xs font-medium ${s.done ? "border text-gray-600 hover:bg-gray-50" : "bg-brand text-white hover:bg-brand/90"}`}>
                {s.done ? "Review" : s.cta} →
              </Link>
            )}
          </div>
        );
      })}
    </div>
  );

  const unreadCount = unreadQ.data?.count ?? 0;
  const recentInvestigations = recentInvQ.data?.investigations ?? [];
  const recentItems = recentItemsQ.data?.items ?? [];
  const investigationsThisWeek = investigationStatsQ.data?.count ?? 0;

  const insightDigests = useMemo(() => {
    const rank: Record<string, number> = { urgent: 2, notable: 1, nothing_notable: 0 };
    return (insightLatestQ.data?.latest ?? [])
      .filter((r) => (rank[r.verdict] ?? 0) >= 1)
      .sort((a, b) => (rank[b.verdict] ?? 0) - (rank[a.verdict] ?? 0))
      .slice(0, 4);
  }, [insightLatestQ.data]);

  const upcomingTasks = useMemo(() => {
    const tasks = tasksQ.data?.tasks ?? [];
    return tasks
      .filter((t) => t.status === "active" && t.next_run_at)
      .sort((a, b) => new Date(a.next_run_at!).getTime() - new Date(b.next_run_at!).getTime())
      .slice(0, 4);
  }, [tasksQ.data]);

  const userName = (user?.display_name && user.display_name.trim())
    || (user?.email ? user.email.split("@")[0] : "")
    || "Analyst";
  const defaultConn = conns.find((c) => c.id === selectedWorkspaceId) || conns.find((c) => c.is_default) || conns[0];

  const qc = useQueryClient();
  const [refreshing, setRefreshing] = useState(false);
  async function refreshDashboard() {
    setRefreshing(true);
    try {
      await Promise.all([
        ["azureConnections"], ["adminConnections"], ["cases"], ["notificationsUnread"],
        ["recentDeepInvestigations"], ["insightLatestDashboard"], ["dashScheduledTasks"],
        ["customAgents"], ["dashboard"],
      ].map((queryKey) => qc.invalidateQueries({ queryKey })));
    } finally {
      setRefreshing(false);
    }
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

  const [customizing, setCustomizing] = useState(false);
  const [configOpen, setConfigOpen] = usePersistedState<boolean>("saw.dashboard.configOpen", false);
  const toggleSection = (key: string) =>
    setHiddenSections(isHidden(key) ? hiddenSections.filter((k) => k !== key) : [...hiddenSections, key]);

  const dashboardUpdatedAt = Math.max(connQ.dataUpdatedAt, recentItemsQ.dataUpdatedAt);

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-6 p-6">
        <div className="rounded-2xl border bg-linear-to-br from-brand/10 to-violet-50 p-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex min-w-0 items-center gap-3">
              <span className="text-3xl">🛡️</span>
              <div className="min-w-0">
                <h1 className="truncate text-2xl font-bold text-gray-800">SOC Command Overview · {userName}</h1>
                <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-gray-600">
                  <span className="rounded-full bg-white/70 px-2 py-0.5">{roleLabel(user?.active_role || user?.role) || "Analyst"}</span>
                  {effectiveProvider && (
                    <span className="rounded-full bg-white/70 px-2 py-0.5">
                      🧠 {providerLabel(effectiveProvider)}{effectiveModel ? ` · ${effectiveModel}` : ""}
                    </span>
                  )}
                  {defaultConn && (
                    <span className="rounded-full bg-white/70 px-2 py-0.5">🏢 {defaultConn.name}</span>
                  )}
                  {demoLoaded && (
                    <span className="rounded-full bg-emerald-100 px-2 py-0.5 font-medium text-emerald-800">
                      🎬 Demo Workspace Active · contoso-global-sec-ws
                    </span>
                  )}
                  {!allDone && known.length > 0 && (
                    <span className="rounded-full bg-amber-100 px-2 py-0.5 text-amber-700">
                      Setup {doneCount}/{known.length}
                    </span>
                  )}
                </div>
                <div className="mt-1.5 text-[11px] text-gray-500">
                  <span className="font-medium text-gray-600">7-day velocity:</span>{" "}
                  {plural(investigationsThisWeek, "War Room investigation")} · {plural(openCasesCount, "open case")} · {plural(conns.length, "workspace")}
                </div>
              </div>
            </div>

            <div className="flex flex-col items-end gap-2">
              <button
                onClick={() => setCustomizing((v) => !v)}
                title="Show or hide dashboard sections"
                className={`rounded-lg border px-2 py-1.5 text-xs ${customizing ? "border-brand/40 bg-brand/5 text-brand" : "bg-white/70 text-gray-600 hover:bg-white"}`}
              >
                ⚙ Customize
              </button>
              <div className="flex flex-wrap items-center justify-end gap-2">
                {canChat && <Link to="/chat" className="rounded-lg bg-brand px-3 py-1.5 text-xs font-medium text-white hover:bg-brand/90">💬 New Hunt Chat</Link>}
                {canChat && <Link to="/chat?deep=1" className="rounded-lg border border-violet-300 bg-violet-50 px-3 py-1.5 text-xs font-medium text-violet-700 hover:bg-violet-100">🕵️ SOC War Room</Link>}
                {canIncidents && <Link to="/incidents" className="rounded-lg border bg-white/80 px-3 py-1.5 text-xs text-gray-700 hover:bg-white">🚨 Incidents Queue</Link>}
                {canGraph && <Link to="/graph" className="rounded-lg border bg-white/80 px-3 py-1.5 text-xs text-gray-700 hover:bg-white">🕸️ Attack Graph</Link>}
              </div>
            </div>
          </div>

          {customizing && (
            <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border bg-white/80 p-3">
              <span className="text-[11px] font-medium text-gray-500">Sections:</span>
              {SECTION_TOGGLES.map((s) => (
                <button
                  key={s.key}
                  onClick={() => toggleSection(s.key)}
                  aria-pressed={!isHidden(s.key)}
                  className={`rounded-full border px-2.5 py-0.5 text-[11px] ${isHidden(s.key) ? "border-gray-200 bg-gray-50 text-gray-400 line-through" : "border-brand/30 bg-brand/5 text-brand"}`}
                >
                  {s.label}
                </button>
              ))}
              {hiddenSections.length > 0 && (
                <button onClick={() => setHiddenSections([])} className="ml-1 text-[11px] text-gray-500 hover:underline">Reset</button>
              )}
            </div>
          )}
        </div>

        <div className="flex flex-col gap-3 rounded-xl border bg-white px-4 py-3 shadow-xs sm:flex-row sm:items-center sm:justify-between">
          <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs text-gray-600">
            {conns.length > 0 ? (
              <label className="flex min-w-0 max-w-full items-center gap-2">
                <span className="shrink-0 font-medium text-gray-500">Active workspace</span>
                <select
                  value={selectedWorkspaceId}
                  onChange={(event) => setSelectedWorkspaceId(event.target.value)}
                  className="min-w-0 max-w-full rounded-lg border bg-white px-2 py-1 text-xs sm:max-w-[260px]"
                  aria-label="Active Sentinel workspace"
                >
                  {conns.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                </select>
              </label>
            ) : (
              <span className="text-gray-500">No Sentinel workspaces connected yet — read-only by default</span>
            )}
            {dashboardUpdatedAt > 0 && (
              <span className="text-gray-400">updated {formatRelative(new Date(dashboardUpdatedAt).toISOString())}</span>
            )}
          </div>
          <button
            onClick={() => void refreshDashboard()}
            disabled={refreshing}
            className="shrink-0 rounded-lg border px-3 py-1.5 text-xs text-gray-600 hover:bg-gray-50 disabled:opacity-50"
            aria-live="polite"
          >
            {refreshing ? "⟳ Refreshing…" : "⟳ Refresh dashboard"}
          </button>
        </div>

        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {connQ.isLoading ? (
            Array.from({ length: 6 }).map((_, i) => <SkeletonTile key={i} />)
          ) : (
            <>
              <KpiTile to={canManageConnections ? "/admin/tenants" : "/incidents"} icon="🏢" label="Workspaces" value={conns.length} sub={demoLoaded ? "+ demo active" : undefined} />
              {canCases && <KpiTile to="/cases" icon="🗂️" label="Open Cases" value={openCasesCount} tone={openCasesCount > 0 ? "amber" : undefined} />}
              {canChat && <KpiTile to="/chat?deep=1" icon="🕵️" label="War Rooms (7d)" value={investigationsThisWeek} />}
              {canNotifications && <KpiTile to="/notifications" icon="🔔" label="Unread Alerts" value={unreadCount} tone={unreadCount > 0 ? "amber" : undefined} />}
              {canAgents && <KpiTile to="/automations/agents" icon="🤖" label="Custom Agents" value={agents.length} />}
              {canTasks && <KpiTile to="/automations/tasks" icon="⏰" label="Scheduled Hunts" value={upcomingTasks.length} />}
            </>
          )}
        </div>

        {!isHidden("recent") && (
          <RecentlyVisited
            items={recentItems}
            loading={recentItemsQ.isLoading}
            failed={recentItemsQ.isError}
            onChange={changeRecent}
            onClear={clearRecent}
          />
        )}

        {!isHidden("insights") && insightDigests.length > 0 && (
          <div>
            <div className="mb-2 flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-gray-500">SOC Insight Briefings</h2>
              <Link to="/insights/runs" className="text-[11px] font-medium text-brand hover:underline">All digests →</Link>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {insightDigests.map((d) => (
                <Link
                  key={d.id}
                  to="/insights/runs"
                  className={`block rounded-xl border p-3 hover:shadow-xs ${d.verdict === "urgent" ? "border-red-200 bg-red-50/50" : "border-amber-200 bg-amber-50/40"}`}
                >
                  <div className="flex items-center gap-2">
                    <span className="text-base">{d.pack_icon || "🧠"}</span>
                    <span className="min-w-0 flex-1 truncate text-sm font-semibold text-gray-800" title={d.pack_name}>{d.pack_name}</span>
                    <span className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${d.verdict === "urgent" ? "bg-red-100 text-red-700" : "bg-amber-100 text-amber-700"}`}>{d.verdict}</span>
                  </div>
                  <p className="mt-1 line-clamp-2 text-[12px] text-gray-600">{d.headline}</p>
                  <div className="mt-1.5 text-[10px] text-gray-400">{d.scope_label}</div>
                </Link>
              ))}
            </div>
          </div>
        )}

        {canTasks && !isHidden("scheduled") && upcomingTasks.length > 0 && (
          <div>
            <h2 className="mb-2 text-sm font-semibold uppercase tracking-wide text-gray-500">Upcoming Scheduled Hunts</h2>
            <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {upcomingTasks.map((t) => (
                <li key={t.id}>
                  <Link to="/automations/tasks" className="flex items-center gap-3 rounded-xl border bg-white px-3 py-2 shadow-xs hover:border-brand/40">
                    <span className="text-base">{t.target_meta?.icon || "⏰"}</span>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium text-gray-800">{t.name}</div>
                      <div className="truncate text-[11px] text-gray-500">{t.schedule_label || t.schedule_kind}</div>
                    </div>
                    <span className="shrink-0 text-[11px] text-gray-400">{t.next_run_at ? formatNextRun(t.next_run_at) : ""}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        )}

        {!isHidden("activity") && recentInvestigations.length > 0 && (
          <div>
            <h2 className="mb-2 text-sm font-semibold uppercase tracking-wide text-gray-500">Recent SOC War Room Investigations</h2>
            <ul className="divide-y rounded-xl border bg-white shadow-xs">
              {recentInvestigations.map((inv) => (
                <li key={inv.chat_id}>
                  <Link to={`/c/${inv.chat_id}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-gray-50">
                    <span className="text-base">🕵️</span>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium text-gray-800">{inv.title}</div>
                      <div className="truncate text-[11px] text-gray-500">{inv.root_cause || inv.summary || "Completed War Room"}</div>
                    </div>
                    <span className="shrink-0 text-[11px] text-gray-400">{formatRelative(inv.created_at)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        )}

        {!isHidden("setup") && (allDone ? (
          <div className="rounded-xl border border-green-200 bg-green-50 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm text-green-800">
                <span>✅</span>
                <span className="font-medium">All {known.length} SOC onboarding steps complete.</span>
              </div>
              <button onClick={() => setSetupGuideOpen((v) => !v)} className="rounded-lg border border-green-300 bg-white px-2.5 py-1 text-xs text-green-700 hover:bg-green-100">
                {setupGuideOpen ? "Hide guide" : "Show guide"}
              </button>
            </div>
            {setupGuideOpen && <div className="mt-3">{renderSetupCards(true)}</div>}
          </div>
        ) : (
          <div>
            <div className="mb-2 flex items-end justify-between gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-gray-500">SOC Onboarding Guide</h2>
              <div className="flex items-center gap-2">
                <span className="text-xs text-gray-500">{doneCount}/{known.length} done</span>
                <button
                  onClick={() => setSetupGuideOpen((value) => !value)}
                  aria-expanded={setupGuideOpen}
                  className="rounded-sm border bg-white px-2 py-1 text-[11px] text-gray-500 hover:bg-gray-50"
                >
                  {setupGuideOpen ? "Hide completed" : "Show all"}
                </button>
              </div>
            </div>
            <div className="mb-3 h-1.5 overflow-hidden rounded-full bg-gray-200">
              <div className={`h-full rounded-full transition-all ${allDone ? "bg-green-500" : "bg-brand"}`} style={{ width: `${pct}%` }} />
            </div>
            {renderSetupCards(false, setupGuideOpen ? steps : steps.filter((step) => step.done !== true))}
          </div>
        ))}

        {!isHidden("configured") && (
          <div>
            <button onClick={() => setConfigOpen(!configOpen)} className="mb-2 flex items-center gap-2 text-sm font-semibold uppercase tracking-wide text-gray-500 hover:text-gray-700">
              <span className="text-gray-400">{configOpen ? "▾" : "▸"}</span>
              What's set up
              <span className="rounded-full bg-gray-100 px-2 py-0.5 text-[10px] font-medium normal-case tracking-normal text-gray-500">
                {plural(configuredProviders.length || (effectiveProvider ? 1 : 0), "AI provider")} · {plural(conns.length, "workspace")}{canManageConnectors ? ` · ${plural(connectors.length, "connector")}` : ""}
              </span>
            </button>
            {configOpen && (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <Card title="AI providers" icon="🧠" manageTo={canSettings ? "/admin/providers" : undefined}>
                  {canSettings ? (
                    configuredProviders.length === 0 ? (
                      <Empty text="No AI provider configured yet." />
                    ) : (
                      <ul className="space-y-2">
                        {configuredProviders.map(([id, c]) => {
                          const ready = c.has_key || KEYLESS_OK.has(id);
                          const active = id === activeProvider;
                          return (
                            <li key={id} className="rounded-lg border bg-gray-50 p-2.5">
                              <div className="flex items-center gap-2">
                                <StatusDot ok={c.disabled ? false : ready} />
                                <span className="truncate text-sm font-medium text-gray-800">{providerLabel(id)}</span>
                                {active && <Badge tone="brand">active</Badge>}
                                {c.disabled && <Badge tone="gray">disabled</Badge>}
                                {c.free_only && <Badge tone="green">free only</Badge>}
                              </div>
                              <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 pl-4 text-[11px] text-gray-500">
                                <span>Model: <span className="font-mono text-gray-700">{c.model || "—"}</span></span>
                                {c.has_key && c.key_hint && <span>Key: <span className="font-mono">{c.key_hint}</span></span>}
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    )
                  ) : effectiveProvider ? (
                    <div className="rounded-lg border bg-gray-50 p-2.5">
                      <div className="flex items-center gap-2">
                        <StatusDot ok={aiReady} />
                        <span className="text-sm font-medium text-gray-800">{providerLabel(effectiveProvider)}</span>
                        <Badge tone="brand">active</Badge>
                      </div>
                      <div className="mt-1 pl-4 text-[11px] text-gray-500">Model: <span className="font-mono text-gray-700">{effectiveModel || "—"}</span></div>
                    </div>
                  ) : (
                    <Empty text="Managed by an admin." />
                  )}
                </Card>

                <Card title="Sentinel Workspaces" icon="🏢" manageTo={canManageConnections ? "/admin/tenants" : undefined}>
                  {conns.length === 0 ? (
                    <Empty text="No Sentinel workspace connected." />
                  ) : (
                    <ul className="space-y-2">
                      {conns.map((c) => (
                        <li key={c.id} className="rounded-lg border bg-gray-50 p-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex min-w-0 items-center gap-2">
                              <span className="text-base">🔑</span>
                              <span className="truncate text-sm font-medium text-gray-800">{c.name}</span>
                              {c.is_default && <Badge tone="brand">default</Badge>}
                              {c.read_only && <Badge tone="gray">read-only</Badge>}
                            </div>
                            <StatusDot ok={c.disabled ? false : statusOk(c.status)} />
                          </div>
                          <dl className="mt-1.5 space-y-0.5 pl-6 text-[11px]">
                            <Row label="Tenant ID" value={c.tenant_id} mono />
                            {c.auth_method && <Row label="Auth" value={authLabel(c.auth_method)} />}
                          </dl>
                        </li>
                      ))}
                    </ul>
                  )}
                </Card>

                {canManageConnectors && (
                  <Card title="Outbound Connectors" icon="🔌" manageTo="/admin/connectors">
                    {connectors.length === 0 ? (
                      <Empty text="No outbound connectors configured (Teams, Slack, Jira, ServiceNow, PagerDuty…)." />
                    ) : (
                      <ul className="space-y-2">
                        {connectors.map((c) => (
                          <li key={c.id} className="flex items-center justify-between gap-2 rounded-lg border bg-gray-50 p-2.5">
                            <div className="flex min-w-0 items-center gap-2">
                              <span className="text-base">{CONNECTOR_ICONS[c.type] ?? "🔌"}</span>
                              <span className="truncate text-sm font-medium text-gray-800">{c.name}</span>
                              <Badge tone="gray">{connectorTypeLabel(c.type)}</Badge>
                            </div>
                            <StatusDot ok={c.disabled ? false : statusOk(c.status)} />
                          </li>
                        ))}
                      </ul>
                    )}
                  </Card>
                )}

                {canAgents && (
                  <Card title="Custom SOC Agents" icon="🤖" manageTo="/automations/agents">
                    {agents.length === 0 ? (
                      <Empty text="No custom SOC sub-agents defined yet." />
                    ) : (
                      <div className="flex items-center justify-between gap-3 rounded-lg border bg-gray-50 p-2.5">
                        <span className="text-sm text-gray-700">{plural(agents.length, "custom SOC agent")} available for Hunt Chat and scheduled sweeps.</span>
                      </div>
                    )}
                  </Card>
                )}
              </div>
            )}
          </div>
        )}

        {!isHidden("explore") && (
          <div>
            <h2 className="mb-2 text-sm font-semibold uppercase tracking-wide text-gray-500">All SOC Capabilities</h2>
            <div className="flex flex-wrap gap-2">
              {canChat && <QuickLink to="/chat" icon="💬" label="Hunt Chat" />}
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
              <QuickLink to="/proactive" icon="🛡️" label="Proactive SOC Hub" />
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function Card({ title, icon, manageTo, children }: { title: string; icon: string; manageTo?: string; children: ReactNode }) {
  return (
    <div className="rounded-xl border bg-white p-4 shadow-xs">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="flex items-center gap-1.5 text-sm font-semibold text-gray-800"><span>{icon}</span>{title}</h3>
        {manageTo && <Link to={manageTo} className="text-xs font-medium text-brand hover:underline">Manage →</Link>}
      </div>
      {children}
    </div>
  );
}

function Row({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex gap-2">
      <dt className="w-20 shrink-0 text-gray-400">{label}</dt>
      <dd className={`min-w-0 break-all text-gray-600 ${mono ? "font-mono" : ""}`}>{value}</dd>
    </div>
  );
}

function Badge({ tone, children }: { tone: "brand" | "green" | "gray"; children: ReactNode }) {
  const cls =
    tone === "brand" ? "bg-brand/10 text-brand" :
    tone === "green" ? "bg-green-100 text-green-700" :
    "bg-gray-100 text-gray-500";
  return <span className={`shrink-0 rounded-sm px-1.5 py-0.5 text-[9px] font-medium ${cls}`}>{children}</span>;
}

function Empty({ text }: { text: string }) {
  return <div className="rounded-lg border border-dashed bg-gray-50/60 p-3 text-center text-xs text-gray-500">{text}</div>;
}

function SkeletonTile() {
  return (
    <div className="flex items-center gap-2.5 rounded-xl border bg-white p-3 shadow-xs">
      <div className="h-6 w-6 shrink-0 animate-pulse rounded-full bg-gray-100" />
      <div className="min-w-0 flex-1">
        <div className="h-4 w-10 animate-pulse rounded-sm bg-gray-100" />
        <div className="mt-1 h-2.5 w-16 animate-pulse rounded-sm bg-gray-100" />
      </div>
    </div>
  );
}

function StatusDot({ ok }: { ok: boolean | undefined }) {
  const cls = ok === true ? "bg-green-500" : ok === false ? "bg-gray-300" : "bg-amber-400";
  return <span className={`mt-0.5 inline-block h-2.5 w-2.5 shrink-0 rounded-full ${cls}`} title={ok === true ? "Connected" : ok === false ? "Not connected" : "Unknown"} />;
}

function KpiTile({ to, icon, label, value, sub, tone }: { to: string; icon: string; label: string; value: number; sub?: string; tone?: "red" | "amber" }) {
  const valueTone = tone === "red" ? "text-red-700" : tone === "amber" ? "text-amber-700" : "text-gray-800";
  const borderTone = tone === "red" ? "border-red-200" : tone === "amber" ? "border-amber-200" : "";
  return (
    <Link to={to} className={`flex items-center gap-2.5 rounded-xl border bg-white p-3 shadow-xs transition hover:border-brand/40 hover:shadow-md ${borderTone}`}>
      <span className="text-xl">{icon}</span>
      <div className="min-w-0 flex-1">
        <div className={`text-lg font-bold leading-tight ${valueTone}`}>{value}</div>
        <div className="truncate text-[11px] text-gray-500">{label}</div>
        {sub && <div className="truncate text-[10px] text-gray-500">{sub}</div>}
      </div>
    </Link>
  );
}

const SECTION_TOGGLES: { key: string; label: string }[] = [
  { key: "recent", label: "Recently visited" },
  { key: "insights", label: "SOC Insight Briefings" },
  { key: "scheduled", label: "Upcoming Scheduled Hunts" },
  { key: "activity", label: "Recent War Rooms" },
  { key: "setup", label: "Onboarding Guide" },
  { key: "configured", label: "What's set up" },
  { key: "explore", label: "All SOC Capabilities" },
];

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
  return (
    <section aria-labelledby="recently-visited-heading">
      <div className="mb-2 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h2 id="recently-visited-heading" className="text-sm font-semibold uppercase tracking-wide text-gray-500">Continue where you left off</h2>
          {items.length > 0 && <span className="rounded-full bg-gray-100 px-2 py-0.5 text-[10px] text-gray-500">{items.length}</span>}
        </div>
        {items.some((item) => !item.pinned) && (
          <button onClick={() => void clear()} disabled={busyId === "clear"} className="text-[11px] text-gray-500 hover:text-red-600 disabled:opacity-50">Clear unpinned</button>
        )}
      </div>
      {loading ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">{Array.from({ length: 4 }).map((_, index) => <SkeletonTile key={index} />)}</div>
      ) : failed ? (
        <Empty text="Recently visited items are unavailable. Other dashboard data is unaffected." />
      ) : items.length === 0 ? (
        <Empty text="Open a workload, run, design, case, or scoped operations page and it will appear here." />
      ) : (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {items.map((item) => (
            <div key={item.id} className="group flex min-w-0 items-center gap-2 rounded-xl border bg-white p-2.5 shadow-xs hover:border-brand/40">
              <Link to={item.route} className="flex min-w-0 flex-1 items-center gap-2" title={`${item.title}${item.subtitle ? ` · ${item.subtitle}` : ""}`}>
                <span className="text-lg" aria-hidden>{recentItemIcon(item.kind)}</span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium text-gray-800">{item.title}</span>
                  <span className="block truncate text-[10px] text-gray-600">{item.subtitle || humanize(item.kind)} · {formatRelative(item.last_visited_at)}</span>
                </span>
              </Link>
              <button onClick={() => void act(item, "pin")} disabled={busyId === item.id} className={`rounded-sm p-1 text-xs hover:bg-gray-100 disabled:opacity-40 ${item.pinned ? "text-brand" : "text-gray-300 group-hover:text-gray-500"}`} aria-label={item.pinned ? `Unpin ${item.title}` : `Pin ${item.title}`} aria-pressed={item.pinned}>{item.pinned ? "★" : "☆"}</button>
              <button onClick={() => void act(item, "remove")} disabled={busyId === item.id} className="rounded-sm p-1 text-xs text-gray-300 hover:bg-red-50 hover:text-red-600 disabled:opacity-40" aria-label={`Remove ${item.title} from recently visited`}>×</button>
            </div>
          ))}
        </div>
      )}
      {message && <p className="mt-2 text-xs text-red-600" role="alert">{message}</p>}
    </section>
  );
}

/** Relative "in 3h / tomorrow / in 2d" label for an upcoming scheduled run. */
function formatNextRun(iso: string): string {
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return "";
  const diff = t - Date.now();
  if (diff <= 0) return "due now";
  const m = Math.round(diff / 60000);
  if (m < 60) return `in ${m}m`;
  const h = Math.round(m / 60);
  if (h < 24) return `in ${h}h`;
  const d = Math.round(h / 24);
  return d === 1 ? "tomorrow" : `in ${d}d`;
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

// Compact icon+label chip used for the permission-aware capability launcher.
function QuickLink({ to, icon, label }: { to: string; icon: string; label: string }) {
  return (
    <Link
      to={to}
      className="group inline-flex items-center gap-1.5 rounded-full border bg-white px-3 py-1.5 text-xs font-medium text-gray-700 shadow-xs transition hover:border-brand/40 hover:text-brand hover:shadow-sm"
    >
      <span className="text-sm">{icon}</span>
      <span>{label}</span>
    </Link>
  );
}
