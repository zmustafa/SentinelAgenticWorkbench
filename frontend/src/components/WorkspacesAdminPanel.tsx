import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type SentinelWorkspace,
  type SentinelWorkspacePayload,
  type ThreatIntelProviderConfig,
  type ThreatIntelProviderType,
  type WorkspaceSyncSchemaResponse,
  type WorkspaceTestResponse,
} from "../api";
import { formatError, formatRelativeFromNow, formatTimestamp } from "../utils/format";
import { DEMO_WORKSPACE_ID, syncDemoClientState } from "../utils/persistedState";

const AUTH_MODE_META: Record<string, { badge: string; label: string; style: string }> = {
  managed_identity: {
    badge: "Managed Identity",
    label: "Managed Identity (Azure Container Apps / VM)",
    style: "bg-emerald-50 text-emerald-700 border-emerald-200",
  },
  azure_cli: {
    badge: "Azure CLI",
    label: "Azure CLI / Default Credential (az login)",
    style: "bg-sky-50 text-sky-700 border-sky-200",
  },
  default_credential: {
    badge: "Azure CLI",
    label: "Default Azure Credential",
    style: "bg-sky-50 text-sky-700 border-sky-200",
  },
  service_principal: {
    badge: "SPN",
    label: "Service Principal (Client Secret)",
    style: "bg-amber-50 text-amber-800 border-amber-200",
  },
  bearer_token: {
    badge: "Bearer Token",
    label: "Pasted Bearer Token (ARM / Portal / CLI)",
    style: "bg-purple-50 text-purple-800 border-purple-200",
  },
  az_cli_token: {
    badge: "Bearer Token",
    label: "Pasted Bearer Token (ARM / Portal / CLI)",
    style: "bg-purple-50 text-purple-800 border-purple-200",
  },
  device_code_oauth: {
    badge: "OAuth Auto-Refresh",
    label: "Entra Device-Code OAuth (Auto-Renewing Refresh Token)",
    style: "bg-emerald-50 text-emerald-800 border-emerald-200",
  },
};

const CANONICAL_TI_PROVIDERS: {
  provider_type: ThreatIntelProviderType;
  label: string;
  icon: string;
  desc: string;
  defaultRpm: number;
  defaultTtl: number;
}[] = [
  {
    provider_type: "virustotal",
    label: "VirusTotal v3",
    icon: "🧬",
    desc: "Multi-engine IP, domain, URL & SHA-256 reputation, ASN owner, and community tags.",
    defaultRpm: 4,
    defaultTtl: 21600,
  },
  {
    provider_type: "abuseipdb",
    label: "AbuseIPDB v2",
    icon: "🚨",
    desc: "Abuse confidence score (0–100), report volume, ISP, usage type, and Tor exit flags.",
    defaultRpm: 30,
    defaultTtl: 21600,
  },
  {
    provider_type: "greynoise",
    label: "GreyNoise",
    icon: "📡",
    desc: "Distinguishes opportunistic internet background noise from RIOT benign business services.",
    defaultRpm: 30,
    defaultTtl: 21600,
  },
  {
    provider_type: "shodan",
    label: "Shodan",
    icon: "🛰️",
    desc: "Exposed open ports, service banners, TLS certificates, organization, and known CVEs.",
    defaultRpm: 15,
    defaultTtl: 43200,
  },
  {
    provider_type: "otx",
    label: "AlienVault OTX",
    icon: "👁️",
    desc: "Open Threat Exchange adversary pulses, malware families, and targeted sector telemetry.",
    defaultRpm: 30,
    defaultTtl: 21600,
  },
  {
    provider_type: "defender_ti",
    label: "Microsoft Defender TI",
    icon: "🛡️",
    desc: "Microsoft Graph Security & Defender Threat Intelligence indicators, reputation, and articles.",
    defaultRpm: 60,
    defaultTtl: 21600,
  },
];

interface WorkspaceFormState extends SentinelWorkspacePayload {
  id?: string;
}

const EMPTY_WORKSPACE_FORM: WorkspaceFormState = {
  display_name: "",
  auth_mode: "managed_identity",
  azure_tenant_id: "",
  subscription_id: "",
  resource_group: "",
  workspace_name: "",
  customer_id: "",
  client_id: "",
  client_secret: "",
  bearer_token: "",
  log_analytics_token: "",
  environment_tag: "production",
  is_lighthouse: false,
  arg_enabled: true,
  hosted_mcp_enabled: false,
};

export function WorkspacesAdminPanel() {
  const qc = useQueryClient();

  const wsQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    retry: false,
  });
  const tiQ = useQuery({
    queryKey: ["tiProviders"],
    queryFn: api.tiProviders,
    retry: false,
  });
  const demoQ = useQuery({
    queryKey: ["demoStatus"],
    queryFn: api.demoStatus,
    retry: false,
  });

  const workspaces = wsQ.data?.workspaces ?? [];
  const demoLoaded = (demoQ.data?.loaded ?? false) || workspaces.some((w) => w.is_demo);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [form, setForm] = useState<WorkspaceFormState>(EMPTY_WORKSPACE_FORM);
  const [formBusy, setFormBusy] = useState(false);
  const [formError, setFormError] = useState("");

  const [busyWsAction, setBusyWsAction] = useState<{ id: string; kind: "test" | "sync" | "delete" } | null>(null);
  const [testResults, setTestResults] = useState<Record<string, WorkspaceTestResponse>>({});
  const [syncResults, setSyncResults] = useState<Record<string, WorkspaceSyncSchemaResponse>>({});
  const [wsErrors, setWsErrors] = useState<Record<string, string>>({});
  const [confirmDeleteWs, setConfirmDeleteWs] = useState<SentinelWorkspace | null>(null);

  const [demoBusy, setDemoBusy] = useState(false);
  const [demoNotice, setDemoNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [deviceCodeState, setDeviceCodeState] = useState<{
    wsId: string;
    userCode: string;
    deviceCode: string;
    verificationUri: string;
    statusText: string;
  } | null>(null);

  async function handleStartDeviceCode(ws: SentinelWorkspace) {
    try {
      const res = await api.startWorkspaceDeviceCode(ws.id);
      setDeviceCodeState({
        wsId: ws.id,
        userCode: res.user_code,
        deviceCode: res.device_code,
        verificationUri: res.verification_uri,
        statusText: "Enter code at Microsoft Device Login, then click Complete Sign-In.",
      });
    } catch (err) {
      setWsErrors((prev) => ({ ...prev, [ws.id]: formatError(err) }));
    }
  }

  async function handleCompleteDeviceCode() {
    if (!deviceCodeState) return;
    try {
      const res = await api.pollWorkspaceDeviceCode(deviceCodeState.wsId, deviceCodeState.deviceCode);
      if (res.status === "authorized") {
        setDeviceCodeState(null);
        await qc.invalidateQueries({ queryKey: ["workspaces"] });
      } else {
        setDeviceCodeState((prev) =>
          prev ? { ...prev, statusText: `Waiting for Entra sign-in (${res.error || res.status})…` } : null,
        );
      }
    } catch (err) {
      setDeviceCodeState((prev) => (prev ? { ...prev, statusText: formatError(err) } : null));
    }
  }

  function openAddModal() {
    setForm({ ...EMPTY_WORKSPACE_FORM });
    setFormError("");
    setDrawerOpen(true);
  }

  function openEditModal(ws: SentinelWorkspace) {
    setForm({
      id: ws.id,
      display_name: ws.display_name || "",
      auth_mode: ws.auth_mode || "managed_identity",
      azure_tenant_id: ws.azure_tenant_id || "",
      subscription_id: ws.subscription_id || "",
      resource_group: ws.resource_group || "",
      workspace_name: ws.workspace_name || "",
      customer_id: ws.customer_id || "",
      client_id: ws.client_id || "",
      client_secret: "",
      bearer_token: "",
      log_analytics_token: "",
      environment_tag: ws.environment_tag || "production",
      is_lighthouse: Boolean(ws.is_lighthouse),
      arg_enabled: Boolean(ws.arg_enabled),
      hosted_mcp_enabled: Boolean(ws.hosted_mcp_enabled),
    });
    setFormError("");
    setDrawerOpen(true);
  }

  async function submitWorkspaceForm(e: React.FormEvent) {
    e.preventDefault();
    const isTokenMode = form.auth_mode === "bearer_token" || form.auth_mode === "az_cli_token";
    const canAutoResolveCustomerId =
      Boolean(form.subscription_id.trim()) && Boolean(form.resource_group.trim()) && Boolean(form.workspace_name.trim());
    if (!form.display_name.trim() || !form.workspace_name.trim() || (!form.customer_id.trim() && !canAutoResolveCustomerId)) {
      setFormError("Display name, workspace name, and either Log Analytics Customer ID or Subscription + Resource Group are required.");
      return;
    }
    if (isTokenMode && !form.id && !form.bearer_token?.trim()) {
      setFormError("Bearer Token mode requires pasting an access token.");
      return;
    }
    setFormBusy(true);
    setFormError("");
    try {
      const payload: SentinelWorkspacePayload = {
        display_name: form.display_name.trim(),
        auth_mode: form.auth_mode,
        azure_tenant_id: form.azure_tenant_id.trim(),
        subscription_id: form.subscription_id.trim(),
        resource_group: form.resource_group.trim(),
        workspace_name: form.workspace_name.trim(),
        customer_id: form.customer_id.trim(),
        environment_tag: (form.environment_tag || "production").trim(),
        is_lighthouse: Boolean(form.is_lighthouse),
        arg_enabled: Boolean(form.arg_enabled),
        hosted_mcp_enabled: Boolean(form.hosted_mcp_enabled),
      };
      if (form.auth_mode === "service_principal") {
        if (form.client_id?.trim()) payload.client_id = form.client_id.trim();
        if (form.client_secret?.trim()) payload.client_secret = form.client_secret.trim();
      }
      if (isTokenMode) {
        if (form.bearer_token?.trim()) payload.bearer_token = form.bearer_token.trim();
        if (form.log_analytics_token?.trim()) payload.log_analytics_token = form.log_analytics_token.trim();
      }
      if (form.id) {
        await api.updateWorkspace(form.id, payload);
      } else {
        await api.createWorkspace(payload);
      }
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["workspaces"] }),
        qc.invalidateQueries({ queryKey: ["azureConnections"] }),
      ]);
      setDrawerOpen(false);
    } catch (err) {
      setFormError(formatError(err));
    } finally {
      setFormBusy(false);
    }
  }

  async function handleTestWorkspace(ws: SentinelWorkspace) {
    setBusyWsAction({ id: ws.id, kind: "test" });
    setWsErrors((prev) => ({ ...prev, [ws.id]: "" }));
    try {
      const res = await api.testWorkspace(ws.id);
      setTestResults((prev) => ({ ...prev, [ws.id]: res }));
      await qc.invalidateQueries({ queryKey: ["workspaces"] });
    } catch (err) {
      setWsErrors((prev) => ({ ...prev, [ws.id]: formatError(err) }));
    } finally {
      setBusyWsAction(null);
    }
  }

  async function handleSyncSchema(ws: SentinelWorkspace) {
    setBusyWsAction({ id: ws.id, kind: "sync" });
    setWsErrors((prev) => ({ ...prev, [ws.id]: "" }));
    try {
      const res = await api.syncWorkspaceSchema(ws.id);
      setSyncResults((prev) => ({ ...prev, [ws.id]: res }));
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["workspaces"] }),
        qc.invalidateQueries({ queryKey: ["huntTables", ws.id] }),
      ]);
    } catch (err) {
      setWsErrors((prev) => ({ ...prev, [ws.id]: formatError(err) }));
    } finally {
      setBusyWsAction(null);
    }
  }

  async function handleDeleteWorkspace(ws: SentinelWorkspace) {
    setConfirmDeleteWs(null);
    setBusyWsAction({ id: ws.id, kind: "delete" });
    setWsErrors((prev) => ({ ...prev, [ws.id]: "" }));
    try {
      await api.deleteWorkspace(ws.id);
      if (ws.is_demo || ws.id === DEMO_WORKSPACE_ID) {
        await syncDemoClientState(qc, "unload", ws.id);
      } else {
        await Promise.all([
          qc.invalidateQueries({ queryKey: ["workspaces"] }),
          qc.invalidateQueries({ queryKey: ["demoStatus"] }),
          qc.invalidateQueries({ queryKey: ["azureConnections"] }),
          qc.invalidateQueries({ queryKey: ["socOverview"] }),
        ]);
      }
    } catch (err) {
      setWsErrors((prev) => ({ ...prev, [ws.id]: formatError(err) }));
    } finally {
      setBusyWsAction(null);
    }
  }

  async function handleLoadDemo() {
    setDemoBusy(true);
    setDemoNotice(null);
    try {
      const res = await api.loadDemoWorkspace();
      await syncDemoClientState(qc, "load", res.workspace_id);
      setDemoNotice({
        ok: true,
        text: "Loaded Operation CloudPivot synthetic workspace (contoso-global-sec-ws) with indexed multi-cloud telemetry.",
      });
    } catch (err) {
      setDemoNotice({ ok: false, text: formatError(err) });
    } finally {
      setDemoBusy(false);
    }
  }

  const mergedProviders = useMemo(() => {
    const map = new Map<ThreatIntelProviderType, ThreatIntelProviderConfig>();
    for (const p of tiQ.data?.providers ?? []) {
      map.set(p.provider_type, p);
    }
    return CANONICAL_TI_PROVIDERS.map((meta) => {
      const server = map.get(meta.provider_type);
      return {
        meta,
        config:
          server ??
          ({
            provider_type: meta.provider_type,
            label: meta.label,
            enabled: false,
            has_api_key: false,
            rate_limit_rpm: meta.defaultRpm,
            cache_ttl_seconds: meta.defaultTtl,
            last_verified_at: null,
          } satisfies ThreatIntelProviderConfig),
      };
    });
  }, [tiQ.data?.providers]);

  return (
    <div className="space-y-8">
      <div className="rounded-xl border border-sky-200 bg-sky-50/70 px-4 py-3 text-xs text-sky-900">
        <span className="font-semibold">Connection Architecture: </span>
        <b>Microsoft Sentinel Workspaces</b> below power KQL threat hunting, Incidents, War Room, MITRE Coverage, and FinOps. For directory-wide{" "}
        <b>Entra ID Identity Posture</b> (Conditional Access, PIM, App Hygiene) and Azure estate MCP tools, configure a Microsoft Graph / ARM tenant credential in the{" "}
        <b>Azure tenants (connections)</b> section further down this page.
      </div>

      {/* Top Section: Microsoft Sentinel Workspaces */}
      <section className="rounded-xl border border-gray-200 bg-white p-5 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-lg" aria-hidden>🏢</span>
              <h2 className="text-base font-semibold text-gray-900">Microsoft Sentinel Workspaces</h2>
              <span className="rounded-full bg-gray-100 px-2 py-0.5 text-[11px] font-medium text-gray-600">
                {workspaces.length} connected
              </span>
            </div>
            <p className="mt-1 text-xs text-gray-500">
              Connect Microsoft Sentinel / Log Analytics workspaces directly via Log Analytics KQL Data Plane &amp; Sentinel ARM — zero Data Lake or SCU required. Supports Azure Lighthouse cross-tenant MSSP delegation.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {!demoLoaded && workspaces.length > 0 && (
              <button
                type="button"
                onClick={() => void handleLoadDemo()}
                disabled={demoBusy}
                className="rounded-lg border border-brand/30 bg-brand/5 px-3 py-1.5 text-xs font-medium text-brand transition hover:bg-brand/10 disabled:opacity-50"
              >
                {demoBusy ? "Loading Demo…" : "🎬 Load CloudPivot Demo"}
              </button>
            )}
            <button
              type="button"
              onClick={openAddModal}
              className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-brand/90"
            >
              + Add Workspace
            </button>
          </div>
        </div>

        {demoNotice && (
          <div
            className={`mt-3 rounded-lg border px-3 py-2 text-xs ${
              demoNotice.ok
                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                : "border-red-200 bg-red-50 text-red-700"
            }`}
          >
            {demoNotice.text}
          </div>
        )}

        {wsQ.isLoading && (
          <div className="mt-4 space-y-2.5">
            {Array.from({ length: 2 }).map((_, i) => (
              <div key={i} className="h-24 animate-pulse rounded-xl border bg-gray-50" />
            ))}
          </div>
        )}

        {!wsQ.isLoading && wsQ.isError && (
          <div className="mt-4 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-800">
            Could not load Sentinel workspaces: {formatError(wsQ.error)}
          </div>
        )}

        {!wsQ.isLoading && workspaces.length === 0 && (
          <div className="mt-4 rounded-xl border border-dashed border-gray-300 bg-linear-to-br from-gray-50 to-brand/5 p-6 text-center">
            <div className="mx-auto mb-2 flex h-10 w-10 items-center justify-center rounded-full bg-brand/10 text-xl">
              🛡️
            </div>
            <h3 className="text-sm font-semibold text-gray-900">No Sentinel Workspaces Connected Yet</h3>
            <p className="mx-auto mt-1 max-w-lg text-xs text-gray-600">
              Connect a live Microsoft Sentinel / Log Analytics workspace using Managed Identity, Azure CLI, Service Principal, or Azure Lighthouse — or launch the built-in synthetic multi-cloud intrusion dataset in one click.
            </p>
            <div className="mt-4 flex flex-wrap items-center justify-center gap-2.5">
              <button
                type="button"
                onClick={() => void handleLoadDemo()}
                disabled={demoBusy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-4 py-2 text-xs font-semibold text-white shadow-xs transition hover:bg-brand/90 disabled:opacity-60"
              >
                <span aria-hidden>🎬</span>
                {demoBusy
                  ? "Loading Operation CloudPivot…"
                  : "1-Click Load Operation CloudPivot Demo Workspace"}
              </button>
              <button
                type="button"
                onClick={openAddModal}
                className="inline-flex items-center gap-1.5 rounded-lg border border-gray-300 bg-white px-4 py-2 text-xs font-semibold text-gray-700 transition hover:bg-gray-50"
              >
                + Add Live Sentinel Workspace
              </button>
            </div>
          </div>
        )}

        {workspaces.length > 0 && (
          <div className="mt-4 space-y-3">
            {workspaces.map((ws) => {
              const authMeta = AUTH_MODE_META[ws.auth_mode] ?? {
                badge: ws.auth_mode || "Credential",
                label: ws.auth_mode || "Credential",
                style: "bg-gray-100 text-gray-700 border-gray-200",
              };
              const isTesting = busyWsAction?.id === ws.id && busyWsAction.kind === "test";
              const isSyncing = busyWsAction?.id === ws.id && busyWsAction.kind === "sync";
              const isDeleting = busyWsAction?.id === ws.id && busyWsAction.kind === "delete";
              const testRes = testResults[ws.id];
              const syncRes = syncResults[ws.id];
              const errMsg = wsErrors[ws.id];
              const statusOk =
                ws.status === "ok" || ws.status === "connected" || ws.status === "healthy" || ws.is_demo;
              const statusErr = ws.status === "error" || ws.status === "failed";

              return (
                <div
                  key={ws.id}
                  className="rounded-xl border border-gray-200 bg-white p-4 transition hover:border-gray-300"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`inline-block h-2.5 w-2.5 shrink-0 rounded-full ${
                            statusOk ? "bg-emerald-500" : statusErr ? "bg-red-500" : "bg-gray-300"
                          }`}
                          title={`Status: ${ws.status || "untested"}`}
                        />
                        <span className="text-sm font-semibold text-gray-900">{ws.display_name}</span>

                        {ws.is_demo && (
                          <span className="rounded-full border border-violet-200 bg-violet-50 px-2 py-0.5 text-[10px] font-semibold text-violet-700">
                            🎬 Demo
                          </span>
                        )}
                        {ws.is_lighthouse && (
                          <span className="rounded-full border border-cyan-200 bg-cyan-50 px-2 py-0.5 text-[10px] font-semibold text-cyan-800">
                            🏮 Lighthouse
                          </span>
                        )}
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${authMeta.style}`}>
                          {authMeta.badge}
                        </span>
                        {ws.token_upn && (
                          <span className="rounded-full border border-purple-200 bg-purple-50/70 px-2 py-0.5 font-mono text-[10px] text-purple-800">
                            {ws.token_upn}
                          </span>
                        )}
                        {ws.token_expires_at && (
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${
                              ws.token_expired
                                ? "border-red-200 bg-red-50 text-red-700"
                                : "border-emerald-200 bg-emerald-50 text-emerald-700"
                            }`}
                          >
                            {ws.token_expired
                              ? "Token expired"
                              : `Token valid (${formatRelativeFromNow(ws.token_expires_at)})`}
                          </span>
                        )}
                        {ws.environment_tag && (
                          <span className="rounded-full border border-gray-200 bg-gray-100 px-2 py-0.5 text-[10px] font-medium text-gray-600">
                            {ws.environment_tag}
                          </span>
                        )}
                        {ws.arg_enabled && (
                          <span className="rounded-full border border-blue-200 bg-blue-50 px-2 py-0.5 text-[10px] font-medium text-blue-700">
                            ARG
                          </span>
                        )}
                        {ws.hosted_mcp_enabled && (
                          <span className="rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-medium text-indigo-700">
                            Hosted MCP
                          </span>
                        )}
                        <span className="rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[10px] font-semibold text-slate-700">
                          {ws.table_count ?? 0} tables
                        </span>
                        <span
                          className="rounded-full border border-gray-200 bg-gray-50 px-2 py-0.5 text-[10px] text-gray-500"
                          title={
                            ws.last_schema_sync_at
                              ? `Last synced: ${formatTimestamp(ws.last_schema_sync_at)}`
                              : "Schema not yet indexed"
                          }
                        >
                          {ws.last_schema_sync_at
                            ? `Synced ${formatRelativeFromNow(ws.last_schema_sync_at)}`
                            : "Schema unsynced"}
                        </span>
                      </div>

                      <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-gray-500">
                        <span>
                          Workspace: <span className="font-mono text-gray-700">{ws.workspace_name}</span>
                        </span>
                        <span>·</span>
                        <span>
                          Customer ID: <span className="font-mono text-gray-700">{ws.customer_id || "—"}</span>
                        </span>
                        {ws.azure_tenant_id && (
                          <>
                            <span>·</span>
                            <span>
                              Tenant: <span className="font-mono text-gray-600">{ws.azure_tenant_id}</span>
                            </span>
                          </>
                        )}
                        {ws.resource_group && (
                          <>
                            <span>·</span>
                            <span>
                              RG: <span className="font-mono text-gray-600">{ws.resource_group}</span>
                            </span>
                          </>
                        )}
                      </div>

                      {testRes && (
                        <div
                          className={`mt-2.5 rounded-lg border px-3 py-2 text-xs ${
                            testRes.ok
                              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                              : "border-red-200 bg-red-50 text-red-700"
                          }`}
                        >
                          <div className="font-medium">
                            {testRes.ok ? "✓ Connection verified" : "✗ Connection test failed"}:{" "}
                            <span className="font-normal">{testRes.message}</span>
                          </div>
                          {testRes.capabilities && Object.keys(testRes.capabilities).length > 0 && (
                            <div className="mt-1.5 flex flex-wrap gap-1.5">
                              {Object.entries(testRes.capabilities).map(([cap, ok]) => (
                                <span
                                  key={cap}
                                  className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] ${
                                    ok
                                      ? "border-emerald-300 bg-white text-emerald-700"
                                      : "border-gray-200 bg-white/70 text-gray-400"
                                  }`}
                                >
                                  {ok ? "✓" : "–"} {cap}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      )}

                      {syncRes && (
                        <div className="mt-2 rounded-lg border border-sky-200 bg-sky-50 px-3 py-1.5 text-xs text-sky-800">
                          {syncRes.ok ? "✓ Schema indexed: " : "⚠ Schema sync: "}
                          <b>{syncRes.tables_indexed}</b> tables cataloged (<b>{syncRes.populated_tables}</b> populated with active ingestion).
                        </div>
                      )}

                      {errMsg && (
                        <div className="mt-2 rounded-lg border border-red-200 bg-red-50 px-3 py-1.5 text-xs text-red-700">
                          {errMsg}
                        </div>
                      )}

                      {deviceCodeState?.wsId === ws.id && (
                        <div className="mt-2.5 rounded-lg border border-emerald-300 bg-emerald-50/70 p-3 text-xs text-emerald-950">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              Open{" "}
                              <a
                                href={deviceCodeState.verificationUri}
                                target="_blank"
                                rel="noreferrer"
                                className="font-semibold underline"
                              >
                                {deviceCodeState.verificationUri}
                              </a>{" "}
                              and enter code:{" "}
                              <code className="rounded bg-white px-2 py-0.5 font-mono text-sm font-bold text-emerald-900">
                                {deviceCodeState.userCode}
                              </code>
                            </div>
                            <button
                              type="button"
                              onClick={() => void handleCompleteDeviceCode()}
                              className="rounded-lg bg-emerald-700 px-3 py-1 font-semibold text-white hover:bg-emerald-800"
                            >
                              ✓ Complete Sign-In
                            </button>
                          </div>
                          <div className="mt-1 text-[11px] text-emerald-800">{deviceCodeState.statusText}</div>
                        </div>
                      )}
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-1.5 text-xs">
                      {!ws.is_demo && (
                        <button
                          type="button"
                          onClick={() => void handleStartDeviceCode(ws)}
                          className="rounded-lg border border-emerald-300 bg-emerald-50 px-2.5 py-1.5 font-semibold text-emerald-800 transition hover:bg-emerald-100"
                        >
                          🔑 OAuth Auto-Refresh
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleTestWorkspace(ws)}
                        disabled={busyWsAction?.id === ws.id}
                        className="rounded-lg border border-gray-200 bg-white px-2.5 py-1.5 font-medium text-gray-700 transition hover:bg-gray-50 disabled:opacity-50"
                      >
                        {isTesting ? "Testing…" : "Test Connection"}
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleSyncSchema(ws)}
                        disabled={busyWsAction?.id === ws.id}
                        className="rounded-lg border border-brand/30 bg-brand/5 px-2.5 py-1.5 font-medium text-brand transition hover:bg-brand/10 disabled:opacity-50"
                      >
                        {isSyncing ? "Syncing…" : "Sync Schemas"}
                      </button>
                      {!ws.is_demo && (
                        <button
                          type="button"
                          onClick={() => openEditModal(ws)}
                          disabled={busyWsAction?.id === ws.id}
                          className="rounded-lg border border-gray-200 bg-white px-2.5 py-1.5 text-gray-600 transition hover:bg-gray-50 disabled:opacity-50"
                        >
                          Edit
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteWs(ws)}
                        disabled={busyWsAction?.id === ws.id}
                        className="rounded-lg border border-red-200 bg-white px-2.5 py-1.5 text-red-600 transition hover:bg-red-50 disabled:opacity-50"
                      >
                        {isDeleting ? "Removing…" : "Delete"}
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Bottom Section: Threat Intelligence Providers (BYO Keys) */}
      <section className="rounded-xl border border-gray-200 bg-white p-5 shadow-xs">
        <div className="mb-4">
          <div className="flex items-center gap-2">
            <span className="text-lg" aria-hidden>🕵️</span>
            <h2 className="text-base font-semibold text-gray-900">Threat Intelligence Providers (BYO Keys)</h2>
          </div>
          <p className="mt-1 text-xs text-gray-500">
            Optional external threat intelligence adapters queried in parallel by <span className="font-mono">sentinel_enrich_ti</span> and the KQL Workbench. All providers are disabled until configured; API keys are encrypted at rest and enforce SSRF protection, rate limits, and local TTL caching.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {mergedProviders.map(({ meta, config }) => (
            <ThreatIntelProviderCard
              key={meta.provider_type}
              meta={meta}
              config={config}
              onSaved={() => void qc.invalidateQueries({ queryKey: ["tiProviders"] })}
            />
          ))}
        </div>
      </section>

      {/* Add / Edit Workspace Modal Drawer */}
      {drawerOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-end bg-black/40 backdrop-blur-[1px]"
          role="dialog"
          aria-modal="true"
          aria-labelledby="workspace-drawer-title"
          onClick={() => !formBusy && setDrawerOpen(false)}
          onKeyDown={(e) => {
            if (e.key === "Escape" && !formBusy) setDrawerOpen(false);
          }}
        >
          <form
            onSubmit={(e) => void submitWorkspaceForm(e)}
            onClick={(e) => e.stopPropagation()}
            className="flex h-full w-full max-w-xl flex-col bg-white shadow-2xl"
          >
            <div className="flex items-center justify-between border-b px-6 py-4">
              <div>
                <h3 id="workspace-drawer-title" className="text-base font-semibold text-gray-900">
                  {form.id ? "Edit Sentinel Workspace" : "Connect Microsoft Sentinel Workspace"}
                </h3>
                <p className="text-xs text-gray-500">
                  Configure Log Analytics KQL data plane &amp; Sentinel ARM identifiers.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                className="rounded-lg p-1.5 text-gray-400 hover:bg-gray-100 hover:text-gray-700"
                aria-label="Close"
              >
                ✕
              </button>
            </div>

            <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-5 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="block sm:col-span-2">
                  <span className="mb-1 block font-medium text-gray-700">Display Name *</span>
                  <input
                    required
                    value={form.display_name}
                    onChange={(e) => setForm({ ...form, display_name: e.target.value })}
                    placeholder="Contoso Global SOC Sentinel"
                    className="w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:border-brand focus:outline-hidden focus:ring-1 focus:ring-brand"
                  />
                </label>
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">Environment Tag</span>
                  <select
                    value={form.environment_tag || "production"}
                    onChange={(e) => setForm({ ...form, environment_tag: e.target.value })}
                    className="w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm focus:border-brand focus:outline-hidden"
                  >
                    <option value="production">production</option>
                    <option value="staging">staging</option>
                    <option value="development">development</option>
                    <option value="mssp-customer">mssp-customer</option>
                  </select>
                </label>
              </div>

              <label className="block">
                <span className="mb-1 block font-medium text-gray-700">Authentication Mode *</span>
                <select
                  value={form.auth_mode}
                  onChange={(e) => setForm({ ...form, auth_mode: e.target.value })}
                  className="w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm focus:border-brand focus:outline-hidden"
                >
                  <option value="managed_identity">Managed Identity (Recommended in Azure Container Apps)</option>
                  <option value="azure_cli">Azure CLI / Default Credential (Local Developer az login)</option>
                  <option value="service_principal">Service Principal (Client ID + Encrypted Secret)</option>
                  <option value="device_code_oauth">Entra Device-Code OAuth (Auto-Renewing Refresh Token)</option>
                  <option value="bearer_token">Pasted Bearer Token (ARM / Portal / az account get-access-token)</option>
                </select>
              </label>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">Azure Tenant ID (GUID)</span>
                  <input
                    value={form.azure_tenant_id}
                    onChange={(e) => setForm({ ...form, azure_tenant_id: e.target.value })}
                    placeholder="00000000-0000-0000-0000-000000000000"
                    className="w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                  />
                </label>
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">Subscription ID (GUID)</span>
                  <input
                    value={form.subscription_id}
                    onChange={(e) => setForm({ ...form, subscription_id: e.target.value })}
                    placeholder="00000000-0000-0000-0000-000000000000"
                    className="w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">Resource Group</span>
                  <input
                    value={form.resource_group}
                    onChange={(e) => setForm({ ...form, resource_group: e.target.value })}
                    placeholder="rg-security-prod"
                    className="w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                  />
                </label>
                <label className="block">
                  <span className="mb-1 block font-medium text-gray-700">Workspace Name *</span>
                  <input
                    required
                    value={form.workspace_name}
                    onChange={(e) => setForm({ ...form, workspace_name: e.target.value })}
                    placeholder="law-contoso-sec-prod"
                    className="w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                  />
                </label>
              </div>

              <label className="block">
                <span className="mb-1 block font-medium text-gray-700">
                  Log Analytics Customer ID (Workspace GUID)
                </span>
                <input
                  value={form.customer_id}
                  onChange={(e) => setForm({ ...form, customer_id: e.target.value })}
                  placeholder="00000000-0000-4000-8000-000000000000 (auto-discovered via ARM if blank)"
                  className="w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                />
                <span className="mt-1 block text-[11px] text-gray-400">
                  Auto-populated via ARM if Subscription + Resource Group + Workspace Name are provided.
                </span>
              </label>

              {(form.auth_mode === "bearer_token" || form.auth_mode === "az_cli_token") && (
                <div className="space-y-3 rounded-xl border border-purple-200 bg-purple-50/50 p-3.5">
                  <div className="text-xs font-semibold text-purple-900">
                    Bearer Token Authentication (Encrypted at Rest)
                  </div>
                  <p className="text-[11px] text-purple-800/80">
                    Paste an Azure Resource Manager token (
                    <span className="inline-flex items-center gap-1 rounded-xs border border-purple-200 bg-white px-1 py-0.5 font-mono text-[10px] text-purple-900">
                      az account get-access-token --query accessToken -o tsv
                      <button
                        type="button"
                        onClick={() =>
                          void navigator.clipboard?.writeText(
                            "az account get-access-token --query accessToken -o tsv",
                          )
                        }
                        title='Copy "az account get-access-token --query accessToken -o tsv"'
                        aria-label="Copy az account get-access-token --query accessToken -o tsv command"
                        className="inline-flex h-3.5 w-3.5 items-center justify-center rounded-xs text-purple-500 transition hover:bg-purple-100 hover:text-purple-900"
                      >
                        <svg className="h-2.5 w-2.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
                          <rect x="7" y="7" width="9" height="9" rx="1.5" />
                          <path d="M4 13V4.5A1.5 1.5 0 015.5 3H13" strokeLinecap="round" />
                        </svg>
                      </button>
                    </span>{" "}
                    or Portal session token). A single ARM token powers both Sentinel ARM APIs and Log Analytics KQL via the workspace <span className="font-mono">/api/query</span> endpoint.
                  </p>
                  <label className="block">
                    <span className="mb-1 block font-medium text-gray-700">
                      ARM / Access Token {form.id ? "(leave blank to keep stored token)" : "*"}
                    </span>
                    <textarea
                      rows={3}
                      value={form.bearer_token || ""}
                      onChange={(e) => setForm({ ...form, bearer_token: e.target.value })}
                      placeholder={form.id ? "eyJ0eXAiOiJKV1Qi… (stored encrypted)" : "Paste raw eyJ… JWT or full JSON output of `az account get-access-token`"}
                      className="w-full rounded-lg border border-gray-300 bg-white px-3 py-2 font-mono text-[11px] focus:border-brand focus:outline-hidden"
                    />
                  </label>
                  <label className="block">
                    <span className="mb-1 block font-medium text-gray-700">
                      Optional Dedicated Log Analytics Token (<span className="font-mono">api.loganalytics.io</span>)
                    </span>
                    <input
                      type="password"
                      value={form.log_analytics_token || ""}
                      onChange={(e) => setForm({ ...form, log_analytics_token: e.target.value })}
                      placeholder="Optional — leave blank to execute KQL via ARM token"
                      className="w-full rounded-lg border border-gray-300 bg-white px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                    />
                  </label>
                </div>
              )}

              {form.auth_mode === "service_principal" && (
                <div className="space-y-3 rounded-xl border border-amber-200 bg-amber-50/50 p-3.5">
                  <div className="text-xs font-semibold text-amber-900">
                    Service Principal Credentials (Encrypted at Rest)
                  </div>
                  <label className="block">
                    <span className="mb-1 block font-medium text-gray-700">Application (Client) ID</span>
                    <input
                      value={form.client_id || ""}
                      onChange={(e) => setForm({ ...form, client_id: e.target.value })}
                      placeholder="00000000-0000-0000-0000-000000000000"
                      className="w-full rounded-lg border border-gray-300 bg-white px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                    />
                  </label>
                  <label className="block">
                    <span className="mb-1 block font-medium text-gray-700">
                      Client Secret {form.id ? "(leave blank to keep stored secret)" : ""}
                    </span>
                    <input
                      type="password"
                      value={form.client_secret || ""}
                      onChange={(e) => setForm({ ...form, client_secret: e.target.value })}
                      placeholder={form.id ? "••••••••••••••••" : "Enter client secret value"}
                      className="w-full rounded-lg border border-gray-300 bg-white px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                    />
                  </label>
                </div>
              )}

              <div className="space-y-2.5 rounded-xl border border-gray-200 bg-gray-50 p-3.5">
                <div className="text-xs font-semibold text-gray-800">Companion Capabilities &amp; Delegation</div>

                <label className="flex cursor-pointer items-start gap-2.5">
                  <input
                    type="checkbox"
                    checked={Boolean(form.is_lighthouse)}
                    onChange={(e) => setForm({ ...form, is_lighthouse: e.target.checked })}
                    className="mt-0.5 rounded border-gray-300 text-brand focus:ring-brand"
                  />
                  <span>
                    <span className="block font-medium text-gray-800">Azure Lighthouse Cross-Tenant Delegation</span>
                    <span className="block text-[11px] text-gray-500">
                      Authenticate against home MSP tenant while querying delegated customer subscription &amp; Sentinel workspace.
                    </span>
                  </span>
                </label>

                <label className="flex cursor-pointer items-start gap-2.5">
                  <input
                    type="checkbox"
                    checked={Boolean(form.arg_enabled)}
                    onChange={(e) => setForm({ ...form, arg_enabled: e.target.checked })}
                    className="mt-0.5 rounded border-gray-300 text-brand focus:ring-brand"
                  />
                  <span>
                    <span className="block font-medium text-gray-800">Azure Resource Graph (ARG) Asset Resolution</span>
                    <span className="block text-[11px] text-gray-500">
                      Enable <span className="font-mono">sentinel_resolve_asset</span> to map private/public IPs, NICs, NSGs, WAFs, and VMs to owners.
                    </span>
                  </span>
                </label>

                <label className="flex cursor-pointer items-start gap-2.5">
                  <input
                    type="checkbox"
                    checked={Boolean(form.hosted_mcp_enabled)}
                    onChange={(e) => setForm({ ...form, hosted_mcp_enabled: e.target.checked })}
                    className="mt-0.5 rounded border-gray-300 text-brand focus:ring-brand"
                  />
                  <span>
                    <span className="block font-medium text-gray-800">Hosted Microsoft Sentinel MCP Bridge (Optional)</span>
                    <span className="block text-[11px] text-gray-500">
                      Attach auxiliary Sentinel Data Lake / Sentinel Graph exploration tools when licensed on this tenant.
                    </span>
                  </span>
                </label>
              </div>

              {formError && (
                <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
                  {formError}
                </div>
              )}
            </div>

            <div className="flex items-center justify-end gap-2 border-t bg-gray-50 px-6 py-3.5">
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                disabled={formBusy}
                className="rounded-lg border border-gray-300 bg-white px-4 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={formBusy}
                className="rounded-lg bg-brand px-4 py-2 text-xs font-semibold text-white hover:bg-brand/90 disabled:opacity-50"
              >
                {formBusy ? "Saving…" : form.id ? "Save Changes" : "Connect Workspace"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Delete confirmation modal */}
      {confirmDeleteWs && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
          onClick={() => setConfirmDeleteWs(null)}
        >
          <div
            className="w-full max-w-md rounded-xl bg-white p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <h3 className="text-sm font-semibold text-gray-900">
              Remove workspace &ldquo;{confirmDeleteWs.display_name}&rdquo;?
            </h3>
            <p className="mt-1.5 text-xs text-gray-600">
              This removes the workspace connection and its locally cached table schemas from Sentinel Agentic Workbench. No data inside Azure or Microsoft Sentinel is modified.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmDeleteWs(null)}
                className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-600 hover:bg-gray-50"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleDeleteWorkspace(confirmDeleteWs)}
                className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-700"
              >
                Remove Workspace
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function ThreatIntelProviderCard({
  meta,
  config,
  onSaved,
}: {
  meta: (typeof CANONICAL_TI_PROVIDERS)[number];
  config: ThreatIntelProviderConfig;
  onSaved: () => void;
}) {
  const [enabled, setEnabled] = useState(config.enabled);
  const [apiKey, setApiKey] = useState("");
  const [showKey, setShowKey] = useState(false);
  const [rpm, setRpm] = useState(config.rate_limit_rpm || meta.defaultRpm);
  const [ttl, setTtl] = useState(config.cache_ttl_seconds || meta.defaultTtl);
  const [busy, setBusy] = useState<"" | "save" | "verify">("");
  const [statusMsg, setStatusMsg] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    setEnabled(config.enabled);
    setRpm(config.rate_limit_rpm || meta.defaultRpm);
    setTtl(config.cache_ttl_seconds || meta.defaultTtl);
  }, [config.enabled, config.rate_limit_rpm, config.cache_ttl_seconds, meta.defaultRpm, meta.defaultTtl]);

  const hasStoredKey = config.has_api_key;
  const isDirty =
    enabled !== config.enabled ||
    apiKey.trim().length > 0 ||
    rpm !== (config.rate_limit_rpm || meta.defaultRpm) ||
    ttl !== (config.cache_ttl_seconds || meta.defaultTtl);

  async function save(nextEnabled = enabled) {
    setBusy("save");
    setStatusMsg(null);
    try {
      await api.updateTiProvider(meta.provider_type, {
        enabled: nextEnabled,
        ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
        rate_limit_rpm: Math.max(1, Number(rpm) || meta.defaultRpm),
        cache_ttl_seconds: Math.max(60, Number(ttl) || meta.defaultTtl),
      });
      setApiKey("");
      onSaved();
      setStatusMsg({ ok: true, text: "Saved configuration." });
    } catch (err) {
      setStatusMsg({ ok: false, text: formatError(err) });
    } finally {
      setBusy("");
    }
  }

  async function verifyKey() {
    setBusy("verify");
    setStatusMsg(null);
    try {
      if (apiKey.trim() || isDirty) {
        await api.updateTiProvider(meta.provider_type, {
          enabled: apiKey.trim() ? true : enabled,
          ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
          rate_limit_rpm: Math.max(1, Number(rpm) || meta.defaultRpm),
          cache_ttl_seconds: Math.max(60, Number(ttl) || meta.defaultTtl),
        });
        if (apiKey.trim()) setEnabled(true);
        setApiKey("");
      }
      const res = await api.testTiProvider(meta.provider_type);
      onSaved();
      setStatusMsg({ ok: res.ok, text: res.message || (res.ok ? "API key verified." : "Verification failed.") });
    } catch (err) {
      setStatusMsg({ ok: false, text: formatError(err) });
    } finally {
      setBusy("");
    }
  }

  let badgeLabel = "Disabled until configured";
  let badgeClass = "border-gray-200 bg-gray-100 text-gray-600";
  if (enabled && (hasStoredKey || apiKey.trim())) {
    badgeLabel = "Active";
    badgeClass = "border-emerald-200 bg-emerald-50 text-emerald-700";
  } else if (!enabled && hasStoredKey) {
    badgeLabel = "Configured · Paused";
    badgeClass = "border-amber-200 bg-amber-50 text-amber-800";
  } else if (enabled && !hasStoredKey) {
    badgeLabel = "Needs API Key";
    badgeClass = "border-amber-200 bg-amber-50 text-amber-800";
  }

  return (
    <div className="flex flex-col justify-between rounded-xl border border-gray-200 bg-gray-50/40 p-4 transition hover:border-gray-300">
      <div>
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="text-lg" aria-hidden>{meta.icon}</span>
            <div>
              <div className="text-sm font-semibold text-gray-900">{config.label || meta.label}</div>
              <span className={`mt-0.5 inline-block rounded-full border px-2 py-0.5 text-[10px] font-medium ${badgeClass}`}>
                {badgeLabel}
              </span>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-label={`Enable ${meta.label}`}
            onClick={() => {
              const next = !enabled;
              setEnabled(next);
              if (hasStoredKey && !apiKey.trim()) {
                void save(next);
              }
            }}
            className={`relative h-5 w-9 shrink-0 rounded-full transition ${
              enabled ? "bg-brand" : "bg-gray-300"
            }`}
          >
            <span
              className={`absolute top-0.5 h-4 w-4 rounded-full bg-white shadow-xs transition ${
                enabled ? "left-[18px]" : "left-0.5"
              }`}
            />
          </button>
        </div>

        <p className="mt-2 text-[11px] leading-relaxed text-gray-500">{meta.desc}</p>

        <div className="mt-3 space-y-2.5 text-xs">
          <label className="block">
            <span className="mb-1 flex items-center justify-between text-[11px] font-medium text-gray-700">
              <span>API Key {hasStoredKey && <span className="text-emerald-600">(encrypted key stored)</span>}</span>
              <button
                type="button"
                onClick={() => setShowKey((s) => !s)}
                className="text-[10px] text-gray-400 hover:text-gray-600"
              >
                {showKey ? "Hide" : "Show"}
              </button>
            </span>
            <input
              type={showKey ? "text" : "password"}
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder={hasStoredKey ? "•••••••••••••••• (enter to rotate)" : "Paste encrypted API key…"}
              className="w-full rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 font-mono text-xs focus:border-brand focus:outline-hidden"
            />
          </label>

          <div className="grid grid-cols-2 gap-2">
            <label className="block">
              <span className="mb-0.5 block text-[10px] font-medium text-gray-500">Rate Limit (RPM)</span>
              <input
                type="number"
                min={1}
                max={1200}
                value={rpm}
                onChange={(e) => setRpm(Number(e.target.value))}
                className="w-full rounded-lg border border-gray-300 bg-white px-2.5 py-1 text-xs tabular-nums focus:border-brand focus:outline-hidden"
              />
            </label>
            <label className="block">
              <span className="mb-0.5 block text-[10px] font-medium text-gray-500">Cache TTL (sec)</span>
              <input
                type="number"
                min={60}
                max={604800}
                step={300}
                value={ttl}
                onChange={(e) => setTtl(Number(e.target.value))}
                className="w-full rounded-lg border border-gray-300 bg-white px-2.5 py-1 text-xs tabular-nums focus:border-brand focus:outline-hidden"
              />
            </label>
          </div>
        </div>

        {config.last_verified_at && (
          <div className="mt-2 text-[10px] text-gray-400" title={formatTimestamp(config.last_verified_at)}>
            Last verified {formatRelativeFromNow(config.last_verified_at)}
          </div>
        )}

        {statusMsg && (
          <div
            className={`mt-2 rounded-lg border px-2.5 py-1.5 text-[11px] ${
              statusMsg.ok
                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                : "border-red-200 bg-red-50 text-red-700"
            }`}
          >
            {statusMsg.text}
          </div>
        )}
      </div>

      <div className="mt-3 flex items-center justify-end gap-1.5 border-t border-gray-200/80 pt-2.5 text-xs">
        <button
          type="button"
          onClick={() => void save()}
          disabled={busy !== "" || !isDirty}
          className="rounded-lg border border-gray-300 bg-white px-2.5 py-1 font-medium text-gray-700 transition hover:bg-gray-50 disabled:opacity-40"
        >
          {busy === "save" ? "Saving…" : "Save"}
        </button>
        <button
          type="button"
          onClick={() => void verifyKey()}
          disabled={busy !== "" || (!hasStoredKey && !apiKey.trim())}
          className="rounded-lg bg-brand px-2.5 py-1 font-semibold text-white transition hover:bg-brand/90 disabled:opacity-40"
        >
          {busy === "verify" ? "Verifying…" : "Verify Key"}
        </button>
      </div>
    </div>
  );
}
