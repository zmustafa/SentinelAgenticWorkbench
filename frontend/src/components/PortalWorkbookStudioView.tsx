import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  downloadBlob,
  type CompileAndLintWorkbookResponse,
  type HuntQueryResponse,
  type LeadershipKqlVariant,
  type LivePortalWorkbookItem,
  type PatchPortalWorkbookEntitiesResponse,
  type PortalWorkbookLintIssue,
  type PortalWorkbookPanelInput,
  type SentinelWorkspace,
  type SoarActionItem,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { formatError } from "../utils/format";

type StudioTab = "flavors" | "compiler" | "patch" | "fleet";

const TIMEZONE_OPTIONS = [
  { value: "America/Chicago", label: "America/Chicago (CST/CDT)" },
  { value: "America/New_York", label: "America/New_York (EST/EDT)" },
  { value: "America/Los_Angeles", label: "America/Los_Angeles (PST/PDT)" },
  { value: "UTC", label: "UTC (Z)" },
  { value: "Europe/London", label: "Europe/London (GMT/BST)" },
];

const VIZ_OPTIONS = [
  { value: "table", label: "Table / Grid" },
  { value: "timechart", label: "Time Chart (2h / 1h)" },
  { value: "barchart", label: "Bar Chart" },
  { value: "piechart", label: "Pie Chart" },
  { value: "stat", label: "Executive Tile / Stat" },
];

function splitList(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  );
}

function extractPanelsFromNotebook(
  nb: Record<string, unknown> | null | undefined,
): PortalWorkbookPanelInput[] {
  const items = Array.isArray(nb?.items) ? (nb.items as Record<string, unknown>[]) : [];
  const out: PortalWorkbookPanelInput[] = [];
  for (const it of items) {
    if (it?.type === 3 && it.content && typeof it.content === "object") {
      const c = it.content as Record<string, unknown>;
      out.push({
        title: String(c.title || it.name || `Panel ${out.length + 1}`),
        kql_query: String(c.query || ""),
        visualization: String(c.visualization || "table"),
        size: typeof c.size === "number" ? c.size : 0,
      });
    }
  }
  return out;
}

function LintIssuesList({ issues }: { issues: PortalWorkbookLintIssue[] }) {
  if (issues.length === 0) {
    return (
      <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs font-semibold text-emerald-900">
        ✅ Zero Workbook Filter or Parameter Binding Issues — all dropdown filters (`{"{HostFilter}"}`, `{"{AccountFilter}"}`, `{"{IpFilter}"}`) and `TimeRange` bindings are wired cleanly!
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {issues.map((iss, idx) => {
        const isFixed = Boolean(iss.auto_fixed);
        const isErr = iss.severity === "error" && !isFixed;
        return (
          <div
            key={`${iss.code}-${iss.panel_title}-${idx}`}
            className={`flex flex-wrap items-start justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
              isFixed
                ? "border-emerald-200 bg-emerald-50/70 text-emerald-950"
                : isErr
                  ? "border-rose-200 bg-rose-50 text-rose-900"
                  : "border-amber-200 bg-amber-50 text-amber-950"
            }`}
          >
            <div className="space-y-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded-md border border-black/10 bg-white/80 px-2 py-0.5 font-mono text-[10px] font-bold">
                  {iss.code}
                </span>
                <span className="font-semibold">{iss.panel_title}</span>
                {isFixed && (
                  <span className="rounded-full bg-emerald-600 px-2 py-0.5 text-[10px] font-bold text-white">
                    ✨ Auto-Fixed
                  </span>
                )}
              </div>
              <p className="text-[11px] opacity-90">{iss.message}</p>
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function PortalWorkbookStudioPanel() {
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();
  const canStageSoar = isAdmin || has("soar.propose");
  const canPatch = isAdmin || has("workbooks.write");

  const [tab, setTab] = useState<StudioTab>("flavors");
  const [workspaceId, setWorkspaceId] = useState<string>("");

  // Tab 1: 5 Leadership KQL Flavors state
  const [scenario, setScenario] = useState<string>(
    "Operation CloudPivot — Multi-Cloud EC2 IMDS Credential Theft, Entra Token Replay & Key Vault Blast Radius",
  );
  const [focusEntitiesRaw, setFocusEntitiesRaw] = useState<string>(
    "prod-api-worker-02, vm-jump-01, alex@contoso.com, arn:aws:iam::123456789012:role/ProdWorkerRole, 198.51.100.77",
  );
  const [timezoneName, setTimezoneName] = useState<string>("America/Chicago");
  const [generatingFlavors, setGeneratingFlavors] = useState<boolean>(false);
  const [flavorsError, setFlavorsError] = useState<string>("");
  const [variants, setVariants] = useState<LeadershipKqlVariant[]>([]);
  const [previewBusyById, setPreviewBusyById] = useState<Record<string, boolean>>({});
  const [previewById, setPreviewById] = useState<Record<string, HuntQueryResponse>>({});

  // Tab 2: Workbook Compiler & Filter Linter state
  const [wbTitle, setWbTitle] = useState<string>(
    "Contoso Multi-Cloud Executive & Forensic Command Workbook",
  );
  const [wbDescription, setWbDescription] = useState<string>(
    "Native Azure Portal Sentinel Workbook (Notebook/1.0) with lint-verified HostFilter, AccountFilter, IpFilter, and TimeRange bindings.",
  );
  const [panels, setPanels] = useState<PortalWorkbookPanelInput[]>([
    {
      title: "Endpoint Process & Shell Activity",
      visualization: "table",
      kql_query: `DeviceProcessEvents\n| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine\n| order by TimeGenerated desc\n| take 100`,
    },
    {
      title: "Entra ID & Cloud Control-Plane Wave",
      visualization: "timechart",
      kql_query: `SigninLogs\n| summarize SignIns = count() by bin(TimeGenerated, 1h)`,
    },
  ]);
  const [compiling, setCompiling] = useState<boolean>(false);
  const [compileResult, setCompileResult] = useState<CompileAndLintWorkbookResponse | null>(null);
  const [compileError, setCompileError] = useState<string>("");
  const [stagingBusy, setStagingBusy] = useState<boolean>(false);
  const [stagedAction, setStagedAction] = useState<SoarActionItem | null>(null);

  // Tab 3: Patch Existing Sentinel Workbook state
  const [selectedLiveWbId, setSelectedLiveWbId] = useState<string>("");
  const [patchHostsRaw, setPatchHostsRaw] = useState<string>("prod-batch-worker-04, vm-jump-02");
  const [patchAccountsRaw, setPatchAccountsRaw] = useState<string>("svc-data-sync@contoso.com");
  const [patchIpsRaw, setPatchIpsRaw] = useState<string>("198.51.100.88");
  const [patching, setPatching] = useState<boolean>(false);
  const [patchError, setPatchError] = useState<string>("");
  const [patchResult, setPatchResult] = useState<PatchPortalWorkbookEntitiesResponse | null>(null);
  const [patchStageBusy, setPatchStageBusy] = useState<boolean>(false);
  const [patchStagedAction, setPatchStagedAction] = useState<SoarActionItem | null>(null);

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const workspaces: SentinelWorkspace[] = workspacesQ.data?.workspaces ?? [];

  useEffect(() => {
    if (!workspacesQ.isSuccess) return;
    if (workspaces.length === 0) {
      if (workspaceId) setWorkspaceId("");
      return;
    }
    if (!workspaceId || !workspaces.some((w) => w.id === workspaceId)) {
      const def =
        workspaces.find((w) => w.is_default) ??
        workspaces.find((w) => w.is_demo) ??
        workspaces[0];
      if (def) setWorkspaceId(def.id);
    }
  }, [workspacesQ.isSuccess, workspaceId, workspaces]);

  const liveWorkbooksQ = useQuery({
    queryKey: ["livePortalWorkbooks", workspaceId || "default"],
    queryFn: () => api.livePortalWorkbooks(workspaceId || undefined),
    enabled: tab === "patch",
    staleTime: 20_000,
    retry: false,
  });
  const liveWorkbooks: LivePortalWorkbookItem[] = liveWorkbooksQ.data?.workbooks ?? [];

  useEffect(() => {
    if (liveWorkbooks.length > 0 && (!selectedLiveWbId || !liveWorkbooks.some((w) => w.id === selectedLiveWbId))) {
      setSelectedLiveWbId(liveWorkbooks[0].id);
    }
  }, [liveWorkbooks, selectedLiveWbId]);

  const selectedLiveWb = liveWorkbooks.find((w) => w.id === selectedLiveWbId) ?? null;

  const fleetAuditQ = useQuery({
    queryKey: ["portalWorkbookFleetAudit", workspaceId || "default"],
    queryFn: () => api.portalWorkbookFleetAudit(workspaceId || undefined),
    enabled: tab === "fleet",
    staleTime: 60_000,
    retry: false,
  });

  async function handleGenerateFlavors(e?: React.FormEvent) {
    e?.preventDefault();
    if (!scenario.trim()) return;
    setGeneratingFlavors(true);
    setFlavorsError("");
    try {
      const res = await api.generateKqlVariants({
        workspace_id: workspaceId || undefined,
        scenario: scenario.trim(),
        focus_entities: splitList(focusEntitiesRaw),
        timezone_name: timezoneName,
      });
      setVariants(res.variants ?? []);
    } catch (err) {
      setFlavorsError(formatError(err));
    } finally {
      setGeneratingFlavors(false);
    }
  }

  async function handleRunLivePreview(v: LeadershipKqlVariant) {
    setPreviewBusyById((prev) => ({ ...prev, [v.id]: true }));
    try {
      const res = await api.huntQuery({
        workspace_id: workspaceId || "contoso-global-sec-ws",
        kql: v.kql_query,
        timespan: "P7D",
        max_rows: 20,
      });
      setPreviewById((prev) => ({ ...prev, [v.id]: res }));
    } catch (err) {
      setPreviewById((prev) => ({
        ...prev,
        [v.id]: {
          workspace_id: workspaceId || "contoso-global-sec-ws",
          row_count: 0,
          truncated: false,
          execution_ms: 0,
          scanned_bytes: 0,
          scanned_mb: 0,
          portal_deeplink: "",
          columns: [],
          rows: [],
          error: formatError(err),
        },
      }));
    } finally {
      setPreviewBusyById((prev) => ({ ...prev, [v.id]: false }));
    }
  }

  function handleAddAllFiveToBuilder() {
    if (variants.length === 0) return;
    setPanels(
      variants.map((v) => ({
        title: `${v.flavor_number}. ${v.title}`,
        kql_query: v.kql_query,
        visualization: v.visualization || "table",
      })),
    );
    setCompileResult(null);
    setStagedAction(null);
    setTab("compiler");
  }

  async function handleCompileAndLint(autoFix: boolean) {
    if (panels.length === 0) {
      setCompileError("Add at least one KQL panel to compile.");
      return;
    }
    setCompiling(true);
    setCompileError("");
    setStagedAction(null);
    try {
      const res = await api.compileAndLintPortalWorkbook({
        title: wbTitle.trim() || "Sentinel Investigation Workbook",
        description: wbDescription.trim(),
        workspace_id: workspaceId || undefined,
        panels,
        auto_fix: autoFix,
      });
      setCompileResult(res);
      if (autoFix && res.notebook_json) {
        const synced = extractPanelsFromNotebook(res.notebook_json);
        if (synced.length > 0) setPanels(synced);
      }
    } catch (err) {
      setCompileError(formatError(err));
    } finally {
      setCompiling(false);
    }
  }

  function handleDownloadArmTemplate() {
    if (!compileResult?.arm_template_json) return;
    const slug = (wbTitle || "sentinel-workbook")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 48);
    const blob = new Blob([JSON.stringify(compileResult.arm_template_json, null, 2)], {
      type: "application/json;charset=utf-8",
    });
    downloadBlob(blob, `${slug || "sentinel-workbook"}.arm.json`);
  }

  async function handleStageWorkbookDeploy() {
    if (!compileResult?.notebook_json) return;
    setStagingBusy(true);
    setCompileError("");
    try {
      const res = await api.stagePortalWorkbookDeploy({
        workspace_id: workspaceId || undefined,
        display_name: wbTitle.trim() || "Sentinel Investigation Workbook",
        notebook_json: compileResult.notebook_json,
        rationale: `Deploy lint-verified Sentinel Portal Workbook "${wbTitle.trim()}" (${panels.length} KQL panels).`,
      });
      setStagedAction(res.action);
      await qc.invalidateQueries({ queryKey: ["soarActions"] });
    } catch (err) {
      setCompileError(formatError(err));
    } finally {
      setStagingBusy(false);
    }
  }

  async function handlePatchWorkbook(e?: React.FormEvent) {
    e?.preventDefault();
    if (!selectedLiveWb) return;
    setPatching(true);
    setPatchError("");
    setPatchStagedAction(null);
    try {
      const res = await api.patchPortalWorkbookEntities({
        workspace_id: workspaceId || undefined,
        workbook_arm_id: selectedLiveWb.id,
        notebook_json: selectedLiveWb.notebook_json,
        add_hosts: splitList(patchHostsRaw),
        add_accounts: splitList(patchAccountsRaw),
        add_ips: splitList(patchIpsRaw),
      });
      setPatchResult(res);
    } catch (err) {
      setPatchError(formatError(err));
    } finally {
      setPatching(false);
    }
  }

  async function handleStagePatchedWorkbook() {
    if (!selectedLiveWb || !patchResult?.updated_notebook_json) return;
    setPatchStageBusy(true);
    setPatchError("");
    try {
      const res = await api.stagePortalWorkbookDeploy({
        workspace_id: workspaceId || undefined,
        workbook_id_guid: selectedLiveWb.name,
        display_name: selectedLiveWb.display_name,
        notebook_json: patchResult.updated_notebook_json,
        rationale: `Patch ${patchResult.diff_summary.total_entities_patched} newly discovered entity/entities into Sentinel Workbook "${selectedLiveWb.display_name}".`,
      });
      setPatchStagedAction(res.action);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["soarActions"] }),
        qc.invalidateQueries({ queryKey: ["livePortalWorkbooks"] }),
      ]);
    } catch (err) {
      setPatchError(formatError(err));
    } finally {
      setPatchStageBusy(false);
    }
  }

  return (
    <div className="h-full overflow-y-auto bg-slate-100/80">
      <div className="mx-auto w-full max-w-[1550px] space-y-5 p-5 lg:p-6">
        {/* Top Studio Header */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-sky-200 bg-sky-50 text-xl">
                📊
              </span>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-lg font-bold text-slate-900">
                    Sentinel Portal Workbook &amp; Leadership KQL Studio
                  </h1>
                  <span className="rounded-full border border-sky-200 bg-sky-50 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-sky-800">
                    Microsoft.Insights/workbooks · Notebook/1.0
                  </span>
                </div>
                <p className="mt-0.5 text-xs text-slate-500">
                  Author 5 timezone-aligned leadership &amp; forensic KQL flavors, deterministically lint broken <code className="rounded bg-slate-100 px-1 font-mono">{"{HostFilter}"}</code> dropdown parameters, and patch live Azure Sentinel Workbooks behind reversible SOAR approvals.
                </p>
              </div>
            </div>

            <div className="min-w-[240px]">
              <label htmlFor="portal-wb-ws-select" className="mb-1 block text-[11px] font-semibold text-slate-500">
                Target Sentinel Workspace
              </label>
              <select
                id="portal-wb-ws-select"
                value={workspaceId}
                onChange={(e) => setWorkspaceId(e.target.value)}
                className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-900 focus:border-brand focus:outline-hidden"
              >
                {workspaces.length === 0 ? (
                  <option value="">contoso-global-sec-ws (Default / Demo)</option>
                ) : (
                  workspaces.map((ws) => (
                    <option key={ws.id} value={ws.id}>
                      {ws.display_name || ws.workspace_name} ({ws.id})
                    </option>
                  ))
                )}
              </select>
            </div>
          </div>

          {/* 4-Tab Strip */}
          <div className="mt-4 grid grid-cols-1 gap-1.5 rounded-xl bg-slate-100 p-1 sm:grid-cols-4">
            {[
              { id: "flavors" as StudioTab, label: "1 · 5 Leadership KQL Flavors", icon: "⚡" },
              {
                id: "compiler" as StudioTab,
                label: `2 · Workbook Compiler & Linter (${panels.length})`,
                icon: "🧪",
              },
              { id: "patch" as StudioTab, label: "3 · Patch Existing Workbook", icon: "🩹" },
              { id: "fleet" as StudioTab, label: "4 · Workbook Fleet Auditor", icon: "🔍" },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`flex items-center justify-center gap-2 rounded-lg px-3 py-2 text-xs font-bold transition ${
                  tab === t.id
                    ? "bg-white text-slate-900 shadow-2xs"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                <span aria-hidden>{t.icon}</span>
                <span>{t.label}</span>
              </button>
            ))}
          </div>
        </section>

        {/* ==================== TAB 1: 5 LEADERSHIP KQL FLAVORS ==================== */}
        {tab === "flavors" && (
          <section className="space-y-4">
            <form
              onSubmit={(e) => void handleGenerateFlavors(e)}
              className="rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs"
            >
              <div className="grid gap-4 lg:grid-cols-12">
                <div className="lg:col-span-5">
                  <label className="mb-1 block text-xs font-semibold text-slate-700">
                    Incident Scenario / Briefing Objective
                  </label>
                  <textarea
                    rows={3}
                    value={scenario}
                    onChange={(e) => setScenario(e.target.value)}
                    placeholder="e.g. Operation CloudPivot — EC2 IMDSv1 role theft, Entra token replay & Key Vault access"
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 text-xs focus:border-brand focus:outline-hidden"
                  />
                </div>

                <div className="lg:col-span-4">
                  <label className="mb-1 block text-xs font-semibold text-slate-700">
                    Focus Entities (Hosts, UPNs, IAM Roles, IPs)
                  </label>
                  <textarea
                    rows={3}
                    value={focusEntitiesRaw}
                    onChange={(e) => setFocusEntitiesRaw(e.target.value)}
                    placeholder="prod-api-worker-02, alex@contoso.com, 198.51.100.77"
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                  />
                </div>

                <div className="flex flex-col justify-between lg:col-span-3">
                  <div>
                    <label htmlFor="portal-wb-tz-select" className="mb-1 block text-xs font-semibold text-slate-700">
                      Executive Wall-Clock Timezone
                    </label>
                    <select
                      id="portal-wb-tz-select"
                      aria-label="Executive Wall-Clock Timezone"
                      value={timezoneName}
                      onChange={(e) => setTimezoneName(e.target.value)}
                      className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-900"
                    >
                      {TIMEZONE_OPTIONS.map((tz) => (
                        <option key={tz.value} value={tz.value}>
                          {tz.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <button
                    type="submit"
                    disabled={generatingFlavors}
                    className="mt-3 inline-flex w-full items-center justify-center gap-2 rounded-xl bg-brand px-4 py-2.5 text-xs font-bold text-white shadow-2xs hover:bg-brand/90 disabled:opacity-50"
                  >
                    {generatingFlavors ? "Generating 5 KQL Flavors…" : "⚡ Generate 5 Leadership KQL Flavors"}
                  </button>
                </div>
              </div>

              {flavorsError && (
                <div className="mt-3 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs text-rose-700">
                  ⚠ {flavorsError}
                </div>
              )}
            </form>

            {variants.length > 0 && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-indigo-200 bg-indigo-50/80 px-4 py-3">
                  <div className="text-xs font-semibold text-indigo-950">
                    Generated all 5 schema-grounded KQL flavors aligned to{" "}
                    <code className="rounded bg-white px-1.5 py-0.5 font-mono">{timezoneName}</code>.
                  </div>
                  <button
                    type="button"
                    onClick={handleAddAllFiveToBuilder}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-700 px-4 py-2 text-xs font-bold text-white shadow-2xs hover:bg-indigo-800"
                  >
                    <span>📓 Add All 5 Panels to Workbook Builder →</span>
                  </button>
                </div>

                {variants.map((v) => {
                  const preview = previewById[v.id];
                  const busy = Boolean(previewBusyById[v.id]);
                  const previewCols =
                    preview?.columns?.length
                      ? preview.columns.map((c) => c.name).slice(0, 6)
                      : preview?.rows?.[0]
                        ? Object.keys(preview.rows[0]).slice(0, 6)
                        : [];

                  return (
                    <article
                      key={v.id}
                      className="rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded-full bg-slate-900 px-2.5 py-0.5 font-mono text-[10px] font-bold text-white">
                              Flavor #{v.flavor_number}
                            </span>
                            <h3 className="text-sm font-bold text-slate-900">{v.title}</h3>
                            <span className="rounded-full border border-sky-200 bg-sky-50 px-2 py-0.5 text-[10px] font-semibold text-sky-800">
                              viz: {v.visualization}
                            </span>
                            <span className="rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[10px] text-slate-600">
                              👤 {v.audience}
                            </span>
                          </div>
                          <p className="text-xs text-slate-500">{v.description}</p>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleRunLivePreview(v)}
                            className="rounded-xl border border-brand/40 bg-brand/5 px-3 py-1.5 text-xs font-bold text-brand hover:bg-brand/10 disabled:opacity-50"
                          >
                            {busy ? "Running Preview…" : "▶ Run Live Preview"}
                          </button>
                          <CopyButton
                            content={v.kql_query}
                            label="📋 Copy KQL"
                            className="rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                          />
                          <button
                            type="button"
                            onClick={() => {
                              setPanels((prev) => [
                                ...prev,
                                {
                                  title: v.title,
                                  kql_query: v.kql_query,
                                  visualization: v.visualization || "table",
                                },
                              ]);
                              setTab("compiler");
                            }}
                            className="rounded-xl border border-slate-200 bg-slate-100 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-200"
                          >
                            + Add to Builder
                          </button>
                        </div>
                      </div>

                      <pre className="mt-3 max-h-56 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs leading-relaxed text-emerald-300">
                        <code>{v.kql_query}</code>
                      </pre>

                      {preview && (
                        <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50 p-3">
                          {preview.error ? (
                            <div className="text-xs text-rose-700">Preview error: {preview.error}</div>
                          ) : (
                            <>
                              <div className="mb-2 flex items-center gap-2 text-[11px] font-semibold text-slate-700">
                                <span className="rounded-full bg-emerald-100 px-2 py-0.5 font-mono text-emerald-800">
                                  {preview.row_count} row(s)
                                </span>
                                <span className="font-mono text-slate-500">{preview.execution_ms} ms</span>
                              </div>
                              {preview.rows.length > 0 && previewCols.length > 0 && (
                                <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
                                  <table className="w-full border-collapse text-left font-mono text-[11px]">
                                    <thead className="bg-slate-100 text-slate-600">
                                      <tr>
                                        {previewCols.map((c) => (
                                          <th key={c} className="whitespace-nowrap border-b px-2.5 py-1.5">
                                            {c}
                                          </th>
                                        ))}
                                      </tr>
                                    </thead>
                                    <tbody>
                                      {preview.rows.slice(0, 5).map((r, i) => (
                                        <tr key={i} className="border-b border-slate-100 last:border-b-0">
                                          {previewCols.map((c) => (
                                            <td key={c} className="max-w-[220px] truncate px-2.5 py-1 text-slate-800">
                                              {r[c] == null
                                                ? "—"
                                                : typeof r[c] === "object"
                                                  ? JSON.stringify(r[c])
                                                  : String(r[c])}
                                            </td>
                                          ))}
                                        </tr>
                                      ))}
                                    </tbody>
                                  </table>
                                </div>
                              )}
                            </>
                          )}
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        )}

        {/* ==================== TAB 2: COMPILER & FILTER LINTER ==================== */}
        {tab === "compiler" && (
          <section className="space-y-4">
            <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs">
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-semibold text-slate-700">
                    Workbook Display Title
                  </label>
                  <input
                    type="text"
                    value={wbTitle}
                    onChange={(e) => setWbTitle(e.target.value)}
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 text-xs font-semibold text-slate-900"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-semibold text-slate-700">
                    Description / Markdown Banner
                  </label>
                  <input
                    type="text"
                    value={wbDescription}
                    onChange={(e) => setWbDescription(e.target.value)}
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 text-xs text-slate-700"
                  />
                </div>
              </div>

              {/* Panels Editor */}
              <div className="mt-4 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-slate-600">
                    KQL Panels ({panels.length}) · Header Dropdowns: TimeRange, HostFilter, AccountFilter, IpFilter
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      setPanels((prev) => [
                        ...prev,
                        {
                          title: `Investigation Panel ${prev.length + 1}`,
                          visualization: "table",
                          kql_query: "SecurityAlert\n| take 50",
                        },
                      ])
                    }
                    className="rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100"
                  >
                    + Add Panel
                  </button>
                </div>

                {panels.map((p, idx) => (
                  <div
                    key={idx}
                    className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[10px] font-bold text-white">
                        Panel #{idx + 1}
                      </span>
                      <input
                        type="text"
                        value={p.title}
                        onChange={(e) =>
                          setPanels((prev) =>
                            prev.map((item, i) => (i === idx ? { ...item, title: e.target.value } : item)),
                          )
                        }
                        className="min-w-[220px] flex-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-900"
                      />
                      <select
                        aria-label="Panel visualization type"
                        value={p.visualization ?? "table"}
                        onChange={(e) =>
                          setPanels((prev) =>
                            prev.map((item, i) =>
                              i === idx ? { ...item, visualization: e.target.value } : item,
                            ),
                          )
                        }
                        className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700"
                      >
                        {VIZ_OPTIONS.map((vo) => (
                          <option key={vo.value} value={vo.value}>
                            {vo.label}
                          </option>
                        ))}
                      </select>
                      {panels.length > 1 && (
                        <button
                          type="button"
                          onClick={() => setPanels((prev) => prev.filter((_, i) => i !== idx))}
                          className="rounded-lg border border-rose-200 bg-white px-2 py-1 text-xs text-rose-600 hover:bg-rose-50"
                        >
                          Remove
                        </button>
                      )}
                    </div>

                    <textarea
                      rows={4}
                      spellCheck={false}
                      value={p.kql_query}
                      onChange={(e) =>
                        setPanels((prev) =>
                          prev.map((item, i) =>
                            i === idx ? { ...item, kql_query: e.target.value } : item,
                          ),
                        )
                      }
                      className="w-full rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-100"
                    />
                  </div>
                ))}
              </div>

              {/* Compiler & Auto-Fix Action Bar */}
              <div className="mt-4 flex flex-wrap items-center gap-2.5 border-t border-slate-100 pt-4">
                <button
                  type="button"
                  disabled={compiling}
                  onClick={() => void handleCompileAndLint(false)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2 text-xs font-bold text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  <span>🧪 {compiling ? "Compiling & Linting…" : "Compile Notebook/1.0 & Lint Filters"}</span>
                </button>

                <button
                  type="button"
                  disabled={compiling}
                  onClick={() => void handleCompileAndLint(true)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-bold text-white hover:bg-indigo-700 disabled:opacity-50"
                >
                  <span>✨ Auto-Fix Broken Dropdown Filters</span>
                </button>

                {compileResult && (
                  <>
                    <button
                      type="button"
                      onClick={handleDownloadArmTemplate}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                    >
                      <span>⬇ Download ARM Template JSON</span>
                    </button>

                    {canStageSoar && (
                      <button
                        type="button"
                        disabled={stagingBusy}
                        onClick={() => void handleStageWorkbookDeploy()}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-amber-300 bg-amber-50 px-4 py-2 text-xs font-bold text-amber-950 hover:bg-amber-100 disabled:opacity-50"
                      >
                        <span>
                          🛡️ {stagingBusy ? "Staging SOAR Gate…" : "Stage Deploy to Azure Sentinel (SOAR Gate)"}
                        </span>
                      </button>
                    )}
                  </>
                )}
              </div>

              {compileError && (
                <div className="mt-3 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs text-rose-700">
                  ⚠ {compileError}
                </div>
              )}

              {stagedAction && (
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-950">
                  <span>
                    ✅ Staged reversible SOAR action{" "}
                    <code className="font-mono font-bold">{stagedAction.action_type}</code> (status:{" "}
                    <strong>{stagedAction.status}</strong>).
                  </span>
                  <Link
                    to="/approvals"
                    className="rounded-lg bg-emerald-700 px-3 py-1 font-bold text-white hover:bg-emerald-800"
                  >
                    Open SOAR Approvals →
                  </Link>
                </div>
              )}
            </div>

            {/* Lint Verdict & Compiled JSON Preview */}
            {compileResult && (
              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <h3 className="text-sm font-bold text-slate-900">
                      Notebook/1.0 Filter Linter Report
                    </h3>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                        compileResult.valid
                          ? "bg-emerald-100 text-emerald-800"
                          : "bg-amber-100 text-amber-900"
                      }`}
                    >
                      {compileResult.valid ? "VALID · READY TO DEPLOY" : `${compileResult.issues.length} ISSUE(S) DETECTED`}
                    </span>
                  </div>
                  <CopyButton
                    content={JSON.stringify(compileResult.arm_template_json, null, 2)}
                    label="Copy ARM JSON"
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                  />
                </div>

                <LintIssuesList issues={compileResult.issues} />
              </div>
            )}
          </section>
        )}

        {/* ==================== TAB 3: PATCH EXISTING SENTINEL WORKBOOK ==================== */}
        {tab === "patch" && (
          <section className="space-y-4">
            <form
              onSubmit={(e) => void handlePatchWorkbook(e)}
              className="rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4"
            >
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-700">
                  Select Live / Seeded Azure Sentinel Workbook (<code className="font-mono">Microsoft.Insights/workbooks</code>)
                </label>
                {liveWorkbooksQ.isLoading ? (
                  <div className="text-xs text-slate-400">Loading Sentinel Portal Workbooks…</div>
                ) : liveWorkbooksQ.isError ? (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950">
                    <span>
                      ⚠ Unable to fetch live Sentinel Workbooks:{" "}
                      <strong>{formatError(liveWorkbooksQ.error)}</strong>
                    </span>
                    <Link
                      to="/admin/workspaces"
                      className="rounded-lg bg-amber-900 px-3 py-1 text-[11px] font-semibold text-white hover:bg-amber-800"
                    >
                      🔑 Refresh Workspace Token →
                    </Link>
                  </div>
                ) : liveWorkbooks.length === 0 ? (
                  <div className="text-xs text-slate-400">No Sentinel Workbooks found for this workspace.</div>
                ) : (
                  <select
                    aria-label="Select live Sentinel Workbook"
                    value={selectedLiveWbId}
                    onChange={(e) => {
                      setSelectedLiveWbId(e.target.value);
                      setPatchResult(null);
                      setPatchStagedAction(null);
                    }}
                    className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-900"
                  >
                    {liveWorkbooks.map((wb) => (
                      <option key={wb.id} value={wb.id}>
                        📓 {wb.display_name} ({wb.name})
                      </option>
                    ))}
                  </select>
                )}
              </div>

              <div className="grid gap-3 md:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs font-semibold text-slate-700">
                    Append Newly Impacted VMs / Hosts
                  </label>
                  <textarea
                    rows={3}
                    value={patchHostsRaw}
                    onChange={(e) => setPatchHostsRaw(e.target.value)}
                    placeholder="prod-batch-worker-04, vm-jump-02"
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 font-mono text-xs"
                  />
                </div>

                <div>
                  <label className="mb-1 block text-xs font-semibold text-slate-700">
                    Append Compromised Accounts / Roles
                  </label>
                  <textarea
                    rows={3}
                    value={patchAccountsRaw}
                    onChange={(e) => setPatchAccountsRaw(e.target.value)}
                    placeholder="svc-data-sync@contoso.com"
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 font-mono text-xs"
                  />
                </div>

                <div>
                  <label className="mb-1 block text-xs font-semibold text-slate-700">
                    Append Attacker / C2 IPs
                  </label>
                  <textarea
                    rows={3}
                    value={patchIpsRaw}
                    onChange={(e) => setPatchIpsRaw(e.target.value)}
                    placeholder="198.51.100.88"
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 font-mono text-xs"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2.5 border-t border-slate-100 pt-3">
                <button
                  type="submit"
                  disabled={!canPatch || !selectedLiveWb || patching}
                  className="rounded-xl bg-brand px-4 py-2 text-xs font-bold text-white hover:bg-brand/90 disabled:opacity-50"
                >
                  {patching ? "Patching Entities…" : "🩹 Patch Entities into Dropdowns & KQL `let` Lists"}
                </button>

                {patchResult && canStageSoar && (
                  <button
                    type="button"
                    disabled={patchStageBusy}
                    onClick={() => void handleStagePatchedWorkbook()}
                    className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-2 text-xs font-bold text-amber-950 hover:bg-amber-100 disabled:opacity-50"
                  >
                    {patchStageBusy ? "Staging Update…" : "🛡️ Stage Reversible SOAR Workbook Update"}
                  </button>
                )}
              </div>

              {patchError && (
                <div className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs text-rose-700">
                  ⚠ {patchError}
                </div>
              )}

              {patchStagedAction && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-950">
                  <span>
                    ✅ Staged reversible workbook update in SOAR Approvals (pre-change snapshot will be captured on approval).
                  </span>
                  <Link
                    to="/approvals"
                    className="rounded-lg bg-emerald-700 px-3 py-1 font-bold text-white hover:bg-emerald-800"
                  >
                    Review in SOAR Approvals →
                  </Link>
                </div>
              )}
            </form>

            {/* Diff Summary & Lint Check */}
            {patchResult && (
              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-bold text-slate-900">
                    Entity Patch Diff Summary ({patchResult.diff_summary.total_entities_patched} patched)
                  </h3>
                  <CopyButton
                    content={JSON.stringify(patchResult.updated_notebook_json, null, 2)}
                    label="Copy Patched Notebook JSON"
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                  />
                </div>

                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5 text-xs">
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <div className="text-[10px] font-bold uppercase text-slate-500">Added Hosts</div>
                    <div className="mt-1 font-mono font-semibold text-emerald-800">
                      {patchResult.diff_summary.added_hosts.join(", ") || "—"}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <div className="text-[10px] font-bold uppercase text-slate-500">Added Accounts</div>
                    <div className="mt-1 font-mono font-semibold text-violet-800">
                      {patchResult.diff_summary.added_accounts.join(", ") || "—"}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <div className="text-[10px] font-bold uppercase text-slate-500">Added IPs</div>
                    <div className="mt-1 font-mono font-semibold text-rose-800">
                      {patchResult.diff_summary.added_ips.join(", ") || "—"}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <div className="text-[10px] font-bold uppercase text-slate-500">Dropdowns Updated</div>
                    <div className="mt-1 font-mono font-semibold text-slate-900">
                      {patchResult.diff_summary.parameters_updated.join(", ") || "—"}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <div className="text-[10px] font-bold uppercase text-slate-500">KQL Panels Updated</div>
                    <div className="mt-1 font-semibold text-slate-900">
                      {patchResult.diff_summary.queries_updated.join(", ") || "—"}
                    </div>
                  </div>
                </div>

                <div>
                  <h4 className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-500">
                    Post-Patch Lint Verification
                  </h4>
                  <LintIssuesList issues={patchResult.lint_issues} />
                </div>
              </div>
            )}
          </section>
        )}

        {/* ==================== TAB 4: PORTAL WORKBOOK FLEET AUDITOR ==================== */}
        {tab === "fleet" && (
          <section className="space-y-4">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-2xs">
                <div className="text-[11px] font-bold uppercase text-slate-500">Saved Workbooks</div>
                <div className="mt-1 text-2xl font-bold text-slate-900">
                  {fleetAuditQ.data?.total_workbooks ?? 0}
                </div>
              </div>
              <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-2xs">
                <div className="text-[11px] font-bold uppercase text-slate-500">Healthy</div>
                <div className="mt-1 text-2xl font-bold text-emerald-700">
                  {fleetAuditQ.data?.healthy_count ?? 0}
                </div>
              </div>
              <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-2xs">
                <div className="text-[11px] font-bold uppercase text-slate-500">Deprecated Schema</div>
                <div className="mt-1 text-2xl font-bold text-rose-700">
                  {fleetAuditQ.data?.deprecated_schema_count ?? 0}
                </div>
              </div>
              <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-2xs">
                <div className="text-[11px] font-bold uppercase text-slate-500">Drafts / Unbounded</div>
                <div className="mt-1 text-2xl font-bold text-amber-700">
                  {fleetAuditQ.data?.abandoned_drafts_count ?? 0}
                </div>
              </div>
            </div>

            <div className="space-y-3">
              {(fleetAuditQ.data?.workbooks ?? []).map((wb) => (
                <div key={wb.workbook_id + wb.display_name} className="rounded-2xl border border-slate-200 bg-white p-4 shadow-2xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="text-sm font-bold text-slate-900">{wb.display_name}</span>
                      <span className="ml-2 text-xs text-slate-500">({wb.tile_count} KQL tiles)</span>
                    </div>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                        wb.status === "healthy"
                          ? "bg-emerald-100 text-emerald-800"
                          : "bg-amber-100 text-amber-900"
                      }`}
                    >
                      {wb.status.replace(/_/g, " ")}
                    </span>
                  </div>
                  {wb.issues.length > 0 && (
                    <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-rose-800">
                      {wb.issues.map((iss, idx) => (
                        <li key={idx}>{iss}</li>
                      ))}
                    </ul>
                  )}
                  {wb.modernized_kql && (
                    <div className="mt-3 rounded-xl bg-slate-900 p-3 text-xs text-emerald-300">
                      <div className="mb-1 flex items-center justify-between text-slate-400">
                        <span>Modernized KQL Patch Preview (Read-Only)</span>
                        <CopyButton content={wb.modernized_kql} label="Copy Modernized KQL" />
                      </div>
                      <pre className="overflow-x-auto font-mono text-[11px]">{wb.modernized_kql}</pre>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
