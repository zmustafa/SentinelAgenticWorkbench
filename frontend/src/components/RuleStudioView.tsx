import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  api,
  downloadBlob,
  type RuleBacktestDailyBucket,
  type RuleEntityMapping,
  type RuleExportFormat,
  type RuleStudioBacktestResult,
  type RuleStudioExportResponse,
  type SoarActionItem,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { PageIntro } from "./PageIntro";
import { usePersistedState, useWorkspaceDeepLink } from "../utils/persistedState";
import { formatDuration, formatError } from "../utils/format";

type FlatEntityMapping = {
  entityType: string;
  identifier: string;
  columnName: string;
};

const ENTITY_TYPES = [
  "Account",
  "IP",
  "Host",
  "CloudApplication",
  "AzureResource",
  "Process",
  "FileHash",
  "URL",
  "DNS",
] as const;

const COMMON_TABLES = [
  "SigninLogs",
  "AADNonInteractiveUserSignInLogs",
  "AADServicePrincipalSignInLogs",
  "AuditLogs",
  "OfficeActivity",
  "CloudAppEvents",
  "EmailEvents",
  "DeviceProcessEvents",
  "DeviceNetworkEvents",
  "CommonSecurityLog",
  "AZFWNetworkRule",
  "AzureActivity",
  "StorageBlobLogs",
  "SecurityEvent",
  "AWSCloudTrail",
  "AWSVPCFlow",
];

const SEVERITIES = ["High", "Medium", "Low", "Informational"] as const;
const FREQUENCIES = ["PT5M", "PT15M", "PT1H", "PT6H", "P1D"] as const;
const PERIODS = ["PT15M", "PT1H", "PT6H", "P1D", "P7D", "P14D"] as const;

const DEFAULT_KQL = `SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType == "0" and RiskLevelDuringSignIn in ("high", "medium")
| summarize SignIns = count(), Apps = make_set(AppDisplayName, 10), Locations = make_set(Location, 5)
    by UserPrincipalName, IPAddress, ConditionalAccessStatus, bin(TimeGenerated, 15m)
| where SignIns >= 1`;

function flattenEntityMappings(raw: RuleEntityMapping[] | undefined): FlatEntityMapping[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    return [
      { entityType: "Account", identifier: "FullName", columnName: "UserPrincipalName" },
      { entityType: "IP", identifier: "Address", columnName: "IPAddress" },
    ];
  }
  const rows: FlatEntityMapping[] = [];
  for (const item of raw) {
    const entityType = String(item.entityType ?? item.entity_type ?? "Account");
    const nested = item.fieldMappings ?? item.field_mappings;
    if (Array.isArray(nested) && nested.length > 0) {
      for (const fm of nested) {
        rows.push({
          entityType,
          identifier: String(fm.identifier ?? "Name"),
          columnName: String(fm.columnName ?? fm.column_name ?? ""),
        });
      }
    } else {
      rows.push({
        entityType,
        identifier: String(item.identifier ?? "Name"),
        columnName: String(item.columnName ?? item.column_name ?? ""),
      });
    }
  }
  return rows.length > 0
    ? rows
    : [{ entityType: "Account", identifier: "Name", columnName: "UserPrincipalName" }];
}

function serializeEntityMappings(flat: FlatEntityMapping[]): RuleEntityMapping[] {
  const grouped = new Map<string, { identifier: string; columnName: string }[]>();
  for (const row of flat) {
    const et = row.entityType.trim();
    const idf = row.identifier.trim();
    const col = row.columnName.trim();
    if (!et || !col) continue;
    const list = grouped.get(et) ?? [];
    list.push({ identifier: idf || "Name", columnName: col });
    grouped.set(et, list);
  }
  return Array.from(grouped.entries()).map(([entityType, fieldMappings]) => ({
    entityType,
    fieldMappings,
  }));
}

function formatShortDay(day: unknown): string {
  const s = String(day ?? "");
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return s.slice(5, 10);
  const d = new Date(s);
  if (!Number.isNaN(d.getTime())) {
    return `${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  }
  return s;
}

function BacktestTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: { value?: unknown }[];
  label?: unknown;
}) {
  if (!active || !payload || !payload.length) return null;
  const val = typeof payload[0]?.value === "number" ? payload[0].value : 0;
  return (
    <div className="rounded-lg border border-gray-200 bg-white/95 px-3 py-2 text-xs shadow-md">
      <div className="font-semibold text-gray-800">{String(label ?? "")}</div>
      <div className="mt-0.5 text-gray-600">
        Simulated Alerts: <strong className="text-brand">{val.toLocaleString()}</strong>
      </div>
    </div>
  );
}

export function RuleStudioPanel() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [searchParams] = useSearchParams();
  const { has, isAdmin } = useAuth();
  const canAuthor = isAdmin || has("rules.author") || has("coverage.manage");
  const canChat = isAdmin || has("chat.use");

  const [workspaceId, setWorkspaceId] = usePersistedState<string>(
    "saw.dashboard.primaryWorkspace",
    "",
  );
  useWorkspaceDeepLink(setWorkspaceId);

  const paramTechnique = searchParams.get("technique") ?? searchParams.get("technique_id") ?? "";
  const paramTable = searchParams.get("table") ?? searchParams.get("target_table") ?? "";
  const paramPrompt = searchParams.get("prompt") ?? "";

  const [techniqueId, setTechniqueId] = useState<string>(paramTechnique || "T1078");
  const [targetTable, setTargetTable] = useState<string>(paramTable || "SigninLogs");
  const [prompt, setPrompt] = useState<string>(() => {
    if (paramPrompt) return paramPrompt;
    if (paramTechnique || paramTable) {
      return `Author a schema-exact Microsoft Sentinel scheduled KQL Analytics Rule${
        paramTechnique ? ` for MITRE ATT&CK ${paramTechnique}` : ""
      }${
        paramTable ? ` querying ${paramTable}` : ""
      }, mapping primary identity/IP/host entities and suppressing benign service chatter.`;
    }
    return "Detect risky or Conditional-Access-bypassing Entra ID sign-ins in SigninLogs correlated with non-interactive token replay or M365 OfficeActivity, with entity mappings.";
  });

  // Editable Rule Metadata + KQL
  const [ruleTitle, setRuleTitle] = useState<string>(
    paramTechnique
      ? `SAW - ${paramTechnique} Detection${paramTable ? ` (${paramTable})` : ""}`
      : "SAW - Cloud Secret & IAM Privilege Escalation Burst",
  );
  const [description, setDescription] = useState<string>(
    "Detects high-risk secret retrieval and inline IAM privilege escalation calls across indexed cloud audit telemetry.",
  );
  const [severity, setSeverity] = useState<string>("High");
  const [queryFrequency, setQueryFrequency] = useState<string>("PT1H");
  const [queryPeriod, setQueryPeriod] = useState<string>("PT1H");
  const [mitreTactics, setMitreTactics] = useState<string[]>(["Credential Access", "Privilege Escalation"]);
  const [mitreTechniques, setMitreTechniques] = useState<string[]>(
    paramTechnique ? [paramTechnique] : ["T1552.005", "T1098"],
  );
  const [newTechniqueTag, setNewTechniqueTag] = useState<string>("");
  const [newTacticTag, setNewTacticTag] = useState<string>("");
  const [entityRows, setEntityRows] = useState<FlatEntityMapping[]>(() =>
    flattenEntityMappings(undefined),
  );
  const [kqlQuery, setKqlQuery] = useState<string>(DEFAULT_KQL);

  // Backtest & Export / SOAR state
  const [lookbackDays, setLookbackDays] = useState<7 | 14 | 30>(30);
  const [backtestResult, setBacktestResult] = useState<RuleStudioBacktestResult | null>(null);
  const [exportArtifact, setExportArtifact] = useState<RuleStudioExportResponse | null>(null);
  const [stagedAction, setStagedAction] = useState<SoarActionItem | null>(null);

  // Hydrate handoff context from MitreCoverageView drawer or URL changes
  useEffect(() => {
    try {
      const raw = sessionStorage.getItem("saw.ruleStudioHandoff");
      if (raw) {
        sessionStorage.removeItem("saw.ruleStudioHandoff");
        const parsed = JSON.parse(raw) as {
          technique_id?: string;
          technique_name?: string;
          tactic?: string;
          target_table?: string;
          recommended_kql_hint?: string;
          workspace_id?: string;
        };
        const tid = paramTechnique || parsed.technique_id || "";
        const tbl = paramTable || parsed.target_table || "";
        if (parsed.workspace_id) setWorkspaceId(parsed.workspace_id);
        if (tid) {
          setTechniqueId(tid);
          setMitreTechniques([tid]);
        }
        if (tbl) setTargetTable(tbl);
        if (parsed.tactic) setMitreTactics([parsed.tactic]);
        if (parsed.technique_name && tid) {
          setRuleTitle(`SAW - ${parsed.technique_name} (${tid})`);
          setDescription(
            `Telemetry-grounded Sentinel scheduled KQL detection for MITRE ATT&CK ${tid} (${parsed.technique_name})${
              tbl ? ` over ${tbl}` : ""
            }.`,
          );
          setPrompt(
            `Author a production-ready Microsoft Sentinel scheduled KQL Analytics Rule for MITRE ${tid} (${parsed.technique_name})${
              tbl ? ` querying ${tbl}` : ""
            }, including accurate EntityMappings and low-noise thresholds.`,
          );
        }
        if (parsed.recommended_kql_hint) {
          setKqlQuery(parsed.recommended_kql_hint);
        }
        return;
      }
    } catch {
      /* ignore malformed storage */
    }

    if (paramTechnique) {
      setTechniqueId(paramTechnique);
      setMitreTechniques((prev) =>
        prev.includes(paramTechnique) ? prev : [paramTechnique, ...prev],
      );
    }
    if (paramTable) {
      setTargetTable(paramTable);
    }
  }, [paramTable, paramTechnique, setWorkspaceId]);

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

  const tablesQ = useQuery({
    queryKey: ["huntTables", effectiveWorkspaceId],
    queryFn: () => api.huntTables(effectiveWorkspaceId),
    enabled: Boolean(effectiveWorkspaceId),
    staleTime: 60_000,
    retry: false,
  });

  const coverageQ = useQuery({
    queryKey: ["coverageLatest", wsParam ?? "default"],
    queryFn: () => api.coverageLatest(wsParam),
    staleTime: 60_000,
    retry: false,
  });

  const nrtCandidatesQ = useQuery({
    queryKey: ["coverageNrtCandidates", wsParam ?? "default"],
    queryFn: () => api.coverageNrtCandidates(wsParam),
    staleTime: 60_000,
    retry: false,
  });

  const [nrtConverted, setNrtConverted] = useState<{ nrt_title: string; nrt_kql: string; arm_template_json: string } | null>(null);
  const nrtConvertMut = useMutation({
    mutationFn: (cand: { title: string; kql_query: string; severity?: string; tactics?: string[]; techniques?: string[] }) =>
      api.coverageNrtConvert(cand),
    onSuccess: (res) => setNrtConverted(res),
  });

  const availableTableNames = useMemo(() => {
    const set = new Set<string>();
    for (const t of tablesQ.data?.tables ?? []) {
      if (t.table_name) set.add(t.table_name);
    }
    for (const c of coverageQ.data?.run?.matrix ?? []) {
      for (const tbl of c.available_tables ?? []) set.add(tbl);
    }
    for (const tbl of COMMON_TABLES) set.add(tbl);
    return Array.from(set).sort();
  }, [coverageQ.data, tablesQ.data]);

  const availableTechniqueHints = useMemo(() => {
    const list = coverageQ.data?.run?.matrix ?? [];
    if (list.length > 0) {
      return list.slice(0, 40).map((c) => ({
        id: c.technique_id,
        label: `${c.technique_id} — ${c.technique_name}`,
      }));
    }
    return [
      { id: "T1552.005", label: "T1552.005 — Cloud Instance Metadata & Secrets" },
      { id: "T1595", label: "T1595 — Active Scanning" },
      { id: "T1078.004", label: "T1078.004 — Valid Accounts: Cloud Accounts" },
      { id: "T1110", label: "T1110 — Brute Force" },
      { id: "T1098", label: "T1098 — Account Manipulation" },
      { id: "T1562.008", label: "T1562.008 — Disable or Modify Cloud Logs" },
    ];
  }, [coverageQ.data]);

  const generateMut = useMutation({
    mutationFn: () =>
      api.ruleStudioGenerate({
        workspace_id: wsParam,
        technique_id: techniqueId.trim() || undefined,
        prompt: prompt.trim(),
        target_table: targetTable.trim() || undefined,
      }),
    onSuccess: (rule) => {
      if (rule.rule_title) setRuleTitle(rule.rule_title);
      if (rule.description) setDescription(rule.description);
      if (rule.severity) setSeverity(rule.severity);
      if (rule.query_frequency) setQueryFrequency(rule.query_frequency);
      if (rule.query_period) setQueryPeriod(rule.query_period);
      if (Array.isArray(rule.mitre_tactics) && rule.mitre_tactics.length > 0) {
        setMitreTactics(rule.mitre_tactics);
      }
      if (Array.isArray(rule.mitre_techniques) && rule.mitre_techniques.length > 0) {
        setMitreTechniques(rule.mitre_techniques);
      }
      if (rule.kql_query) setKqlQuery(rule.kql_query);
      if (Array.isArray(rule.entity_mappings)) {
        setEntityRows(flattenEntityMappings(rule.entity_mappings));
      }
      setStagedAction(null);
    },
  });

  const backtestMut = useMutation({
    mutationFn: () =>
      api.ruleStudioBacktest({
        workspace_id: wsParam,
        rule_title: ruleTitle.trim() || "Candidate KQL Rule",
        kql_query: kqlQuery,
        lookback_days: lookbackDays,
      }),
    onSuccess: (res) => {
      setBacktestResult(res.backtest);
    },
  });

  const exportMut = useMutation({
    mutationFn: (format: RuleExportFormat) =>
      api.ruleStudioExport({
        format,
        rule_title: ruleTitle.trim() || "SAW Scheduled Detection",
        description: description.trim(),
        severity,
        query_frequency: queryFrequency,
        query_period: queryPeriod,
        mitre_tactics: mitreTactics,
        mitre_techniques: mitreTechniques,
        kql_query: kqlQuery,
        entity_mappings: serializeEntityMappings(entityRows),
      }),
    onSuccess: (res) => {
      setExportArtifact(res);
    },
  });

  const stageDeployMut = useMutation({
    mutationFn: () =>
      api.ruleStudioStageDeploy({
        workspace_id: wsParam,
        rule_title: ruleTitle.trim() || "SAW Scheduled Detection",
        description: description.trim(),
        severity,
        query_frequency: queryFrequency,
        query_period: queryPeriod,
        mitre_tactics: mitreTactics,
        mitre_techniques: mitreTechniques,
        kql_query: kqlQuery,
        entity_mappings: serializeEntityMappings(entityRows),
      }),
    onSuccess: (res) => {
      setStagedAction(res.soar_action);
      void qc.invalidateQueries({ queryKey: ["responseActions"] });
    },
  });

  function appendEntityExclusion(entityValue: string) {
    const primaryCol =
      entityRows.find((r) => r.columnName.trim())?.columnName.trim() || "UserPrincipalName";
    const safeVal = entityValue.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
    const clause = `| where ${primaryCol} != "${safeVal}" // Excluded benign entity from backtest`;
    setKqlQuery((prev) => `${prev.trimEnd()}\n${clause}`);
  }

  function pivotEntityInChat(entityValue: string) {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          prompt: `Investigate backtest entity "${entityValue}" triggered by candidate rule "${ruleTitle}" across ${targetTable || "Sentinel logs"} to determine whether it is benign automation or genuine threat activity.`,
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  const dailyBuckets: RuleBacktestDailyBucket[] = backtestResult?.daily_buckets ?? [];
  const avgDailyHits =
    backtestResult && backtestResult.lookback_days > 0
      ? (backtestResult.total_simulated_hits / backtestResult.lookback_days).toFixed(1)
      : "0.0";

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-5 p-6">
        <PageIntro
          icon="📐"
          title="AI KQL Rule Studio & 30-Day Historical Backtester"
          blurb="Generate schema-exact Microsoft Sentinel KQL Analytics Rules tailored to your workspace columns, simulate historical alert volume over 7/14/30 days before deployment, and stage to the SOAR Gate or export Bicep, ARM JSON, and Sentinel YAML."
          storageKey="rule-studio"
        />

        {!canAuthor && (
          <div className="rounded-xl border border-sky-200 bg-sky-50 px-4 py-2.5 text-xs text-sky-800">
            Read-only inspection mode — authoring, historical backtesting, and staging rule
            deployments require <code className="font-mono">rules.author</code>.
          </div>
        )}

        {/* Step 1: AI Rule Generator Prompt & Scope Bar */}
        <div className="rounded-2xl border bg-white p-5 shadow-xs space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-gray-900">
                1. Schema-Aware AI Rule Specification
              </h2>
              <p className="text-xs text-gray-500">
                Select a MITRE ATT&amp;CK technique and indexed Log Analytics table to generate a
                column-accurate KQL rule with entity mappings.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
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
              <Link
                to="/coverage"
                className="rounded-lg border px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                🧬 MITRE Matrix
              </Link>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-gray-500">
                MITRE ATT&amp;CK Technique ID
              </label>
              <input
                list="saw-mitre-techniques-list"
                value={techniqueId}
                onChange={(e) => setTechniqueId(e.target.value)}
                disabled={!canAuthor}
                placeholder="e.g. T1552.005 or T1595"
                className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden disabled:bg-gray-50"
              />
              <datalist id="saw-mitre-techniques-list">
                {availableTechniqueHints.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.label}
                  </option>
                ))}
              </datalist>
            </div>

            <div>
              <label className="block text-xs font-semibold uppercase tracking-wide text-gray-500">
                Target Log Analytics Table
              </label>
              <input
                list="saw-workspace-tables-list"
                value={targetTable}
                onChange={(e) => setTargetTable(e.target.value)}
                disabled={!canAuthor}
                placeholder="e.g. AWSCloudTrail, SigninLogs, CommonSecurityLog"
                className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden disabled:bg-gray-50"
              />
              <datalist id="saw-workspace-tables-list">
                {availableTableNames.map((tbl) => (
                  <option key={tbl} value={tbl} />
                ))}
              </datalist>
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wide text-gray-500">
              Detection Prompt &amp; Threat Logic
            </label>
            <textarea
              rows={3}
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              disabled={!canAuthor}
              placeholder="Describe the attacker behavior, thresholds, watchlists, or false-positive exclusions…"
              className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-sm focus:border-brand focus:outline-hidden disabled:bg-gray-50"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-gray-500">
              <span>Quick tables:</span>
              {availableTableNames.slice(0, 6).map((tbl) => (
                <button
                  key={tbl}
                  type="button"
                  onClick={() => setTargetTable(tbl)}
                  disabled={!canAuthor}
                  className={`rounded-md border px-2 py-0.5 font-mono transition ${
                    targetTable === tbl
                      ? "border-brand bg-brand/10 font-semibold text-brand"
                      : "border-gray-200 bg-gray-50 text-gray-600 hover:bg-gray-100"
                  }`}
                >
                  {tbl}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => generateMut.mutate()}
              disabled={!canAuthor || !prompt.trim() || generateMut.isPending}
              className="inline-flex items-center gap-2 rounded-xl bg-brand px-4 py-2 text-xs font-semibold text-white shadow-xs transition hover:bg-brand/90 disabled:opacity-60"
            >
              <span>{generateMut.isPending ? "⏳" : "✨"}</span>
              <span>
                {generateMut.isPending
                  ? "Generating Schema-Exact KQL Rule…"
                  : "Generate Schema-Exact KQL Rule"}
              </span>
            </button>
          </div>

          {generateMut.isError && (
            <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
              Rule generation failed: {formatError(generateMut.error)}
            </div>
          )}
        </div>

        {/* Step 2: Editable Rule Metadata & KQL Workbench */}
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          {/* Left Column: Rule Metadata + Entity Mappings */}
          <div className="space-y-4 rounded-2xl border bg-white p-5 shadow-xs xl:col-span-5">
            <h2 className="text-sm font-semibold text-gray-900">
              2. Sentinel Analytics Rule Metadata &amp; Entity Mappings
            </h2>

            <div>
              <label className="block text-xs font-medium text-gray-600">Rule Title</label>
              <input
                value={ruleTitle}
                onChange={(e) => setRuleTitle(e.target.value)}
                disabled={!canAuthor}
                className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-1.5 text-xs font-medium text-gray-900 focus:border-brand focus:outline-hidden disabled:bg-gray-50"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-gray-600">Description</label>
              <textarea
                rows={2}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                disabled={!canAuthor}
                className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-1.5 text-xs text-gray-700 focus:border-brand focus:outline-hidden disabled:bg-gray-50"
              />
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              <div>
                <label htmlFor="rule-studio-severity" className="block text-xs font-medium text-gray-600">Severity</label>
                <select
                  id="rule-studio-severity"
                  aria-label="Rule severity"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                  disabled={!canAuthor}
                  className="mt-1 w-full rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs font-medium text-gray-800 focus:border-brand focus:outline-hidden"
                >
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-gray-600">Query Frequency</label>
                <input
                  list="saw-freq-list"
                  value={queryFrequency}
                  onChange={(e) => setQueryFrequency(e.target.value)}
                  disabled={!canAuthor}
                  className="mt-1 w-full rounded-lg border border-gray-300 px-2.5 py-1.5 font-mono text-xs text-gray-800 focus:border-brand focus:outline-hidden"
                />
                <datalist id="saw-freq-list">
                  {FREQUENCIES.map((f) => (
                    <option key={f} value={f} />
                  ))}
                </datalist>
              </div>

              <div>
                <label className="block text-xs font-medium text-gray-600">Query Period</label>
                <input
                  list="saw-period-list"
                  value={queryPeriod}
                  onChange={(e) => setQueryPeriod(e.target.value)}
                  disabled={!canAuthor}
                  className="mt-1 w-full rounded-lg border border-gray-300 px-2.5 py-1.5 font-mono text-xs text-gray-800 focus:border-brand focus:outline-hidden"
                />
                <datalist id="saw-period-list">
                  {PERIODS.map((p) => (
                    <option key={p} value={p} />
                  ))}
                </datalist>
              </div>
            </div>

            {/* MITRE Tactics & Techniques */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="block text-xs font-medium text-gray-600">MITRE Tactics</label>
                <div className="mt-1 flex flex-wrap gap-1">
                  {mitreTactics.map((tac) => (
                    <span
                      key={tac}
                      className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-800"
                    >
                      <span>{tac}</span>
                      {canAuthor && (
                        <button
                          type="button"
                          onClick={() =>
                            setMitreTactics((prev) => prev.filter((x) => x !== tac))
                          }
                          className="text-indigo-500 hover:text-indigo-900"
                        >
                          ×
                        </button>
                      )}
                    </span>
                  ))}
                </div>
                {canAuthor && (
                  <div className="mt-1.5 flex gap-1">
                    <input
                      value={newTacticTag}
                      onChange={(e) => setNewTacticTag(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && newTacticTag.trim()) {
                          e.preventDefault();
                          const v = newTacticTag.trim();
                          if (!mitreTactics.includes(v)) setMitreTactics((p) => [...p, v]);
                          setNewTacticTag("");
                        }
                      }}
                      placeholder="+ Add tactic"
                      className="min-w-0 flex-1 rounded-md border border-gray-200 px-2 py-1 text-[11px]"
                    />
                  </div>
                )}
              </div>

              <div>
                <label className="block text-xs font-medium text-gray-600">MITRE Techniques</label>
                <div className="mt-1 flex flex-wrap gap-1">
                  {mitreTechniques.map((tech) => (
                    <span
                      key={tech}
                      className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-800"
                    >
                      <span>{tech}</span>
                      {canAuthor && (
                        <button
                          type="button"
                          onClick={() =>
                            setMitreTechniques((prev) => prev.filter((x) => x !== tech))
                          }
                          className="text-emerald-600 hover:text-emerald-900"
                        >
                          ×
                        </button>
                      )}
                    </span>
                  ))}
                </div>
                {canAuthor && (
                  <div className="mt-1.5 flex gap-1">
                    <input
                      value={newTechniqueTag}
                      onChange={(e) => setNewTechniqueTag(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && newTechniqueTag.trim()) {
                          e.preventDefault();
                          const v = newTechniqueTag.trim().toUpperCase();
                          if (!mitreTechniques.includes(v)) {
                            setMitreTechniques((p) => [...p, v]);
                          }
                          setNewTechniqueTag("");
                        }
                      }}
                      placeholder="+ Add T1xxx"
                      className="min-w-0 flex-1 rounded-md border border-gray-200 px-2 py-1 font-mono text-[11px]"
                    />
                  </div>
                )}
              </div>
            </div>

            {/* Entity Mappings Editor */}
            <div>
              <div className="flex items-center justify-between">
                <label className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                  Entity Mappings ({entityRows.length})
                </label>
                {canAuthor && (
                  <button
                    type="button"
                    onClick={() =>
                      setEntityRows((prev) => [
                        ...prev,
                        { entityType: "Host", identifier: "HostName", columnName: "" },
                      ])
                    }
                    className="text-[11px] font-medium text-brand hover:underline"
                  >
                    + Add Mapping
                  </button>
                )}
              </div>

              <div className="mt-2 space-y-2">
                {entityRows.map((row, idx) => (
                  <div
                    key={idx}
                    className="grid grid-cols-12 items-center gap-1.5 rounded-lg border border-gray-200 bg-gray-50/70 p-2"
                  >
                    <select
                      aria-label="Entity Type"
                      value={row.entityType}
                      disabled={!canAuthor}
                      onChange={(e) =>
                        setEntityRows((prev) =>
                          prev.map((r, i) =>
                            i === idx ? { ...r, entityType: e.target.value } : r,
                          ),
                        )
                      }
                      className="col-span-4 rounded-md border border-gray-200 bg-white px-2 py-1 text-[11px] font-medium text-gray-800"
                    >
                      {ENTITY_TYPES.map((et) => (
                        <option key={et} value={et}>
                          {et}
                        </option>
                      ))}
                    </select>
                    <input
                      aria-label="Entity Identifier"
                      value={row.identifier}
                      disabled={!canAuthor}
                      placeholder="Identifier"
                      onChange={(e) =>
                        setEntityRows((prev) =>
                          prev.map((r, i) =>
                            i === idx ? { ...r, identifier: e.target.value } : r,
                          ),
                        )
                      }
                      className="col-span-3 rounded-md border border-gray-200 bg-white px-2 py-1 font-mono text-[11px]"
                    />
                    <input
                      aria-label="KQL Column Name"
                      value={row.columnName}
                      disabled={!canAuthor}
                      placeholder="KQL Column"
                      onChange={(e) =>
                        setEntityRows((prev) =>
                          prev.map((r, i) =>
                            i === idx ? { ...r, columnName: e.target.value } : r,
                          ),
                        )
                      }
                      className="col-span-4 rounded-md border border-gray-200 bg-white px-2 py-1 font-mono text-[11px] text-emerald-800"
                    />
                    {canAuthor && (
                      <button
                        type="button"
                        onClick={() =>
                          setEntityRows((prev) => prev.filter((_, i) => i !== idx))
                        }
                        title="Remove mapping"
                        className="col-span-1 text-center text-xs text-gray-400 hover:text-rose-600"
                      >
                        ✕
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Right Column: KQL Editor + Deploy / Export Actions */}
          <div className="flex flex-col justify-between space-y-4 rounded-2xl border bg-white p-5 shadow-xs xl:col-span-7">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-gray-900">
                    Guarded KQL Detection Query
                  </h2>
                  <p className="text-[11px] text-gray-500">
                    Validated through <code className="font-mono">kql_guard</code> with read-only
                    historical backtest wrapping.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700">
                    Schema-Grounded KQL
                  </span>
                  <CopyButton
                    content={kqlQuery}
                    label="Copy KQL"
                    className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50"
                  />
                </div>
              </div>

              <textarea
                rows={13}
                value={kqlQuery}
                onChange={(e) => setKqlQuery(e.target.value)}
                disabled={!canAuthor}
                spellCheck={false}
                className="w-full rounded-xl border border-gray-800 bg-gray-950 p-3.5 font-mono text-xs leading-relaxed text-emerald-300 focus:border-brand focus:outline-hidden"
              />
            </div>

            {/* Action Bar: Backtest + SOAR Stage + Export */}
            <div className="space-y-3 border-t pt-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5">
                    {([7, 14, 30] as const).map((d) => (
                      <button
                        key={d}
                        type="button"
                        onClick={() => setLookbackDays(d)}
                        className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                          lookbackDays === d
                            ? "bg-white text-brand shadow-2xs"
                            : "text-gray-600 hover:text-gray-900"
                        }`}
                      >
                        {d}d
                      </button>
                    ))}
                  </div>

                  <button
                    type="button"
                    onClick={() => backtestMut.mutate()}
                    disabled={!kqlQuery.trim() || backtestMut.isPending}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-gray-900 px-3.5 py-2 text-xs font-semibold text-white shadow-xs transition hover:bg-gray-800 disabled:opacity-60"
                  >
                    <span>📊</span>
                    <span>
                      {backtestMut.isPending
                        ? `Simulating ${lookbackDays}-Day Backtest…`
                        : `Run ${lookbackDays}-Day Historical Backtest`}
                    </span>
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => stageDeployMut.mutate()}
                  disabled={!canAuthor || !kqlQuery.trim() || stageDeployMut.isPending}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white shadow-xs transition hover:bg-emerald-700 disabled:opacity-60"
                >
                  <span>🛡️</span>
                  <span>
                    {stageDeployMut.isPending
                      ? "Staging to SOAR Gate…"
                      : "Stage Rule Deployment (SOAR Gate)"}
                  </span>
                </button>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-gray-100 bg-gray-50/80 px-3 py-2">
                <span className="text-xs font-medium text-gray-600">
                  Export Detection-as-Code Artifact:
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  {(
                    [
                      ["bicep", "Bicep"],
                      ["arm", "ARM JSON"],
                      ["yaml", "Sentinel YAML"],
                    ] as [RuleExportFormat, string][]
                  ).map(([fmt, label]) => (
                    <button
                      key={fmt}
                      type="button"
                      onClick={() => exportMut.mutate(fmt)}
                      disabled={!kqlQuery.trim() || exportMut.isPending}
                      className="rounded-lg border border-gray-300 bg-white px-3 py-1 text-xs font-medium text-gray-800 transition hover:border-brand hover:text-brand disabled:opacity-60"
                    >
                      ⬇ {label}
                    </button>
                  ))}
                </div>
              </div>

              {(backtestMut.isError || stageDeployMut.isError || exportMut.isError) && (
                <div className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs text-rose-800">
                  {formatError(
                    backtestMut.error ?? stageDeployMut.error ?? exportMut.error,
                  )}
                </div>
              )}

              {stagedAction && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-xs text-emerald-900">
                  <div>
                    <span className="font-semibold">
                      ✓ Staged to SOAR Approval Gate ({stagedAction.id})
                    </span>
                    <span className="ml-2 text-emerald-700">
                      Status: <code className="font-mono">{stagedAction.status}</code> · 1-Click
                      reversible Sentinel ARM deployment
                    </span>
                  </div>
                  <Link
                    to="/approvals"
                    className="rounded-lg bg-emerald-700 px-3 py-1.5 font-semibold text-white hover:bg-emerald-800"
                  >
                    Review in SOAR Approvals →
                  </Link>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Step 3: Historical Backtest Results Card (Recharts) */}
        {backtestResult && (
          <div className="space-y-4 rounded-2xl border bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-gray-900">
                  3. Historical Backtest Simulation ({backtestResult.lookback_days}-Day Replay)
                </h2>
                <p className="text-xs text-gray-500">
                  Simulated non-destructive daily alert buckets for{" "}
                  <strong className="text-gray-800">{backtestResult.rule_title}</strong>
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded-full border border-gray-200 bg-gray-50 px-2.5 py-1 font-mono text-gray-700">
                  {backtestResult.scanned_mb.toFixed(2)} MB scanned
                </span>
                <span className="rounded-full border border-gray-200 bg-gray-50 px-2.5 py-1 font-mono text-gray-700">
                  {formatDuration(backtestResult.duration_ms) ?? `${backtestResult.duration_ms} ms`}
                </span>
              </div>
            </div>

            {backtestResult.noise_warning && (
              <div className="flex items-start gap-2.5 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-950">
                <span className="text-base leading-none">⚠️</span>
                <div>
                  <div className="font-semibold">Alert Fatigue / Noise Warning</div>
                  <div className="mt-0.5 leading-relaxed">{backtestResult.noise_warning}</div>
                </div>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-xl border bg-gray-50/70 p-3.5">
                <div className="text-[11px] font-medium text-gray-500">Total Simulated Hits</div>
                <div className="mt-1 text-xl font-bold text-gray-900">
                  {backtestResult.total_simulated_hits.toLocaleString()}
                </div>
              </div>
              <div className="rounded-xl border bg-gray-50/70 p-3.5">
                <div className="text-[11px] font-medium text-gray-500">Avg Alerts / Day</div>
                <div className="mt-1 text-xl font-bold text-brand">{avgDailyHits}</div>
              </div>
              <div className="rounded-xl border bg-gray-50/70 p-3.5">
                <div className="text-[11px] font-medium text-gray-500">Telemetry Scanned</div>
                <div className="mt-1 text-xl font-bold text-gray-900">
                  {backtestResult.scanned_mb.toFixed(1)} MB
                </div>
              </div>
              <div className="rounded-xl border bg-gray-50/70 p-3.5">
                <div className="text-[11px] font-medium text-gray-500">Distinct Sample Entities</div>
                <div className="mt-1 text-xl font-bold text-gray-900">
                  {backtestResult.sample_entities?.length ?? 0}
                </div>
              </div>
            </div>

            {/* Recharts Daily Alert-Volume BarChart */}
            <div className="rounded-xl border border-gray-200 p-4">
              <div className="mb-2 text-xs font-semibold text-gray-700">
                Daily Simulated Alert Volume ({dailyBuckets.length} days)
              </div>
              <div className="h-60 w-full">
                {dailyBuckets.length === 0 ? (
                  <div className="flex h-full items-center justify-center text-xs text-gray-400">
                    0 daily buckets returned (zero simulated hits across lookback window).
                  </div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={dailyBuckets} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" />
                      <XAxis
                        dataKey="day"
                        tick={{ fontSize: 11 }}
                        tickFormatter={formatShortDay}
                        minTickGap={16}
                      />
                      <YAxis tick={{ fontSize: 11 }} width={40} allowDecimals={false} />
                      <Tooltip content={<BacktestTooltip />} />
                      <Bar
                        dataKey="count"
                        name="Simulated Alerts"
                        fill={backtestResult.noise_warning ? "#f59e0b" : "#1f6feb"}
                        radius={[4, 4, 0, 0]}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                )}
              </div>
            </div>

            {/* Sample Entities Chips */}
            <div>
              <div className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                Sample Triggering Entities ({backtestResult.sample_entities?.length ?? 0})
              </div>
              {!backtestResult.sample_entities || backtestResult.sample_entities.length === 0 ? (
                <p className="mt-1.5 text-xs text-gray-500">
                  No triggering entities sampled during the historical window.
                </p>
              ) : (
                <div className="mt-2 flex flex-wrap gap-2">
                  {backtestResult.sample_entities.map((entity) => (
                    <div
                      key={entity}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1 text-xs"
                    >
                      <span className="font-mono font-medium text-gray-800">{entity}</span>
                      {canAuthor && (
                        <button
                          type="button"
                          onClick={() => appendEntityExclusion(entity)}
                          title="Append KQL exclusion for this entity"
                          className="rounded-sm bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-900 hover:bg-amber-200"
                        >
                          − Exclude
                        </button>
                      )}
                      {canChat && (
                        <button
                          type="button"
                          onClick={() => pivotEntityInChat(entity)}
                          title="Investigate entity in Hunt Chat"
                          className="rounded-sm bg-brand/10 px-1.5 py-0.5 text-[10px] font-semibold text-brand hover:bg-brand/20"
                        >
                          Hunt →
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Exported Artifact Drawer/Card */}
        {exportArtifact && (
          <div className="space-y-3 rounded-2xl border bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="rounded-md bg-gray-900 px-2 py-0.5 text-[11px] font-bold uppercase text-white">
                  {exportArtifact.format}
                </span>
                <span className="font-mono text-xs font-semibold text-gray-800">
                  {exportArtifact.filename}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <CopyButton
                  content={exportArtifact.content}
                  label="Copy Artifact"
                  className="inline-flex items-center gap-1 rounded-lg border px-3 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50"
                />
                <button
                  type="button"
                  onClick={() =>
                    downloadBlob(
                      new Blob([exportArtifact.content], {
                        type: "text/plain;charset=utf-8",
                      }),
                      exportArtifact.filename,
                    )
                  }
                  className="rounded-lg bg-brand px-3 py-1 text-xs font-semibold text-white hover:bg-brand/90"
                >
                  ⬇ Download {exportArtifact.filename}
                </button>
                <button
                  type="button"
                  onClick={() => setExportArtifact(null)}
                  className="rounded-lg px-2 py-1 text-xs text-gray-400 hover:bg-gray-100 hover:text-gray-700"
                >
                  ✕
                </button>
              </div>
            </div>
            <pre className="max-h-96 overflow-auto rounded-xl border border-gray-800 bg-gray-950 p-4 font-mono text-xs leading-relaxed text-sky-300">
              {exportArtifact.content}
            </pre>
          </div>
        )}

        {/* Sub-Minute NRT (Near-Real-Time) Eligibility & Converter */}
        {nrtCandidatesQ.data && (
          <div className="space-y-3 rounded-2xl border bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-gray-900">
                  ⚡ Sub-Minute NRT (Near-Real-Time) Rule Upgrade Candidates
                </h3>
                <p className="text-xs text-gray-500">
                  Currently enabled NRT rules: <strong>{nrtCandidatesQ.data.existing_nrt_count}</strong> · Scheduled rules eligible for ~60-second NRT evaluation: <strong>{nrtCandidatesQ.data.eligible_nrt_candidates_count}</strong> (read-only preview).
                </p>
              </div>
              <button
                type="button"
                onClick={() =>
                  nrtConvertMut.mutate({
                    title: ruleTitle || "Candidate Detection",
                    kql_query: kqlQuery,
                    severity,
                    tactics: mitreTactics,
                    techniques: mitreTechniques,
                  })
                }
                className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700"
              >
                ⚡ Preview Current Editor KQL as NRT ARM
              </button>
            </div>

            {nrtConverted && (
              <div className="rounded-xl border border-indigo-200 bg-indigo-50/40 p-3 text-xs">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-bold text-indigo-950">{nrtConverted.nrt_title} (kind: NRT)</span>
                  <CopyButton content={nrtConverted.arm_template_json} label="Copy NRT ARM JSON" />
                </div>
                <pre className="max-h-48 overflow-auto rounded-lg bg-slate-900 p-2.5 font-mono text-[11px] text-emerald-300">
                  {nrtConverted.nrt_kql}
                </pre>
              </div>
            )}

            <div className="grid gap-2.5 md:grid-cols-2">
              {nrtCandidatesQ.data.candidates.slice(0, 8).map((c) => (
                <div key={c.rule_id} className="flex items-center justify-between gap-2 rounded-xl border p-3 text-xs">
                  <div className="min-w-0">
                    <div className="truncate font-semibold text-gray-900">{c.display_name}</div>
                    <div className="text-[11px] text-gray-500">
                      Table: <code className="font-mono">{c.primary_table}</code> · {c.latency_gain}
                    </div>
                  </div>
                  {c.query && (
                    <button
                      type="button"
                      onClick={() =>
                        nrtConvertMut.mutate({
                          title: c.display_name,
                          kql_query: c.query!,
                          severity: c.severity,
                          tactics: c.tactics,
                          techniques: c.techniques,
                        })
                      }
                      className="shrink-0 rounded bg-slate-900 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-slate-800"
                    >
                      Convert → NRT
                    </button>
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

export default RuleStudioPanel;

