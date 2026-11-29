import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  api,
  type ExfilTemplateItem,
  type HostBlastRadiusResponse,
  type HuntEnrichTiResponse,
  type HuntQueryResponse,
  type HuntSweepResponse,
  type HuntSweepTableMatch,
  type SentinelWorkspace,
  type SurgicalBasicPlanResponse,
  type WorkspaceTableColumn,
  type WorkspaceTableSchemaItem,
} from "../../api";
import { CopyButton } from "../CopyButton";
import { formatError, formatTimestamp } from "../../utils/format";
import { syncDemoClientState } from "../../utils/persistedState";

export type KqlWorkbenchTab = "runner" | "sweep" | "schema" | "host_iam" | "archive";

export interface KqlWorkbenchLaunchState {
  nonce: number;
  tab?: KqlWorkbenchTab;
  workspaceId?: string;
  kql?: string;
  timespan?: string;
  indicator?: string;
  hostOrId?: string;
  initialResult?: Partial<HuntQueryResponse>;
}

const WIDTH_STORAGE_KEY = "saw.kqlWorkbenchWidth.v1";
const TIMESPAN_OPTIONS = ["1h", "24h", "7d", "14d", "30d"] as const;
const SWEEP_LOOKBACK_OPTIONS = ["24h", "7d", "14d", "30d"] as const;

const SAMPLE_KQL_SNIPPETS: { label: string; kql: string }[] = [
  {
    label: "AWSVPCFlow top talkers",
    kql: `AWSVPCFlow\n| where TimeGenerated > ago(24h)\n| summarize Flows=count(), Bytes=sum(Bytes) by SrcIpAddr, DstIpAddr, DstPortNumber, Action\n| top 25 by Flows desc`,
  },
  {
    label: "AWSCloudTrail IAM / STS",
    kql: `AWSCloudTrail\n| where TimeGenerated > ago(24h)\n| project TimeGenerated, EventName, EventSource, SourceIpAddress, UserIdentityArn, ErrorCode\n| take 50`,
  },
  {
    label: "SigninLogs failures & MFA",
    kql: `SigninLogs\n| where TimeGenerated > ago(24h)\n| summarize Attempts=count(), Failures=countif(ResultType != "0") by UserPrincipalName, IPAddress, AppDisplayName\n| top 25 by Attempts desc`,
  },
  {
    label: "Active Sentinel Incidents",
    kql: `SecurityIncident\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n| where Status != "Closed"\n| project IncidentNumber, Title, Severity, Status, Owner, CreatedTime`,
  },
];

const SWEEP_EXAMPLE_IOCS = [
  "198.51.100.77",
  "alex@contoso.com",
  "10.24.8.19",
  "arn:aws:iam::123456789012:role/ProdWorkerRole",
];

function normalizeTimespanOption(raw?: string): string {
  if (!raw) return "24h";
  const v = raw.trim().toUpperCase();
  if (v === "PT1H" || v === "1H") return "1h";
  if (v === "P1D" || v === "PT24H" || v === "24H") return "24h";
  if (v === "P7D" || v === "7D") return "7d";
  if (v === "P14D" || v === "14D") return "14d";
  if (v === "P30D" || v === "30D") return "30d";
  return raw;
}

type EntityKind = "IP" | "UPN" | "Host" | "Hash" | "Domain" | "ARN";

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\/\d{1,2})?$/;
const IPV6_RE = /^(?:[a-fA-F0-9]{1,4}:){2,7}[a-fA-F0-9]{1,4}$/;
const UPN_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const HASH_RE = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
const ARN_RE = /^arn:aws[a-z-]*:[a-z0-9-]+:[^:]*:[^:]*:.+$/i;
const EC2_ID_RE = /^i-[0-9a-f]{8,17}$/i;

function classifyCellEntity(colName: string, rawVal: unknown): { kind: EntityKind; value: string } | null {
  if (rawVal === null || rawVal === undefined) return null;
  const val = typeof rawVal === "string" ? rawVal.trim() : String(rawVal).trim();
  if (!val || val.length > 260) return null;

  if (IPV4_RE.test(val) || IPV6_RE.test(val)) return { kind: "IP", value: val };
  if (ARN_RE.test(val)) return { kind: "ARN", value: val };
  if (UPN_RE.test(val)) return { kind: "UPN", value: val };
  if (HASH_RE.test(val)) return { kind: "Hash", value: val };
  if (EC2_ID_RE.test(val)) return { kind: "Host", value: val };

  const col = colName.toLowerCase();
  if (/(^|_)(ip|srcip|dstip|remoteip|localip|sourceip|destinationip|clientip|callerip)/i.test(col) && val.length >= 4) {
    return { kind: "IP", value: val };
  }
  if (/(upn|userprincipal|accountupn|targetuser|subjectuser|useridentity|identity|owner)/i.test(col) && val.length >= 2 && val !== "-") {
    return { kind: "UPN", value: val };
  }
  if (/(computer|devicename|hostname|dvchostname|workstation|instanceid|host)/i.test(col) && val.length >= 2 && val !== "-") {
    return { kind: "Host", value: val };
  }
  if (/(domain|fqdn|dnsquery|remoteurl|requesturl)/i.test(col) && val.includes(".") && !val.includes(" ")) {
    return { kind: "Domain", value: val };
  }
  return null;
}

function normalizeSemanticRole(role: string | null | undefined): {
  label: "IP" | "User" | "Host" | "Hash" | "URL";
  style: string;
} | null {
  if (!role) return null;
  const r = role.toLowerCase();
  if (r.includes("ip")) return { label: "IP", style: "border-sky-200 bg-sky-50 text-sky-700" };
  if (r.includes("user") || r.includes("upn") || r.includes("identity") || r.includes("account")) {
    return { label: "User", style: "border-violet-200 bg-violet-50 text-violet-700" };
  }
  if (r.includes("host") || r.includes("device") || r.includes("computer")) {
    return { label: "Host", style: "border-emerald-200 bg-emerald-50 text-emerald-700" };
  }
  if (r.includes("hash")) return { label: "Hash", style: "border-amber-200 bg-amber-50 text-amber-800" };
  if (r.includes("url") || r.includes("domain") || r.includes("dns")) {
    return { label: "URL", style: "border-rose-200 bg-rose-50 text-rose-700" };
  }
  return null;
}

function extractHintColumns(hint: string): string[] {
  const matches = new Set<string>();
  const singleQuoted = hint.matchAll(/['`]([A-Za-z_][A-Za-z0-9_]*)['`]/g);
  for (const m of singleQuoted) {
    if (m[1] && m[1].length >= 2) matches.add(m[1]);
  }
  return [...matches].slice(0, 6);
}

function buildTargetedTableKql(
  tableName: string,
  indicator: string,
  lookback: string,
  schemas: WorkspaceTableSchemaItem[],
): string {
  const escaped = indicator.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  const schema = schemas.find((t) => t.table_name.toLowerCase() === tableName.toLowerCase());
  const isCidr = IPV4_RE.test(indicator) && indicator.includes("/");
  const isIp = IPV4_RE.test(indicator) || IPV6_RE.test(indicator);
  const isUpn = UPN_RE.test(indicator);
  const isHash = HASH_RE.test(indicator);

  if (schema && schema.columns.length > 0) {
    const matchingCols = schema.columns.filter((c) => {
      const role = normalizeSemanticRole(c.semantic_role)?.label;
      if (isIp && role === "IP") return true;
      if (isUpn && role === "User") return true;
      if (isHash && role === "Hash") return true;
      return false;
    });
    if (matchingCols.length > 0) {
      const clauses = matchingCols.map((c) =>
        isCidr
          ? `ipv4_is_in_range(${c.name}, "${escaped}")`
          : isIp
            ? `${c.name} == "${escaped}"`
            : `${c.name} =~ "${escaped}"`,
      );
      return `${tableName}\n| where TimeGenerated > ago(${lookback})\n| where ${clauses.join(" or ")}\n| order by TimeGenerated desc\n| take 100`;
    }
  }

  // Known Sentinel / AWS / Defender table defaults when schema isn't cached yet
  if (tableName === "AWSVPCFlow" && isIp) {
    const cond = isCidr
      ? `ipv4_is_in_range(SrcIpAddr, "${escaped}") or ipv4_is_in_range(DstIpAddr, "${escaped}")`
      : `SrcIpAddr == "${escaped}" or DstIpAddr == "${escaped}"`;
    return `AWSVPCFlow\n| where TimeGenerated > ago(${lookback})\n| where ${cond}\n| order by TimeGenerated desc\n| take 100`;
  }
  if (tableName === "AWSCloudTrail") {
    const cond = isIp ? `SourceIpAddress == "${escaped}"` : `UserIdentityArn contains "${escaped}" or RequestParameters contains "${escaped}"`;
    return `AWSCloudTrail\n| where TimeGenerated > ago(${lookback})\n| where ${cond}\n| order by TimeGenerated desc\n| take 100`;
  }
  if (tableName === "SigninLogs") {
    const cond = isIp ? `IPAddress == "${escaped}"` : `UserPrincipalName =~ "${escaped}"`;
    return `SigninLogs\n| where TimeGenerated > ago(${lookback})\n| where ${cond}\n| order by TimeGenerated desc\n| take 100`;
  }
  if (tableName === "DeviceNetworkEvents" && isIp) {
    return `DeviceNetworkEvents\n| where TimeGenerated > ago(${lookback})\n| where RemoteIP == "${escaped}" or LocalIP == "${escaped}"\n| order by TimeGenerated desc\n| take 100`;
  }

  return `${tableName}\n| where TimeGenerated > ago(${lookback})\n| where * has "${escaped}"\n| order by TimeGenerated desc\n| take 100`;
}

function formatCellText(val: unknown): string {
  if (val === null || val === undefined) return "—";
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

function exportCsv(columns: { name: string }[], rows: Record<string, unknown>[], filename: string) {
  const esc = (v: unknown) => {
    const s = v === null || v === undefined ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const header = columns.map((c) => esc(c.name)).join(",");
  const body = rows.map((r) => columns.map((c) => esc(r[c.name])).join(",")).join("\n");
  const blob = new Blob([`${header}\n${body}`], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function KqlWorkbenchDrawer({
  launchState,
  defaultWorkspaceId,
  activeCaseId,
  onSaveQueryToIncident,
  onClose,
  onPivotInChat,
}: {
  launchState: KqlWorkbenchLaunchState;
  defaultWorkspaceId?: string | null;
  activeCaseId?: string | null;
  onSaveQueryToIncident?: (payload: {
    queryText: string;
    language?: string;
    suggestedTitle?: string;
    workspaceId?: string;
    rowCount?: number | null;
    bytesScanned?: number | null;
    durationMs?: number | null;
    sampleRows?: Record<string, unknown>[];
  }) => void;
  onClose: () => void;
  onPivotInChat: (prompt: string, autoSend?: boolean) => void;
}) {
  const qc = useQueryClient();

  // Resizable split drawer state
  const [width, setWidth] = useState<number>(() => {
    try {
      const saved = parseInt(localStorage.getItem(WIDTH_STORAGE_KEY) || "", 10);
      if (!Number.isNaN(saved) && saved >= 380) return saved;
    } catch {
      /* ignore */
    }
    return 600;
  });
  const resizingRef = useRef(false);
  const widthRef = useRef(width);
  widthRef.current = width;

  useEffect(() => {
    function onMove(e: MouseEvent) {
      if (!resizingRef.current) return;
      const next = Math.max(380, Math.min(window.innerWidth - 340, window.innerWidth - e.clientX));
      setWidth(next);
    }
    function onUp() {
      if (!resizingRef.current) return;
      resizingRef.current = false;
      document.body.style.userSelect = "";
      document.body.style.cursor = "";
      try {
        localStorage.setItem(WIDTH_STORAGE_KEY, String(Math.round(widthRef.current)));
      } catch {
        /* ignore */
      }
    }
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, []);

  const wsQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 30_000,
    retry: false,
  });
  const workspaces = wsQ.data?.workspaces ?? [];

  const [tab, setTab] = useState<KqlWorkbenchTab>(launchState.tab ?? "runner");
  const [workspaceId, setWorkspaceId] = useState<string>(
    launchState.workspaceId || defaultWorkspaceId || "",
  );

  // Runner state
  const [kql, setKql] = useState<string>(
    launchState.kql ||
      `AWSVPCFlow\n| where TimeGenerated > ago(24h)\n| take 25`,
  );
  const [timespan, setTimespan] = useState<string>(
    normalizeTimespanOption(launchState.timespan),
  );
  const [allowPaidScan, setAllowPaidScan] = useState(false);
  const [queryBusy, setQueryBusy] = useState(false);
  const [queryResult, setQueryResult] = useState<HuntQueryResponse | null>(null);
  const [queryFatalError, setQueryFatalError] = useState("");
  const [rowFilter, setRowFilter] = useState("");
  const [pinStatus, setPinStatus] = useState<"" | "pinning" | "pinned" | "error">("");
  const [pinError, setPinError] = useState("");
  const [pinnedDigest, setPinnedDigest] = useState("");
  const editorRef = useRef<HTMLTextAreaElement>(null);

  // Selected entity cell for Pivot / Threat Intel enrichment
  const [selectedEntity, setSelectedEntity] = useState<{
    kind: EntityKind;
    value: string;
    column: string;
  } | null>(null);
  const [tiBusy, setTiBusy] = useState(false);
  const [tiResult, setTiResult] = useState<HuntEnrichTiResponse | null>(null);
  const [tiError, setTiError] = useState("");

  // Sweep state
  const [sweepIndicator, setSweepIndicator] = useState<string>(launchState.indicator || "");
  const [sweepLookback, setSweepLookback] = useState<string>("7d");
  const [sweepBusy, setSweepBusy] = useState(false);
  const [sweepResult, setSweepResult] = useState<HuntSweepResponse | null>(null);
  const [sweepError, setSweepError] = useState("");

  // Schema browser state
  const [schemaSearch, setSchemaSearch] = useState("");
  const [schemaPlanFilter, setSchemaPlanFilter] = useState<"all" | "Analytics" | "Basic" | "ASIM">("all");
  const [expandedTables, setExpandedTables] = useState<Set<string>>(() => new Set());
  const [insertedToast, setInsertedToast] = useState<string | null>(null);
  const [syncingSchema, setSyncingSchema] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);

  // Cold Archive & _SRCH Search Job Planner state
  const [archiveTablePick, setArchiveTablePick] = useState<string>("CommonSecurityLog");
  const [archiveDaysSpan, setArchiveDaysSpan] = useState<number>(30);
  const [archiveFilter, setArchiveFilter] = useState<string>('DestinationIP == "198.51.100.77"');
  const [archivePlan, setArchivePlan] = useState<{
    estimated_scanned_gb: number;
    search_job_estimated_usd: number;
    restore_min_day_usd: number;
    target_srch_table: string;
    az_cli_dry_run: string;
    read_only_notice: string;
  } | null>(null);

  const archiveTablesQ = useQuery({
    queryKey: ["huntArchiveTables", workspaceId || "default"],
    queryFn: () => api.huntArchiveTables(workspaceId || undefined),
    enabled: tab === "archive",
    staleTime: 60_000,
    retry: false,
  });

  // Improvement #6: Exfil & WAF Templates + Surgical Basic-Log Window Slicer state
  const [selectedTemplateId, setSelectedTemplateId] = useState<string>("");
  const [surgicalCenterUtc, setSurgicalCenterUtc] = useState<string>(() =>
    new Date(Date.now() - 30 * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
  );
  const [surgicalWindowMin, setSurgicalWindowMin] = useState<15 | 30 | 60>(30);
  const [surgicalPlanBusy, setSurgicalPlanBusy] = useState<boolean>(false);
  const [surgicalPlan, setSurgicalPlan] = useState<SurgicalBasicPlanResponse | null>(null);
  const [surgicalError, setSurgicalError] = useState<string>("");

  // Improvement #5: Tab 4 — Host IAM & Creds Blast-Radius state
  const [hostInput, setHostInput] = useState<string>(launchState.hostOrId || "prod-api-worker-02");
  const [hostLookback, setHostLookback] = useState<string>("14d");
  const [hostTraceBusy, setHostTraceBusy] = useState<boolean>(false);
  const [hostTraceResult, setHostTraceResult] = useState<HostBlastRadiusResponse | null>(null);
  const [hostTraceError, setHostTraceError] = useState<string>("");

  // Sync workspace selection once workspaces load
  useEffect(() => {
    if (!workspaceId && workspaces.length > 0) {
      const preferred =
        (defaultWorkspaceId && workspaces.find((w) => w.id === defaultWorkspaceId)?.id) ||
        workspaces[0].id;
      setWorkspaceId(preferred);
    }
  }, [workspaces, workspaceId, defaultWorkspaceId]);

  // Sync incoming launchState from "Inspect in KQL Drawer" clicks
  useEffect(() => {
    if (launchState.tab) setTab(launchState.tab);
    if (launchState.workspaceId) setWorkspaceId(launchState.workspaceId);
    if (launchState.kql !== undefined && launchState.kql.trim()) {
      setKql(launchState.kql);
    }
    if (launchState.timespan) {
      setTimespan(normalizeTimespanOption(launchState.timespan));
    }
    if (launchState.indicator) {
      setSweepIndicator(launchState.indicator);
    }
    if (launchState.hostOrId) {
      setHostInput(launchState.hostOrId);
    }
    if (launchState.initialResult) {
      const r = launchState.initialResult;
      setQueryResult({
        workspace_id: r.workspace_id || launchState.workspaceId || workspaceId,
        row_count: r.row_count ?? r.rows?.length ?? 0,
        truncated: Boolean(r.truncated),
        execution_ms: r.execution_ms ?? 0,
        scanned_bytes: r.scanned_bytes ?? 0,
        scanned_mb: r.scanned_mb ?? 0,
        portal_deeplink: r.portal_deeplink ?? "",
        columns: r.columns ?? [],
        rows: r.rows ?? [],
        error: r.error,
        error_hint: r.error_hint,
      });
      setPinStatus("");
      setPinnedDigest("");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [launchState.nonce]);

  // Escape closes entity bar first, then closes drawer
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        if (selectedEntity) {
          setSelectedEntity(null);
          setTiResult(null);
          setTiError("");
        } else {
          onClose();
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedEntity, onClose]);

  const tablesQ = useQuery({
    queryKey: ["huntTables", workspaceId],
    queryFn: () => api.huntTables(workspaceId),
    enabled: Boolean(workspaceId),
    staleTime: 60_000,
    retry: false,
  });
  const tables = tablesQ.data?.tables ?? [];

  const exfilTemplatesQ = useQuery({
    queryKey: ["exfilTemplates"],
    queryFn: api.exfilTemplates,
    staleTime: 300_000,
    retry: false,
  });
  const exfilTemplates: ExfilTemplateItem[] = exfilTemplatesQ.data?.templates ?? [];

  async function handleQuickLoadDemo() {
    setDemoLoading(true);
    try {
      const r = await api.loadDemoWorkspace();
      await syncDemoClientState(qc, "load", r.workspace_id);
      if (r.workspace_id) setWorkspaceId(r.workspace_id);
    } catch {
      /* surfaced on next query if failed */
    } finally {
      setDemoLoading(false);
    }
  }

  async function runKqlQuery(
    overrideKql?: string,
    surgicalOpts?: { allowPaidScan?: boolean; startUtc?: string; endUtc?: string },
  ) {
    const queryText = (overrideKql ?? kql).trim();
    if (!queryText) return;
    if (!workspaceId) {
      setQueryFatalError("Select or connect a Microsoft Sentinel workspace first.");
      return;
    }
    setQueryBusy(true);
    setQueryFatalError("");
    setSurgicalError("");
    setPinStatus("");
    setPinError("");
    setPinnedDigest("");
    setSelectedEntity(null);
    setTiResult(null);
    try {
      const res = await api.huntQuery({
        workspace_id: workspaceId,
        kql: queryText,
        timespan,
        max_rows: 250,
        allow_paid_scan: surgicalOpts?.allowPaidScan ?? allowPaidScan,
        ...(surgicalOpts?.startUtc ? { start_utc: surgicalOpts.startUtc } : {}),
        ...(surgicalOpts?.endUtc ? { end_utc: surgicalOpts.endUtc } : {}),
      });
      setQueryResult(res);
      if (res.error_code !== "paid_scan_blocked") {
        setSurgicalPlan(null);
      }
    } catch (err) {
      setQueryFatalError(formatError(err));
    } finally {
      setQueryBusy(false);
    }
  }

  async function handlePreviewSurgicalWindow() {
    if (!kql.trim()) return;
    setSurgicalPlanBusy(true);
    setSurgicalError("");
    try {
      const plan = await api.surgicalBasicPlan({
        workspace_id: workspaceId || undefined,
        kql: kql.trim(),
        center_utc: surgicalCenterUtc.trim() || undefined,
        window_minutes: surgicalWindowMin,
      });
      setSurgicalPlan(plan);
    } catch (err) {
      setSurgicalError(formatError(err));
    } finally {
      setSurgicalPlanBusy(false);
    }
  }

  async function handleAuthorizeSurgicalScan() {
    if (!kql.trim()) return;
    setSurgicalError("");
    let startIso = surgicalPlan?.start_utc;
    let endIso = surgicalPlan?.end_utc;
    if (!startIso || !endIso || surgicalPlan?.window_minutes !== surgicalWindowMin) {
      try {
        const plan = await api.surgicalBasicPlan({
          workspace_id: workspaceId || undefined,
          kql: kql.trim(),
          center_utc: surgicalCenterUtc.trim() || undefined,
          window_minutes: surgicalWindowMin,
        });
        setSurgicalPlan(plan);
        startIso = plan.start_utc;
        endIso = plan.end_utc;
      } catch (err) {
        setSurgicalError(formatError(err));
        return;
      }
    }
    await runKqlQuery(undefined, {
      allowPaidScan: true,
      startUtc: startIso,
      endUtc: endIso,
    });
  }

  async function runHostIamTrace(overrideHost?: string) {
    const target = (overrideHost ?? hostInput).trim();
    if (!target) return;
    if (overrideHost !== undefined) setHostInput(overrideHost);
    setHostTraceBusy(true);
    setHostTraceError("");
    try {
      const res = await api.traceHostBlastRadius({
        workspace_id: workspaceId || undefined,
        host_or_id: target,
        lookback: hostLookback,
      });
      setHostTraceResult(res);
    } catch (err) {
      setHostTraceError(formatError(err));
    } finally {
      setHostTraceBusy(false);
    }
  }

  async function pinSnapshotToEvidence() {
    if (!workspaceId) return;
    setPinStatus("pinning");
    setPinError("");
    setPinnedDigest("");
    try {
      const snippetTitle = kql.split("\n")[0]?.trim().slice(0, 48) || "KQL Query";
      const res = await api.captureKqlEvidence({
        workspace_id: workspaceId,
        title: `KQL Workbench — ${snippetTitle}`,
        kql_query: kql.trim(),
        timespan,
        rows: queryResult?.rows ?? [],
        columns: queryResult?.columns ?? [],
      });
      const digest = res.sha256_digest || res.item?.sha256_digest || res.item?.sha256 || "";
      setPinnedDigest(digest);
      setPinStatus("pinned");
      void qc.invalidateQueries({ queryKey: ["evidence"] });
      void qc.invalidateQueries({ queryKey: ["evidence-list"] });
    } catch (err) {
      setPinStatus("error");
      setPinError(formatError(err));
    }
  }

  async function enrichIndicatorTi(indicatorValue: string) {
    setTiBusy(true);
    setTiError("");
    setTiResult(null);
    try {
      const res = await api.huntEnrichTi({
        indicator: indicatorValue,
        ...(workspaceId ? { workspace_id: workspaceId } : {}),
      });
      setTiResult(res);
    } catch (err) {
      setTiError(formatError(err));
    } finally {
      setTiBusy(false);
    }
  }

  async function runSweep(overrideIndicator?: string) {
    const ioc = (overrideIndicator ?? sweepIndicator).trim();
    if (!ioc) return;
    if (!workspaceId) {
      setSweepError("Select or connect a Microsoft Sentinel workspace first.");
      return;
    }
    if (overrideIndicator !== undefined) setSweepIndicator(overrideIndicator);
    setSweepBusy(true);
    setSweepError("");
    setTiResult(null);
    setTiError("");
    try {
      const res = await api.huntSweep({
        workspace_id: workspaceId,
        indicator: ioc,
        lookback: sweepLookback,
      });
      setSweepResult(res);
    } catch (err) {
      setSweepError(formatError(err));
    } finally {
      setSweepBusy(false);
    }
  }

  function insertIntoEditor(snippet: string, switchToRunner = false) {
    const el = editorRef.current;
    if (el && tab === "runner") {
      const start = el.selectionStart ?? kql.length;
      const end = el.selectionEnd ?? kql.length;
      const next = `${kql.slice(0, start)}${snippet}${kql.slice(end)}`;
      setKql(next);
      setTimeout(() => {
        el.focus();
        const pos = start + snippet.length;
        el.setSelectionRange(pos, pos);
      }, 0);
    } else {
      setKql((prev) => {
        if (!prev.trim()) return snippet;
        return prev.endsWith(" ") || prev.endsWith("\n") ? `${prev}${snippet}` : `${prev} ${snippet}`;
      });
      if (switchToRunner) setTab("runner");
    }
    setInsertedToast(`Inserted "${snippet}" into KQL editor`);
    setTimeout(() => setInsertedToast(null), 1800);
  }

  async function handleSyncSchemaInDrawer() {
    if (!workspaceId) return;
    setSyncingSchema(true);
    try {
      await api.syncWorkspaceSchema(workspaceId);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["huntTables", workspaceId] }),
        qc.invalidateQueries({ queryKey: ["workspaces"] }),
      ]);
    } catch {
      /* error shown if tables remain empty */
    } finally {
      setSyncingSchema(false);
    }
  }

  // Filtered rows for Tab 1 virtualized table
  const filteredRows = useMemo(() => {
    const rows = queryResult?.rows ?? [];
    const q = rowFilter.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter((r) =>
      Object.values(r).some((v) => v !== null && v !== undefined && String(v).toLowerCase().includes(q)),
    );
  }, [queryResult?.rows, rowFilter]);

  const resultColumns = useMemo(() => {
    if (queryResult?.columns && queryResult.columns.length > 0) return queryResult.columns;
    const first = queryResult?.rows?.[0];
    if (!first) return [];
    return Object.keys(first).map((name) => ({ name, type: "string" }));
  }, [queryResult?.columns, queryResult?.rows]);

  const tableScrollRef = useRef<HTMLDivElement>(null);
  const rowVirtualizer = useVirtualizer({
    count: filteredRows.length,
    getScrollElement: () => tableScrollRef.current,
    estimateSize: () => 30,
    overscan: 12,
  });

  // Filtered tables for Tab 3 Schema Browser
  const filteredTables = useMemo(() => {
    const q = schemaSearch.trim().toLowerCase();
    return tables.filter((t) => {
      if (schemaPlanFilter === "Analytics" && t.plan !== "Analytics") return false;
      if (schemaPlanFilter === "Basic" && t.plan !== "Basic" && t.plan !== "Auxiliary") return false;
      if (schemaPlanFilter === "ASIM" && !t.is_asim_parser) return false;
      if (!q) return true;
      if (t.table_name.toLowerCase().includes(q)) return true;
      return t.columns.some(
        (c) =>
          c.name.toLowerCase().includes(q) ||
          (c.semantic_role && c.semantic_role.toLowerCase().includes(q)),
      );
    });
  }, [tables, schemaSearch, schemaPlanFilter]);

  const activeWorkspace: SentinelWorkspace | undefined = workspaces.find((w) => w.id === workspaceId);

  return (
    <aside
      className="relative flex h-full shrink-0 flex-col border-l border-gray-200 bg-white"
      style={{ width }}
      aria-label="KQL and IOC Workbench"
    >
      {/* Left resize splitter */}
      <div
        onMouseDown={(e) => {
          e.preventDefault();
          resizingRef.current = true;
          document.body.style.userSelect = "none";
          document.body.style.cursor = "col-resize";
        }}
        onDoubleClick={() => {
          setWidth(600);
          try {
            localStorage.setItem(WIDTH_STORAGE_KEY, "600");
          } catch {
            /* ignore */
          }
        }}
        title="Drag to resize · double-click to reset"
        className="group absolute left-0 top-0 z-30 h-full w-1.5 -translate-x-1/2 cursor-col-resize"
      >
        <div className="mx-auto h-full w-px bg-gray-200 transition group-hover:w-0.5 group-hover:bg-brand" />
      </div>

      {/* Top Drawer Header */}
      <div className="border-b border-gray-200 bg-gray-50/70 px-4 py-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <span className="text-base" aria-hidden>⚡</span>
            <h2 className="truncate text-sm font-semibold text-gray-900">KQL &amp; IOC Workbench</h2>
            {activeWorkspace?.is_demo && (
              <span className="rounded-full border border-violet-200 bg-violet-50 px-2 py-0.5 text-[10px] font-semibold text-violet-700">
                🎬 Demo
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            title="Close Workbench (Esc)"
            className="rounded-lg p-1 text-gray-400 transition hover:bg-gray-200/70 hover:text-gray-700"
          >
            ✕
          </button>
        </div>

        {/* Workspace Selector Bar */}
        <div className="mt-2 flex items-center gap-2">
          <label className="sr-only" htmlFor="kql-workbench-ws-select">
            Sentinel Workspace
          </label>
          {workspaces.length > 0 ? (
            <select
              id="kql-workbench-ws-select"
              value={workspaceId}
              onChange={(e) => setWorkspaceId(e.target.value)}
              className="min-w-0 flex-1 rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs font-medium text-gray-800 focus:border-brand focus:outline-hidden"
            >
              {workspaces.map((ws) => (
                <option key={ws.id} value={ws.id}>
                  {ws.display_name} ({ws.workspace_name}){ws.is_demo ? " · Demo" : ""} · {ws.table_count ?? 0} tables
                </option>
              ))}
            </select>
          ) : (
            <div className="flex flex-1 items-center justify-between gap-2 rounded-lg border border-dashed border-brand/40 bg-brand/5 px-2.5 py-1.5 text-xs text-gray-700">
              <span className="truncate">No workspace connected</span>
              <button
                type="button"
                onClick={() => void handleQuickLoadDemo()}
                disabled={demoLoading}
                className="shrink-0 rounded-md bg-brand px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-brand/90 disabled:opacity-50"
              >
                {demoLoading ? "Loading…" : "🎬 Load CloudPivot Demo"}
              </button>
            </div>
          )}
        </div>

        {/* 5-Tab Switcher */}
        <div className="mt-2.5 grid grid-cols-5 gap-1 rounded-lg bg-gray-200/70 p-0.5 text-[11px]">
          <button
            type="button"
            onClick={() => setTab("runner")}
            className={`truncate rounded-md px-1.5 py-1.5 font-medium transition ${
              tab === "runner" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-600 hover:text-gray-900"
            }`}
          >
            ⚡ KQL Runner
          </button>
          <button
            type="button"
            onClick={() => setTab("sweep")}
            className={`truncate rounded-md px-1.5 py-1.5 font-medium transition ${
              tab === "sweep" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-600 hover:text-gray-900"
            }`}
          >
            🎯 IOC Sweeper
          </button>
          <button
            type="button"
            onClick={() => setTab("schema")}
            className={`truncate rounded-md px-1.5 py-1.5 font-medium transition ${
              tab === "schema" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-600 hover:text-gray-900"
            }`}
          >
            🗂️ Schema ({tables.length})
          </button>
          <button
            type="button"
            onClick={() => setTab("host_iam")}
            className={`truncate rounded-md px-1.5 py-1.5 font-medium transition ${
              tab === "host_iam" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-600 hover:text-gray-900"
            }`}
          >
            🔑 Host IAM
          </button>
          <button
            type="button"
            onClick={() => setTab("archive")}
            className={`truncate rounded-md px-1.5 py-1.5 font-medium transition ${
              tab === "archive" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-600 hover:text-gray-900"
            }`}
          >
            🗄️ Archive / _SRCH
          </button>
        </div>
      </div>

      {insertedToast && (
        <div className="border-b border-emerald-200 bg-emerald-50 px-4 py-1.5 text-[11px] font-medium text-emerald-800">
          ✓ {insertedToast}
        </div>
      )}

      {/* ==================== TAB 1: KQL RUNNER ==================== */}
      {tab === "runner" && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          <div className="space-y-2.5 border-b border-gray-200 p-3.5">
            {/* Timespan + Run Controls */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1">
                <span className="mr-1 text-[11px] font-medium text-gray-500">Timespan:</span>
                {TIMESPAN_OPTIONS.map((ts) => (
                  <button
                    key={ts}
                    type="button"
                    onClick={() => setTimespan(ts)}
                    className={`rounded-md px-2 py-1 text-[11px] font-semibold transition ${
                      timespan === ts
                        ? "bg-brand text-white"
                        : "border border-gray-200 bg-gray-50 text-gray-600 hover:bg-gray-100"
                    }`}
                  >
                    {ts}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2">
                <label className="flex cursor-pointer items-center gap-1 text-[11px] text-gray-500" title="Permit querying Basic/Auxiliary tier tables with per-GB scan charges">
                  <input
                    type="checkbox"
                    checked={allowPaidScan}
                    onChange={(e) => setAllowPaidScan(e.target.checked)}
                    className="rounded border-gray-300 text-brand focus:ring-brand"
                  />
                  <span>Paid Basic scan</span>
                </label>
                {onSaveQueryToIncident && (
                  <button
                    type="button"
                    disabled={!kql.trim()}
                    onClick={() =>
                      onSaveQueryToIncident({
                        queryText: kql.trim(),
                        language: "kql",
                        workspaceId,
                        rowCount: queryResult?.row_count ?? null,
                        bytesScanned: queryResult?.scanned_bytes ?? null,
                        durationMs: queryResult?.execution_ms ?? null,
                        sampleRows: queryResult?.rows?.slice(0, 10),
                      })
                    }
                    title={
                      activeCaseId
                        ? "Save this KQL query to the linked Incident Workspace Playbook"
                        : "Save this KQL query to an Incident Workspace Playbook"
                    }
                    className="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1.5 text-xs font-semibold text-indigo-800 transition hover:bg-indigo-100 disabled:opacity-50"
                  >
                    💾 Save to Incident
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void runKqlQuery()}
                  disabled={queryBusy || !kql.trim()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white shadow-2xs transition hover:bg-brand/90 disabled:opacity-50"
                >
                  {queryBusy ? "Running…" : "▶ Run KQL"}
                </button>
              </div>
            </div>

            {/* Exfil & WAF Templates Dropdown (#6) */}
            {exfilTemplates.length > 0 && (
              <div className="flex items-center gap-2">
                <label htmlFor="exfil-template-select" className="shrink-0 text-[11px] font-semibold text-gray-500">
                  📐 Exfil &amp; WAF Templates:
                </label>
                <select
                  id="exfil-template-select"
                  value={selectedTemplateId}
                  onChange={(e) => {
                    const tplId = e.target.value;
                    setSelectedTemplateId(tplId);
                    const found = exfilTemplates.find((t) => t.id === tplId);
                    if (found) {
                      setKql(found.kql);
                      setSurgicalPlan(null);
                      setInsertedToast(`Loaded template: ${found.title}`);
                      setTimeout(() => setInsertedToast(null), 1800);
                    }
                  }}
                  className="min-w-0 flex-1 rounded-lg border border-gray-300 bg-gray-50 px-2.5 py-1 text-xs font-medium text-gray-800 focus:border-brand focus:bg-white focus:outline-hidden"
                >
                  <option value="">— Insert curated AWS VPC Exfil, SQL Exfil, Firewall, WAF/Suricata, IMDS or Webshell KQL —</option>
                  {exfilTemplates.map((tpl) => (
                    <option key={tpl.id} value={tpl.id}>
                      {tpl.title} [{tpl.tables.join(", ")}] ({tpl.mitre_techniques.join(", ")})
                    </option>
                  ))}
                </select>
              </div>
            )}

            {/* Monospace KQL Editor */}
            <div className="relative">
              <textarea
                ref={editorRef}
                value={kql}
                onChange={(e) => setKql(e.target.value)}
                spellCheck={false}
                rows={6}
                placeholder="Enter guarded KQL query… (Ctrl/⌘ + Enter to execute)"
                onKeyDown={(e) => {
                  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
                    e.preventDefault();
                    if (!queryBusy) void runKqlQuery();
                  } else if (e.key === "Tab") {
                    e.preventDefault();
                    const el = e.currentTarget;
                    const start = el.selectionStart;
                    const end = el.selectionEnd;
                    const next = `${kql.slice(0, start)}  ${kql.slice(end)}`;
                    setKql(next);
                    setTimeout(() => el.setSelectionRange(start + 2, start + 2), 0);
                  }
                }}
                className="w-full resize-y rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-hidden focus:ring-1 focus:ring-sky-400"
              />
              <div className="mt-1 flex flex-wrap items-center justify-between gap-1 text-[10px] text-gray-400">
                <span>Guarded read-only KQL · Ctrl/⌘ + Enter to run</span>
                <div className="flex flex-wrap gap-1">
                  {SAMPLE_KQL_SNIPPETS.map((s) => (
                    <button
                      key={s.label}
                      type="button"
                      onClick={() => setKql(s.kql)}
                      className="rounded border border-gray-200 bg-gray-50 px-1.5 py-0.5 text-[10px] text-gray-600 hover:bg-gray-100"
                    >
                      {s.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Self-Repair error_hint Callout Banner */}
            {queryResult?.error_hint && (
              <div className="rounded-xl border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900">
                <div className="flex items-center gap-1.5 font-semibold">
                  <span aria-hidden>🪄</span>
                  <span>Self-Repair Column Suggestion (Kusto SEM0100)</span>
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-amber-800">
                  {queryResult.error_hint}
                </p>
                {extractHintColumns(queryResult.error_hint).length > 0 && (
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    <span className="text-[10px] font-medium text-amber-700">Click to insert column:</span>
                    {extractHintColumns(queryResult.error_hint).map((col) => (
                      <button
                        key={col}
                        type="button"
                        onClick={() => insertIntoEditor(col)}
                        className="rounded-md border border-amber-300 bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-900 hover:bg-amber-100"
                      >
                        + {col}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}

            {(queryFatalError || queryResult?.error) && (
              <div className="rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
                <span className="font-semibold">Query Error: </span>
                {queryFatalError || queryResult?.error}
              </div>
            )}

            {/* Surgical Basic-Log Window Slicer Card (#6) */}
            {(queryResult?.error_code === "paid_scan_blocked" ||
              /basic|paid_scan_blocked/i.test(
                `${queryResult?.error ?? ""} ${queryFatalError}`,
              )) && (
              <div className="space-y-2.5 rounded-xl border-2 border-amber-300 bg-linear-to-br from-amber-50 via-white to-indigo-50/70 p-3.5 text-xs shadow-2xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-bold text-amber-950">
                    <span aria-hidden>🔪</span>
                    <span>Surgical Basic-Log Window Slicer</span>
                  </div>
                  {queryResult?.table_name && (
                    <span className="rounded-full border border-amber-300 bg-amber-100 px-2 py-0.5 font-mono text-[10px] font-bold text-amber-900">
                      {queryResult.table_name} ({queryResult.plan || "Basic"})
                    </span>
                  )}
                </div>

                <p className="text-[11px] leading-relaxed text-slate-700">
                  Full-window interactive scans on <code className="font-mono">Basic</code> /{" "}
                  <code className="font-mono">Auxiliary</code> log tables incur per-GB Azure Monitor query charges. Slice a surgical 15–60 minute window around the exact incident timestamp to cut scan cost by &gt;99%.
                </p>

                <div className="grid gap-2.5 sm:grid-cols-12">
                  <div className="sm:col-span-7">
                    <label className="mb-1 block text-[10px] font-bold uppercase tracking-wider text-slate-600">
                      Incident Center Timestamp (UTC)
                    </label>
                    <input
                      type="text"
                      value={surgicalCenterUtc}
                      onChange={(e) => {
                        setSurgicalCenterUtc(e.target.value);
                        setSurgicalPlan(null);
                      }}
                      placeholder="2026-11-22T23:00:00Z"
                      className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-indigo-500 focus:outline-hidden"
                    />
                  </div>

                  <div className="sm:col-span-5">
                    <span className="mb-1 block text-[10px] font-bold uppercase tracking-wider text-slate-600">
                      Surgical Window
                    </span>
                    <div className="flex gap-1">
                      {([15, 30, 60] as const).map((wm) => (
                        <button
                          key={wm}
                          type="button"
                          onClick={() => {
                            setSurgicalWindowMin(wm);
                            setSurgicalPlan(null);
                          }}
                          className={`flex-1 rounded-lg border py-1.5 font-mono text-xs font-bold transition ${
                            surgicalWindowMin === wm
                              ? "border-indigo-600 bg-indigo-600 text-white"
                              : "border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                          }`}
                        >
                          {wm}m
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                {surgicalPlan && (
                  <div className="rounded-xl border border-indigo-200 bg-white p-2.5 text-[11px]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-indigo-950">
                        Surgical Cost:{" "}
                        <strong className="font-mono text-emerald-700">
                          ${surgicalPlan.surgical_est_usd.toFixed(2)}
                        </strong>{" "}
                        ({surgicalPlan.surgical_est_gb.toFixed(2)} GB) vs Full Window{" "}
                        <span className="font-mono text-rose-700 line-through">
                          ${surgicalPlan.full_window_est_usd.toFixed(2)}
                        </span>
                      </span>
                      <span className="font-mono text-[10px] text-slate-500">
                        {surgicalPlan.start_utc} → {surgicalPlan.end_utc}
                      </span>
                    </div>
                  </div>
                )}

                {surgicalError && (
                  <div className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-700">
                    {surgicalError}
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  <button
                    type="button"
                    disabled={surgicalPlanBusy || queryBusy}
                    onClick={() => void handlePreviewSurgicalWindow()}
                    className="rounded-lg border border-indigo-300 bg-white px-3 py-1.5 text-xs font-bold text-indigo-800 hover:bg-indigo-50 disabled:opacity-50"
                  >
                    {surgicalPlanBusy ? "Calculating…" : "📐 Preview Surgical Window Cost"}
                  </button>
                  <button
                    type="button"
                    disabled={queryBusy}
                    onClick={() => void handleAuthorizeSurgicalScan()}
                    className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-bold text-white shadow-2xs hover:bg-indigo-700 disabled:opacity-50"
                  >
                    {queryBusy ? "Running Surgical Scan…" : "⚡ Authorize & Run Surgical Scan"}
                  </button>
                </div>
              </div>
            )}

            {/* Execution Telemetry Bar + Pin Snapshot + Portal Link */}
            {queryResult && !queryResult.error && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="rounded-full bg-emerald-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-800">
                    {queryResult.execution_ms} ms
                  </span>
                  <span className="rounded-full bg-sky-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-800">
                    {Number(queryResult.scanned_mb ?? 0).toFixed(2)} MB scanned
                  </span>
                  <span className="rounded-full bg-slate-200 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800">
                    {queryResult.row_count.toLocaleString()} rows
                  </span>
                  {queryResult.truncated && (
                    <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-800">
                      truncated
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => void pinSnapshotToEvidence()}
                    disabled={pinStatus === "pinning" || pinStatus === "pinned"}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                      pinStatus === "pinned"
                        ? "border-emerald-300 bg-emerald-50 text-emerald-700"
                        : "border-gray-300 bg-white text-gray-700 hover:bg-gray-100"
                    }`}
                  >
                    {pinStatus === "pinning"
                      ? "Pinning…"
                      : pinStatus === "pinned"
                        ? "✓ Pinned to Evidence Locker"
                        : "📌 Pin Snapshot to Evidence Locker"}
                  </button>
                  {queryResult.portal_deeplink && (
                    <a
                      href={queryResult.portal_deeplink}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="rounded-lg border border-gray-300 bg-white px-2.5 py-1 text-[11px] font-medium text-brand hover:bg-brand/5"
                    >
                      ↗ Sentinel Portal
                    </a>
                  )}
                  {filteredRows.length > 0 && (
                    <button
                      type="button"
                      onClick={() => exportCsv(resultColumns, filteredRows, `kql-results-${Date.now()}.csv`)}
                      className="rounded-lg border border-gray-300 bg-white px-2 py-1 text-[11px] text-gray-600 hover:bg-gray-100"
                    >
                      ⬇ CSV
                    </button>
                  )}
                </div>
              </div>
            )}

            {pinStatus === "pinned" && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-300 bg-emerald-50 px-3 py-2 text-[11px] text-emerald-900">
                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                  <span className="font-semibold">🔐 SHA-256 Chain-of-Custody Sealed:</span>
                  {pinnedDigest ? (
                    <>
                      <code
                        className="rounded-sm bg-emerald-100 px-1.5 py-0.5 font-mono text-[10px] text-emerald-950"
                        title={pinnedDigest}
                      >
                        {pinnedDigest.length > 24
                          ? `${pinnedDigest.slice(0, 14)}…${pinnedDigest.slice(-8)}`
                          : pinnedDigest}
                      </code>
                      <CopyButton
                        content={pinnedDigest}
                        title="Copy full SHA-256 digest"
                        className="inline-flex items-center gap-1 rounded-sm border border-emerald-300 bg-white px-1.5 py-0.5 text-[10px] font-medium text-emerald-800 hover:bg-emerald-100"
                        label="Copy SHA"
                      />
                    </>
                  ) : (
                    <span>Snapshot captured</span>
                  )}
                </div>
                <Link
                  to="/evidence"
                  className="font-semibold text-emerald-800 underline hover:text-emerald-950"
                >
                  Open Evidence Locker →
                </Link>
              </div>
            )}

            {pinStatus === "error" && pinError && (
              <div className="text-[11px] text-red-600">Could not pin snapshot: {pinError}</div>
            )}
          </div>

          {/* Interactive Entity Action & Threat Intel Drawer Card (shown when clicking an IP / UPN / Host cell) */}
          {selectedEntity && (
            <div className="border-b border-brand/20 bg-brand/5 px-3.5 py-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="rounded-md bg-brand px-1.5 py-0.5 text-[10px] font-bold text-white">
                    {selectedEntity.kind}
                  </span>
                  <span className="truncate font-mono font-semibold text-gray-900">
                    {selectedEntity.value}
                  </span>
                  <span className="text-[11px] text-gray-500">({selectedEntity.column})</span>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedEntity(null);
                    setTiResult(null);
                    setTiError("");
                  }}
                  className="text-gray-400 hover:text-gray-700"
                >
                  ✕
                </button>
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    onPivotInChat(
                      `Investigate ${selectedEntity.kind} ${selectedEntity.value} (observed in column ${selectedEntity.column}) across Sentinel, network, identity, and cloud control-plane tables.`,
                    )
                  }
                  className="rounded-lg bg-brand px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-brand/90"
                >
                  💬 Pivot in Hunt Chat
                </button>
                <button
                  type="button"
                  onClick={() => void enrichIndicatorTi(selectedEntity.value)}
                  disabled={tiBusy}
                  className="rounded-lg border border-brand/40 bg-white px-2.5 py-1 text-[11px] font-semibold text-brand hover:bg-brand/10 disabled:opacity-50"
                >
                  {tiBusy ? "Enriching TI…" : "🛡️ Enrich in Threat Intel"}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTab("sweep");
                    void runSweep(selectedEntity.value);
                  }}
                  className="rounded-lg border border-gray-300 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                >
                  🎯 Sweep All Tables
                </button>
                {selectedEntity.kind === "Host" && (
                  <button
                    type="button"
                    onClick={() => {
                      setTab("host_iam");
                      void runHostIamTrace(selectedEntity.value);
                    }}
                    className="rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-900 hover:bg-amber-100"
                  >
                    🔑 Trace Host IAM
                  </button>
                )}
                <button
                  type="button"
                  onClick={() =>
                    setKql((prev) => `${prev.trim()}\n| where ${selectedEntity.column} == "${selectedEntity.value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`)
                  }
                  className="rounded-lg border border-gray-300 bg-white px-2.5 py-1 font-mono text-[11px] text-gray-700 hover:bg-gray-50"
                >
                  + where ==
                </button>
              </div>

              {tiError && (
                <div className="mt-2 rounded-lg border border-red-200 bg-red-50 px-2.5 py-1.5 text-[11px] text-red-700">
                  {tiError}
                </div>
              )}

              {tiResult && <InlineTiResultCard ti={tiResult} />}
            </div>
          )}

          {/* Result Table Container */}
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            {queryResult && resultColumns.length > 0 && (
              <div className="flex items-center justify-between gap-2 border-b border-gray-100 bg-white px-3.5 py-1.5">
                <input
                  value={rowFilter}
                  onChange={(e) => setRowFilter(e.target.value)}
                  placeholder="Filter rows… (click any highlighted IP, UPN, or Host cell to pivot or enrich)"
                  className="w-full rounded-md border border-gray-200 bg-gray-50 px-2.5 py-1 text-xs focus:border-brand focus:bg-white focus:outline-hidden"
                />
                {rowFilter && (
                  <span className="shrink-0 text-[11px] text-gray-400">
                    {filteredRows.length}/{queryResult.rows.length}
                  </span>
                )}
              </div>
            )}

            <div ref={tableScrollRef} className="min-h-0 flex-1 overflow-auto">
              {!queryResult && !queryBusy && (
                <div className="flex h-full flex-col items-center justify-center p-6 text-center text-xs text-gray-400">
                  <div className="mb-1 text-2xl" aria-hidden>⚡</div>
                  <div className="font-medium text-gray-600">Ready to run guarded KQL</div>
                  <div className="mt-0.5 max-w-xs">
                    Press <kbd className="rounded border bg-gray-100 px-1 py-0.5 font-mono text-[10px]">Ctrl/⌘ + Enter</kbd> to execute against the selected Sentinel workspace, or click any IP / UPN / Host cell in results to pivot.
                  </div>
                </div>
              )}

              {queryBusy && (
                <div className="flex h-36 items-center justify-center text-xs text-gray-500">
                  Executing guarded KQL query…
                </div>
              )}

              {queryResult && !queryBusy && filteredRows.length === 0 && !queryResult.error && (
                <div className="p-6 text-center text-xs text-gray-400">
                  Query succeeded with 0 matching rows.
                </div>
              )}

              {queryResult && !queryBusy && filteredRows.length > 0 && (
                <table className="w-full border-collapse text-left font-mono text-[11px]">
                  <thead className="sticky top-0 z-10 bg-gray-100 text-gray-600 shadow-2xs">
                    <tr>
                      {resultColumns.map((col) => (
                        <th
                          key={col.name}
                          className="whitespace-nowrap border-b border-r border-gray-200 px-2.5 py-1.5 font-semibold last:border-r-0"
                        >
                          <span>{col.name}</span>
                          {col.type && (
                            <span className="ml-1 font-normal text-[9px] text-gray-400">{col.type}</span>
                          )}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {rowVirtualizer.getVirtualItems().length > 0 ? (
                      <>
                        {rowVirtualizer.getVirtualItems()[0]?.start > 0 && (
                          <tr>
                            <td
                              colSpan={resultColumns.length}
                              style={{ height: rowVirtualizer.getVirtualItems()[0].start }}
                            />
                          </tr>
                        )}
                        {rowVirtualizer.getVirtualItems().map((vRow) => {
                          const row = filteredRows[vRow.index];
                          return (
                            <tr
                              key={vRow.key}
                              data-index={vRow.index}
                              ref={rowVirtualizer.measureElement}
                              className="border-b border-gray-100 hover:bg-sky-50/40"
                            >
                              {resultColumns.map((col) => {
                                const raw = row[col.name];
                                const text = formatCellText(raw);
                                const entity = classifyCellEntity(col.name, raw);
                                return (
                                  <td
                                    key={col.name}
                                    className="max-w-[260px] truncate border-r border-gray-100 px-2.5 py-1.5 text-gray-800 last:border-r-0"
                                    title={text}
                                  >
                                    {entity ? (
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setSelectedEntity({
                                            kind: entity.kind,
                                            value: entity.value,
                                            column: col.name,
                                          });
                                          setTiResult(null);
                                          setTiError("");
                                        }}
                                        className="inline-flex max-w-full items-center gap-1 rounded px-1 py-0.5 text-left font-medium text-brand underline decoration-brand/40 underline-offset-2 transition hover:bg-brand/10"
                                        title={`Click to Pivot in Hunt Chat or Enrich ${entity.kind} in Threat Intel`}
                                      >
                                        <span className="truncate">{text}</span>
                                      </button>
                                    ) : (
                                      text
                                    )}
                                  </td>
                                );
                              })}
                            </tr>
                          );
                        })}
                        {(() => {
                          const items = rowVirtualizer.getVirtualItems();
                          const last = items[items.length - 1];
                          const padBottom = last ? rowVirtualizer.getTotalSize() - last.end : 0;
                          return padBottom > 0 ? (
                            <tr>
                              <td colSpan={resultColumns.length} style={{ height: padBottom }} />
                            </tr>
                          ) : null;
                        })()}
                      </>
                    ) : (
                      filteredRows.slice(0, 100).map((row, rIdx) => (
                        <tr key={rIdx} className="border-b border-gray-100 hover:bg-sky-50/40">
                          {resultColumns.map((col) => {
                            const raw = row[col.name];
                            const text = formatCellText(raw);
                            const entity = classifyCellEntity(col.name, raw);
                            return (
                              <td
                                key={col.name}
                                className="max-w-[260px] truncate border-r border-gray-100 px-2.5 py-1.5 text-gray-800 last:border-r-0"
                                title={text}
                              >
                                {entity ? (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setSelectedEntity({
                                        kind: entity.kind,
                                        value: entity.value,
                                        column: col.name,
                                      });
                                      setTiResult(null);
                                      setTiError("");
                                    }}
                                    className="inline-flex max-w-full items-center gap-1 rounded px-1 py-0.5 text-left font-medium text-brand underline decoration-brand/40 underline-offset-2 transition hover:bg-brand/10"
                                  >
                                    <span className="truncate">{text}</span>
                                  </button>
                                ) : (
                                  text
                                )}
                              </td>
                            );
                          })}
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ==================== TAB 2: MULTI-TABLE IOC SWEEPER ==================== */}
      {tab === "sweep" && (
        <div className="flex min-h-0 flex-1 flex-col overflow-y-auto p-4">
          <div className="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5">
            <div className="text-xs font-semibold text-gray-800">
              Schema-Exact Multi-Table Indicator Sweep
            </div>
            <p className="mt-0.5 text-[11px] text-gray-500">
              Compiles batched KQL <span className="font-mono">union</span> queries across all populated Analytics tables using indexed semantic column roles (<span className="font-mono">SrcIpAddr</span>, <span className="font-mono">IPAddress</span>, <span className="font-mono">RemoteIP</span>, <span className="font-mono">UserPrincipalName</span>, <span className="font-mono">SHA256</span>, AWS ARNs).
            </p>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runSweep();
              }}
              className="mt-3 space-y-2.5"
            >
              <div className="flex gap-2">
                <input
                  value={sweepIndicator}
                  onChange={(e) => setSweepIndicator(e.target.value)}
                  placeholder="Enter IP, CIDR, UPN, SHA-256, domain, or AWS ARN…"
                  className="min-w-0 flex-1 rounded-lg border border-gray-300 bg-white px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                />
                <select
                  value={sweepLookback}
                  onChange={(e) => setSweepLookback(e.target.value)}
                  className="rounded-lg border border-gray-300 bg-white px-2.5 py-2 text-xs font-medium text-gray-700"
                  aria-label="Sweep lookback"
                >
                  {SWEEP_LOOKBACK_OPTIONS.map((lb) => (
                    <option key={lb} value={lb}>
                      {lb}
                    </option>
                  ))}
                </select>
                <button
                  type="submit"
                  disabled={sweepBusy || !sweepIndicator.trim()}
                  className="shrink-0 rounded-lg bg-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-brand/90 disabled:opacity-50"
                >
                  {sweepBusy ? "Sweeping…" : "🎯 Sweep"}
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-1">
                <span className="text-[10px] text-gray-400">Examples:</span>
                {SWEEP_EXAMPLE_IOCS.map((ex) => (
                  <button
                    key={ex}
                    type="button"
                    onClick={() => void runSweep(ex)}
                    className="max-w-[200px] truncate rounded border border-gray-200 bg-white px-1.5 py-0.5 font-mono text-[10px] text-gray-600 hover:border-brand/40 hover:text-brand"
                  >
                    {ex}
                  </button>
                ))}
              </div>
            </form>
          </div>

          {sweepError && (
            <div className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
              {sweepError}
            </div>
          )}

          {sweepResult && (
            <div className="mt-4 space-y-3">
              {/* Sweep Telemetry Summary */}
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-white">
                      {sweepResult.indicator_type}
                    </span>
                    <span className="font-mono font-semibold text-gray-900">{sweepResult.indicator}</span>
                    <span className="rounded-full bg-brand/10 px-2 py-0.5 font-semibold text-brand">
                      {sweepResult.total_hits.toLocaleString()} total hits
                    </span>
                    <span className="rounded-full bg-gray-200 px-2 py-0.5 text-[11px] text-gray-700">
                      {sweepResult.tables_matched.length} table{sweepResult.tables_matched.length === 1 ? "" : "s"}
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5 font-mono text-[11px] text-gray-500">
                    <span>{sweepResult.duration_ms} ms</span>
                    <span>·</span>
                    <span>{Number(sweepResult.scanned_mb ?? 0).toFixed(2)} MB scanned</span>
                  </div>
                </div>

                <div className="mt-2.5 flex flex-wrap gap-1.5">
                  {sweepResult.generated_kql && (
                    <button
                      type="button"
                      onClick={() => {
                        setKql(sweepResult.generated_kql);
                        setTimespan(sweepLookback);
                        setTab("runner");
                      }}
                      className="rounded-lg border border-gray-300 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-100"
                    >
                      ⚡ Open Union KQL in Runner
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void enrichIndicatorTi(sweepResult.indicator)}
                    disabled={tiBusy}
                    className="rounded-lg border border-brand/40 bg-white px-2.5 py-1 text-[11px] font-semibold text-brand hover:bg-brand/10 disabled:opacity-50"
                  >
                    {tiBusy ? "Enriching TI…" : "🛡️ Enrich in Threat Intel"}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      onPivotInChat(
                        `Investigate ${sweepResult.indicator_type} ${sweepResult.indicator} across matched Sentinel tables (${sweepResult.tables_matched.map((t) => `${t.table_name}: ${t.hits} hits`).join(", ") || "0 hits"}). Correlate timeline, peer entities, and attack progression.`,
                      )
                    }
                    className="rounded-lg bg-brand px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-brand/90"
                  >
                    💬 Pivot All Hits into Hunt Chat
                  </button>
                </div>

                {tiError && (
                  <div className="mt-2 rounded-lg border border-red-200 bg-red-50 px-2.5 py-1.5 text-[11px] text-red-700">
                    {tiError}
                  </div>
                )}
                {tiResult && <InlineTiResultCard ti={tiResult} />}
              </div>

              {sweepResult.tables_matched.length === 0 ? (
                <div className="rounded-xl border border-dashed border-gray-200 p-6 text-center text-xs text-gray-500">
                  Zero hits for <span className="font-mono font-semibold">{sweepResult.indicator}</span> over the last {sweepLookback}.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {sweepResult.tables_matched.map((m: HuntSweepTableMatch) => (
                    <div
                      key={m.table_name}
                      className="rounded-xl border border-gray-200 bg-white p-3.5 shadow-2xs transition hover:border-gray-300"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-bold text-gray-900">{m.table_name}</span>
                          <span className="rounded-full bg-rose-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-700">
                            {m.hits.toLocaleString()} hits
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              const targeted = buildTargetedTableKql(
                                m.table_name,
                                sweepResult.indicator,
                                sweepLookback,
                                tables,
                              );
                              setKql(targeted);
                              setTimespan(sweepLookback);
                              setTab("runner");
                              void runKqlQuery(targeted);
                            }}
                            className="rounded-lg border border-brand/30 bg-brand/5 px-2.5 py-1 text-[11px] font-semibold text-brand hover:bg-brand/10"
                          >
                            ⚡ Drill Down in Tab 1
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              onPivotInChat(
                                `Examine ${sweepResult.indicator} activity in ${m.table_name} (${m.hits} hits between ${m.first_seen || "start"} and ${m.last_seen || "now"}${m.sample_peers?.length ? `; sample peers: ${m.sample_peers.slice(0, 4).join(", ")}` : ""}).`,
                              )
                            }
                            className="rounded-lg border border-gray-300 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                          >
                            💬 Pivot in Chat
                          </button>
                        </div>
                      </div>

                      <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-gray-500">
                        <span>
                          First seen:{" "}
                          <span className="font-mono text-gray-700">
                            {formatTimestamp(m.first_seen) || m.first_seen || "—"}
                          </span>
                        </span>
                        <span>
                          Last seen:{" "}
                          <span className="font-mono text-gray-700">
                            {formatTimestamp(m.last_seen) || m.last_seen || "—"}
                          </span>
                        </span>
                      </div>

                      {(m.sample_peers?.length > 0 || m.sample_context?.length > 0) && (
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {(m.sample_peers ?? []).slice(0, 5).map((peer) => (
                            <span
                              key={`peer-${peer}`}
                              className="rounded-md border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] text-sky-800"
                              title="Sample peer entity"
                            >
                              peer: {peer}
                            </span>
                          ))}
                          {(m.sample_context ?? []).slice(0, 5).map((ctx) => (
                            <span
                              key={`ctx-${ctx}`}
                              className="rounded-md border border-gray-200 bg-gray-50 px-1.5 py-0.5 font-mono text-[10px] text-gray-600"
                              title="Sample context"
                            >
                              {ctx}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 3: WORKSPACE SCHEMA BROWSER ==================== */}
      {tab === "schema" && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          <div className="space-y-2 border-b border-gray-200 p-3.5">
            <div className="flex items-center gap-2">
              <input
                value={schemaSearch}
                onChange={(e) => setSchemaSearch(e.target.value)}
                placeholder="Filter tables, column names, or semantic roles (IP, User, Host)…"
                className="min-w-0 flex-1 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
              />
              {workspaceId && (
                <button
                  type="button"
                  onClick={() => void handleSyncSchemaInDrawer()}
                  disabled={syncingSchema}
                  title="Re-index workspace tables and column schemas"
                  className="shrink-0 rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50"
                >
                  {syncingSchema ? "Syncing…" : "↻ Sync"}
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              {(["all", "Analytics", "Basic", "ASIM"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setSchemaPlanFilter(f)}
                  className={`rounded-full px-2.5 py-0.5 font-medium transition ${
                    schemaPlanFilter === f
                      ? "bg-gray-900 text-white"
                      : "bg-gray-100 text-gray-600 hover:bg-gray-200"
                  }`}
                >
                  {f === "all" ? `All (${tables.length})` : f}
                </button>
              ))}
              <span className="ml-auto text-[10px] text-gray-400">
                Click any table or column to insert into KQL Runner
              </span>
            </div>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto p-3">
            {tablesQ.isLoading && (
              <div className="py-8 text-center text-xs text-gray-400">Loading indexed schemas…</div>
            )}

            {!tablesQ.isLoading && filteredTables.length === 0 && (
              <div className="rounded-xl border border-dashed border-gray-200 p-6 text-center text-xs text-gray-500">
                {tables.length === 0
                  ? "No indexed tables yet for this workspace. Click ↻ Sync above to profile populated tables and columns."
                  : "No tables or columns match your filter."}
              </div>
            )}

            <div className="space-y-2">
              {filteredTables.map((t) => {
                const expanded = expandedTables.has(t.table_name) || schemaSearch.trim().length > 1;
                const isBasic = t.plan === "Basic" || t.plan === "Auxiliary";
                return (
                  <div
                    key={t.table_name}
                    className="overflow-hidden rounded-xl border border-gray-200 bg-white"
                  >
                    <div className="flex items-center justify-between gap-2 px-3 py-2 hover:bg-gray-50">
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedTables((prev) => {
                            const next = new Set(prev);
                            if (next.has(t.table_name)) next.delete(t.table_name);
                            else next.add(t.table_name);
                            return next;
                          })
                        }
                        className="flex min-w-0 flex-1 items-center gap-2 text-left"
                      >
                        <span className="text-[10px] text-gray-400">{expanded ? "▼" : "▶"}</span>
                        <span className="truncate font-mono text-xs font-semibold text-gray-900">
                          {t.table_name}
                        </span>
                        <span
                          className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                            isBasic
                              ? "border-amber-200 bg-amber-50 text-amber-800"
                              : "border-emerald-200 bg-emerald-50 text-emerald-700"
                          }`}
                        >
                          {t.plan || "Analytics"}
                        </span>
                        {t.is_asim_parser && (
                          <span className="shrink-0 rounded-full border border-violet-200 bg-violet-50 px-2 py-0.5 text-[10px] font-semibold text-violet-700">
                            ASIM
                          </span>
                        )}
                        <span className="shrink-0 font-mono text-[10px] text-gray-500">
                          {Number(t.total_gb_14d ?? 0).toFixed(2)} GB/14d
                        </span>
                      </button>

                      <div className="flex shrink-0 items-center gap-1">
                        <button
                          type="button"
                          onClick={() => insertIntoEditor(t.table_name, false)}
                          className="rounded border border-gray-200 bg-white px-2 py-0.5 text-[10px] font-medium text-gray-600 hover:bg-gray-100"
                          title="Insert table name into KQL editor"
                        >
                          + Insert
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setKql(`${t.table_name}\n| where TimeGenerated > ago(24h)\n| take 25`);
                            setTab("runner");
                          }}
                          className="rounded border border-brand/30 bg-brand/5 px-2 py-0.5 text-[10px] font-semibold text-brand hover:bg-brand/10"
                          title="Open sample query in Tab 1"
                        >
                          Query →
                        </button>
                      </div>
                    </div>

                    {expanded && (
                      <div className="border-t border-gray-100 bg-gray-50/50 px-3 py-2">
                        <div className="mb-1.5 flex items-center justify-between text-[10px] text-gray-400">
                          <span>
                            {t.columns.length} columns · Retention {t.retention_days ?? 90}d
                          </span>
                          <span>Click column to insert into KQL</span>
                        </div>
                        <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                          {t.columns.map((col: WorkspaceTableColumn) => {
                            const roleBadge = normalizeSemanticRole(col.semantic_role);
                            return (
                              <button
                                key={col.name}
                                type="button"
                                onClick={() => insertIntoEditor(col.name, false)}
                                className="flex items-center justify-between gap-1.5 rounded-md border border-gray-200/80 bg-white px-2 py-1 text-left transition hover:border-brand/40 hover:bg-brand/5"
                                title={`Click to insert ${col.name} (${col.kusto_type})`}
                              >
                                <span className="truncate font-mono text-[11px] font-medium text-gray-800">
                                  {col.name}
                                </span>
                                <span className="flex shrink-0 items-center gap-1">
                                  {roleBadge && (
                                    <span
                                      className={`rounded border px-1 py-0.2 text-[9px] font-bold ${roleBadge.style}`}
                                    >
                                      {roleBadge.label}
                                    </span>
                                  )}
                                  <span className="font-mono text-[10px] text-gray-400">
                                    {col.kusto_type}
                                  </span>
                                </span>
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* ==================== TAB 4: HOST IAM & CREDS (#5) ==================== */}
      {tab === "host_iam" && (
        <div className="flex min-h-0 flex-1 flex-col overflow-y-auto p-4 space-y-3.5">
          <div className="rounded-xl border border-gray-200 bg-gray-50/80 p-3.5">
            <div className="text-xs font-semibold text-gray-900">
              🔑 Host IAM Role, Managed Identity &amp; Prod-Boundary Tracer
            </div>
            <p className="mt-0.5 text-[11px] text-gray-500">
              Resolves any VM, Azure Arc machine, or AWS EC2 instance across Resource Graph, IMDS (<span className="font-mono">169.254.169.254</span>), CloudTrail <span className="font-mono">GetSecretValue</span>, and Key Vault <span className="font-mono">SecretGet</span> to answer <em>&ldquo;Can it reach Production?&rdquo;</em>
            </p>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runHostIamTrace();
              }}
              className="mt-3 space-y-2"
            >
              <div className="flex gap-2">
                <input
                  type="text"
                  value={hostInput}
                  onChange={(e) => setHostInput(e.target.value)}
                  placeholder="e.g. prod-api-worker-02, vm-jump-01, or i-0987fedc"
                  className="min-w-0 flex-1 rounded-lg border border-gray-300 bg-white px-3 py-2 font-mono text-xs focus:border-brand focus:outline-hidden"
                />
                <select
                  value={hostLookback}
                  onChange={(e) => setHostLookback(e.target.value)}
                  aria-label="Host trace lookback"
                  className="rounded-lg border border-gray-300 bg-white px-2.5 py-2 text-xs font-medium text-gray-700"
                >
                  {["24h", "7d", "14d", "30d"].map((lb) => (
                    <option key={lb} value={lb}>
                      {lb}
                    </option>
                  ))}
                </select>
                <button
                  type="submit"
                  disabled={hostTraceBusy || !hostInput.trim()}
                  className="shrink-0 rounded-lg bg-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-brand/90 disabled:opacity-50"
                >
                  {hostTraceBusy ? "Tracing…" : "🔑 Trace IAM"}
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-1 text-[10px]">
                <span className="text-gray-400">Presets:</span>
                {["prod-api-worker-02", "vm-jump-01", "i-0987fedc"].map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => void runHostIamTrace(preset)}
                    className="rounded border border-gray-200 bg-white px-2 py-0.5 font-mono text-gray-600 hover:border-brand/40 hover:text-brand"
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </form>
          </div>

          {hostTraceError && (
            <div className="rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
              {hostTraceError}
            </div>
          )}

          {hostTraceResult && (
            <div className="space-y-3 text-xs">
              {/* Host & Environment Tier Banner */}
              <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-2xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-bold text-slate-900">
                      🖥️ {hostTraceResult.host}
                    </span>
                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-[10px] font-extrabold uppercase ${
                        hostTraceResult.environment_tier === "PROD"
                          ? "border-rose-300 bg-rose-100 text-rose-900"
                          : hostTraceResult.environment_tier === "STAGE"
                            ? "border-amber-300 bg-amber-100 text-amber-900"
                            : hostTraceResult.environment_tier === "TEST"
                              ? "border-sky-300 bg-sky-100 text-sky-900"
                              : "border-emerald-300 bg-emerald-100 text-emerald-900"
                      }`}
                    >
                      {hostTraceResult.environment_tier} TIER
                    </span>
                  </div>
                  {Boolean(hostTraceResult.asset?.cloud) && (
                    <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[10px] text-slate-600">
                      ☁️ {String(hostTraceResult.asset.cloud)}
                      {hostTraceResult.asset.private_ip
                        ? ` · ${String(hostTraceResult.asset.private_ip)}`
                        : ""}
                    </span>
                  )}
                </div>
              </div>

              {/* Can It Reach Prod? Verdict Card */}
              <div
                className={`rounded-xl border-2 p-3.5 ${
                  hostTraceResult.prod_reachability.confirmed_prod_crossover ||
                  hostTraceResult.prod_reachability.risk_level === "critical"
                    ? "border-rose-300 bg-rose-50/80 text-rose-950"
                    : hostTraceResult.prod_reachability.can_reach_prod
                      ? "border-amber-300 bg-amber-50/80 text-amber-950"
                      : "border-emerald-300 bg-emerald-50/80 text-emerald-950"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-extrabold uppercase tracking-wide">
                    Can It Reach Prod?{" "}
                    {hostTraceResult.prod_reachability.can_reach_prod
                      ? hostTraceResult.prod_reachability.confirmed_prod_crossover
                        ? "🚨 YES — CONFIRMED PROD CROSSOVER"
                        : "⚠️ YES — PROD REACHABLE"
                      : "✅ NO — ISOLATED FROM PROD"}
                  </span>
                  <span className="rounded-full bg-black/10 px-2 py-0.5 font-mono text-[10px] font-bold uppercase">
                    risk: {hostTraceResult.prod_reachability.risk_level}
                  </span>
                </div>
                <p className="mt-1.5 text-[11px] leading-relaxed">
                  {hostTraceResult.prod_reachability.summary}
                </p>
              </div>

              {/* Attached Managed Identity / IAM Role Cards */}
              <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-2xs">
                <div className="mb-2 text-[11px] font-bold uppercase tracking-wider text-slate-500">
                  Attached Managed Identities &amp; IAM Roles ({hostTraceResult.attached_identities.length})
                </div>
                {hostTraceResult.attached_identities.length === 0 ? (
                  <div className="text-[11px] text-slate-400">
                    No IAM roles or managed identities observed on this host.
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {hostTraceResult.attached_identities.map((idItem) => (
                      <div
                        key={idItem.identity}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono text-xs font-bold text-slate-900" title={idItem.identity}>
                            🔑 {idItem.name}
                          </div>
                          <div className="truncate font-mono text-[10px] text-slate-500">
                            {idItem.identity}
                          </div>
                        </div>
                        <div className="flex items-center gap-1">
                          <span className="rounded border border-slate-200 bg-white px-1.5 py-0.5 text-[10px] text-slate-600">
                            {idItem.kind.replace(/_/g, " ")}
                          </span>
                          {idItem.is_privileged && (
                            <span className="rounded bg-rose-100 px-1.5 py-0.5 text-[10px] font-bold text-rose-800">
                              PRIVILEGED
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Credential Exposure Hits */}
              <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-2xs">
                <div className="mb-2 text-[11px] font-bold uppercase tracking-wider text-slate-500">
                  Credential Exposure Events ({hostTraceResult.credential_exposures.length})
                </div>
                {hostTraceResult.credential_exposures.length === 0 ? (
                  <div className="text-[11px] text-emerald-700">
                    ✅ Zero IMDS (`169.254.169.254`), Secrets Manager, or Key Vault credential theft hits detected.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {hostTraceResult.credential_exposures.map((exp, idx) => (
                      <div
                        key={idx}
                        className="rounded-lg border border-rose-200 bg-rose-50/40 p-2.5 text-[11px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-1.5">
                          <span className="rounded bg-rose-600 px-1.5 py-0.5 text-[9px] font-bold uppercase text-white">
                            {exp.severity} · {exp.category.replace(/_/g, " ")}
                          </span>
                          <span className="font-mono text-[10px] text-slate-500">
                            {exp.source_table}
                            {exp.timestamp_utc ? ` · ${formatTimestamp(exp.timestamp_utc) || exp.timestamp_utc}` : ""}
                          </span>
                        </div>
                        <p className="mt-1 text-slate-800">{exp.summary}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Copyable Proof KQL */}
              {hostTraceResult.prod_reachability.proof_kql && (
                <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-2xs">
                  <div className="mb-2 flex items-center justify-between gap-2">
                    <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
                      Forensic Proof KQL
                    </span>
                    <div className="flex items-center gap-1.5">
                      <CopyButton
                        content={hostTraceResult.prod_reachability.proof_kql}
                        label="📋 Copy Proof KQL"
                        className="rounded-md border border-slate-300 bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-700 hover:bg-slate-50"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          setKql(hostTraceResult.prod_reachability.proof_kql);
                          setTab("runner");
                        }}
                        className="rounded-md bg-brand px-2 py-0.5 text-[10px] font-bold text-white hover:bg-brand/90"
                      >
                        ⚡ Open in Runner
                      </button>
                    </div>
                  </div>
                  <pre className="max-h-40 overflow-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[10px] text-emerald-300">
                    <code>{hostTraceResult.prod_reachability.proof_kql}</code>
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 5: COLD ARCHIVE & _SRCH PLANNER ==================== */}
      {tab === "archive" && (
        <div className="flex-1 space-y-3 overflow-y-auto p-3.5 text-xs">
          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-2xs">
            <h3 className="font-bold text-slate-900">
              🗄️ Cold-Archive Retention &amp; Search Jobs (<code className="font-mono">_SRCH</code> / <code className="font-mono">_RST</code>)
            </h3>
            <p className="mt-0.5 text-[11px] text-slate-500">
              Archive-enabled tables: <strong>{archiveTablesQ.data?.archive_tables_count ?? 0}</strong> · Active{" "}
              <code className="font-mono">_SRCH</code> tables: <strong>{archiveTablesQ.data?.search_job_tables_count ?? 0}</strong>
            </p>
            {(archiveTablesQ.data?.search_job_tables ?? []).map((st) => (
              <div
                key={st.table_name}
                className={`mt-2 rounded-lg border px-2.5 py-2 text-[11px] ${
                  st.is_temp_stale
                    ? "border-amber-300 bg-amber-50 text-amber-900"
                    : "border-slate-200 bg-slate-50 text-slate-700"
                }`}
              >
                <strong className="font-mono">{st.table_name}</strong> — {st.recommendation}
              </div>
            ))}
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-2xs space-y-2.5">
            <div className="font-bold text-slate-900">Pre-Flight Search Job vs. Restore Cost Estimator</div>
            <div className="grid grid-cols-2 gap-2">
              <label className="block">
                <span className="text-[11px] text-slate-600">Archive Table</span>
                <input
                  value={archiveTablePick}
                  onChange={(e) => setArchiveTablePick(e.target.value)}
                  className="mt-0.5 w-full rounded border px-2 py-1 font-mono text-xs"
                />
              </label>
              <label className="block">
                <span className="text-[11px] text-slate-600">Cold Window (Days)</span>
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={archiveDaysSpan}
                  onChange={(e) => setArchiveDaysSpan(Number(e.target.value) || 30)}
                  className="mt-0.5 w-full rounded border px-2 py-1 text-xs"
                />
              </label>
            </div>
            <label className="block">
              <span className="text-[11px] text-slate-600">Selective KQL Filter</span>
              <input
                value={archiveFilter}
                onChange={(e) => setArchiveFilter(e.target.value)}
                className="mt-0.5 w-full rounded border px-2 py-1 font-mono text-xs"
              />
            </label>
            <button
              type="button"
              onClick={() => {
                void api
                  .huntPlanArchiveSearch({
                    workspace_id: workspaceId || undefined,
                    table_name: archiveTablePick,
                    archive_days_span: archiveDaysSpan,
                    search_kql_filter: archiveFilter,
                  })
                  .then(setArchivePlan);
              }}
              className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
            >
              Calculate Read-Only Dry-Run Plan
            </button>

            {archivePlan && (
              <div className="rounded-lg border border-indigo-200 bg-indigo-50/40 p-2.5 space-y-1.5 text-[11px]">
                <div>
                  Est. Scanned: <strong>{archivePlan.estimated_scanned_gb} GB</strong> · Search Job:{" "}
                  <strong className="text-emerald-700">${archivePlan.search_job_estimated_usd}</strong> vs. Restore Min:{" "}
                  <strong>${archivePlan.restore_min_day_usd}/day</strong>
                </div>
                <div className="flex items-center justify-between rounded bg-slate-900 px-2 py-1.5 font-mono text-[10px] text-emerald-300">
                  <span className="truncate">{archivePlan.az_cli_dry_run}</span>
                  <CopyButton content={archivePlan.az_cli_dry_run} label="Copy CLI" />
                </div>
                <div className="text-[10px] text-slate-500">{archivePlan.read_only_notice}</div>
              </div>
            )}
          </div>
        </div>
      )}
    </aside>
  );
}

function InlineTiResultCard({ ti }: { ti: HuntEnrichTiResponse }) {
  const verdict = (ti.overall_verdict || "unknown").toLowerCase();
  const verdictStyle =
    verdict.includes("malicious") || verdict.includes("high")
      ? "border-red-300 bg-red-100 text-red-800"
      : verdict.includes("suspicious") || verdict.includes("medium")
        ? "border-amber-300 bg-amber-100 text-amber-800"
        : verdict.includes("benign") || verdict.includes("clean") || verdict.includes("riot")
          ? "border-emerald-300 bg-emerald-100 text-emerald-800"
          : "border-gray-300 bg-gray-100 text-gray-700";

  const entries = Object.entries(ti.results || {});

  return (
    <div className="mt-2.5 rounded-xl border border-gray-200 bg-white p-2.5 text-[11px] shadow-2xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <span className="font-semibold text-gray-700">Threat Intel Verdict:</span>
          <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${verdictStyle}`}>
            {ti.overall_verdict || "unknown"}
          </span>
        </div>
        <span className="font-mono text-[10px] text-gray-400">{ti.indicator_type}</span>
      </div>

      {entries.length === 0 ? (
        <div className="mt-1.5 text-gray-500">
          No external BYO TI providers matched or configured yet (enable providers in Settings → Sentinel Workspaces &amp; TI).
        </div>
      ) : (
        <div className="mt-2 grid grid-cols-1 gap-1.5 sm:grid-cols-2">
          {entries.map(([provider, raw]) => (
            <div key={provider} className="rounded-lg border border-gray-100 bg-gray-50 p-2">
              <div className="font-semibold capitalize text-gray-800">{provider.replace(/_/g, " ")}</div>
              <pre className="mt-0.5 max-h-24 overflow-auto whitespace-pre-wrap font-mono text-[10px] text-gray-600">
                {typeof raw === "string" ? raw : JSON.stringify(raw, null, 2)}
              </pre>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
