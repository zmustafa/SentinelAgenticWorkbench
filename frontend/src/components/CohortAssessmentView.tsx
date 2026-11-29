import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type CohortAssessResponse,
  type CohortIndicatorRow,
  type SentinelWorkspace,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { formatError } from "../utils/format";
import { syncDemoClientState } from "../utils/persistedState";

const TIMEZONE_OPTIONS = [
  { value: "America/Chicago", label: "America/Chicago (CST/CDT)" },
  { value: "America/New_York", label: "America/New_York (EST/EDT)" },
  { value: "America/Denver", label: "America/Denver (MST/MDT)" },
  { value: "America/Los_Angeles", label: "America/Los_Angeles (PST/PDT)" },
  { value: "UTC", label: "UTC (Z)" },
  { value: "Europe/London", label: "Europe/London (GMT/BST)" },
  { value: "Europe/Berlin", label: "Europe/Berlin (CET/CEST)" },
  { value: "Asia/Tokyo", label: "Asia/Tokyo (JST)" },
];

const WINDOW_HOUR_OPTIONS = [12, 24, 48] as const;

const CLOUDPIVOT_SAMPLE_COHORT = [
  "alex@contoso.com",
  "arn:aws:iam::123456789012:role/ProdWorkerRole",
  "198.51.100.77",
  "prod-api-worker-02",
  "vm-jump-01",
  "10.24.8.19",
  "arn:aws:iam::123456789012:role/BackupRole",
  "192.0.2.250",
  "svc-ci-deploy@contoso.com",
  "megan@contoso.com",
  "dev-sandbox-vm-01.contoso.com",
  "qa-runner-03.contoso.com",
].join("\n");

function formatAnchorInTimezone(date: Date, timeZone: string): string {
  try {
    const parts = new Intl.DateTimeFormat("en-CA", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).formatToParts(date);
    const get = (type: string) => parts.find((p) => p.type === type)?.value ?? "00";
    const hh = get("hour") === "24" ? "00" : get("hour");
    return `${get("year")}-${get("month")}-${get("day")}T${hh}:${get("minute")}`;
  } catch {
    return date.toISOString().slice(0, 16);
  }
}

function statusBadgeMeta(status: string): {
  label: string;
  cls: string;
} {
  switch (status) {
    case "active_post_containment":
      return {
        label: "🔴 Active Post-Containment",
        cls: "border-rose-300 bg-rose-100 text-rose-900",
      };
    case "abused_in_window":
      return {
        label: "🟠 Abused in Incident Window",
        cls: "border-amber-300 bg-amber-100 text-amber-900",
      };
    case "baseline_only":
      return {
        label: "🔵 Baseline Only (Benign)",
        cls: "border-sky-300 bg-sky-100 text-sky-900",
      };
    default:
      return {
        label: "⚪ Dormant / Untouched",
        cls: "border-slate-300 bg-slate-100 text-slate-700",
      };
  }
}

function exportCohortCsv(rows: CohortIndicatorRow[], filename: string) {
  const esc = (v: unknown) => {
    const s = v === null || v === undefined ? "" : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const headers = [
    "Indicator",
    "Type",
    "Status",
    "PreT0_Baseline_Hits",
    "Incident_Window_Hits",
    "Post_Containment_Hits",
    "Prod_Crossover",
    "Environments",
    "Touched_Hosts",
    "Touched_Tables",
    "First_Seen_UTC",
    "Last_Seen_UTC",
  ];
  const lines = rows.map((r) =>
    [
      r.indicator,
      r.indicator_type,
      r.status,
      r.pre_t0_hits,
      r.window_hits,
      r.post_t0_hits,
      r.prod_crossover ? "YES" : "NO",
      r.environments.join("; "),
      r.touched_hosts.join("; "),
      r.touched_tables.join("; "),
      r.first_seen_utc ?? "",
      r.last_seen_utc ?? "",
    ]
      .map(esc)
      .join(","),
  );
  const blob = new Blob([`${headers.join(",")}\n${lines.join("\n")}`], {
    type: "text/csv;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

type StatusFilter =
  | "all"
  | "active_post_containment"
  | "abused_in_window"
  | "prod_crossover"
  | "baseline_only"
  | "dormant_untouched";

export function CohortAssessmentPanel() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();
  const canWarRoom = isAdmin || has("warroom.run") || has("chat.use");
  const canDemo = isAdmin || has("demo.manage") || has("connections.manage");

  const fileInputRef = useRef<HTMLInputElement>(null);

  const [workspaceId, setWorkspaceId] = useState<string>("");
  const [timezoneName, setTimezoneName] = useState<string>("America/Chicago");
  const [anchorTimeLocal, setAnchorTimeLocal] = useState<string>(() =>
    formatAnchorInTimezone(new Date(Date.now() - 8 * 3600_000), "America/Chicago"),
  );
  const [incidentWindowHours, setIncidentWindowHours] = useState<number>(12);
  const [baselineDays, setBaselineDays] = useState<number>(14);
  const [rawText, setRawText] = useState<string>("");

  const [uploading, setUploading] = useState<boolean>(false);
  const [uploadBanner, setUploadBanner] = useState<string>("");
  const [assessing, setAssessing] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string>("");
  const [result, setResult] = useState<CohortAssessResponse | null>(null);
  const [loadingDemo, setLoadingDemo] = useState<boolean>(false);

  // Matrix filter controls
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const workspaces: SentinelWorkspace[] = workspacesQ.data?.workspaces ?? [];

  const selectedWs = workspaces.find((w) => w.id === workspaceId) ?? null;
  const isDemoWorkspace = Boolean(selectedWs?.is_demo);

  useEffect(() => {
    if (!workspacesQ.isSuccess) return;
    if (workspaces.length === 0) {
      if (workspaceId) setWorkspaceId("");
      return;
    }
    if (!workspaceId || !workspaces.some((w) => w.id === workspaceId)) {
      const preferred =
        workspaces.find((w) => w.is_default) ??
        workspaces.find((w) => w.is_demo) ??
        workspaces[0];
      if (preferred) {
        setWorkspaceId(preferred.id);
        if (preferred.is_demo && !rawText.trim()) {
          setRawText(CLOUDPIVOT_SAMPLE_COHORT);
        }
      }
    }
  }, [rawText, workspacesQ.isSuccess, workspaceId, workspaces]);

  async function handleLoadWorkspaceIocs() {
    setErrorMsg("");
    setUploadBanner("");
    if (isDemoWorkspace) {
      handleLoadSampleCohort();
      return;
    }
    try {
      const wrRes = await api.warRoomRuns(workspaceId || undefined);
      const collected: string[] = [];
      const pushUnique = (v: string) => {
        const clean = v.trim();
        if (clean && !collected.some((x) => x.toLowerCase() === clean.toLowerCase())) {
          collected.push(clean);
        }
      };
      for (const r of wrRes.runs.slice(0, 5)) {
        const detail = await api.warRoomRun(r.id).catch(() => null);
        for (const s of r.seed_indicators ?? []) {
          if (typeof s === "string") pushUnique(s);
        }
        for (const ioc of detail?.confirmed_iocs_json ?? []) {
          if (ioc?.indicator) pushUnique(ioc.indicator);
        }
      }
      if (collected.length > 0) {
        setRawText(collected.slice(0, 50).join("\n"));
        setUploadBanner(
          `Loaded ${Math.min(50, collected.length)} corroborated indicator(s) from active War Room investigations in ${selectedWs?.display_name || "this workspace"}.`,
        );
        return;
      }
      setUploadBanner("No corroborated IOCs found yet in active War Room runs — paste UPNs, IPs, or hostnames below.");
    } catch (err) {
      setErrorMsg(formatError(err));
    }
  }

  async function handleUploadFile(file: File) {
    setUploading(true);
    setErrorMsg("");
    setUploadBanner("");
    try {
      const parsed = await api.parseCohortUpload(file);
      if (parsed.indicators.length > 0) {
        setRawText(parsed.indicators.join("\n"));
      }
      const breakdown = Object.entries(parsed.by_type)
        .map(([k, v]) => `${v} ${k}`)
        .join(", ");
      setUploadBanner(
        `Extracted ${parsed.count} deduplicated indicator(s) from "${file.name}"${breakdown ? ` (${breakdown})` : ""}.`,
      );
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  function handleLoadSampleCohort() {
    setRawText(CLOUDPIVOT_SAMPLE_COHORT);
    setTimezoneName("America/Chicago");
    setAnchorTimeLocal(
      formatAnchorInTimezone(new Date(Date.now() - 16 * 3600_000), "America/Chicago"),
    );
    setIncidentWindowHours(12);
    setBaselineDays(14);
    setUploadBanner(
      "Loaded 12 synthetic Operation CloudPivot cohort indicators (contoso.com / contoso-global-sec-ws).",
    );
    setErrorMsg("");
  }

  async function handleRunAssessment(e?: React.FormEvent) {
    e?.preventDefault();
    if (!rawText.trim()) {
      setErrorMsg("Paste at least one account, IP, hostname, or AWS IAM ARN, or upload a cohort file.");
      return;
    }
    if (!anchorTimeLocal.trim()) {
      setErrorMsg("Incident Anchor Time (T0) is required.");
      return;
    }
    setAssessing(true);
    setErrorMsg("");
    try {
      const res = await api.assessCohort({
        workspace_id: workspaceId || undefined,
        raw_text: rawText,
        anchor_time_local: anchorTimeLocal,
        timezone_name: timezoneName,
        baseline_days: baselineDays,
        incident_window_hours: incidentWindowHours,
      });
      setResult(res);
      setStatusFilter("all");
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setAssessing(false);
    }
  }

  async function handleLoadDemo() {
    setLoadingDemo(true);
    setErrorMsg("");
    try {
      const r = await api.loadDemoWorkspace();
      await syncDemoClientState(qc, "load", r.workspace_id);
      if (r.workspace_id) setWorkspaceId(r.workspace_id);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setLoadingDemo(false);
    }
  }

  const filteredRows = useMemo(() => {
    const rows = result?.rows ?? [];
    const q = searchQuery.trim().toLowerCase();
    return rows.filter((r) => {
      if (statusFilter === "prod_crossover" && !r.prod_crossover) return false;
      if (
        statusFilter !== "all" &&
        statusFilter !== "prod_crossover" &&
        r.status !== statusFilter
      ) {
        return false;
      }
      if (!q) return true;
      const hay = `${r.indicator} ${r.indicator_type} ${r.status} ${r.touched_hosts.join(" ")} ${r.environments.join(" ")} ${r.touched_tables.join(" ")}`.toLowerCase();
      return hay.includes(q);
    });
  }, [result?.rows, searchQuery, statusFilter]);

  const indicatorLineCount = useMemo(
    () =>
      rawText
        .split(/[\r\n,;]+/)
        .map((s) => s.trim())
        .filter((s) => s && !s.startsWith("#")).length,
    [rawText],
  );

  return (
    <div className="h-full overflow-y-auto bg-slate-100/80">
      <div className="mx-auto w-full max-w-[1600px] space-y-5 p-5 lg:p-6">
        {/* Header & Input Panel */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-2xs">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-indigo-200 bg-indigo-50 text-xl">
                🧮
              </span>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-lg font-bold text-slate-900">
                    Bulk Compromised-Cohort Blast-Radius Assessment
                  </h1>
                  <span className="rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-indigo-800">
                    Pre-T0 Baseline vs. Incident Window vs. Post-Containment
                  </span>
                </div>
                <p className="mt-0.5 text-xs text-slate-500">
                  Evaluate 10–100 potentially exposed accounts, IPv4/IPv6 addresses, hostnames, or AWS IAM ARNs in one batched Sentinel sweep anchored to exact incident time <code className="rounded bg-slate-100 px-1 font-mono">T0</code>.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={fileInputRef}
                type="file"
                accept=".xlsx,.csv,.tsv,.txt,.log"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void handleUploadFile(f);
                }}
              />
              <button
                type="button"
                disabled={uploading}
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:opacity-50"
              >
                <span aria-hidden>📂</span>
                <span>{uploading ? "Parsing File…" : "Upload .xlsx / .csv / .txt"}</span>
              </button>

              <button
                type="button"
                onClick={() => void handleLoadWorkspaceIocs()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-violet-200 bg-violet-50 px-3.5 py-2 text-xs font-semibold text-violet-800 transition hover:bg-violet-100"
              >
                <span aria-hidden>{isDemoWorkspace ? "🎬" : "📥"}</span>
                <span>
                  {isDemoWorkspace ? "Load CloudPivot Sample Cohort" : "Load Active Investigation IOCs"}
                </span>
              </button>

              {workspaces.length === 0 && canDemo && (
                <button
                  type="button"
                  onClick={() => void handleLoadDemo()}
                  disabled={loadingDemo}
                  className="rounded-xl border border-emerald-300 bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-800 hover:bg-emerald-100 disabled:opacity-50"
                >
                  {loadingDemo ? "Loading…" : "Connect Demo Workspace"}
                </button>
              )}
            </div>
          </div>

          <form onSubmit={(e) => void handleRunAssessment(e)} className="mt-4 grid gap-4 lg:grid-cols-12">
            {/* Multi-line Cohort Paste Box */}
            <div className="lg:col-span-7">
              <div className="mb-1 flex items-center justify-between text-xs">
                <label htmlFor="cohort-paste-box" className="font-semibold text-slate-700">
                  Cohort Indicators (UPNs, Short Usernames, IPv4/IPv6, Hostnames, AWS IAM ARNs)
                </label>
                <span className="font-mono text-[11px] text-slate-500">
                  ~{Math.min(100, indicatorLineCount)} / 100 max
                </span>
              </div>
              <textarea
                id="cohort-paste-box"
                rows={7}
                value={rawText}
                onChange={(e) => setRawText(e.target.value)}
                spellCheck={false}
                placeholder={`alex@contoso.com\narn:aws:iam::123456789012:role/ProdWorkerRole\n198.51.100.77\nprod-api-worker-02\nvm-jump-01`}
                className="w-full rounded-xl border border-slate-300 bg-slate-950 px-3.5 py-2.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-brand focus:outline-hidden"
              />
            </div>

            {/* Anchor Time T0, Timezone, Window & Workspace Controls */}
            <div className="flex flex-col justify-between space-y-3 rounded-xl border border-slate-200 bg-slate-50/70 p-4 lg:col-span-5">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <label htmlFor="cohort-ws-select" className="mb-1 block text-xs font-semibold text-slate-700">
                    Target Sentinel Workspace
                  </label>
                  <select
                    id="cohort-ws-select"
                    value={workspaceId}
                    onChange={(e) => setWorkspaceId(e.target.value)}
                    className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-900 focus:border-brand focus:outline-hidden"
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

                <div>
                  <label htmlFor="cohort-t0-input" className="mb-1 block text-xs font-semibold text-slate-700">
                    Incident Anchor Time (<code className="font-mono">T0</code>)
                  </label>
                  <input
                    id="cohort-t0-input"
                    type="datetime-local"
                    value={anchorTimeLocal}
                    onChange={(e) => setAnchorTimeLocal(e.target.value)}
                    className="w-full rounded-xl border border-slate-300 bg-white px-2.5 py-2 font-mono text-xs text-slate-900 focus:border-brand focus:outline-hidden"
                  />
                </div>

                <div>
                  <label htmlFor="cohort-tz-select" className="mb-1 block text-xs font-semibold text-slate-700">
                    IANA Timezone
                  </label>
                  <select
                    id="cohort-tz-select"
                    value={timezoneName}
                    onChange={(e) => setTimezoneName(e.target.value)}
                    className="w-full rounded-xl border border-slate-300 bg-white px-2.5 py-2 text-xs font-medium text-slate-900 focus:border-brand focus:outline-hidden"
                  >
                    {TIMEZONE_OPTIONS.map((tz) => (
                      <option key={tz.value} value={tz.value}>
                        {tz.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <span className="mb-1 block text-xs font-semibold text-slate-700">
                    Incident Window Hours
                  </span>
                  <div className="flex gap-1.5">
                    {WINDOW_HOUR_OPTIONS.map((hrs) => (
                      <button
                        key={hrs}
                        type="button"
                        onClick={() => setIncidentWindowHours(hrs)}
                        className={`flex-1 rounded-lg border py-1.5 text-xs font-bold transition ${
                          incidentWindowHours === hrs
                            ? "border-slate-900 bg-slate-900 text-white"
                            : "border-slate-300 bg-white text-slate-700 hover:bg-slate-100"
                        }`}
                      >
                        {hrs}h
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <label htmlFor="cohort-baseline-days" className="mb-1 block text-xs font-semibold text-slate-700">
                    Pre-T0 Baseline Lookback
                  </label>
                  <select
                    id="cohort-baseline-days"
                    value={baselineDays}
                    onChange={(e) => setBaselineDays(Number(e.target.value))}
                    className="w-full rounded-xl border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900"
                  >
                    <option value={7}>7 days pre-T0</option>
                    <option value={14}>14 days pre-T0</option>
                    <option value={30}>30 days pre-T0</option>
                  </select>
                </div>
              </div>

              <button
                type="submit"
                disabled={assessing}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-linear-to-r from-brand to-indigo-600 px-4 py-2.5 text-xs font-bold text-white shadow-sm transition hover:opacity-95 disabled:opacity-50"
              >
                {assessing ? (
                  <>
                    <span className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-white/30 border-t-white" />
                    <span>Running Cohort Blast-Radius Matrix…</span>
                  </>
                ) : (
                  <>
                    <span aria-hidden>🔍</span>
                    <span>Run Cohort Blast-Radius Matrix</span>
                  </>
                )}
              </button>
            </div>
          </form>

          {uploadBanner && (
            <div className="mt-3 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-xs text-emerald-900">
              ✓ {uploadBanner}
            </div>
          )}

          {errorMsg && (
            <div className="mt-3 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2 text-xs text-rose-700">
              ⚠ {errorMsg}
            </div>
          )}
        </section>

        {/* Output Panel */}
        {result && (
          <>
            {/* 6 Summary KPI Cards */}
            <section className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
              {[
                {
                  id: "all" as StatusFilter,
                  label: "Total Assessed",
                  value: result.summary.total_assessed,
                  cls: "border-slate-200 bg-white text-slate-900",
                },
                {
                  id: "active_post_containment" as StatusFilter,
                  label: "🔴 Active Post-Containment",
                  value: result.summary.active_post_containment,
                  cls: "border-rose-200 bg-rose-50/70 text-rose-900",
                },
                {
                  id: "abused_in_window" as StatusFilter,
                  label: "🟠 Abused in Incident Window",
                  value: result.summary.abused_in_window,
                  cls: "border-amber-200 bg-amber-50/70 text-amber-900",
                },
                {
                  id: "prod_crossover" as StatusFilter,
                  label: "🚨 Non-Prod → Prod Crossover",
                  value: result.summary.prod_crossover_count,
                  cls: "border-fuchsia-300 bg-fuchsia-50/70 text-fuchsia-950",
                },
                {
                  id: "baseline_only" as StatusFilter,
                  label: "🔵 Baseline Only (Benign)",
                  value: result.summary.baseline_only,
                  cls: "border-sky-200 bg-sky-50/70 text-sky-900",
                },
                {
                  id: "dormant_untouched" as StatusFilter,
                  label: "⚪ Dormant / Untouched",
                  value: result.summary.dormant_untouched,
                  cls: "border-slate-200 bg-slate-50 text-slate-700",
                },
              ].map((kpi) => {
                const active = statusFilter === kpi.id;
                return (
                  <button
                    key={kpi.id}
                    type="button"
                    onClick={() => setStatusFilter(kpi.id)}
                    className={`rounded-2xl border p-3.5 text-left transition ${kpi.cls} ${
                      active ? "ring-2 ring-brand shadow-sm" : "hover:shadow-2xs"
                    }`}
                  >
                    <div className="font-mono text-2xl font-extrabold">{kpi.value}</div>
                    <div className="mt-1 text-[11px] font-semibold leading-snug">{kpi.label}</div>
                  </button>
                );
              })}
            </section>

            {/* Matrix Toolbar + Table */}
            <section className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xs">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 px-5 py-3.5">
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs font-bold text-slate-800">
                    <span>Cohort Blast-Radius Matrix ({filteredRows.length} of {result.rows.length})</span>
                    <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-600">
                      T0 UTC: {result.t0_utc} → Containment End: {result.window_end_utc}
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter indicator, host, env, or table…"
                    className="w-60 rounded-xl border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs focus:border-brand focus:bg-white focus:outline-hidden"
                  />
                  {statusFilter !== "all" && (
                    <button
                      type="button"
                      onClick={() => setStatusFilter("all")}
                      className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-100"
                    >
                      Clear Filter
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() =>
                      exportCohortCsv(
                        filteredRows,
                        `saw-cohort-matrix-${new Date().toISOString().slice(0, 10)}.csv`,
                      )
                    }
                    className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                  >
                    <span>⬇ Export CSV</span>
                  </button>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                    <tr>
                      <th className="px-3.5 py-2.5">Indicator</th>
                      <th className="px-2.5 py-2.5">Type</th>
                      <th className="px-3 py-2.5">Status Badge</th>
                      <th className="px-2.5 py-2.5 text-right">Pre-T0 Baseline</th>
                      <th className="px-2.5 py-2.5 text-right">Incident Window</th>
                      <th className="px-2.5 py-2.5 text-right">Post-Containment</th>
                      <th className="px-3 py-2.5">Touched Hosts</th>
                      <th className="px-3 py-2.5">Environments / Crossover</th>
                      <th className="px-3.5 py-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredRows.length === 0 ? (
                      <tr>
                        <td colSpan={9} className="px-4 py-8 text-center text-xs text-slate-400">
                          No cohort rows match the current filter.
                        </td>
                      </tr>
                    ) : (
                      filteredRows.map((row) => {
                        const badge = statusBadgeMeta(row.status);
                        return (
                          <tr
                            key={row.indicator}
                            className="border-t border-slate-100 hover:bg-slate-50/70"
                          >
                            <td className="max-w-[240px] px-3.5 py-2.5">
                              <div className="truncate font-mono font-bold text-slate-900" title={row.indicator}>
                                {row.indicator}
                              </div>
                              {row.touched_tables.length > 0 && (
                                <div className="mt-0.5 truncate font-mono text-[10px] text-slate-400">
                                  {row.touched_tables.join(" · ")}
                                </div>
                              )}
                            </td>

                            <td className="px-2.5 py-2.5">
                              <span className="rounded-md border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-slate-700">
                                {row.indicator_type}
                              </span>
                            </td>

                            <td className="whitespace-nowrap px-3 py-2.5">
                              <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${badge.cls}`}>
                                {badge.label}
                              </span>
                            </td>

                            <td className="px-2.5 py-2.5 text-right font-mono text-slate-600">
                              {row.pre_t0_hits.toLocaleString()}
                            </td>

                            <td
                              className={`px-2.5 py-2.5 text-right font-mono font-bold ${
                                row.window_hits > 0 ? "text-amber-700" : "text-slate-400"
                              }`}
                            >
                              {row.window_hits.toLocaleString()}
                            </td>

                            <td
                              className={`px-2.5 py-2.5 text-right font-mono font-extrabold ${
                                row.post_t0_hits > 0 ? "text-rose-700" : "text-slate-400"
                              }`}
                            >
                              {row.post_t0_hits.toLocaleString()}
                            </td>

                            <td className="max-w-[200px] px-3 py-2.5">
                              {row.touched_hosts.length === 0 ? (
                                <span className="text-slate-300">—</span>
                              ) : (
                                <div className="flex flex-wrap gap-1">
                                  {row.touched_hosts.slice(0, 3).map((h) => (
                                    <span
                                      key={h}
                                      className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                                    >
                                      {h}
                                    </span>
                                  ))}
                                  {row.touched_hosts.length > 3 && (
                                    <span className="text-[10px] text-slate-400">
                                      +{row.touched_hosts.length - 3}
                                    </span>
                                  )}
                                </div>
                              )}
                            </td>

                            <td className="px-3 py-2.5">
                              <div className="flex flex-wrap items-center gap-1">
                                {row.prod_crossover && (
                                  <span className="rounded-full border border-rose-300 bg-rose-600 px-2 py-0.5 text-[10px] font-extrabold uppercase text-white shadow-2xs">
                                    🚨 PROD CROSSOVER
                                  </span>
                                )}
                                {row.environments.map((env) => (
                                  <span
                                    key={env}
                                    className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                                      env.toLowerCase() === "prod"
                                        ? "border-rose-200 bg-rose-50 text-rose-800"
                                        : "border-slate-200 bg-slate-100 text-slate-600"
                                    }`}
                                  >
                                    {env}
                                  </span>
                                ))}
                                {row.environments.length === 0 && !row.prod_crossover && (
                                  <span className="text-slate-300">—</span>
                                )}
                              </div>
                            </td>

                            <td className="whitespace-nowrap px-3.5 py-2.5 text-right">
                              <div className="inline-flex items-center gap-1.5">
                                <CopyButton
                                  content={row.proof_kql}
                                  label="Copy Proof KQL"
                                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50"
                                />
                                {canWarRoom && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      navigate(
                                        `/warroom?seed=${encodeURIComponent(
                                          `Investigate cohort ${row.indicator_type} ${row.indicator} (status=${row.status}, window_hits=${row.window_hits}, post_t0_hits=${row.post_t0_hits}) across Sentinel, CloudTrail, VPC Flow & Entra ID`,
                                        )}${result.workspace_id ? `&workspace=${encodeURIComponent(result.workspace_id)}` : ""}`,
                                      )
                                    }
                                    className="rounded-lg border border-violet-300 bg-violet-50 px-2.5 py-1 text-[11px] font-semibold text-violet-800 hover:bg-violet-100"
                                  >
                                    🕵️ Pivot in War Room
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}
      </div>
    </div>
  );
}
