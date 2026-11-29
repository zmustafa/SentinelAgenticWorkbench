import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  api,
  type CaseFile,
  type CaseHubBundle,
  type CaseIocEntry,
  type CaseListResp,
  type CaseStatus,
  type CaseTimelineEvent,
  type CaseVerdict,
  type SoarActionItem,
} from "../api";
import { downloadBlob } from "../api/http";
import { formatError } from "../utils/format";
import { Skeleton } from "../utils/perf";
import { useAuth } from "./AuthContext";
import { useConfirm } from "./ConfirmDialog";
import { CopyButton } from "./CopyButton";
import {
  GlobalQueryVaultPanel,
  IncidentFilesVaultTab,
  IncidentHuntChatsTab,
  IncidentQueryPlaybookTab,
} from "./IncidentHubTabs";

// ---------------------------------------------------------------- status / severity / verdict styling
const STATUS_ORDER: CaseStatus[] = [
  "open", "investigating", "remediating", "verifying", "resolved", "closed",
];
const STATUS_META: Record<CaseStatus, { label: string; chip: string; dot: string }> = {
  open: { label: "Open", chip: "bg-red-50 text-red-700 border-red-200", dot: "bg-red-500" },
  investigating: { label: "Investigating", chip: "bg-amber-50 text-amber-700 border-amber-200", dot: "bg-amber-500" },
  remediating: { label: "Remediating", chip: "bg-blue-50 text-blue-700 border-blue-200", dot: "bg-blue-500" },
  verifying: { label: "Verifying", chip: "bg-violet-50 text-violet-700 border-violet-200", dot: "bg-violet-500" },
  resolved: { label: "Resolved", chip: "bg-green-50 text-green-700 border-green-200", dot: "bg-green-500" },
  closed: { label: "Closed", chip: "bg-gray-100 text-gray-500 border-gray-200", dot: "bg-gray-400" },
};
const SEV_META: Record<string, { label: string; tone: string; pill: string }> = {
  critical: { label: "Critical", tone: "text-rose-700", pill: "border-rose-200 bg-rose-50 text-rose-700" },
  high: { label: "High", tone: "text-red-600", pill: "border-red-200 bg-red-50 text-red-700" },
  error: { label: "High / Error", tone: "text-orange-600", pill: "border-orange-200 bg-orange-50 text-orange-700" },
  medium: { label: "Medium", tone: "text-amber-600", pill: "border-amber-200 bg-amber-50 text-amber-800" },
  warning: { label: "Warning", tone: "text-amber-600", pill: "border-amber-200 bg-amber-50 text-amber-800" },
  low: { label: "Low", tone: "text-sky-600", pill: "border-sky-200 bg-sky-50 text-sky-700" },
  info: { label: "Info", tone: "text-gray-500", pill: "border-gray-200 bg-gray-100 text-gray-600" },
};
const VERDICT_ORDER: CaseVerdict[] = [
  "true_positive",
  "benign_positive",
  "false_positive",
  "undetermined",
];
const VERDICT_META: Record<CaseVerdict, { label: string; icon: string; chip: string; activeChip: string }> = {
  true_positive: {
    label: "True Positive",
    icon: "🚨",
    chip: "border-rose-200 bg-rose-50 text-rose-800",
    activeChip: "border-rose-600 bg-rose-600 text-white shadow-2xs",
  },
  benign_positive: {
    label: "Benign Positive",
    icon: "🛡️",
    chip: "border-sky-200 bg-sky-50 text-sky-800",
    activeChip: "border-sky-600 bg-sky-600 text-white shadow-2xs",
  },
  false_positive: {
    label: "False Positive",
    icon: "✅",
    chip: "border-emerald-200 bg-emerald-50 text-emerald-800",
    activeChip: "border-emerald-600 bg-emerald-600 text-white shadow-2xs",
  },
  undetermined: {
    label: "Undetermined",
    icon: "⏳",
    chip: "border-slate-200 bg-slate-100 text-slate-700",
    activeChip: "border-slate-800 bg-slate-800 text-white shadow-2xs",
  },
};
const EVENT_META: Record<string, { icon: string; tone: string }> = {
  opened: { icon: "🟢", tone: "text-green-700" },
  status: { icon: "🔄", tone: "text-gray-600" },
  verdict: { icon: "⚖️", tone: "text-indigo-700" },
  note: { icon: "📝", tone: "text-gray-700" },
  attach: { icon: "📎", tone: "text-blue-600" },
  investigation: { icon: "🔬", tone: "text-violet-600" },
  handoff: { icon: "🤝", tone: "text-blue-600" },
  sentinel_sync: { icon: "🛡️", tone: "text-amber-800" },
  export: { icon: "📦", tone: "text-emerald-700" },
  query: { icon: "📜", tone: "text-indigo-700" },
  file: { icon: "📎", tone: "text-sky-700" },
  assigned: { icon: "👤", tone: "text-gray-600" },
  resolved: { icon: "✅", tone: "text-green-700" },
  reopened: { icon: "↩️", tone: "text-amber-700" },
};

function fmt(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString();
}
function rel(ts: string): string {
  const d = new Date(ts).getTime();
  if (Number.isNaN(d)) return "";
  const s = Math.round((Date.now() - d) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function normalizeVerdict(v: string | null | undefined): CaseVerdict {
  const norm = (v || "").toLowerCase().replace(/[\s-]+/g, "_");
  if (norm === "true_positive" || norm === "benign_positive" || norm === "false_positive") {
    return norm;
  }
  return "undetermined";
}

type NormalizedCaseIoc = {
  type: string;
  value: string;
  defanged: string;
  verdict?: string;
  notes?: string;
};

function defangIndicator(val: string): string {
  if (/^\d{1,3}(\.\d{1,3}){3}/.test(val)) {
    return val.replace(/\.(\d+)$/, "[.]$1");
  }
  if (/^https?:\/\//i.test(val)) {
    return val.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
  }
  if (val.includes(".") && !val.includes("@") && !val.startsWith("arn:")) {
    return val.replace(/\./g, "[.]");
  }
  return val;
}

function inferIocType(val: string): string {
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(val)) return "ipv4";
  if (/^[a-f0-9]{64}$/i.test(val)) return "sha256";
  if (val.includes("@")) return "upn";
  if (val.startsWith("arn:aws:")) return "aws-arn";
  if (/^https?:\/\//i.test(val)) return "url";
  if (val.includes(".")) return "domain";
  return "indicator";
}

function normalizeIocEntry(raw: string | CaseIocEntry): NormalizedCaseIoc | null {
  if (typeof raw === "string") {
    const val = raw.trim();
    if (!val) return null;
    return {
      type: inferIocType(val),
      value: val,
      defanged: defangIndicator(val),
    };
  }
  if (!raw || typeof raw !== "object") return null;
  const val = String(raw.value ?? raw.indicator ?? "").trim();
  if (!val) return null;
  const type = String(raw.type ?? raw.kind ?? inferIocType(val));
  return {
    type,
    value: val,
    defanged: raw.defanged ? String(raw.defanged) : defangIndicator(val),
    verdict: raw.verdict ? String(raw.verdict) : undefined,
    notes: raw.notes || raw.description ? String(raw.notes ?? raw.description) : undefined,
  };
}

function StatusChip({ status }: { status: CaseStatus }) {
  const m = STATUS_META[status] ?? STATUS_META.open;
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ${m.chip}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${m.dot}`} />
      {m.label}
    </span>
  );
}

function VerdictBadge({ verdict }: { verdict: string | null | undefined }) {
  const v = normalizeVerdict(verdict);
  const m = VERDICT_META[v];
  return (
    <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ${m.chip}`}>
      <span>{m.icon}</span>
      <span>{m.label}</span>
    </span>
  );
}

function Stat({ label, value, tone }: { label: string; value: string | number; tone?: string }) {
  return (
    <div className="rounded-lg border bg-white px-3 py-2">
      <div className={`text-xl font-semibold ${tone ?? "text-gray-900"}`}>{value}</div>
      <div className="truncate text-[11px] text-gray-500">{label}</div>
    </div>
  );
}

// ================================================================ list view
function CaseList() {
  const nav = useNavigate();
  const qc = useQueryClient();
  const { has } = useAuth();
  const canWrite = has("cases.write");

  const [listMode, setListMode] = useState<"workspaces" | "vault">("workspaces");
  const [openOnly, setOpenOnly] = useState(true);
  const [showNew, setShowNew] = useState(false);
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [severity, setSeverity] = useState("high");
  const [workspaceId, setWorkspaceId] = useState("");
  const [incidentNum, setIncidentNum] = useState("");

  const q = useQuery<CaseListResp>({
    queryKey: ["cases", { openOnly }],
    queryFn: () => api.cases({ openOnly }),
    staleTime: 15_000,
  });

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const workspaces = workspacesQ.data?.workspaces ?? [];

  const create = useMutation({
    mutationFn: () => {
      const selectedWs = workspaces.find((w) => w.id === workspaceId);
      const parsedInc = incidentNum.trim() ? Number.parseInt(incidentNum.trim().replace(/^#/, ""), 10) : undefined;
      return api.createCase({
        title: title.trim(),
        summary: summary.trim() || undefined,
        severity,
        workspace_id: workspaceId || null,
        workspace_name: selectedWs?.display_name || selectedWs?.workspace_name || null,
        sentinel_incident_number: parsedInc && Number.isFinite(parsedInc) ? parsedInc : null,
      });
    },
    onSuccess: (c) => {
      setTitle("");
      setSummary("");
      setIncidentNum("");
      setShowNew(false);
      void qc.invalidateQueries({ queryKey: ["cases"] });
      nav(`/cases/${c.id}`);
    },
  });

  const data = q.data;
  const cases = data?.cases ?? [];
  const linkedIncCount = cases.filter((c) => c.sentinel_incident_number != null).length;
  const tpCount = cases.filter((c) => normalizeVerdict(c.verdict) === "true_positive").length;

  return (
    <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
      <div className="border-b bg-white px-5 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
            <h1 className="flex items-center gap-2 text-lg font-semibold text-gray-900">
              <span>🗂️</span> Incident Workspaces
            </h1>
            <p className="mt-0.5 max-w-3xl text-[13px] text-gray-500">
              Unified SOC collaboration hub uniting multi-analyst Hunt Chats, saved KQL &amp; multi-cloud Query Playbooks, SHA-256 forensic file/screenshot uploads, and portable Incident Evidence Bundles.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <div className="inline-flex rounded-lg border border-gray-200 bg-gray-100 p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setListMode("workspaces")}
                className={`rounded-md px-3 py-1 font-semibold transition ${
                  listMode === "workspaces" ? "bg-white text-gray-900 shadow-2xs" : "text-gray-600 hover:text-gray-900"
                }`}
              >
                🗂️ Workspaces
              </button>
              <button
                type="button"
                onClick={() => setListMode("vault")}
                className={`rounded-md px-3 py-1 font-semibold transition ${
                  listMode === "vault" ? "bg-white text-indigo-800 shadow-2xs" : "text-gray-600 hover:text-gray-900"
                }`}
              >
                🔎 Global Query Vault
              </button>
            </div>
            {listMode === "workspaces" && (
              <>
                <label className="flex items-center gap-1.5 text-[12px] text-gray-600">
                  <input
                    type="checkbox"
                    checked={openOnly}
                    onChange={(e) => setOpenOnly(e.target.checked)}
                    className="h-3.5 w-3.5 rounded-sm border-gray-300"
                  />
                  Open only
                </label>
                {canWrite && (
                  <button
                    type="button"
                    onClick={() => setShowNew((v) => !v)}
                    className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-1.5 text-[13px] font-medium text-blue-700 hover:bg-blue-100"
                  >
                    + New Incident Workspace
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void q.refetch()}
                  disabled={q.isFetching}
                  className="rounded-lg border bg-white px-3 py-1.5 text-[13px] font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50"
                >
                  {q.isFetching ? "Loading…" : "Refresh"}
                </button>
              </>
            )}
          </div>
        </div>

        {showNew && (
          <div className="mt-3 grid gap-2 rounded-lg border bg-gray-50 p-3 sm:grid-cols-12">
            <div className="sm:col-span-5">
              <label className="mb-0.5 block text-[11px] font-medium text-gray-600">Title</label>
              <input
                autoFocus
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter" && title.trim()) create.mutate(); }}
                placeholder="e.g. Incident #4821 — Operation CloudPivot STS & Entra Replay"
                className="w-full rounded-lg border bg-white px-3 py-1.5 text-xs"
              />
            </div>
            <div className="sm:col-span-3">
              <label className="mb-0.5 block text-[11px] font-medium text-gray-600">Sentinel Workspace</label>
              <select
                value={workspaceId}
                onChange={(e) => setWorkspaceId(e.target.value)}
                className="w-full rounded-lg border bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">— Optional workspace —</option>
                {workspaces.map((w) => (
                  <option key={w.id} value={w.id}>{w.display_name || w.workspace_name}</option>
                ))}
              </select>
            </div>
            <div className="sm:col-span-2">
              <label className="mb-0.5 block text-[11px] font-medium text-gray-600">Incident #</label>
              <input
                value={incidentNum}
                onChange={(e) => setIncidentNum(e.target.value)}
                placeholder="e.g. 4821"
                className="w-full rounded-lg border bg-white px-2.5 py-1.5 font-mono text-xs"
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-0.5 block text-[11px] font-medium text-gray-600">Severity</label>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
                className="w-full rounded-lg border bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>
            <div className="sm:col-span-10">
              <input
                value={summary}
                onChange={(e) => setSummary(e.target.value)}
                placeholder="Executive summary / initial scope (optional)…"
                className="w-full rounded-lg border bg-white px-3 py-1.5 text-xs"
              />
            </div>
            <div className="flex items-end justify-end sm:col-span-2">
              <button
                type="button"
                onClick={() => create.mutate()}
                disabled={!title.trim() || create.isPending}
                className="w-full rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand/90 disabled:opacity-50"
              >
                {create.isPending ? "Opening…" : "Open Case"}
              </button>
            </div>
          </div>
        )}
      </div>

      <div className="min-h-0 flex-1 overflow-auto bg-gray-50 p-5">
        {listMode === "vault" ? (
          <GlobalQueryVaultPanel />
        ) : q.isLoading ? (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-14 w-full" />)}
            </div>
            <Skeleton className="h-64 w-full" />
          </div>
        ) : q.isError ? (
          <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">
            Couldn&apos;t load case files. You may not have the{" "}
            <code className="rounded-sm bg-red-100 px-1">cases.read</code> permission.
            <button type="button" onClick={() => void q.refetch()} className="ml-2 underline">Retry</button>
          </div>
        ) : !data || cases.length === 0 ? (
          <div className="rounded-lg border bg-white p-8 text-center text-sm text-gray-500">
            {openOnly ? "No open cases. " : "No cases yet. "}
            Open one above, or promote a Sentinel incident from the{" "}
            <Link to="/incidents" className="font-medium text-brand hover:underline">
              Incidents Cockpit
            </Link>{" "}
            or War Room.
          </div>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <Stat label="Total Cases" value={data.summary.total} />
              <Stat label="Open / Active" value={data.summary.open} tone={data.summary.open ? "text-red-700" : "text-green-700"} />
              <Stat label="Linked Sentinel Incidents" value={linkedIncCount} tone="text-indigo-700" />
              <Stat label="Confirmed True Positives" value={tpCount} tone={tpCount > 0 ? "text-rose-700" : "text-gray-900"} />
            </div>

            <div className="overflow-hidden rounded-lg border bg-white">
              <table className="w-full border-collapse text-sm">
                <thead>
                  <tr className="bg-gray-50 text-left text-[12px] text-gray-600">
                    <th className="px-3 py-2 font-medium">Incident Workspace</th>
                    <th className="px-3 py-2 font-medium">Sentinel Incident</th>
                    <th className="px-3 py-2 font-medium">Collaboration Hub</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium">Verdict</th>
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium">MITRE / IOCs</th>
                    <th className="px-3 py-2 font-medium">Assignee</th>
                    <th className="px-3 py-2 text-right font-medium">Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {cases.map((c) => {
                    const tacticsCount = (c.mitre_tactics_json?.length ?? 0) + (c.mitre_techniques_json?.length ?? 0);
                    const iocCount = c.iocs_json?.length ?? 0;
                    return (
                      <tr
                        key={c.id}
                        onClick={() => nav(`/cases/${c.id}`)}
                        className="cursor-pointer border-t hover:bg-blue-50/40"
                      >
                        <td className="max-w-[320px] px-3 py-2.5">
                          <div className="truncate font-medium text-gray-900">{c.title}</div>
                          {c.summary && (
                            <div className="truncate text-[11px] text-gray-500">
                              {c.summary.replace(/\*\*([^*]+)\*\*/g, "$1").replace(/`([^`]+)`/g, "$1").replace(/^#+\s+/gm, "")}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-xs">
                          {c.sentinel_incident_number != null ? (
                            <span className="inline-flex items-center gap-1 rounded-md border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-indigo-800">
                              🚨 #{c.sentinel_incident_number}
                            </span>
                          ) : (
                            <span className="text-[11px] text-gray-400">{c.workspace_name || c.workload_name || "—"}</span>
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-[11px]">
                          <div className="flex flex-wrap items-center gap-1">
                            <span className="rounded-sm border border-gray-200 bg-gray-50 px-1.5 py-0.5 font-mono text-[10px] text-gray-700" title="Linked Hunt Chats">
                              💬 {c.chat_count ?? (c.investigation_chat_id ? 1 : 0)}
                            </span>
                            <span className="rounded-sm border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-800" title="Saved Playbook Queries">
                              📜 {c.query_count ?? 0}
                            </span>
                            <span className="rounded-sm border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] text-sky-800" title="Uploaded Forensic Files & Screenshots">
                              📎 {c.file_count ?? 0}
                            </span>
                          </div>
                        </td>
                        <td className="px-3 py-2.5"><StatusChip status={c.status} /></td>
                        <td className="px-3 py-2.5"><VerdictBadge verdict={c.verdict} /></td>
                        <td className={`px-3 py-2.5 text-[12px] font-medium ${SEV_META[c.severity]?.tone ?? "text-gray-600"}`}>
                          {SEV_META[c.severity]?.label ?? c.severity}
                        </td>
                        <td className="px-3 py-2.5 text-[11px] text-gray-600">
                          {tacticsCount > 0 || iocCount > 0 ? (
                            <div className="flex flex-wrap gap-1">
                              {tacticsCount > 0 && (
                                <span className="rounded-sm bg-indigo-50 px-1.5 py-0.5 text-[10px] font-medium text-indigo-700">
                                  {tacticsCount} ATT&amp;CK
                                </span>
                              )}
                              {iocCount > 0 && (
                                <span className="rounded-sm bg-rose-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-rose-700">
                                  {iocCount} IOC{iocCount === 1 ? "" : "s"}
                                </span>
                              )}
                            </div>
                          ) : (
                            <span className="text-gray-400">—</span>
                          )}
                        </td>
                        <td className="max-w-[140px] truncate px-3 py-2.5 text-[12px] text-gray-600">
                          {c.assignee || "—"}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 text-right text-[11px] text-gray-400" title={fmt(c.updated_at)}>
                          {rel(c.updated_at)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

type WorkspaceTab = "overview" | "chats" | "queries" | "files" | "iocs" | "soar";

// ================================================================ detail view
function CaseDetailView({ caseId }: { caseId: string }) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const { has } = useAuth();
  const canWrite = has("cases.write");
  const canChat = has("chat.use");

  const [activeTab, setActiveTab] = useState<WorkspaceTab>("overview");
  const [note, setNote] = useState("");
  const [newMitreTag, setNewMitreTag] = useState("");
  const [newIocInput, setNewIocInput] = useState("");
  const [exportBanner, setExportBanner] = useState<{
    text: string;
    ok: boolean;
    soarAction?: SoarActionItem;
  } | null>(null);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [htmlBusy, setHtmlBusy] = useState(false);
  const [docxBusy, setDocxBusy] = useState(false);
  const [stixBusy, setStixBusy] = useState(false);
  const [bundleBusy, setBundleBusy] = useState(false);
  const [exportPopoverOpen, setExportPopoverOpen] = useState(false);
  const [exportIncludePrompts, setExportIncludePrompts] = useState(true);
  const [exportTimezone, setExportTimezone] = useState("America/Chicago");

  const q = useQuery<CaseHubBundle>({
    queryKey: ["case-hub", caseId],
    queryFn: () => api.getCaseHub(caseId),
    staleTime: 10_000,
  });

  const caseSoarQ = useQuery({
    queryKey: ["soarActions", "case", caseId],
    queryFn: () => api.responseActions({ case_id: caseId }),
    staleTime: 20_000,
    retry: false,
  });

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ["case-hub", caseId] });
    void qc.invalidateQueries({ queryKey: ["case", caseId] });
    void qc.invalidateQueries({ queryKey: ["cases"] });
  };

  const updateCaseMut = useMutation({
    mutationFn: (patch: Parameters<typeof api.updateCase>[1]) => api.updateCase(caseId, patch),
    onSuccess: invalidate,
    onError: (err) => setExportBanner({ text: `Update failed: ${formatError(err)}`, ok: false }),
  });

  const syncSentinelMut = useMutation({
    mutationFn: () => api.syncCaseSentinel(caseId),
    onSuccess: (res) => {
      setExportBanner({
        text: `Sentinel Incident writeback staged (${res.soar_action?.status || "proposed"}) — review or execute in SOAR Approvals.`,
        ok: true,
        soarAction: res.soar_action,
      });
      invalidate();
      void qc.invalidateQueries({ queryKey: ["soarActions"] });
    },
    onError: (err) => {
      setExportBanner({ text: `Sentinel writeback failed: ${formatError(err)}`, ok: false });
    },
  });

  const addNote = useMutation({
    mutationFn: () => api.addCaseNote(caseId, note.trim()),
    onSuccess: () => {
      setNote("");
      invalidate();
    },
  });

  const del = useMutation({
    mutationFn: () => api.deleteCase(caseId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["cases"] });
      nav("/cases");
    },
  });

  async function handleExportPdf(c: CaseFile) {
    setPdfBusy(true);
    setExportBanner(null);
    try {
      const blob = await api.exportCasePdf(caseId);
      const incPart = c.sentinel_incident_number != null ? `inc-${c.sentinel_incident_number}-` : "";
      const filename = `saw-executive-case-${incPart}${caseId.slice(0, 8)}.pdf`;
      downloadBlob(blob, filename);
      setExportBanner({ text: `Downloaded Bookmarked Executive PDF (${filename}).`, ok: true });
      setExportPopoverOpen(false);
    } catch (err) {
      setExportBanner({ text: `Bookmarked PDF export failed: ${formatError(err)}`, ok: false });
    } finally {
      setPdfBusy(false);
    }
  }

  async function handleExportHtml(c: CaseFile) {
    setHtmlBusy(true);
    setExportBanner(null);
    try {
      const blob = await api.exportCaseHtml(caseId, {
        include_prompts: exportIncludePrompts,
        timezone_name: exportTimezone,
        theme: "dark",
      });
      const incPart = c.sentinel_incident_number != null ? `inc-${c.sentinel_incident_number}-` : "";
      const filename = `saw-case-briefing-${incPart}${caseId.slice(0, 8)}.html`;
      downloadBlob(blob, filename);
      setExportBanner({ text: `Exported Widescreen HTML with Inline SVG (${filename}).`, ok: true });
      setExportPopoverOpen(false);
    } catch (err) {
      setExportBanner({ text: `Widescreen HTML export failed: ${formatError(err)}`, ok: false });
    } finally {
      setHtmlBusy(false);
    }
  }

  async function handleExportDocx(c: CaseFile) {
    setDocxBusy(true);
    setExportBanner(null);
    try {
      const blob = await api.exportCaseDocx(caseId, {
        include_prompts: exportIncludePrompts,
        timezone_name: exportTimezone,
      });
      const incPart = c.sentinel_incident_number != null ? `inc-${c.sentinel_incident_number}-` : "";
      const filename = `saw-case-briefing-${incPart}${caseId.slice(0, 8)}.docx`;
      downloadBlob(blob, filename);
      setExportBanner({ text: `Exported Word (.docx) Case Briefing (${filename}).`, ok: true });
      setExportPopoverOpen(false);
    } catch (err) {
      setExportBanner({ text: `Word (.docx) export failed: ${formatError(err)}`, ok: false });
    } finally {
      setDocxBusy(false);
    }
  }

  async function handleExportStix(c: CaseFile) {
    setStixBusy(true);
    setExportBanner(null);
    try {
      const blob = await api.exportCaseStix(caseId);
      const incPart = c.sentinel_incident_number != null ? `inc-${c.sentinel_incident_number}-` : "";
      const filename = `saw-stix21-bundle-${incPart}${caseId.slice(0, 8)}.json`;
      downloadBlob(blob, filename);
      setExportBanner({ text: `Exported OASIS STIX 2.1 Threat Bundle (${filename}).`, ok: true });
    } catch (err) {
      setExportBanner({ text: `STIX 2.1 export failed: ${formatError(err)}`, ok: false });
    } finally {
      setStixBusy(false);
    }
  }

  async function handleExportBundle(c: CaseFile) {
    setBundleBusy(true);
    setExportBanner(null);
    try {
      const blob = await api.exportCaseBundle(caseId, { timezoneName: exportTimezone });
      const incPart = c.sentinel_incident_number != null ? `inc-${c.sentinel_incident_number}-` : "";
      const filename = `saw-incident-bundle-${incPart}${caseId.slice(0, 8)}.zip`;
      downloadBlob(blob, filename);
      setExportBanner({
        text: `Downloaded Portable Forensic Evidence Bundle (${filename}) with SHA256SUMS.txt, reports, chats, query playbook, and uploaded files.`,
        ok: true,
      });
      setExportPopoverOpen(false);
    } catch (err) {
      setExportBanner({ text: `Portable ZIP bundle export failed: ${formatError(err)}`, ok: false });
    } finally {
      setBundleBusy(false);
    }
  }

  async function handleExportQueryPack(c: CaseFile, fmt: "kql" | "md") {
    setExportBanner(null);
    try {
      const blob = await api.exportCaseQueries(caseId, fmt);
      const incPart = c.sentinel_incident_number != null ? `inc-${c.sentinel_incident_number}-` : "";
      const filename = `saw-queries-${incPart}${caseId.slice(0, 8)}.${fmt}`;
      downloadBlob(blob, filename);
      setExportBanner({ text: `Downloaded Saved Query Playbook (${filename}).`, ok: true });
      setExportPopoverOpen(false);
    } catch (err) {
      setExportBanner({ text: `Query pack export failed: ${formatError(err)}`, ok: false });
    }
  }

  function pivotIocInChat(iocValue: string, c: CaseFile) {
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          connectionId: c.workspace_id || c.connection_id || undefined,
          prompt: `Sweep and investigate confirmed Case IOC "${iocValue}" (Case: ${c.title}) across all Sentinel tables and enrich with Threat Intel.`,
          thinkingLevel: "normal",
        }),
      );
    } catch {
      /* ignore */
    }
    nav("/chat");
  }

  if (q.isLoading) {
    return (
      <div className="flex min-w-0 flex-1 flex-col overflow-auto p-5">
        <Skeleton className="mb-3 h-10 w-72" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }
  if (q.isError || !q.data) {
    return (
      <div className="flex min-w-0 flex-1 flex-col p-5">
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">
          This case couldn&apos;t be loaded — it may have been deleted, or you lack access.
          <button type="button" onClick={() => nav("/cases")} className="ml-2 underline">Back to cases</button>
        </div>
      </div>
    );
  }

  const c: CaseFile = q.data.case;
  const timeline: CaseTimelineEvent[] = q.data.timeline;
  const linkedChats = q.data.chats ?? [];
  const savedQueries = q.data.queries ?? [];
  const uploadedFiles = q.data.files ?? [];
  const activeVerdict = normalizeVerdict(c.verdict);
  const tactics = Array.isArray(c.mitre_tactics_json) ? c.mitre_tactics_json : [];
  const techniques = Array.isArray(c.mitre_techniques_json) ? c.mitre_techniques_json : [];
  const rawIocs = Array.isArray(c.iocs_json) ? c.iocs_json : [];
  const normalizedIocs = rawIocs
    .map(normalizeIocEntry)
    .filter((item): item is NormalizedCaseIoc => item !== null);
  const caseSoarActions = caseSoarQ.data?.actions ?? [];

  const attachments: { label: string; ids: string[] }[] = [
    { label: "Evidence snapshots", ids: c.evidence_snapshot_ids ?? [] },
    { label: "Findings", ids: c.finding_uids ?? [] },
    { label: "Change events", ids: c.change_event_ids ?? [] },
  ].filter((a) => a.ids.length > 0);

  function handleAddMitreTag() {
    const val = newMitreTag.trim();
    if (!val) return;
    if (/^T\d{4}(\.\d{3})?$/i.test(val)) {
      const upper = val.toUpperCase();
      if (!techniques.includes(upper)) {
        updateCaseMut.mutate({ mitre_techniques_json: [...techniques, upper] });
      }
    } else if (!tactics.includes(val)) {
      updateCaseMut.mutate({ mitre_tactics_json: [...tactics, val] });
    }
    setNewMitreTag("");
  }

  function handleRemoveTactic(tag: string) {
    updateCaseMut.mutate({ mitre_tactics_json: tactics.filter((t) => t !== tag) });
  }

  function handleRemoveTechnique(tech: string) {
    updateCaseMut.mutate({ mitre_techniques_json: techniques.filter((t) => t !== tech) });
  }

  function handleAddIoc() {
    const val = newIocInput.trim();
    if (!val) return;
    const entry: CaseIocEntry = {
      type: inferIocType(val),
      value: val,
      defanged: defangIndicator(val),
    };
    updateCaseMut.mutate({ iocs_json: [...rawIocs, entry] });
    setNewIocInput("");
  }

  function handleRemoveIoc(val: string) {
    const filtered = rawIocs.filter((item) => {
      const norm = normalizeIocEntry(item);
      return norm ? norm.value !== val : true;
    });
    updateCaseMut.mutate({ iocs_json: filtered });
  }

  return (
    <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
      {/* Header & Exports Toolbar */}
      <div className="border-b bg-white px-5 pt-3.5 pb-0">
        <button type="button" onClick={() => nav("/cases")} className="mb-1 text-[12px] text-gray-500 hover:text-gray-700">
          ← All Incident Workspaces
        </button>

        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="truncate text-lg font-semibold text-gray-900">{c.title}</h1>
              <StatusChip status={c.status} />
              <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${SEV_META[c.severity]?.pill ?? "border-gray-200 bg-gray-100 text-gray-600"}`}>
                {SEV_META[c.severity]?.label ?? c.severity}
              </span>
              {c.sentinel_incident_number != null && (
                <Link
                  to={`/incidents?${c.workspace_id ? `workspace=${encodeURIComponent(c.workspace_id)}&` : ""}incident=${c.sentinel_incident_number}`}
                  className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-800 hover:bg-indigo-100"
                  title="Open linked Sentinel Incident in Incidents Cockpit"
                >
                  <span>🚨 Sentinel Incident #{c.sentinel_incident_number}</span>
                </Link>
              )}
              {(c.workspace_name || c.workspace_id || c.workload_name) && (
                <span className="rounded-full border border-gray-200 bg-gray-50 px-2.5 py-0.5 text-[11px] text-gray-600">
                  🏢 {c.workspace_name || c.workload_name || c.workspace_id}
                </span>
              )}
            </div>
            {c.summary && (
              <p className="mt-1 max-w-4xl text-[13px] text-gray-600">
                {c.summary.replace(/\*\*([^*]+)\*\*/g, "$1").replace(/`([^`]+)`/g, "$1")}
              </p>
            )}
          </div>

          {/* M3 + #4 Rich Exports & Sentinel Sync Action Bar */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <button
                type="button"
                onClick={() => setExportPopoverOpen((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white shadow-2xs transition hover:bg-slate-800"
              >
                <span>📤</span>
                <span>Export Incident &amp; Bundle</span>
                <span className="text-[10px] opacity-80">▾</span>
              </button>

              {exportPopoverOpen && (
                <div className="absolute right-0 top-full z-40 mt-2 w-88 rounded-2xl border border-slate-200 bg-white p-3.5 text-xs text-slate-800 shadow-2xl">
                  <div className="mb-2.5 flex items-center justify-between border-b border-slate-100 pb-2">
                    <span className="font-bold text-slate-900">Incident Workspace Exports</span>
                    <button
                      type="button"
                      onClick={() => setExportPopoverOpen(false)}
                      className="text-slate-400 hover:text-slate-700"
                    >
                      ✕
                    </button>
                  </div>

                  <div className="space-y-2.5">
                    <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-700">
                      <input
                        type="checkbox"
                        checked={exportIncludePrompts}
                        onChange={(e) => setExportIncludePrompts(e.target.checked)}
                        className="h-3.5 w-3.5 rounded border-slate-300 text-brand"
                      />
                      <span className="font-medium">Include Prompts / Queries</span>
                    </label>

                    <div>
                      <label className="mb-1 block text-[11px] font-semibold text-slate-500">
                        Report Wall-Clock Timezone
                      </label>
                      <select
                        value={exportTimezone}
                        onChange={(e) => setExportTimezone(e.target.value)}
                        className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800"
                      >
                        <option value="America/Chicago">America/Chicago (CST/CDT)</option>
                        <option value="UTC">UTC (Z)</option>
                        <option value="America/New_York">America/New_York (EST/EDT)</option>
                        <option value="America/Los_Angeles">America/Los_Angeles (PST/PDT)</option>
                      </select>
                    </div>

                    <div className="space-y-1.5 pt-1">
                      <button
                        type="button"
                        disabled={bundleBusy}
                        onClick={() => void handleExportBundle(c)}
                        className="flex w-full items-center justify-between rounded-xl border border-emerald-300 bg-emerald-50 px-3 py-2 text-left font-bold text-emerald-950 transition hover:bg-emerald-100 disabled:opacity-50"
                      >
                        <span>🗜️ {bundleBusy ? "Packaging ZIP Bundle…" : "Full Portable Bundle (.zip + SHA256SUMS)"}</span>
                      </button>

                      <div className="grid grid-cols-2 gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleExportQueryPack(c, "kql")}
                          className="rounded-xl border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-center font-semibold text-slate-800 hover:bg-slate-100"
                        >
                          📜 .kql Query Pack
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleExportQueryPack(c, "md")}
                          className="rounded-xl border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-center font-semibold text-slate-800 hover:bg-slate-100"
                        >
                          📝 .md Playbook
                        </button>
                      </div>

                      <button
                        type="button"
                        disabled={htmlBusy}
                        onClick={() => void handleExportHtml(c)}
                        className="flex w-full items-center justify-between rounded-xl border border-indigo-200 bg-indigo-50 px-3 py-2 text-left font-semibold text-indigo-950 transition hover:bg-indigo-100 disabled:opacity-50"
                      >
                        <span>🖥️ {htmlBusy ? "Exporting HTML…" : "Export Widescreen HTML (+ Screenshots)"}</span>
                      </button>

                      <button
                        type="button"
                        disabled={docxBusy}
                        onClick={() => void handleExportDocx(c)}
                        className="flex w-full items-center justify-between rounded-xl border border-sky-200 bg-sky-50 px-3 py-2 text-left font-semibold text-sky-950 transition hover:bg-sky-100 disabled:opacity-50"
                      >
                        <span>📝 {docxBusy ? "Exporting Word…" : "Export Word (.docx)"}</span>
                      </button>

                      <button
                        type="button"
                        disabled={pdfBusy}
                        onClick={() => void handleExportPdf(c)}
                        className="flex w-full items-center justify-between rounded-xl bg-slate-900 px-3 py-2 text-left font-semibold text-white transition hover:bg-slate-800 disabled:opacity-50"
                      >
                        <span>📄 {pdfBusy ? "Generating PDF…" : "Export Bookmarked PDF"}</span>
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => void handleExportStix(c)}
              disabled={stixBusy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-semibold text-indigo-800 transition hover:bg-indigo-100 disabled:opacity-50"
            >
              <span>📦</span>
              <span>{stixBusy ? "Exporting STIX…" : "Export STIX 2.1 Bundle"}</span>
            </button>

            <button
              type="button"
              onClick={() => syncSentinelMut.mutate()}
              disabled={!canWrite || syncSentinelMut.isPending}
              title={!canWrite ? "Requires cases.write permission" : "Stage executive case summary writeback comment to linked Microsoft Sentinel Incident"}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-900 transition hover:bg-amber-100 disabled:opacity-50"
            >
              <span className={syncSentinelMut.isPending ? "inline-block animate-spin" : ""}>🔄</span>
              <span>{syncSentinelMut.isPending ? "Staging Writeback…" : "Writeback Summary to Sentinel"}</span>
            </button>

            {canWrite && (
              <button
                type="button"
                onClick={async () => {
                  if (
                    await confirm({
                      title: "Delete case file?",
                      message: "This permanently deletes the case file and its entire timeline. This cannot be undone.",
                      confirmLabel: "Delete",
                      destructive: true,
                    })
                  )
                    del.mutate();
                }}
                disabled={del.isPending}
                className="rounded-lg border border-red-200 bg-white px-2.5 py-1.5 text-xs font-medium text-red-600 hover:bg-red-50 disabled:opacity-50"
              >
                Delete
              </button>
            )}
          </div>
        </div>

        {/* Status transitions & Verdict Selector */}
        <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t border-gray-100 pt-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-medium text-gray-500">Move status:</span>
            {STATUS_ORDER.filter((s) => s !== c.status).map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => updateCaseMut.mutate({ status: s })}
                disabled={!canWrite || updateCaseMut.isPending}
                className="rounded-full border px-2.5 py-0.5 text-[11px] font-medium text-gray-600 hover:bg-gray-50 disabled:opacity-50"
              >
                {STATUS_META[s].label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-medium text-gray-500">SOC Verdict:</span>
            {VERDICT_ORDER.map((v) => {
              const vm = VERDICT_META[v];
              const isCurrent = activeVerdict === v;
              return (
                <button
                  key={v}
                  type="button"
                  onClick={() => {
                    if (!isCurrent) updateCaseMut.mutate({ verdict: v });
                  }}
                  disabled={!canWrite || updateCaseMut.isPending}
                  className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold transition disabled:opacity-60 ${
                    isCurrent
                      ? vm.activeChip
                      : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
                  }`}
                >
                  <span>{vm.icon}</span>
                  <span>{vm.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {exportBanner && (
          <div
            className={`mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${
              exportBanner.ok
                ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                : "border-red-200 bg-red-50 text-red-700"
            }`}
          >
            <div className="flex flex-wrap items-center gap-2">
              <span>{exportBanner.text}</span>
              {exportBanner.soarAction && (
                <Link
                  to="/approvals"
                  className="rounded-md bg-emerald-700 px-2 py-0.5 text-[11px] font-semibold text-white hover:bg-emerald-800"
                >
                  Review SOAR Action ({exportBanner.soarAction.action_type}) →
                </Link>
              )}
            </div>
            <button type="button" onClick={() => setExportBanner(null)} className="opacity-60 hover:opacity-100">
              ✕
            </button>
          </div>
        )}

        {/* 6-Tab Collaborative Incident Workspace Navigation */}
        <div className="mt-3 flex gap-1 overflow-x-auto border-t border-gray-100 pt-2">
          {(
            [
              { id: "overview" as const, label: "🧭 Overview & Timeline", badge: timeline.length },
              { id: "chats" as const, label: "💬 Hunt Chats", badge: linkedChats.length },
              { id: "queries" as const, label: "📜 Query Playbook", badge: savedQueries.length },
              { id: "files" as const, label: "📎 Files & Screenshots", badge: uploadedFiles.length },
              { id: "iocs" as const, label: "🎯 IOCs & ATT&CK", badge: normalizedIocs.length + tactics.length + techniques.length },
              { id: "soar" as const, label: "🛡️ SOAR & Evidence", badge: caseSoarActions.length + (c.evidence_snapshot_ids?.length ?? 0) },
            ]
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setActiveTab(t.id)}
              className={`inline-flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-semibold transition ${
                activeTab === t.id
                  ? "border-brand text-brand"
                  : "border-transparent text-gray-600 hover:border-gray-300 hover:text-gray-900"
              }`}
            >
              <span>{t.label}</span>
              <span
                className={`rounded-full px-1.5 py-0.2 font-mono text-[10px] ${
                  activeTab === t.id ? "bg-brand/10 text-brand" : "bg-gray-100 text-gray-600"
                }`}
              >
                {t.badge}
              </span>
            </button>
          ))}
        </div>
      </div>

      {/* Main Content */}
      <div className="min-h-0 flex-1 overflow-auto bg-gray-50 p-5">
        {activeTab === "chats" ? (
          <IncidentHuntChatsTab
            caseItem={c}
            chats={linkedChats}
            canWrite={canWrite}
            canChat={canChat}
            onChanged={invalidate}
          />
        ) : activeTab === "queries" ? (
          <IncidentQueryPlaybookTab
            caseItem={c}
            queries={savedQueries}
            canWrite={canWrite}
            onChanged={invalidate}
          />
        ) : activeTab === "files" ? (
          <IncidentFilesVaultTab
            caseItem={c}
            files={uploadedFiles}
            canWrite={canWrite}
            onChanged={invalidate}
          />
        ) : activeTab === "iocs" ? (
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border bg-white p-4 shadow-2xs">
              <div className="flex items-center justify-between">
                <h2 className="text-[12px] font-semibold uppercase tracking-wide text-gray-400">
                  Confirmed IOCs ({normalizedIocs.length})
                </h2>
                <button
                  type="button"
                  onClick={() => void handleExportStix(c)}
                  className="text-xs font-semibold text-indigo-700 hover:underline"
                >
                  Export OASIS STIX 2.1 ↓
                </button>
              </div>
              <div className="mt-3 space-y-2">
                {normalizedIocs.length === 0 ? (
                  <p className="text-xs text-gray-400">
                    No IOCs attached yet. Add indicators below or upload a CSV/XLSX/TXT file in the Files tab to auto-extract IOCs.
                  </p>
                ) : (
                  normalizedIocs.map((ioc) => (
                    <div
                      key={`${ioc.type}-${ioc.value}`}
                      className="flex items-center justify-between gap-2 rounded-lg border border-gray-200 bg-gray-50/70 px-3 py-2 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <span className="mr-2 rounded-sm bg-rose-100 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-800">
                          {ioc.type}
                        </span>
                        <span className="font-mono font-semibold text-gray-900">{ioc.defanged}</span>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <CopyButton content={ioc.value} title="Copy raw IOC" className="p-1 text-gray-500 hover:bg-gray-200/70 rounded" />
                        {canChat && (
                          <button
                            type="button"
                            onClick={() => pivotIocInChat(ioc.value, c)}
                            className="rounded border bg-white px-2 py-0.5 text-[11px] font-semibold text-brand hover:bg-brand/5"
                          >
                            Hunt
                          </button>
                        )}
                        {canWrite && (
                          <button
                            type="button"
                            onClick={() => handleRemoveIoc(ioc.value)}
                            className="px-1 text-gray-400 hover:text-red-600"
                          >
                            ×
                          </button>
                        )}
                      </div>
                    </div>
                  ))
                )}
                {canWrite && (
                  <div className="flex gap-2 pt-2">
                    <input
                      value={newIocInput}
                      onChange={(e) => setNewIocInput(e.target.value)}
                      onKeyDown={(e) => { if (e.key === "Enter") handleAddIoc(); }}
                      placeholder="Add IP, UPN, domain, SHA-256, or ARN…"
                      className="min-w-0 flex-1 rounded-lg border px-3 py-1.5 font-mono text-xs"
                    />
                    <button
                      type="button"
                      onClick={handleAddIoc}
                      disabled={!newIocInput.trim() || updateCaseMut.isPending}
                      className="rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand/90 disabled:opacity-50"
                    >
                      + Add IOC
                    </button>
                  </div>
                )}
              </div>
            </div>

            <div className="space-y-4">
              <div className="rounded-xl border bg-white p-4 shadow-2xs">
                <div className="flex items-center justify-between">
                  <h2 className="text-[12px] font-semibold uppercase tracking-wide text-gray-400">
                    MITRE ATT&amp;CK Tactics &amp; Techniques ({tactics.length + techniques.length})
                  </h2>
                  <Link to="/coverage" className="text-xs font-medium text-brand hover:underline">
                    Open Coverage Matrix →
                  </Link>
                </div>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {tactics.map((tac) => (
                    <span key={tac} className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-xs font-medium text-indigo-800">
                      🎯 {tac}
                      {canWrite && <button type="button" onClick={() => handleRemoveTactic(tac)} className="ml-1 text-indigo-400 hover:text-indigo-900">×</button>}
                    </span>
                  ))}
                  {techniques.map((tech) => (
                    <span key={tech} className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-xs font-semibold text-slate-800">
                      {tech}
                      {canWrite && <button type="button" onClick={() => handleRemoveTechnique(tech)} className="ml-1 text-slate-400 hover:text-slate-900">×</button>}
                    </span>
                  ))}
                </div>
                {canWrite && (
                  <div className="mt-3 flex gap-2">
                    <input
                      value={newMitreTag}
                      onChange={(e) => setNewMitreTag(e.target.value)}
                      onKeyDown={(e) => { if (e.key === "Enter") handleAddMitreTag(); }}
                      placeholder="Add tactic (Exfiltration) or Technique ID (T1041)…"
                      className="min-w-0 flex-1 rounded-lg border px-3 py-1.5 text-xs"
                    />
                    <button
                      type="button"
                      onClick={handleAddMitreTag}
                      disabled={!newMitreTag.trim() || updateCaseMut.isPending}
                      className="rounded-lg border bg-gray-50 px-3 py-1.5 text-xs font-semibold text-gray-700 hover:bg-gray-100 disabled:opacity-50"
                    >
                      + Tag
                    </button>
                  </div>
                )}
              </div>

              <div className="rounded-xl border bg-white p-4 shadow-2xs space-y-2">
                <h2 className="text-[12px] font-semibold uppercase tracking-wide text-gray-400">
                  Autonomous Investigation Pivots
                </h2>
                <div className="flex flex-wrap gap-2">
                  <Link
                    to="/warroom"
                    className="rounded-lg border border-violet-200 bg-violet-50 px-3 py-2 text-xs font-semibold text-violet-800 hover:bg-violet-100"
                  >
                    🕵️ Launch 6-Specialist SOC War Room →
                  </Link>
                  <Link
                    to="/graph"
                    className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-xs font-semibold text-sky-800 hover:bg-sky-100"
                  >
                    🕸️ Open Entity &amp; Blast-Radius Attack Graph →
                  </Link>
                </div>
              </div>
            </div>
          </div>
        ) : activeTab === "soar" ? (
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border bg-white p-4 shadow-2xs space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-gray-900">
                  🛡️ SOAR Containment &amp; Sentinel Writeback ({caseSoarActions.length})
                </h2>
                <Link
                  to={`/approvals?stage=1${c.workspace_id ? `&workspace_id=${encodeURIComponent(c.workspace_id)}` : ""}&case_id=${encodeURIComponent(c.id)}${c.sentinel_incident_arm_id ? `&incident_arm_id=${encodeURIComponent(c.sentinel_incident_arm_id)}` : ""}`}
                  className="rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-700"
                >
                  + Stage SOAR Action →
                </Link>
              </div>
              {caseSoarActions.length === 0 ? (
                <p className="text-xs text-gray-500">
                  No SOAR containment actions staged for this Incident Workspace yet.
                </p>
              ) : (
                <div className="space-y-2">
                  {caseSoarActions.map((sa) => (
                    <Link
                      key={sa.id}
                      to="/approvals"
                      className="flex items-center justify-between rounded-xl border p-3 text-xs hover:bg-amber-50/40"
                    >
                      <div>
                        <div className="font-mono font-bold text-gray-900">
                          🛡️ {sa.action_type} · {sa.target_id}
                        </div>
                        <div className="mt-0.5 text-gray-500">
                          {sa.rationale || String(sa.summary_json?.rationale ?? `Requested by ${sa.requested_by}`)}
                        </div>
                      </div>
                      <span className="rounded-full bg-gray-100 px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase text-gray-700">
                        {sa.status}
                      </span>
                    </Link>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-xl border bg-white p-4 shadow-2xs space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-gray-900">
                  🗄️ Sealed Evidence Locker Snapshots ({c.evidence_snapshot_ids?.length ?? 0})
                </h2>
                <Link to="/evidence" className="text-xs font-semibold text-brand hover:underline">
                  Open Evidence Locker →
                </Link>
              </div>
              {(c.evidence_snapshot_ids?.length ?? 0) === 0 ? (
                <p className="text-xs text-gray-500">
                  Pin KQL result tables to the Evidence Locker from Hunt Chat or KQL Workbench for immutable SHA-256 JSON preservation.
                </p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {c.evidence_snapshot_ids.map((sid) => (
                    <Link
                      key={sid}
                      to="/evidence"
                      className="rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1 font-mono text-xs text-gray-800 hover:bg-gray-100"
                    >
                      🔐 {sid}
                    </Link>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : (
        <div className="grid gap-4 lg:grid-cols-3">
          {/* Left Column: Metadata, MITRE Tags, IOCs, Linked Artifacts */}
          <div className="space-y-4">
            {/* Case & Sentinel Metadata */}
            <div className="rounded-xl border bg-white p-4 shadow-2xs">
              <h2 className="mb-2.5 text-[12px] font-semibold uppercase tracking-wide text-gray-400">
                Forensic Metadata
              </h2>
              <dl className="space-y-1.5 text-[13px]">
                <Row k="Sentinel Incident">
                  {c.sentinel_incident_number != null ? (
                    <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-indigo-800">
                      #{c.sentinel_incident_number}
                      {c.sentinel_incident_arm_id && (
                        <CopyButton
                          content={c.sentinel_incident_arm_id}
                          title="Copy Sentinel Incident ARM ID"
                          className="text-gray-400 hover:text-gray-700"
                        />
                      )}
                    </span>
                  ) : (
                    <span className="text-gray-400">Not linked</span>
                  )}
                </Row>
                <Row k="Workspace">{c.workspace_name || c.workload_name || c.workspace_id || "—"}</Row>
                <Row k="Verdict"><VerdictBadge verdict={c.verdict} /></Row>
                <Row k="Severity">
                  <span className={`font-medium ${SEV_META[c.severity]?.tone ?? "text-gray-700"}`}>
                    {SEV_META[c.severity]?.label ?? c.severity}
                  </span>
                </Row>
                <Row k="Assignee">{c.assignee || "Unassigned"}</Row>
                <Row k="Risk score">{c.risk_score ?? "—"}</Row>
                <Row k="Confidence">{c.confidence != null ? `${c.confidence}%` : "—"}</Row>
                <Row k="Opened by">{c.opened_by || "—"}</Row>
                <Row k="Opened">{fmt(c.opened_at)}</Row>
                {c.resolved_at && <Row k="Resolved">{fmt(c.resolved_at)}</Row>}
              </dl>

              <div className="mt-3 flex flex-wrap gap-1.5 border-t pt-3">
                {c.investigation_chat_id && (
                  <button
                    type="button"
                    onClick={() => nav(`/c/${c.investigation_chat_id}`)}
                    className="rounded-lg border border-violet-200 bg-violet-50 px-2.5 py-1 text-[11px] font-semibold text-violet-700 hover:bg-violet-100"
                  >
                    🔬 Open Hunt Thread
                  </button>
                )}
                <Link
                  to="/evidence"
                  className="rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-100"
                >
                  🗄️ Evidence Locker
                </Link>
                <Link
                  to={`/approvals?stage=1${c.workspace_id ? `&workspace_id=${encodeURIComponent(c.workspace_id)}` : ""}&case_id=${encodeURIComponent(c.id)}${c.sentinel_incident_arm_id ? `&incident_arm_id=${encodeURIComponent(c.sentinel_incident_arm_id)}` : ""}`}
                  className="rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-900 hover:bg-amber-100"
                >
                  🛡️ Stage SOAR Action
                </Link>
              </div>
            </div>

            {/* MITRE ATT&CK Tags */}
            <div className="rounded-xl border bg-white p-4 shadow-2xs">
              <div className="flex items-center justify-between">
                <h2 className="text-[12px] font-semibold uppercase tracking-wide text-gray-400">
                  MITRE ATT&amp;CK Kill Chain ({tactics.length + techniques.length})
                </h2>
                <Link to="/coverage" className="text-[11px] font-medium text-brand hover:underline">
                  Matrix →
                </Link>
              </div>

              {tactics.length === 0 && techniques.length === 0 ? (
                <p className="mt-2 text-xs text-gray-400">
                  No MITRE ATT&amp;CK tactics or technique IDs tagged yet.
                </p>
              ) : (
                <div className="mt-2.5 flex flex-wrap gap-1.5">
                  {tactics.map((tac) => (
                    <span
                      key={tac}
                      className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-[11px] font-medium text-indigo-800"
                    >
                      <span>🎯 {tac}</span>
                      {canWrite && (
                        <button
                          type="button"
                          onClick={() => handleRemoveTactic(tac)}
                          className="ml-0.5 text-indigo-400 hover:text-indigo-900"
                          title="Remove tactic"
                        >
                          ×
                        </button>
                      )}
                    </span>
                  ))}
                  {techniques.map((tech) => (
                    <span
                      key={tech}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800"
                    >
                      <span>{tech}</span>
                      {canWrite && (
                        <button
                          type="button"
                          onClick={() => handleRemoveTechnique(tech)}
                          className="ml-0.5 text-slate-400 hover:text-slate-900"
                          title="Remove technique"
                        >
                          ×
                        </button>
                      )}
                    </span>
                  ))}
                </div>
              )}

              {canWrite && (
                <div className="mt-2.5 flex gap-1.5">
                  <input
                    value={newMitreTag}
                    onChange={(e) => setNewMitreTag(e.target.value)}
                    onKeyDown={(e) => { if (e.key === "Enter") handleAddMitreTag(); }}
                    placeholder="Add tactic (CredentialAccess) or ID (T1078.004)…"
                    className="min-w-0 flex-1 rounded-lg border px-2.5 py-1 text-xs"
                  />
                  <button
                    type="button"
                    onClick={handleAddMitreTag}
                    disabled={!newMitreTag.trim() || updateCaseMut.isPending}
                    className="rounded-lg border bg-gray-50 px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-100 disabled:opacity-50"
                  >
                    + Tag
                  </button>
                </div>
              )}
            </div>

            {/* Confirmed IOCs */}
            <div className="rounded-xl border bg-white p-4 shadow-2xs">
              <div className="flex items-center justify-between">
                <h2 className="text-[12px] font-semibold uppercase tracking-wide text-gray-400">
                  Confirmed IOCs ({normalizedIocs.length})
                </h2>
                {normalizedIocs.length > 0 && (
                  <button
                    type="button"
                    onClick={() => void handleExportStix(c)}
                    className="text-[11px] font-semibold text-indigo-700 hover:underline"
                  >
                    STIX 2.1 ↓
                  </button>
                )}
              </div>

              {normalizedIocs.length === 0 ? (
                <p className="mt-2 text-xs text-gray-400">
                  No confirmed IOCs attached yet. Add indicators below to include them in STIX 2.1 &amp; PDF exports.
                </p>
              ) : (
                <div className="mt-2.5 space-y-1.5">
                  {normalizedIocs.map((ioc) => (
                    <div
                      key={`${ioc.type}-${ioc.value}`}
                      className="flex items-center justify-between gap-2 rounded-lg border border-gray-200 bg-gray-50/70 px-2.5 py-1.5 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span className="rounded-sm bg-rose-100 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-800">
                            {ioc.type}
                          </span>
                          <span className="truncate font-mono font-semibold text-gray-900" title={ioc.value}>
                            {ioc.defanged}
                          </span>
                        </div>
                        {ioc.notes && <div className="mt-0.5 truncate text-[11px] text-gray-500">{ioc.notes}</div>}
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <CopyButton
                          content={ioc.value}
                          title="Copy raw IOC"
                          className="rounded-sm p-1 text-gray-500 hover:bg-gray-200/70"
                        />
                        {canChat && (
                          <button
                            type="button"
                            onClick={() => pivotIocInChat(ioc.value, c)}
                            className="rounded-sm border bg-white px-1.5 py-0.5 text-[10px] font-semibold text-brand hover:bg-brand/5"
                          >
                            Hunt
                          </button>
                        )}
                        {canWrite && (
                          <button
                            type="button"
                            onClick={() => handleRemoveIoc(ioc.value)}
                            title="Remove IOC"
                            className="rounded-sm px-1 text-gray-400 hover:text-red-600"
                          >
                            ×
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {canWrite && (
                <div className="mt-2.5 flex gap-1.5">
                  <input
                    value={newIocInput}
                    onChange={(e) => setNewIocInput(e.target.value)}
                    onKeyDown={(e) => { if (e.key === "Enter") handleAddIoc(); }}
                    placeholder="Add IP, UPN, domain, SHA-256, or ARN…"
                    className="min-w-0 flex-1 rounded-lg border px-2.5 py-1 font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={handleAddIoc}
                    disabled={!newIocInput.trim() || updateCaseMut.isPending}
                    className="rounded-lg border bg-gray-50 px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-100 disabled:opacity-50"
                  >
                    + IOC
                  </button>
                </div>
              )}
            </div>

            {/* Linked Evidence & SOAR Actions */}
            {(attachments.length > 0 || caseSoarActions.length > 0) && (
              <div className="rounded-xl border bg-white p-4 shadow-2xs">
                <h2 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-gray-400">
                  Linked Evidence &amp; SOAR
                </h2>
                <div className="space-y-2.5">
                  {attachments.map((a) => (
                    <div key={a.label}>
                      <div className="text-[12px] font-medium text-gray-700">{a.label} ({a.ids.length})</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {a.ids.slice(0, 12).map((id) => (
                          <Link
                            key={id}
                            to={a.label === "Evidence snapshots" ? "/evidence" : "#"}
                            className="rounded-sm border border-gray-200 bg-gray-50 px-1.5 py-0.5 font-mono text-[10px] text-gray-700 hover:bg-gray-100"
                            title={id}
                          >
                            {id.length > 16 ? `${id.slice(0, 14)}…` : id}
                          </Link>
                        ))}
                        {a.ids.length > 12 && <span className="text-[10px] text-gray-400">+{a.ids.length - 12} more</span>}
                      </div>
                    </div>
                  ))}

                  {caseSoarActions.length > 0 && (
                    <div>
                      <div className="text-[12px] font-medium text-gray-700">
                        SOAR Response Actions ({caseSoarActions.length})
                      </div>
                      <div className="mt-1 space-y-1">
                        {caseSoarActions.slice(0, 5).map((sa) => (
                          <Link
                            key={sa.id}
                            to="/approvals"
                            className="flex items-center justify-between rounded-md border px-2 py-1 text-[11px] hover:bg-amber-50/40"
                          >
                            <span className="truncate font-mono text-gray-800">
                              🛡️ {sa.action_type} · {sa.target_id}
                            </span>
                            <span className="ml-2 rounded-full bg-gray-100 px-1.5 py-0.5 text-[10px] font-semibold text-gray-700">
                              {sa.status}
                            </span>
                          </Link>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* Right Column: Append-Only Timeline */}
          <div className="lg:col-span-2">
            <div className="rounded-xl border bg-white p-4 shadow-2xs">
              <h2 className="mb-3 text-[12px] font-semibold uppercase tracking-wide text-gray-400">
                Append-Only Forensic Timeline ({timeline.length})
              </h2>

              {/* Add note */}
              {canWrite && (
                <div className="mb-4 flex items-start gap-2">
                  <textarea
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    onKeyDown={(e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && note.trim()) addNote.mutate(); }}
                    rows={2}
                    placeholder="Append analyst finding, containment note, or hypothesis to the timeline… (⌘/Ctrl+Enter)"
                    className="min-h-[44px] flex-1 resize-y rounded-lg border px-3 py-1.5 text-sm"
                  />
                  <button
                    type="button"
                    onClick={() => addNote.mutate()}
                    disabled={!note.trim() || addNote.isPending}
                    className="rounded-lg bg-gray-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-black disabled:opacity-50"
                  >
                    {addNote.isPending ? "Adding…" : "Add Note"}
                  </button>
                </div>
              )}

              {timeline.length === 0 ? (
                <div className="py-6 text-center text-xs text-gray-400">No timeline events recorded yet.</div>
              ) : (
                <ol className="space-y-3">
                  {timeline.map((e) => {
                    const m = EVENT_META[e.kind] ?? { icon: "•", tone: "text-gray-600" };
                    return (
                      <li key={e.id} className="flex gap-2.5 rounded-lg border border-gray-100 bg-gray-50/40 p-2.5">
                        <span className="mt-0.5 text-base leading-none">{m.icon}</span>
                        <div className="min-w-0 flex-1">
                          <div className={`text-[13px] font-medium ${m.tone}`}>{e.message || e.kind}</div>
                          <div className="mt-0.5 text-[11px] text-gray-400">
                            <span className="font-medium text-gray-500">{e.actor || "system"}</span> ·{" "}
                            <span title={fmt(e.created_at)}>{rel(e.created_at)}</span>
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ol>
              )}
            </div>
          </div>
        </div>
        )}
      </div>
    </div>
  );
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <dt className="shrink-0 text-[12px] text-gray-400">{k}</dt>
      <dd className="min-w-0 truncate text-right text-gray-800">{children}</dd>
    </div>
  );
}

// ================================================================ entry point
export function CasesPanel() {
  const { id } = useParams();
  return id ? <CaseDetailView caseId={id} /> : <CaseList />;
}

export default CasesPanel;
