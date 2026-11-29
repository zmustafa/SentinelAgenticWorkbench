import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type CaseFile,
  type IncidentListParams,
  type IncidentListResponse,
  type IncidentRecommendedAction,
  type IncidentUebaAnomaly,
  type SentinelIncidentAlert,
  type SentinelIncidentComment,
  type SentinelIncidentItem,
  type SentinelIncidentTask,
  type SocIncidentEntity,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { Markdown } from "./LazyMarkdown";
import { PageIntro } from "./PageIntro";
import { formatError, formatTimestamp } from "../utils/format";

type SeverityFilter = "all" | "High" | "Medium" | "Low" | "Informational";
type StatusFilter = "all" | "New" | "Active" | "Closed";
type TimeframeFilter = "24h" | "3d" | "7d" | "14d" | "30d" | "90d" | "180d" | "365d" | "custom";
type SortMode = "score" | "severity" | "recent" | "created";

const TIMEFRAME_PILLS: { id: TimeframeFilter; label: string; title: string }[] = [
  { id: "24h", label: "24h", title: "Incidents created or modified in the last 24 hours" },
  { id: "3d", label: "3d", title: "Last 3 days" },
  { id: "7d", label: "7d", title: "Last 7 days" },
  { id: "14d", label: "14d", title: "Last 14 days" },
  { id: "30d", label: "30d", title: "Last 30 days (default)" },
  { id: "90d", label: "90d", title: "Last 90 days (Log Analytics full retention)" },
  { id: "180d", label: "6m", title: "Last 6 months (Sentinel ARM + Log Analytics)" },
  { id: "365d", label: "1y", title: "Last 12 months (Sentinel ARM historical archive)" },
  { id: "custom", label: "📅 Custom", title: "Pick an exact historical start and end date" },
];

function defaultCustomDates(): { from: string; to: string } {
  const end = new Date();
  const start = new Date(end.getTime() - 30 * 86_400_000);
  return {
    from: start.toISOString().slice(0, 10),
    to: end.toISOString().slice(0, 10),
  };
}

function formatIncidentDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return "—";
  return new Date(ts).toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function formatUtcTooltip(iso: string | null | undefined): string {
  if (!iso) return "";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return String(iso);
  return `Local: ${formatTimestamp(iso)} · UTC: ${new Date(ts).toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

const SEVERITY_PILLS: { id: SeverityFilter; label: string; activeCls: string; dotCls?: string }[] = [
  { id: "all", label: "All Severities", activeCls: "border-gray-900 bg-gray-900 text-white" },
  { id: "High", label: "High", activeCls: "border-rose-600 bg-rose-600 text-white", dotCls: "bg-rose-500" },
  { id: "Medium", label: "Medium", activeCls: "border-amber-500 bg-amber-500 text-white", dotCls: "bg-amber-500" },
  { id: "Low", label: "Low", activeCls: "border-sky-600 bg-sky-600 text-white", dotCls: "bg-sky-500" },
  { id: "Informational", label: "Informational", activeCls: "border-slate-600 bg-slate-600 text-white", dotCls: "bg-slate-400" },
];

const STATUS_PILLS: { id: StatusFilter; label: string }[] = [
  { id: "all", label: "All Statuses" },
  { id: "New", label: "New" },
  { id: "Active", label: "Active" },
  { id: "Closed", label: "Closed" },
];

type EntityKind =
  | "ip"
  | "user"
  | "mailbox"
  | "email"
  | "host"
  | "process"
  | "file"
  | "hash"
  | "url"
  | "registry"
  | "cloud"
  | "other";

type NormalizedEntity = {
  kind: EntityKind;
  label: string;
  chipLabel: string;
  huntIndicator: string;
  rawType: string;
  subtitle?: string;
  codeBlock?: string;
  badges?: string[];
};

function normalizeEntity(raw: string | SocIncidentEntity | Record<string, unknown>): NormalizedEntity | null {
  if (typeof raw === "string") {
    const val = raw.trim();
    if (!val) return null;
    if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(val)) {
      return { kind: "ip", label: val, chipLabel: val, huntIndicator: val, rawType: "ip" };
    }
    if (val.includes("@")) {
      return { kind: "user", label: val, chipLabel: val, huntIndicator: val, rawType: "account" };
    }
    if (val.startsWith("arn:aws:") || val.startsWith("/subscriptions/")) {
      const leaf = val.split("/").filter(Boolean).pop() || val;
      return { kind: "cloud", label: val, chipLabel: leaf, huntIndicator: val, rawType: "cloud" };
    }
    return { kind: "other", label: val, chipLabel: val, huntIndicator: val, rawType: "entity" };
  }
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  if ("$ref" in obj && Object.keys(obj).length === 1) return null;

  const rawType = String(obj.type ?? obj.Type ?? obj.kind ?? obj.entityKind ?? "entity").toLowerCase();
  const str = (v: unknown): string => (typeof v === "string" ? v.trim() : v != null && typeof v !== "object" ? String(v).trim() : "");

  // 1. Process
  if (rawType === "process" || obj.CommandLine || obj.ProcessId) {
    const cmd = str(obj.CommandLine ?? obj.commandLine);
    const img = str(obj.ImageFileName ?? obj.imageFileName);
    const pid = str(obj.ProcessId ?? obj.processId);
    const parent = str(obj.ParentProcessName ?? obj.parentProcessName);
    const acct = str(obj.AccountName ?? obj.accountName);
    const exeFromCmd = cmd ? cmd.split(/\s+/)[0].split(/[\\/]/).pop() || "" : "";
    const procName = img || exeFromCmd || (pid ? `PID ${pid}` : "process");
    const badges = [
      pid ? `PID: ${pid}` : "",
      parent ? `Parent: ${parent}` : "",
      acct ? `User: ${acct}` : "",
    ].filter(Boolean);
    return {
      kind: "process",
      label: pid ? `${procName} (${pid})` : procName,
      chipLabel: procName,
      huntIndicator: img || procName,
      rawType: "process",
      subtitle: str(obj.CreationTimeUtc) ? `Started ${formatIncidentDateTime(str(obj.CreationTimeUtc))}` : undefined,
      codeBlock: cmd || undefined,
      badges,
    };
  }

  // 2. FileHash
  if (rawType === "filehash" || (obj.Algorithm && obj.Value)) {
    const alg = str(obj.Algorithm ?? obj.algorithm).toUpperCase() || "HASH";
    const val = str(obj.Value ?? obj.value);
    if (!val) return null;
    return {
      kind: "hash",
      label: `${alg}: ${val}`,
      chipLabel: `${alg}:${val.slice(0, 12)}…`,
      huntIndicator: val,
      rawType: "filehash",
      badges: [alg],
    };
  }

  // 3. File
  if (rawType === "file" || (obj.Directory && obj.Name)) {
    const name = str(obj.Name ?? obj.name);
    const dir = str(obj.Directory ?? obj.directory);
    if (!name && !dir) return null;
    const fullPath = dir ? `${dir.replace(/\/$/, "")}/${name}` : name;
    return {
      kind: "file",
      label: fullPath || name,
      chipLabel: name || fullPath,
      huntIndicator: name || fullPath,
      rawType: "file",
      badges: dir ? [`Dir: ${dir}`] : undefined,
    };
  }

  // 4. MailMessage
  if (rawType === "mailmessage" || rawType === "mail-message" || obj.NetworkMessageId || obj.Subject) {
    const subj = str(obj.Subject ?? obj.subject) || "Email Message";
    const sender = str(obj.Sender ?? obj.P1Sender ?? obj.sender);
    const senderIp = str(obj.SenderIP ?? obj.senderIp);
    const rcpt = str(obj.Recipient ?? obj.recipient);
    const action = str(obj.DeliveryAction ?? obj.deliveryAction);
    const badges = [
      sender ? `From: ${sender}` : "",
      senderIp ? `Sender IP: ${senderIp}` : "",
      rcpt ? `To: ${rcpt}` : "",
      action ? `Delivery: ${action}` : "",
    ].filter(Boolean);
    return {
      kind: "email",
      label: subj,
      chipLabel: subj.length > 34 ? `${subj.slice(0, 34)}…` : subj,
      huntIndicator: sender || senderIp || subj,
      rawType: "mailMessage",
      badges,
    };
  }

  // 5. Mailbox
  if (rawType === "mailbox" || obj.MailboxPrimaryAddress) {
    const mbx = str(obj.MailboxPrimaryAddress ?? obj.Upn ?? obj.DisplayName);
    if (!mbx) return null;
    const disp = str(obj.DisplayName);
    return {
      kind: "mailbox",
      label: mbx,
      chipLabel: mbx,
      huntIndicator: mbx,
      rawType: "mailbox",
      badges: disp && disp !== mbx ? [disp] : undefined,
    };
  }

  // 6. Registry
  if (rawType.includes("registry") || obj.Key) {
    const key = str(obj.Key ?? obj.key);
    const valName = str(obj.ValueName ?? obj.valueName);
    if (!key) return null;
    return {
      kind: "registry",
      label: valName ? `${key}\\${valName}` : key,
      chipLabel: valName || key.split("\\").pop() || key,
      huntIndicator: key,
      rawType: "registry",
      codeBlock: str(obj.Value) || undefined,
    };
  }

  // 7. Cloud Logon Session
  if (rawType.includes("logon-session")) {
    const sid = str(obj.SessionId);
    const ua = str(obj.UserAgent);
    if (!sid && !ua) return null;
    return {
      kind: "cloud",
      label: sid ? `Session ${sid.slice(0, 18)}` : "Cloud Logon Session",
      chipLabel: "Cloud Session",
      huntIndicator: sid || ua,
      rawType,
      badges: ua ? [`UA: ${ua.slice(0, 48)}`] : undefined,
    };
  }

  // 8. Host / Machine
  if (rawType.includes("host") || rawType.includes("machine") || rawType.includes("vm") || rawType.includes("device") || obj.HostName) {
    const host = str(obj.HostName ?? obj.hostName ?? obj.FriendlyName ?? obj.ComputerDnsName ?? obj.Name);
    const dns = str(obj.DnsDomain ?? obj.dnsDomain);
    const fqdn = host && dns && !host.includes(dns) ? `${host}.${dns}` : host || dns;
    if (!fqdn) return null;
    const osFam = str(obj.OSFamily ?? obj.osFamily);
    const osVer = str(obj.OSVersion ?? obj.osVersion);
    const privIp = str(obj.LastIpAddress ?? obj.lastIpAddress);
    const extIp = str(obj.LastExternalIpAddress ?? obj.lastExternalIpAddress);
    const arcId = str(obj.AzureID ?? obj.ResourceId);
    const badges = [
      osFam ? `OS: ${osFam}${osVer ? ` (${osVer})` : ""}` : "",
      privIp ? `IP: ${privIp}` : "",
      extIp ? `Ext IP: ${extIp}` : "",
      arcId ? `Arc/ARM: ${arcId.split("/").pop()}` : "",
    ].filter(Boolean);
    return {
      kind: "host",
      label: fqdn,
      chipLabel: osFam ? `${host || fqdn} (${osFam})` : host || fqdn,
      huntIndicator: host || fqdn,
      rawType,
      badges,
    };
  }

  // 9. URL
  if (rawType === "url" || obj.Url || obj.url) {
    const u = str(obj.Url ?? obj.url);
    if (!u) return null;
    return { kind: "url", label: u, chipLabel: u, huntIndicator: u, rawType: "url" };
  }

  // 10. Generic IP / Account / Cloud Resource fallback
  const candidates = [
    obj.value,
    obj.address,
    obj.Address,
    obj.ipAddress,
    obj.IpAddress,
    obj.upn,
    obj.userPrincipalName,
    obj.UserPrincipalName,
    obj.accountName,
    obj.AccountName,
    obj.friendlyName,
    obj.FriendlyName,
    obj.name,
    obj.Name,
    obj.resourceId,
    obj.ResourceId,
    obj.id,
  ];
  let label = "";
  for (const c of candidates) {
    const s = str(c);
    if (s) {
      label = s;
      break;
    }
  }
  if (!label) return null;

  if (rawType.includes("ip") || /^\d{1,3}(\.\d{1,3}){3}/.test(label)) {
    return { kind: "ip", label, chipLabel: label, huntIndicator: label, rawType };
  }
  if (rawType.includes("account") || rawType.includes("user") || rawType.includes("identity") || label.includes("@")) {
    const dom = str(obj.DnsDomain ?? obj.NTDomain);
    const sid = str(obj.Sid);
    const badges = [
      dom ? `Host/Domain: ${dom}` : "",
      sid ? `UID/SID: ${sid}` : "",
    ].filter(Boolean);
    return { kind: "user", label, chipLabel: label, huntIndicator: label, rawType, badges };
  }
  if (rawType.includes("cloud") || rawType.includes("azure") || rawType.includes("aws") || rawType.includes("role") || rawType.includes("resource") || label.startsWith("/subscriptions/")) {
    const leaf = label.startsWith("/") ? label.split("/").filter(Boolean).pop() || label : label;
    return { kind: "cloud", label, chipLabel: leaf, huntIndicator: label, rawType };
  }
  return { kind: "other", label, chipLabel: label, huntIndicator: label, rawType };
}

function entityChipMeta(kind: EntityKind): { icon: string; cls: string; typeTitle: string } {
  switch (kind) {
    case "ip":
      return { icon: "🌐", cls: "border-rose-200 bg-rose-50/80 text-rose-800", typeTitle: "IP Address" };
    case "user":
      return { icon: "👤", cls: "border-indigo-200 bg-indigo-50/80 text-indigo-800", typeTitle: "Account / Identity" };
    case "mailbox":
      return { icon: "📬", cls: "border-blue-200 bg-blue-50/80 text-blue-800", typeTitle: "Mailbox" };
    case "email":
      return { icon: "✉️", cls: "border-amber-200 bg-amber-50/80 text-amber-900", typeTitle: "Email Message" };
    case "host":
      return { icon: "💻", cls: "border-sky-200 bg-sky-50/80 text-sky-800", typeTitle: "Host / Endpoint" };
    case "process":
      return { icon: "⚙️", cls: "border-emerald-200 bg-emerald-50/80 text-emerald-900", typeTitle: "Process Execution" };
    case "file":
      return { icon: "📄", cls: "border-slate-300 bg-slate-50 text-slate-800", typeTitle: "File" };
    case "hash":
      return { icon: "#️⃣", cls: "border-purple-200 bg-purple-50/80 text-purple-900", typeTitle: "File Hash" };
    case "url":
      return { icon: "🔗", cls: "border-cyan-200 bg-cyan-50/80 text-cyan-900", typeTitle: "URL" };
    case "registry":
      return { icon: "🗝️", cls: "border-orange-200 bg-orange-50/80 text-orange-900", typeTitle: "Registry Key" };
    case "cloud":
      return { icon: "☁️", cls: "border-violet-200 bg-violet-50/80 text-violet-800", typeTitle: "Cloud Resource / Session" };
    default:
      return { icon: "🔹", cls: "border-gray-200 bg-gray-50 text-gray-700", typeTitle: "Entity" };
  }
}

function severityBadgeCls(sev: string): string {
  const s = (sev || "").toLowerCase();
  if (s === "high" || s === "critical") return "border-rose-200 bg-rose-50 text-rose-700";
  if (s === "medium") return "border-amber-200 bg-amber-50 text-amber-800";
  if (s === "low") return "border-sky-200 bg-sky-50 text-sky-700";
  return "border-slate-200 bg-slate-100 text-slate-600";
}

function statusBadgeCls(st: string): string {
  const s = (st || "").toLowerCase();
  if (s === "new") return "border-blue-200 bg-blue-50 text-blue-700";
  if (s === "active") return "border-emerald-200 bg-emerald-50 text-emerald-700";
  if (s === "closed") return "border-gray-200 bg-gray-100 text-gray-500";
  return "border-gray-200 bg-gray-50 text-gray-700";
}

function watchlistTagMeta(tag: string): { icon: string; cls: string } {
  const lower = tag.toLowerCase();
  if (lower.includes("vip") || lower.includes("exec")) {
    return { icon: "👑", cls: "border-amber-300 bg-amber-50 text-amber-900" };
  }
  if (lower.includes("crown") || lower.includes("jewel") || lower.includes("critical") || lower.includes("prod")) {
    return { icon: "💎", cls: "border-fuchsia-300 bg-fuchsia-50 text-fuchsia-900" };
  }
  if (lower.includes("scanner") || lower.includes("benign") || lower.includes("authorized")) {
    return { icon: "🛰️", cls: "border-sky-300 bg-sky-50 text-sky-900" };
  }
  return { icon: "🏷️", cls: "border-violet-200 bg-violet-50 text-violet-800" };
}

function triageScoreMeta(score: number): {
  stroke: string;
  badgeCls: string;
  tierLabel: string;
} {
  const clamped = Math.max(0, Math.min(100, Math.round(score || 0)));
  if (clamped >= 80) {
    return {
      stroke: "#e11d48",
      badgeCls: "border-rose-200 bg-rose-50 text-rose-800",
      tierLabel: "Critical Priority",
    };
  }
  if (clamped >= 60) {
    return {
      stroke: "#d97706",
      badgeCls: "border-amber-200 bg-amber-50 text-amber-800",
      tierLabel: "High Priority",
    };
  }
  if (clamped >= 35) {
    return {
      stroke: "#0284c7",
      badgeCls: "border-sky-200 bg-sky-50 text-sky-800",
      tierLabel: "Elevated",
    };
  }
  return {
    stroke: "#64748b",
    badgeCls: "border-slate-200 bg-slate-100 text-slate-700",
    tierLabel: "Low / Routine",
  };
}

function TriageScoreRing({
  score,
  size = 44,
  darkSurface = false,
}: {
  score: number;
  size?: number;
  darkSurface?: boolean;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(Number.isFinite(score) ? score : 0)));
  const meta = triageScoreMeta(clamped);
  const strokeWidth = size >= 52 ? 5 : 4;
  const radius = (size - strokeWidth * 2) / 2;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (clamped / 100) * circumference;

  return (
    <div
      className="relative inline-flex shrink-0 items-center justify-center"
      style={{ width: size, height: size }}
      title={`Composite AI Triage Score: ${clamped}/100 (${meta.tierLabel})`}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={darkSurface ? "rgba(255,255,255,0.2)" : "#e2e8f0"}
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={meta.stroke}
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          strokeLinecap="round"
        />
      </svg>
      <span className={`absolute font-mono text-xs font-bold ${darkSurface ? "text-white" : "text-gray-900"}`}>
        {clamped}
      </span>
    </div>
  );
}

function relativeTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "—";
  const sec = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (sec < 60) return "just now";
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}

function severityRank(sev: string): number {
  const s = (sev || "").toLowerCase();
  if (s === "critical") return 5;
  if (s === "high") return 4;
  if (s === "medium") return 3;
  if (s === "low") return 2;
  return 1;
}

function formatInsightsValue(val: unknown): string {
  if (!val) return "";
  if (typeof val === "string") return val;
  if (Array.isArray(val)) return val.map((x) => String(x)).join(", ");
  if (typeof val === "object") {
    return Object.entries(val as Record<string, unknown>)
      .filter(([, v]) => v !== false && v !== null && v !== "" && v !== undefined)
      .map(([k, v]) => (v === true ? k : `${k}: ${String(v)}`))
      .join(" · ");
  }
  return String(val);
}

// ----------------------------------------------------------------- Incident Detail Drawer
function IncidentDetailDrawer({
  seedIncident,
  onClose,
  canChat,
  canWarRoom,
  canTriage,
  canPromoteCase,
  canProposeSoar,
}: {
  seedIncident: SentinelIncidentItem;
  onClose: () => void;
  canChat: boolean;
  canWarRoom: boolean;
  canTriage: boolean;
  canPromoteCase: boolean;
  canProposeSoar: boolean;
}) {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [actionMsg, setActionMsg] = useState<{ text: string; ok: boolean; caseId?: string } | null>(null);
  const [triageRecommendations, setTriageRecommendations] = useState<IncidentRecommendedAction[]>([]);
  const [launchingWarRoom, setLaunchingWarRoom] = useState(false);

  const wsId = seedIncident.workspace_id;
  const incNum = seedIncident.incident_number;

  const detailQ = useQuery({
    queryKey: ["incidentDetail", wsId, incNum],
    queryFn: () => api.incidentDetail(wsId, incNum),
    staleTime: 15_000,
    retry: false,
  });

  const xdrEnrichQ = useQuery({
    queryKey: ["incidentXdrEnrichment", wsId, incNum],
    queryFn: () => api.incidentXdrEnrichment(wsId, incNum),
    staleTime: 45_000,
    retry: false,
  });
  const [checkedTasks, setCheckedTasks] = useState<Record<string, boolean>>({});

  const triageMut = useMutation({
    mutationFn: () => api.triageIncident(wsId, incNum),
    onSuccess: (res) => {
      setTriageRecommendations(Array.isArray(res.recommended_actions) ? res.recommended_actions : []);
      setActionMsg({ text: "AI Triage analysis completed and scored.", ok: true });
      void qc.invalidateQueries({ queryKey: ["incidentDetail", wsId, incNum] });
      void qc.invalidateQueries({ queryKey: ["incidents"] });
    },
    onError: (err) => {
      setActionMsg({ text: `AI Triage failed: ${formatError(err)}`, ok: false });
    },
  });

  const promoteMut = useMutation({
    mutationFn: () => api.promoteIncidentToCase(wsId, incNum),
    onSuccess: (res) => {
      const createdCase: Partial<CaseFile> | undefined = res?.case;
      void qc.invalidateQueries({ queryKey: ["cases"] });
      void qc.invalidateQueries({ queryKey: ["incidentDetail", wsId, incNum] });
      if (createdCase?.id) {
        navigate(`/cases/${encodeURIComponent(createdCase.id)}`);
      } else {
        setActionMsg({ text: "Promoted Sentinel Incident to Forensic Case File.", ok: true });
      }
    },
    onError: (err) => {
      setActionMsg({ text: `Could not promote to case: ${formatError(err)}`, ok: false });
    },
  });

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const incident = triageMut.data?.incident ?? detailQ.data?.incident ?? seedIncident;
  const aiSummary = triageMut.data?.ai_summary ?? incident.ai_summary ?? "";
  const rawEntitiesSource =
    (Array.isArray(detailQ.data?.entities) && detailQ.data.entities.length > 0
      ? detailQ.data.entities
      : incident.entities_json) ?? [];
  const entities = useMemo(
    () =>
      (Array.isArray(rawEntitiesSource) ? rawEntitiesSource : [])
        .map(normalizeEntity)
        .filter((e): e is NormalizedEntity => e !== null),
    [rawEntitiesSource],
  );
  const compactEntities = useMemo(
    () => entities.filter((e) => !e.codeBlock && (!e.badges || e.badges.length === 0)),
    [entities],
  );
  const detailedEntities = useMemo(
    () => entities.filter((e) => Boolean(e.codeBlock) || (e.badges && e.badges.length > 0)),
    [entities],
  );
  const alerts = useMemo<SentinelIncidentAlert[]>(() => {
    const src =
      Array.isArray(detailQ.data?.alerts) && detailQ.data.alerts.length > 0
        ? detailQ.data.alerts
        : incident.alerts_json;
    return Array.isArray(src) ? (src as SentinelIncidentAlert[]) : [];
  }, [detailQ.data?.alerts, incident.alerts_json]);
  const comments = useMemo<SentinelIncidentComment[]>(() => {
    const src =
      Array.isArray(detailQ.data?.comments) && detailQ.data.comments.length > 0
        ? detailQ.data.comments
        : incident.comments;
    return Array.isArray(src) ? src : [];
  }, [detailQ.data?.comments, incident.comments]);
  const tasks = useMemo<SentinelIncidentTask[]>(
    () => (Array.isArray(incident.tasks) ? incident.tasks : []),
    [incident.tasks],
  );
  const uebaList: IncidentUebaAnomaly[] = Array.isArray(detailQ.data?.ueba_anomalies)
    ? detailQ.data.ueba_anomalies
    : [];
  const linkedCases: Partial<CaseFile>[] = Array.isArray(detailQ.data?.linked_cases)
    ? detailQ.data.linked_cases
    : [];
  const linkedSoar = Array.isArray(detailQ.data?.linked_soar_actions)
    ? detailQ.data.linked_soar_actions
    : [];
  const tactics = Array.isArray(incident.mitre_tactics_json) ? incident.mitre_tactics_json : [];
  const techniques = Array.isArray(incident.mitre_techniques_json) ? incident.mitre_techniques_json : [];
  const watchlistTags = Array.isArray(incident.watchlist_tags_json) ? incident.watchlist_tags_json : [];
  const labels = Array.isArray(incident.labels) ? incident.labels : [];
  const alertProducts = Array.isArray(incident.alert_product_names) ? incident.alert_product_names : [];
  const scoreMeta = triageScoreMeta(incident.ai_triage_score ?? 0);
  const ownerDisplay = incident.assigned_to
    ? incident.owner_upn && incident.owner_upn !== incident.assigned_to
      ? `${incident.assigned_to} (${incident.owner_upn})`
      : incident.assigned_to
    : incident.owner_upn || "Unassigned";

  function openInHuntChat(customPrompt?: string) {
    const entitySummary = entities.slice(0, 5).map((e) => e.label).join(", ");
    const prompt =
      customPrompt ||
      `Investigate Microsoft Sentinel Incident #${incident.incident_number} ("${incident.title}") in workspace ${incident.workspace_name || incident.workspace_id}. Correlate alerts, UEBA anomalies, Watchlists, and entities${entitySummary ? ` (${entitySummary})` : ""} to determine root cause and blast radius.`;
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          connectionId: incident.workspace_id || undefined,
          prompt,
          thinkingLevel: "normal",
        }),
      );
    } catch {
      /* ignore storage errors */
    }
    navigate("/chat");
  }

  async function launchWarRoom() {
    const entitySummary = entities.slice(0, 5).map((e) => e.label).join(", ");
    const seedPrompt = `Run full 6-specialist SOC War Room investigation on Sentinel Incident #${incident.incident_number}: ${incident.title}${entitySummary ? ` (key entities: ${entitySummary})` : ""}. Verify hypotheses with the Devil's Advocate Skeptic and construct the MITRE ATT&CK kill chain.`;
    if (!canWarRoom) {
      navigate(
        `/warroom?workspace=${encodeURIComponent(incident.workspace_id)}&incident=${incident.incident_number}&seed=${encodeURIComponent(seedPrompt)}`,
      );
      return;
    }
    setLaunchingWarRoom(true);
    try {
      const created = await api.createWarRoomRun({
        workspace_id: incident.workspace_id || undefined,
        incident_number: incident.incident_number,
        seed_prompt: seedPrompt,
        background: true,
      });
      qc.setQueryData(["warroomRun", created.id], created);
      qc.setQueryData<{ runs: Array<Record<string, unknown>> }>(["warroomRuns"], (prev) => {
        const rest = (prev?.runs ?? []).filter((r) => r.id !== created.id);
        return { runs: [created as unknown as Record<string, unknown>, ...rest] };
      });
      void qc.invalidateQueries({ queryKey: ["warroomRuns"] });
      navigate(`/warroom/${encodeURIComponent(created.id)}`);
    } catch {
      navigate(
        `/warroom?workspace=${encodeURIComponent(incident.workspace_id)}&incident=${incident.incident_number}&seed=${encodeURIComponent(seedPrompt)}`,
      );
    } finally {
      setLaunchingWarRoom(false);
    }
  }

  function stageSoarContainment(presetActionType?: string, presetTarget?: string) {
    const ipEntity = entities.find((e) => e.kind === "ip");
    const userEntity = entities.find((e) => e.kind === "user");
    const actionType =
      presetActionType ||
      (ipEntity ? "network_block_ip" : userEntity ? "entra_revoke_sessions" : "incident_update");
    const target =
      presetTarget ||
      ipEntity?.label ||
      userEntity?.label ||
      incident.incident_arm_id ||
      String(incident.incident_number);
    const params = new URLSearchParams();
    params.set("stage", "1");
    if (incident.workspace_id) params.set("workspace_id", incident.workspace_id);
    if (incident.incident_arm_id) params.set("incident_arm_id", incident.incident_arm_id);
    params.set("incident_number", String(incident.incident_number));
    params.set("action_type", actionType);
    params.set("target", target);
    if (linkedCases[0]?.id) params.set("case_id", linkedCases[0].id);
    navigate(`/approvals?${params.toString()}`);
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]" onClick={onClose}>
      <aside
        className="flex h-full w-full max-w-4xl flex-col overflow-x-hidden border-l border-gray-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="border-b border-slate-200 bg-linear-to-r from-slate-50 via-white to-indigo-50/40 px-5 py-4 text-slate-900">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded-md border border-slate-300 bg-white px-2 py-0.5 font-mono font-bold text-slate-900">
                  Incident #{incident.incident_number}
                </span>
                <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${severityBadgeCls(incident.severity)}`}>
                  {incident.severity}
                </span>
                <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${statusBadgeCls(incident.status)}`}>
                  {incident.status}
                </span>
                <span className="rounded-full border border-slate-200 bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700">
                  🏢 {incident.workspace_name || incident.workspace_id}
                </span>
                {incident.provider_name && (
                  <span className="rounded-full border border-sky-200 bg-sky-50 px-2 py-0.5 text-[11px] font-semibold text-sky-900">
                    🛡️ {incident.provider_name}
                    {incident.provider_incident_id && incident.provider_incident_id !== String(incident.incident_number)
                      ? ` #${incident.provider_incident_id}`
                      : ""}
                  </span>
                )}
                {incident.classification && (
                  <span className="rounded-full border border-violet-200 bg-violet-50 px-2 py-0.5 text-[11px] font-semibold text-violet-900">
                    {incident.classification}
                    {incident.classification_reason ? ` · ${incident.classification_reason}` : ""}
                  </span>
                )}
              </div>
              <h2 className="mt-2 wrap-anywhere text-base font-bold leading-snug text-slate-900">
                {incident.title}
              </h2>
              <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-600">
                <span>Owner: <b className="text-slate-900">{ownerDisplay}</b></span>
                <span>· Alerts: <b className="text-slate-900">{Math.max(incident.alert_count ?? 0, alerts.length)}</b></span>
                <span>· Entities: <b className="text-slate-900">{entities.length}</b></span>
                {(comments.length > 0 || (incident.comments_count ?? 0) > 0) && (
                  <span>· Comments: <b className="text-slate-900">{Math.max(comments.length, incident.comments_count ?? 0)}</b></span>
                )}
                {incident.created_time_utc && (
                  <span title={formatUtcTooltip(incident.created_time_utc)}>
                    · Created <b className="font-mono text-slate-900">{formatIncidentDateTime(incident.created_time_utc)}</b> ({relativeTime(incident.created_time_utc)})
                  </span>
                )}
                {incident.incident_arm_id && (
                  <CopyButton
                    content={incident.incident_arm_id}
                    title="Copy Sentinel Incident ARM ID"
                    label="ARM ID"
                    className="inline-flex items-center gap-1 rounded-sm border border-slate-300 bg-white px-1.5 py-0.5 text-[10px] font-semibold text-slate-700 hover:bg-slate-100"
                  />
                )}
              </div>
            </div>

            <div className="flex items-center gap-3">
              <div className="flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-3 py-1.5 shadow-2xs">
                <TriageScoreRing score={incident.ai_triage_score ?? 0} size={42} />
                <div className="text-left">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">AI Triage</div>
                  <div className="text-xs font-bold text-slate-900">{scoreMeta.tierLabel}</div>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close incident drawer"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              >
                ✕
              </button>
            </div>
          </div>

          {/* 1-Click Escalation, Portal Deep-Links & Response Bar */}
          <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-200/80 pt-3">
            <button
              type="button"
              onClick={() => void launchWarRoom()}
              disabled={launchingWarRoom}
              className="inline-flex items-center gap-1.5 rounded-lg bg-violet-600 px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-violet-700 disabled:opacity-60"
            >
              <span>🕵️</span>
              <span>{launchingWarRoom ? "Launching War Room…" : "Launch SOC War Room"}</span>
            </button>

            {canChat && (
              <button
                type="button"
                onClick={() => openInHuntChat()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-indigo-700"
              >
                <span>💬</span>
                <span>Open in Hunt Chat</span>
              </button>
            )}

            {linkedCases[0]?.id || incident.linked_case_id ? (
              <Link
                to={`/cases/${encodeURIComponent((linkedCases[0]?.id || incident.linked_case_id) as string)}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-900 transition hover:bg-emerald-100"
              >
                <span>🗂️</span>
                <span>Open Incident Workspace →</span>
              </Link>
            ) : (
              <button
                type="button"
                onClick={() => promoteMut.mutate()}
                disabled={!canPromoteCase || promoteMut.isPending}
                title={!canPromoteCase ? "Requires cases.write permission" : "Open collaborative Incident Workspace (Chats + Query Playbook + Files + Exports)"}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 transition hover:bg-slate-50 disabled:opacity-50"
              >
                <span>🗂️</span>
                <span>{promoteMut.isPending ? "Opening…" : "Open Incident Workspace"}</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => stageSoarContainment()}
              disabled={!canProposeSoar}
              title={!canProposeSoar ? "Requires soar.propose permission" : "Stage approval-gated SOAR containment action"}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-950 transition hover:bg-amber-100 disabled:opacity-50"
            >
              <span>🛡️</span>
              <span>Stage SOAR Containment</span>
            </button>

            {incident.incident_url && (
              <a
                href={incident.incident_url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 rounded-lg border border-sky-200 bg-sky-50 px-2.5 py-1.5 text-xs font-semibold text-sky-900 transition hover:bg-sky-100"
                title="Open native incident in Azure Portal / Microsoft Sentinel"
              >
                <span>Sentinel Portal ↗</span>
              </a>
            )}
            {incident.provider_incident_url && (
              <a
                href={incident.provider_incident_url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 rounded-lg border border-cyan-200 bg-cyan-50 px-2.5 py-1.5 text-xs font-semibold text-cyan-900 transition hover:bg-cyan-100"
                title="Open correlated incident in Microsoft Defender XDR"
              >
                <span>Defender XDR ↗</span>
              </a>
            )}
          </div>
        </div>

        {/* Body */}
        <div className="min-h-0 min-w-0 flex-1 space-y-4 overflow-x-hidden overflow-y-auto bg-gray-50 p-5">
          {actionMsg && (
            <div
              className={`flex items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
                actionMsg.ok
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-red-200 bg-red-50 text-red-700"
              }`}
            >
              <span>{actionMsg.text}</span>
              <button
                type="button"
                onClick={() => setActionMsg(null)}
                className="text-current opacity-60 hover:opacity-100"
              >
                ✕
              </button>
            </div>
          )}

          {/* Watchlist Tags, Labels, Alert Products & MITRE ATT&CK Strip */}
          {(watchlistTags.length > 0 || tactics.length > 0 || techniques.length > 0 || labels.length > 0 || alertProducts.length > 0) && (
            <div className="rounded-xl border bg-white p-3.5 shadow-2xs">
              <div className="flex flex-wrap items-center gap-1.5">
                {watchlistTags.map((tag) => {
                  const m = watchlistTagMeta(tag);
                  return (
                    <span
                      key={tag}
                      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${m.cls}`}
                    >
                      <span>{m.icon}</span>
                      <span>{tag}</span>
                    </span>
                  );
                })}
                {labels.map((lb) => (
                  <span
                    key={`lbl-${lb}`}
                    className="rounded-full border border-teal-200 bg-teal-50 px-2.5 py-0.5 text-[11px] font-medium text-teal-800"
                  >
                    🏷️ {lb}
                  </span>
                ))}
                {alertProducts.map((prod) => (
                  <span
                    key={`prod-${prod}`}
                    className="rounded-full border border-sky-200 bg-sky-50 px-2.5 py-0.5 text-[11px] font-medium text-sky-800"
                  >
                    📡 {prod}
                  </span>
                ))}
                {tactics.map((tactic) => (
                  <span
                    key={tactic}
                    className="rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-[11px] font-medium text-indigo-800"
                  >
                    🎯 {tactic}
                  </span>
                ))}
                {techniques.map((tech) => (
                  <span
                    key={tech}
                    className="rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-700"
                  >
                    {tech}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Native Sentinel Disposition & Audit Timestamps Card */}
          <section className="rounded-xl border bg-white p-4 shadow-2xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                Sentinel Metadata, Timeline & Disposition
              </h3>
              {detailQ.isFetching && (
                <span className="text-[11px] text-gray-400">Syncing live Sentinel metadata…</span>
              )}
            </div>

            {(incident.classification || incident.classification_reason || incident.classification_comment) && (
              <div className="mt-2.5 rounded-lg border border-violet-200 bg-violet-50/55 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-violet-950">Closure / Classification:</span>
                    {incident.classification && (
                      <span className="rounded-full border border-violet-300 bg-white px-2 py-0.5 font-semibold text-violet-900">
                        {incident.classification}
                      </span>
                    )}
                    {incident.classification_reason && (
                      <span className="rounded-full border border-violet-200 bg-violet-100/70 px-2 py-0.5 font-medium text-violet-800">
                        {incident.classification_reason}
                      </span>
                    )}
                  </div>
                  {incident.closed_time_utc && (
                    <span
                      className="font-mono text-[11px] text-violet-800"
                      title={formatUtcTooltip(incident.closed_time_utc)}
                    >
                      Closed {formatIncidentDateTime(incident.closed_time_utc)}
                    </span>
                  )}
                </div>
                {incident.classification_comment && (
                  <p className="mt-1.5 whitespace-pre-line wrap-anywhere text-xs leading-relaxed text-gray-800">
                    <span className="font-semibold text-gray-700">Analyst Note: </span>
                    {incident.classification_comment}
                  </p>
                )}
              </div>
            )}

            <div className="mt-3 grid grid-cols-2 gap-2.5 text-xs sm:grid-cols-3">
              <div className="rounded-lg border border-gray-100 bg-gray-50/80 px-3 py-2">
                <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">Created Time</div>
                <div
                  className="mt-0.5 font-mono text-[11px] font-semibold text-gray-900"
                  title={formatUtcTooltip(incident.created_time_utc)}
                >
                  {formatIncidentDateTime(incident.created_time_utc)}
                </div>
              </div>
              <div className="rounded-lg border border-gray-100 bg-gray-50/80 px-3 py-2">
                <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">First Activity</div>
                <div
                  className="mt-0.5 font-mono text-[11px] font-semibold text-gray-900"
                  title={formatUtcTooltip(incident.first_activity_utc || incident.created_time_utc)}
                >
                  {formatIncidentDateTime(incident.first_activity_utc || incident.created_time_utc)}
                </div>
              </div>
              <div className="rounded-lg border border-gray-100 bg-gray-50/80 px-3 py-2">
                <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">Last Activity</div>
                <div
                  className="mt-0.5 font-mono text-[11px] font-semibold text-gray-900"
                  title={formatUtcTooltip(incident.last_activity_utc || incident.last_modified_utc)}
                >
                  {formatIncidentDateTime(incident.last_activity_utc || incident.last_modified_utc)}
                </div>
              </div>
              <div className="rounded-lg border border-gray-100 bg-gray-50/80 px-3 py-2">
                <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">Last Modified</div>
                <div
                  className="mt-0.5 font-mono text-[11px] font-semibold text-gray-900"
                  title={formatUtcTooltip(incident.last_modified_utc)}
                >
                  {formatIncidentDateTime(incident.last_modified_utc)}
                </div>
                {incident.modified_by && (
                  <div className="truncate text-[10px] text-gray-500" title={incident.modified_by}>
                    by {incident.modified_by}
                  </div>
                )}
              </div>
              <div className="rounded-lg border border-gray-100 bg-gray-50/80 px-3 py-2">
                <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">Closed Time</div>
                <div
                  className="mt-0.5 font-mono text-[11px] font-semibold text-gray-900"
                  title={formatUtcTooltip(incident.closed_time_utc)}
                >
                  {incident.closed_time_utc ? formatIncidentDateTime(incident.closed_time_utc) : "Open / Active"}
                </div>
              </div>
              <div className="rounded-lg border border-gray-100 bg-gray-50/80 px-3 py-2">
                <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">Provider & Source</div>
                <div className="mt-0.5 truncate text-[11px] font-semibold text-gray-900">
                  {incident.provider_name || alertProducts[0] || "Microsoft Sentinel"}
                </div>
                {incident.provider_incident_id && (
                  <div className="break-all font-mono text-[10px] text-gray-500">
                    Provider ID: {incident.provider_incident_id}
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* AI Triage Summary Section */}
          <section className="rounded-xl border border-indigo-200/80 bg-white p-4 shadow-2xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-base">✨</span>
                <div>
                  <h3 className="text-sm font-semibold text-gray-900">AI Triage Summary & Priority Assessment</h3>
                  <p className="text-[11px] text-gray-500">
                    Composite deterministic + LLM triage synthesizing Watchlists, Threat Intel, UEBA priority, and historical FP rate.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => triageMut.mutate()}
                disabled={!canTriage || triageMut.isPending}
                title={!canTriage ? "Requires incidents.triage permission" : "Generate or refresh AI triage summary"}
                className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-300 bg-indigo-50 px-3 py-1.5 text-xs font-semibold text-indigo-800 transition hover:bg-indigo-100 disabled:opacity-50"
              >
                <span>✨</span>
                <span>{triageMut.isPending ? "Running AI Triage…" : "Run AI Triage"}</span>
              </button>
            </div>

            {aiSummary ? (
              <div className="prose-chat mt-3 min-w-0 overflow-hidden rounded-lg border border-indigo-100 bg-indigo-50/35 p-3 wrap-anywhere text-xs text-gray-800">
                <Markdown>{aiSummary}</Markdown>
              </div>
            ) : (
              <div className="mt-3 rounded-lg border border-dashed border-gray-200 bg-gray-50 px-3 py-4 text-center text-xs text-gray-500">
                No AI narrative generated yet for Incident #{incident.incident_number}. Click <b>✨ Run AI Triage</b> above to synthesize correlated alerts, UEBA signals, and recommended response steps.
              </div>
            )}

            {triageRecommendations.length > 0 && (
              <div className="mt-3 space-y-1.5 border-t pt-3">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-gray-500">
                  Recommended Response Actions
                </div>
                {triageRecommendations.map((rec, idx) => {
                  if (typeof rec === "string") {
                    return (
                      <div key={idx} className="flex items-center justify-between gap-2 rounded-lg border bg-gray-50 px-3 py-2 text-xs text-gray-800">
                        <span>• {rec}</span>
                      </div>
                    );
                  }
                  const label = rec.title || rec.label || rec.description || rec.action_type || "Recommended action";
                  const target = rec.target_id || "";
                  return (
                    <div key={idx} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-gray-50 px-3 py-2 text-xs">
                      <div className="min-w-0 flex-1">
                        <div className="font-medium text-gray-900">
                          {label}
                          {target && (
                            <code className="ml-1.5 rounded-sm bg-white px-1.5 py-0.5 font-mono text-[11px] text-gray-700">
                              {target}
                            </code>
                          )}
                        </div>
                        {rec.reason && <div className="mt-0.5 text-[11px] text-gray-500">{rec.reason}</div>}
                      </div>
                      {canProposeSoar && (rec.action_type || target) && (
                        <button
                          type="button"
                          onClick={() => stageSoarContainment(rec.action_type, target)}
                          className="rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-900 hover:bg-amber-100"
                        >
                          🛡️ Stage in SOAR →
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Incident Description */}
          {incident.description && (
            <section className="min-w-0 overflow-hidden rounded-xl border bg-white p-4 shadow-2xs">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                Sentinel Incident Description
              </h3>
              <p className="mt-1.5 whitespace-pre-line wrap-anywhere text-xs leading-relaxed text-gray-700">
                {incident.description}
              </p>
            </section>
          )}

          {/* Blast-Radius Entities & Forensic Evidence */}
          <section className="rounded-xl border bg-white p-4 shadow-2xs">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                Mapped Entities & Evidence ({entities.length})
              </h3>
              {entities[0] && (
                <Link
                  to={`/graph?workspace=${encodeURIComponent(incident.workspace_id)}&indicator=${encodeURIComponent(entities[0].huntIndicator)}&incident=${incident.incident_number}`}
                  className="text-[11px] font-semibold text-brand hover:underline"
                >
                  🕸️ Open Blast-Radius Attack Graph →
                </Link>
              )}
            </div>
            {entities.length === 0 ? (
              <div className="mt-2 text-xs text-gray-400">
                {detailQ.isLoading ? "Loading Sentinel incident entities…" : "No mapped entities attached to this incident."}
              </div>
            ) : (
              <div className="mt-2.5 space-y-2.5">
                {compactEntities.length > 0 && (
                  <div className="flex flex-wrap gap-2">
                    {compactEntities.map((ent, idx) => {
                      const m = entityChipMeta(ent.kind);
                      return (
                        <div
                          key={`compact-${ent.label}-${idx}`}
                          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs ${m.cls}`}
                          title={`${m.typeTitle}: ${ent.label}`}
                        >
                          <span>{m.icon}</span>
                          <span className="font-mono font-semibold break-all">{ent.label}</span>
                          <CopyButton
                            content={ent.huntIndicator}
                            title={`Copy ${ent.huntIndicator}`}
                            className="ml-0.5 opacity-70 hover:opacity-100"
                          />
                          {canChat && (
                            <button
                              type="button"
                              onClick={() =>
                                openInHuntChat(
                                  `Sweep and pivot on indicator "${ent.huntIndicator}" from Sentinel Incident #${incident.incident_number} across all workspace tables.`,
                                )
                              }
                              title="Pivot in Hunt Chat"
                              className="ml-0.5 rounded-sm bg-white/80 px-1.5 py-0.5 text-[10px] font-semibold text-gray-700 hover:bg-white"
                            >
                              Hunt
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                {detailedEntities.length > 0 && (
                  <div className="space-y-2">
                    {detailedEntities.map((ent, idx) => {
                      const m = entityChipMeta(ent.kind);
                      return (
                        <div
                          key={`detail-${ent.label}-${idx}`}
                          className="rounded-lg border border-gray-200 bg-gray-50/75 p-2.5 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                              <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-semibold ${m.cls}`}>
                                <span>{m.icon}</span>
                                <span>{m.typeTitle}</span>
                              </span>
                              <span className="font-mono font-semibold text-gray-900 break-all">{ent.label}</span>
                              {ent.subtitle && (
                                <span className="text-[11px] text-gray-500">· {ent.subtitle}</span>
                              )}
                            </div>
                            <div className="flex items-center gap-1.5">
                              <CopyButton
                                content={ent.codeBlock || ent.huntIndicator}
                                title="Copy indicator / command line"
                                className="rounded-sm border border-gray-200 bg-white px-1.5 py-0.5 text-[10px] text-gray-600 hover:bg-gray-100"
                              />
                              {canChat && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    openInHuntChat(
                                      `Sweep and pivot on ${m.typeTitle.toLowerCase()} "${ent.huntIndicator}" from Sentinel Incident #${incident.incident_number} across all workspace tables.`,
                                    )
                                  }
                                  className="rounded-sm border border-gray-200 bg-white px-2 py-0.5 text-[10px] font-semibold text-gray-700 hover:bg-gray-100"
                                >
                                  Hunt
                                </button>
                              )}
                            </div>
                          </div>
                          {ent.badges && ent.badges.length > 0 && (
                            <div className="mt-1.5 flex flex-wrap gap-1.5">
                              {ent.badges.map((b, bi) => (
                                <span
                                  key={bi}
                                  className="rounded-sm border border-gray-200 bg-white px-1.5 py-0.5 font-mono text-[10px] text-gray-700"
                                >
                                  {b}
                                </span>
                              ))}
                            </div>
                          )}
                          {ent.codeBlock && (
                            <pre className="mt-1.5 max-h-36 overflow-auto rounded-md border border-slate-200 bg-slate-100 p-2 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all text-slate-900">
                              {ent.codeBlock}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Sentinel Incident Comments & Analyst Investigation Log */}
          {(comments.length > 0 || tasks.length > 0 || (incident.comments_count ?? 0) > 0) && (
            <section className="min-w-0 overflow-hidden rounded-xl border bg-white p-4 shadow-2xs">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                  Sentinel Comments & Investigation Log ({comments.length || incident.comments_count || 0})
                </h3>
                {tasks.length > 0 && (
                  <span className="shrink-0 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-800">
                    ✓ {tasks.length} Incident Task{tasks.length === 1 ? "" : "s"}
                  </span>
                )}
              </div>

              {tasks.length > 0 && (
                <div className="mt-2.5 space-y-1.5">
                  {tasks.map((t) => (
                    <div key={t.id} className="flex items-start justify-between gap-2 rounded-lg border border-gray-200 bg-gray-50 px-3 py-2 text-xs">
                      <div className="min-w-0 flex-1 wrap-anywhere">
                        <div className="font-semibold text-gray-900">☑️ {t.title}</div>
                        {t.description && <div className="mt-0.5 text-[11px] text-gray-600">{t.description}</div>}
                      </div>
                      <span className="shrink-0 rounded-full border border-gray-200 bg-white px-2 py-0.5 text-[10px] font-semibold text-gray-700">
                        {t.status || "New"}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {comments.length === 0 ? (
                <div className="mt-2 text-xs text-gray-400">
                  {detailQ.isLoading ? "Loading Sentinel incident comments…" : "No comment text returned."}
                </div>
              ) : (
                <div className="mt-2.5 space-y-2.5">
                  {comments.map((c) => (
                    <div key={c.id} className="min-w-0 overflow-hidden rounded-lg border border-slate-200 bg-slate-50/70 p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 pb-1.5">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-indigo-100 text-[10px] font-bold text-indigo-800">
                            💬
                          </span>
                          <span className="min-w-0 wrap-anywhere font-semibold text-gray-900">
                            {c.author_name || c.author_upn || "Sentinel Automation"}
                          </span>
                          {c.author_upn && c.author_name && c.author_upn !== c.author_name && (
                            <span className="break-all font-mono text-[10px] text-gray-500">({c.author_upn})</span>
                          )}
                        </div>
                        {c.created_time_utc && (
                          <span
                            className="shrink-0 font-mono text-[11px] text-gray-500"
                            title={formatUtcTooltip(c.created_time_utc)}
                          >
                            {formatIncidentDateTime(c.created_time_utc)} · {relativeTime(c.created_time_utc)}
                          </span>
                        )}
                      </div>
                      <div className="prose-chat mt-2 min-w-0 max-w-full overflow-hidden wrap-anywhere text-xs leading-relaxed text-gray-800 [&_a]:break-all">
                        <Markdown>{c.message}</Markdown>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {/* Correlated Alerts */}
          <section className="rounded-xl border bg-white p-4 shadow-2xs">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                Correlated Alerts ({alerts.length || incident.alert_count || 0})
              </h3>
              {detailQ.isFetching && (
                <span className="text-[11px] text-gray-400">Refreshing live bundle…</span>
              )}
            </div>

            {alerts.length === 0 ? (
              <div className="mt-2 text-xs text-gray-400">
                {incident.alert_count > 0
                  ? `${incident.alert_count} alert(s) summarized on incident header. Sync workspace for full alert bodies.`
                  : "No individual alert payloads recorded."}
              </div>
            ) : (
              <div className="mt-2.5 space-y-2.5">
                {alerts.map((al, idx) => {
                  const title =
                    al.AlertName || al.DisplayName || al.title || al.name || `Correlated Alert #${idx + 1}`;
                  const sev = al.AlertSeverity || al.severity || incident.severity;
                  const provider = al.ProductName || al.ProviderName || al.provider || "Microsoft Sentinel";
                  const ts = al.StartTime || al.StartTimeUtc || al.TimeGenerated || al.timestamp_utc;
                  const endTs = al.EndTime || al.EndTimeUtc;
                  const desc = al.Description || al.description || "";
                  const compromised = al.CompromisedEntity ? String(al.CompromisedEntity).trim() : "";
                  const alertLink = al.AlertLink ? String(al.AlertLink).trim() : "";
                  const tacticRaw = al.Tactics ?? al.tactic;
                  const tacticStr = Array.isArray(tacticRaw) ? tacticRaw.join(", ") : tacticRaw ? String(tacticRaw) : "";
                  const techRaw = al.Techniques ?? al.SubTechniques ?? al.techniques;
                  const techStr = Array.isArray(techRaw) ? techRaw.join(", ") : techRaw ? String(techRaw) : "";

                  let remSteps: string[] = [];
                  if (Array.isArray(al.RemediationSteps)) {
                    remSteps = al.RemediationSteps.map((s) => String(s).trim()).filter(Boolean);
                  } else if (typeof al.RemediationSteps === "string" && al.RemediationSteps.trim()) {
                    try {
                      const parsed = JSON.parse(al.RemediationSteps);
                      if (Array.isArray(parsed)) remSteps = parsed.map((s) => String(s).trim()).filter(Boolean);
                      else remSteps = [al.RemediationSteps.trim()];
                    } catch {
                      remSteps = [al.RemediationSteps.trim()];
                    }
                  }

                  let extEntries: [string, string][] = [];
                  const rawExt = al.ExtendedProperties;
                  if (rawExt) {
                    let extObj: Record<string, unknown> | null = null;
                    if (typeof rawExt === "object" && !Array.isArray(rawExt)) {
                      extObj = rawExt as Record<string, unknown>;
                    } else if (typeof rawExt === "string" && rawExt.trim().startsWith("{")) {
                      try {
                        extObj = JSON.parse(rawExt) as Record<string, unknown>;
                      } catch {
                        extObj = null;
                      }
                    }
                    if (extObj) {
                      extEntries = Object.entries(extObj)
                        .filter(([, v]) => v !== null && v !== undefined && String(v).trim() !== "")
                        .map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : String(v)]);
                    }
                  }

                  return (
                    <div key={al.id || al.SystemAlertId || al.alert_id || idx} className="min-w-0 overflow-hidden rounded-lg border border-gray-200 bg-gray-50/70 p-3 text-xs">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                          <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${severityBadgeCls(String(sev))}`}>
                            {String(sev)}
                          </span>
                          <span className="wrap-anywhere font-semibold text-gray-900">{String(title)}</span>
                          {compromised && (
                            <span className="break-all rounded-md border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-800">
                              🎯 {compromised}
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-2 text-[11px] text-gray-500">
                          <span className="font-medium text-gray-700">{String(provider)}</span>
                          {ts && (
                            <span className="font-mono" title={formatUtcTooltip(String(ts))}>
                              · {formatIncidentDateTime(String(ts))}
                            </span>
                          )}
                          {alertLink && (
                            <a
                              href={alertLink}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="rounded-sm border border-sky-200 bg-white px-1.5 py-0.5 text-[10px] font-semibold text-sky-700 hover:bg-sky-50"
                            >
                              Alert ↗
                            </a>
                          )}
                        </div>
                      </div>
                      {(tacticStr || techStr || endTs) && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px]">
                          {tacticStr && <span className="font-medium text-indigo-700">Tactics: {tacticStr}</span>}
                          {techStr && (
                            <span className="rounded-sm bg-slate-200/70 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-800">
                              {techStr}
                            </span>
                          )}
                          {endTs && endTs !== ts && (
                            <span className="font-mono text-[10px] text-gray-500">
                              Window End: {formatIncidentDateTime(String(endTs))}
                            </span>
                          )}
                        </div>
                      )}
                      {desc && <p className="mt-1.5 whitespace-pre-line wrap-anywhere text-[11px] leading-relaxed text-gray-700">{String(desc)}</p>}

                      {remSteps.length > 0 && (
                        <details className="mt-2 min-w-0 overflow-hidden rounded-md border border-gray-200 bg-white px-2.5 py-1.5">
                          <summary className="cursor-pointer text-[11px] font-semibold text-gray-700">
                            🛠️ Remediation Steps ({remSteps.length})
                          </summary>
                          <ol className="mt-1.5 list-decimal space-y-1 pl-4 wrap-anywhere text-[11px] text-gray-600">
                            {remSteps.map((step, si) => (
                              <li key={si}>{step}</li>
                            ))}
                          </ol>
                        </details>
                      )}

                      {extEntries.length > 0 && (
                        <details className="mt-1.5 rounded-md border border-gray-200 bg-white px-2.5 py-1.5">
                          <summary className="cursor-pointer text-[11px] font-semibold text-gray-700">
                            🔎 Extended Alert Properties ({extEntries.length})
                          </summary>
                          <div className="mt-1.5 grid grid-cols-1 gap-1 sm:grid-cols-2">
                            {extEntries.map(([k, v]) => (
                              <div key={k} className="rounded-sm bg-gray-50 px-2 py-1 text-[10px]">
                                <span className="font-semibold text-gray-500">{k}: </span>
                                <span className="font-mono break-all text-gray-800">{v}</span>
                              </div>
                            ))}
                          </div>
                        </details>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* UEBA Behavioral Anomalies */}
          <section className="rounded-xl border bg-white p-4 shadow-2xs">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
              UEBA Behavioral Anomalies ({uebaList.length})
            </h3>
            {detailQ.isLoading ? (
              <div className="mt-2 text-xs text-gray-400">Loading UEBA behavioral context…</div>
            ) : uebaList.length === 0 ? (
              <div className="mt-2 text-xs text-gray-400">
                No elevated BehaviorAnalytics anomalies correlated in the surrounding 24h window.
              </div>
            ) : (
              <div className="mt-2.5 space-y-2">
                {uebaList.map((u, idx) => {
                  const upn = u.user_principal_name || u.UserPrincipalName || u.host_name || u.HostName || "Entity";
                  const ip = u.source_ip || u.SourceIPAddress || "";
                  const prio = u.investigation_priority ?? u.InvestigationPriority ?? u.score;
                  const insights = formatInsightsValue(u.activity_insights ?? u.ActivityInsights);
                  const summary = u.summary || u.description || u.activity_type || u.ActionType || "";
                  const ts = u.timestamp_utc || u.TimeGenerated;
                  return (
                    <div key={u.id || idx} className="rounded-lg border border-amber-200/80 bg-amber-50/40 p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold text-gray-900">{String(upn)}</span>
                          {ip && (
                            <code className="rounded-sm bg-white px-1.5 py-0.5 font-mono text-[11px] text-rose-700">
                              {String(ip)}
                            </code>
                          )}
                        </div>
                        <div className="flex items-center gap-2">
                          {prio !== undefined && (
                            <span className="rounded-full bg-amber-200/80 px-2 py-0.5 font-mono text-[10px] font-bold text-amber-950">
                              UEBA Priority {String(prio)}/10
                            </span>
                          )}
                          {ts && <span className="text-[11px] text-gray-500">{relativeTime(String(ts))}</span>}
                        </div>
                      </div>
                      {summary && <div className="mt-1 font-medium text-gray-800">{String(summary)}</div>}
                      {insights && <div className="mt-0.5 text-[11px] text-amber-900">{insights}</div>}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Unified Defender XDR Incident Tasks & 1-Click Phishing / BEC Triage */}
          {xdrEnrichQ.data && (
            <section className="rounded-xl border border-indigo-200 bg-indigo-50/30 p-4 shadow-2xs space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-bold uppercase tracking-wide text-indigo-900">
                  🛡️ Unified Defender XDR Tasks &amp; Phishing / BEC Rapid Triage
                </h3>
                <span className="rounded-full bg-indigo-100 px-2 py-0.5 text-[10px] font-semibold text-indigo-800">
                  {xdrEnrichQ.data.phishing_triage.verdict.replace(/_/g, " ")} ({xdrEnrichQ.data.phishing_triage.confidence}%)
                </span>
              </div>

              {xdrEnrichQ.data.tasks.length > 0 && (
                <div className="space-y-1.5 rounded-lg border border-indigo-100 bg-white p-2.5 text-xs">
                  <div className="text-[11px] font-semibold text-slate-600">
                    Sentinel Incident Tasks Checklist (Local Analyst State — Read-Only Sync)
                  </div>
                  {xdrEnrichQ.data.tasks.map((t) => {
                    const isDone = checkedTasks[t.id] ?? t.status.toLowerCase() === "completed";
                    return (
                      <label key={t.id} className="flex cursor-pointer items-start gap-2 py-0.5">
                        <input
                          type="checkbox"
                          checked={isDone}
                          onChange={(e) => setCheckedTasks((prev) => ({ ...prev, [t.id]: e.target.checked }))}
                          className="mt-0.5 rounded border-slate-300"
                        />
                        <span className={isDone ? "line-through text-slate-400" : "text-slate-800"}>
                          <strong>{t.title}</strong> {t.description ? `— ${t.description}` : ""}
                        </span>
                      </label>
                    );
                  })}
                </div>
              )}

              <div className="grid gap-2 text-xs sm:grid-cols-3">
                <div className="rounded-lg border border-indigo-100 bg-white p-2.5">
                  <div className="text-[10px] font-semibold uppercase text-slate-500">URL Clickers</div>
                  <div className="mt-0.5 font-mono font-bold text-rose-700">
                    {xdrEnrichQ.data.phishing_triage.url_clickers.length}
                  </div>
                </div>
                <div className="rounded-lg border border-indigo-100 bg-white p-2.5">
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Post-Click Risky Sign-Ins</div>
                  <div className="mt-0.5 font-mono font-bold text-amber-700">
                    {xdrEnrichQ.data.phishing_triage.post_click_risky_signins.length}
                  </div>
                </div>
                <div className="rounded-lg border border-indigo-100 bg-white p-2.5">
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Suspicious Inbox Rules</div>
                  <div className="mt-0.5 font-mono font-bold text-indigo-700">
                    {xdrEnrichQ.data.phishing_triage.suspicious_inbox_rules.length}
                  </div>
                </div>
              </div>
            </section>
          )}

          {/* Linked Case Files & Linked SOAR Actions */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <section className="rounded-xl border bg-white p-4 shadow-2xs">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                  Linked Case Files ({linkedCases.length})
                </h3>
                {canPromoteCase && (
                  <button
                    type="button"
                    onClick={() => promoteMut.mutate()}
                    disabled={promoteMut.isPending}
                    className="text-[11px] font-semibold text-brand hover:underline"
                  >
                    + Promote
                  </button>
                )}
              </div>
              {linkedCases.length === 0 ? (
                <p className="mt-2 text-xs text-gray-400">
                  Not yet promoted to a Forensic Case File.
                </p>
              ) : (
                <div className="mt-2 space-y-1.5">
                  {linkedCases.map((lc, idx) => (
                    <Link
                      key={lc.id || idx}
                      to={lc.id ? `/cases/${encodeURIComponent(lc.id)}` : "/cases"}
                      className="flex items-center justify-between rounded-lg border px-2.5 py-1.5 text-xs hover:bg-blue-50/50"
                    >
                      <span className="truncate font-medium text-gray-900">
                        🗂️ {lc.title || `Case ${lc.id?.slice(0, 8)}`}
                      </span>
                      <span className="ml-2 shrink-0 rounded-full bg-gray-100 px-2 py-0.5 text-[10px] font-medium text-gray-700">
                        {lc.status || "open"}
                      </span>
                    </Link>
                  ))}
                </div>
              )}
            </section>

            <section className="rounded-xl border bg-white p-4 shadow-2xs">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                  Linked SOAR Actions ({linkedSoar.length})
                </h3>
                {canProposeSoar && (
                  <button
                    type="button"
                    onClick={() => stageSoarContainment()}
                    className="text-[11px] font-semibold text-brand hover:underline"
                  >
                    + Stage
                  </button>
                )}
              </div>
              {linkedSoar.length === 0 ? (
                <p className="mt-2 text-xs text-gray-400">
                  No SOAR containment actions staged yet.
                </p>
              ) : (
                <div className="mt-2 space-y-1.5">
                  {linkedSoar.map((sa) => (
                    <Link
                      key={sa.id}
                      to="/approvals"
                      className="flex items-center justify-between rounded-lg border px-2.5 py-1.5 text-xs hover:bg-amber-50/40"
                    >
                      <span className="truncate font-mono text-[11px] text-gray-800">
                        🛡️ {sa.action_type} · {sa.target_id}
                      </span>
                      <span className="ml-2 shrink-0 rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-900">
                        {sa.status}
                      </span>
                    </Link>
                  ))}
                </div>
              )}
            </section>
          </div>
        </div>
      </aside>
    </div>
  );
}

const INCIDENT_FILTERS_STORAGE_KEY = "saw.incidents.filters.v1";
const INITIAL_VISIBLE_CARDS = 50;

type PersistedIncidentFilters = {
  workspaceId?: string;
  severity?: SeverityFilter;
  status?: StatusFilter;
  timeframe?: TimeframeFilter;
  customFrom?: string;
  customTo?: string;
  sortBy?: SortMode;
};

function readPersistedIncidentFilters(): PersistedIncidentFilters {
  try {
    const raw = sessionStorage.getItem(INCIDENT_FILTERS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as PersistedIncidentFilters;
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function lookbackToMs(lb: string | undefined): number | null {
  switch (lb) {
    case "24h":
      return 86_400_000;
    case "3d":
      return 3 * 86_400_000;
    case "7d":
      return 7 * 86_400_000;
    case "14d":
      return 14 * 86_400_000;
    case "30d":
      return 30 * 86_400_000;
    case "90d":
      return 90 * 86_400_000;
    case "180d":
      return 180 * 86_400_000;
    case "365d":
      return 365 * 86_400_000;
    default:
      return null;
  }
}

function clientFilterIncident(
  inc: SentinelIncidentItem,
  params: IncidentListParams,
  liveSearchText: string,
): boolean {
  if (params.workspace_id && inc.workspace_id !== params.workspace_id) return false;
  if (params.severity && (inc.severity || "").toLowerCase() !== params.severity.toLowerCase()) return false;
  if (params.status && (inc.status || "").toLowerCase() !== params.status.toLowerCase()) return false;

  const winMs = lookbackToMs(params.lookback);
  if (winMs !== null) {
    const cutoff = Date.now() - winMs;
    const cTs = inc.created_time_utc ? Date.parse(inc.created_time_utc) : NaN;
    const mTs = inc.last_modified_utc ? Date.parse(inc.last_modified_utc) : NaN;
    const okC = Number.isFinite(cTs) && cTs >= cutoff;
    const okM = Number.isFinite(mTs) && mTs >= cutoff;
    if ((Number.isFinite(cTs) || Number.isFinite(mTs)) && !(okC || okM)) return false;
  } else if (params.start_utc || params.end_utc) {
    const startMs = params.start_utc ? Date.parse(`${params.start_utc}T00:00:00Z`) : NaN;
    const endMs = params.end_utc ? Date.parse(`${params.end_utc}T23:59:59.999Z`) : NaN;
    const refTs = Date.parse(inc.created_time_utc || inc.last_modified_utc || "");
    if (!Number.isFinite(refTs)) return false;
    if (Number.isFinite(startMs) && refTs < startMs) return false;
    if (Number.isFinite(endMs) && refTs > endMs) return false;
  }

  const q = (liveSearchText || params.q || "").trim().toLowerCase().replace(/^#/, "");
  if (q) {
    const hay = `${inc.incident_number} ${inc.title || ""} ${inc.description || ""} ${inc.owner_upn || ""} ${inc.assigned_to || ""} ${(inc.mitre_tactics_json || []).join(" ")} ${(inc.mitre_techniques_json || []).join(" ")} ${(inc.watchlist_tags_json || []).join(" ")}`.toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}

// ----------------------------------------------------------------- Main Incidents Cockpit
export function IncidentsPanel() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const { has } = useAuth();

  const canChat = has("chat.use");
  const canWarRoom = has("warroom.run");
  const canTriage = has("incidents.triage");
  const canPromoteCase = has("cases.write");
  const canProposeSoar = has("soar.propose");
  const canManageWorkspaces = has("connections.manage");

  const hasExplicitFilterUrl = Boolean(
    searchParams.get("workspace") ||
      searchParams.get("workspace_id") ||
      searchParams.get("severity") ||
      searchParams.get("status") ||
      searchParams.get("lookback") ||
      searchParams.get("from") ||
      searchParams.get("to") ||
      searchParams.get("q"),
  );
  const initialSaved = useMemo(
    () => (hasExplicitFilterUrl ? {} : readPersistedIncidentFilters()),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  const [workspaceId, setWorkspaceId] = useState<string>(
    () => searchParams.get("workspace") || searchParams.get("workspace_id") || initialSaved.workspaceId || "",
  );
  const [severity, setSeverity] = useState<SeverityFilter>(() => {
    const s = searchParams.get("severity");
    if (s === "High" || s === "Medium" || s === "Low" || s === "Informational") return s;
    return initialSaved.severity || "all";
  });
  const [status, setStatus] = useState<StatusFilter>(() => {
    const st = searchParams.get("status");
    if (st === "New" || st === "Active" || st === "Closed" || st === "all") return st;
    return initialSaved.status || "all";
  });
  const [searchInput, setSearchInput] = useState<string>(() => searchParams.get("q") || "");
  const [debouncedSearch, setDebouncedSearch] = useState<string>(() => searchParams.get("q") || "");
  const [timeframe, setTimeframe] = useState<TimeframeFilter>(() => {
    const lb = searchParams.get("lookback");
    if (
      lb === "24h" ||
      lb === "3d" ||
      lb === "7d" ||
      lb === "14d" ||
      lb === "30d" ||
      lb === "90d" ||
      lb === "180d" ||
      lb === "365d" ||
      lb === "custom"
    ) {
      return lb;
    }
    if (searchParams.get("from") || searchParams.get("to")) return "custom";
    return initialSaved.timeframe || "30d";
  });
  const [customFrom, setCustomFrom] = useState<string>(
    () => searchParams.get("from") || initialSaved.customFrom || defaultCustomDates().from,
  );
  const [customTo, setCustomTo] = useState<string>(
    () => searchParams.get("to") || initialSaved.customTo || defaultCustomDates().to,
  );
  const [appliedRange, setAppliedRange] = useState<{ from: string; to: string }>(() => ({
    from: searchParams.get("from") || initialSaved.customFrom || defaultCustomDates().from,
    to: searchParams.get("to") || initialSaved.customTo || defaultCustomDates().to,
  }));
  const [sortBy, setSortBy] = useState<SortMode>(() => initialSaved.sortBy || "score");
  const [visibleCount, setVisibleCount] = useState<number>(INITIAL_VISIBLE_CARDS);
  const loadMoreRef = useRef<HTMLDivElement | null>(null);
  const [selectedKey, setSelectedKey] = useState<{ workspaceId: string; incidentNumber: number } | null>(() => {
    const incParam = searchParams.get("incident");
    const wsParam = searchParams.get("workspace") || searchParams.get("workspace_id") || "";
    const parsed = incParam ? Number.parseInt(incParam, 10) : NaN;
    return wsParam && Number.isFinite(parsed) ? { workspaceId: wsParam, incidentNumber: parsed } : null;
  });
  const pendingUrlIncidentRef = useRef<number | null>((() => {
    const incParam = searchParams.get("incident");
    const wsParam = searchParams.get("workspace") || searchParams.get("workspace_id") || "";
    const parsed = incParam ? Number.parseInt(incParam, 10) : NaN;
    return !wsParam && Number.isFinite(parsed) ? parsed : null;
  })());
  const lastUrlIncidentParamRef = useRef<string | null>(searchParams.get("incident"));
  const [syncBanner, setSyncBanner] = useState<{ text: string; ok: boolean } | null>(null);

  function closeIncidentDrawer() {
    pendingUrlIncidentRef.current = null;
    lastUrlIncidentParamRef.current = null;
    setSelectedKey(null);
    if (searchParams.has("incident")) {
      const next = new URLSearchParams(searchParams);
      next.delete("incident");
      setSearchParams(next, { replace: true });
    }
  }

  function shiftCustomWindow(direction: -1 | 1) {
    const fromMs = Date.parse(`${appliedRange.from}T00:00:00Z`);
    const toMs = Date.parse(`${appliedRange.to}T00:00:00Z`);
    if (!Number.isFinite(fromMs) || !Number.isFinite(toMs)) return;
    const spanDays = Math.max(1, Math.round(Math.abs(toMs - fromMs) / 86_400_000) + 1);
    const shiftMs = direction * spanDays * 86_400_000;
    const nextFrom = new Date(Math.min(fromMs, toMs) + shiftMs).toISOString().slice(0, 10);
    const nextTo = new Date(Math.max(fromMs, toMs) + shiftMs).toISOString().slice(0, 10);
    setCustomFrom(nextFrom);
    setCustomTo(nextTo);
    setAppliedRange({ from: nextFrom, to: nextTo });
  }

  // Handle external URL deep-link changes (e.g. Command Palette or browser back/forward while already on /incidents)
  useEffect(() => {
    const incParam = searchParams.get("incident");
    if (incParam === lastUrlIncidentParamRef.current) return;
    lastUrlIncidentParamRef.current = incParam;
    if (!incParam) {
      pendingUrlIncidentRef.current = null;
      setSelectedKey(null);
      return;
    }
    const parsed = Number.parseInt(incParam, 10);
    if (!Number.isFinite(parsed)) return;
    const wsParam = searchParams.get("workspace") || searchParams.get("workspace_id") || "";
    if (wsParam) {
      pendingUrlIncidentRef.current = null;
      setSelectedKey({ workspaceId: wsParam, incidentNumber: parsed });
    } else {
      pendingUrlIncidentRef.current = parsed;
    }
  }, [searchParams]);

  // Debounce search query updates (instant when cleared)
  useEffect(() => {
    if (!searchInput.trim()) {
      setDebouncedSearch("");
      return;
    }
    const timer = window.setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
    }, 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  // Persist operator filter preferences in sessionStorage so navigating away & returning restores exact view
  useEffect(() => {
    try {
      const payload: PersistedIncidentFilters = {
        workspaceId,
        severity,
        status,
        timeframe,
        customFrom: appliedRange.from,
        customTo: appliedRange.to,
        sortBy,
      };
      sessionStorage.setItem(INCIDENT_FILTERS_STORAGE_KEY, JSON.stringify(payload));
    } catch {
      /* ignore quota errors */
    }
  }, [workspaceId, severity, status, timeframe, appliedRange, sortBy]);

  // Reset progressive card window on filter/sort change
  useEffect(() => {
    setVisibleCount(INITIAL_VISIBLE_CARDS);
  }, [workspaceId, severity, status, timeframe, appliedRange, debouncedSearch, sortBy]);

  // Keep URL query parameters synchronized without polluting history stack
  useEffect(() => {
    const next = new URLSearchParams();
    if (workspaceId) next.set("workspace", workspaceId);
    if (severity !== "all") next.set("severity", severity);
    if (status !== "all") next.set("status", status);
    if (timeframe !== "30d") next.set("lookback", timeframe);
    if (timeframe === "custom") {
      if (appliedRange.from) next.set("from", appliedRange.from);
      if (appliedRange.to) next.set("to", appliedRange.to);
    }
    if (debouncedSearch.trim()) next.set("q", debouncedSearch.trim());
    if (selectedKey) {
      next.set("incident", String(selectedKey.incidentNumber));
      lastUrlIncidentParamRef.current = String(selectedKey.incidentNumber);
    } else if (pendingUrlIncidentRef.current !== null) {
      next.set("incident", String(pendingUrlIncidentRef.current));
    } else {
      lastUrlIncidentParamRef.current = null;
    }
    if (next.toString() !== searchParams.toString()) {
      setSearchParams(next, { replace: true });
    }
  }, [workspaceId, severity, status, timeframe, appliedRange, debouncedSearch, selectedKey, searchParams, setSearchParams]);

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const workspaces = workspacesQ.data?.workspaces ?? [];

  const activeFilterParams = useMemo<IncidentListParams>(
    () => ({
      workspace_id: workspaceId || undefined,
      severity: severity === "all" ? undefined : severity,
      status: status === "all" ? undefined : status,
      q: debouncedSearch.trim() || undefined,
      lookback: timeframe === "custom" ? undefined : timeframe,
      start_utc: timeframe === "custom" ? appliedRange.from || undefined : undefined,
      end_utc: timeframe === "custom" ? appliedRange.to || undefined : undefined,
    }),
    [workspaceId, severity, status, debouncedSearch, timeframe, appliedRange],
  );

  // Instant zero-flicker cache fallback across any previously fetched ["incidents", ...] query in QueryClient
  const cachedPoolFallback = useMemo<IncidentListResponse | undefined>(() => {
    const entries = qc.getQueriesData<IncidentListResponse>({ queryKey: ["incidents"] });
    if (entries.length === 0) return undefined;
    const seen = new Set<string>();
    const merged: SentinelIncidentItem[] = [];
    for (const [, val] of entries) {
      for (const item of val?.incidents ?? []) {
        const k = `${item.workspace_id}:${item.incident_number}`;
        if (!seen.has(k)) {
          seen.add(k);
          merged.push(item);
        }
      }
    }
    if (merged.length === 0) return undefined;
    return {
      incidents: merged.filter((inc) => clientFilterIncident(inc, activeFilterParams, "")),
      cache_hit: true,
    };
  }, [qc, activeFilterParams]);

  const incidentsQ = useQuery({
    queryKey: ["incidents", activeFilterParams],
    queryFn: ({ signal }) => api.incidents(activeFilterParams, signal),
    staleTime: 60_000,
    placeholderData: (prev) => prev ?? cachedPoolFallback ?? keepPreviousData(prev),
    refetchInterval: (query) => (query.state.data?.sync_in_progress ? 2_500 : false),
    retry: false,
  });

  const syncMut = useMutation({
    mutationFn: () => api.syncIncidents(activeFilterParams),
    onSuccess: (res) => {
      const winSuffix = res.window_label ? ` (${res.window_label})` : "";
      setSyncBanner({
        text: `Synced ${res.synced_count ?? res.incidents?.length ?? 0} Sentinel incident(s)${winSuffix} with deterministic 0–100 AI priority scoring.`,
        ok: true,
      });
      void qc.invalidateQueries({ queryKey: ["incidents"] });
      void qc.invalidateQueries({ queryKey: ["socOverview"] });
    },
    onError: (err) => {
      setSyncBanner({
        text: `Incident sync failed: ${formatError(err)}`,
        ok: false,
      });
    },
  });

  // Apply immediate client-side filtering while a placeholderData transition or live search keystroke is in flight
  const rawIncidents = useMemo(() => {
    const base = incidentsQ.data?.incidents ?? [];
    if (!incidentsQ.isPlaceholderData && searchInput.trim() === debouncedSearch.trim()) {
      return base;
    }
    return base.filter((inc) => clientFilterIncident(inc, activeFilterParams, searchInput));
  }, [incidentsQ.data?.incidents, incidentsQ.isPlaceholderData, activeFilterParams, searchInput, debouncedSearch]);

  // Auto-resolve URL ?incident=4821 once when ?workspace= was omitted (without re-opening after manual close)
  useEffect(() => {
    const targetNum = pendingUrlIncidentRef.current;
    if (targetNum === null) return;
    const match = rawIncidents.find((i) => i.incident_number === targetNum);
    if (match) {
      pendingUrlIncidentRef.current = null;
      lastUrlIncidentParamRef.current = String(match.incident_number);
      setSelectedKey({ workspaceId: match.workspace_id, incidentNumber: match.incident_number });
    } else if (incidentsQ.isFetched && !incidentsQ.isFetching) {
      pendingUrlIncidentRef.current = null;
    }
  }, [rawIncidents, incidentsQ.isFetched, incidentsQ.isFetching]);

  const workspaceOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const w of workspaces) {
      map.set(w.id, w.display_name || w.workspace_name || w.id);
    }
    for (const inc of rawIncidents) {
      if (inc.workspace_id && !map.has(inc.workspace_id)) {
        map.set(inc.workspace_id, inc.workspace_name || inc.workspace_id);
      }
    }
    return Array.from(map.entries()).map(([id, label]) => ({ id, label }));
  }, [workspaces, rawIncidents]);

  const sortedIncidents = useMemo(() => {
    const list = [...rawIncidents];
    list.sort((a, b) => {
      if (sortBy === "score") {
        const diff = (b.ai_triage_score ?? 0) - (a.ai_triage_score ?? 0);
        if (diff !== 0) return diff;
      } else if (sortBy === "severity") {
        const diff = severityRank(b.severity) - severityRank(a.severity);
        if (diff !== 0) return diff;
      } else if (sortBy === "created") {
        const cb = Date.parse(b.created_time_utc || b.last_modified_utc || "") || 0;
        const ca = Date.parse(a.created_time_utc || a.last_modified_utc || "") || 0;
        if (cb !== ca) return cb - ca;
      }
      const tb = Date.parse(b.last_modified_utc || b.created_time_utc || "") || 0;
      const ta = Date.parse(a.last_modified_utc || a.created_time_utc || "") || 0;
      return tb - ta;
    });
    return list;
  }, [rawIncidents, sortBy]);

  const visibleIncidents = useMemo(
    () => sortedIncidents.slice(0, visibleCount),
    [sortedIncidents, visibleCount],
  );

  // Pre-normalize entities only for currently visible cards (memoized, never re-computed inside render .map)
  const normalizedEntitiesByKey = useMemo(() => {
    const out = new Map<string, NormalizedEntity[]>();
    for (const inc of visibleIncidents) {
      const k = `${inc.workspace_id}:${inc.incident_number}`;
      const ents = (Array.isArray(inc.entities_json) ? inc.entities_json : [])
        .map(normalizeEntity)
        .filter((e): e is NormalizedEntity => e !== null);
      out.set(k, ents);
    }
    return out;
  }, [visibleIncidents]);

  // Progressive auto-load on scroll via IntersectionObserver
  useEffect(() => {
    const el = loadMoreRef.current;
    if (!el || visibleCount >= sortedIncidents.length) return;
    if (typeof IntersectionObserver === "undefined") return;
    const obs = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setVisibleCount((prev) => Math.min(sortedIncidents.length, prev + INITIAL_VISIBLE_CARDS));
        }
      },
      { rootMargin: "320px" },
    );
    obs.observe(el);
    return () => obs.disconnect();
  }, [visibleCount, sortedIncidents.length]);

  const kpis = useMemo(() => {
    const highCount = rawIncidents.filter((i) => i.severity?.toLowerCase() === "high" || i.severity?.toLowerCase() === "critical").length;
    const criticalScoreCount = rawIncidents.filter((i) => (i.ai_triage_score ?? 0) >= 75).length;
    const watchlistHits = rawIncidents.filter((i) => Array.isArray(i.watchlist_tags_json) && i.watchlist_tags_json.length > 0).length;
    return {
      total: rawIncidents.length,
      highCount,
      criticalScoreCount,
      watchlistHits,
    };
  }, [rawIncidents]);

  const selectedIncident = useMemo(() => {
    if (!selectedKey) return null;
    return (
      rawIncidents.find(
        (i) =>
          i.workspace_id === selectedKey.workspaceId &&
          i.incident_number === selectedKey.incidentNumber,
      ) ?? null
    );
  }, [rawIncidents, selectedKey]);

  async function quickLaunchWarRoom(inc: SentinelIncidentItem, e: React.MouseEvent) {
    e.stopPropagation();
    const seed = `Run full 6-specialist SOC War Room investigation on Sentinel Incident #${inc.incident_number} ("${inc.title}") in workspace ${inc.workspace_name || inc.workspace_id}.`;
    if (!canWarRoom) {
      navigate(
        `/warroom?workspace=${encodeURIComponent(inc.workspace_id)}&incident=${inc.incident_number}&seed=${encodeURIComponent(seed)}`,
      );
      return;
    }
    try {
      const created = await api.createWarRoomRun({
        workspace_id: inc.workspace_id || undefined,
        incident_number: inc.incident_number,
        seed_prompt: seed,
        background: true,
      });
      qc.setQueryData(["warroomRun", created.id], created);
      qc.setQueryData<{ runs: Array<Record<string, unknown>> }>(["warroomRuns"], (prev) => {
        const rest = (prev?.runs ?? []).filter((r) => r.id !== created.id);
        return { runs: [created as unknown as Record<string, unknown>, ...rest] };
      });
      void qc.invalidateQueries({ queryKey: ["warroomRuns"] });
      navigate(`/warroom/${encodeURIComponent(created.id)}`);
    } catch {
      navigate(
        `/warroom?workspace=${encodeURIComponent(inc.workspace_id)}&incident=${inc.incident_number}&seed=${encodeURIComponent(seed)}`,
      );
    }
  }

  function quickOpenChat(inc: SentinelIncidentItem, e: React.MouseEvent) {
    e.stopPropagation();
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          connectionId: inc.workspace_id || undefined,
          prompt: `Triage Microsoft Sentinel Incident #${inc.incident_number} ("${inc.title}") and summarize key entities, alerts, and recommended next steps.`,
          thinkingLevel: "normal",
        }),
      );
    } catch {
      /* ignore */
    }
    navigate("/chat");
  }

  return (
    <div className="h-full overflow-y-auto bg-gray-50">
      <div className="w-full max-w-none space-y-4 p-6">
        <PageIntro
          icon="🚨"
          title="Unified Microsoft Sentinel Incidents Cockpit"
          blurb="Deduplicated multi-workspace incident queue with composite 0–100 AI priority scoring, VIP & Crown-Jewel Watchlist enrichment, MITRE ATT&CK tags, and 1-click War Room / Case / SOAR escalation."
          storageKey="incidents"
        />

        {/* KPI Summary Strip */}
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="rounded-xl border bg-white px-4 py-3 shadow-2xs">
            <div className="text-[11px] font-medium text-gray-500">Queue Incidents</div>
            <div className="mt-0.5 flex items-baseline justify-between">
              <span className="text-2xl font-semibold text-gray-900">{kpis.total}</span>
              <span className="text-[11px] text-gray-400">{workspaceOptions.length} workspace(s)</span>
            </div>
          </div>
          <div className="rounded-xl border bg-white px-4 py-3 shadow-2xs">
            <div className="text-[11px] font-medium text-gray-500">High / Critical Severity</div>
            <div className="mt-0.5 flex items-baseline justify-between">
              <span className={`text-2xl font-semibold ${kpis.highCount > 0 ? "text-rose-600" : "text-gray-900"}`}>
                {kpis.highCount}
              </span>
              <span className="text-[11px] text-gray-400">Sentinel ARM + KQL</span>
            </div>
          </div>
          <div className="rounded-xl border bg-white px-4 py-3 shadow-2xs">
            <div className="text-[11px] font-medium text-gray-500">AI Triage Score ≥ 75</div>
            <div className="mt-0.5 flex items-baseline justify-between">
              <span className={`text-2xl font-semibold ${kpis.criticalScoreCount > 0 ? "text-amber-600" : "text-gray-900"}`}>
                {kpis.criticalScoreCount}
              </span>
              <span className="text-[11px] text-gray-400">Immediate triage</span>
            </div>
          </div>
          <div className="rounded-xl border bg-white px-4 py-3 shadow-2xs">
            <div className="text-[11px] font-medium text-gray-500">VIP / Crown-Jewel Hits</div>
            <div className="mt-0.5 flex items-baseline justify-between">
              <span className={`text-2xl font-semibold ${kpis.watchlistHits > 0 ? "text-fuchsia-700" : "text-gray-900"}`}>
                {kpis.watchlistHits}
              </span>
              <span className="text-[11px] text-gray-400">Watchlist matched</span>
            </div>
          </div>
        </div>

        {/* Filter & Sync Toolbar */}
        <div className="space-y-3 rounded-xl border bg-white p-4 shadow-2xs">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={workspaceId}
                onChange={(e) => setWorkspaceId(e.target.value)}
                aria-label="Filter by Sentinel workspace"
                className="rounded-lg border border-gray-300 bg-white px-2.5 py-1.5 text-xs font-medium text-gray-700 focus:border-brand focus:outline-hidden"
              >
                <option value="">🏢 All Sentinel Workspaces</option>
                {workspaceOptions.map((ws) => (
                  <option key={ws.id} value={ws.id}>
                    {ws.label}
                  </option>
                ))}
              </select>

              <input
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search incident #, title, IP, UPN, tactic…"
                className="w-64 rounded-lg border border-gray-300 px-3 py-1.5 text-xs focus:border-brand focus:outline-hidden"
              />

              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as SortMode)}
                aria-label="Sort incidents"
                className="rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1.5 text-xs text-gray-600"
              >
                <option value="score">Sort: AI Triage Score ↓</option>
                <option value="severity">Sort: Severity ↓</option>
                <option value="recent">Sort: Last Modified ↓</option>
                <option value="created">Sort: Created Time ↓</option>
              </select>

              {(incidentsQ.isFetching || incidentsQ.data?.sync_in_progress) && !incidentsQ.isLoading && (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-blue-200 bg-blue-50 px-2.5 py-1 text-[11px] font-medium text-blue-700">
                  <span className="inline-block animate-spin">↻</span>
                  <span>
                    {incidentsQ.data?.sync_in_progress
                      ? "Refreshing live Sentinel in background…"
                      : "Updating view…"}
                  </span>
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => syncMut.mutate()}
                disabled={syncMut.isPending}
                className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white shadow-2xs transition hover:bg-brand/90 disabled:opacity-60"
              >
                <span className={syncMut.isPending ? "inline-block animate-spin" : ""}>↻</span>
                <span>{syncMut.isPending ? "Syncing Sentinel…" : "Sync Sentinel Incidents"}</span>
              </button>
              <Link
                to="/approvals"
                className="rounded-lg border border-gray-200 bg-white px-2.5 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                ✅ SOAR Approvals
              </Link>
              <Link
                to="/cases"
                className="rounded-lg border border-gray-200 bg-white px-2.5 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                🗂️ Case Files
              </Link>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 text-[11px] font-medium text-gray-500">Severity:</span>
              {SEVERITY_PILLS.map((pill) => {
                const active = severity === pill.id;
                return (
                  <button
                    key={pill.id}
                    type="button"
                    onClick={() => setSeverity(pill.id)}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium transition ${
                      active
                        ? pill.activeCls
                        : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
                    }`}
                  >
                    {pill.dotCls && !active && <span className={`h-1.5 w-1.5 rounded-full ${pill.dotCls}`} />}
                    <span>{pill.label}</span>
                  </button>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 text-[11px] font-medium text-gray-500">Status:</span>
              {STATUS_PILLS.map((st) => (
                <button
                  key={st.id}
                  type="button"
                  onClick={() => setStatus(st.id)}
                  className={`rounded-full border px-2.5 py-0.5 text-xs font-medium transition ${
                    status === st.id
                      ? "border-gray-900 bg-gray-900 text-white"
                      : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
                  }`}
                >
                  {st.label}
                </button>
              ))}
            </div>
          </div>

          {/* Timeframe / Historical Lookback Row */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-gray-100 pt-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 text-[11px] font-medium text-gray-500">Timeframe:</span>
              {TIMEFRAME_PILLS.map((tf) => {
                const active = timeframe === tf.id;
                return (
                  <button
                    key={tf.id}
                    type="button"
                    title={tf.title}
                    onClick={() => setTimeframe(tf.id)}
                    className={`rounded-full border px-2.5 py-0.5 text-xs font-medium transition ${
                      active
                        ? "border-indigo-600 bg-indigo-600 text-white shadow-2xs"
                        : "border-gray-200 bg-white text-gray-600 hover:bg-gray-50"
                    }`}
                  >
                    {tf.label}
                  </button>
                );
              })}
            </div>

            {timeframe === "custom" ? (
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => shiftCustomWindow(-1)}
                  title="Step backward by the same window duration"
                  className="rounded-md border border-gray-200 bg-gray-50 px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-100"
                >
                  ◀ Earlier
                </button>
                <label className="inline-flex items-center gap-1 text-[11px] text-gray-500">
                  <span>From</span>
                  <input
                    type="date"
                    aria-label="Start date (UTC)"
                    value={customFrom}
                    onChange={(e) => setCustomFrom(e.target.value)}
                    className="rounded-md border border-gray-300 bg-white px-2 py-0.5 text-xs text-gray-800 focus:border-indigo-500 focus:outline-hidden"
                  />
                </label>
                <label className="inline-flex items-center gap-1 text-[11px] text-gray-500">
                  <span>To</span>
                  <input
                    type="date"
                    aria-label="End date (UTC)"
                    value={customTo}
                    onChange={(e) => setCustomTo(e.target.value)}
                    className="rounded-md border border-gray-300 bg-white px-2 py-0.5 text-xs text-gray-800 focus:border-indigo-500 focus:outline-hidden"
                  />
                </label>
                <button
                  type="button"
                  onClick={() => setAppliedRange({ from: customFrom, to: customTo })}
                  disabled={!customFrom && !customTo}
                  className="rounded-md bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
                >
                  Apply Range
                </button>
                <button
                  type="button"
                  onClick={() => shiftCustomWindow(1)}
                  title="Step forward by the same window duration"
                  className="rounded-md border border-gray-200 bg-gray-50 px-2 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-100"
                >
                  Later ▶
                </button>
              </div>
            ) : (
              <span className="text-[11px] text-gray-400">
                {timeframe === "180d" || timeframe === "365d"
                  ? "Queries Log Analytics (90d) + Sentinel ARM archive"
                  : `Showing Sentinel incidents within last ${timeframe}`}
              </span>
            )}
          </div>

          {syncBanner && (
            <div
              className={`flex items-center justify-between rounded-lg border px-3 py-2 text-xs ${
                syncBanner.ok
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-red-200 bg-red-50 text-red-700"
              }`}
            >
              <span>{syncBanner.text}</span>
              <button
                type="button"
                onClick={() => setSyncBanner(null)}
                className="ml-2 opacity-60 hover:opacity-100"
              >
                ✕
              </button>
            </div>
          )}
        </div>

        {/* Queue Content */}
        {incidentsQ.isLoading && sortedIncidents.length === 0 ? (
          <div className="space-y-2.5">
            {[0, 1, 2, 3].map((idx) => (
              <div key={idx} className="h-24 animate-pulse rounded-xl border bg-white" />
            ))}
          </div>
        ) : incidentsQ.isError && sortedIncidents.length === 0 ? (
          <div className="rounded-xl border border-red-200 bg-red-50 p-5 text-xs text-red-700">
            <div className="font-semibold">Unable to load Sentinel incidents queue</div>
            <div className="mt-1">{formatError(incidentsQ.error)}</div>
            <div className="mt-3 flex gap-2">
              <button
                type="button"
                onClick={() => void incidentsQ.refetch()}
                className="rounded-lg border border-red-300 bg-white px-3 py-1.5 font-medium text-red-700 hover:bg-red-100"
              >
                Retry
              </button>
              <button
                type="button"
                onClick={() => syncMut.mutate()}
                disabled={syncMut.isPending}
                className="rounded-lg bg-brand px-3 py-1.5 font-medium text-white hover:bg-brand/90"
              >
                ↻ Sync Sentinel Incidents
              </button>
            </div>
          </div>
        ) : sortedIncidents.length === 0 ? (
          <div className="rounded-2xl border bg-white p-8 text-center shadow-2xs">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-brand/10 text-2xl">
              🛡️
            </div>
            <h2 className="mt-3 text-base font-semibold text-gray-900">
              {workspaces.length === 0
                ? "Connect a Sentinel Workspace or Load Operation CloudPivot Demo"
                : "No Matching Sentinel Incidents"}
            </h2>
            <p className="mx-auto mt-1 max-w-xl text-xs leading-relaxed text-gray-500">
              {workspaces.length === 0
                ? "Onboard a live Microsoft Sentinel workspace or load the synthetic multi-cloud intrusion dataset (contoso-global-sec-ws) to populate incidents, Watchlist hits, and 0–100 AI triage scores."
                : "Click Sync Sentinel Incidents to pull the latest SecurityIncident state across workspaces, or broaden your active severity/status filters."}
            </p>
            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              <button
                type="button"
                onClick={() => syncMut.mutate()}
                disabled={syncMut.isPending}
                className="rounded-lg bg-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-brand/90 disabled:opacity-50"
              >
                {syncMut.isPending ? "Syncing…" : "↻ Sync Sentinel Incidents"}
              </button>
              {(severity !== "all" || status !== "all" || timeframe !== "30d" || searchInput || workspaceId) && (
                <button
                  type="button"
                  onClick={() => {
                    setWorkspaceId("");
                    setSeverity("all");
                    setStatus("all");
                    setTimeframe("30d");
                    setSearchInput("");
                    setDebouncedSearch("");
                  }}
                  className="rounded-lg border border-gray-300 bg-white px-3.5 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
                >
                  Reset Filters
                </button>
              )}
              {canManageWorkspaces && (
                <Link
                  to="/admin/tenants"
                  className="rounded-lg border border-gray-300 bg-white px-3.5 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
                >
                  🏢 Configure Sentinel Workspaces
                </Link>
              )}
              <Link
                to="/admin/demodata"
                className="rounded-lg border border-gray-300 bg-white px-3.5 py-2 text-xs font-medium text-gray-700 hover:bg-gray-50"
              >
                🎬 Demo Workspace Settings
              </Link>
            </div>
          </div>
        ) : (
          <div className="space-y-2.5">
            {visibleIncidents.map((inc) => {
              const entities = normalizedEntitiesByKey.get(`${inc.workspace_id}:${inc.incident_number}`) ?? [];
              const tactics = Array.isArray(inc.mitre_tactics_json) ? inc.mitre_tactics_json : [];
              const techniques = Array.isArray(inc.mitre_techniques_json) ? inc.mitre_techniques_json : [];
              const watchlists = Array.isArray(inc.watchlist_tags_json) ? inc.watchlist_tags_json : [];
              const scoreMeta = triageScoreMeta(inc.ai_triage_score ?? 0);
              const isSelected =
                selectedKey?.workspaceId === inc.workspace_id &&
                selectedKey?.incidentNumber === inc.incident_number;

              return (
                <div
                  key={inc.id || `${inc.workspace_id}-${inc.incident_number}`}
                  onClick={() =>
                    setSelectedKey({
                      workspaceId: inc.workspace_id,
                      incidentNumber: inc.incident_number,
                    })
                  }
                  className={`group cursor-pointer rounded-xl border bg-white p-4 shadow-2xs transition hover:border-brand/50 hover:shadow-sm ${
                    isSelected ? "border-brand ring-2 ring-brand/20" : "border-gray-200"
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    {/* Score Ring + Core Identity */}
                    <div className="flex min-w-0 flex-1 items-start gap-3.5">
                      <TriageScoreRing score={inc.ai_triage_score ?? 0} size={46} />

                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-bold text-gray-500">
                            #{inc.incident_number}
                          </span>
                          <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${severityBadgeCls(inc.severity)}`}>
                            {inc.severity}
                          </span>
                          <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${statusBadgeCls(inc.status)}`}>
                            {inc.status}
                          </span>
                          <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${scoreMeta.badgeCls}`}>
                            Score {Math.round(inc.ai_triage_score ?? 0)}/100 · {scoreMeta.tierLabel}
                          </span>
                          <span className="rounded-md border border-gray-200 bg-gray-50 px-2 py-0.5 text-[11px] text-gray-600">
                            🏢 {inc.workspace_name || inc.workspace_id}
                          </span>
                          {inc.provider_name && (
                            <span className="rounded-md border border-sky-200 bg-sky-50/70 px-2 py-0.5 text-[10px] font-medium text-sky-800">
                              🛡️ {inc.provider_name}
                            </span>
                          )}
                          {inc.classification && (
                            <span className="rounded-full border border-violet-200 bg-violet-50 px-2 py-0.5 text-[10px] font-semibold text-violet-800">
                              {inc.classification}
                              {inc.classification_reason ? ` · ${inc.classification_reason}` : ""}
                            </span>
                          )}
                          <span className="text-[11px] text-gray-400">
                            {inc.alert_count ?? 1} alert{(inc.alert_count ?? 1) === 1 ? "" : "s"}
                          </span>
                          {(inc.comments_count ?? 0) > 0 && (
                            <span className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[10px] font-medium text-slate-700">
                              💬 {inc.comments_count}
                            </span>
                          )}
                          {inc.linked_case_id && (
                            <Link
                              to={`/cases/${encodeURIComponent(inc.linked_case_id)}`}
                              onClick={(e) => e.stopPropagation()}
                              className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-semibold text-indigo-800 hover:bg-indigo-100"
                            >
                              🗂️ Workspace ({inc.linked_case_status || "open"}) →
                            </Link>
                          )}
                        </div>

                        <h3 className="mt-1 text-sm font-semibold text-gray-900 group-hover:text-brand">
                          {inc.title}
                        </h3>

                        {(inc.ai_summary || inc.description || inc.classification_comment) && (
                          <p className="mt-0.5 line-clamp-2 text-xs text-gray-500">
                            {inc.ai_summary
                              ? `✨ ${inc.ai_summary}`
                              : inc.description || `Disposition note: ${inc.classification_comment}`}
                          </p>
                        )}

                        {/* Watchlist Tags, Labels, MITRE Tactics & Entity Chips */}
                        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                          {watchlists.map((tag) => {
                            const wm = watchlistTagMeta(tag);
                            return (
                              <span
                                key={tag}
                                className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${wm.cls}`}
                              >
                                <span>{wm.icon}</span>
                                <span>{tag}</span>
                              </span>
                            );
                          })}

                          {(inc.labels ?? []).slice(0, 3).map((lb) => (
                            <span
                              key={`lbl-${lb}`}
                              className="rounded-full border border-teal-200 bg-teal-50 px-2 py-0.5 text-[10px] font-medium text-teal-800"
                            >
                              🏷️ {lb}
                            </span>
                          ))}

                          {tactics.map((tactic) => (
                            <span
                              key={tactic}
                              className="rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-medium text-indigo-800"
                            >
                              🎯 {tactic}
                            </span>
                          ))}

                          {techniques.slice(0, 4).map((tech) => (
                            <span
                              key={tech}
                              className="rounded-sm border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                            >
                              {tech}
                            </span>
                          ))}

                          {entities.slice(0, 6).map((ent, idx) => {
                            const em = entityChipMeta(ent.kind);
                            return (
                              <span
                                key={`${ent.label}-${idx}`}
                                title={`${em.typeTitle}: ${ent.label}`}
                                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${em.cls}`}
                              >
                                <span>{em.icon}</span>
                                <span className="max-w-[190px] truncate">{ent.chipLabel}</span>
                              </span>
                            );
                          })}
                          {entities.length > 6 && (
                            <span className="text-[10px] text-gray-400">+{entities.length - 6} more</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Right Metadata (Full Date + Time) & Quick Row Actions */}
                    <div className="flex shrink-0 flex-col items-end gap-2">
                      <div className="space-y-0.5 text-right text-[11px] text-gray-500">
                        {inc.created_time_utc && (
                          <div
                            className="font-mono text-[11px] text-gray-700"
                            title={formatUtcTooltip(inc.created_time_utc)}
                          >
                            <span className="font-sans text-[10px] font-medium text-gray-400">Created: </span>
                            {formatIncidentDateTime(inc.created_time_utc)}
                          </div>
                        )}
                        <div
                          className="font-mono text-[10px] text-gray-500"
                          title={formatUtcTooltip(inc.last_modified_utc || inc.created_time_utc || "")}
                        >
                          <span className="font-sans text-gray-400">Updated: </span>
                          {formatIncidentDateTime(inc.last_modified_utc || inc.created_time_utc)} ·{" "}
                          <span className="font-sans font-medium text-gray-600">
                            {relativeTime(inc.last_modified_utc || inc.created_time_utc)}
                          </span>
                        </div>
                        {inc.status?.toLowerCase() === "closed" && inc.closed_time_utc && (
                          <div
                            className="font-mono text-[10px] text-gray-400"
                            title={formatUtcTooltip(inc.closed_time_utc)}
                          >
                            <span className="font-sans">Closed: </span>
                            {formatIncidentDateTime(inc.closed_time_utc)}
                          </div>
                        )}
                        <div className="truncate text-[11px] font-medium text-gray-600">
                          {inc.assigned_to || inc.owner_upn || "Unassigned"}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        {canWarRoom && (
                          <button
                            type="button"
                            onClick={(e) => void quickLaunchWarRoom(inc, e)}
                            className="rounded-lg border border-violet-200 bg-violet-50 px-2.5 py-1 text-[11px] font-semibold text-violet-700 hover:bg-violet-100"
                          >
                            🕵️ War Room
                          </button>
                        )}
                        {canChat && (
                          <button
                            type="button"
                            onClick={(e) => quickOpenChat(inc, e)}
                            className="rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 hover:bg-gray-50"
                          >
                            💬 Hunt
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedKey({
                              workspaceId: inc.workspace_id,
                              incidentNumber: inc.incident_number,
                            });
                          }}
                          className="rounded-lg bg-gray-900 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-gray-800"
                        >
                          Inspect →
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}

            {visibleCount < sortedIncidents.length && (
              <div ref={loadMoreRef} className="flex justify-center py-3">
                <button
                  type="button"
                  onClick={() =>
                    setVisibleCount((prev) =>
                      Math.min(sortedIncidents.length, prev + INITIAL_VISIBLE_CARDS),
                    )
                  }
                  className="rounded-lg border border-gray-200 bg-white px-4 py-1.5 text-xs font-medium text-gray-700 shadow-2xs hover:bg-gray-50"
                >
                  Showing {visibleIncidents.length} of {sortedIncidents.length} incidents · Load more
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {selectedKey && (
        <IncidentDetailDrawer
          seedIncident={
            selectedIncident ?? {
              id: `${selectedKey.workspaceId}-${selectedKey.incidentNumber}`,
              workspace_id: selectedKey.workspaceId,
              workspace_name: selectedKey.workspaceId,
              incident_number: selectedKey.incidentNumber,
              incident_arm_id: "",
              title: `Incident #${selectedKey.incidentNumber}`,
              description: "",
              severity: "Medium",
              status: "Active",
              classification: null,
              owner_upn: null,
              alert_count: 0,
              entities_json: [],
              alerts_json: [],
              mitre_tactics_json: [],
              mitre_techniques_json: [],
              watchlist_tags_json: [],
              ai_triage_score: 50,
              ai_summary: null,
              created_time_utc: null,
              last_modified_utc: null,
            }
          }
          onClose={closeIncidentDrawer}
          canChat={canChat}
          canWarRoom={canWarRoom}
          canTriage={canTriage}
          canPromoteCase={canPromoteCase}
          canProposeSoar={canProposeSoar}
        />
      )}
    </div>
  );
}

export default IncidentsPanel;
