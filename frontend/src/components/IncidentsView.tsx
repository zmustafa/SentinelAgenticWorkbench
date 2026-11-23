import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  type CaseFile,
  type IncidentRecommendedAction,
  type IncidentUebaAnomaly,
  type SentinelIncidentAlert,
  type SentinelIncidentItem,
  type SocIncidentEntity,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { Markdown } from "./LazyMarkdown";
import { PageIntro } from "./PageIntro";
import { formatError, formatTimestamp } from "../utils/format";

type SeverityFilter = "all" | "High" | "Medium" | "Low" | "Informational";
type StatusFilter = "all" | "New" | "Active" | "Closed";
type SortMode = "score" | "severity" | "recent";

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

type NormalizedEntity = {
  kind: "ip" | "user" | "host" | "cloud" | "other";
  label: string;
  rawType: string;
};

function normalizeEntity(raw: string | SocIncidentEntity | Record<string, unknown>): NormalizedEntity | null {
  if (typeof raw === "string") {
    const val = raw.trim();
    if (!val) return null;
    if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(val)) {
      return { kind: "ip", label: val, rawType: "ip" };
    }
    if (val.includes("@")) {
      return { kind: "user", label: val, rawType: "account" };
    }
    if (val.startsWith("arn:aws:") || val.startsWith("/subscriptions/")) {
      return { kind: "cloud", label: val, rawType: "cloud" };
    }
    return { kind: "other", label: val, rawType: "entity" };
  }
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const rawType = String(obj.type ?? obj.kind ?? obj.entityKind ?? "entity").toLowerCase();
  const candidates = [
    obj.value,
    obj.address,
    obj.ipAddress,
    obj.upn,
    obj.userPrincipalName,
    obj.accountName,
    obj.hostName,
    obj.dnsDomain,
    obj.name,
    obj.resourceId,
    obj.id,
  ];
  let label = "";
  for (const c of candidates) {
    if (typeof c === "string" && c.trim()) {
      label = c.trim();
      break;
    }
  }
  if (!label) return null;

  if (rawType.includes("ip") || /^\d{1,3}(\.\d{1,3}){3}/.test(label)) {
    return { kind: "ip", label, rawType };
  }
  if (rawType.includes("account") || rawType.includes("user") || rawType.includes("identity") || label.includes("@")) {
    return { kind: "user", label, rawType };
  }
  if (rawType.includes("host") || rawType.includes("machine") || rawType.includes("vm") || rawType.includes("device")) {
    return { kind: "host", label, rawType };
  }
  if (rawType.includes("cloud") || rawType.includes("azure") || rawType.includes("aws") || rawType.includes("role") || rawType.includes("resource")) {
    return { kind: "cloud", label, rawType };
  }
  return { kind: "other", label, rawType };
}

function entityChipMeta(kind: NormalizedEntity["kind"]): { icon: string; cls: string } {
  switch (kind) {
    case "ip":
      return { icon: "🌐", cls: "border-rose-200 bg-rose-50/80 text-rose-800" };
    case "user":
      return { icon: "👤", cls: "border-indigo-200 bg-indigo-50/80 text-indigo-800" };
    case "host":
      return { icon: "💻", cls: "border-sky-200 bg-sky-50/80 text-sky-800" };
    case "cloud":
      return { icon: "☁️", cls: "border-violet-200 bg-violet-50/80 text-violet-800" };
    default:
      return { icon: "🔹", cls: "border-gray-200 bg-gray-50 text-gray-700" };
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
}: {
  score: number;
  size?: number;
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
          stroke="#e2e8f0"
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
      <span className="absolute font-mono text-xs font-bold text-gray-900">{clamped}</span>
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
  const entities = useMemo(
    () =>
      (Array.isArray(incident.entities_json) ? incident.entities_json : [])
        .map(normalizeEntity)
        .filter((e): e is NormalizedEntity => e !== null),
    [incident.entities_json],
  );
  const alerts = useMemo<SentinelIncidentAlert[]>(
    () => (Array.isArray(incident.alerts_json) ? (incident.alerts_json as SentinelIncidentAlert[]) : []),
    [incident.alerts_json],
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
  const scoreMeta = triageScoreMeta(incident.ai_triage_score ?? 0);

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
      });
      qc.setQueryData(["warroomRun", created.id], created);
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
        className="flex h-full w-full max-w-3xl flex-col border-l border-gray-200 bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="border-b bg-slate-950 px-5 py-4 text-white">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded-md bg-white/15 px-2 py-0.5 font-mono font-semibold text-white">
                  Incident #{incident.incident_number}
                </span>
                <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${severityBadgeCls(incident.severity)}`}>
                  {incident.severity}
                </span>
                <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${statusBadgeCls(incident.status)}`}>
                  {incident.status}
                </span>
                <span className="rounded-full border border-white/20 bg-white/10 px-2 py-0.5 text-[11px] text-slate-200">
                  🏢 {incident.workspace_name || incident.workspace_id}
                </span>
                {incident.classification && (
                  <span className="rounded-full border border-violet-400/30 bg-violet-500/20 px-2 py-0.5 text-[11px] text-violet-200">
                    {incident.classification}
                  </span>
                )}
              </div>
              <h2 className="mt-2 text-base font-semibold leading-snug text-white">
                {incident.title}
              </h2>
              <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[11px] text-slate-300">
                <span>Owner: <b className="text-white">{incident.owner_upn || "Unassigned"}</b></span>
                <span>· Alerts: <b className="text-white">{incident.alert_count ?? alerts.length}</b></span>
                {incident.created_time_utc && (
                  <span title={formatTimestamp(incident.created_time_utc)}>
                    · Created {relativeTime(incident.created_time_utc)}
                  </span>
                )}
                {incident.incident_arm_id && (
                  <CopyButton
                    content={incident.incident_arm_id}
                    title="Copy Sentinel Incident ARM ID"
                    label="ARM ID"
                    className="inline-flex items-center gap-1 rounded-sm border border-white/20 bg-white/10 px-1.5 py-0.5 text-[10px] text-slate-200 hover:bg-white/20"
                  />
                )}
              </div>
            </div>

            <div className="flex items-center gap-3">
              <div className="flex items-center gap-2 rounded-xl border border-white/15 bg-white/10 px-3 py-1.5">
                <TriageScoreRing score={incident.ai_triage_score ?? 0} size={42} />
                <div className="text-left">
                  <div className="text-[10px] uppercase tracking-wider text-slate-300">AI Triage</div>
                  <div className="text-xs font-semibold text-white">{scoreMeta.tierLabel}</div>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close incident drawer"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                ✕
              </button>
            </div>
          </div>

          {/* 1-Click Escalation & Response Bar */}
          <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-white/10 pt-3">
            <button
              type="button"
              onClick={() => void launchWarRoom()}
              disabled={launchingWarRoom}
              className="inline-flex items-center gap-1.5 rounded-lg bg-violet-600 px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-violet-500 disabled:opacity-60"
            >
              <span>🕵️</span>
              <span>{launchingWarRoom ? "Launching War Room…" : "Launch SOC War Room"}</span>
            </button>

            {canChat && (
              <button
                type="button"
                onClick={() => openInHuntChat()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-brand/90"
              >
                <span>💬</span>
                <span>Open in Hunt Chat</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => promoteMut.mutate()}
              disabled={!canPromoteCase || promoteMut.isPending}
              title={!canPromoteCase ? "Requires cases.write permission" : "Create durable Forensic Case File linked to this Sentinel Incident"}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/25 bg-white/10 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-white/20 disabled:opacity-50"
            >
              <span>🗂️</span>
              <span>{promoteMut.isPending ? "Promoting…" : "Promote to Case File"}</span>
            </button>

            <button
              type="button"
              onClick={() => stageSoarContainment()}
              disabled={!canProposeSoar}
              title={!canProposeSoar ? "Requires soar.propose permission" : "Stage approval-gated SOAR containment action"}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400/40 bg-amber-500/20 px-3 py-1.5 text-xs font-semibold text-amber-100 transition hover:bg-amber-500/30 disabled:opacity-50"
            >
              <span>🛡️</span>
              <span>Stage SOAR Containment</span>
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto bg-gray-50 p-5">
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

          {/* Watchlist Tags & MITRE ATT&CK Strip */}
          {(watchlistTags.length > 0 || tactics.length > 0 || techniques.length > 0) && (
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
              <div className="prose-chat mt-3 rounded-lg border border-indigo-100 bg-indigo-50/35 p-3 text-xs text-gray-800">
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
            <section className="rounded-xl border bg-white p-4 shadow-2xs">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                Sentinel Incident Description
              </h3>
              <p className="mt-1.5 whitespace-pre-line text-xs leading-relaxed text-gray-700">
                {incident.description}
              </p>
            </section>
          )}

          {/* Blast-Radius Entities */}
          <section className="rounded-xl border bg-white p-4 shadow-2xs">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                Mapped Entities ({entities.length})
              </h3>
              {entities[0] && (
                <Link
                  to={`/graph?workspace=${encodeURIComponent(incident.workspace_id)}&indicator=${encodeURIComponent(entities[0].label)}&incident=${incident.incident_number}`}
                  className="text-[11px] font-semibold text-brand hover:underline"
                >
                  🕸️ Open Blast-Radius Attack Graph →
                </Link>
              )}
            </div>
            {entities.length === 0 ? (
              <div className="mt-2 text-xs text-gray-400">No mapped entities attached to this incident.</div>
            ) : (
              <div className="mt-2.5 flex flex-wrap gap-2">
                {entities.map((ent, idx) => {
                  const m = entityChipMeta(ent.kind);
                  return (
                    <div
                      key={`${ent.label}-${idx}`}
                      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs ${m.cls}`}
                    >
                      <span>{m.icon}</span>
                      <span className="font-mono font-semibold">{ent.label}</span>
                      <CopyButton
                        content={ent.label}
                        title={`Copy ${ent.label}`}
                        className="ml-0.5 opacity-70 hover:opacity-100"
                      />
                      {canChat && (
                        <button
                          type="button"
                          onClick={() =>
                            openInHuntChat(
                              `Sweep and pivot on indicator "${ent.label}" from Sentinel Incident #${incident.incident_number} across all workspace tables.`,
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
          </section>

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
              <div className="mt-2.5 space-y-2">
                {alerts.map((al, idx) => {
                  const title =
                    al.AlertName || al.DisplayName || al.title || al.name || `Correlated Alert #${idx + 1}`;
                  const sev = al.AlertSeverity || al.severity || incident.severity;
                  const provider = al.ProductName || al.ProviderName || al.provider || "Microsoft Sentinel";
                  const ts = al.TimeGenerated || al.StartTimeUtc || al.timestamp_utc;
                  const desc = al.Description || al.description || "";
                  const tacticRaw = al.Tactics ?? al.tactic;
                  const tacticStr = Array.isArray(tacticRaw) ? tacticRaw.join(", ") : tacticRaw ? String(tacticRaw) : "";
                  return (
                    <div key={al.id || al.SystemAlertId || al.alert_id || idx} className="rounded-lg border border-gray-200 bg-gray-50/70 p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2">
                          <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${severityBadgeCls(String(sev))}`}>
                            {String(sev)}
                          </span>
                          <span className="truncate font-semibold text-gray-900">{String(title)}</span>
                        </div>
                        <div className="flex items-center gap-2 text-[11px] text-gray-500">
                          <span>{String(provider)}</span>
                          {ts && <span>· {relativeTime(String(ts))}</span>}
                        </div>
                      </div>
                      {tacticStr && (
                        <div className="mt-1 text-[11px] font-medium text-indigo-700">MITRE: {tacticStr}</div>
                      )}
                      {desc && <p className="mt-1 text-[11px] leading-relaxed text-gray-600">{String(desc)}</p>}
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

  const [workspaceId, setWorkspaceId] = useState<string>(() => searchParams.get("workspace") || searchParams.get("workspace_id") || "");
  const [severity, setSeverity] = useState<SeverityFilter>(() => {
    const s = searchParams.get("severity");
    return s === "High" || s === "Medium" || s === "Low" || s === "Informational" ? s : "all";
  });
  const [status, setStatus] = useState<StatusFilter>(() => {
    const st = searchParams.get("status");
    return st === "New" || st === "Active" || st === "Closed" || st === "all" ? st : "all";
  });
  const [search, setSearch] = useState<string>(() => searchParams.get("q") || "");
  const [sortBy, setSortBy] = useState<SortMode>("score");
  const [selectedKey, setSelectedKey] = useState<{ workspaceId: string; incidentNumber: number } | null>(() => {
    const incParam = searchParams.get("incident");
    const wsParam = searchParams.get("workspace") || searchParams.get("workspace_id") || "";
    const parsed = incParam ? Number.parseInt(incParam, 10) : NaN;
    return wsParam && Number.isFinite(parsed) ? { workspaceId: wsParam, incidentNumber: parsed } : null;
  });
  const [syncBanner, setSyncBanner] = useState<{ text: string; ok: boolean } | null>(null);

  // Keep URL query parameters synchronized without polluting history stack
  useEffect(() => {
    const next = new URLSearchParams();
    if (workspaceId) next.set("workspace", workspaceId);
    if (severity !== "all") next.set("severity", severity);
    if (status !== "all") next.set("status", status);
    if (search.trim()) next.set("q", search.trim());
    if (selectedKey) next.set("incident", String(selectedKey.incidentNumber));
    setSearchParams(next, { replace: true });
  }, [workspaceId, severity, status, search, selectedKey, setSearchParams]);

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });
  const workspaces = workspacesQ.data?.workspaces ?? [];

  const incidentsQ = useQuery({
    queryKey: [
      "incidents",
      {
        workspace_id: workspaceId || undefined,
        severity: severity === "all" ? undefined : severity,
        status: status === "all" ? undefined : status,
        q: search.trim() || undefined,
      },
    ],
    queryFn: () =>
      api.incidents({
        workspace_id: workspaceId || undefined,
        severity: severity === "all" ? undefined : severity,
        status: status === "all" ? undefined : status,
        q: search.trim() || undefined,
      }),
    staleTime: 15_000,
    retry: false,
  });

  const syncMut = useMutation({
    mutationFn: () => api.syncIncidents(workspaceId ? { workspace_id: workspaceId } : {}),
    onSuccess: (res) => {
      setSyncBanner({
        text: `Synced ${res.synced_count ?? res.incidents?.length ?? 0} Sentinel incident(s) with deterministic 0–100 AI priority scoring.`,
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

  const rawIncidents = incidentsQ.data?.incidents ?? [];

  // Auto-resolve URL ?incident=4821 even when ?workspace= was omitted
  useEffect(() => {
    const incParam = searchParams.get("incident");
    if (!incParam || selectedKey) return;
    const parsed = Number.parseInt(incParam, 10);
    if (!Number.isFinite(parsed)) return;
    const match = rawIncidents.find((i) => i.incident_number === parsed);
    if (match) {
      setSelectedKey({ workspaceId: match.workspace_id, incidentNumber: match.incident_number });
    }
  }, [rawIncidents, searchParams, selectedKey]);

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
      }
      const tb = Date.parse(b.last_modified_utc || b.created_time_utc || "") || 0;
      const ta = Date.parse(a.last_modified_utc || a.created_time_utc || "") || 0;
      return tb - ta;
    });
    return list;
  }, [rawIncidents, sortBy]);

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

  function quickLaunchWarRoom(inc: SentinelIncidentItem, e: React.MouseEvent) {
    e.stopPropagation();
    const seed = `Run full 6-specialist SOC War Room investigation on Sentinel Incident #${inc.incident_number} ("${inc.title}") in workspace ${inc.workspace_name || inc.workspace_id}.`;
    navigate(
      `/warroom?workspace=${encodeURIComponent(inc.workspace_id)}&incident=${inc.incident_number}&seed=${encodeURIComponent(seed)}`,
    );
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
                value={search}
                onChange={(e) => setSearch(e.target.value)}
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
              </select>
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
        {incidentsQ.isLoading ? (
          <div className="space-y-2.5">
            {[0, 1, 2, 3].map((idx) => (
              <div key={idx} className="h-24 animate-pulse rounded-xl border bg-white" />
            ))}
          </div>
        ) : incidentsQ.isError ? (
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
              {(severity !== "all" || status !== "all" || search || workspaceId) && (
                <button
                  type="button"
                  onClick={() => {
                    setWorkspaceId("");
                    setSeverity("all");
                    setStatus("all");
                    setSearch("");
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
            {sortedIncidents.map((inc) => {
              const entities = (Array.isArray(inc.entities_json) ? inc.entities_json : [])
                .map(normalizeEntity)
                .filter((e): e is NormalizedEntity => e !== null);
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
                          <span className="text-[11px] text-gray-400">
                            {inc.alert_count ?? 1} alert{(inc.alert_count ?? 1) === 1 ? "" : "s"}
                          </span>
                        </div>

                        <h3 className="mt-1 text-sm font-semibold text-gray-900 group-hover:text-brand">
                          {inc.title}
                        </h3>

                        {(inc.ai_summary || inc.description) && (
                          <p className="mt-0.5 line-clamp-2 text-xs text-gray-500">
                            {inc.ai_summary ? `✨ ${inc.ai_summary}` : inc.description}
                          </p>
                        )}

                        {/* Watchlist Tags, MITRE Tactics & Entity Chips */}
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

                          {tactics.map((tactic) => (
                            <span
                              key={tactic}
                              className="rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-medium text-indigo-800"
                            >
                              🎯 {tactic}
                            </span>
                          ))}

                          {techniques.slice(0, 3).map((tech) => (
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
                                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${em.cls}`}
                              >
                                <span>{em.icon}</span>
                                <span className="max-w-[180px] truncate">{ent.label}</span>
                              </span>
                            );
                          })}
                          {entities.length > 6 && (
                            <span className="text-[10px] text-gray-400">+{entities.length - 6} more</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Right Metadata & Quick Row Actions */}
                    <div className="flex shrink-0 flex-col items-end gap-2">
                      <div className="text-right text-[11px] text-gray-400">
                        <div title={formatTimestamp(inc.last_modified_utc || inc.created_time_utc || "")}>
                          {relativeTime(inc.last_modified_utc || inc.created_time_utc)}
                        </div>
                        <div className="truncate text-gray-500">
                          {inc.owner_upn || "Unassigned"}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        {canWarRoom && (
                          <button
                            type="button"
                            onClick={(e) => quickLaunchWarRoom(inc, e)}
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
          onClose={() => setSelectedKey(null)}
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
