import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  downloadBlob,
  type KillChainStep,
  type SkepticCheck,
  type SpecialistFindingItem,
  type SpecialistQueryExecution,
  type SpecialistReport,
  type WarRoomBlastRadiusAsset,
  type WarRoomConfirmedIoc,
  type WarRoomProposedSoarAction,
  type WarRoomRunDetail,
  type WarRoomRunSummary,
} from "../api";
import { useAuth } from "./AuthContext";
import { CopyButton } from "./CopyButton";
import { Markdown } from "./LazyMarkdown";
import { useRecentItem } from "./RecentItems";
import { formatDuration, formatError, formatTimestamp } from "../utils/format";

type SpecialistLaneMeta = {
  key: string;
  aliases: string[];
  title: string;
  icon: string;
  domain: string;
  directive: string;
};

const SPECIALIST_LANES: SpecialistLaneMeta[] = [
  {
    key: "scout",
    aliases: ["scout", "scout_sweep", "ioc_sweep", "sweep"],
    title: "Scout & IOC Sweep",
    icon: "🔭",
    domain: "Multi-Table IOC Sweep · ASIM · *_CL Schema Discovery",
    directive: "Sweeps all populated Sentinel, AWS, GCP & custom tables to establish FirstSeen/LastSeen windows.",
  },
  {
    key: "network_cloud",
    aliases: ["network_cloud", "network", "cloud", "cloudtrail", "vpc_flow"],
    title: "Network & Cloud Trail",
    icon: "🌐",
    domain: "AWSVPCFlow · AWSCloudTrail · AzureActivity · Firewall · DNS",
    directive: "Reconstructs perimeter scans, accepted sessions, bytes transferred, and STS IAM role assumptions.",
  },
  {
    key: "identity_ueba",
    aliases: ["identity_ueba", "identity", "ueba", "entra", "signin"],
    title: "Identity & UEBA",
    icon: "🔐",
    domain: "SigninLogs · NonInteractive · AuditLogs · BehaviorAnalytics · Entra",
    directive: "Correlates password sprays, token replay, MFA posture, privileged roles, and UEBA anomalies.",
  },
  {
    key: "endpoint_host",
    aliases: ["endpoint_host", "endpoint", "host", "workload", "edr"],
    title: "Endpoint & Host",
    icon: "💻",
    domain: "DeviceProcessEvents · DeviceNetworkEvents · SecurityEvent · Syslog",
    directive: "Inspects touched hosts and EC2 workers for reverse shells, IMDS credential theft, and persistence.",
  },
  {
    key: "threat_intel",
    aliases: ["threat_intel", "ti", "intel", "watchlist", "threat_intel_watchlist"],
    title: "Threat Intel & Watchlist",
    icon: "🕵️",
    domain: "Sentinel TI · Watchlists · GreyNoise · AbuseIPDB · VirusTotal",
    directive: "Enriches external reputation, ASN/proxy context, VIP/Crown-Jewel Watchlists, and prior alerts.",
  },
  {
    key: "skeptic",
    aliases: ["skeptic", "devils_advocate", "devil_advocate", "verifier"],
    title: "Devil's Advocate / Skeptic",
    icon: "⚖️",
    domain: "30-Day Baselines · Authorized Scanners · CI/CD & Admin Verification",
    directive: "Actively challenges malicious hypotheses against historical baselines and authorized business activity.",
  },
];

const WAR_ROOM_PRESETS: {
  id: string;
  icon: string;
  label: string;
  badge: string;
  tone: "crimson" | "sky" | "amber";
  prompt: string;
  incidentNumber?: string;
}[] = [
  {
    id: "cloudpivot-ip",
    icon: "🎯",
    label: "Demo Threat IP · 198.51.100.77",
    badge: "Operation CloudPivot",
    tone: "crimson",
    prompt:
      "Investigate external IP 198.51.100.77 across Sentinel, AWS VPC Flow & CloudTrail — trace touched EC2 instances, IAM roles, Entra ID sign-ins, and Key Vault blast radius.",
    incidentNumber: "4821",
  },
  {
    id: "benign-scanner",
    icon: "🛰️",
    label: "Benign Scanner · 192.0.2.250",
    badge: "Skeptic Verification",
    tone: "sky",
    prompt:
      "Investigate external IP 192.0.2.250 across AWSVPCFlow, CommonSecurityLog, ThreatIntelIndicators & Watchlists to verify whether activity is benign internet scanning or an active intrusion.",
    incidentNumber: "",
  },
  {
    id: "incident-4821",
    icon: "🚨",
    label: "Incident #4821 · Multi-Cloud Intrusion",
    badge: "High Severity",
    tone: "amber",
    prompt:
      "Run full 6-specialist SOC War Room triage on Incident #4821: validate ProdWorkerRole STS credential exfiltration, alex@contoso.com token replay, and kv-contoso-nonprod SecretGet.",
    incidentNumber: "4821",
  },
];

function formatVerdictMeta(verdict: string | null | undefined): {
  label: string;
  shortLabel: string;
  badgeCls: string;
  ringColor: string;
  bannerBorder: string;
  icon: string;
} {
  const v = (verdict ?? "").toLowerCase().replace(/[\s-]+/g, "_");
  if (v === "true_positive" || v === "malicious" || v === "confirmed_threat") {
    return {
      label: "TRUE POSITIVE",
      shortLabel: "TP",
      badgeCls: "border-rose-400/50 bg-rose-500/20 text-rose-200",
      ringColor: "#f43f5e",
      bannerBorder: "border-rose-500/40",
      icon: "🚨",
    };
  }
  if (v === "benign_positive" || v === "authorized_activity" || v === "benign") {
    return {
      label: "BENIGN POSITIVE",
      shortLabel: "BP",
      badgeCls: "border-sky-400/50 bg-sky-500/20 text-sky-200",
      ringColor: "#38bdf8",
      bannerBorder: "border-sky-500/40",
      icon: "🛡️",
    };
  }
  if (v === "false_positive" || v === "clean") {
    return {
      label: "FALSE POSITIVE",
      shortLabel: "FP",
      badgeCls: "border-emerald-400/50 bg-emerald-500/20 text-emerald-200",
      ringColor: "#10b981",
      bannerBorder: "border-emerald-500/40",
      icon: "✅",
    };
  }
  return {
    label: verdict ? verdict.replace(/_/g, " ").toUpperCase() : "INCONCLUSIVE",
    shortLabel: "INC",
    badgeCls: "border-amber-400/50 bg-amber-500/20 text-amber-200",
    ringColor: "#f59e0b",
    bannerBorder: "border-slate-700",
    icon: "⚖️",
  };
}

function severityPillCls(severity: string | null | undefined): string {
  const s = (severity ?? "").toLowerCase();
  if (s === "high" || s === "critical") {
    return "border-rose-400/40 bg-rose-500/20 text-rose-200";
  }
  if (s === "medium") {
    return "border-amber-400/40 bg-amber-500/20 text-amber-200";
  }
  if (s === "low") {
    return "border-sky-400/40 bg-sky-500/20 text-sky-200";
  }
  return "border-slate-500/40 bg-slate-700/60 text-slate-200";
}

function tacticPillCls(tactic: string): string {
  const t = tactic.toLowerCase();
  if (t.includes("recon") || t.includes("discovery")) {
    return "border-sky-200 bg-sky-50 text-sky-800";
  }
  if (t.includes("initial") || t.includes("execution")) {
    return "border-amber-200 bg-amber-50 text-amber-900";
  }
  if (t.includes("credential") || t.includes("privilege")) {
    return "border-rose-200 bg-rose-50 text-rose-800";
  }
  if (t.includes("lateral") || t.includes("defense") || t.includes("persistence")) {
    return "border-violet-200 bg-violet-50 text-violet-800";
  }
  if (t.includes("collection") || t.includes("exfil") || t.includes("impact")) {
    return "border-red-300 bg-red-50 text-red-900";
  }
  return "border-slate-200 bg-slate-100 text-slate-800";
}

function normalizeFindingText(item: SpecialistFindingItem): { text: string; severity?: string } {
  if (typeof item === "string") return { text: item };
  const parts = [item.title, item.summary, item.detail].filter(Boolean);
  return {
    text: parts.join(" — ") || JSON.stringify(item),
    severity: item.severity,
  };
}

function normalizeSpecialistQueries(report: SpecialistReport | undefined): SpecialistQueryExecution[] {
  if (!report) return [];
  const rawList = report.queries_executed ?? report.kql_queries ?? [];
  return rawList
    .map((q): SpecialistQueryExecution | null => {
      if (typeof q === "string") {
        return q.trim() ? { kql: q } : null;
      }
      const kql = q.kql || q.query || "";
      if (!kql.trim()) return null;
      return {
        kql,
        table: q.table || q.source_table,
        purpose: q.purpose,
        row_count: q.row_count ?? q.hits,
        scanned_mb: q.scanned_mb,
        duration_ms: q.duration_ms ?? q.execution_ms,
      };
    })
    .filter((q): q is SpecialistQueryExecution => q !== null);
}

function specialistStatusBadge(
  status: string | undefined,
  hasReport: boolean,
  isRunningRun: boolean,
): {
  label: string;
  cls: string;
} {
  const s = (status ?? "").toLowerCase();
  if (s === "running" || (isRunningRun && !s && !hasReport)) {
    return { label: "RUNNING", cls: "border-sky-200 bg-sky-50 text-sky-700 animate-pulse" };
  }
  if (s === "failed" || s === "error") {
    return { label: "ERROR", cls: "border-rose-200 bg-rose-50 text-rose-700" };
  }
  if (s === "skipped" || s === "no_hits" || s === "clean") {
    return { label: s === "clean" ? "CLEAN" : "NO HITS", cls: "border-slate-200 bg-slate-100 text-slate-600" };
  }
  if (s === "completed" || s === "succeeded" || s === "ok" || s === "done" || (hasReport && !s)) {
    return { label: "COMPLETED", cls: "border-emerald-200 bg-emerald-50 text-emerald-700" };
  }
  if (!s) {
    return { label: "READY", cls: "border-slate-200 bg-slate-50 text-slate-500" };
  }
  return { label: s.toUpperCase(), cls: "border-violet-200 bg-violet-50 text-violet-700" };
}

function skepticOutcomeMeta(outcome: string): {
  label: string;
  cls: string;
  borderCls: string;
  icon: string;
} {
  const o = outcome.toLowerCase().replace(/[\s-]+/g, "_");
  if (o === "refuted") {
    return {
      label: "REFUTED · MALICIOUS SIGNAL STANDS",
      cls: "border-rose-200 bg-rose-100 text-rose-800",
      borderCls: "border-rose-200 bg-rose-50/35",
      icon: "✗",
    };
  }
  if (o === "confirmed_benign") {
    return {
      label: "CONFIRMED BENIGN · FP SUPPRESSED",
      cls: "border-emerald-200 bg-emerald-100 text-emerald-800",
      borderCls: "border-emerald-200 bg-emerald-50/40",
      icon: "✓",
    };
  }
  return {
    label: "PLAUSIBLE · CONFIDENCE ADJUSTED",
    cls: "border-amber-200 bg-amber-100 text-amber-900",
    borderCls: "border-amber-200 bg-amber-50/40",
    icon: "⚠",
  };
}

function extractSeedChips(raw: Array<string | Record<string, unknown>> | undefined): string[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .map((item) => {
      if (typeof item === "string") return item;
      const val = item.value ?? item.indicator ?? item.ip ?? item.upn ?? item.id;
      const kind = item.type ?? item.kind;
      if (typeof val === "string" && val) {
        return typeof kind === "string" && kind ? `${kind}: ${val}` : val;
      }
      return "";
    })
    .filter(Boolean);
}

function ConfidenceGauge({ pct, color }: { pct: number; color: string }) {
  const clamped = Math.max(0, Math.min(100, Math.round(pct)));
  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (clamped / 100) * circumference;

  return (
    <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
      <svg className="h-24 w-24 -rotate-90" viewBox="0 0 84 84" aria-hidden="true">
        <circle
          cx="42"
          cy="42"
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.2)"
          strokeWidth="7"
        />
        <circle
          cx="42"
          cy="42"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="7"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-xl font-bold leading-none text-white">{clamped}%</span>
        <span className="mt-0.5 text-[9px] font-semibold uppercase tracking-wider text-slate-400">
          Confidence
        </span>
      </div>
    </div>
  );
}

export function WarRoomPanel({ runId: propRunId }: { runId?: string }) {
  const params = useParams<{ id?: string }>();
  const location = useLocation();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { has, isAdmin } = useAuth();

  const canRunWarRoom = isAdmin || has("warroom.run");
  const canChat = isAdmin || has("chat.use");
  const canGraph = isAdmin || has("graph.read");
  const canCasesRead = isAdmin || has("cases.read");
  const canCasesWrite = isAdmin || has("cases.write");
  const canDemo = isAdmin || has("demo.manage") || has("connections.manage");

  const routeRunId = propRunId || params.id || "";

  const [seedPrompt, setSeedPrompt] = useState(
    "Investigate external IP 198.51.100.77 across Sentinel, AWS VPC Flow & CloudTrail",
  );
  const [incidentInput, setIncidentInput] = useState<string>("");
  const [selectedWorkspaceId, setSelectedWorkspaceId] = useState<string>("");
  const [launching, setLaunching] = useState(false);
  const [loadingDemo, setLoadingDemo] = useState(false);
  const [buildingGraph, setBuildingGraph] = useState(false);
  const [openingCase, setOpeningCase] = useState(false);
  const [exportPopoverOpen, setExportPopoverOpen] = useState(false);
  const [exportIncludePrompts, setExportIncludePrompts] = useState(true);
  const [exportTimezone, setExportTimezone] = useState("America/Chicago");
  const [exportHtmlBusy, setExportHtmlBusy] = useState(false);
  const [exportDocxBusy, setExportDocxBusy] = useState(false);
  const [exportPdfBusy, setExportPdfBusy] = useState(false);
  const [exportStatusMsg, setExportStatusMsg] = useState<string>("");
  const [errorMsg, setErrorMsg] = useState<string>("");
  const [expandedSpecialistKql, setExpandedSpecialistKql] = useState<Record<string, boolean>>({});
  const [expandedStepKql, setExpandedStepKql] = useState<Record<number, boolean>>({ 0: true });
  const [expandedSkepticKql, setExpandedSkepticKql] = useState<Record<number, boolean>>({});

  const workspacesQ = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    staleTime: 60_000,
    retry: false,
  });

  const socOverviewQ = useQuery({
    queryKey: ["socOverview", selectedWorkspaceId || "default"],
    queryFn: () => api.socOverview(selectedWorkspaceId || undefined),
    staleTime: 30_000,
    retry: false,
  });

  const runsQ = useQuery({
    queryKey: ["warroomRuns"],
    queryFn: () => api.warRoomRuns(),
    staleTime: 15_000,
    retry: false,
  });

  const workspaces = workspacesQ.data?.workspaces ?? [];
  const runs: WarRoomRunSummary[] = runsQ.data?.runs ?? [];

  useEffect(() => {
    if (!selectedWorkspaceId && workspaces.length > 0) {
      const preferred = workspaces.find((w) => w.is_default) ?? workspaces.find((w) => w.is_demo) ?? workspaces[0];
      if (preferred) setSelectedWorkspaceId(preferred.id);
    }
  }, [selectedWorkspaceId, workspaces]);

  // Hydrate launcher fields from URL query parameters (?seed=...&incident=...&workspace=...)
  useEffect(() => {
    const sp = new URLSearchParams(location.search);
    const qSeed = sp.get("seed") || sp.get("prompt");
    const qInc = sp.get("incident") || sp.get("incident_number");
    const qWs = sp.get("workspace") || sp.get("workspace_id");
    if (qSeed) setSeedPrompt(qSeed);
    if (qInc) setIncidentInput(qInc.replace(/^#/, ""));
    if (qWs) setSelectedWorkspaceId(qWs);
  }, [location.search]);

  const effectiveRunId = routeRunId || runs[0]?.id || "";

  const detailQ = useQuery({
    queryKey: ["warroomRun", effectiveRunId],
    queryFn: () => api.warRoomRun(effectiveRunId),
    enabled: Boolean(effectiveRunId),
    staleTime: 10_000,
    retry: false,
    refetchInterval: (query) => {
      const st = query.state.data?.status?.toLowerCase();
      return st === "running" || st === "queued" ? 2_500 : false;
    },
  });

  const activeRun: WarRoomRunDetail | undefined = detailQ.data;

  useRecentItem(
    routeRunId && activeRun
      ? {
          kind: "warroom",
          item_key: activeRun.id,
          title:
            activeRun.incident_number != null
              ? `War Room · Incident #${activeRun.incident_number}`
              : `War Room · ${activeRun.seed_prompt.slice(0, 60)}`,
          subtitle: activeRun.verdict
            ? `${activeRun.verdict.replace(/_/g, " ").toUpperCase()} (${activeRun.confidence_pct ?? 0}%)`
            : "6-Specialist SOC Investigation",
          route: `/warroom/${activeRun.id}`,
          connection_id: activeRun.workspace_id,
          workload_id: null,
        }
      : null,
  );

  const orderedKillChain = useMemo<KillChainStep[]>(() => {
    const list = Array.isArray(activeRun?.kill_chain_json) ? [...activeRun.kill_chain_json] : [];
    return list.sort((a, b) => {
      const ta = Date.parse(a.timestamp_utc || "");
      const tb = Date.parse(b.timestamp_utc || "");
      if (Number.isFinite(ta) && Number.isFinite(tb)) return ta - tb;
      return 0;
    });
  }, [activeRun?.kill_chain_json]);

  const mappedSpecialists = useMemo(() => {
    const rawMap: Record<string, SpecialistReport> = activeRun?.specialist_reports_json ?? {};
    const usedKeys = new Set<string>();

    const canonical = SPECIALIST_LANES.map((lane) => {
      let matchedReport: SpecialistReport | undefined;
      for (const candidateKey of Object.keys(rawMap)) {
        const norm = candidateKey.toLowerCase().replace(/[\s-]+/g, "_");
        if (lane.aliases.some((alias) => norm === alias || norm.includes(alias))) {
          matchedReport = rawMap[candidateKey];
          usedKeys.add(candidateKey);
          break;
        }
      }
      return { lane, report: matchedReport };
    });

    for (const [extraKey, report] of Object.entries(rawMap)) {
      if (usedKeys.has(extraKey)) continue;
      canonical.push({
        lane: {
          key: extraKey,
          aliases: [extraKey],
          title: report.name || report.title || extraKey.replace(/_/g, " "),
          icon: report.icon || "🤖",
          domain: report.domain || "Specialist Agent",
          directive: "Auxiliary specialist investigation lane.",
        },
        report,
      });
    }

    return canonical;
  }, [activeRun?.specialist_reports_json]);

  const incidentSuggestions = useMemo(() => {
    return socOverviewQ.data?.recent_incidents ?? [];
  }, [socOverviewQ.data?.recent_incidents]);

  async function handleLoadDemo() {
    if (loadingDemo) return;
    setErrorMsg("");
    setLoadingDemo(true);
    try {
      const res = await api.loadDemoWorkspace();
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["demoStatus"] }),
        qc.invalidateQueries({ queryKey: ["workspaces"] }),
        qc.invalidateQueries({ queryKey: ["socOverview"] }),
        qc.invalidateQueries({ queryKey: ["warroomRuns"] }),
        qc.invalidateQueries({ queryKey: ["attackGraphs"] }),
      ]);
      if (res.workspace_id) setSelectedWorkspaceId(res.workspace_id);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setLoadingDemo(false);
    }
  }

  async function handleLaunchWarRoom(e?: React.FormEvent) {
    e?.preventDefault();
    if (!canRunWarRoom || launching) return;
    const trimmed = seedPrompt.trim();
    if (!trimmed) {
      setErrorMsg("Enter a threat lead, IP, UPN, or Sentinel Incident # to launch the SOC War Room.");
      return;
    }
    setErrorMsg("");
    setLaunching(true);
    try {
      const parsedInc = incidentInput.trim() ? Number.parseInt(incidentInput.trim().replace(/^#/, ""), 10) : undefined;
      const created = await api.createWarRoomRun({
        workspace_id: selectedWorkspaceId || undefined,
        seed_prompt: trimmed,
        ...(parsedInc && Number.isFinite(parsedInc) ? { incident_number: parsedInc } : {}),
      });
      qc.setQueryData(["warroomRun", created.id], created);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["warroomRuns"] }),
        qc.invalidateQueries({ queryKey: ["attackGraphs"] }),
        qc.invalidateQueries({ queryKey: ["socOverview"] }),
      ]);
      navigate(`/warroom/${encodeURIComponent(created.id)}`);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setLaunching(false);
    }
  }

  async function handleOpenAttackGraph(run: WarRoomRunDetail) {
    if (run.attack_graph_id) {
      navigate(`/graph/${encodeURIComponent(run.attack_graph_id)}`);
      return;
    }
    if (buildingGraph) return;
    setBuildingGraph(true);
    setErrorMsg("");
    try {
      const seedChips = extractSeedChips(run.seed_indicators_json);
      const firstRawSeed = seedChips[0]?.includes(": ")
        ? seedChips[0].split(": ").slice(1).join(": ")
        : seedChips[0];
      const built = await api.buildAttackGraph({
        workspace_id: run.workspace_id || selectedWorkspaceId || undefined,
        indicator: firstRawSeed || undefined,
        incident_number: run.incident_number ?? undefined,
        title:
          run.incident_number != null
            ? `Incident #${run.incident_number} Attack Graph`
            : `War Room Attack Graph · ${run.seed_prompt.slice(0, 48)}`,
      });
      await qc.invalidateQueries({ queryKey: ["attackGraphs"] });
      navigate(`/graph/${encodeURIComponent(built.graph.id)}`);
    } catch (err) {
      setErrorMsg(formatError(err));
      navigate("/graph");
    } finally {
      setBuildingGraph(false);
    }
  }

  function handleContinueInHuntChat(run: WarRoomRunDetail, customPrompt?: string) {
    const prompt =
      customPrompt ||
      `Continue investigating SOC War Room findings (${run.verdict?.toUpperCase() ?? "PENDING"}, ${run.confidence_pct ?? 0}% confidence): ${run.seed_prompt}`;
    try {
      sessionStorage.setItem(
        "saw.chatHandoff",
        JSON.stringify({
          connectionId: run.workspace_id || selectedWorkspaceId || undefined,
          prompt,
          thinkingLevel: "normal",
        }),
      );
    } catch {
      /* ignore storage errors */
    }
    navigate("/chat");
  }

  async function handleOpenCaseFile(run: WarRoomRunDetail) {
    if (run.case_id) {
      navigate(`/cases/${encodeURIComponent(run.case_id)}`);
      return;
    }
    if (!canCasesWrite) {
      navigate("/cases");
      return;
    }
    if (openingCase) return;
    setOpeningCase(true);
    setErrorMsg("");
    try {
      const sevMap: Record<string, string> = {
        high: "high",
        critical: "critical",
        medium: "medium",
        low: "low",
        informational: "info",
      };
      const mappedSev = sevMap[(run.severity_recommendation ?? "").toLowerCase()] ?? "high";
      const created = await api.createCase({
        title:
          run.incident_number != null
            ? `Incident #${run.incident_number} — War Room Investigation`
            : `War Room Case — ${run.seed_prompt.slice(0, 72)}`,
        summary: run.executive_summary || run.seed_prompt,
        severity: mappedSev,
        connection_id: run.workspace_id || selectedWorkspaceId || null,
        confidence: run.confidence_pct ?? null,
      });
      await qc.invalidateQueries({ queryKey: ["cases"] });
      navigate(`/cases/${encodeURIComponent(created.id)}`);
    } catch {
      navigate("/cases");
    } finally {
      setOpeningCase(false);
    }
  }

  async function handleExportWarRoomHtml(run: WarRoomRunDetail) {
    setExportHtmlBusy(true);
    setErrorMsg("");
    setExportStatusMsg("");
    try {
      const blob = await api.exportWarRoomHtml(run.id, {
        include_prompts: exportIncludePrompts,
        timezone_name: exportTimezone,
        theme: "dark",
      });
      const fname = `saw-warroom-${run.id.slice(0, 8)}-briefing.html`;
      downloadBlob(blob, fname);
      setExportStatusMsg(`Downloaded Widescreen HTML (${fname}).`);
      setExportPopoverOpen(false);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setExportHtmlBusy(false);
    }
  }

  async function handleExportWarRoomDocx(run: WarRoomRunDetail) {
    setExportDocxBusy(true);
    setErrorMsg("");
    setExportStatusMsg("");
    try {
      const blob = await api.exportWarRoomDocx(run.id, {
        include_prompts: exportIncludePrompts,
        timezone_name: exportTimezone,
      });
      const fname = `saw-warroom-${run.id.slice(0, 8)}-briefing.docx`;
      downloadBlob(blob, fname);
      setExportStatusMsg(`Downloaded Word Briefing (${fname}).`);
      setExportPopoverOpen(false);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setExportDocxBusy(false);
    }
  }

  async function handleExportWarRoomPdf(run: WarRoomRunDetail) {
    setExportPdfBusy(true);
    setErrorMsg("");
    setExportStatusMsg("");
    try {
      let targetCaseId = run.case_id;
      if (!targetCaseId) {
        const sevMap: Record<string, string> = {
          high: "high",
          critical: "critical",
          medium: "medium",
          low: "low",
          informational: "info",
        };
        const mappedSev = sevMap[(run.severity_recommendation ?? "").toLowerCase()] ?? "high";
        const created = await api.createCase({
          title:
            run.incident_number != null
              ? `Incident #${run.incident_number} — War Room Investigation`
              : `War Room Case — ${run.seed_prompt.slice(0, 72)}`,
          summary: run.executive_summary || run.seed_prompt,
          severity: mappedSev,
          connection_id: run.workspace_id || selectedWorkspaceId || null,
          sentinel_incident_number: run.incident_number ?? null,
          confidence: run.confidence_pct ?? null,
        });
        targetCaseId = created.id;
        void qc.invalidateQueries({ queryKey: ["cases"] });
      }
      const blob = await api.exportCasePdf(targetCaseId);
      const fname = `saw-warroom-${run.id.slice(0, 8)}-bookmarked.pdf`;
      downloadBlob(blob, fname);
      setExportStatusMsg(`Downloaded Bookmarked PDF (${fname}).`);
      setExportPopoverOpen(false);
    } catch (err) {
      setErrorMsg(formatError(err));
    } finally {
      setExportPdfBusy(false);
    }
  }

  const isRunInFlight =
    launching ||
    activeRun?.status?.toLowerCase() === "running" ||
    activeRun?.status?.toLowerCase() === "queued";

  const verdictMeta = formatVerdictMeta(activeRun?.verdict);
  const seedChips = extractSeedChips(activeRun?.seed_indicators_json);
  const skepticChecks: SkepticCheck[] = Array.isArray(activeRun?.skeptic_checks_json)
    ? activeRun.skeptic_checks_json
    : [];
  const missingTelemetry: string[] = Array.isArray(activeRun?.missing_telemetry_json)
    ? activeRun.missing_telemetry_json
    : [];
  const confirmedIocs: WarRoomConfirmedIoc[] = Array.isArray(activeRun?.confirmed_iocs_json)
    ? activeRun.confirmed_iocs_json
    : [];
  const blastAssets: WarRoomBlastRadiusAsset[] = Array.isArray(activeRun?.blast_radius_assets_json)
    ? activeRun.blast_radius_assets_json
    : [];
  const proposedActions: WarRoomProposedSoarAction[] = Array.isArray(activeRun?.proposed_soar_actions_json)
    ? activeRun.proposed_soar_actions_json
    : [];

  const elapsedMs = useMemo(() => {
    if (!activeRun?.started_at || !activeRun?.completed_at) return null;
    const diff = Date.parse(activeRun.completed_at) - Date.parse(activeRun.started_at);
    return Number.isFinite(diff) && diff >= 0 ? diff : null;
  }, [activeRun?.started_at, activeRun?.completed_at]);

  return (
    <div className="h-full overflow-y-auto bg-slate-100/80">
      <div className="mx-auto w-full max-w-[1600px] space-y-5 p-5 lg:p-6">
        {/* Top Command & Launcher Deck */}
        <section className="overflow-hidden rounded-2xl border border-slate-800 bg-linear-to-br from-slate-950 via-slate-900 to-[#0d2440] text-white shadow-lg">
          <div className="border-b border-white/10 px-5 py-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/30 bg-cyan-500/15 text-xl shadow-inner">
                  🕵️
                </span>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h1 className="text-lg font-bold tracking-tight text-white">
                      6-Agent Autonomous SOC War Room
                    </h1>
                    <span className="rounded-full border border-cyan-400/30 bg-cyan-500/15 px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-200">
                      Parallel Multi-Table Triage + Skeptic Calibration
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-300">
                    Dispatches Scout, Network/CloudTrail, Identity/UEBA, Endpoint, and Threat Intel specialists in parallel — then runs the Devil&apos;s Advocate Skeptic before issuing a MITRE ATT&amp;CK verdict.
                  </p>
                </div>
              </div>

              {workspaces.length === 0 && canDemo && (
                <button
                  type="button"
                  onClick={() => void handleLoadDemo()}
                  disabled={loadingDemo}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-400/40 bg-emerald-500/20 px-3.5 py-2 text-xs font-semibold text-emerald-100 transition hover:bg-emerald-500/30 disabled:opacity-50"
                >
                  <span aria-hidden>🎬</span>
                  <span>{loadingDemo ? "Loading CloudPivot Demo…" : "Load Operation CloudPivot Demo"}</span>
                </button>
              )}
            </div>
          </div>

          <form onSubmit={(e) => void handleLaunchWarRoom(e)} className="space-y-3.5 p-5">
            <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
              <div className="lg:col-span-7">
                <label htmlFor="warroom-seed-input" className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                  Threat Lead / IOC / Investigation Hypothesis
                </label>
                <input
                  id="warroom-seed-input"
                  type="text"
                  value={seedPrompt}
                  onChange={(e) => setSeedPrompt(e.target.value)}
                  placeholder="Investigate external IP 198.51.100.77 across Sentinel, AWS VPC Flow & CloudTrail"
                  className="w-full rounded-xl border border-slate-700 bg-slate-900/90 px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-hidden focus:ring-1 focus:ring-cyan-400"
                />
              </div>

              <div className="sm:col-span-6 lg:col-span-2">
                <label htmlFor="warroom-incident-input" className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                  Incident # <span className="font-normal text-slate-500">(optional)</span>
                </label>
                <input
                  id="warroom-incident-input"
                  type="text"
                  list="warroom-incident-list"
                  value={incidentInput}
                  onChange={(e) => setIncidentInput(e.target.value)}
                  placeholder="e.g. 4821"
                  className="w-full rounded-xl border border-slate-700 bg-slate-900/90 px-3 py-2.5 font-mono text-sm text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-hidden"
                />
                <datalist id="warroom-incident-list">
                  {incidentSuggestions.map((inc) => (
                    <option key={inc.incident_number} value={String(inc.incident_number)}>
                      #{inc.incident_number} · {inc.title}
                    </option>
                  ))}
                </datalist>
              </div>

              <div className="sm:col-span-6 lg:col-span-3">
                <label htmlFor="warroom-workspace-select" className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                  Target Sentinel Workspace
                </label>
                <select
                  id="warroom-workspace-select"
                  value={selectedWorkspaceId}
                  onChange={(e) => setSelectedWorkspaceId(e.target.value)}
                  className="w-full rounded-xl border border-slate-700 bg-slate-900/90 px-3 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-hidden"
                >
                  {workspaces.length === 0 ? (
                    <option value="">Default / Auto-resolve Workspace</option>
                  ) : (
                    workspaces.map((ws) => (
                      <option key={ws.id} value={ws.id}>
                        {ws.is_demo ? "🎬 " : "🏢 "}
                        {ws.display_name || ws.workspace_name}
                      </option>
                    ))
                  )}
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Quick Presets:
                </span>
                {WAR_ROOM_PRESETS.map((preset) => {
                  const chipTone =
                    preset.tone === "crimson"
                      ? "border-rose-400/35 bg-rose-500/15 text-rose-100 hover:bg-rose-500/25"
                      : preset.tone === "amber"
                        ? "border-amber-400/35 bg-amber-500/15 text-amber-100 hover:bg-amber-500/25"
                        : "border-sky-400/35 bg-sky-500/15 text-sky-100 hover:bg-sky-500/25";
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => {
                        setSeedPrompt(preset.prompt);
                        setIncidentInput(preset.incidentNumber ?? "");
                      }}
                      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${chipTone}`}
                    >
                      <span aria-hidden>{preset.icon}</span>
                      <span>{preset.label}</span>
                      <span className="rounded-full bg-black/25 px-1.5 py-0.5 text-[10px] opacity-85">
                        {preset.badge}
                      </span>
                    </button>
                  );
                })}
              </div>

              <button
                type="submit"
                disabled={!canRunWarRoom || launching}
                className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-500 to-blue-600 px-5 py-2.5 text-sm font-bold text-white shadow-md shadow-cyan-950/50 transition hover:from-cyan-400 hover:to-blue-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {launching ? (
                  <>
                    <span className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-white/30 border-t-white" />
                    <span>Orchestrating 6 Specialists…</span>
                  </>
                ) : (
                  <>
                    <span aria-hidden>🕵️</span>
                    <span>Launch 6-Agent SOC War Room</span>
                  </>
                )}
              </button>
            </div>

            {errorMsg && (
              <div className="rounded-xl border border-rose-400/40 bg-rose-950/60 px-3.5 py-2.5 text-xs text-rose-200" role="alert">
                ⚠ {errorMsg}
              </div>
            )}
          </form>

          {/* Saved War Room Runs Strip */}
          {runs.length > 0 && (
            <div className="flex items-center gap-2 overflow-x-auto border-t border-white/10 bg-black/25 px-5 py-2.5 no-scrollbar">
              <span className="shrink-0 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Recent Runs ({runs.length}):
              </span>
              {runs.slice(0, 12).map((r) => {
                const selected = r.id === effectiveRunId;
                const vMeta = formatVerdictMeta(r.verdict);
                return (
                  <button
                    key={r.id}
                    type="button"
                    onClick={() => navigate(`/warroom/${encodeURIComponent(r.id)}`)}
                    className={`inline-flex shrink-0 items-center gap-2 rounded-lg border px-2.5 py-1 text-xs transition ${
                      selected
                        ? "border-cyan-400 bg-cyan-500/20 text-white shadow-xs"
                        : "border-white/10 bg-white/5 text-slate-300 hover:bg-white/10"
                    }`}
                  >
                    <span className={`rounded-sm border px-1.5 py-0.5 text-[9px] font-bold ${vMeta.badgeCls}`}>
                      {r.status === "running" ? "RUNNING" : vMeta.shortLabel}
                    </span>
                    <span className="max-w-[200px] truncate font-medium">
                      {r.incident_number != null ? `#${r.incident_number} · ` : ""}
                      {r.seed_prompt}
                    </span>
                    {r.confidence_pct != null && (
                      <span className="font-mono text-[10px] text-slate-400">{r.confidence_pct}%</span>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </section>

        {/* Loading state when fetching specific run */}
        {detailQ.isLoading && effectiveRunId && !activeRun && (
          <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center shadow-xs">
            <div className="mx-auto h-8 w-8 animate-spin rounded-full border-2 border-slate-300 border-t-brand" />
            <p className="mt-3 text-sm font-medium text-slate-700">
              Loading SOC War Room dossier…
            </p>
          </div>
        )}

        {/* Active War Room Run Results */}
        {activeRun ? (
          <>
            {/* Verdict & Confidence Banner */}
            <section
              className={`overflow-hidden rounded-2xl border-2 bg-slate-950 text-white shadow-md ${verdictMeta.bannerBorder}`}
            >
              <div className="flex flex-col gap-5 p-5 lg:flex-row lg:items-center lg:justify-between">
                <div className="flex min-w-0 flex-1 items-start gap-4">
                  <ConfidenceGauge
                    pct={activeRun.confidence_pct ?? (isRunInFlight ? 50 : 0)}
                    color={verdictMeta.ringColor}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-extrabold tracking-wider ${verdictMeta.badgeCls}`}
                      >
                        <span aria-hidden>{verdictMeta.icon}</span>
                        <span>{isRunInFlight && !activeRun.verdict ? "INVESTIGATING…" : verdictMeta.label}</span>
                      </span>

                      {activeRun.severity_recommendation && (
                        <span
                          className={`rounded-full border px-2.5 py-1 text-xs font-bold ${severityPillCls(
                            activeRun.severity_recommendation,
                          )}`}
                        >
                          Recommended Severity: {activeRun.severity_recommendation}
                        </span>
                      )}

                      {activeRun.incident_number != null && (
                        <span className="rounded-full border border-white/15 bg-white/10 px-2.5 py-1 font-mono text-xs text-slate-200">
                          Incident #{activeRun.incident_number}
                        </span>
                      )}

                      {activeRun.workspace_id && (
                        <span className="rounded-full border border-white/15 bg-white/5 px-2.5 py-1 font-mono text-[11px] text-slate-300">
                          🏢 {activeRun.workspace_name || activeRun.workspace_id}
                        </span>
                      )}

                      {elapsedMs != null && (
                        <span className="rounded-full border border-white/10 bg-white/5 px-2 py-0.5 text-[11px] text-slate-400">
                          ⏱ {formatDuration(elapsedMs)}
                        </span>
                      )}
                    </div>

                    <div className="mt-2 text-xs font-medium text-slate-400">
                      Lead: <span className="text-slate-200">{activeRun.seed_prompt}</span>
                    </div>

                    {seedChips.length > 0 && (
                      <div className="mt-2 flex flex-wrap items-center gap-1.5">
                        <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                          Seed IOCs:
                        </span>
                        {seedChips.map((chip) => (
                          <span
                            key={chip}
                            className="rounded-md border border-cyan-400/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-200"
                          >
                            {chip}
                          </span>
                        ))}
                      </div>
                    )}

                    {activeRun.executive_summary && (
                      <div className="mt-3 rounded-xl border border-white/10 bg-slate-900/90 p-3.5 text-sm leading-relaxed text-slate-100">
                        <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-cyan-300">
                          Lead Synthesizer Executive Summary
                        </div>
                        <div className="prose-chat prose-invert max-w-none text-slate-100 [&_strong]:text-white [&_code]:bg-slate-800 [&_code]:text-cyan-200">
                          <Markdown>{activeRun.executive_summary}</Markdown>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                {/* Action Bar */}
                <div className="flex shrink-0 flex-wrap gap-2 lg:w-64 lg:flex-col">
                  {canGraph && (
                    <button
                      type="button"
                      onClick={() => void handleOpenAttackGraph(activeRun)}
                      disabled={buildingGraph}
                      className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-2.5 text-xs font-bold text-slate-950 shadow-xs transition hover:bg-cyan-400 disabled:opacity-50"
                    >
                      <span aria-hidden>🕸️</span>
                      <span>
                        {buildingGraph
                          ? "Building Attack Graph…"
                          : "Open Interactive Attack Graph"}
                      </span>
                    </button>
                  )}

                  {canChat && (
                    <button
                      type="button"
                      onClick={() => handleContinueInHuntChat(activeRun)}
                      className="inline-flex items-center justify-center gap-2 rounded-xl border border-white/20 bg-white/10 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-white/20"
                    >
                      <span aria-hidden>💬</span>
                      <span>Continue in Hunt Chat</span>
                    </button>
                  )}

                  {canCasesRead && (
                    <button
                      type="button"
                      onClick={() => void handleOpenCaseFile(activeRun)}
                      disabled={openingCase}
                      className="inline-flex items-center justify-center gap-2 rounded-xl border border-white/20 bg-white/5 px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:bg-white/15 disabled:opacity-50"
                    >
                      <span aria-hidden>🗂️</span>
                      <span>
                        {openingCase
                          ? "Opening Case File…"
                          : activeRun.case_id
                            ? "Open Linked Case File"
                            : "Open Case File"}
                      </span>
                    </button>
                  )}

                  {/* Rich Briefing Exports Popover (#4) */}
                  <div className="relative">
                    <button
                      type="button"
                      onClick={() => setExportPopoverOpen((v) => !v)}
                      className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-indigo-400/40 bg-indigo-500/20 px-4 py-2.5 text-xs font-bold text-indigo-100 transition hover:bg-indigo-500/30"
                    >
                      <span aria-hidden>📤</span>
                      <span>Export Briefing ▾</span>
                    </button>

                    {exportPopoverOpen && (
                      <div className="absolute right-0 top-full z-40 mt-2 w-80 rounded-2xl border border-slate-700 bg-slate-900 p-3.5 text-xs text-slate-100 shadow-2xl">
                        <div className="mb-2.5 flex items-center justify-between border-b border-slate-800 pb-2">
                          <span className="font-bold text-white">War Room Briefing Exports</span>
                          <button
                            type="button"
                            onClick={() => setExportPopoverOpen(false)}
                            className="text-slate-400 hover:text-white"
                          >
                            ✕
                          </button>
                        </div>

                        <div className="space-y-2.5">
                          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-200">
                            <input
                              type="checkbox"
                              checked={exportIncludePrompts}
                              onChange={(e) => setExportIncludePrompts(e.target.checked)}
                              className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-800 text-cyan-400"
                            />
                            <span className="font-medium">Include Prompts / Queries</span>
                          </label>

                          <div>
                            <label className="mb-1 block text-[11px] font-semibold text-slate-400">
                              Report Wall-Clock Timezone
                            </label>
                            <select
                              value={exportTimezone}
                              onChange={(e) => setExportTimezone(e.target.value)}
                              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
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
                              disabled={exportHtmlBusy}
                              onClick={() => void handleExportWarRoomHtml(activeRun)}
                              className="flex w-full items-center justify-between rounded-xl border border-cyan-400/40 bg-cyan-500/15 px-3 py-2 text-left font-semibold text-cyan-100 hover:bg-cyan-500/25 disabled:opacity-50"
                            >
                              <span>
                                🖥️ {exportHtmlBusy ? "Exporting HTML…" : "Export Widescreen HTML (Inline SVG)"}
                              </span>
                            </button>

                            <button
                              type="button"
                              disabled={exportDocxBusy}
                              onClick={() => void handleExportWarRoomDocx(activeRun)}
                              className="flex w-full items-center justify-between rounded-xl border border-sky-400/40 bg-sky-500/15 px-3 py-2 text-left font-semibold text-sky-100 hover:bg-sky-500/25 disabled:opacity-50"
                            >
                              <span>
                                📝 {exportDocxBusy ? "Exporting Word…" : "Export Word (.docx)"}
                              </span>
                            </button>

                            <button
                              type="button"
                              disabled={exportPdfBusy}
                              onClick={() => void handleExportWarRoomPdf(activeRun)}
                              className="flex w-full items-center justify-between rounded-xl border border-white/20 bg-white/10 px-3 py-2 text-left font-semibold text-white hover:bg-white/20 disabled:opacity-50"
                            >
                              <span>
                                📄 {exportPdfBusy ? "Generating PDF…" : "Export Bookmarked PDF"}
                              </span>
                            </button>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>

                  {exportStatusMsg && (
                    <div className="rounded-lg border border-emerald-400/30 bg-emerald-500/15 px-2.5 py-1.5 text-[11px] text-emerald-200">
                      ✓ {exportStatusMsg}
                    </div>
                  )}
                </div>
              </div>

              {/* Confirmed IOCs, Blast Radius & Proposed SOAR Strip */}
              {(confirmedIocs.length > 0 || blastAssets.length > 0 || proposedActions.length > 0) && (
                <div className="grid grid-cols-1 gap-3 border-t border-white/10 bg-slate-900/75 px-5 py-3.5 md:grid-cols-3">
                  <div>
                    <div className="text-[10px] font-bold uppercase tracking-wider text-rose-300">
                      Confirmed IOCs ({confirmedIocs.length})
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {confirmedIocs.length === 0 ? (
                        <span className="text-xs text-slate-400">None flagged malicious</span>
                      ) : (
                        confirmedIocs.map((ioc, idx) => {
                          const label = String(ioc.value ?? ioc.indicator ?? JSON.stringify(ioc));
                          const kind = String(ioc.type ?? ioc.indicator_type ?? "IOC");
                          return (
                            <span
                              key={idx}
                              title={ioc.role || ioc.context ? String(ioc.role ?? ioc.context) : undefined}
                              className="inline-flex items-center gap-1 rounded-md border border-rose-400/30 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] text-rose-100"
                            >
                              <span className="text-[9px] uppercase text-rose-300">{kind}</span>
                              <span>{label}</span>
                            </span>
                          );
                        })
                      )}
                    </div>
                  </div>

                  <div>
                    <div className="text-[10px] font-bold uppercase tracking-wider text-amber-300">
                      Blast-Radius Assets ({blastAssets.length})
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {blastAssets.length === 0 ? (
                        <span className="text-xs text-slate-400">No compromised assets confirmed</span>
                      ) : (
                        blastAssets.map((asset, idx) => {
                          const name = String(asset.asset ?? asset.name ?? asset.id ?? JSON.stringify(asset));
                            const kind = String(asset.asset_type ?? asset.type ?? asset.kind ?? "asset");
                          return (
                            <span
                              key={idx}
                              title={asset.impact ? String(asset.impact) : undefined}
                              className="inline-flex items-center gap-1 rounded-md border border-amber-400/30 bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] text-amber-100"
                            >
                              <span className="text-[9px] uppercase text-amber-300">{kind}</span>
                              <span>{name}</span>
                            </span>
                          );
                        })
                      )}
                    </div>
                  </div>

                  <div>
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] font-bold uppercase tracking-wider text-emerald-300">
                        Staged SOAR Actions ({proposedActions.length})
                      </span>
                      {proposedActions.length > 0 && (
                        <Link to="/approvals" className="text-[11px] font-semibold text-cyan-300 hover:underline">
                          Review in SOAR Approvals →
                        </Link>
                      )}
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {proposedActions.length === 0 ? (
                        <span className="text-xs text-slate-400">No containment actions staged</span>
                      ) : (
                        proposedActions.slice(0, 4).map((act, idx) => {
                          const title = String(
                            act.title ?? act.label ?? act.action_type ?? act.type ?? "SOAR Action",
                          );
                          const target = act.target ?? act.target_id;
                          return (
                            <Link
                              key={idx}
                              to="/approvals"
                              className="inline-flex items-center gap-1 rounded-md border border-emerald-400/30 bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-100 hover:bg-emerald-500/25"
                            >
                              <span>✅</span>
                              <span className="truncate max-w-[200px]">
                                {title}
                                {target ? ` (${String(target)})` : ""}
                              </span>
                            </Link>
                          );
                        })
                      )}
                    </div>
                  </div>
                </div>
              )}
            </section>

            {/* 6 Specialist Lanes Grid */}
            <section>
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-bold uppercase tracking-wider text-slate-800">
                    6 Specialist Agent Lanes
                  </h2>
                  <p className="text-xs text-slate-500">
                    Independent guarded KQL &amp; MCP tool findings per domain specialist, with expandable KQL provenance.
                  </p>
                </div>
                <span className="rounded-full border border-slate-300 bg-white px-2.5 py-0.5 text-[11px] font-medium text-slate-600">
                  Started {formatTimestamp(activeRun.started_at)}
                </span>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
                {mappedSpecialists.map(({ lane, report }) => {
                  const statusMeta = specialistStatusBadge(
                    report?.status,
                    Boolean(report),
                    isRunInFlight,
                  );
                  const rawFindings = report?.key_findings ?? report?.findings ?? [];
                  const queries = normalizeSpecialistQueries(report);
                  const tables = report?.tables_touched ?? report?.tables_matched ?? [];
                  const isKqlOpen = Boolean(expandedSpecialistKql[lane.key]);
                  const isSkepticLane = lane.key === "skeptic";

                  return (
                    <article
                      key={lane.key}
                      className={`flex flex-col rounded-2xl border bg-white p-4 shadow-xs transition hover:shadow-md ${
                        isSkepticLane ? "border-violet-300 ring-1 ring-violet-100" : "border-slate-200"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <span
                            className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-xl text-lg ${
                              isSkepticLane ? "bg-violet-100 text-violet-800" : "bg-slate-100 text-slate-800"
                            }`}
                          >
                            {lane.icon}
                          </span>
                          <div className="min-w-0">
                            <h3 className="truncate text-sm font-bold text-slate-900">{lane.title}</h3>
                            <p className="truncate text-[11px] text-slate-500">{lane.domain}</p>
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-bold ${statusMeta.cls}`}
                        >
                          {statusMeta.label}
                        </span>
                      </div>

                      {/* Telemetry Counters */}
                      {(tables.length > 0 || report?.total_hits != null || report?.row_count != null || report?.duration_ms != null) && (
                        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                          {tables.map((tbl) => (
                            <span
                              key={tbl}
                              className="rounded-md border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-700"
                            >
                              {tbl}
                            </span>
                          ))}
                          {(report?.total_hits ?? report?.row_count) != null && (
                            <span className="rounded-md bg-brand/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-brand">
                              {report?.total_hits ?? report?.row_count} hits
                            </span>
                          )}
                          {report?.duration_ms != null && (
                            <span className="text-[10px] text-slate-400">
                              {formatDuration(report.duration_ms)}
                            </span>
                          )}
                        </div>
                      )}

                      {/* Summary & Key Findings */}
                      <div className="mt-3 flex-1 space-y-2">
                        {(report?.summary || report?.headline || report?.narrative) && (
                          <p className="text-xs leading-relaxed text-slate-700">
                            {report.summary || report.headline || report.narrative}
                          </p>
                        )}

                        {rawFindings.length > 0 ? (
                          <ul className="space-y-1.5">
                            {rawFindings.slice(0, 5).map((f, idx) => {
                              const norm = normalizeFindingText(f);
                              return (
                                <li
                                  key={idx}
                                  className="flex items-start gap-1.5 rounded-lg bg-slate-50 px-2.5 py-1.5 text-xs leading-snug text-slate-800"
                                >
                                  <span className="mt-0.5 shrink-0 text-brand">•</span>
                                  <span>{norm.text}</span>
                                </li>
                              );
                            })}
                          </ul>
                        ) : !report?.summary && !report?.headline ? (
                          <p className="rounded-lg border border-dashed border-slate-200 bg-slate-50/60 p-2.5 text-xs text-slate-500">
                            {lane.directive}
                          </p>
                        ) : null}
                      </div>

                      {/* Expandable KQL Queries Executed */}
                      <div className="mt-3 border-t border-slate-100 pt-2.5">
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedSpecialistKql((prev) => ({ ...prev, [lane.key]: !isKqlOpen }))
                          }
                          disabled={queries.length === 0}
                          className="flex w-full items-center justify-between rounded-lg px-2 py-1 text-left text-[11px] font-semibold text-slate-600 transition hover:bg-slate-100 disabled:cursor-default disabled:opacity-50"
                        >
                          <span>
                            {queries.length > 0
                              ? `${isKqlOpen ? "▾" : "▸"} ${queries.length} KQL ${
                                  queries.length === 1 ? "Query" : "Queries"
                                } Executed`
                              : "No KQL queries recorded"}
                          </span>
                          {queries.length > 0 && (
                            <span className="font-mono text-[10px] text-brand">
                              {isKqlOpen ? "Hide KQL" : "Inspect KQL"}
                            </span>
                          )}
                        </button>

                        {isKqlOpen && queries.length > 0 && (
                          <div className="mt-2 space-y-2">
                            {queries.map((q, qi) => (
                              <div
                                key={qi}
                                className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950 text-slate-100"
                              >
                                <div className="flex items-center justify-between gap-2 border-b border-slate-800 bg-slate-900 px-3 py-1.5 text-[10px] text-slate-400">
                                  <span className="truncate font-medium text-slate-300">
                                    {q.purpose || q.table || `Query #${qi + 1}`}
                                    {q.row_count != null ? ` · ${q.row_count} rows` : ""}
                                    {q.scanned_mb != null ? ` · ${q.scanned_mb.toFixed(1)} MB` : ""}
                                  </span>
                                  <CopyButton
                                    content={q.kql}
                                    label="Copy"
                                    className="rounded-sm bg-white/10 px-1.5 py-0.5 text-[10px] text-slate-200 hover:bg-white/20"
                                  />
                                </div>
                                <pre className="max-h-44 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-cyan-200">
                                  <code>{q.kql}</code>
                                </pre>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </article>
                  );
                })}
              </div>
            </section>

            {/* Chronological MITRE ATT&CK Kill-Chain + Devil's Advocate Skeptic Panel */}
            <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
              {/* Left 7 cols: Chronological MITRE ATT&CK Kill-Chain Timeline */}
              <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs xl:col-span-7">
                <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-900">
                      <span aria-hidden>🧬</span>
                      <span>Chronological MITRE ATT&amp;CK Kill-Chain Timeline</span>
                    </h2>
                    <p className="mt-0.5 text-xs text-slate-500">
                      Ordered adversary progression reconstructed from multi-cloud Sentinel telemetry.
                    </p>
                  </div>
                  <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-xs font-semibold text-slate-700">
                    {orderedKillChain.length} {orderedKillChain.length === 1 ? "stage" : "stages"}
                  </span>
                </div>

                {orderedKillChain.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-6 text-center text-xs text-slate-500">
                    {activeRun.verdict?.toLowerCase().includes("benign") ||
                    activeRun.verdict?.toLowerCase().includes("false")
                      ? "No confirmed malicious MITRE ATT&CK kill-chain progression — activity classified as benign/false-positive after Skeptic verification."
                      : "No kill-chain stages recorded for this War Room run."}
                  </div>
                ) : (
                  <ol className="relative ml-3 space-y-4 border-l-2 border-slate-200 pl-5">
                    {orderedKillChain.map((step, idx) => {
                      const kqlOpen = Boolean(expandedStepKql[idx]);
                      const entities = Array.isArray(step.entities_involved) ? step.entities_involved : [];
                      return (
                        <li key={`${step.timestamp_utc}-${idx}`} className="relative">
                          <span className="absolute -left-[29px] top-3 flex h-6 w-6 items-center justify-center rounded-full border-2 border-white bg-slate-900 text-[10px] font-bold text-white shadow-xs">
                            {idx + 1}
                          </span>

                          <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 transition hover:border-slate-300 hover:bg-white">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="rounded-md bg-slate-900 px-2 py-0.5 font-mono text-[11px] font-semibold text-cyan-200">
                                  {formatTimestamp(step.timestamp_utc) || step.timestamp_utc}
                                </span>
                                <span
                                  className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${tacticPillCls(
                                    step.mitre_tactic || "",
                                  )}`}
                                >
                                  {step.mitre_tactic || "Tactic"}
                                </span>
                                <span className="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-[11px] font-bold text-indigo-800">
                                  {step.mitre_technique_id}
                                  {step.mitre_technique_name ? ` · ${step.mitre_technique_name}` : ""}
                                </span>
                              </div>

                              {step.source_table && (
                                <span className="rounded-md border border-slate-300 bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-700">
                                  📊 {step.source_table}
                                </span>
                              )}
                            </div>

                            <p className="mt-2 text-xs leading-relaxed text-slate-800">{step.summary}</p>

                            {entities.length > 0 && (
                              <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                                <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                                  Entities:
                                </span>
                                {entities.map((ent) => (
                                  <button
                                    key={ent}
                                    type="button"
                                    onClick={() =>
                                      handleContinueInHuntChat(
                                        activeRun,
                                        `Pivot on entity ${ent} observed in ${step.source_table} (${step.mitre_technique_id})`,
                                      )
                                    }
                                    title="Click to pivot on this entity in Hunt Chat"
                                    className="rounded-md border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700 transition hover:border-brand hover:text-brand"
                                  >
                                    {ent}
                                  </button>
                                ))}
                              </div>
                            )}

                            {step.evidence_kql && (
                              <div className="mt-2.5 border-t border-slate-200/80 pt-2">
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedStepKql((prev) => ({ ...prev, [idx]: !kqlOpen }))
                                  }
                                  className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-brand hover:underline"
                                >
                                  <span>{kqlOpen ? "▾ Hide Evidence KQL" : "▸ View Evidence KQL"}</span>
                                </button>

                                {kqlOpen && (
                                  <div className="mt-2 overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
                                    <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900 px-3 py-1 text-[10px] text-slate-400">
                                      <span className="font-mono">{step.source_table || "KQL"}</span>
                                      <CopyButton
                                        content={step.evidence_kql}
                                        label="Copy KQL"
                                        className="rounded-sm bg-white/10 px-1.5 py-0.5 text-[10px] text-slate-200 hover:bg-white/20"
                                      />
                                    </div>
                                    <pre className="max-h-48 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-emerald-200">
                                      <code>{step.evidence_kql}</code>
                                    </pre>
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ol>
                )}
              </section>

              {/* Right 5 cols: Devil's Advocate / Skeptic Panel + Missing Telemetry */}
              <div className="space-y-5 xl:col-span-5">
                <section className="rounded-2xl border border-violet-200 bg-white p-5 shadow-xs">
                  <div className="mb-3 flex items-start justify-between gap-2">
                    <div>
                      <h2 className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-900">
                        <span aria-hidden>⚖️</span>
                        <span>Devil&apos;s Advocate / Skeptic Checks</span>
                      </h2>
                      <p className="mt-0.5 text-xs text-slate-500">
                        Every benign counter-hypothesis explicitly tested against 30-day baselines, Watchlists, and scanner feeds.
                      </p>
                    </div>
                    <span className="shrink-0 rounded-full bg-violet-100 px-2.5 py-0.5 text-xs font-bold text-violet-800">
                      {skepticChecks.length} tested
                    </span>
                  </div>

                  {skepticChecks.length === 0 ? (
                    <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-4 text-center text-xs text-slate-500">
                      No Skeptic falsification checks recorded yet.
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {skepticChecks.map((chk, idx) => {
                        const meta = skepticOutcomeMeta(chk.outcome || "plausible");
                        const qOpen = Boolean(expandedSkepticKql[idx]);
                        return (
                          <div
                            key={idx}
                            className={`rounded-xl border p-3.5 ${meta.borderCls}`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span
                                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[10px] font-extrabold tracking-wide ${meta.cls}`}
                              >
                                <span aria-hidden>{meta.icon}</span>
                                <span>{meta.label}</span>
                              </span>
                            </div>

                            <div className="mt-2 text-xs font-bold text-slate-900">
                              Hypothesis: “{chk.benign_hypothesis}”
                            </div>
                            <p className="mt-1 text-xs leading-relaxed text-slate-700">
                              {chk.explanation}
                            </p>

                            {chk.verification_query && (
                              <div className="mt-2 border-t border-slate-200/70 pt-2">
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedSkepticKql((prev) => ({ ...prev, [idx]: !qOpen }))
                                  }
                                  className="text-[11px] font-semibold text-violet-700 hover:underline"
                                >
                                  {qOpen ? "▾ Hide Verification KQL" : "▸ Inspect Baseline Verification KQL"}
                                </button>
                                {qOpen && (
                                  <div className="mt-2 overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
                                    <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900 px-3 py-1 text-[10px] text-slate-400">
                                      <span>Skeptic Verification Query</span>
                                      <CopyButton
                                        content={chk.verification_query}
                                        label="Copy"
                                        className="rounded-sm bg-white/10 px-1.5 py-0.5 text-[10px] text-slate-200 hover:bg-white/20"
                                      />
                                    </div>
                                    <pre className="max-h-40 overflow-auto p-3 font-mono text-[11px] leading-relaxed text-violet-200">
                                      <code>{chk.verification_query}</code>
                                    </pre>
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>

                {/* Missing Telemetry Callouts */}
                <section className="rounded-2xl border border-amber-200 bg-white p-5 shadow-xs">
                  <div className="mb-2.5 flex items-center justify-between gap-2">
                    <h2 className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-900">
                      <span aria-hidden>📡</span>
                      <span>Missing Telemetry &amp; Blind-Spot Callouts</span>
                    </h2>
                    <Link
                      to="/connector-health"
                      className="text-[11px] font-semibold text-brand hover:underline"
                    >
                      Connector Health →
                    </Link>
                  </div>

                  {missingTelemetry.length === 0 ? (
                    <div className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5 text-xs text-emerald-800">
                      <span>✅</span>
                      <span>
                        All expected network, cloud control-plane, identity, and endpoint telemetry tables responded during this run.
                      </span>
                    </div>
                  ) : (
                    <ul className="space-y-2">
                      {missingTelemetry.map((gap, idx) => (
                        <li
                          key={idx}
                          className="flex items-start gap-2 rounded-xl border border-amber-200 bg-amber-50/70 px-3.5 py-2.5 text-xs leading-relaxed text-amber-950"
                        >
                          <span className="mt-0.5 shrink-0 font-bold text-amber-600">⚠</span>
                          <span>{gap}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </div>
            </div>
          </>
        ) : (
          /* Ready-to-launch Blueprint Deck when no War Room run exists yet */
          !detailQ.isLoading && (
            <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs">
              <div className="mx-auto max-w-3xl text-center">
                <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-slate-900 text-2xl text-white">
                  🕵️
                </div>
                <h2 className="mt-3 text-base font-bold text-slate-900">
                  Ready to Dispatch the 6-Specialist SOC War Room
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-500">
                  Pick a quick preset above — such as{" "}
                  <strong className="text-slate-700">Demo Threat IP 198.51.100.77</strong> (Operation CloudPivot) or{" "}
                  <strong className="text-slate-700">Benign Scanner 192.0.2.250</strong> — and click{" "}
                  <strong className="text-slate-700">Launch 6-Agent SOC War Room</strong> to run parallel multi-table KQL sweeps, Skeptic baseline verification, MITRE kill-chain synthesis, and Attack Graph generation.
                </p>
              </div>

              <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {SPECIALIST_LANES.map((lane) => (
                  <div
                    key={lane.key}
                    className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5"
                  >
                    <div className="flex items-center gap-2">
                      <span className="text-lg">{lane.icon}</span>
                      <div>
                        <div className="text-xs font-bold text-slate-800">{lane.title}</div>
                        <div className="text-[10px] text-slate-500">{lane.domain}</div>
                      </div>
                    </div>
                    <p className="mt-2 text-[11px] leading-relaxed text-slate-600">
                      {lane.directive}
                    </p>
                  </div>
                ))}
              </div>
            </section>
          )
        )}
      </div>
    </div>
  );
}

export default WarRoomPanel;
