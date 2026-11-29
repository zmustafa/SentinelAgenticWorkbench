import { useEffect, useLayoutEffect, useRef, useState, memo, createContext, useContext, useCallback, useMemo, Children, isValidElement, lazy, Suspense } from "react";
import { flushSync } from "react-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams, useLocation, Link } from "react-router-dom";
import { Markdown } from "./LazyMarkdown";
import {
  api,
  API_BASE,
  streamMessage,
  reconnectStream,
  isTurnActive,
  streamCommand,
  type Chat,
  type Message,
  type MessageScope,
  type StreamHandlers,
  type SubscriptionOption,
  type ManagementGroupOption,
  type TenantOption,
  type Investigation,
  type HypothesisNode,
  type InvestigationConclusion,
  type DeepAgent,
  type CustomAgent,
  type KqlTelemetryStats,
  type SentinelWorkspace,
  type SuggestionLeadItem,
  type AgentQuestionPrompt,
} from "../api";
import type { KqlWorkbenchLaunchState, KqlWorkbenchTab } from "./chat/KqlWorkbenchDrawer";
import { CopyButton } from "./CopyButton";
import {
  OPERATIONS_NAV,
  ADMIN_NAV,
  ADMIN_SECTION_IDS,
  ACCESS_SUB_IDS,
  AUTOMATIONS_NAV,
  PROACTIVE_NAV,
  PROACTIVE_PATHS,
  FINOPS_TAB_IDS,
  ENTRA_TAB_IDS,
  type AdminSection,
  type AutomationsSection,
  type FinOpsTab,
  type EntraTab,
} from "./navConfig";
import { useAuth } from "./AuthContext";
import { useRecentItem } from "./RecentItems";
import { formatDuration, formatError, formatTimestamp } from "../utils/format";
import { canAccess, filterPermissionedGroups } from "../utils/accessControl";
import {
  automationWritePermission,
  routeRequirement,
} from "./routeAccess";
import {
  ComposeIcon,
  SearchIcon,
  PinIcon,
  PencilIcon,
  TrashIcon,
  SettingsIcon,
  DashboardIcon,
  AssessmentIcon,
  MonitorIcon,
  StatsIcon,
  GraphIcon,
  IdentityIcon,
  CoverageIcon,
  ProactiveIcon,
  BoltIcon,
  ChevronRightIcon,
  SparkleIcon,
  WarRoomIcon,
  PanelLeftIcon,
  Spinner,
} from "./chat/icons";
import { PanelErrorBoundary } from "./chat/PanelErrorBoundary";
import { MermaidDiagram as SharedMermaidDiagram, useMermaidRender } from "./MermaidDiagram";

// Lazy-loaded SAW workbench panels (code-split so initial Hunt Chat bundle stays fast).
const AdminPanel = lazy(() => import("./AdminView").then((m) => ({ default: m.AdminPanel })));
const AutomationsPanel = lazy(() =>
  import("./AutomationsView").then((m) => ({ default: m.AutomationsPanel })),
);
const DashboardPanel = lazy(() =>
  import("./DashboardView").then((m) => ({ default: m.DashboardPanel })),
);
const WarRoomPanel = lazy(() =>
  import("./WarRoomView").then((m) => ({ default: m.WarRoomPanel })),
);
const LiveWatchPanel = lazy(() =>
  import("./LiveWatchView").then((m) => ({ default: m.LiveWatchPanel })),
);
const CohortAssessmentPanel = lazy(() =>
  import("./CohortAssessmentView").then((m) => ({ default: m.CohortAssessmentPanel })),
);
const ExportMessagePopover = lazy(() => import("./chat/ExportMessagePopover"));
const FollowUpLeadsStrip = lazy(() =>
  import("./chat/FollowUpLeadsPanel").then((m) => ({ default: m.FollowUpLeadsStrip })),
);
const UnexploredLeadsTray = lazy(() =>
  import("./chat/FollowUpLeadsPanel").then((m) => ({ default: m.UnexploredLeadsTray })),
);
const SendToTicketMenu = lazy(() =>
  import("./SendToTicketMenu").then((m) => ({ default: m.SendToTicketMenu })),
);
const AgentQuestionCard = lazy(() =>
  import("./chat/AgentQuestionCard").then((m) => ({ default: m.AgentQuestionCard })),
);
const AgentDecisionReceiptsStrip = lazy(() =>
  import("./chat/AgentQuestionCard").then((m) => ({ default: m.AgentDecisionReceiptsStrip })),
);

function ExportMessageButton({
  chatId,
  messageId,
  messageContent,
  getAllAssistantContents,
  chatTitle,
}: {
  chatId: string | null;
  messageId: string;
  messageContent?: string;
  getAllAssistantContents?: () => string[];
  chatTitle?: string;
}) {
  const [open, setOpen] = useState(false);
  if (!chatId) return null;
  return (
    <div className="relative">
      <button
        type="button"
        data-export-trigger="true"
        onClick={() => setOpen((v) => !v)}
        title="Export as Word (.docx), PDF (.pdf), or Markdown (.md) with Prompt & KQL options"
        aria-expanded={open}
        className="flex items-center gap-1 rounded-md px-1.5 py-1 text-xs text-gray-500 transition hover:bg-gray-100 hover:text-gray-700"
      >
        <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.7">
          <path d="M10 3v9m0 0l-3.5-3.5M10 12l3.5-3.5" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M4 14.5v1A1.5 1.5 0 005.5 17h9a1.5 1.5 0 001.5-1.5v-1" strokeLinecap="round" />
        </svg>
        <span>Export</span>
        <span className="text-gray-400">▾</span>
      </button>
      {open && (
        <Suspense
          fallback={
            <div className="absolute bottom-full left-0 z-50 mb-1.5 w-48 rounded-xl border bg-white px-3 py-2 text-xs text-gray-500 shadow-lg">
              Loading export options…
            </div>
          }
        >
          <ExportMessagePopover
            chatId={chatId}
            messageId={messageId}
            messageContent={messageContent}
            getAllAssistantContents={getAllAssistantContents}
            chatTitle={chatTitle}
            onClose={() => setOpen(false)}
          />
        </Suspense>
      )}
    </div>
  );
}
const IncidentsPanel = lazy(() =>
  import("./IncidentsView").then((m) => ({ default: m.IncidentsPanel })),
);
const GraphPanel = lazy(() =>
  import("./AttackGraphView").then((m) => ({ default: m.AttackGraphPanel })),
);
const CasesPanel = lazy(() =>
  import("./CasesView").then((m) => ({ default: m.CasesPanel })),
);
const FolderWorkspacesPanel = lazy(() =>
  import("./workspace/FolderWorkspaceExplorer").then((m) => ({ default: m.FolderWorkspacesPanel })),
);
const FolderWorkspaceHeaderControl = lazy(() =>
  import("./workspace/FolderWorkspaceExplorer").then((m) => ({ default: m.FolderWorkspaceHeaderControl })),
);
const FolderWorkspaceSplitDrawer = lazy(() =>
  import("./workspace/FolderWorkspaceExplorer").then((m) => ({ default: m.FolderWorkspaceSplitDrawer })),
);
const ComposerWorkspaceBar = lazy(() =>
  import("./workspace/FolderWorkspaceExplorer").then((m) => ({ default: m.ComposerWorkspaceBar })),
);
const ComposerAttachMenuButton = lazy(() =>
  import("./workspace/FolderWorkspaceExplorer").then((m) => ({ default: m.ComposerAttachMenuButton })),
);
const MessageWorkspaceRefsStrip = lazy(() =>
  import("./workspace/FolderWorkspaceExplorer").then((m) => ({ default: m.MessageWorkspaceRefsStrip })),
);
const SaveMessageToWorkspaceButton = lazy(() =>
  import("./workspace/FolderWorkspaceExplorer").then((m) => ({ default: m.SaveMessageToWorkspaceButton })),
);
const EvidenceLockerPanel = lazy(() =>
  import("./EvidenceLockerView").then((m) => ({ default: m.EvidenceLockerPanel })),
);
const ResponseApprovalsPanel = lazy(() =>
  import("./ResponseApprovalsView").then((m) => ({ default: m.ResponseApprovalsPanel })),
);
const ProactiveSocOverviewPanel = lazy(() =>
  import("./ProactiveSocOverview").then((m) => ({ default: m.ProactiveSocOverviewPanel })),
);
const InsightPacksPanel = lazy(() =>
  import("./InsightPacksView").then((m) => ({ default: m.InsightPacksPanel })),
);
const MitreCoveragePanel = lazy(() =>
  import("./MitreCoverageView").then((m) => ({ default: m.MitreCoveragePanel })),
);
const RuleStudioPanel = lazy(() =>
  import("./RuleStudioView").then((m) => ({ default: m.RuleStudioPanel })),
);
const PortalWorkbookStudioPanel = lazy(() =>
  import("./PortalWorkbookStudioView").then((m) => ({ default: m.PortalWorkbookStudioPanel })),
);
const SentinelFinOpsPanel = lazy(() =>
  import("./SentinelFinOpsView").then((m) => ({ default: m.SentinelFinOpsPanel })),
);
const ConnectorHealthPanel = lazy(() =>
  import("./ConnectorHealthView").then((m) => ({ default: m.ConnectorHealthPanel })),
);
const RuleTuningPanel = lazy(() =>
  import("./RuleTuningView").then((m) => ({ default: m.RuleTuningPanel })),
);
const UebaThreatIntelPanel = lazy(() =>
  import("./UebaThreatIntelView").then((m) => ({ default: m.UebaThreatIntelPanel })),
);
const SentinelOpsHubPanel = lazy(() =>
  import("./SentinelOpsHubView").then((m) => ({ default: m.SentinelOpsHubPanel })),
);
const EntraPanel = lazy(() =>
  import("./EntraView").then((m) => ({ default: m.EntraPanel })),
);
const NotificationsPanel = lazy(() =>
  import("./NotificationsView").then((m) => ({ default: m.NotificationsPanel })),
);
const MetricChart = lazy(() =>
  import("./chat/MetricChart").then((m) => ({ default: m.MetricChart })),
);
const KqlWorkbenchDrawer = lazy(() =>
  import("./chat/KqlWorkbenchDrawer").then((m) => ({ default: m.KqlWorkbenchDrawer })),
);
const SaveQueryToIncidentModal = lazy(() => import("./chat/SaveQueryToIncidentModal"));
import type { IncidentHubModalState } from "./chat/SaveQueryToIncidentModal";
import { NotificationBell } from "./NotificationBell";

// Fallback shown while a lazy panel chunk loads.
function PanelLoading() {
  return (
    <div className="flex h-full items-center justify-center text-sm text-gray-400">
      Loading…
    </div>
  );
}

function AccessDeniedPanel() {
  return (
    <main className="flex min-w-0 flex-1 items-center justify-center bg-gray-50 p-6">
      <section className="max-w-md rounded-2xl border border-amber-200 bg-white p-7 text-center shadow-xs">
        <div className="text-3xl" aria-hidden>🔒</div>
        <h1 className="mt-3 text-lg font-semibold text-gray-900">Access not granted</h1>
        <p className="mt-2 text-sm leading-6 text-gray-600">
          The active role does not include the permission required for this page. Choose an
          accessible item from the navigation or switch roles from the account menu.
        </p>
        <Link to="/dashboard" className="mt-4 inline-flex rounded-lg bg-brand-dark px-4 py-2 text-sm font-medium text-white hover:bg-brand-dark/90">
          Return to Dashboard
        </Link>
      </section>
    </main>
  );
}

function ReadOnlyBanner() {
  return (
    <div className="mx-4 mt-3 rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-800">
      Read-only access — the active role can view this section but cannot change it.
    </div>
  );
}

// Shown on an empty chat so the user can start with one click instead of typing.
// Grouped into categories of the most common real-world Azure troubleshooting tasks,
// including deeper multi-step investigations the agent can run end to end.
type PromptCategory = { title: string; icon: string; prompts: string[] };

const DEMO_SOC_STARTER_CHIPS: { icon: string; label: string; prompt: string }[] = [
  {
    icon: "🌐",
    label: "Investigate IP 198.51.100.77 across Sentinel, AWS VPC Flow & CloudTrail",
    prompt: "Investigate IP 198.51.100.77 across Sentinel, AWS VPC Flow & CloudTrail",
  },
  {
    icon: "🚨",
    label: "Triage High-severity Incident #4821",
    prompt: "Triage High-severity Incident #4821",
  },
  {
    icon: "🔐",
    label: "Sweep alex@contoso.com across Entra SigninLogs & UEBA",
    prompt: "Sweep alex@contoso.com across Entra SigninLogs & UEBA",
  },
  {
    icon: "🗝️",
    label: "Audit ProdWorkerRole STS theft & Key Vault SecretGet",
    prompt:
      "Audit ProdWorkerRole STS credential exfiltration in AWSCloudTrail and correlate with Azure Key Vault SecretGet activity",
  },
];

const LIVE_SOC_STARTER_CHIPS: { icon: string; label: string; prompt: string }[] = [
  {
    icon: "🚨",
    label: "Triage top open High & Critical Sentinel incidents",
    prompt:
      "List and triage the highest-priority open High and Critical Microsoft Sentinel incidents from the last 7 days, summarizing key entities and recommended containment.",
  },
  {
    icon: "🌐",
    label: "Sweep top external threat IPs from the last 24h",
    prompt:
      "Identify the top external source IPs generating high-severity alerts, failed sign-ins, or anomalous network flows over the last 24 hours.",
  },
  {
    icon: "🔐",
    label: "Audit risky sign-ins, failed MFA bursts & UEBA anomalies",
    prompt:
      "Hunt across SigninLogs, AADNonInteractiveUserSignInLogs, and BehaviorAnalytics for failed MFA bursts, risky sign-ins, or anomalous token replay in the last 48 hours.",
  },
  {
    icon: "🗝️",
    label: "Hunt privileged role changes & Key Vault secret reads",
    prompt:
      "Check AuditLogs, AzureActivity, and Key Vault diagnostics for recent privileged role assignments, credential additions, or unusual SecretGet bursts.",
  },
];

const STARTER_CATEGORIES: PromptCategory[] = [
  {
    title: "Multi-Cloud & Network Pivots",
    icon: "🌐",
    prompts: [
      "Identify top external source IPs with denied or high-volume flows across firewall, VPC, and SigninLogs tables over the last 24h",
      "Correlate outbound high-byte VPC/Firewall flows with AWS IAM STS role assumptions over the last 24h",
      "Find inbound accepted connections to non-standard management ports (8443, 3389, 22) from rare autonomous systems",
      "Check AzureActivity and Key Vault AzureDiagnostics for anomalous SecretGet operations following failed sign-ins",
    ],
  },
  {
    title: "Identity, MFA & UEBA",
    icon: "🔐",
    prompts: [
      "Hunt for Entra ID impossible travel or token replay where the same session correlates across distinct countries/ISPs",
      "List users with BehaviorAnalytics InvestigationPriority >= 7 in the last 48 hours and summarize their sign-in trail",
      "Audit privileged directory role activations, MFA method registrations, and Conditional Access bypasses",
      "Identify service principals authenticating from outside expected cloud IP ranges",
    ],
  },
  {
    title: "Endpoint & Host Forensics",
    icon: "💻",
    prompts: [
      "Search DeviceProcessEvents for encoded PowerShell, curl/wget to cloud metadata (169.254.169.254), or LOLBins",
      "Trace lateral movement across hosts sharing rare outbound C2 destinations in DeviceNetworkEvents",
      "Correlate newly created scheduled tasks, services, or cron persistence with recent user sign-ins",
    ],
  },
  {
    title: "IOC Sweep & Threat Intel",
    icon: "🕵️",
    prompts: [
      "Cross-reference active High/Medium Sentinel incident entities against ThreatIntelIndicators and Watchlists",
      "Sweep SHA-256 file hashes and rare external domains across email, DNS, proxy, and endpoint tables",
      "Triage active Microsoft Sentinel incidents and rank which alert chains represent true multi-stage intrusions",
    ],
  },
  {
    title: "Detection Engineering & Rule Tuning",
    icon: "📐",
    prompts: [
      "Identify high-volume populated tables with zero active Sentinel Analytics Rules mapped to MITRE ATT&CK",
      "Draft a guarded KQL detection for AWS IAM credential exfiltration from EC2 IMDSv1/v2 and backtest 14 days",
      "Find the top false-positive Sentinel Analytics Rules over 30 days and propose safe KQL exclusion clauses",
    ],
  },
  {
    title: "Sentinel FinOps & Silent Sources",
    icon: "💰",
    prompts: [
      "Profile 30-day billable GB in the Usage table and identify Zombie Tables with zero detections or hunts",
      "Investigate sudden daily ingestion spikes in CommonSecurityLog or Syslog and recommend DCR KQL filters",
      "Check Heartbeat and table ingestion cadences for silent log sources that flatlined in the last 24 hours",
    ],
  },
];

type ProblemNode = {
  label: string;
  count?: number;
  children?: ProblemNode[];
};

const PROBLEM_TREE: ProblemNode[] = [
  {
    label: "Initial Access & Credential Theft",
    children: [
      { label: "Password spray followed by MFA fatigue or legacy-auth success", count: 34 },
      { label: "AiTM session token replay from anomalous ASN / residential proxy", count: 29 },
      { label: "Phishing link click correlated with OAuth illicit consent grant", count: 22 },
      { label: "Exposed public service port probe → accepted reverse shell flow", count: 19 },
    ],
  },
  {
    label: "Multi-Cloud Control Plane (AWS · Azure · GCP)",
    children: [
      { label: "EC2 SSRF / IMDS role credential theft → S3 / SecretsManager exfiltration", count: 31 },
      { label: "Azure Key Vault mass SecretGet / KeyList by unfamiliar principal", count: 26 },
      { label: "New federated identity credential or SPN secret added to privileged app", count: 24 },
      { label: "Diagnostic settings disabled or CloudTrail logging tampered with", count: 18 },
    ],
  },
  {
    label: "Execution, Persistence & Lateral Movement",
    children: [
      { label: "Web/Java worker spawning sh/bash/powershell with outbound curl", count: 28 },
      { label: "RDP / SMB / WinRM fan-out from jump host outside change window", count: 25 },
      { label: "Suspicious scheduled task, systemd unit, or WMI event subscription", count: 17 },
    ],
  },
  {
    label: "Exfiltration & Command-and-Control",
    children: [
      { label: "High-entropy DNS tunneling or beaconing interval to newly seen domain", count: 21 },
      { label: "Large outbound transfer from internal database/storage subnet", count: 23 },
      { label: "Mass SharePoint / OneDrive / S3 object download prior to offboarding", count: 16 },
    ],
  },
  {
    label: "SIEM Posture, Coverage & FinOps",
    children: [
      { label: "Zombie Tables incurring billable GB with zero active Analytics Rules", count: 27 },
      { label: "Silent Syslog / CEF / Cloud connector flatline detection", count: 20 },
      { label: "Noisy Analytics Rule false-positive clustering and KQL exclusion tuning", count: 24 },
    ],
  },
];

function flattenHuntCatalog(nodes: ProblemNode[], prefix: string[] = []): string[] {
  const out: string[] = [];
  for (const n of nodes) {
    const next = [...prefix, n.label];
    if (n.children?.length) out.push(...flattenHuntCatalog(n.children, next));
    else out.push(next.join(" → "));
  }
  return out;
}

const PROBLEM_CATALOG: string[] = flattenHuntCatalog(PROBLEM_TREE);

type ToolArtifact = {
  artifact_id: string;
  label: string;
  filename: string;
  url: string;
  kind: string;
};

type Step =
  | { kind: "reasoning"; text: string }
  | {
      kind: "tool";
      toolCallId?: string;
      name: string;
      args: unknown;
      status: "running" | "awaiting_input" | "awaiting_approval" | "done" | "error";
      summary?: string;
      duration?: number;
      // Internal two-phase "learn" discovery call (fetches a service's command list).
      // Rendered muted and excluded from the step count so it doesn't clutter the trace.
      discovery?: boolean;
      artifacts?: ToolArtifact[];
      kql_stats?: KqlTelemetryStats | null;
      question?: AgentQuestionPrompt;
    };

// A single line in the live progress feed shown while the agent works.
type LogLine = {
  kind: "info" | "tool" | "result" | "reason";
  text: string;
  ts: number;
  pending?: boolean;
  error?: boolean;
  detail?: string;
  // Transient "thinking" placeholder (Brainstorming…/Formulating…/etc.). Only the
  // newest one is kept while working, and all are removed once the turn finishes.
  thinking?: boolean;
  // Internal two-phase "learn" discovery line — rendered muted and hidden below the
  // "detailed" verbosity level (it's plumbing, not a real diagnostic step).
  discovery?: boolean;
  // Specialist war-room agent that ran this tool call, shown as an icon+name badge so
  // the feed reads e.g. "🌐 Networking · monitor · Found 2 workspaces".
  agentIcon?: string;
  agentName?: string;
  artifacts?: ToolArtifact[];
};

function artifactHref(url: string): string {
  return url.startsWith("/api/") ? `${API_BASE}${url.slice(4)}` : url;
}

// Lets fenced code blocks (rendered deep in markdown) know whether the host "Run"
// button is enabled, which CLI binaries are allowed, and which chat to run against.
// `openEditor` opens the right-side editor panel pre-filled with a command/query.
type ExecMode = "command" | "kql";
type ExecConfig = {
  enabled: boolean;
  allowlist: string[];
  chatId: string | null;
  caseId?: string | null;
  readerFocus: boolean;
  openEditor: (command: string, mode: ExecMode) => void;
  // Opens the right-side Mermaid editor drawer pre-filled with a diagram's source,
  // with a live preview that updates as the user edits.
  openMermaidEditor: (code: string) => void;
  openIncidentHubModal?: (state: IncidentHubModalState) => void;
  openWorkspacePath?: (path: string) => void;
};
const ExecContext = createContext<ExecConfig>({
  enabled: false,
  allowlist: [],
  chatId: null,
  caseId: null,
  readerFocus: true,
  openEditor: () => {},
  openMermaidEditor: () => {},
});

const ACTIVITIES_KEY = "saw.activities.v1";
const PROGRESS_KEY = "saw.progress.v1";
const INVESTIGATIONS_KEY = "saw.investigations.v1";
const DEEP_CONFIRMED_KEY = "saw.deepConfirmed.v1";
const READER_FOCUS_KEY = "saw.chat.readerFocus";
const INVESTIGATION_WIDTH_KEY = "saw.investigationWidth.v1";
const INVESTIGATION_PINNED_KEY = "saw.investigationPinned.v1";
const EDITOR_WIDTH_KEY = "saw.editorWidth.v1";
const MERMAID_WIDTH_KEY = "saw.mermaidEditorWidth.v1";

const DEEP_INVESTIGATION_ICON = "/agent-icons/agent-orbit-repair.svg";

const THINKING_PHRASES = [
  "Sweeping telemetry…",
  "Correlating entities…",
  "Checking timelines…",
  "Synthesizing evidence…",
  "Testing hypotheses…",
  "Evaluating baselines…",
  "Formulating KQL…",
  "Pivoting across tables…",
  "Reasoning…",
];

function randomThinkingPhrase(): string {
  return THINKING_PHRASES[Math.floor(Math.random() * THINKING_PHRASES.length)];
}

const EXEC_KEY = "saw.execRuns.v1";

// One persisted command run (output + exit/error), keyed by `${chatId}::${command}`.
type ExecRun = {
  output: { text: string; stream: "stdout" | "stderr" }[];
  exit: { code: number | null; duration_ms: number } | null;
  error: string;
};

function loadExecRuns(): Record<string, ExecRun> {
  try {
    return JSON.parse(localStorage.getItem(EXEC_KEY) || "{}");
  } catch {
    return {};
  }
}

function execRunKey(chatId: string, command: string): string {
  return `${chatId}::${command}`;
}

function getExecRun(chatId: string | null, command: string): ExecRun | undefined {
  if (!chatId) return undefined;
  return loadExecRuns()[execRunKey(chatId, command)];
}

function saveExecRun(chatId: string, command: string, run: ExecRun): void {
  try {
    const all = loadExecRuns();
    all[execRunKey(chatId, command)] = run;
    const capped = capRecord(all, MAX_PERSISTED_ENTRIES);
    localStorage.setItem(EXEC_KEY, JSON.stringify(capped));
  } catch {
    /* ignore quota errors */
  }
}

// Single-line-ish preview of tool arguments for the live feed. Kept generous so the
// full command/parameters are visible (the UI wraps long values); only extreme
// payloads are trimmed to avoid bloating the feed.
function argsPreview(args: unknown): string | undefined {
  if (!args || typeof args !== "object") return undefined;
  const entries = Object.entries(args as Record<string, unknown>);
  if (entries.length === 0) return undefined;
  // Cap each individual value so a long arg (e.g. a full KQL query) doesn't flood the
  // feed line, then bound the whole preview as a backstop.
  const cap = (val: string) => (val.length > 120 ? val.slice(0, 120) + "…" : val);
  const s = entries
    .map(([k, v]) => `${k}: ${cap(typeof v === "string" ? v : JSON.stringify(v))}`)
    .join(", ");
  return s.length > 600 ? s.slice(0, 600) + "…" : s;
}

function toolDisplayName(name: string): string {
  return name === "extension_azqr" ? "Azure Quick Review" : name;
}

function loadActivities(): Record<string, Step[]> {
  try {
    return JSON.parse(localStorage.getItem(ACTIVITIES_KEY) || "{}");
  } catch {
    return {};
  }
}

function loadProgress(): Record<string, LogLine[]> {
  try {
    return JSON.parse(localStorage.getItem(PROGRESS_KEY) || "{}");
  } catch {
    return {};
  }
}

function loadInvestigations(): Record<string, Investigation> {
  try {
    return JSON.parse(localStorage.getItem(INVESTIGATIONS_KEY) || "{}");
  } catch {
    return {};
  }
}

// Cap how many per-message activity/progress entries we keep in localStorage so they
// can't grow without bound across many chats (objects preserve insertion order, so we
// drop the oldest keys past the limit).
const MAX_PERSISTED_ENTRIES = 200;

function capRecord<T>(rec: Record<string, T>, max: number): Record<string, T> {
  const keys = Object.keys(rec);
  if (keys.length <= max) return rec;
  const keep = keys.slice(keys.length - max);
  const out: Record<string, T> = {};
  for (const k of keep) out[k] = rec[k];
  return out;
}

type LiveStream = {
  streaming: boolean;
  started: boolean;
  streamText: string;
  steps: Step[];
  // Live status feed shown immediately while the agent works.
  log: LogLine[];
  startedAt: number;
  error?: string;
  // Live deep-investigation tree (deep thinking level only).
  investigation?: Investigation;
  // Randomly-chosen animated icon shown at the top while a deep investigation runs.
  deepIcon?: string;
  // Optimistic user message shown immediately, before the server reload.
  userMessage: Message;
  // Allows the Stop button to cancel the in-flight fetch for this chat.
  abort?: AbortController;
  pendingQuestion?: AgentQuestionPrompt | null;
  resolvedQuestions?: AgentQuestionPrompt[];
};

type QueuedUserMessage = {
  id: string;
  chatId: string;
  content: string;
  images: string[];
  thinking: "normal" | "deep";
  queuedAt: number;
};

const MAX_QUEUED_MESSAGES_PER_CHAT = 20;

export default function ChatView() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const { user: me, has } = useAuth();
  const canChat = has("chat.use");
  const { chatId: routeChatId } = useParams<{ chatId?: string }>();
  const location = useLocation();
  const inAutomations = location.pathname.startsWith("/automations");
  const automationsSection: AutomationsSection = (() => {
    const seg = location.pathname.split("/")[2] as AutomationsSection | undefined;
    return seg === "tasks" ||
      seg === "agents" ||
      seg === "connectors" ||
      seg === "workbooks" ||
      seg === "playbooks" ||
      seg === "notifications"
      ? seg
      : "overview";
  })();
  const inAdmin = location.pathname.startsWith("/admin");
  const adminSection: AdminSection = (() => {
    const seg = location.pathname.split("/")[2] as AdminSection | undefined;
    return seg && ADMIN_SECTION_IDS.has(seg) ? seg : "overview";
  })();

  // Operations routes
  const inDashboard = location.pathname.startsWith("/dashboard");
  const inWarRoom =
    location.pathname === "/warroom" || location.pathname.startsWith("/warroom/");
  const warRoomRunId = inWarRoom ? location.pathname.split("/")[2] || undefined : undefined;
  const inLiveWatch = location.pathname.startsWith("/live-watch");
  const inCohortAudit = location.pathname.startsWith("/cohort-audit");
  const inIncidents = location.pathname.startsWith("/incidents");
  const inGraph = location.pathname.startsWith("/graph");
  const inCases = location.pathname.startsWith("/cases");
  const inFolderWorkspaces = location.pathname.startsWith("/folder-workspaces");
  const inEvidence = location.pathname.startsWith("/evidence");
  const inApprovals = location.pathname.startsWith("/approvals");

  // Proactive SOC routes
  const inProactive = location.pathname.startsWith("/proactive");
  const inInsights = location.pathname.startsWith("/insights");
  const inCoverage = location.pathname.startsWith("/coverage");
  const inRuleStudio = location.pathname.startsWith("/rule-studio");
  const inPortalWorkbooks = location.pathname.startsWith("/portal-workbooks");
  const inFinOps = location.pathname.startsWith("/finops");
  const finOpsTab: FinOpsTab = (() => {
    const seg = location.pathname.split("/")[2] as FinOpsTab | undefined;
    return seg && FINOPS_TAB_IDS.has(seg) ? seg : "overview";
  })();
  const inConnectorHealth = location.pathname.startsWith("/connector-health");
  const inRuleTuning = location.pathname.startsWith("/rule-tuning");
  const inUeba = location.pathname.startsWith("/ueba");
  const inSentinelOps = location.pathname.startsWith("/sentinel-ops");
  const inEntra = location.pathname.startsWith("/entra");
  const entraTab: EntraTab = (() => {
    const seg = location.pathname.split("/")[2] as EntraTab | undefined;
    return seg && ENTRA_TAB_IDS.has(seg) ? seg : "posture";
  })();
  const inNotifications = location.pathname.startsWith("/notifications");
  const [activeId, setActiveId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [pendingHandoffSend, setPendingHandoffSend] = useState<{
    prompt: string;
  } | null>(null);
  // Per-chat composer drafts. The `input` state is a single global value, so without
  // this a half-typed message would follow the user into whatever chat they switch to.
  // We stash the outgoing chat's draft here (keyed by chat id; "" = the new-chat view)
  // and restore the incoming chat's draft on switch. `inputRef` mirrors `input` so the
  // async URL-sync effect always reads the latest text without a stale closure.
  const draftsRef = useRef<Map<string, string>>(new Map());
  const inputRef = useRef("");
  // Set the composer text and keep the mirror ref in lockstep.
  const setInputSynced = (v: string) => {
    inputRef.current = v;
    setInput(v);
  };
  // Drop a suggested prompt into the composer (instead of sending it) so the user can
  // edit it before sending. Focuses the textarea and places the cursor at the end.
  const fillComposer = (text: string) => {
    setInputSynced(text);
    setTimeout(() => {
      const el = composerRef.current;
      if (!el) return;
      el.focus();
      el.setSelectionRange(text.length, text.length);
    }, 0);
  };
  // Images (base64 data URLs) the user pasted/attached for the next message.
  const [attachments, setAttachments] = useState<string[]>([]);
  // Composer textarea ref, used to auto-grow its height with the typed content.
  const composerRef = useRef<HTMLTextAreaElement>(null);
  // Images captured at send time, read by runSend (survives the clarify detour).
  const pendingImagesRef = useRef<string[]>([]);
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [suggestionsLoading, setSuggestionsLoading] = useState(false);
  const [suggestionsLoadingMsgId, setSuggestionsLoadingMsgId] = useState<string | null>(null);
  const [suggestionsError, setSuggestionsError] = useState("");
  const [branchingLeadIds, setBranchingLeadIds] = useState<Set<string>>(() => new Set());
  const suggestionsAbortRef = useRef<AbortController | null>(null);
  useEffect(() => () => suggestionsAbortRef.current?.abort(), []);
  // Inline rename state for the sidebar.
  const [renamingId, setRenamingId] = useState<string | null>(null);
  // Sidebar chat search query.
  const [chatSearch, setChatSearch] = useState("");
  // Sidebar: collapse to an icon-only rail. The explicit desktop preference is
  // persisted separately from the responsive state so resizing an open desktop
  // session cannot leave a 256 px rail consuming most of a phone viewport.
  const [railCollapsedPreference, setRailCollapsedPreference] = useState<boolean>(() => {
    try {
      return localStorage.getItem("saw.railCollapsed.v1") === "1";
    } catch {
      return false;
    }
  });
  const [narrowViewport, setNarrowViewport] = useState<boolean>(() => {
    try {
      return window.matchMedia("(max-width: 767px)").matches;
    } catch {
      return false;
    }
  });
  const [mobileRailOpen, setMobileRailOpen] = useState(false);
  useEffect(() => {
    const media = window.matchMedia("(max-width: 767px)");
    const updateNarrowViewport = () => {
      setNarrowViewport(media.matches);
      if (!media.matches) setMobileRailOpen(false);
    };
    updateNarrowViewport();
    media.addEventListener("change", updateNarrowViewport);
    // Chromium normally emits the MediaQueryList event on resize. The window
    // listener is a harmless fallback for embedded browsers and E2E viewports.
    window.addEventListener("resize", updateNarrowViewport);
    return () => {
      media.removeEventListener("change", updateNarrowViewport);
      window.removeEventListener("resize", updateNarrowViewport);
    };
  }, []);
  useEffect(() => {
    if (narrowViewport) setMobileRailOpen(false);
  }, [location.pathname, narrowViewport]);
  const railCollapsed = narrowViewport ? !mobileRailOpen : railCollapsedPreference;
  function toggleRail() {
    if (narrowViewport) {
      setMobileRailOpen((open) => !open);
      return;
    }
    setRailCollapsedPreference((v) => {
      const next = !v;
      try {
        localStorage.setItem("saw.railCollapsed.v1", next ? "1" : "0");
      } catch {
        /* ignore */
      }
      return next;
    });
  }
  const [chatFilter, setChatFilter] = useState<"all" | "pinned" | "incidents">("all");
  const [incidentHubModal, setIncidentHubModal] = useState<IncidentHubModalState | null>(null);
  const [drawerCaseContextId, setDrawerCaseContextId] = useState<string | null>(null);
  const [selectedFolderWorkspaceId, setSelectedFolderWorkspaceId] = useState<string | null>(null);
  const [workspaceDrawerOpen, setWorkspaceDrawerOpen] = useState<boolean>(false);
  const [pinnedWorkspaceFiles, setPinnedWorkspaceFiles] = useState<string[]>([]);
  const [focusWorkspaceFile, setFocusWorkspaceFile] = useState<{ path: string; diff?: boolean } | null>(null);
  const [operationsOpen, setOperationsOpen] = useState<boolean>(true);
  const [automationsOpen, setAutomationsOpen] = useState<boolean>(false);
  const [proactiveOpen, setProactiveOpen] = useState<boolean>(false);
  const [adminOpen, setAdminOpen] = useState<boolean>(false);

  useEffect(() => {
    setAutomationsOpen(inAutomations);
  }, [inAutomations]);
  const inAnyProactive = inProactive
    || [...PROACTIVE_PATHS].some((path) => location.pathname.startsWith(path));
  useEffect(() => {
    setProactiveOpen(inAnyProactive);
  }, [inAnyProactive]);
  // Settings tracks the route: opens on an /admin route and collapses when you navigate
  // away to a section outside Settings (still chevron-collapsible while inside /admin).
  useEffect(() => {
    setAdminOpen(inAdmin);
  }, [inAdmin]);
  // Pending scope clarification: when a question is ambiguous we ask the user to
  // pick a subscription (or skip) before running the agent. For governance/policy
  // questions we instead ask which management group to scope to.
  const [pendingClarify, setPendingClarify] = useState<{
    content: string;
    options: SubscriptionOption[];
    mgOptions?: ManagementGroupOption[];
    mgScope?: { management_group_id: string; management_group_name: string };
    checking?: boolean;
    thinking?: "normal" | "deep";
  } | null>(null);
  // Pending "propose problems": on the first message of a new chat we offer up to 5
  // sharper, catalog-matched problem statements for the user to pick from (or keep
  // their original wording) before the agent runs.
  const [pendingPropose, setPendingPropose] = useState<{
    chatId: string;
    content: string;
    suggestions: string[];
    checking?: boolean;
  } | null>(null);
  // Optimistic activity for the just-finished turn until the server reload carries
  // it on the message itself (historical panes render from message.activity).
  const [activities, setActivities] = useState<Record<string, Step[]>>(loadActivities);
  // Full progress feed per assistant message (persisted; mirrors the live feed).
  const [progressLogs, setProgressLogs] = useState<Record<string, LogLine[]>>(loadProgress);
  // Persisted deep-investigation tree per assistant message (survives reload).
  const [investigations, setInvestigations] = useState<Record<string, Investigation>>(
    loadInvestigations,
  );
  // The assistant message whose deep-investigation panel is open (right drawer).
  const [openInvestigation, setOpenInvestigation] = useState<string | null>(null);
  // When pinned, the deep-investigation panel auto-reopens on switching to a chat that
  // has a running or completed investigation (instead of needing the reopen pill).
  const [investigationPinned, setInvestigationPinned] = useState<boolean>(() => {
    try {
      return localStorage.getItem(INVESTIGATION_PINNED_KEY) === "1";
    } catch {
      return false;
    }
  });
  const toggleInvestigationPinned = useCallback(() => {
    setInvestigationPinned((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(INVESTIGATION_PINNED_KEY, next ? "1" : "0");
      } catch {
        /* ignore */
      }
      return next;
    });
  }, []);
  // Pending deep-investigation authorization: when deep mode is on and the user sends,
  // we ask them to confirm (Continue/Cancel) before running the long investigation.
  const [pendingDeepAuth, setPendingDeepAuth] = useState<{
    chatId: string;
    content: string;
    hasImages: boolean;
    // When set, the launch path is a regenerate/resend — propagated to runSend so the
    // backend trims trailing assistant turns instead of appending a duplicate.
    regenerate?: boolean;
  } | null>(null);
  // Specialist agent suggestions for the deep-investigation launch popup, plus the
  // user's current selection. Loaded (AI-pre-selected) when the auth card appears.
  const [deepAgentOptions, setDeepAgentOptions] = useState<DeepAgent[] | null>(null);
  const [deepAgentSel, setDeepAgentSel] = useState<Set<string>>(new Set());
  // "All Hands On Deck": when active, every visible agent is selected; toggling off
  // restores the selection that was in effect before it was engaged.
  const [allHandsActive, setAllHandsActive] = useState(false);
  const [allHandsPrevSel, setAllHandsPrevSel] = useState<Set<string>>(new Set());
  // Architecture Memory to inject into the deep investigation. "" = auto-resolve
  // (backend uses the sole candidate if there is exactly one). A specific architecture
  const [thinkingLevel, setThinkingLevel] = useState<"normal" | "deep">("normal");
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const [selectedConnectionId, setSelectedConnectionId] = useState<string | null>(null);

  // Keyboard shortcut: Ctrl/⌘ + Shift + W toggles SOC War Room deep-investigation mode in Chat.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === "w" || e.key === "W")) {
        if (location.pathname === "/chat" || location.pathname.startsWith("/c/")) {
          e.preventDefault();
          setThinkingLevel((cur) => (cur === "deep" ? "normal" : "deep"));
        }
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [location.pathname]);
  // First-time deep-investigation notice modal (shown when enabling deep mode).
  const [deepNotice, setDeepNotice] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  // Scroll container for the message list. We only auto-scroll when the user is
  // already pinned to the bottom; otherwise we surface a "New messages" pill so a
  // streaming response never yanks the viewport away from what they're reading.
  const scrollContainerRef = useRef<HTMLDivElement>(null);
  const messageContentRef = useRef<HTMLDivElement>(null);
  const atBottomRef = useRef(true);
  const [showNewMessages, setShowNewMessages] = useState(false);
  // Command/query editor panel (right drawer). Open when a code block's "Edit" button
  // is clicked; lets the user modify the command/query before running it.
  const [editorState, setEditorState] = useState<{ command: string; mode: ExecMode } | null>(
    null,
  );
  // Mermaid diagram editor drawer: holds the source being edited (null = closed).
  const [mermaidEdit, setMermaidEdit] = useState<string | null>(null);
  // Split-Pane KQL & IOC Workbench drawer (resizable right-side drawer alongside Hunt Chat).
  const [kqlWorkbenchOpen, setKqlWorkbenchOpen] = useState<boolean>(() => {
    try {
      return new URLSearchParams(window.location.search).get("drawer") === "kql";
    } catch {
      return false;
    }
  });
  const [kqlWorkbenchState, setKqlWorkbenchState] = useState<KqlWorkbenchLaunchState>({
    nonce: 0,
  });
  const openKqlWorkbench = useCallback(
    (patch?: Partial<Omit<KqlWorkbenchLaunchState, "nonce">>) => {
      setKqlWorkbenchState((prev) => ({
        ...prev,
        ...(patch ?? {}),
        nonce: prev.nonce + 1,
      }));
      setKqlWorkbenchOpen(true);
    },
    [],
  );
  // Tracks the chat the user is currently viewing, used to guard async work.
  const viewRef = useRef<string | null>(null);
  // In-flight streams keyed by chat id. Streams keep running and updating their
  // entry here even when the user navigates away, so returning to the chat shows
  // the live progress again. A tick state forces re-render on mutation.
  const streamsRef = useRef<Map<string, LiveStream>>(new Map());
  // Queues are per chat, like streams and drafts. They intentionally remain in memory:
  // image attachments can exceed browser storage quotas and must not be persisted as base64.
  const queuedMessagesRef = useRef<Map<string, QueuedUserMessage[]>>(new Map());
  const [queuedMessagesVersion, setQueuedMessagesVersion] = useState(0);
  const queueProcessingRef = useRef<Set<string>>(new Set());
  const queueBlockedRef = useRef<Set<string>>(new Set());
  // The set of chat ids with an in-flight turn, kept in REAL state (not just the ref)
  // so the sidebar re-renders — and its "Working…" spinners update — whenever ANY
  // chat starts or finishes, regardless of which chat is currently being viewed.
  // (Background streams suppress paint() re-renders, so a ref alone leaves spinners
  // stale for chats you aren't looking at.)
  const [streamingIds, setStreamingIds] = useState<Set<string>>(() => new Set());
  const [interactiveQuestions, setInteractiveQuestions] = useState<boolean>(() => {
    try {
      return localStorage.getItem("saw.chat.interactiveQuestions") !== "0";
    } catch {
      return true;
    }
  });
  const toggleInteractiveQuestions = useCallback((next: boolean) => {
    setInteractiveQuestions(next);
    try {
      localStorage.setItem("saw.chat.interactiveQuestions", next ? "1" : "0");
    } catch {
      /* ignore */
    }
  }, []);
  const markStreaming = (chatId: string, on: boolean) => {
    setStreamingIds((prev) => {
      if (on === prev.has(chatId)) return prev; // no change
      const next = new Set(prev);
      if (on) next.add(chatId);
      else next.delete(chatId);
      return next;
    });
  };

  function queueFor(chatId: string): QueuedUserMessage[] {
    return queuedMessagesRef.current.get(chatId) ?? [];
  }

  function replaceQueue(chatId: string, messages: QueuedUserMessage[]) {
    if (messages.length) queuedMessagesRef.current.set(chatId, messages);
    else queuedMessagesRef.current.delete(chatId);
    setQueuedMessagesVersion((version) => version + 1);
  }

  function applyMessageSuggestionPatch(
    chatId: string,
    messageId: string,
    updates: Array<{
      id?: string;
      text?: string;
      status?: "open" | "asked" | "dismissed";
      child_chat_id?: string | null;
      asked_message_id?: string | null;
    }>,
  ) {
    if (viewRef.current === chatId) {
      setMessages((prev) =>
        prev.map((m) => {
          if (m.id !== messageId || !Array.isArray(m.suggestions)) return m;
          const nextItems = m.suggestions.map((it) => {
            const upd = updates.find(
              (u) =>
                (u.id && u.id === it.id) ||
                (u.text && u.text.trim().toLowerCase() === it.text.trim().toLowerCase()),
            );
            if (!upd) return it;
            return {
              ...it,
              ...(upd.status ? { status: upd.status } : {}),
              ...(upd.child_chat_id !== undefined ? { child_chat_id: upd.child_chat_id } : {}),
              ...(upd.asked_message_id !== undefined
                ? { asked_message_id: upd.asked_message_id }
                : {}),
            };
          });
          return { ...m, suggestions: nextItems };
        }),
      );
    }
    void api.patchMessageSuggestions(chatId, messageId, updates).catch(() => {});
  }

  function markMatchingOpenSuggestionsAsked(chatId: string, promptText: string) {
    const key = promptText.trim().toLowerCase();
    if (!key) return;
    for (const m of messages) {
      if (m.role !== "assistant" || !Array.isArray(m.suggestions)) continue;
      const hit = m.suggestions.find(
        (it) => it.status === "open" && !it.child_chat_id && it.text.trim().toLowerCase() === key,
      );
      if (hit) {
        applyMessageSuggestionPatch(chatId, m.id, [{ id: hit.id, status: "asked" }]);
      }
    }
  }

  function cancelQueuedMessage(chatId: string, messageId: string) {
    const target = queueFor(chatId).find((message) => message.id === messageId);
    replaceQueue(chatId, queueFor(chatId).filter((message) => message.id !== messageId));
    if (target) {
      const k = target.content.trim().toLowerCase();
      const alreadySent = messages.some(
        (m) => m.role === "user" && m.content.trim().toLowerCase() === k,
      );
      if (!alreadySent) {
        for (const m of messages) {
          if (m.role !== "assistant" || !Array.isArray(m.suggestions)) continue;
          const hit = m.suggestions.find(
            (it) =>
              it.status === "asked" && !it.child_chat_id && it.text.trim().toLowerCase() === k,
          );
          if (hit) {
            applyMessageSuggestionPatch(chatId, m.id, [{ id: hit.id, status: "open" }]);
          }
        }
      }
    }
  }
  const [, setTick] = useState(0);
  const rerender = () => setTick((t) => t + 1);
  // Coalesce high-frequency repaints (one per streamed token) into at most one per
  // animation frame. Re-rendering on every token forces a full markdown re-parse and
  // is the main cause of streaming jank; rAF batching keeps it smooth at ~60fps.
  const rafRef = useRef<number | null>(null);
  const scheduleRerender = () => {
    if (rafRef.current != null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      setTick((t) => t + 1);
    });
  };
  useEffect(
    () => () => {
      if (rafRef.current != null) cancelAnimationFrame(rafRef.current);
    },
    [],
  );

  const { data: chats = [] } = useQuery({
    queryKey: ["chats"],
    queryFn: api.listChats,
    enabled: canChat,
  });
  // Trash (soft-deleted chats). Only fetched while the Trash panel is open.
  const [trashOpen, setTrashOpen] = useState(false);
  const { data: trashedChats = [] } = useQuery({
    queryKey: ["trashChats"],
    queryFn: api.trashChats,
    enabled: canChat && trashOpen,
  });
  const { data: activeLlm } = useQuery({
    queryKey: ["activeLlm"],
    queryFn: api.activeLlm,
    refetchOnWindowFocus: true,
    staleTime: 60_000,
  });
  // Server source of truth for which chats are currently running a turn. Polled so the
  // sidebar shows live "Working…" spinners in EVERY tab/window — including ones that
  // didn't start the turn (e.g. a second browser window watching new chats appear).
  const { data: serverActive } = useQuery({
    queryKey: ["activeTurns"],
    queryFn: api.activeTurns,
    enabled: canChat,
    // Adaptive polling: while any turn is running, poll fast (4s) so live "Working…"
    // spinners stay snappy across tabs; when nothing is active, back off to 15s to cut
    // idle load on the server (B1ms Postgres) and the client. Never polls in the
    // background (hidden tab) — visibility return triggers a fresh fetch anyway.
    refetchInterval: (q) => ((q.state.data?.active?.length ?? 0) > 0 ? 4000 : 15000),
    refetchIntervalInBackground: false,
    staleTime: 2000,
  });
  // When the set of server-active turns changes, refresh the chat list so OTHER tabs/
  // windows surface newly-created chats (and pick up final titles when turns finish).
  // Keyed on the sorted id list so it only fires on an actual membership change.
  const serverActiveKey = (serverActive?.active ?? []).slice().sort().join(",");
  const prevActiveKeyRef = useRef<string | null>(null);
  useEffect(() => {
    if (prevActiveKeyRef.current === serverActiveKey) return;
    prevActiveKeyRef.current = serverActiveKey;
    qc.invalidateQueries({ queryKey: ["chats"] });
  }, [serverActiveKey, qc]);
  // Azure tenants (connections) available for the composer's tenant selector.
  const { data: tenantData } = useQuery({
    queryKey: ["azureConnections"],
    queryFn: api.azureConnections,
    enabled: canChat || has("connections.read"),
    staleTime: 30_000,
  });
  const tenants = tenantData?.connections ?? [];
  // Connected Microsoft Sentinel workspaces (M1) for Hunt Chat & KQL Workbench.
  const { data: workspacesData } = useQuery({
    queryKey: ["workspaces"],
    queryFn: api.workspaces,
    enabled: canChat || has("connections.manage"),
    staleTime: 60_000,
    retry: false,
  });
  const sentinelWorkspaces = workspacesData?.workspaces ?? [];
  // Pending SOAR approvals badge count in Operations left rail (M3).
  const canViewApprovals =
    has("incidents.read") || has("soar.propose") || has("soar.approve");
  const { data: soarNavData } = useQuery({
    queryKey: ["soarActions", "nav-pending"],
    queryFn: () => api.responseActions({ status: "proposed" }),
    enabled: canViewApprovals,
    staleTime: 20_000,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
    retry: false,
  });
  const pendingSoarCount = (soarNavData?.actions ?? []).filter((a) => {
    const st = (a.status || "").toLowerCase();
    return st === "proposed" || st === "pending" || st === "awaiting_approval";
  }).length;
  // Custom agents available for the composer's agent selector (persona + tools + model).
  const { data: agentsData } = useQuery({
    queryKey: ["customAgents"],
    queryFn: api.customAgents,
    enabled: has("agents.read"),
    staleTime: 30_000,
  });
  const customAgents = agentsData?.agents ?? [];
  // Only enabled agents are surfaced in the sidebar quick-launch menu and the composer
  // agent picker (disabled agents are kept but hidden).
  const enabledAgents = customAgents.filter((a) => a.enabled !== false);
  // Progress-feed verbosity, configured in the dashboard (compact/normal/detailed).
  const { data: appSettings } = useQuery({
    queryKey: ["appSettings"],
    queryFn: api.appSettings,
    enabled: has("settings.read"),
    staleTime: 60_000,
  });
  const progressLevel: ProgressLevel =
    appSettings?.settings.progress_detail ?? "detailed";

  // Live stream entry for the chat currently being viewed (if any).
  const live = activeId ? streamsRef.current.get(activeId) : undefined;
  const streaming = !!live?.streaming;
  // The version state is read so ref-only queue mutations re-render this view.
  void queuedMessagesVersion;
  const queuedMessages = activeId ? queueFor(activeId) : [];
  const streamText = live?.streamText ?? "";
  const errorDetail = live?.error ?? "";
  const displayError = formatChatProviderError(errorDetail);
  const liveLog = live?.log ?? [];
  const liveStartedAt = live?.startedAt ?? Date.now();

  function setActive(id: string | null) {
    viewRef.current = id;
    setActiveId(id);
  }

  function scheduleStorageSave(storageKey: string, payload: unknown) {
    const runWrite = () => {
      try {
        localStorage.setItem(storageKey, JSON.stringify(payload));
      } catch {
        /* ignore quota errors */
      }
    };
    if (typeof window !== "undefined" && "requestIdleCallback" in window) {
      window.requestIdleCallback(runWrite, { timeout: 1500 });
    } else {
      setTimeout(runWrite, 0);
    }
  }

  function persistActivityEntry(messageId: string, steps: Step[]) {
    setActivities((prev) => {
      const capped = capRecord({ ...prev, [messageId]: steps }, MAX_PERSISTED_ENTRIES);
      scheduleStorageSave(ACTIVITIES_KEY, capped);
      return capped;
    });
  }

  function persistProgressEntry(messageId: string, log: LogLine[]) {
    setProgressLogs((prev) => {
      const capped = capRecord({ ...prev, [messageId]: log }, MAX_PERSISTED_ENTRIES);
      scheduleStorageSave(PROGRESS_KEY, capped);
      return capped;
    });
  }

  function persistInvestigationEntry(messageId: string, inv: Investigation) {
    setInvestigations((prev) => {
      const capped = capRecord({ ...prev, [messageId]: inv }, MAX_PERSISTED_ENTRIES);
      scheduleStorageSave(INVESTIGATIONS_KEY, capped);
      return capped;
    });
  }

  async function selectChat(id: string) {
    // URL is the source of truth; navigating triggers the sync effect below.
    navigate(`/c/${id}`);
  }

  // Load a chat's messages into view. Returns false if the chat no longer exists.
  async function openChat(id: string): Promise<boolean> {
    // Preserve composer drafts per chat: stash the chat we're leaving, restore the one
    // we're entering. Without this the single global `input` would leak a half-typed
    // message into whatever chat the user switches to.
    const leaving = viewRef.current;
    if (leaving !== id) {
      draftsRef.current.set(leaving ?? "", inputRef.current);
      setInputSynced(draftsRef.current.get(id) ?? "");
    }
    setActive(id);
    suggestionsAbortRef.current?.abort();
    setSuggestions([]);
    setSuggestionsLoading(false);
    setSuggestionsError("");
    setPendingClarify(null);
    setPendingPropose(null);
    setPendingDeepAuth(null);
    // Close any Deep Investigation panel left open from the previously viewed chat;
    // the live stream handler re-opens it if this chat has a running investigation.
    setOpenInvestigation(null);
    atBottomRef.current = true;
    setShowNewMessages(false);
    try {
      const msgs = await api.listMessages(id);
      // Only apply if the user hasn't navigated away while loading.
      if (viewRef.current !== id) return true;
      setMessages(msgs);
    } catch {
      // Chat not found (deleted or bad URL) — fall back to a new chat.
      return false;
    }
    // If this chat already has a live stream in memory, keep it. Otherwise the turn
    // may still be running on the server (we navigated away/reloaded) — reconnect to
    // its live event stream so we resume showing progress.
    if (streamsRef.current.get(id)?.streaming) {
      rerender();
    } else {
      void reconnectIfActive(id).then(() => processNextQueued(id));
    }
    return true;
  }

  // If a turn is running on the server for this chat (e.g. after navigating away or
  // reloading), attach to its live SSE stream and resume rendering progress.
  async function reconnectIfActive(chatId: string) {
    if (streamsRef.current.get(chatId)?.streaming) return;
    const active = await isTurnActive(chatId);
    if (!active || viewRef.current !== chatId) return;
    if (streamsRef.current.get(chatId)?.streaming) return;

    const controller = new AbortController();
    const stream: LiveStream = {
      streaming: true,
      started: false,
      streamText: "",
      steps: [],
      log: [{ kind: "info", text: "Reconnecting to the running task…", ts: Date.now() }],
      startedAt: Date.now(),
      // The user message is already persisted; the transcript shows it.
      userMessage: {
        id: crypto.randomUUID(),
        role: "user",
        content: "",
        created_at: new Date().toISOString(),
      },
      abort: controller,
    };
    streamsRef.current.set(chatId, stream);
    markStreaming(chatId, true);
    rerender();
    await consumeStream(chatId, stream, controller, (handlers, signal) =>
      reconnectStream(chatId, handlers, signal),
    );
  }

  function startNewChat() {
    // Clear the viewed transcript synchronously BEFORE navigating. The URL-sync effect
    // only runs after the route commits, so without this the previous chat's messages
    // and its live/persisted status feed flash at /chat for a frame — especially after
    // interrupting a turn, where the just-stopped chat's progress lingers in the new
    // chat. Resetting here (which also sets viewRef to null) makes the effect's guard
    // skip a redundant second reset.
    resetToNewChat();
    navigate("/chat");
  }

  // Reset to the "new chat" empty state (used when the URL has no chat id).
  function resetToNewChat() {
    // Stash the leaving chat's draft and restore the new-chat ("") draft slot, so a
    // half-typed message doesn't leak from the previous chat into the new-chat view.
    const leaving = viewRef.current;
    if (leaving !== null) {
      draftsRef.current.set(leaving, inputRef.current);
      setInputSynced(draftsRef.current.get("") ?? "");
    }
    setActive(null);
    suggestionsAbortRef.current?.abort();
    setMessages([]);
    setSuggestions([]);
    setSuggestionsLoading(false);
    setSuggestionsError("");
    setPendingClarify(null);
    setPendingPropose(null);
    setPendingDeepAuth(null);
    setOpenInvestigation(null);
    atBottomRef.current = true;
    setShowNewMessages(false);
  }

  // Keep the viewed chat in sync with the URL (/c/:id). Handles deep links,
  // browser back/forward, and deleted/invalid ids (which redirect to "/").
  useEffect(() => {
    const id = routeChatId ?? null;
    // Already viewing this chat (e.g. send() set it before navigating) — skip reload
    // so we don't clobber optimistic/streaming messages.
    if (id === viewRef.current) return;
    if (!id) {
      resetToNewChat();
      return;
    }
    void (async () => {
      const ok = await openChat(id);
      if (!ok && viewRef.current === id) navigate("/chat", { replace: true });
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routeChatId]);

  async function loadSuggestions(
    id: string,
    opts?: { messageId?: string; append?: boolean },
  ) {
    suggestionsAbortRef.current?.abort();
    const controller = new AbortController();
    suggestionsAbortRef.current = controller;
    setSuggestionsLoading(true);
    setSuggestionsLoadingMsgId(opts?.messageId ?? null);
    setSuggestionsError("");
    try {
      const res = await api.suggestions(id, controller.signal, opts);
      if (viewRef.current !== id) return;
      if (res.message_id && Array.isArray(res.items) && res.items.length > 0) {
        setMessages((prev) =>
          prev.map((m) => (m.id === res.message_id ? { ...m, suggestions: res.items } : m)),
        );
        setSuggestions([]);
      } else {
        setSuggestions(res.suggestions ?? []);
      }
    } catch (error) {
      if ((error as Error)?.name !== "AbortError" && viewRef.current === id) {
        if (!opts?.append) setSuggestions([]);
        setSuggestionsError(formatError(error));
      }
    } finally {
      if (suggestionsAbortRef.current === controller) {
        suggestionsAbortRef.current = null;
        setSuggestionsLoading(false);
        setSuggestionsLoadingMsgId(null);
      }
    }
  }

  // Keep the latest content in view ONLY when the user is pinned to the bottom.
  // If they've scrolled up to read, new streamed content must not yank the viewport;
  // instead we show a "New messages" pill (handled below). Depend on message count,
  // streamed text length, the live progress-feed length, and pending prompt content so
  // it also follows status lines and asynchronously populated launcher cards.
  useLayoutEffect(() => {
    if (atBottomRef.current) {
      // The deep launcher can grow substantially when its agent roster arrives. Scroll
      // immediately while it is open so intermediate smooth-scroll events cannot mark
      // the viewport as unpinned before the roster finishes rendering.
      const container = scrollContainerRef.current;
      container?.scrollTo({
        top: container.scrollHeight,
        behavior: streaming || pendingDeepAuth ? "auto" : "smooth",
      });
      setShowNewMessages(false);
    } else if (streaming || messages.length) {
      // Content arrived while scrolled up — invite the user to jump down.
      setShowNewMessages(true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [messages.length, streamText.length, liveLog.length, streaming, pendingClarify, pendingPropose, pendingDeepAuth, deepAgentOptions]);

  // Track whether the message list is scrolled to (near) the bottom.
  function handleMessagesScroll() {
    const el = scrollContainerRef.current;
    if (!el) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    const atBottom = distance < 80; // px tolerance
    atBottomRef.current = atBottom;
    if (atBottom && showNewMessages) setShowNewMessages(false);
  }

  function scrollToBottom() {
    atBottomRef.current = true;
    setShowNewMessages(false);
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }

  // Auto-grow the composer: reset to one line, then expand to fit content up to a
  // max height (after which it scrolls). Runs on every input change.
  useEffect(() => {
    const el = composerRef.current;
    if (!el) return;
    el.style.height = "auto";
    const maxHeight = 200; // ~8 lines, then scroll internally
    el.style.height = `${Math.min(el.scrollHeight, maxHeight)}px`;
    el.style.overflowY = el.scrollHeight > maxHeight ? "auto" : "hidden";
  }, [input]);

  // Focus the message composer whenever the window/chat gains focus or the viewed chat
  // changes, so the user can start typing immediately. Skip while a tool/composer flow
  // would be disrupted by mobile keyboards isn't a concern here (desktop app).
  useEffect(() => {
    const focusComposer = () => {
      const el = composerRef.current;
      if (el && document.activeElement?.tagName !== "INPUT") el.focus();
    };
    // On mount, on chat switch, and when the tab/window regains focus.
    const id = window.setTimeout(focusComposer, 0);
    window.addEventListener("focus", focusComposer);
    return () => {
      window.clearTimeout(id);
      window.removeEventListener("focus", focusComposer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeId]);

  async function send(text?: string) {
    // An explicit `text` (a suggestion bubble or starter prompt) is its own message and
    // must NOT consume the user's in-progress composer draft. Only a bare send() (the
    // composer's Send button / Enter) sends the draft and therefore clears it.
    const usingDraft = text === undefined;
    const content = (text ?? input).trim();
    if (!content && attachments.length === 0) return;

    // A running turn owns the server's one slot for this chat. Capture the next user
    // message instead of dropping it; it will advance after the turn finishes.
    if (activeId && streamsRef.current.get(activeId)?.streaming) {
      const existing = queueFor(activeId);
      if (existing.length >= MAX_QUEUED_MESSAGES_PER_CHAT) return;
      const images = usingDraft ? [...attachments] : [];
      const effectiveContent = content || "Please analyze the attached image(s).";
      markMatchingOpenSuggestionsAsked(activeId, effectiveContent);
      replaceQueue(activeId, [
        ...existing,
        {
          id: crypto.randomUUID(),
          chatId: activeId,
          content: effectiveContent,
          images,
          thinking: thinkingLevel,
          queuedAt: Date.now(),
        },
      ]);
      if (usingDraft) {
        setInputSynced("");
        setAttachments([]);
        draftsRef.current.delete(activeId);
        atBottomRef.current = true;
        setShowNewMessages(false);
        requestAnimationFrame(() => bottomRef.current?.scrollIntoView({ behavior: "smooth" }));
      }
      return;
    }

    // Sending pins the view to the bottom so the user follows their own message.
    atBottomRef.current = true;
    setShowNewMessages(false);

    // Capture attachments for this turn (survives the clarify round-trip). A suggestion/
    // starter doesn't carry the draft's attachments, so leave them on the composer.
    pendingImagesRef.current = usingDraft ? attachments : [];
    const hasImages = pendingImagesRef.current.length > 0;
    if (usingDraft) setAttachments([]);
    const effectiveContent = content || "Please analyze the attached image(s).";
    // Whether this is the opening message of the chat (drives "propose problems").
    const isFirstMessage = messages.length === 0;

    // Ensure a chat exists so clarify can enumerate subscriptions.
    let chatId = activeId;
    if (!chatId) {
      // Create the chat already bound to the composer's tenant. Passing nothing makes the
      // backend stamp the DEFAULT connection, which would then disagree with the
      // connection this turn actually runs against.
      const chat = await api.createChat(activeTenant?.id ?? null, {
        workspace_id: activeSentinelWorkspace?.id ?? null,
        folder_workspace_id: selectedFolderWorkspaceId ?? null,
      });
      // Seed the sidebar with this chat already titled from the first message, so it
      // never flashes "New Chat". Also carry the currently-selected agent and thinking
      // level onto the optimistic chat so the picker doesn't flash back to "Default
      // agent" while the turn streams (the sync effect reads chat.agent_id; a brand-new
      // chat has none until the turn persists it server-side).
      qc.setQueryData<Chat[]>(["chats"], (prev) => [
        {
          ...chat,
          title: deriveTitle(effectiveContent),
          agent_id: selectedAgentId,
          thinking_level: thinkingLevel,
          workspace_id: chat.workspace_id ?? activeSentinelWorkspace?.id ?? null,
        },
        ...(prev ?? []),
      ]);
      chatId = chat.id;
      // Keep the sync effect from clobbering the composer's agent/thinking selection
      // when activeChat flips from null to this new chat.
      syncedChatRef.current = chatId;
      // Set active BEFORE navigating so the URL-sync effect skips a redundant reload
      // (which would otherwise wipe the optimistic message we're about to add).
      setActive(chatId);
      navigate(`/c/${chatId}`, { replace: true });
    }

    // Optimistically title the chat in the sidebar from the first user message so it
    // stops showing "New Chat" immediately (the server auto-title refetch arrives a
    // few seconds later and replaces this with a polished summary).
    qc.setQueryData<Chat[]>(["chats"], (prev) =>
      prev?.map((c) =>
        c.id === chatId && (!c.title || c.title === "New Chat")
          ? { ...c, title: deriveTitle(effectiveContent) }
          : c,
      ),
    );

    // Only clear the composer when we actually sent its draft (a bare send()). A
    // suggestion/starter leaves the user's typed-but-unsent text intact.
    if (usingDraft) {
      setInputSynced("");
      // Drop any stashed draft for this chat (and the new-chat slot, since a brand-new
      // chat's draft just became this chat's first message) so it can't reappear.
      draftsRef.current.delete(chatId);
      draftsRef.current.delete("");
    }

    // Deep investigation: gate behind an authorization card (Continue/Cancel) before
    // running the long, multi-phase investigation. The first-time notice is shown when
    // the user enables deep mode from the dropdown, not here.
    if (thinkingLevel === "deep" && !hasImages) {
      // Chat creation and responsive panel layout may have occurred since send() first
      // pinned the viewport. Reassert the pin immediately before the launcher renders.
      atBottomRef.current = true;
      setShowNewMessages(false);
      setPendingDeepAuth({ chatId, content: effectiveContent, hasImages });
      // Load the specialist-agent suggestions (AI pre-selects the relevant ones) so the
      // launch popup can show a "war room roster" picker.
      setDeepAgentOptions(null);
      setDeepAgentSel(new Set());
      setAllHandsActive(false);
      void (async () => {
        try {
          const res = await api.deepSuggestAgents(chatId, effectiveContent);
          if (viewRef.current !== chatId) return;
          setDeepAgentOptions(res.agents);
          setDeepAgentSel(new Set(res.agents.filter((a) => a.recommended).map((a) => a.id)));
        } catch {
          if (viewRef.current === chatId) setDeepAgentOptions([]);
        }
      })();
      return;
    }

    // On the first message of a new chat, optionally propose sharper problem
    // statements from the catalog for the user to pick from. The server returns an
    // empty list (no LLM call) when the feature is disabled, so this is safe to call.
    if (isFirstMessage && !hasImages) {
      setPendingPropose({ chatId, content: effectiveContent, suggestions: [], checking: true });
      try {
        const res = await api.proposeProblems(chatId, effectiveContent, PROBLEM_CATALOG);
        if (viewRef.current !== chatId) {
          setPendingPropose(null);
          return;
        }
        if (res.suggestions.length > 0) {
          setPendingPropose({ chatId, content: effectiveContent, suggestions: res.suggestions });
          return; // wait for the user's selection
        }
      } catch {
        /* proposal failed — just proceed with the original question */
      }
      setPendingPropose(null);
    }

    await clarifyAndSend(chatId, effectiveContent, hasImages);
  }

  // Pre-flight scope check (subscription / management group) then run the turn. Shared
  // by the normal send path and the "propose problems" pick.
  async function clarifyAndSend(
    chatId: string,
    content: string,
    hasImages: boolean,
    thinking: "normal" | "deep" = "normal",
    deepAgents?: string[],
    regenerate?: boolean,
    deepMemoryArchId?: string,
  ) {
    // Always send the resolved thinking level explicitly. Sending an empty scope for
    // "normal" would let the backend fall back to the chat's SAVED level — which is
    // "deep" here — so picking "standard answer" would still run a deep investigation.
    const scopeExtra: MessageScope = { thinking_level: thinking };
    // Dispatch the user-chosen specialist agents for the war room (deep runs only).
    if (thinking === "deep" && deepAgents && deepAgents.length > 0) {
      scopeExtra.deep_agents = deepAgents;
    }
    // Architecture memory selection for a deep investigation: a specific id pins that
    // architecture's memory; "none" suppresses it; "" (auto) lets the backend resolve
    // from the workload's sole documented architecture.
    if (thinking === "deep" && deepMemoryArchId) {
      scopeExtra.architecture_memory_id = deepMemoryArchId === "none" ? "__none__" : deepMemoryArchId;
    }
    if (regenerate) {
      scopeExtra.regenerate = true;
    }
    setPendingClarify({ content, options: [], checking: true });
    try {
      const res = await api.clarify(chatId, content);
      if (viewRef.current !== chatId) {
        setPendingClarify(null);
        return;
      }
      if (!hasImages && res.needs_subscription && res.options.length > 0) {
        setPendingClarify({ content, options: res.options, thinking });
        return; // wait for the user's selection
      }
      if (!hasImages && res.needs_management_group && res.mg_options.length > 0) {
        setPendingClarify({
          content,
          options: res.options,
          mgOptions: res.mg_options,
          thinking,
        });
        return; // wait for the user's selection
      }
    } catch {
      /* clarify failed — just proceed without scoping */
    }
    setPendingClarify(null);
    await runSend(chatId, content, scopeExtra);
  }

  // Open the deep-investigation authorization card (Continue/Cancel + agent picker)
  // for a re-run path (regenerate/resend). Mirrors the gate inside send() so a user
  // re-launching a deep chat still gets the agent picker + a fresh war room roster,
  // instead of silently re-running with an empty focus list (no war room).
  function openDeepGateForRerun(chatId: string, content: string, hasImages: boolean) {
    setPendingDeepAuth({ chatId, content, hasImages, regenerate: true });
    setDeepAgentOptions(null);
    setDeepAgentSel(new Set());
    setAllHandsActive(false);
    void (async () => {
      try {
        const res = await api.deepSuggestAgents(chatId, content);
        if (viewRef.current !== chatId) return;
        setDeepAgentOptions(res.agents);
        setDeepAgentSel(new Set(res.agents.filter((a) => a.recommended).map((a) => a.id)));
      } catch {
        if (viewRef.current === chatId) setDeepAgentOptions([]);
      }
    })();
  }

  // Optimistically bump a chat to the top of "Recents" the instant the user
  // sends/retries — instead of waiting for the AI response to finish and refetch.
  // Respects pinned-first ordering (pinned chats stay above unpinned ones).
  function bumpChatToTop(chatId: string) {
    qc.setQueryData<Chat[]>(["chats"], (prev) => {
      if (!prev) return prev;
      const idx = prev.findIndex((c) => c.id === chatId);
      if (idx <= 0) return prev; // already at front (or not present) — nothing to do
      const chat = prev[idx];
      const rest = prev.filter((c) => c.id !== chatId);
      if (chat.pinned) return [chat, ...rest];
      // Unpinned: place at the front of the unpinned group (after any pinned chats).
      const firstUnpinned = rest.findIndex((c) => !c.pinned);
      const at = firstUnpinned < 0 ? rest.length : firstUnpinned;
      return [...rest.slice(0, at), chat, ...rest.slice(at)];
    });
  }

  async function runSend(
    chatId: string,
    content: string,
    scope?: MessageScope,
    modelHint?: { provider?: string; model?: string },
  ) {
    if (streamsRef.current.get(chatId)?.streaming) return;
    const streamChatId = chatId;
    const isRegenerate = !!scope?.regenerate;
    // Consume any images captured at send time for this turn.
    const images = pendingImagesRef.current;
    pendingImagesRef.current = [];

    const userMsg: Message = {
      id: crypto.randomUUID(),
      role: "user",
      content,
      created_at: new Date().toISOString(),
      images: images.length ? images : undefined,
    };

    const controller = new AbortController();
    // Create the per-chat live stream entry. All handlers mutate this object so
    // progress is retained across navigation.
    // Prefer an explicit modelHint (from "Retry with a different model") — the chats
    // query that backs pickerProvider/pickerModel hasn't refetched yet right after a
    // model switch, so reading it here would show the OLD model in the status line.
    const labelProvider = modelHint?.provider ?? pickerProvider;
    const labelModel = modelHint?.model ?? pickerModel;
    const modelLabel = labelModel
      ? `${PROVIDER_LABELS[labelProvider ?? ""] ?? labelProvider ?? ""} · ${labelModel}`
      : "the model";
    const stream: LiveStream = {
      streaming: true,
      started: false,
      streamText: "",
      steps: [],
      log: [
        {
          kind: "info",
          text: isRegenerate
            ? `Regenerating with ${modelLabel}…`
            : `Sending your request to ${modelLabel}…`,
          ts: Date.now(),
          pending: true,
        },
      ],
      startedAt: Date.now(),
      userMessage: userMsg,
      abort: controller,
    };
    // Deep investigation: seed the live tree and auto-open the investigation panel.
    const isDeep =
      scope?.thinking_level === "deep" ||
      (!scope?.thinking_level && activeChat?.thinking_level === "deep");
    if (isDeep) {
      stream.investigation = { phases: [], hypotheses: [], conclusion: null };
      // Animated icon shown at the top while the investigation runs.
      stream.deepIcon = DEEP_INVESTIGATION_ICON;
      setOpenInvestigation("__live__");
      // Auto-pin the side panel so it stays/reopens for the whole investigation and
      // when returning to this chat later (user can unpin via the panel's pin button).
      setInvestigationPinned(true);
      try {
        localStorage.setItem(INVESTIGATION_PINNED_KEY, "1");
      } catch {
        /* ignore */
      }
    }
    streamsRef.current.set(streamChatId, stream);
    markStreaming(streamChatId, true);

    // On regenerate, the user message already exists in the transcript — drop the
    // old assistant reply locally so the new one streams in its place.
    if (isRegenerate) {
      setMessages((m) => {
        const copy = [...m];
        while (copy.length && copy[copy.length - 1].role !== "user") copy.pop();
        return copy;
      });
    } else {
      setMessages((m) => [...m, userMsg]);
    }
    // Pin to the bottom so the just-sent message (and the incoming reply) are in view,
    // regardless of where the user had scrolled while typing. rAF waits for the appended
    // message to commit to the DOM before scrolling.
    atBottomRef.current = true;
    setShowNewMessages(false);
    requestAnimationFrame(() => bottomRef.current?.scrollIntoView({ behavior: "smooth" }));
    // Move this chat to the top of Recents now (on send/retry), not after the reply.
    bumpChatToTop(streamChatId);
    markMatchingOpenSuggestionsAsked(streamChatId, content);
    setInputSynced("");
    suggestionsAbortRef.current?.abort();
    setSuggestions([]);
    setSuggestionsLoading(false);
    setSuggestionsLoadingMsgId(null);
    setSuggestionsError("");
    const pinnedForTurn = [...pinnedWorkspaceFiles];
    if (pinnedForTurn.length > 0) setPinnedWorkspaceFiles([]);
    const effFolderWsId = selectedFolderWorkspaceId ?? activeChat?.folder_workspace_id ?? undefined;
    rerender();

    await consumeStream(streamChatId, stream, controller, (handlers, signal) =>
      streamMessage(
        streamChatId,
        content,
        handlers,
        {
          ...(activeTenant
            ? { connection_id: activeTenant.id, tenant_name: activeTenant.display_name }
            : {}),
          ...(activeSentinelWorkspace ? { workspace_id: activeSentinelWorkspace.id } : {}),
          ...(effFolderWsId ? { folder_workspace_id: effFolderWsId } : {}),
          ...(pinnedForTurn.length ? { workspace_files: pinnedForTurn } : {}),
          interactive_questions: interactiveQuestions,
          agent_id: selectedAgentId ?? "",
          ...(scope ?? {}),
          images: images.length ? images : undefined,
        },
        signal,
      ),
    );
  }

  async function processNextQueued(chatId: string) {
    if (viewRef.current !== chatId) return;
    if (queueBlockedRef.current.has(chatId) || queueProcessingRef.current.has(chatId)) return;
    if (streamsRef.current.get(chatId)?.streaming) return;
    const next = queueFor(chatId)[0];
    if (!next) return;
    if (await isTurnActive(chatId)) return;

    queueProcessingRef.current.add(chatId);
    replaceQueue(chatId, queueFor(chatId).filter((message) => message.id !== next.id));
    pendingImagesRef.current = [...next.images];
    try {
      if (next.thinking === "deep" && next.images.length === 0) {
        setPendingDeepAuth({ chatId, content: next.content, hasImages: false });
        setDeepAgentOptions(null);
        setDeepAgentSel(new Set());
        setAllHandsActive(false);
        void (async () => {
          try {
            const res = await api.deepSuggestAgents(chatId, next.content);
            if (viewRef.current !== chatId) return;
            setDeepAgentOptions(res.agents);
            setDeepAgentSel(new Set(res.agents.filter((agent) => agent.recommended).map((agent) => agent.id)));
          } catch {
            if (viewRef.current === chatId) setDeepAgentOptions([]);
          }
        })();
        return;
      }
      await clarifyAndSend(
        chatId,
        next.content,
        next.images.length > 0,
        next.thinking,
      );
    } catch {
      replaceQueue(chatId, [next, ...queueFor(chatId)]);
    } finally {
      queueProcessingRef.current.delete(chatId);
    }
  }

  // Wire a LiveStream's handlers to an SSE source (initial POST or reconnect) and
  // handle post-completion reload. Shared by runSend and reconnect-on-open.
  async function consumeStream(
    streamChatId: string,
    stream: LiveStream,
    controller: AbortController,
    runner: (handlers: StreamHandlers, signal: AbortSignal) => Promise<void>,
  ) {
    const isCurrent = () => viewRef.current === streamChatId;
    let liveBuf = "";
    let savedId = "";
    let firstEvent = true;
    let writingLogged = false;
    const localSteps: Step[] = [...stream.steps];

    const paint = (sync = false) => {
      if (!isCurrent()) return;
      if (sync) flushSync(rerender);
      else scheduleRerender();
    };

    // Append a line to the live progress feed. Transient "thinking" placeholders never
    // accumulate: any prior one is dropped before adding a new line, so while working
    // only the latest thinking phrase is shown.
    const log = (line: Omit<LogLine, "ts">) => {
      for (let i = stream.log.length - 1; i >= 0; i--) {
        if (stream.log[i].thinking) stream.log.splice(i, 1);
      }
      stream.log.forEach((l) => (l.pending = false));
      stream.log.push({ ...line, ts: Date.now() });
    };
    // Mark the first activity so the "Sending…" line resolves to a response.
    const markResponding = () => {
      if (firstEvent) {
        firstEvent = false;
        log({ kind: "info", text: randomThinkingPhrase(), pending: true, thinking: true });
      }
    };

    await runner(
      {
        // Pre-token connection milestones (loading tools, connecting to the model,
        // request sent, response received). Each replaces the prior pending line and is
        // live-only (thinking:true ⇒ cleared from the persisted feed when the turn ends).
        onStatus: (d) => {
          firstEvent = false;
          log({ kind: "info", text: d.message, pending: true, thinking: true });
          paint();
        },
        onToken: (t) => {
          markResponding();
          liveBuf += t;          stream.started = true;
          stream.streamText += t;
          if (!writingLogged && stream.streamText.trim()) {
            writingLogged = true;
            log({ kind: "info", text: randomThinkingPhrase(), pending: true, thinking: true });
          }
          paint();
        },
        onToolStart: (d) => {
          markResponding();
          if (liveBuf.trim()) {
            localSteps.push({ kind: "reasoning", text: liveBuf.trim() });
            // Surface the model's thinking (what it understood + its plan) in the
            // progress feed so it persists at the point it occurred, instead of
            // disappearing when the streamed answer is reset for the tool call.
            log({ kind: "reason", text: liveBuf.trim() });
          }
          liveBuf = "";
          // The answer-so-far was just reasoning leading into a tool call; reset it.
          stream.streamText = "";
          writingLogged = false;
          localSteps.push({
            kind: "tool",
            toolCallId: d.tool_call_id,
            name: d.tool_name,
            args: d.arguments,
            status: "running",
            discovery: d.discovery,
          });
          // Discovery ("learn") calls are internal two-phase plumbing. Don't add a
          // prominent start line for them — a single muted line is emitted on result.
          if (!d.discovery) {
            log({
              kind: "tool",
              text: toolDisplayName(d.tool_name),
              pending: true,
              detail: argsPreview(d.arguments),
              agentIcon: d.agent_icon,
              agentName: d.agent_name,
            });
          }
          // War room: attribute this live tool call to its specialist agent.
          if (d.agent && stream.investigation) {
            const act = (stream.investigation.agentActivity ??= {});
            const a = (act[d.agent] ??= { tools: 0 });
            a.tool = d.tool_name;
            a.busy = true;
            a.startedAt = a.startedAt ?? Date.now();
          }
          stream.started = true;
          stream.steps = [...localSteps];
          paint(true);
        },
        onToolResult: (d) => {
          const isErr = !!d.is_error;
          const extractedKqlStats = buildKqlTelemetryStats(d);
          for (let i = localSteps.length - 1; i >= 0; i--) {
            const s = localSteps[i];
            const sameCall = d.tool_call_id && s.kind === "tool" && s.toolCallId === d.tool_call_id;
            const legacyMatch = !d.tool_call_id && s.kind === "tool" && s.name === d.tool_name && s.status === "running";
            if (s.kind === "tool" && (sameCall || legacyMatch)) {
              localSteps[i] = {
                ...s,
                status: isErr ? "error" : "done",
                summary: d.summary,
                duration: d.duration_ms,
                artifacts: d.artifacts,
                ...(extractedKqlStats ? { kql_stats: extractedKqlStats } : {}),
              };
              break;
            }
          }
          if (d.discovery && !isErr) {
            // Collapse the internal "learn" discovery call into a single muted line
            // (hidden below "detailed" verbosity) instead of the verbose command dump.
            log({ kind: "result", text: d.summary || `Loaded ${d.tool_name} commands`, discovery: true, agentIcon: d.agent_icon, agentName: d.agent_name });
          } else {
            log({
              kind: "result",
              text: isErr ? `⚠ ${toolDisplayName(d.tool_name)} failed — ${d.summary || "error"}` : (d.summary || "Done"),
              error: isErr,
              detail: formatDuration(d.duration_ms),
              agentIcon: d.agent_icon,
              agentName: d.agent_name,
              artifacts: d.artifacts,
            });
          }
          // War room: tally the agent's completed tool call.
          if (d.agent && stream.investigation) {
            const act = (stream.investigation.agentActivity ??= {});
            const a = (act[d.agent] ??= { tools: 0 });
            a.tools = (a.tools ?? 0) + 1;
            a.busy = false;
          }
          stream.steps = [...localSteps];
          paint(true);
        },
        onApprovalRequired: (d) => {
          markResponding();
          localSteps.push({
            kind: "tool",
            name: d.tool_name,
            args: d.arguments,
            status: "done",
            summary: "Needs admin approval (write action)",
          });
          log({ kind: "result", text: `${d.tool_name} needs admin approval (write action)` });
          stream.steps = [...localSteps];
          paint(true);
        },
        onPhase: (d) => {
          markResponding();
          const inv = (stream.investigation ??= { phases: [], hypotheses: [], conclusion: null });
          // Replace a same-phase placeholder (no summary) when its summary arrives.
          const phases = inv.phases ?? (inv.phases = []);
          const existing = phases.find((p) => p.phase === d.phase);
          if (existing) existing.summary = d.summary ?? existing.summary;
          else phases.push({ phase: d.phase, label: d.label, summary: d.summary });
          log({ kind: "info", text: `Deep investigation — ${d.label}`, pending: true, thinking: true });
          paint(true);
        },
        onHypothesis: (d) => {
          const inv = (stream.investigation ??= { phases: [], hypotheses: [], conclusion: null });
          (inv.hypotheses ??= []).push(d);
          paint(true);
        },
        onHypothesisStatus: (d) => {
          const inv = stream.investigation;
          const node = inv?.hypotheses?.find((h) => h.id === d.id);
          if (node) {
            node.status = d.status as HypothesisNode["status"];
            node.evidence = d.evidence;
          }
          paint(true);
        },
        onConclusion: (d: InvestigationConclusion) => {
          const inv = (stream.investigation ??= { phases: [], hypotheses: [], conclusion: null });
          inv.conclusion = d;
          paint(true);
        },
        onAgents: (d) => {
          const inv = (stream.investigation ??= { phases: [], hypotheses: [], conclusion: null });
          inv.agents = d.agents;
          paint(true);
        },
        onWorkspaceFileChanged: (d) => {
          if (d?.workspace_id) {
            void qc.invalidateQueries({ queryKey: ["folderWorkspaceDetail", d.workspace_id] });
          }
          void qc.invalidateQueries({ queryKey: ["folderWorkspaces"] });
        },
        onQuestionRequired: (q) => {
          stream.pendingQuestion = q;
          for (let i = localSteps.length - 1; i >= 0; i--) {
            const s = localSteps[i];
            if (s.kind === "tool" && s.name === "ask_user") {
              localSteps[i] = { ...s, status: "awaiting_input", question: q };
              break;
            }
          }
          stream.steps = [...localSteps];
          paint(true);
        },
        onQuestionResolved: (q) => {
          if (stream.pendingQuestion?.question_id === q.question_id) {
            stream.pendingQuestion = null;
          }
          stream.resolvedQuestions = [
            ...(stream.resolvedQuestions ?? []).filter((x) => x.question_id !== q.question_id),
            q,
          ];
          for (let i = localSteps.length - 1; i >= 0; i--) {
            const s = localSteps[i];
            if (s.kind === "tool" && s.name === "ask_user") {
              localSteps[i] = { ...s, question: q };
              break;
            }
          }
          stream.steps = [...localSteps];
          paint(true);
        },
        onSaved: (d) => {
          savedId = d.id;
        },
        onDone: () => {
          stream.pendingQuestion = null;
          // The turn is finished — remove the transient "thinking" placeholders so the
          // feed shows only the real work (reasoning, tools, results).
          for (let i = stream.log.length - 1; i >= 0; i--) {
            if (stream.log[i].thinking) stream.log.splice(i, 1);
          }
          stream.log.forEach((l) => (l.pending = false));
        },
        onError: (msg) => {
          stream.pendingQuestion = null;
          stream.error = `Error: ${msg}`;
          // Clear any stuck spinner (pending tool/phase) so a broken turn doesn't keep
          // showing a spinner in the persisted feed.
          stream.log.forEach((l) => (l.pending = false));
          log({ kind: "result", text: `Error: ${msg}` });
          paint();
        },
      },
      controller.signal,
    );

    // Turn finished. Persist activity, drop the live entry, and refresh transcript.
    if (savedId && localSteps.length > 0) {
      persistActivityEntry(savedId, localSteps);
    }
    // Persist the full progress feed so the detailed work survives after completion.
    if (savedId && stream.log.length > 0) {
      const frozen = stream.log
        .filter((l) => !l.thinking)
        .map((l) => ({ ...l, pending: false }));
      persistProgressEntry(savedId, frozen);
    }
    // Persist the deep-investigation tree so its panel survives reload.
    if (savedId && stream.investigation && (stream.investigation.hypotheses?.length || stream.investigation.conclusion)) {
      persistInvestigationEntry(savedId, stream.investigation);
      // Re-point an open live panel at the now-saved message so it stays open.
      setOpenInvestigation((cur) => (cur === "__live__" ? savedId : cur));
    }
    // Only clear if this is still the active run (a reconnect that lost the race
    // shouldn't wipe a newer run).
    const superseded = streamsRef.current.get(streamChatId) !== stream && streamsRef.current.has(streamChatId);
    if (streamsRef.current.get(streamChatId) === stream) {
      streamsRef.current.delete(streamChatId);
      markStreaming(streamChatId, false);
    }
    qc.invalidateQueries({ queryKey: ["chats"] });

    if (!isCurrent()) {
      rerender();
      return;
    }
    // If a NEWER run has already started for this chat (e.g. the user clicked Stop and
    // immediately sent a new message), do NOT reload the transcript from the server —
    // that stale snapshot wouldn't include the new run's just-sent message and would
    // clobber its optimistic state. Let the newer run own the message list.
    if (superseded) {
      rerender();
      return;
    }
    const refreshed = await api.listMessages(streamChatId);
    if (viewRef.current !== streamChatId || streamsRef.current.get(streamChatId) !== undefined) {
      // View changed, or a new run started during the await — don't overwrite its state.
      rerender();
      return;
    }
    setMessages(refreshed);
    rerender();
    window.setTimeout(() => void processNextQueued(streamChatId), 0);
  }

  // Stop the in-flight response for the active chat. The turn runs in a background
  // task on the server (decoupled from the SSE connection), so we must tell the server
  // to cancel it — aborting only the local fetch would leave it running and the UI
  // would just reconnect to it. The backend persists partial output at checkpoints, so
  // the answer-so-far is kept and the user can continue by sending another message.
  async function stopStreaming() {
    if (!activeId) return;
    const chatId = activeId;
    queueBlockedRef.current.add(chatId);
    const stopped = api.stopTurn(chatId).catch(() => ({ stopped: false }));
    streamsRef.current.get(chatId)?.abort?.abort();
    streamsRef.current.delete(chatId);
    markStreaming(chatId, false);
    // Refresh the transcript so the persisted partial answer shows, and clear the
    // server-active spinner state quickly.
    qc.invalidateQueries({ queryKey: ["activeTurns"] });
    await stopped;
    try {
      const msgs = await api.listMessages(chatId);
      if (viewRef.current === chatId) setMessages(msgs);
    } finally {
      queueBlockedRef.current.delete(chatId);
      rerender();
      window.setTimeout(() => void processNextQueued(chatId), 0);
    }
    rerender();
  }

  // Read image files into base64 data URLs and queue them as attachments.
  async function addImageFiles(files: FileList | File[]) {
    const list = Array.from(files).filter((f) => f.type.startsWith("image/"));
    const urls = await Promise.all(
      list.map(
        (f) =>
          new Promise<string>((resolve) => {
            const r = new FileReader();
            r.onload = () => resolve(String(r.result));
            r.readAsDataURL(f);
          }),
      ),
    );
    if (urls.length) setAttachments((a) => [...a, ...urls].slice(0, 6));
  }

  function onComposerPaste(e: React.ClipboardEvent) {
    const files = Array.from(e.clipboardData.files);
    const images = files.filter((f) => f.type.startsWith("image/"));
    if (images.length) {
      e.preventDefault();
      void addImageFiles(images);
    }
  }

  async function commitRename(id: string, title: string) {
    setRenamingId(null);
    const trimmed = title.trim();
    if (!trimmed) return;
    try {
      await api.renameChat(id, trimmed);
      qc.invalidateQueries({ queryKey: ["chats"] });
    } catch {
      /* ignore */
    }
  }

  async function deleteOneChat(id: string) {
    // No confirmation: deletion is non-destructive — the chat moves to Trash, where it
    // can be restored or permanently removed.
    try {
      await api.deleteChat(id);
    } catch {
      /* ignore */
    }
    streamsRef.current.delete(id);
    queuedMessagesRef.current.delete(id);
    setQueuedMessagesVersion((version) => version + 1);
    if (activeId === id) startNewChat();
    qc.invalidateQueries({ queryKey: ["chats"] });
    qc.invalidateQueries({ queryKey: ["trashChats"] });
  }

  // Restore a trashed chat back into the active list.
  async function restoreTrashedChat(id: string) {
    try {
      await api.restoreChat(id);
    } catch {
      /* ignore */
    }
    qc.invalidateQueries({ queryKey: ["chats"] });
    qc.invalidateQueries({ queryKey: ["trashChats"] });
  }

  // Permanently delete a single trashed chat.
  async function purgeTrashedChat(id: string) {
    try {
      await api.purgeChat(id);
    } catch {
      /* ignore */
    }
    streamsRef.current.delete(id);
    qc.invalidateQueries({ queryKey: ["trashChats"] });
  }

  // Permanently delete every trashed chat.
  async function emptyTrash() {
    try {
      await api.emptyTrash();
    } catch {
      /* ignore */
    }
    qc.invalidateQueries({ queryKey: ["trashChats"] });
  }

  async function togglePin(id: string, pinned: boolean) {
    try {
      await api.pinChat(id, pinned);
      qc.invalidateQueries({ queryKey: ["chats"] });
    } catch {
      /* ignore */
    }
  }

  // Re-run the most recent user turn (regenerate the assistant's answer), optionally
  // with a different provider/model. Replaces the previous answer in place.
  async function regenerate(provider?: string, model?: string) {
    if (!activeId || streaming) return;
    const lastUser = [...messages].reverse().find((m) => m.role === "user");
    if (!lastUser) return;
    // Switch the chat's model first if a new one was chosen via "Retry with…".
    if (provider && model) {
      try {
        // Per-chat only — a retry with a different model must not change the global default.
        await api.setChatModel(activeId, provider, model);
        qc.invalidateQueries({ queryKey: ["chats"] });
      } catch {
        /* ignore — fall back to current model */
      }
    }
    pendingImagesRef.current = lastUser.images ?? [];
    // Deep chats: route through the same authorization + agent-picker popup as a
    // fresh send so the user can re-pick the war room roster — otherwise focus=[] on
    // the backend and no agents event would ever fire (stale, empty war room).
    if (activeChat?.thinking_level === "deep" && !(lastUser.images?.length)) {
      // Wipe any stale assistant investigation so the war room rebuilds fresh.
      setInvestigations((inv) => {
        const next = { ...inv };
        for (const m of messages) {
          if (m.role === "assistant" && next[m.id]) delete next[m.id];
        }
        return next;
      });
      openDeepGateForRerun(activeId, lastUser.content, false);
      return;
    }
    await runSend(
      activeId,
      lastUser.content,
      { regenerate: true },
      provider && model ? { provider, model } : undefined,
    );
  }

  // Retry an arbitrary assistant message: truncate the conversation back to the user
  // turn that produced it, then re-run from there (works for any answer, not just last).
  async function regenerateFrom(messageId: string, provider?: string, model?: string) {
    if (!activeId || streaming) return;
    const idx = messages.findIndex((m) => m.id === messageId);
    if (idx < 0) return;
    let userIdx = -1;
    for (let i = idx - 1; i >= 0; i--) {
      if (messages[i].role === "user") {
        userIdx = i;
        break;
      }
    }
    if (userIdx < 0) return;
    const user = messages[userIdx];
    if (provider && model) {
      try {
        // Per-chat only — a retry with a different model must not change the global default.
        await api.setChatModel(activeId, provider, model);
        qc.invalidateQueries({ queryKey: ["chats"] });
      } catch {
        /* ignore */
      }
    }
    try {
      await api.deleteMessagesFrom(activeId, messageId);
    } catch {
      /* ignore — the regenerate path also trims trailing assistant turns */
    }
    // Trim local transcript to end at the preceding user message.
    setMessages((prev) => {
      const i = prev.findIndex((m) => m.id === messageId);
      return i >= 0 ? prev.slice(0, i) : prev;
    });
    pendingImagesRef.current = user.images ?? [];
    // Deep chats: open the agent-picker popup so the war room rebuilds with a fresh
    // roster (otherwise focus=[] and no agents are dispatched).
    if (activeChat?.thinking_level === "deep" && !(user.images?.length)) {
      setInvestigations((inv) => {
        const next = { ...inv };
        // Clear all trailing assistant investigations since we just truncated them.
        for (let i = userIdx + 1; i < messages.length; i++) {
          const m = messages[i];
          if (m.role === "assistant" && next[m.id]) delete next[m.id];
        }
        return next;
      });
      openDeepGateForRerun(activeId, user.content, false);
      return;
    }
    await runSend(
      activeId,
      user.content,
      { regenerate: true },
      provider && model ? { provider, model } : undefined,
    );
  }

  // Resend a user message: re-run that turn FRESH. We remove everything that follows it
  // (the previous answer and its persisted progress feed) and stream a new reply in its
  // place — instead of appending a duplicate user message and leaving the stale "Thinking
  // Process" progress from the old turn visible above the new one.
  async function resendFrom(messageId: string) {
    if (!activeId || streaming) return;
    const idx = messages.findIndex((m) => m.id === messageId);
    if (idx < 0) return;
    const user = messages[idx];
    if (user.role !== "user") return;
    // Drop the old answer (and anything after) from the server and local transcript.
    const next = messages[idx + 1];
    if (next) {
      try {
        await api.deleteMessagesFrom(activeId, next.id);
      } catch {
        /* ignore — runSend's regenerate path also trims trailing assistant turns */
      }
      setMessages((prev) => {
        const i = prev.findIndex((m) => m.id === next.id);
        return i >= 0 ? prev.slice(0, i) : prev;
      });
    }
    pendingImagesRef.current = user.images ?? [];
    // Deep chats: re-open the agent-picker so the war room launches fresh with all
    // recommended agents, instead of silently re-running with an empty roster.
    if (activeChat?.thinking_level === "deep" && !(user.images?.length)) {
      setInvestigations((inv) => {
        const cleaned = { ...inv };
        for (let i = idx + 1; i < messages.length; i++) {
          const m = messages[i];
          if (m.role === "assistant" && cleaned[m.id]) delete cleaned[m.id];
        }
        return cleaned;
      });
      openDeepGateForRerun(activeId, user.content, false);
      return;
    }
    await runSend(activeId, user.content, { regenerate: true });
  }

  // Break out (fork) the current chat into a new thread that copies everything up to
  // and including the given message, then switch focus to it.
  const resendFromRef = useRef(resendFrom);
  resendFromRef.current = resendFrom;
  const handleResendMessage = useCallback((id: string) => {
    void resendFromRef.current(id);
  }, []);

  async function breakout(upToMessageId: string) {
    if (!activeId) return;
    try {
      const newChat = await api.breakoutChat(activeId, upToMessageId);
      qc.invalidateQueries({ queryKey: ["chats"] });
      navigate(`/c/${newChat.id}`);
    } catch (e) {
      console.error("Breakout failed", e);
    }
  }

  function handleRunOrQueueLead(messageId: string, item: SuggestionLeadItem) {
    if (!activeId) return;
    applyMessageSuggestionPatch(activeId, messageId, [{ id: item.id, status: "asked" }]);
    void send(item.text);
  }

  function handleRunLeadsTogether(messageId: string, items: SuggestionLeadItem[]) {
    if (!activeId || items.length === 0) return;
    applyMessageSuggestionPatch(
      activeId,
      messageId,
      items.map((it) => ({ id: it.id, status: "asked" as const })),
    );
    const combined =
      items.length === 1
        ? items[0].text
        : `Investigate the following ${items.length} follow-up leads together and synthesize correlated findings:\n` +
          items.map((it, idx) => `${idx + 1}. ${it.text}`).join("\n");
    void send(combined);
  }

  function handleRunTrayLeadsTogether(
    entries: Array<{ messageId: string; item: SuggestionLeadItem }>,
  ) {
    if (!activeId || entries.length === 0) return;
    const byMsg = new Map<string, SuggestionLeadItem[]>();
    for (const e of entries) {
      const arr = byMsg.get(e.messageId) ?? [];
      arr.push(e.item);
      byMsg.set(e.messageId, arr);
    }
    for (const [mid, list] of byMsg.entries()) {
      applyMessageSuggestionPatch(
        activeId,
        mid,
        list.map((it) => ({ id: it.id, status: "asked" as const })),
      );
    }
    const combined =
      `Investigate the following ${entries.length} follow-up leads together and synthesize correlated findings:\n` +
      entries.map((e, idx) => `${idx + 1}. ${e.item.text}`).join("\n");
    void send(combined);
  }

  function handleQueueMultipleLeads(messageId: string, items: SuggestionLeadItem[]) {
    if (!activeId || items.length === 0) return;
    applyMessageSuggestionPatch(
      activeId,
      messageId,
      items.map((it) => ({ id: it.id, status: "asked" as const })),
    );
    const isCurrentlyStreaming = Boolean(streamsRef.current.get(activeId)?.streaming);
    const toEnqueue = isCurrentlyStreaming ? items : items.slice(1);
    if (toEnqueue.length > 0) {
      const existing = queueFor(activeId);
      const slotsLeft = Math.max(0, MAX_QUEUED_MESSAGES_PER_CHAT - existing.length);
      const additions: QueuedUserMessage[] = toEnqueue.slice(0, slotsLeft).map((it) => ({
        id: crypto.randomUUID(),
        chatId: activeId,
        content: it.text,
        images: [],
        thinking: thinkingLevel,
        queuedAt: Date.now(),
      }));
      if (additions.length > 0) {
        replaceQueue(activeId, [...existing, ...additions]);
      }
    }
    if (!isCurrentlyStreaming) {
      void send(items[0].text);
    }
  }

  function handleEditLeadInComposer(text: string) {
    setInputSynced(text);
    requestAnimationFrame(() => {
      const el = composerRef.current;
      if (el) {
        el.focus();
        el.setSelectionRange(text.length, text.length);
      }
    });
  }

  function handleDismissLead(messageId: string, item: SuggestionLeadItem) {
    if (!activeId) return;
    applyMessageSuggestionPatch(activeId, messageId, [{ id: item.id, status: "dismissed" }]);
  }

  function handleScrollToMessage(userMessageId: string) {
    const container = scrollContainerRef.current;
    if (!container) return;
    const escaped = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(userMessageId) : userMessageId;
    const el = container.querySelector(`[data-message-id="${escaped}"]`);
    if (el instanceof HTMLElement) {
      el.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  async function handleBranchLead(messageId: string, item: SuggestionLeadItem) {
    if (!activeId) return;
    const parentChatId = activeId;
    setBranchingLeadIds((prev) => new Set(prev).add(item.id));
    try {
      const shortTitle = `Branch: ${item.text.length > 72 ? `${item.text.slice(0, 72)}…` : item.text}`;
      const newChat = await api.breakoutChat(parentChatId, messageId, shortTitle);
      applyMessageSuggestionPatch(parentChatId, messageId, [
        { id: item.id, status: "asked", child_chat_id: newChat.id },
      ]);
      void qc.invalidateQueries({ queryKey: ["chats"] });

      // Start investigating the branched lead in the background on `newChat.id`
      const controller = new AbortController();
      const userMsg: Message = {
        id: `local-${Date.now()}`,
        role: "user",
        content: item.text,
        created_at: new Date().toISOString(),
      };
      const bgStream: LiveStream = {
        streaming: true,
        started: false,
        streamText: "",
        steps: [],
        log: [{ kind: "info", text: "Investigating branched lead…", ts: Date.now(), pending: true }],
        startedAt: Date.now(),
        userMessage: userMsg,
        abort: controller,
      };
      streamsRef.current.set(newChat.id, bgStream);
      markStreaming(newChat.id, true);
      void consumeStream(newChat.id, bgStream, controller, (handlers, signal) =>
        streamMessage(
          newChat.id,
          item.text,
          handlers,
          {
            ...(activeTenant
              ? { connection_id: activeTenant.id, tenant_name: activeTenant.display_name }
              : {}),
            ...(activeSentinelWorkspace ? { workspace_id: activeSentinelWorkspace.id } : {}),
            agent_id: selectedAgentId ?? "",
          },
          signal,
        ),
      );
    } catch (e) {
      console.error("Branch lead failed", e);
    } finally {
      setBranchingLeadIds((prev) => {
        const next = new Set(prev);
        next.delete(item.id);
        return next;
      });
    }
  }

  // While viewing a streaming chat, ensure the optimistic user message is shown
  // even right after navigating back (before the server reload completes). Match by
  // id OR by trailing role+content so the server-persisted copy (which has a
  // different id) doesn't render as a duplicate of the optimistic one.
  // Also drop a trailing assistant message: while streaming it's the in-progress
  // (possibly partial) row the backend persists incrementally — the live pane
  // renders that, so showing the server copy too would duplicate it.
  let baseMessages = messages;
  if (live && baseMessages.length && baseMessages[baseMessages.length - 1].role === "assistant") {
    baseMessages = baseMessages.slice(0, -1);
  }
  const lastMsg = baseMessages[baseMessages.length - 1];
  const optimisticAlreadyShown =
    !!live &&
    (baseMessages.some((m) => m.id === live.userMessage.id) ||
      (lastMsg?.role === "user" && lastMsg.content === live.userMessage.content));
  // When reconnecting to an in-flight turn we don't have the original user content
  // (it's already persisted in `messages`), so we use an empty-content sentinel for
  // `live.userMessage`. Don't render that as a real bubble — it would look like an
  // empty blue message above the "Reconnecting…" status feed.
  const liveUserIsPlaceholder = !!live && !live.userMessage.content;
  const displayMessages =
    live && !optimisticAlreadyShown && !liveUserIsPlaceholder
      ? [...baseMessages, live.userMessage]
      : baseMessages;

  const askedPromptsMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const dm of baseMessages) {
      if (dm.role === "user" && dm.content.trim()) {
        const k = dm.content.trim().toLowerCase();
        if (!map.has(k)) map.set(k, dm.id);
      }
    }
    return map;
  }, [baseMessages]);

  const queuedPrompts = useMemo(
    () => queuedMessages.map((qm) => qm.content),
    [queuedMessages],
  );

  const lastAssistantMessage = useMemo(() => {
    for (let i = displayMessages.length - 1; i >= 0; i -= 1) {
      if (displayMessages[i].role === "assistant") return displayMessages[i];
    }
    return null;
  }, [displayMessages]);

  const hasAnyOpenSuggestions = useMemo(
    () =>
      displayMessages.some(
        (dm) =>
          dm.role === "assistant" &&
          Array.isArray(dm.suggestions) &&
          dm.suggestions.some((it) => it.status === "open" && !it.child_chat_id),
      ),
    [displayMessages],
  );

  const showWelcome =
    displayMessages.length === 0 && !streamText && !streaming && !pendingClarify && !pendingPropose && !pendingDeepAuth;

  // Pending cards can keep growing after their state commits (for example, the deep
  // agent roster arrives asynchronously or reflows while its side panel opens). Keep
  // following that layout growth only while the user remains pinned to the bottom.
  useEffect(() => {
    if (showWelcome) return;
    const content = messageContentRef.current;
    const container = scrollContainerRef.current;
    if (!content || !container) return;

    const observer = new ResizeObserver(() => {
      if (atBottomRef.current) container.scrollTop = container.scrollHeight;
    });
    observer.observe(content);
    return () => observer.disconnect();
  }, [showWelcome]);

  // Model picker reflects the ACTIVE CHAT's saved provider/model (each chat keeps its
  // own), falling back to the global active provider for a new/unsaved chat.
  // Provider and model MUST be resolved as a pair from the same source — never mix a
  // fallback provider with the chat's model (that produces a mismatched pair like
  // "GitHub Copilot · <an OpenRouter model>" and can get persisted via "Try again").
  const activeChat = chats.find((c) => c.id === activeId);
  useRecentItem(
    location.pathname.startsWith("/c/") && activeChat
      ? {
          kind: "chat",
          item_key: activeChat.id,
          title: activeChat.title || "Hunt Chat",
          subtitle: activeChat.thinking_level === "deep" ? "SOC War Room" : "Threat Hunt",
          route: `/c/${activeChat.id}`,
          connection_id: activeChat.connection_id,
          workload_id: null,
        }
      : null,
  );
  const chatHasModel = !!(activeChat?.provider && activeChat?.model);
  const pickerProvider = chatHasModel ? activeChat?.provider : activeLlm?.provider;
  const pickerModel = chatHasModel ? activeChat?.model : activeLlm?.model;

  const syncedChatRef = useRef<string | null | undefined>(undefined);
  useEffect(() => {
    const id = activeChat?.id ?? null;
    if (syncedChatRef.current === id) return;
    syncedChatRef.current = id;
    setThinkingLevel(activeChat?.thinking_level === "deep" ? "deep" : "normal");
    setSelectedAgentId(activeChat?.agent_id ?? null);
    setSelectedConnectionId(activeChat?.connection_id ?? activeChat?.workspace_id ?? null);
    setSelectedFolderWorkspaceId(activeChat?.folder_workspace_id ?? null);
    setPinnedWorkspaceFiles([]);
  }, [
    activeChat?.id,
    activeChat?.thinking_level,
    activeChat?.agent_id,
    activeChat?.connection_id,
    activeChat?.workspace_id,
    activeChat?.folder_workspace_id,
  ]);

  // Handoff from any SAW screen into Hunt Chat (saw.chatHandoff).
  useEffect(() => {
    let raw: string | null = null;
    try { raw = sessionStorage.getItem("saw.chatHandoff"); } catch { /* ignore */ }
    if (!raw) return;
    try { sessionStorage.removeItem("saw.chatHandoff"); } catch { /* ignore */ }
    let scope: {
      connectionId?: string;
      folderWorkspaceId?: string;
      prompt?: string;
      thinkingLevel?: "normal" | "deep";
      autoSend?: boolean;
    };
    try { scope = JSON.parse(raw); } catch { return; }
    syncedChatRef.current = activeChat?.id ?? null;
    if (scope.thinkingLevel) setThinkingLevel(scope.thinkingLevel);
    if (scope.connectionId) setSelectedConnectionId(scope.connectionId);
    if (scope.folderWorkspaceId) {
      setSelectedFolderWorkspaceId(scope.folderWorkspaceId);
      setWorkspaceDrawerOpen(true);
    }
    if (scope.prompt && scope.autoSend) {
      setPendingHandoffSend({ prompt: scope.prompt });
    } else if (scope.prompt) {
      setInputSynced(scope.prompt);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.key]);

  // Handoff from Live Campaign Watch or other screens directly into the KQL Workbench drawer.
  useEffect(() => {
    let raw: string | null = null;
    try { raw = sessionStorage.getItem("saw.kqlWorkbenchHandoff"); } catch { /* ignore */ }
    if (!raw) return;
    try { sessionStorage.removeItem("saw.kqlWorkbenchHandoff"); } catch { /* ignore */ }
    try {
      const parsed = JSON.parse(raw) as Partial<Omit<KqlWorkbenchLaunchState, "nonce">>;
      openKqlWorkbench(parsed);
    } catch {
      /* ignore */
    }
  }, [location.key, openKqlWorkbench]);

  useEffect(() => {
    if (!pendingHandoffSend) return;
    if (thinkingLevel !== "deep") return;
    const { prompt } = pendingHandoffSend;
    setPendingHandoffSend(null);
    void send(prompt);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingHandoffSend, thinkingLevel]);

  // Handoff from Entra ID Principal Investigation (saw.identityHandoff).
  useEffect(() => {
    let raw: string | null = null;
    try { raw = sessionStorage.getItem("saw.identityHandoff"); } catch { /* ignore */ }
    if (!raw) return;
    try { sessionStorage.removeItem("saw.identityHandoff"); } catch { /* ignore */ }
    let scope: { connectionId?: string; prompt?: string };
    try { scope = JSON.parse(raw); } catch { return; }
    syncedChatRef.current = activeChat?.id ?? null;
    if (scope.connectionId) setSelectedConnectionId(scope.connectionId);
    if (scope.prompt) setInputSynced(scope.prompt);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.key]);

  // Handoff into SOC War Room deep investigation (saw.warRoomHandoff).
  useEffect(() => {
    let raw: string | null = null;
    try { raw = sessionStorage.getItem("saw.warRoomHandoff"); } catch { /* ignore */ }
    if (!raw) return;
    try { sessionStorage.removeItem("saw.warRoomHandoff"); } catch { /* ignore */ }
    let scope: { connectionId?: string; prompt?: string };
    try { scope = JSON.parse(raw); } catch { return; }
    syncedChatRef.current = activeChat?.id ?? null;
    setThinkingLevel("deep");
    if (scope.connectionId) setSelectedConnectionId(scope.connectionId);
    if (scope.prompt) setInputSynced(scope.prompt);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.key]);

  // Surface the Deep Investigation side panel as soon as a new/empty chat is put into
  // deep mode (before any message streams a hypothesis tree). It shows an idle
  // placeholder; sending a message swaps it for the live run. The effect only auto-
  // opens on the empty state, so the panel's close button is respected thereafter.
  useEffect(() => {
    if (streaming) return;
    if (thinkingLevel === "deep" && messages.length === 0) {
      setOpenInvestigation((cur) => (cur == null ? "__deep_idle__" : cur));
    } else {
      setOpenInvestigation((cur) => (cur === "__deep_idle__" ? null : cur));
    }
  }, [thinkingLevel, messages.length, streaming]);

  // When the panel is pinned, auto-reopen it on switching to a chat that has a running
  // or completed deep investigation — so the user doesn't have to click the reopen pill
  // each time. Closing the panel un-pins it (handled in InvestigationPanel.onClose).
  const liveInvestigation = live?.investigation;
  const lastDeepMessage = [...displayMessages]
    .reverse()
    .find((m) => m.role === "assistant" && (investigations[m.id] || m.investigation));
  useEffect(() => {
    if (!investigationPinned) return;
    if (openInvestigation) return; // already open (incl. live/idle) — don't override
    const target = liveInvestigation ? "__live__" : lastDeepMessage?.id;
    if (target) setOpenInvestigation(target);
  }, [
    investigationPinned,
    openInvestigation,
    liveInvestigation,
    lastDeepMessage?.id,
    activeId,
  ]);

  // Launch a fresh chat with a custom agent pre-selected (from the sidebar quick-launch
  // menu, which navigates to "/?agent=<id>"). We open the new-chat welcome screen with
  // the agent picked, then wait for the user's first message. The agent param is then
  // stripped from the URL so a refresh doesn't re-trigger it.
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const drawerMode = params.get("drawer");
    const drawerKql = params.get("kql");
    const drawerWs = params.get("ws");
    const drawerCase = params.get("case_id");
    if (drawerMode === "kql" && drawerKql) {
      if (drawerCase) setDrawerCaseContextId(drawerCase);
      openKqlWorkbench({
        tab: "runner",
        kql: drawerKql,
        workspaceId: drawerWs || undefined,
      });
      navigate(location.pathname || "/chat", { replace: true });
      return;
    }
    const agentId = params.get("agent");
    if (!agentId) return;
    // Reset to a clean new chat and pin the chosen agent (guard the sync effect so it
    // doesn't immediately reset the picker back to "Default").
    syncedChatRef.current = null;
    setActive(null);
    suggestionsAbortRef.current?.abort();
    setMessages([]);
    setSuggestions([]);
    setSuggestionsLoading(false);
    setSuggestionsError("");
    setSelectedAgentId(agentId);
    navigate("/chat", { replace: true });
    setTimeout(() => composerRef.current?.focus(), 0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.search]);

  // Change the active chat's thinking level. First time deep is enabled, show the
  // one-time notice; persist to the chat when one exists.
  function changeThinking(level: "normal" | "deep") {
    if (level === "deep") {
      let confirmed = true;
      try {
        confirmed = localStorage.getItem(DEEP_CONFIRMED_KEY) === "1";
      } catch {
        /* ignore */
      }
      if (!confirmed) {
        setDeepNotice(true);
        return; // wait for the user to accept the notice
      }
    }
    setThinkingLevel(level);
    if (activeId) {
      void api.setChatThinking(activeId, level).catch(() => {});
      qc.setQueryData<Chat[]>(["chats"], (prev) =>
        prev?.map((c) => (c.id === activeId ? { ...c, thinking_level: level } : c)),
      );
    }
  }

  // Change the active chat's custom agent (null = default assistant). Persists to the
  // chat when one exists so it sticks for subsequent messages, like the model picker.
  function changeAgent(agentId: string | null) {
    setSelectedAgentId(agentId);
    if (activeId) {
      void api.setChatAgent(activeId, agentId).catch(() => {});
      qc.setQueryData<Chat[]>(["chats"], (prev) =>
        prev?.map((c) => (c.id === activeId ? { ...c, agent_id: agentId } : c)),
      );
    }
  }

  // The tenant (Azure connection) bound to the active chat — the chat's saved tenant,
  // else the default connection. Drives the composer tenant selector and turn scope.
  const activeTenant =
    tenants.find((t) => t.id === selectedConnectionId) ??
    tenants.find((t) => t.id === activeChat?.connection_id) ??
    tenants.find((t) => t.is_default) ??
    (tenants.length === 1 ? tenants[0] : undefined);

  // Sidebar: filter by search, then split into pinned / unpinned groups.
  const q = chatSearch.trim().toLowerCase();
  const { searchedChats, filteredChats, pinnedChats, recentChats } = useMemo(() => {
    const searched = q ? chats.filter((c) => c.title.toLowerCase().includes(q)) : chats;
    const filtered =
      chatFilter === "pinned"
        ? searched.filter((c) => c.pinned)
        : chatFilter === "incidents"
          ? searched.filter((c) => Boolean(c.case_id || c.incident_ref))
          : searched;
    return {
      searchedChats: searched,
      filteredChats: filtered,
      pinnedChats: filtered.filter((c) => c.pinned),
      recentChats: filtered.filter((c) => !c.pinned),
    };
  }, [chats, chatFilter, q]);
  void searchedChats; // exported for parity; consumed indirectly via filteredChats

  // Spinner source: local in-flight streams (this tab) ∪ server-reported active turns
  // (any tab/window). A short-lived local stream that just finished is excluded by the
  // server set on the next poll, so spinners don't get stuck.
  const serverActiveSet = new Set(serverActive?.active ?? []);
  const serverAwaitingSet = new Set(serverActive?.awaiting_input ?? []);

  const renderChatRow = (c: (typeof chats)[number]) => {
    const isStreaming = streamingIds.has(c.id) || serverActiveSet.has(c.id);
    const isAwaitingInput =
      Boolean(streamsRef.current.get(c.id)?.pendingQuestion) || serverAwaitingSet.has(c.id);
    return (
    <div
      key={c.id}
      className={`group relative mb-px flex items-center rounded-lg text-[13px] transition hover:bg-gray-200/60 ${
        c.id === activeId ? "bg-gray-200/80 text-gray-900" : "text-gray-700"
      }`}
    >
      {renamingId === c.id ? (
        <input
          autoFocus
          defaultValue={c.title}
          onBlur={(e) => void commitRename(c.id, e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void commitRename(c.id, e.currentTarget.value);
            if (e.key === "Escape") setRenamingId(null);
          }}
          className="m-1 w-full rounded-sm border px-2 py-1 text-[13px] focus:outline-hidden focus:ring-1 focus:ring-gray-300"
        />
      ) : (
        <>
          <button
            onClick={() => selectChat(c.id)}
            className="flex min-w-0 flex-1 items-center gap-2 px-2.5 py-1.5 text-left"
          >
            {c.thinking_level === "deep" && (
              <WarRoomIcon className="h-4 w-4 shrink-0" />
            )}
            {c.case_id && (
              <span className="shrink-0 text-[11px]" title="Linked to Incident Workspace">
                🗂️
              </span>
            )}
            {c.pinned && <PinIcon className="h-3 w-3 shrink-0 text-gray-400" />}
            <span className="truncate">{c.title}</span>
          </button>
          {isAwaitingInput ? (
            <span
              data-testid="chat-awaiting-input-badge"
              className="mr-1.5 inline-flex items-center gap-0.5 rounded-full bg-amber-100 px-1.5 py-0.5 text-[10px] font-bold text-amber-800 group-hover:hidden"
              title="Clarification needed — waiting for your answer"
            >
              ❓
            </span>
          ) : (
            isStreaming && (
              <span className="shrink-0 pr-2 group-hover:hidden" title="Working…">
                <Spinner className="h-3.5 w-3.5 text-brand" />
              </span>
            )
          )}
          <div className="hidden shrink-0 items-center gap-0.5 pr-1 group-hover:flex">
            <button
              onClick={() => void togglePin(c.id, !c.pinned)}
              title={c.pinned ? "Unpin" : "Pin"}
              className={`rounded p-1 hover:bg-gray-300/70 ${
                c.pinned ? "text-gray-600" : "text-gray-400 hover:text-gray-700"
              }`}
            >
              <PinIcon className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => setRenamingId(c.id)}
              title="Rename"
              className="rounded-sm p-1 text-gray-400 hover:bg-gray-300/70 hover:text-gray-700"
            >
              <PencilIcon className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => void deleteOneChat(c.id)}
              title="Delete"
              className="rounded-sm p-1 text-gray-400 hover:bg-red-100 hover:text-red-600"
            >
              <TrashIcon className="h-3.5 w-3.5" />
            </button>
          </div>
        </>
      )}
    </div>
    );
  };

  const visibleOperationsNav = OPERATIONS_NAV.filter((item) => !item.permission || has(item.permission));
  const visibleProactiveNav = filterPermissionedGroups(PROACTIVE_NAV, me);
  const visibleAdminNav = filterPermissionedGroups(ADMIN_NAV, me);
  const visibleAutomationNav = AUTOMATIONS_NAV.filter((item) => has(item.permission));
  const routeAllowed = canAccess(me, routeRequirement(location.pathname));
  const automationWrite = automationWritePermission(automationsSection);
  const automationReadOnly = !!automationWrite && !has(automationWrite);

  const [readerFocus, setReaderFocus] = useState<boolean>(() => {
    try {
      return localStorage.getItem(READER_FOCUS_KEY) !== "false";
    } catch {
      return true;
    }
  });
  const toggleReaderFocus = useCallback(() => {
    setReaderFocus((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(READER_FOCUS_KEY, String(next));
      } catch {
        /* ignore */
      }
      return next;
    });
  }, []);

  const execConfig: ExecConfig = {
    enabled: has("hunt.kql") && !!appSettings?.settings.command_execution_enabled,
    allowlist: appSettings?.settings.command_allowlist ?? ["az"],
    chatId: activeId,
    caseId: activeChat?.case_id ?? drawerCaseContextId,
    readerFocus,
    openEditor: (command, mode) => {
      if (mode === "kql") {
        openKqlWorkbench({ tab: "runner", kql: command });
      } else {
        setEditorState({ command, mode });
      }
    },
    openMermaidEditor: (code) => setMermaidEdit(code),
    openIncidentHubModal: has("cases.write") ? (st) => setIncidentHubModal(st) : undefined,
    openWorkspacePath:
      selectedFolderWorkspaceId ?? activeChat?.folder_workspace_id
        ? (relPath) => {
            setFocusWorkspaceFile({ path: relPath });
            setWorkspaceDrawerOpen(true);
          }
        : undefined,
  };

  const inHuntChat =
    routeAllowed &&
    !inAutomations &&
    !inAdmin &&
    !inDashboard &&
    !inWarRoom &&
    !inLiveWatch &&
    !inCohortAudit &&
    !inIncidents &&
    !inGraph &&
    !inCases &&
    !inFolderWorkspaces &&
    !inEvidence &&
    !inApprovals &&
    !inProactive &&
    !inInsights &&
    !inCoverage &&
    !inRuleStudio &&
    !inPortalWorkbooks &&
    !inFinOps &&
    !inConnectorHealth &&
    !inRuleTuning &&
    !inUeba &&
    !inSentinelOps &&
    !inEntra &&
    !inNotifications;

  const activeSentinelWorkspace =
    sentinelWorkspaces.find((w) => w.id === selectedConnectionId) ??
    sentinelWorkspaces.find((w) => w.id === activeChat?.workspace_id) ??
    sentinelWorkspaces.find((w) => w.id === activeChat?.connection_id) ??
    sentinelWorkspaces.find((w) => w.is_default) ??
    sentinelWorkspaces[0];

  return (
    <ExecContext.Provider value={execConfig}>
    <div className="relative flex h-full">
      {narrowViewport && mobileRailOpen && (
        <button
          type="button"
          aria-label="Close sidebar"
          onClick={() => setMobileRailOpen(false)}
          className="absolute inset-0 z-30 bg-gray-900/25"
        />
      )}
      {/* Sidebar */}
      <aside
        className={`${narrowViewport && mobileRailOpen ? "absolute inset-y-0 left-0 shadow-xl" : "relative"} z-40 flex shrink-0 flex-col overflow-visible border-r border-gray-200 bg-gray-50 transition-[width] duration-200 ${
          railCollapsed ? "w-14" : "w-64"
        }`}
      >
        {/* Header: app label + collapse toggle */}
        <div className="flex items-center justify-between px-2 py-2">
          {!railCollapsed && (
            <span className="pl-1.5 text-sm font-semibold text-gray-800">SOC Workbench</span>
          )}
          <div className="ml-auto flex items-center gap-1">
            {has("notifications.read") && <NotificationBell collapsed={railCollapsed} />}
            <button
              onClick={toggleRail}
              title={railCollapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="rounded-lg p-1.5 text-gray-500 transition hover:bg-gray-200/60 hover:text-gray-700"
            >
              <PanelLeftIcon className="h-[18px] w-[18px]" collapsed={railCollapsed} />
            </button>
          </div>
        </div>

        {/* New Hunt Chat */}
        {canChat && <button
          onClick={startNewChat}
          title="New Hunt Chat"
          className={`mx-2 mb-0.5 flex items-center rounded-lg text-sm text-gray-700 transition hover:bg-gray-200/60 ${
            railCollapsed ? "justify-center p-2" : "gap-2.5 px-2.5 py-2"
          }`}
        >
          <ComposeIcon className="h-[18px] w-[18px] shrink-0 text-gray-500" />
          {!railCollapsed && <span>New Hunt Chat</span>}
        </button>}

        {canChat && railCollapsed && (
          <button
            onClick={toggleRail}
            title="Search hunts"
            className="mx-2 mb-1 flex items-center justify-center rounded-lg p-2 text-gray-500 transition hover:bg-gray-200/60 hover:text-gray-700"
          >
            <SearchIcon className="h-[18px] w-[18px]" />
          </button>
        )}

        <div
          className={
            railCollapsed
              ? "flex min-h-0 flex-1 flex-col overflow-y-auto"
              : "max-h-[46vh] shrink-0 overflow-y-auto border-b border-gray-200/80 pb-1.5"
          }
        >
        {/* Operations Cluster */}
        {visibleOperationsNav.length > 0 && (() => {
          const opActive: Record<string, boolean> = {
            dashboard: inDashboard,
            warroom: inWarRoom,
            "live-watch": inLiveWatch,
            "cohort-audit": inCohortAudit,
            incidents: inIncidents,
            graph: inGraph,
            cases: inCases,
            "folder-workspaces": inFolderWorkspaces,
            evidence: inEvidence,
            approvals: inApprovals,
          };
          return railCollapsed ? (
            <div className="space-y-0.5">
              {visibleOperationsNav.map((op) => (
                <Link
                  key={op.id}
                  to={op.to}
                  title={
                    op.id === "approvals" && pendingSoarCount > 0
                      ? `${op.label} (${pendingSoarCount} pending)`
                      : op.label
                  }
                  className={`relative mx-2 flex items-center justify-center rounded-lg p-2 text-sm transition ${
                    opActive[op.id]
                      ? "bg-gray-200 text-gray-900"
                      : "text-gray-500 hover:bg-gray-200/60 hover:text-gray-700"
                  }`}
                >
                  {op.id === "dashboard" ? (
                    <DashboardIcon className="h-[18px] w-[18px]" />
                  ) : op.id === "warroom" ? (
                    <WarRoomIcon className="h-[18px] w-[18px]" />
                  ) : op.id === "graph" ? (
                    <GraphIcon className="h-[18px] w-[18px]" />
                  ) : (
                    <span className="text-sm leading-none">{op.icon}</span>
                  )}
                  {op.id === "approvals" && pendingSoarCount > 0 && (
                    <span className="absolute right-0.5 top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-amber-500 px-1 text-[9px] font-bold leading-none text-white">
                      {pendingSoarCount > 99 ? "99+" : pendingSoarCount}
                    </span>
                  )}
                </Link>
              ))}
            </div>
          ) : (
            <div className="mb-1 px-2">
              <button
                type="button"
                onClick={() => setOperationsOpen((v) => !v)}
                className="flex w-full items-center justify-between rounded-md px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wide text-gray-500 transition hover:bg-gray-200/50 hover:text-gray-700"
              >
                <span>Operations</span>
                <ChevronRightIcon
                  className={`h-3.5 w-3.5 text-gray-400 transition-transform ${
                    operationsOpen ? "rotate-90" : ""
                  }`}
                />
              </button>
              {operationsOpen && (
                <div className="mt-0.5 space-y-0.5">
                  {visibleOperationsNav.map((op) => (
                    <Link
                      key={op.id}
                      to={op.to}
                      className={`flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-[13px] transition ${
                        opActive[op.id]
                          ? "bg-gray-200 font-medium text-gray-900"
                          : "text-gray-700 hover:bg-gray-200/60"
                      }`}
                    >
                      <span className="w-4 text-center text-xs">{op.icon}</span>
                      <span className="truncate">{op.label}</span>
                      {op.id === "approvals" && pendingSoarCount > 0 && (
                        <span
                          className="ml-auto rounded-full bg-amber-500 px-1.5 py-0.5 text-[10px] font-bold leading-none text-white"
                          title={`${pendingSoarCount} pending SOAR approval(s)`}
                        >
                          {pendingSoarCount}
                        </span>
                      )}
                    </Link>
                  ))}
                </div>
              )}
            </div>
          );
        })()}

        {/* Proactive SOC Cluster */}
        {visibleProactiveNav.length > 0 && (() => {
          const PROACTIVE_ICONS: Record<string, typeof ProactiveIcon> = {
            insights: SparkleIcon,
            coverage: CoverageIcon,
            "rule-studio": PencilIcon,
            "portal-workbooks": AssessmentIcon,
            "rule-tuning": SettingsIcon,
            ueba: CoverageIcon,
            "sentinel-ops": AssessmentIcon,
            finops: StatsIcon,
            "connector-health": MonitorIcon,
            entra: IdentityIcon,
          };
          const activeById: Record<string, boolean> = {
            insights: inInsights,
            coverage: inCoverage,
            "rule-studio": inRuleStudio,
            "portal-workbooks": inPortalWorkbooks,
            finops: inFinOps,
            "connector-health": inConnectorHealth,
            "rule-tuning": inRuleTuning,
            ueba: inUeba,
            "sentinel-ops": inSentinelOps,
            entra: inEntra,
          };
          const anyActive = inAnyProactive;
          return railCollapsed ? (
            <Link
              to="/proactive"
              title="Proactive SOC"
              className={`mx-2 mb-1 flex items-center justify-center rounded-lg p-2 transition ${
                anyActive
                  ? "bg-gray-200 text-gray-900"
                  : "text-gray-500 hover:bg-gray-200/60 hover:text-gray-700"
              }`}
            >
              <ProactiveIcon className="h-[18px] w-[18px]" />
            </Link>
          ) : (
            <div className="mb-1 px-2">
              <div className="flex items-center">
                <Link
                  to="/proactive"
                  onClick={(e) => {
                    if (proactiveOpen) {
                      e.preventDefault();
                      setProactiveOpen(false);
                    } else {
                      setProactiveOpen(true);
                    }
                  }}
                  className={`flex flex-1 items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition ${
                    anyActive ? "bg-gray-200 font-medium text-gray-900" : "text-gray-700 hover:bg-gray-200/60"
                  }`}
                >
                  <ProactiveIcon className="h-[18px] w-[18px] shrink-0 text-gray-500" />
                  <span>Proactive SOC</span>
                </Link>
                <button
                  onClick={() => setProactiveOpen((v) => !v)}
                  title={proactiveOpen ? "Collapse" : "Expand"}
                  className="ml-1 rounded-sm p-1 text-gray-400 transition hover:bg-gray-200/60 hover:text-gray-700"
                >
                  <ChevronRightIcon className={`h-4 w-4 transition-transform ${proactiveOpen ? "rotate-90" : ""}`} />
                </button>
              </div>
              {proactiveOpen && (
                <div className="mt-0.5 space-y-0.5 pl-3.5">
                  {visibleProactiveNav.map((n) => {
                    const Icon = PROACTIVE_ICONS[n.id];
                    const active = activeById[n.id];
                    return (
                      <div key={n.id}>
                        {n.group && (
                          <div className="px-2.5 pb-0.5 pt-2 text-[10px] font-semibold uppercase tracking-wide text-gray-600">
                            {n.group}
                          </div>
                        )}
                        <Link
                          to={n.to}
                          className={`flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-[13px] transition ${
                            active
                              ? "bg-gray-200 font-medium text-gray-900"
                              : "text-gray-600 hover:bg-gray-200/60"
                          }`}
                        >
                          {Icon ? (
                            <Icon className="h-[15px] w-[15px] shrink-0 text-gray-500" />
                          ) : (
                            <span className="text-xs">{n.icon}</span>
                          )}
                          <span>{n.label}</span>
                        </Link>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })()}

        {/* Automations Cluster */}
        {visibleAutomationNav.length > 0 &&
          (railCollapsed ? (
            <Link
              to="/automations"
              title="Automations"
              className={`mx-2 mb-1 flex items-center justify-center rounded-lg p-2 transition ${
                inAutomations
                  ? "bg-gray-200 text-gray-900"
                  : "text-gray-500 hover:bg-gray-200/60 hover:text-gray-700"
              }`}
            >
              <BoltIcon className="h-[18px] w-[18px]" />
            </Link>
          ) : (
            <div className="mb-1 px-2">
              <div className="flex items-center">
                <Link
                  to="/automations"
                  className={`flex flex-1 items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition ${
                    inAutomations
                      ? "bg-gray-200 font-medium text-gray-900"
                      : "text-gray-700 hover:bg-gray-200/60"
                  }`}
                >
                  <BoltIcon className="h-[18px] w-[18px] shrink-0 text-gray-500" />
                  <span>Automations</span>
                </Link>
                <button
                  onClick={() => setAutomationsOpen((v) => !v)}
                  title={automationsOpen ? "Collapse" : "Expand"}
                  className="ml-1 rounded-sm p-1 text-gray-400 transition hover:bg-gray-200/60 hover:text-gray-700"
                >
                  <ChevronRightIcon
                    className={`h-4 w-4 transition-transform ${
                      automationsOpen ? "rotate-90" : ""
                    }`}
                  />
                </button>
              </div>
              {automationsOpen && (
                <div className="mt-0.5 space-y-0.5 pl-3.5">
                  {visibleAutomationNav.map((n) => {
                    const active = inAutomations && automationsSection === n.id;
                    return (
                      <Link
                        key={n.id}
                        to={`/automations/${n.id}`}
                        className={`flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-[13px] transition ${
                          active
                            ? "bg-gray-200 font-medium text-gray-900"
                            : "text-gray-600 hover:bg-gray-200/60"
                        }`}
                      >
                        <span className="text-xs">{n.icon}</span>
                        {n.label}
                      </Link>
                    );
                  })}
                </div>
              )}
            </div>
          ))}

        {/* Settings Cluster */}
        {visibleAdminNav.length > 0 &&
          (railCollapsed ? (
            <Link
              to="/admin"
              title="Settings"
              className={`mx-2 mb-1 flex items-center justify-center rounded-lg p-2 transition ${
                inAdmin
                  ? "bg-gray-200 text-gray-900"
                  : "text-gray-500 hover:bg-gray-200/60 hover:text-gray-700"
              }`}
            >
              <SettingsIcon className="h-[18px] w-[18px]" />
            </Link>
          ) : (
            <div className="mb-1 px-2">
              <div className="flex items-center">
                <Link
                  to="/admin"
                  onClick={(e) => { if (adminOpen) { e.preventDefault(); setAdminOpen(false); } }}
                  className={`flex flex-1 items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition ${
                    inAdmin
                      ? "bg-gray-200 font-medium text-gray-900"
                      : "text-gray-700 hover:bg-gray-200/60"
                  }`}
                >
                  <SettingsIcon className="h-[18px] w-[18px] shrink-0 text-gray-500" />
                  <span>Settings</span>
                </Link>
                <button
                  onClick={() => setAdminOpen((v) => !v)}
                  title={adminOpen ? "Collapse" : "Expand"}
                  className="ml-1 rounded-sm p-1 text-gray-400 transition hover:bg-gray-200/60 hover:text-gray-700"
                >
                  <ChevronRightIcon
                    className={`h-4 w-4 transition-transform ${
                      adminOpen ? "rotate-90" : ""
                    }`}
                  />
                </button>
              </div>
              {adminOpen && (
                <div className="mt-0.5 space-y-0.5 pl-3.5">
                  {visibleAdminNav.map((n) => {
                    const active =
                      inAdmin &&
                      (adminSection === n.id ||
                        (n.id === "access" && ACCESS_SUB_IDS.has(adminSection)));
                    return (
                      <div key={n.id}>
                        {n.group && (
                          <div className="px-2.5 pb-0.5 pt-2 text-[10px] font-semibold uppercase tracking-wide text-gray-600">
                            {n.group}
                          </div>
                        )}
                        <Link
                          to={`/admin/${n.id}`}
                          className={`flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-[13px] transition ${
                            active
                              ? "bg-gray-200 font-medium text-gray-900"
                              : "text-gray-600 hover:bg-gray-200/60"
                          }`}
                        >
                          <span className="text-xs">{n.icon}</span>
                          {n.label}
                        </Link>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          ))}

        {railCollapsed && <div className="flex-1" />}
        </div>

        {/* Dedicated scrollable Recent Hunts pane — always stays visible above the fold */}
        {canChat && !railCollapsed && (
          <div className="flex min-h-36 flex-1 flex-col overflow-hidden pt-2">
            <div className="relative mx-2 mb-1.5 shrink-0">
              <span className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-gray-400">
                <SearchIcon className="h-3.5 w-3.5" />
              </span>
              <input
                value={chatSearch}
                onChange={(e) => setChatSearch(e.target.value)}
                placeholder="Search chats…"
                aria-label="Search hunt chats"
                className="w-full rounded-lg border border-gray-200 bg-white py-1.5 pl-8 pr-7 text-xs text-gray-700 placeholder:text-gray-500 focus:border-gray-300 focus:outline-hidden focus:ring-0"
              />
              {chatSearch && (
                <button
                  onClick={() => setChatSearch("")}
                  title="Clear search"
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-gray-400 hover:text-gray-600"
                >
                  ×
                </button>
              )}
            </div>

            <div className="mb-1 flex shrink-0 items-center justify-between gap-1 px-2">
              <div className="flex gap-1">
                {(["all", "pinned", "incidents"] as const).map((f) => (
                  <button
                    key={f}
                    onClick={() => setChatFilter(f)}
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium capitalize transition ${
                      chatFilter === f
                        ? "bg-gray-200 text-gray-800"
                        : "text-gray-500 hover:bg-gray-100"
                    }`}
                  >
                    {f === "all" ? "All" : f === "pinned" ? "Pinned" : "Incidents"}
                  </button>
                ))}
              </div>
              {recentChats.length > 0 && (
                <button
                  type="button"
                  title="Move unpinned hunt threads to Trash (pinned threads are kept)"
                  onClick={async () => {
                    if (
                      !window.confirm(
                        "Move all unpinned chats to Trash? Pinned chats are kept. You can restore them from Trash.",
                      )
                    )
                      return;
                    await api.deleteAllChats();
                    startNewChat();
                    qc.invalidateQueries({ queryKey: ["chats"] });
                    qc.invalidateQueries({ queryKey: ["trashChats"] });
                  }}
                  className="rounded px-1.5 py-0.5 text-[10px] font-medium text-gray-400 transition hover:bg-red-50 hover:text-red-600"
                >
                  Clear
                </button>
              )}
            </div>

            <nav aria-label="Recent hunt chats" className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
              {filteredChats.length === 0 && (
                <div className="px-3 py-4 text-center text-xs text-gray-600">
                  {q
                    ? "No threads match your search."
                    : chatFilter === "pinned"
                      ? "No pinned threads."
                      : chatFilter === "incidents"
                        ? "No incident-linked threads yet."
                        : "No threads yet."}
                </div>
              )}
              {pinnedChats.length > 0 && (
                <>
                  <div className="px-2.5 pb-1 pt-1.5 text-[11px] font-medium text-gray-600">
                    Favorites
                  </div>
                  {pinnedChats.map(renderChatRow)}
                </>
              )}
              {recentChats.length > 0 && (
                <>
                  <div className="px-2.5 pb-1 pt-2 text-[11px] font-medium text-gray-600">
                    {q ? "Results" : "Recents"}
                  </div>
                  {recentChats.map(renderChatRow)}
                </>
              )}
            </nav>
          </div>
        )}

        {/* Footer: Trash */}
        {canChat && <div className="mt-auto border-t border-gray-200">
          <button
            onClick={() => setTrashOpen(true)}
            title="Trash"
            className={`flex w-full items-center text-[13px] text-gray-500 transition hover:bg-gray-200/60 hover:text-gray-800 ${
              railCollapsed ? "justify-center p-2.5" : "gap-2.5 px-3 py-2"
            }`}
          >
            <TrashIcon className="h-[18px] w-[18px] shrink-0" />
            {!railCollapsed && <span>Trash</span>}
          </button>
        </div>}
      </aside>

      {/* Trash overlay: lists soft-deleted chats with restore / permanent-delete. */}
      {canChat && trashOpen && (
        <TrashPanel
          chats={trashedChats}
          onClose={() => setTrashOpen(false)}
          onRestore={(id) => void restoreTrashedChat(id)}
          onPurge={(id) => void purgeTrashedChat(id)}
          onEmpty={() => void emptyTrash()}
        />
      )}

      {/* Main */}
      {!routeAllowed ? (
        <AccessDeniedPanel />
      ) : inAutomations ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          {automationReadOnly && <ReadOnlyBanner />}
          <PanelErrorBoundary name="Automations">
            <Suspense fallback={<PanelLoading />}>
              <fieldset disabled={automationReadOnly} className="contents">
                <AutomationsPanel section={automationsSection} />
              </fieldset>
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inAdmin ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Settings">
            <Suspense fallback={<PanelLoading />}>
              <AdminPanel section={adminSection} />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inDashboard ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="SOC Dashboard">
            <Suspense fallback={<PanelLoading />}>
              <DashboardPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inWarRoom ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="SOC War Room">
            <Suspense fallback={<PanelLoading />}>
              <WarRoomPanel runId={warRoomRunId} />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inLiveWatch ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Live Campaign Watch">
            <Suspense fallback={<PanelLoading />}>
              <LiveWatchPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inCohortAudit ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Cohort Blast-Radius">
            <Suspense fallback={<PanelLoading />}>
              <CohortAssessmentPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inIncidents ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Incidents Queue">
            <Suspense fallback={<PanelLoading />}>
              <IncidentsPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inGraph ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Attack Graph">
            <Suspense fallback={<PanelLoading />}>
              <GraphPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inCases ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Case Files">
            <Suspense fallback={<PanelLoading />}>
              <CasesPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inFolderWorkspaces ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Folder Workspaces">
            <Suspense fallback={<PanelLoading />}>
              <FolderWorkspacesPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inEvidence ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Evidence Locker">
            <Suspense fallback={<PanelLoading />}>
              <EvidenceLockerPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inApprovals ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="SOAR Approvals">
            <Suspense fallback={<PanelLoading />}>
              <ResponseApprovalsPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inProactive ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Proactive SOC">
            <Suspense fallback={<PanelLoading />}>
              <ProactiveSocOverviewPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inInsights ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="SOC Insight Packs">
            <Suspense fallback={<PanelLoading />}>
              <InsightPacksPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inCoverage ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="MITRE Coverage">
            <Suspense fallback={<PanelLoading />}>
              <MitreCoveragePanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inRuleStudio ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="AI KQL Rule Studio">
            <Suspense fallback={<PanelLoading />}>
              <RuleStudioPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inPortalWorkbooks ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Sentinel Portal Workbooks">
            <Suspense fallback={<PanelLoading />}>
              <PortalWorkbookStudioPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inFinOps ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Sentinel FinOps">
            <Suspense fallback={<PanelLoading />}>
              <SentinelFinOpsPanel tab={finOpsTab} />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inConnectorHealth ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Connector Health">
            <Suspense fallback={<PanelLoading />}>
              <ConnectorHealthPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inRuleTuning ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Rule Tuner">
            <Suspense fallback={<PanelLoading />}>
              <RuleTuningPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inUeba ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="UEBA & Threat Intel Hub">
            <Suspense fallback={<PanelLoading />}>
              <UebaThreatIntelPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inSentinelOps ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Sentinel Operations Hub">
            <Suspense fallback={<PanelLoading />}>
              <SentinelOpsHubPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inEntra ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Entra ID">
            <Suspense fallback={<PanelLoading />}>
              <EntraPanel tab={entraTab} />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : inNotifications ? (
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <PanelErrorBoundary name="Notifications">
            <Suspense fallback={<PanelLoading />}>
              <NotificationsPanel />
            </Suspense>
          </PanelErrorBoundary>
        </main>
      ) : (
      <main className="flex min-w-0 flex-1 flex-col">
        {/* Hunt Chat Header Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-200 bg-white px-3 py-2 sm:px-5">
          <div className="flex min-w-0 items-center gap-2">
            <span className="truncate text-xs font-semibold text-gray-800">
              {activeChat?.title || "Threat Hunt Session"}
            </span>
            {activeSentinelWorkspace && (
              <span
                className="hidden items-center gap-1 rounded-full border border-gray-200 bg-gray-50 px-2 py-0.5 text-[11px] text-gray-600 sm:inline-flex"
                title={`Sentinel Workspace: ${activeSentinelWorkspace.workspace_name}`}
              >
                <span aria-hidden>{activeSentinelWorkspace.is_demo ? "🎬" : "🏢"}</span>
                <span className="max-w-[180px] truncate">{activeSentinelWorkspace.display_name}</span>
              </span>
            )}
            {thinkingLevel === "deep" && (
              <span className="hidden items-center gap-1 rounded-full border border-brand/30 bg-brand/5 px-2 py-0.5 text-[10px] font-semibold text-brand md:inline-flex">
                🕵️ War Room Mode
              </span>
            )}
            {activeChat?.case_id ? (
              <span className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-800">
                <Link
                  to={`/cases/${activeChat.case_id}`}
                  className="hover:underline"
                  title="Open linked Incident Workspace"
                >
                  🗂️ {activeChat.incident_ref || `Incident ${activeChat.case_id.slice(0, 8)}`}
                </Link>
                {has("cases.write") && (
                  <button
                    type="button"
                    onClick={() =>
                      setIncidentHubModal({
                        mode: "attach_chat",
                        chatId: activeChat.id,
                        chatTitle: activeChat.title,
                        currentCaseId: activeChat.case_id,
                        workspaceId: activeSentinelWorkspace?.id,
                      })
                    }
                    className="ml-0.5 rounded px-1 text-[10px] text-indigo-600 hover:bg-indigo-200/60"
                    title="Switch or detach Incident Workspace"
                  >
                    ✎
                  </button>
                )}
              </span>
            ) : (
              activeChat &&
              has("cases.write") && (
                <button
                  type="button"
                  onClick={() =>
                    setIncidentHubModal({
                      mode: "attach_chat",
                      chatId: activeChat.id,
                      chatTitle: activeChat.title,
                      workspaceId: activeSentinelWorkspace?.id,
                    })
                  }
                  className="inline-flex items-center gap-1 rounded-full border border-dashed border-gray-300 bg-gray-50 px-2.5 py-0.5 text-[11px] font-medium text-gray-600 transition hover:border-indigo-300 hover:bg-indigo-50 hover:text-indigo-700"
                  title="Attach this Hunt Chat to an Incident Workspace or create a new Incident from this chat"
                >
                  <span>🗂️</span>
                  <span>+ Incident</span>
                </button>
              )
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <Suspense fallback={null}>
              <FolderWorkspaceHeaderControl
                activeChatId={activeId}
                activeWorkspaceId={selectedFolderWorkspaceId ?? activeChat?.folder_workspace_id ?? null}
                drawerOpen={workspaceDrawerOpen}
                onSelectWorkspace={(wsId) => {
                  setSelectedFolderWorkspaceId(wsId);
                  if (!wsId) setWorkspaceDrawerOpen(false);
                }}
                onToggleDrawer={() => setWorkspaceDrawerOpen((v) => !v)}
                defaultSentinelWorkspaceId={activeSentinelWorkspace?.id}
              />
            </Suspense>
            <button
              type="button"
              data-reader-focus-toggle="true"
              onClick={toggleReaderFocus}
              aria-pressed={readerFocus}
              title={
                readerFocus
                  ? "Focus View is ON: inline KQL & query blocks are collapsed so you can read the final findings. Click to expand all queries."
                  : "Focus View is OFF: all inline KQL & code blocks are expanded. Click to collapse queries."
              }
              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-xs font-semibold transition ${
                readerFocus
                  ? "border-emerald-300 bg-emerald-50 text-emerald-800 hover:bg-emerald-100"
                  : "border-gray-200 bg-gray-50 text-gray-600 hover:bg-gray-100"
              }`}
            >
              <span aria-hidden>{readerFocus ? "📖" : "⚡"}</span>
              <span>{readerFocus ? "Focus View" : "All Queries"}</span>
            </button>
            {has("warroom.run") && (
              <Link
                to="/warroom"
                className="hidden items-center gap-1 rounded-lg border border-violet-300 bg-violet-50 px-2.5 py-1 text-xs font-semibold text-violet-700 transition hover:bg-violet-100 sm:inline-flex"
                title="Open 6-Agent SOC War Room Workbench"
              >
                <span aria-hidden>🕵️</span>
                <span>SOC War Room</span>
              </Link>
            )}
            <button
              type="button"
              onClick={() => setKqlWorkbenchOpen((open) => !open)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-semibold transition ${
                kqlWorkbenchOpen
                  ? "border-brand bg-brand text-white shadow-2xs"
                  : "border-brand/30 bg-brand/5 text-brand hover:bg-brand/10"
              }`}
              title="Toggle Split-Pane KQL Runner, Multi-Table IOC Sweeper & Workspace Schema Browser"
            >
              <span aria-hidden>⚡</span>
              <span>KQL &amp; IOC Workbench</span>
            </button>
          </div>
        </div>

        <div ref={scrollContainerRef} onScroll={handleMessagesScroll} className="flex-1 overflow-y-auto px-6 py-4">
          <div
            ref={messageContentRef}
            className={`mx-auto space-y-4 ${
              showWelcome
                ? "max-w-3xl"
                : "max-w-5xl xl:max-w-6xl 2xl:max-w-(--breakpoint-2xl)"
            }`}
          >
            {showWelcome && (
              <div className="mx-auto mt-8 w-full max-w-3xl">
                <div className="mb-4 text-center text-2xl font-semibold text-gray-800">
                  What threat are we hunting?
                </div>

                {/* SOC Starter Prompt Chips */}
                <div className="mb-5 flex flex-wrap justify-center gap-2">
                  {(activeSentinelWorkspace?.is_demo
                    ? DEMO_SOC_STARTER_CHIPS
                    : LIVE_SOC_STARTER_CHIPS
                  ).map((chip) => (
                    <button
                      key={chip.label}
                      type="button"
                      onClick={() => fillComposer(chip.prompt)}
                      className="inline-flex items-center gap-1.5 rounded-full border border-brand/25 bg-white px-3 py-1.5 text-left text-xs font-medium text-gray-700 shadow-2xs transition hover:border-brand hover:bg-brand/5 hover:text-brand"
                    >
                      <span aria-hidden>{chip.icon}</span>
                      <span>{chip.label}</span>
                    </button>
                  ))}
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {/* Quick SOC hunts */}
                  <div className="rounded-xl border border-gray-200 bg-white p-2 shadow-xs">
                    <div className="px-1.5 pb-1 pt-0.5 text-[11px] font-semibold uppercase tracking-wide text-gray-400">
                      Quick SOC hunts
                    </div>
                    <div className="max-h-[60vh] overflow-y-auto pr-1">
                      {STARTER_CATEGORIES.map((cat) => (
                        <StarterCategory
                          key={cat.title}
                          category={cat}
                          onPick={(prompt) => fillComposer(prompt)}
                        />
                      ))}
                    </div>
                  </div>

                  {/* Browse by ATT&CK tactic & domain */}
                  <div className="rounded-xl border border-gray-200 bg-white p-2 shadow-xs">
                    <div className="flex items-center justify-between px-1.5 pb-1 pt-0.5 text-[11px] font-semibold uppercase tracking-wide text-gray-400">
                      <span>Browse by ATT&amp;CK tactic &amp; domain</span>
                      <span className="font-normal normal-case text-gray-300">
                        # = sub-items
                      </span>
                    </div>
                    <div className="max-h-[60vh] overflow-y-auto pr-1">
                      {SORTED_PROBLEM_TREE.map((node) => (
                        <TreeNode
                          key={node.label}
                          node={node}
                          depth={0}
                          trail={[]}
                          onPick={(prompt) => fillComposer(prompt)}
                        />
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {displayMessages.map((m, idx) => {
              const isLastAssistant =
                m.role === "assistant" && idx === displayMessages.length - 1;
              return m.role === "assistant" ? (
                <div key={m.id} className="space-y-2">
                  {(() => {
                    // Prefer the full persisted progress feed (detailed lines shown
                    // live); fall back to the condensed reasoning+tool step list.
                    const plog = progressLogs[m.id];
                    const act = (m.activity as Step[] | undefined) ?? activities[m.id];
                    if (plog && plog.length > 0) {
                      return (
                        <ProgressPane
                          log={plog}
                          level={progressLevel}
                          steps={act}
                          workspaces={sentinelWorkspaces}
                          defaultWorkspaceId={activeSentinelWorkspace?.id}
                          onInspectInDrawer={openKqlWorkbench}
                        />
                      );
                    }
                    return act && act.length > 0 ? (
                      <ActivityPane
                        steps={act}
                        live={false}
                        workspaces={sentinelWorkspaces}
                        defaultWorkspaceId={activeSentinelWorkspace?.id}
                        onInspectInDrawer={openKqlWorkbench}
                      />
                    ) : null;
                  })()}
                  <Bubble
                    role="assistant"
                    content={m.content}
                    timestamp={m.created_at}
                    provider={m.provider}
                    model={m.model}
                    durationMs={m.duration_ms}
                  />
                  {(() => {
                    const msgQuestions = (((m.activity as Step[] | undefined) ?? activities[m.id]) ?? []).flatMap(
                      (s) => (s.kind === "tool" && s.question ? [s.question] : []),
                    );
                    return msgQuestions.length > 0 ? (
                      <Suspense fallback={null}>
                        <AgentDecisionReceiptsStrip questions={msgQuestions} />
                      </Suspense>
                    ) : null;
                  })()}
                  {Array.isArray(m.workspace_refs) && m.workspace_refs.length > 0 && (
                    <Suspense fallback={null}>
                      <MessageWorkspaceRefsStrip
                        refs={m.workspace_refs}
                        onOpenFile={(wsId, path, openDiff) => {
                          if (wsId) setSelectedFolderWorkspaceId(wsId);
                          setFocusWorkspaceFile({ path, diff: openDiff });
                          setWorkspaceDrawerOpen(true);
                        }}
                      />
                    </Suspense>
                  )}
                  {!streaming && m.content.trim() && (
                    <div className="flex items-center gap-1 pl-1">
                      {(investigations[m.id] || m.investigation) && (
                        <button
                          onClick={() => setOpenInvestigation(m.id)}
                          title="View the deep-investigation hypothesis tree"
                          className="flex items-center gap-1 rounded-md px-1.5 py-1 text-xs text-brand transition hover:bg-brand/10"
                        >
                          <SparkleIcon className="h-3.5 w-3.5" />
                          Investigation
                        </button>
                      )}
                      <button
                        onClick={() => void regenerateFrom(m.id)}
                        title="Retry this answer"
                        className="flex items-center gap-1 rounded-md px-1.5 py-1 text-xs text-gray-500 transition hover:bg-gray-100 hover:text-gray-700"
                      >
                        <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
                          <path d="M15.3 8A6 6 0 104 10" strokeLinecap="round" />
                          <path d="M15.5 4v4h-4" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                        Retry
                      </button>
                      {isLastAssistant ? (
                        <ModelPicker
                          provider={pickerProvider}
                          model={pickerModel}
                          variant="retry"
                          onPick={(prov, mod) => void regenerate(prov, mod)}
                        />
                      ) : (
                        <ModelPicker
                          provider={pickerProvider}
                          model={pickerModel}
                          variant="retry"
                          onPick={(prov, mod) => void regenerateFrom(m.id, prov, mod)}
                        />
                      )}
                      <button
                        onClick={() => void breakout(m.id)}
                        title="Break out into a new chat (copies the conversation up to here)"
                        className="flex items-center gap-1 rounded-md px-1.5 py-1 text-xs text-gray-500 transition hover:bg-gray-100 hover:text-gray-700"
                      >
                        <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.7">
                          <path d="M11 3h6v6" strokeLinecap="round" strokeLinejoin="round" />
                          <path d="M17 3l-7 7" strokeLinecap="round" strokeLinejoin="round" />
                          <path d="M15 12v3a2 2 0 01-2 2H5a2 2 0 01-2-2V7a2 2 0 012-2h3" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                        Breakout
                      </button>
                      <CopyButton
                        content={m.content}
                        title="Copy this answer as Markdown"
                        label="Copy"
                        className="flex items-center gap-1 rounded-md px-1.5 py-1 text-xs text-gray-500 transition hover:bg-gray-100 hover:text-gray-700"
                      />
                      <ExportMessageButton
                        chatId={activeId}
                        messageId={m.id}
                        messageContent={m.content}
                        getAllAssistantContents={() =>
                          displayMessages.filter((dm) => dm.role === "assistant").map((dm) => dm.content)
                        }
                        chatTitle={activeChat?.title}
                      />
                      <Suspense fallback={null}>
                        <SaveMessageToWorkspaceButton
                          activeWorkspaceId={selectedFolderWorkspaceId ?? activeChat?.folder_workspace_id ?? null}
                          chatId={activeId}
                          messageId={m.id}
                          content={m.content}
                          suggestedSlug={activeChat?.title || "hunt-report"}
                          onSaved={(wsId, path) => {
                            setSelectedFolderWorkspaceId(wsId);
                            setFocusWorkspaceFile({ path });
                            setWorkspaceDrawerOpen(true);
                          }}
                        />
                      </Suspense>
                      {activeId && has("cases.write") && (
                        <button
                          type="button"
                          onClick={() =>
                            setIncidentHubModal({
                              mode: "pin_finding",
                              content: m.content,
                              chatId: activeId,
                              messageId: m.id,
                              defaultCaseId: activeChat?.case_id ?? drawerCaseContextId,
                            })
                          }
                          title="Pin this finding to an Incident Workspace timeline"
                          className="flex items-center gap-1 rounded-md px-1.5 py-1 text-xs text-gray-500 transition hover:bg-indigo-50 hover:text-indigo-700"
                        >
                          <span>🗂️</span>
                          <span>Pin to Incident</span>
                        </button>
                      )}
                      <Suspense fallback={null}>
                        <SendToTicketMenu chatId={activeId} />
                      </Suspense>
                    </div>
                  )}
                  {Array.isArray(m.suggestions) &&
                    m.suggestions.some((it) => it.status !== "dismissed") && (
                      <Suspense fallback={null}>
                        <FollowUpLeadsStrip
                          messageId={m.id}
                          items={m.suggestions}
                          streaming={streaming}
                          liveUserPrompt={live?.userMessage?.content ?? null}
                          queuedPrompts={queuedPrompts}
                          askedMap={askedPromptsMap}
                          streamingChatIds={streamingIds}
                          loadingMore={suggestionsLoading && suggestionsLoadingMsgId === m.id}
                          branchingIds={branchingLeadIds}
                          onRunOrQueue={handleRunOrQueueLead}
                          onRunTogether={handleRunLeadsTogether}
                          onQueueMultiple={handleQueueMultipleLeads}
                          onEditInComposer={handleEditLeadInComposer}
                          onBranchLead={(mid, item) => void handleBranchLead(mid, item)}
                          onDismissLead={handleDismissLead}
                          onOpenChat={(cid) => navigate(`/c/${cid}`)}
                          onScrollToMessage={handleScrollToMessage}
                          onLoadMore={(mid) => {
                            if (activeId) {
                              void loadSuggestions(activeId, { messageId: mid, append: true });
                            }
                          }}
                        />
                      </Suspense>
                    )}
                </div>
              ) : (
                <Bubble
                  key={m.id}
                  messageId={m.id}
                  role={m.role}
                  content={m.content}
                  images={m.images}
                  timestamp={m.created_at}
                  onResendMessage={
                    m.role === "user" && !streaming ? handleResendMessage : undefined
                  }
                />
              );
            })}

            {/* Live progress for the in-flight turn */}
            {streaming && (
              <div className="space-y-2">
                {/* Deep investigation: a random animated agent icon at the top. */}
                {live?.deepIcon && (
                  <div className="flex items-center gap-3 rounded-lg border border-brand/20 bg-linear-to-br from-brand/10 to-transparent px-4 py-3">
                    <img
                      src={live.deepIcon}
                      alt=""
                      aria-hidden="true"
                      className="h-12 w-12 shrink-0"
                    />
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-gray-800">
                        Deep investigation in progress
                      </div>
                      <div className="text-xs text-gray-500">
                        Specialist agents are analyzing your Azure environment…
                      </div>
                    </div>
                  </div>
                )}
                {/* Live progress feed — appears immediately, streams details, and shows
                    the answer-so-far inside the same panel. */}
                <LiveProgress
                  log={liveLog}
                  startedAt={liveStartedAt}
                  answer={streamText}
                  level={progressLevel}
                />
                {live?.resolvedQuestions && live.resolvedQuestions.length > 0 && (
                  <Suspense fallback={null}>
                    <AgentDecisionReceiptsStrip questions={live.resolvedQuestions} />
                  </Suspense>
                )}
                {live?.pendingQuestion && (
                  <Suspense fallback={null}>
                    <AgentQuestionCard
                      prompt={live.pendingQuestion}
                      onResolved={(resolved) => {
                        if (live) {
                          if (live.pendingQuestion?.question_id === resolved.question_id) {
                            live.pendingQuestion = null;
                          }
                          live.resolvedQuestions = [
                            ...(live.resolvedQuestions ?? []).filter(
                              (x) => x.question_id !== resolved.question_id,
                            ),
                            resolved,
                          ];
                          rerender();
                        }
                      }}
                      onOfflineContinuation={(contPrompt) => {
                        if (activeId) void runSend(activeId, contPrompt);
                      }}
                    />
                  </Suspense>
                )}
                {live?.steps && live.steps.length > 0 && (
                  <SentinelToolCardsStrip
                    steps={live.steps}
                    live
                    workspaces={sentinelWorkspaces}
                    defaultWorkspaceId={activeSentinelWorkspace?.id}
                    onInspectInDrawer={openKqlWorkbench}
                  />
                )}
              </div>
            )}

            {errorDetail && (
              <div className="flex justify-start">
                <div className="max-w-full rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
                  <div className="mb-1 font-medium">⚠️ The model failed to respond</div>
                  <div className="whitespace-pre-wrap wrap-break-word text-xs text-red-600">
                    {displayError.message}
                  </div>
                  <div className="mt-2 text-xs text-red-500">
                    {displayError.hint}
                  </div>
                </div>
              </div>
            )}

            {/* Deep investigation launcher: pick the specialist agents (AI pre-selected) */}
            {pendingDeepAuth && (
              <div className="space-y-2">
                <Bubble role="user" content={pendingDeepAuth.content} />
                <div className="rounded-xl border border-brand/30 bg-brand/5 p-4">
                  <div className="mb-1 flex items-center gap-2 text-sm font-medium text-gray-800">
                    <WarRoomIcon className="h-5 w-5" />
                    Assemble your investigation team
                  </div>
                  <div className="mb-3 text-xs text-gray-500">
                    Deep investigation dispatches specialist AI agents that work in parallel —
                    each researches its domain, forms hypotheses, and validates them with
                    evidence from your live Azure data. Pick who joins the war room.
                  </div>

                  {deepAgentOptions === null ? (
                    <ThinkingDots label="AI is selecting the right specialists…" />
                  ) : deepAgentOptions.length === 0 ? (
                    <div className="mb-3 text-xs text-amber-600">
                      Couldn’t load suggestions — the investigation will pick agents automatically.
                    </div>
                  ) : (
                    <div className="mb-3">
                      <div className="mb-1.5 flex items-center justify-between">
                        <span className="text-[11px] font-medium text-gray-500">
                          {deepAgentSel.size} of {deepAgentOptions.length} selected
                        </span>
                        <button
                          onClick={() => {
                            if (allHandsActive) {
                              // Restore the selection that was in effect before All Hands.
                              setDeepAgentSel(new Set(allHandsPrevSel));
                              setAllHandsActive(false);
                            } else {
                              setAllHandsPrevSel(new Set(deepAgentSel));
                              setDeepAgentSel(new Set(deepAgentOptions.map((a) => a.id)));
                              setAllHandsActive(true);
                            }
                          }}
                          className={`flex items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                            allHandsActive
                              ? "border-brand bg-brand text-white"
                              : "border-brand/40 bg-white text-brand hover:bg-brand/5"
                          }`}
                        >
                          🙌 All Hands On Deck
                        </button>
                      </div>
                      <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                      {deepAgentOptions.map((a) => {
                        const on = deepAgentSel.has(a.id);
                        return (
                          <button
                            key={a.id}
                            onClick={() =>
                              setDeepAgentSel((prev) => {
                                const next = new Set(prev);
                                if (next.has(a.id)) next.delete(a.id);
                                else next.add(a.id);
                                setAllHandsActive(false);
                                return next;
                              })
                            }
                            className={`flex items-start gap-2 rounded-lg border p-2 text-left transition ${
                              on
                                ? "border-brand/50 bg-white shadow-xs"
                                : "border-gray-200 bg-white/40 opacity-70 hover:opacity-100"
                            }`}
                          >
                            <span className="text-lg leading-none">{a.icon}</span>
                            <span className="min-w-0 flex-1">
                              <span className="flex items-center gap-1.5">
                                <span className="truncate text-[13px] font-semibold text-gray-800">{a.name}</span>
                                {a.recommended && (
                                  <span className="shrink-0 rounded-full bg-brand/10 px-1.5 text-[9px] font-medium text-brand">
                                    AI pick
                                  </span>
                                )}
                              </span>
                              <span className="mt-0.5 block text-[11px] leading-snug text-gray-500">
                                {a.reason || a.domain}
                              </span>
                            </span>
                            <span
                              className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border text-[9px] ${
                                on ? "border-brand bg-brand text-white" : "border-gray-300 text-transparent"
                              }`}
                            >
                              ✓
                            </span>
                          </button>
                        );
                      })}
                      </div>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      onClick={() => {
                        const { chatId, content, hasImages, regenerate } = pendingDeepAuth;
                        const agents = [...deepAgentSel];
                        setPendingDeepAuth(null);
                        setDeepAgentOptions(null);
                        void clarifyAndSend(chatId, content, hasImages, "deep", agents, regenerate);
                      }}
                      disabled={deepAgentOptions !== null && deepAgentOptions.length > 0 && deepAgentSel.size === 0}
                      className="flex items-center gap-1.5 rounded-lg bg-brand px-3.5 py-1.5 text-sm font-medium text-white transition hover:bg-brand/90 disabled:opacity-50"
                    >
                      <SparkleIcon className="h-3.5 w-3.5" />
                      {deepAgentSel.size > 0 ? `Launch ${deepAgentSel.size} agent${deepAgentSel.size === 1 ? "" : "s"}` : "Launch investigation"}
                    </button>
                    <button
                      onClick={() => {
                        const { chatId, content, hasImages, regenerate } = pendingDeepAuth;
                        setPendingDeepAuth(null);
                        setDeepAgentOptions(null);
                        void clarifyAndSend(chatId, content, hasImages, "normal", undefined, regenerate);
                      }}
                      className="rounded-lg border border-gray-300 bg-white px-3.5 py-1.5 text-sm font-medium text-gray-600 transition hover:bg-gray-100"
                    >
                      Cancel — standard answer
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* Propose problems: offer sharper, catalog-matched problem statements */}
            {pendingPropose && (
              <div className="space-y-2">
                <Bubble role="user" content={pendingPropose.content} />
                <div className="rounded-xl border border-brand/30 bg-brand/5 p-4">
                  {pendingPropose.checking ? (
                    <ThinkingDots label="Matching your question to known problems…" />
                  ) : (
                    <>
                      <div className="mb-1 flex items-center gap-2 text-sm font-medium text-gray-800">
                        <SparkleIcon className="h-4 w-4 text-brand" />
                        Did you mean one of these?
                      </div>
                      <div className="mb-3 text-xs text-gray-500">
                        Pick a sharper problem statement to investigate, or keep your own wording.
                      </div>
                      <div className="space-y-1.5">
                        {pendingPropose.suggestions.map((s, i) => (
                          <button
                            key={i}
                            onClick={() => {
                              const id = pendingPropose.chatId;
                              setPendingPropose(null);
                              void clarifyAndSend(id, s, false);
                            }}
                            className="group flex w-full items-start gap-2.5 rounded-lg border border-brand/30 bg-white px-3 py-2.5 text-left text-sm text-gray-700 transition hover:border-brand hover:bg-brand/10 hover:text-brand"
                          >
                            <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-brand/10 text-[11px] font-semibold text-brand">
                              {i + 1}
                            </span>
                            <span className="flex-1">{s}</span>
                            <ChevronRightIcon className="mt-0.5 h-4 w-4 shrink-0 text-gray-300 transition group-hover:text-brand" />
                          </button>
                        ))}
                      </div>
                      <button
                        onClick={() => {
                          const id = pendingPropose.chatId;
                          const c = pendingPropose.content;
                          setPendingPropose(null);
                          void clarifyAndSend(id, c, false);
                        }}
                        className="mt-3 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-gray-600 transition hover:bg-gray-100"
                      >
                        Use my question as-is
                      </button>
                    </>
                  )}
                </div>
              </div>
            )}

            {/* Scope clarification: show the user's question + subscription choices */}
            {pendingClarify && (
              <div className="space-y-2">
                <Bubble role="user" content={pendingClarify.content} />
                <div className="rounded-xl border border-brand/30 bg-brand/5 p-4">
                  {pendingClarify.checking ? (
                    <ThinkingDots label="Checking scope…" />
                  ) : pendingClarify.mgOptions && pendingClarify.mgOptions.length > 0 ? (
                    <>
                      <div className="mb-1 text-sm font-medium text-gray-800">
                        Which management group should I investigate?
                      </div>
                      <div className="mb-3 text-xs text-gray-500">
                        Pick one to scope governance/policy queries, or skip to search all
                        subscriptions.
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {pendingClarify.mgOptions.map((o) => (
                          <button
                            key={o.id}
                            onClick={() => {
                              const c = pendingClarify.content;
                              const subs = pendingClarify.options;
                              const id = activeId;
                              const mgScope = {
                                management_group_id: o.id,
                                management_group_name: o.name,
                              };
                              // Chain into the subscription pick when available;
                              // otherwise run with just the management-group scope.
                              if (subs && subs.length > 0) {
                                setPendingClarify({ content: c, options: subs, mgScope, thinking: pendingClarify.thinking });
                              } else {
                                setPendingClarify(null);
                                if (id) void runSend(id, c, { ...mgScope, thinking_level: pendingClarify.thinking ?? "normal" });
                              }
                            }}
                            className="rounded-lg border border-brand/40 bg-white px-3 py-1.5 text-sm text-gray-700 transition hover:border-brand hover:bg-brand/10 hover:text-brand"
                          >
                            {o.name}
                          </button>
                        ))}
                        <button
                          onClick={() => {
                            const c = pendingClarify.content;
                            const subs = pendingClarify.options;
                            const id = activeId;
                            // Skipping the management group still drills into the
                            // subscription pick when subscription clarification is on.
                            if (subs && subs.length > 0) {
                              setPendingClarify({ content: c, options: subs, thinking: pendingClarify.thinking });
                            } else {
                              setPendingClarify(null);
                              if (id) void runSend(id, c, { scope_all: true, thinking_level: pendingClarify.thinking ?? "normal" });
                            }
                          }}
                          className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-gray-600 transition hover:bg-gray-100"
                        >
                          Skip — search all
                        </button>
                      </div>
                    </>
                  ) : (
                    <>
                      <div className="mb-1 text-sm font-medium text-gray-800">
                        Which subscription should I investigate?
                      </div>
                      <div className="mb-3 text-xs text-gray-500">
                        Pick one to focus the search, or skip to search all subscriptions.
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {pendingClarify.options.map((o) => (
                          <button
                            key={o.id}
                            onClick={() => {
                              const c = pendingClarify.content;
                              const id = activeId;
                              const mgScope = pendingClarify.mgScope;
                              setPendingClarify(null);
                              if (id)
                                void runSend(id, c, {
                                  ...(mgScope ?? {}),
                                  subscription_id: o.id,
                                  subscription_name: o.name,
                                  thinking_level: pendingClarify.thinking ?? "normal",
                                });
                            }}
                            className="rounded-lg border border-brand/40 bg-white px-3 py-1.5 text-sm text-gray-700 transition hover:border-brand hover:bg-brand/10 hover:text-brand"
                          >
                            {o.name}
                            {o.is_default && (
                              <span className="ml-1.5 text-[10px] text-gray-400">default</span>
                            )}
                          </button>
                        ))}
                        <button
                          onClick={() => {
                            const c = pendingClarify.content;
                            const id = activeId;
                            const mgScope = pendingClarify.mgScope;
                            setPendingClarify(null);
                            // If a management group was chosen, keep that scope; only
                            // fall back to "search all" when there is no MG scope.
                            if (id)
                              void runSend(id, c, { ...(mgScope ?? { scope_all: true }), thinking_level: pendingClarify.thinking ?? "normal" });
                          }}
                          className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-sm font-medium text-gray-600 transition hover:bg-gray-100"
                        >
                          {pendingClarify.mgScope
                            ? "Skip — all subscriptions in this group"
                            : "Skip — search all"}
                        </button>
                      </div>
                    </>
                  )}
                </div>
              </div>
            )}

            {/* Follow-up suggestions trigger after an answer (once generated, leads persist inline on each assistant message) */}
            {!streaming &&
              !pendingClarify &&
              activeId &&
              suggestions.length === 0 &&
              lastAssistantMessage &&
              !(
                Array.isArray(lastAssistantMessage.suggestions) &&
                lastAssistantMessage.suggestions.some((it) => it.status !== "dismissed")
              ) && (
                <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
                  <button
                    onClick={() =>
                      void loadSuggestions(activeId, { messageId: lastAssistantMessage.id })
                    }
                    disabled={suggestionsLoading}
                    className="rounded-full border border-brand/30 bg-white px-3 py-1.5 text-brand transition hover:bg-brand/5 disabled:opacity-60"
                  >
                    {suggestionsLoading ? "Generating follow-ups…" : "✨ Suggest follow-ups"}
                  </button>
                  {suggestionsLoading && (
                    <button
                      onClick={() => suggestionsAbortRef.current?.abort()}
                      className="text-gray-500 hover:text-gray-800"
                    >
                      Cancel
                    </button>
                  )}
                  {suggestionsError && (
                    <span className="text-red-600" role="alert">
                      Could not generate suggestions: {suggestionsError}
                    </span>
                  )}
                </div>
              )}
            {!streaming && !pendingClarify && suggestions.length > 0 && displayMessages.length > 0 && (
              <div className="flex flex-wrap gap-2 pt-1">
                {suggestions.map((s) => (
                  <button
                    key={s}
                    onClick={() => void send(s)}
                    className="rounded-full border border-brand/30 bg-brand/5 px-3 py-1.5 text-xs text-brand transition hover:bg-brand/10"
                  >
                    {s}
                  </button>
                ))}
              </div>
            )}

            <div ref={bottomRef} />
          </div>
        </div>

        <div className="relative bg-white px-6 pb-4 pt-2">
          {showNewMessages && (
            <button
              onClick={scrollToBottom}
              className="absolute -top-5 left-1/2 z-10 flex -translate-x-1/2 items-center gap-1.5 rounded-full border border-sky-500 bg-sky-500 px-3 py-1.5 text-xs font-medium text-white shadow-md transition hover:bg-sky-600"
            >
              New messages
              <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
                <path d="M10 4v11M5.5 10.5L10 15l4.5-4.5" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
          )}
          <div className="mx-auto max-w-5xl xl:max-w-6xl 2xl:max-w-(--breakpoint-2xl)">
            <div
              onDragOver={(e) => {
                if (Array.from(e.dataTransfer.types || []).includes("application/x-saw-ws-mention")) {
                  e.preventDefault();
                  e.dataTransfer.dropEffect = "copy";
                }
              }}
              onDrop={(e) => {
                if (!Array.from(e.dataTransfer.types || []).includes("application/x-saw-ws-mention")) return;
                e.preventDefault();
                try {
                  const payload = JSON.parse(
                    e.dataTransfer.getData("application/x-saw-ws-mention") || "{}",
                  ) as { workspaceId?: string; paths?: string[] };
                  const droppedPaths = Array.isArray(payload.paths) ? payload.paths.filter(Boolean) : [];
                  if (!droppedPaths.length) return;
                  if (payload.workspaceId && payload.workspaceId !== (selectedFolderWorkspaceId ?? activeChat?.folder_workspace_id)) {
                    setSelectedFolderWorkspaceId(payload.workspaceId);
                  }
                  setPinnedWorkspaceFiles((prev) => {
                    const next = [...prev];
                    for (const p of droppedPaths) {
                      if (!next.includes(p)) next.push(p);
                    }
                    return next;
                  });
                  const mentions = droppedPaths.map((p) => `@${p}`).join(" ");
                  setInputSynced(input.trim() ? `${input.trimEnd()} ${mentions} ` : `${mentions} `);
                  composerRef.current?.focus();
                } catch {
                  /* ignore malformed drag payload */
                }
              }}
              className="rounded-3xl border border-gray-300 bg-white px-4 py-3 shadow-xs transition focus-within:border-gray-400 focus-within:shadow-md"
            >
              {hasAnyOpenSuggestions && activeId && (
                <Suspense fallback={null}>
                  <UnexploredLeadsTray
                    messages={displayMessages}
                    streaming={streaming}
                    liveUserPrompt={live?.userMessage?.content ?? null}
                    queuedPrompts={queuedPrompts}
                    askedMap={askedPromptsMap}
                    branchingIds={branchingLeadIds}
                    onRunOrQueue={handleRunOrQueueLead}
                    onRunMultipleTogether={handleRunTrayLeadsTogether}
                    onEditInComposer={handleEditLeadInComposer}
                    onBranchLead={(mid, item) => void handleBranchLead(mid, item)}
                    onDismissLead={handleDismissLead}
                  />
                </Suspense>
              )}
              {queuedMessages.length > 0 && activeId && (
                <div
                  className="mb-3 rounded-xl border border-blue-200 bg-blue-50/70 p-2.5"
                  data-testid="chat-message-queue"
                  aria-live="polite"
                >
                  <div className="mb-1.5 flex items-center justify-between text-xs font-medium text-blue-900">
                    <span>Queued messages</span>
                    <span className="rounded-full bg-blue-100 px-2 py-0.5">{queuedMessages.length}</span>
                  </div>
                  <div className="space-y-1.5">
                    {queuedMessages.map((message, index) => (
                      <div
                        key={message.id}
                        className="flex items-center gap-2 rounded-lg border border-blue-100 bg-white px-2.5 py-1.5 text-xs"
                        data-testid="queued-message"
                      >
                        <span className="shrink-0 font-medium text-blue-700">#{index + 1}</span>
                        <span className="min-w-0 flex-1 truncate text-gray-700" title={message.content}>
                          {message.content}
                        </span>
                        {message.images.length > 0 && (
                          <span className="shrink-0 text-gray-400">{message.images.length} image{message.images.length === 1 ? "" : "s"}</span>
                        )}
                        <button
                          type="button"
                          onClick={() => cancelQueuedMessage(activeId, message.id)}
                          className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-gray-400 hover:bg-red-50 hover:text-red-600"
                          title="Cancel queued message"
                          aria-label={`Cancel queued message ${index + 1}`}
                        >
                          ×
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {attachments.length > 0 && (
                <div className="mb-2 flex flex-wrap gap-2">
                  {attachments.map((src, i) => (
                    <div key={i} className="relative">
                      <img
                        src={src}
                        alt={`attachment ${i + 1}`}
                        className="h-16 w-16 rounded-lg border object-cover"
                      />
                      <button
                        onClick={() => setAttachments((a) => a.filter((_, j) => j !== i))}
                        className="absolute -right-1.5 -top-1.5 flex h-5 w-5 items-center justify-center rounded-full bg-gray-700 text-xs text-white hover:bg-gray-900"
                        title="Remove"
                      >
                        ×
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {(selectedFolderWorkspaceId || activeChat?.folder_workspace_id) && (
                <Suspense fallback={null}>
                  <ComposerWorkspaceBar
                    workspaceId={selectedFolderWorkspaceId ?? activeChat?.folder_workspace_id ?? null}
                    input={input}
                    pinnedFiles={pinnedWorkspaceFiles}
                    onChangePinnedFiles={setPinnedWorkspaceFiles}
                    onInsertMentionInInput={(nextInput) => setInputSynced(nextInput)}
                    onOpenExplorer={(focusPath) => {
                      if (focusPath) setFocusWorkspaceFile({ path: focusPath });
                      setWorkspaceDrawerOpen(true);
                    }}
                  />
                </Suspense>
              )}
              <textarea
                ref={composerRef}
                value={input}
                onChange={(e) => setInputSynced(e.target.value)}
                onPaste={onComposerPaste}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void send();
                  }
                }}
                rows={1}
                placeholder="Write a message…"
                className="block max-h-[200px] w-full resize-none overflow-y-hidden bg-transparent px-1 text-[15px] leading-6 text-gray-900 placeholder:text-gray-400 focus:outline-hidden"
              />

              <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                  <Suspense fallback={<span className="h-9 w-9" />}>
                    <ComposerAttachMenuButton
                      activeChatId={activeId}
                      activeWorkspaceId={selectedFolderWorkspaceId ?? activeChat?.folder_workspace_id ?? null}
                      defaultSentinelWorkspaceId={activeSentinelWorkspace?.id}
                      onSelectWorkspace={(wsId) => setSelectedFolderWorkspaceId(wsId)}
                      onAddImageFiles={(fl) => void addImageFiles(fl)}
                      onPinPaths={(paths) => {
                        setPinnedWorkspaceFiles((prev) => {
                          const next = [...prev];
                          for (const p of paths) {
                            if (!next.includes(p)) next.push(p);
                          }
                          return next;
                        });
                        const mentions = paths.map((p) => `@${p}`).join(" ");
                        setInputSynced(input.trim() ? `${input.trimEnd()} ${mentions} ` : `${mentions} `);
                        composerRef.current?.focus();
                      }}
                      onTriggerAtPicker={() => {
                        setInputSynced(input && !input.endsWith(" ") ? `${input} @` : `${input}@`);
                        composerRef.current?.focus();
                      }}
                    />
                  </Suspense>
                  <ThinkingPicker
                    level={thinkingLevel}
                    onChange={changeThinking}
                    interactiveQuestions={interactiveQuestions}
                    onToggleInteractiveQuestions={toggleInteractiveQuestions}
                  />
                  {enabledAgents.length > 0 && (
                    <AgentPicker
                      agents={enabledAgents}
                      selectedId={selectedAgentId}
                      onChange={changeAgent}
                    />
                  )}
                </div>

                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                  {tenants.length > 0 && (
                    <TenantPicker
                      tenants={tenants}
                      activeId={activeTenant?.id}
                      onPick={(id) => {
                        // Record the pick locally FIRST. A brand-new chat has no id to
                        // PATCH, and dropping the choice there ran the opening turn
                        // against the default connection while the picker showed the
                        // tenant the operator had selected.
                        setSelectedConnectionId(id);
                        if (activeId) {
                          void api.setChatConnection(activeId, id).then(() => {
                            qc.invalidateQueries({ queryKey: ["chats"] });
                          });
                        }
                      }}
                    />
                  )}
                  <ModelPicker
                    provider={pickerProvider}
                    model={pickerModel}
                    dropUp
                    variant="bare"
                    onPick={(prov, m) => {
                      if (activeId) {
                        // Existing chat: set only THIS chat's model. Don't touch the
                        // global default — switching a model mid-conversation must not
                        // re-point what new chats / automations inherit.
                        void api.setChatModel(activeId, prov, m).then(() => {
                          qc.invalidateQueries({ queryKey: ["chats"] });
                        });
                      } else {
                        // No chat yet (welcome screen): choosing a model here is the
                        // explicit way to set the global default for the next new chat.
                        void api
                          .updateLlmConfig({ active_provider: prov, providers: { [prov]: { model: m } } })
                          .then(() => {
                            qc.invalidateQueries({ queryKey: ["activeLlm"] });
                            qc.invalidateQueries({ queryKey: ["llmConfig"] });
                          });
                      }
                    }}
                  />
                  {streaming ? (
                    <>
                      <button
                        onClick={() => void stopStreaming()}
                        title="Stop generating"
                        className="flex h-9 w-9 items-center justify-center rounded-full bg-gray-900 text-white transition hover:bg-black"
                      >
                        <span className="h-3 w-3 rounded-[2px] bg-white" />
                      </button>
                      <button
                        onClick={() => void send()}
                        disabled={!input.trim() && attachments.length === 0}
                        title="Queue message"
                        aria-label="Queue message"
                        className="flex h-9 w-9 items-center justify-center rounded-full bg-blue-600 text-white transition hover:bg-blue-700 disabled:bg-gray-300"
                      >
                        <svg className="h-5 w-5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
                          <path d="M10 16V5M5.5 9.5L10 5l4.5 4.5" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                      </button>
                    </>
                  ) : (
                    <button
                      onClick={() => void send()}
                      disabled={!input.trim() && attachments.length === 0}
                      title="Send"
                      className="flex h-9 w-9 items-center justify-center rounded-full bg-gray-900 text-white transition hover:bg-black disabled:bg-gray-300"
                    >
                      <svg className="h-5 w-5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
                        <path d="M10 16V5M5.5 9.5L10 5l4.5 4.5" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      </main>
      )}
      {inHuntChat && workspaceDrawerOpen && (selectedFolderWorkspaceId || activeChat?.folder_workspace_id) && (
        <PanelErrorBoundary name="Folder Workspace Explorer">
          <Suspense
            fallback={
              <div className="flex h-full w-[500px] shrink-0 items-center justify-center border-l border-gray-200 bg-white text-xs text-gray-400">
                Loading Workspace Explorer…
              </div>
            }
          >
            <FolderWorkspaceSplitDrawer
              workspaceId={(selectedFolderWorkspaceId ?? activeChat?.folder_workspace_id)!}
              focusPath={focusWorkspaceFile?.path}
              initialOpenDiff={Boolean(focusWorkspaceFile?.diff)}
              onClose={() => setWorkspaceDrawerOpen(false)}
              onPinToChat={(p) =>
                setPinnedWorkspaceFiles((prev) => (prev.includes(p) ? prev : [...prev, p]))
              }
              onAskInChat={(prompt) => {
                setInputSynced(prompt);
                composerRef.current?.focus();
              }}
              onOpenInKqlWorkbench={(kql) =>
                openKqlWorkbench({ kql, workspaceId: activeSentinelWorkspace?.id })
              }
            />
          </Suspense>
        </PanelErrorBoundary>
      )}
      {inHuntChat && kqlWorkbenchOpen && (
        <PanelErrorBoundary name="KQL Workbench">
          <Suspense
            fallback={
              <div className="flex h-full w-[520px] shrink-0 items-center justify-center border-l border-gray-200 bg-white text-xs text-gray-400">
                Loading KQL Workbench…
              </div>
            }
          >
            <KqlWorkbenchDrawer
              launchState={kqlWorkbenchState}
              defaultWorkspaceId={activeSentinelWorkspace?.id}
              activeCaseId={activeChat?.case_id ?? drawerCaseContextId}
              onSaveQueryToIncident={
                has("cases.write")
                  ? (payload) =>
                      setIncidentHubModal({
                        mode: "save_query",
                        queryText: payload.queryText,
                        language: payload.language ?? "kql",
                        suggestedTitle: payload.suggestedTitle,
                        workspaceId: payload.workspaceId ?? activeSentinelWorkspace?.id,
                        chatId: activeId,
                        defaultCaseId: activeChat?.case_id ?? drawerCaseContextId,
                        rowCount: payload.rowCount,
                        bytesScanned: payload.bytesScanned,
                        durationMs: payload.durationMs,
                        sampleRows: payload.sampleRows,
                      })
                  : undefined
              }
              onClose={() => setKqlWorkbenchOpen(false)}
              onPivotInChat={(prompt, autoSend) => {
                if (autoSend) {
                  void send(prompt);
                } else {
                  fillComposer(prompt);
                }
              }}
            />
          </Suspense>
        </PanelErrorBoundary>
      )}
      {editorState && activeId && (
        <CommandEditorPanel
          chatId={activeId}
          command={editorState.command}
          mode={editorState.mode}
          onClose={() => setEditorState(null)}
        />
      )}
      {mermaidEdit !== null && (
        <MermaidEditorPanel
          code={mermaidEdit}
          onClose={() => setMermaidEdit(null)}
        />
      )}
      {incidentHubModal && (
        <Suspense fallback={null}>
          <SaveQueryToIncidentModal
            state={incidentHubModal}
            onClose={() => setIncidentHubModal(null)}
          />
        </Suspense>
      )}
      {(() => {
        // Idle placeholder so the Deep Investigation sidebar appears immediately when
        // a new/empty chat is in deep mode — before the first message streams a tree.
        const EMPTY_INV: Investigation = { phases: [], hypotheses: [], conclusion: null };
        const panelInv: Investigation | undefined =
          openInvestigation === "__live__"
            ? live?.investigation
            : openInvestigation === "__deep_idle__"
              ? EMPTY_INV
              : openInvestigation
                ? investigations[openInvestigation] ??
                  messages.find((m) => m.id === openInvestigation)?.investigation ??
                  undefined
                : undefined;
        if (!panelInv) return null;
        return (
          <InvestigationPanel
            investigation={panelInv}
            live={openInvestigation === "__live__"}
            messageId={
              openInvestigation && openInvestigation !== "__live__" && openInvestigation !== "__deep_idle__"
                ? openInvestigation
                : undefined
            }
            pinned={investigationPinned}
            onTogglePin={toggleInvestigationPinned}
            onClose={() => {
              setOpenInvestigation(null);
              // Closing the panel also clears the pin, so it stays closed until the
              // user explicitly reopens (and optionally re-pins) it.
              if (investigationPinned) toggleInvestigationPinned();
            }}
          />
        );
      })()}
      {/* Floating "reopen investigation" pill — shown when a deep investigation is
          running (or just finished) for the active chat but its panel is closed, so
          an accidentally-dismissed panel can always be brought back. */}
      {(() => {
        const liveInv = live?.investigation;
        const lastDeep = [...displayMessages].reverse().find(
          (m) => m.role === "assistant" && (investigations[m.id] || m.investigation),
        );
        const reopenId = liveInv ? "__live__" : lastDeep?.id;
        if (!reopenId || openInvestigation) return null;
        const running = !!liveInv && streaming;
        return (
          <button
            onClick={() => setOpenInvestigation(reopenId)}
            className="absolute bottom-24 right-4 z-20 flex items-center gap-2 rounded-full border border-brand/30 bg-white px-3.5 py-2 text-sm font-medium text-brand shadow-lg transition hover:bg-brand/5"
            title="Show the deep-investigation panel"
          >
            {running ? (
              <span className="flex h-2 w-2">
                <span className="absolute inline-flex h-2 w-2 animate-ping rounded-full bg-brand/60" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-brand" />
              </span>
            ) : (
              <SparkleIcon className="h-4 w-4" />
            )}
            {running ? "Investigation running" : "Investigation"}
          </button>
        );
      })()}
      {deepNotice && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" onClick={() => setDeepNotice(false)}>
          <div className="w-full max-w-md rounded-2xl bg-white p-6 shadow-2xl" onClick={(e) => e.stopPropagation()}>
            <div className="mb-2 flex items-center gap-2 text-base font-semibold text-gray-800">
              <SparkleIcon className="h-5 w-5 text-brand" />
              Enable deep investigation?
            </div>
            <p className="mb-4 text-sm text-gray-600">
              Deep investigations give the agent a structured methodology for complex problems:
              it researches context, forms multiple hypotheses, and validates each one with
              evidence. These runs query multiple data sources and can take several minutes.
              Deep mode stays on for subsequent messages until you switch back to Normal.
            </p>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setDeepNotice(false)}
                className="rounded-lg border border-gray-300 px-4 py-1.5 text-sm text-gray-600 transition hover:bg-gray-50"
              >
                Not now
              </button>
              <button
                onClick={() => {
                  try {
                    localStorage.setItem(DEEP_CONFIRMED_KEY, "1");
                  } catch {
                    /* ignore */
                  }
                  setDeepNotice(false);
                  setThinkingLevel("deep");
                  if (activeId) {
                    void api.setChatThinking(activeId, "deep").catch(() => {});
                    qc.setQueryData<Chat[]>(["chats"], (prev) =>
                      prev?.map((c) => (c.id === activeId ? { ...c, thinking_level: "deep" } : c)),
                    );
                  }
                }}
                className="rounded-lg bg-brand px-4 py-1.5 text-sm font-medium text-white transition hover:bg-brand/90"
              >
                Yes, enable
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
    </ExecContext.Provider>
  );
}

function formatChatProviderError(detail: string): { message: string; hint: string } {
  const lower = detail.toLowerCase();
  if (lower.includes("array_above_max_length") || (lower.includes("tools") && lower.includes("maximum length"))) {
    return {
      message: "The selected model rejected an oversized tool catalog before generating a response.",
      hint: "Progressive tool routing should prevent this. Retry once; if it persists, review Settings → Advanced agent tuning and EntraID MCP Tools.",
    };
  }
  if (lower.includes("tool catalog exceeds the provider limit")) {
    return {
      message: detail.split("\n")[0],
      hint: "Lower the initial or per-turn tool budget, then retry. No tools were executed.",
    };
  }
  if (lower.includes("function tools with reasoning_effort are not supported")) {
    return {
      message: "This model requires a different API transport when function tools are enabled.",
      hint: "The provider adapter should switch to Responses automatically. Retry once; if it persists, select another model and report the provider/model combination.",
    };
  }
  return {
    message: detail,
    hint: "Try again, or switch models with the picker below.",
  };
}

/** Trash overlay: lists soft-deleted (archived) chats. Each can be restored to the
 * active list or permanently deleted; "Empty trash" purges everything at once. */
function TrashPanel({
  chats,
  onClose,
  onRestore,
  onPurge,
  onEmpty,
}: {
  chats: Chat[];
  onClose: () => void;
  onRestore: (id: string) => void;
  onPurge: (id: string) => void;
  onEmpty: () => void;
}) {
  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/30 p-4"
      onClick={onClose}
    >
      <div
        className="flex max-h-[80vh] w-full max-w-lg flex-col overflow-hidden rounded-2xl bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b px-5 py-3.5">
          <div className="flex items-center gap-2 text-sm font-semibold text-gray-800">
            <TrashIcon className="h-[18px] w-[18px]" />
            Trash
            {chats.length > 0 && (
              <span className="rounded-full bg-gray-100 px-2 py-0.5 text-[11px] font-medium text-gray-500">
                {chats.length}
              </span>
            )}
          </div>
          <button onClick={onClose} className="text-gray-400 transition hover:text-gray-700">
            ✕
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto px-2 py-2">
          {chats.length === 0 ? (
            <div className="px-3 py-10 text-center text-sm text-gray-400">
              Trash is empty. Deleted chats appear here and can be restored.
            </div>
          ) : (
            chats.map((c) => (
              <div
                key={c.id}
                className="group flex items-center justify-between gap-3 rounded-lg px-3 py-2 hover:bg-gray-50"
              >
                <div className="min-w-0">
                  <div className="truncate text-sm text-gray-800">{c.title || "Untitled chat"}</div>
                  <div className="text-[11px] text-gray-400">{formatTimestamp(c.created_at)}</div>
                </div>
                <div className="flex shrink-0 items-center gap-1.5 text-xs">
                  <button
                    onClick={() => onRestore(c.id)}
                    className="rounded-md border border-gray-200 px-2 py-1 text-gray-600 transition hover:border-brand/40 hover:text-brand"
                  >
                    Restore
                  </button>
                  <button
                    onClick={() => onPurge(c.id)}
                    title="Delete permanently"
                    className="rounded-md border border-red-200 px-2 py-1 text-red-600 transition hover:bg-red-50"
                  >
                    Delete
                  </button>
                </div>
              </div>
            ))
          )}
        </div>

        {chats.length > 0 && (
          <div className="flex items-center justify-between border-t px-5 py-3">
            <span className="text-[11px] text-gray-400">
              Permanently deleted items can&rsquo;t be recovered.
            </span>
            <button
              onClick={() => {
                if (window.confirm("Permanently delete everything in Trash? This cannot be undone.")) {
                  onEmpty();
                }
              }}
              className="rounded-lg border border-red-200 px-3 py-1.5 text-sm font-medium text-red-600 transition hover:bg-red-50"
            >
              Empty trash
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

/** Reasoning-effort selector: Normal vs Deep Investigation. The choice persists on
 * the chat and stays on for subsequent messages across the hunt session. */
function ThinkingPicker({
  level,
  onChange,
  interactiveQuestions,
  onToggleInteractiveQuestions,
}: {
  level: "normal" | "deep";
  onChange: (level: "normal" | "deep") => void;
  interactiveQuestions?: boolean;
  onToggleInteractiveQuestions?: (next: boolean) => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    function onDoc(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    }
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, []);
  const deep = level === "deep";
  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen((o) => !o)}
        title="Reasoning effort"
        className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1.5 text-xs font-medium transition ${
          deep
            ? "border-brand bg-brand/10 text-brand"
            : "border-gray-200 text-gray-600 hover:bg-gray-100"
        }`}
      >
        {deep ? (
          <SparkleIcon className="h-3.5 w-3.5 text-brand" />
        ) : (
          <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
            <circle cx="10" cy="10" r="6.5" />
            <path d="M10 6.5v4l2.5 1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        )}
        <span>{deep ? "Deep investigation" : "Normal Mode"}</span>
        <svg className="h-3 w-3 text-gray-400" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M6 8l4 4 4-4" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>
      {open && (
        <div className="absolute bottom-full left-0 z-30 mb-1.5 w-80 overflow-hidden rounded-xl border border-gray-200 bg-white shadow-lg">
          {([
            [
              "normal",
              "Normal Mode",
              "Fast, single-turn answer. The agent reads your question, calls a few tools if it needs live Azure data, and replies in seconds. Best for quick lookups, how-to questions, and well-scoped tasks.",
              null,
            ],
            [
              "deep",
              "Deep investigation",
              "Multi-agent root-cause analysis. Plans the work, dispatches a war room of specialist agents (network, identity, cost, security, …) in parallel, forms hypotheses, validates each against your live Azure evidence, and writes up a ranked verdict with citations. Best for incidents, audits, and anything that needs proof. Takes several minutes.",
              "✨",
            ],
          ] as const).map(([val, label, desc, badge]) => (
            <button
              key={val}
              onClick={() => {
                setOpen(false);
                onChange(val);
              }}
              className={`flex w-full items-start gap-2 px-3 py-2.5 text-left transition hover:bg-gray-50 ${
                level === val ? "bg-brand/5" : ""
              }`}
            >
              <span className="mt-0.5 w-4 shrink-0 text-brand">{level === val ? "✓" : ""}</span>
              <span className="min-w-0">
                <span className="block text-sm font-medium text-gray-800">
                  {label} {badge && <span>{badge}</span>}
                </span>
                <span className="block text-[11px] text-gray-500">{desc}</span>
              </span>
            </button>
          ))}
          {onToggleInteractiveQuestions && (
            <div className="border-t border-gray-100 bg-gray-50/70 px-3 py-2">
              <button
                type="button"
                data-testid="toggle-interactive-questions"
                onClick={() => onToggleInteractiveQuestions(!interactiveQuestions)}
                className="flex w-full items-center justify-between gap-2 text-left text-xs"
              >
                <span className="min-w-0">
                  <span className="block font-medium text-gray-800">
                    ❓ Interactive clarifications
                  </span>
                  <span className="block text-[10px] text-gray-500">
                    Pause &amp; ask when entities or scan scope are ambiguous
                  </span>
                </span>
                <span
                  className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                    interactiveQuestions
                      ? "bg-indigo-600 text-white"
                      : "bg-gray-200 text-gray-600"
                  }`}
                >
                  {interactiveQuestions ? "On" : "Off"}
                </span>
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/** Custom-agent selector for the composer: run the chat as a saved custom agent
 * (persona + tools + model) or as the default assistant. Sits next to the reasoning
 * selector; the choice persists on the chat like the model picker. */
function AgentPicker({
  agents,
  selectedId,
  onChange,
}: {
  agents: CustomAgent[];
  selectedId: string | null;
  onChange: (id: string | null) => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    function onDoc(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    }
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, []);
  const selected = agents.find((a) => a.id === selectedId) ?? null;
  const active = !!selected;
  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen((o) => !o)}
        title="Run as a sub agent"
        className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1.5 text-xs font-medium transition ${
          active
            ? "border-brand bg-brand/10 text-brand"
            : "border-gray-200 text-gray-600 hover:bg-gray-100"
        }`}
      >
        <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
          <rect x="4" y="6" width="12" height="9" rx="2" />
          <path d="M10 3v3M7.5 10.5h.01M12.5 10.5h.01" strokeLinecap="round" />
        </svg>
        <span className="max-w-[140px] truncate">{selected ? selected.name : "Use built-in agents"}</span>
        <svg className="h-3 w-3 text-gray-400" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M6 8l4 4 4-4" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>
      {open && (
        <div className="absolute bottom-full left-0 z-30 mb-1.5 max-h-80 w-72 overflow-y-auto rounded-xl border border-gray-200 bg-white shadow-lg">
          <button
            onClick={() => {
              setOpen(false);
              onChange(null);
            }}
            className={`flex w-full items-start gap-2 px-3 py-2.5 text-left transition hover:bg-gray-50 ${
              selectedId === null ? "bg-brand/5" : ""
            }`}
          >
            <span className="mt-0.5 w-4 shrink-0 text-brand">{selectedId === null ? "✓" : ""}</span>
            <span className="min-w-0">
              <span className="block text-sm font-medium text-gray-800">Use built-in agents</span>
              <span className="block text-[11px] text-gray-500">
                The standard Azure support assistant (no custom persona).
              </span>
            </span>
          </button>
          {agents.map((a) => (
            <button
              key={a.id}
              onClick={() => {
                setOpen(false);
                onChange(a.id);
              }}
              className={`flex w-full items-start gap-2 px-3 py-2.5 text-left transition hover:bg-gray-50 ${
                selectedId === a.id ? "bg-brand/5" : ""
              }`}
            >
              <span className="mt-0.5 w-4 shrink-0 text-brand">{selectedId === a.id ? "✓" : ""}</span>
              <span className="min-w-0">
                <span className="block text-sm font-medium text-gray-800">{a.name}</span>
                {a.instructions && (
                  <span className="block truncate text-[11px] text-gray-500">{a.instructions}</span>
                )}
                {a.model && (
                  <span className="mt-0.5 block text-[10px] uppercase tracking-wide text-gray-400">
                    {a.model}
                    {a.run_mode === "autonomous" ? " · autonomous" : ""}
                  </span>
                )}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** Status pill colors for War Room investigation hypotheses. */
function hypoPill(status: string): string {
  switch (status) {
    case "validated":
      return "bg-emerald-100 text-emerald-700 border-emerald-200";
    case "invalidated":
      return "bg-red-100 text-red-700 border-red-200";
    case "inconclusive":
      return "bg-amber-100 text-amber-700 border-amber-200";
    case "validating":
    default:
      return "bg-sky-100 text-sky-700 border-sky-200";
  }
}

function hypoDot(status: string): string {
  switch (status) {
    case "validated":
      return "bg-emerald-500";
    case "invalidated":
      return "bg-red-500";
    case "inconclusive":
      return "bg-amber-500";
    default:
      return "bg-sky-500 animate-pulse";
  }
}

/** One node in the interactive hypothesis tree; expands to show its evidence. */
function HypothesisTreeNode({
  node,
  childrenByParent,
  forceOpen,
}: {
  node: HypothesisNode;
  childrenByParent: Record<string, HypothesisNode[]>;
  forceOpen?: boolean;
}) {
  const kids = childrenByParent[node.id] ?? [];
  const hasKids = kids.length > 0;
  // Expand top-level + nodes with children by default; collapse deeper leaves. An
  // explicit forceOpen (from Expand all / Collapse all) overrides the default.
  const [open, setOpen] = useState(
    forceOpen !== undefined ? forceOpen : node.depth === 1 || hasKids,
  );
  const expandable = hasKids || !!node.evidence;
  return (
    <div className="relative">
      <button
        onClick={() => expandable && setOpen((o) => !o)}
        className={`flex w-full items-start gap-1.5 rounded-lg border border-gray-200 bg-white px-2 py-2 text-left transition hover:border-brand/40 hover:bg-gray-50 ${
          expandable ? "" : "cursor-default"
        }`}
      >
        <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center text-gray-400">
          {expandable ? (
            <svg
              className={`h-3 w-3 transition-transform ${open ? "rotate-90" : ""}`}
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M7 5l5 5-5 5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          ) : null}
        </span>
        <span className={`mt-1 h-2 w-2 shrink-0 rounded-full ${hypoDot(node.status)}`} />
        <span className="min-w-0 flex-1">
          <span className="flex items-center gap-2">
            <span className="min-w-0 flex-1 truncate text-[13px] font-medium text-gray-800">
              {node.title}
            </span>
            {hasKids && (
              <span className="shrink-0 rounded-full bg-gray-100 px-1.5 text-[10px] text-gray-500">
                {kids.length}
              </span>
            )}
            <span className={`shrink-0 rounded-full border px-1.5 py-0.5 text-[10px] font-medium capitalize ${hypoPill(node.status)}`}>
              {node.status}
            </span>
          </span>
          {node.description && (
            <span className="mt-0.5 block wrap-break-word text-[11px] text-gray-500">{node.description}</span>
          )}
          {open && node.evidence && (
            <span className="mt-1.5 block wrap-break-word rounded-md bg-gray-50 px-2 py-1.5 text-[11px] leading-relaxed text-gray-600">
              <span className="font-medium text-gray-500">Evidence: </span>
              {node.evidence}
            </span>
          )}
        </span>
      </button>
      {hasKids && open && (
        <div className="ml-3 mt-1 space-y-1 border-l border-gray-200 pl-3">
          {kids.map((k) => (
            <HypothesisTreeNode
              key={k.id}
              node={k}
              childrenByParent={childrenByParent}
              forceOpen={forceOpen}
            />
          ))}
        </div>
      )}
    </div>
  );
}

/** A resizable right-side panel width (px), persisted to localStorage. Returns the
 *  current width, a setter, and a splitter element to render on the panel's LEFT edge.
 *  Because the panel is a flex sibling of the main content (not an overlay), resizing
 *  splits the available space instead of covering the chat. */
function useResizablePanel(storageKey: string, defaultWidth: number) {
  const [width, setWidth] = useState<number>(() => {
    try {
      const v = parseInt(localStorage.getItem(storageKey) || "", 10);
      if (!Number.isNaN(v)) return v;
    } catch {
      /* ignore */
    }
    return defaultWidth;
  });
  const resizingRef = useRef(false);
  const widthRef = useRef(width);
  widthRef.current = width;

  useEffect(() => {
    function onMove(e: MouseEvent) {
      if (!resizingRef.current) return;
      // Handle is on the LEFT edge; width grows as the cursor moves left.
      const next = Math.max(320, Math.min(window.innerWidth - 360, window.innerWidth - e.clientX));
      setWidth(next);
    }
    function onUp() {
      if (!resizingRef.current) return;
      resizingRef.current = false;
      document.body.style.userSelect = "";
      document.body.style.cursor = "";
      try {
        localStorage.setItem(storageKey, String(Math.round(widthRef.current)));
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
  }, [storageKey]);

  const reset = () => {
    setWidth(defaultWidth);
    try {
      localStorage.setItem(storageKey, String(defaultWidth));
    } catch {
      /* ignore */
    }
  };

  const handle = (
    <div
      onMouseDown={(e) => {
        e.preventDefault();
        resizingRef.current = true;
        document.body.style.userSelect = "none";
        document.body.style.cursor = "col-resize";
      }}
      onDoubleClick={reset}
      title="Drag to resize · double-click to reset"
      className="group absolute left-0 top-0 z-30 h-full w-1.5 -translate-x-1/2 cursor-col-resize"
    >
      <div className="mx-auto h-full w-px bg-gray-200 transition group-hover:w-0.5 group-hover:bg-brand/50" />
    </div>
  );

  return { width, handle };
}

/** Live "war room" card for one specialist agent: shows its live tool activity while
 * working and rolls up to a confirmed/ruled-out/inconclusive verdict when done. */
function WarRoomAgentCard({
  agent,
  hyps,
  activity,
  live,
}: {
  agent: DeepAgent;
  hyps: HypothesisNode[];
  activity?: { tool?: string; busy?: boolean; tools?: number; startedAt?: number };
  live: boolean;
}) {
  const validated = hyps.filter((h) => h.status === "validated").length;
  const invalidated = hyps.filter((h) => h.status === "invalidated").length;
  const inconclusive = hyps.filter((h) => h.status === "inconclusive").length;
  const validating = hyps.filter((h) => h.status === "validating").length;
  const busy = live && (validating > 0 || activity?.busy);

  // Overall card accent + verdict.
  let accent = "border-gray-200 bg-white";
  let dot = "bg-gray-300";
  let verdict = "Idle";
  if (busy) {
    accent = "border-sky-200 bg-sky-50/40";
    dot = "bg-sky-500 animate-pulse";
    verdict = "Working";
  } else if (validated > 0) {
    accent = "border-emerald-200 bg-emerald-50/40";
    dot = "bg-emerald-500";
    verdict = "Confirmed";
  } else if (hyps.length > 0 && invalidated === hyps.length) {
    accent = "border-red-200 bg-red-50/30";
    dot = "bg-red-500";
    verdict = "Ruled out";
  } else if (inconclusive > 0) {
    accent = "border-amber-200 bg-amber-50/40";
    dot = "bg-amber-500";
    verdict = "Inconclusive";
  } else if (hyps.length > 0) {
    verdict = "Pending";
  }

  // Activity / summary line.
  let line: string;
  if (busy && activity?.tool) line = `🔧 ${activity.tool}`;
  else if (busy && hyps.length === 0) line = "Researching…";
  else if (busy) line = "Validating hypothesis…";
  else if (hyps.length === 0) line = agent.domain;
  else {
    const bits: string[] = [];
    if (validated) bits.push(`${validated} confirmed`);
    if (invalidated) bits.push(`${invalidated} ruled out`);
    if (inconclusive) bits.push(`${inconclusive} inconclusive`);
    line = bits.join(" · ") || agent.domain;
  }

  return (
    <div className={`flex items-start gap-2 rounded-lg border p-2 transition ${accent}`}>
      <span className="relative mt-0.5 text-base leading-none">
        {agent.icon}
        <span className={`absolute -right-0.5 -top-0.5 h-1.5 w-1.5 rounded-full ${dot}`} />
      </span>
      <span className="min-w-0 flex-1">
        <span className="flex items-center gap-1.5">
          <span className="truncate text-[12px] font-semibold text-gray-800">{agent.name}</span>
          {activity?.tools ? (
            <span className="shrink-0 rounded-full bg-gray-100 px-1.5 text-[9px] text-gray-500">
              {activity.tools} {activity.tools === 1 ? "check" : "checks"}
            </span>
          ) : null}
        </span>
        <span className="mt-0.5 block truncate text-[11px] text-gray-500">{line}</span>
      </span>
      <span
        className={`mt-0.5 shrink-0 rounded-full px-1.5 py-0.5 text-[9px] font-medium ${
          verdict === "Confirmed"
            ? "bg-emerald-100 text-emerald-700"
            : verdict === "Ruled out"
              ? "bg-red-100 text-red-700"
              : verdict === "Inconclusive"
                ? "bg-amber-100 text-amber-700"
                : verdict === "Working"
                  ? "bg-sky-100 text-sky-700"
                  : "bg-gray-100 text-gray-500"
        }`}
      >
        {verdict}
      </span>
    </div>
  );
}

/** Confidence (0–100) heuristic for an investigation, mirroring the backend:
 * leans on the strongest validated hypothesis, floored at 50% once a concrete root
 * cause is concluded. Pure — derived from the hypothesis tree already in state. */
function investigationConfidence(
  hyps: HypothesisNode[],
  conclusion?: InvestigationConclusion | null,
): number {
  const weightFor = (s: string): number =>
    s === "validated" ? 1 : s === "inconclusive" ? 0.4 : s === "validating" ? 0.3 : s === "invalidated" ? 0 : 0.2;
  const rootCause = (conclusion?.root_cause || "").trim();
  if (hyps.length === 0) return rootCause ? 55 : 0;
  const weights = hyps.map((h) => weightFor(h.status));
  const best = Math.max(...weights);
  const avg = weights.reduce((a, b) => a + b, 0) / weights.length;
  let score = best * 0.75 + avg * 0.25;
  if (rootCause) score = Math.max(score, 0.5);
  return Math.max(0, Math.min(100, Math.round(score * 100)));
}

/** "Save to Case Law" — file an investigation's RCA into the linked architecture's
 * Memory so the next investigation recalls it. Handles the disambiguation flow when zero
 * or several architectures are linked to the chat's workload. */
function SaveToCaseLaw({ messageId }: { messageId: string }) {
  const [state, setState] = useState<"idle" | "saving" | "saved" | "error">("idle");
  const [msg, setMsg] = useState("");
  const [choices, setChoices] = useState<{ id: string; name: string }[] | null>(null);

  async function save(architectureId?: string) {
    setState("saving");
    setChoices(null);
    try {
      const r = await api.saveInvestigationRca(messageId, architectureId);
      if (r.saved) {
        setState("saved");
        setMsg(
          r.already_saved
            ? `Already in ${r.architecture_name || "Case Law"}`
            : `Saved to ${r.architecture_name || "architecture"} · Case Law`,
        );
      } else if (r.needs_selection && r.candidates && r.candidates.length > 0) {
        setState("idle");
        setChoices(r.candidates.map((c) => ({ id: c.id, name: c.name || c.workload_name || c.id })));
        setMsg(
          r.reason === "multiple_linked_architectures"
            ? "Several architectures are linked — pick where to file this:"
            : "No linked architecture — choose where to file this:",
        );
      } else {
        setState("error");
        setMsg("No architecture available. Create one and link it to this workload first.");
      }
    } catch {
      setState("error");
      setMsg("Couldn't save to Case Law.");
    }
  }

  if (state === "saved") {
    return (
      <div className="mt-3 flex items-center gap-1.5 text-[12px] font-medium text-emerald-700">
        <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2">
          <path d="M4 10l4 4 8-9" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        {msg}
      </div>
    );
  }

  return (
    <div className="mt-3 border-t border-emerald-200/70 pt-2.5">
      {choices ? (
        <div className="space-y-1.5">
          <div className="text-[11px] text-gray-600">{msg}</div>
          <div className="flex flex-wrap gap-1.5">
            {choices.map((c) => (
              <button
                key={c.id}
                onClick={() => save(c.id)}
                className="rounded-lg border border-emerald-300 bg-white px-2 py-1 text-[12px] font-medium text-emerald-700 transition hover:bg-emerald-50"
              >
                {c.name}
              </button>
            ))}
          </div>
        </div>
      ) : (
        <>
          <button
            onClick={() => save()}
            disabled={state === "saving"}
            className="flex items-center gap-1.5 rounded-lg bg-emerald-600 px-2.5 py-1.5 text-[12px] font-medium text-white transition hover:bg-emerald-700 disabled:opacity-60"
            title="File this root-cause analysis into the linked architecture's Memory so future investigations recall it"
          >
            {state === "saving" ? "Saving…" : "📚 Save to Case Law"}
          </button>
          {state === "error" && <div className="mt-1 text-[11px] text-red-600">{msg}</div>}
        </>
      )}
    </div>
  );
}

/** Right-side drawer rendering a deep-investigation: phase timeline, the branching
 * hypothesis tree with colored status pills, and the structured conclusion. */
function InvestigationPanel({
  investigation,
  live,
  messageId,
  pinned,
  onTogglePin,
  onClose,
}: {
  investigation: Investigation;
  live?: boolean;
  messageId?: string;
  pinned?: boolean;
  onTogglePin?: () => void;
  onClose: () => void;
}) {
  // Expand/collapse-all: bumping `v` remounts the tree with the chosen default state.
  const [treeMode, setTreeMode] = useState<{ open: boolean; v: number }>({ open: true, v: 0 });
  // Resizable, non-overlapping split panel: resizing shrinks the chat instead of covering it.
  const { width, handle } = useResizablePanel(INVESTIGATION_WIDTH_KEY, 420);

  const hyps = investigation.hypotheses ?? [];
  const childrenByParent: Record<string, HypothesisNode[]> = {};
  const roots: HypothesisNode[] = [];
  for (const h of hyps) {
    if (h.parent_id) (childrenByParent[h.parent_id] ??= []).push(h);
    else roots.push(h);
  }
  const PHASES: { key: string; label: string }[] = [
    { key: "research", label: "Incident research" },
    { key: "hypotheses", label: "Forming hypotheses" },
    { key: "validation", label: "Validating hypotheses" },
    { key: "conclusion", label: "Conclusion" },
  ];
  const reached = new Set((investigation.phases ?? []).map((p) => p.phase));
  const conclusion = investigation.conclusion;
  const validatingCount = hyps.filter((h) => h.status === "validating").length;
  const researchSummary =
    investigation.research ||
    (investigation.phases ?? []).find((p) => p.phase === "research")?.summary ||
    "";

  return (
    <div
      className="relative flex h-full shrink-0 flex-col border-l border-gray-200 bg-white"
      style={{ width }}
    >
      {/* Left-edge splitter to resize the panel (splits the chat, no overlap). */}
      {handle}
      <div className="flex items-center justify-between border-b border-gray-200 px-4 py-3">
        <div className="flex items-center gap-2">
          <SparkleIcon className="h-4 w-4 text-brand" />
          <span className="text-sm font-semibold text-gray-800">Deep investigation</span>
          {live && validatingCount > 1 ? (
            <span className="flex items-center gap-1 rounded-full bg-sky-100 px-2 py-0.5 text-[10px] font-medium text-sky-700" title="Sub-agents validating hypotheses in parallel">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-sky-500" />
              {validatingCount} sub-agents
            </span>
          ) : (
            live && (
              <span className="flex items-center gap-1 rounded-full bg-sky-100 px-2 py-0.5 text-[10px] font-medium text-sky-700">
                <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-sky-500" />
                Running
              </span>
            )
          )}
        </div>
        <div className="flex items-center gap-1">
          {onTogglePin && (
            <button
              onClick={onTogglePin}
              title={
                pinned
                  ? "Unpin — stop auto-opening this panel when switching chats"
                  : "Pin — keep this panel open and auto-reopen it when switching chats"
              }
              aria-label={pinned ? "Unpin panel" : "Pin panel"}
              aria-pressed={pinned}
              className={`rounded-lg p-1.5 transition ${
                pinned
                  ? "bg-brand/10 text-brand hover:bg-brand/20"
                  : "text-gray-400 hover:bg-gray-100 hover:text-gray-700"
              }`}
            >
              <svg
                className="h-4 w-4"
                viewBox="0 0 20 20"
                fill={pinned ? "currentColor" : "none"}
                stroke="currentColor"
                strokeWidth="1.5"
              >
                <path
                  d="M12.5 2.5l5 5-3 1-3.5 3.5-.5 4-2-2-3.5 3.5M7.5 12.5l-4-4 3.5-3.5 4-.5L14.5 1"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </button>
          )}
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-gray-400 transition hover:bg-gray-100 hover:text-gray-700"
            aria-label="Close"
          >
            <svg className="h-4 w-4" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
              <path d="M5 5l10 10M15 5L5 15" strokeLinecap="round" />
            </svg>
          </button>
        </div>
      </div>

      <div className="flex-1 space-y-4 overflow-y-auto p-4">
        {/* War room — specialist agent roster (when agents were dispatched) */}
        {(investigation.agents?.length ?? 0) > 0 && (
          <div>
            <div className="mb-1.5 flex items-center gap-1.5">
              <span className="text-[11px] font-semibold uppercase tracking-wide text-gray-400">
                War room
              </span>
              <span className="rounded-full bg-gray-100 px-1.5 text-[10px] text-gray-500">
                {investigation.agents!.length} agents
              </span>
            </div>
            <div className="grid grid-cols-1 gap-1.5">
              {investigation.agents!.map((a) => (
                <WarRoomAgentCard
                  key={a.id}
                  agent={a}
                  hyps={hyps.filter((h) => h.agent === a.id)}
                  activity={investigation.agentActivity?.[a.id]}
                  live={!!live}
                />
              ))}
            </div>
          </div>
        )}

        {/* Phase timeline */}
        <ol className="space-y-1.5">
          {PHASES.map((p) => {
            const done = reached.has(p.key);
            const isLast = !reached.has(PHASES[PHASES.indexOf(p) + 1]?.key);
            const active = live && done && isLast;
            return (
              <li key={p.key} className="flex items-center gap-2 text-xs">
                <span
                  className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[9px] ${
                    done ? "bg-brand text-white" : "bg-gray-200 text-gray-400"
                  }`}
                >
                  {active ? "•" : done ? "✓" : ""}
                </span>
                <span className={done ? "font-medium text-gray-700" : "text-gray-400"}>{p.label}</span>
              </li>
            );
          })}
        </ol>

        {/* Research summary */}
        {researchSummary && (
          <details className="rounded-lg border border-gray-200 bg-gray-50/60 p-2.5" open={!conclusion}>
            <summary className="cursor-pointer text-[11px] font-semibold uppercase tracking-wide text-gray-400">
              Research findings
            </summary>
            <p className="mt-1.5 whitespace-pre-wrap wrap-break-word text-[12px] leading-relaxed text-gray-600">
              {researchSummary}
            </p>
          </details>
        )}

        {/* Hypothesis tree */}
        {roots.length > 0 && (
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wide text-gray-400">
                Hypotheses
              </span>
              <div className="flex items-center gap-1 text-[10px]">
                <button
                  onClick={() => setTreeMode({ open: true, v: treeMode.v + 1 })}
                  className="rounded-sm px-1.5 py-0.5 text-gray-500 transition hover:bg-gray-100"
                >
                  Expand all
                </button>
                <button
                  onClick={() => setTreeMode({ open: false, v: treeMode.v + 1 })}
                  className="rounded-sm px-1.5 py-0.5 text-gray-500 transition hover:bg-gray-100"
                >
                  Collapse all
                </button>
              </div>
            </div>
            <div className="space-y-1.5">
              {roots.map((r) => (
                <HypothesisTreeNode
                  key={`${r.id}-${treeMode.v}`}
                  node={r}
                  childrenByParent={childrenByParent}
                  forceOpen={treeMode.v > 0 ? treeMode.open : undefined}
                />
              ))}
            </div>
          </div>
        )}

        {/* Conclusion */}
        {conclusion && (
          <div className="rounded-xl border border-emerald-200 bg-emerald-50/60 p-3">
            <div className="mb-1 flex items-center justify-between">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-emerald-700">
                Conclusion
              </div>
              {(() => {
                const conf = investigationConfidence(hyps, conclusion);
                const band = conf >= 75 ? "bg-emerald-500" : conf >= 50 ? "bg-amber-500" : "bg-orange-500";
                return (
                  <div className="flex items-center gap-1.5" title="Heuristic confidence from how the hypotheses resolved">
                    <span className="h-1.5 w-12 overflow-hidden rounded-full bg-emerald-100">
                      <span className={`block h-full ${band}`} style={{ width: `${conf}%` }} />
                    </span>
                    <span className="text-[11px] font-semibold tabular-nums text-emerald-700">{conf}%</span>
                  </div>
                );
              })()}
            </div>
            <div className="text-sm font-semibold wrap-break-word text-gray-800">{conclusion.root_cause}</div>
            {conclusion.summary && (
              <p className="mt-1 wrap-break-word text-[12px] leading-relaxed text-gray-600">{conclusion.summary}</p>
            )}
            {conclusion.evidence?.length > 0 && (
              <div className="mt-2">
                <div className="text-[11px] font-medium text-gray-500">Evidence</div>
                <ul className="mt-0.5 list-disc wrap-break-word pl-4 text-[12px] text-gray-600">
                  {conclusion.evidence.map((e, i) => (
                    <li key={i}>{e}</li>
                  ))}
                </ul>
              </div>
            )}
            {conclusion.actions?.length > 0 && (
              <div className="mt-2">
                <div className="text-[11px] font-medium text-gray-500">Recommended actions</div>
                <ul className="mt-0.5 list-disc wrap-break-word pl-4 text-[12px] text-gray-600">
                  {conclusion.actions.map((a, i) => (
                    <li key={i}>{a}</li>
                  ))}
                </ul>
              </div>
            )}
            {messageId && !live && (conclusion.root_cause || "").trim() &&
              (conclusion.root_cause || "").trim().toLowerCase() !== "inconclusive" && (
                <SaveToCaseLaw messageId={messageId} />
              )}
          </div>
        )}

        {roots.length === 0 && !conclusion && live && (
          <div className="flex items-center gap-2 text-xs text-gray-400">
            <Spinner className="h-3.5 w-3.5 text-gray-400" />
            Gathering context and forming hypotheses…
          </div>
        )}
      </div>
    </div>
  );
}

/** Tenant (Azure connection) selector for the composer. Lets the user choose which
 * connected Azure tenant a prompt runs against; the choice persists on the chat. */
function TenantPicker({
  tenants,
  activeId,
  onPick,
}: {
  tenants: TenantOption[];
  activeId?: string;
  onPick: (id: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const active = tenants.find((t) => t.id === activeId);

  useEffect(() => {
    function onDoc(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    }
    if (open) document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, [open]);

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen((o) => !o)}
        title="Azure tenant for this chat"
        className="flex h-9 items-center gap-1.5 rounded-full px-3 text-xs font-medium text-gray-600 transition hover:bg-gray-100"
      >
        <span className="text-[13px]">🏢</span>
        <span className="max-w-[140px] truncate">
          {active?.display_name ?? "Select tenant"}
        </span>
        <svg className="h-3 w-3 text-gray-400" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
          <path d="M6 8l4 4 4-4" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>
      {open && (
        <div className="absolute bottom-11 left-0 z-20 w-64 rounded-xl border bg-white p-1.5 shadow-lg">
          <div className="px-2 py-1 text-[11px] font-medium uppercase tracking-wide text-gray-400">
            Azure tenant
          </div>
          {tenants.map((t) => (
            <button
              key={t.id}
              onClick={() => {
                onPick(t.id);
                setOpen(false);
              }}
              className={`flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left text-sm transition hover:bg-gray-100 ${
                t.id === activeId ? "bg-brand/5 text-brand" : "text-gray-700"
              }`}
            >
              <span className="min-w-0">
                <span className="block truncate font-medium">{t.display_name}</span>
                <span className="block truncate text-[11px] text-gray-400">{t.tenant_id}</span>
              </span>
              <span className="flex shrink-0 items-center gap-1">
                {t.read_only && (
                  <span className="rounded-sm bg-green-100 px-1 py-0.5 text-[9px] text-green-700">
                    RO
                  </span>
                )}
                <span
                  className={`inline-block h-2 w-2 rounded-full ${
                    t.status === "ok"
                      ? "bg-green-500"
                      : t.status === "error"
                        ? "bg-red-500"
                        : "bg-gray-300"
                  }`}
                />
              </span>
            </button>
          ))}
          <div className="mt-1 border-t px-2 pt-1.5 text-[11px] text-gray-400">
            Manage tenants in Settings → Azure Tenants
          </div>
        </div>
      )}
    </div>
  );
}

/** Live or collapsed timeline of the agent's reasoning + tool calls. */
const ActivityPane = memo(function ActivityPane({
  steps,
  live,
  workspaces = [],
  defaultWorkspaceId,
  onInspectInDrawer,
}: {
  steps: Step[];
  live: boolean;
  workspaces?: SentinelWorkspace[];
  defaultWorkspaceId?: string;
  onInspectInDrawer?: (patch?: Partial<Omit<KqlWorkbenchLaunchState, "nonce">>) => void;
}) {
  // Expanded while the turn is live so the agent's thinking is visible as it works, then
  // auto-collapsed once the response completes to keep the transcript scannable. The user
  // can still expand it manually via the header (and a manual toggle is respected).
  const [open, setOpen] = useState(live);
  const [expandAllKql, setExpandAllKql] = useState(false);
  const userToggledRef = useRef(false);
  const prevLiveRef = useRef(live);
  useEffect(() => {
    if (prevLiveRef.current && !live && !userToggledRef.current) setOpen(false);
    prevLiveRef.current = live;
  }, [live]);

  const toolCount = steps.filter((s) => s.kind === "tool" && !s.discovery).length;
  const kqlStepCount = steps.filter((s) => s.kind === "tool" && isSentinelOrKqlToolStep(s)).length;
  const unrecoveredErrorSteps: Extract<Step, { kind: "tool" }>[] = [];
  let recoveredErrorCount = 0;
  steps.forEach((s, idx) => {
    if (s.kind !== "tool" || s.status !== "error") return;
    const recoveredLater = steps
      .slice(idx + 1)
      .some((later) => later.kind === "tool" && later.name === s.name && later.status === "done");
    if (recoveredLater) {
      recoveredErrorCount += 1;
    } else {
      unrecoveredErrorSteps.push(s);
    }
  });
  const artifacts = steps.flatMap((s) => s.kind === "tool" ? (s.artifacts ?? []) : []);
  const header = live
    ? "Working…"
    : `Thinking Process · ${toolCount} Step${toolCount === 1 ? "" : "s"}`;

  return (
    <div className="rounded-lg border border-gray-200 bg-gray-50/70">
      {/* Prominent failure banner only for unrecovered tool failures; self-repaired retries
          (where a subsequent call to the same tool succeeded) stay inside the timeline with a subtle badge. */}
      {unrecoveredErrorSteps.length > 0 && (
        <div className="m-2 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-800">
          <div className="flex items-center gap-1.5 font-semibold">
            <span aria-hidden>⚠️</span>
            {unrecoveredErrorSteps.length === 1
              ? `Tool failed: ${toolDisplayName(unrecoveredErrorSteps[0].name)}`
              : `${unrecoveredErrorSteps.length} tools failed`}
          </div>
          {unrecoveredErrorSteps.map((s, i) => (
            <div key={i} className="mt-1 wrap-break-word text-[11px] leading-snug text-red-700">
              <span className="font-mono font-medium">{toolDisplayName(s.name)}</span>
              {s.summary ? ` — ${s.summary.replace(/^Error:\s*/i, "")}` : ""}
            </div>
          ))}
        </div>
      )}
      {artifacts.length > 0 && (
        <div className="m-2 flex flex-wrap gap-1.5 rounded-lg border border-blue-200 bg-blue-50/70 px-2.5 py-2">
          {artifacts.map((artifact) => (
            <a
              key={artifact.artifact_id}
              href={artifactHref(artifact.url)}
              download={artifact.filename}
              className="rounded-md border border-blue-200 bg-white px-2 py-1 text-[11px] font-medium text-blue-700 hover:bg-blue-100"
            >
              ↓ {artifact.label}
            </a>
          ))}
        </div>
      )}
      <button
        onClick={() => {
          userToggledRef.current = true;
          setOpen((o) => !o);
        }}
        className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-gray-600"
      >
        {live ? (
          <span className="flex gap-0.5">
            <span className="h-1.5 w-1.5 animate-bounce rounded-full bg-brand [animation-delay:-0.3s]" />
            <span className="h-1.5 w-1.5 animate-bounce rounded-full bg-brand [animation-delay:-0.15s]" />
            <span className="h-1.5 w-1.5 animate-bounce rounded-full bg-brand" />
          </span>
        ) : (
          <span className="text-green-600">✓</span>
        )}
        <span>{header}</span>
        {!live && kqlStepCount > 0 && (
          <span className="rounded-full border border-sky-200 bg-sky-50 px-2 py-0.5 font-mono text-[10px] font-medium text-sky-800">
            ⚡ {kqlStepCount} KQL/Sentinel
          </span>
        )}
        {recoveredErrorCount > 0 && (
          <span
            title="An intermediate query or tool call hit an error and was automatically retried and resolved in a later step."
            className="rounded-full border border-amber-200 bg-amber-50 px-2 py-0.5 text-[10px] font-medium text-amber-800"
          >
            ↻ {recoveredErrorCount} self-repaired
          </span>
        )}
        <span className="ml-auto text-gray-400">{open ? "▲" : "▼ details"}</span>
      </button>

      {open && (
        <div className="space-y-2 px-3 pb-3">
          {kqlStepCount > 1 && (
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setExpandAllKql((v) => !v)}
                className="rounded-md border border-gray-200 bg-white px-2 py-0.5 text-[10px] font-medium text-gray-600 transition hover:bg-gray-100"
              >
                {expandAllKql ? "▾ Collapse all KQL" : `▸ Expand all KQL (${kqlStepCount})`}
              </button>
            </div>
          )}
          {steps.map((s, i) =>
            s.kind === "reasoning" ? (
              <div key={i} className="border-l-2 border-gray-200 pl-3 text-gray-500">
                <div className="prose-chat text-[11px]! leading-relaxed! text-gray-500!">
                  <Markdown>{s.text}</Markdown>
                </div>
              </div>
            ) : isSentinelOrKqlToolStep(s) ? (
              <SentinelKqlToolCard
                key={i}
                step={s}
                live={live}
                forceExpanded={expandAllKql}
                workspaces={workspaces}
                defaultWorkspaceId={defaultWorkspaceId}
                onInspectInDrawer={onInspectInDrawer}
              />
            ) : (
              <div key={i} className={`rounded-sm border px-3 py-2 text-xs ${s.status === "error" ? "border-red-300 bg-red-50" : "border-gray-200 bg-white"}`}>
                <div className="flex items-center gap-2">
                  {s.status === "running" && live ? (
                    <Spinner />
                  ) : s.status === "running" ? (
                    <span className="text-gray-300">◦</span>
                  ) : s.status === "error" ? (
                    <span className="text-red-600">✗</span>
                  ) : (
                    <span className="text-green-600">✓</span>
                  )}
                  <span className="font-mono font-medium text-gray-800">{toolDisplayName(s.name)}</span>
                  {s.status === "error" && (
                    <span className="rounded-sm bg-red-100 px-1.5 py-0.5 text-[10px] font-medium text-red-700">failed</span>
                  )}
                  {s.duration != null && (
                    <span className="text-gray-400">{formatDuration(s.duration)}</span>
                  )}
                </div>
                {s.args != null && !s.discovery && Object.keys(s.args as object).length > 0 && (
                  <pre className="mt-1 overflow-x-auto rounded-sm bg-gray-50 px-2 py-1 text-[11px] text-gray-500">
                    {JSON.stringify(s.args)}
                  </pre>
                )}
                {s.summary && (
                  <div className={`mt-1 ${s.status === "error" ? "text-red-700" : "text-gray-600"}`}>{s.summary}</div>
                )}
              </div>
            ),
          )}
        </div>
      )}
    </div>
  );
});

const SENTINEL_TOOL_NAMES = new Set([
  "query_kql",
  "sweep_indicator",
  "inspect_table_sample",
  "enrich_threat_intel",
  "check_watchlists",
  "get_incident_context",
  "list_incidents",
  "search_workspace_tables",
  "list_workspaces",
  "resolve_cloud_asset",
  "get_analytics_rule",
  "assess_cohort_baseline",
  "get_proactive_posture",
  "validate_dcr_kql",
  "plan_basic_log_query",
  "warroom_and_graph_context",
  "reconstruct_host_timeline",
  "hunt_fleet_command",
  "profile_aws_principal",
  "profile_identity_or_principal",
  "triage_email_and_saas_activity",
]);

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null;
}

function buildKqlTelemetryStats(d: {
  duration_ms?: number;
  result?: unknown;
  kql_stats?: KqlTelemetryStats | null;
  scanned_mb?: number;
  scanned_bytes?: number;
  row_count?: number;
  truncated?: boolean;
  portal_deeplink?: string;
  error_hint?: string;
  workspace_id?: string;
}): KqlTelemetryStats | undefined {
  let parsedResult: Record<string, unknown> | null = asRecord(d.result);
  if (!parsedResult && typeof d.result === "string" && d.result.trim().startsWith("{")) {
    try {
      parsedResult = asRecord(JSON.parse(d.result));
    } catch {
      parsedResult = null;
    }
  }
  const base = d.kql_stats ?? {};
  const scannedBytes =
    base.scanned_bytes ??
    d.scanned_bytes ??
    (typeof parsedResult?.scanned_bytes === "number" ? parsedResult.scanned_bytes : undefined);
  const scannedMb =
    base.scanned_mb ??
    d.scanned_mb ??
    (typeof parsedResult?.scanned_mb === "number"
      ? parsedResult.scanned_mb
      : scannedBytes !== undefined
        ? Number((scannedBytes / (1024 * 1024)).toFixed(2))
        : undefined);
  const rowCount =
    base.row_count ??
    d.row_count ??
    (typeof parsedResult?.row_count === "number"
      ? parsedResult.row_count
      : typeof parsedResult?.total_hits === "number"
        ? parsedResult.total_hits
        : undefined);
  const execMs =
    base.execution_ms ??
    (typeof parsedResult?.execution_ms === "number"
      ? parsedResult.execution_ms
      : typeof parsedResult?.duration_ms === "number"
        ? parsedResult.duration_ms
        : d.duration_ms);
  const portalDeeplink =
    base.portal_deeplink ??
    d.portal_deeplink ??
    (typeof parsedResult?.portal_deeplink === "string" ? parsedResult.portal_deeplink : undefined);
  const errorHint =
    base.error_hint ??
    d.error_hint ??
    (typeof parsedResult?.error_hint === "string" ? parsedResult.error_hint : undefined);
  const generatedKql =
    base.generated_kql ??
    (typeof parsedResult?.generated_kql === "string" ? parsedResult.generated_kql : undefined);
  const kql =
    base.kql ?? (typeof parsedResult?.kql === "string" ? parsedResult.kql : undefined);
  const workspaceId =
    base.workspace_id ??
    d.workspace_id ??
    (typeof parsedResult?.workspace_id === "string" ? parsedResult.workspace_id : undefined);
  const truncated =
    base.truncated ??
    d.truncated ??
    (typeof parsedResult?.truncated === "boolean" ? parsedResult.truncated : undefined);
  const columns = Array.isArray(parsedResult?.columns)
    ? (parsedResult.columns as { name: string; type: string }[])
    : base.columns;
  const rows = Array.isArray(parsedResult?.rows)
    ? (parsedResult.rows as Record<string, unknown>[])
    : base.rows;

  if (
    d.kql_stats ||
    scannedMb !== undefined ||
    rowCount !== undefined ||
    portalDeeplink ||
    errorHint ||
    generatedKql ||
    kql ||
    rows
  ) {
    return {
      workspace_id: workspaceId,
      kql,
      generated_kql: generatedKql,
      execution_ms: execMs,
      scanned_bytes: scannedBytes,
      scanned_mb: scannedMb,
      row_count: rowCount,
      truncated,
      portal_deeplink: portalDeeplink,
      error_hint: errorHint,
      columns,
      rows,
    };
  }
  return undefined;
}

function looksLikeKqlQuery(val: unknown): val is string {
  if (typeof val !== "string") return false;
  const trimmed = val.trim();
  if (!trimmed || trimmed.length < 10) return false;
  return trimmed.includes("|") || /\b(where|summarize|project|extend|take|limit|join|union)\b/i.test(trimmed);
}

function formatToolStepSummary(summary: string | undefined): string {
  if (!summary) return "";
  const trimmed = summary.trim();
  if (trimmed.startsWith("Error: {")) {
    const jsonPart = trimmed.slice("Error:".length).trim();
    try {
      const parsed = JSON.parse(jsonPart) as Record<string, unknown>;
      const msg = parsed.error || parsed.detail || parsed.message;
      if (typeof msg === "string" && msg.trim()) return `Error: ${msg.trim()}`;
    } catch {
      const mErr = /"(?:error|detail|message)"\s*:\s*"([^"]+)"/.exec(jsonPart);
      if (mErr?.[1]) return `Error: ${mErr[1]}`;
      if (jsonPart.includes('"ok": false') && jsonPart.includes('"workspace_id"')) {
        return "Error: Sentinel Log Analytics query failed (workspace credentials or bearer token may be expired).";
      }
    }
  }
  return summary;
}

function isSentinelOrKqlToolStep(s: Extract<Step, { kind: "tool" }>): boolean {
  if (s.discovery) return false;
  const name = (s.name || "").trim();
  if (name.startsWith("sentinel_") || SENTINEL_TOOL_NAMES.has(name)) return true;
  if (s.kql_stats) return true;
  const args = asRecord(s.args);
  if (args && (typeof args.kql === "string" || looksLikeKqlQuery(args.query))) return true;
  return false;
}

const KQL_KEYWORD_RE =
  /(\/\/[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:let|where|summarize|extend|project|project-away|project-rename|order|sort|by|top|take|limit|join|kind|on|union|isfuzzy|mv-expand|parse_json|tostring|toint|tolong|todatetime|ago|now|bin|count|countif|sum|min|max|avg|dcount|make_set|make_list|arg_max|arg_min|iff|iif|ipv4_is_in_range|contains|has|startswith|endswith|in|and|or|not|asc|desc|getschema)\b|\||\b\d+(?:\.\d+)?[dhms]?\b)/gi;

function KqlSyntaxHighlight({ code }: { code: string }) {
  const tokens = useMemo(() => {
    const parts: { text: string; cls: string }[] = [];
    let lastIdx = 0;
    for (const match of code.matchAll(KQL_KEYWORD_RE)) {
      const idx = match.index ?? 0;
      if (idx > lastIdx) {
        parts.push({ text: code.slice(lastIdx, idx), cls: "text-slate-200" });
      }
      const tok = match[0];
      let cls = "text-sky-300 font-semibold";
      if (tok.startsWith("//")) cls = "text-slate-500 italic";
      else if (tok.startsWith('"') || tok.startsWith("'")) cls = "text-amber-300";
      else if (tok === "|") cls = "text-violet-400 font-bold";
      else if (/^\d/.test(tok)) cls = "text-emerald-300";
      parts.push({ text: tok, cls });
      lastIdx = idx + tok.length;
    }
    if (lastIdx < code.length) {
      parts.push({ text: code.slice(lastIdx), cls: "text-slate-200" });
    }
    return parts;
  }, [code]);

  return (
    <pre className="max-h-44 overflow-auto rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-[11px] leading-relaxed">
      <code>
        {tokens.map((p, idx) => (
          <span key={idx} className={p.cls}>
            {p.text}
          </span>
        ))}
      </code>
    </pre>
  );
}

function buildFallbackPortalUrl(ws?: SentinelWorkspace): string | undefined {
  if (!ws || ws.is_demo) return undefined;
  if (ws.subscription_id && ws.resource_group && ws.workspace_name) {
    const resourceId = `/subscriptions/${ws.subscription_id}/resourceGroups/${ws.resource_group}/providers/Microsoft.OperationalInsights/workspaces/${ws.workspace_name}`;
    return `https://portal.azure.com/#blade/Microsoft_OperationsManagementSuite_Workspace/LogsBlade/resourceId/${encodeURIComponent(resourceId)}`;
  }
  return undefined;
}

const SentinelToolCardsStrip = memo(function SentinelToolCardsStrip({
  steps,
  live,
  workspaces,
  defaultWorkspaceId,
  onInspectInDrawer,
}: {
  steps: Step[];
  live: boolean;
  workspaces: SentinelWorkspace[];
  defaultWorkspaceId?: string;
  onInspectInDrawer?: (patch?: Partial<Omit<KqlWorkbenchLaunchState, "nonce">>) => void;
}) {
  const [livePreviewOpen, setLivePreviewOpen] = useState(false);
  const [expandAllKql, setExpandAllKql] = useState(false);
  const kqlSteps = steps.filter(
    (s): s is Extract<Step, { kind: "tool" }> => s.kind === "tool" && isSentinelOrKqlToolStep(s),
  );
  if (kqlSteps.length === 0) return null;

  if (live) {
    const runningSteps = kqlSteps.filter((s) => s.status === "running").slice(-2);
    const completedSteps = kqlSteps.filter((s) => s.status !== "running");
    return (
      <div className="space-y-1.5">
        {runningSteps.map((s, idx) => (
          <SentinelKqlToolCard
            key={s.toolCallId ?? `run-${s.name}-${idx}`}
            step={s}
            live
            workspaces={workspaces}
            defaultWorkspaceId={defaultWorkspaceId}
            onInspectInDrawer={onInspectInDrawer}
          />
        ))}
        {completedSteps.length > 0 && (
          <div className="rounded-lg border border-slate-200 bg-slate-50/80 px-3 py-1.5 text-xs">
            <button
              type="button"
              onClick={() => setLivePreviewOpen((v) => !v)}
              className="flex w-full items-center gap-2 text-left font-medium text-slate-600"
            >
              <span className="text-emerald-600">⚡</span>
              <span>
                {completedSteps.length} completed Sentinel / KQL execution{completedSteps.length === 1 ? "" : "s"}
              </span>
              <span className="ml-auto text-[11px] text-slate-400">
                {livePreviewOpen ? "▲ hide" : "▼ preview"}
              </span>
            </button>
            {livePreviewOpen && (
              <div className="mt-2 space-y-1.5">
                {completedSteps.map((s, idx) => (
                  <SentinelKqlToolCard
                    key={s.toolCallId ?? `done-${s.name}-${idx}`}
                    step={s}
                    live={false}
                    workspaces={workspaces}
                    defaultWorkspaceId={defaultWorkspaceId}
                    onInspectInDrawer={onInspectInDrawer}
                  />
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-1.5">
      {kqlSteps.length > 1 && (
        <div className="flex justify-end">
          <button
            type="button"
            onClick={() => setExpandAllKql((v) => !v)}
            className="rounded-md border border-gray-200 bg-white px-2 py-0.5 text-[10px] font-medium text-gray-600 transition hover:bg-gray-100"
          >
            {expandAllKql ? "▾ Collapse all KQL" : `▸ Expand all KQL (${kqlSteps.length})`}
          </button>
        </div>
      )}
      {kqlSteps.map((s, idx) => (
        <SentinelKqlToolCard
          key={s.toolCallId ?? `${s.name}-${idx}`}
          step={s}
          live={live}
          forceExpanded={expandAllKql}
          workspaces={workspaces}
          defaultWorkspaceId={defaultWorkspaceId}
          onInspectInDrawer={onInspectInDrawer}
        />
      ))}
    </div>
  );
});

function SentinelKqlToolCard({
  step,
  live,
  forceExpanded = false,
  workspaces = [],
  defaultWorkspaceId,
  onInspectInDrawer,
}: {
  step: Extract<Step, { kind: "tool" }>;
  live: boolean;
  forceExpanded?: boolean;
  workspaces?: SentinelWorkspace[];
  defaultWorkspaceId?: string;
  onInspectInDrawer?: (patch?: Partial<Omit<KqlWorkbenchLaunchState, "nonce">>) => void;
}) {
  const qc = useQueryClient();
  const execCtx = useContext(ExecContext);
  const [detailsOpen, setDetailsOpen] = useState(Boolean(live && step.status === "running"));
  const [pinState, setPinState] = useState<"" | "pinning" | "pinned" | "error">("");
  const [pinnedDigest, setPinnedDigest] = useState("");
  const [pinError, setPinError] = useState("");
  const isExpanded = forceExpanded || detailsOpen || pinState === "pinned" || pinState === "error";

  const args = asRecord(step.args);
  const stats = step.kql_stats ?? undefined;
  const isKqlTool =
    /(kql|query_logs|log_analytics)/i.test(step.name || "") ||
    typeof args?.kql === "string" ||
    Boolean(stats?.kql || stats?.generated_kql) ||
    looksLikeKqlQuery(args?.query);
  const rawKql =
    (typeof args?.kql === "string" && args.kql) ||
    (isKqlTool && typeof args?.query === "string" && args.query) ||
    stats?.kql ||
    stats?.generated_kql ||
    (typeof args?.table_name === "string"
      ? `${args.table_name} | where TimeGenerated > ago(24h) | take ${typeof args.sample_rows === "number" ? args.sample_rows : 3}`
      : "");
  const indicator = typeof args?.indicator === "string" ? args.indicator : "";
  const timespan =
    (typeof args?.timespan === "string" && args.timespan) ||
    (typeof args?.lookback === "string" && args.lookback) ||
    stats?.timespan ||
    "24h";
  const wsId =
    (typeof args?.workspace_id === "string" && args.workspace_id) ||
    stats?.workspace_id ||
    defaultWorkspaceId ||
    workspaces[0]?.id ||
    "";
  const matchedWs = workspaces.find((w) => w.id === wsId);

  const execMs = stats?.execution_ms ?? step.duration;
  const scannedMb =
    stats?.scanned_mb ??
    (stats?.scanned_bytes !== undefined
      ? Number((stats.scanned_bytes / (1024 * 1024)).toFixed(2))
      : undefined);
  const rowCount = stats?.row_count ?? stats?.total_hits;
  const portalUrl = stats?.portal_deeplink || buildFallbackPortalUrl(matchedWs);

  const telemetryParts: string[] = [];
  if (execMs !== undefined) telemetryParts.push(`${Math.round(execMs)} ms`);
  if (scannedMb !== undefined) telemetryParts.push(`${scannedMb.toFixed(1)} MB scanned`);
  if (rowCount !== undefined) telemetryParts.push(`${rowCount.toLocaleString()} rows`);

  const targetTab: KqlWorkbenchTab =
    !rawKql && indicator && step.name.includes("sweep") ? "sweep" : "runner";

  async function handlePinEvidence() {
    if (!wsId) return;
    setPinState("pinning");
    setPinError("");
    setPinnedDigest("");
    try {
      const effectiveKql =
        rawKql.trim() ||
        (indicator
          ? `search "${indicator.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`
          : `// ${step.name}`);
      const res = await api.captureKqlEvidence({
        workspace_id: wsId,
        title: `Hunt Chat — ${step.name}${indicator ? ` (${indicator})` : ""}`,
        kql_query: effectiveKql,
        timespan,
        rows: stats?.rows ?? [],
        columns: stats?.columns ?? [],
      });
      setPinnedDigest(res.sha256_digest || res.item?.sha256_digest || res.item?.sha256 || "");
      setPinState("pinned");
      void qc.invalidateQueries({ queryKey: ["evidence"] });
      void qc.invalidateQueries({ queryKey: ["evidence-list"] });
    } catch (err) {
      setPinState("error");
      setPinError(formatError(err));
    }
  }

  return (
    <div
      className={`rounded-xl border px-3 py-2 text-xs shadow-2xs ${
        step.status === "error"
          ? "border-red-300 bg-red-50/70"
          : "border-slate-200 bg-white"
      }`}
    >
      <div
        onClick={() => setDetailsOpen((v) => !v)}
        className="flex cursor-pointer flex-wrap items-center justify-between gap-2 select-none"
      >
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          {step.status === "running" && live ? (
            <Spinner className="h-3.5 w-3.5 text-brand" />
          ) : step.status === "error" ? (
            <span className="font-bold text-red-600">✗</span>
          ) : (
            <span className="font-bold text-emerald-600">⚡</span>
          )}
          <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800">
            {step.name}
          </span>
          {matchedWs && (
            <span className="rounded-full border border-gray-200 bg-gray-50 px-2 py-0.5 text-[10px] text-gray-600">
              {matchedWs.display_name}
            </span>
          )}
          {indicator && !rawKql && (
            <span className="rounded-full border border-brand/25 bg-brand/5 px-2 py-0.5 font-mono text-[10px] font-medium text-brand">
              IOC: {indicator}
            </span>
          )}
        </div>

        {/* Crisp KQL Telemetry Pill + Expand Toggle */}
        <div className="flex flex-wrap items-center gap-1.5">
          {telemetryParts.length > 0 && (
            <span className="rounded-full border border-sky-200 bg-sky-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-sky-900">
              {telemetryParts.join(" · ")}
            </span>
          )}
          {stats?.truncated && (
            <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-800">
              truncated
            </span>
          )}
          <span className="text-[10px] font-medium text-gray-400">
            {isExpanded ? "▾ Hide" : "▸ KQL"}
          </span>
        </div>
      </div>

      {isExpanded && (
        <>
          {rawKql && (
            <div className="mt-2">
              <KqlSyntaxHighlight code={rawKql} />
            </div>
          )}

          {stats?.error_hint && (
            <div className="mt-2 rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-900">
              <span className="font-semibold">🪄 Self-Repair Hint: </span>
              {stats.error_hint}
            </div>
          )}

          {step.summary && (() => {
            const displaySummary = formatToolStepSummary(step.summary);
            const isTokenExpired = /token expired|refreshworkspace|expired at/i.test(displaySummary);
            return (
              <div className={`mt-1.5 flex flex-wrap items-center gap-2 text-[11px] ${step.status === "error" ? "text-red-700" : "text-gray-600"}`}>
                <span>{displaySummary}</span>
                {step.status === "error" && isTokenExpired && (
                  <a
                    href="/admin/workspaces"
                    className="inline-flex items-center gap-1 rounded-md border border-red-300 bg-white px-2 py-0.5 font-semibold text-red-700 hover:bg-red-50"
                  >
                    🔑 Refresh Workspace Token →
                  </a>
                )}
              </div>
            );
          })()}

          {/* Action Buttons */}
          <div className="mt-2.5 flex flex-wrap items-center gap-1.5 border-t border-gray-100 pt-2">
            {onInspectInDrawer && (Boolean(rawKql) || (Boolean(indicator) && step.name.includes("sweep"))) && (
              <button
                type="button"
                onClick={() =>
                  onInspectInDrawer({
                    tab: targetTab,
                    workspaceId: wsId || undefined,
                    kql: rawKql || undefined,
                    timespan,
                    indicator: indicator || undefined,
                    initialResult: stats?.rows
                      ? {
                          workspace_id: wsId,
                          row_count: stats.row_count ?? stats.rows.length,
                          truncated: Boolean(stats.truncated),
                          execution_ms: stats.execution_ms ?? step.duration ?? 0,
                          scanned_bytes: stats.scanned_bytes ?? 0,
                          scanned_mb: stats.scanned_mb ?? 0,
                          portal_deeplink: stats.portal_deeplink ?? "",
                          columns: stats.columns ?? [],
                          rows: stats.rows,
                          error_hint: stats.error_hint,
                        }
                      : undefined,
                  })
                }
                className="rounded-lg border border-brand/30 bg-brand/5 px-2.5 py-1 text-[11px] font-semibold text-brand transition hover:bg-brand/10"
              >
                ⚡ Inspect in KQL Drawer
              </button>
            )}

            <button
              type="button"
              onClick={() => void handlePinEvidence()}
              disabled={!wsId || pinState === "pinning" || pinState === "pinned"}
              className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition disabled:opacity-50 ${
                pinState === "pinned"
                  ? "border-emerald-300 bg-emerald-50 text-emerald-700"
                  : pinState === "error"
                    ? "border-red-300 bg-red-50 text-red-700"
                    : "border-gray-200 bg-white text-gray-700 hover:bg-gray-50"
              }`}
            >
              {pinState === "pinning"
                ? "Pinning…"
                : pinState === "pinned"
                  ? "✓ Pinned to Evidence Locker"
                  : pinState === "error"
                    ? "⚠ Pin Failed"
                    : "📌 Pin to Evidence Locker"}
            </button>

            {execCtx.openIncidentHubModal && rawKql && (
              <button
                type="button"
                onClick={() =>
                  execCtx.openIncidentHubModal?.({
                    mode: "save_query",
                    queryText: rawKql,
                    language: "kql",
                    suggestedTitle: `${step.name}${indicator ? ` (${indicator})` : ""}`,
                    workspaceId: wsId || undefined,
                    chatId: execCtx.chatId,
                    defaultCaseId: execCtx.caseId,
                    rowCount: rowCount ?? null,
                    bytesScanned: stats?.scanned_bytes ?? null,
                    durationMs: execMs !== undefined ? Math.round(execMs) : null,
                    sampleRows: stats?.rows?.slice(0, 10),
                  })
                }
                className="rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-[11px] font-semibold text-indigo-800 transition hover:bg-indigo-100"
                title="Save this executed KQL query to an Incident Workspace Playbook"
              >
                💾 Save to Incident
              </button>
            )}

            {isKqlTool && portalUrl ? (
              <a
                href={portalUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="rounded-lg border border-gray-200 bg-white px-2.5 py-1 text-[11px] font-medium text-gray-700 transition hover:bg-gray-50"
              >
                ↗ Open in Sentinel Portal
              </a>
            ) : isKqlTool ? (
              <button
                type="button"
                disabled
                title={
                  matchedWs?.is_demo
                    ? "Synthetic demo workspace runs locally without an Azure Portal blade"
                    : "Run in KQL Drawer or connect a live Sentinel workspace to open in Azure Portal"
                }
                className="rounded-lg border border-gray-200 bg-gray-50 px-2.5 py-1 text-[11px] text-gray-400 opacity-70"
              >
                ↗ Open in Sentinel Portal
              </button>
            ) : null}
          </div>
        </>
      )}

      {pinState === "pinned" && (
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-2.5 py-1.5 text-[11px] text-emerald-900">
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
            Evidence Locker →
          </Link>
        </div>
      )}

      {pinState === "error" && pinError && (
        <div className="mt-1.5 text-[11px] text-red-600">Could not pin snapshot: {pinError}</div>
      )}
    </div>
  );
}

const PROVIDER_LABELS: Record<string, string> = {
  openai: "OpenAI",
  github: "GitHub Models",
  github_copilot: "GitHub Copilot",
  ollama: "Ollama",
  chatgpt: "ChatGPT Codex",
  azure_openai: "Azure OpenAI",
  azure_foundry: "Azure Foundry",
  claude: "Claude",
  claude_oauth: "Claude OAuth",
  gemini: "Google Gemini",
  grok: "Grok",
  mistral: "Mistral",
  openrouter: "OpenRouter",
  lmstudio: "LM Studio",
};

// Providers whose credential is a stored API key (so "needs setup" applies if absent).
// OAuth/local providers are usable without a stored key, so they're excluded.
const KEY_BASED_PROVIDERS = new Set([
  "openai",
  "github",
  "azure_openai",
  "azure_foundry",
  "claude",
  "gemini",
  "grok",
  "mistral",
  "openrouter",
]);

const RECENT_MODELS_KEY = "saw.recentModels.v1";

type RecentModel = { provider: string; model: string };

function loadRecentModels(): RecentModel[] {
  try {
    const v = JSON.parse(localStorage.getItem(RECENT_MODELS_KEY) || "[]");
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}

function pushRecentModel(provider: string, model: string): RecentModel[] {
  const list = loadRecentModels().filter(
    (r) => !(r.provider === provider && r.model === model),
  );
  list.unshift({ provider, model });
  const capped = list.slice(0, 5);
  try {
    localStorage.setItem(RECENT_MODELS_KEY, JSON.stringify(capped));
  } catch {
    /* ignore quota */
  }
  return capped;
}

/** Claude-style model picker: recently used, providers › models flyout, and Configure…. */
function ModelPicker({
  provider,
  model,
  onPick,
  dropUp,
  variant = "pill",
}: {
  provider?: string | null;
  model?: string | null;
  onPick?: (provider: string, model: string) => void;
  dropUp?: boolean;
  variant?: "pill" | "bare" | "retry";
}) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const cfg = useQuery({ queryKey: ["llmConfig"], queryFn: api.llmConfig });
  const [open, setOpen] = useState(false);
  const [flyout, setFlyout] = useState<string | null>(null);
  const [models, setModels] = useState<Record<string, string[]>>({});
  const [loading, setLoading] = useState<string | null>(null);
  const [recent, setRecent] = useState<RecentModel[]>(loadRecentModels);
  const [busy, setBusy] = useState(false);

  const label = (provider && PROVIDER_LABELS[provider]) || provider || "Select model";

  // Providers known to the backend, in our preferred display order. Hide providers
  // that still need credential setup or have been disabled in admin — the user can
  // still add/enable them via Configure…
  const orderedIds = Object.keys(PROVIDER_LABELS).filter(
    (id) => cfg.data?.providers[id] && !needsSetup(id) && !cfg.data?.providers[id]?.disabled,
  );

  // Recently used, excluding models whose provider is now hidden (disabled/needs
  // setup). Show only the last 3 most-recently-used.
  const visibleRecent = recent
    .filter((r) => orderedIds.includes(r.provider))
    .slice(0, 3);

  async function loadModels(pid: string) {
    if (models[pid]) return;
    setLoading(pid);
    try {
      const res = await api.llmModels(pid);
      setModels((m) => ({ ...m, [pid]: res.models }));
    } catch {
      /* ignore */
    } finally {
      setLoading(null);
    }
  }

  async function pick(pid: string, m: string) {
    setBusy(true);
    try {
      // Apply the chosen model via the parent. An active chat keeps it as its OWN
      // per-chat model; the welcome screen (no chat yet) sets the global default so the
      // next new chat inherits it. Picking a model never silently changes the global
      // default mid-conversation — that is only set explicitly (on the welcome screen,
      // or in Settings → AI Providers → "Set as default").
      onPick?.(pid, m);
      setRecent(pushRecentModel(pid, m));
      qc.invalidateQueries({ queryKey: ["activeLlm"] });
      qc.invalidateQueries({ queryKey: ["llmConfig"] });
      qc.invalidateQueries({ queryKey: ["chats"] });
    } catch {
      /* ignore */
    } finally {
      setBusy(false);
      setOpen(false);
      setFlyout(null);
    }
  }

  function needsSetup(pid: string): boolean {
    return KEY_BASED_PROVIDERS.has(pid) && !cfg.data?.providers[pid]?.has_key;
  }

  return (
    <div className="relative">
      {variant === "retry" ? (
        <button
          onClick={() => setOpen((o) => !o)}
          className="flex items-center gap-1 rounded-md px-1.5 py-1 text-xs text-gray-500 transition hover:bg-gray-100 hover:text-gray-700"
          title="Retry with a different model"
        >
          {busy ? (
            <span className="animate-spin">⟳</span>
          ) : (
            <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
              <path d="M15.3 8A6 6 0 104 10" strokeLinecap="round" />
              <path d="M15.5 4v4h-4" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          )}
          <svg className="h-3 w-3 text-gray-400" viewBox="0 0 20 20" fill="currentColor">
            <path
              fillRule="evenodd"
              d="M5.23 7.21a.75.75 0 011.06.02L10 11.17l3.71-3.94a.75.75 0 111.08 1.04l-4.25 4.5a.75.75 0 01-1.08 0l-4.25-4.5a.75.75 0 01.02-1.06z"
              clipRule="evenodd"
            />
          </svg>
        </button>
      ) : variant === "bare" ? (
        <button
          onClick={() => setOpen((o) => !o)}
          className="flex max-w-56 items-center gap-1.5 rounded-md px-2 py-1 text-sm text-gray-700 transition hover:bg-gray-100"
          title={`Switch model${model ? ` (current: ${model})` : ""}`}
        >
          <span className="truncate font-medium text-gray-800">{model || label}</span>
          {model && <span className="shrink-0 text-gray-400">{label}</span>}
          {busy ? (
            <span className="shrink-0 animate-spin text-gray-400">⟳</span>
          ) : (
            <svg className="h-4 w-4 shrink-0 text-gray-400" viewBox="0 0 20 20" fill="currentColor">
              <path
                fillRule="evenodd"
                d="M5.23 7.21a.75.75 0 011.06.02L10 11.17l3.71-3.94a.75.75 0 111.08 1.04l-4.25 4.5a.75.75 0 01-1.08 0l-4.25-4.5a.75.75 0 01.02-1.06z"
                clipRule="evenodd"
              />
            </svg>
          )}
        </button>
      ) : (
        <button
          onClick={() => setOpen((o) => !o)}
          className="flex items-center gap-1.5 rounded-full border border-gray-200 bg-gray-50 px-3 py-1 text-xs text-gray-600 transition hover:bg-gray-100"
          title="Switch model"
        >
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
          <span className="font-medium text-gray-700">{label}</span>
          {model && <span className="text-gray-400">·</span>}
          {model && <span className="font-mono text-gray-500">{model}</span>}
          {busy ? (
            <span className="ml-0.5 animate-spin text-gray-400">⟳</span>
          ) : (
            <svg className="ml-0.5 h-3 w-3 text-gray-400" viewBox="0 0 20 20" fill="currentColor">
              <path
                fillRule="evenodd"
                d="M5.23 7.21a.75.75 0 011.06.02L10 11.17l3.71-3.94a.75.75 0 111.08 1.04l-4.25 4.5a.75.75 0 01-1.08 0l-4.25-4.5a.75.75 0 01.02-1.06z"
                clipRule="evenodd"
              />
            </svg>
          )}
        </button>
      )}

      {open && (
        <>
          <div
            className="fixed inset-0 z-40"
            onClick={() => {
              setOpen(false);
              setFlyout(null);
            }}
          />
          <div
            className={`absolute z-50 w-60 rounded-xl border border-gray-200 bg-white py-1 text-[13px] shadow-xl ${
              variant === "retry" ? "left-0" : "right-0"
            } ${dropUp ? "bottom-full mb-1.5" : "mt-1.5"}`}
            onMouseLeave={() => setFlyout(null)}
          >
            {variant === "retry" && (
              <>
                <button
                  onClick={() => {
                    setOpen(false);
                    setFlyout(null);
                    if (provider && model) void pick(provider, model);
                  }}
                  className="flex w-full items-center gap-2 px-2.5 py-1 text-left hover:bg-gray-100"
                >
                  <svg className="h-3.5 w-3.5 text-gray-500" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
                    <path d="M15.3 8A6 6 0 104 10" strokeLinecap="round" />
                    <path d="M15.5 4v4h-4" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                  <span className="min-w-0">
                    <span className="text-gray-800">Try again</span>
                    {model && (
                      <span className="ml-2 text-[11px] text-gray-400">{model}</span>
                    )}
                  </span>
                </button>
                <div className="my-1 border-t border-gray-100" />
              </>
            )}
            {visibleRecent.length > 0 && (
              <>
                <div className="px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-gray-400">
                  Recently used
                </div>
                {visibleRecent.map((r) => (
                  <button
                    key={`${r.provider}:${r.model}`}
                    onClick={() => void pick(r.provider, r.model)}
                    className="flex w-full items-center justify-between gap-2 px-2.5 py-1 text-left hover:bg-gray-100"
                  >
                    <span className="flex min-w-0 items-baseline gap-2">
                      <span className="truncate font-mono text-gray-800">{r.model}</span>
                      <span className="shrink-0 text-[11px] text-gray-400">
                        {PROVIDER_LABELS[r.provider] ?? r.provider}
                      </span>
                    </span>
                    {provider === r.provider && model === r.model && (
                      <span className="shrink-0 text-brand">✓</span>
                    )}
                  </button>
                ))}
                <div className="my-1 border-t border-gray-100" />
              </>
            )}

            <div className="px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-gray-400">
              Providers
            </div>
            {orderedIds.map((pid) => (
              <div
                key={pid}
                className="relative"
                onMouseEnter={() => {
                  setFlyout(pid);
                  void loadModels(pid);
                }}
              >
                <button className="flex w-full items-center justify-between gap-2 px-2.5 py-1 text-left hover:bg-gray-100">
                  <span className="flex items-center gap-1.5">
                    <span className="text-gray-800">{PROVIDER_LABELS[pid]}</span>
                  </span>
                  <span className="flex items-center gap-1.5 text-gray-400">
                    {provider === pid && <span className="text-brand">✓</span>}
                    ›
                  </span>
                </button>
                {flyout === pid && (
                  <div className={`absolute top-0 z-50 max-h-80 w-52 overflow-y-auto rounded-xl border border-gray-200 bg-white py-1 shadow-xl ${variant === "retry" ? "left-full" : "right-full"}`}>
                    {loading === pid && (
                      <div className="px-2.5 py-1.5 text-xs text-gray-400">Loading…</div>
                    )}
                    {(models[pid] ?? []).map((m) => (
                      <button
                        key={m}
                        onClick={() => void pick(pid, m)}
                        className="flex w-full items-center justify-between gap-2 px-2.5 py-1 text-left hover:bg-gray-100"
                      >
                        <span className="truncate font-mono text-xs text-gray-800">{m}</span>
                        {provider === pid && model === m && (
                          <span className="shrink-0 text-brand">✓</span>
                        )}
                      </button>
                    ))}
                    {loading !== pid && (models[pid]?.length ?? 0) === 0 && (
                      <div className="px-2.5 py-1.5 text-xs text-gray-400">No models.</div>
                    )}
                  </div>
                )}
              </div>
            ))}

            <div className="my-1 border-t border-gray-100" />
            <button
              onClick={() => {
                setOpen(false);
                navigate("/admin/providers");
              }}
              className="flex w-full items-center gap-2 px-2.5 py-1 text-left text-gray-600 hover:bg-gray-100"
            >
              <span>⚙️</span> Configure…
            </button>
          </div>
        </>
      )}
    </div>
  );
}


// Sidebar line icons, Spinner, and other pure presentational icons live in
// ./chat/icons (imported at the top of this file).

/** Shared renderer for the progress feed lines (used live and in history).
 *
 * `level` controls how much of the agent's work is shown:
 *   compact  — only high-level phases (sending / responding / writing the answer)
 *   normal   — phases + tool names + result summaries (parameters & reasoning hidden)
 *   detailed — everything, including reasoning blocks and full tool parameters
 */
type ProgressLevel = "compact" | "normal" | "detailed";

function filterProgress(log: LogLine[], level: ProgressLevel): LogLine[] {
  if (level === "detailed") return log;
  if (level === "compact") {
    // Only the high-level phase lines; keep any still-pending marker so the spinner
    // shows while work is in flight.
    return log.filter((l) => l.kind === "info");
  }
  // normal: phases + tool calls + results, but drop reasoning blocks, discovery
  // ("learn") plumbing lines, and the verbose parameter detail on tool lines.
  return log
    .filter((l) => l.kind !== "reason" && !l.discovery)
    .map((l) => (l.kind === "tool" && l.detail ? { ...l, detail: undefined } : l));
}

/** Fake-streaming typewriter: reveals `text` a few characters at a time so a line
 *  that arrives all at once still appears to "type" super fast. Only animates while
 *  `live` (the turn is in flight); historical/persisted feeds render instantly.
 *  Continues from its current position if the text grows, so partial lines that get
 *  appended to (e.g. a streaming reason block) keep flowing instead of restarting. */
function useTypewriter(text: string, live?: boolean): string {
  const [shown, setShown] = useState(() => (live ? 0 : text.length));
  const shownRef = useRef(shown);
  shownRef.current = shown;
  useEffect(() => {
    if (!live) {
      shownRef.current = text.length;
      setShown(text.length);
      return;
    }
    // Text shrank or was replaced by something shorter — clamp.
    if (shownRef.current > text.length) {
      shownRef.current = text.length;
      setShown(text.length);
    }
    if (shownRef.current >= text.length) return;
    // Reveal in ~40 small steps so the typing is actually visible (a quick but
    // noticeable stream) rather than an instant flash. Scales with length so short
    // and long lines both read like typing.
    const chunk = Math.max(1, Math.ceil(text.length / 40));
    const id = window.setInterval(() => {
      const next = Math.min(text.length, shownRef.current + chunk);
      shownRef.current = next;
      setShown(next);
      if (next >= text.length) window.clearInterval(id);
    }, 22);
    return () => window.clearInterval(id);
  }, [text, live]);
  return shown >= text.length ? text : text.slice(0, shown);
}

function TypedText({ text, live }: { text: string; live?: boolean }) {
  return <>{useTypewriter(text, live)}</>;
}

function TypedMarkdown({ text, live }: { text: string; live?: boolean }) {
  const shown = useTypewriter(text, live);
  return <Markdown components={MARKDOWN_COMPONENTS}>{shown}</Markdown>;
}

function ProgressLines({
  log,
  level = "detailed",
  live = false,
}: {
  log: LogLine[];
  level?: ProgressLevel;
  live?: boolean;
}) {
  const lines = filterProgress(log, level);
  // Fake-stream the newest content. We animate the last line AND the last "settled"
  // (non-pending) line — because a freshly-arrived tool result is often followed by a
  // pending placeholder (e.g. a spinner/"thinking" line), which would otherwise make
  // the result render instantly. Earlier lines are already complete (their typewriter
  // is at full length), so this stays bounded to ~one active timer.
  const lastIdx = lines.length - 1;
  let lastSettledIdx = lastIdx;
  for (let i = lines.length - 1; i >= 0; i--) {
    if (!lines[i].pending) {
      lastSettledIdx = i;
      break;
    }
  }
  const animates = (i: number) => live && (i === lastIdx || i === lastSettledIdx);
  // While the turn is live, ALWAYS end the feed with a spinning "Working…" row so the
  // user can see it's still busy — even between steps (e.g. after a tool result settles
  // while the model decides its next move) when there's no pending placeholder line.
  // Skipped when the last line is already a live pending spinner (avoids a double one).
  const lastLine = lines[lines.length - 1];
  const showWorking = live && !(lastLine && lastLine.pending);
  const runningParallelTools = live
    ? Array.from(new Set(lines.filter((l) => l.pending && l.kind === "tool").map((l) => l.text)))
    : [];
  // Per-agent stats rollup for the war room: count completed steps attributed to each
  // specialist so the feed shows who did how much. Derived from the lines themselves so
  // it works live and in the persisted feed alike.
  const agentStats = new Map<string, { icon: string; name: string; count: number }>();
  for (const l of lines) {
    if (l.agentName && l.kind === "result") {
      const cur = agentStats.get(l.agentName) ?? { icon: l.agentIcon || "", name: l.agentName, count: 0 };
      cur.count += 1;
      agentStats.set(l.agentName, cur);
    }
  }
  const stats = [...agentStats.values()].sort((a, b) => b.count - a.count);
  const icon = (l: LogLine) => {
    // Only spin while a turn is actually live. In a historical/persisted feed a
    // still-"pending" line means the turn ended before that step completed (e.g. it
    // errored) — show a neutral marker instead of an eternal spinner.
    if (l.pending && live) return <Spinner />;
    if (l.pending) return <span className="text-gray-300">◦</span>;
    if (l.error) return <span className="text-red-600">✗</span>;
    // Discovery ("learn") plumbing lines get a muted magnifier so they read as
    // background activity rather than a real diagnostic result.
    if (l.discovery) return <span className="text-gray-300">🔍</span>;
    if (l.kind === "tool") return <span className="text-gray-400">🔧</span>;
    if (l.kind === "result") return <span className="text-green-600">✓</span>;
    if (l.kind === "reason") return <span className="text-gray-400">💭</span>;
    return <span className="text-gray-400">•</span>;
  };
  return (
    <>
      {stats.length >= 2 && (
        <div className="mb-1.5 flex flex-wrap items-center gap-1.5 border-b border-gray-100 pb-1.5 text-[10px] text-gray-500">
          <span className="font-medium text-gray-600">War room</span>
          {stats.map((s) => (
            <span
              key={s.name}
              className="inline-flex items-center gap-1 rounded-full bg-gray-100 px-1.5 py-0.5"
              title={`${s.name}: ${s.count} tool call${s.count === 1 ? "" : "s"}`}
            >
              <span aria-hidden>{s.icon}</span>
              <span className="max-w-32 truncate">{s.name}</span>
              <span className="text-gray-400">{s.count}</span>
            </span>
          ))}
        </div>
      )}
      {lines.map((l, i) =>
        l.kind === "reason" ? (
          // The model's thinking (what it understood + its plan). Kept small and muted
          // (a subtle left accent, not a card) so it reads as a quiet aside rather than
          // standing out from — or dwarfing — the tool steps.
          <div key={i} className="flex items-start gap-2 text-xs">
            <span className="mt-0.5 flex h-3.5 w-3.5 shrink-0 items-center justify-center">
              {icon(l)}
            </span>
            <div className="prose-chat min-w-0 flex-1 border-l-2 border-gray-200 pl-2 text-[11px]! leading-relaxed! text-gray-500!">
              <TypedMarkdown text={l.text} live={animates(i)} />
            </div>
          </div>
        ) : (
          <div key={i} className="flex items-start gap-2 text-xs">
            <span className="mt-0.5 flex h-3.5 w-3.5 shrink-0 items-center justify-center">
              {icon(l)}
            </span>
            <div className="min-w-0">
              {l.agentIcon && (
                <span
                  className="mr-1.5 inline-flex items-center gap-1 rounded-full bg-gray-100 px-1.5 py-0.5 align-middle text-[10px] font-medium text-gray-600"
                  title={l.agentName ? `${l.agentName} agent` : undefined}
                >
                  <span aria-hidden>{l.agentIcon}</span>
                  {l.agentName && <span className="max-w-28 truncate">{l.agentName}</span>}
                </span>
              )}
              <span
                className={
                  l.discovery
                    ? "text-[11px] text-gray-400"
                    : l.kind === "tool"
                      ? "font-mono text-gray-800"
                        : l.error
                          ? "text-red-700"
                      : l.pending
                        ? "text-gray-700"
                        : "text-gray-600"
                }
              >
                <TypedText text={l.text} live={animates(i)} />
              </span>
              {l.detail && (
                <span className="ml-1.5 break-all text-[11px] text-gray-400">
                  {" "}
                  <TypedText text={l.detail} live={animates(i)} />
                </span>
              )}
              {l.artifacts && l.artifacts.length > 0 && (
                <span className="ml-2 inline-flex flex-wrap gap-1.5 align-middle">
                  {l.artifacts.map((artifact) => (
                    <a
                      key={artifact.artifact_id}
                      href={artifactHref(artifact.url)}
                      download={artifact.filename}
                      className="rounded-sm border border-blue-200 bg-blue-50 px-1.5 py-0.5 text-[10px] font-medium text-blue-700 hover:bg-blue-100"
                    >
                      ↓ {artifact.kind.toUpperCase()}
                    </a>
                  ))}
                </span>
              )}
            </div>
          </div>
        ),
      )}
      {showWorking && (
        <div className="flex items-start gap-2 text-xs">
          <span className="mt-0.5 flex h-3.5 w-3.5 shrink-0 items-center justify-center">
            <Spinner />
          </span>
          <div className="min-w-0">
            <span className="text-gray-500">
              {runningParallelTools.length === 1
                ? `Running ${runningParallelTools[0]}…`
                : runningParallelTools.length > 1
                  ? `Running ${runningParallelTools.length} parallel tools (${runningParallelTools.slice(0, 2).join(", ")})…`
                  : "Synthesizing findings…"}
            </span>
          </div>
        </div>
      )}
    </>
  );
}

/** Format an elapsed-second count as a compact timer: "12s", "1m 05s", "1h 02m 05s". */
function formatElapsed(totalSec: number): string {
  const s = Math.max(0, Math.floor(totalSec));
  if (s < 60) return `${s}s`;
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  if (h > 0) return `${h}h ${pad(m)}m ${pad(sec)}s`;
  return `${m}m ${pad(sec)}s`;
}

/** Live progress feed shown immediately while the agent works. Streams status
 *  lines (sending, responding, tool calls + results, writing) as they happen, and
 *  renders the answer-so-far inside the same panel as it streams. */
function LiveProgress({
  log,
  startedAt,
  answer,
  level = "detailed",
}: {
  log: LogLine[];
  startedAt: number;
  answer?: string;
  level?: ProgressLevel;
}) {
  const [, force] = useState(0);
  const [open, setOpen] = useState(true);
  const scrollRef = useRef<HTMLDivElement>(null);
  // Whether the feed is "stuck" to the bottom. Stays true unless the user scrolls up to
  // read earlier steps, in which case we stop auto-scrolling until they return.
  const stickRef = useRef(true);

  // Tick once a second so the elapsed timer updates while waiting.
  useEffect(() => {
    const id = setInterval(() => force((n) => n + 1), 1000);
    return () => clearInterval(id);
  }, []);

  // Keep the newest content in view. This runs after EVERY render — not just when a new
  // log line is added — because tool results update the last line in place (running →
  // "Found N …") and the answer streams token-by-token, neither of which changes
  // log.length. Pinning on every render keeps the feed glued to the bottom as it grows.
  useEffect(() => {
    if (!open || !stickRef.current) return;
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  });

  const onScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    // Re-stick once the user scrolls back within ~48px of the bottom.
    stickRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
  };

  const elapsed = Math.max(0, Math.round((Date.now() - startedAt) / 1000));
  const elapsedLabel = formatElapsed(elapsed);

  return (
    <div className="rounded-lg border border-brand/20 bg-brand/5">
      <button
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-gray-700"
      >
        <span className="flex gap-0.5">
          <span className="h-1.5 w-1.5 animate-bounce rounded-full bg-brand [animation-delay:-0.3s]" />
          <span className="h-1.5 w-1.5 animate-bounce rounded-full bg-brand [animation-delay:-0.15s]" />
          <span className="h-1.5 w-1.5 animate-bounce rounded-full bg-brand" />
        </span>
        <span>Working on your request…</span>
        <span className="ml-auto flex items-center gap-2">
          <span className="font-mono text-gray-400">{elapsedLabel}</span>
          <span className="text-gray-400">{open ? "▲" : "▼"}</span>
        </span>
      </button>
      {open && (
        <>
          <div
            ref={scrollRef}
            onScroll={onScroll}
            className="max-h-[70vh] space-y-1 overflow-y-auto border-t border-brand/10 px-3 py-2"
          >
            <ProgressLines log={log} level={level} live />
          </div>
          {answer && answer.trim() && (
            <div className="border-t border-brand/10 px-3 py-2">
              <div className="prose-chat text-sm text-gray-900">
                <Markdown components={MARKDOWN_COMPONENTS}>
                  {answer}
                </Markdown>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

/** Collapsible historical progress feed: the exact detailed lines that were shown
 *  live, persisted so the full work performed for a request stays visible. Auto-collapsed
 *  once the response is complete; expand via the header to review the full trace. */
const ProgressPane = memo(function ProgressPane({
  log,
  level = "detailed",
  steps,
  workspaces = [],
  defaultWorkspaceId,
  onInspectInDrawer,
}: {
  log: LogLine[];
  level?: ProgressLevel;
  steps?: Step[];
  workspaces?: SentinelWorkspace[];
  defaultWorkspaceId?: string;
  onInspectInDrawer?: (patch?: Partial<Omit<KqlWorkbenchLaunchState, "nonce">>) => void;
}) {
  const [open, setOpen] = useState(false);
  const toolCount = log.filter((l) => l.kind === "tool").length;
  const kqlStepCount = (steps ?? []).filter((s) => s.kind === "tool" && isSentinelOrKqlToolStep(s)).length;
  return (
    <div className="rounded-lg border border-gray-200 bg-gray-50/70">
      <button
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-gray-600"
      >
        <span className="text-green-600">✓</span>
        <span>{`Thinking Process · ${toolCount} Step${toolCount === 1 ? "" : "s"}`}</span>
        {kqlStepCount > 0 && (
          <span className="rounded-full border border-sky-200 bg-sky-50 px-2 py-0.5 font-mono text-[10px] font-medium text-sky-800">
            ⚡ {kqlStepCount} KQL/Sentinel
          </span>
        )}
        <span className="ml-auto text-gray-400">{open ? "▲" : "▼ details"}</span>
      </button>
      {open && (
        <div className="space-y-2 px-3 pb-3">
          <ProgressLines log={log} level={level} />
          {steps && steps.length > 0 && (
            <SentinelToolCardsStrip
              steps={steps}
              live={false}
              workspaces={workspaces}
              defaultWorkspaceId={defaultWorkspaceId}
              onInspectInDrawer={onInspectInDrawer}
            />
          )}
        </div>
      )}
    </div>
  );
});

function ThinkingDots({ label }: { label: string }) {
  return (
    <div className="flex justify-start">
      <div className="flex items-center gap-2 rounded-lg bg-gray-100 px-4 py-2 text-sm text-gray-600">
        <span className="flex gap-1">
          <span className="h-1.5 w-1.5 animate-bounce rounded-full bg-gray-400 [animation-delay:-0.3s]" />
          <span className="h-1.5 w-1.5 animate-bounce rounded-full bg-gray-400 [animation-delay:-0.15s]" />
          <span className="h-1.5 w-1.5 animate-bounce rounded-full bg-gray-400" />
        </span>
        <span>{label}</span>
      </div>
    </div>
  );
}

/** Sum the historical case counts of all descendant leaves. Cached per node since the
 *  problem tree is static — avoids recomputing on every sort comparison and render. */
const _countCache = new WeakMap<ProblemNode, number>();
function totalCount(node: ProblemNode): number {
  const cached = _countCache.get(node);
  if (cached !== undefined) return cached;
  const value = !node.children?.length
    ? node.count ?? 0
    : node.children.reduce((sum, c) => sum + totalCount(c), 0);
  _countCache.set(node, value);
  return value;
}

/** Children sorted by total case volume (most common first). */
function sortedChildren(node: ProblemNode): ProblemNode[] {
  return [...(node.children ?? [])].sort((a, b) => totalCount(b) - totalCount(a));
}

// The top-level tree is static; sort it once instead of on every welcome render.
const SORTED_PROBLEM_TREE = [...PROBLEM_TREE].sort((a, b) => totalCount(b) - totalCount(a));

/** A node in the Azure problem tree (family → service → area → problem), with
 *  case-count badges so the most common issues surface first. */
const TreeNode = memo(function TreeNode({
  node,
  depth,
  trail,
  onPick,
}: {
  node: ProblemNode;
  depth: number;
  trail: string[];
  onPick: (prompt: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const hasChildren = !!node.children?.length;
  const path = [...trail, node.label];
  const count = hasChildren ? node.children!.length : 0;

  const Badge = () =>
    count > 0 ? (
      <span
        className="ml-auto shrink-0 rounded-full bg-gray-100 px-1.5 text-[10px] font-medium text-gray-500"
        title={`${count} sub-item${count === 1 ? "" : "s"}`}
      >
        {count}
      </span>
    ) : null;

  if (!hasChildren) {
    const prompt = `Hunt for this threat scenario across connected Sentinel workspaces: ${path.join(" → ")}. Sweep relevant tables, correlate entities, and assess materiality and false-positive likelihood.`;
    return (
      <button
        onClick={() => onPick(prompt)}
        style={{ paddingLeft: `${depth * 14 + 24}px` }}
        className="flex w-full items-center gap-2 rounded-sm py-1 pr-2 text-left text-[13px] text-gray-600 transition hover:bg-brand/5 hover:text-brand"
        title={node.label}
      >
        <span className="truncate">{node.label}</span>
        <Badge />
      </button>
    );
  }

  return (
    <div>
      <button
        onClick={() => setOpen((o) => !o)}
        style={{ paddingLeft: `${depth * 14 + 6}px` }}
        className={`flex w-full items-center gap-1.5 rounded py-1 pr-2 text-left transition hover:bg-gray-50 ${
          depth === 0 ? "text-sm font-semibold text-gray-800" : "text-[13px] font-medium text-gray-700"
        }`}
      >
        <span className="w-3 shrink-0 text-gray-400">{open ? "▾" : "▸"}</span>
        <span className="truncate">{node.label}</span>
        <Badge />
      </button>
      {open && (
        <div>
          {sortedChildren(node).map((child) => (
            <TreeNode
              key={child.label}
              node={child}
              depth={depth + 1}
              trail={path}
              onPick={onPick}
            />
          ))}
        </div>
      )}
    </div>
  );
});

/** A collapsible "Quick check" category button — expands to reveal one-click starter
 * prompts. Mirrors the TreeNode interaction so both menus feel the same. */
const StarterCategory = memo(function StarterCategory({
  category,
  onPick,
}: {
  category: PromptCategory;
  onPick: (prompt: string) => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div>
      <button
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-2 rounded-sm py-1 pl-1.5 pr-2 text-left text-sm font-semibold text-gray-800 transition hover:bg-gray-50"
      >
        <span className="w-3 shrink-0 text-gray-400">{open ? "▾" : "▸"}</span>
        <span className="text-base leading-none">{category.icon}</span>
        <span className="truncate">{category.title}</span>
      </button>
      {open && (
        <div className="pb-1">
          {category.prompts.map((p) => (
            <button
              key={p}
              onClick={() => onPick(p)}
              style={{ paddingLeft: "38px" }}
              className="flex w-full items-center gap-2 rounded-sm py-1 pr-2 text-left text-[13px] text-gray-600 transition hover:bg-brand/5 hover:text-brand"
              title={p}
            >
              <span className="truncate">{p}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
});

/** A short, instant sidebar title from the user's first message — shown immediately
 * while the server computes a polished auto-title in the background. */
function deriveTitle(text: string): string {
  const clean = text.replace(/\s+/g, " ").trim();
  if (!clean) return "New Chat";
  const firstLine = clean.split(/[.!?\n]/)[0].trim() || clean;
  return firstLine.length > 48 ? `${firstLine.slice(0, 48).trim()}…` : firstLine;
}

const Bubble = memo(function Bubble({
  messageId,
  role,
  content,
  images,
  timestamp,
  provider,
  model,
  durationMs,
  onResend,
  onResendMessage,
}: {
  messageId?: string;
  role: string;
  content: string;
  images?: string[];
  timestamp?: string;
  provider?: string | null;
  model?: string | null;
  durationMs?: number | null;
  onResend?: () => void;
  onResendMessage?: (id: string) => void;
}) {
  const isUser = role === "user";
  const ts = formatTimestamp(timestamp);
  const handleResend = onResend ?? (onResendMessage && messageId ? () => onResendMessage(messageId) : undefined);
  if (isUser) {
    return (
      <div className="group flex flex-col items-end gap-1" data-message-id={messageId}>
        <div className="max-w-[85%] rounded-lg bg-brand px-4 py-2 text-sm text-white">
          {images && images.length > 0 && (
            <div className="mb-2 flex flex-wrap gap-2">
              {images.map((src, i) => (
                <img
                  key={i}
                  src={src}
                  alt={`attachment ${i + 1}`}
                  className="max-h-48 rounded-md border border-white/30 object-contain"
                />
              ))}
            </div>
          )}
          <div className="whitespace-pre-wrap">{content}</div>
        </div>
        <div className="flex items-center gap-2">
          {content.trim() && (
            <CopyButton
              content={content}
              title="Copy your message"
              className="flex items-center text-gray-400 transition hover:text-gray-600"
            />
          )}
          {content.trim() && handleResend && (
            <button
              onClick={handleResend}
              title="Resend this message"
              className="flex items-center text-gray-400 transition hover:text-gray-600"
            >
              <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
                <path d="M3.5 10a6.5 6.5 0 1011.9-3.6" strokeLinecap="round" />
                <path d="M15.5 3v3.5H12" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
          )}
          {ts && <span className="text-[11px] text-gray-400">{ts}</span>}
        </div>
      </div>
    );
  }
  return (
    <div className="flex justify-start">
      <div className="w-full max-w-full">
        <div className="rounded-lg border border-gray-200 bg-white px-4 py-3 text-sm text-gray-900 shadow-xs">
          <div className="prose-chat">
            <Markdown components={MARKDOWN_COMPONENTS}>
              {content}
            </Markdown>
          </div>
        </div>
        {(ts || model || durationMs != null) && (
          <div className="mt-1 flex items-center gap-2 pl-1 text-[11px] text-gray-400">
            {model && (
              <span className="min-w-0 truncate font-medium text-gray-500">
                {(provider && PROVIDER_LABELS[provider]) || provider
                  ? `${PROVIDER_LABELS[provider ?? ""] ?? provider} · ${model}`
                  : model}
              </span>
            )}
            {ts && model && <span className="shrink-0 text-gray-300">•</span>}
            {ts && <span className="shrink-0">{ts}</span>}
            {durationMs != null && durationMs > 0 && (
              <>
                <span className="shrink-0 text-gray-300">•</span>
                <span className="shrink-0" title="Processing time">
                  ⏱ {formatDuration(durationMs)}
                </span>
              </>
            )}
            {durationMs != null && durationMs > 250 && content.length > 4 && (() => {
              // Rough generation speed estimate. Uses the OpenAI-ish heuristic of
              // ~4 chars per token — transparent and provider-agnostic. Hidden for
              // very short answers / sub-second turns where the number is noisy.
              const estTokens = Math.max(1, Math.round(content.length / 4));
              const tps = (estTokens / (durationMs / 1000));
              if (!isFinite(tps) || tps <= 0) return null;
              return (
                <>
                  <span className="shrink-0 text-gray-300">•</span>
                  <span
                    className="shrink-0"
                    title={`Approximate generation speed: ~${estTokens} tokens / ${(durationMs / 1000).toFixed(1)}s`}
                  >
                    ≈ {tps >= 10 ? tps.toFixed(0) : tps.toFixed(1)} tok/s
                  </span>
                </>
              );
            })()}
          </div>
        )}
      </div>
    </div>
  );
});

/** Extract the raw text from a React node tree (for copying code blocks). */
function nodeToText(node: React.ReactNode): string {
  if (node == null || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(nodeToText).join("");
  if (typeof node === "object" && "props" in node) {
    return nodeToText(
      (node as React.ReactElement<{ children?: React.ReactNode }>).props.children,
    );
  }
  return "";
}

/** The `language-xxx` hint react-markdown puts on the inner <code> element, if any. */
function codeLanguage(children?: React.ReactNode): string {
  const arr = Array.isArray(children) ? children : [children];
  for (const node of arr) {
    if (node && typeof node === "object" && "props" in node) {
      const cls = (node as React.ReactElement<{ className?: string }>).props.className ?? "";
      const m = /language-([\w-]+)/.exec(cls);
      if (m) return m[1].toLowerCase();
    }
  }
  return "";
}

// KQL operator keywords that appear after a pipe — used to recognize a Kusto query
// when the code fence isn't explicitly tagged as kql/kusto.
const KQL_OPERATORS =
  /\|\s*(where|project|project-away|project-rename|summarize|extend|order\s+by|sort\s+by|take|top|count|distinct|join|mv-expand|parse|render|limit|where\b)/i;

/** Heuristic: does this code block look like a KQL/Kusto query (vs. a shell command)? */
function looksLikeKql(text: string, lang: string, allowlist: string[]): boolean {
  if (lang === "kql" || lang === "kusto") return true;
  const trimmed = text.trim();
  if (!trimmed) return false;
  const first = trimmed.split(/\s+/)[0]?.toLowerCase() ?? "";
  // Don't treat an allowlisted CLI invocation as KQL.
  if (allowlist.some((b) => b.toLowerCase() === first)) return false;
  // First token must be a bare table identifier (letters/digits/underscore).
  if (!/^[A-Za-z_][\w]*$/.test(trimmed.split(/\s+/)[0] ?? "")) return false;
  return KQL_OPERATORS.test(trimmed);
}

/** A fenced code block rendered with a hover copy icon — and, when the command is an
 * allowlisted CLI invocation and host execution is enabled, a Run button that streams
 * the command's live output below the block. KQL/Kusto blocks get a "Run query" button
 * that executes guarded read-only KQL. */
/** Renders a Mermaid diagram from a ```mermaid fenced code block in an AI response.
 * Mermaid is loaded lazily (only when a diagram is actually shown) so it doesn't bloat
 * the initial bundle. On a parse error it falls back to showing the raw source plus the
 * error, and offers a "View source / Copy" affordance for any diagram. */
const MermaidDiagram = SharedMermaidDiagram;

/** Right-side drawer to edit a Mermaid diagram's source with a live preview that
 * re-renders as the user types (debounced). The chat's persisted diagram is unchanged;
 * this is a scratchpad for tweaking + copying the result. */
function MermaidEditorPanel({ code, onClose }: { code: string; onClose: () => void }) {
  const [draft, setDraft] = useState(code);
  const [imgStatus, setImgStatus] = useState<"idle" | "copying" | "copied" | "saved" | "error">("idle");
  const previewRef = useRef<HTMLDivElement | null>(null);
  // Debounce the source fed to the renderer so every keystroke doesn't trigger a parse.
  const [debounced, setDebounced] = useState(code);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(draft), 250);
    return () => window.clearTimeout(id);
  }, [draft]);
  const { svg, error } = useMermaidRender(debounced.trim());

  async function handleCopyEditorImage() {
    if (!svg) return;
    setImgStatus("copying");
    try {
      const liveSvg = previewRef.current?.querySelector("svg") ?? null;
      const pngPromise = import("../utils/mermaidCopy").then((m) =>
        m.renderMermaidSvgToPngBlob(svg, liveSvg),
      );
      if (typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
        try {
          await navigator.clipboard.write([new ClipboardItem({ "image/png": pngPromise })]);
          setImgStatus("copied");
        } catch {
          const blob = await pngPromise;
          try {
            await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
            setImgStatus("copied");
          } catch {
            const m = await import("../utils/mermaidCopy");
            m.downloadMermaidBlob(blob, "png");
            setImgStatus("saved");
          }
        }
      } else {
        const [blob, m] = await Promise.all([pngPromise, import("../utils/mermaidCopy")]);
        m.downloadMermaidBlob(blob, "png");
        setImgStatus("saved");
      }
    } catch {
      setImgStatus("error");
    }
    window.setTimeout(() => setImgStatus("idle"), 2000);
  }

  // Resizable, non-overlapping split panel (shares the splitter pattern with the chat).
  const { width, handle } = useResizablePanel(MERMAID_WIDTH_KEY, 560);

  return (
    <div
      className="relative flex h-full shrink-0 flex-col border-l border-gray-200 bg-white"
      style={{ width }}
    >
      {handle}
      <div className="flex items-center justify-between border-b px-4 py-3">
        <div className="min-w-0">
          <div className="text-sm font-semibold text-gray-800">Edit diagram</div>
          <div className="text-[11px] text-gray-500">
            Modify the Mermaid source — the preview updates live.
          </div>
        </div>
        <div className="flex items-center gap-1">
          <button
            onClick={() => setDraft(code)}
            title="Reset to the original source"
            className="rounded-md border border-gray-200 px-2 py-1 text-[11px] text-gray-600 transition hover:bg-gray-100"
          >
            Reset
          </button>
          <button
            type="button"
            onClick={() => void handleCopyEditorImage()}
            disabled={!svg || imgStatus === "copying"}
            title="Copy preview diagram as PNG image"
            className="inline-flex items-center gap-1 rounded-md border border-gray-200 px-2 py-1 text-[11px] text-gray-600 transition hover:bg-gray-100 disabled:opacity-50"
          >
            {imgStatus === "copied"
              ? "✓ Copied Image"
              : imgStatus === "saved"
                ? "✓ Saved PNG"
                : imgStatus === "error"
                  ? "Failed"
                  : "Copy Image"}
          </button>
          <CopyButton
            content={() => draft}
            title="Copy the edited source"
            label="Copy Code"
            className="inline-flex items-center gap-1 rounded-md border border-gray-200 px-2 py-1 text-[11px] text-gray-600 transition hover:bg-gray-100"
            checkClassName="h-3.5 w-3.5 text-green-600"
          />
          <button
            onClick={onClose}
            title="Close"
            className="rounded-md p-1.5 text-gray-400 transition hover:bg-gray-100 hover:text-gray-700"
          >
            <svg className="h-4 w-4" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
              <path d="M5 5l10 10M15 5L5 15" strokeLinecap="round" />
            </svg>
          </button>
        </div>
      </div>

      <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
        <div>
          <label className="mb-1 block text-xs font-medium text-gray-600">Mermaid source</label>
          <textarea
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            spellCheck={false}
            rows={12}
            className="w-full resize-y rounded-lg border border-gray-300 bg-gray-900 px-3 py-2 font-mono text-[12px] leading-snug text-gray-100 focus:border-sky-400 focus:outline-hidden focus:ring-1 focus:ring-sky-400"
          />
        </div>

        <div>
          <div className="mb-1 flex items-center justify-between">
            <label className="block text-xs font-medium text-gray-600">Live preview</label>
            {error && <span className="text-[11px] text-amber-600">Parse error</span>}
          </div>
          <div
            className={`overflow-hidden rounded-lg border bg-white ${
              error && !svg ? "border-amber-300" : "border-gray-200"
            }`}
          >
            {error && !svg ? (
              <pre className="max-h-40 overflow-auto px-3 py-2 font-mono text-[11px] leading-snug text-amber-800">
                {error}
              </pre>
            ) : svg ? (
              <div
                ref={previewRef}
                className="mermaid-diagram flex justify-center overflow-auto px-3 py-4 [&_svg]:h-auto [&_svg]:max-w-full"
                // svg already sanitized by Mermaid (strict) + DOMPurify (SVG profile)
                // in useMermaidRender; safe to inject.
                dangerouslySetInnerHTML={{ __html: svg }}
              />
            ) : (
              <div className="flex items-center gap-2 px-3 py-6 text-xs text-gray-400">
                <Spinner className="h-3.5 w-3.5 text-gray-400" />
                Rendering diagram…
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function CodeBlock({ children }: { children?: React.ReactNode }) {
  const exec = useContext(ExecContext);
  const text = nodeToText(children).replace(/\n$/, "");
  const trimmed = text.trim();
  const lang = codeLanguage(children);
  // Mermaid diagrams: render the chart instead of the raw code fence.
  if (lang === "mermaid" && trimmed) {
    return (
      <MermaidDiagram
        code={trimmed}
        onEdit={exec?.openMermaidEditor ? () => exec.openMermaidEditor?.(trimmed) : undefined}
      />
    );
  }
  // Interactive Azure Monitor metric chart from a ```azchart { ...spec } block.
  if (lang === "azchart" && trimmed) {
    return (
      <Suspense
        fallback={<div className="my-3 h-[340px] w-full animate-pulse rounded-xl bg-gray-100" />}
      >
        <MetricChart spec={trimmed} />
      </Suspense>
    );
  }
  const firstToken = trimmed.split(/\s+/)[0]?.toLowerCase() ?? "";
  const singleCommand = !trimmed.includes("\n");
  const cmdRunnable =
    exec.enabled &&
    !!exec.chatId &&
    singleCommand &&
    exec.allowlist.some((b) => b.toLowerCase() === firstToken);
  const kqlRunnable =
    exec.enabled && !!exec.chatId && !cmdRunnable && looksLikeKql(text, lang, exec.allowlist);
  const runnable = cmdRunnable || kqlRunnable;

  const [started, setStarted] = useState(false);
  const [outputOpen, setOutputOpen] = useState(false);
  const [manualCodeOpen, setManualCodeOpen] = useState<boolean | null>(null);
  const [running, setRunning] = useState(false);
  const [status, setStatus] = useState("");
  const [output, setOutput] = useState<{ text: string; stream: "stdout" | "stderr" }[]>([]);
  const [errorMsg, setErrorMsg] = useState("");
  const [exit, setExit] = useState<{ code: number | null; duration_ms: number } | null>(null);
  const [confirmReq, setConfirmReq] = useState<{ message: string } | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const abortedRef = useRef(false);

  const rawLines = useMemo(() => (trimmed ? trimmed.split("\n") : []), [trimmed]);
  const lineCount = rawLines.length;
  const isQueryOrScriptLang = [
    "kql",
    "kusto",
    "sql",
    "cloudwatch",
    "splunk",
    "sigma",
    "powershell",
    "pwsh",
    "ps1",
    "bash",
    "sh",
    "python",
    "py",
    "osquery",
    "yara",
    "json",
  ].includes(lang);
  const isCollapsibleBlock =
    Boolean(trimmed) && (kqlRunnable || isQueryOrScriptLang || lineCount >= 4);

  useEffect(() => {
    setManualCodeOpen(null);
  }, [exec.readerFocus]);

  const codeExpanded =
    !isCollapsibleBlock || (manualCodeOpen !== null ? manualCodeOpen : !exec.readerFocus);

  const previewHeadline = useMemo(() => {
    const meaningful =
      rawLines
        .map((l) => l.trim())
        .find((l) => l && !l.startsWith("//") && !l.startsWith("#") && !l.startsWith("--")) ??
      rawLines[0] ??
      "";
    return meaningful.length > 72 ? `${meaningful.slice(0, 72)}…` : meaningful;
  }, [rawLines]);
  const langLabel = (kqlRunnable ? "KQL" : lang || "CODE").toUpperCase();

  // Abort any in-flight run when this code block unmounts (e.g. switching chats), so the
  // interrupted fetch doesn't surface as a spurious network error.
  useEffect(() => {
    return () => {
      abortedRef.current = true;
      abortRef.current?.abort();
    };
  }, []);

  // Rehydrate a previous run for this (chat, command) so the output stays part of the
  // conversation when the chat is reopened.
  useEffect(() => {
    if (!runnable || !exec.chatId) return;
    const saved = getExecRun(exec.chatId, text);
    if (saved && (saved.output.length || saved.exit || saved.error)) {
      setStarted(true);
      setOutput(saved.output);
      setExit(saved.exit);
      setErrorMsg(saved.error);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [exec.chatId, text, runnable]);

  async function doRun(confirm = false) {
    if (!exec.chatId) return;
    const chatId = exec.chatId;
    setStarted(true);
    setOutputOpen(true);
    setRunning(true);
    setErrorMsg("");
    setExit(null);
    setStatus("");
    setConfirmReq(null);
    if (!confirm) setOutput([]);
    const collected: { text: string; stream: "stdout" | "stderr" }[] = [];
    let finalExit: { code: number | null; duration_ms: number } | null = null;
    let finalError = "";
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    abortedRef.current = false;
    try {
      await streamCommand(
        chatId,
        text,
        {
          onStatus: (t) => setStatus(t),
          onOutput: (t, stream) => {
            collected.push({ text: t, stream });
            setOutput((o) => [...o, { text: t, stream }]);
          },
          onApprovalRequired: (d) => {
            setConfirmReq({ message: d.message });
            setRunning(false);
          },
          onExit: (d) => {
            finalExit = d;
            setExit(d);
          },
          onError: (m) => {
            finalError = m;
            setErrorMsg(m);
          },
          onDone: () => setRunning(false),
        },
        { confirm, signal: ctrl.signal, mode: kqlRunnable ? "kql" : "command" },
      );
    } catch (e) {
      // An abort (Stop button or navigating away) is not a failure — ignore it.
      if (!ctrl.signal.aborted && !abortedRef.current) {
        finalError = (e as Error)?.message ?? "Command failed";
        setErrorMsg(finalError);
      }
    } finally {
      setRunning(false);
      // Persist only a genuinely completed run. Never overwrite a stored result with an
      // interrupted/aborted one (otherwise reopening the chat shows a phantom error).
      const interrupted = ctrl.signal.aborted || abortedRef.current;
      if (!interrupted && (collected.length || finalExit || finalError)) {
        saveExecRun(chatId, text, { output: collected, exit: finalExit, error: finalError });
      }
    }
  }

  const actionButtons = (
    <div
      onClick={(e) => e.stopPropagation()}
      className="flex shrink-0 items-center gap-1"
    >
      {runnable && (
        <button
          type="button"
          onClick={() => void doRun(false)}
          disabled={running}
          title={kqlRunnable ? "Run this guarded KQL query" : "Run this command on the host"}
          className="inline-flex items-center gap-1 rounded-md border border-sky-400/40 bg-sky-500/20 px-1.5 py-0.5 text-[10px] font-medium text-sky-100 transition hover:bg-sky-500/30 disabled:opacity-50"
        >
          {running ? (
            <Spinner className="h-3 w-3 text-sky-200" />
          ) : (
            <svg className="h-3 w-3" viewBox="0 0 20 20" fill="currentColor">
              <path d="M6 4.5v11l9-5.5-9-5.5z" />
            </svg>
          )}
          {kqlRunnable ? "Run query" : "Run"}
        </button>
      )}
      {runnable && (
        <button
          type="button"
          onClick={() => exec.openEditor(text, kqlRunnable ? "kql" : "command")}
          title="Edit before running"
          className="inline-flex items-center gap-1 rounded-md border border-white/15 bg-white/10 px-1.5 py-0.5 text-[10px] text-gray-200 transition hover:bg-white/20"
        >
          Edit
        </button>
      )}
      {exec.openIncidentHubModal && trimmed.length >= 10 && (kqlRunnable || isQueryOrScriptLang) && (
        <button
          type="button"
          onClick={() =>
            exec.openIncidentHubModal?.({
              mode: "save_query",
              queryText: trimmed,
              language: kqlRunnable ? "kql" : lang || "kql",
              chatId: exec.chatId,
              defaultCaseId: exec.caseId,
            })
          }
          title="Save this query/script to an Incident Workspace Playbook"
          className="inline-flex items-center gap-1 rounded-md border border-indigo-400/40 bg-indigo-500/20 px-1.5 py-0.5 text-[10px] text-indigo-100 transition hover:bg-indigo-500/35"
        >
          💾 Save
        </button>
      )}
      <CopyButton
        content={() => text}
        title="Copy code"
        label="Copy"
        className="inline-flex items-center gap-1 rounded-md border border-white/15 bg-white/10 px-1.5 py-0.5 text-[10px] text-gray-200 transition hover:bg-white/20"
        checkClassName="h-3 w-3 text-green-400"
      />
    </div>
  );

  return (
    <div className="my-2">
      {isCollapsibleBlock ? (
        <div className="overflow-hidden rounded-lg border border-slate-700/80 bg-slate-900">
          <div
            role="button"
            tabIndex={0}
            onClick={() => setManualCodeOpen(!codeExpanded)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                setManualCodeOpen(!codeExpanded);
              }
            }}
            className="flex cursor-pointer items-center justify-between gap-2 px-3 py-1.5 text-[11px] text-slate-300 select-none hover:bg-slate-800/80"
          >
            <div className="flex min-w-0 items-center gap-2">
              <span className="text-[10px] text-slate-400">{codeExpanded ? "▾" : "▸"}</span>
              <span className="shrink-0 rounded-xs bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-300">
                {langLabel}
              </span>
              <span className="truncate font-mono text-[11px] text-slate-300">
                {previewHeadline}
              </span>
              <span className="shrink-0 text-[10px] text-slate-500">
                ({lineCount} line{lineCount === 1 ? "" : "s"})
              </span>
            </div>
            {actionButtons}
          </div>
          {codeExpanded && (
            <div className="border-t border-slate-800 [&_pre]:!my-0 [&_pre]:!rounded-none [&_pre]:!border-0">
              <pre>{children}</pre>
            </div>
          )}
        </div>
      ) : (
        <div className="group/code relative">
          <div className="absolute right-2 top-2 z-10 opacity-0 transition group-hover/code:opacity-100">
            {actionButtons}
          </div>
          <pre>{children}</pre>
        </div>
      )}
      {started && (
        <div className="mt-1.5 overflow-hidden rounded-lg border border-gray-700 bg-gray-900 text-[12px]">
          <div
            onClick={() => !running && setOutputOpen((v) => !v)}
            className="flex cursor-pointer items-center justify-between border-b border-gray-700 px-3 py-1.5 text-[11px] text-gray-400 select-none"
          >
            <span className="flex items-center gap-1.5">
              {running ? (
                <Spinner className="h-3 w-3 text-sky-300" />
              ) : (
                <span className="text-[10px]">{outputOpen ? "▾" : "▸"}</span>
              )}
              {running ? status || "Running…" : outputOpen ? "Output" : "Executed — click to show output"}
            </span>
            {running ? (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  abortRef.current?.abort();
                }}
                className="rounded-sm px-1.5 py-0.5 text-gray-300 hover:bg-gray-700"
              >
                Stop
              </button>
            ) : (
              exit && (
                <span className={exit.code === 0 ? "text-green-400" : "text-red-400"}>
                  exit {exit.code} · {(exit.duration_ms / 1000).toFixed(1)}s
                </span>
              )
            )}
          </div>
          {(running || outputOpen || Boolean(confirmReq)) && (
            <>
              <pre className="max-h-80 overflow-auto px-3 py-2 font-mono text-[12px] leading-snug text-gray-100">
                {output.length === 0 && !errorMsg && !running && (
                  <span className="text-gray-500">No output.</span>
                )}
                {output.map((l, i) => (
                  <span key={i} className={l.stream === "stderr" ? "text-amber-300" : ""}>
                    {l.text}
                  </span>
                ))}
              </pre>
              {confirmReq && (
                <div className="flex items-center justify-between gap-2 border-t border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12px] text-amber-200">
                  <span>⚠ {confirmReq.message}</span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => setConfirmReq(null)}
                      className="rounded-sm border border-gray-600 px-2 py-0.5 text-gray-300 hover:bg-gray-700"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={() => void doRun(true)}
                      className="rounded-sm bg-amber-500 px-2 py-0.5 font-medium text-gray-900 hover:bg-amber-400"
                    >
                      Run anyway
                    </button>
                  </div>
                </div>
              )}
              {errorMsg && (
                <div className="border-t border-red-500/30 bg-red-500/10 px-3 py-2 text-[12px] text-red-300">
                  {errorMsg}
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}

function cellAlignment(el: React.ReactElement): "left" | "center" | "right" {
  const props = el.props as {
    align?: string;
    style?: { textAlign?: string };
  };
  const raw = (props?.style?.textAlign || props?.align || "").toLowerCase();
  if (raw === "center" || raw === "right") return raw;
  return "left";
}

/** Pulls header cells and body rows out of react-markdown's default table tree
 * (thead/tbody/tr/th/td) so we can re-render them with client-side sort + search,
 * preserving each cell's original rich content (bold, code, links). */
function extractTable(children: React.ReactNode): {
  headers: React.ReactNode[];
  rows: React.ReactNode[][];
  alignments: ("left" | "center" | "right")[];
} {
  let headers: React.ReactNode[] = [];
  let alignments: ("left" | "center" | "right")[] = [];
  const rows: React.ReactNode[][] = [];
  for (const section of Children.toArray(children)) {
    if (!isValidElement(section)) continue;
    const sec = section as React.ReactElement<{ children?: React.ReactNode }>;
    const isHead = sec.type === "thead";
    for (const tr of Children.toArray(sec.props.children)) {
      if (!isValidElement(tr)) continue;
      const trEl = tr as React.ReactElement<{ children?: React.ReactNode }>;
      const validCells = Children.toArray(trEl.props.children).filter(isValidElement);
      const cells = validCells.map(
        (c) => (c as React.ReactElement<{ children?: React.ReactNode }>).props.children,
      );
      if (isHead) {
        headers = cells;
        alignments = validCells.map((c) => cellAlignment(c as React.ReactElement));
      } else {
        if (alignments.length === 0) {
          alignments = validCells.map((c) => cellAlignment(c as React.ReactElement));
        }
        rows.push(cells);
      }
    }
  }
  // GFM tables always have a thead; fall back to first row as header just in case.
  if (headers.length === 0 && rows.length > 0) {
    headers = rows[0];
    rows.shift();
  }
  return { headers, rows, alignments };
}

type TableCopyMode = "markdown" | "table" | "image";

/** Renders a markdown table with Markdown / Table / Image copy actions, client-side
 * column sorting, and (for larger tables) a full-text filter. */
function MarkdownTable({ children }: { children?: React.ReactNode }) {
  const { headers, rows, alignments } = useMemo(() => extractTable(children), [children]);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<{ col: number; dir: "asc" | "desc" } | null>(null);
  const [copyFeedback, setCopyFeedback] = useState<{
    mode: TableCopyMode;
    status: "copying" | "copied" | "downloaded" | "error";
  } | null>(null);
  const feedbackTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (feedbackTimerRef.current) clearTimeout(feedbackTimerRef.current);
    },
    [],
  );

  function flashFeedback(
    mode: TableCopyMode,
    status: "copied" | "downloaded" | "error",
  ) {
    setCopyFeedback({ mode, status });
    if (feedbackTimerRef.current) clearTimeout(feedbackTimerRef.current);
    feedbackTimerRef.current = setTimeout(() => setCopyFeedback(null), 1600);
  }

  // Pre-compute plain text per cell for searching/sorting.
  const rowTexts = useMemo(
    () => rows.map((cells) => cells.map((c) => nodeToText(c).trim())),
    [rows],
  );

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    let idx = rows.map((_, i) => i);
    if (q) idx = idx.filter((i) => rowTexts[i].some((t) => t.toLowerCase().includes(q)));
    if (sort) {
      const { col, dir } = sort;
      idx = [...idx].sort((a, b) => {
        const ta = rowTexts[a][col] ?? "";
        const tb = rowTexts[b][col] ?? "";
        const na = Number(ta.replace(/[^0-9.\-]/g, ""));
        const nb = Number(tb.replace(/[^0-9.\-]/g, ""));
        const numeric = ta !== "" && tb !== "" && !Number.isNaN(na) && !Number.isNaN(nb);
        const cmp = numeric ? na - nb : ta.localeCompare(tb, undefined, { numeric: true });
        return dir === "asc" ? cmp : -cmp;
      });
    }
    return idx;
  }, [rows, rowTexts, query, sort]);

  function toggleSort(col: number) {
    setSort((s) => {
      if (!s || s.col !== col) return { col, dir: "asc" };
      if (s.dir === "asc") return { col, dir: "desc" };
      return null; // third click clears sorting
    });
  }

  async function handleCopy(mode: TableCopyMode) {
    const visibleRows = visible.map((ri) => rows[ri]);
    setCopyFeedback({ mode, status: "copying" });
    try {
      if (mode === "markdown") {
        const m = await import("../utils/tableCopy");
        await m.copyTableAsMarkdown(headers, visibleRows, alignments);
        flashFeedback("markdown", "copied");
        return;
      }
      if (mode === "table") {
        const m = await import("../utils/tableCopy");
        await m.copyTableAsRichTable(headers, visibleRows, alignments);
        flashFeedback("table", "copied");
        return;
      }

      // Image mode: preserve synchronous user activation gesture via Promise<Blob> in ClipboardItem
      const pngPromise = import("../utils/tableCopy").then((m) =>
        m.renderTableToPngBlob(headers, visibleRows, alignments),
      );
      if (typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
        try {
          await navigator.clipboard.write([
            new ClipboardItem({ "image/png": pngPromise }),
          ]);
          flashFeedback("image", "copied");
          return;
        } catch {
          const blob = await pngPromise;
          try {
            await navigator.clipboard.write([
              new ClipboardItem({ "image/png": blob }),
            ]);
            flashFeedback("image", "copied");
            return;
          } catch {
            const m = await import("../utils/tableCopy");
            m.downloadPngBlob(blob);
            flashFeedback("image", "downloaded");
            return;
          }
        }
      }
      const [blob, m] = await Promise.all([pngPromise, import("../utils/tableCopy")]);
      m.downloadPngBlob(blob);
      flashFeedback("image", "downloaded");
    } catch {
      flashFeedback(mode, "error");
    }
  }

  if (headers.length === 0) {
    // Not a recognizable table — render markdown's default output untouched.
    return <table>{children}</table>;
  }

  const showSearch = rows.length > 4;
  const actionBtnClass =
    "inline-flex items-center gap-1.5 rounded-md border border-gray-200 bg-white px-2.5 py-1 text-xs font-medium text-gray-700 shadow-2xs transition hover:border-gray-300 hover:bg-gray-50 hover:text-gray-900 disabled:opacity-60";

  const renderStatusLabel = (mode: TableCopyMode, defaultLabel: string) => {
    if (copyFeedback?.mode !== mode) return defaultLabel;
    if (copyFeedback.status === "copying") return "Copying…";
    if (copyFeedback.status === "downloaded") return "Saved PNG";
    if (copyFeedback.status === "error") return "Failed";
    return "Copied";
  };

  const isSuccess = (mode: TableCopyMode) =>
    copyFeedback?.mode === mode &&
    (copyFeedback.status === "copied" || copyFeedback.status === "downloaded");

  return (
    <div className="chat-table-card my-3 overflow-hidden rounded-xl border border-gray-200 bg-white shadow-2xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-gray-200 bg-white px-3 py-2">
        {showSearch ? (
          <div className="flex items-center gap-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={`Search ${rows.length} rows…`}
              className="w-52 rounded-md border border-gray-200 px-2.5 py-1 text-xs focus:outline-hidden focus:ring-1 focus:ring-brand"
            />
            {query && (
              <span className="text-[11px] text-gray-400">
                {visible.length} match{visible.length === 1 ? "" : "es"}
              </span>
            )}
          </div>
        ) : (
          <span />
        )}

        <div className="ml-auto flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => void handleCopy("markdown")}
            disabled={copyFeedback?.status === "copying"}
            title="Copy table as GitHub-Flavored Markdown"
            className={actionBtnClass}
          >
            {isSuccess("markdown") ? (
              <svg className="h-3.5 w-3.5 text-emerald-600" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M5 10l3.5 3.5L15 6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            ) : (
              <svg className="h-3.5 w-3.5 text-gray-500" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
                <rect x="7" y="7" width="9" height="9" rx="1.5" />
                <path d="M4 13V4.5A1.5 1.5 0 015.5 3H13" strokeLinecap="round" />
              </svg>
            )}
            <span>{renderStatusLabel("markdown", "Markdown")}</span>
          </button>

          <button
            type="button"
            onClick={() => void handleCopy("table")}
            disabled={copyFeedback?.status === "copying"}
            title="Copy formatted table for Excel, Teams, Outlook, or Word"
            className={actionBtnClass}
          >
            {isSuccess("table") ? (
              <svg className="h-3.5 w-3.5 text-emerald-600" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M5 10l3.5 3.5L15 6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            ) : (
              <svg className="h-3.5 w-3.5 text-gray-500" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
                <rect x="3" y="4" width="14" height="12" rx="1.5" />
                <path d="M3 8.5h14M10 4v12" strokeLinecap="round" />
              </svg>
            )}
            <span>{renderStatusLabel("table", "Table")}</span>
          </button>

          <button
            type="button"
            onClick={() => void handleCopy("image")}
            disabled={copyFeedback?.status === "copying"}
            title="Copy table as a high-resolution PNG image"
            className={actionBtnClass}
          >
            {isSuccess("image") ? (
              <svg className="h-3.5 w-3.5 text-emerald-600" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M5 10l3.5 3.5L15 6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            ) : (
              <svg className="h-3.5 w-3.5 text-gray-500" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6">
                <rect x="3" y="4" width="14" height="12" rx="1.5" />
                <circle cx="7.5" cy="8" r="1.25" />
                <path d="M4.5 14.5l4-3.8 3 2.8 2.5-2.2 2 2.2" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            )}
            <span>{renderStatusLabel("image", "Image")}</span>
          </button>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table>
          <thead>
            <tr>
              {headers.map((h, i) => {
                const sorted = sort?.col === i;
                const align = alignments[i] ?? "left";
                return (
                  <th
                    key={i}
                    onClick={() => toggleSort(i)}
                    title="Click to sort"
                    style={{ textAlign: align }}
                    className="cursor-pointer select-none whitespace-nowrap"
                  >
                    <span className="inline-flex items-center gap-1">
                      {h}
                      <span className={sorted ? "text-brand" : "text-gray-300"}>
                        {sorted ? (sort!.dir === "asc" ? "▲" : "▼") : "↕"}
                      </span>
                    </span>
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {visible.map((ri) => (
              <tr key={ri}>
                {rows[ri].map((cell, ci) => (
                  <td key={ci} style={{ textAlign: alignments[ci] ?? "left" }}>
                    {cell}
                  </td>
                ))}
              </tr>
            ))}
            {visible.length === 0 && (
              <tr>
                <td colSpan={headers.length} className="text-center text-gray-400">
                  No matching rows.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function MarkdownLink({
  href,
  children,
}: {
  href?: string;
  children?: React.ReactNode;
}) {
  const exec = useContext(ExecContext);
  const raw = (href || "").trim();
  const isExternalOrAppRoute =
    !raw ||
    /^(?:https?:|mailto:|tel:|#)/i.test(raw) ||
    raw.startsWith("/");
  if (!isExternalOrAppRoute && exec.openWorkspacePath) {
    const cleanRel = raw.replace(/^(?:\.\/|workspace:\/\/)+/i, "").replace(/^\/+/, "");
    return (
      <button
        type="button"
        onClick={() => exec.openWorkspacePath?.(cleanRel)}
        title={`Open ${cleanRel} in Folder Workspace Explorer`}
        className="inline-flex items-center gap-1 font-medium text-indigo-600 underline decoration-indigo-300 underline-offset-2 hover:text-indigo-800"
      >
        <span>{children}</span>
      </button>
    );
  }
  return (
    <a href={href} target={raw.startsWith("http") ? "_blank" : undefined} rel="noreferrer">
      {children}
    </a>
  );
}

/** Shared react-markdown component overrides (adds copy buttons to code blocks). */
type MarkdownComponents = import("react-markdown").Components;
const MARKDOWN_COMPONENTS: MarkdownComponents = {
  pre: ({ children }: { children?: React.ReactNode }) => <CodeBlock>{children}</CodeBlock>,
  table: ({ children }: { children?: React.ReactNode }) => <MarkdownTable>{children}</MarkdownTable>,
  a: ({ href, children }: { href?: string; children?: React.ReactNode }) => (
    <MarkdownLink href={href}>{children}</MarkdownLink>
  ),
};

/** Right-side drawer that lets the user edit a command / KQL query before running it.
 * Streams output live in the panel; Run executes the edited text, Discard closes it. */
function CommandEditorPanel({
  chatId,
  command,
  mode,
  onClose,
}: {
  chatId: string;
  command: string;
  mode: ExecMode;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState(command);
  const [running, setRunning] = useState(false);
  const [status, setStatus] = useState("");
  const [output, setOutput] = useState<{ text: string; stream: "stdout" | "stderr" }[]>([]);
  const [errorMsg, setErrorMsg] = useState("");
  const [exit, setExit] = useState<{ code: number | null; duration_ms: number } | null>(null);
  const [confirmReq, setConfirmReq] = useState<{ message: string } | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => abortRef.current?.abort();
  }, []);

  async function run(confirm = false) {
    const text = draft.trim();
    if (!text) return;
    setRunning(true);
    setErrorMsg("");
    setExit(null);
    setStatus("");
    setConfirmReq(null);
    if (!confirm) setOutput([]);
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    try {
      await streamCommand(
        chatId,
        text,
        {
          onStatus: (t) => setStatus(t),
          onOutput: (t, stream) => setOutput((o) => [...o, { text: t, stream }]),
          onApprovalRequired: (d) => {
            setConfirmReq({ message: d.message });
            setRunning(false);
          },
          onExit: (d) => setExit(d),
          onError: (m) => setErrorMsg(m),
          onDone: () => setRunning(false),
        },
        { confirm, signal: ctrl.signal, mode },
      );
    } catch (e) {
      if (!ctrl.signal.aborted) setErrorMsg((e as Error)?.message ?? "Command failed");
    } finally {
      setRunning(false);
    }
  }

  const isKql = mode === "kql";
  // Resizable, non-overlapping split panel (shares a splitter with the chat).
  const { width, handle } = useResizablePanel(EDITOR_WIDTH_KEY, 520);

  return (
    <div
      className="relative flex h-full shrink-0 flex-col border-l border-gray-200 bg-white"
      style={{ width }}
    >
      {handle}
      <div className="flex items-center justify-between border-b px-4 py-3">
        <div className="min-w-0">
          <div className="text-sm font-semibold text-gray-800">
            Edit {isKql ? "query" : "command"}
          </div>
          <div className="text-[11px] text-gray-500">
            {isKql
              ? "Modify the KQL query, then press Ctrl/⌘+Enter to run it."
              : "Modify the command, then run it on the host."}
          </div>
        </div>
        <button
          onClick={onClose}
          title="Discard"
          className="rounded-md p-1.5 text-gray-400 transition hover:bg-gray-100 hover:text-gray-700"
        >
          <svg className="h-4 w-4" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M5 5l10 10M15 5L5 15" strokeLinecap="round" />
          </svg>
        </button>
      </div>

      <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
        <div>
          <label className="mb-1 block text-xs font-medium text-gray-600">
            {isKql ? "KQL query" : "Command"}
          </label>
          <textarea
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            spellCheck={false}
            rows={isKql ? 8 : 4}
            className="w-full resize-y rounded-lg border border-gray-300 bg-gray-900 px-3 py-2 font-mono text-[12px] leading-snug text-gray-100 focus:border-sky-400 focus:outline-hidden focus:ring-1 focus:ring-sky-400"
            onKeyDown={(e) => {
              if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
                e.preventDefault();
                if (!running) void run(false);
              }
            }}
          />
          <div className="mt-1 text-[11px] text-gray-400">
            {isKql
              ? "Runs read-only with guarded KQL bounds."
              : "Single command only — no shell operators. Mutating commands ask to confirm."}
            {"  ·  ⌘/Ctrl+Enter to run"}
          </div>
        </div>

        {(output.length > 0 || running || exit || errorMsg) && (
          <div className="overflow-hidden rounded-lg border border-gray-700 bg-gray-900 text-[12px]">
            <div className="flex items-center justify-between border-b border-gray-700 px-3 py-1.5 text-[11px] text-gray-400">
              <span className="flex items-center gap-1.5">
                {running && <Spinner className="h-3 w-3 text-sky-300" />}
                {running ? status || "Running…" : "Output"}
              </span>
              {!running && exit && (
                <span className={exit.code === 0 ? "text-green-400" : "text-red-400"}>
                  exit {exit.code} · {(exit.duration_ms / 1000).toFixed(1)}s
                </span>
              )}
            </div>
            <pre className="max-h-96 overflow-auto px-3 py-2 font-mono text-[12px] leading-snug text-gray-100">
              {output.length === 0 && !errorMsg && !running && (
                <span className="text-gray-500">No output.</span>
              )}
              {output.map((l, i) => (
                <span key={i} className={l.stream === "stderr" ? "text-amber-300" : ""}>
                  {l.text}
                </span>
              ))}
            </pre>
            {errorMsg && (
              <div className="border-t border-red-500/30 bg-red-500/10 px-3 py-2 text-[12px] text-red-300">
                {errorMsg}
              </div>
            )}
          </div>
        )}

        {confirmReq && (
          <div className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2.5 text-xs text-amber-800">
            <div className="mb-2">⚠ {confirmReq.message}</div>
            <div className="flex gap-2">
              <button
                onClick={() => setConfirmReq(null)}
                className="rounded-sm border border-gray-300 bg-white px-2.5 py-1 font-medium text-gray-700 hover:bg-gray-50"
              >
                Cancel
              </button>
              <button
                onClick={() => void run(true)}
                className="rounded-sm bg-amber-500 px-2.5 py-1 font-medium text-gray-900 hover:bg-amber-400"
              >
                Run anyway
              </button>
            </div>
          </div>
        )}
      </div>

      <div className="flex items-center justify-end gap-2 border-t px-4 py-3">
        <button
          onClick={onClose}
          className="rounded-lg border px-3 py-1.5 text-sm text-gray-600 hover:bg-gray-50"
        >
          Discard
        </button>
        {running ? (
          <button
            onClick={() => abortRef.current?.abort()}
            className="rounded-lg bg-gray-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-black"
          >
            Stop
          </button>
        ) : (
          <button
            onClick={() => void run(false)}
            disabled={!draft.trim()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-sm font-medium text-white transition hover:bg-sky-600 disabled:opacity-50"
          >
            <svg className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="currentColor">
              <path d="M6 4.5v11l9-5.5-9-5.5z" />
            </svg>
            Run
          </button>
        )}
      </div>
    </div>
  );
}
