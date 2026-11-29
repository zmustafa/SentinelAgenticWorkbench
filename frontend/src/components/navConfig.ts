// Lightweight navigation config (data + types only, no heavy component imports).
// Kept separate so ChatView can render the sidebar nav and parse routes without
// pulling lazy panels into the main bundle.

export type PermissionedNavItem = {
  permission: string;
  writePermission?: string;
};

// ---- Operations (top-level SOC left rail) ---------------------------------------
export type OperationsSection =
  | "dashboard"
  | "warroom"
  | "live-watch"
  | "cohort-audit"
  | "incidents"
  | "graph"
  | "cases"
  | "folder-workspaces"
  | "evidence"
  | "approvals";

export type OperationsItem = PermissionedNavItem & {
  id: OperationsSection;
  to: string;
  label: string;
  icon: string;
  desc: string;
};

export const OPERATIONS_NAV: OperationsItem[] = [
  {
    id: "dashboard",
    to: "/dashboard",
    label: "SOC Dashboard",
    icon: "🛡️",
    permission: "",
    desc: "Active critical incidents, attacker Geo-IP world map, connector health strip, and daily ingestion burn.",
  },
  {
    id: "warroom",
    to: "/warroom",
    label: "SOC War Room",
    icon: "🕵️",
    permission: "warroom.run",
    desc: "6-specialist autonomous SOC War Room with Devil's Advocate Skeptic and MITRE ATT&CK kill-chain synthesis.",
  },
  {
    id: "live-watch",
    to: "/live-watch",
    label: "Live Campaign Watch",
    icon: "📡",
    permission: "chat.use",
    writePermission: "cases.write",
    desc: "Real-time 5-plane wave monitor with auto-poll countdown and delta findings across watched hosts, accounts, and IPs.",
  },
  {
    id: "cohort-audit",
    to: "/cohort-audit",
    label: "Cohort Blast-Radius",
    icon: "🧮",
    permission: "chat.use",
    desc: "Bulk T0 compromised-cohort assessment (10–100 accounts, IPs, hosts, ARNs) comparing baseline vs. incident window vs. post-containment.",
  },
  {
    id: "incidents",
    to: "/incidents",
    label: "Incidents Queue",
    icon: "🚨",
    permission: "incidents.read",
    writePermission: "incidents.triage",
    desc: "Unified multi-workspace Microsoft Sentinel incidents with AI priority score, entity chips, and 1-click War Room.",
  },
  {
    id: "graph",
    to: "/graph",
    label: "Attack Graph",
    icon: "🕸️",
    permission: "graph.read",
    desc: "Interactive entity and blast-radius graph with chronological replay and live KQL pivoting.",
  },
  {
    id: "cases",
    to: "/cases",
    label: "Incident Workspaces",
    icon: "🗂️",
    permission: "cases.read",
    writePermission: "cases.write",
    desc: "Collaborative Incident Workspaces uniting analyst Hunt Chats, saved KQL/multi-cloud Query Playbooks, forensic file uploads, and SHA-256 exports.",
  },
  {
    id: "folder-workspaces",
    to: "/folder-workspaces",
    label: "Folder Workspaces",
    icon: "📁",
    permission: "chat.use",
    desc: "Persistent folder trees for uploading logs, CSV/Excel tables, PDFs, and runbooks — searchable and writable directly from Hunt Chat.",
  },
  {
    id: "evidence",
    to: "/evidence",
    label: "Evidence Locker",
    icon: "🗄️",
    permission: "evidence.read",
    writePermission: "evidence.write",
    desc: "Immutable KQL query and result snapshots with canonical SHA-256 chain-of-custody verification and diffs.",
  },
  {
    id: "approvals",
    to: "/approvals",
    label: "SOAR Approvals",
    icon: "✅",
    permission: "incidents.read",
    writePermission: "soar.propose",
    desc: "Proposed containment and Sentinel writeback actions with blast-radius prechecks and 1-click rollback.",
  },
];

// ---- Settings (admin) -----------------------------------------------------------
export type SecuritySection =
  | "users"
  | "roles"
  | "groups"
  | "identity"
  | "sessions"
  | "policies"
  | "firewall";

export type AdminSection =
  | "overview"
  | "providers"
  | "tenants"
  | "connectors"
  | "settings"
  | "access"
  | "prompts"
  | "tools"
  | "entratools"
  | "usage"
  | "audit"
  | "backup"
  | "demodata"
  | "reset"
  | SecuritySection;

// Full security nav (kept for Active Sessions / Security Policy / Network Access + lookups).
export const SECURITY_NAV: { id: SecuritySection; label: string; icon: string }[] = [
  { id: "users", label: "Users", icon: "👤" },
  { id: "roles", label: "Roles", icon: "🛡️" },
  { id: "groups", label: "Groups", icon: "👥" },
  { id: "identity", label: "Sign-in & SSO", icon: "🔑" },
  { id: "sessions", label: "Active Sessions", icon: "🖥️" },
  { id: "policies", label: "Security Policy", icon: "🔒" },
  { id: "firewall", label: "Network Access", icon: "🛡️" },
];

// Sub-tabs grouped under the "Access Control" page.
export const ACCESS_NAV: { id: SecuritySection; label: string; icon: string }[] = [
  { id: "users", label: "Users", icon: "👤" },
  { id: "roles", label: "Roles", icon: "🛡️" },
  { id: "groups", label: "Groups", icon: "👥" },
  { id: "identity", label: "Sign-in & SSO", icon: "🔑" },
];

export const ACCESS_SUB_IDS = new Set<string>(ACCESS_NAV.map((n) => n.id));

export type AdminNavItem = PermissionedNavItem & {
  id: AdminSection;
  label: string;
  icon: string;
  group?: string;
  desc?: string;
};

export const ADMIN_NAV: AdminNavItem[] = [
  // Configuration
  { id: "providers", label: "AI Providers", icon: "🧠", group: "Configuration", permission: "settings.read", writePermission: "settings.write", desc: "Configure Azure OpenAI, OpenAI, Claude, Gemini, GitHub Copilot, Ollama, and other BYO LLM providers." },
  { id: "tenants", label: "Sentinel Workspaces & Threat Intel", icon: "🏢", permission: "connections.manage", writePermission: "connections.manage", desc: "Manage Microsoft Sentinel / Log Analytics workspaces, Azure Lighthouse tenants, and Threat Intel API keys." },
  { id: "connectors", label: "Connectors", icon: "🔌", permission: "connectors.manage", writePermission: "connectors.manage", desc: "Configure Teams, Slack, Jira, ServiceNow, PagerDuty, Logic Apps, and webhook integrations." },
  { id: "settings", label: "General", icon: "⚙️", permission: "settings.read", writePermission: "settings.write", desc: "Core workbench behavior, KQL guardrails, SOAR approval policies, and runtime tuning." },
  // Security & Access
  { id: "access", label: "Access Control", icon: "🔐", group: "Security & access", permission: "users.manage", writePermission: "users.manage", desc: "Manage users, SOC roles, groups, and single sign-on (OIDC / SAML) identity providers." },
  { id: "policies", label: "Security Policy", icon: "🔒", permission: "users.manage", writePermission: "users.manage", desc: "Password rules, lockout thresholds, session lifetimes, and SSO auto-provisioning defaults." },
  { id: "firewall", label: "Network Access", icon: "🛡️", permission: "firewall.read", writePermission: "firewall.manage", desc: "Restrict which client IP addresses and CIDR ranges can reach the workbench." },
  { id: "sessions", label: "Active Sessions", icon: "🖥️", permission: "users.manage", writePermission: "users.manage", desc: "View and revoke active analyst sessions across the workbench." },
  // Tool & Prompt Governance
  { id: "prompts", label: "System Prompts", icon: "📝", group: "Tool & Prompt Governance", permission: "settings.read", writePermission: "settings.write", desc: "Edit system prompts steering Hunt Chat, SOC War Room specialists, and the Devil's Advocate Skeptic." },
  { id: "tools", label: "Sentinel MCP Tools", icon: "🧰", permission: "settings.read", desc: "Inspect guarded Sentinel MCP tools, KQL sweep capabilities, and read/write classifications." },
  { id: "entratools", label: "EntraID MCP Tools", icon: "🆔", permission: "settings.read", desc: "Review Microsoft Graph (Entra ID) tools exposed for identity investigation and SOAR." },
  // Observability & Data
  { id: "usage", label: "Usage", icon: "📊", group: "Observability & Data", permission: "monitor.view", desc: "AI token consumption and estimated cost across providers and models." },
  { id: "audit", label: "Audit Log", icon: "📋", permission: "audit.read", writePermission: "settings.write", desc: "Immutable record of administrative, authentication, KQL, and SOAR actions." },
  { id: "backup", label: "Config Backup & Restore", icon: "💾", permission: "backup.manage", writePermission: "backup.manage", desc: "Export and import secret-free workbench configuration bundles." },
  { id: "demodata", label: "Demo Data", icon: "🎬", permission: "demo.manage", writePermission: "demo.manage", desc: "Load or remove the synthetic multi-cloud breach dataset (contoso-global-sec-ws)." },
  { id: "reset", label: "Fresh Start & Reset", icon: "🧹", permission: "settings.write", writePermission: "settings.write", desc: "Selectively clear investigations, caches, cases, or reset operational data while preserving tokens and connections." },
];

export const ADMIN_SECTION_IDS = new Set<AdminSection>([
  ...ADMIN_NAV.map((n) => n.id),
  ...SECURITY_NAV.map((n) => n.id),
]);

// ---- Proactive SOC (/proactive) -------------------------------------------------
export type ProactiveSocSection =
  | "insights"
  | "coverage"
  | "rule-studio"
  | "portal-workbooks"
  | "ueba"
  | "sentinel-ops"
  | "finops"
  | "connector-health"
  | "rule-tuning"
  | "entra";

export type ProactiveItem = PermissionedNavItem & {
  id: ProactiveSocSection;
  to: string;
  label: string;
  icon: string;
  group?: string;
  desc?: string;
};

export const PROACTIVE_NAV: ProactiveItem[] = [
  {
    id: "insights",
    to: "/insights",
    label: "SOC Insight Packs",
    icon: "🧠",
    group: "Briefings & Detection Engineering",
    permission: "insights.read",
    writePermission: "insights.write",
    desc: "Materiality-gated shift handovers and daily threat, UEBA, and posture briefing digests.",
  },
  {
    id: "coverage",
    to: "/coverage",
    label: "MITRE Coverage",
    icon: "🧬",
    permission: "coverage.read",
    writePermission: "coverage.manage",
    desc: "Telemetry-grounded MITRE ATT&CK matrix comparing populated Log Analytics tables against active Analytics Rules.",
  },
  {
    id: "rule-studio",
    to: "/rule-studio",
    label: "AI KQL Rule Studio",
    icon: "📐",
    permission: "coverage.read",
    writePermission: "rules.author",
    desc: "Schema-aware KQL detection authoring paired with non-destructive 7/14/30-day historical backtest simulation.",
  },
  {
    id: "portal-workbooks",
    to: "/portal-workbooks",
    label: "Sentinel Portal Workbooks",
    icon: "📊",
    permission: "workbooks.read",
    writePermission: "workbooks.write",
    desc: "5 timezone-aligned leadership KQL flavors, deterministic Notebook/1.0 filter linter, live entity patcher, and SOAR staging.",
  },
  {
    id: "rule-tuning",
    to: "/rule-tuning",
    label: "Rule Tuner",
    icon: "🎛️",
    permission: "coverage.read",
    writePermission: "tuning.propose",
    desc: "False-positive Analytics Rule leaderboard with benign-cluster correlation and backtested KQL exclusion patches.",
  },
  {
    id: "ueba",
    to: "/ueba",
    label: "UEBA, Anomalies & TI",
    icon: "🎯",
    permission: "coverage.read",
    desc: "Composite Entity Risk Leaderboard (BehaviorAnalytics + IdentityInfo), ML Anomalies promotion, and TI feed health.",
  },
  {
    id: "sentinel-ops",
    to: "/sentinel-ops",
    label: "Watchlists, Hunts & Ops",
    icon: "📋",
    permission: "coverage.read",
    desc: "Watchlist Studio & TTL governance, Native Hunting / KQL Functions / Bookmarks, Automation pipeline & Detection-as-Code.",
  },
  {
    id: "finops",
    to: "/finops",
    label: "Sentinel FinOps",
    icon: "💰",
    group: "SIEM FinOps & Telemetry Health",
    permission: "finops.read",
    writePermission: "finops.dcr_author",
    desc: "Per-table billable GB treemap, spike forensics, Zombie Tables, Commitment Tier optimizer, and DCR filter wizard.",
  },
  {
    id: "connector-health",
    to: "/connector-health",
    label: "Connector Health",
    icon: "📡",
    permission: "health.read",
    desc: "EPS sparklines and Silent Log Source time-series anomaly radar across cloud, Defender, and Syslog connectors.",
  },
  {
    id: "entra",
    to: "/entra",
    label: "Entra ID",
    icon: "🆔",
    group: "Identity Posture",
    permission: "entra.read",
    writePermission: "entra.admin",
    desc: "Identity posture score, Conditional Access simulator, PIM/privileged roles, app credential hygiene, and principal investigation.",
  },
];

export const PROACTIVE_PATHS = new Set<string>(PROACTIVE_NAV.map((n) => n.to));

// ---- Sentinel FinOps sub-tabs (/finops/:tab) ------------------------------------
export type FinOpsTab =
  | "overview"
  | "zombie-tables"
  | "spikes"
  | "dcr-wizard"
  | "commitment-tiers"
  | "soc-optimization";

export const FINOPS_NAV: { id: FinOpsTab; label: string; icon: string }[] = [
  { id: "overview", label: "Overview & Treemap", icon: "📊" },
  { id: "zombie-tables", label: "Zombie Tables", icon: "🧟" },
  { id: "spikes", label: "Spike Forensics", icon: "📈" },
  { id: "dcr-wizard", label: "DCR Filter Wizard", icon: "🪄" },
  { id: "commitment-tiers", label: "Commitment Tiers", icon: "🏷️" },
  { id: "soc-optimization", label: "SOC Optimization & XDR Dedup", icon: "✨" },
];

export const FINOPS_TAB_IDS = new Set<FinOpsTab>(FINOPS_NAV.map((n) => n.id));

// ---- Automations (/automations/:section) ----------------------------------------
export type AutomationsSection =
  | "overview"
  | "agents"
  | "tasks"
  | "connectors"
  | "workbooks"
  | "playbooks"
  | "notifications";

export const AUTOMATIONS_NAV: {
  id: Exclude<AutomationsSection, "overview" | "connectors">;
  label: string;
  icon: string;
  description: string;
  permission: string;
  writePermission?: string;
}[] = [
  {
    id: "agents",
    label: "Custom Agents",
    icon: "🤖",
    description: "Build, wizard-enhance, tool-scope, and run specialized SOC sub-agents.",
    permission: "agents.read",
    writePermission: "agents.write",
  },
  {
    id: "tasks",
    label: "Scheduled Hunts",
    icon: "⏰",
    description: "Recurring cron threat hunts and automated triage workflows.",
    permission: "tasks.read",
    writePermission: "tasks.write",
  },
  {
    id: "workbooks",
    label: "KQL Workbooks",
    icon: "📓",
    description: "Saved parameterized Microsoft Sentinel KQL, Multi-Cloud Telemetry & Graph queries paired with AI materiality analysis.",
    permission: "workbooks.read",
    writePermission: "workbooks.write",
  },
  {
    id: "playbooks",
    label: "Hunting Playbooks",
    icon: "🧩",
    description: "Multi-step conditional chains of KQL Workbooks and SOC Sub-Agents.",
    permission: "playbooks.read",
    writePermission: "playbooks.write",
  },
  {
    id: "notifications",
    label: "Notifications",
    icon: "🔔",
    description: "Route findings to Teams, Slack, Jira, ServiceNow, PagerDuty, Logic Apps, and the in-app bell.",
    permission: "notifications.read",
    writePermission: "notifications.manage",
  },
];

// ---- Entra ID Identity Workbench (/entra/:tab/:sub) -----------------------------
export type EntraTab =
  | "posture"
  | "conditional-access"
  | "privileged"
  | "applications"
  | "signals"
  | "governance"
  | "graph"
  | "findings"
  | "investigate"
  | "setup";

export const ENTRA_NAV: { id: EntraTab; label: string; icon: string }[] = [
  { id: "posture", label: "Posture", icon: "🛡️" },
  { id: "conditional-access", label: "Conditional Access", icon: "🚦" },
  { id: "privileged", label: "Privileged Access", icon: "👑" },
  { id: "applications", label: "Applications", icon: "🧩" },
  { id: "signals", label: "Risk & sign-ins", icon: "📊" },
  { id: "governance", label: "Governance", icon: "📜" },
  { id: "graph", label: "Blast radius", icon: "🕸️" },
  { id: "findings", label: "Findings & scanners", icon: "📋" },
  { id: "investigate", label: "Investigate", icon: "🔍" },
  { id: "setup", label: "Setup", icon: "🔌" },
];

export const ENTRA_TAB_IDS = new Set<EntraTab>(ENTRA_NAV.map((n) => n.id));

export type EntraCaTab = "coverage" | "exposure" | "policies" | "conflicts" | "breakglass" | "simulate";

export const ENTRA_CA_NAV: { id: EntraCaTab; label: string }[] = [
  { id: "coverage", label: "Coverage" },
  { id: "exposure", label: "Exposure" },
  { id: "policies", label: "Policies" },
  { id: "conflicts", label: "Conflicts" },
  { id: "breakglass", label: "Break-glass" },
  { id: "simulate", label: "Simulate" },
];

export const ENTRA_CA_TAB_IDS = ENTRA_CA_NAV.map((n) => n.id);
