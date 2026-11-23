// Centralized in-app help content for Sentinel Agent Workbench (SAW):
// command-palette destinations, SOC glossary, per-page intros, keyboard shortcuts, and security posture.
import { docsUrl } from "./docsRegistry";

export const DOCS_LINKS = {
  index: docsUrl("/"),
  gettingStarted: docsUrl("quickstart"),
  concepts: docsUrl("key-capabilities"),
  userGuide: docsUrl("key-capabilities"),
  howTo: docsUrl("quickstart"),
  administration: docsUrl("target-sentinel-workspace-rbac"),
  connectors: docsUrl("custom-agent-studio-automations"),
  installation: docsUrl("option-3--azure-container-apps-deployment-deploymainbicep"),
  deployment: docsUrl("architecture-overview"),
  entraSetup: docsUrl("entra-id-identity-workbench"),
  architecture: docsUrl("architecture-overview"),
  technical: docsUrl("architecture-overview"),
  security: docsUrl("security--verification-gates"),
  permissions: docsUrl("target-sentinel-workspace-rbac"),
  troubleshooting: docsUrl("security--verification-gates"),
} as const;

// ---- Command palette destinations ----------------------------------------------
export type Destination = {
  label: string;
  path: string;
  group: string;
  icon: string;
  keywords?: string;
  adminOnly?: boolean;
};

export const DESTINATIONS: Destination[] = [
  // Operations
  { label: "SOC Dashboard", path: "/dashboard", group: "Operations", icon: "🛡️", keywords: "home overview soc command geo ip map" },
  { label: "New Hunt Chat", path: "/chat", group: "Operations", icon: "💬", keywords: "hunt kql sweep indicator ask" },
  { label: "SOC War Room", path: "/warroom", group: "Operations", icon: "🕵️", keywords: "war room 6 agents specialists skeptic hypothesis kill chain" },
  { label: "Incidents Queue", path: "/incidents", group: "Operations", icon: "🚨", keywords: "sentinel alerts triage queue priority" },
  { label: "Attack Graph", path: "/graph", group: "Operations", icon: "🕸️", keywords: "blast radius entities xyflow replay timeline pivot" },
  { label: "Case Files", path: "/cases", group: "Operations", icon: "🗂️", keywords: "forensic timeline stix pdf writeback" },
  { label: "Evidence Locker", path: "/evidence", group: "Operations", icon: "🗄️", keywords: "sha256 kql snapshot forensic chain of custody" },
  { label: "SOAR Approvals", path: "/approvals", group: "Operations", icon: "✅", keywords: "containment rollback approve block revoke" },

  // Proactive SOC
  { label: "Proactive SOC Hub", path: "/proactive", group: "Proactive SOC", icon: "🛡️", keywords: "engineering posture finops hub" },
  { label: "SOC Insight Packs", path: "/insights", group: "Proactive SOC", icon: "🧠", keywords: "shift handover morning briefing digest" },
  { label: "MITRE Coverage", path: "/coverage", group: "Proactive SOC", icon: "🧬", keywords: "att&ck matrix tactics techniques blind spots" },
  { label: "AI KQL Rule Studio", path: "/rule-studio", group: "Proactive SOC", icon: "📐", keywords: "author kql analytics rule backtest bicep yaml" },
  { label: "Sentinel FinOps", path: "/finops", group: "Proactive SOC", icon: "💰", keywords: "ingestion cost gb treemap spend" },
  { label: "Sentinel FinOps · Zombie Tables", path: "/finops/zombie-tables", group: "Proactive SOC", icon: "🧟", keywords: "unused paid tables zero rules" },
  { label: "Sentinel FinOps · Spike Forensics", path: "/finops/spikes", group: "Proactive SOC", icon: "📈", keywords: "ingestion spike anomaly" },
  { label: "Sentinel FinOps · DCR Filter Wizard", path: "/finops/dcr-wizard", group: "Proactive SOC", icon: "🪄", keywords: "transformkql data collection rule filter savings" },
  { label: "Sentinel FinOps · Commitment Tiers", path: "/finops/commitment-tiers", group: "Proactive SOC", icon: "🏷️", keywords: "payg commitment tier optimizer" },
  { label: "Connector Health", path: "/connector-health", group: "Proactive SOC", icon: "📡", keywords: "silent log source eps heartbeat anomaly" },
  { label: "Rule Tuner", path: "/rule-tuning", group: "Proactive SOC", icon: "🎛️", keywords: "false positive noisy analytics rules exclusion" },
  { label: "Entra ID", path: "/entra", group: "Proactive SOC", icon: "🆔", keywords: "identity conditional access pim mfa spn investigate" },

  // Automations
  { label: "Automations Overview", path: "/automations", group: "Automations", icon: "⚙️", keywords: "agents schedules workbooks playbooks" },
  { label: "Custom Agents", path: "/automations/agents", group: "Automations", icon: "🤖", keywords: "sub agent studio wizard prompt enhancer" },
  { label: "Scheduled Hunts", path: "/automations/tasks", group: "Automations", icon: "⏰", keywords: "cron recurring hunt schedule" },
  { label: "KQL Workbooks", path: "/automations/workbooks", group: "Automations", icon: "📓", keywords: "parameterized kql saved queries" },
  { label: "Hunting Playbooks", path: "/automations/playbooks", group: "Automations", icon: "🧩", keywords: "chained steps conditional workflow" },
  { label: "Notifications", path: "/automations/notifications", group: "Automations", icon: "🔔", keywords: "routing teams slack jira servicenow pagerduty" },

  // Settings
  { label: "Settings · AI Providers", path: "/admin/providers", group: "Settings", icon: "🧠", keywords: "openai claude azure foundry copilot ollama", adminOnly: true },
  { label: "Settings · Sentinel Workspaces & TI", path: "/admin/tenants", group: "Settings", icon: "🏢", keywords: "workspace log analytics lighthouse virustotal abuseipdb greynoise shodan", adminOnly: true },
  { label: "Settings · Connectors", path: "/admin/connectors", group: "Settings", icon: "🔌", keywords: "teams slack jira servicenow pagerduty logic apps", adminOnly: true },
  { label: "Settings · General", path: "/admin/settings", group: "Settings", icon: "⚙️", keywords: "kql guardrails soar policy", adminOnly: true },
  { label: "Settings · Access Control", path: "/admin/access", group: "Settings", icon: "🔐", keywords: "users soc roles groups oidc saml sso", adminOnly: true },
  { label: "Settings · Security Policy", path: "/admin/policies", group: "Settings", icon: "🔒", keywords: "password lockout session lifetime", adminOnly: true },
  { label: "Settings · Network Access", path: "/admin/firewall", group: "Settings", icon: "🛡️", keywords: "ip allowlist cidr firewall", adminOnly: true },
  { label: "Settings · Active Sessions", path: "/admin/sessions", group: "Settings", icon: "🖥️", keywords: "sessions revoke", adminOnly: true },
  { label: "Settings · System Prompts", path: "/admin/prompts", group: "Settings", icon: "📝", keywords: "hunter war room skeptic system prompt", adminOnly: true },
  { label: "Settings · Sentinel MCP Tools", path: "/admin/tools", group: "Settings", icon: "🧰", keywords: "mcp kql sweep tools catalog", adminOnly: true },
  { label: "Settings · EntraID MCP Tools", path: "/admin/entratools", group: "Settings", icon: "🆔", keywords: "microsoft graph tools", adminOnly: true },
  { label: "Settings · Usage", path: "/admin/usage", group: "Settings", icon: "📊", keywords: "tokens cost model spend", adminOnly: true },
  { label: "Settings · Audit Log", path: "/admin/audit", group: "Settings", icon: "📋", keywords: "audit trail security log", adminOnly: true },
  { label: "Settings · Backup & Restore", path: "/admin/backup", group: "Settings", icon: "💾", keywords: "export import zip config", adminOnly: true },
  { label: "Settings · Demo Data", path: "/admin/demodata", group: "Settings", icon: "🎬", keywords: "synthetic multi-cloud breach contoso-global-sec-ws", adminOnly: true },
];

// ---- Glossary -------------------------------------------------------------------
export type GlossaryTerm = { term: string; short: string; long: string };

export const GLOSSARY: GlossaryTerm[] = [
  { term: "Guarded KQL (kql_guard)", short: "Safety layer enforcing time bounds and scan caps on every query.", long: "Blocks mutating or external-egress Kusto commands (.drop, .ingest, http_request), enforces mandatory TimeGenerated windows and row/byte limits, gates paid Basic/Auxiliary scans behind kql.paid_scan, and returns fuzzy column self-repair hints on SEM0100 errors." },
  { term: "SOC War Room", short: "Parallel specialist agents + a Devil's Advocate Skeptic.", long: "Dispatches specialist agents (Scout, Network/CloudTrail, Identity/UEBA, Endpoint, Threat Intel) in parallel, runs a Devil's Advocate Skeptic to test benign explanations (scanners, VPNs, maintenance windows), and synthesizes a MITRE ATT&CK kill-chain report." },
  { term: "Indicator Sweep (sweep_indicator)", short: "Schema-aware IOC sweep across all workspace tables.", long: "Automatically maps an IP, CIDR, UPN, SHA-256 hash, domain, or AWS ARN to matching columns across native Sentinel, ASIM (_Im_*), AWS/GCP, and custom *_CL tables in batched union queries." },
  { term: "Evidence Locker", short: "Immutable SHA-256 KQL snapshots for chain of custody.", long: "Seals exact KQL queries, workspace metadata, time bounds, and canonicalized JSON rows with a SHA-256 digest encrypted at rest so forensic evidence can be verified anytime." },
  { term: "SOAR Approvals & Rollback", short: "Human-approved containment with 1-click state restoration.", long: "Stages proposed containment or Sentinel/Entra writebacks, checks blast radius (blocking break-glass/Global Admin accounts and RFC1918/fabric IPs), snapshots pre-change state on approval, and supports 1-click rollback." },
  { term: "Zombie Tables", short: "Paid Log Analytics tables never queried by detections or hunts.", long: "Tables incurring daily billable GB in Usage that are referenced by zero enabled Sentinel Analytics Rules, Hunting Queries, or Workbooks — prime candidates for Basic/Auxiliary re-tiering or DCR filtering." },
  { term: "DCR Filter Wizard", short: "Ingestion-time KQL transformation generator.", long: "Drafts validated Data Collection Rule transformKql expressions to drop high-volume benign chatter prior to ingestion billing, complete with projected monthly savings and Bicep templates." },
  { term: "Silent Log Source Radar", short: "Time-series anomaly detector for dead connectors.", long: "Applies series_decompose_anomalies over hourly table and forwarder EPS so a broken Syslog agent or expired AWS S3 connector is caught immediately." },
  { term: "Demo Workspace (contoso-global-sec-ws)", short: "Synthetic multi-cloud intrusion dataset.", long: "Ships Operation CloudPivot (AWS VPC Flow → AWS CloudTrail → Entra ID SigninLogs → Key Vault & Endpoint lateral movement) so every SAW capability works offline before connecting live credentials." },
];

// ---- Per-page intros ------------------------------------------------------------
export type PageIntroCopy = { title: string; blurb: string; learnMoreHref?: string };

export const PAGE_INTROS: Record<string, PageIntroCopy> = {
  "/warroom": { title: "6-Agent Autonomous SOC War Room", blurb: "Dispatch parallel Scout, Network/CloudTrail, Identity/UEBA, Endpoint, and Threat Intel specialists plus the Devil's Advocate Skeptic.", learnMoreHref: docsUrl("autonomous-soc-war-room") },
  "/graph": { title: "Interactive Attack & Blast-Radius Graph", blurb: "Replay multi-cloud intrusions chronologically and expand 1-hop KQL entity relationships.", learnMoreHref: docsUrl("attack-graph") },
  "/incidents": { title: "Microsoft Sentinel Incidents Queue", blurb: "Triage multi-workspace Sentinel incidents with deterministic + AI priority scores and launch 1-click SOC War Room investigations.", learnMoreHref: docsUrl("unified-incidents-cockpit") },
  "/coverage": { title: "MITRE ATT&CK Coverage Matrix", blurb: "Compare populated Log Analytics tables against active Sentinel Analytics Rules to uncover untapped telemetry and broken detections.", learnMoreHref: docsUrl("mitre-attck-coverage-matrix") },
  "/rule-studio": { title: "AI KQL Rule Studio", blurb: "Author schema-grounded KQL detections and simulate alert volume across 7–30 days of historical workspace telemetry.", learnMoreHref: docsUrl("ai-kql-rule-studio") },
  "/finops": { title: "Sentinel Ingestion FinOps", blurb: "Profile billable GB per table, surface Zombie Tables, optimize Commitment Tiers, and generate DCR KQL filters.", learnMoreHref: docsUrl("sentinel-ingestion-finops") },
  "/evidence": { title: "SHA-256 Evidence Locker", blurb: "Capture tamper-evident KQL snapshots and forensic bundles with verifiable cryptographic chain of custody.", learnMoreHref: docsUrl("forensic-case-files--sha-256-evidence-locker") },
};

// ---- Keyboard shortcuts ---------------------------------------------------------
export const SHORTCUTS: { keys: string; action: string }[] = [
  { keys: "Ctrl / ⌘ + K", action: "Open the Global Command Palette" },
  { keys: "Ctrl / ⌘ + Shift + W", action: "Toggle SOC War Room deep-investigation mode in Chat" },
  { keys: "Ctrl / ⌘ + Enter", action: "Send Hunt Chat prompt" },
  { keys: "?", action: "Open the Help menu" },
  { keys: "Esc", action: "Close active drawer or dialog" },
];

// ---- Trust & Security points ----------------------------------------------------
export type TrustPoint = { icon: string; title: string; body: string };

export const TRUST_POINTS: TrustPoint[] = [
  { icon: "👁️", title: "Read-only by default", body: "Sentinel, Log Analytics, Entra ID, and Resource Graph queries run strictly read-only unless a write action is explicitly approved." },
  { icon: "🛡️", title: "Guarded KQL execution", body: "Every KQL query enforces TimeGenerated bounds, row/byte caps, and management-command denylists to prevent runaway scans." },
  { icon: "↩️", title: "Approval-gated & reversible SOAR", body: "Containment actions run blast-radius prechecks, require human approval, capture pre-state snapshots, and support 1-click rollback." },
  { icon: "🏠", title: "Self-hosted in your subscription", body: "Runs inside your own Azure Container App — telemetry and credentials stay under your control with zero SCU tax." },
  { icon: "🧠", title: "BYO LLM (disabled by default)", body: "No prompts leave your environment until an administrator explicitly configures and enables an AI provider." },
  { icon: "🔐", title: "SOC RBAC + OIDC/SAML SSO", body: "Granular roles (SOC Viewer, Tier 1/2 Analyst, Hunter/Detection Eng, SOC Commander, Admin) with Argon2 local auth and SSO." },
  { icon: "🗝️", title: "Encrypted secrets & evidence", body: "Workspace SPN secrets, Threat Intel keys, OAuth tokens, and forensic snapshots are Fernet-encrypted at rest." },
  { icon: "🧾", title: "Tamper-evident audit & SHA-256", body: "Privileged actions are logged to the Audit Log and Evidence Locker snapshots carry verifiable SHA-256 digests." },
];
