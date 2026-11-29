// Centralized in-app help content for Sentinel Agentic Workbench (SAW):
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
  subtitle?: string;
  keywords?: string;
  adminOnly?: boolean;
};

export const DESTINATIONS: Destination[] = [
  // Operations
  { label: "SOC Dashboard", path: "/dashboard", group: "Operations", icon: "🛡️", subtitle: "Active incidents, Geo-IP map & daily ingestion burn", keywords: "home overview soc command geo ip map burn" },
  { label: "New Hunt Chat", path: "/chat", group: "Operations", icon: "💬", subtitle: "Conversational KQL hunting & IOC sweep", keywords: "hunt chat kql workbench sweep indicator ask" },
  { label: "SOC War Room", path: "/warroom", group: "Operations", icon: "🕵️", subtitle: "6-specialist autonomous investigation + Skeptic", keywords: "war room 6 agents specialists skeptic hypothesis kill chain" },
  { label: "Live Campaign Watch", path: "/live-watch", group: "Operations", icon: "📡", subtitle: "Real-time 5-plane wave monitor & auto-poll delta checks", keywords: "live campaign watch attack in progress wave monitor delta poll countdown" },
  { label: "Cohort Blast-Radius", path: "/cohort-audit", group: "Operations", icon: "🧮", subtitle: "Bulk T0 compromised-cohort assessment (.xlsx / .csv / .txt)", keywords: "cohort blast radius bulk compromised accounts ips arns t0 baseline post containment crossover" },
  { label: "Incidents Queue", path: "/incidents", group: "Operations", icon: "🚨", subtitle: "Multi-workspace Sentinel incidents & AI triage", keywords: "sentinel alerts incidents triage queue priority" },
  { label: "Attack Graph", path: "/graph", group: "Operations", icon: "🕸️", subtitle: "Entity blast radius & chronological replay", keywords: "attack graph blast radius entities xyflow replay timeline pivot" },
  { label: "Case Files", path: "/cases", group: "Operations", icon: "🗂️", subtitle: "Forensic timeline, STIX/CSV IOCs & PDF briefs", keywords: "cases forensic timeline stix pdf sentinel writeback" },
  { label: "Folder Workspaces", path: "/folder-workspaces", group: "Operations", icon: "📁", subtitle: "Persistent file trees, SQL grid & AI read/write", keywords: "folder workspace files upload csv xlsx pdf markdown explorer" },
  { label: "Evidence Locker", path: "/evidence", group: "Operations", icon: "🗄️", subtitle: "Immutable SHA-256 KQL snapshots & diffs", keywords: "evidence locker sha256 kql snapshot forensic chain of custody" },
  { label: "SOAR Approvals", path: "/approvals", group: "Operations", icon: "✅", subtitle: "Human-approved containment & 1-click rollback", keywords: "soar approvals containment rollback approve block revoke" },

  // Proactive SOC
  { label: "Proactive SOC Hub", path: "/proactive", group: "Proactive SOC", icon: "🛡️", subtitle: "Detection engineering, FinOps & posture overview", keywords: "proactive soc engineering posture finops hub" },
  { label: "SOC Insight Packs", path: "/insights", group: "Proactive SOC", icon: "🧠", subtitle: "Shift Briefing, Active Incidents, Silent Sources & FinOps Digests", keywords: "soc shift briefing handover active incidents silent log sources finops spike digest" },
  { label: "MITRE Coverage", path: "/coverage", group: "Proactive SOC", icon: "🧬", subtitle: "Telemetry-grounded ATT&CK matrix & blind spots", keywords: "mitre att&ck coverage matrix tactics techniques blind spots untapped" },
  { label: "AI KQL Rule Studio", path: "/rule-studio", group: "Proactive SOC", icon: "📐", subtitle: "Schema-aware KQL authoring & 7–30d backtest", keywords: "ai kql rule studio author analytics detection backtest bicep yaml arm" },
  { label: "Sentinel Portal Workbooks", path: "/portal-workbooks", group: "Proactive SOC", icon: "📊", subtitle: "5 Leadership KQL Flavors, Notebook/1.0 filter linter & entity patcher", keywords: "sentinel portal workbooks leadership kql flavors notebook 1.0 linter auto fix patch entities soar" },
  { label: "Sentinel FinOps", path: "/finops", group: "Proactive SOC", icon: "💰", subtitle: "Per-table billable GB treemap & cost optimization", keywords: "sentinel finops ingestion cost gb treemap spend" },
  { label: "Zombie Tables", path: "/finops/zombie-tables", group: "Proactive SOC", icon: "🧟", subtitle: "Sentinel FinOps · Paid tables with zero active rules", keywords: "sentinel finops zombie tables unused paid zero rules basic auxiliary" },
  { label: "Spike Forensics", path: "/finops/spikes", group: "Proactive SOC", icon: "📈", subtitle: "Sentinel FinOps · Daily ingestion surge attribution", keywords: "sentinel finops ingestion spike forensics anomaly surge" },
  { label: "DCR Filter Wizard", path: "/finops/dcr-wizard", group: "Proactive SOC", icon: "🪄", subtitle: "Sentinel FinOps · Ingestion-time transformKql builder", keywords: "sentinel finops dcr filter wizard transformkql data collection rule savings bicep" },
  { label: "Commitment Tiers", path: "/finops/commitment-tiers", group: "Proactive SOC", icon: "🏷️", subtitle: "Sentinel FinOps · PAYG vs Commitment Tier right-sizer", keywords: "sentinel finops payg commitment tier optimizer calculator" },
  { label: "SOC Optimization & XDR Dedup", path: "/finops/soc-optimization", group: "Proactive SOC", icon: "✨", subtitle: "Sentinel FinOps · Native SOC Recommendations, XDR duplicate tables & CA column trimmer", keywords: "soc optimization xdr duplicate ingestion conditionalaccesspolicies column trim" },
  { label: "UEBA, Anomalies & Threat Intel Hub", path: "/ueba", group: "Proactive SOC", icon: "🎯", subtitle: "Composite Entity Risk Leaderboard, ML Anomalies & TI feed posture", keywords: "ueba entity behavior analytics anomalies threat intelligence taxii blast radius" },
  { label: "Sentinel Ops: Watchlists, Hunts & Automation", path: "/sentinel-ops", group: "Proactive SOC", icon: "📋", subtitle: "Watchlist Studio, Custom KQL Functions, Bookmarks, Automation Rules & Detection-as-Code", keywords: "watchlists saved searches kql functions bookmarks automation rules playbooks repositories detection as code" },
  { label: "Connector Health", path: "/connector-health", group: "Proactive SOC", icon: "📡", subtitle: "EPS sparklines & Silent Log Source anomaly radar", keywords: "connector health silent log source eps heartbeat syslog anomaly" },
  { label: "Rule Tuner", path: "/rule-tuning", group: "Proactive SOC", icon: "🎛️", subtitle: "False-positive leaderboard & KQL exclusion patches", keywords: "rule tuner false positive benign noisy analytics rules exclusion" },
  { label: "Entra ID", path: "/entra", group: "Proactive SOC", icon: "🆔", subtitle: "Identity posture, Conditional Access, PIM & SPN hygiene", keywords: "entra id identity conditional access pim mfa spn investigate" },
  { label: "Entra ID · Conditional Access", path: "/entra/conditional-access", group: "Proactive SOC", icon: "🚦", subtitle: "CA policy coverage, conflicts & What-If simulator", keywords: "entra conditional access mfa break-glass simulate" },
  { label: "Entra ID · Privileged Access & PIM", path: "/entra/privileged", group: "Proactive SOC", icon: "👑", subtitle: "Global Admins, JIT PIM hygiene & role activations", keywords: "entra privileged access pim global admin jit roles" },
  { label: "Entra ID · Principal Investigation", path: "/entra/investigate", group: "Proactive SOC", icon: "🔍", subtitle: "360° user & service principal identity dossier", keywords: "entra principal investigate user upn spn dossier" },

  // Automations
  { label: "Automations Overview", path: "/automations", group: "Automations", icon: "⚙️", subtitle: "SOC Agent Studio, schedules, workbooks & playbooks", keywords: "automations agents schedules workbooks playbooks studio" },
  { label: "Custom Agents", path: "/automations/agents", group: "Automations", icon: "🤖", subtitle: "Build & tool-scope specialized SOC sub-agents", keywords: "custom agents soc sub agent studio wizard prompt enhancer" },
  { label: "Scheduled Hunts", path: "/automations/tasks", group: "Automations", icon: "⏰", subtitle: "Recurring cron threat hunts & automated workflows", keywords: "scheduled hunts tasks cron recurring cadence" },
  { label: "KQL Workbooks", path: "/automations/workbooks", group: "Automations", icon: "📓", subtitle: "Parameterized Sentinel KQL, Multi-Cloud & Graph queries", keywords: "kql workbooks parameterized saved queries sentinel graph" },
  { label: "Hunting Playbooks", path: "/automations/playbooks", group: "Automations", icon: "🧩", subtitle: "Multi-step conditional KQL workbook chains", keywords: "hunting playbooks chained steps conditional workflow" },
  { label: "Notifications", path: "/automations/notifications", group: "Automations", icon: "🔔", subtitle: "Outbound routing rules for Teams, Slack, Jira & SIEM", keywords: "notifications routing rules teams slack jira servicenow pagerduty" },
  { label: "Notification Center", path: "/notifications", group: "Automations", icon: "📬", subtitle: "All scheduled hunt & SOC digest alerts", keywords: "notification center inbox unread bell events" },

  // Settings
  { label: "Settings Overview", path: "/admin", group: "Settings", icon: "⚙️", subtitle: "Workbench administration & security controls", keywords: "admin settings configuration overview", adminOnly: true },
  { label: "AI Providers", path: "/admin/providers", group: "Settings", icon: "🧠", subtitle: "Settings · OpenAI, Azure OpenAI, Claude, Gemini, Copilot & Ollama", keywords: "settings ai providers llm openai claude azure foundry copilot gemini ollama", adminOnly: true },
  { label: "Sentinel Workspaces & Threat Intel", path: "/admin/tenants", group: "Settings", icon: "🏢", subtitle: "Settings · Log Analytics workspaces, Lighthouse & TI API keys", keywords: "settings sentinel workspaces threat intel ti log analytics lighthouse virustotal abuseipdb greynoise shodan", adminOnly: true },
  { label: "Outbound Connectors", path: "/admin/connectors", group: "Settings", icon: "🔌", subtitle: "Settings · Teams, Slack, Jira, ServiceNow, PagerDuty & SIEM", keywords: "settings outbound connectors teams slack jira servicenow pagerduty splunk xsoar logic apps", adminOnly: true },
  { label: "General Settings", path: "/admin/settings", group: "Settings", icon: "⚙️", subtitle: "Settings · KQL guardrails, SOAR policy & tool routing", keywords: "settings general kql guardrails soar policy limits", adminOnly: true },
  { label: "Access Control", path: "/admin/access", group: "Settings", icon: "🔐", subtitle: "Settings · Users, SOC RBAC roles, groups & OIDC/SAML SSO", keywords: "settings access control users soc roles groups oidc saml sso", adminOnly: true },
  { label: "Security Policy", path: "/admin/policies", group: "Settings", icon: "🔒", subtitle: "Settings · Password rules, lockout & session lifetime", keywords: "settings security policy password lockout session lifetime", adminOnly: true },
  { label: "Network Access", path: "/admin/firewall", group: "Settings", icon: "🛡️", subtitle: "Settings · Client IP & CIDR allowlist", keywords: "settings network access ip allowlist cidr firewall", adminOnly: true },
  { label: "Active Sessions", path: "/admin/sessions", group: "Settings", icon: "🖥️", subtitle: "Settings · View & revoke analyst sessions", keywords: "settings active sessions revoke", adminOnly: true },
  { label: "System Prompts", path: "/admin/prompts", group: "Settings", icon: "📝", subtitle: "Settings · Hunter, War Room specialists & Skeptic prompts", keywords: "settings system prompts hunter war room skeptic", adminOnly: true },
  { label: "Sentinel MCP Tools", path: "/admin/tools", group: "Settings", icon: "🧰", subtitle: "Settings · Guarded KQL & Sentinel tool catalog", keywords: "settings sentinel mcp tools kql sweep catalog", adminOnly: true },
  { label: "EntraID MCP Tools", path: "/admin/entratools", group: "Settings", icon: "🆔", subtitle: "Settings · Microsoft Graph identity tool catalog", keywords: "settings entraid mcp microsoft graph tools", adminOnly: true },
  { label: "AI Token Usage", path: "/admin/usage", group: "Settings", icon: "📊", subtitle: "Settings · Token consumption & model cost telemetry", keywords: "settings ai token usage tokens cost model spend", adminOnly: true },
  { label: "Audit Log", path: "/admin/audit", group: "Settings", icon: "📋", subtitle: "Settings · Immutable admin, KQL & SOAR audit trail", keywords: "settings audit log trail security compliance", adminOnly: true },
  { label: "Config Bundle Export & Restore", path: "/admin/backup", group: "Settings", icon: "💾", subtitle: "Settings · Secret-free workbench config export/import", keywords: "settings config bundle export import restore zip", adminOnly: true },
  { label: "Demo Data", path: "/admin/demodata", group: "Settings", icon: "🎬", subtitle: "Settings · Synthetic multi-cloud breach dataset (contoso-global-sec-ws)", keywords: "settings demo data synthetic multi-cloud breach contoso-global-sec-ws cloudpivot", adminOnly: true },
  { label: "Fresh Start & Selective Data Reset", path: "/admin/reset", group: "Settings", icon: "🧹", subtitle: "Settings · Clear chats, caches & cases while keeping tokens and LLM connections", keywords: "settings fresh start reset wipe clear delete selective cache chats cases", adminOnly: true },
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
  "/dashboard": { title: "SOC Command Dashboard", blurb: "Monitor active Microsoft Sentinel incidents, attacker Geo-IP origins, connector EPS health, and daily billable GB burn.", learnMoreHref: docsUrl("soc-dashboard") },
  "/chat": { title: "Conversational Threat Hunting & KQL Workbench", blurb: "Run guarded multi-table KQL hunts, sweep indicators across clouds, and inspect rows in the split-pane KQL Workbench (Ctrl/⌘+Enter to run KQL).", learnMoreHref: docsUrl("conversational-threat-hunting") },
  "/warroom": { title: "6-Agent Autonomous SOC War Room", blurb: "Dispatch parallel Scout, Network/CloudTrail, Identity/UEBA, Endpoint, and Threat Intel specialists plus the Devil's Advocate Skeptic.", learnMoreHref: docsUrl("autonomous-soc-war-room") },
  "/live-watch": { title: "\"Attack in Progress?\" Live Campaign & Wave Monitor", blurb: "Continuously poll all 5 Sentinel telemetry planes for delta adversary activity across watched hosts, accounts, and C2 IPs.", learnMoreHref: docsUrl("live-campaign-watch") },
  "/cohort-audit": { title: "Bulk Compromised-Cohort Blast-Radius Assessment", blurb: "Evaluate 10–100 potentially exposed accounts, IPs, hostnames, or AWS IAM ARNs against pre-T0 baseline, incident window, and post-containment windows.", learnMoreHref: docsUrl("cohort-blast-radius") },
  "/incidents": { title: "Microsoft Sentinel Incidents Queue", blurb: "Triage multi-workspace Sentinel incidents with deterministic + AI priority scores and launch 1-click SOC War Room investigations.", learnMoreHref: docsUrl("unified-incidents-cockpit") },
  "/graph": { title: "Interactive Attack & Blast-Radius Graph", blurb: "Replay multi-cloud intrusions chronologically and expand 1-hop KQL entity relationships.", learnMoreHref: docsUrl("attack-graph") },
  "/cases": { title: "Forensic Case Files", blurb: "Maintain durable investigation timelines, export STIX 2.1 / CSV IOCs and PDF briefs, and sync updates back to Microsoft Sentinel.", learnMoreHref: docsUrl("forensic-case-files") },
  "/evidence": { title: "SHA-256 Evidence Locker", blurb: "Capture tamper-evident KQL snapshots and forensic bundles with verifiable cryptographic chain of custody.", learnMoreHref: docsUrl("evidence-locker") },
  "/approvals": { title: "Human-Approved SOAR & 1-Click Rollback", blurb: "Review proposed containment and Sentinel/Entra writebacks with automated blast-radius prechecks and reversible state snapshots.", learnMoreHref: docsUrl("human-approved-reversible-soar") },
  "/proactive": { title: "Proactive SOC Engineering & FinOps Hub", blurb: "Unify Shift Briefings, MITRE ATT&CK Coverage, AI KQL Rule Studio, Rule Tuner, Sentinel FinOps, Connector Health, and Entra ID.", learnMoreHref: docsUrl("proactive-soc-engineering-sentinel-finops") },
  "/insights": { title: "SOC Insight Packs", blurb: "Materiality-gated SOC Shift Briefings, Active Incidents, Silent Log Sources & FinOps Spike Digests delivered only when actionable.", learnMoreHref: docsUrl("soc-insight-packs") },
  "/coverage": { title: "MITRE ATT&CK Coverage Matrix", blurb: "Compare populated Log Analytics tables against active Sentinel Analytics Rules to uncover untapped telemetry and broken detections.", learnMoreHref: docsUrl("mitre-attck-coverage-matrix") },
  "/rule-studio": { title: "AI KQL Rule Studio", blurb: "Author schema-grounded KQL detections and simulate alert volume across 7–30 days of historical workspace telemetry.", learnMoreHref: docsUrl("ai-kql-rule-studio") },
  "/portal-workbooks": { title: "Sentinel Portal Workbook & Leadership KQL Studio", blurb: "Generate 5 timezone-aligned leadership & forensic KQL flavors, lint Notebook/1.0 dropdown filters, and patch live Azure Sentinel Workbooks behind SOAR gates.", learnMoreHref: docsUrl("sentinel-portal-workbooks") },
  "/finops": { title: "Sentinel Ingestion FinOps", blurb: "Profile billable GB per table, surface Zombie Tables, optimize Commitment Tiers, and generate DCR KQL filters.", learnMoreHref: docsUrl("sentinel-ingestion-finops") },
  "/connector-health": { title: "Connector Health & Silent Log Source Radar", blurb: "Track hourly EPS sparklines and time-series anomalies across Microsoft Sentinel cloud, Defender, and Syslog feeds.", learnMoreHref: docsUrl("connector-health-rule-tuner") },
  "/rule-tuning": { title: "False-Positive Analytics Rule Tuner", blurb: "Rank noisy Sentinel Analytics Rules by benign/FP closures and generate backtested KQL exclusion patches.", learnMoreHref: docsUrl("connector-health-rule-tuner") },
  "/ueba": { title: "Entity Behavior (UEBA), ML Anomalies & Threat Intel Hub", blurb: "Correlate BehaviorAnalytics priorities, Defender IdentityInfo BlastRadius, ML Anomalies clusters, and Threat Intelligence feed health in read-only mode.", learnMoreHref: docsUrl("proactive-soc-engineering-sentinel-finops") },
  "/sentinel-ops": { title: "Sentinel Watchlists, Native Hunting, Automation & Detection-as-Code", blurb: "Audit Watchlist TTLs and rule dependencies, browse workspace KQL Functions & Bookmarks, inspect ordered Automation Rule pipelines, and export Detection-as-Code bundles.", learnMoreHref: docsUrl("proactive-soc-engineering-sentinel-finops") },
  "/entra": { title: "Entra ID Identity Security Workbench", blurb: "Audit Conditional Access coverage, PIM/privileged roles, SPN secret hygiene, sign-in risk, and transitive identity blast radius.", learnMoreHref: docsUrl("entra-id-identity-workbench") },
  "/automations": { title: "Custom SOC Agent Studio & Automations", blurb: "Build tool-scoped SOC sub-agents, schedule recurring cron hunts, author parameterized KQL Workbooks, and chain Hunting Playbooks.", learnMoreHref: docsUrl("custom-agent-studio-automations") },
  "/admin": { title: "Workbench Settings & Governance", blurb: "Manage BYO AI models, Sentinel workspaces & Threat Intel keys, outbound connectors, SOC RBAC/SSO, MCP tools, and audit logs.", learnMoreHref: docsUrl("architecture-overview") },
};

// ---- Keyboard shortcuts ---------------------------------------------------------
export const SHORTCUTS: { keys: string; action: string }[] = [
  { keys: "Ctrl / ⌘ + K", action: "Command Palette — jump to any SAW screen, incident, case, or agent" },
  { keys: "Ctrl / ⌘ + Enter", action: "Run KQL query (KQL Workbench / editor) or send Hunt Chat prompt" },
  { keys: "Ctrl / ⌘ + Shift + W", action: "Toggle SOC War Room deep-investigation mode in Hunt Chat" },
  { keys: "?", action: "Open Contextual Help, KQL tips & keyboard shortcuts" },
  { keys: "Esc", action: "Close active drawer, KQL Workbench, or modal" },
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
