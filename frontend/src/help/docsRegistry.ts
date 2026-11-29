// Canonical contextual documentation & in-app help registry for Sentinel Agentic Workbench (SAW).
export const DOCS_PORTAL_BASE = "https://github.com/zmustafa/SentinelAgenticWorkbench";

export function docsUrl(path = "/"): string {
  if (path === "/" || !path) return DOCS_PORTAL_BASE;
  const normalized = path.replace(/^\/+|\/+$/g, "");
  return `${DOCS_PORTAL_BASE}#${normalized}`;
}

export type KqlTip = {
  label: string;
  kql: string;
};

export type DocumentationTarget = {
  label: string;
  summary: string;
  tips: string[];
  kqlTip?: KqlTip;
  guide: string;
  howTo?: string;
  additional?: Array<{ label: string; href: string }>;
};

const target = (
  label: string,
  guide: string,
  summary: string,
  tips: string[],
  opts?: {
    howTo?: string;
    kqlTip?: KqlTip;
    additional?: DocumentationTarget["additional"];
  },
): DocumentationTarget => ({
  label,
  summary,
  tips,
  kqlTip: opts?.kqlTip,
  guide: docsUrl(guide),
  howTo: opts?.howTo ? docsUrl(opts.howTo) : undefined,
  additional: opts?.additional,
});

// Longest-prefix matching lets detail/tab routes inherit their owning section's contextual guide.
export const DOCUMENTATION_TARGETS: Readonly<Record<string, DocumentationTarget>> = {
  "/dashboard": target(
    "SOC Dashboard",
    "soc-dashboard",
    "Command-post overview of active Microsoft Sentinel incidents, attacker Geo-IP origins, connector EPS health, and daily billable GB burn.",
    [
      "Click any High or Critical incident card to jump straight into triage or launch a 6-agent SOC War Room.",
      "Monitor the Silent Log Source and Ingestion Burn strips to spot broken feeds or cost spikes early.",
      "Press Ctrl/⌘+K from anywhere to jump to any screen, active incident, case file, or custom agent.",
    ],
    {
      howTo: "quickstart",
      kqlTip: {
        label: "Active Sentinel incidents snapshot",
        kql: 'SecurityIncident\n| where TimeGenerated > ago(24h)\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n| where Status != "Closed"\n| project IncidentNumber, Title, Severity, Status, Owner',
      },
    },
  ),

  "/warroom": target(
    "SOC War Room",
    "autonomous-soc-war-room",
    "Autonomous 6-specialist investigation dispatching Scout, Network/CloudTrail, Identity/UEBA, Endpoint, Threat Intel, and a Devil's Advocate Skeptic in parallel.",
    [
      "Seed an investigation from a Sentinel Incident or enter free-form IOCs (IPs, UPNs, AWS ARNs, hosts).",
      "Review the Devil's Advocate Skeptic panel to rule out benign explanations (VPNs, scanners, maintenance windows) before containment.",
      "Promote validated findings directly into a Forensic Case File or stage human-approved SOAR actions.",
    ],
    {
      howTo: "soc-war-room",
      kqlTip: {
        label: "Multi-domain IOC correlation",
        kql: 'union isfuzzy=true SigninLogs, AWSCloudTrail, AWSVPCFlow, DeviceNetworkEvents\n| where TimeGenerated > ago(24h)\n| where tostring(pack_all()) has "198.51.100.77"\n| take 100',
      },
    },
  ),

  "/live-watch": target(
    "Live Campaign & Wave Monitor",
    "live-campaign-watch",
    "Continuous 5-plane delta wave monitor answering 'Is the attack still in progress?' across watched VMs, accounts, IAM roles, and C2 IPs.",
    [
      "Enable the Auto-Poll Timer (1m, 2m, or 5m) with live seconds countdown during active containment bridges.",
      "Use Check Delta Since Last Poll to sweep only new events since your prior check, or select a 15m / 1h / 6h / 24h custom window.",
      "Click Open in KQL Workbench on any delta finding card to inspect raw rows and seal SHA-256 chain-of-custody snapshots.",
    ],
    {
      howTo: "live-campaign-watch",
      kqlTip: {
        label: "Delta endpoint process wave check",
        kql: 'DeviceProcessEvents\n| where TimeGenerated > ago(1h)\n| where DeviceName in~ ("prod-api-worker-02", "vm-jump-01")\n| where ProcessCommandLine has_any ("169.254.169.254", "curl", "wget", "Get-AzKeyVaultSecret")\n| take 50',
      },
    },
  ),

  "/cohort-audit": target(
    "Cohort Blast-Radius Assessment",
    "cohort-blast-radius",
    "Bulk T0 compromised-cohort triage evaluating 10–100 exposed accounts, IPv4/IPv6 addresses, hostnames, or AWS IAM ARNs across baseline, incident window, and post-containment slices.",
    [
      "Upload an incident spreadsheet (.xlsx, .csv, or .txt) or paste up to 100 mixed indicators directly.",
      "Set Incident Anchor Time (T0) in your local IANA timezone (e.g. America/Chicago) to separate benign pre-T0 baseline activity from post-containment persistence.",
      "Filter the matrix by Active Post-Containment or Non-Prod → Prod Crossover and pivot high-priority rows directly into the SOC War Room.",
    ],
    {
      howTo: "cohort-blast-radius",
      kqlTip: {
        label: "Pre-T0 vs. Post-Containment sign-in comparison",
        kql: 'let T0 = ago(12h);\nSigninLogs\n| where UserPrincipalName =~ "alex@contoso.com"\n| summarize PreT0=countif(TimeGenerated < T0), PostT0=countif(TimeGenerated >= T0) by IPAddress, AppDisplayName',
      },
    },
  ),

  "/chat": target(
    "Hunt Chat & KQL Workbench",
    "conversational-threat-hunting",
    "Conversational multi-workspace threat hunting with live MCP tool telemetry, SOC War Room deep mode, and the split-pane KQL Workbench.",
    [
      "Press Ctrl/⌘+Shift+W in the composer to toggle 6-agent SOC War Room deep-investigation mode.",
      "Click any KQL tool card to open the right-hand KQL Workbench drawer, edit the query, and press Ctrl/⌘+Enter to re-run.",
      "Click any IP, UPN, Host, or ARN cell in KQL results to pivot in chat, enrich via Threat Intel, or seal to the Evidence Locker.",
    ],
    {
      howTo: "soc-war-room",
      kqlTip: {
        label: "AWSVPCFlow outbound top talkers",
        kql: 'AWSVPCFlow\n| where TimeGenerated > ago(24h) and Action == "ACCEPT"\n| summarize Flows=count(), Bytes=sum(Bytes) by SrcIpAddr, DstIpAddr, DstPortNumber\n| top 25 by Bytes desc',
      },
    },
  ),

  "/c": target(
    "Hunt Chat & KQL Workbench",
    "conversational-threat-hunting",
    "Active conversational threat-hunting thread with guarded KQL execution, entity pivoting, and split-drawer inspection.",
    [
      "Inspect every executed query's duration, scanned MB, and row count directly on its tool activity card.",
      "Use Ctrl/⌘+Enter inside the KQL Workbench drawer to execute edited KQL, and Esc to close the drawer.",
      "Seal decisive KQL result sets into the SHA-256 Evidence Locker to preserve forensic chain of custody.",
    ],
    {
      howTo: "soc-war-room",
      kqlTip: {
        label: "Entra risky & failed sign-ins",
        kql: 'SigninLogs\n| where TimeGenerated > ago(24h)\n| summarize Attempts=count(), Failures=countif(ResultType != "0") by UserPrincipalName, IPAddress, AppDisplayName\n| top 25 by Failures desc',
      },
    },
  ),

  "/incidents": target(
    "Incidents Queue",
    "unified-incidents-cockpit",
    "Unified multi-workspace Microsoft Sentinel queue ranked by deterministic + AI triage priority, MITRE tactics, and entity blast radius.",
    [
      "Filter by Sentinel workspace, severity, or status — URL parameters persist so filtered queues can be shared.",
      "Open any incident to inspect correlated alerts, entity chips, watchlist matches, and AI triage rationale.",
      "Launch a 1-click SOC War Room investigation or promote the incident into a durable Forensic Case File.",
    ],
    {
      howTo: "incident-triage",
      kqlTip: {
        label: "Unassigned High/Medium Sentinel incidents",
        kql: 'SecurityIncident\n| where TimeGenerated > ago(7d)\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n| where Status in ("New", "Active") and Severity in ("High", "Medium")\n| order by CreatedTime desc',
      },
    },
  ),

  "/graph": target(
    "Attack Graph",
    "attack-graph",
    "Interactive entity and blast-radius graph with chronological intrusion replay and 1-hop guarded KQL pivoting.",
    [
      "Scrub the timeline replay bar to watch initial access, credential abuse, and lateral movement unfold chronologically.",
      "Select any IP, user, host, or cloud role node to inspect linked alerts and expand 1-hop KQL relationships.",
      "Hand off any suspicious entity directly to Hunt Chat or pin supporting rows to the Evidence Locker.",
    ],
    {
      howTo: "blast-radius-pivoting",
      kqlTip: {
        label: "AWSCloudTrail IAM role assumption edges",
        kql: 'AWSCloudTrail\n| where TimeGenerated > ago(24h) and EventName == "AssumeRole"\n| project TimeGenerated, SourceIpAddress, UserIdentityArn, RequestParameters\n| take 50',
      },
    },
  ),

  "/cases": target(
    "Forensic Case Files",
    "forensic-case-files",
    "Durable SOC case management with chronological investigation timelines, STIX 2.1 / CSV IOC exports, PDF briefs, and Sentinel writeback.",
    [
      "Link Evidence Locker snapshots, War Room syntheses, and extracted IOCs into a single auditable case record.",
      "Export structured IOCs as STIX 2.1 bundles or CSV for downstream firewall/EDR blocklists, or generate executive PDF reports.",
      "Sync analyst classification, comments, and status updates back to the originating Microsoft Sentinel incident.",
    ],
    {
      howTo: "case-management",
      kqlTip: {
        label: "Correlated alerts for an investigation entity",
        kql: 'SecurityAlert\n| where TimeGenerated > ago(7d)\n| where Entities has "alex@contoso.com" or CompromisedEntity has "alex@contoso.com"\n| project TimeGenerated, AlertName, AlertSeverity, Tactics, Entities',
      },
    },
  ),

  "/evidence": target(
    "SHA-256 Evidence Locker",
    "evidence-locker",
    "Tamper-evident forensic vault storing exact KQL queries, workspace bounds, and canonicalized rows sealed with SHA-256 digests.",
    [
      "Click Verify Digest on any snapshot to recompute its canonical SHA-256 hash and confirm zero post-capture tampering.",
      "Compare two snapshots side-by-side to see newly appeared or disappeared IOCs across hunt intervals.",
      "Attach verified snapshots to Forensic Case Files for court- and audit-ready chain of custody.",
    ],
    {
      howTo: "chain-of-custody",
      kqlTip: {
        label: "Privileged directory audit trail",
        kql: 'AuditLogs\n| where TimeGenerated > ago(24h) and Category in ("RoleManagement", "ApplicationManagement")\n| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources',
      },
    },
  ),

  "/approvals": target(
    "SOAR Approvals & Rollback",
    "human-approved-reversible-soar",
    "Human-approved containment and Sentinel/Entra writeback queue with automated blast-radius guardrails and 1-click rollback.",
    [
      "Every proposed action runs pre-execution safety checks (blocking Global Admins, break-glass accounts, IMDS/fabric IPs, and wide CIDRs).",
      "Inspect the exact pre-change state snapshot and blast-radius verdict before approving or rejecting an action.",
      "Approved containment actions capture prior state automatically so SOC commanders can trigger 1-click rollback.",
    ],
    {
      howTo: "soar-approvals",
      kqlTip: {
        label: "Verify active sessions prior to account containment",
        kql: 'SigninLogs\n| where TimeGenerated > ago(24h) and UserPrincipalName == "alex@contoso.com"\n| summarize LastSeen=max(TimeGenerated), Count=count() by IPAddress, AppDisplayName, ClientAppUsed',
      },
    },
  ),

  "/proactive": target(
    "Proactive SOC Hub",
    "proactive-soc-engineering-sentinel-finops",
    "Central engineering hub uniting SOC Insight Packs, MITRE ATT&CK Coverage, AI KQL Rule Studio, Rule Tuner, Sentinel FinOps, Connector Health, and Entra ID.",
    [
      "Run a workspace refresh to update MITRE coverage gaps, billable GB FinOps metrics, silent connector checks, and noisy rule proposals together.",
      "Jump straight into Zombie Tables, DCR Filter Wizard, or AI KQL Rule Studio via the quick links on each posture card.",
    ],
    {
      kqlTip: {
        label: "Workspace billable telemetry overview",
        kql: 'Usage\n| where TimeGenerated > ago(7d) and IsBillable == true\n| summarize BillableGB=round(sum(Quantity)/1024.0, 2) by DataType\n| top 15 by BillableGB desc',
      },
    },
  ),

  "/insights": target(
    "SOC Insight Packs",
    "soc-insight-packs",
    "Materiality-gated SOC Shift Briefings, Active Incidents, Silent Log Sources & FinOps Spike Digests that notify only when actionable.",
    [
      "Use Today to review the latest urgent and notable shift briefings across your Sentinel workspaces.",
      "Click Generate with AI to design custom packs for Shift Handovers, Active Incidents, Silent Log Sources, or FinOps Spikes.",
      "Promote any notable digest into a Forensic Case File or tune its materiality threshold to eliminate alert fatigue.",
    ],
    {
      howTo: "shift-briefings",
      kqlTip: {
        label: "12-hour SOC shift handover summary",
        kql: 'SecurityIncident\n| where TimeGenerated > ago(12h) and Severity in ("High", "Medium")\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n| summarize Incidents=count() by Severity, Status',
      },
    },
  ),

  "/coverage": target(
    "MITRE ATT&CK Coverage",
    "mitre-attck-coverage-matrix",
    "Telemetry-grounded ATT&CK matrix comparing populated Log Analytics tables against active Sentinel Analytics Rules.",
    [
      "Identify Untapped Telemetry cells where log tables are actively ingesting events but zero enabled Analytics Rules cover the technique.",
      "Spot Broken / Blind rules referencing empty or silent tables before an adversary exploits the visibility gap.",
      "Click Author Rule on any uncovered technique to open AI KQL Rule Studio pre-seeded with the target MITRE tags and tables.",
    ],
    {
      howTo: "coverage-scans",
      kqlTip: {
        label: "Populated security tables over 14 days",
        kql: 'Usage\n| where TimeGenerated > ago(14d)\n| summarize LastIngested=max(TimeGenerated), VolumeMB=round(sum(Quantity), 1) by DataType\n| order by VolumeMB desc',
      },
    },
  ),

  "/rule-studio": target(
    "AI KQL Rule Studio",
    "ai-kql-rule-studio",
    "Schema-aware KQL detection engineering paired with non-destructive 7/14/30-day historical backtest simulation and ARM/Bicep/YAML export.",
    [
      "Describe a threat scenario or MITRE technique to draft a schema-validated KQL detection grounded in your live workspace columns.",
      "Run a 7-, 14-, or 30-day backtest to inspect historical alert volume, daily histogram spikes, and sample matching entities before deployment.",
      "Export validated detections as Sentinel ARM JSON, Bicep modules, or YAML rules-as-code.",
    ],
    {
      howTo: "rule-backtesting",
      kqlTip: {
        label: "Suspicious IAM persistence detection template",
        kql: 'AWSCloudTrail\n| where TimeGenerated > ago(24h)\n| where EventName in ("CreateAccessKey", "AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy")\n| project TimeGenerated, EventName, UserIdentityArn, SourceIpAddress, RequestParameters',
      },
    },
  ),

  "/portal-workbooks": target(
    "Sentinel Portal Workbooks",
    "sentinel-portal-workbooks",
    "Native Azure Portal Sentinel Workbook (Microsoft.Insights/workbooks) studio with 5 timezone-aligned leadership KQL flavors, deterministic Notebook/1.0 filter linting, and live entity patching.",
    [
      "Generate all 5 executive & forensic KQL flavors aligned to America/Chicago (or any IANA timezone) and preview live workspace rows in 1 click.",
      "Run Compile Notebook/1.0 & Lint Filters and click Auto-Fix Broken Dropdown Filters to wire {HostFilter}, {AccountFilter}, {IpFilter}, and TimeRange automatically.",
      "Use Tab 3 to append newly discovered hosts, accounts, or C2 IPs into existing Sentinel Workbooks and stage reversible deployments via SOAR Approvals.",
    ],
    {
      howTo: "sentinel-portal-workbooks",
      kqlTip: {
        label: "Optional-all-safe Sentinel Workbook HostFilter clause",
        kql: 'DeviceProcessEvents\n| where "*" in ({HostFilter}) or DeviceName has_any ({HostFilter})\n| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine\n| take 100',
      },
    },
  ),

  "/finops/zombie-tables": target(
    "Zombie Tables · Sentinel FinOps",
    "sentinel-ingestion-finops",
    "Pinpoint paid Log Analytics tables incurring daily billable GB with zero enabled Analytics Rules, Hunting Queries, or Workbooks.",
    [
      "Review trailing 30-day billable GB and estimated monthly USD waste per unreferenced table.",
      "Evaluate re-tiering high-volume archival tables to Basic or Auxiliary logs, or open the DCR Filter Wizard to trim verbose chatter.",
    ],
    {
      howTo: "dcr-filter-wizard",
      kqlTip: {
        label: "Top billable tables in Usage",
        kql: 'Usage\n| where TimeGenerated > ago(30d) and IsBillable == true\n| summarize BillableGB=round(sum(Quantity)/1024.0, 2) by DataType\n| order by BillableGB desc',
      },
    },
  ),

  "/finops/dcr-wizard": target(
    "DCR Filter Wizard · Sentinel FinOps",
    "sentinel-ingestion-finops",
    "Author ingestion-time Data Collection Rule transformKql filters to drop benign high-volume events prior to Sentinel billing.",
    [
      "Select a noisy table to sample top-volume event patterns and generate a safe transformKql filter expression.",
      "Preview projected monthly GB and USD savings and export ready-to-deploy Azure Bicep / ARM DCR templates.",
    ],
    {
      howTo: "dcr-filter-wizard",
      kqlTip: {
        label: "Example DCR transformKql filter",
        kql: 'source\n| where not(Action == "ACCEPT" and DstPortNumber == 443 and Bytes < 2048)',
      },
    },
  ),

  "/finops": target(
    "Sentinel Ingestion FinOps",
    "sentinel-ingestion-finops",
    "Per-table billable GB treemap, ingestion spike forensics, Zombie Tables detector, Commitment Tier calculator, and DCR Filter Wizard.",
    [
      "Inspect the billable GB treemap and Spike Forensics tab to attribute sudden ingestion jumps to exact hosts, callers, or event IDs.",
      "Eliminate wasted SIEM spend with Zombie Tables re-tiering, Commitment Tier right-sizing, and ingestion-time DCR KQL filters.",
    ],
    {
      howTo: "dcr-filter-wizard",
      kqlTip: {
        label: "Daily billable GB trend by table",
        kql: 'Usage\n| where TimeGenerated > ago(14d) and IsBillable == true\n| summarize DailyGB=round(sum(Quantity)/1024.0, 2) by bin(TimeGenerated, 1d), DataType\n| order by TimeGenerated desc, DailyGB desc',
      },
    },
  ),

  "/connector-health": target(
    "Connector Health & Silent Sources",
    "connector-health-rule-tuner",
    "Hourly EPS sparklines and time-series anomaly radar catching silent or stalled cloud, Defender, and Syslog connectors.",
    [
      "Review connectors flagged Silent or Degraded where series_decompose_anomalies detected a sudden drop from baseline EPS.",
      "Pivot into Hunt Chat or create a SOC Insight Pack watcher to alert your team whenever critical feeds stall.",
    ],
    {
      howTo: "silent-log-sources",
      kqlTip: {
        label: "Connector last-event freshness check",
        kql: 'Usage\n| where TimeGenerated > ago(48h)\n| summarize LastIngested=max(TimeGenerated), TotalMB=round(sum(Quantity), 1) by DataType\n| extend LagMinutes=datetime_diff("minute", now(), LastIngested)\n| order by LagMinutes desc',
      },
    },
  ),

  "/rule-tuning": target(
    "False-Positive Rule Tuner",
    "connector-health-rule-tuner",
    "False-positive Sentinel Analytics Rule leaderboard with benign-cluster correlation and backtested KQL exclusion patches.",
    [
      "Identify noisy Analytics Rules with high FalsePositive or BenignPositive closure rates draining Tier-1 analyst capacity.",
      "Inspect proposed KQL exclusion clauses alongside historical alert-reduction backtests before staging changes.",
    ],
    {
      howTo: "rule-tuning",
      kqlTip: {
        label: "Noisiest Analytics Rules by benign/FP closures",
        kql: 'SecurityIncident\n| where TimeGenerated > ago(30d)\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n| summarize Total=count(), BenignOrFP=countif(Classification in ("FalsePositive", "BenignPositive")) by Title\n| where Total >= 3\n| order by BenignOrFP desc',
      },
    },
  ),

  "/ueba": target(
    "UEBA, ML Anomalies & Threat Intel Hub",
    "proactive-soc-engineering-sentinel-finops",
    "Read-only composite risk leaderboard across BehaviorAnalytics, IdentityInfo BlastRadius, 48 ML Anomalies rules, and ThreatIntelIndicators feed posture.",
    [
      "Use Composite Entity Risk Leaderboard to triage high-BlastRadius identities with UEBA priority >= 5 and ML Anomalies before scheduled alerts fire.",
      "Inspect Threat Intel Feed Health to catch failing TAXII connectors or disabled ThreatIntelligence rules and run retroactive SigninLogs sweeps.",
    ],
  ),

  "/sentinel-ops": target(
    "Sentinel Watchlists, Native Hunts & Governance",
    "proactive-soc-engineering-sentinel-finops",
    "Read-only Watchlist TTL governance, Native Saved Searches & Custom KQL Functions sync, Hunting Bookmarks, Automation Rule pipelines, and Detection-as-Code export.",
    [
      "Audit Watchlist TTLs for stale travel or penetration-test allowlists and inspect _GetWatchlist(...) Analytics Rule dependencies before editing.",
      "Import Portal Hunting Queries into local SAW Workbooks or export a secret-scrubbed Detection-as-Code .zip archive.",
    ],
  ),

  "/finops/soc-optimization": target(
    "SOC Optimization & XDR De-duplication",
    "sentinel-ingestion-finops",
    "Read-only Microsoft Sentinel SOC Optimization recommendations paired with Defender XDR duplicate-table and ConditionalAccessPolicies column-trim savings.",
    [
      "Identify high-volume MDE/XDR tables double-billed in Sentinel Analytics alongside 30-day Unified Defender XDR Advanced Hunting.",
      "Copy ready-to-validate workspace DCR transformKql snippets to trim verbose ConditionalAccessPolicies JSON on benign sign-ins.",
    ],
  ),

  "/entra/setup": target(
    "Entra ID Setup & Permissions",
    "entra-id-identity-workbench",
    "Verify Microsoft Graph read permissions and tenant connection readiness for the Entra ID Identity Workbench.",
    [
      "Confirm least-privilege Microsoft Graph Application permissions (Directory.Read.All, AuditLog.Read.All, Policy.Read.All, IdentityRiskEvent.Read.All).",
      "Run the connection precheck to verify live Graph reachability without granting write access.",
    ],
    { howTo: "entra-setup" },
  ),

  "/entra/conditional-access": target(
    "Entra Conditional Access",
    "entra-id-identity-workbench",
    "Audit Conditional Access policy coverage, MFA/compliant-device gaps, conflicting rules, break-glass exclusions, and What-If sign-in simulations.",
    [
      "Use Exposure and Conflicts sub-tabs to uncover principals bypassing MFA or legacy-authentication blocks.",
      "Verify emergency break-glass accounts are excluded from lock-out policies while monitored by high-priority Sentinel alerts.",
    ],
    {
      howTo: "conditional-access",
      kqlTip: {
        label: "Sign-ins where Conditional Access was not applied",
        kql: 'SigninLogs\n| where TimeGenerated > ago(24h) and ResultType == "0" and ConditionalAccessStatus == "notApplied"\n| summarize SignIns=count() by UserPrincipalName, AppDisplayName, ClientAppUsed\n| top 25 by SignIns desc',
      },
    },
  ),

  "/entra/privileged": target(
    "Entra Privileged Access & PIM",
    "entra-id-identity-workbench",
    "Inspect standing Global Administrators, Privileged Identity Management (PIM) JIT hygiene, and recent privileged role activations.",
    [
      "Convert standing privileged assignments to eligible JIT PIM roles with MFA and approval requirements.",
      "Correlate privileged activations with AWSCloudTrail and AzureActivity actions in Hunt Chat.",
    ],
    {
      howTo: "privileged-access",
      kqlTip: {
        label: "Recent PIM & directory role assignments",
        kql: 'AuditLogs\n| where TimeGenerated > ago(7d) and OperationName has "role"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result',
      },
    },
  ),

  "/entra/applications": target(
    "Entra Applications & SPNs",
    "entra-id-identity-workbench",
    "Audit App Registrations, Service Principals, high-privilege Graph application permissions, and long-lived or expiring credentials.",
    [
      "Flag service principals holding Directory.ReadWrite.All, RoleManagement.ReadWrite.Directory, or Mail.ReadWrite.",
      "Pivot on risky client IDs or service principals in SigninLogs / AADServicePrincipalSignInLogs.",
    ],
    {
      howTo: "app-hygiene",
      kqlTip: {
        label: "Service principal sign-in anomalies",
        kql: 'AADServicePrincipalSignInLogs\n| where TimeGenerated > ago(24h) and ResultType != "0"\n| summarize Failures=count() by ServicePrincipalName, IPAddress, ResultType\n| top 25 by Failures desc',
      },
    },
  ),

  "/entra/signals": target(
    "Entra Risk & Sign-Ins",
    "entra-id-identity-workbench",
    "Investigate Identity Protection risky users, risky sign-in detections, impossible travel, token replay, and legacy authentication.",
    [
      "Pivot from any high-risk user or unfamiliar IP directly into Hunt Chat or Principal Investigation.",
      "Cross-check risky sign-in IPs against corporate VPN watchlists and Threat Intel feeds.",
    ],
    {
      howTo: "risk-signins",
      kqlTip: {
        label: "High & medium risk Entra sign-ins",
        kql: 'SigninLogs\n| where TimeGenerated > ago(7d) and RiskLevelDuringSignIn in ("high", "medium")\n| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, RiskLevelDuringSignIn, RiskEventTypes_V2',
      },
    },
  ),

  "/entra/governance": target(
    "Entra Governance",
    "entra-id-identity-workbench",
    "Review guest B2B sprawl, stale external identities, access reviews, and cross-tenant access posture.",
    [
      "Identify external guest accounts with privileged group memberships or dormant sign-in history.",
    ],
    { howTo: "entra-governance" },
  ),

  "/entra/graph": target(
    "Entra Identity Blast Radius",
    "entra-id-identity-workbench",
    "Visualize transitive group, role, application ownership, and privilege escalation paths across Entra ID.",
    [
      "Trace how compromising a user or service principal could transitively reach Tier-0 directory roles.",
    ],
    { howTo: "blast-radius" },
  ),

  "/entra/findings": target(
    "Entra Findings & Scanners",
    "entra-id-identity-workbench",
    "Prioritized identity security findings across MFA, Conditional Access, privileged roles, applications, and guest governance.",
    [
      "Filter findings by severity or identity domain and hand off affected principals to Hunt Chat for live telemetry verification.",
    ],
    { howTo: "entra-findings" },
  ),

  "/entra/investigate": target(
    "Entra Principal Investigation",
    "entra-id-identity-workbench",
    "360-degree identity dossier for any user or service principal: roles, groups, MFA methods, devices, recent sign-ins, and blast radius.",
    [
      "Search by UPN, display name, or object ID to assemble a principal's complete identity posture before containment.",
    ],
    {
      howTo: "entra-id-identity-workbench",
      kqlTip: {
        label: "User 24h sign-in & audit timeline",
        kql: 'SigninLogs\n| where TimeGenerated > ago(24h) and UserPrincipalName == "alex@contoso.com"\n| project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType, ConditionalAccessStatus',
      },
    },
  ),

  "/entra": target(
    "Entra ID Identity Workbench",
    "entra-id-identity-workbench",
    "Comprehensive identity security workbench covering Conditional Access, PIM/privileged roles, SPN hygiene, sign-in risk, blast radius, and principal investigation.",
    [
      "Navigate across the 10 identity tabs — URL deep-links preserve your exact tab and sub-view for sharing.",
      "Click Investigate on any user, group, or service principal badge to pivot into Sentinel SigninLogs and AuditLogs.",
    ],
    {
      kqlTip: {
        label: "Entra sign-in failure & MFA summary",
        kql: 'SigninLogs\n| where TimeGenerated > ago(24h)\n| summarize Total=count(), Failed=countif(ResultType != "0") by UserPrincipalName, AuthenticationRequirement\n| top 25 by Failed desc',
      },
    },
  ),

  "/automations/agents": target(
    "Custom SOC Agents",
    "custom-agent-studio-automations",
    "Build, AI-wizard design, prompt-enhance, and tool-scope specialized SOC sub-agents across Network, Identity, Phishing, Endpoint, Threat Intel, Detection Eng, and FinOps.",
    [
      "Use Generate with AI to interview for your hunting goal and auto-draft guarded instructions and tool scopes.",
      "Scope each sub-agent to least-privilege Sentinel, Entra, and outbound connector tools, then invoke it in Hunt Chat or Scheduled Hunts.",
    ],
    { howTo: "custom-agents" },
  ),

  "/automations/tasks": target(
    "Scheduled Hunts",
    "custom-agent-studio-automations",
    "Cron and visual recurrence scheduler running Custom SOC Agents, KQL Workbooks, Hunting Playbooks, and SOC Insight Packs automatically.",
    [
      "Schedule recurring IOC sweeps, shift briefings, or KQL workbooks across any IANA timezone with live next-run previews.",
      "Deliver run summaries to the in-app notification bell and outbound SOC connectors (Teams, Slack, Jira, ServiceNow, PagerDuty).",
    ],
    { howTo: "scheduled-hunts" },
  ),

  "/automations/workbooks": target(
    "KQL Workbooks",
    "custom-agent-studio-automations",
    "Saved parameterized hunts across Microsoft Sentinel KQL, Multi-Cloud Telemetry & Graph with AI materiality summaries and severity classification.",
    [
      "Use {{param}} placeholders (IP, UPN, timespan) in your KQL body and click Test run to preview structured output before saving.",
      "Reuse saved KQL Workbooks as SOC dashboard tiles, scheduled hunts, or conditional steps inside Hunting Playbooks.",
    ],
    {
      howTo: "kql-workbooks",
      kqlTip: {
        label: "Parameterized VPC flow KQL workbook",
        kql: 'AWSVPCFlow\n| where Action == "ACCEPT"\n| summarize Bytes=sum(Bytes) by SrcIpAddr, DstPortNumber\n| top 25 by Bytes desc',
      },
    },
  ),

  "/automations/playbooks": target(
    "Hunting Playbooks",
    "custom-agent-studio-automations",
    "Multi-step conditional hunting workflows chaining KQL Workbooks across Microsoft Sentinel KQL, Multi-Cloud Telemetry & Graph.",
    [
      "Gate downstream steps on running severity (e.g. pivot into IAM & SigninLogs only when network volume is ≥ warning).",
      "Export and import complete playbook + workbook JSON bundles across environments.",
    ],
    { howTo: "hunting-playbooks" },
  ),

  "/automations/notifications": target(
    "Notification Routing",
    "custom-agent-studio-automations",
    "Global event-routing rules dispatching scheduled hunt results, notable digests, and War Room alerts to Teams, Slack, Jira, ServiceNow, PagerDuty, or Logic Apps.",
    [
      "Filter by event type, source, and minimum severity so external paging channels receive high-signal alerts only.",
    ],
    { howTo: "notifications" },
  ),

  "/automations/connectors": target(
    "Outbound Connectors",
    "custom-agent-studio-automations",
    "Encrypted integrations connecting SAW to Teams, Slack, Outlook, Jira, ServiceNow, PagerDuty, Splunk, XSOAR, CrowdStrike NG-SIEM, Logic Apps, and webhooks.",
    [
      "Connector secrets are Fernet-encrypted at rest and never re-displayed after saving.",
      "Use Test and Send test to validate connectivity and payload formatting before wiring notification rules.",
    ],
    { howTo: "connectors" },
  ),

  "/automations": target(
    "Automations & Agent Studio",
    "custom-agent-studio-automations",
    "Build Custom SOC Agents, schedule recurring threat hunts, codify parameterized KQL Workbooks, chain Hunting Playbooks, and route SOC notifications.",
    [
      "Combine Custom SOC Agents, KQL Workbooks, and Hunting Playbooks on shared cron schedules to automate repetitive Tier-1/Tier-2 hunting.",
    ],
  ),

  "/notifications": target(
    "Notification Center",
    "custom-agent-studio-automations",
    "Unified inbox of scheduled hunt results, KQL workbook alerts, hunting playbook runs, and materiality-gated SOC Insight Pack digests.",
    [
      "Click any notification row to jump directly to the originating thread, workbook run, or SOC Insight Pack digest.",
    ],
    { howTo: "notifications" },
  ),

  "/admin/providers": target(
    "AI Providers (BYO LLM)",
    "bring-your-own-llm-zero-scu-tax",
    "Configure Azure OpenAI, Azure Foundry, OpenAI, Claude, Gemini, GitHub Copilot, Ollama, or LM Studio with zero Sentinel SCU tax.",
    [
      "Test live streaming connectivity and refresh model catalogs before switching the active workbench model.",
    ],
    { howTo: "quickstart" },
  ),

  "/admin/tenants": target(
    "Sentinel Workspaces & Threat Intel",
    "target-sentinel-workspace-rbac",
    "Connect Microsoft Sentinel / Log Analytics workspaces (including Azure Lighthouse) and configure Threat Intel API keys (VirusTotal, AbuseIPDB, GreyNoise, Shodan).",
    [
      "Grant Log Analytics Reader + Microsoft Sentinel Reader for read-only hunting; Sentinel Responder is only needed if writeback is approved.",
      "Enable Threat Intel providers here so Indicator Sweep and War Room agents automatically enrich external IPs, domains, and hashes.",
    ],
    { howTo: "quickstart" },
  ),

  "/admin/workspaces": target(
    "Sentinel Workspaces & Threat Intel",
    "target-sentinel-workspace-rbac",
    "Connect Microsoft Sentinel / Log Analytics workspaces and Threat Intel enrichment providers.",
    [
      "Configure default workspace selection, Azure Lighthouse cross-tenant access, and encrypted Threat Intel API keys.",
    ],
    { howTo: "quickstart" },
  ),

  "/admin/connectors": target(
    "Outbound Connectors",
    "custom-agent-studio-automations",
    "Manage encrypted outbound integrations for ChatOps, ITSM ticketing, SIEM forwarding, and Azure Logic Apps.",
    [
      "Test credentials and send sample Adaptive Cards / Block Kit / JSON events to verify delivery.",
    ],
    { howTo: "connectors" },
  ),

  "/admin/settings": target(
    "General Settings & Guardrails",
    "security-verification-gates",
    "Configure KQL scan guardrails, SOAR approval policies, progressive MCP tool routing, and rate-limit budgets.",
    [
      "Keep guarded KQL time bounds and SOAR approval gates enabled in production to prevent runaway scans or unreviewed containment.",
    ],
  ),

  "/admin/access": target(
    "Access Control & SSO",
    "security-verification-gates",
    "Manage SOC users, granular RBAC roles (Viewer, Tier 1/2 Analyst, Hunter/Detection Eng, SOC Commander, Admin), groups, and OIDC/SAML SSO.",
    [
      "Map Entra ID or Okta OIDC/SAML groups to least-privilege SOC roles so `kql.paid_scan` and `soar.approve` stay tightly controlled.",
    ],
  ),

  "/admin/users": target("Users · Access Control", "security-verification-gates", "Create local or SSO-mapped analyst accounts and assign SOC RBAC roles.", ["Enforce password rotation or OIDC/SAML SSO for all SOC analysts."]),
  "/admin/roles": target("SOC Roles · Access Control", "security-verification-gates", "Inspect and customize permission bundles across hunting, rule authoring, FinOps, and SOAR approvals.", ["Separate `soar.propose` from `soar.approve` for two-person containment integrity."]),
  "/admin/groups": target("Groups · Access Control", "security-verification-gates", "Bind IdP group claims and local teams to SOC roles.", ["Map Entra security group Object IDs to SOC roles for zero-touch onboarding."]),
  "/admin/identity": target("Sign-in & OIDC/SAML SSO", "security-verification-gates", "Configure enterprise OIDC and SAML 2.0 identity providers and auto-provisioning.", ["Test SSO sign-in before enforcing SSO-only mode; break-glass admin access remains protected."]),
  "/admin/policies": target("Security Policy", "security-verification-gates", "Configure password complexity, failed-login lockouts, session lifetimes, and idle timeouts.", ["Tune session lifetimes to match your SOC workstation security standards."]),
  "/admin/firewall": target("Network Access (IP Allowlist)", "security-verification-gates", "Restrict workbench access by client IP / CIDR allowlist with safe monitor-mode testing.", ["Test new CIDR rules in monitor mode first to verify proxy headers before enforcing."]),
  "/admin/sessions": target("Active Sessions", "security-verification-gates", "Inspect and immediately revoke active analyst sessions across Sentinel Agentic Workbench.", ["Revoke stale or unrecognized sessions immediately during credential rotation."]),
  "/admin/prompts": target("System Prompts", "autonomous-soc-war-room", "Inspect and customize system prompts for the Lead Threat Hunter, SOC War Room specialists, and Devil's Advocate Skeptic.", ["Preserve KQL anti-hallucination and read-only guardrails when customizing specialist prompts."]),
  "/admin/tools": target("Sentinel MCP Tools", "conversational-threat-hunting", "Live catalog of guarded Sentinel, Log Analytics, and Azure MCP tools with read/write gate classifications.", ["Inspect which tools execute read-only vs. require human SOAR approval."]),
  "/admin/sentineltools": target("Sentinel MCP Tools", "conversational-threat-hunting", "Live catalog of guarded Sentinel, Log Analytics, and Azure MCP tools with read/write gate classifications.", ["Inspect which tools execute read-only vs. require human SOAR approval."]),
  "/admin/entratools": target("EntraID MCP Tools", "entra-id-identity-workbench", "Catalog of Microsoft Graph (Entra ID) tools exposed for identity posture, principal investigation, and gated containment.", ["Write-capable Graph tools remain approval-gated behind SOAR prechecks."]),
  "/admin/usage": target("AI Token Usage", "bring-your-own-llm-zero-scu-tax", "Track prompt/completion token consumption and estimated LLM cost by provider, model, and workflow.", ["Compare Hunt Chat, SOC War Room, and Scheduled Hunt token usage across models."]),
  "/admin/audit": target("Audit Log", "security-verification-gates", "Immutable administrative, authentication, KQL execution, and SOAR approval audit trail.", ["Filter audit events by actor, action category, or timestamp for compliance reviews."]),
  "/admin/backup": target("Config Bundle Export & Restore", "security-verification-gates", "Export and import secret-free Sentinel Agentic Workbench configuration bundles (agents, workbooks, playbooks, settings).", ["Exported bundles omit API keys and secrets so configurations can be promoted safely across dev/prod."]),
  "/admin/demodata": target("Synthetic Breach Demo Data", "built-in-synthetic-breach-demo-contoso-global-sec-ws", "1-click loader for the synthetic multi-cloud intrusion dataset (`contoso-global-sec-ws` · Operation CloudPivot).", ["Load Demo Data to test Hunt Chat, SOC War Room, Attack Graph, MITRE Coverage, Rule Studio, and FinOps offline, then unload anytime."]),
  "/admin": target(
    "Settings & Administration",
    "architecture-overview",
    "Configure AI providers, Sentinel workspaces & Threat Intel, outbound connectors, RBAC/SSO, MCP tool governance, audit logs, and demo data.",
    [
      "Start with AI Providers and Sentinel Workspaces & Threat Intel to connect live telemetry, or open Demo Data for an instant synthetic breach dataset.",
    ],
  ),
};

export function documentationForPath(pathname: string): DocumentationTarget | undefined {
  const normalized = pathname !== "/" ? pathname.replace(/\/+$/, "") : "/dashboard";
  const key = Object.keys(DOCUMENTATION_TARGETS)
    .filter((prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`))
    .sort((a, b) => b.length - a.length)[0];
  return key ? DOCUMENTATION_TARGETS[key] : DOCUMENTATION_TARGETS["/dashboard"];
}

export const CONNECTOR_DOCS: Readonly<Record<string, string>> = {
  teams: docsUrl("connectors-messaging"),
  slack: docsUrl("connectors-messaging"),
  outlook: docsUrl("connectors-messaging"),
  email: docsUrl("connectors-messaging"),
  jira: docsUrl("connectors-ticketing"),
  servicenow: docsUrl("connectors-ticketing"),
  pagerduty: docsUrl("connectors-ticketing"),
  splunk: docsUrl("connectors-siem"),
  cortex_xsoar: docsUrl("connectors-siem"),
  sumologic: docsUrl("connectors-siem"),
  crowdstrike: docsUrl("connectors-siem"),
  aws_security_hub: docsUrl("connectors-siem"),
  grafana: docsUrl("connectors-observability"),
  webhook: docsUrl("connectors-webhooks"),
  azure_logic_apps: docsUrl("connectors-webhooks"),
  azure_service_bus: docsUrl("connectors-queues"),
  amazon_sqs: docsUrl("connectors-queues"),
  amazon_s3: docsUrl("connectors-queues"),
};
