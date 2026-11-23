// Canonical public documentation registry for Sentinel Agent Workbench (SAW).
export const DOCS_PORTAL_BASE = "https://github.com/zmustafa/SentinelAgentWorkbench";

export function docsUrl(path = "/"): string {
  if (path === "/" || !path) return DOCS_PORTAL_BASE;
  const normalized = path.replace(/^\/+|\/+$/g, "");
  return `${DOCS_PORTAL_BASE}#${normalized}`;
}

export type DocumentationTarget = {
  label: string;
  guide: string;
  howTo?: string;
  additional?: Array<{ label: string; href: string }>;
};

const target = (label: string, guide: string, howTo?: string, additional?: DocumentationTarget["additional"]): DocumentationTarget => ({
  label,
  guide: docsUrl(guide),
  howTo: howTo ? docsUrl(howTo) : undefined,
  additional,
});

// Longest-prefix matching lets detail/tab routes inherit their owning section's guide.
export const DOCUMENTATION_TARGETS: Readonly<Record<string, DocumentationTarget>> = {
  "/dashboard": target("SOC Dashboard", "soc-dashboard", "quickstart"),
  "/warroom": target("SOC War Room", "autonomous-soc-war-room", "soc-war-room"),
  "/chat": target("Threat Hunting & SOC War Room", "conversational-threat-hunting", "soc-war-room"),
  "/c": target("Threat Hunting & SOC War Room", "conversational-threat-hunting", "soc-war-room"),
  "/incidents": target("Incidents Queue", "unified-incidents-cockpit", "incident-triage"),
  "/graph": target("Attack Graph", "attack-graph", "blast-radius-pivoting"),
  "/cases": target("Forensic Case Files", "forensic-case-files", "case-management"),
  "/evidence": target("SHA-256 Evidence Locker", "evidence-locker", "chain-of-custody"),
  "/approvals": target("SOAR Approvals & Rollback", "human-approved-reversible-soar", "soar-approvals"),

  "/proactive": target("Proactive SOC Hub", "proactive-soc-engineering-sentinel-finops"),
  "/insights": target("SOC Insight Packs", "soc-insight-packs", "shift-briefings"),
  "/coverage": target("MITRE ATT&CK Coverage", "mitre-attck-coverage-matrix", "coverage-scans"),
  "/rule-studio": target("AI KQL Rule Studio", "ai-kql-rule-studio", "rule-backtesting"),
  "/finops": target("Sentinel Ingestion FinOps", "sentinel-ingestion-finops", "dcr-filter-wizard"),
  "/connector-health": target("Connector Health & Silent Sources", "connector-health-rule-tuner", "silent-log-sources"),
  "/rule-tuning": target("False-Positive Rule Tuner", "connector-health-rule-tuner", "rule-tuning"),

  "/entra/setup": target("Entra ID Setup & Permissions", "entra-id-identity-workbench", "entra-setup"),
  "/entra/conditional-access": target("Entra Conditional Access", "entra-id-identity-workbench", "conditional-access"),
  "/entra/privileged": target("Entra Privileged Access & PIM", "entra-id-identity-workbench", "privileged-access"),
  "/entra/applications": target("Entra Applications & SPNs", "entra-id-identity-workbench", "app-hygiene"),
  "/entra/signals": target("Entra Risk & Sign-Ins", "entra-id-identity-workbench", "risk-signins"),
  "/entra/governance": target("Entra Governance", "entra-id-identity-workbench", "entra-governance"),
  "/entra/graph": target("Entra Identity Blast Radius", "entra-id-identity-workbench", "blast-radius"),
  "/entra/findings": target("Entra Findings & Scanners", "entra-id-identity-workbench", "entra-findings"),
  "/entra": target("Entra ID Identity Workbench", "entra-id-identity-workbench"),

  "/automations/agents": target("Custom SOC Agents", "custom-agent-studio-automations", "custom-agents"),
  "/automations/tasks": target("Scheduled Hunts", "custom-agent-studio-automations", "scheduled-hunts"),
  "/automations/workbooks": target("KQL Workbooks", "custom-agent-studio-automations", "kql-workbooks"),
  "/automations/playbooks": target("Hunting Playbooks", "custom-agent-studio-automations", "hunting-playbooks"),
  "/automations/notifications": target("Notifications", "custom-agent-studio-automations", "notifications"),
  "/automations/connectors": target("Outbound Connectors", "custom-agent-studio-automations", "connectors"),
  "/automations": target("Automations & Agent Studio", "custom-agent-studio-automations"),
  "/notifications": target("Notification Center", "custom-agent-studio-automations", "notifications"),

  "/admin/providers": target("AI Providers", "bring-your-own-llm-zero-scu-tax", "quickstart"),
  "/admin/tenants": target("Sentinel Workspaces & TI", "target-sentinel-workspace-rbac", "quickstart"),
  "/admin/workspaces": target("Sentinel Workspaces & TI", "target-sentinel-workspace-rbac", "quickstart"),
  "/admin/connectors": target("Outbound Connectors", "custom-agent-studio-automations", "connectors"),
  "/admin/settings": target("General Settings", "security-verification-gates"),
  "/admin/access": target("Access Control & SSO", "security-verification-gates"),
  "/admin/users": target("Users", "security-verification-gates"),
  "/admin/roles": target("SOC Roles", "security-verification-gates"),
  "/admin/groups": target("Groups", "security-verification-gates"),
  "/admin/identity": target("Sign-in & OIDC/SAML SSO", "security-verification-gates"),
  "/admin/policies": target("Security Policy", "security-verification-gates"),
  "/admin/firewall": target("Network Access (IP Allowlist)", "security-verification-gates"),
  "/admin/sessions": target("Active Sessions", "security-verification-gates"),
  "/admin/prompts": target("System Prompts", "autonomous-soc-war-room"),
  "/admin/tools": target("Sentinel MCP Tools", "conversational-threat-hunting"),
  "/admin/sentineltools": target("Sentinel MCP Tools", "conversational-threat-hunting"),
  "/admin/entratools": target("EntraID MCP Tools", "entra-id-identity-workbench"),
  "/admin/usage": target("AI Token Usage", "bring-your-own-llm-zero-scu-tax"),
  "/admin/audit": target("Audit Log", "security-verification-gates"),
  "/admin/backup": target("Config Backup & Restore", "security-verification-gates"),
  "/admin/demodata": target("Synthetic Breach Demo Data", "built-in-synthetic-breach-demo-contoso-global-sec-ws"),
  "/admin": target("Settings & Administration", "architecture-overview"),
};

export function documentationForPath(pathname: string): DocumentationTarget | undefined {
  const normalized = pathname !== "/" ? pathname.replace(/\/+$/, "") : pathname;
  const key = Object.keys(DOCUMENTATION_TARGETS)
    .filter((prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`))
    .sort((a, b) => b.length - a.length)[0];
  return key ? DOCUMENTATION_TARGETS[key] : undefined;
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
