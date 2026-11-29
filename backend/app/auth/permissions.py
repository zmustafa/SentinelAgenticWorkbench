"""Permission catalog and built-in system roles.

Permissions are coarse capability strings checked by ``require_permission`` in the API.
Roles bundle permissions; groups bundle roles. A user's effective permissions are the
union across their directly-assigned roles and the roles of every group they belong to.

The catalog is organized into ordered groups (mirroring the product's navigation) so the
role editor can render readable sections. ``PERMISSIONS`` (flat key -> label) and
``ALL_PERMISSIONS`` are derived from the groups and remain the canonical lookups used by
the API guard layer.
"""
from __future__ import annotations

# --- Permission catalog ----------------------------------------------------------
# Ordered groups of (capability key -> human label). Adding a feature? Add its
# permission here and gate its router with ``require_permission`` so the new capability
# shows up in the role editor and is actually enforced.
PERMISSION_GROUPS: list[tuple[str, list[tuple[str, str]]]] = [
    ("Agent & Hunting", [
        ("chat.use", "Use Hunt Chat and run conversational investigations"),
        ("hunt.kql", "Run guarded KQL queries and indicator sweeps in the KQL Workbench"),
        ("kql.paid_scan", "Query Basic / Auxiliary paid-scan Log Analytics tables"),
        ("warroom.run", "Launch multi-specialist SOC War Room investigations"),
        ("graph.read", "View and expand the Attack & Blast-Radius Graph"),
    ]),
    ("SOC Operations & SOAR", [
        ("incidents.read", "View the unified Microsoft Sentinel incidents queue"),
        ("incidents.triage", "Run AI incident triage and update triage notes"),
        ("cases.read", "View durable forensic case files and timelines"),
        ("cases.write", "Open, update, export, and sync forensic case files"),
        ("evidence.read", "View Evidence Locker KQL snapshots, SHA-256 digests, and diffs"),
        ("evidence.write", "Capture, attach, share, and export forensic evidence snapshots"),
        ("soar.propose", "Propose containment and Sentinel writeback actions for approval"),
        ("soar.approve", "Approve and execute gated SOAR containment actions"),
        ("soar.rollback", "Execute 1-click rollback of applied SOAR actions"),
    ]),
    ("Proactive SOC & Sentinel FinOps", [
        ("coverage.read", "View the telemetry-grounded MITRE ATT&CK coverage matrix"),
        ("coverage.manage", "Refresh coverage scans and curate technique mappings"),
        ("rules.author", "Author KQL detections in the AI Rule Studio"),
        ("rules.backtest", "Run 7–30 day historical KQL rule backtests"),
        ("rules.deploy", "Deploy or update Sentinel Analytics Rules"),
        ("finops.read", "View Sentinel Ingestion FinOps, spikes, and Zombie Tables"),
        ("finops.dcr_author", "Generate Data Collection Rule (DCR) KQL transformation filters"),
        ("finops.dcr_deploy", "Approve and apply DCR transformation updates"),
        ("health.read", "View Connector Health and Silent Log Source anomaly alerts"),
        ("tuning.propose", "Analyze noisy Analytics Rules and propose backtested KQL exclusions"),
        ("monitor.view", "View operational telemetry and token usage metrics"),
    ]),
    ("Identity & Access Context", [
        ("entra.read", "View Entra ID posture, Conditional Access, PIM, and identities"),
        ("entra.admin", "Refresh Entra collection, manage findings state, and confirm break-glass accounts"),
        ("investigate.read", "Investigate a principal across Entra ID and Sentinel Workspace RBAC"),
        ("investigate.activity", "Read a principal's sign-in, audit, and behavioral UEBA history"),
    ]),
    ("Automation & Agent Studio", [
        ("agents.read", "View custom SOC sub-agents"),
        ("agents.write", "Create, wizard-enhance, edit, enable/disable, and import/export custom agents"),
        ("tasks.read", "View scheduled threat hunts and recurring tasks"),
        ("tasks.write", "Create, edit, and delete scheduled hunts"),
        ("tasks.run", "Run scheduled hunts on demand"),
        ("workbooks.read", "View KQL hunting workbooks"),
        ("workbooks.write", "Create, edit, and execute KQL workbooks"),
        ("playbooks.read", "View chained hunting and enrichment playbooks"),
        ("playbooks.write", "Create, edit, and execute playbooks"),
        ("insights.read", "View SOC Insight Packs and shift briefing digests"),
        ("insights.write", "Create, edit, and AI-generate SOC Insight Packs"),
        ("insights.run", "Run SOC Insight Packs on demand"),
        ("notifications.read", "View the in-app notification center"),
        ("notifications.manage", "Manage notification routing rules"),
    ]),
    ("Integrations", [
        ("connections.read", "View connected Sentinel workspaces, Lighthouse tenants, and Threat Intel status"),
        ("connections.manage", "Manage Sentinel workspace connections and credentials"),
        ("ti.manage", "Configure Threat Intelligence provider API keys"),
        ("connectors.manage", "Manage outbound connectors (Teams, Slack, Jira, ServiceNow, PagerDuty, Logic Apps)"),
    ]),
    ("Administration", [
        ("settings.read", "View application settings and MCP tool catalogs"),
        ("settings.write", "Change application settings, AI providers, and system prompts"),
        ("users.manage", "Manage users, groups, roles, SSO identity providers, and active sessions"),
        ("audit.read", "View the security audit log"),
        ("firewall.read", "View network access control (IP allowlist)"),
        ("firewall.manage", "Change network access control (IP allowlist)"),
        ("backup.manage", "Export and import whole-tenant configuration"),
        ("demo.manage", "Load or remove the synthetic multi-cloud breach demo workspace"),
    ]),
]

PERMISSIONS: dict[str, str] = {
    key: label for _group, items in PERMISSION_GROUPS for key, label in items
}

ALL_PERMISSIONS: list[str] = list(PERMISSIONS.keys())

PERMISSION_ALIASES: dict[str, str] = {
    "workspaces.read": "connections.read",
    "workspaces.manage": "connections.manage",
    "rbac.read": "entra.read",
}

LEGACY_KEYS_FOR: dict[str, tuple[str, ...]] = {}
for _old, _new in PERMISSION_ALIASES.items():
    LEGACY_KEYS_FOR[_new] = (*LEGACY_KEYS_FOR.get(_new, ()), _old)


def canonical_permission(key: str) -> str:
    return PERMISSION_ALIASES.get(key, key)


def accepted_permission_keys(key: str) -> tuple[str, ...]:
    return (key, *LEGACY_KEYS_FOR.get(key, ()))


READ_PERMISSIONS: list[str] = [p for p in ALL_PERMISSIONS if p.endswith(".read")]

_ADMIN_ONLY: set[str] = {
    "settings.write",
    "users.manage",
    "audit.read",
    "firewall.manage",
    "backup.manage",
    "demo.manage",
}

_OPERATOR_PERMISSIONS: list[str] = [p for p in ALL_PERMISSIONS if p not in _ADMIN_ONLY]

_SOC_COMMANDER_PERMISSIONS: list[str] = [
    p for p in _OPERATOR_PERMISSIONS if p not in {"connections.manage", "ti.manage", "connectors.manage"}
]

_HUNTER_ENGINEER_PERMISSIONS: list[str] = [
    p for p in _SOC_COMMANDER_PERMISSIONS
    if p not in {"soar.approve", "soar.rollback", "rules.deploy", "finops.dcr_deploy", "entra.admin"}
]

_SOC_ANALYST_PERMISSIONS: list[str] = [
    "chat.use", "hunt.kql", "warroom.run", "graph.read",
    "incidents.read", "incidents.triage", "cases.read", "cases.write",
    "evidence.read", "evidence.write", "soar.propose",
    "coverage.read", "finops.read", "health.read",
    "entra.read", "investigate.read", "investigate.activity",
    "agents.read", "tasks.read", "tasks.run",
    "workbooks.read", "playbooks.read", "insights.read",
    "notifications.read", "connections.read",
]

_AUDITOR_PERMISSIONS: list[str] = list(dict.fromkeys(
    ["chat.use", "monitor.view", "audit.read", "investigate.activity", *READ_PERMISSIONS]
))

_USER_PERMISSIONS: list[str] = [
    "chat.use", "incidents.read", "cases.read", "evidence.read", "coverage.read", "finops.read", "health.read",
]

SYSTEM_ROLES: list[tuple[str, str, list[str]]] = [
    ("admin", "Platform Administrator — all permissions.", list(ALL_PERMISSIONS)),
    ("soc_commander", "Incident Commander / SOAR Approver — hunting, rules, and SOAR approval/rollback.", _SOC_COMMANDER_PERMISSIONS),
    ("operator", "SOC Operator — full operational capabilities except security and platform administration.", _OPERATOR_PERMISSIONS),
    ("hunter_engineer", "Threat Hunter & Detection Engineer — KQL hunting, War Room, Rule Studio, FinOps, and custom agents.", _HUNTER_ENGINEER_PERMISSIONS),
    ("soc_analyst", "SOC Analyst (Tier 1/2) — incident triage, Hunt Chat, War Room, Case Files, Evidence, and proposing SOAR actions.", _SOC_ANALYST_PERMISSIONS),
    ("auditor", "SOC Viewer / Auditor — read-only oversight across the product plus the audit log.", _AUDITOR_PERMISSIONS),
    ("user", "Standard Viewer — Hunt Chat plus read access to incidents, cases, coverage, and FinOps.", _USER_PERMISSIONS),
    ("noaccess", "No access — blocked from the entire application until an admin assigns a role.", []),
]

SYSTEM_ROLE_NAMES = {name for name, _, _ in SYSTEM_ROLES}

NO_ACCESS_ROLE = "noaccess"


def role_rank(name: str) -> int:
    order = {
        "noaccess": -1,
        "user": 0,
        "auditor": 1,
        "soc_analyst": 2,
        "hunter_engineer": 3,
        "operator": 4,
        "soc_commander": 5,
        "admin": 6,
    }
    return order.get(name, 0)
