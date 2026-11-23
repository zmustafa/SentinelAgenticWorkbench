"""Starter SOC Insight Packs — Shift Handover & Morning SOC Briefing Packs.

Each pack gathers deterministic security signals across Microsoft Sentinel incidents,
connector health / silent log sources, Sentinel ingestion FinOps spikes, and Entra ID
identity posture, then uses the active LLM to produce a materiality-graded briefing.
"""
from __future__ import annotations

from typing import Any

SEED_VERSION = 4

_PATTERN = (
    "\n\nFor each finding that matters, give: what occurred, **which workspace or identity** "
    "is affected, a one-line **why it matters**, the **risk level**, and a concrete "
    "**recommended SOC action**. Lead with a one-line headline, then top findings as bullets, "
    "then the detailed table. Group related signals and de-prioritize routine noise. If nothing "
    "in this window is materially notable, set the verdict to `nothing_notable` and keep the "
    "summary to a single reassuring line."
)

_COLS = ["time", "workload", "change", "risk", "owner", "recommended_action"]


def _pack(**kw: Any) -> dict[str, Any]:
    p: dict[str, Any] = {
        "supported_scopes": ["workspace", "subscription", "tenant"],
        "lookback_hours": 24,
        "filters": {"categories": [], "operations": [], "min_risk": "low"},
        "materiality": {"notify_threshold": "notable", "always_notify_if": []},
        "output": {"format": ["bullets", "table"], "table_columns": _COLS},
        "builtin": True,
    }
    p.update(kw)
    p["instructions"] = kw.get("instructions", "").rstrip() + _PATTERN
    return p


STARTERS: list[dict[str, Any]] = [
    _pack(
        id="morning-soc-shift-briefing",
        name="Morning SOC Shift Briefing",
        icon="🌅",
        category="security",
        description="8-hour / 24-hour Morning SOC Shift Briefing across active Sentinel incidents, silent connectors, and high-risk Entra ID signals.",
        sources=["active_incidents", "ConnectorHealth", "EntraPosture"],
        lookback_hours=12,
        materiality={
            "notify_threshold": "notable",
            "always_notify_if": [
                "high_severity_incident",
                "unassigned_incident",
                "silent_log_source",
                "tier0_standing_admin",
            ],
        },
        instructions=(
            "Produce a concise **Morning SOC Shift Briefing** for **{{scope_label}}** covering "
            "the last {{lookback_hours}} hours.\n\n"
            "Prioritize: open **High/Critical Sentinel incidents**, **unassigned incidents** "
            "awaiting triage, multi-stage MITRE ATT&CK chains, **silent log sources** that may "
            "create detection blind spots during the incoming shift, and **high-risk Entra ID "
            "exposures** (standing Tier-0 directory admins, privileged MFA gaps, or anomalous PIM activations)."
        ),
    ),
    _pack(
        id="weekly-sentinel-finops-coverage-digest",
        name="Weekly Sentinel FinOps & Coverage Digest",
        icon="💰",
        category="cost",
        description="7-day executive & SOC engineering digest covering Log Analytics GB spikes, Zombie Tables, DCR savings, silent connectors, and MITRE ATT&CK coverage.",
        sources=["FinOpsSpikes", "ConnectorHealth", "active_incidents"],
        lookback_hours=168,
        materiality={
            "notify_threshold": "notable",
            "always_notify_if": ["ingestion_spike", "zombie_table", "silent_log_source"],
        },
        instructions=(
            "Write the **Weekly Sentinel FinOps & Coverage Digest** for **{{scope_label}}** over "
            "the last {{lookback_hours}} hours (7 days).\n\n"
            "Synthesize: (1) billable Log Analytics GB ingestion spikes and root-cause chatter; "
            "(2) high-cost **Zombie Tables** ingesting on the Analytics tier with zero active "
            "Analytics Rules, plus commitment-tier and DCR `transformKql` savings; "
            "(3) silent or degraded data connectors; and (4) broken rules or MITRE ATT&CK "
            "detection coverage priorities."
        ),
    ),
    _pack(
        id="morning-ciso-soc-digest",
        name="Morning SOC & CISO Executive Digest",
        icon="🗞️",
        category="general",
        description="Executive daily readout combining Sentinel incident queue health, telemetry blind spots, identity posture, and ingestion cost spikes.",
        sources=["active_incidents", "ConnectorHealth", "FinOpsSpikes", "EntraPosture"],
        lookback_hours=24,
        materiality={
            "notify_threshold": "notable",
            "always_notify_if": ["high_severity_incident", "silent_log_source", "ingestion_spike", "tier0_standing_admin"],
        },
        instructions=(
            "Write the **Morning SOC & CISO Executive Digest** for **{{scope_label}}** over the "
            "last {{lookback_hours}} hours.\n\n"
            "Synthesize: (1) active High/Medium Sentinel incidents and triage backlog; (2) data "
            "connector health and any silent telemetry feeds; (3) Entra ID Tier-0 standing admin "
            "or MFA/Conditional Access drift; and (4) Sentinel billable GB ingestion spikes or "
            "Zombie Tables driving unnecessary spend."
        ),
    ),
    _pack(
        id="connector-health-silent-source-watch",
        name="Silent Log Source & Connector Watch",
        icon="📡",
        category="operations",
        description="Detects dropped heartbeats, zero-EPS stalls, and degraded Microsoft Sentinel data connectors before detections go blind.",
        sources=["ConnectorHealth"],
        lookback_hours=24,
        materiality={
            "notify_threshold": "notable",
            "always_notify_if": ["silent_log_source", "connector_degraded"],
        },
        instructions=(
            "Review **Sentinel Data Connector & EPS health** for **{{scope_label}}** over the "
            "last {{lookback_hours}} hours and answer: **where did we lose security telemetry?**\n\n"
            "Highlight any log source or table whose EPS dropped to zero, stalled past its "
            "expected cadence, or reported ingestion errors, and state which MITRE detections "
            "depend on restoring that feed."
        ),
    ),
    _pack(
        id="entra-identity-privilege-briefing",
        name="Entra Privileged Identity & CA Watch",
        icon="🔐",
        category="identity",
        description="Tracks Tier-0 standing admins, Conditional Access blind spots, MFA gaps, and expiring workload credentials.",
        sources=["EntraPosture"],
        lookback_hours=24,
        materiality={
            "notify_threshold": "notable",
            "always_notify_if": ["mfa_gap", "tier0_standing_admin", "ca_exclusion_gap", "cred_expiring"],
        },
        instructions=(
            "Review **Entra ID identity & Conditional Access posture** for **{{scope_label}}** "
            "over the last {{lookback_hours}} hours.\n\n"
            "Prioritize Tier-0 standing directory administrators outside PIM, privileged accounts "
            "missing phishing-resistant MFA, Conditional Access policy exclusions, and expiring or "
            "over-privileged service principal credentials."
        ),
    ),
]


def by_id(pack_id: str) -> dict[str, Any] | None:
    for s in STARTERS:
        if s["id"] == pack_id:
            return dict(s)
    return None
