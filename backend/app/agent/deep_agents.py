"""Specialist investigation agents for Deep Investigation & the SOC War Room.

A deep investigation dispatches up to six SOC War Room specialist sub-agents across
Microsoft Sentinel, multi-cloud telemetry (AWS / Azure / GCP), Entra ID / UEBA,
Endpoint / Workload forensics, Threat Intelligence, and a Devil's Advocate (`skeptic`)
that actively tests benign explanations before synthesis.

This module owns the specialist catalog and a lightweight AI suggester (with a
deterministic IOC + keyword fallback so the picker always has sensible defaults even
when no LLM provider is configured yet).
"""
from __future__ import annotations

import re
from typing import Any

# Fixed SOC War Room specialist catalog. ``keywords`` drives deterministic fallback selection.
DEEP_AGENTS: list[dict[str, Any]] = [
    {
        "id": "scout",
        "name": "Scout & IOC Sweep",
        "icon": "🔭",
        "domain": "Multi-table IOC sweep, Sentinel Watchlists, ASIM & _CL schema discovery",
        "keywords": [
            "sweep", "ioc", "indicator", "watchlist", "table", "schema", "asim",
            "search", "find", "where", "seen", "firstseen", "lastseen", "scope",
            "triage", "incident", "sentinel", "hunt", "workspace",
        ],
    },
    {
        "id": "network_cloud",
        "name": "Network & Cloud Trail",
        "icon": "🌐",
        "domain": "AWSVPCFlow, AWSCloudTrail, AzureActivity, CommonSecurityLog, firewall & cloud assets",
        # "0.0.0.0" below is a SEARCH KEYWORD for publicly exposed rules, not a bind address.
        "keywords": [
            "network", "vpc", "flow", "awsvpcflow", "cloudtrail", "aws", "s3", "sts",
            "iam", "ec2", "eni", "azureactivity", "keyvault", "key vault", "firewall",
            "commonsecuritylog", "port", "ip", "scan", "exfil", "bytes", "0.0.0.0",  # nosec B104
            "nsg", "waf", "dns", "bucket", "secret",
        ],
    },
    {
        "id": "identity_ueba",
        "name": "Identity & UEBA",
        "icon": "🔑",
        "domain": "SigninLogs, non-interactive tokens, AuditLogs, BehaviorAnalytics UEBA & Entra ID",
        "keywords": [
            "identity", "signin", "sign-in", "signinlogs", "upn", "user", "entra",
            "aad", "mfa", "conditional access", "token", "spray", "brute", "password",
            "ueba", "behavioranalytics", "auditlogs", "pim", "role", "service principal",
            "spn", "impossible travel", "account", "vip",
        ],
    },
    {
        "id": "endpoint_host",
        "name": "Endpoint & Workload",
        "icon": "🖥️",
        "domain": "DeviceProcessEvents, DeviceNetworkEvents, Syslog, IMDSv1 credential theft & process trees",
        "keywords": [
            "endpoint", "host", "vm", "virtual machine", "device", "process",
            "deviceprocessevents", "devicenetworkevents", "commandline", "powershell",
            "curl", "bash", "sh", "imds", "169.254.169.254", "syslog", "edr",
            "defender", "sha256", "lateral", "jump", "worker",
        ],
    },
    {
        "id": "threat_intel",
        "name": "Threat Intel & Context",
        "icon": "🛡️",
        "domain": "Sentinel ThreatIntelIndicators, VirusTotal, AbuseIPDB, GreyNoise, Shodan & SecurityAlert",
        "keywords": [
            "threat intel", "ti", "reputation", "virustotal", "abuseipdb", "greynoise",
            "shodan", "otx", "malicious", "c2", "botnet", "phishing", "aitm", "alert",
            "securityalert", "guardduty", "cve", "actor", "hash", "domain", "url",
        ],
    },
    {
        "id": "skeptic",
        "name": "Devil's Advocate (Skeptic)",
        "icon": "⚖️",
        "domain": "30-day historical baselines, AuthorizedScanners Watchlist, GreyNoise RIOT & benign checks",
        "keywords": [
            "false positive", "benign", "scanner", "qualys", "authorized", "baseline",
            "backup", "scheduled", "cron", "vpn", "ci/cd", "terraform", "verify",
            "skeptic", "legitimate", "expected", "calibrat",
        ],
    },
]

_AGENTS_BY_ID = {a["id"]: a for a in DEEP_AGENTS}

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_UPN_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_INCIDENT_RE = re.compile(r"(?:#\d{3,7}|\bincident\s+#?\d+\b)", re.IGNORECASE)


def get_agents(ids: list[str]) -> list[dict[str, Any]]:
    """Resolve agent ids to their public catalog entries (icon/name/domain), order-preserving."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for i in ids:
        a = _AGENTS_BY_ID.get(i)
        if a and i not in seen:
            seen.add(i)
            out.append({"id": a["id"], "name": a["name"], "icon": a["icon"], "domain": a["domain"]})
    return out


def public_catalog() -> list[dict[str, Any]]:
    """The catalog without internal keyword lists (safe for the API)."""
    return [{"id": a["id"], "name": a["name"], "icon": a["icon"], "domain": a["domain"]} for a in DEEP_AGENTS]


def _heuristic_pick(question: str) -> dict[str, str]:
    """Deterministic IOC + keyword scoring: returns {agent_id: reason} for relevant agents."""
    raw = question or ""
    q = raw.lower()
    picks: dict[str, str] = {}
    for a in DEEP_AGENTS:
        hits = [k for k in a["keywords"] if k in q]
        if hits:
            picks[a["id"]] = f"Matched: {', '.join(hits[:3])}"

    if _INCIDENT_RE.search(raw):
        for a in DEEP_AGENTS:
            picks.setdefault(a["id"], "Full War Room roster for Sentinel incident triage")
    if _IPV4_RE.search(raw):
        picks.setdefault("scout", "Multi-table IOC sweep for IP indicator")
        picks.setdefault("network_cloud", "Inspect VPC flows, firewall & CloudTrail for IP")
        picks.setdefault("threat_intel", "Check external TI & SecurityAlert hits for IP")
        picks.setdefault("skeptic", "Verify AuthorizedScanners & 30-day IP baseline")
    if _UPN_RE.search(raw):
        picks.setdefault("scout", "Multi-table sweep & VIPUsers Watchlist check")
        picks.setdefault("identity_ueba", "Analyze SigninLogs, token replay & UEBA")
        picks.setdefault("skeptic", "Compare against 30-day user sign-in baseline")
    if _SHA256_RE.search(raw):
        picks.setdefault("scout", "Sweep hash across endpoint & TI tables")
        picks.setdefault("endpoint_host", "Inspect process execution trees for hash")
        picks.setdefault("threat_intel", "Enrich file hash reputation")

    if picks:
        picks.setdefault("scout", "Establish cross-table FirstSeen/LastSeen scope")
        picks.setdefault("skeptic", "Falsify malicious theory against benign baselines")
    return picks


def _is_llm_configured(provider_override: str | None = None) -> bool:
    """Return True only when the target LLM provider is enabled and has credentials."""
    try:
        from app.core.llm_config import LOCAL_PROVIDERS, OAUTH_PROVIDERS, load_config

        cfg = load_config()
        pname = (provider_override or cfg.get("active_provider") or "openai").lower()
        entry = (cfg.get("providers") or {}).get(pname) or {}
        if entry.get("disabled", True):
            return False
        if pname in LOCAL_PROVIDERS:
            return bool((entry.get("base_url") or "").strip())
        if pname in OAUTH_PROVIDERS:
            return True
        return bool((entry.get("api_key") or "").strip())
    except Exception:  # noqa: BLE001
        return False


async def suggest_agents(
    question: str,
    *,
    provider: str | None = None,
    model: str | None = None,
) -> list[dict[str, Any]]:
    """Return the full catalog, each annotated with ``recommended`` (bool) + ``reason``.

    Uses the active LLM to choose which specialists are relevant when configured, falling
    back to deterministic IOC/keyword matching (and finally to the core SOC quartet) so
    the picker is always pre-populated without requiring external API keys.
    """
    catalog = public_catalog()
    heuristic = _heuristic_pick(question)

    chosen: dict[str, str] = {}
    try:
        from app.agent import factory as _factory
        from app.core.utils import safe_json_parse

        prov = _factory.build_provider_for(provider, model)
        # Skip network call on unconfigured stock providers while still honoring fakes/mocks.
        is_stock_provider = type(prov).__module__.startswith("app.agent.")
        if not is_stock_provider or _is_llm_configured(provider):
            listing = "\n".join(f"- {a['id']}: {a['name']} — {a['domain']}" for a in DEEP_AGENTS)
            sys = (
                "You triage a Microsoft Sentinel SOC threat-hunting or incident investigation "
                "prompt and pick which War Room specialist agents should be dispatched. Choose "
                "the specialists relevant to the investigation (always include scout and skeptic "
                "when evaluating suspicious activity). Respond with ONLY a JSON array: "
                '[{"id": "<agent id>", "reason": "<=12 words why"}]. Valid ids:\n'
                f"{listing}"
            )
            acc = ""
            async for ev in prov.stream(
                [{"role": "system", "content": sys}, {"role": "user", "content": question[:2000]}],
                None,
            ):
                if getattr(ev, "type", "") == "token":
                    acc += getattr(ev, "text", "")
            parsed = safe_json_parse(acc, default=None)
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict) and item.get("id") in _AGENTS_BY_ID:
                        chosen[str(item["id"])] = str(item.get("reason", ""))[:120]
    except Exception:  # noqa: BLE001 - fall back to the heuristic below
        chosen = {}

    if not chosen:
        chosen = heuristic
    # Final safety net: never present an empty pre-selection.
    if not chosen:
        chosen = {
            "scout": "Sweep Sentinel tables and Watchlists for indicators",
            "network_cloud": "Inspect network flows and cloud control-plane logs",
            "identity_ueba": "Correlate Entra sign-ins, tokens, and UEBA anomalies",
            "skeptic": "Test benign baselines and authorized scanner hypotheses",
        }

    for a in catalog:
        a["recommended"] = a["id"] in chosen
        a["reason"] = chosen.get(a["id"]) or heuristic.get(a["id"], "")
    return catalog
