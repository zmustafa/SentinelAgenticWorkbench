"""Telemetry-grounded MITRE ATT&CK coverage engine, AI KQL Rule Studio, and 30-day backtester."""
from __future__ import annotations

import asyncio
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import yaml
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.deep_agents import _is_llm_configured
from app.agent.factory import build_provider
from app.core.config import get_settings
from app.core.utils import safe_json_parse
from app.demo_catalog import DEMO_WORKSPACE_ID, list_demo_analytics_rules
from app.models import AuditLog, MitreCoverageRun, RuleBacktestRun, SoarAction
from app.response import service as soar_service
from app.sentinel_mcp.demo_kql_emulator import (
    split_assignment,
    split_top_level,
    strip_kql_comments,
    to_utc_datetime,
)
from app.sentinel_mcp.kql_guard import (
    KqlGuardError,
    extract_referenced_tables,
    execute_guarded_kql,
    validate_and_rewrite_kql,
)
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import resolve_workspace, workspace_arm_id

MITRE_TACTICS: tuple[dict[str, str], ...] = (
    {"id": "TA0043", "key": "Reconnaissance", "name": "Reconnaissance"},
    {"id": "TA0001", "key": "InitialAccess", "name": "Initial Access"},
    {"id": "TA0002", "key": "Execution", "name": "Execution"},
    {"id": "TA0003", "key": "Persistence", "name": "Persistence"},
    {"id": "TA0004", "key": "PrivilegeEscalation", "name": "Privilege Escalation"},
    {"id": "TA0005", "key": "DefenseEvasion", "name": "Defense Evasion"},
    {"id": "TA0006", "key": "CredentialAccess", "name": "Credential Access"},
    {"id": "TA0007", "key": "Discovery", "name": "Discovery"},
    {"id": "TA0008", "key": "LateralMovement", "name": "Lateral Movement"},
    {"id": "TA0009", "key": "Collection", "name": "Collection"},
    {"id": "TA0011", "key": "CommandAndControl", "name": "Command and Control"},
    {"id": "TA0010", "key": "Exfiltration", "name": "Exfiltration"},
    {"id": "TA0040", "key": "Impact", "name": "Impact"},
)

# Curated 24 Enterprise & Cloud ATT&CK techniques across all tactics
MITRE_TECHNIQUE_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "technique_id": "T1595",
        "name": "Active Scanning",
        "tactic": "Reconnaissance",
        "tactic_id": "TA0043",
        "description": "External port probes and vulnerability sweeps against internet-facing cloud ENIs and perimeter firewalls.",
        "recommended_tables": ["AWSVPCFlow", "CommonSecurityLog", "_Im_NetworkSession"],
    },
    {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "description": "Exploitation of exposed web/API services followed by anomalous process or egress network behavior.",
        "recommended_tables": ["AWSVPCFlow", "CommonSecurityLog", "DeviceNetworkEvents", "AzureDiagnostics"],
    },
    {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "description": "Abuse of stolen local, domain, or federated workforce credentials across interactive sign-ins.",
        "recommended_tables": ["SigninLogs", "AADNonInteractiveUserSignInLogs", "BehaviorAnalytics"],
    },
    {
        "technique_id": "T1078.004",
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "description": "External replay of stolen AWS IAM AssumedRole STS sessions or cloud service identities.",
        "recommended_tables": ["AWSCloudTrail", "SigninLogs", "AzureActivity"],
    },
    {
        "technique_id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "description": "Spearphishing links, weaponized attachments, and malicious OAuth lure delivery via email.",
        "recommended_tables": ["EmailEvents", "EmailUrlInfo", "UrlClickEvents"],
    },
    {
        "technique_id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Hidden or Base64-encoded PowerShell execution on servers and cloud jump hosts.",
        "recommended_tables": ["DeviceProcessEvents", "SecurityEvent", "Event", "DeviceEvents", "_Im_ProcessEvent"],
    },
    {
        "technique_id": "T1059.004",
        "name": "Command and Scripting Interpreter: Unix Shell",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "description": "Application workers (`java`, `node`, `nginx`) spawning `/bin/sh`, `bash`, or `curl`.",
        "recommended_tables": ["DeviceProcessEvents", "Syslog", "_Im_ProcessEvent"],
    },
    {
        "technique_id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "tactic_id": "TA0003",
        "description": "Adding service principal secrets/certificates, Exchange inbox rules, IAM policies, or role assignments.",
        "recommended_tables": ["AuditLogs", "OfficeActivity", "CloudAppEvents", "AzureActivity", "AWSCloudTrail"],
    },
    {
        "technique_id": "T1136",
        "name": "Create Account",
        "tactic": "Persistence",
        "tactic_id": "TA0003",
        "description": "Unauthorized creation of rogue Entra guest/workforce accounts, cloud IAM users, or local OS accounts.",
        "recommended_tables": ["AuditLogs", "SecurityEvent", "AADProvisioningLogs", "AWSCloudTrail"],
    },
    {
        "technique_id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "tactic_id": "TA0004",
        "description": "Privilege elevation via SSO role grants, PIM bypasses, or sudo/UAC elevation.",
        "recommended_tables": ["AuditLogs", "DeviceProcessEvents", "Syslog", "Okta_CL"],
    },
    {
        "technique_id": "T1562.008",
        "name": "Impair Defenses: Disable or Modify Cloud Logs",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "description": "Tampering with Azure Diagnostic Settings, Defender sensors, or AWS CloudTrail (`StopLogging`, `DeleteTrail`).",
        "recommended_tables": ["AzureActivity", "AuditLogs", "AWSCloudTrail"],
    },
    {
        "technique_id": "T1556",
        "name": "Modify Authentication Process",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "description": "Downgrading MFA enforcement, federation trust settings, or SSO authentication policies.",
        "recommended_tables": ["AuditLogs", "SigninLogs", "Okta_CL"],
    },
    {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Password spraying (`50126`) and credential stuffing followed by anomalous token issuance.",
        "recommended_tables": ["SigninLogs", "SecurityEvent", "AADUserRiskEvents", "_Im_Authentication"],
    },
    {
        "technique_id": "T1552.005",
        "name": "Unsecured Credentials: Cloud Instance Metadata API",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "IMDS (`169.254.169.254`) Managed Identity / IAM role credential harvesting and external token replay.",
        "recommended_tables": ["DeviceProcessEvents", "DeviceNetworkEvents", "AADManagedIdentitySignInLogs", "AzureActivity", "AWSCloudTrail", "AWSGuardDuty"],
    },
    {
        "technique_id": "T1555.006",
        "name": "Credentials from Password Stores: Cloud Secrets Management Stores",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Bulk secret retrieval (`SecretGet`, `GetSecretValue`) from Azure Key Vault or AWS Secrets Manager.",
        "recommended_tables": ["AzureDiagnostics", "AADServicePrincipalSignInLogs", "AWSCloudTrail"],
    },
    {
        "technique_id": "T1528",
        "name": "Steal Application Access Token",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Illicit OAuth consent grants, M365 app token abuse, and workload service principal token theft.",
        "recommended_tables": ["AuditLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs", "CloudAppEvents"],
    },
    {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "description": "Internal East-West port scanning across VNet/VPC subnets and corporate firewall segments.",
        "recommended_tables": ["CommonSecurityLog", "AZFWNetworkRule", "DeviceNetworkEvents", "AWSVPCFlow"],
    },
    {
        "technique_id": "T1526",
        "name": "Cloud Service Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "description": "Enumeration of cloud vaults, secrets, storage accounts, and compute inventory.",
        "recommended_tables": ["AzureActivity", "StorageBlobLogs", "CloudAppEvents", "AWSCloudTrail"],
    },
    {
        "technique_id": "T1580",
        "name": "Cloud Infrastructure Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "description": "Subscription, resource group, NSG, and Key Vault enumeration across cloud control planes.",
        "recommended_tables": ["AzureActivity", "AzureDiagnostics", "AWSCloudTrail"],
    },
    {
        "technique_id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "tactic_id": "TA0008",
        "description": "Lateral movement to jump hosts and servers over SSH (22), RDP (3389), SMB (445), or WinRM.",
        "recommended_tables": ["DeviceNetworkEvents", "DeviceLogonEvents", "SecurityEvent", "CommonSecurityLog", "AZFWNetworkRule"],
    },
    {
        "technique_id": "T1550.001",
        "name": "Use Alternate Authentication Material: Application Access Token",
        "tactic": "Lateral Movement",
        "tactic_id": "TA0008",
        "description": "Non-interactive replay of stolen refresh/access tokens bypassing Conditional Access.",
        "recommended_tables": ["AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs", "SigninLogs", "BehaviorAnalytics", "CloudAppEvents"],
    },
    {
        "technique_id": "T1530",
        "name": "Data from Cloud Storage",
        "tactic": "Collection",
        "tactic_id": "TA0009",
        "description": "Unauthorized enumeration and bulk reads from Azure Blob Storage, SharePoint/OneDrive, SaaS, or S3.",
        "recommended_tables": ["StorageBlobLogs", "OfficeActivity", "CloudAppEvents", "AWSCloudTrail", "AWSGuardDuty"],
    },
    {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Outbound C2 beaconing over HTTPS/DNS matching known Threat Intelligence indicators.",
        "recommended_tables": ["ThreatIntelIndicators", "CommonSecurityLog", "ASimDnsActivityLogs", "AZFWApplicationRule", "DeviceNetworkEvents", "AWSVPCFlow"],
    },
    {
        "technique_id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "tactic_id": "TA0010",
        "description": "High-byte outbound transfers over non-standard ports, DNS, or asymmetric cloud channels.",
        "recommended_tables": ["CommonSecurityLog", "AZFWNetworkRule", "ASimDnsActivityLogs", "DeviceNetworkEvents", "CloudAppEvents", "AWSVPCFlow"],
    },
    {
        "technique_id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "tactic_id": "TA0040",
        "description": "Mass file/storage encryption, ransomware note creation, or backup shadow deletion.",
        "recommended_tables": ["AddonAzureBackupJobs", "CoreAzureBackup"],
    },
)

TABLE_TO_TECHNIQUES: dict[str, list[str]] = {
    "AWSVPCFlow": ["T1595", "T1190", "T1046", "T1071", "T1048"],
    "AWSCloudTrail": [
        "T1078.004",
        "T1098",
        "T1136",
        "T1562.008",
        "T1552.005",
        "T1555.006",
        "T1526",
        "T1580",
        "T1530",
    ],
    "AWSGuardDuty": ["T1552.005", "T1530"],
    "SigninLogs": ["T1078", "T1078.004", "T1110", "T1550.001"],
    "AADNonInteractiveUserSignInLogs": ["T1078", "T1528", "T1550.001"],
    "AuditLogs": ["T1098", "T1136", "T1548", "T1556", "T1528"],
    "BehaviorAnalytics": ["T1078", "T1550.001"],
    "AzureActivity": ["T1078.004", "T1098", "T1562.008", "T1526", "T1580"],
    "AzureDiagnostics": ["T1190", "T1555.006", "T1580"],
    "DeviceProcessEvents": ["T1059.001", "T1059.004", "T1548", "T1552.005", "T1021"],
    "DeviceNetworkEvents": ["T1190", "T1552.005", "T1046", "T1021", "T1071", "T1048"],
    "CommonSecurityLog": ["T1595", "T1190", "T1046", "T1021", "T1071", "T1048"],
    "ThreatIntelIndicators": ["T1071"],
    "EmailEvents": ["T1566"],
    "EmailUrlInfo": ["T1566"],
    "UrlClickEvents": ["T1566"],
    "OfficeActivity": ["T1098", "T1530"],
    "CloudAppEvents": ["T1098", "T1528", "T1526", "T1550.001", "T1530", "T1048"],
    "AADServicePrincipalSignInLogs": ["T1078.004", "T1555.006", "T1528", "T1550.001"],
    "AADManagedIdentitySignInLogs": ["T1078.004", "T1552.005"],
    "AADUserRiskEvents": ["T1078", "T1110"],
    "AADProvisioningLogs": ["T1136"],
    "SecurityEvent": ["T1059.001", "T1136", "T1110", "T1021"],
    "Event": ["T1059.001"],
    "Syslog": ["T1059.004", "T1548"],
    "DeviceEvents": ["T1059.001"],
    "DeviceLogonEvents": ["T1110", "T1021"],
    "AZFWNetworkRule": ["T1595", "T1046", "T1021", "T1048"],
    "AZFWApplicationRule": ["T1190", "T1071"],
    "ASimDnsActivityLogs": ["T1071", "T1048"],
    "AddonAzureBackupJobs": ["T1486"],
    "CoreAzureBackup": ["T1486"],
    "StorageBlobLogs": ["T1526", "T1530"],
    "Okta_CL": ["T1548", "T1556"],
}

ASIM_UNDERLYING_TABLES: dict[str, tuple[str, ...]] = {
    "_im_networksession": ("ASimNetworkSessionLogs", "AWSVPCFlow", "CommonSecurityLog", "DeviceNetworkEvents", "VMConnection"),
    "imnetworksession": ("ASimNetworkSessionLogs", "AWSVPCFlow", "CommonSecurityLog", "DeviceNetworkEvents", "VMConnection"),
    "_im_authentication": ("ASimAuthenticationEventLogs", "SigninLogs", "AADNonInteractiveUserSignInLogs", "SecurityEvent"),
    "imauthentication": ("ASimAuthenticationEventLogs", "SigninLogs", "AADNonInteractiveUserSignInLogs", "SecurityEvent"),
    "_im_processevent": ("ASimProcessEventLogs", "DeviceProcessEvents", "SecurityEvent"),
    "improcessevent": ("ASimProcessEventLogs", "DeviceProcessEvents", "SecurityEvent"),
    "_im_dns": ("ASimDnsActivityLogs", "DnsEvents", "CommonSecurityLog"),
    "imdns": ("ASimDnsActivityLogs", "DnsEvents", "CommonSecurityLog"),
    "_im_websession": ("ASimWebSessionLogs", "CommonSecurityLog", "LegacyProxy_CL"),
    "imwebsession": ("ASimWebSessionLogs", "CommonSecurityLog", "LegacyProxy_CL"),
    "_im_auditevent": ("ASimAuditEventLogs", "AuditLogs", "AzureActivity", "AWSCloudTrail"),
    "imauditevent": ("ASimAuditEventLogs", "AuditLogs", "AzureActivity", "AWSCloudTrail"),
    "_im_fileevent": ("ASimFileEventLogs", "DeviceFileEvents"),
    "imfileevent": ("ASimFileEventLogs", "DeviceFileEvents"),
    "_im_registryevent": ("ASimRegistryEventLogs", "DeviceRegistryEvents"),
    "imregistryevent": ("ASimRegistryEventLogs", "DeviceRegistryEvents"),
}

_KQL_BUILTIN_PSEUDO_TABLES: frozenset[str] = frozenset(
    {
        "_getwatchlist",
        "_getwatchlistalias",
        "getwatchlist",
        "toscalar",
        "materialize",
        "externaldata",
        "datatable",
        "workspace",
        "cluster",
        "database",
        "app",
        "table",
        "print",
        "range",
        "search",
        "find",
        "view",
    }
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _strip_literals(kql: str) -> str:
    out: list[str] = []
    i = 0
    n = len(kql)
    while i < n:
        ch = kql[i]
        if ch == "@" and i + 1 < n and kql[i + 1] in ('"', "'"):
            q = kql[i + 1]
            out.append("''")
            i += 2
            while i < n:
                if kql[i] == q:
                    if i + 1 < n and kql[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch in ('"', "'"):
            q = ch
            out.append("''")
            i += 1
            while i < n:
                if kql[i] == "\\":
                    i += 2
                    continue
                if kql[i] == q:
                    if i + 1 < n and kql[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def tokenize_rule_tables(query: str, known_tables_lower: dict[str, str]) -> list[str]:
    """Tokenize a Sentinel KQL Analytics Rule query into canonical referenced table names."""
    if not (query or "").strip():
        return []
    no_comments = strip_kql_comments(query)
    skeleton = _strip_literals(no_comments)

    found: list[str] = []
    seen_low: set[str] = set()

    for cand in extract_referenced_tables(no_comments, set(known_tables_lower.keys())):
        low = cand.lower()
        if low in ("_getwatchlist", "_getwatchlistalias", "getwatchlist"):
            cand = "Watchlist"
            low = "watchlist"
        elif low in _KQL_BUILTIN_PSEUDO_TABLES:
            continue
        canonical = known_tables_lower.get(low, cand)
        if low not in seen_low:
            seen_low.add(low)
            found.append(canonical)

    # Map explicit _GetWatchlist(...) macro invocations to Watchlist
    if re.search(r"\b_?GetWatchlist(?:Alias)?\s*\(", skeleton, re.IGNORECASE) and "watchlist" not in seen_low:
        seen_low.add("watchlist")
        found.append(known_tables_lower.get("watchlist", "Watchlist"))

    # Also match explicit workspace table identifiers or custom *_CL tables inside subexpressions
    for tok in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", skeleton):
        low = tok.lower()
        if low in seen_low or low in _KQL_BUILTIN_PSEUDO_TABLES:
            continue
        if low in known_tables_lower:
            seen_low.add(low)
            found.append(known_tables_lower[low])
        elif tok.endswith("_CL") or low in ASIM_UNDERLYING_TABLES:
            seen_low.add(low)
            found.append(tok)

    return found


async def fetch_workspace_analytics_rules(
    workspace_id: str | None = None,
    *,
    tenant_id: str = "default",
) -> list[dict[str, Any]]:
    """Fetch Sentinel Analytics Rules from Demo Catalog (+ SOAR overlay) or Live ARM."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID or ws is None)

    if is_demo:
        base_rules = [dict(r) for r in list_demo_analytics_rules()]
        overlay = soar_service.get_demo_soar_state(tenant_id, wid).get("analytics_rules") or {}
        by_key: dict[str, dict[str, Any]] = {}
        for r in base_rules:
            by_key[str(r.get("id") or r.get("name"))] = r
        for ov_id, ov_rule in overlay.items():
            matched_key = None
            for k, existing in by_key.items():
                if ov_id in (k, existing.get("name")):
                    matched_key = k
                    break
            target_k = matched_key or ov_id
            merged = {**(by_key.get(target_k) or {}), **ov_rule}
            by_key[target_k] = merged
        return list(by_key.values())

    assert ws is not None
    arm_id = workspace_arm_id(ws)
    if not arm_id:
        return []
    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        return []

    url = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights/alertRules"
    out: list[dict[str, Any]] = []
    from app.core.http_pool import shared_async_client

    try:
        async with shared_async_client(timeout=20.0, caller_httpx=httpx) as client:
            resp = await client.get(
                url,
                params={"api-version": "2024-03-01"},
                headers={"Authorization": f"Bearer {token}"},
            )
        if resp.status_code != 200:
            return []
        for item in (resp.json() or {}).get("value") or []:
            props = item.get("properties") or {}
            out.append(
                {
                    "id": str(item.get("id") or ""),
                    "name": str(item.get("name") or ""),
                    "kind": str(item.get("kind") or "Scheduled"),
                    "display_name": str(props.get("displayName") or item.get("name") or ""),
                    "description": str(props.get("description") or ""),
                    "severity": str(props.get("severity") or "Medium"),
                    "enabled": bool(props.get("enabled", True)),
                    "query": str(props.get("query") or ""),
                    "query_frequency": str(props.get("queryFrequency") or "PT1H"),
                    "query_period": str(props.get("queryPeriod") or "PT1H"),
                    "tactics": list(props.get("tactics") or []),
                    "techniques": list(props.get("techniques") or props.get("subTechniques") or []),
                }
            )
    except Exception:  # noqa: BLE001
        return []
    return out


def _is_table_populated(
    table_name: str,
    populated_lower: set[str],
) -> bool:
    low = table_name.lower()
    if low in populated_lower:
        return True
    if low in ASIM_UNDERLYING_TABLES:
        return any(u.lower() in populated_lower for u in ASIM_UNDERLYING_TABLES[low])
    return False


def _serialize_coverage_run(row: MitreCoverageRun) -> dict[str, Any]:
    raw_matrix = list(row.matrix_json or [])
    matrix: list[dict[str, Any]] = []
    for cell in raw_matrix:
        c_copy = dict(cell)
        pop_tbls = list(c_copy.get("populated_tables") or c_copy.get("available_tables") or [])
        rec_tbls = list(c_copy.get("recommended_tables") or [])
        c_copy["available_tables"] = pop_tbls

        # Sanitize legacy cached broken_rules that only flagged KQL built-ins (_GetWatchlist, toscalar, workspace, externaldata)
        raw_broken = list(c_copy.get("broken_rules") or [])
        if raw_broken:
            real_broken: list[dict[str, Any]] = []
            rehabilitated: list[dict[str, Any]] = []
            for br in raw_broken:
                br_copy = dict(br)
                real_missing = [
                    mt
                    for mt in (br_copy.get("missing_tables") or [])
                    if str(mt).lower() not in _KQL_BUILTIN_PSEUDO_TABLES
                ]
                cleaned_refs: list[str] = []
                for rt in br_copy.get("referenced_tables") or []:
                    rt_s = str(rt)
                    if rt_s.lower() in ("_getwatchlist", "_getwatchlistalias", "getwatchlist"):
                        if "Watchlist" not in cleaned_refs:
                            cleaned_refs.append("Watchlist")
                    elif rt_s.lower() not in _KQL_BUILTIN_PSEUDO_TABLES and rt_s not in cleaned_refs:
                        cleaned_refs.append(rt_s)
                br_copy["referenced_tables"] = cleaned_refs
                br_copy["missing_tables"] = real_missing
                if real_missing:
                    real_broken.append(br_copy)
                else:
                    rehabilitated.append(br_copy)
            c_copy["broken_rules"] = real_broken
            if rehabilitated:
                cov_rules = list(c_copy.get("covering_rules") or [])
                existing_ids = {str(r.get("id") or r.get("name") or "") for r in cov_rules}
                for rh in rehabilitated:
                    rh_id = str(rh.get("id") or rh.get("name") or "")
                    if rh_id not in existing_ids:
                        cov_rules.append(rh)
                        existing_ids.add(rh_id)
                c_copy["covering_rules"] = cov_rules
                c_copy["active_rule_count"] = len(cov_rules)
                if c_copy.get("status") == "broken_rule" and not real_broken:
                    c_copy["status"] = "covered"

        if not c_copy.get("recommended_kql_hint"):
            hint_tbl = (pop_tbls or rec_tbls or ["SecurityEvent"])[0]
            tid = str(c_copy.get("technique_id") or "")
            c_copy["recommended_kql_hint"] = (
                f"{hint_tbl}\n"
                "| where TimeGenerated > ago(1h)\n"
                f"// Detection starter for MITRE ATT&CK {tid}\n"
                "| take 50"
            )
        matrix.append(c_copy)

    counts = {
        "covered": sum(1 for c in matrix if c.get("status") == "covered"),
        "broken_rule": sum(1 for c in matrix if c.get("status") == "broken_rule"),
        "untapped_telemetry": sum(1 for c in matrix if c.get("status") == "untapped_telemetry"),
        "telemetry_gap": sum(1 for c in matrix if c.get("status") == "telemetry_gap"),
    }
    broken_rules: list[dict[str, Any]] = []
    seen_broken_ids: set[str] = set()
    for cell in matrix:
        for br in cell.get("broken_rules") or []:
            rid = str(br.get("id") or br.get("name") or "")
            if rid and rid not in seen_broken_ids:
                seen_broken_ids.add(rid)
                broken_rules.append(br)

    eff_broken_count = len(broken_rules) if broken_rules or raw_matrix else int(row.broken_rules_count or 0)
    eff_untapped_count = counts["untapped_telemetry"] if raw_matrix else int(row.untapped_count or 0)
    computed_iso = _iso(row.computed_at)
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "workspace_id": row.workspace_id,
        "tactics": list(MITRE_TACTICS),
        "matrix": matrix,
        "cells": matrix,
        "summary": {
            "total_techniques": len(matrix),
            "active_rules_count": row.active_rules_count,
            "populated_tables_count": row.populated_tables_count,
            "broken_rules_count": eff_broken_count,
            "untapped_count": eff_untapped_count,
            **counts,
        },
        "active_rules_count": row.active_rules_count,
        "populated_tables_count": row.populated_tables_count,
        "covered_count": counts["covered"],
        "broken_rules_count": eff_broken_count,
        "untapped_count": eff_untapped_count,
        "telemetry_gap_count": counts["telemetry_gap"],
        "broken_rules": broken_rules,
        "computed_at": computed_iso,
        "scanned_at": computed_iso,
        "created_at": computed_iso,
    }


async def scan_mitre_coverage(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    actor_id: str = "",
) -> dict[str, Any]:
    """Cross-reference populated telemetry tables vs. enabled Sentinel Analytics Rules."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    schemas = await get_workspace_schemas(wid, db=db)
    known_tables_lower: dict[str, str] = {s["table_name"].lower(): s["table_name"] for s in schemas}
    for cat_tbl in TABLE_TO_TECHNIQUES:
        known_tables_lower.setdefault(cat_tbl.lower(), cat_tbl)

    populated_tables: dict[str, dict[str, Any]] = {}
    for s in schemas:
        tname = s["table_name"]
        if s.get("is_asim_parser"):
            continue
        gb_14d = float(s.get("total_gb_14d") or 0.0)
        if gb_14d > 0.0 or tname in ("SecurityIncident", "SecurityAlert", "Watchlist", "ThreatIntelIndicators", "Heartbeat"):
            populated_tables[tname.lower()] = s

    populated_lower = set(populated_tables.keys())
    schema_by_low = {s["table_name"].lower(): s for s in schemas}
    rules = await fetch_workspace_analytics_rules(wid, tenant_id=tenant_id)

    # Pre-tokenize all enabled rules and probe unique unverified tables AT MOST ONCE in parallel
    enabled_rule_tokens: list[tuple[dict[str, Any], str, list[str], bool]] = []
    unique_probe_candidates: dict[str, str] = {}
    for rule in rules:
        if not bool(rule.get("enabled", True)):
            continue
        q_text = str(rule.get("query") or "")
        tokenized = tokenize_rule_tables(q_text, known_tables_lower)
        if not tokenized and rule.get("tables_referenced"):
            tokenized = [str(x) for x in (rule.get("tables_referenced") or []) if str(x)]
        is_fuzzy_union = bool(re.search(r"\bunion\s+isfuzzy\s*=\s*true\b", q_text, re.IGNORECASE))
        enabled_rule_tokens.append((rule, q_text, tokenized, is_fuzzy_union))
        for tbl in tokenized:
            if not _is_table_populated(tbl, populated_lower) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tbl):
                sch_entry = schema_by_low.get(tbl.lower())
                if sch_entry and str(sch_entry.get("plan") or "Analytics") in ("Basic", "Auxiliary"):
                    continue
                unique_probe_candidates.setdefault(tbl.lower(), tbl)

    if unique_probe_candidates:
        from app.core.db import SessionLocal

        probe_sem = asyncio.Semaphore(4)

        async def _probe_table_once(tbl_name: str) -> tuple[str, bool]:
            async with probe_sem:
                async with SessionLocal() as sub_db:
                    pr = await execute_guarded_kql(
                        f"{tbl_name} | take 1",
                        workspace_id=wid,
                        timespan="P7D",
                        max_rows=1,
                        purpose=f"Coverage row probe for {tbl_name}",
                        db=sub_db,
                    )
                    return tbl_name.lower(), bool(pr.get("ok") and int(pr.get("row_count") or 0) > 0)

        for low_name, has_rows in await asyncio.gather(
            *(_probe_table_once(t) for t in unique_probe_candidates.values())
        ):
            if has_rows:
                populated_lower.add(low_name)

    enabled_rules: list[dict[str, Any]] = []
    broken_rule_ids: set[str] = set()
    healthy_rules_by_tech: dict[str, list[dict[str, Any]]] = {}
    broken_rules_by_tech: dict[str, list[dict[str, Any]]] = {}

    for rule, _q_text, tokenized, is_fuzzy_union in enabled_rule_tokens:
        enabled_rules.append(rule)
        missing_tables = [
            tbl for tbl in tokenized if not _is_table_populated(tbl, populated_lower)
        ]
        is_broken = bool(
            tokenized
            and (
                (len(missing_tables) == len(tokenized))
                or (not is_fuzzy_union and len(missing_tables) > 0)
            )
        )

        rule_summary = {
            "id": str(rule.get("id") or rule.get("name") or ""),
            "name": str(rule.get("name") or ""),
            "display_name": str(rule.get("display_name") or rule.get("name") or ""),
            "severity": str(rule.get("severity") or "Medium"),
            "referenced_tables": tokenized,
            "missing_tables": missing_tables,
        }
        if is_broken:
            broken_rule_ids.add(rule_summary["id"] or rule_summary["name"])

        tech_list = [str(t).strip().upper() for t in (rule.get("techniques") or []) if str(t).strip()]
        for tech_id in tech_list:
            if is_broken:
                broken_rules_by_tech.setdefault(tech_id, []).append(rule_summary)
            else:
                healthy_rules_by_tech.setdefault(tech_id, []).append(rule_summary)

    # Reverse map technique -> candidate tables from TABLE_TO_TECHNIQUES + catalog
    tech_to_tables: dict[str, list[str]] = {}
    for entry in MITRE_TECHNIQUE_CATALOG:
        tid = entry["technique_id"]
        tech_to_tables[tid] = list(entry["recommended_tables"])
    for tbl_name, tids in TABLE_TO_TECHNIQUES.items():
        for tid in tids:
            bucket = tech_to_tables.setdefault(tid, [])
            if tbl_name not in bucket:
                bucket.append(tbl_name)

    matrix: list[dict[str, Any]] = []
    untapped_count = 0

    for entry in MITRE_TECHNIQUE_CATALOG:
        tid = entry["technique_id"]
        candidate_tables = tech_to_tables.get(tid, [])
        ingested_for_tech = [
            tbl for tbl in candidate_tables if _is_table_populated(tbl, populated_lower)
        ]
        healthy_for_tech = healthy_rules_by_tech.get(tid, [])
        broken_for_tech = broken_rules_by_tech.get(tid, [])

        covered_table_low = {
            rt.lower()
            for hr in healthy_for_tech
            for rt in (hr.get("referenced_tables") or [])
        }
        untapped_tables = [
            tbl
            for tbl in ingested_for_tech
            if not tbl.startswith("_Im_") and tbl.lower() not in covered_table_low
        ]

        if healthy_for_tech:
            cell_status = "covered"
        elif broken_for_tech:
            cell_status = "broken_rule"
        elif ingested_for_tech:
            cell_status = "untapped_telemetry"
            untapped_count += 1
        else:
            cell_status = "telemetry_gap"

        matrix.append(
            {
                "technique_id": tid,
                "technique_name": entry["name"],
                "tactic": entry["tactic"],
                "tactic_id": entry["tactic_id"],
                "description": entry["description"],
                "status": cell_status,
                "recommended_tables": candidate_tables,
                "populated_tables": ingested_for_tech,
                "untapped_tables": untapped_tables,
                "active_rules": healthy_for_tech,
                "broken_rules": broken_for_tech,
                "rule_count": len(healthy_for_tech),
            }
        )

    # Dynamically append Enterprise, Cloud, SaaS & ICS/OT techniques (e.g. T08xx, T1558, T1003)
    # declared on live workspace rules outside the core 24-technique starter catalog.
    catalog_tids = {e["technique_id"].upper() for e in MITRE_TECHNIQUE_CATALOG}
    tactic_by_norm = {t["key"].lower(): t for t in MITRE_TACTICS}
    extra_tids = sorted(
        (set(healthy_rules_by_tech.keys()) | set(broken_rules_by_tech.keys())) - catalog_tids
    )
    for ext_tid in extra_tids:
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", ext_tid):
            continue
        h_ext = healthy_rules_by_tech.get(ext_tid, [])
        b_ext = broken_rules_by_tech.get(ext_tid, [])
        sample_rule_tactics: list[str] = []
        for r_orig in enabled_rules:
            r_techs = [str(x).strip().upper() for x in (r_orig.get("techniques") or [])]
            if ext_tid in r_techs and r_orig.get("tactics"):
                sample_rule_tactics = [str(x) for x in r_orig.get("tactics") or []]
                break
        matched_tac = next(
            (tactic_by_norm[t.replace(" ", "").lower()] for t in sample_rule_tactics if t.replace(" ", "").lower() in tactic_by_norm),
            MITRE_TACTICS[2],
        )
        ref_tbls = sorted({rt for r_item in [*h_ext, *b_ext] for rt in (r_item.get("referenced_tables") or [])})
        pop_ext = [rt for rt in ref_tbls if _is_table_populated(rt, populated_lower)]
        domain_tag = ""
        matrix.append(
            {
                "technique_id": ext_tid,
                "technique_name": _SUBTECHNIQUE_NAME_OVERRIDES.get(ext_tid, f"{domain_tag}MITRE {ext_tid}"),
                "tactic": matched_tac["name"],
                "tactic_id": matched_tac["id"],
                "description": f"Workspace {domain_tag}detection rules mapped to {ext_tid}.",
                "status": "covered" if h_ext else "broken_rule",
                "recommended_tables": ref_tbls,
                "populated_tables": pop_ext,
                "untapped_tables": [],
                "active_rules": h_ext,
                "broken_rules": b_ext,
                "rule_count": len(h_ext),
            }
        )

    run = MitreCoverageRun(
        tenant_id=tenant_id,
        workspace_id=wid,
        matrix_json=matrix,
        active_rules_count=len(enabled_rules),
        populated_tables_count=len(populated_lower),
        broken_rules_count=len(broken_rule_ids),
        untapped_count=untapped_count,
        computed_at=_now(),
    )
    db.add(run)
    if actor_id:
        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=actor_id,
                action="coverage.scan",
                target=wid,
                metadata_json={
                    "active_rules_count": len(enabled_rules),
                    "broken_rules_count": len(broken_rule_ids),
                    "untapped_count": untapped_count,
                },
            )
        )
    await db.commit()
    await db.refresh(run)
    return _serialize_coverage_run(run)


async def get_latest_coverage(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Return latest ``MitreCoverageRun`` for ``workspace_id``, scanning once if none exists."""
    from app.demo_catalog import is_demo_loaded

    ws = resolve_workspace(workspace_id)
    if ws is None and not workspace_id and not is_demo_loaded(tenant_id).get("loaded"):
        return {"run": None, "workspace_id": None}
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    row = (
        await db.execute(
            select(MitreCoverageRun)
            .where(
                MitreCoverageRun.tenant_id == tenant_id,
                MitreCoverageRun.workspace_id == wid,
            )
            .order_by(MitreCoverageRun.computed_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if row is not None:
        return _serialize_coverage_run(row)
    return await scan_mitre_coverage(db, tenant_id=tenant_id, workspace_id=wid)


# --------------------------------------------------------------------------- AI KQL Rule Studio
_SUBTECHNIQUE_NAME_OVERRIDES: dict[str, str] = {
    "T1110.001": "Password Guessing",
    "T1110.003": "Password Spraying",
    "T1110.004": "Credential Stuffing",
    "T1078.001": "Default Accounts",
    "T1078.002": "Domain Accounts",
    "T1078.003": "Local Accounts",
    "T1078.004": "Cloud Accounts",
    "T1059.001": "PowerShell",
    "T1059.003": "Windows Command Shell",
    "T1059.004": "Unix Shell",
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link",
    "T1098.001": "Additional Cloud Credentials",
    "T1555.006": "Cloud Secrets Management Stores",
    "T1562.008": "Disable or Modify Cloud Logs",
}


def _lookup_technique(technique_id: str | None, scenario: str = "") -> dict[str, Any]:
    if technique_id:
        norm = technique_id.strip().upper()
        for item in MITRE_TECHNIQUE_CATALOG:
            if item["technique_id"].upper() == norm:
                return item
        for item in MITRE_TECHNIQUE_CATALOG:
            if item["technique_id"].upper().startswith(norm):
                return item
        base_tid = norm.split(".", 1)[0]
        for item in MITRE_TECHNIQUE_CATALOG:
            if item["technique_id"].upper() == base_tid or item["technique_id"].upper().startswith(f"{base_tid}."):
                adapted = dict(item)
                adapted["technique_id"] = norm
                if norm in _SUBTECHNIQUE_NAME_OVERRIDES:
                    adapted["name"] = _SUBTECHNIQUE_NAME_OVERRIDES[norm]
                return adapted
        if re.fullmatch(r"T\d{4}(?:\.\d{3})?", norm):
            return {
                "technique_id": norm,
                "name": _SUBTECHNIQUE_NAME_OVERRIDES.get(norm, norm),
                "tactic": "Credential Access" if norm.startswith("T1110") else "Execution",
                "tactic_id": "TA0006" if norm.startswith("T1110") else "TA0002",
                "description": scenario or f"Detect adversary activity mapped to MITRE ATT&CK {norm}.",
                "recommended_tables": ["SigninLogs", "SecurityEvent", "DeviceProcessEvents", "AuditLogs"],
            }

    s_low = (scenario or "").lower()
    keyword_map = (
        (("imds", "169.254.169.254", "instance metadata"), "T1552.005"),
        (("port scan", "port probe", "vpcflow", "vpc flow", "active scan"), "T1595"),
        (("cloudtrail", "assumedrole", "sts", "cloud account"), "T1078.004"),
        (("powershell", "-enc", "encodedcommand"), "T1059.001"),
        (("stoplogging", "deletetrail", "cloud logs"), "T1562.008"),
        (("key vault", "secretget", "getsecretvalue", "secrets manager"), "T1555.006"),
        (("s3", "getobject", "listbuckets", "cloud storage"), "T1530"),
        (("spray", "brute force", "50126"), "T1110"),
        (("signin", "entra", "login", "autonomous", "impossible travel"), "T1078"),
    )
    for words, tid in keyword_map:
        if any(w in s_low for w in words):
            for item in MITRE_TECHNIQUE_CATALOG:
                if item["technique_id"] == tid:
                    return item
    return MITRE_TECHNIQUE_CATALOG[0]


def _build_entity_mappings(
    columns_available: set[str],
    ip_cols: list[str],
    user_cols: list[str],
    host_cols: list[str],
) -> list[dict[str, Any]]:
    mappings: list[dict[str, Any]] = []
    ip_pick = next((c for c in ip_cols if c in columns_available), None)
    user_pick = next((c for c in user_cols if c in columns_available), None)
    host_pick = next((c for c in host_cols if c in columns_available), None)

    if user_pick:
        mappings.append(
            {
                "entityType": "Account",
                "fieldMappings": [{"identifier": "FullName", "columnName": user_pick}],
            }
        )
    if ip_pick:
        mappings.append(
            {
                "entityType": "IP",
                "fieldMappings": [{"identifier": "Address", "columnName": ip_pick}],
            }
        )
    if host_pick:
        mappings.append(
            {
                "entityType": "Host",
                "fieldMappings": [{"identifier": "HostName", "columnName": host_pick}],
            }
        )
    return mappings


def _deterministic_rule_for_schema(
    target_schema: dict[str, Any],
    tech: dict[str, Any],
    *,
    scenario: str = "",
    rule_kind: str = "Scheduled",
    severity_override: str | None = None,
) -> dict[str, Any]:
    tname = str(target_schema.get("table_name") or "SigninLogs")
    col_names = {str(c.get("name") or "") for c in (target_schema.get("columns") or [])}
    ip_cols = [str(c) for c in (target_schema.get("ip_columns") or [])]
    user_cols = [str(c) for c in (target_schema.get("user_columns") or [])]
    host_cols = [str(c) for c in (target_schema.get("host_columns") or [])]
    tid = str(tech["technique_id"])
    tactic_key = str(tech["tactic"]).replace(" ", "")

    title = f"{tech['name']} Detection on {tname} ({tid})"
    description = (
        scenario.strip()
        or f"Schema-grounded Microsoft Sentinel detection for {tid} ({tech['name']}) over {tname}."
    )
    severity = severity_override or ("High" if tid in ("T1552.005", "T1078.004", "T1562.008", "T1110", "T1555.006") else "Medium")
    custom_details: dict[str, str] = {}

    if tname == "AWSVPCFlow":
        if tid == "T1048":
            kql = (
                "AWSVPCFlow\n"
                "| where TimeGenerated > ago(1h)\n"
                "| where Action == \"ACCEPT\" and Bytes >= 1000000 and not(ipv4_is_private(SrcIpAddr))\n"
                "| project TimeGenerated, SrcIpAddr, DstIpAddr, DstPortNumber, Bytes, InterfaceId, InstanceId"
            )
            projected = {"TimeGenerated", "SrcIpAddr", "DstIpAddr", "DstPortNumber", "Bytes", "InterfaceId", "InstanceId"}
            title = "High-Volume External Transfer Over Non-Standard VPC Port (T1048)"
            custom_details = {"DstPort": "DstPortNumber", "Interface": "InterfaceId"}
        else:
            kql = (
                "AWSVPCFlow\n"
                "| where TimeGenerated > ago(1h)\n"
                "| where Action == \"REJECT\" and not(ipv4_is_private(SrcIpAddr))\n"
                "| summarize RejectedProbes = count(), DistinctPorts = dcount(DstPortNumber), "
                "SamplePorts = make_set(DstPortNumber, 10), LastSeen = max(TimeGenerated) "
                "by SrcIpAddr, DstIpAddr, InterfaceId, InstanceId\n"
                "| where RejectedProbes >= 25 or DistinctPorts >= 10"
            )
            projected = {"SrcIpAddr", "DstIpAddr", "InterfaceId", "InstanceId", "RejectedProbes", "DistinctPorts"}
            title = "External Port-Sweep & Service Probe on AWS VPC ENI (T1595)"
            custom_details = {"DistinctPorts": "DistinctPorts", "Interface": "InterfaceId"}
    elif tname == "AWSCloudTrail":
        if tid == "T1562.008":
            kql = (
                "AWSCloudTrail\n"
                "| where TimeGenerated > ago(1h)\n"
                "| where EventName in (\"StopLogging\", \"DeleteTrail\", \"UpdateTrail\", \"PutEventSelectors\")\n"
                "| project TimeGenerated, EventName, EventSource, SourceIpAddress, UserIdentityArn, ErrorCode, AwsRegion"
            )
            projected = {"TimeGenerated", "EventName", "EventSource", "SourceIpAddress", "UserIdentityArn", "ErrorCode", "AwsRegion"}
            title = "AWS CloudTrail Logging Tampering or Trail Deletion (T1562.008)"
        else:
            kql = (
                "AWSCloudTrail\n"
                "| where TimeGenerated > ago(1h)\n"
                "| where UserIdentityType == \"AssumedRole\" and ErrorCode == \"\"\n"
                "| where EventName in (\"GetCallerIdentity\", \"GetSecretValue\", \"ListSecrets\", \"GetObject\", \"PutRolePolicy\")\n"
                "| where not(ipv4_is_private(SourceIpAddress))\n"
                "| project TimeGenerated, EventName, EventSource, SourceIpAddress, UserIdentityArn, UserAgent, AwsRegion"
            )
            projected = {"TimeGenerated", "EventName", "EventSource", "SourceIpAddress", "UserIdentityArn", "UserAgent", "AwsRegion"}
            title = f"External Replay of AWS EC2 AssumedRole Credentials ({tid})"
        custom_details = {"AwsEvent": "EventName", "RoleArn": "UserIdentityArn"}
    elif tname == "SigninLogs":
        kql = (
            "SigninLogs\n"
            "| where TimeGenerated > ago(1h)\n"
            "| where ResultType in (\"0\", \"50126\") and RiskLevelDuringSignIn in (\"medium\", \"high\")\n"
            "| project TimeGenerated, UserPrincipalName, IPAddress, ResultType, AppDisplayName, Location, ConditionalAccessStatus"
        )
        projected = {"TimeGenerated", "UserPrincipalName", "IPAddress", "ResultType", "AppDisplayName", "Location", "ConditionalAccessStatus"}
        title = f"High-Risk Entra ID Sign-In & Credential Anomaly ({tid})"
        custom_details = {"TargetApp": "AppDisplayName", "ResultCode": "ResultType"}
    elif tname == "DeviceProcessEvents":
        if tid == "T1552.005":
            kql = (
                "DeviceProcessEvents\n"
                "| where TimeGenerated > ago(1h)\n"
                "| where ProcessCommandLine has \"169.254.169.254\" and ProcessCommandLine has \"security-credentials\"\n"
                "| project TimeGenerated, DeviceName, AccountName, AccountUpn, FileName, ProcessCommandLine, InitiatingProcessFileName"
            )
            title = "Cloud IMDSv1 Credential Harvest via Process Command Line (T1552.005)"
        else:
            kql = (
                "DeviceProcessEvents\n"
                "| where TimeGenerated > ago(1h)\n"
                "| where FileName in~ (\"powershell.exe\", \"pwsh.exe\", \"sh\", \"curl\")\n"
                "| where ProcessCommandLine has_any (\"-enc\", \"Hidden\", \"Get-AzKeyVaultSecret\", \"169.254.169.254\")\n"
                "| project TimeGenerated, DeviceName, AccountName, AccountUpn, FileName, ProcessCommandLine, InitiatingProcessFileName"
            )
            title = f"Suspicious Scripting or Encoded Shell Execution ({tid})"
        projected = {"TimeGenerated", "DeviceName", "AccountName", "AccountUpn", "FileName", "ProcessCommandLine", "InitiatingProcessFileName"}
        custom_details = {"Process": "FileName", "ParentProcess": "InitiatingProcessFileName"}
    elif tname == "CommonSecurityLog":
        kql = (
            "CommonSecurityLog\n"
            "| where TimeGenerated > ago(1h)\n"
            "| where DestinationPort in (22, 445, 3389, 5985) and not(ipv4_is_private(SourceIP))\n"
            "| project TimeGenerated, Computer, DeviceVendor, DeviceAction, SourceIP, DestinationIP, DestinationPort, SentBytes, ReceivedBytes"
        )
        projected = {"TimeGenerated", "Computer", "DeviceVendor", "DeviceAction", "SourceIP", "DestinationIP", "DestinationPort"}
        title = f"External Administrative Port Access via Perimeter Firewall ({tid})"
        custom_details = {"DestPort": "DestinationPort", "Action": "DeviceAction"}
    else:
        keep_cols = [c for c in ["TimeGenerated", *user_cols[:2], *ip_cols[:2], *host_cols[:2]] if c in col_names]
        if not keep_cols:
            keep_cols = sorted(col_names)[:6]
        filter_col = ip_cols[0] if ip_cols else (user_cols[0] if user_cols else (keep_cols[-1] if keep_cols else ""))
        where_line = f"| where isnotempty({filter_col})\n" if filter_col else ""
        proj_line = f"| project {', '.join(dict.fromkeys(keep_cols))}" if keep_cols else "| take 100"
        kql = f"{tname}\n| where TimeGenerated > ago(1h)\n{where_line}{proj_line}".strip()
        projected = set(keep_cols) if keep_cols else col_names

    entity_mappings = _build_entity_mappings(projected, ip_cols, user_cols, host_cols)
    kind_norm = "NRT" if str(rule_kind).upper() == "NRT" else "Scheduled"

    return {
        "title": title,
        "display_name": title,
        "description": description,
        "severity": severity,
        "rule_kind": kind_norm,
        "kql_query": kql,
        "query": kql,
        "query_frequency": "PT5M" if kind_norm == "NRT" else "PT1H",
        "query_period": "PT5M" if kind_norm == "NRT" else "PT1H",
        "trigger_operator": "GreaterThan",
        "trigger_threshold": 0,
        "tactics": [tactic_key],
        "techniques": [tid],
        "referenced_tables": [tname],
        "entity_mappings": entity_mappings,
        "custom_details": custom_details,
        "source": "deterministic",
    }


async def generate_rule(
    db: AsyncSession,
    *,
    workspace_id: str | None = None,
    technique_id: str | None = None,
    table_name: str | None = None,
    scenario: str = "",
    rule_kind: str = "Scheduled",
    severity: str | None = None,
) -> dict[str, Any]:
    """Generate a schema-exact Sentinel KQL Analytics Rule (LLM-backed with deterministic fallback)."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    schemas = await get_workspace_schemas(wid, db=db)
    schema_by_low = {s["table_name"].lower(): s for s in schemas}

    tech = _lookup_technique(technique_id, scenario=scenario)

    chosen_schema: dict[str, Any] | None = None
    if table_name and table_name.strip().lower() in schema_by_low:
        chosen_schema = schema_by_low[table_name.strip().lower()]
    else:
        for rec_tbl in tech["recommended_tables"]:
            cand = schema_by_low.get(rec_tbl.lower())
            if cand and (float(cand.get("total_gb_14d") or 0.0) > 0 or not cand.get("is_asim_parser")):
                chosen_schema = cand
                break
        if chosen_schema is None and schemas:
            chosen_schema = next(
                (s for s in schemas if s.get("plan") == "Analytics" and not s.get("is_asim_parser")),
                schemas[0],
            )

    if chosen_schema is None:
        raise HTTPException(status_code=404, detail=f"No table schemas available for workspace '{wid}'.")

    draft = _deterministic_rule_for_schema(
        chosen_schema,
        tech,
        scenario=scenario,
        rule_kind=rule_kind,
        severity_override=severity,
    )

    if _is_llm_configured():
        try:
            provider = build_provider(get_settings())
            col_desc = ", ".join(f"{c['name']}:{c['type']}" for c in (chosen_schema.get("columns") or []))
            sys_prompt = (
                "You are a Principal Microsoft Sentinel Detection Engineer. Return ONLY valid JSON with keys: "
                "title, description, severity (High|Medium|Low), kql_query, query_frequency (ISO8601 e.g. PT1H), "
                "query_period (ISO8601 e.g. PT1H). Use ONLY exact column names from the provided table schema."
            )
            usr_prompt = (
                f"Workspace: {wid}\n"
                f"Target Table: {chosen_schema['table_name']} (columns: {col_desc})\n"
                f"MITRE Technique: {tech['technique_id']} ({tech['name']} / {tech['tactic']})\n"
                f"Scenario: {scenario or tech['description']}"
            )
            raw_text = ""
            async with asyncio.timeout(25.0):
                async for ev in provider.stream(
                    [{"role": "system", "content": sys_prompt}, {"role": "user", "content": usr_prompt}],
                    None,
                    max_tokens=2048,
                ):
                    if ev.type == "token":
                        raw_text += ev.text
            cleaned = raw_text.strip()
            if "```" in cleaned:
                m_fence = re.search(r"```(?:json)?\s*(.*?)```", cleaned, re.DOTALL)
                if m_fence:
                    cleaned = m_fence.group(1).strip()
            parsed = safe_json_parse(cleaned, default=None)
            if isinstance(parsed, dict) and parsed.get("kql_query"):
                cand_kql = str(parsed["kql_query"]).strip()
                validate_and_rewrite_kql(
                    cand_kql,
                    timespan="P7D",
                    table_schemas={s["table_name"]: s for s in schemas},
                )
                draft["title"] = str(parsed.get("title") or draft["title"])[:256]
                draft["display_name"] = draft["title"]
                draft["description"] = str(parsed.get("description") or draft["description"])
                if str(parsed.get("severity") or "") in ("High", "Medium", "Low", "Informational"):
                    draft["severity"] = str(parsed["severity"])
                draft["kql_query"] = cand_kql
                draft["query"] = cand_kql
                draft["source"] = "llm"
        except Exception:  # noqa: BLE001
            pass

    draft["rule_title"] = draft.get("title") or draft.get("display_name") or ""
    draft["mitre_tactics"] = list(draft.get("tactics") or [])
    draft["mitre_techniques"] = list(draft.get("techniques") or [])
    draft["workspace_id"] = wid
    return draft


# --------------------------------------------------------------------------- 30-Day Historical Backtester
def _strip_kql_stage_kw(stage: str, kw: str) -> str | None:
    s = stage.lstrip()
    n = len(kw)
    if len(s) > n and s[:n].lower() == kw and s[n].isspace():
        rest = s[n:].strip()
        return rest or None
    return None


def _replace_timegenerated_ago(text: str, new_window: str) -> str:
    """Linear O(n) replacement of `TimeGenerated >= ago(...)` / `TimeGenerated > ago(...)`."""
    out: list[str] = []
    low = text.lower()
    i = 0
    n = len(text)
    needle = "timegenerated"
    while i < n:
        pos = low.find(needle, i)
        if pos < 0:
            out.append(text[i:])
            break
        out.append(text[i:pos])
        j = pos + len(needle)
        while j < n and text[j].isspace():
            j += 1
        if j < n and text[j] == ">":
            j += 1
            if j < n and text[j] == "=":
                j += 1
            while j < n and text[j].isspace():
                j += 1
            if low.startswith("ago", j):
                k = j + 3
                while k < n and text[k].isspace():
                    k += 1
                if k < n and text[k] == "(":
                    close_p = text.find(")", k + 1)
                    if close_p > k + 1 and "\n" not in text[k + 1 : close_p]:
                        out.append(text[pos : k + 1])
                        out.append(new_window)
                        out.append(")")
                        i = close_p + 1
                        continue
        out.append(text[pos : pos + len(needle)])
        i = pos + len(needle)
    return "".join(out)


def prepare_backtest_candidate_kql(kql_query: str, lookback_days: int) -> tuple[str, str]:
    """Lift inner ``TimeGenerated > ago(...)`` windows, strip trailing ``take``, and preserve a day timestamp column.

    Returns ``(rewritten_candidate_kql, timestamp_column_name)``.
    """
    no_comments = strip_kql_comments(kql_query or "").strip().rstrip(";")
    if not no_comments:
        raise HTTPException(status_code=400, detail="kql_query must not be empty.")

    lifted = _replace_timegenerated_ago(no_comments, f"{lookback_days}d")
    statements = [st.strip() for st in split_top_level(lifted, ";") if st.strip()]
    prefix_stmts = statements[:-1]
    main_stmt = statements[-1]

    stages = [st.strip() for st in split_top_level(main_stmt, "|") if st.strip()]
    # Strip trailing | take N / | limit N / | order by ... so full lookback buckets are counted
    while len(stages) > 1 and re.match(r"^(?:take|limit|order\s+by|sort\s+by)\b", stages[-1], re.IGNORECASE):
        stages.pop()

    time_col = "TimeGenerated"
    new_stages: list[str] = [stages[0]]
    for st in stages[1:]:
        sum_arg = _strip_kql_stage_kw(st, "summarize")
        if sum_arg is not None:
            body = sum_arg
            # Split at top-level 'by'
            m_by = re.search(r"\bby\b", _strip_literals(body), re.IGNORECASE)
            if m_by:
                aggs_part = body[: m_by.start()].strip()
                by_part = body[m_by.end() :].strip()
                if "TimeGenerated" not in by_part and "_BacktestTime" not in by_part:
                    by_part = f"{by_part}, _BacktestTime = bin(TimeGenerated, 1d)"
                    time_col = "_BacktestTime"
                elif "TimeGenerated" in by_part:
                    # Check if TimeGenerated was aliased e.g. Day = bin(TimeGenerated, 1d)
                    for g_item in split_top_level(by_part, ","):
                        alias, expr = split_assignment(g_item)
                        if "TimeGenerated" in expr:
                            time_col = alias or "TimeGenerated"
                            break
                new_stages.append(f"summarize {aggs_part} by {by_part}")
            else:
                new_stages.append(f"summarize {body} by _BacktestTime = bin(TimeGenerated, 1d)")
                time_col = "_BacktestTime"
        else:
            new_stages.append(st)

    rebuilt_main = "\n| ".join(new_stages)
    if prefix_stmts:
        full_rebuilt = ";\n".join([*prefix_stmts, rebuilt_main])
    else:
        full_rebuilt = rebuilt_main
    return full_rebuilt, time_col


def _infer_surviving_entity_columns(
    candidate_kql: str,
    schema_map: dict[str, dict[str, Any]],
) -> list[str]:
    """Determine entity columns guaranteed to exist on the output of ``candidate_kql``."""
    ref_tables = extract_referenced_tables(candidate_kql, {k.lower() for k in schema_map})
    schema_by_low = {k.lower(): v for k, v in schema_map.items()}

    candidate_entity_cols: list[str] = []
    for tbl in ref_tables:
        sch = schema_by_low.get(tbl.lower())
        if not sch:
            continue
        for role_key in ("user_columns", "ip_columns", "host_columns"):
            for col in sch.get(role_key) or []:
                if col not in candidate_entity_cols:
                    candidate_entity_cols.append(str(col))

    statements = [st.strip() for st in split_top_level(strip_kql_comments(candidate_kql), ";") if st.strip()]
    if not statements:
        return []
    stages = [st.strip() for st in split_top_level(statements[-1], "|") if st.strip()]

    available: set[str] | None = None
    for st in stages[1:]:
        proj_arg = _strip_kql_stage_kw(st, "project")
        if proj_arg is not None:
            cols_kept: set[str] = set()
            for item in split_top_level(proj_arg, ","):
                alias, expr = split_assignment(item)
                cols_kept.add(alias or expr.strip())
            available = cols_kept
            continue
        pa_arg = _strip_kql_stage_kw(st, "project-away")
        if pa_arg is not None and available is not None:
            for item in split_top_level(pa_arg, ","):
                available.discard(item.strip())
            continue
        sum_arg2 = _strip_kql_stage_kw(st, "summarize")
        if sum_arg2 is not None:
            body = sum_arg2
            m_by = re.search(r"\bby\b", _strip_literals(body), re.IGNORECASE)
            cols_sum: set[str] = set()
            if m_by:
                by_part = body[m_by.end() :].strip()
                for item in split_top_level(by_part, ","):
                    alias, expr = split_assignment(item)
                    if alias:
                        cols_sum.add(alias)
                    elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", expr.strip()):
                        cols_sum.add(expr.strip())
            available = cols_sum

    if available is not None:
        filtered = [c for c in candidate_entity_cols if c in available]
        if filtered:
            return filtered[:4]
        fallback = [c for c in sorted(available) if c not in ("TimeGenerated", "_BacktestTime", "Day")]
        return fallback[:2]
    return candidate_entity_cols[:4]


async def backtest_rule(
    db: AsyncSession,
    workspace_id: str | None,
    rule_title: str,
    kql_query: str,
    lookback_days: int = 30,
    *,
    tenant_id: str = "default",
    created_by: str = "",
) -> dict[str, Any]:
    """Run a non-destructive historical bucketed simulation of ``kql_query`` over ``lookback_days``."""
    days = max(1, min(int(lookback_days or 30), 90))
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    schemas_list = await get_workspace_schemas(wid, db=db)
    schema_map = {s["table_name"]: s for s in schemas_list}

    # Pre-validate raw query through kql_guard so forbidden dot-commands / paid scans fail fast
    try:
        validate_and_rewrite_kql(
            kql_query,
            timespan=f"P{days}D",
            max_rows=500,
            allow_paid_scan=False,
            table_schemas=schema_map,
        )
    except KqlGuardError as gerr:
        raise HTTPException(status_code=400, detail=str(gerr)) from gerr

    rewritten_cand, time_col = prepare_backtest_candidate_kql(kql_query, days)
    entity_cols = _infer_surviving_entity_columns(rewritten_cand, schema_map)

    statements = [st.strip() for st in split_top_level(rewritten_cand, ";") if st.strip()]
    let_prefix = ";\n".join(statements[:-1])
    core_pipeline = statements[-1]

    if entity_cols:
        if len(entity_cols) == 1:
            ent_expr = f"tostring({entity_cols[0]})"
        else:
            coalesce_args = ", ".join(f"tostring({c})" for c in entity_cols)
            ent_expr = f"coalesce({coalesce_args})"
        agg_clause = f"SimulatedAlertWindows = count(), TopEntities = make_set({ent_expr}, 15)"
    else:
        agg_clause = "SimulatedAlertWindows = count()"

    wrapper_parts: list[str] = []
    if let_prefix:
        wrapper_parts.append(f"{let_prefix};")
    wrapper_parts.append(f"let CandidateRule = (\n{core_pipeline}\n);")
    wrapper_parts.append(
        "CandidateRule\n"
        f"| where {time_col} > ago({days}d)\n"
        f"| summarize {agg_clause} by Day = bin({time_col}, 1d)\n"
        "| order by Day asc"
    )
    wrapper_kql = "\n".join(wrapper_parts)

    res = await execute_guarded_kql(
        wrapper_kql,
        workspace_id=wid,
        timespan=f"P{days}D",
        max_rows=200,
        allow_paid_scan=False,
        purpose=f"Rule Studio {days}d backtest: {rule_title or 'Draft Rule'}",
        db=db,
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=str(res.get("error") or "Backtest KQL execution failed."))

    now_utc = _now()
    counts_by_day: dict[str, int] = {}
    sample_entities: list[str] = []
    seen_entities: set[str] = set()

    for row in res.get("rows") or []:
        dt_day = to_utc_datetime(row.get("Day"))
        day_str = dt_day.strftime("%Y-%m-%d") if dt_day else str(row.get("Day") or "")[:10]
        cnt = int(row.get("SimulatedAlertWindows") or 0)
        if day_str:
            counts_by_day[day_str] = counts_by_day.get(day_str, 0) + cnt
        raw_ents = row.get("TopEntities")
        if isinstance(raw_ents, list):
            for ent in raw_ents:
                s_ent = str(ent or "").strip()
                if s_ent and s_ent not in seen_entities:
                    seen_entities.add(s_ent)
                    sample_entities.append(s_ent)

    daily_buckets: list[dict[str, Any]] = []
    for offset in range(days - 1, -1, -1):
        d_key = (now_utc - timedelta(days=offset)).strftime("%Y-%m-%d")
        daily_buckets.append({"day": d_key, "count": int(counts_by_day.get(d_key, 0))})
    # Include any bucket on boundary day not yet in window
    existing_days = {b["day"] for b in daily_buckets}
    for extra_day, extra_cnt in sorted(counts_by_day.items()):
        if extra_day and extra_day not in existing_days and extra_cnt > 0:
            daily_buckets.append({"day": extra_day, "count": int(extra_cnt)})
    daily_buckets.sort(key=lambda x: x["day"])

    total_hits = sum(int(b["count"]) for b in daily_buckets)
    scanned_bytes = int(res.get("scanned_bytes") or 0)
    scanned_mb = round(scanned_bytes / (1024.0 * 1024.0), 4)
    duration_ms = int(res.get("execution_ms") or 1)

    noise_warning: str | None = None
    if total_hits > 100:
        avg_per_day = round(total_hits / float(days), 1)
        noise_warning = (
            f"High alert-fatigue risk: rule would have fired {total_hits:,} times over {days} days "
            f"(~{avg_per_day}/day). Add Watchlist or service-principal exclusions before deploying."
        )

    bt_row = RuleBacktestRun(
        tenant_id=tenant_id,
        workspace_id=wid,
        rule_title=(rule_title or "Untitled Detection Rule")[:256],
        kql_query=kql_query,
        lookback_days=days,
        daily_buckets_json=daily_buckets,
        total_simulated_hits=total_hits,
        sample_entities_json=sample_entities[:25],
        scanned_bytes=scanned_bytes,
        duration_ms=duration_ms,
        created_by=created_by,
        created_at=now_utc,
    )
    db.add(bt_row)
    if created_by:
        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor_id=created_by,
                action="coverage.rule_backtest",
                target=bt_row.rule_title,
                metadata_json={
                    "workspace_id": wid,
                    "lookback_days": days,
                    "total_simulated_hits": total_hits,
                },
            )
        )
    await db.commit()
    await db.refresh(bt_row)

    return {
        "id": bt_row.id,
        "workspace_id": wid,
        "rule_title": bt_row.rule_title,
        "kql_query": kql_query,
        "wrapper_kql": wrapper_kql,
        "lookback_days": days,
        "daily_buckets": daily_buckets,
        "total_simulated_hits": total_hits,
        "sample_entities": sample_entities[:25],
        "scanned_bytes": scanned_bytes,
        "scanned_mb": scanned_mb,
        "duration_ms": duration_ms,
        "noise_warning": noise_warning,
        "created_at": _iso(bt_row.created_at),
    }


# --------------------------------------------------------------------------- Export & SOAR Stage Deploy
def _slugify_rule_name(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (title or "sentinel-rule").lower()).strip("-")
    return f"saw-{slug[:48]}" if slug else f"saw-rule-{uuid.uuid4().hex[:8]}"


def export_rule(
    fmt: str,
    *,
    title: str,
    kql_query: str,
    description: str = "",
    severity: str = "Medium",
    query_frequency: str = "PT1H",
    query_period: str = "PT1H",
    tactics: list[str] | None = None,
    techniques: list[str] | None = None,
    entity_mappings: list[dict[str, Any]] | None = None,
    custom_details: dict[str, str] | None = None,
    rule_kind: str = "Scheduled",
) -> dict[str, Any]:
    """Export a Sentinel Analytics Rule in ``arm``, ``bicep``, or Sentinel Content Hub ``yaml`` format."""
    norm_fmt = (fmt or "").strip().lower()
    if norm_fmt not in ("arm", "bicep", "yaml"):
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported export format '{fmt}'. Supported formats: arm, bicep, yaml.",
        )

    rule_slug = _slugify_rule_name(title)
    rule_guid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"saw.sentinel.rule.{rule_slug}"))
    eff_tactics = [str(t).replace(" ", "") for t in (tactics or ["Discovery"])]
    eff_techniques = [str(t).upper() for t in (techniques or [])]
    eff_entities = list(entity_mappings or [])
    eff_custom = dict(custom_details or {})
    kind = "NRT" if str(rule_kind).upper() == "NRT" else "Scheduled"

    if norm_fmt == "arm":
        props: dict[str, Any] = {
            "displayName": title,
            "description": description or title,
            "severity": severity,
            "enabled": True,
            "query": kql_query,
            "tactics": eff_tactics,
            "techniques": eff_techniques,
            "entityMappings": eff_entities,
        }
        if eff_custom:
            props["customDetails"] = eff_custom
        if kind == "Scheduled":
            props.update(
                {
                    "queryFrequency": query_frequency or "PT1H",
                    "queryPeriod": query_period or "PT1H",
                    "triggerOperator": "GreaterThan",
                    "triggerThreshold": 0,
                    "suppressionDuration": "PT1H",
                    "suppressionEnabled": False,
                }
            )
        arm_doc = {
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "contentVersion": "1.0.0.0",
            "parameters": {
                "workspace": {
                    "type": "String",
                    "metadata": {"description": "Microsoft Sentinel Log Analytics Workspace name"},
                }
            },
            "resources": [
                {
                    "id": f"[concat(resourceId('Microsoft.OperationalInsights/workspaces/providers', parameters('workspace'), 'Microsoft.SecurityInsights'),'/alertRules/{rule_slug}')]",
                    "name": f"[concat(parameters('workspace'),'/Microsoft.SecurityInsights/{rule_slug}')]",
                    "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                    "kind": kind,
                    "apiVersion": "2024-03-01",
                    "properties": props,
                }
            ],
        }
        content = json.dumps(arm_doc, indent=2)
        return {
            "format": "arm",
            "filename": f"{rule_slug}.arm.json",
            "content_type": "application/json",
            "rule_name": rule_slug,
            "content": content,
        }

    if norm_fmt == "bicep":
        esc_title = title.replace("'", "''")
        esc_desc = (description or title).replace("'", "''")
        tactics_bicep = ", ".join(f"'{t}'" for t in eff_tactics)
        tech_bicep = ", ".join(f"'{t}'" for t in eff_techniques)
        indented_kql = "\n".join(f"    {line}" for line in kql_query.splitlines())
        sched_lines = ""
        if kind == "Scheduled":
            sched_lines = (
                f"    queryFrequency: '{query_frequency or 'PT1H'}'\n"
                f"    queryPeriod: '{query_period or 'PT1H'}'\n"
                "    triggerOperator: 'GreaterThan'\n"
                "    triggerThreshold: 0\n"
                "    suppressionDuration: 'PT1H'\n"
                "    suppressionEnabled: false\n"
            )
        bicep_text = (
            "param workspaceName string\n\n"
            "resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {\n"
            "  name: workspaceName\n"
            "}\n\n"
            f"resource sentinelRule 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {{\n"
            "  scope: workspace\n"
            f"  name: '{rule_slug}'\n"
            f"  kind: '{kind}'\n"
            "  properties: {\n"
            f"    displayName: '{esc_title}'\n"
            f"    description: '{esc_desc}'\n"
            f"    severity: '{severity}'\n"
            "    enabled: true\n"
            f"    tactics: [{tactics_bicep}]\n"
            f"    techniques: [{tech_bicep}]\n"
            f"{sched_lines}"
            "    query: '''\n"
            f"{indented_kql}\n"
            "    '''\n"
            "  }\n"
            "}\n"
        )
        return {
            "format": "bicep",
            "filename": f"{rule_slug}.bicep",
            "content_type": "text/plain",
            "rule_name": rule_slug,
            "content": bicep_text,
        }

    # Sentinel Content Hub Scheduled Rule YAML
    ref_tables = extract_referenced_tables(kql_query)
    yaml_doc: dict[str, Any] = {
        "id": rule_guid,
        "name": title,
        "description": description or title,
        "severity": severity,
        "status": "Available",
        "requiredDataConnectors": [
            {"connectorId": "MicrosoftSentinel", "dataTypes": ref_tables or ["SigninLogs"]}
        ],
        "queryFrequency": (query_frequency or "PT1H").replace("PT", "").replace("P", "").lower(),
        "queryPeriod": (query_period or "PT1H").replace("PT", "").replace("P", "").lower(),
        "triggerOperator": "gt",
        "triggerThreshold": 0,
        "tactics": eff_tactics,
        "relevantTechniques": eff_techniques,
        "query": kql_query,
        "entityMappings": eff_entities,
        "version": "1.0.0",
        "kind": kind,
    }
    if eff_custom:
        yaml_doc["customDetails"] = eff_custom
    yaml_text = yaml.safe_dump(yaml_doc, sort_keys=False, allow_unicode=True)
    return {
        "format": "yaml",
        "filename": f"{rule_slug}.yaml",
        "content_type": "application/x-yaml",
        "rule_name": rule_slug,
        "content": yaml_text,
    }


async def stage_rule_deploy(
    db: AsyncSession,
    *,
    tenant_id: str,
    requested_by: str,
    operator_email: str = "",
    workspace_id: str | None = None,
    title: str,
    kql_query: str,
    description: str = "",
    severity: str = "Medium",
    query_frequency: str = "PT1H",
    query_period: str = "PT1H",
    tactics: list[str] | None = None,
    techniques: list[str] | None = None,
    entity_mappings: list[dict[str, Any]] | None = None,
    rule_kind: str = "Scheduled",
    backtest_run_id: str | None = None,
    rationale: str = "",
) -> SoarAction:
    """Stage an approval-gated ``SoarAction(action_type='rule_deploy')`` with full ARM payload."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    schemas_list = await get_workspace_schemas(wid, db=db)
    try:
        validate_and_rewrite_kql(
            kql_query,
            timespan="P7D",
            max_rows=500,
            allow_paid_scan=False,
            table_schemas={s["table_name"]: s for s in schemas_list},
        )
    except KqlGuardError as gerr:
        raise HTTPException(status_code=400, detail=str(gerr)) from gerr

    rule_slug = _slugify_rule_name(title)
    kind = "NRT" if str(rule_kind).upper() == "NRT" else "Scheduled"
    eff_tactics = [str(t).replace(" ", "") for t in (tactics or [])]
    eff_techniques = [str(t).upper() for t in (techniques or [])]

    arm_payload: dict[str, Any] = {
        "kind": kind,
        "properties": {
            "displayName": title,
            "description": description or title,
            "severity": severity,
            "enabled": True,
            "query": kql_query,
            "tactics": eff_tactics,
            "techniques": eff_techniques,
            "entityMappings": list(entity_mappings or []),
            **(
                {
                    "queryFrequency": query_frequency or "PT1H",
                    "queryPeriod": query_period or "PT1H",
                    "triggerOperator": "GreaterThan",
                    "triggerThreshold": 0,
                }
                if kind == "Scheduled"
                else {}
            ),
        },
    }

    params = {
        "rule_id": rule_slug,
        "display_name": title,
        "description": description or title,
        "severity": severity,
        "enabled": True,
        "query": kql_query,
        "kql_query": kql_query,
        "query_frequency": query_frequency or "PT1H",
        "query_period": query_period or "PT1H",
        "tactics": eff_tactics,
        "techniques": eff_techniques,
        "entity_mappings": list(entity_mappings or []),
        "backtest_run_id": backtest_run_id,
        "arm_payload": arm_payload,
    }
    eff_rationale = rationale or f"Deploy backtested Sentinel {kind} Analytics Rule '{title}' ({rule_slug})."

    return await soar_service.propose_action(
        db,
        tenant_id=tenant_id,
        requested_by=requested_by,
        operator_email=operator_email,
        action_type="rule_deploy",
        target_id=rule_slug,
        target_type="rule",
        workspace_id=wid,
        operation="create",
        params=params,
        rationale=eff_rationale,
    )


_NRT_FORBIDDEN_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bunion\b", "NRT rules require a single primary Analytics table (cannot use `union`)."),
    (r"\bjoin\b", "NRT rules have restricted join semantics; replace table joins with `_GetWatchlist(...)` or `lookup` where supported."),
    (r"\bexternaldata\b", "NRT rules cannot invoke `externaldata` outbound fetches."),
    (r"\bworkspace\s*\(", "NRT rules cannot query cross-workspace `workspace(...)` expressions."),
    (r"\bsearch\b", "NRT rules cannot run multi-table `search` scans."),
    (r"\badx\s*\(", "NRT rules cannot query external Azure Data Explorer clusters."),
)


def evaluate_nrt_eligibility(
    rule: dict[str, Any],
    known_tables_lower: dict[str, str],
    schema_by_low: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate whether a Scheduled Analytics Rule can be upgraded to sub-minute NRT."""
    q_text = str(rule.get("query") or "").strip()
    kind = str(rule.get("kind") or "Scheduled")
    tables = tokenize_rule_tables(q_text, known_tables_lower)
    non_watchlist_tables = [t for t in tables if t.lower() != "watchlist"]
    blockers: list[str] = []

    if kind.upper() == "NRT":
        return {
            "rule_id": str(rule.get("id") or rule.get("name") or ""),
            "display_name": str(rule.get("display_name") or rule.get("name") or ""),
            "current_kind": "NRT",
            "eligible": True,
            "already_nrt": True,
            "primary_table": non_watchlist_tables[0] if non_watchlist_tables else "",
            "blockers": [],
            "latency_gain": "Already running at ~1-minute NRT cadence",
        }

    if not q_text:
        blockers.append("Rule has an empty KQL query.")
    if len(non_watchlist_tables) == 0:
        blockers.append("Could not identify a primary Analytics table.")
    elif len(non_watchlist_tables) > 1:
        blockers.append(f"References {len(non_watchlist_tables)} tables ({', '.join(non_watchlist_tables[:4])}); NRT requires 1 primary table.")
    else:
        sch = schema_by_low.get(non_watchlist_tables[0].lower())
        if sch and str(sch.get("plan") or "Analytics") != "Analytics":
            blockers.append(f"Table '{non_watchlist_tables[0]}' uses '{sch.get('plan')}' plan (NRT requires Analytics plan).")

    stripped = _strip_literals(strip_kql_comments(q_text))
    for pat, msg in _NRT_FORBIDDEN_PATTERNS:
        if re.search(pat, stripped, re.IGNORECASE):
            blockers.append(msg)

    freq = str(rule.get("query_frequency") or "PT1H")
    sev = str(rule.get("severity") or "Medium")
    tactics = [str(t) for t in (rule.get("tactics") or [])]
    high_value = sev in ("High", "Medium") or any(
        t.lower() in ("credentialaccess", "initialaccess", "privilegeescalation", "exfiltration", "impact", "commandandcontrol")
        for t in tactics
    )
    return {
        "rule_id": str(rule.get("id") or rule.get("name") or ""),
        "display_name": str(rule.get("display_name") or rule.get("name") or ""),
        "severity": sev,
        "tactics": tactics,
        "techniques": list(rule.get("techniques") or []),
        "current_kind": kind,
        "current_frequency": freq,
        "already_nrt": False,
        "eligible": len(blockers) == 0,
        "high_priority_candidate": len(blockers) == 0 and high_value,
        "primary_table": non_watchlist_tables[0] if non_watchlist_tables else "",
        "blockers": blockers,
        "query": q_text,
        "entity_mappings": list(rule.get("entity_mappings") or []),
        "latency_gain": f"{freq} -> ~60s Near-Real-Time",
    }


def convert_rule_to_nrt(
    *,
    title: str,
    kql_query: str,
    description: str = "",
    severity: str = "High",
    tactics: list[str] | None = None,
    techniques: list[str] | None = None,
    entity_mappings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Convert a Scheduled KQL detection into a Near-Real-Time (`kind: 'NRT'`) rule & ARM payload."""
    cleaned_lines: list[str] = []
    for line in (kql_query or "").splitlines():
        # Strip fixed long lookback clauses (`TimeGenerated > ago(1d)`) since NRT evaluates streaming 1-minute windows
        s_line = line.strip().lstrip("|").strip()
        low_s = s_line.lower()
        if low_s.startswith("where ") and "timegenerated" in low_s and "ago(" in low_s and " and " not in low_s and " or " not in low_s and s_line.endswith(")"):
            cleaned_lines.append("// [NRT] Streaming sub-minute evaluation window managed automatically by Sentinel NRT engine")
            continue
        low_line = line.lower()
        t_pos = low_line.find("timegenerated")
        line_rewritten = line
        if t_pos >= 0:
            close_ago = low_line.find(")", t_pos)
            if close_ago > t_pos and "ago" in low_line[t_pos:close_ago]:
                tail_after = line[close_ago + 1 :]
                tail_l = tail_after.lstrip()
                if len(tail_after) > len(tail_l) and tail_l[:4].lower() == "and" and tail_l[3:4].isspace():
                    after_and = tail_l[4:].lstrip()
                    line_rewritten = line[:t_pos] + after_and
        cleaned_lines.append(line_rewritten)
    nrt_kql = "\n".join(cleaned_lines).strip()
    nrt_title = title if title.upper().startswith("[NRT]") else f"[NRT] {title}"
    exported = export_rule(
        "arm",
        title=nrt_title,
        kql_query=nrt_kql,
        description=description or f"Sub-minute Near-Real-Time detection converted from '{title}'.",
        severity=severity,
        tactics=tactics or [],
        techniques=techniques or [],
        entity_mappings=entity_mappings or [],
        rule_kind="NRT",
    )
    return {
        "nrt_title": nrt_title,
        "original_kql": kql_query,
        "nrt_kql": nrt_kql,
        "arm_template_json": exported["content"],
        "rule_kind": "NRT",
    }


async def analyze_nrt_candidates(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Scan workspace Analytics Rules for sub-minute NRT conversion candidates (read-only)."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    schemas = await get_workspace_schemas(wid, db=db)
    known_tables_lower = {s["table_name"].lower(): s["table_name"] for s in schemas}
    schema_by_low = {s["table_name"].lower(): s for s in schemas}
    rules = await fetch_workspace_analytics_rules(wid, tenant_id=tenant_id)

    evaluated = [
        evaluate_nrt_eligibility(r, known_tables_lower, schema_by_low)
        for r in rules
        if bool(r.get("enabled", True))
    ]
    already_nrt = [e for e in evaluated if e.get("already_nrt")]
    eligible = [e for e in evaluated if e["eligible"] and not e.get("already_nrt")]
    ineligible = [e for e in evaluated if not e["eligible"]]
    eligible.sort(key=lambda x: (not x.get("high_priority_candidate"), x["display_name"]))
    return {
        "workspace_id": wid,
        "total_enabled_rules": len(evaluated),
        "existing_nrt_count": len(already_nrt),
        "eligible_nrt_candidates_count": len(eligible),
        "high_priority_candidates_count": sum(1 for e in eligible if e.get("high_priority_candidate")),
        "candidates": eligible[:60],
        "ineligible_sample": ineligible[:25],
    }


async def get_content_hub_drift_and_templates(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Read-only Content Hub solution version-drift & zero-cost ready rule templates scanner."""
    from app.core.http_pool import shared_async_client

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    schemas = await get_workspace_schemas(wid, db=db)
    known_tables_lower = {s["table_name"].lower(): s["table_name"] for s in schemas}
    populated_lower = {
        s["table_name"].lower()
        for s in schemas
        if not s.get("is_asim_parser") and float(s.get("total_gb_14d") or 0.0) > 0.0
    }

    if is_demo:
        from app.demo_sentinel_extensions import list_demo_content_hub_catalog

        cat = list_demo_content_hub_catalog()
        pkgs = cat["packages"]
        ready = cat["ready_templates"]
        return {
            "workspace_id": wid,
            "source": "demo",
            "installed_solutions_count": len(pkgs),
            "updates_available_count": sum(1 for p in pkgs if p.get("update_available")),
            "ready_to_enable_templates_count": len(ready),
            "packages": pkgs,
            "ready_templates": ready,
        }

    arm_id = workspace_arm_id(ws) if ws else ""
    token, err = (await get_workspace_arm_token(ws)) if ws else (None, "No workspace")
    packages: list[dict[str, Any]] = []
    ready_templates: list[dict[str, Any]] = []

    if arm_id and token and not err:
        si_base = f"https://management.azure.com{arm_id}/providers/Microsoft.SecurityInsights"
        try:
            async with shared_async_client(timeout=25.0, caller_httpx=httpx) as client:
                pkg_resp, tpl_resp = await asyncio.gather(
                    client.get(f"{si_base}/contentPackages?api-version=2024-03-01", headers={"Authorization": f"Bearer {token}"}),
                    client.get(f"{si_base}/alertRuleTemplates?api-version=2024-03-01", headers={"Authorization": f"Bearer {token}"}),
                )
            if pkg_resp.status_code == 200:
                for p in (pkg_resp.json() or {}).get("value") or []:
                    props = p.get("properties") or {}
                    inst_v = str(props.get("installedVersion") or props.get("version") or "").strip()
                    lat_v = str(props.get("version") or inst_v).strip()
                    cats = (props.get("categories") or {}).get("domains") or []
                    packages.append(
                        {
                            "display_name": str(props.get("displayName") or p.get("name") or ""),
                            "installed_version": inst_v,
                            "latest_version": lat_v,
                            "update_available": bool(inst_v and lat_v and inst_v != lat_v),
                            "domain": str(cats[0]) if cats else "Security",
                        }
                    )
            if tpl_resp.status_code == 200:
                for t in (tpl_resp.json() or {}).get("value") or []:
                    props = t.get("properties") or {}
                    created_cnt = int(props.get("alertRulesCreatedByTemplateCount") or 0)
                    if created_cnt > 0:
                        continue
                    q_text = str(props.get("query") or "").strip()
                    if not q_text:
                        continue
                    req_tables = [
                        tbl for tbl in tokenize_rule_tables(q_text, known_tables_lower)
                        if tbl.lower() != "watchlist"
                    ]
                    if req_tables and all(_is_table_populated(rt, populated_lower) for rt in req_tables):
                        ready_templates.append(
                            {
                                "template_id": str(t.get("name") or ""),
                                "display_name": str(props.get("displayName") or t.get("name") or ""),
                                "solution": str(props.get("productFilter") or "Content Hub"),
                                "severity": str(props.get("severity") or "Medium"),
                                "tactics": list(props.get("tactics") or []),
                                "techniques": list(props.get("techniques") or []),
                                "required_tables": req_tables,
                                "all_tables_populated": True,
                                "is_enabled_in_workspace": False,
                                "sample_kql": q_text[:1200],
                            }
                        )
        except Exception:  # noqa: BLE001
            pass

    packages.sort(key=lambda x: (not x["update_available"], x["display_name"].lower()))
    ready_templates.sort(key=lambda x: (0 if x["severity"] == "High" else 1, x["display_name"].lower()))
    return {
        "workspace_id": wid,
        "source": "live_arm",
        "installed_solutions_count": len(packages),
        "updates_available_count": sum(1 for p in packages if p.get("update_available")),
        "ready_to_enable_templates_count": len(ready_templates),
        "packages": packages[:120],
        "ready_templates": ready_templates[:60],
    }

