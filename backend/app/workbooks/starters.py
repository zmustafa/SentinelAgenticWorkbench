"""Curated KQL threat-hunting & Microsoft Sentinel starter workbooks seeded on first run.

Gives the Workbooks feature immediate SOC value: time-bounded Sentinel KQL hunts and
ingestion diagnostics with AI'fication configured for narrative summary, severity scoring,
and dashboard tiles.
"""
from __future__ import annotations

from typing import Any

STARTER_WORKBOOKS: list[dict[str, Any]] = [
    {
        "id": "wb-risky-signins-24h",
        "name": "High-risk interactive sign-ins (24h)",
        "description": "Entra ID interactive sign-ins flagged Medium or High risk in SigninLogs over the last 24 hours.",
        "runtime": "kql",
        "body": (
            "SigninLogs "
            "| where TimeGenerated >= ago(24h) "
            "| where RiskLevelDuringSignIn in~ ('medium', 'high') "
            "| summarize Hits = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), "
            "Apps = make_set(AppDisplayName, 5) by UserPrincipalName, IPAddress, RiskLevelDuringSignIn, ResultType "
            "| order by LastSeen desc"
        ),
        "params": [],
        "kind": "read",
        "tags": ["hunting", "identity", "entra", "mitre:T1078"],
        "aify": {
            "enabled": True,
            "modes": ["summary", "severity", "extract", "diff"],
            "schema": "risky user count, distinct source IPs, and whether any ResultType == 0 succeeded",
        },
        "alert": {"enabled": True, "min_severity": "warning"},
        "tile": {"enabled": True, "label": "Risky sign-ins (24h)", "format": "severity", "metric_key": "count"},
    },
    {
        "id": "wb-spn-credential-adds-7d",
        "name": "Service principal secret & certificate additions (7d)",
        "description": "Detects new client secrets, key credentials, or directory role grants in Entra AuditLogs (T1098.001).",
        "runtime": "kql",
        "body": (
            "AuditLogs "
            "| where TimeGenerated >= ago(7d) "
            "| where OperationName has_any ('Add service principal credentials', 'Update application', 'Add member to role') "
            "| project TimeGenerated, OperationName, Category, Result, UserPrincipalName, IPAddress, CorrelationId "
            "| order by TimeGenerated desc"
        ),
        "params": [],
        "kind": "read",
        "tags": ["hunting", "persistence", "entra", "mitre:T1098"],
        "aify": {
            "enabled": True,
            "modes": ["summary", "severity", "extract"],
            "schema": "count of credential or role additions, actors, and source IPs",
        },
        "alert": {"enabled": True, "min_severity": "warning"},
        "tile": {"enabled": True, "label": "App credential adds (7d)", "format": "severity", "metric_key": "count"},
    },
    {
        "id": "wb-encoded-powershell-24h",
        "name": "Obfuscated PowerShell -EncodedCommand hunt (24h)",
        "description": "Hunts DeviceProcessEvents for encoded PowerShell or cloud IMDS credential-harvesting commands (T1059.001 / T1552.005).",
        "runtime": "kql",
        "body": (
            "DeviceProcessEvents "
            "| where TimeGenerated >= ago(24h) "
            "| where FileName in~ ('powershell.exe', 'pwsh.exe', 'sh', 'curl') "
            "| where ProcessCommandLine has_any ('-enc', '-encodedcommand', 'FromBase64String', 'DownloadString', 'IEX', '169.254.169.254') "
            "| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine "
            "| take 100"
        ),
        "params": [],
        "kind": "read",
        "tags": ["hunting", "endpoint", "execution", "mitre:T1059.001"],
        "aify": {
            "enabled": True,
            "modes": ["summary", "severity", "extract"],
            "schema": "affected host count, accounts, and suspicious parent processes",
        },
        "alert": {"enabled": True, "min_severity": "error"},
        "tile": {"enabled": True, "label": "Encoded PowerShell (24h)", "format": "severity", "metric_key": "count"},
    },
    {
        "id": "wb-ioc-sweep-multitable",
        "name": "IOC sweep across network & sign-in telemetry",
        "description": "Sweep an external IPv4/domain indicator across SigninLogs, CommonSecurityLog, and DeviceNetworkEvents.",
        "runtime": "kql",
        "body": (
            "let ioc = '{{indicator}}'; "
            "union isfuzzy=true "
            "(SigninLogs | where TimeGenerated >= ago(7d) and IPAddress == ioc | project TimeGenerated, SourceTable='SigninLogs', Entity=UserPrincipalName, Remote=IPAddress, Detail=AppDisplayName), "
            "(CommonSecurityLog | where TimeGenerated >= ago(7d) and (DestinationIP == ioc or SourceIP == ioc or RequestURL has ioc) | project TimeGenerated, SourceTable='CommonSecurityLog', Entity=Computer, Remote=DestinationIP, Detail=DeviceAction), "
            "(DeviceNetworkEvents | where TimeGenerated >= ago(7d) and (RemoteIP == ioc or RemoteUrl has ioc) | project TimeGenerated, SourceTable='DeviceNetworkEvents', Entity=DeviceName, Remote=RemoteIP, Detail=InitiatingProcessFileName) "
            "| order by TimeGenerated desc | take 200"
        ),
        "params": [
            {"key": "indicator", "label": "IP or domain indicator", "type": "text", "default": "198.51.100.77", "required": True, "help": "Refanged IP or domain to sweep"}
        ],
        "kind": "read",
        "tags": ["hunting", "ioc", "network"],
        "aify": {
            "enabled": True,
            "modes": ["summary", "severity", "extract"],
            "schema": "indicator, total hits per table, affected users/hosts, and first/last seen timestamps",
        },
        "alert": {"enabled": False, "min_severity": "warning"},
        "tile": {"enabled": False, "label": "", "format": "text", "metric_key": ""},
    },
    {
        "id": "wb-aws-vpc-sweep-24h",
        "name": "AWS VPC external port sweep & exfil flows (24h)",
        "description": "Summarizes AWSVPCFlow REJECT port scans and high-volume ACCEPT sessions involving an external IP.",
        "runtime": "kql",
        "body": (
            "let ioc = '{{indicator}}'; "
            "AWSVPCFlow "
            "| where TimeGenerated >= ago(24h) "
            "| where SrcIpAddr == ioc or DstIpAddr == ioc "
            "| summarize Flows = count(), TotalBytes = sum(Bytes), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) "
            "by SrcIpAddr, DstIpAddr, DstPortNumber, Action, InstanceId "
            "| order by TotalBytes desc"
        ),
        "params": [
            {"key": "indicator", "label": "External IPv4 indicator", "type": "text", "default": "198.51.100.77", "required": True, "help": "External IP to inspect in AWSVPCFlow"}
        ],
        "kind": "read",
        "tags": ["hunting", "aws", "network", "mitre:T1595"],
        "aify": {
            "enabled": True,
            "modes": ["summary", "severity", "extract"],
            "schema": "reject probe count, accepted session bytes, and target EC2 instances",
        },
        "alert": {"enabled": True, "min_severity": "warning"},
        "tile": {"enabled": False, "label": "", "format": "text", "metric_key": ""},
    },
    {
        "id": "wb-aws-cloudtrail-iam-24h",
        "name": "AWS CloudTrail IAM privilege & trail tampering (24h)",
        "description": "Detects high-risk IAM policy attachments, secret reads, access-key creation, or CloudTrail logging disruption in AWSCloudTrail.",
        "runtime": "kql",
        "body": (
            "AWSCloudTrail "
            "| where TimeGenerated >= ago(24h) "
            "| where EventName in ('CreateAccessKey', 'AttachUserPolicy', 'AttachRolePolicy', 'PutUserPolicy', 'PutRolePolicy', 'GetSecretValue', 'StopLogging', 'DeleteTrail', 'UpdateTrail') "
            "| project TimeGenerated, EventName, UserIdentityType, UserIdentityArn, SourceIpAddress, AwsRegion, ErrorCode "
            "| order by TimeGenerated desc"
        ),
        "params": [],
        "kind": "read",
        "tags": ["hunting", "aws", "multicloud", "mitre:T1562"],
        "aify": {
            "enabled": True,
            "modes": ["summary", "severity", "extract"],
            "schema": "count of IAM/CloudTrail/secret events, actor ARNs, external source IPs, and any StopLogging/DeleteTrail events",
        },
        "alert": {"enabled": True, "min_severity": "error"},
        "tile": {"enabled": True, "label": "AWS IAM/Trail events (24h)", "format": "severity", "metric_key": "count"},
    },
    {
        "id": "wb-silent-connector-heartbeat-7d",
        "name": "Silent forwarder & connector heartbeat audit (7d)",
        "description": "Audits Heartbeat freshness across log forwarders and agents to spot flatlined or silent data connectors.",
        "runtime": "kql",
        "body": (
            "Heartbeat "
            "| where TimeGenerated >= ago(7d) "
            "| summarize LastSeen = max(TimeGenerated), Heartbeats = count() by Computer, Category, OSType "
            "| order by LastSeen asc"
        ),
        "params": [],
        "kind": "read",
        "tags": ["health", "sentinel", "connectors"],
        "aify": {
            "enabled": True,
            "modes": ["summary", "severity", "extract"],
            "schema": "forwarders ordered by oldest heartbeat and any host silent > 12 hours",
        },
        "alert": {"enabled": True, "min_severity": "warning"},
        "tile": {"enabled": True, "label": "Forwarder heartbeats (7d)", "format": "severity", "metric_key": "silent_count"},
    },
    {
        "id": "wb-top-billable-tables-14d",
        "name": "Top billable Sentinel tables & 14d GB ingestion",
        "description": "Summarizes billable Log Analytics / Sentinel ingestion volume (GB) by DataType over the last 14 days.",
        "runtime": "kql",
        "body": (
            "Usage "
            "| where TimeGenerated >= ago(14d) and IsBillable == true "
            "| summarize BillableGB = round(sum(Quantity) / 1000.0, 2), DailyAvgGB = round(sum(Quantity) / 14000.0, 2) by DataType "
            "| order by BillableGB desc "
            "| take 25"
        ),
        "params": [],
        "kind": "read",
        "tags": ["finops", "sentinel", "ingestion"],
        "aify": {
            "enabled": True,
            "modes": ["summary", "severity", "extract", "diff"],
            "schema": "total billable GB, top 3 tables by volume, and DCR/tier optimization candidates",
        },
        "alert": {"enabled": False, "min_severity": "warning"},
        "tile": {"enabled": True, "label": "14d Billable GB", "format": "number", "metric_key": "total_gb"},
    },
    {
        "id": "wb-custom-cl-zombie-audit-30d",
        "name": "Custom _CL table billable volume audit (30d)",
        "description": "Ranks custom _CL tables by 30-day billable GB in Usage to pinpoint unreferenced Zombie Table spend.",
        "runtime": "kql",
        "body": (
            "Usage "
            "| where TimeGenerated >= ago(30d) and IsBillable == true and DataType endswith '_CL' "
            "| summarize BillableGB = round(sum(Quantity) / 1000.0, 2), DailyAvgGB = round(sum(Quantity) / 30000.0, 2) by DataType "
            "| order by BillableGB desc"
        ),
        "params": [],
        "kind": "read",
        "tags": ["finops", "sentinel", "zombie-tables"],
        "aify": {
            "enabled": True,
            "modes": ["summary", "severity", "extract"],
            "schema": "custom _CL tables ranked by daily GB and Basic/Auxiliary tier candidates",
        },
        "alert": {"enabled": True, "min_severity": "warning"},
        "tile": {"enabled": False, "label": "", "format": "text", "metric_key": ""},
    },
]
