"""SAW Demo Workspace catalog (`contoso-global-sec-ws` — *Operation CloudPivot*).

Provides idempotent status/load/unload helpers AND the complete synthetic multi-cloud
telemetry dataset for Demo Workspace ``contoso-global-sec-ws`` (Customer ID
``00000000-0000-4000-8000-00000000c10d``).

Storyline — *Operation CloudPivot*:
  1. External threat actor ``198.51.100.77`` scans ``10.24.8.19`` (AWS EC2 ``i-0987fedc`` /
     ``prod-api-worker-02`` on ``eni-0abc1234``) — 1,390 REJECT probes + 30 ACCEPT TCP/8443
     sessions transferring 48.2 MB (``AWSVPCFlow``).
  2. Exploited Java service on ``prod-api-worker-02`` spawns ``curl`` to AWS IMDSv1
     ``http://169.254.169.254/latest/meta-data/iam/security-credentials/ProdWorkerRole``
     (``DeviceProcessEvents``, ``DeviceNetworkEvents``).
  3. Actor replays stolen ``ProdWorkerRole`` STS credentials from ``198.51.100.77`` in
     ``AWSCloudTrail``: ``ListBuckets``, ``GetSecretValue`` on ``prod/contoso-entra-sync``,
     and ``GetObject`` exfiltration on ``s3://contoso-customer-exports``.
  4. Using synced credentials, actor performs 18 failed sign-ins (``50126``) + 1 successful
     sign-in (``0``) + non-interactive token replay as VIP user ``alex@contoso.com`` from
     ``198.51.100.77`` (``SigninLogs``, ``AADNonInteractiveUserSignInLogs``,
     ``BehaviorAnalytics`` priority 8 with ``FirstTimeISP`` / ``FirstTimeCountry``).
  5. Actor enumerates Azure subscriptions (``AzureActivity``), pivots via ``vm-jump-01``
     PowerShell, and executes ``SecretGet`` against ``kv-contoso-nonprod`` (``AzureDiagnostics``).
  6. Companion SOC engineering artifacts:
     - Incident ``#4821`` (High, Active CloudPivot), Incident ``#4819`` (Medium, Impossible
       Travel), Incident ``#4815`` + 9 siblings closed ``FalsePositive`` (x10) + 1 ``TruePositive``
       on ``Suspicious AWS S3 Enumeration`` (nightly ``BackupRole``) for Rule Tuner.
     - ``CommonSecurityLog`` +64 GB/day noisy DNS port-53 spike on ``fw-dc-01``.
     - ``LegacyProxy_CL`` Zombie Table (42 GB/day, 0 Analytics Rules referencing it).
     - ``BasicContainerLogs_CL`` (``plan="Basic"``) for paid-scan guardrail enforcement.
     - ``Heartbeat`` showing ``CiscoASA-Branch-EU`` flatlined 19 hours ago.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.core import jsonstore

DEMO_WORKSPACE_ID = "contoso-global-sec-ws"
DEMO_WORKSPACE_NAME = "Contoso Global Security Workspace (Demo)"
DEMO_CUSTOMER_ID = "00000000-0000-4000-8000-00000000c10d"
DEMO_SUBSCRIPTION_ID = "00000000-0000-4000-8000-00000000a1b2"
DEMO_RESOURCE_GROUP = "rg-contoso-secops-demo"
DEMO_TENANT_GUID = "00000000-0000-4000-8000-000000007e9a"

ATTACKER_IP = "198.51.100.77"
SCANNER_IP = "192.0.2.250"
VICTIM_AWS_IP = "10.24.8.19"
VICTIM_HOST = "prod-api-worker-02"
VICTIM_INSTANCE_ID = "i-0987fedc"
VICTIM_ENI = "eni-0abc1234"
VICTIM_ROLE_ARN = "arn:aws:iam::123456789012:role/ProdWorkerRole"
BACKUP_ROLE_ARN = "arn:aws:iam::123456789012:role/BackupRole"
VICTIM_UPN = "alex@contoso.com"
JUMP_HOST = "vm-jump-01"
KEYVAULT_NAME = "kv-contoso-nonprod"

_STATE_PATH = Path(__file__).resolve().parents[1] / ".data" / "demo_workspace.json"

# Table metadata: plan, retention_days, avg_daily_gb, is_billable, is_asim_parser, columns, sample_dynamic_keys
DEMO_TABLE_METADATA: dict[str, dict[str, Any]] = {
    "AWSVPCFlow": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 18.5,
        "is_billable": True,
        "solution": "AWS",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("Version", "int"),
            ("AccountId", "string"),
            ("InterfaceId", "string"),
            ("InstanceId", "string"),
            ("SrcIpAddr", "string"),
            ("DstIpAddr", "string"),
            ("SrcPortNumber", "int"),
            ("DstPortNumber", "int"),
            ("Protocol", "int"),
            ("Packets", "long"),
            ("Bytes", "long"),
            ("Action", "string"),
            ("LogStatus", "string"),
            ("AwsRegion", "string"),
            ("VpcId", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "AWSCloudTrail": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 3.4,
        "is_billable": True,
        "solution": "AWS",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("EventName", "string"),
            ("EventSource", "string"),
            ("AwsRegion", "string"),
            ("SourceIpAddress", "string"),
            ("UserAgent", "string"),
            ("UserIdentityType", "string"),
            ("UserIdentityArn", "string"),
            ("UserIdentityUserName", "string"),
            ("UserIdentityAccessKeyId", "string"),
            ("SessionMfaAuthenticated", "string"),
            ("RequestParameters", "dynamic"),
            ("ResponseElements", "dynamic"),
            ("ErrorCode", "string"),
            ("ErrorMessage", "string"),
            ("RecipientAccountId", "string"),
            ("ReadOnly", "bool"),
        ],
        "sample_dynamic_keys": {
            "RequestParameters": ["secretId", "bucketName", "key", "roleName", "policyName"],
            "ResponseElements": ["credentials", "assumedRoleUser"],
        },
    },
    "AWSGuardDuty": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.25,
        "is_billable": True,
        "solution": "AWS",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("FindingId", "string"),
            ("ActivityType", "string"),
            ("Title", "string"),
            ("Description", "string"),
            ("Severity", "real"),
            ("SeverityLabel", "string"),
            ("AccountId", "string"),
            ("AwsRegion", "string"),
            ("ResourceType", "string"),
            ("InstanceId", "string"),
            ("RemoteIpAddress", "string"),
            ("LocalIpAddress", "string"),
            ("UserIdentityArn", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "SecurityAlert": {
        "plan": "Analytics",
        "retention_days": 180,
        "daily_gb": 0.15,
        "is_billable": False,
        "solution": "SecurityInsights",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("SystemAlertId", "string"),
            ("AlertName", "string"),
            ("DisplayName", "string"),
            ("AlertSeverity", "string"),
            ("Status", "string"),
            ("ProductName", "string"),
            ("VendorName", "string"),
            ("ProviderName", "string"),
            ("Description", "string"),
            ("CompromisedEntity", "string"),
            ("Tactics", "string"),
            ("Techniques", "string"),
            ("Entities", "dynamic"),
            ("ExtendedProperties", "dynamic"),
        ],
        "sample_dynamic_keys": {
            "Entities": ["Type", "Address", "Name", "HostName", "ResourceId"],
            "ExtendedProperties": ["IncidentNumber", "SourceIpAddress", "RoleArn"],
        },
    },
    "SecurityIncident": {
        "plan": "Analytics",
        "retention_days": 180,
        "daily_gb": 0.05,
        "is_billable": False,
        "solution": "SecurityInsights",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("IncidentNumber", "int"),
            ("IncidentName", "string"),
            ("Title", "string"),
            ("Description", "string"),
            ("Severity", "string"),
            ("Status", "string"),
            ("Classification", "string"),
            ("ClassificationReason", "string"),
            ("ClassificationComment", "string"),
            ("Owner", "dynamic"),
            ("AlertIds", "dynamic"),
            ("Labels", "dynamic"),
            ("FirstActivityTime", "datetime"),
            ("LastActivityTime", "datetime"),
            ("CreatedTime", "datetime"),
            ("LastModifiedTime", "datetime"),
            ("ClosedTime", "datetime"),
            ("AdditionalData", "dynamic"),
        ],
        "sample_dynamic_keys": {
            "Owner": ["userPrincipalName", "assignedTo"],
            "AdditionalData": ["alertsCount", "tactics", "techniques", "alertProductNames"],
        },
    },
    "SigninLogs": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 4.2,
        "is_billable": True,
        "solution": "AzureActiveDirectory",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("UserPrincipalName", "string"),
            ("UserDisplayName", "string"),
            ("UserId", "string"),
            ("IPAddress", "string"),
            ("ResultType", "string"),
            ("ResultDescription", "string"),
            ("AppDisplayName", "string"),
            ("ClientAppUsed", "string"),
            ("ConditionalAccessStatus", "string"),
            ("RiskLevelDuringSignIn", "string"),
            ("Location", "string"),
            ("LocationDetails", "dynamic"),
            ("MfaDetail", "dynamic"),
            ("UserAgent", "string"),
            ("CorrelationId", "string"),
        ],
        "sample_dynamic_keys": {
            "LocationDetails": ["countryOrRegion", "city", "state"],
            "MfaDetail": ["authMethod", "authDetail"],
        },
    },
    "AADNonInteractiveUserSignInLogs": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 6.8,
        "is_billable": True,
        "solution": "AzureActiveDirectory",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("UserPrincipalName", "string"),
            ("IPAddress", "string"),
            ("ResultType", "string"),
            ("AppDisplayName", "string"),
            ("ResourceDisplayName", "string"),
            ("ClientAppUsed", "string"),
            ("ConditionalAccessStatus", "string"),
            ("Location", "string"),
            ("UserAgent", "string"),
            ("CorrelationId", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "AuditLogs": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 1.1,
        "is_billable": True,
        "solution": "AzureActiveDirectory",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("OperationName", "string"),
            ("Category", "string"),
            ("Result", "string"),
            ("UserPrincipalName", "string"),
            ("IPAddress", "string"),
            ("InitiatedBy", "dynamic"),
            ("TargetResources", "dynamic"),
            ("CorrelationId", "string"),
        ],
        "sample_dynamic_keys": {
            "InitiatedBy": ["user", "app"],
            "TargetResources": ["displayName", "type", "id"],
        },
    },
    "BehaviorAnalytics": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.8,
        "is_billable": True,
        "solution": "SecurityInsights",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("UserPrincipalName", "string"),
            ("UserName", "string"),
            ("SourceIPAddress", "string"),
            ("SourceIPLocation", "string"),
            ("ActionType", "string"),
            ("ActivityType", "string"),
            ("InvestigationPriority", "int"),
            ("ActivityInsights", "dynamic"),
            ("UsersInsights", "dynamic"),
            ("DevicesInsights", "dynamic"),
        ],
        "sample_dynamic_keys": {
            "ActivityInsights": ["FirstTimeISP", "FirstTimeCountry", "UncommonAppForUser"],
            "UsersInsights": ["IsVIPUser", "BlastRadius"],
        },
    },
    "AzureActivity": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 1.6,
        "is_billable": False,
        "solution": "AzureActivity",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("OperationNameValue", "string"),
            ("CategoryValue", "string"),
            ("ActivityStatusValue", "string"),
            ("Caller", "string"),
            ("CallerIpAddress", "string"),
            ("SubscriptionId", "string"),
            ("ResourceGroup", "string"),
            ("ResourceProviderValue", "string"),
            ("ResourceId", "string"),
            ("Properties", "dynamic"),
        ],
        "sample_dynamic_keys": {"Properties": ["statusCode", "entity", "message"]},
    },
    "AzureDiagnostics": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 5.1,
        "is_billable": True,
        "solution": "LogManagement",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("ResourceProvider", "string"),
            ("ResourceType", "string"),
            ("Resource", "string"),
            ("ResourceGroup", "string"),
            ("Category", "string"),
            ("OperationName", "string"),
            ("ResultType", "string"),
            ("CallerIPAddress", "string"),
            ("identity_claim_upn_s", "string"),
            ("id_s", "string"),
            ("httpStatusCode_d", "int"),
            ("ResourceId", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "DeviceProcessEvents": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 12.0,
        "is_billable": True,
        "solution": "MicrosoftDefenderForEndpoint",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("DeviceId", "string"),
            ("DeviceName", "string"),
            ("AccountName", "string"),
            ("AccountUpn", "string"),
            ("ActionType", "string"),
            ("FileName", "string"),
            ("FolderPath", "string"),
            ("ProcessCommandLine", "string"),
            ("SHA256", "string"),
            ("InitiatingProcessFileName", "string"),
            ("InitiatingProcessCommandLine", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "DeviceNetworkEvents": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 14.0,
        "is_billable": True,
        "solution": "MicrosoftDefenderForEndpoint",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("DeviceId", "string"),
            ("DeviceName", "string"),
            ("ActionType", "string"),
            ("RemoteIP", "string"),
            ("RemotePort", "int"),
            ("RemoteUrl", "string"),
            ("LocalIP", "string"),
            ("LocalPort", "int"),
            ("Protocol", "string"),
            ("InitiatingProcessFileName", "string"),
            ("InitiatingProcessAccountName", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "CommonSecurityLog": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 32.2,
        "is_billable": True,
        "solution": "SecurityInsights",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("DeviceVendor", "string"),
            ("DeviceProduct", "string"),
            ("Computer", "string"),
            ("Activity", "string"),
            ("DeviceAction", "string"),
            ("SourceIP", "string"),
            ("SourcePort", "int"),
            ("DestinationIP", "string"),
            ("DestinationPort", "int"),
            ("Protocol", "string"),
            ("SentBytes", "long"),
            ("ReceivedBytes", "long"),
            ("RequestURL", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "LegacyProxy_CL": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 42.0,
        "is_billable": True,
        "solution": "CustomLogs",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("ClientIP_s", "string"),
            ("Url_s", "string"),
            ("HttpStatus_d", "int"),
            ("BytesSent_d", "long"),
            ("ProxyNode_s", "string"),
            ("UserAgent_s", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "BasicContainerLogs_CL": {
        "plan": "Basic",
        "retention_days": 30,
        "daily_gb": 85.0,
        "is_billable": True,
        "solution": "ContainerInsights",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("PodName_s", "string"),
            ("Namespace_s", "string"),
            ("Container_s", "string"),
            ("LogEntry_s", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "ThreatIntelIndicators": {
        "plan": "Analytics",
        "retention_days": 180,
        "daily_gb": 0.05,
        "is_billable": False,
        "solution": "SecurityInsights",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("IndicatorId", "string"),
            ("ObservableKey", "string"),
            ("ObservableValue", "string"),
            ("NetworkIP", "string"),
            ("DomainName", "string"),
            ("Url", "string"),
            ("FileHashValue", "string"),
            ("IsActive", "bool"),
            ("ConfidenceScore", "int"),
            ("ThreatType", "string"),
            ("TlpLevel", "string"),
            ("Description", "string"),
            ("SourceSystem", "string"),
            ("ExpirationDateTime", "datetime"),
            ("Tags", "dynamic"),
        ],
        "sample_dynamic_keys": {},
    },
    "Watchlist": {
        "plan": "Analytics",
        "retention_days": 365,
        "daily_gb": 0.01,
        "is_billable": False,
        "solution": "SecurityInsights",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("WatchlistAlias", "string"),
            ("WatchlistName", "string"),
            ("SearchKey", "string"),
            ("WatchlistItem", "dynamic"),
            ("IsDeleted", "bool"),
        ],
        "sample_dynamic_keys": {
            "WatchlistItem": [
                "UserPrincipalName",
                "IPAddress",
                "HostName",
                "CloudResourceId",
                "Department",
                "Criticality",
                "Authorized",
            ]
        },
    },
    "Usage": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.02,
        "is_billable": False,
        "solution": "LogManagement",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("DataType", "string"),
            ("Solution", "string"),
            ("Quantity", "real"),
            ("QuantityUnit", "string"),
            ("IsBillable", "bool"),
        ],
        "sample_dynamic_keys": {},
    },
    "Heartbeat": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.08,
        "is_billable": False,
        "solution": "LogManagement",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("Computer", "string"),
            ("ComputerIP", "string"),
            ("OSType", "string"),
            ("Category", "string"),
            ("Version", "string"),
            ("SourceComputerId", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "_Im_NetworkSession": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.0,
        "is_billable": False,
        "is_asim_parser": True,
        "solution": "ASIM",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("EventVendor", "string"),
            ("EventProduct", "string"),
            ("SrcIpAddr", "string"),
            ("DstIpAddr", "string"),
            ("DstPortNumber", "int"),
            ("NetworkProtocol", "string"),
            ("EventResult", "string"),
            ("DstBytes", "long"),
            ("DvcHostname", "string"),
            ("Type", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "_Im_Authentication": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.0,
        "is_billable": False,
        "is_asim_parser": True,
        "solution": "ASIM",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("EventVendor", "string"),
            ("EventProduct", "string"),
            ("TargetUsername", "string"),
            ("UserPrincipalName", "string"),
            ("SrcIpAddr", "string"),
            ("EventResult", "string"),
            ("EventResultDetails", "string"),
            ("TargetAppName", "string"),
            ("Type", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "_Im_ProcessEvent": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.0,
        "is_billable": False,
        "is_asim_parser": True,
        "solution": "ASIM",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("EventVendor", "string"),
            ("EventProduct", "string"),
            ("DvcHostname", "string"),
            ("ActorUsername", "string"),
            ("TargetProcessName", "string"),
            ("TargetProcessCommandLine", "string"),
            ("ActingProcessName", "string"),
            ("TargetProcessSHA256", "string"),
            ("Type", "string"),
        ],
        "sample_dynamic_keys": {},
    },
}

_DATASET_CACHE: tuple[float, dict[str, list[dict[str, Any]]]] | None = None
_CACHE_TTL_S = 30.0


def all_demo_ids() -> list[str]:
    return [DEMO_WORKSPACE_ID]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def build_demo_dataset(now: datetime | None = None) -> dict[str, list[dict[str, Any]]]:
    """Generate the cohesive *Operation CloudPivot* multi-cloud dataset relative to ``now``."""
    global _DATASET_CACHE
    if now is None:
        mono = time.monotonic()
        if _DATASET_CACHE is not None and (mono - _DATASET_CACHE[0]) < _CACHE_TTL_S:
            return _DATASET_CACHE[1]
        ref = datetime.now(timezone.utc).replace(microsecond=0)
    else:
        ref = now.astimezone(timezone.utc).replace(microsecond=0)

    def ago(*, days: int = 0, hours: int = 0, minutes: int = 0, seconds: int = 0) -> str:
        return _iso(ref - timedelta(days=days, hours=hours, minutes=minutes, seconds=seconds))

    # ------------------------------------------------------------------ 1. AWSVPCFlow
    # 1,390 REJECT port-scan probes + 30 ACCEPT sessions on TCP 8443 transferring 48.2 MB
    # (50,541,363 bytes = 48.2 * 1024 * 1024) on eni-0abc1234 + 90 normal VPC flows.
    scanned_ports = [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 1433,
        1521, 2375, 3306, 3389, 5432, 5601, 6379, 7001, 8000, 8080, 8443,
        8888, 9000, 9090, 9200, 27017,
    ]
    vpc_rows: list[dict[str, Any]] = []
    for idx in range(1390):
        dport = scanned_ports[idx % len(scanned_ports)]
        if dport == 8443:
            dport = 8081
        vpc_rows.append({
            "TimeGenerated": ago(hours=3, minutes=35, seconds=-(idx % 900)),
            "Version": 2,
            "AccountId": "123456789012",
            "InterfaceId": VICTIM_ENI,
            "InstanceId": VICTIM_INSTANCE_ID,
            "SrcIpAddr": ATTACKER_IP,
            "DstIpAddr": VICTIM_AWS_IP,
            "SrcPortNumber": 40000 + (idx % 20000),
            "DstPortNumber": dport,
            "Protocol": 6,
            "Packets": 1,
            "Bytes": 60,
            "Action": "REJECT",
            "LogStatus": "OK",
            "AwsRegion": "us-east-1",
            "VpcId": "vpc-0contoso01",
        })

    # 30 ACCEPT sessions totaling exactly 50,541,363 bytes (48.2 MiB)
    per_flow_bytes = 1684712
    remainder_bytes = 50541363 - (per_flow_bytes * 29)
    for idx in range(30):
        vpc_rows.append({
            "TimeGenerated": ago(hours=3, minutes=15 - (idx // 2), seconds=-(idx * 7)),
            "Version": 2,
            "AccountId": "123456789012",
            "InterfaceId": VICTIM_ENI,
            "InstanceId": VICTIM_INSTANCE_ID,
            "SrcIpAddr": ATTACKER_IP,
            "DstIpAddr": VICTIM_AWS_IP,
            "SrcPortNumber": 51200 + idx,
            "DstPortNumber": 8443,
            "Protocol": 6,
            "Packets": 1180,
            "Bytes": remainder_bytes if idx == 29 else per_flow_bytes,
            "Action": "ACCEPT",
            "LogStatus": "OK",
            "AwsRegion": "us-east-1",
            "VpcId": "vpc-0contoso01",
        })

    # Authorized Qualys scanner + normal internal service traffic (90 rows)
    for idx in range(30):
        vpc_rows.append({
            "TimeGenerated": ago(hours=6, minutes=idx),
            "Version": 2,
            "AccountId": "123456789012",
            "InterfaceId": VICTIM_ENI,
            "InstanceId": VICTIM_INSTANCE_ID,
            "SrcIpAddr": SCANNER_IP,
            "DstIpAddr": VICTIM_AWS_IP,
            "SrcPortNumber": 38100 + idx,
            "DstPortNumber": 443 if idx % 2 == 0 else 8443,
            "Protocol": 6,
            "Packets": 6,
            "Bytes": 480,
            "Action": "ACCEPT" if idx % 3 == 0 else "REJECT",
            "LogStatus": "OK",
            "AwsRegion": "us-east-1",
            "VpcId": "vpc-0contoso01",
        })
    for idx in range(60):
        vpc_rows.append({
            "TimeGenerated": ago(hours=(idx % 12) + 1, minutes=(idx * 3) % 55),
            "Version": 2,
            "AccountId": "123456789012",
            "InterfaceId": VICTIM_ENI if idx % 2 == 0 else "eni-0db99887",
            "InstanceId": VICTIM_INSTANCE_ID if idx % 2 == 0 else "i-0db54321",
            "SrcIpAddr": "10.24.1.10" if idx % 2 == 0 else VICTIM_AWS_IP,
            "DstIpAddr": VICTIM_AWS_IP if idx % 2 == 0 else "10.24.12.50",
            "SrcPortNumber": 49000 + idx,
            "DstPortNumber": 8443 if idx % 2 == 0 else 5432,
            "Protocol": 6,
            "Packets": 42,
            "Bytes": 18400,
            "Action": "ACCEPT",
            "LogStatus": "OK",
            "AwsRegion": "us-east-1",
            "VpcId": "vpc-0contoso01",
        })

    # ------------------------------------------------------------------ 2. AWSCloudTrail
    cloudtrail_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=2, minutes=58),
            "EventName": "GetCallerIdentity",
            "EventSource": "sts.amazonaws.com",
            "AwsRegion": "us-east-1",
            "SourceIpAddress": ATTACKER_IP,
            "UserAgent": "aws-cli/2.17.4 Python/3.12.4 Linux/x86_64",
            "UserIdentityType": "AssumedRole",
            "UserIdentityArn": VICTIM_ROLE_ARN,
            "UserIdentityUserName": "ProdWorkerRole",
            "UserIdentityAccessKeyId": "ASIAXYZPRODWORKER01",
            "SessionMfaAuthenticated": "false",
            "RequestParameters": {},
            "ResponseElements": {"account": "123456789012", "arn": f"arn:aws:sts::123456789012:assumed-role/ProdWorkerRole/{VICTIM_INSTANCE_ID}"},
            "ErrorCode": "",
            "ErrorMessage": "",
            "RecipientAccountId": "123456789012",
            "ReadOnly": True,
        },
        {
            "TimeGenerated": ago(hours=2, minutes=56),
            "EventName": "ListBuckets",
            "EventSource": "s3.amazonaws.com",
            "AwsRegion": "us-east-1",
            "SourceIpAddress": ATTACKER_IP,
            "UserAgent": "aws-cli/2.17.4 Python/3.12.4 Linux/x86_64",
            "UserIdentityType": "AssumedRole",
            "UserIdentityArn": VICTIM_ROLE_ARN,
            "UserIdentityUserName": "ProdWorkerRole",
            "UserIdentityAccessKeyId": "ASIAXYZPRODWORKER01",
            "SessionMfaAuthenticated": "false",
            "RequestParameters": {},
            "ResponseElements": {"buckets": ["contoso-customer-exports", "contoso-backups-archive", "contoso-app-assets"]},
            "ErrorCode": "",
            "ErrorMessage": "",
            "RecipientAccountId": "123456789012",
            "ReadOnly": True,
        },
        {
            "TimeGenerated": ago(hours=2, minutes=54),
            "EventName": "ListSecrets",
            "EventSource": "secretsmanager.amazonaws.com",
            "AwsRegion": "us-east-1",
            "SourceIpAddress": ATTACKER_IP,
            "UserAgent": "aws-cli/2.17.4 Python/3.12.4 Linux/x86_64",
            "UserIdentityType": "AssumedRole",
            "UserIdentityArn": VICTIM_ROLE_ARN,
            "UserIdentityUserName": "ProdWorkerRole",
            "UserIdentityAccessKeyId": "ASIAXYZPRODWORKER01",
            "SessionMfaAuthenticated": "false",
            "RequestParameters": {"maxResults": 50},
            "ResponseElements": {},
            "ErrorCode": "",
            "ErrorMessage": "",
            "RecipientAccountId": "123456789012",
            "ReadOnly": True,
        },
        {
            "TimeGenerated": ago(hours=2, minutes=52),
            "EventName": "GetSecretValue",
            "EventSource": "secretsmanager.amazonaws.com",
            "AwsRegion": "us-east-1",
            "SourceIpAddress": ATTACKER_IP,
            "UserAgent": "aws-cli/2.17.4 Python/3.12.4 Linux/x86_64",
            "UserIdentityType": "AssumedRole",
            "UserIdentityArn": VICTIM_ROLE_ARN,
            "UserIdentityUserName": "ProdWorkerRole",
            "UserIdentityAccessKeyId": "ASIAXYZPRODWORKER01",
            "SessionMfaAuthenticated": "false",
            "RequestParameters": {"secretId": "prod/contoso-entra-sync"},
            "ResponseElements": {"name": "prod/contoso-entra-sync", "versionStage": "AWSCURRENT"},
            "ErrorCode": "",
            "ErrorMessage": "",
            "RecipientAccountId": "123456789012",
            "ReadOnly": True,
        },
        {
            "TimeGenerated": ago(hours=2, minutes=50),
            "EventName": "PutRolePolicy",
            "EventSource": "iam.amazonaws.com",
            "AwsRegion": "us-east-1",
            "SourceIpAddress": ATTACKER_IP,
            "UserAgent": "aws-cli/2.17.4 Python/3.12.4 Linux/x86_64",
            "UserIdentityType": "AssumedRole",
            "UserIdentityArn": VICTIM_ROLE_ARN,
            "UserIdentityUserName": "ProdWorkerRole",
            "UserIdentityAccessKeyId": "ASIAXYZPRODWORKER01",
            "SessionMfaAuthenticated": "false",
            "RequestParameters": {"roleName": "ProdWorkerRole", "policyName": "AdminEscalate"},
            "ResponseElements": {},
            "ErrorCode": "AccessDenied",
            "ErrorMessage": "User is not authorized to perform: iam:PutRolePolicy",
            "RecipientAccountId": "123456789012",
            "ReadOnly": False,
        },
    ]
    # 12 S3 GetObject calls on s3://contoso-customer-exports from 198.51.100.77
    for shard in range(1, 13):
        cloudtrail_rows.append({
            "TimeGenerated": ago(hours=2, minutes=48 - shard),
            "EventName": "GetObject",
            "EventSource": "s3.amazonaws.com",
            "AwsRegion": "us-east-1",
            "SourceIpAddress": ATTACKER_IP,
            "UserAgent": "aws-cli/2.17.4 Python/3.12.4 Linux/x86_64",
            "UserIdentityType": "AssumedRole",
            "UserIdentityArn": VICTIM_ROLE_ARN,
            "UserIdentityUserName": "ProdWorkerRole",
            "UserIdentityAccessKeyId": "ASIAXYZPRODWORKER01",
            "SessionMfaAuthenticated": "false",
            "RequestParameters": {
                "bucketName": "contoso-customer-exports",
                "bucketUri": "s3://contoso-customer-exports",
                "key": f"exports/customer-records-part-{shard:02d}.parquet",
            },
            "ResponseElements": {},
            "ErrorCode": "",
            "ErrorMessage": "",
            "RecipientAccountId": "123456789012",
            "ReadOnly": True,
        })
    # Nightly BackupRole S3 enumeration & backup calls (30 rows over 10 days -> Rule Tuner FPs)
    for day in range(1, 11):
        for step_idx, ev_name in enumerate(("ListBuckets", "GetBucketLocation", "GetObject")):
            cloudtrail_rows.append({
                "TimeGenerated": ago(days=day, hours=2, minutes=step_idx * 2),
                "EventName": ev_name,
                "EventSource": "s3.amazonaws.com",
                "AwsRegion": "us-east-1",
                "SourceIpAddress": "10.24.99.15",
                "UserAgent": "aws-sdk-go/1.51.0 NightlyBackupRunner/3.2",
                "UserIdentityType": "AssumedRole",
                "UserIdentityArn": BACKUP_ROLE_ARN,
                "UserIdentityUserName": "BackupRole",
                "UserIdentityAccessKeyId": "ASIABACKUPNIGHTLY001",
                "SessionMfaAuthenticated": "false",
                "RequestParameters": {
                    "bucketName": "contoso-backups-archive",
                    "key": f"nightly/db-dump-d{day:02d}.bak.gz",
                },
                "ResponseElements": {},
                "ErrorCode": "",
                "ErrorMessage": "",
                "RecipientAccountId": "123456789012",
                "ReadOnly": True,
            })
    # Legitimate baseline ProdWorkerRole & TerraformDeployRole calls (18 rows)
    for idx in range(18):
        cloudtrail_rows.append({
            "TimeGenerated": ago(hours=(idx * 3) + 4, minutes=12),
            "EventName": "GetSecretValue" if idx % 3 == 0 else "DescribeInstances",
            "EventSource": "secretsmanager.amazonaws.com" if idx % 3 == 0 else "ec2.amazonaws.com",
            "AwsRegion": "us-east-1",
            "SourceIpAddress": VICTIM_AWS_IP if idx % 2 == 0 else "52.94.133.10",
            "UserAgent": "aws-sdk-java/2.25.10 Linux/6.1",
            "UserIdentityType": "AssumedRole",
            "UserIdentityArn": VICTIM_ROLE_ARN if idx % 2 == 0 else "arn:aws:iam::123456789012:role/TerraformDeployRole",
            "UserIdentityUserName": "ProdWorkerRole" if idx % 2 == 0 else "TerraformDeployRole",
            "UserIdentityAccessKeyId": "ASIAINTERNALWORKER99",
            "SessionMfaAuthenticated": "true",
            "RequestParameters": {"secretId": "prod/rds-app-credentials"} if idx % 3 == 0 else {},
            "ResponseElements": {},
            "ErrorCode": "",
            "ErrorMessage": "",
            "RecipientAccountId": "123456789012",
            "ReadOnly": True,
        })

    # ------------------------------------------------------------------ 3. AWSGuardDuty, SecurityAlert, SecurityIncident
    guardduty_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=3, minutes=20),
            "FindingId": "gd-finding-4821-01",
            "ActivityType": "Recon:EC2/PortProbeUnprotectedPort",
            "Title": f"Unprotected port 8443 on {VICTIM_INSTANCE_ID} is being probed by {ATTACKER_IP}.",
            "Description": f"EC2 instance {VICTIM_INSTANCE_ID} ({VICTIM_HOST}) received 1,390 probe attempts and 30 connections from {ATTACKER_IP}.",
            "Severity": 2.3,
            "SeverityLabel": "Low",
            "AccountId": "123456789012",
            "AwsRegion": "us-east-1",
            "ResourceType": "Instance",
            "InstanceId": VICTIM_INSTANCE_ID,
            "RemoteIpAddress": ATTACKER_IP,
            "LocalIpAddress": VICTIM_AWS_IP,
            "UserIdentityArn": "",
        },
        {
            "TimeGenerated": ago(hours=2, minutes=55),
            "FindingId": "gd-finding-4821-02",
            "ActivityType": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
            "Title": f"Credentials for EC2 role ProdWorkerRole ({VICTIM_INSTANCE_ID}) used from external IP {ATTACKER_IP}.",
            "Description": f"Temporary STS credentials minted for {VICTIM_INSTANCE_ID} were invoked outside AWS from {ATTACKER_IP}.",
            "Severity": 8.5,
            "SeverityLabel": "High",
            "AccountId": "123456789012",
            "AwsRegion": "us-east-1",
            "ResourceType": "AccessKey",
            "InstanceId": VICTIM_INSTANCE_ID,
            "RemoteIpAddress": ATTACKER_IP,
            "LocalIpAddress": VICTIM_AWS_IP,
            "UserIdentityArn": VICTIM_ROLE_ARN,
        },
        {
            "TimeGenerated": ago(hours=2, minutes=40),
            "FindingId": "gd-finding-4821-03",
            "ActivityType": "Exfiltration:S3/ObjectRead.Unusual",
            "Title": f"Unusual S3 GetObject volume on contoso-customer-exports by ProdWorkerRole from {ATTACKER_IP}.",
            "Description": "Role ProdWorkerRole downloaded 12 parquet shards from s3://contoso-customer-exports from an anomalous external IP.",
            "Severity": 7.4,
            "SeverityLabel": "High",
            "AccountId": "123456789012",
            "AwsRegion": "us-east-1",
            "ResourceType": "S3Bucket",
            "InstanceId": VICTIM_INSTANCE_ID,
            "RemoteIpAddress": ATTACKER_IP,
            "LocalIpAddress": VICTIM_AWS_IP,
            "UserIdentityArn": VICTIM_ROLE_ARN,
        },
    ]
    for day in range(1, 11):
        guardduty_rows.append({
            "TimeGenerated": ago(days=day, hours=2, minutes=5),
            "FindingId": f"gd-finding-backup-{day:02d}",
            "ActivityType": "Discovery:S3/BucketEnumeration",
            "Title": "S3 bucket enumeration observed from BackupRole.",
            "Description": "Nightly backup job enumerated buckets in account 123456789012.",
            "Severity": 2.0,
            "SeverityLabel": "Low",
            "AccountId": "123456789012",
            "AwsRegion": "us-east-1",
            "ResourceType": "S3Bucket",
            "InstanceId": "i-0backup001",
            "RemoteIpAddress": "10.24.99.15",
            "LocalIpAddress": "10.24.99.15",
            "UserIdentityArn": BACKUP_ROLE_ARN,
        })

    cloudpivot_alerts: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=3, minutes=18),
            "SystemAlertId": "alert-cp-01",
            "AlertName": "Recon:EC2/PortProbeUnprotectedPort",
            "DisplayName": f"AWS GuardDuty: PortProbeUnprotectedPort on {VICTIM_HOST} ({VICTIM_AWS_IP})",
            "AlertSeverity": "Low",
            "Status": "New",
            "ProductName": "AWS GuardDuty",
            "VendorName": "Amazon Web Services",
            "ProviderName": "AWSGuardDuty",
            "Description": f"External IP {ATTACKER_IP} probed 1,390 ports and established 30 sessions on TCP/8443 to {VICTIM_AWS_IP} ({VICTIM_ENI}).",
            "CompromisedEntity": VICTIM_HOST,
            "Tactics": "Reconnaissance, InitialAccess",
            "Techniques": "T1595, T1190",
            "Entities": [
                {"Type": "ip", "Address": ATTACKER_IP},
                {"Type": "ip", "Address": VICTIM_AWS_IP},
                {"Type": "host", "HostName": VICTIM_HOST},
                {"Type": "cloudresource", "ResourceId": VICTIM_INSTANCE_ID},
            ],
            "ExtendedProperties": {"IncidentNumber": 4821, "SourceIpAddress": ATTACKER_IP, "InterfaceId": VICTIM_ENI},
        },
        {
            "TimeGenerated": ago(hours=3, minutes=2),
            "SystemAlertId": "alert-cp-02",
            "AlertName": "EC2 IMDSv1 Credential Harvest via cURL",
            "DisplayName": f"Suspicious IMDSv1 Role Token Fetch on {VICTIM_HOST}",
            "AlertSeverity": "High",
            "Status": "New",
            "ProductName": "Microsoft Defender for Endpoint",
            "VendorName": "Microsoft",
            "ProviderName": "MDATP",
            "Description": f"Java worker on {VICTIM_HOST} spawned curl targeting 169.254.169.254 IAM security-credentials for ProdWorkerRole.",
            "CompromisedEntity": VICTIM_HOST,
            "Tactics": "CredentialAccess",
            "Techniques": "T1552.005",
            "Entities": [
                {"Type": "host", "HostName": VICTIM_HOST},
                {"Type": "ip", "Address": VICTIM_AWS_IP},
                {"Type": "cloudresource", "ResourceId": VICTIM_ROLE_ARN},
            ],
            "ExtendedProperties": {"IncidentNumber": 4821, "RoleArn": VICTIM_ROLE_ARN},
        },
        {
            "TimeGenerated": ago(hours=2, minutes=54),
            "SystemAlertId": "alert-cp-03",
            "AlertName": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
            "DisplayName": f"AWS GuardDuty: EC2 Instance Role ProdWorkerRole Used from {ATTACKER_IP}",
            "AlertSeverity": "High",
            "Status": "New",
            "ProductName": "AWS GuardDuty",
            "VendorName": "Amazon Web Services",
            "ProviderName": "AWSGuardDuty",
            "Description": f"ProdWorkerRole credentials stolen from {VICTIM_INSTANCE_ID} invoked Secrets Manager GetSecretValue (prod/contoso-entra-sync) and S3 GetObject from {ATTACKER_IP}.",
            "CompromisedEntity": VICTIM_ROLE_ARN,
            "Tactics": "CredentialAccess, Collection, Exfiltration",
            "Techniques": "T1078.004, T1530",
            "Entities": [
                {"Type": "ip", "Address": ATTACKER_IP},
                {"Type": "cloudresource", "ResourceId": VICTIM_ROLE_ARN},
                {"Type": "cloudresource", "ResourceId": "s3://contoso-customer-exports"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4821, "SourceIpAddress": ATTACKER_IP, "SecretId": "prod/contoso-entra-sync"},
        },
        {
            "TimeGenerated": ago(hours=2, minutes=12),
            "SystemAlertId": "alert-cp-04",
            "AlertName": "Password Spray Followed by Anomalous Token Sign-In",
            "DisplayName": f"Entra ID Brute Force & Token Sign-In for {VICTIM_UPN} from Threat Intel IP {ATTACKER_IP}",
            "AlertSeverity": "High",
            "Status": "New",
            "ProductName": "Microsoft Sentinel",
            "VendorName": "Microsoft",
            "ProviderName": "ScheduledAlertRule",
            "Description": f"18 failed sign-ins (50126) followed by successful Azure CLI sign-in and non-interactive token replay for VIP user {VICTIM_UPN} from {ATTACKER_IP}.",
            "CompromisedEntity": VICTIM_UPN,
            "Tactics": "CredentialAccess, InitialAccess, LateralMovement",
            "Techniques": "T1110, T1078, T1550.001",
            "Entities": [
                {"Type": "account", "Name": "alex", "UPNSuffix": "contoso.com", "UserPrincipalName": VICTIM_UPN},
                {"Type": "ip", "Address": ATTACKER_IP},
            ],
            "ExtendedProperties": {"IncidentNumber": 4821, "SourceIpAddress": ATTACKER_IP, "UserPrincipalName": VICTIM_UPN},
        },
        {
            "TimeGenerated": ago(hours=1, minutes=38),
            "SystemAlertId": "alert-cp-05",
            "AlertName": "Suspicious Azure Key Vault SecretGet Burst",
            "DisplayName": f"Key Vault Secret Harvesting on {KEYVAULT_NAME} by {VICTIM_UPN} ({ATTACKER_IP})",
            "AlertSeverity": "High",
            "Status": "New",
            "ProductName": "Microsoft Defender for Key Vault",
            "VendorName": "Microsoft",
            "ProviderName": "AzureSecurityCenter",
            "Description": f"Principal {VICTIM_UPN} enumerated subscriptions from {ATTACKER_IP} and executed rapid SecretGet operations on {KEYVAULT_NAME}.",
            "CompromisedEntity": KEYVAULT_NAME,
            "Tactics": "CredentialAccess, Discovery",
            "Techniques": "T1555.006, T1580",
            "Entities": [
                {"Type": "account", "UserPrincipalName": VICTIM_UPN},
                {"Type": "ip", "Address": ATTACKER_IP},
                {"Type": "host", "HostName": JUMP_HOST},
                {"Type": "cloudresource", "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-nonprod/providers/Microsoft.KeyVault/vaults/{KEYVAULT_NAME}"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4821, "VaultName": KEYVAULT_NAME},
        },
        {
            "TimeGenerated": ago(hours=1, minutes=30),
            "SystemAlertId": "alert-cp-06",
            "AlertName": "Threat Intelligence Indicator Match — IP Address",
            "DisplayName": f"Defender TI Indicator Hit on {ATTACKER_IP}",
            "AlertSeverity": "High",
            "Status": "New",
            "ProductName": "Microsoft Sentinel",
            "VendorName": "Microsoft",
            "ProviderName": "ThreatIntelligence",
            "Description": f"Traffic and sign-in telemetry matched active Threat Intelligence indicator {ATTACKER_IP} (Confidence 94, C2 / Cloud Credential Harvester).",
            "CompromisedEntity": ATTACKER_IP,
            "Tactics": "CommandAndControl",
            "Techniques": "T1071",
            "Entities": [{"Type": "ip", "Address": ATTACKER_IP}],
            "ExtendedProperties": {"IncidentNumber": 4821, "Indicator": ATTACKER_IP},
        },
    ]

    other_alerts: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=5, minutes=10),
            "SystemAlertId": "alert-4819-01",
            "AlertName": "Impossible Travel Sign-In Activity",
            "DisplayName": "Impossible Travel Sign-In Activity — marcus@contoso.com",
            "AlertSeverity": "Medium",
            "Status": "New",
            "ProductName": "Microsoft Entra ID Protection",
            "VendorName": "Microsoft",
            "ProviderName": "IPC",
            "Description": "Sign-in from Singapore 22 minutes after corporate VPN sign-in in New York for marcus@contoso.com.",
            "CompromisedEntity": "marcus@contoso.com",
            "Tactics": "InitialAccess",
            "Techniques": "T1078",
            "Entities": [
                {"Type": "account", "UserPrincipalName": "marcus@contoso.com"},
                {"Type": "ip", "Address": "198.51.100.204"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4819},
        },
        {
            "TimeGenerated": ago(days=2, hours=2, minutes=50),
            "SystemAlertId": "alert-s3-tp-4814",
            "AlertName": "Suspicious AWS S3 Enumeration",
            "DisplayName": f"Suspicious AWS S3 Enumeration by ProdWorkerRole ({ATTACKER_IP})",
            "AlertSeverity": "Low",
            "Status": "Resolved",
            "ProductName": "Microsoft Sentinel",
            "VendorName": "Microsoft",
            "ProviderName": "ScheduledAlertRule",
            "Description": f"AWS S3 ListBuckets + GetObject burst from {ATTACKER_IP}.",
            "CompromisedEntity": VICTIM_ROLE_ARN,
            "Tactics": "Discovery, Collection",
            "Techniques": "T1619, T1530",
            "Entities": [
                {"Type": "ip", "Address": ATTACKER_IP},
                {"Type": "cloudresource", "ResourceId": VICTIM_ROLE_ARN},
            ],
            "ExtendedProperties": {"IncidentNumber": 4814, "RoleArn": VICTIM_ROLE_ARN},
        },
    ]
    # 10 FalsePositive alerts for Suspicious AWS S3 Enumeration (Incidents #4805..#4813 + #4815)
    fp_incident_numbers = [4805, 4806, 4807, 4808, 4809, 4810, 4811, 4812, 4813, 4815]
    for idx, inc_num in enumerate(fp_incident_numbers, start=1):
        other_alerts.append({
            "TimeGenerated": ago(days=idx, hours=2, minutes=8),
            "SystemAlertId": f"alert-s3-fp-{inc_num}",
            "AlertName": "Suspicious AWS S3 Enumeration",
            "DisplayName": "Suspicious AWS S3 Enumeration by BackupRole (10.24.99.15)",
            "AlertSeverity": "Low",
            "Status": "Dismissed",
            "ProductName": "Microsoft Sentinel",
            "VendorName": "Microsoft",
            "ProviderName": "ScheduledAlertRule",
            "Description": "Scheduled nightly BackupRole listed buckets and read archive objects.",
            "CompromisedEntity": BACKUP_ROLE_ARN,
            "Tactics": "Discovery, Collection",
            "Techniques": "T1619, T1530",
            "Entities": [
                {"Type": "ip", "Address": "10.24.99.15"},
                {"Type": "cloudresource", "ResourceId": BACKUP_ROLE_ARN},
            ],
            "ExtendedProperties": {"IncidentNumber": inc_num, "RoleArn": BACKUP_ROLE_ARN},
        })

    security_alert_rows = cloudpivot_alerts + other_alerts

    incident_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=1, minutes=25),
            "IncidentNumber": 4821,
            "IncidentName": "00000000-0000-4000-8000-000000004821",
            "Title": "Operation CloudPivot: Multi-Stage AWS EC2 Role Exfiltration to Entra ID & Key Vault",
            "Description": (
                f"Correlated multi-cloud intrusion originating from {ATTACKER_IP}: TCP/8443 exploitation on "
                f"{VICTIM_HOST} ({VICTIM_AWS_IP}), IMDSv1 theft of ProdWorkerRole, AWS Secrets Manager & S3 "
                f"exfiltration, password spray + token sign-in against VIP user {VICTIM_UPN}, and SecretGet "
                f"harvesting on {KEYVAULT_NAME}."
            ),
            "Severity": "High",
            "Status": "Active",
            "Classification": "",
            "ClassificationReason": "",
            "ClassificationComment": "",
            "Owner": {"userPrincipalName": "soc-lead@contoso.com", "assignedTo": "SOC Tier-2 Lead"},
            "AlertIds": [a["SystemAlertId"] for a in cloudpivot_alerts],
            "Labels": [{"labelName": "CloudPivot"}, {"labelName": "MultiCloud"}, {"labelName": "VIP"}, {"labelName": "CrownJewel"}],
            "FirstActivityTime": ago(hours=3, minutes=35),
            "LastActivityTime": ago(hours=1, minutes=28),
            "CreatedTime": ago(hours=3, minutes=15),
            "LastModifiedTime": ago(hours=1, minutes=25),
            "ClosedTime": "",
            "AdditionalData": {
                "alertsCount": len(cloudpivot_alerts),
                "tactics": ["Reconnaissance", "InitialAccess", "CredentialAccess", "LateralMovement", "Collection", "Exfiltration", "CommandAndControl"],
                "techniques": ["T1595", "T1190", "T1552.005", "T1078", "T1110", "T1550.001", "T1530", "T1555.006"],
                "alertProductNames": ["AWS GuardDuty", "Microsoft Defender for Endpoint", "Microsoft Sentinel", "Microsoft Defender for Key Vault"],
            },
        },
        {
            "TimeGenerated": ago(hours=5, minutes=5),
            "IncidentNumber": 4819,
            "IncidentName": "00000000-0000-4000-8000-000000004819",
            "Title": "Impossible Travel Sign-In Activity — marcus@contoso.com",
            "Description": "User marcus@contoso.com authenticated from Singapore 22 minutes after New York corporate VPN session.",
            "Severity": "Medium",
            "Status": "New",
            "Classification": "",
            "ClassificationReason": "",
            "ClassificationComment": "",
            "Owner": {"userPrincipalName": "", "assignedTo": "Unassigned"},
            "AlertIds": ["alert-4819-01"],
            "Labels": [{"labelName": "Identity"}],
            "FirstActivityTime": ago(hours=5, minutes=30),
            "LastActivityTime": ago(hours=5, minutes=10),
            "CreatedTime": ago(hours=5, minutes=8),
            "LastModifiedTime": ago(hours=5, minutes=5),
            "ClosedTime": "",
            "AdditionalData": {
                "alertsCount": 1,
                "tactics": ["InitialAccess"],
                "techniques": ["T1078"],
                "alertProductNames": ["Microsoft Entra ID Protection"],
            },
        },
        {
            "TimeGenerated": ago(hours=6, minutes=15),
            "IncidentNumber": 4818,
            "IncidentName": "00000000-0000-4000-8000-000000004818",
            "Title": f"External Port Scan from Authorized Qualys Scanner ({SCANNER_IP})",
            "Description": f"Perimeter scan detected from {SCANNER_IP}; confirmed in AuthorizedScanners watchlist.",
            "Severity": "Low",
            "Status": "Closed",
            "Classification": "BenignPositive",
            "ClassificationReason": "SuspiciousButExpected",
            "ClassificationComment": "Verified scheduled Qualys vulnerability scan in AuthorizedScanners watchlist.",
            "Owner": {"userPrincipalName": "tier1@contoso.com", "assignedTo": "SOC Tier-1"},
            "AlertIds": [],
            "Labels": [{"labelName": "AuthorizedScanner"}],
            "FirstActivityTime": ago(hours=6, minutes=40),
            "LastActivityTime": ago(hours=6, minutes=20),
            "CreatedTime": ago(hours=6, minutes=35),
            "LastModifiedTime": ago(hours=6, minutes=15),
            "ClosedTime": ago(hours=6, minutes=15),
            "AdditionalData": {"alertsCount": 1, "tactics": ["Reconnaissance"], "techniques": ["T1595"]},
        },
        {
            "TimeGenerated": ago(days=2, hours=2, minutes=30),
            "IncidentNumber": 4814,
            "IncidentName": "00000000-0000-4000-8000-000000004814",
            "Title": "Suspicious AWS S3 Enumeration",
            "Description": f"True positive S3 enumeration and export access by ProdWorkerRole from external IP {ATTACKER_IP}.",
            "Severity": "Low",
            "Status": "Closed",
            "Classification": "TruePositive",
            "ClassificationReason": "SuspiciousActivity",
            "ClassificationComment": f"Confirmed unauthorized S3 enumeration from {ATTACKER_IP}.",
            "Owner": {"userPrincipalName": "soc-lead@contoso.com", "assignedTo": "SOC Tier-2 Lead"},
            "AlertIds": ["alert-s3-tp-4814"],
            "Labels": [{"labelName": "AWS"}, {"labelName": "S3"}],
            "FirstActivityTime": ago(days=2, hours=2, minutes=55),
            "LastActivityTime": ago(days=2, hours=2, minutes=50),
            "CreatedTime": ago(days=2, hours=2, minutes=48),
            "LastModifiedTime": ago(days=2, hours=2, minutes=30),
            "ClosedTime": ago(days=2, hours=2, minutes=30),
            "AdditionalData": {"alertsCount": 1, "tactics": ["Discovery", "Collection"], "techniques": ["T1619", "T1530"]},
        },
    ]
    for idx, inc_num in enumerate(fp_incident_numbers, start=1):
        incident_rows.append({
            "TimeGenerated": ago(days=idx, hours=2, minutes=25),
            "IncidentNumber": inc_num,
            "IncidentName": f"00000000-0000-4000-8000-00000000{inc_num}",
            "Title": "Suspicious AWS S3 Enumeration",
            "Description": "AWS S3 ListBuckets + GetObject activity by Nightly BackupRole (arn:aws:iam::123456789012:role/BackupRole) from 10.24.99.15.",
            "Severity": "Low",
            "Status": "Closed",
            "Classification": "FalsePositive",
            "ClassificationReason": "InaccurateData",
            "ClassificationComment": "Nightly scheduled AWS S3 backup service role BackupRole from internal subnet 10.24.99.15.",
            "Owner": {"userPrincipalName": "tier1@contoso.com", "assignedTo": "SOC Tier-1"},
            "AlertIds": [f"alert-s3-fp-{inc_num}"],
            "Labels": [{"labelName": "AWS"}, {"labelName": "RuleTuningCandidate"}],
            "FirstActivityTime": ago(days=idx, hours=2, minutes=2),
            "LastActivityTime": ago(days=idx, hours=2, minutes=8),
            "CreatedTime": ago(days=idx, hours=2, minutes=10),
            "LastModifiedTime": ago(days=idx, hours=2, minutes=25),
            "ClosedTime": ago(days=idx, hours=2, minutes=25),
            "AdditionalData": {"alertsCount": 1, "tactics": ["Discovery", "Collection"], "techniques": ["T1619", "T1530"]},
        })

    # ------------------------------------------------------------------ 4. SigninLogs, NonInteractive, AuditLogs
    signin_rows: list[dict[str, Any]] = []
    # 18 failed sign-ins (ResultType == "50126") for alex@contoso.com from 198.51.100.77
    for attempt in range(18):
        signin_rows.append({
            "TimeGenerated": ago(hours=2, minutes=35, seconds=-(attempt * 15)),
            "UserPrincipalName": VICTIM_UPN,
            "UserDisplayName": "Alex Rivera",
            "UserId": "00000000-0000-4000-8000-00000000a1e8",
            "IPAddress": ATTACKER_IP,
            "ResultType": "50126",
            "ResultDescription": "Invalid username or password, or invalid on-premises username or password.",
            "AppDisplayName": "Azure CLI",
            "ClientAppUsed": "Mobile Apps and Desktop clients",
            "ConditionalAccessStatus": "notApplied",
            "RiskLevelDuringSignIn": "high",
            "Location": "NL",
            "LocationDetails": {"countryOrRegion": "NL", "city": "Amsterdam", "state": "North Holland"},
            "MfaDetail": {},
            "UserAgent": "python-requests/2.32.3 azure-cli/2.65.0",
            "CorrelationId": f"corr-fail-alex-{attempt:02d}",
        })
    # 1 successful sign-in (ResultType == "0") for alex@contoso.com from 198.51.100.77
    signin_rows.append({
        "TimeGenerated": ago(hours=2, minutes=15),
        "UserPrincipalName": VICTIM_UPN,
        "UserDisplayName": "Alex Rivera",
        "UserId": "00000000-0000-4000-8000-00000000a1e8",
        "IPAddress": ATTACKER_IP,
        "ResultType": "0",
        "ResultDescription": "Success",
        "AppDisplayName": "Azure CLI",
        "ClientAppUsed": "Mobile Apps and Desktop clients",
        "ConditionalAccessStatus": "notApplied",
        "RiskLevelDuringSignIn": "high",
        "Location": "NL",
        "LocationDetails": {"countryOrRegion": "NL", "city": "Amsterdam", "state": "North Holland"},
        "MfaDetail": {"authMethod": "Token / Synced Credential", "authDetail": "Non-MFA legacy CLI flow"},
        "UserAgent": "AZURECLI/2.65.0 azsdk-python-identity/1.19.0",
        "CorrelationId": "corr-success-alex-cloudpivot",
    })
    # Impossible travel sign-ins for marcus@contoso.com
    signin_rows.extend([
        {
            "TimeGenerated": ago(hours=5, minutes=34),
            "UserPrincipalName": "marcus@contoso.com",
            "UserDisplayName": "Marcus Vance",
            "UserId": "00000000-0000-4000-8000-00000000b202",
            "IPAddress": "203.0.113.15",
            "ResultType": "0",
            "ResultDescription": "Success",
            "AppDisplayName": "Microsoft Office 365",
            "ClientAppUsed": "Browser",
            "ConditionalAccessStatus": "success",
            "RiskLevelDuringSignIn": "none",
            "Location": "US",
            "LocationDetails": {"countryOrRegion": "US", "city": "New York", "state": "NY"},
            "MfaDetail": {"authMethod": "Microsoft Authenticator"},
            "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "CorrelationId": "corr-marcus-ny",
        },
        {
            "TimeGenerated": ago(hours=5, minutes=12),
            "UserPrincipalName": "marcus@contoso.com",
            "UserDisplayName": "Marcus Vance",
            "UserId": "00000000-0000-4000-8000-00000000b202",
            "IPAddress": "198.51.100.204",
            "ResultType": "0",
            "ResultDescription": "Success",
            "AppDisplayName": "Microsoft Office 365",
            "ClientAppUsed": "Browser",
            "ConditionalAccessStatus": "success",
            "RiskLevelDuringSignIn": "medium",
            "Location": "SG",
            "LocationDetails": {"countryOrRegion": "SG", "city": "Singapore", "state": "SG"},
            "MfaDetail": {"authMethod": "Previously satisfied"},
            "UserAgent": "Mozilla/5.0 (X11; Linux x86_64)",
            "CorrelationId": "corr-marcus-sg",
        },
    ])
    # Normal corporate sign-ins (45 rows)
    corp_users = [
        (VICTIM_UPN, "Alex Rivera", "203.0.113.10"),
        ("priya@contoso.com", "Priya Nair", "203.0.113.11"),
        ("sara@contoso.com", "Sara Lindqvist", "203.0.113.12"),
        ("devon@contoso.com", "Devon Brooks", "203.0.113.13"),
        ("chen@contoso.com", "Chen Wei", "203.0.113.14"),
    ]
    for idx in range(45):
        upn, dname, cip = corp_users[idx % len(corp_users)]
        signin_rows.append({
            "TimeGenerated": ago(hours=(idx % 20) + 4, minutes=(idx * 7) % 59),
            "UserPrincipalName": upn,
            "UserDisplayName": dname,
            "UserId": f"00000000-0000-4000-8000-00000000c{idx % 5:03d}",
            "IPAddress": cip,
            "ResultType": "0",
            "ResultDescription": "Success",
            "AppDisplayName": "Azure Portal" if idx % 2 == 0 else "Microsoft Teams",
            "ClientAppUsed": "Browser",
            "ConditionalAccessStatus": "success",
            "RiskLevelDuringSignIn": "none",
            "Location": "US",
            "LocationDetails": {"countryOrRegion": "US", "city": "Chicago", "state": "IL"},
            "MfaDetail": {"authMethod": "FIDO2 security key"},
            "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0",
            "CorrelationId": f"corr-corp-{idx:03d}",
        })

    noninteractive_rows: list[dict[str, Any]] = []
    for idx, res_name in enumerate(
        ("Azure Resource Manager", "Azure Key Vault", "Microsoft Graph", "Azure Resource Manager", "Azure Key Vault", "Azure Resource Manager")
    ):
        noninteractive_rows.append({
            "TimeGenerated": ago(hours=2, minutes=10 - idx * 4),
            "UserPrincipalName": VICTIM_UPN,
            "IPAddress": ATTACKER_IP,
            "ResultType": "0",
            "AppDisplayName": "Azure CLI",
            "ResourceDisplayName": res_name,
            "ClientAppUsed": "Mobile Apps and Desktop clients",
            "ConditionalAccessStatus": "notApplied",
            "Location": "NL",
            "UserAgent": "AZURECLI/2.65.0",
            "CorrelationId": f"corr-ni-alex-{idx:02d}",
        })
    for idx in range(30):
        upn, _, cip = corp_users[idx % len(corp_users)]
        noninteractive_rows.append({
            "TimeGenerated": ago(hours=(idx % 18) + 1, minutes=(idx * 5) % 59),
            "UserPrincipalName": upn,
            "IPAddress": cip,
            "ResultType": "0",
            "AppDisplayName": "Microsoft Office",
            "ResourceDisplayName": "Microsoft Graph",
            "ClientAppUsed": "Mobile Apps and Desktop clients",
            "ConditionalAccessStatus": "success",
            "Location": "US",
            "UserAgent": "OneDrive/24.201",
            "CorrelationId": f"corr-ni-corp-{idx:03d}",
        })

    audit_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=2, minutes=11),
            "OperationName": "UserLoggedInWithAnomalousToken",
            "Category": "UserManagement",
            "Result": "success",
            "UserPrincipalName": VICTIM_UPN,
            "IPAddress": ATTACKER_IP,
            "InitiatedBy": {"user": {"userPrincipalName": VICTIM_UPN, "ipAddress": ATTACKER_IP}},
            "TargetResources": [{"displayName": "contoso-entra-sync", "type": "ServicePrincipal"}],
            "CorrelationId": "corr-audit-cp-01",
        },
        {
            "TimeGenerated": ago(hours=2, minutes=4),
            "OperationName": "Read service principal properties",
            "Category": "ApplicationManagement",
            "Result": "success",
            "UserPrincipalName": VICTIM_UPN,
            "IPAddress": ATTACKER_IP,
            "InitiatedBy": {"user": {"userPrincipalName": VICTIM_UPN, "ipAddress": ATTACKER_IP}},
            "TargetResources": [{"displayName": "contoso-entra-sync", "type": "Application"}],
            "CorrelationId": "corr-audit-cp-02",
        },
    ]
    for idx in range(18):
        upn, _, cip = corp_users[idx % len(corp_users)]
        audit_rows.append({
            "TimeGenerated": ago(hours=idx + 4, minutes=20),
            "OperationName": "Update group" if idx % 2 == 0 else "Add member to role completed (PIM activation)",
            "Category": "GroupManagement" if idx % 2 == 0 else "RoleManagement",
            "Result": "success",
            "UserPrincipalName": upn,
            "IPAddress": cip,
            "InitiatedBy": {"user": {"userPrincipalName": upn, "ipAddress": cip}},
            "TargetResources": [{"displayName": "Cloud-Platform-Ops", "type": "Group"}],
            "CorrelationId": f"corr-audit-corp-{idx:02d}",
        })

    # ------------------------------------------------------------------ 5. BehaviorAnalytics
    ueba_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=2, minutes=14),
            "UserPrincipalName": VICTIM_UPN,
            "UserName": "alex",
            "SourceIPAddress": ATTACKER_IP,
            "SourceIPLocation": "Netherlands",
            "ActionType": "Sign-in",
            "ActivityType": "LogOn",
            "InvestigationPriority": 8,
            "ActivityInsights": {
                "FirstTimeISP": True,
                "FirstTimeCountry": True,
                "UncommonAppForUser": True,
                "ThreatIndicatorMatch": True,
            },
            "UsersInsights": {"IsVIPUser": True, "BlastRadius": "High", "Department": "Cloud Platform Engineering"},
            "DevicesInsights": {"ThreatIntelMatchType": "IP"},
        },
        {
            "TimeGenerated": ago(hours=2, minutes=30),
            "UserPrincipalName": VICTIM_UPN,
            "UserName": "alex",
            "SourceIPAddress": ATTACKER_IP,
            "SourceIPLocation": "Netherlands",
            "ActionType": "Sign-in",
            "ActivityType": "FailedLogOn",
            "InvestigationPriority": 7,
            "ActivityInsights": {"FirstTimeISP": True, "FirstTimeCountry": True, "HighFailureVolume": True},
            "UsersInsights": {"IsVIPUser": True, "BlastRadius": "High"},
            "DevicesInsights": {},
        },
        {
            "TimeGenerated": ago(hours=5, minutes=11),
            "UserPrincipalName": "marcus@contoso.com",
            "UserName": "marcus",
            "SourceIPAddress": "198.51.100.204",
            "SourceIPLocation": "Singapore",
            "ActionType": "Sign-in",
            "ActivityType": "LogOn",
            "InvestigationPriority": 5,
            "ActivityInsights": {"FirstTimeCountry": True, "ImpossibleTravel": True},
            "UsersInsights": {"IsVIPUser": False, "BlastRadius": "Medium"},
            "DevicesInsights": {},
        },
    ]
    for idx in range(15):
        upn, _, cip = corp_users[idx % len(corp_users)]
        ueba_rows.append({
            "TimeGenerated": ago(hours=idx + 6, minutes=15),
            "UserPrincipalName": upn,
            "UserName": upn.split("@", 1)[0],
            "SourceIPAddress": cip,
            "SourceIPLocation": "United States",
            "ActionType": "Sign-in",
            "ActivityType": "LogOn",
            "InvestigationPriority": 1 if idx % 3 else 2,
            "ActivityInsights": {"FirstTimeISP": False, "FirstTimeCountry": False},
            "UsersInsights": {"IsVIPUser": upn == VICTIM_UPN},
            "DevicesInsights": {},
        })

    # ------------------------------------------------------------------ 6. AzureActivity & AzureDiagnostics
    az_activity_ops = [
        ("MICROSOFT.RESOURCES/SUBSCRIPTIONS/READ", "rg-contoso-nonprod", "MICROSOFT.RESOURCES"),
        ("MICROSOFT.RESOURCES/SUBSCRIPTIONS/RESOURCEGROUPS/READ", "rg-contoso-nonprod", "MICROSOFT.RESOURCES"),
        ("MICROSOFT.KEYVAULT/VAULTS/READ", "rg-contoso-nonprod", "MICROSOFT.KEYVAULT"),
        ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/READ", "rg-contoso-nonprod", "MICROSOFT.AUTHORIZATION"),
        ("MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/READ", "rg-contoso-corp", "MICROSOFT.NETWORK"),
        ("MICROSOFT.COMPUTE/VIRTUALMACHINES/READ", "rg-contoso-corp", "MICROSOFT.COMPUTE"),
    ]
    az_activity_rows: list[dict[str, Any]] = []
    for idx, (op_val, rg, rp) in enumerate(az_activity_ops):
        az_activity_rows.append({
            "TimeGenerated": ago(hours=1, minutes=55 - idx * 2),
            "OperationNameValue": op_val,
            "CategoryValue": "Administrative",
            "ActivityStatusValue": "Success",
            "Caller": VICTIM_UPN,
            "CallerIpAddress": ATTACKER_IP,
            "SubscriptionId": DEMO_SUBSCRIPTION_ID,
            "ResourceGroup": rg,
            "ResourceProviderValue": rp,
            "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{rg}/providers/{rp}/{KEYVAULT_NAME if 'KEYVAULT' in rp else JUMP_HOST}",
            "Properties": {"statusCode": "OK", "caller": VICTIM_UPN},
        })
    for idx in range(24):
        az_activity_rows.append({
            "TimeGenerated": ago(hours=idx + 3, minutes=30),
            "OperationNameValue": "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/SAVEDSEARCHES/WRITE" if idx % 4 == 0 else "MICROSOFT.COMPUTE/VIRTUALMACHINES/START/ACTION",
            "CategoryValue": "Administrative",
            "ActivityStatusValue": "Success",
            "Caller": "priya@contoso.com",
            "CallerIpAddress": "203.0.113.11",
            "SubscriptionId": DEMO_SUBSCRIPTION_ID,
            "ResourceGroup": DEMO_RESOURCE_GROUP,
            "ResourceProviderValue": "MICROSOFT.OPERATIONALINSIGHTS",
            "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{DEMO_RESOURCE_GROUP}/providers/Microsoft.OperationalInsights/workspaces/{DEMO_WORKSPACE_ID}",
            "Properties": {"statusCode": "OK"},
        })

    kv_secrets = [
        "staging-db-connstring",
        "api-jwt-signing-key",
        "redis-cluster-password",
        "partner-webhook-hmac",
        "storage-sas-master",
        "entra-sync-client-secret",
    ]
    az_diag_rows: list[dict[str, Any]] = []
    for idx, sec_name in enumerate(kv_secrets):
        az_diag_rows.append({
            "TimeGenerated": ago(hours=1, minutes=42 - idx),
            "ResourceProvider": "MICROSOFT.KEYVAULT",
            "ResourceType": "VAULTS",
            "Resource": KEYVAULT_NAME,
            "ResourceGroup": "rg-contoso-nonprod",
            "Category": "AuditEvent",
            "OperationName": "SecretGet",
            "ResultType": "Success",
            "CallerIPAddress": ATTACKER_IP,
            "identity_claim_upn_s": VICTIM_UPN,
            "id_s": f"https://{KEYVAULT_NAME}.vault.azure.net/secrets/{sec_name}",
            "httpStatusCode_d": 200,
            "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-nonprod/providers/Microsoft.KeyVault/vaults/{KEYVAULT_NAME}",
        })
    az_diag_rows.append({
        "TimeGenerated": ago(hours=1, minutes=44),
        "ResourceProvider": "MICROSOFT.KEYVAULT",
        "ResourceType": "VAULTS",
        "Resource": KEYVAULT_NAME,
        "ResourceGroup": "rg-contoso-nonprod",
        "Category": "AuditEvent",
        "OperationName": "SecretList",
        "ResultType": "Success",
        "CallerIPAddress": ATTACKER_IP,
        "identity_claim_upn_s": VICTIM_UPN,
        "id_s": f"https://{KEYVAULT_NAME}.vault.azure.net/secrets",
        "httpStatusCode_d": 200,
        "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-nonprod/providers/Microsoft.KeyVault/vaults/{KEYVAULT_NAME}",
    })
    for idx in range(20):
        az_diag_rows.append({
            "TimeGenerated": ago(hours=idx + 3, minutes=18),
            "ResourceProvider": "MICROSOFT.KEYVAULT",
            "ResourceType": "VAULTS",
            "Resource": KEYVAULT_NAME,
            "ResourceGroup": "rg-contoso-nonprod",
            "Category": "AuditEvent",
            "OperationName": "SecretGet",
            "ResultType": "Success",
            "CallerIPAddress": "10.10.4.80",
            "identity_claim_upn_s": "spn-aks-nonprod@contoso.com",
            "id_s": f"https://{KEYVAULT_NAME}.vault.azure.net/secrets/staging-db-connstring",
            "httpStatusCode_d": 200,
            "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-nonprod/providers/Microsoft.KeyVault/vaults/{KEYVAULT_NAME}",
        })

    # ------------------------------------------------------------------ 7. DeviceProcessEvents & DeviceNetworkEvents
    proc_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=3, minutes=4),
            "DeviceId": "dev-ec2-0987fedc",
            "DeviceName": VICTIM_HOST,
            "AccountName": "appuser",
            "AccountUpn": "",
            "ActionType": "ProcessCreated",
            "FileName": "sh",
            "FolderPath": "/bin/sh",
            "ProcessCommandLine": 'sh -c "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/ProdWorkerRole"',
            "SHA256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "InitiatingProcessFileName": "java",
            "InitiatingProcessCommandLine": "java -jar /opt/contoso/api-worker.jar --server.port=8443",
        },
        {
            "TimeGenerated": ago(hours=3, minutes=3),
            "DeviceId": "dev-ec2-0987fedc",
            "DeviceName": VICTIM_HOST,
            "AccountName": "appuser",
            "AccountUpn": "",
            "ActionType": "ProcessCreated",
            "FileName": "curl",
            "FolderPath": "/usr/bin/curl",
            "ProcessCommandLine": "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/ProdWorkerRole",
            "SHA256": "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
            "InitiatingProcessFileName": "sh",
            "InitiatingProcessCommandLine": 'sh -c "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/ProdWorkerRole"',
        },
        {
            "TimeGenerated": ago(hours=3, minutes=1),
            "DeviceId": "dev-ec2-0987fedc",
            "DeviceName": VICTIM_HOST,
            "AccountName": "appuser",
            "AccountUpn": "",
            "ActionType": "ProcessCreated",
            "FileName": "env",
            "FolderPath": "/usr/bin/env",
            "ProcessCommandLine": "env",
            "SHA256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "InitiatingProcessFileName": "java",
            "InitiatingProcessCommandLine": "java -jar /opt/contoso/api-worker.jar --server.port=8443",
        },
        {
            "TimeGenerated": ago(hours=1, minutes=48),
            "DeviceId": "dev-az-vmjump01",
            "DeviceName": JUMP_HOST,
            "AccountName": "alex",
            "AccountUpn": VICTIM_UPN,
            "ActionType": "ProcessCreated",
            "FileName": "powershell.exe",
            "FolderPath": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "ProcessCommandLine": f"powershell.exe -NoProfile -WindowStyle Hidden -Command \"Get-AzSubscription; Get-AzKeyVault -VaultName {KEYVAULT_NAME}\"",
            "SHA256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
            "InitiatingProcessFileName": "sshd.exe",
            "InitiatingProcessCommandLine": "sshd.exe: alex@pts/0",
        },
        {
            "TimeGenerated": ago(hours=1, minutes=46),
            "DeviceId": "dev-az-vmjump01",
            "DeviceName": JUMP_HOST,
            "AccountName": "alex",
            "AccountUpn": VICTIM_UPN,
            "ActionType": "ProcessCreated",
            "FileName": "powershell.exe",
            "FolderPath": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "ProcessCommandLine": f"powershell.exe -NoProfile -Command \"Get-AzKeyVaultSecret -VaultName {KEYVAULT_NAME} | Select-Object Name\"",
            "SHA256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
            "InitiatingProcessFileName": "powershell.exe",
            "InitiatingProcessCommandLine": "powershell.exe",
        },
    ]
    for idx in range(25):
        proc_rows.append({
            "TimeGenerated": ago(hours=(idx % 12) + 2, minutes=idx * 2),
            "DeviceId": "dev-ec2-0987fedc" if idx % 2 == 0 else "dev-az-vmjump01",
            "DeviceName": VICTIM_HOST if idx % 2 == 0 else JUMP_HOST,
            "AccountName": "root" if idx % 2 == 0 else "monitoring",
            "AccountUpn": "",
            "ActionType": "ProcessCreated",
            "FileName": "systemctl" if idx % 2 == 0 else "ama_agent.exe",
            "FolderPath": "/bin/systemctl" if idx % 2 == 0 else r"C:\Program Files\AzureMonitorAgent\ama_agent.exe",
            "ProcessCommandLine": "systemctl status amazon-ssm-agent" if idx % 2 == 0 else "ama_agent.exe --heartbeat",
            "SHA256": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "InitiatingProcessFileName": "systemd" if idx % 2 == 0 else "services.exe",
            "InitiatingProcessCommandLine": "systemd",
        })

    net_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=3, minutes=6),
            "DeviceId": "dev-ec2-0987fedc",
            "DeviceName": VICTIM_HOST,
            "ActionType": "InboundConnectionAccepted",
            "RemoteIP": ATTACKER_IP,
            "RemotePort": 51204,
            "RemoteUrl": "",
            "LocalIP": VICTIM_AWS_IP,
            "LocalPort": 8443,
            "Protocol": "Tcp",
            "InitiatingProcessFileName": "java",
            "InitiatingProcessAccountName": "appuser",
        },
        {
            "TimeGenerated": ago(hours=3, minutes=3),
            "DeviceId": "dev-ec2-0987fedc",
            "DeviceName": VICTIM_HOST,
            "ActionType": "ConnectionSuccess",
            "RemoteIP": "169.254.169.254",
            "RemotePort": 80,
            "RemoteUrl": "http://169.254.169.254/latest/meta-data/iam/security-credentials/ProdWorkerRole",
            "LocalIP": VICTIM_AWS_IP,
            "LocalPort": 48312,
            "Protocol": "Tcp",
            "InitiatingProcessFileName": "curl",
            "InitiatingProcessAccountName": "appuser",
        },
        {
            "TimeGenerated": ago(hours=3, minutes=0),
            "DeviceId": "dev-ec2-0987fedc",
            "DeviceName": VICTIM_HOST,
            "ActionType": "ConnectionSuccess",
            "RemoteIP": ATTACKER_IP,
            "RemotePort": 9001,
            "RemoteUrl": f"https://{ATTACKER_IP}:9001/stage",
            "LocalIP": VICTIM_AWS_IP,
            "LocalPort": 49120,
            "Protocol": "Tcp",
            "InitiatingProcessFileName": "curl",
            "InitiatingProcessAccountName": "appuser",
        },
        {
            "TimeGenerated": ago(hours=1, minutes=45),
            "DeviceId": "dev-az-vmjump01",
            "DeviceName": JUMP_HOST,
            "ActionType": "ConnectionSuccess",
            "RemoteIP": "20.60.128.14",
            "RemotePort": 443,
            "RemoteUrl": f"https://{KEYVAULT_NAME}.vault.azure.net",
            "LocalIP": "10.10.4.25",
            "LocalPort": 54901,
            "Protocol": "Tcp",
            "InitiatingProcessFileName": "powershell.exe",
            "InitiatingProcessAccountName": "alex",
        },
    ]
    for idx in range(26):
        net_rows.append({
            "TimeGenerated": ago(hours=(idx % 10) + 1, minutes=idx * 2),
            "DeviceId": "dev-ec2-0987fedc",
            "DeviceName": VICTIM_HOST,
            "ActionType": "ConnectionSuccess",
            "RemoteIP": "10.24.12.50",
            "RemotePort": 5432,
            "RemoteUrl": "",
            "LocalIP": VICTIM_AWS_IP,
            "LocalPort": 41000 + idx,
            "Protocol": "Tcp",
            "InitiatingProcessFileName": "java",
            "InitiatingProcessAccountName": "appuser",
        })

    # ------------------------------------------------------------------ 8. CommonSecurityLog, LegacyProxy_CL, BasicContainerLogs_CL
    csl_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=1, minutes=50),
            "DeviceVendor": "Palo Alto Networks",
            "DeviceProduct": "PAN-OS",
            "Computer": "fw-dc-01",
            "Activity": "traffic-allow",
            "DeviceAction": "allow",
            "SourceIP": ATTACKER_IP,
            "SourcePort": 53210,
            "DestinationIP": "10.10.4.25",
            "DestinationPort": 22,
            "Protocol": "TCP",
            "SentBytes": 42800,
            "ReceivedBytes": 129400,
            "RequestURL": "",
        },
        {
            "TimeGenerated": ago(hours=6, minutes=20),
            "DeviceVendor": "Palo Alto Networks",
            "DeviceProduct": "PAN-OS",
            "Computer": "fw-dc-01",
            "Activity": "threat-scan-block",
            "DeviceAction": "deny",
            "SourceIP": SCANNER_IP,
            "SourcePort": 39112,
            "DestinationIP": "10.10.4.25",
            "DestinationPort": 445,
            "Protocol": "TCP",
            "SentBytes": 64,
            "ReceivedBytes": 0,
            "RequestURL": "",
        },
    ]
    # Recent noisy DNS port-53 firewall spike on fw-dc-01 (+64 GB/day)
    for idx in range(58):
        csl_rows.append({
            "TimeGenerated": ago(hours=(idx % 24), minutes=idx % 59),
            "DeviceVendor": "Palo Alto Networks",
            "DeviceProduct": "PAN-OS",
            "Computer": "fw-dc-01",
            "Activity": "dns-allow-verbose",
            "DeviceAction": "allow",
            "SourceIP": f"10.10.{10 + (idx % 6)}.{20 + idx}",
            "SourcePort": 52000 + idx,
            "DestinationIP": "10.10.0.10",
            "DestinationPort": 53,
            "Protocol": "UDP",
            "SentBytes": 128,
            "ReceivedBytes": 284,
            "RequestURL": "",
        })

    # Zombie Table: LegacyProxy_CL (42 GB/day, 0 rules referencing it)
    legacy_proxy_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=idx, minutes=14),
            "ClientIP_s": f"10.10.20.{10 + idx}",
            "Url_s": f"http://cdn-updates.microsoft.com/filestreaming/patch-{idx}.cab",
            "HttpStatus_d": 200,
            "BytesSent_d": 4850000,
            "ProxyNode_s": "squid-legacy-01",
            "UserAgent_s": "Microsoft-Delivery-Optimization/10.0",
        }
        for idx in range(25)
    ]

    # Basic-tier table: BasicContainerLogs_CL (plan="Basic" -> paid-scan guard test)
    basic_container_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=idx * 5),
            "PodName_s": f"checkout-api-{idx % 4}",
            "Namespace_s": "prod-workloads",
            "Container_s": "envoy-sidecar",
            "LogEntry_s": "INFO upstream_rq_2xx healthcheck ok",
        }
        for idx in range(20)
    ]

    # ------------------------------------------------------------------ 9. ThreatIntelIndicators & Watchlist
    ti_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=8),
            "IndicatorId": "ti-ind-cloudpivot-198-51-100-77",
            "ObservableKey": "ipv4-addr:value",
            "ObservableValue": ATTACKER_IP,
            "NetworkIP": ATTACKER_IP,
            "DomainName": "",
            "Url": "",
            "FileHashValue": "",
            "IsActive": True,
            "ConfidenceScore": 94,
            "ThreatType": "C2 / Cloud Credential Harvester",
            "TlpLevel": "amber",
            "Description": "UNC-CloudPivot staging & multi-cloud credential exfiltration node hosted in AS20473 (Amsterdam).",
            "SourceSystem": "Microsoft Defender Threat Intelligence",
            "ExpirationDateTime": _iso(ref + timedelta(days=30)),
            "Tags": ["CloudPivot", "IMDS-Harvest", "Entra-Spray", "C2"],
        },
        {
            "TimeGenerated": ago(days=1),
            "IndicatorId": "ti-ind-domain-authsync",
            "ObservableKey": "domain-name:value",
            "ObservableValue": "entra-token-sync.evil.example",
            "NetworkIP": "",
            "DomainName": "entra-token-sync.evil.example",
            "Url": "",
            "FileHashValue": "",
            "IsActive": True,
            "ConfidenceScore": 89,
            "ThreatType": "Phishing / AiTM",
            "TlpLevel": "amber",
            "Description": "Adversary-in-the-middle token relay domain.",
            "SourceSystem": "Microsoft Defender Threat Intelligence",
            "ExpirationDateTime": _iso(ref + timedelta(days=21)),
            "Tags": ["AiTM", "OAuth"],
        },
    ]
    for idx in range(18):
        ip_val = f"198.51.100.{120 + idx}"
        ti_rows.append({
            "TimeGenerated": ago(days=(idx % 5) + 1),
            "IndicatorId": f"ti-ind-feed-{idx:02d}",
            "ObservableKey": "ipv4-addr:value",
            "ObservableValue": ip_val,
            "NetworkIP": ip_val,
            "DomainName": "",
            "Url": "",
            "FileHashValue": "",
            "IsActive": True,
            "ConfidenceScore": 72 + (idx % 20),
            "ThreatType": "Botnet / Opportunistic Scanner",
            "TlpLevel": "green",
            "Description": f"Automated credential stuffing node {ip_val}.",
            "SourceSystem": "Sentinel Threat Intelligence Taxii",
            "ExpirationDateTime": _iso(ref + timedelta(days=14)),
            "Tags": ["Scanner"],
        })

    watchlist_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(days=3),
            "WatchlistAlias": "VIPUsers",
            "WatchlistName": "VIP Executive & Privileged Cloud Users",
            "SearchKey": VICTIM_UPN,
            "WatchlistItem": {
                "UserPrincipalName": VICTIM_UPN,
                "DisplayName": "Alex Rivera",
                "Department": "Cloud Platform Engineering",
                "RoleTier": "Tier-0 Cloud & Identity Admin",
                "VIP": True,
            },
            "IsDeleted": False,
        },
        {
            "TimeGenerated": ago(days=3),
            "WatchlistAlias": "VIPUsers",
            "WatchlistName": "VIP Executive & Privileged Cloud Users",
            "SearchKey": "ciso@contoso.com",
            "WatchlistItem": {
                "UserPrincipalName": "ciso@contoso.com",
                "DisplayName": "Elena Rostova",
                "Department": "Information Security",
                "RoleTier": "Executive VIP",
                "VIP": True,
            },
            "IsDeleted": False,
        },
        {
            "TimeGenerated": ago(days=3),
            "WatchlistAlias": "CrownJewelAssets",
            "WatchlistName": "Crown Jewel Production Assets",
            "SearchKey": VICTIM_AWS_IP,
            "WatchlistItem": {
                "IPAddress": VICTIM_AWS_IP,
                "HostName": VICTIM_HOST,
                "CloudResourceId": VICTIM_INSTANCE_ID,
                "InterfaceId": VICTIM_ENI,
                "IamRole": VICTIM_ROLE_ARN,
                "Environment": "Production",
                "Criticality": "Critical",
                "Owner": "Platform API Team",
            },
            "IsDeleted": False,
        },
        {
            "TimeGenerated": ago(days=3),
            "WatchlistAlias": "CrownJewelAssets",
            "WatchlistName": "Crown Jewel Production Assets",
            "SearchKey": VICTIM_HOST,
            "WatchlistItem": {
                "IPAddress": VICTIM_AWS_IP,
                "HostName": VICTIM_HOST,
                "CloudResourceId": VICTIM_INSTANCE_ID,
                "Criticality": "Critical",
                "Environment": "Production",
            },
            "IsDeleted": False,
        },
        {
            "TimeGenerated": ago(days=3),
            "WatchlistAlias": "CrownJewelAssets",
            "WatchlistName": "Crown Jewel Production Assets",
            "SearchKey": KEYVAULT_NAME,
            "WatchlistItem": {
                "ResourceName": KEYVAULT_NAME,
                "CloudResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-nonprod/providers/Microsoft.KeyVault/vaults/{KEYVAULT_NAME}",
                "Criticality": "High",
                "Environment": "Shared-NonProd",
            },
            "IsDeleted": False,
        },
        {
            "TimeGenerated": ago(days=3),
            "WatchlistAlias": "AuthorizedScanners",
            "WatchlistName": "Authorized Vulnerability Scanners",
            "SearchKey": SCANNER_IP,
            "WatchlistItem": {
                "IPAddress": SCANNER_IP,
                "ScannerName": "Qualys External Scanner US-East",
                "Owner": "SecOps Vulnerability Management",
                "Authorized": True,
            },
            "IsDeleted": False,
        },
    ]

    # ------------------------------------------------------------------ 10. Usage (30d) & Heartbeat (CiscoASA-Branch-EU flatlined -19h)
    usage_tables: list[tuple[str, str, float, bool]] = [
        ("LegacyProxy_CL", "CustomLogs", 42.0, True),
        ("CommonSecurityLog", "SecurityInsights", 28.0, True),  # +64 GB/day spike in last 2 days -> 92 GB/day
        ("AWSVPCFlow", "AWS", 18.5, True),
        ("DeviceNetworkEvents", "MicrosoftDefenderForEndpoint", 14.0, True),
        ("DeviceProcessEvents", "MicrosoftDefenderForEndpoint", 12.0, True),
        ("AADNonInteractiveUserSignInLogs", "AzureActiveDirectory", 6.8, True),
        ("AzureDiagnostics", "LogManagement", 5.1, True),
        ("SigninLogs", "AzureActiveDirectory", 4.2, True),
        ("AWSCloudTrail", "AWS", 3.4, True),
        ("AuditLogs", "AzureActiveDirectory", 1.1, True),
        ("BehaviorAnalytics", "SecurityInsights", 0.8, True),
        ("AWSGuardDuty", "AWS", 0.25, True),
        ("AzureActivity", "AzureActivity", 1.6, False),
        ("SecurityAlert", "SecurityInsights", 0.15, False),
        ("SecurityIncident", "SecurityInsights", 0.05, False),
        ("Heartbeat", "LogManagement", 0.08, False),
    ]
    usage_rows: list[dict[str, Any]] = []
    for day_offset in range(30):
        for dtype, sol, base_gb, billable in usage_tables:
            daily_gb = base_gb
            if dtype == "CommonSecurityLog" and day_offset < 2:
                daily_gb = base_gb + 64.0  # +64 GB/day noisy DNS port-53 spike on fw-dc-01
            usage_rows.append({
                "TimeGenerated": ago(days=day_offset, hours=1),
                "DataType": dtype,
                "Solution": sol,
                "Quantity": round(daily_gb * 1024.0, 2),  # MB
                "QuantityUnit": "MBytes",
                "IsBillable": billable,
            })

    heartbeat_rows: list[dict[str, Any]] = []
    healthy_agents = [
        ("fw-dc-01", "10.10.0.4", "Linux", "Azure Monitor Agent", "00000000-0000-4000-8000-00000000f001"),
        ("ama-linux-collector-01", "10.10.0.5", "Linux", "Azure Monitor Agent", "00000000-0000-4000-8000-00000000f002"),
        (VICTIM_HOST, VICTIM_AWS_IP, "Linux", "Defender & ARC Agent", "00000000-0000-4000-8000-00000000f003"),
        (JUMP_HOST, "10.10.4.25", "Windows", "Azure Monitor Agent", "00000000-0000-4000-8000-00000000f004"),
    ]
    for h_offset in range(24):
        for comp, cip, ost, cat, cid in healthy_agents:
            heartbeat_rows.append({
                "TimeGenerated": ago(hours=h_offset, minutes=3),
                "Computer": comp,
                "ComputerIP": cip,
                "OSType": ost,
                "Category": cat,
                "Version": "1.30.2",
                "SourceComputerId": cid,
            })
    # CiscoASA-Branch-EU: healthy from -48h down to -19h, then flatlined 19 hours ago!
    for h_offset in range(19, 49):
        heartbeat_rows.append({
            "TimeGenerated": ago(hours=h_offset),
            "Computer": "CiscoASA-Branch-EU",
            "ComputerIP": "10.44.0.2",
            "OSType": "Linux",
            "Category": "Syslog Forwarder",
            "Version": "1.28.0",
            "SourceComputerId": "00000000-0000-4000-8000-00000000c15a",
        })

    # ------------------------------------------------------------------ 11. ASIM Unified Views
    asim_net_rows: list[dict[str, Any]] = []
    for r in vpc_rows[:80]:
        asim_net_rows.append({
            "TimeGenerated": r["TimeGenerated"],
            "EventVendor": "AWS",
            "EventProduct": "VPC Flow Logs",
            "SrcIpAddr": r["SrcIpAddr"],
            "DstIpAddr": r["DstIpAddr"],
            "DstPortNumber": r["DstPortNumber"],
            "NetworkProtocol": "TCP",
            "EventResult": "Success" if r["Action"] == "ACCEPT" else "Failure",
            "DstBytes": r["Bytes"],
            "DvcHostname": r["InstanceId"],
            "Type": "AWSVPCFlow",
        })
    for r in csl_rows[:20]:
        asim_net_rows.append({
            "TimeGenerated": r["TimeGenerated"],
            "EventVendor": r["DeviceVendor"],
            "EventProduct": r["DeviceProduct"],
            "SrcIpAddr": r["SourceIP"],
            "DstIpAddr": r["DestinationIP"],
            "DstPortNumber": r["DestinationPort"],
            "NetworkProtocol": r["Protocol"],
            "EventResult": "Success" if r["DeviceAction"] == "allow" else "Failure",
            "DstBytes": r["ReceivedBytes"],
            "DvcHostname": r["Computer"],
            "Type": "CommonSecurityLog",
        })

    asim_auth_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": r["TimeGenerated"],
            "EventVendor": "Microsoft",
            "EventProduct": "Entra ID",
            "TargetUsername": r["UserPrincipalName"],
            "UserPrincipalName": r["UserPrincipalName"],
            "SrcIpAddr": r["IPAddress"],
            "EventResult": "Success" if r["ResultType"] == "0" else "Failure",
            "EventResultDetails": r["ResultDescription"],
            "TargetAppName": r["AppDisplayName"],
            "Type": "SigninLogs",
        }
        for r in signin_rows
    ]

    asim_proc_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": r["TimeGenerated"],
            "EventVendor": "Microsoft",
            "EventProduct": "Defender for Endpoint",
            "DvcHostname": r["DeviceName"],
            "ActorUsername": r["AccountUpn"] or r["AccountName"],
            "TargetProcessName": r["FileName"],
            "TargetProcessCommandLine": r["ProcessCommandLine"],
            "ActingProcessName": r["InitiatingProcessFileName"],
            "TargetProcessSHA256": r["SHA256"],
            "Type": "DeviceProcessEvents",
        }
        for r in proc_rows
    ]

    dataset: dict[str, list[dict[str, Any]]] = {
        "AWSVPCFlow": vpc_rows,
        "AWSCloudTrail": cloudtrail_rows,
        "AWSGuardDuty": guardduty_rows,
        "SecurityAlert": security_alert_rows,
        "SecurityIncident": incident_rows,
        "SigninLogs": signin_rows,
        "AADNonInteractiveUserSignInLogs": noninteractive_rows,
        "AuditLogs": audit_rows,
        "BehaviorAnalytics": ueba_rows,
        "AzureActivity": az_activity_rows,
        "AzureDiagnostics": az_diag_rows,
        "DeviceProcessEvents": proc_rows,
        "DeviceNetworkEvents": net_rows,
        "CommonSecurityLog": csl_rows,
        "LegacyProxy_CL": legacy_proxy_rows,
        "BasicContainerLogs_CL": basic_container_rows,
        "ThreatIntelIndicators": ti_rows,
        "Watchlist": watchlist_rows,
        "Usage": usage_rows,
        "Heartbeat": heartbeat_rows,
        "_Im_NetworkSession": asim_net_rows,
        "_Im_Authentication": asim_auth_rows,
        "_Im_ProcessEvent": asim_proc_rows,
    }
    if now is None:
        _DATASET_CACHE = (time.monotonic(), dataset)
    return dataset


def list_demo_analytics_rules() -> list[dict[str, Any]]:
    """Synthetic Sentinel Analytics Rules catalog for MITRE Coverage & Rule Tuner.

    Note: ``LegacyProxy_CL`` is intentionally referenced by ZERO rules so Zombie Table
    detection identifies it (42 GB/day billable ingestion with 0 detection coverage).
    """
    base_arm = (
        f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{DEMO_RESOURCE_GROUP}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{DEMO_WORKSPACE_ID}"
        "/providers/Microsoft.SecurityInsights/alertRules"
    )
    return [
        {
            "id": f"{base_arm}/rule-cloudpivot-spray-token",
            "name": "rule-cloudpivot-spray-token",
            "display_name": "Password Spray Followed by Anomalous Token Sign-In",
            "description": "Detects multiple failed interactive sign-ins (50126) followed by successful CLI/token sign-in from the same external IP.",
            "severity": "High",
            "enabled": True,
            "query": (
                "SigninLogs\n"
                "| where TimeGenerated > ago(1d)\n"
                "| summarize Failed=countif(ResultType == '50126'), Succeeded=countif(ResultType == '0') by UserPrincipalName, IPAddress\n"
                "| where Failed >= 10 and Succeeded >= 1"
            ),
            "query_frequency": "PT1H",
            "query_period": "P1D",
            "tactics": ["CredentialAccess", "InitialAccess"],
            "techniques": ["T1110", "T1078"],
            "tables_referenced": ["SigninLogs"],
            "false_positive_count_30d": 0,
            "true_positive_count_30d": 2,
        },
        {
            "id": f"{base_arm}/rule-ec2-imds-credential-harvest",
            "name": "rule-ec2-imds-credential-harvest",
            "display_name": "EC2 IMDSv1 Credential Harvest via cURL",
            "description": "Detects web/application worker processes spawning curl or wget against 169.254.169.254 IAM metadata.",
            "severity": "High",
            "enabled": True,
            "query": (
                "DeviceProcessEvents\n"
                "| where TimeGenerated > ago(1d)\n"
                "| where ProcessCommandLine has '169.254.169.254' and ProcessCommandLine has 'security-credentials'"
            ),
            "query_frequency": "PT15M",
            "query_period": "PT1H",
            "tactics": ["CredentialAccess"],
            "techniques": ["T1552.005"],
            "tables_referenced": ["DeviceProcessEvents"],
            "false_positive_count_30d": 0,
            "true_positive_count_30d": 1,
        },
        {
            "id": f"{base_arm}/rule-keyvault-secretget-burst",
            "name": "rule-keyvault-secretget-burst",
            "display_name": "Suspicious Azure Key Vault SecretGet Burst",
            "description": "Detects rapid SecretGet / SecretList enumeration against Azure Key Vault from non-service IPs.",
            "severity": "High",
            "enabled": True,
            "query": (
                "AzureDiagnostics\n"
                "| where TimeGenerated > ago(1h)\n"
                "| where ResourceProvider == 'MICROSOFT.KEYVAULT' and OperationName == 'SecretGet'\n"
                "| summarize SecretReads=count(), Vaults=make_set(Resource, 5) by CallerIPAddress, identity_claim_upn_s\n"
                "| where SecretReads >= 5"
            ),
            "query_frequency": "PT15M",
            "query_period": "PT1H",
            "tactics": ["CredentialAccess", "Discovery"],
            "techniques": ["T1555.006", "T1580"],
            "tables_referenced": ["AzureDiagnostics"],
            "false_positive_count_30d": 1,
            "true_positive_count_30d": 1,
        },
        {
            "id": f"{base_arm}/rule-aws-s3-enumeration",
            "name": "rule-aws-s3-enumeration",
            "display_name": "Suspicious AWS S3 Enumeration",
            "description": "Alerts on AWS CloudTrail ListBuckets followed by GetObject bursts. Currently noisy due to un-excluded Nightly BackupRole.",
            "severity": "Low",
            "enabled": True,
            "query": (
                "AWSCloudTrail\n"
                "| where TimeGenerated > ago(1d)\n"
                "| where EventSource == 's3.amazonaws.com' and EventName in ('ListBuckets', 'GetObject')\n"
                "| summarize Events=count(), Actions=make_set(EventName, 5) by SourceIpAddress, UserIdentityArn"
            ),
            "query_frequency": "P1D",
            "query_period": "P1D",
            "tactics": ["Discovery", "Collection"],
            "techniques": ["T1619", "T1530"],
            "tables_referenced": ["AWSCloudTrail"],
            "false_positive_count_30d": 10,
            "true_positive_count_30d": 1,
        },
        {
            "id": f"{base_arm}/rule-ti-ip-match",
            "name": "rule-ti-ip-match",
            "display_name": "Threat Intelligence Indicator Match — IP Address",
            "description": "Matches active ThreatIntelIndicators against AWSVPCFlow, SigninLogs, and CommonSecurityLog.",
            "severity": "High",
            "enabled": True,
            "query": (
                "ThreatIntelIndicators\n"
                "| where IsActive == true and isnotempty(NetworkIP)"
            ),
            "query_frequency": "PT1H",
            "query_period": "P1D",
            "tactics": ["CommandAndControl"],
            "techniques": ["T1071"],
            "tables_referenced": ["ThreatIntelIndicators", "AWSVPCFlow", "SigninLogs", "CommonSecurityLog"],
            "false_positive_count_30d": 0,
            "true_positive_count_30d": 1,
        },
        {
            "id": f"{base_arm}/rule-okta-sso-role-elevation",
            "name": "rule-okta-sso-role-elevation",
            "display_name": "Okta SSO SuperAdmin Role Elevation & MFA Policy Bypass",
            "description": "Alerts on Okta super-admin privilege grants or MFA factor policy downgrades in Okta_CL (broken: Okta_CL connector deprecated with 0 rows).",
            "severity": "High",
            "enabled": True,
            "query": (
                "Okta_CL\n"
                "| where TimeGenerated > ago(1h)\n"
                "| where eventType_s in ('user.account.privilege.grant', 'policy.lifecycle.deactivate') "
                "and outcome_result_s == 'SUCCESS'"
            ),
            "query_frequency": "PT15M",
            "query_period": "PT1H",
            "tactics": ["PrivilegeEscalation", "DefenseEvasion"],
            "techniques": ["T1548", "T1556"],
            "tables_referenced": ["Okta_CL"],
            "false_positive_count_30d": 0,
            "true_positive_count_30d": 0,
        },
        {
            "id": f"{base_arm}/rule-powershell-encoded- disabled",
            "name": "rule-powershell-encoded",
            "display_name": "Encoded PowerShell Execution on Jump Hosts",
            "description": "Detects PowerShell -EncodedCommand / hidden window execution on jump hosts (currently disabled).",
            "severity": "Medium",
            "enabled": False,
            "query": (
                "DeviceProcessEvents\n"
                "| where FileName =~ 'powershell.exe' and ProcessCommandLine has_any ('-enc', 'Hidden')"
            ),
            "query_frequency": "PT30M",
            "query_period": "PT1H",
            "tactics": ["Execution"],
            "techniques": ["T1059.001"],
            "tables_referenced": ["DeviceProcessEvents"],
            "false_positive_count_30d": 0,
            "true_positive_count_30d": 0,
        },
    ]


def list_demo_hunting_queries() -> list[dict[str, Any]]:
    """Synthetic saved Sentinel Hunting Queries (`savedSearches`) for FinOps set-difference."""
    return [
        {
            "id": "hunt-aws-vpc-port-probe",
            "display_name": "AWS VPC Flow Rejected Port Sweep Hunt",
            "query": (
                "AWSVPCFlow\n"
                "| where TimeGenerated > ago(7d) and Action == 'REJECT'\n"
                "| summarize Probes=count(), Ports=dcount(DstPortNumber) by SrcIpAddr, DstIpAddr"
            ),
        },
        {
            "id": "hunt-aad-noninteractive-token-replay",
            "display_name": "Entra Non-Interactive CLI Token Replay Hunt",
            "query": (
                "AADNonInteractiveUserSignInLogs\n"
                "| where TimeGenerated > ago(7d) and ConditionalAccessStatus == 'notApplied'\n"
                "| summarize Hits=count() by UserPrincipalName, IPAddress, AppDisplayName"
            ),
        },
        {
            "id": "hunt-ueba-high-priority",
            "display_name": "UEBA High Investigation Priority Entities",
            "query": (
                "BehaviorAnalytics\n"
                "| where TimeGenerated > ago(14d) and InvestigationPriority >= 6\n"
                "| project TimeGenerated, UserPrincipalName, SourceIPAddress, InvestigationPriority"
            ),
        },
        {
            "id": "hunt-guardduty-unusual-findings",
            "display_name": "AWS GuardDuty High-Severity Findings Correlation",
            "query": (
                "AWSGuardDuty\n"
                "| where TimeGenerated > ago(14d) and Severity >= 7.0\n"
                "| project TimeGenerated, ActivityType, InstanceId, RemoteIpAddress, UserIdentityArn"
            ),
        },
    ]


def _read_state() -> dict[str, Any]:
    raw = jsonstore.read_json(_STATE_PATH, {"tenants": {}})
    return raw if isinstance(raw, dict) else {"tenants": {}}


def _parse_iso_dt(value: Any, default: datetime) -> datetime:
    raw = str(value or "").strip()
    if not raw:
        return default
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return default


def build_demo_schema_records() -> list[dict[str, Any]]:
    """Build normalized schema records (with column roles) for ``contoso-global-sec-ws``."""
    from app.sentinel_mcp.schema_index import classify_column_role

    now_dt = datetime.now(timezone.utc)
    dataset = build_demo_dataset(now_dt)
    records: list[dict[str, Any]] = []
    for table_name, meta in DEMO_TABLE_METADATA.items():
        rows = dataset.get(table_name) or []
        last_dt = now_dt
        if rows:
            ts_vals = [
                _parse_iso_dt(r.get("TimeGenerated"), now_dt)
                for r in rows
                if r.get("TimeGenerated")
            ]
            if ts_vals:
                last_dt = max(ts_vals)
        cols = [
            {
                "name": col_name,
                "type": col_type,
                "role": classify_column_role(col_name, col_type),
            }
            for col_name, col_type in meta["columns"]
        ]
        records.append({
            "workspace_id": DEMO_WORKSPACE_ID,
            "table_name": table_name,
            "plan": meta["plan"],
            "retention_days": int(meta["retention_days"]),
            "total_gb_14d": round(float(meta["daily_gb"]) * 14.0, 3),
            "last_ingested_at": last_dt,
            "is_asim_parser": bool(meta.get("is_asim_parser", table_name.startswith("_Im_"))),
            "columns_json": cols,
            "sample_dynamic_keys_json": dict(meta.get("sample_dynamic_keys") or {}),
            "indexed_at": now_dt,
        })
    return records


def build_demo_incident_cache_records(tenant_id: str = "default") -> list[dict[str, Any]]:
    """Build ``SentinelIncidentCache`` row dicts from the synthetic dataset."""
    now_dt = datetime.now(timezone.utc)
    dataset = build_demo_dataset(now_dt)
    alerts_by_id = {a["SystemAlertId"]: a for a in dataset["SecurityAlert"]}
    watchlists = dataset["Watchlist"]
    wl_keys = {str(w["SearchKey"]).lower(): w["WatchlistAlias"] for w in watchlists}

    out: list[dict[str, Any]] = []
    for inc in dataset["SecurityIncident"]:
        inc_num = int(inc["IncidentNumber"])
        linked_alerts = [alerts_by_id[aid] for aid in (inc.get("AlertIds") or []) if aid in alerts_by_id]
        entities: list[dict[str, Any]] = []
        wl_tags: list[str] = []
        for al in linked_alerts:
            for ent in al.get("Entities") or []:
                if ent not in entities:
                    entities.append(ent)
                for candidate_val in (
                    ent.get("Address"),
                    ent.get("UserPrincipalName"),
                    ent.get("HostName"),
                    ent.get("ResourceId"),
                ):
                    if candidate_val and str(candidate_val).lower() in wl_keys:
                        alias = wl_keys[str(candidate_val).lower()]
                        if alias not in wl_tags:
                            wl_tags.append(alias)
        add = inc.get("AdditionalData") or {}
        owner = inc.get("Owner") or {}
        sev = str(inc.get("Severity") or "Medium")
        score = 94 if inc_num == 4821 else (72 if sev == "Medium" else 25)
        out.append({
            "tenant_id": tenant_id or "default",
            "workspace_id": DEMO_WORKSPACE_ID,
            "workspace_name": DEMO_WORKSPACE_NAME,
            "incident_number": inc_num,
            "incident_arm_id": (
                f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{DEMO_RESOURCE_GROUP}"
                f"/providers/Microsoft.OperationalInsights/workspaces/{DEMO_WORKSPACE_ID}"
                f"/providers/Microsoft.SecurityInsights/incidents/{inc['IncidentName']}"
            ),
            "etag": f'"{inc_num}-v1"',
            "title": inc["Title"],
            "description": inc["Description"],
            "severity": sev,
            "status": inc["Status"],
            "classification": inc.get("Classification") or None,
            "owner_upn": owner.get("userPrincipalName") or None,
            "alert_count": int(add.get("alertsCount") or max(1, len(linked_alerts))),
            "entities_json": entities,
            "alerts_json": linked_alerts,
            "mitre_tactics_json": list(add.get("tactics") or []),
            "mitre_techniques_json": list(add.get("techniques") or []),
            "watchlist_tags_json": wl_tags,
            "ai_triage_score": score,
            "ai_summary": inc["Description"],
            "created_time_utc": _parse_iso_dt(inc.get("CreatedTime"), now_dt),
            "last_modified_utc": _parse_iso_dt(inc.get("LastModifiedTime"), now_dt),
            "synced_at": now_dt,
        })
    return out


def _sync_db_seed_or_purge(tenant_id: str, *, seed: bool) -> dict[str, int]:
    """Synchronously seed or purge ``WorkspaceTableSchema`` & ``SentinelIncidentCache`` rows.

    Uses a short-lived ``NullPool`` engine so it never collides with an outer asyncio
    event loop's pooled connections when invoked from ``asyncio.to_thread`` or sync tests.
    """
    import asyncio as _asyncio

    from sqlalchemy import create_engine, delete
    from sqlalchemy.orm import Session as SyncSession
    from sqlalchemy.pool import NullPool

    from app.core.config import get_settings
    from app.core.db import Base
    from app.models import SentinelIncidentCache, WorkspaceTableSchema

    db_url = get_settings().resolved_database_url
    if db_url.startswith("sqlite"):
        sync_url = db_url.replace("+aiosqlite", "")
        eng = create_engine(sync_url, connect_args={"timeout": 30}, poolclass=NullPool)
        try:
            Base.metadata.create_all(eng)
            with SyncSession(eng) as session:
                del_s = session.execute(
                    delete(WorkspaceTableSchema).where(
                        WorkspaceTableSchema.workspace_id == DEMO_WORKSPACE_ID
                    )
                ).rowcount or 0
                del_i = session.execute(
                    delete(SentinelIncidentCache).where(
                        SentinelIncidentCache.workspace_id == DEMO_WORKSPACE_ID
                    )
                ).rowcount or 0
                if not seed:
                    session.commit()
                    return {"schemas": int(del_s), "incidents": int(del_i)}

                schemas = build_demo_schema_records()
                for rec in schemas:
                    session.add(WorkspaceTableSchema(**rec))
                incidents = build_demo_incident_cache_records(tenant_id)
                for inc in incidents:
                    session.add(SentinelIncidentCache(**inc))
                session.commit()
                return {"schemas": len(schemas), "incidents": len(incidents)}
        finally:
            eng.dispose()

    async def _pg_op() -> dict[str, int]:
        from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

        aeng = create_async_engine(db_url, poolclass=NullPool)
        maker = async_sessionmaker(aeng, expire_on_commit=False, class_=AsyncSession)
        try:
            async with maker() as session:
                res_s = await session.execute(
                    delete(WorkspaceTableSchema).where(
                        WorkspaceTableSchema.workspace_id == DEMO_WORKSPACE_ID
                    )
                )
                res_i = await session.execute(
                    delete(SentinelIncidentCache).where(
                        SentinelIncidentCache.workspace_id == DEMO_WORKSPACE_ID
                    )
                )
                if not seed:
                    await session.commit()
                    return {
                        "schemas": int(res_s.rowcount or 0),
                        "incidents": int(res_i.rowcount or 0),
                    }
                schemas = build_demo_schema_records()
                for rec in schemas:
                    session.add(WorkspaceTableSchema(**rec))
                incidents = build_demo_incident_cache_records(tenant_id)
                for inc in incidents:
                    session.add(SentinelIncidentCache(**inc))
                await session.commit()
                return {"schemas": len(schemas), "incidents": len(incidents)}
        finally:
            await aeng.dispose()

    return _asyncio.run(_pg_op())


def is_demo_loaded(tenant_id: str = "default") -> dict[str, Any]:
    """Return whether the synthetic demo workspace (`contoso-global-sec-ws`) is loaded."""
    from app.connectors import demo as conn_demo
    from app.connectors.registry import get_connector
    from app.evidence import registry as ev_reg
    from app.workspaces.registry import get_workspace

    tid = tenant_id or "default"
    state = _read_state()
    tenant_entry = (state.get("tenants") or {}).get(tid) or {}
    ws_loaded = bool(tenant_entry.get("loaded")) or (get_workspace(DEMO_WORKSPACE_ID) is not None)
    ev_loaded = bool(ev_reg.list_snapshots(tid, tag="demo", include_deleted=False))
    conn_loaded = any(get_connector(cid) is not None for cid in conn_demo.DEMO_CONNECTOR_IDS)

    present = {
        "workspace": ws_loaded,
        "evidence_locker": ev_loaded,
        "connectors": conn_loaded,
    }
    return {
        "loaded": any(present.values()),
        "workspace_id": DEMO_WORKSPACE_ID,
        "workspace_name": DEMO_WORKSPACE_NAME,
        "customer_id": DEMO_CUSTOMER_ID,
        "loaded_at": tenant_entry.get("loaded_at"),
        "present": present,
    }


def load_demo_workspace(tenant_id: str = "default") -> dict[str, Any]:
    """Seed `contoso-global-sec-ws` in workspaces registry, DB caches, evidence, and connectors."""
    from app.connectors import demo as conn_demo
    from app.evidence import demo as ev_demo
    from app.evidence import registry as ev_reg
    from app.workspaces.registry import list_workspaces, upsert_workspace

    tid = tenant_id or "default"
    seeded: list[str] = []
    errors: dict[str, str] = {}

    try:
        has_non_demo = any(w["id"] != DEMO_WORKSPACE_ID for w in list_workspaces())
        upsert_workspace({
            "id": DEMO_WORKSPACE_ID,
            "display_name": DEMO_WORKSPACE_NAME,
            "workspace_name": DEMO_WORKSPACE_ID,
            "customer_id": DEMO_CUSTOMER_ID,
            "subscription_id": DEMO_SUBSCRIPTION_ID,
            "resource_group": DEMO_RESOURCE_GROUP,
            "azure_tenant_id": DEMO_TENANT_GUID,
            "azure_cloud": "AzureCloud",
            "auth_mode": "demo",
            "is_demo": True,
            "is_lighthouse": False,
            "is_default": not has_non_demo,
            "disabled": False,
            "read_only": True,
            "arg_enabled": True,
            "hosted_mcp_enabled": False,
            "clouds_summary": ["Azure", "AWS", "Entra ID", "Defender XDR", "Palo Alto PAN-OS"],
            "status": "ok",
            "status_detail": f"Operation CloudPivot synthetic dataset ({len(DEMO_TABLE_METADATA)} tables)",
            "table_count": len(DEMO_TABLE_METADATA),
            "last_tested": datetime.now(timezone.utc).isoformat(),
            "last_schema_sync": datetime.now(timezone.utc).isoformat(),
        })
        seeded.append("workspace_registry")
    except Exception as exc:  # noqa: BLE001
        errors["workspace_registry"] = str(exc)[:200]

    try:
        counts = _sync_db_seed_or_purge(tid, seed=True)
        if counts.get("schemas"):
            seeded.append("table_schemas")
        if counts.get("incidents"):
            seeded.append("incident_cache")
    except Exception as exc:  # noqa: BLE001
        errors["db_cache"] = str(exc)[:200]

    try:
        for snap in ev_reg.list_snapshots(tid, tag="demo", include_deleted=True):
            ev_reg.purge(tid, snap["id"])
        ev_demo.seed_demo(tenant_id=tid)
        seeded.append("evidence_locker")
    except Exception as exc:  # noqa: BLE001
        errors["evidence_locker"] = str(exc)[:200]

    try:
        conn_demo.seed_demo()
        seeded.append("connectors")
    except Exception as exc:  # noqa: BLE001
        errors["connectors"] = str(exc)[:200]

    now_iso = datetime.now(timezone.utc).isoformat()

    def _mark_loaded(data: dict[str, Any]) -> None:
        tenants = data.setdefault("tenants", {})
        tenants[tid] = {
            "loaded": True,
            "workspace_id": DEMO_WORKSPACE_ID,
            "workspace_name": DEMO_WORKSPACE_NAME,
            "customer_id": DEMO_CUSTOMER_ID,
            "loaded_at": now_iso,
        }

    jsonstore.mutate_json(_STATE_PATH, {"tenants": {}}, _mark_loaded)
    seeded.insert(0, "workspace")
    return {
        "workspace_id": DEMO_WORKSPACE_ID,
        "workspace_name": DEMO_WORKSPACE_NAME,
        "customer_id": DEMO_CUSTOMER_ID,
        "seeded": seeded,
        "errors": errors,
        "manifest_json": json.dumps({"workspace_id": DEMO_WORKSPACE_ID, "tables": len(DEMO_TABLE_METADATA)}),
    }


def unload_demo_workspace(tenant_id: str = "default") -> dict[str, Any]:
    """Purge only synthetic demo entries for `contoso-global-sec-ws`; real data is untouched."""
    from app.connectors import demo as conn_demo
    from app.evidence import registry as ev_reg
    from app.workspaces.registry import delete_workspace

    tid = tenant_id or "default"
    removed: dict[str, Any] = {}
    errors: dict[str, str] = {}

    try:
        removed["workspace_registry"] = delete_workspace(DEMO_WORKSPACE_ID)
    except Exception as exc:  # noqa: BLE001
        errors["workspace_registry"] = str(exc)[:200]

    try:
        removed["db_cache"] = _sync_db_seed_or_purge(tid, seed=False)
    except Exception as exc:  # noqa: BLE001
        errors["db_cache"] = str(exc)[:200]

    try:
        snaps = ev_reg.list_snapshots(tid, tag="demo", include_deleted=True)
        purged = 0
        for s in snaps:
            if ev_reg.purge(tid, s["id"]):
                purged += 1
        removed["evidence_locker"] = purged
    except Exception as exc:  # noqa: BLE001
        errors["evidence_locker"] = str(exc)[:200]

    try:
        removed["connectors"] = conn_demo.purge_demo()
    except Exception as exc:  # noqa: BLE001
        errors["connectors"] = str(exc)[:200]

    was_loaded = False

    def _mark_unloaded(data: dict[str, Any]) -> None:
        nonlocal was_loaded
        tenants = data.setdefault("tenants", {})
        if tid in tenants:
            was_loaded = bool((tenants.pop(tid) or {}).get("loaded"))

    jsonstore.mutate_json(_STATE_PATH, {"tenants": {}}, _mark_unloaded)
    removed["workspace"] = was_loaded
    return {
        "workspace_id": DEMO_WORKSPACE_ID,
        "removed": removed,
        "errors": errors,
    }

