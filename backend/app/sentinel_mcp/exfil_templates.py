"""Surgical ``Basic``-log window slicer planner & curated exfiltration KQL templates."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.demo_catalog import DEMO_TABLE_METADATA, DEMO_WORKSPACE_ID
from app.sentinel_mcp.kql_guard import (
    MAX_SURGICAL_WINDOW_HOURS,
    PAID_SCAN_USD_PER_GB,
    KqlGuardError,
    extract_referenced_tables,
    format_utc_iso,
    parse_utc_iso,
    round_paid_scan_usd,
    strip_kql_comments,
    validate_and_rewrite_kql,
)
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.registry import resolve_workspace

EXFIL_TEMPLATES: tuple[dict[str, Any], ...] = (
    {
        "id": "aws_vpc_exfil_bytes",
        "title": "AWS VPC Flow Egress & Exfiltration Bytes Proof",
        "category": "cloud_exfiltration",
        "mitre_techniques": ["T1048", "T1190"],
        "tables": ["AWSVPCFlow"],
        "supports_surgical_window": True,
        "description": (
            "Quantifies accepted TCP session volume, packet counts, and top external peers "
            "across AWSVPCFlow (ideal for 30-minute Basic-tier surgical proof slicing)."
        ),
        "kql": (
            "AWSVPCFlow\n"
            '| where Action == "ACCEPT"\n'
            "| where not(ipv4_is_private(SrcIpAddr)) or not(ipv4_is_private(DstIpAddr))\n"
            "| summarize Flows=count(), TotalBytes=sum(Bytes), TotalMB=round(sum(Bytes) / 1048576.0, 2), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by SrcIpAddr, DstIpAddr, DstPortNumber, InstanceId, InterfaceId\n"
            "| order by TotalBytes desc\n"
            "| take 50"
        ),
    },
    {
        "id": "sql_db_exfil_audit",
        "title": "SQL / Database Audit Bulk Extraction & Secret Access",
        "category": "data_exfiltration",
        "mitre_techniques": ["T1213", "T1555.006"],
        "tables": ["AzureDiagnostics"],
        "supports_surgical_window": True,
        "description": (
            "Detects high-frequency database query extraction or Key Vault SecretGet bursts "
            "from non-service client IPs in AzureDiagnostics."
        ),
        "kql": (
            "AzureDiagnostics\n"
            '| where OperationName in ("SQLSecurityAuditEvents", "BatchCompleted", "SecretGet", "SecretList")\n'
            "| summarize Operations=count(), Targets=make_set(id_s, 15), FirstSeen=min(TimeGenerated), "
            "LastSeen=max(TimeGenerated) by CallerIPAddress, identity_claim_upn_s, Resource, OperationName\n"
            "| order by Operations desc\n"
            "| take 50"
        ),
    },
    {
        "id": "firewall_egress_spike",
        "title": "Perimeter Firewall Outbound Egress Byte Spike",
        "category": "network_exfiltration",
        "mitre_techniques": ["T1041", "T1048"],
        "tables": ["CommonSecurityLog"],
        "supports_surgical_window": True,
        "description": (
            "Ranks allowed outbound firewall sessions by cumulative SentBytes/ReceivedBytes "
            "to pinpoint staging or bulk C2 exfiltration channels."
        ),
        "kql": (
            "CommonSecurityLog\n"
            '| where DeviceAction =~ "allow" and DestinationPort != 53\n'
            "| summarize Sessions=count(), SentMB=round(sum(SentBytes) / 1048576.0, 2), "
            "RecvMB=round(sum(ReceivedBytes) / 1048576.0, 2), Ports=make_set(DestinationPort, 10) "
            "by SourceIP, DestinationIP, DeviceProduct, Computer\n"
            "| order by SentMB desc\n"
            "| take 50"
        ),
    },
    {
        "id": "waf_suricata_exploit_headers",
        "title": "WAF / Suricata / Proxy Exploit URI & Header Hunt",
        "category": "initial_access",
        "mitre_techniques": ["T1190", "T1071.001"],
        "tables": ["CommonSecurityLog"],
        "supports_surgical_window": True,
        "description": (
            "Hunts HTTP/WAF/IDS request URLs and activities for SSRF (169.254.169.254), "
            "JNDI, command-injection, and path-traversal payloads."
        ),
        "kql": (
            "CommonSecurityLog\n"
            '| where RequestURL has_any ("169.254.169.254", "meta-data", "jndi:", "../", "cmd=", "/bin/sh") '
            'or Activity has_any ("exploit", "scan", "injection", "ssrf")\n'
            "| project TimeGenerated, SourceIP, DestinationIP, DestinationPort, DeviceAction, Activity, RequestURL\n"
            "| order by TimeGenerated desc\n"
            "| take 100"
        ),
    },
    {
        "id": "imds_cred_theft_hunt",
        "title": "Cloud IMDS (169.254.169.254) IAM Role Credential Harvest",
        "category": "credential_access",
        "mitre_techniques": ["T1552.005"],
        "tables": ["DeviceProcessEvents"],
        "supports_surgical_window": False,
        "description": (
            "Identifies processes invoking curl, wget, python, or Invoke-RestMethod against "
            "the AWS/Azure Instance Metadata Service (169.254.169.254) to steal temporary role tokens."
        ),
        "kql": (
            "DeviceProcessEvents\n"
            '| where ProcessCommandLine has "169.254.169.254" '
            'or ProcessCommandLine has_any ("security-credentials", "metadata/identity/oauth2/token")\n'
            "| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, "
            "FileName, ProcessCommandLine, SHA256\n"
            "| order by TimeGenerated asc\n"
            "| take 100"
        ),
    },
    {
        "id": "m365_sharepoint_exchange_exfil",
        "title": "M365 SharePoint / OneDrive / Exchange Bulk Access & Inbox Rules",
        "category": "m365_saas_exfiltration",
        "mitre_techniques": ["T1530", "T1114.002", "T1098"],
        "tables": ["OfficeActivity"],
        "supports_surgical_window": True,
        "description": (
            "Detects mass SharePoint/OneDrive FileDownloaded bursts, Exchange MailItemsAccessed spikes, "
            "and persistence via New-InboxRule / Add-MailboxPermission in OfficeActivity."
        ),
        "kql": (
            "OfficeActivity\n"
            '| where Operation in ("FileDownloaded", "FileSyncDownloadedFull", "MailItemsAccessed", "New-InboxRule", "Set-InboxRule", "Add-MailboxPermission")\n'
            "| summarize Events=count(), DistinctObjects=dcount(OfficeObjectId), SampleObjects=make_set(OfficeObjectId, 8), "
            "ClientIPs=make_set(ClientIP, 8), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by UserId, OfficeWorkload, Operation\n"
            "| order by Events desc\n"
            "| take 50"
        ),
    },
    {
        "id": "azure_storage_blob_exfil",
        "title": "Azure Storage Blob Bulk Extraction & Anonymous Access",
        "category": "azure_data_exfiltration",
        "mitre_techniques": ["T1530"],
        "tables": ["StorageBlobLogs"],
        "supports_surgical_window": True,
        "description": (
            "Quantifies high-volume GetBlob / ListBlobs reads, total response MB, and unfamiliar caller IPs "
            "across Azure Storage accounts."
        ),
        "kql": (
            "StorageBlobLogs\n"
            '| where OperationName in ("GetBlob", "ListBlobs", "GetContainerACL")\n'
            "| summarize Reads=count(), TotalMB=round(sum(ResponseBodySize) / 1048576.0, 2), "
            "SampleURIs=make_set(Uri, 5), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by AccountName, CallerIpAddress, AuthenticationType, OperationName\n"
            "| order by TotalMB desc, Reads desc\n"
            "| take 50"
        ),
    },
    {
        "id": "azfw_dns_beaconing_hunt",
        "title": "Azure Firewall & ASIM DNS High-Entropy Tunneling / C2 Hunt",
        "category": "network_exfiltration",
        "mitre_techniques": ["T1071.004", "T1048"],
        "tables": ["ASimDnsActivityLogs"],
        "supports_surgical_window": True,
        "description": (
            "Identifies hosts issuing high volumes of long subdomain queries to rare parent domains "
            "indicative of DNS tunneling or C2 beaconing."
        ),
        "kql": (
            "ASimDnsActivityLogs\n"
            "| where isnotempty(DnsQuery) and strlen(DnsQuery) > 45\n"
            "| summarize Queries=count(), DistinctLabels=dcount(DnsQuery), SampleQueries=make_set(DnsQuery, 5) "
            "by SrcIpAddr, DvcHostname\n"
            "| where DistinctLabels >= 20\n"
            "| order by DistinctLabels desc\n"
            "| take 50"
        ),
    },
    {
        "id": "entra_spn_oauth_abuse_hunt",
        "title": "Entra Service Principal Sign-In Anomaly & Secret Addition",
        "category": "identity_workload",
        "mitre_techniques": ["T1078.004", "T1098.001", "T1528"],
        "tables": ["AADServicePrincipalSignInLogs"],
        "supports_surgical_window": False,
        "description": (
            "Profiles non-human Entra Service Principal sign-ins by distinct external source IPs, target resources, "
            "and failure spikes."
        ),
        "kql": (
            "AADServicePrincipalSignInLogs\n"
            "| summarize Calls=count(), Failed=countif(ResultType != '0'), DistinctIPs=dcount(IPAddress), "
            "IPs=make_set(IPAddress, 10), Resources=make_set(ResourceDisplayName, 8) "
            "by ServicePrincipalName, ServicePrincipalId, AppId\n"
            "| order by DistinctIPs desc, Calls desc\n"
            "| take 50"
        ),
    },
    {
        "id": "defender_phish_click_chain",
        "title": "Defender for Office 365 Phishing Delivery & Click-Through Chain",
        "category": "initial_access",
        "mitre_techniques": ["T1566.002"],
        "tables": ["UrlClickEvents"],
        "supports_surgical_window": False,
        "description": (
            "Finds users who clicked permitted or phish-classified URLs in SafeLinks (UrlClickEvents) "
            "for immediate token/session triage."
        ),
        "kql": (
            "UrlClickEvents\n"
            "| where IsClickedThrough == true or ActionType has_any ('ClickAllowed', 'ClickBlocked')\n"
            "| project TimeGenerated, AccountUpn, ActionType, IsClickedThrough, IPAddress, Url, NetworkMessageId\n"
            "| order by TimeGenerated desc\n"
            "| take 100"
        ),
    },
    {
        "id": "webshell_child_process_hunt",
        "title": "Web / Java / App Worker Spawning Shell Child Process",
        "category": "execution",
        "mitre_techniques": ["T1505.003", "T1059.004"],
        "tables": ["DeviceProcessEvents"],
        "supports_surgical_window": False,
        "description": (
            "Detects public-facing application runtimes (java, w3wp.exe, nginx, node, dotnet, php-fpm) "
            "spawning interactive shells or discovery utilities."
        ),
        "kql": (
            "DeviceProcessEvents\n"
            '| where InitiatingProcessFileName in~ ("java", "java.exe", "w3wp.exe", "nginx", "apache2", "httpd", "node", "dotnet")\n'
            '| where FileName in~ ("sh", "bash", "dash", "cmd.exe", "powershell.exe", "pwsh", "curl", "wget", "whoami", "env")\n'
            "| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, "
            "InitiatingProcessCommandLine, FileName, ProcessCommandLine, SHA256\n"
            "| order by TimeGenerated asc\n"
            "| take 100"
        ),
    },
)


def list_exfil_templates() -> list[dict[str, Any]]:
    """Return a fresh copy of the 6 curated exfiltration & exploit KQL templates."""
    return [dict(item, mitre_techniques=list(item["mitre_techniques"]), tables=list(item["tables"])) for item in EXFIL_TEMPLATES]


async def build_surgical_basic_plan(
    kql: str,
    *,
    workspace_id: str | None = None,
    center_utc: str | None = None,
    window_minutes: int = 30,
    full_window_days: float = 7.0,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Build a surgical sub-6h KQL execution plan with fractional-day Basic-log cost estimates."""
    max_minutes = MAX_SURGICAL_WINDOW_HOURS * 60
    win_min = max(1, min(int(window_minutes or 30), max_minutes))

    if center_utc and str(center_utc).strip():
        center_dt = parse_utc_iso(center_utc)
        if center_dt is None:
            raise KqlGuardError(
                f"Invalid center_utc '{center_utc}'; expected ISO-8601 UTC timestamp.",
                code="invalid_time_window",
            )
        half = timedelta(seconds=(win_min * 60) / 2.0)
        start_dt = center_dt - half
        end_dt = center_dt + half
    else:
        end_dt = datetime.now(timezone.utc).replace(microsecond=0)
        start_dt = end_dt - timedelta(minutes=win_min)

    start_iso = format_utc_iso(start_dt)
    end_iso = format_utc_iso(end_dt)

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    schemas_list = await get_workspace_schemas(wid, db=db)
    schema_map: dict[str, dict[str, Any]] = {}
    for s in schemas_list:
        daily_est = s.get("daily_gb_estimate")
        if daily_est is None and s.get("total_gb_14d") is not None:
            daily_est = round(float(s["total_gb_14d"]) / 14.0, 4)
        schema_map[s["table_name"]] = {**s, "daily_gb_estimate": float(daily_est or 0.0)}

    if not schema_map:
        for tname, meta in DEMO_TABLE_METADATA.items():
            schema_map[tname] = {
                "table_name": tname,
                "plan": meta["plan"],
                "daily_gb_estimate": float(meta["daily_gb"]),
            }

    is_demo_ws = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    by_low = {k.lower(): v for k, v in schema_map.items()}
    prelim_tables = extract_referenced_tables(strip_kql_comments(kql or ""), set(by_low.keys()))
    prelim_meta: dict[str, Any] | None = None
    for tname in prelim_tables:
        cand = by_low.get(tname.lower())
        if cand and str(cand.get("plan") or "") in ("Basic", "Auxiliary"):
            prelim_meta = cand
            break
    if prelim_meta is None and prelim_tables:
        prelim_meta = by_low.get(prelim_tables[0].lower())

    eff_kql = kql
    basic_operator_adapted = False
    if (
        not is_demo_ws
        and prelim_meta is not None
        and str(prelim_meta.get("plan") or "") in ("Basic", "Auxiliary")
        and any(op in (kql or "").lower() for op in ("| summarize", "\n| summarize", "| order by", "\n| order by", "| top "))
    ):
        ptbl = str(prelim_meta.get("table_name") or prelim_tables[0])
        if ptbl == "AWSVPCFlow":
            col_names_low = {str(c.get("name") or "").lower(): str(c.get("name") or "") for c in (prelim_meta.get("columns") or [])}
            src_c = col_names_low.get("srcaddr") or col_names_low.get("srcipaddr") or "SrcAddr"
            dst_c = col_names_low.get("dstaddr") or col_names_low.get("dstipaddr") or "DstAddr"
            port_c = col_names_low.get("dstport") or col_names_low.get("dstportnumber") or "DstPort"
            eff_kql = (
                "AWSVPCFlow\n"
                '| where Action == "ACCEPT"\n'
                f"| where not(ipv4_is_private({src_c})) or not(ipv4_is_private({dst_c}))\n"
                "| where Bytes >= 1048576\n"
                f"| project TimeGenerated, {src_c}, {dst_c}, {port_c}, Bytes, Packets, InstanceId, InterfaceId\n"
                "| take 200"
            )
            basic_operator_adapted = True

    plan = validate_and_rewrite_kql(
        eff_kql,
        allow_paid_scan=True,
        table_schemas=schema_map,
        start_utc=start_iso,
        end_utc=end_iso,
    )

    ref_tables = plan.referenced_tables or prelim_tables
    chosen_meta = prelim_meta
    primary_table = str(
        (chosen_meta or {}).get("table_name") or (ref_tables[0] if ref_tables else "Unknown")
    )
    daily_gb = float((chosen_meta or {}).get("daily_gb_estimate") or 0.0)
    plan_tier = str((chosen_meta or {}).get("plan") or "Basic")

    if daily_gb <= 0.0 and not is_demo_ws and primary_table != "Unknown":
        from app.sentinel_mcp.kql_guard import execute_guarded_kql

        u_res = await execute_guarded_kql(
            f'Usage | where TimeGenerated > ago(7d) and DataType =~ "{primary_table}" | summarize TotalMB = sum(Quantity)',
            workspace_id=wid,
            timespan="P7D",
            max_rows=5,
            purpose=f"Basic log daily GB lookup for {primary_table}",
            db=db,
        )
        u_rows = u_res.get("rows") or []
        if u_rows and float(u_rows[0].get("TotalMB") or 0.0) > 0:
            daily_gb = round((float(u_rows[0]["TotalMB"]) / 1024.0) / 7.0, 4)

    win_sec = (end_dt - start_dt).total_seconds()
    surgical_est_gb = round(daily_gb * (win_sec / 86400.0), 2)
    surgical_est_usd = round_paid_scan_usd(daily_gb * (win_sec / 86400.0) * PAID_SCAN_USD_PER_GB)
    full_est_usd = round_paid_scan_usd(daily_gb * max(1.0, float(full_window_days)) * PAID_SCAN_USD_PER_GB)

    out_plan: dict[str, Any] = {
        "ok": True,
        "workspace_id": wid,
        "rewritten_kql": plan.rewritten_kql,
        "start_utc": start_iso,
        "end_utc": end_iso,
        "window_minutes": win_min,
        "table_name": primary_table,
        "plan": plan_tier,
        "daily_gb_estimate": daily_gb,
        "full_window_est_usd": full_est_usd,
        "surgical_est_gb": surgical_est_gb,
        "surgical_est_usd": surgical_est_usd,
    }
    if basic_operator_adapted:
        out_plan["basic_logs_note"] = (
            f"Adapted KQL for live Azure Basic Logs table '{primary_table}' (removed unsupported summarize/order by operators; "
            "Basic Logs /api/search supports where, extend, project, parse, and take)."
        )
    return out_plan
