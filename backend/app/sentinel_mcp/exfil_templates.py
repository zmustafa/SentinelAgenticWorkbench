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

    plan = validate_and_rewrite_kql(
        kql,
        allow_paid_scan=True,
        table_schemas=schema_map,
        start_utc=start_iso,
        end_utc=end_iso,
    )

    by_low = {k.lower(): v for k, v in schema_map.items()}
    ref_tables = plan.referenced_tables or extract_referenced_tables(
        strip_kql_comments(kql or ""),
        set(by_low.keys()),
    )

    chosen_meta: dict[str, Any] | None = None
    for tname in ref_tables:
        cand = by_low.get(tname.lower())
        if cand and str(cand.get("plan") or "") in ("Basic", "Auxiliary"):
            chosen_meta = cand
            break
    if chosen_meta is None and ref_tables:
        chosen_meta = by_low.get(ref_tables[0].lower())

    primary_table = str(
        (chosen_meta or {}).get("table_name") or (ref_tables[0] if ref_tables else "Unknown")
    )
    daily_gb = float((chosen_meta or {}).get("daily_gb_estimate") or 0.0)
    plan_tier = str((chosen_meta or {}).get("plan") or "Basic")

    win_sec = (end_dt - start_dt).total_seconds()
    surgical_est_gb = round(daily_gb * (win_sec / 86400.0), 2)
    surgical_est_usd = round_paid_scan_usd(daily_gb * (win_sec / 86400.0) * PAID_SCAN_USD_PER_GB)
    full_est_usd = round_paid_scan_usd(daily_gb * max(1.0, float(full_window_days)) * PAID_SCAN_USD_PER_GB)

    return {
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
