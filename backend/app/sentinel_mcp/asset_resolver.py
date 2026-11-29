"""Cloud & Endpoint Asset Resolver (`resolve_cloud_asset`).

Resolves internal/public IPs, hostnames, EC2 instance/ENI/IAM ARNs, and Azure Resource
IDs across Azure Resource Graph (ARG), Sentinel Watchlists, and multi-cloud telemetry
(``AWSVPCFlow``, ``AWSCloudTrail``, ``DeviceNetworkEvents``).
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.demo_catalog import (
    BACKUP_ROLE_ARN,
    DEMO_SUBSCRIPTION_ID,
    DEMO_WORKSPACE_ID,
    JUMP_HOST,
    KEYVAULT_NAME,
    SCANNER_IP,
    VICTIM_AWS_IP,
    VICTIM_ENI,
    VICTIM_HOST,
    VICTIM_INSTANCE_ID,
    VICTIM_ROLE_ARN,
)
from app.sentinel_mcp.demo_kql_emulator import parse_timespan
from app.sentinel_mcp.incidents_arm import check_watchlists
from app.sentinel_mcp.ioc_sweeper import refang_indicator
from app.sentinel_mcp.kql_guard import _format_iso_timespan, execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import resolve_workspace

_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def is_internal_ip(raw_ip: str) -> bool:
    try:
        addr = ipaddress.ip_address((raw_ip or "").strip())
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS if addr.version == net.version)

_DEMO_ASSETS: list[dict[str, Any]] = [
    {
        "keys": {
            VICTIM_AWS_IP.lower(),
            VICTIM_INSTANCE_ID.lower(),
            VICTIM_ENI.lower(),
            VICTIM_HOST.lower(),
            VICTIM_ROLE_ARN.lower(),
            "prodworkerrole",
        },
        "asset": {
            "asset_type": "aws_ec2_instance",
            "cloud": "AWS",
            "name": VICTIM_HOST,
            "resource_id": VICTIM_INSTANCE_ID,
            "private_ip": VICTIM_AWS_IP,
            "interface_id": VICTIM_ENI,
            "vpc_id": "vpc-0contoso01",
            "account_id": "123456789012",
            "region": "us-east-1",
            "iam_role_arn": VICTIM_ROLE_ARN,
            "os": "Linux (Amazon Linux 2023)",
            "service": "contoso-api-worker (Java TCP/8443)",
            "environment": "Production",
            "criticality": "Critical",
            "owner": "Platform API Team",
            "tags": {"CrownJewel": "true", "Service": "CustomerExportsAPI"},
        },
    },
    {
        "keys": {
            JUMP_HOST.lower(),
            "10.10.4.25",
            f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourcegroups/rg-contoso-corp/providers/microsoft.compute/virtualmachines/{JUMP_HOST}".lower(),
        },
        "asset": {
            "asset_type": "azure_virtual_machine",
            "cloud": "Azure",
            "name": JUMP_HOST,
            "resource_id": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-corp/providers/Microsoft.Compute/virtualMachines/{JUMP_HOST}",
            "private_ip": "10.10.4.25",
            "subscription_id": DEMO_SUBSCRIPTION_ID,
            "resource_group": "rg-contoso-corp",
            "region": "eastus2",
            "os": "Windows Server 2022",
            "environment": "Corporate Shared",
            "criticality": "High",
            "owner": "Cloud Infrastructure Operations",
        },
    },
    {
        "keys": {
            KEYVAULT_NAME.lower(),
            f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourcegroups/rg-contoso-nonprod/providers/microsoft.keyvault/vaults/{KEYVAULT_NAME}".lower(),
        },
        "asset": {
            "asset_type": "azure_key_vault",
            "cloud": "Azure",
            "name": KEYVAULT_NAME,
            "resource_id": f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/rg-contoso-nonprod/providers/Microsoft.KeyVault/vaults/{KEYVAULT_NAME}",
            "subscription_id": DEMO_SUBSCRIPTION_ID,
            "resource_group": "rg-contoso-nonprod",
            "region": "eastus2",
            "environment": "NonProd / Staging",
            "criticality": "High",
            "owner": "Platform Security Engineering",
        },
    },
    {
        "keys": {BACKUP_ROLE_ARN.lower(), "backuprole", "10.24.99.15", "i-0backup001"},
        "asset": {
            "asset_type": "aws_iam_service_role",
            "cloud": "AWS",
            "name": "BackupRole",
            "resource_id": BACKUP_ROLE_ARN,
            "private_ip": "10.24.99.15",
            "instance_id": "i-0backup001",
            "account_id": "123456789012",
            "environment": "Production",
            "criticality": "Medium",
            "owner": "Storage & Backup Automation",
            "notes": "Authorized nightly S3 backup job running at 02:00 UTC.",
        },
    },
    {
        "keys": {SCANNER_IP.lower()},
        "asset": {
            "asset_type": "authorized_scanner",
            "cloud": "External / SecOps",
            "name": "Qualys External Scanner US-East",
            "public_ip": SCANNER_IP,
            "environment": "Security Operations",
            "criticality": "Informational",
            "owner": "SecOps Vulnerability Management",
        },
    },
]


def _kql_quote(v: str) -> str:
    return '"' + (v or "").replace("\\", "\\\\").replace('"', '\\"') + '"'


async def _query_arg(ws: dict[str, Any], needle: str) -> list[dict[str, Any]]:
    """Query Azure Resource Graph for VMs, NICs, Public IPs, or Resource IDs matching ``needle``."""
    if not ws.get("arg_enabled", True) or ws.get("is_demo"):
        return []
    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        return []
    safe_needle = needle.replace("'", "''")
    arg_query = (
        "Resources "
        f"| where id =~ '{safe_needle}' or name =~ '{safe_needle}' or tostring(properties) has '{safe_needle}' "
        "| project id, name, type, resourceGroup, subscriptionId, location, tags, properties "
        "| take 10"
    )
    body: dict[str, Any] = {"query": arg_query}
    # Omit `subscriptions` by default so Azure Resource Graph searches across ALL Azure
    # subscriptions accessible to the caller's token (enterprise Sentinel workspaces typically
    # live in a dedicated SOC subscription separate from production workload subscriptions).
    if ws.get("arg_scope_to_workspace_subscription") and ws.get("subscription_id"):
        body["subscriptions"] = [ws["subscription_id"]]
    try:
        from app.core.http_pool import shared_async_client

        async with shared_async_client(timeout=15.0, caller_httpx=httpx) as client:
            resp = await client.post(
                "https://management.azure.com/providers/Microsoft.ResourceGraph/resources",
                params={"api-version": "2022-10-01"},
                headers={"Authorization": f"Bearer {token}"},
                json=body,
            )
        if resp.status_code != 200:
            return []
        data = (resp.json() or {}).get("data") or []
        return data if isinstance(data, list) else []
    except Exception:  # noqa: BLE001
        return []


async def resolve_cloud_asset(
    ip_or_resource_id: str,
    workspace_id: str | None = None,
    *,
    timestamp: str | None = None,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Resolve an IP, hostname, AWS EC2/ENI/Role, or Azure Resource ID to workload context."""
    needle = refang_indicator(ip_or_resource_id)
    if not needle:
        return {"ok": False, "error": "ip_or_resource_id is required."}

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    matched_assets: list[dict[str, Any]] = []
    if is_demo:
        low = needle.lower()
        for entry in _DEMO_ASSETS:
            if low in entry["keys"]:
                matched_assets.append(dict(entry["asset"]))

    schemas = await get_workspace_schemas(wid, db=db)
    schema_by_low = {s["table_name"].lower(): s for s in (schemas or [])}

    def _can_query_analytics(tbl: str) -> bool:
        if is_demo or not schema_by_low:
            return True
        sch = schema_by_low.get(tbl.lower())
        return bool(sch and str(sch.get("plan") or "Analytics") not in ("Basic", "Auxiliary"))

    vpc_kql = (
        "AWSVPCFlow\n"
        "| where TimeGenerated > ago(7d)\n"
        f"| where SrcIpAddr == {_kql_quote(needle)} or DstIpAddr == {_kql_quote(needle)} "
        f"or InstanceId =~ {_kql_quote(needle)} or InterfaceId =~ {_kql_quote(needle)}\n"
        "| summarize Flows=count(), Bytes=sum(Bytes), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
        "by InstanceId, InterfaceId, AccountId, AwsRegion, VpcId"
    )
    fqdn_prefix_clause = (
        f" or DeviceName startswith {_kql_quote(needle + '.')}" if "." not in needle else ""
    )
    edr_kql = (
        "DeviceNetworkEvents\n"
        "| where TimeGenerated > ago(7d)\n"
        f"| where LocalIP == {_kql_quote(needle)} or DeviceName =~ {_kql_quote(needle)}{fqdn_prefix_clause}\n"
        "| summarize Events=count(), LocalIPs=make_set(LocalIP, 5) by DeviceId, DeviceName"
    )
    hb_fqdn_clause = (
        f" or Computer startswith {_kql_quote(needle + '.')}" if "." not in needle else ""
    )
    hb_kql = (
        "Heartbeat\n"
        "| where TimeGenerated > ago(7d)\n"
        f"| where ComputerIP == {_kql_quote(needle)} or Computer =~ {_kql_quote(needle)}{hb_fqdn_clause}\n"
        "| summarize arg_max(TimeGenerated, Computer, ComputerIP, OSType, OSName, ResourceId, SubscriptionId, ResourceGroup) by Computer"
    )
    dinfo_kql = (
        "DeviceInfo\n"
        "| where TimeGenerated > ago(7d)\n"
        f"| where PublicIP == {_kql_quote(needle)} or DeviceId =~ {_kql_quote(needle)} "
        f"or DeviceName =~ {_kql_quote(needle)}{fqdn_prefix_clause}\n"
        '| extend NormCloudPlatform = tostring(coalesce(column_ifexists("CloudPlatforms", ""), column_ifexists("CloudPlatform", ""))),\n'
        '         NormAzResId = tostring(column_ifexists("AzureResourceId", "")),\n'
        '         NormAwsRes = tostring(column_ifexists("AwsResourceName", "")),\n'
        '         NormGcpRes = tostring(column_ifexists("GcpFullResourceName", ""))\n'
        "| summarize arg_max(TimeGenerated, OSPlatform, OSVersion, PublicIP, NormCloudPlatform, "
        "MachineGroup, ExposureLevel, DeviceType, IsInternetFacing, LoggedOnUsers, NormAzResId, NormAwsRes, NormGcpRes) "
        "by DeviceId, DeviceName"
    )
    idinfo_kql = (
        "IdentityInfo\n"
        "| where TimeGenerated > ago(14d)\n"
        f"| where AccountUPN =~ {_kql_quote(needle)} or AccountName =~ {_kql_quote(needle)} or AccountObjectId =~ {_kql_quote(needle)}\n"
        "| summarize arg_max(TimeGenerated, AccountDisplayName, Department, JobTitle, Manager, AssignedRoles, GroupMembership, City, Country) "
        "by AccountUPN, AccountObjectId"
    )

    from app.core.db import SessionLocal

    async def _kql_isolated(q_str: str) -> dict[str, Any]:
        async with SessionLocal() as sub_db:
            return await execute_guarded_kql(q_str, workspace_id=wid, timespan="P7D", max_rows=5, db=sub_db)

    async def _wl_isolated() -> dict[str, Any]:
        async with SessionLocal() as sub_db:
            return await check_watchlists(needle, workspace_id=wid, db=sub_db)

    async def _empty_kql() -> dict[str, Any]:
        return {"ok": True, "rows": []}

    is_upn_like = "@" in needle
    arg_resources, vpc_res, edr_res, dinfo_res, hb_res, id_res, wl_res = await asyncio.gather(
        _query_arg(ws or {}, needle) if not is_demo else asyncio.sleep(0, result=[]),
        _kql_isolated(vpc_kql) if _can_query_analytics("AWSVPCFlow") else _empty_kql(),
        _kql_isolated(edr_kql) if _can_query_analytics("DeviceNetworkEvents") else _empty_kql(),
        _kql_isolated(dinfo_kql) if (not is_demo and _can_query_analytics("DeviceInfo")) else _empty_kql(),
        _kql_isolated(hb_kql) if not is_demo else _empty_kql(),
        _kql_isolated(idinfo_kql) if (not is_demo and (is_upn_like or _can_query_analytics("IdentityInfo"))) else _empty_kql(),
        _wl_isolated(),
    )

    seen_asset_names: set[str] = {str(a.get("name") or "").lower() for a in matched_assets if a.get("name")}

    for r in arg_resources or []:
        rname = str(r.get("name") or "")
        matched_assets.append({
            "asset_type": str(r.get("type") or "azure_resource"),
            "cloud": "Azure",
            "source": "AzureResourceGraph",
            "name": rname,
            "resource_id": r.get("id", ""),
            "subscription_id": r.get("subscriptionId", ""),
            "resource_group": r.get("resourceGroup", ""),
            "region": r.get("location", ""),
            "tags": r.get("tags") or {},
        })
        if rname:
            seen_asset_names.add(rname.lower())

    telemetry_evidence: list[dict[str, Any]] = []
    local_ips_by_device: dict[str, list[str]] = {}
    for row in vpc_res.get("rows") or []:
        telemetry_evidence.append({"source": "AWSVPCFlow", **row})
        inst_id = str(row.get("InstanceId") or "").strip()
        if inst_id and inst_id.lower() not in seen_asset_names:
            seen_asset_names.add(inst_id.lower())
            matched_assets.append({
                "asset_type": "aws_ec2_instance",
                "cloud": "AWS",
                "source": "AWSVPCFlow",
                "name": inst_id,
                "resource_id": inst_id,
                "interface_id": row.get("InterfaceId"),
                "account_id": row.get("AccountId"),
                "region": row.get("AwsRegion"),
                "vpc_id": row.get("VpcId"),
            })
    for row in edr_res.get("rows") or []:
        telemetry_evidence.append({"source": "DeviceNetworkEvents", **row})
        dname = str(row.get("DeviceName") or "").strip()
        raw_lips = row.get("LocalIPs")
        lips = [str(x) for x in raw_lips if x] if isinstance(raw_lips, list) else []
        if dname:
            local_ips_by_device[dname.lower()] = lips

    for row in dinfo_res.get("rows") or []:
        telemetry_evidence.append({"source": "DeviceInfo", **row})
        dname = str(row.get("DeviceName") or "").strip()
        if dname and dname.lower() not in seen_asset_names:
            seen_asset_names.add(dname.lower())
            lips = local_ips_by_device.get(dname.lower()) or []
            cloud_plat = str(row.get("NormCloudPlatform") or row.get("CloudPlatforms") or row.get("CloudPlatform") or "").strip() or "Endpoint / Hybrid"
            exp_lvl = str(row.get("ExposureLevel") or "").strip()
            matched_assets.append({
                "asset_type": str(row.get("DeviceType") or "defender_endpoint").lower(),
                "cloud": cloud_plat,
                "source": "DeviceInfo",
                "name": dname,
                "device_id": str(row.get("DeviceId") or ""),
                "resource_id": str(row.get("NormAzResId") or row.get("NormAwsRes") or row.get("NormGcpRes") or row.get("DeviceId") or dname),
                "public_ip": str(row.get("PublicIP") or ""),
                "private_ip": lips[0] if lips else "",
                "os": f"{row.get('OSPlatform') or ''} {row.get('OSVersion') or ''}".strip(),
                "machine_group": str(row.get("MachineGroup") or ""),
                "criticality": exp_lvl or ("High" if row.get("IsInternetFacing") else "Medium"),
                "internet_facing": bool(row.get("IsInternetFacing")),
            })

    # Fallback: if DeviceNetworkEvents matched an MDE endpoint without a recent DeviceInfo snapshot
    for row in edr_res.get("rows") or []:
        dname = str(row.get("DeviceName") or "").strip()
        if dname and dname.lower() not in seen_asset_names:
            seen_asset_names.add(dname.lower())
            lips = local_ips_by_device.get(dname.lower()) or []
            matched_assets.append({
                "asset_type": "defender_endpoint",
                "cloud": "Endpoint / Defender XDR",
                "source": "DeviceNetworkEvents",
                "name": dname,
                "device_id": str(row.get("DeviceId") or ""),
                "resource_id": str(row.get("DeviceId") or dname),
                "private_ip": lips[0] if lips else "",
            })

    for row in hb_res.get("rows") or []:
        telemetry_evidence.append({"source": "Heartbeat", **row})
        comp = str(row.get("Computer") or "").strip()
        if comp and comp.lower() not in seen_asset_names:
            seen_asset_names.add(comp.lower())
            rid = str(row.get("ResourceId") or "")
            matched_assets.append({
                "asset_type": "azure_arc_server" if "hybridcompute" in rid.lower() else "azure_virtual_machine",
                "cloud": "Azure Arc" if "hybridcompute" in rid.lower() else "Azure / Hybrid",
                "source": "Heartbeat",
                "name": comp,
                "resource_id": rid or comp,
                "subscription_id": str(row.get("SubscriptionId") or ""),
                "resource_group": str(row.get("ResourceGroup") or ""),
                "private_ip": str(row.get("ComputerIP") or ""),
                "os": str(row.get("OSName") or row.get("OSType") or ""),
            })

    for row in id_res.get("rows") or []:
        telemetry_evidence.append({"source": "IdentityInfo", **row})
        upn_val = str(row.get("AccountUPN") or "").strip()
        if upn_val and upn_val.lower() not in seen_asset_names:
            seen_asset_names.add(upn_val.lower())
            matched_assets.append({
                "asset_type": "entra_workforce_identity",
                "cloud": "Microsoft Entra ID",
                "source": "IdentityInfo",
                "name": upn_val,
                "display_name": str(row.get("AccountDisplayName") or ""),
                "resource_id": str(row.get("AccountObjectId") or upn_val),
                "department": str(row.get("Department") or ""),
                "job_title": str(row.get("JobTitle") or ""),
                "manager": str(row.get("Manager") or ""),
                "assigned_roles": row.get("AssignedRoles"),
            })

    return {
        "ok": True,
        "workspace_id": wid,
        "query": needle,
        "timestamp_hint": timestamp,
        "resolved": bool(matched_assets or telemetry_evidence or wl_res.get("matches")),
        "assets": matched_assets,
        "telemetry_bindings": telemetry_evidence,
        "watchlist_matches": wl_res.get("matches") or [],
    }


# --------------------------------------------------------------------------- Host IAM Blast-Radius & Prod-Boundary Tracer
_IMDS_ROLE_RE = re.compile(
    r"security-credentials/(?P<role>[A-Za-z0-9_+=,.@-]+)",
    re.IGNORECASE,
)
_HOST_SUFFIX_TIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\d{1,4}(?P<tier>[pstds])$", re.IGNORECASE)
_PRIVILEGED_ROLE_KEYWORDS = (
    "admin",
    "owner",
    "contributor",
    "prod",
    "poweruser",
    "security",
    "deploy",
    "terraform",
    "sync",
)


def infer_environment_tier(host: str, asset: dict[str, Any] | None = None) -> str:
    """Infer ``PROD``, ``STAGE``, ``TEST``, or ``DEV`` from asset tags, RGs, accounts, and host naming."""
    asset = asset or {}
    tags = asset.get("tags") if isinstance(asset.get("tags"), dict) else {}
    env_signals = " ".join(
        str(x or "")
        for x in (
            asset.get("environment"),
            tags.get("Environment"),
            tags.get("environment"),
            tags.get("env"),
            tags.get("Stage"),
            asset.get("resource_group"),
        )
    ).lower()

    if any(tok in env_signals for tok in ("nonprod", "staging", "stage", "preprod", "uat", "stg")):
        return "STAGE"
    if any(tok in env_signals for tok in ("test", "qa", "tst")):
        return "TEST"
    if any(tok in env_signals for tok in ("dev", "sandbox", "sbx", "lab")):
        return "DEV"
    if any(tok in env_signals for tok in ("prod", "production", "corporate")) or str(tags.get("CrownJewel")).lower() == "true":
        return "PROD"

    short_host = (host or "").strip().split(".")[0].lower()
    tokens = [t for t in re.split(r"[-_]+", short_host) if t]
    if any(t in ("prod", "prd", "production") for t in tokens):
        return "PROD"
    if any(t in ("stage", "staging", "stg", "uat", "preprod", "nonprod") for t in tokens):
        return "STAGE"
    if any(t in ("test", "tst", "qa") for t in tokens):
        return "TEST"
    if any(t in ("dev", "sbx", "sandbox", "lab") for t in tokens):
        return "DEV"

    m_suf = _HOST_SUFFIX_TIER_RE.match(short_host)
    if m_suf:
        letter = m_suf.group("tier").lower()
        return {"p": "PROD", "s": "STAGE", "t": "TEST", "d": "DEV"}.get(letter, "DEV")

    # Tier-0 / shared privileged infrastructure naming (jump hosts, bastions, DCs, PKI, DBs, OT)
    if any(
        infra_kw in short_host
        for infra_kw in ("jump", "bastion", "adfs", "pkica", "domaincontroller", "hana", "scada")
    ) or any(t in ("dc", "pki", "sql", "ora", "sap", "erp", "ot") for t in tokens):
        return "PROD"

    if str(asset.get("criticality") or "").lower() in ("critical", "high") or asset.get("internet_facing"):
        return "PROD"
    return "DEV"


def _is_privileged_identity(identity_str: str) -> bool:
    low = (identity_str or "").lower()
    return any(kw in low for kw in _PRIVILEGED_ROLE_KEYWORDS)


def _lookback_to_kql_and_iso(lookback: str) -> tuple[str, str]:
    td = parse_timespan(lookback or "14d") or parse_timespan("14d")
    assert td is not None
    iso_ts = _format_iso_timespan(td)
    total_hours = max(1, int(td.total_seconds() // 3600))
    kql_ago = f"{total_hours // 24}d" if total_hours % 24 == 0 else f"{total_hours}h"
    return kql_ago, iso_ts


async def trace_host_blast_radius(
    host_or_id: str,
    workspace_id: str | None = None,
    lookback: str = "14d",
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Trace VM/EC2 IAM blast radius, credential exposures, and PROD-boundary reachability."""
    needle = refang_indicator(host_or_id)
    if not needle:
        return {"ok": False, "error": "host_or_id is required."}

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    kql_ago, iso_ts = _lookback_to_kql_and_iso(lookback)

    schemas_list = await get_workspace_schemas(wid, db=db)
    asset_res = await resolve_cloud_asset(needle, workspace_id=wid, db=db)
    schema_names = {str(s.get("table_name") or "").lower() for s in schemas_list}

    sub_session_factory = (
        async_sessionmaker(bind=db.bind, expire_on_commit=False)
        if (db is not None and db.bind is not None)
        else None
    )

    assets_list = asset_res.get("assets") or []
    primary_asset: dict[str, Any] = dict(assets_list[0]) if assets_list else {
        "name": needle,
        "resource_id": needle,
        "cloud": "Unknown",
    }

    host_name = str(primary_asset.get("name") or needle).strip()
    private_ip = str(primary_asset.get("private_ip") or "").strip()
    instance_id = str(
        primary_asset.get("instance_id")
        or (primary_asset.get("resource_id") if str(primary_asset.get("resource_id") or "").startswith("i-") else "")
        or ""
    ).strip()
    iam_role_arn = str(primary_asset.get("iam_role_arn") or "").strip()

    for tb in asset_res.get("telemetry_bindings") or []:
        if not host_name and tb.get("DeviceName"):
            host_name = str(tb["DeviceName"])
        if not instance_id and tb.get("InstanceId"):
            instance_id = str(tb["InstanceId"])
        if not private_ip and isinstance(tb.get("LocalIPs"), list) and tb["LocalIPs"]:
            private_ip = str(tb["LocalIPs"][0])

    proof_queries: list[dict[str, Any]] = []

    async def _run_check(name: str, table: str, kql: str, max_rows: int = 40) -> list[dict[str, Any]]:
        if schema_names and table.lower() not in schema_names:
            return []
        if sub_session_factory is not None:
            async with sub_session_factory() as sub_db:
                res = await execute_guarded_kql(
                    kql,
                    workspace_id=wid,
                    timespan=iso_ts,
                    max_rows=max_rows,
                    purpose=name,
                    db=sub_db,
                )
        else:
            res = await execute_guarded_kql(
                kql,
                workspace_id=wid,
                timespan=iso_ts,
                max_rows=max_rows,
                purpose=name,
                db=None,
            )
        rows = res.get("rows") or []
        proof_queries.append({
            "name": name,
            "table": table,
            "kql": res.get("executed_kql") or kql,
            "row_count": len(rows),
        })
        return rows

    # 1. Asset & heartbeat / DeviceInfo / AzureActivity / Endpoint telemetry in parallel
    hb_clauses = [f"Computer =~ {_kql_quote(host_name)}"]
    if private_ip:
        hb_clauses.append(f"ComputerIP == {_kql_quote(private_ip)}")
    hb_kql = (
        "Heartbeat\n"
        f"| where TimeGenerated > ago({kql_ago})\n"
        f"| where {' or '.join(hb_clauses)}\n"
        "| summarize LastSeen=max(TimeGenerated), ComputerIPs=make_set(ComputerIP, 5), "
        "OSTypes=make_set(OSType, 3) by Computer"
    )

    di_kql = (
        "DeviceInfo\n"
        f"| where TimeGenerated > ago({kql_ago})\n"
        f"| where DeviceName =~ {_kql_quote(host_name)} or DeviceId =~ {_kql_quote(needle)}\n"
        "| take 10"
    )

    proc_kql = (
        "DeviceProcessEvents\n"
        f"| where TimeGenerated > ago({kql_ago})\n"
        f"| where DeviceName =~ {_kql_quote(host_name)} or DeviceId =~ {_kql_quote(needle)}\n"
        "| order by TimeGenerated asc"
    )

    dne_clauses = [f"DeviceName =~ {_kql_quote(host_name)}"]
    if private_ip:
        dne_clauses.append(f"LocalIP == {_kql_quote(private_ip)}")
    dne_kql = (
        "DeviceNetworkEvents\n"
        f"| where TimeGenerated > ago({kql_ago})\n"
        f"| where {' or '.join(dne_clauses)}\n"
        "| order by TimeGenerated asc"
    )

    syslog_kql = (
        "Syslog\n"
        f"| where TimeGenerated > ago({kql_ago})\n"
        f"| where Computer =~ {_kql_quote(host_name)}\n"
        '| where SyslogMessage has_any ("169.254.169.254", "security-credentials", ".env", "keystore", "AssumeRole")\n'
        "| take 25"
    )

    hb_rows, di_rows, proc_rows, dne_rows, syslog_rows = await asyncio.gather(
        _run_check("Host Heartbeat check", "Heartbeat", hb_kql, 10),
        _run_check("Defender DeviceInfo metadata", "DeviceInfo", di_kql, 10),
        _run_check("Endpoint process & IMDS credential check", "DeviceProcessEvents", proc_kql, 50),
        _run_check("Endpoint network & peer IP check", "DeviceNetworkEvents", dne_kql, 50),
        _run_check("Syslog credential & metadata check", "Syslog", syslog_kql, 25),
    )

    if hb_rows and not private_ip:
        ips = hb_rows[0].get("ComputerIPs") or []
        if ips:
            private_ip = str(ips[0])
            primary_asset.setdefault("private_ip", private_ip)
    if di_rows and not primary_asset.get("os"):
        primary_asset["os"] = str(di_rows[0].get("OSPlatform") or "")

    # 2. Extract attached IAM roles, managed identities, active principals, and external peer IPs
    attached_identities: list[dict[str, Any]] = []
    seen_identities: set[str] = set()

    def _add_identity(ident: str, kind: str, source: str) -> None:
        val = (ident or "").strip()
        if not val or val.lower() in seen_identities:
            return
        seen_identities.add(val.lower())
        short_name = val.split("/")[-1] if ":role/" in val else val
        attached_identities.append({
            "identity": val,
            "name": short_name,
            "kind": kind,
            "source": source,
            "is_privileged": _is_privileged_identity(val),
        })

    if iam_role_arn:
        _add_identity(iam_role_arn, "aws_iam_role", "asset_metadata")

    role_names: set[str] = set()
    if iam_role_arn and "/" in iam_role_arn:
        role_names.add(iam_role_arn.split("/")[-1])

    peer_external_ips: set[str] = set()
    for nr in dne_rows:
        rip = str(nr.get("RemoteIP") or "").strip()
        if rip and rip != "169.254.169.254" and not is_internal_ip(rip):
            peer_external_ips.add(rip)
        rurl = str(nr.get("RemoteUrl") or "")
        m_role = _IMDS_ROLE_RE.search(rurl)
        if m_role:
            rname = m_role.group("role")
            role_names.add(rname)
            acct = str(primary_asset.get("account_id") or "123456789012")
            _add_identity(f"arn:aws:iam::{acct}:role/{rname}", "aws_iam_role", "DeviceNetworkEvents_IMDS")

    active_upns: set[str] = set()
    for pr in proc_rows:
        cmd = str(pr.get("ProcessCommandLine") or "")
        m_role = _IMDS_ROLE_RE.search(cmd)
        if m_role:
            rname = m_role.group("role")
            role_names.add(rname)
            acct = str(primary_asset.get("account_id") or "123456789012")
            _add_identity(f"arn:aws:iam::{acct}:role/{rname}", "aws_iam_role", "DeviceProcessEvents_IMDS")
        if "metadata/identity/oauth2/token" in cmd.lower():
            _add_identity(f"mi://{host_name}/system-assigned", "azure_managed_identity", "DeviceProcessEvents_IMDS")
        upn = str(pr.get("AccountUpn") or "").strip()
        if upn:
            active_upns.add(upn)
            _add_identity(upn, "user_principal", "DeviceProcessEvents")
        acct_name = str(pr.get("AccountName") or "").strip()
        if acct_name and acct_name.lower() not in ("root", "system", "monitoring"):
            _add_identity(acct_name, "local_account", "DeviceProcessEvents")

    # 3. Cloud control-plane & secret-store telemetry (AWSCloudTrail, AzureActivity, AzureDiagnostics)
    ct_clauses: list[str] = []
    for ident_entry in attached_identities:
        if ident_entry["kind"] == "aws_iam_role":
            ct_clauses.append(f"UserIdentityArn =~ {_kql_quote(ident_entry['identity'])}")
    for rn in sorted(role_names):
        ct_clauses.append(f"UserIdentityUserName =~ {_kql_quote(rn)}")
    if instance_id:
        ct_clauses.append(f"ResponseElements has {_kql_quote(instance_id)}")
    if private_ip:
        ct_clauses.append(f"SourceIpAddress == {_kql_quote(private_ip)}")
    for ext_ip in sorted(peer_external_ips)[:5]:
        ct_clauses.append(f"SourceIpAddress == {_kql_quote(ext_ip)}")

    ct_rows: list[dict[str, Any]] = []
    ct_proof_kql = ""
    if ct_clauses:
        ct_proof_kql = (
            "AWSCloudTrail\n"
            f"| where TimeGenerated > ago({kql_ago})\n"
            f"| where {' or '.join(dict.fromkeys(ct_clauses))}\n"
            "| order by TimeGenerated asc"
        )
        ct_rows = await _run_check("AWSCloudTrail role & secret activity", "AWSCloudTrail", ct_proof_kql, 50)
        for cr in ct_rows:
            u_arn = str(cr.get("UserIdentityArn") or "").strip()
            if u_arn:
                _add_identity(u_arn, "aws_iam_role", "AWSCloudTrail")

    az_clauses = [f"ResourceId has {_kql_quote(host_name)}"]
    if private_ip:
        az_clauses.append(f"CallerIpAddress == {_kql_quote(private_ip)}")
    for upn in sorted(active_upns)[:5]:
        az_clauses.append(f"Caller =~ {_kql_quote(upn)}")
    for ext_ip in sorted(peer_external_ips)[:5]:
        az_clauses.append(f"CallerIpAddress == {_kql_quote(ext_ip)}")
    az_act_kql = (
        "AzureActivity\n"
        f"| where TimeGenerated > ago({kql_ago})\n"
        f"| where {' or '.join(dict.fromkeys(az_clauses))}\n"
        "| order by TimeGenerated asc"
    )

    diag_clauses: list[str] = []
    if private_ip:
        diag_clauses.append(f"CallerIPAddress == {_kql_quote(private_ip)}")
    for upn in sorted(active_upns)[:5]:
        diag_clauses.append(f"identity_claim_upn_s =~ {_kql_quote(upn)}")
    for ext_ip in sorted(peer_external_ips)[:5]:
        diag_clauses.append(f"CallerIPAddress == {_kql_quote(ext_ip)}")
    az_diag_kql = (
        "AzureDiagnostics\n"
        f"| where TimeGenerated > ago({kql_ago})\n"
        '| where OperationName in ("SecretGet", "SecretList", "KeyGet", "CertificateGet")\n'
        f"| where {' or '.join(dict.fromkeys(diag_clauses))}\n"
        "| order by TimeGenerated asc"
    ) if diag_clauses else ""

    az_act_rows = await _run_check("AzureActivity control-plane trace", "AzureActivity", az_act_kql, 40)
    az_diag_rows = (
        await _run_check("AzureDiagnostics Key Vault SecretGet check", "AzureDiagnostics", az_diag_kql, 40)
        if az_diag_kql
        else []
    )
    # Also trace Azure Managed Identity / Arc workload token usage in AADManagedIdentitySignInLogs
    mi_targets = [x for x in (host_name, instance_id) if x]
    if mi_targets:
        mi_quoted = ", ".join(_kql_quote(t) for t in dict.fromkeys(mi_targets))
        mi_kql = (
            "AADManagedIdentitySignInLogs\n"
            f"| where TimeGenerated > ago({kql_ago})\n"
            f"| where ServicePrincipalName in~ ({mi_quoted}) or ServicePrincipalName has {_kql_quote(host_name.split('.')[0])}\n"
            "| summarize Calls=count(), Resources=make_set(ResourceDisplayName, 8) by ServicePrincipalName, ServicePrincipalId"
        )
        mi_rows = await _run_check("AADManagedIdentitySignInLogs workload token check", "AADManagedIdentitySignInLogs", mi_kql, 20)
        for mr in mi_rows:
            sp_name = str(mr.get("ServicePrincipalName") or mr.get("ServicePrincipalId") or "").strip()
            if sp_name:
                _add_identity(sp_name, "azure_managed_identity", "AADManagedIdentitySignInLogs")

    _AZURE_SYSTEM_CALLERS = frozenset({
        "microsoft.advisor",
        "microsoft.policyinsights",
        "microsoft.security",
        "microsoft.resourcehealth",
        "microsoft.insights",
        "microsoft.operationalinsights",
    })
    for ar in az_act_rows:
        caller = str(ar.get("Caller") or "").strip()
        if caller and caller.lower() not in _AZURE_SYSTEM_CALLERS and not caller.lower().startswith("microsoft."):
            kind = "user_principal" if "@" in caller else "azure_managed_identity"
            _add_identity(caller, kind, "AzureActivity")

    env_tier = infer_environment_tier(host_name, primary_asset)

    # 4. Credential Exposure Checks across DeviceProcessEvents, DeviceNetworkEvents, Syslog, AWSCloudTrail, AzureDiagnostics
    credential_exposures: list[dict[str, Any]] = []

    for pr in proc_rows:
        cmd = str(pr.get("ProcessCommandLine") or "")
        low_cmd = cmd.lower()
        fname = str(pr.get("FileName") or "").lower()
        if "169.254.169.254" in low_cmd or "security-credentials" in low_cmd or "metadata/identity" in low_cmd:
            credential_exposures.append({
                "category": "imds_credential_theft",
                "severity": "critical",
                "timestamp_utc": pr.get("TimeGenerated"),
                "source_table": "DeviceProcessEvents",
                "principal_or_process": f"{pr.get('InitiatingProcessFileName')} -> {pr.get('FileName')}",
                "target": "169.254.169.254 (Cloud IMDS IAM Credentials)",
                "source_ip": private_ip or host_name,
                "summary": f"Process `{pr.get('FileName')}` queried IMDS `169.254.169.254`: `{cmd}`",
            })
        elif (
            fname in ("env", "printenv")
            or any(tok in low_cmd for tok in (".env", "keystore", ".aws/credentials", "id_rsa", "get-azkeyvaultsecret"))
        ):
            credential_exposures.append({
                "category": "local_credential_or_vault_access",
                "severity": "high",
                "timestamp_utc": pr.get("TimeGenerated"),
                "source_table": "DeviceProcessEvents",
                "principal_or_process": f"{pr.get('AccountName') or 'process'}:{pr.get('FileName')}",
                "target": cmd[:120],
                "source_ip": private_ip or host_name,
                "summary": f"Credential/environment harvest command executed on `{host_name}`: `{cmd}`",
            })

    for nr in dne_rows:
        if str(nr.get("RemoteIP") or "") == "169.254.169.254":
            credential_exposures.append({
                "category": "imds_network_access",
                "severity": "critical",
                "timestamp_utc": nr.get("TimeGenerated"),
                "source_table": "DeviceNetworkEvents",
                "principal_or_process": str(nr.get("InitiatingProcessFileName") or ""),
                "target": str(nr.get("RemoteUrl") or "http://169.254.169.254"),
                "source_ip": str(nr.get("LocalIP") or private_ip),
                "summary": f"Direct TCP/80 IMDS request to `{nr.get('RemoteUrl') or '169.254.169.254'}`.",
            })

    for sr in syslog_rows:
        credential_exposures.append({
            "category": "syslog_credential_event",
            "severity": "high",
            "timestamp_utc": sr.get("TimeGenerated"),
            "source_table": "Syslog",
            "principal_or_process": str(sr.get("ProcessName") or host_name),
            "target": "Syslog credential indicator",
            "source_ip": private_ip or host_name,
            "summary": str(sr.get("SyslogMessage") or "")[:200],
        })

    for cr in ct_rows:
        ev_name = str(cr.get("EventName") or "")
        src_ip = str(cr.get("SourceIpAddress") or "")
        req_p = cr.get("RequestParameters") if isinstance(cr.get("RequestParameters"), dict) else {}
        if ev_name in ("GetSecretValue", "BatchGetSecretValue", "ListSecrets"):
            sec_id = str(req_p.get("secretId") or "SecretsManager")
            ext_flag = bool(src_ip and not is_internal_ip(src_ip))
            credential_exposures.append({
                "category": "secrets_manager_access",
                "severity": "critical" if ext_flag else "medium",
                "timestamp_utc": cr.get("TimeGenerated"),
                "source_table": "AWSCloudTrail",
                "principal_or_process": str(cr.get("UserIdentityArn") or cr.get("UserIdentityUserName") or ""),
                "target": sec_id,
                "source_ip": src_ip,
                "summary": (
                    f"AWS Secrets Manager `{ev_name}` on `{sec_id}` from `{src_ip}` "
                    f"({'EXTERNAL REPLAY' if ext_flag else 'internal baseline'})."
                ),
            })
        elif ev_name in ("AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "GetCallerIdentity"):
            ext_flag = bool(src_ip and not is_internal_ip(src_ip))
            if ext_flag or "AssumeRole" in ev_name:
                credential_exposures.append({
                    "category": "sts_role_assumption",
                    "severity": "critical" if ext_flag else "medium",
                    "timestamp_utc": cr.get("TimeGenerated"),
                    "source_table": "AWSCloudTrail",
                    "principal_or_process": str(cr.get("UserIdentityArn") or ""),
                    "target": ev_name,
                    "source_ip": src_ip,
                    "summary": f"STS `{ev_name}` invoked by `{cr.get('UserIdentityUserName')}` from `{src_ip}`.",
                })

    for dr in az_diag_rows:
        op = str(dr.get("OperationName") or "")
        cip = str(dr.get("CallerIPAddress") or "")
        ext_flag = bool(cip and not is_internal_ip(cip))
        credential_exposures.append({
            "category": "keyvault_secret_access",
            "severity": "critical" if ext_flag else "high",
            "timestamp_utc": dr.get("TimeGenerated"),
            "source_table": "AzureDiagnostics",
            "principal_or_process": str(dr.get("identity_claim_upn_s") or ""),
            "target": str(dr.get("id_s") or dr.get("Resource") or "KeyVault"),
            "source_ip": cip,
            "summary": f"Azure Key Vault `{op}` on `{dr.get('Resource')}` by `{dr.get('identity_claim_upn_s')}` from `{cip}`.",
        })

    # 5. Prod-Boundary Reachability & Crossover Analysis
    prod_evidence_rows: list[dict[str, Any]] = []
    external_prod_ct = [
        cr for cr in ct_rows
        if str(cr.get("SourceIpAddress") or "") and not is_internal_ip(str(cr.get("SourceIpAddress") or ""))
    ]
    prod_secret_or_s3 = [
        cr for cr in ct_rows
        if "prod" in str(cr.get("RequestParameters") or "").lower()
        or "customer-exports" in str(cr.get("RequestParameters") or "").lower()
        or "prod" in str(cr.get("UserIdentityArn") or "").lower()
    ]
    prod_az_rows = [
        ar for ar in az_act_rows
        if any(
            tok in str(ar.get("ResourceGroup") or ar.get("ResourceId") or "").lower()
            for tok in ("prod", "corp", "secops")
        )
    ]

    for row in external_prod_ct[:8]:
        prod_evidence_rows.append({"source": "AWSCloudTrail", **row})
    for row in prod_az_rows[:5]:
        if len(prod_evidence_rows) < 12:
            prod_evidence_rows.append({"source": "AzureActivity", **row})

    has_priv_role = any(i["is_privileged"] for i in attached_identities)
    has_imds_theft = any(e["category"] in ("imds_credential_theft", "imds_network_access") for e in credential_exposures)

    can_reach_prod = bool(
        env_tier == "PROD"
        or has_priv_role
        or prod_secret_or_s3
        or prod_az_rows
    )
    confirmed_prod_crossover = bool(
        external_prod_ct
        or (env_tier != "PROD" and (prod_secret_or_s3 or prod_az_rows))
        or (has_imds_theft and prod_secret_or_s3)
    )

    if confirmed_prod_crossover and (has_imds_theft or external_prod_ct):
        risk_level = "critical"
    elif confirmed_prod_crossover or (can_reach_prod and credential_exposures):
        risk_level = "high"
    elif can_reach_prod:
        risk_level = "medium"
    else:
        risk_level = "low"

    role_labels = ", ".join(i["name"] for i in attached_identities[:4]) or "none"
    prod_summary = (
        f"Host `{host_name}` (tier={env_tier}) holds attached identities [{role_labels}] with "
        f"{len(credential_exposures)} credential exposure event(s); "
        f"can_reach_prod={can_reach_prod}, confirmed_prod_crossover={confirmed_prod_crossover} (risk={risk_level})."
    )
    proof_kql = ct_proof_kql or proc_kql

    return {
        "ok": True,
        "workspace_id": wid,
        "host": host_name,
        "asset": primary_asset,
        "environment_tier": env_tier,
        "attached_identities": attached_identities,
        "credential_exposures": credential_exposures,
        "prod_reachability": {
            "can_reach_prod": can_reach_prod,
            "confirmed_prod_crossover": confirmed_prod_crossover,
            "risk_level": risk_level,
            "summary": prod_summary,
            "evidence_rows": prod_evidence_rows,
            "proof_kql": proof_kql,
        },
        "proof_queries": proof_queries,
    }
