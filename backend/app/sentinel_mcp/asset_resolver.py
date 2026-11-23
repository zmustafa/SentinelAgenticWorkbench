"""Cloud & Endpoint Asset Resolver (`resolve_cloud_asset`).

Resolves internal/public IPs, hostnames, EC2 instance/ENI/IAM ARNs, and Azure Resource
IDs across Azure Resource Graph (ARG), Sentinel Watchlists, and multi-cloud telemetry
(``AWSVPCFlow``, ``AWSCloudTrail``, ``DeviceNetworkEvents``).
"""
from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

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
from app.sentinel_mcp.incidents_arm import check_watchlists
from app.sentinel_mcp.ioc_sweeper import refang_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import resolve_workspace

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
    if ws.get("subscription_id"):
        body["subscriptions"] = [ws["subscription_id"]]
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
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

    arg_resources = await _query_arg(ws or {}, needle) if not is_demo else []
    for r in arg_resources:
        matched_assets.append({
            "asset_type": str(r.get("type") or "azure_resource"),
            "cloud": "Azure",
            "name": r.get("name", ""),
            "resource_id": r.get("id", ""),
            "subscription_id": r.get("subscriptionId", ""),
            "resource_group": r.get("resourceGroup", ""),
            "region": r.get("location", ""),
            "tags": r.get("tags") or {},
        })

    # Telemetry fallback across AWSVPCFlow & DeviceNetworkEvents
    telemetry_evidence: list[dict[str, Any]] = []
    vpc_kql = (
        "AWSVPCFlow\n"
        "| where TimeGenerated > ago(7d)\n"
        f"| where SrcIpAddr == {_kql_quote(needle)} or DstIpAddr == {_kql_quote(needle)} "
        f"or InstanceId =~ {_kql_quote(needle)} or InterfaceId =~ {_kql_quote(needle)}\n"
        "| summarize Flows=count(), Bytes=sum(Bytes), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
        "by InstanceId, InterfaceId, AccountId, AwsRegion, VpcId"
    )
    vpc_res = await execute_guarded_kql(vpc_kql, workspace_id=wid, timespan="P7D", max_rows=5, db=db)
    for row in vpc_res.get("rows") or []:
        telemetry_evidence.append({"source": "AWSVPCFlow", **row})

    edr_kql = (
        "DeviceNetworkEvents\n"
        "| where TimeGenerated > ago(7d)\n"
        f"| where LocalIP == {_kql_quote(needle)} or DeviceName =~ {_kql_quote(needle)}\n"
        "| summarize Events=count(), LocalIPs=make_set(LocalIP, 5) by DeviceId, DeviceName"
    )
    edr_res = await execute_guarded_kql(edr_kql, workspace_id=wid, timespan="P7D", max_rows=5, db=db)
    for row in edr_res.get("rows") or []:
        telemetry_evidence.append({"source": "DeviceNetworkEvents", **row})

    wl_res = await check_watchlists(needle, workspace_id=wid, db=db)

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
