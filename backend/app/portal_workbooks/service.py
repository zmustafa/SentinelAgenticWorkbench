"""Portal Sentinel Workbook Studio service: 5 Leadership KQL Variants, Live ARM sync, Entity Patcher & SOAR Stager."""
from __future__ import annotations

import copy
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.demo_catalog import (
    ATTACKER_IP,
    DEMO_RESOURCE_GROUP,
    DEMO_SUBSCRIPTION_ID,
    DEMO_WORKSPACE_ID,
    JUMP_HOST,
    VICTIM_HOST,
    VICTIM_ROLE_ARN,
    VICTIM_UPN,
)
from app.portal_workbooks.linter import (
    build_arm_template,
    compile_notebook,
    lint_notebook,
    standard_sentinel_parameters,
)
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.credentials import get_workspace_arm_token
from app.workspaces.registry import resolve_workspace, workspace_arm_id

HTTP_TIMEOUT_S = 20.0

DEMO_WORKBOOK_CLOUDPIVOT_GUID = "00000000-0000-4000-8000-00000000b801"
DEMO_WORKBOOK_EXEC_GUID = "00000000-0000-4000-8000-00000000b802"


def _kql_quote(val: str) -> str:
    escaped = str(val).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _kql_list(values: list[str]) -> str:
    return ", ".join(_kql_quote(v) for v in values)


def _validate_tz(timezone_name: str | None) -> tuple[str, str]:
    tz_name = (timezone_name or "America/Chicago").strip() or "America/Chicago"
    try:
        zi = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IANA timezone '{tz_name}'.") from exc
    now_local = datetime.now(timezone.utc).astimezone(zi)
    offset_raw = now_local.strftime("%z")  # e.g. -0600
    offset_fmt = f"UTC{offset_raw[:3]}:{offset_raw[3:]}" if len(offset_raw) == 5 else "UTC+00:00"
    return tz_name, offset_fmt


async def generate_kql_variants(
    *,
    workspace_id: str | None = None,
    scenario: str,
    base_kql: str | None = None,
    focus_entities: list[str] | None = None,
    timezone_name: str | None = "America/Chicago",
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Generate 5 distinct, schema-grounded leadership & forensic KQL variants."""
    scen = (scenario or "Active Incident Investigation").strip() or "Active Incident Investigation"
    tz_name, offset_label = _validate_tz(timezone_name)

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    schemas = await get_workspace_schemas(wid, db=db)
    available_tables = {
        str(s.get("table_name") or "")
        for s in schemas
        if str(s.get("plan") or "Analytics") == "Analytics"
    }

    entities = [str(e).strip() for e in (focus_entities or []) if str(e).strip()]
    q_tz = _kql_quote(tz_name)
    let_header = (
        f"// Scenario: {scen} | Local Timezone: {tz_name} ({offset_label})\n"
        + (f"let FocusEntities = dynamic({json.dumps(entities)});\n" if entities else "")
    )
    if base_kql and base_kql.strip():
        first_line = base_kql.strip().splitlines()[0][:80]
        let_header = f"// Base Query Context: {first_line}\n" + let_header

    # 1) executive_timeline — 2-hour bucketed visual timeline
    tl_legs: list[str] = []
    if "SecurityAlert" in available_tables:
        filt = " | where CompromisedEntity in~ (FocusEntities) or Entities has_any (FocusEntities)" if entities else ""
        tl_legs.append(f'    (SecurityAlert{filt} | project TimeGenerated, Entity=CompromisedEntity)')
    if "SigninLogs" in available_tables:
        filt = (
            " | where UserPrincipalName in~ (FocusEntities) or IPAddress in~ (FocusEntities)"
            if entities
            else ' | where ResultType != "0" or RiskLevelDuringSignIn == "high"'
        )
        tl_legs.append(f'    (SigninLogs{filt} | project TimeGenerated, Entity=UserPrincipalName)')
    if "AWSCloudTrail" in available_tables:
        filt = " | where UserIdentityArn in~ (FocusEntities) or SourceIpAddress in~ (FocusEntities)" if entities else ""
        tl_legs.append(f'    (AWSCloudTrail{filt} | project TimeGenerated, Entity=UserIdentityArn)')
    if "AzureActivity" in available_tables:
        filt = " | where Caller in~ (FocusEntities) or CallerIpAddress in~ (FocusEntities)" if entities else ""
        tl_legs.append(f'    (AzureActivity{filt} | project TimeGenerated, Entity=Caller)')
    if "DeviceProcessEvents" in available_tables:
        filt = " | where DeviceName in~ (FocusEntities) or AccountUpn in~ (FocusEntities)" if entities else ""
        tl_legs.append(f'    (DeviceProcessEvents{filt} | project TimeGenerated, Entity=DeviceName)')
    if not tl_legs:
        tl_legs.append('    (SecurityAlert | project TimeGenerated, Entity=CompromisedEntity)')

    v1_kql = (
        f"{let_header}"
        "union isfuzzy=true\n"
        + ",\n".join(tl_legs)
        + f"\n| extend LocalTime = datetime_utc_to_local(TimeGenerated, {q_tz})\n"
        "| summarize Events = count(), DistinctEntities = dcount(Entity) by WindowLocal = bin(LocalTime, 2h)\n"
        "| order by WindowLocal asc"
    )

    # 2) forensic_proof_table — exact chronological proof-of-activity table
    fp_legs: list[str] = []
    if "DeviceProcessEvents" in available_tables:
        filt = " | where DeviceName in~ (FocusEntities) or AccountUpn in~ (FocusEntities) or ProcessCommandLine has_any (FocusEntities)" if entities else ""
        fp_legs.append(
            f'    (DeviceProcessEvents{filt} | project TimeGenerated, SourceTable="DeviceProcessEvents", '
            'HostOrResource=DeviceName, Actor=coalesce(AccountUpn, AccountName), SourceIP="", '
            'Action=FileName, ForensicDetail=ProcessCommandLine)'
        )
    if "AWSCloudTrail" in available_tables:
        filt = " | where UserIdentityArn in~ (FocusEntities) or SourceIpAddress in~ (FocusEntities)" if entities else ""
        fp_legs.append(
            f'    (AWSCloudTrail{filt} | project TimeGenerated, SourceTable="AWSCloudTrail", '
            'HostOrResource=AwsRegion, Actor=UserIdentityArn, SourceIP=SourceIpAddress, '
            'Action=EventName, ForensicDetail=tostring(RequestParameters))'
        )
    if "SigninLogs" in available_tables:
        filt = " | where UserPrincipalName in~ (FocusEntities) or IPAddress in~ (FocusEntities)" if entities else ""
        fp_legs.append(
            f'    (SigninLogs{filt} | project TimeGenerated, SourceTable="SigninLogs", '
            'HostOrResource=AppDisplayName, Actor=UserPrincipalName, SourceIP=IPAddress, '
            'Action=strcat("SignIn:", ResultType), ForensicDetail=ResultDescription)'
        )
    if "AzureDiagnostics" in available_tables:
        filt = " | where identity_claim_upn_s in~ (FocusEntities) or CallerIPAddress in~ (FocusEntities) or Resource in~ (FocusEntities)" if entities else ""
        fp_legs.append(
            f'    (AzureDiagnostics{filt} | project TimeGenerated, SourceTable="AzureDiagnostics", '
            'HostOrResource=Resource, Actor=identity_claim_upn_s, SourceIP=CallerIPAddress, '
            'Action=OperationName, ForensicDetail=id_s)'
        )
    if not fp_legs:
        fp_legs.append(
            '    (SecurityAlert | project TimeGenerated, SourceTable="SecurityAlert", '
            'HostOrResource=CompromisedEntity, Actor=ProviderName, SourceIP="", '
            'Action=AlertName, ForensicDetail=Description)'
        )

    v2_kql = (
        f"{let_header}"
        "union isfuzzy=true\n"
        + ",\n".join(fp_legs)
        + f"\n| extend LocalTime = datetime_utc_to_local(TimeGenerated, {q_tz})\n"
        "| project LocalTime, TimeGenerated, SourceTable, HostOrResource, Actor, SourceIP, Action, ForensicDetail\n"
        "| order by TimeGenerated asc\n"
        "| take 200"
    )

    # 3) account_host_attribution — unsiloed cross-machine account / IAM role / host attribution matrix
    attr_legs: list[str] = []
    if "DeviceProcessEvents" in available_tables:
        attr_legs.append(
            '    (DeviceProcessEvents | project TimeGenerated, Plane="Endpoint", '
            'Actor=coalesce(AccountUpn, AccountName), Host=DeviceName, SourceIP="")'
        )
    if "SigninLogs" in available_tables:
        attr_legs.append(
            '    (SigninLogs | project TimeGenerated, Plane="EntraID", '
            'Actor=UserPrincipalName, Host=AppDisplayName, SourceIP=IPAddress)'
        )
    if "AADNonInteractiveUserSignInLogs" in available_tables:
        attr_legs.append(
            '    (AADNonInteractiveUserSignInLogs | project TimeGenerated, Plane="EntraToken", '
            'Actor=UserPrincipalName, Host=ResourceDisplayName, SourceIP=IPAddress)'
        )
    if "AWSCloudTrail" in available_tables:
        attr_legs.append(
            '    (AWSCloudTrail | project TimeGenerated, Plane="AWS", '
            'Actor=coalesce(UserIdentityArn, UserIdentityUserName), Host=AwsRegion, SourceIP=SourceIpAddress)'
        )
    if "AzureActivity" in available_tables:
        attr_legs.append(
            '    (AzureActivity | project TimeGenerated, Plane="AzureARM", '
            'Actor=Caller, Host=ResourceGroup, SourceIP=CallerIpAddress)'
        )
    if not attr_legs:
        attr_legs.append(
            '    (SecurityAlert | project TimeGenerated, Plane="Alert", '
            'Actor=CompromisedEntity, Host=CompromisedEntity, SourceIP="")'
        )

    # Deliberately unsiloed across ALL hosts (never restricting Host to a single machine!)
    v3_kql = (
        f"// Unsiloed Cross-Machine Attribution | Local Timezone: {tz_name} ({offset_label})\n"
        "union isfuzzy=true\n"
        + ",\n".join(attr_legs)
        + "\n| where isnotempty(Actor)\n"
        f"| extend LocalTime = datetime_utc_to_local(TimeGenerated, {q_tz})\n"
        "| summarize TotalEvents = count(),\n"
        "            DistinctHosts = dcount(Host),\n"
        "            HostsTouched = make_set(Host, 25),\n"
        "            SourceIPs = make_set(SourceIP, 25),\n"
        "            TelemetryPlanes = make_set(Plane, 10),\n"
        "            FirstSeenLocal = min(LocalTime),\n"
        "            LastSeenLocal = max(LocalTime)\n"
        "  by Actor\n"
        "| order by DistinctHosts desc, TotalEvents desc\n"
        "| take 100"
    )

    # 4) volume_exfil_rollup — network / storage / cloud API volume & byte-transfer rollup
    vol_legs: list[str] = []
    if "AWSVPCFlow" in available_tables:
        vol_legs.append(
            '    (AWSVPCFlow | where Action == "ACCEPT" | project TimeGenerated, '
            'Channel="AWSVPCFlow", SourceEntity=SrcIpAddr, Target=DstIpAddr, BytesTransferred=tolong(Bytes))'
        )
    if "CommonSecurityLog" in available_tables:
        vol_legs.append(
            '    (CommonSecurityLog | project TimeGenerated, Channel="Firewall", '
            'SourceEntity=SourceIP, Target=DestinationIP, '
            'BytesTransferred=tolong(SentBytes) + tolong(ReceivedBytes))'
        )
    if "AWSCloudTrail" in available_tables:
        vol_legs.append(
            '    (AWSCloudTrail | where EventSource in~ ("s3.amazonaws.com", "secretsmanager.amazonaws.com") '
            '| project TimeGenerated, Channel="AWS_Storage_Secrets_API", '
            'SourceEntity=SourceIpAddress, Target=EventName, BytesTransferred=tolong(0))'
        )
    if "AzureDiagnostics" in available_tables:
        vol_legs.append(
            '    (AzureDiagnostics | project TimeGenerated, Channel="AzureKeyVault_API", '
            'SourceEntity=CallerIPAddress, Target=Resource, BytesTransferred=tolong(0))'
        )
    if not vol_legs:
        vol_legs.append(
            '    (SecurityAlert | project TimeGenerated, Channel="SecurityAlert", '
            'SourceEntity=CompromisedEntity, Target=AlertName, BytesTransferred=tolong(0))'
        )

    v4_kql = (
        f"// Volume & Exfiltration Byte Rollup | Local Timezone: {tz_name} ({offset_label})\n"
        "union isfuzzy=true\n"
        + ",\n".join(vol_legs)
        + f"\n| extend LocalTime = datetime_utc_to_local(TimeGenerated, {q_tz})\n"
        "| summarize Events = count(),\n"
        "            TotalBytes = sum(BytesTransferred),\n"
        "            MegabytesTransferred = round(todouble(sum(BytesTransferred)) / 1048576.0, 2),\n"
        "            DistinctTargets = dcount(Target),\n"
        "            LastActivityLocal = max(LocalTime)\n"
        "  by Channel, SourceEntity\n"
        "| order by TotalBytes desc, Events desc\n"
        "| take 50"
    )

    # 5) negative_boundary_proof — clean-boundary verification proving 0 unauthorized hits on crown jewels
    neg_legs: list[str] = []
    if "SecurityAlert" in available_tables:
        neg_legs.append(
            '    (SecurityAlert | where CompromisedEntity in~ (ProtectedCrownJewels) '
            'or Entities has_any (ProtectedCrownJewels) '
            '| project TimeGenerated, Asset=CompromisedEntity, Plane="SecurityAlert")'
        )
    if "DeviceProcessEvents" in available_tables:
        neg_legs.append(
            '    (DeviceProcessEvents | where DeviceName in~ (ProtectedCrownJewels) '
            '| project TimeGenerated, Asset=DeviceName, Plane="DeviceProcessEvents")'
        )
    if "AzureDiagnostics" in available_tables:
        neg_legs.append(
            '    (AzureDiagnostics | where Resource in~ (ProtectedCrownJewels) '
            '| project TimeGenerated, Asset=Resource, Plane="AzureDiagnostics")'
        )
    if "AWSCloudTrail" in available_tables:
        neg_legs.append(
            '    (AWSCloudTrail | where tostring(RequestParameters) has_any (ProtectedCrownJewels) '
            '| project TimeGenerated, Asset=EventSource, Plane="AWSCloudTrail")'
        )
    if not neg_legs:
        neg_legs.append(
            '    (SecurityAlert | where CompromisedEntity in~ (ProtectedCrownJewels) '
            '| project TimeGenerated, Asset=CompromisedEntity, Plane="SecurityAlert")'
        )

    v5_kql = (
        f"// Negative Boundary Proof (0-Hit Crown Jewel Verification) | Local Timezone: {tz_name} ({offset_label})\n"
        'let ProtectedCrownJewels = dynamic(["kv-contoso-pci-root", "sql-contoso-prod-core", '
        '"s3://contoso-pci-cardholder-vault", "dc-contoso-prod-01"]);\n'
        "union isfuzzy=true\n"
        + ",\n".join(neg_legs)
        + f"\n| extend LocalTime = datetime_utc_to_local(TimeGenerated, {q_tz})\n"
        "| summarize UnauthorizedHits = count(), CrownJewelsVerified = 4, LastHitLocal = max(LocalTime)"
    )

    variants = [
        {
            "id": "executive_timeline",
            "flavor_number": 1,
            "title": f"Executive Wave Timeline (2h Buckets — {tz_name})",
            "audience": "Executive Leadership & Incident Commander",
            "visualization": "timechart",
            "description": (
                f"2-hour bucketed incident wave timeline aligned to {tz_name} ({offset_label}) "
                "tracking event velocity and distinct impacted entities."
            ),
            "kql_query": v1_kql,
        },
        {
            "id": "forensic_proof_table",
            "flavor_number": 2,
            "title": "Chronological Forensic Proof-of-Activity Table",
            "audience": "Lead DFIR & Forensic Responders",
            "visualization": "table",
            "description": (
                "Exact chronological proof-of-activity ledger across endpoint, cloud, and identity "
                f"telemetry with {tz_name} wall-clock timestamps and raw command/API evidence."
            ),
            "kql_query": v2_kql,
        },
        {
            "id": "account_host_attribution",
            "flavor_number": 3,
            "title": "Cross-Machine Account, IAM Role & Host Attribution Matrix",
            "audience": "Threat Hunters & Identity Responders",
            "visualization": "table",
            "description": (
                "Unsiloed cross-machine attribution matrix correlating every user principal, "
                "AWS IAM role, touched host, and source IP across all telemetry planes."
            ),
            "kql_query": v3_kql,
        },
        {
            "id": "volume_exfil_rollup",
            "flavor_number": 4,
            "title": "Network, Storage & Cloud API Volume / Exfil Rollup",
            "audience": "Data Loss Prevention & Cloud Security Engineering",
            "visualization": "barchart",
            "description": (
                "Aggregated byte-transfer and API call volume rollup across VPC flows, perimeter "
                "firewalls, S3/Secrets Manager, and Key Vault."
            ),
            "kql_query": v4_kql,
        },
        {
            "id": "negative_boundary_proof",
            "flavor_number": 5,
            "title": "Crown-Jewel Production Clean-Boundary Proof",
            "audience": "CISO, Legal & Executive Assurance",
            "visualization": "stat",
            "description": (
                "Negative-proof assurance query verifying whether tier-0 production crown-jewel "
                "vaults and databases recorded 0 unauthorized hits."
            ),
            "kql_query": v5_kql,
        },
    ]

    return {
        "ok": True,
        "workspace_id": wid,
        "timezone_name": tz_name,
        "variants": variants,
    }


async def compile_and_lint_workbook(
    *,
    title: str,
    description: str = "",
    workspace_id: str | None = None,
    workspace_arm_id_override: str | None = None,
    workbook_id_guid: str | None = None,
    parameters: list[dict[str, Any]] | None = None,
    panels: list[dict[str, Any]] | None = None,
    serialized_data_json: dict[str, Any] | str | None = None,
    auto_fix: bool = False,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Compile panels (or inspect ``serialized_data_json``), run ``lint_notebook``, and emit ARM template."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    eff_ws_arm = (
        (workspace_arm_id_override or "").strip()
        or (workspace_arm_id(ws) if ws else "")
        or (
            f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{DEMO_RESOURCE_GROUP}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{wid}"
        )
    )

    schemas = await get_workspace_schemas(wid, db=db)

    if serialized_data_json is not None:
        try:
            base_nb = (
                json.loads(serialized_data_json)
                if isinstance(serialized_data_json, str)
                else copy.deepcopy(serialized_data_json)
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid serialized_data_json: {exc}") from exc
        if not isinstance(base_nb, dict):
            raise HTTPException(status_code=400, detail="serialized_data_json must decode to a JSON object.")
        if panels:
            extra_compiled = compile_notebook(
                title=title,
                description=description,
                parameters=[],
                panels=panels,
                workspace_arm_id=eff_ws_arm,
            )
            extra_q_items = [it for it in extra_compiled.get("items", []) if it.get("type") == 3]
            base_nb.setdefault("items", []).extend(extra_q_items)
    else:
        base_nb = compile_notebook(
            title=title,
            description=description,
            parameters=parameters,
            panels=panels or [],
            workspace_arm_id=eff_ws_arm,
        )

    linted_nb, issues = lint_notebook(base_nb, schemas=schemas, auto_fix=auto_fix)
    valid = all(bool(iss.get("auto_fixed")) for iss in issues)
    arm_template = build_arm_template(
        title=title,
        notebook_json=linted_nb,
        workspace_arm_id=eff_ws_arm,
        workbook_id_guid=workbook_id_guid,
    )
    return {
        "valid": valid,
        "issues": issues,
        "notebook_json": linted_nb,
        "arm_template_json": arm_template,
    }


def _build_seeded_demo_portal_workbooks(workspace_id: str = DEMO_WORKSPACE_ID) -> list[dict[str, Any]]:
    ws_arm = (
        f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{DEMO_RESOURCE_GROUP}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{workspace_id}"
    )

    nb_1 = compile_notebook(
        title="Operation CloudPivot — Active Wave Command Workbook",
        description="Real-time multi-cloud wave tracking across EC2 IMDSv1, AWS Secrets/S3, Entra ID, and Key Vault.",
        parameters=standard_sentinel_parameters(
            hosts=[VICTIM_HOST, JUMP_HOST],
            accounts=[VICTIM_UPN, VICTIM_ROLE_ARN],
            ips=[ATTACKER_IP],
        ),
        panels=[
            {
                "title": "Endpoint Process & Shell Activity",
                "visualization": "table",
                "kql_query": (
                    f'let WatchedHosts = dynamic(["{VICTIM_HOST}", "{JUMP_HOST}"]);\n'
                    f'let WatchedAccounts = dynamic(["{VICTIM_UPN}"]);\n'
                    "DeviceProcessEvents\n"
                    '| where "*" in ({HostFilter}) or DeviceName has_any ({HostFilter})\n'
                    '| where "*" in ({AccountFilter}) or AccountName has_any ({AccountFilter})\n'
                    "| where DeviceName in~ (WatchedHosts) or AccountUpn in~ (WatchedAccounts)\n"
                    "| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine\n"
                    "| order by TimeGenerated desc\n"
                    "| take 100"
                ),
            },
            {
                "title": "Entra ID & Cloud Control-Plane Wave",
                "visualization": "timechart",
                "kql_query": (
                    f'let WatchedAccounts = dynamic(["{VICTIM_UPN}", "{VICTIM_ROLE_ARN}"]);\n'
                    f'let WatchedIPs = dynamic(["{ATTACKER_IP}"]);\n'
                    "SigninLogs\n"
                    '| where "*" in ({AccountFilter}) or UserPrincipalName has_any ({AccountFilter})\n'
                    '| where "*" in ({IpFilter}) or IPAddress has_any ({IpFilter})\n'
                    "| where UserPrincipalName in~ (WatchedAccounts) or IPAddress in~ (WatchedIPs)\n"
                    "| summarize SignIns = count() by bin(TimeGenerated, 1h)"
                ),
            },
        ],
        workspace_arm_id=ws_arm,
    )

    nb_2 = compile_notebook(
        title="Contoso Multi-Cloud Executive Assurance Board",
        description="Executive 2h incident wave timeline and crown-jewel boundary verification.",
        parameters=standard_sentinel_parameters(
            hosts=[VICTIM_HOST],
            accounts=[VICTIM_UPN],
            ips=[ATTACKER_IP],
        ),
        panels=[
            {
                "title": "Security Alerts by Severity",
                "visualization": "barchart",
                "kql_query": (
                    "SecurityAlert\n"
                    '| where "*" in ({HostFilter}) or CompromisedEntity has_any ({HostFilter})\n'
                    '| where "*" in ({AccountFilter}) or Entities has_any ({AccountFilter})\n'
                    '| where "*" in ({IpFilter}) or Entities has_any ({IpFilter})\n'
                    "| summarize Alerts = count() by AlertSeverity"
                ),
            },
        ],
        workspace_arm_id=ws_arm,
    )

    out: list[dict[str, Any]] = []
    for guid, disp, nb in (
        (DEMO_WORKBOOK_CLOUDPIVOT_GUID, "Operation CloudPivot — Active Wave Command Workbook", nb_1),
        (DEMO_WORKBOOK_EXEC_GUID, "Contoso Multi-Cloud Executive Assurance Board", nb_2),
    ):
        arm_id = (
            f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{DEMO_RESOURCE_GROUP}"
            f"/providers/Microsoft.Insights/workbooks/{guid}"
        )
        out.append({
            "id": arm_id,
            "name": guid,
            "type": "Microsoft.Insights/workbooks",
            "kind": "shared",
            "location": "eastus",
            "display_name": disp,
            "category": "sentinel",
            "source_id": ws_arm,
            "notebook_json": nb,
            "properties": {
                "displayName": disp,
                "serializedData": json.dumps(nb),
                "version": "Notebook/1.0",
                "category": "sentinel",
                "sourceId": ws_arm,
                "timeModified": "2026-11-22T18:00:00Z",
            },
        })
    return out


def get_seeded_demo_portal_workbook(
    workbook_id_or_arm: str,
    workspace_id: str = DEMO_WORKSPACE_ID,
) -> dict[str, Any] | None:
    needle = (workbook_id_or_arm or "").strip().rstrip("/").lower()
    needle_leaf = needle.split("/")[-1]
    for wb in _build_seeded_demo_portal_workbooks(workspace_id):
        if wb["id"].lower() == needle or wb["name"].lower() == needle_leaf:
            return copy.deepcopy(wb)
    return None


async def list_live_portal_workbooks(
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """List Sentinel Portal Workbooks via ARM (`Microsoft.Insights/workbooks@2023-06-01`) or Demo seed + SOAR state."""
    from app.response.service import get_demo_soar_state

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID or ws is None)

    if is_demo:
        by_guid: dict[str, dict[str, Any]] = {
            wb["name"]: wb for wb in _build_seeded_demo_portal_workbooks(wid)
        }
        soar_wbs = get_demo_soar_state(tenant_id, wid).get("portal_workbooks") or {}
        for guid, custom_wb in soar_wbs.items():
            by_guid[guid] = copy.deepcopy(custom_wb)
        items = list(by_guid.values())
        return {
            "ok": True,
            "workspace_id": wid,
            "is_demo": True,
            "count": len(items),
            "workbooks": items,
        }

    assert ws is not None
    sub = str(ws.get("subscription_id") or "").strip()
    rg = str(ws.get("resource_group") or "").strip()
    if not sub or not rg:
        raise HTTPException(
            status_code=400,
            detail="Workspace subscription_id and resource_group are required to list Azure Portal Sentinel Workbooks.",
        )

    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        raise HTTPException(status_code=502, detail=err or "Unable to acquire Azure Resource Manager token.")

    url = (
        f"https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}"
        "/providers/Microsoft.Insights/workbooks?category=sentinel&canFetchContent=true&api-version=2023-06-01"
    )
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_S, follow_redirects=False) as client:
        resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
    if resp.status_code >= 400:
        raise HTTPException(
            status_code=502,
            detail=f"ARM Microsoft.Insights/workbooks list failed: HTTP {resp.status_code}",
        )

    ws_arm_low = workspace_arm_id(ws).lower()
    raw_items = (resp.json() or {}).get("value") or []
    workbooks_out: list[dict[str, Any]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        props = raw.get("properties") or {}
        src_id = str(props.get("sourceId") or "")
        if ws_arm_low and src_id and src_id.lower() not in (ws_arm_low, "azure monitor"):
            if "/workspaces/" in src_id.lower() and src_id.lower() != ws_arm_low:
                continue
        ser_raw = props.get("serializedData")
        nb_parsed: dict[str, Any] = {}
        if isinstance(ser_raw, str) and ser_raw.strip():
            try:
                nb_parsed = json.loads(ser_raw)
            except ValueError:
                nb_parsed = {}
        elif isinstance(ser_raw, dict):
            nb_parsed = ser_raw
        workbooks_out.append({
            "id": str(raw.get("id") or ""),
            "name": str(raw.get("name") or ""),
            "type": str(raw.get("type") or "Microsoft.Insights/workbooks"),
            "kind": str(raw.get("kind") or "shared"),
            "location": str(raw.get("location") or ""),
            "display_name": str(props.get("displayName") or raw.get("name") or ""),
            "category": str(props.get("category") or "sentinel"),
            "source_id": src_id,
            "notebook_json": nb_parsed,
            "properties": props,
        })

    return {
        "ok": True,
        "workspace_id": wid,
        "is_demo": False,
        "count": len(workbooks_out),
        "workbooks": workbooks_out,
    }


_LET_DYNAMIC_LIST_RE = re.compile(
    r"(let\s+(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*dynamic\(\s*)(?P<arr>\[[^\]]*\])(\s*\)\s*;)",
    re.IGNORECASE,
)


def _classify_let_var_bucket(var_name: str) -> str | None:
    low = var_name.lower()
    if any(k in low for k in ("host", "device", "computer", "machine", "vm")):
        return "hosts"
    if any(k in low for k in ("account", "user", "upn", "principal", "actor", "caller", "role")):
        return "accounts"
    if any(k in low for k in ("ip", "addr", "attacker", "c2", "network")):
        return "ips"
    if any(k in low for k in ("entit", "indicator", "ioc", "target", "focus", "watch")):
        return "all"
    return None


def _merge_unique(existing: list[Any], additions: list[str]) -> tuple[list[str], list[str]]:
    out = [str(x) for x in existing if x is not None and str(x) != ""]
    seen = {x.lower() for x in out}
    added_now: list[str] = []
    for cand in additions:
        c = str(cand or "").strip()
        if not c or c.lower() in seen:
            continue
        seen.add(c.lower())
        out.append(c)
        added_now.append(c)
    return out, added_now


async def patch_workbook_entities(
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    workbook_arm_id: str | None = None,
    notebook_json: dict[str, Any] | None = None,
    add_hosts: list[str] | None = None,
    add_accounts: list[str] | None = None,
    add_ips: list[str] | None = None,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Patch newly discovered attack-wave hosts/accounts/IPs into Workbook dropdowns & KQL ``let`` lists."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    base_nb: dict[str, Any] | None = None
    if isinstance(notebook_json, dict) and notebook_json:
        base_nb = copy.deepcopy(notebook_json)
    elif workbook_arm_id:
        live_res = await list_live_portal_workbooks(tenant_id=tenant_id, workspace_id=wid)
        needle = workbook_arm_id.strip().rstrip("/").lower()
        needle_leaf = needle.split("/")[-1]
        for wb in live_res.get("workbooks") or []:
            if str(wb.get("id") or "").lower() == needle or str(wb.get("name") or "").lower() == needle_leaf:
                base_nb = copy.deepcopy(wb.get("notebook_json") or {})
                break
        if base_nb is None:
            raise HTTPException(status_code=404, detail=f"Portal workbook '{workbook_arm_id}' not found.")
    else:
        raise HTTPException(status_code=400, detail="Provide either 'notebook_json' or 'workbook_arm_id'.")

    hosts_in = [str(x).strip() for x in (add_hosts or []) if str(x).strip()]
    accts_in = [str(x).strip() for x in (add_accounts or []) if str(x).strip()]
    ips_in = [str(x).strip() for x in (add_ips or []) if str(x).strip()]
    all_in = [*hosts_in, *accts_in, *ips_in]

    params_updated: list[str] = []
    queries_updated: list[str] = []
    added_hosts_set: list[str] = []
    added_accounts_set: list[str] = []
    added_ips_set: list[str] = []

    def _record_added(target: list[str], items: list[str]) -> None:
        existing_low = {x.lower() for x in target}
        for it in items:
            if it.lower() not in existing_low:
                target.append(it)
                existing_low.add(it.lower())

    def _walk_items(items: list[Any]) -> None:
        for it in items or []:
            if not isinstance(it, dict):
                continue
            itype = it.get("type")
            content = it.get("content")
            if itype == 9 and isinstance(content, dict):
                for p in content.get("parameters") or []:
                    if not isinstance(p, dict):
                        continue
                    pname = str(p.get("name") or "")
                    plow = pname.lower()
                    if "host" in plow or "device" in plow or "computer" in plow:
                        bucket_vals, tracker = hosts_in, added_hosts_set
                    elif "account" in plow or "user" in plow or "upn" in plow:
                        bucket_vals, tracker = accts_in, added_accounts_set
                    elif "ip" in plow or "addr" in plow:
                        bucket_vals, tracker = ips_in, added_ips_set
                    else:
                        continue
                    if not bucket_vals:
                        continue

                    existing_opts: list[Any] = []
                    if isinstance(p.get("jsonData"), str):
                        try:
                            parsed_jd = json.loads(p["jsonData"])
                            if isinstance(parsed_jd, list):
                                existing_opts = parsed_jd
                        except ValueError:
                            pass
                    if not existing_opts and isinstance(p.get("allowed_values"), list):
                        existing_opts = list(p["allowed_values"])
                    if not existing_opts:
                        existing_opts = ["*"]

                    merged_opts, newly_added = _merge_unique(existing_opts, bucket_vals)
                    if newly_added:
                        p["jsonData"] = json.dumps(merged_opts)
                        p["allowed_values"] = merged_opts
                        cur_val = p.get("value")
                        if isinstance(cur_val, list) and cur_val != ["*"] and "value::all" not in cur_val:
                            merged_val, _ = _merge_unique(cur_val, bucket_vals)
                            p["value"] = merged_val
                        if pname not in params_updated:
                            params_updated.append(pname)
                        _record_added(tracker, newly_added)

            elif itype == 3 and isinstance(content, dict) and isinstance(content.get("query"), str):
                orig_q = content["query"]
                panel_title = str(content.get("title") or it.get("name") or "Query Panel")
                q_changed = False

                def _rewrite_let_dynamic_query(q_text: str) -> str:
                    nonlocal q_changed
                    parts = q_text.split(";")
                    rebuilt: list[str] = []
                    for idx_p, part in enumerate(parts):
                        is_last = idx_p == len(parts) - 1
                        if is_last and not q_text.rstrip().endswith(";"):
                            rebuilt.append(part)
                            continue
                        lead_len = len(part) - len(part.lstrip())
                        lead_ws = part[:lead_len]
                        stmt_s = part[lead_len:]
                        if len(stmt_s) > 4 and stmt_s[:3].lower() == "let" and stmt_s[3].isspace() and "=" in stmt_s:
                            eq_idx = stmt_s.find("=")
                            var_name = stmt_s[4:eq_idx].strip()
                            rhs_s = stmt_s[eq_idx + 1 :].lstrip()
                            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var_name) and rhs_s[:7].lower() == "dynamic":
                                after_dyn = rhs_s[7:].lstrip()
                                if after_dyn.startswith("(") and after_dyn.rstrip().endswith(")"):
                                    inner = after_dyn[1 : after_dyn.rfind(")")].strip()
                                    if inner.startswith("[") and inner.endswith("]"):
                                        bucket_kind = _classify_let_var_bucket(var_name)
                                        to_add = (
                                            hosts_in
                                            if bucket_kind == "hosts"
                                            else accts_in
                                            if bucket_kind == "accounts"
                                            else ips_in
                                            if bucket_kind == "ips"
                                            else all_in
                                            if bucket_kind is not None
                                            else None
                                        )
                                        if bucket_kind is not None and to_add:
                                            existing_arr: Any = None
                                            try:
                                                existing_arr = json.loads(inner)
                                            except ValueError:
                                                try:
                                                    existing_arr = json.loads(inner.replace("'", '"'))
                                                except ValueError:
                                                    existing_arr = None
                                            if isinstance(existing_arr, list):
                                                merged_arr, newly_added = _merge_unique(existing_arr, to_add)
                                                if newly_added:
                                                    q_changed = True
                                                    if bucket_kind == "hosts":
                                                        _record_added(added_hosts_set, newly_added)
                                                    elif bucket_kind == "accounts":
                                                        _record_added(added_accounts_set, newly_added)
                                                    elif bucket_kind == "ips":
                                                        _record_added(added_ips_set, newly_added)
                                                    prefix_eq = stmt_s[: eq_idx + 1]
                                                    rebuilt.append(f"{lead_ws}{prefix_eq} dynamic({json.dumps(merged_arr)})")
                                                    continue
                        rebuilt.append(part)
                    return ";".join(rebuilt)

                new_q = _rewrite_let_dynamic_query(orig_q)
                if q_changed:
                    content["query"] = new_q
                    queries_updated.append(panel_title)

            if isinstance(content, dict) and isinstance(content.get("items"), list):
                _walk_items(content["items"])

    _walk_items(base_nb.get("items") or [])

    schemas = await get_workspace_schemas(wid, db=db)
    linted_nb, lint_issues = lint_notebook(base_nb, schemas=schemas, auto_fix=False)

    diff_summary = {
        "added_hosts": added_hosts_set or hosts_in,
        "added_accounts": added_accounts_set or accts_in,
        "added_ips": added_ips_set or ips_in,
        "parameters_updated": params_updated,
        "queries_updated": queries_updated,
        "total_entities_patched": len(added_hosts_set) + len(added_accounts_set) + len(added_ips_set),
    }

    return {
        "updated_notebook_json": linted_nb,
        "diff_summary": diff_summary,
        "lint_issues": lint_issues,
    }


async def stage_workbook_deploy(
    db: AsyncSession,
    *,
    tenant_id: str,
    requested_by: str,
    operator_email: str = "",
    workspace_id: str | None = None,
    workbook_id_guid: str | None = None,
    display_name: str,
    notebook_json: dict[str, Any],
    rationale: str = "",
) -> dict[str, Any]:
    """Stage a reversible ``SoarAction(action_type='sentinel_workbook_upsert')``."""
    from app.response import service as soar_service

    clean_display = (display_name or "").strip()
    if not clean_display:
        raise HTTPException(status_code=400, detail="display_name must not be empty.")
    if not isinstance(notebook_json, dict) or not notebook_json:
        raise HTTPException(status_code=400, detail="notebook_json must be a non-empty Notebook/1.0 object.")

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    wb_guid = (workbook_id_guid or str(uuid.uuid4())).strip().rstrip("/").split("/")[-1]
    ws_arm = (
        (workspace_arm_id(ws) if ws else "")
        or (
            f"/subscriptions/{DEMO_SUBSCRIPTION_ID}/resourceGroups/{DEMO_RESOURCE_GROUP}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{wid}"
        )
    )
    sub = str((ws or {}).get("subscription_id") or DEMO_SUBSCRIPTION_ID)
    rg = str((ws or {}).get("resource_group") or DEMO_RESOURCE_GROUP)
    wb_arm_id = f"/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Insights/workbooks/{wb_guid}"

    arm_template = build_arm_template(
        title=clean_display,
        notebook_json=notebook_json,
        workspace_arm_id=ws_arm,
        workbook_id_guid=wb_guid,
    )
    eff_rationale = rationale or f"Deploy/update Sentinel Portal Workbook '{clean_display}' ({wb_guid}) on '{wid}'."

    row = await soar_service.propose_action(
        db,
        tenant_id=tenant_id,
        requested_by=requested_by,
        operator_email=operator_email,
        action_type="sentinel_workbook_upsert",
        target_id=wb_guid,
        target_type="workbook",
        workspace_id=wid,
        operation="upsert",
        params={
            "workbook_id_guid": wb_guid,
            "workbook_arm_id": wb_arm_id,
            "display_name": clean_display,
            "source_id": ws_arm,
            "notebook_json": notebook_json,
            "arm_template_json": arm_template,
        },
        rationale=eff_rationale,
    )
    action_dict = soar_service.action_to_dict(row)
    return {
        "ok": True,
        "workbook_id_guid": wb_guid,
        "workbook_arm_id": wb_arm_id,
        **action_dict,
        "action": action_dict,
    }


def _extract_kql_queries_from_notebook(node: Any, acc: list[str] | None = None) -> list[str]:
    if acc is None:
        acc = []
    if isinstance(node, dict):
        q = node.get("query")
        if isinstance(q, str) and q.strip() and int(node.get("type") or 0) in (0, 3):
            acc.append(q.strip())
        for v in node.values():
            _extract_kql_queries_from_notebook(v, acc)
    elif isinstance(node, list):
        for item in node:
            _extract_kql_queries_from_notebook(item, acc)
    return acc


async def audit_portal_workbook_fleet(
    db: AsyncSession,
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
) -> dict[str, Any]:
    """Read-only fleet scanner across saved Azure Portal Sentinel Workbooks (`Microsoft.Insights/workbooks`)."""
    from app.core.http_pool import shared_async_client
    from app.coverage.service import tokenize_rule_tables

    _ = tenant_id
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    if is_demo:
        from app.demo_sentinel_extensions import list_demo_portal_workbooks_fleet

        fleet = list_demo_portal_workbooks_fleet()
        return {
            "workspace_id": wid,
            "source": "demo",
            "total_workbooks": len(fleet),
            "healthy_count": sum(1 for w in fleet if w["status"] == "healthy"),
            "issues_count": sum(1 for w in fleet if w["status"] != "healthy"),
            "deprecated_schema_count": sum(1 for w in fleet if w["status"] == "deprecated_schema"),
            "abandoned_drafts_count": sum(1 for w in fleet if "draft" in w["status"]),
            "workbooks": fleet,
        }

    schemas = await get_workspace_schemas(wid, db=db)
    known_tables_lower = {s["table_name"].lower(): s["table_name"] for s in schemas}
    populated_lower = {
        s["table_name"].lower()
        for s in schemas
        if float(s.get("total_gb_14d") or 0.0) > 0.0
        or s["table_name"] in ("SecurityIncident", "SecurityAlert", "Watchlist", "ThreatIntelIndicators", "Heartbeat", "Usage")
    }
    heavy_tables = {"awsvpcflow", "securityevent", "commonsecuritylog", "syslog", "deviceprocessevents", "devicenetworkevents"}

    sub = str((ws or {}).get("subscription_id") or "").strip()
    rg = str((ws or {}).get("resource_group") or "").strip()
    token, err = (await get_workspace_arm_token(ws)) if ws else (None, "No workspace")
    workbooks_out: list[dict[str, Any]] = []

    if sub and rg and token and not err:
        url = (
            f"https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}"
            "/providers/Microsoft.Insights/workbooks?category=sentinel&canFetchContent=true&api-version=2022-04-01"
        )
        try:
            async with shared_async_client(timeout=25.0, caller_httpx=httpx) as client:
                resp = await client.get(url, headers={"Authorization": f"Bearer {token}"})
            if resp.status_code == 200:
                for w in ((resp.json() or {}).get("value") or [])[:150]:
                    props = w.get("properties") or {}
                    dname = str(props.get("displayName") or w.get("name") or "Workbook").strip()
                    mod_at = str(props.get("timeModified") or "")
                    raw_ser = props.get("serializedData")
                    nb_obj: Any = {}
                    if isinstance(raw_ser, str) and raw_ser.strip():
                        try:
                            nb_obj = json.loads(raw_ser)
                        except ValueError:
                            nb_obj = {}
                    elif isinstance(raw_ser, dict):
                        nb_obj = raw_ser
                    queries = _extract_kql_queries_from_notebook(nb_obj)
                    issues: list[str] = []
                    legacy_kql = ""
                    modern_kql = ""
                    status = "healthy"

                    if re.search(r"\b(?:draft|test|temp)\b", dname, re.IGNORECASE):
                        issues.append("Draft/temporary workbook naming detected — review for archival or promotion.")
                        status = "abandoned_draft_and_unbounded"

                    for q in queries:
                        if re.search(r"\bThreatIntelligenceIndicator\b", q):
                            issues.append("References retired legacy table 'ThreatIntelligenceIndicator' — migrate to 'ThreatIntelIndicators'.")
                            status = "deprecated_schema"
                            if not legacy_kql:
                                legacy_kql = q[:600]
                                modern_kql = re.sub(r"\bThreatIntelligenceIndicator\b", "ThreatIntelIndicators", legacy_kql)
                        if known_tables_lower:
                            refs = tokenize_rule_tables(q, known_tables_lower)
                            for rt in refs:
                                if rt.lower() in heavy_tables and "TimeGenerated" not in q and "{TimeRange" not in q:
                                    issues.append(f"Unbounded scan on high-volume table '{rt}' without TimeGenerated/TimeRange filter.")
                                    if status == "healthy":
                                        status = "unbounded_query"
                                if populated_lower and rt.endswith("_CL") and rt.lower() not in populated_lower:
                                    issues.append(f"References custom table '{rt}' with 0 recent rows in schema index.")
                                    if status == "healthy":
                                        status = "broken_missing_table"

                    dedup_issues = list(dict.fromkeys(issues))[:5]
                    workbooks_out.append(
                        {
                            "workbook_id": str(w.get("name") or ""),
                            "display_name": dname,
                            "category": str(props.get("category") or "sentinel"),
                            "modified_at": mod_at,
                            "tile_count": len(queries),
                            "status": status if dedup_issues else "healthy",
                            "issues": dedup_issues,
                            "legacy_kql": legacy_kql,
                            "modernized_kql": modern_kql,
                        }
                    )
        except Exception:  # noqa: BLE001
            pass

    workbooks_out.sort(key=lambda x: (0 if x["status"] != "healthy" else 1, x["display_name"].lower()))
    return {
        "workspace_id": wid,
        "source": "live_arm",
        "total_workbooks": len(workbooks_out),
        "healthy_count": sum(1 for w in workbooks_out if w["status"] == "healthy"),
        "issues_count": sum(1 for w in workbooks_out if w["status"] != "healthy"),
        "deprecated_schema_count": sum(1 for w in workbooks_out if w["status"] == "deprecated_schema"),
        "abandoned_drafts_count": sum(1 for w in workbooks_out if "draft" in w["status"]),
        "workbooks": workbooks_out,
    }

