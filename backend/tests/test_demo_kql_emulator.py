"""End-to-end tests for Operation CloudPivot dataset, Demo KQL Emulator, and Sentinel MCP tools."""
from __future__ import annotations

import pytest

from app.agent.skills import get_skill
from app.demo_catalog import (
    ATTACKER_IP,
    DEMO_CUSTOMER_ID,
    DEMO_WORKSPACE_ID,
    SCANNER_IP,
    VICTIM_AWS_IP,
    VICTIM_ENI,
    VICTIM_HOST,
    VICTIM_ROLE_ARN,
    VICTIM_UPN,
    list_demo_analytics_rules,
)
from app.sentinel_mcp.asset_resolver import resolve_cloud_asset
from app.sentinel_mcp.demo_kql_emulator import KqlSemanticError, execute_demo_kql
from app.sentinel_mcp.incidents_arm import (
    check_watchlists,
    get_incident_context,
    list_incidents,
)
from app.sentinel_mcp.threat_intel import enrich_threat_intel


def test_operation_cloudpivot_vpc_flow_and_let_summarize():
    kql = """
    // Operation CloudPivot VPC flow breakdown
    let Attacker = "198.51.100.77";
    AWSVPCFlow
    | where TimeGenerated > ago(7d)
    | where SrcIpAddr == Attacker and DstIpAddr == "10.24.8.19" and InterfaceId == "eni-0abc1234"
    | summarize Sessions=count(), TotalBytes=sum(Bytes), Ports=make_set(DstPortNumber, 5) by Action
    | order by Sessions desc
    """
    res = execute_demo_kql(kql)
    by_action = {r["Action"]: r for r in res["rows"]}
    assert by_action["REJECT"]["Sessions"] == 1390
    assert by_action["ACCEPT"]["Sessions"] == 30
    assert 8443 in by_action["ACCEPT"]["Ports"]
    assert round(by_action["ACCEPT"]["TotalBytes"] / (1024 * 1024), 1) == 48.2
    assert res["scanned_bytes"] > 0
    assert res["execution_ms"] >= 1


def test_cloudtrail_imds_signin_ueba_and_keyvault_storyline():
    # 1. Endpoint IMDSv1 credential harvest via curl + vm-jump-01 PowerShell
    proc = execute_demo_kql(
        'DeviceProcessEvents | where ProcessCommandLine contains "169.254.169.254" and ProcessCommandLine has "ProdWorkerRole"'
    )
    assert proc["row_count"] >= 1
    assert proc["rows"][0]["DeviceName"] == VICTIM_HOST

    jump = execute_demo_kql(
        'DeviceProcessEvents | where DeviceName == "vm-jump-01" and FileName =~ "powershell.exe"'
    )
    assert jump["row_count"] >= 2

    # 2. AWSCloudTrail stolen ProdWorkerRole STS calls from 198.51.100.77
    ct = execute_demo_kql(
        f"""
        AWSCloudTrail
        | where SourceIpAddress == "{ATTACKER_IP}" and UserIdentityArn == "{VICTIM_ROLE_ARN}"
        | summarize Calls=count(), Events=make_set(EventName, 10)
        """
    )
    events = set(ct["rows"][0]["Events"])
    assert {"ListBuckets", "GetSecretValue", "GetObject"} <= events

    secret_row = execute_demo_kql(
        f'AWSCloudTrail | where SourceIpAddress == "{ATTACKER_IP}" and EventName == "GetSecretValue" '
        "| extend SecretId = RequestParameters.secretId | project SecretId"
    )
    assert secret_row["rows"][0]["SecretId"] == "prod/contoso-entra-sync"

    # 3. SigninLogs: 18 failed (50126) + 1 successful (0) from 198.51.100.77
    signins = execute_demo_kql(
        f"""
        SigninLogs
        | where UserPrincipalName =~ "{VICTIM_UPN}" and IPAddress == "{ATTACKER_IP}"
        | summarize Failed=countif(ResultType == "50126"), Succeeded=countif(ResultType == "0")
        """
    )
    assert signins["rows"][0] == {"Failed": 18, "Succeeded": 1}

    # 4. BehaviorAnalytics priority 8 with FirstTimeISP & FirstTimeCountry
    ueba = execute_demo_kql(
        f'BehaviorAnalytics | where UserPrincipalName == "{VICTIM_UPN}" and InvestigationPriority == 8'
    )
    assert ueba["row_count"] == 1
    assert ueba["rows"][0]["ActivityInsights"]["FirstTimeISP"] is True
    assert ueba["rows"][0]["ActivityInsights"]["FirstTimeCountry"] is True

    # 5. AzureActivity subscription enum + AzureDiagnostics Key Vault SecretGet
    kv = execute_demo_kql(
        f'AzureDiagnostics | where Resource == "kv-contoso-nonprod" and OperationName == "SecretGet" and CallerIPAddress == "{ATTACKER_IP}"'
    )
    assert kv["row_count"] >= 5


def test_proactive_soc_artifacts_incidents_finops_zombie_and_heartbeat():
    # Incidents: #4821 High Active, #4819 Medium, #4815 + 9 siblings = 10 FP + 1 TP on Suspicious AWS S3 Enumeration
    inc_s3 = execute_demo_kql(
        """
        SecurityIncident
        | where Title == "Suspicious AWS S3 Enumeration"
        | summarize FP=countif(Classification == "FalsePositive"), TP=countif(Classification == "TruePositive")
        """
    )
    assert inc_s3["rows"][0] == {"FP": 10, "TP": 1}

    # Usage: 30d buckets, LegacyProxy_CL == 42 GB/day (43008 MB) with 0 rules referencing it; CommonSecurityLog +64 GB/day spike
    usage_zombie = execute_demo_kql(
        'Usage | where DataType == "LegacyProxy_CL" and IsBillable == true | summarize Days=count(), DailyGB=round(avg(Quantity)/1024.0, 1)'
    )
    assert usage_zombie["rows"][0]["Days"] == 30
    assert usage_zombie["rows"][0]["DailyGB"] == 42.0

    rules = list_demo_analytics_rules()
    assert len(rules) >= 5
    referenced_by_rules = {tbl for r in rules for tbl in r["tables_referenced"]}
    assert "LegacyProxy_CL" not in referenced_by_rules

    csl_spike = execute_demo_kql(
        'Usage | where DataType == "CommonSecurityLog" | summarize MinGB=round(min(Quantity)/1024.0, 1), MaxGB=round(max(Quantity)/1024.0, 1)'
    )
    assert csl_spike["rows"][0]["MaxGB"] - csl_spike["rows"][0]["MinGB"] == 64.0

    # Heartbeat: CiscoASA-Branch-EU flatlined 19 hours ago (no heartbeats in last 18h)
    silent_recent = execute_demo_kql(
        'Heartbeat | where Computer == "CiscoASA-Branch-EU" and TimeGenerated > ago(18h) | count'
    )
    assert silent_recent["rows"][0]["Count"] == 0
    silent_48h = execute_demo_kql(
        'Heartbeat | where Computer == "CiscoASA-Branch-EU" and TimeGenerated > ago(48h) | summarize arg_max(TimeGenerated, *) by Computer'
    )
    assert silent_48h["row_count"] == 1


def test_getschema_project_away_bin_and_sem0100():
    sch = execute_demo_kql("AWSCloudTrail | getschema")
    col_names = [r["ColumnName"] for r in sch["rows"]]
    assert "SourceIpAddress" in col_names
    assert "UserIdentityArn" in col_names

    binned = execute_demo_kql(
        'Usage | where DataType == "AWSVPCFlow" | summarize DailyMB=sum(Quantity) by bin(TimeGenerated, 1d) | project-away DailyMB | take 5'
    )
    assert binned["row_count"] == 5
    assert list(binned["rows"][0].keys()) == ["TimeGenerated"]

    with pytest.raises(KqlSemanticError, match=r"SEM0100: Failed to resolve scalar expression named 'NonExistentCol'"):
        execute_demo_kql("SigninLogs | where NonExistentCol == 'abc'")


@pytest.mark.asyncio
async def test_incidents_watchlists_ti_assets_and_skills():
    assert DEMO_CUSTOMER_ID == "00000000-0000-4000-8000-00000000c10d"

    inc_list = await list_incidents(DEMO_WORKSPACE_ID, severity="High")
    assert any(i["incident_number"] == 4821 for i in inc_list["incidents"])

    ctx = await get_incident_context(4821, DEMO_WORKSPACE_ID)
    assert ctx["ok"] is True
    assert ctx["incident"]["incident_number"] == 4821
    assert len(ctx["alerts"]) >= 5
    assert ATTACKER_IP in ctx["entity_summary"]["ips"]
    assert VICTIM_UPN in ctx["entity_summary"]["users"]
    wl_aliases = {m["watchlist_alias"] for m in ctx["watchlist_matches"]}
    assert {"VIPUsers", "CrownJewelAssets"} <= wl_aliases
    assert any(u["InvestigationPriority"] == 8 for u in ctx["ueba_anomalies"])

    ti_mal = await enrich_threat_intel(ATTACKER_IP, workspace_id=DEMO_WORKSPACE_ID)
    assert ti_mal["verdict"] == "malicious"
    by_prov = {p["provider"]: p for p in ti_mal["provider_verdicts"]}
    assert by_prov["abuseipdb"]["abuse_confidence_score"] == 96
    assert by_prov["greynoise"]["riot"] is False
    assert by_prov["virustotal"]["malicious_votes"] == 14
    assert 8443 in by_prov["shodan"]["open_ports"]

    ti_benign = await enrich_threat_intel(SCANNER_IP, workspace_id=DEMO_WORKSPACE_ID)
    assert ti_benign["verdict"] == "benign_authorized_scanner"

    wl_scanner = await check_watchlists(SCANNER_IP, DEMO_WORKSPACE_ID)
    assert wl_scanner["matched"] is True
    assert wl_scanner["matches"][0]["watchlist_alias"] == "AuthorizedScanners"

    asset = await resolve_cloud_asset(VICTIM_AWS_IP, DEMO_WORKSPACE_ID)
    assert asset["resolved"] is True
    assert asset["assets"][0]["resource_id"] == "i-0987fedc"
    assert asset["assets"][0]["interface_id"] == VICTIM_ENI

    for skill_id in ("sentinel-kql-hunting", "aws-cloud-forensics", "mitre-attack-triage"):
        sk = get_skill(skill_id)
        assert sk is not None, f"Missing skill {skill_id}"
        assert "sentinel.hunting" in sk.bundles


def test_azure_vm00001_curl_chain_and_storage_keyvault_exfiltration():
    # 1. All 7 attacker curl commands on vm00001 (+ 1 benign cron localhost probe)
    curls = execute_demo_kql(
        """
        DeviceProcessEvents
        | where DeviceName =~ "vm00001" and FileName =~ "curl" and AccountName == "azureuser"
        | order by TimeGenerated asc
        | project TimeGenerated, ProcessCommandLine
        """
    )
    assert curls["row_count"] == 7
    cmds = [r["ProcessCommandLine"] for r in curls["rows"]]
    assert "metadata/instance" in cmds[0]
    assert "https://vault.azure.net" in cmds[1]
    assert "https://storage.azure.com/" in cmds[2]
    assert "kv-contoso-prod-vault.vault.azure.net/secrets/sql-prod-tde-protector" in cmds[3]
    assert "payroll-q4-2026-us.parquet" in cmds[4]
    assert "az-collector.sh" in cmds[5]
    assert "--data-binary @/tmp/.cache/exfil-bundle-q4.tar.gz" in cmds[6]

    # 2. StorageBlobLogs: 3 sensitive blobs totaling 176.0 MB (184,549,376 bytes)
    blobs = execute_demo_kql(
        """
        StorageBlobLogs
        | where AccountName == "stcontosoprodledger" and OperationName == "GetBlob"
        | where CallerIpAddress in ("10.20.4.11", "198.51.100.77")
        | summarize Blobs=count(), TotalMB=round(sum(ResponseBodySize) / 1048576.0, 1)
        """
    )
    assert blobs["rows"][0] == {"Blobs": 3, "TotalMB": 176.0}

    # 3. Production Key Vault SecretGet + Managed Identity sign-ins + Azure Firewall egress
    kv_prod = execute_demo_kql(
        'AzureDiagnostics | where Resource == "kv-contoso-prod-vault" and OperationName == "SecretGet" '
        '| extend CallerPrincipal = coalesce(column_ifexists("identity_claim_upn_s", ""), column_ifexists("MissingCol_s", "fallback"))'
    )
    assert kv_prod["row_count"] == 3
    assert kv_prod["rows"][0]["CallerPrincipal"] == "mi-vm00001-prod-data"

    mi_logs = execute_demo_kql(
        'AADManagedIdentitySignInLogs | where ServicePrincipalName == "mi-vm00001-prod-data" '
        '| extend DayStart = startofday(TimeGenerated), HourStart = startofhour(TimeGenerated), Hr = hourofday(TimeGenerated)'
    )
    assert mi_logs["row_count"] == 3
    assert str(mi_logs["rows"][0]["DayStart"]).endswith("T00:00:00Z")
    assert isinstance(mi_logs["rows"][0]["Hr"], int)

    azfw = execute_demo_kql(
        'AZFWNetworkRule | where SourceIp == "10.20.4.11" and DestinationIp == "198.51.100.77" and DestinationPort == 8443'
    )
    assert azfw["row_count"] == 1
    assert azfw["rows"][0]["SentBytes"] == 184612480

