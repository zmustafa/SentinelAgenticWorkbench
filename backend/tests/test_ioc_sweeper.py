"""Tests for schema-driven multi-table IOC sweeping (`app/sentinel_mcp/ioc_sweeper.py`)."""
from __future__ import annotations

import pytest

from app.demo_catalog import ATTACKER_IP, DEMO_WORKSPACE_ID, VICTIM_ROLE_ARN, VICTIM_UPN
from app.sentinel_mcp.ioc_sweeper import (
    classify_indicator,
    compile_sweep_kql_batches,
    sweep_indicator,
)
from app.sentinel_mcp.schema_index import get_workspace_schemas


def test_indicator_classification_and_refanging():
    assert classify_indicator("198[.]51[.]100[.]77") == ("198.51.100.77", "ipv4")
    assert classify_indicator("198.51.100.0/24") == ("198.51.100.0/24", "cidr")
    assert classify_indicator("2001:db8::1") == ("2001:db8::1", "ipv6")
    assert classify_indicator("alex[@]contoso[.]com") == ("alex@contoso.com", "upn")
    assert classify_indicator("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sha256",
    )
    assert classify_indicator("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3") == (
        "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
        "sha1",
    )
    assert classify_indicator("098f6bcd4621d373cade4e832627b4f6") == (
        "098f6bcd4621d373cade4e832627b4f6",
        "md5",
    )
    assert classify_indicator("entra-token-sync[.]evil[.]example") == (
        "entra-token-sync.evil.example",
        "domain",
    )
    assert classify_indicator("hxxps[:]//evil[.]example/stage") == (
        "https://evil.example/stage",
        "url",
    )
    assert classify_indicator(VICTIM_ROLE_ARN) == (VICTIM_ROLE_ARN, "cloud_id")


@pytest.mark.asyncio
async def test_compile_sweep_batches_uses_exact_heterogeneous_columns_and_skips_basic_tier():
    schemas = await get_workspace_schemas(DEMO_WORKSPACE_ID)

    # IPv4 sweep uses SrcIpAddr/DstIpAddr, SourceIpAddress, IPAddress, RemoteIP, SourceIP, etc.
    clean, itype, tables, batches = compile_sweep_kql_batches("198.51.100.77", schemas, lookback="14d")
    assert clean == "198.51.100.77"
    assert itype == "ipv4"
    assert "BasicContainerLogs_CL" not in tables  # Basic-tier log excluded
    joined_kql = "\n".join(batches)
    assert "union isfuzzy=true" in joined_kql
    assert "SrcIpAddr == TargetIOC or DstIpAddr == TargetIOC" in joined_kql
    assert "SourceIpAddress == TargetIOC" in joined_kql
    assert "IPAddress == TargetIOC" in joined_kql
    assert "RemoteIP == TargetIOC or LocalIP == TargetIOC" in joined_kql

    # CIDR sweep uses ipv4_is_in_range()
    _, cidr_type, _, cidr_batches = compile_sweep_kql_batches("198.51.100.0/24", schemas, lookback="7d")
    assert cidr_type == "cidr"
    assert "ipv4_is_in_range(SrcIpAddr, TargetIOC)" in "\n".join(cidr_batches)


@pytest.mark.asyncio
async def test_full_multi_table_sweep_for_cloudpivot_attacker_ip():
    result = await sweep_indicator(ATTACKER_IP, workspace_id=DEMO_WORKSPACE_ID, lookback="14d")
    assert result["ok"] is True
    assert result["indicator"] == ATTACKER_IP
    assert result["indicator_type"] == "ipv4"
    assert result["scanned_mb"] > 0
    assert result["duration_ms"] >= 1

    matched_by_table = {m["table_name"]: m for m in result["tables_matched"]}
    required_tables = {
        "AWSVPCFlow",
        "AWSCloudTrail",
        "SigninLogs",
        "BehaviorAnalytics",
        "ThreatIntelIndicators",
        "SecurityAlert",
    }
    assert required_tables <= set(matched_by_table.keys()), (
        f"Missing expected tables: {required_tables - set(matched_by_table.keys())}"
    )

    # AWSVPCFlow: 1,390 REJECT + 30 ACCEPT = 1,420 hits
    assert matched_by_table["AWSVPCFlow"]["hits"] == 1420
    assert "10.24.8.19" in matched_by_table["AWSVPCFlow"]["sample_peers"]
    # SigninLogs: 18 failed (50126) + 1 successful (0) = 19 hits
    assert matched_by_table["SigninLogs"]["hits"] == 19
    assert VICTIM_UPN in matched_by_table["SigninLogs"]["sample_peers"]
    # AWSCloudTrail: stolen ProdWorkerRole STS/SecretsManager/S3 calls
    assert matched_by_table["AWSCloudTrail"]["hits"] >= 15
    assert VICTIM_ROLE_ARN in matched_by_table["AWSCloudTrail"]["sample_peers"]


@pytest.mark.asyncio
async def test_sweep_upn_cidr_and_aws_arn():
    upn_res = await sweep_indicator(VICTIM_UPN, workspace_id=DEMO_WORKSPACE_ID, lookback="14d")
    upn_tables = {m["table_name"] for m in upn_res["tables_matched"]}
    assert {"SigninLogs", "AADNonInteractiveUserSignInLogs", "BehaviorAnalytics", "AzureActivity", "AzureDiagnostics"} <= upn_tables

    cidr_res = await sweep_indicator("198.51.100.0/24", workspace_id=DEMO_WORKSPACE_ID, lookback="14d")
    assert cidr_res["total_hits"] >= 1450

    arn_res = await sweep_indicator(VICTIM_ROLE_ARN, workspace_id=DEMO_WORKSPACE_ID, lookback="14d")
    arn_tables = {m["table_name"] for m in arn_res["tables_matched"]}
    assert {"AWSCloudTrail", "AWSGuardDuty"} <= arn_tables
