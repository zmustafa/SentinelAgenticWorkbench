"""Live & Demo Sentinel Workspace table schema indexer and semantic column classifier.

Populates :class:`app.models.WorkspaceTableSchema` with exact column names, Kusto scalar
types, retention/tier metadata (``Analytics``, ``Basic``, ``Auxiliary``), 14-day GB
volume, ASIM parser flags, and semantic column roles (``ip``, ``user``, ``host``,
``hash``, ``domain_url``) so ``ioc_sweeper`` and ``kql_guard`` never guess column names.
"""
from __future__ import annotations

import asyncio
import re
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import SessionLocal, engine as app_engine
from app.core.http_pool import shared_async_client
from app.demo_catalog import (
    DEMO_WORKSPACE_ID,
    build_demo_schema_records,
)
from app.models import WorkspaceTableSchema
from app.workspaces.credentials import (
    build_async_credential,
    build_azure_async_transport,
    get_workspace_arm_token,
)
from app.workspaces.registry import (
    get_workspace,
    resolve_workspace,
    update_workspace_status,
)

# Exact semantic role sets (case-insensitive) + token guards to avoid false matches
# such as "RecipientAccountId" ("ip" inside "recipient") or "SourceIPLocation".
_EXACT_IP_COLS = frozenset({
    "ipaddress",
    "srcipaddr",
    "dstipaddr",
    "dvcipaddr",
    "threatipaddr",
    "srcnatipaddr",
    "dstnatipaddr",
    "remoteip",
    "localip",
    "sourceip",
    "destinationip",
    "translatedip",
    "sourceipaddress",
    "destinationipaddress",
    "calleripaddress",
    "clientip",
    "clientip_",
    "clientip_s",
    "client_ip_s",
    "server_ip_s",
    "virtual_ip_s",
    "client_ipaddress",
    "actoripaddress",
    "actorip",
    "agentip",
    "senderipv4",
    "senderipv6",
    "fileoriginip",
    "processremotesessionip",
    "initiatingprocessremotesessionip",
    "remoteipaddress",
    "localipaddress",
    "networkip",
    "networksourceip",
    "networkdestinationip",
    "computerip",
    "hostip",
    "publicip",
    "assignedip",
    "maliciousip",
    "natipaddress",
    "forwardedforip",
})

_NON_IP_SUFFIXES = (
    "location",
    "country",
    "city",
    "region",
    "port",
    "portnumber",
    "protocol",
    "count",
    "insights",
    "isp",
    "asn",
    "latitude",
    "longitude",
    "category",
    "tags",
    "allowlistentry",
)

_EXACT_USER_COLS = frozenset({
    "userprincipalname",
    "accountupn",
    "initiatingprocessaccountupn",
    "identity",
    "userid",
    "userid_",
    "accountid",
    "accountdisplayname",
    "serviceprincipalname",
    "sessionissuerusername",
    "targetusername",
    "subjectusername",
    "actorusername",
    "useridentityusername",
    "useridentityarn",
    "sessionissuerarn",
    "caller",
    "identity_claim_upn_s",
    "accountname",
    "initiatingprocessaccountname",
    "recipientemailaddress",
    "senderfromaddress",
    "sendermailfromaddress",
    "inviteeemail",
    "email",
    "actor",
    "user",
    "initiatedby",
    "targetidentity",
    "sourceidentity",
    "initiatinguserid",
    "username",
})

_EXACT_HOST_COLS = frozenset({
    "computer",
    "devicename",
    "dvchostname",
    "hostname",
    "workstationname",
    "targetdevicename",
    "remotedevicename",
    "agentcomputername",
    "machineid",
    "nodename",
    "podname",
    "instanceid",
})

_EXACT_HASH_COLS = frozenset({
    "sha256",
    "sha1",
    "md5",
    "filehashvalue",
    "filehashsha256",
    "targetprocesssha256",
    "initiatingprocesssha256",
    "initiatingprocesssha1",
    "initiatingprocessmd5",
    "filehash",
})

_EXACT_DOMAIN_URL_COLS = frozenset({
    "url",
    "url_s",
    "targeturl",
    "remoteurl",
    "fileoriginurl",
    "fileoriginreferrerurl",
    "oauthapplicationurl",
    "site_url",
    "site_url_",
    "dnsquery",
    "queryname",
    "requesturl",
    "domainname",
    "networkdomain",
    "senderfromdomain",
    "sendermailfromdomain",
    "userdomain",
    "agentdomain",
    "fqdn",
})

_EXACT_GUID_COLS = frozenset({
    "appid",
    "applicationid",
    "serviceprincipalid",
    "accountobjectid",
    "recipientobjectid",
    "senderobjectid",
    "objectid",
    "actorid",
    "agentid",
    "deviceid",
    "correlationid",
    "subscriptionid",
})

# Core multi-domain Sentinel tables pinned ahead of volume-sorted Usage tables so high-signal
# low-byte or free (IsBillable == false) tables are never truncated on 100+ table workspaces.
PINNED_CORE_TABLES: tuple[str, ...] = (
    "SecurityIncident",
    "SecurityAlert",
    "ThreatIntelIndicators",
    "Watchlist",
    "Heartbeat",
    "OfficeActivity",
    "AzureActivity",
    "AzureDiagnostics",
    "StorageBlobLogs",
    "EmailEvents",
    "EmailUrlInfo",
    "EmailAttachmentInfo",
    "EmailPostDeliveryEvents",
    "UrlClickEvents",
    "CloudAppEvents",
    "McasShadowItReporting",
    "SigninLogs",
    "AADNonInteractiveUserSignInLogs",
    "AADServicePrincipalSignInLogs",
    "AADManagedIdentitySignInLogs",
    "AADProvisioningLogs",
    "AADRiskyUsers",
    "AADUserRiskEvents",
    "AuditLogs",
    "BehaviorAnalytics",
    "UserPeerAnalytics",
    "IdentityInfo",
    "IdentityLogonEvents",
    "IdentityQueryEvents",
    "IdentityDirectoryEvents",
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "DeviceFileEvents",
    "DeviceEvents",
    "DeviceRegistryEvents",
    "DeviceLogonEvents",
    "DeviceImageLoadEvents",
    "DeviceInfo",
    "DeviceNetworkInfo",
    "SecurityEvent",
    "Event",
    "Syslog",
    "CommonSecurityLog",
    "AZFWNetworkRule",
    "AZFWApplicationRule",
    "AZFWNatRule",
    "AZFWDnsQuery",
    "AZFWThreatIntel",
    "ASimDnsActivityLogs",
    "VMConnection",
    "AWSCloudTrail",
    "AWSGuardDuty",
    "GCPAuditLogs",
)

LIVE_SCHEMA_INDEX_MAX_TABLES = 150

ASIM_PARSERS = frozenset({
    "_Im_NetworkSession",
    "_Im_Dns",
    "_Im_Authentication",
    "_Im_WebSession",
    "_Im_ProcessEvent",
    "_Im_FileEvent",
    "_Im_AuditEvent",
})


def classify_column_role(col_name: str, col_type: str = "string") -> str | None:
    """Classify a Kusto column into ``ip``, ``user``, ``host``, ``hash``, ``domain_url``, ``guid``, or ``None``."""
    if col_type and col_type.lower() in ("int", "long", "real", "double", "bool", "boolean", "datetime"):
        return None
    low = (col_name or "").strip().lower()
    if not low:
        return None

    if low in _EXACT_IP_COLS:
        return "ip"
    if not low.endswith(_NON_IP_SUFFIXES):
        snake = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", col_name)
        snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", snake).lower()
        tokens = [t for t in re.split(r"[^a-z0-9]+", snake) if t]
        if (
            any(t in ("ip", "ipv4", "ipv6", "ipaddr", "ipaddress") for t in tokens)
            and "port" not in tokens
            and "location" not in tokens
            and "category" not in tokens
            and "tags" not in tokens
        ):
            return "ip"

    if low in _EXACT_HASH_COLS:
        return "hash"
    if low in _EXACT_DOMAIN_URL_COLS:
        return "domain_url"
    if low in _EXACT_USER_COLS:
        return "user"
    if low in _EXACT_HOST_COLS:
        return "host"
    if low in _EXACT_GUID_COLS:
        return "guid"
    return None


def role_columns_map(columns: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Group column names by semantic role for fast IOC sweeping and self-repair hints."""
    roles: dict[str, list[str]] = {
        "ip_columns": [],
        "user_columns": [],
        "host_columns": [],
        "hash_columns": [],
        "domain_url_columns": [],
        "guid_columns": [],
    }
    key_for = {
        "ip": "ip_columns",
        "user": "user_columns",
        "host": "host_columns",
        "hash": "hash_columns",
        "domain_url": "domain_url_columns",
        "guid": "guid_columns",
    }
    for col in columns or []:
        name = str(col.get("name") or "")
        role = col.get("role") or classify_column_role(name, str(col.get("type") or "string"))
        if role in key_for and name:
            roles[key_for[role]].append(name)
    return roles


def _enrich_col_item(col: dict[str, Any]) -> dict[str, Any]:
    cname = str(col.get("name") or "")
    ctype = str(col.get("type") or col.get("kusto_type") or "string")
    crole = col.get("role") if "role" in col else col.get("semantic_role")
    if crole is None and "role" not in col and "semantic_role" not in col:
        crole = classify_column_role(cname, ctype)
    return {
        "name": cname,
        "type": ctype,
        "kusto_type": ctype,
        "role": crole,
        "semantic_role": crole,
    }


def serialize_schema_row(row: WorkspaceTableSchema | dict[str, Any]) -> dict[str, Any]:
    if isinstance(row, dict):
        cols = [_enrich_col_item(c) for c in (row.get("columns_json") or [])]
        total_14d = float(row.get("total_gb_14d") or 0.0)
        last_ing = row.get("last_ingested_at")
        return {
            "workspace_id": row.get("workspace_id", ""),
            "table_name": row.get("table_name", ""),
            "plan": row.get("plan", "Analytics"),
            "retention_days": int(row.get("retention_days") or 90),
            "total_gb_14d": round(total_14d, 3),
            "daily_gb_estimate": round(total_14d / 14.0, 3),
            "last_ingested_at": last_ing.isoformat() if isinstance(last_ing, datetime) else last_ing,
            "is_asim_parser": bool(row.get("is_asim_parser", False)),
            "columns": cols,
            **role_columns_map(cols),
            "sample_dynamic_keys": dict(row.get("sample_dynamic_keys_json") or {}),
        }

    cols = [_enrich_col_item(c) for c in (row.columns_json or [])]
    total_14d = float(row.total_gb_14d or 0.0)
    return {
        "workspace_id": row.workspace_id,
        "table_name": row.table_name,
        "plan": row.plan or "Analytics",
        "retention_days": int(row.retention_days or 90),
        "total_gb_14d": round(total_14d, 3),
        "daily_gb_estimate": round(total_14d / 14.0, 3),
        "last_ingested_at": row.last_ingested_at.isoformat() if row.last_ingested_at else None,
        "is_asim_parser": bool(row.is_asim_parser),
        "columns": cols,
        **role_columns_map(cols),
        "sample_dynamic_keys": dict(row.sample_dynamic_keys_json or {}),
    }


_SCHEMA_CACHE_TTL_S = 60.0
# Keyed by (db_bind_key, workspace_id) -> (monotonic_ts, serialized_schemas)
_SCHEMA_CACHE: dict[tuple[str, str], tuple[float, list[dict[str, Any]]]] = {}


def _session_bind_key(session: AsyncSession) -> str:
    try:
        bind = session.get_bind()
        return str(getattr(bind, "url", "default"))
    except Exception:  # noqa: BLE001
        return "default"


def invalidate_schema_cache(workspace_id: str | None = None) -> None:
    """Invalidate cached workspace table schemas (all workspaces when ``None``)."""
    if workspace_id is None:
        _SCHEMA_CACHE.clear()
        return
    stale = [k for k in _SCHEMA_CACHE if k[1] == workspace_id]
    for k in stale:
        _SCHEMA_CACHE.pop(k, None)


async def _upsert_schema_records(
    workspace_id: str,
    records: list[dict[str, Any]],
    db: AsyncSession | None = None,
) -> int:
    owns_session = db is None
    session = db or SessionLocal()
    try:
        await session.execute(
            delete(WorkspaceTableSchema).where(WorkspaceTableSchema.workspace_id == workspace_id)
        )
        for rec in records:
            session.add(WorkspaceTableSchema(**rec))
        await session.commit()
        invalidate_schema_cache(workspace_id)
        return len(records)
    finally:
        if owns_session:
            await session.close()


async def _fetch_arm_tables(ws: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Fetch table plan (Analytics/Basic/Auxiliary) and retention via ARM OperationalInsights."""
    sub = str(ws.get("subscription_id") or "").strip()
    rg = str(ws.get("resource_group") or "").strip()
    ws_name = str(ws.get("workspace_name") or "").strip()
    if not (sub and rg and ws_name):
        return {}
    token, err = await get_workspace_arm_token(ws)
    if err or not token:
        return {}
    url = (
        f"https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{ws_name}/tables"
    )
    out: dict[str, dict[str, Any]] = {}
    try:
        async with shared_async_client(timeout=20.0, caller_httpx=httpx) as client:
            resp = await client.get(
                url,
                params={"api-version": "2023-09-01"},
                headers={"Authorization": f"Bearer {token}"},
            )
        if resp.status_code != 200:
            return {}
        for item in (resp.json() or {}).get("value") or []:
            tname = str(item.get("name") or "").strip()
            props = item.get("properties") or {}
            if tname:
                sch_obj = props.get("schema") if isinstance(props.get("schema"), dict) else {}
                arm_cols: list[dict[str, str]] = []
                seen_c: set[str] = set()
                for col_list_key in ("standardColumns", "columns", "customColumns"):
                    for col_def in sch_obj.get(col_list_key) or []:
                        if not isinstance(col_def, dict):
                            continue
                        cname = str(col_def.get("name") or "").strip()
                        ctype = str(col_def.get("type") or "string").strip()
                        if cname and cname.lower() not in seen_c:
                            seen_c.add(cname.lower())
                            arm_cols.append({
                                "name": cname,
                                "type": ctype,
                                "role": classify_column_role(cname, ctype),
                            })
                out[tname] = {
                    "plan": str(props.get("plan") or "Analytics"),
                    "retention_days": int(props.get("retentionInDays") or props.get("totalRetentionInDays") or 90),
                    "arm_columns": arm_cols,
                }
    except Exception:  # noqa: BLE001
        return {}
    return out


async def sync_workspace_schema(
    workspace_id: str,
    *,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Discover populated tables, plans, and column roles for a Sentinel workspace."""
    ws = get_workspace(workspace_id)
    if ws is None and workspace_id == DEMO_WORKSPACE_ID:
        ws = {"id": DEMO_WORKSPACE_ID, "is_demo": True, "auth_mode": "demo"}
    if ws is None:
        return {"ok": False, "error": f"Workspace '{workspace_id}' not found."}

    wid = ws["id"]
    if ws.get("is_demo") or ws.get("auth_mode") == "demo" or wid == DEMO_WORKSPACE_ID:
        records = build_demo_schema_records()
        for rec in records:
            rec["workspace_id"] = wid
        count = await _upsert_schema_records(wid, records, db=db)
        analytics_n = sum(1 for r in records if r["plan"] == "Analytics")
        basic_n = sum(1 for r in records if r["plan"] in ("Basic", "Auxiliary"))
        asim_n = sum(1 for r in records if r["is_asim_parser"])
        update_workspace_status(
            wid,
            "ok",
            f"Indexed {count} tables ({analytics_n} Analytics, {basic_n} Basic/Auxiliary, {asim_n} ASIM)",
            tested=False,
            schema_synced=True,
            table_count=count,
        )
        return {
            "ok": True,
            "workspace_id": wid,
            "table_count": count,
            "analytics_tables": analytics_n,
            "basic_tables": basic_n,
            "asim_parsers": asim_n,
        }

    # Live workspace discovery via ARM KQL proxy (for ARM bearer tokens) or LogsQueryClient + ARM tables
    from app.workspaces.credentials import execute_arm_workspace_kql, uses_arm_kql_proxy

    use_arm_proxy = uses_arm_kql_proxy(ws)
    customer_id = str(ws.get("customer_id") or "").strip()
    if not customer_id and not use_arm_proxy:
        return {"ok": False, "error": "Workspace has no Log Analytics customer_id (GUID)."}

    usage_kql = (
        "Usage\n"
        "| where TimeGenerated > ago(14d)\n"
        "| summarize TotalGB = round(sum(Quantity) / 1024.0, 3), LastIngested = max(TimeGenerated) by DataType\n"
        "| order by TotalGB desc"
    )
    arm_meta_task = asyncio.create_task(_fetch_arm_tables(ws))
    records_live: list[dict[str, Any]] = []
    now_dt = datetime.now(timezone.utc)

    if use_arm_proxy:
        usage_res = await execute_arm_workspace_kql(ws, usage_kql, timespan="P14D", timeout_s=60.0)
        arm_meta = await arm_meta_task
        if not usage_res.get("ok"):
            detail = f"Schema sync failed: {str(usage_res.get('error') or '')[:260]}"
            update_workspace_status(wid, "error", detail, tested=False)
            return {"ok": False, "error": detail}

        from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime

        usage_map_arm: dict[str, tuple[float, datetime | None]] = {}
        for row_d in usage_res.get("rows") or []:
            dtype = str(row_d.get("DataType") or "").strip()
            if dtype:
                gb = float(row_d.get("TotalGB") or 0.0)
                li_dt = to_utc_datetime(row_d.get("LastIngested")) or now_dt
                usage_map_arm[dtype] = (gb, li_dt)

        pinned_present_arm = [
            t for t in PINNED_CORE_TABLES if t in usage_map_arm or t in arm_meta or t in ("SecurityIncident", "SecurityAlert", "AzureActivity", "OfficeActivity", "ThreatIntelIndicators", "Watchlist", "Heartbeat")
        ]
        candidate_names_arm = list(dict.fromkeys([
            *pinned_present_arm,
            *usage_map_arm.keys(),
            *[k for k, v in arm_meta.items() if v.get("plan") in ("Basic", "Auxiliary")],
        ]))[:LIVE_SCHEMA_INDEX_MAX_TABLES]

        sem_arm = asyncio.Semaphore(12)

        async def _profile_one_arm(tname: str) -> dict[str, Any] | None:
            plan_info = arm_meta.get(tname) or {}
            plan = str(plan_info.get("plan") or "Analytics")
            ret = int(plan_info.get("retention_days") or 90)
            gb, last_dt = usage_map_arm.get(tname, (0.0, None))
            cols_list: list[dict[str, Any]] = []
            if plan == "Analytics" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tname):
                async with sem_arm:
                    sch_res = await execute_arm_workspace_kql(ws, f"{tname} | getschema", timespan="P1D", timeout_s=30.0)
                    if sch_res.get("ok"):
                        for sd in sch_res.get("rows") or []:
                            cname = str(sd.get("ColumnName") or "").strip()
                            ctype = str(sd.get("ColumnType") or sd.get("DataType") or "string")
                            if cname:
                                cols_list.append({
                                    "name": cname,
                                    "type": ctype,
                                    "role": classify_column_role(cname, ctype),
                                })
            if not cols_list and plan_info.get("arm_columns"):
                cols_list = list(plan_info["arm_columns"])
            if not cols_list and tname not in usage_map_arm and tname not in arm_meta:
                return None
            return {
                "workspace_id": wid,
                "table_name": tname,
                "plan": plan,
                "retention_days": ret,
                "total_gb_14d": gb,
                "last_ingested_at": last_dt,
                "is_asim_parser": tname in ASIM_PARSERS or tname.startswith("_Im_"),
                "columns_json": cols_list,
                "sample_dynamic_keys_json": {},
                "indexed_at": now_dt,
            }

        gathered_arm = await asyncio.gather(*(_profile_one_arm(n) for n in candidate_names_arm))
        records_live = [r for r in gathered_arm if r is not None]
        count_arm = await _upsert_schema_records(wid, records_live, db=db)
        analytics_arm = sum(1 for r in records_live if r["plan"] == "Analytics")
        basic_arm = sum(1 for r in records_live if r["plan"] in ("Basic", "Auxiliary"))
        asim_arm = sum(1 for r in records_live if r["is_asim_parser"])
        populated_arm = sum(1 for r in records_live if float(r.get("total_gb_14d") or 0) > 0)
        update_workspace_status(
            wid,
            "ok",
            f"Indexed {count_arm} tables ({populated_arm} populated)",
            tested=False,
            schema_synced=True,
            table_count=count_arm,
        )
        return {
            "ok": True,
            "workspace_id": wid,
            "table_count": count_arm,
            "tables_indexed": count_arm,
            "populated_tables": populated_arm,
            "analytics_tables": analytics_arm,
            "basic_tables": basic_arm,
            "asim_parsers": asim_arm,
        }

    cred, cred_err = build_async_credential(ws)
    if cred_err or cred is None:
        arm_meta_task.cancel()
        update_workspace_status(wid, "error", cred_err or "Credential failure", tested=False)
        return {"ok": False, "error": cred_err or "Credential failure"}

    from datetime import timedelta

    from azure.monitor.query import LogsQueryStatus
    from azure.monitor.query.aio import LogsQueryClient

    try:
        client = LogsQueryClient(cred, transport=build_azure_async_transport())
        try:
            usage_resp = await client.query_workspace(
                workspace_id=customer_id,
                query=usage_kql,
                timespan=timedelta(days=14),
                server_timeout=60,
            )
            arm_meta = await arm_meta_task
            usage_map: dict[str, tuple[float, datetime | None]] = {}
            if usage_resp.status == LogsQueryStatus.SUCCESS and usage_resp.tables:
                tbl = usage_resp.tables[0]
                col_names = [c if isinstance(c, str) else c.name for c in tbl.columns]
                for r in tbl.rows:
                    row_d = dict(zip(col_names, r, strict=False))
                    dtype = str(row_d.get("DataType") or "").strip()
                    if dtype:
                        gb = float(row_d.get("TotalGB") or 0.0)
                        li = row_d.get("LastIngested")
                        li_dt = li if isinstance(li, datetime) else now_dt
                        usage_map[dtype] = (gb, li_dt)

            pinned_present = [
                t for t in PINNED_CORE_TABLES if t in usage_map or t in arm_meta or t in ("SecurityIncident", "SecurityAlert", "AzureActivity", "OfficeActivity", "ThreatIntelIndicators", "Watchlist", "Heartbeat")
            ]
            candidate_names = list(dict.fromkeys([
                *pinned_present,
                *usage_map.keys(),
                *[k for k, v in arm_meta.items() if v.get("plan") in ("Basic", "Auxiliary")],
            ]))[:LIVE_SCHEMA_INDEX_MAX_TABLES]

            sem = asyncio.Semaphore(12)

            async def _profile_one(tname: str) -> dict[str, Any] | None:
                plan_info = arm_meta.get(tname) or {}
                plan = str(plan_info.get("plan") or "Analytics")
                ret = int(plan_info.get("retention_days") or 90)
                gb, last_dt = usage_map.get(tname, (0.0, None))
                cols_list: list[dict[str, Any]] = []
                if plan == "Analytics" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tname):
                    async with sem:
                        try:
                            sch_resp = await client.query_workspace(
                                workspace_id=customer_id,
                                query=f"{tname} | getschema",
                                timespan=timedelta(days=1),
                                server_timeout=30,
                            )
                            if sch_resp.status == LogsQueryStatus.SUCCESS and sch_resp.tables:
                                stbl = sch_resp.tables[0]
                                scols = [c if isinstance(c, str) else c.name for c in stbl.columns]
                                for sr in stbl.rows:
                                    sd = dict(zip(scols, sr, strict=False))
                                    cname = str(sd.get("ColumnName") or "").strip()
                                    ctype = str(sd.get("ColumnType") or sd.get("DataType") or "string")
                                    if cname:
                                        cols_list.append({
                                            "name": cname,
                                            "type": ctype,
                                            "role": classify_column_role(cname, ctype),
                                        })
                        except Exception:  # noqa: BLE001
                            return None
                if not cols_list and plan_info.get("arm_columns"):
                    cols_list = list(plan_info["arm_columns"])
                if not cols_list and tname not in usage_map and tname not in arm_meta:
                    return None
                return {
                    "workspace_id": wid,
                    "table_name": tname,
                    "plan": plan,
                    "retention_days": ret,
                    "total_gb_14d": gb,
                    "last_ingested_at": last_dt,
                    "is_asim_parser": tname in ASIM_PARSERS or tname.startswith("_Im_"),
                    "columns_json": cols_list,
                    "sample_dynamic_keys_json": {},
                    "indexed_at": now_dt,
                }

            gathered = await asyncio.gather(*(_profile_one(n) for n in candidate_names))
            records_live = [r for r in gathered if r is not None]
        finally:
            await client.close()
    except Exception as exc:  # noqa: BLE001
        detail = f"Schema sync failed: {str(exc)[:260]}"
        update_workspace_status(wid, "error", detail, tested=False)
        return {"ok": False, "error": detail}
    finally:
        try:
            await cred.close()
        except Exception:  # noqa: BLE001
            pass

    count = await _upsert_schema_records(wid, records_live, db=db)
    update_workspace_status(
        wid,
        "ok",
        f"Indexed {count} tables",
        tested=False,
        schema_synced=True,
        table_count=count,
    )
    return {
        "ok": True,
        "workspace_id": wid,
        "table_count": count,
        "analytics_tables": sum(1 for r in records_live if r["plan"] == "Analytics"),
        "basic_tables": sum(1 for r in records_live if r["plan"] in ("Basic", "Auxiliary")),
        "asim_parsers": sum(1 for r in records_live if r["is_asim_parser"]),
    }


_LIVE_SCHEMA_HYDRATE_TASKS: dict[str, asyncio.Task[dict[str, Any]]] = {}
_LIVE_SCHEMA_LAST_ATTEMPT: dict[str, float] = {}


async def get_workspace_schemas(
    workspace_id: str | None = None,
    *,
    db: AsyncSession | None = None,
) -> list[dict[str, Any]]:
    """Return serialized table schemas for ``workspace_id`` (60s cached; auto-hydrates demo & live)."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    owns_session = db is None
    session = db or SessionLocal()
    try:
        cache_key = (_session_bind_key(session), wid)
        now_mono = time.monotonic()
        cached = _SCHEMA_CACHE.get(cache_key)
        if cached is not None and (now_mono - cached[0]) < _SCHEMA_CACHE_TTL_S:
            return cached[1]

        rows = list(
            (
                await session.execute(
                    select(WorkspaceTableSchema)
                    .where(WorkspaceTableSchema.workspace_id == wid)
                    .order_by(WorkspaceTableSchema.total_gb_14d.desc(), WorkspaceTableSchema.table_name.asc())
                )
            )
            .scalars()
            .all()
        )
        if not rows and (wid == DEMO_WORKSPACE_ID or (ws and ws.get("is_demo"))):
            demo_recs = build_demo_schema_records()
            for r in demo_recs:
                r["workspace_id"] = wid
            await _upsert_schema_records(wid, demo_recs, db=session)
            serialized = [serialize_schema_row(r) for r in demo_recs]
            _SCHEMA_CACHE[cache_key] = (now_mono, serialized)
            return serialized

        # Auto-hydrate live workspace schema if empty (e.g. after Fresh Start) on the production DB engine
        if (
            not rows
            and ws is not None
            and not ws.get("is_demo")
            and getattr(session, "bind", None) is app_engine
        ):
            last_try = _LIVE_SCHEMA_LAST_ATTEMPT.get(wid, 0.0)
            running_task = _LIVE_SCHEMA_HYDRATE_TASKS.get(wid)
            if running_task is not None and not running_task.done():
                await asyncio.shield(running_task)
            elif (now_mono - last_try) >= 15.0:
                _LIVE_SCHEMA_LAST_ATTEMPT[wid] = now_mono
                task = asyncio.create_task(sync_workspace_schema(wid, db=None))
                _LIVE_SCHEMA_HYDRATE_TASKS[wid] = task
                try:
                    await asyncio.shield(task)
                finally:
                    if _LIVE_SCHEMA_HYDRATE_TASKS.get(wid) is task:
                        _LIVE_SCHEMA_HYDRATE_TASKS.pop(wid, None)
            rows = list(
                (
                    await session.execute(
                        select(WorkspaceTableSchema)
                        .where(WorkspaceTableSchema.workspace_id == wid)
                        .order_by(WorkspaceTableSchema.total_gb_14d.desc(), WorkspaceTableSchema.table_name.asc())
                    )
                )
                .scalars()
                .all()
            )

        serialized = [serialize_schema_row(r) for r in rows]
        if serialized:
            _SCHEMA_CACHE[cache_key] = (time.monotonic(), serialized)
        return serialized
    finally:
        if owns_session:
            await session.close()


async def search_workspace_tables(
    workspace_id: str | None = None,
    query: str = "",
    *,
    only_populated: bool = True,
    db: AsyncSession | None = None,
) -> list[dict[str, Any]]:
    """Keyword + semantic role search over the cached workspace schema index."""
    schemas = await get_workspace_schemas(workspace_id, db=db)
    if only_populated:
        schemas = [
            s
            for s in schemas
            if s["total_gb_14d"] > 0
            or s["is_asim_parser"]
            or s["table_name"] in ("SecurityIncident", "SecurityAlert", "Watchlist", "ThreatIntelIndicators", "Heartbeat", "Usage")
        ]

    q = (query or "").strip().lower()
    if not q:
        return schemas

    tokens = [t for t in re.split(r"[^a-z0-9_]+", q) if t]
    scored: list[tuple[int, dict[str, Any]]] = []
    for item in schemas:
        tname_low = item["table_name"].lower()
        col_names_low = [str(c.get("name") or "").lower() for c in item["columns"]]
        roles_present = [
            r_key
            for r_key in ("ip_columns", "user_columns", "host_columns", "hash_columns", "domain_url_columns")
            if item.get(r_key)
        ]
        haystack = " ".join([tname_low, *col_names_low, *roles_present, item["plan"].lower()])
        score = 0
        if q == tname_low:
            score += 100
        elif q in tname_low:
            score += 50
        for tok in tokens:
            if tok in tname_low:
                score += 25
            elif any(tok in cn for cn in col_names_low):
                score += 12
            elif tok in haystack:
                score += 6
            if tok in ("asim", "normalized") and item["is_asim_parser"]:
                score += 30
            if tok in ("entra", "aad", "login", "signin", "auth") and any(
                k in tname_low for k in ("signin", "audit", "behavior", "_im_authentication")
            ):
                score += 20
            if tok in ("aws", "ec2", "s3", "iam", "vpc", "cloudtrail") and tname_low.startswith("aws"):
                score += 25
            if tok in ("edr", "endpoint", "process", "cmd", "commandline") and (
                tname_low.startswith("device") or tname_low == "_im_processevent"
            ):
                score += 20
            if tok in ("firewall", "network", "flow", "dns") and any(
                k in tname_low for k in ("vpc", "network", "commonsecurity", "proxy", "_im_network")
            ):
                score += 20
        if score > 0:
            scored.append((score, item))

    scored.sort(key=lambda pair: (-pair[0], -pair[1]["total_gb_14d"], pair[1]["table_name"]))
    return [item for _, item in scored]
