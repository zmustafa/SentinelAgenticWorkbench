"""Schema-driven multi-table IOC Sweeper (`sweep_indicator`).

Classifies indicators (``ipv4``, ``cidr``, ``ipv6``, ``upn``, ``sha256``, ``sha1``,
``md5``, ``domain``, ``url``, ``cloud_id``) and compiles batched, schema-exact
``union isfuzzy=true`` KQL queries across populated ``Analytics``-tier Sentinel tables
(skipping ``Basic`` / ``Auxiliary`` paid-scan logs).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import SessionLocal
from app.demo_catalog import DEMO_WORKSPACE_ID
from app.sentinel_mcp.demo_kql_emulator import parse_timespan
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.registry import resolve_workspace

MAX_TABLES_PER_BATCH = 15

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_UPN_RE = re.compile(r"^[^@\s]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_CLOUD_ID_RE = re.compile(
    r"^(?:arn:aws:[A-Za-z0-9_-]*:[A-Za-z0-9_-]*:\d*:[^\s]+"
    r"|(?:i|eni|vpc|subnet|sg|vol|ami|snap)-[0-9a-fA-F]{6,17}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{12,24}"
    r"|/subscriptions/[0-9a-fA-F-]{36}/[^\s]+"
    r"|projects/[A-Za-z0-9_.-]+/[^\s]+)$",
    re.IGNORECASE,
)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
_ACCOUNT_PREFIX_RE = re.compile(
    r"^(?:(?:[A-Za-z0-9._-]+\\)[A-Za-z0-9._$-]{1,64}"
    r"|(?:svc|sa|adm|admin|usr|user|spn|bot|sync|ext|contractor)[-_][A-Za-z0-9._$-]{1,64})$",
    re.IGNORECASE,
)
_HOST_PREFIXES: tuple[str, ...] = (
    "vm", "srv", "svr", "wks", "ws", "fw", "dc", "db", "sql", "app", "web", "api",
    "prod", "dev", "stg", "stage", "qa", "uat", "nonprod", "corp", "bastion", "jump",
    "k8s", "aks", "eks", "gke", "ec2", "node", "host", "desktop", "laptop", "macbook",
    "win", "lnx", "linux", "ubuntu", "rhel", "centos", "cisco", "palo", "pan", "squid", "ama",
)
_HOST_SUFFIX_TOKENS: frozenset[str] = frozenset({
    "vm", "srv", "host", "fw", "db", "dc", "node", "worker", "eu", "us", "ap",
})
_HOST_ROLE_WORDS: tuple[str, ...] = ("server", "jump", "bastion", "workstation", "laptop", "macbook")


def _is_hostname_like(val: str) -> bool:
    """Linear O(n) hostname pattern classifier without regex backtracking."""
    if not val or len(val) > 253:
        return False
    if not all(ch.isalnum() or ch in "-_" for ch in val):
        return False
    low = val.lower()
    if "-" in low:
        first, _, rest = low.partition("-")
        if rest and any(first.startswith(p) for p in _HOST_PREFIXES):
            return True
        segs = [s for s in low.split("-") if s]
        if len(segs) >= 2 and low[0].isalpha() and (
            segs[-1] in _HOST_SUFFIX_TOKENS or (segs[-1].isdigit() and 1 <= len(segs[-1]) <= 4)
        ):
            return True
    if ("-" in low or "_" in low) and any(w in low for w in _HOST_ROLE_WORDS):
        return True
    for w in _HOST_ROLE_WORDS:
        if low.startswith(w) and len(low) > len(w) and (low[len(w)] in "-_" or low[len(w)].isdigit()):
            return True
    if 5 <= len(low) <= 34 and low[0].isalpha() and all(ch.isalnum() or ch == "-" for ch in low):
        trimmed = low[:-1] if low[-1] in "pstds" else low
        idx = len(trimmed)
        while idx > 0 and trimmed[idx - 1].isdigit():
            idx -= 1
        digits_len = len(trimmed) - idx
        if 1 <= digits_len <= 4 and idx >= 4:
            return True
    return False
_AZURE_RES_SLUG_RE = re.compile(
    r"^(?:kv|rg|nsg|vnet|snet|st|acr|law|pip|nic|lb|agw)-[A-Za-z0-9_-]+$",
    re.IGNORECASE,
)
_SHORT_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{1,63}$")

_ALWAYS_SWEEP_LOW_GB_TABLES = frozenset({
    "SecurityAlert",
    "ThreatIntelIndicators",
    "OfficeActivity",
    "AzureActivity",
    "AADRiskyUsers",
    "AADUserRiskEvents",
    "UrlClickEvents",
    "EmailPostDeliveryEvents",
    "AZFWApplicationRule",
    "AZFWThreatIntel",
    "SentinelOneThreats_CL",
    "ZeroFoxAlertsV2_CL",
    "GitHubAuditLogsV2_CL",
})
_SKIP_SWEEP_TABLES = frozenset({
    "Usage",
    "Heartbeat",
    "Watchlist",
    "SecurityIncident",
    "_Im_NetworkSession",
    "_Im_Authentication",
    "_Im_ProcessEvent",
    "_Im_Dns",
    "_Im_WebSession",
    "_Im_FileEvent",
    "_Im_AuditEvent",
})


def _coerce_kusto_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(x) for x in val if x not in (None, "")]
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("[") and s.endswith("]"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(x) for x in parsed if x not in (None, "")]
            except ValueError:
                pass
        return [s] if s else []
    return []


def refang_indicator(raw: str) -> str:
    out = (raw or "").strip()
    out = re.sub(r"(?i)\bhxxps\[:\]//", "https://", out)
    out = re.sub(r"(?i)\bhxxps://", "https://", out)
    out = re.sub(r"(?i)\bhxxp\[:\]//", "http://", out)
    out = re.sub(r"(?i)\bhxxp://", "http://", out)
    out = out.replace("[:]", ":").replace("[.]", ".").replace("(.)", ".").replace("[@]", "@")
    return out.strip()


def classify_indicator(indicator: str) -> tuple[str, str]:
    """Return ``(normalized_indicator, indicator_type)``."""
    val = refang_indicator(indicator)
    if not val:
        raise ValueError("Indicator must not be empty.")

    low = val.lower()
    if low.startswith(("http://", "https://")):
        return val, "url"

    if "/" in val and not val.startswith("/subscriptions/"):
        try:
            net = ipaddress.ip_network(val, strict=False)
            return str(net), "cidr"
        except ValueError:
            pass

    try:
        ip_obj = ipaddress.ip_address(val)
        return str(ip_obj), ("ipv4" if ip_obj.version == 4 else "ipv6")
    except ValueError:
        pass

    if len(val) == 64 and _HEX_RE.fullmatch(val):
        return low, "sha256"
    if len(val) == 40 and _HEX_RE.fullmatch(val):
        return low, "sha1"
    if len(val) == 32 and _HEX_RE.fullmatch(val):
        return low, "md5"

    if _GUID_RE.fullmatch(val):
        return low, "guid"

    if _UPN_RE.fullmatch(val):
        return val, "upn"

    if _CLOUD_ID_RE.fullmatch(val):
        return val, "cloud_id"

    if _DOMAIN_RE.fullmatch(val):
        return low, "domain"

    if _AZURE_RES_SLUG_RE.fullmatch(val):
        return val, "cloud_id"

    if _ACCOUNT_PREFIX_RE.fullmatch(val):
        return val, "account"

    if _is_hostname_like(val):
        return val, "hostname"

    if _SHORT_USERNAME_RE.fullmatch(val) and "." not in val:
        return val, "account"

    return val, "cloud_id"


def _kql_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _normalize_lookback(lookback: str) -> tuple[str, str]:
    """Return ``(kql_timespan_literal, iso_timespan)``."""
    td = parse_timespan(lookback or "7d")
    if td is None or td.total_seconds() <= 0:
        return "7d", "P7D"
    total_sec = int(td.total_seconds())
    if total_sec % 86400 == 0:
        days = max(1, min(90, total_sec // 86400))
        return f"{days}d", f"P{days}D"
    hours = max(1, min(90 * 24, total_sec // 3600))
    return f"{hours}h", f"PT{hours}H"


def _pick_peer_and_context_exprs(
    schema: dict[str, Any],
    matched_cols: list[str],
    target_var: str = "TargetIOC",
) -> tuple[str, str]:
    """Pick informative peer & context columns per table for sample triage context."""
    col_names = [str(c.get("name") or "") for c in (schema.get("columns") or [])]
    col_set = set(col_names)
    tname = str(schema.get("table_name") or "")

    # Peer expression
    if "SrcIpAddr" in col_set and "DstIpAddr" in col_set and "SrcIpAddr" in matched_cols:
        peer_expr = f"iff(SrcIpAddr == {target_var}, DstIpAddr, SrcIpAddr)"
    elif "RemoteIP" in col_set and "LocalIP" in col_set and "RemoteIP" in matched_cols:
        peer_expr = "DeviceName" if "DeviceName" in col_set else f"iff(RemoteIP == {target_var}, LocalIP, RemoteIP)"
    else:
        preferred_peers = (
            "UserPrincipalName",
            "UserIdentityArn",
            "Caller",
            "identity_claim_upn_s",
            "DeviceName",
            "Computer",
            "CompromisedEntity",
            "IPAddress",
            "SourceIpAddress",
            "SrcIpAddr",
            "ThreatType",
        )
        peer_col = next((c for c in preferred_peers if c in col_set and c not in matched_cols), "")
        if not peer_col:
            peer_col = next((c for c in col_names if c != "TimeGenerated" and c not in matched_cols), "")
        peer_expr = f"tostring({peer_col})" if peer_col else '""'

    # Context expression (ports, event names, result codes, operations, alerts)
    preferred_ctx = (
        "DstPortNumber",
        "EventName",
        "OperationName",
        "OperationNameValue",
        "AlertName",
        "ResultType",
        "ActivityType",
        "Action",
        "RemotePort",
        "DestinationPort",
        "FileName",
        "Description",
    )
    if tname == "AWSVPCFlow" and "Action" in col_set and "DstPortNumber" in col_set:
        ctx_expr = 'strcat(Action, ":", tostring(DstPortNumber))'
    else:
        ctx_col = next((c for c in preferred_ctx if c in col_set), "")
        ctx_expr = f"tostring({ctx_col})" if ctx_col else '""'

    return peer_expr, ctx_expr


def _build_table_filter(
    schema: dict[str, Any],
    ioc_type: str,
    target_var: str = "TargetIOC",
) -> tuple[str, list[str]]:
    """Build ``(where_clause, matched_columns)`` for one ``Analytics`` table schema."""
    tname = str(schema.get("table_name") or "")
    col_names = {str(c.get("name") or "") for c in (schema.get("columns") or [])}

    # Special handling for ThreatIntelIndicators & SecurityAlert so multi-table sweeps catch them
    if tname == "ThreatIntelIndicators":
        clauses: list[str] = []
        used: list[str] = []
        if "ObservableValue" in col_names:
            if ioc_type == "cidr":
                if "NetworkIP" in col_names:
                    clauses.append(f"ipv4_is_in_range(NetworkIP, {target_var})")
                    used.append("NetworkIP")
            else:
                clauses.append(f"ObservableValue =~ {target_var}")
                used.append("ObservableValue")
        if ioc_type in ("ipv4", "ipv6") and "NetworkIP" in col_names:
            clauses.append(f"NetworkIP == {target_var}")
            used.append("NetworkIP")
        if clauses:
            prefix = "IsActive == true and (" + " or ".join(clauses) + ")" if "IsActive" in col_names else " or ".join(clauses)
            return prefix, used
        return "", []

    if tname == "SecurityAlert":
        sa_clauses: list[str] = []
        sa_used: list[str] = []
        if "Entities" in col_names and ioc_type != "cidr":
            sa_clauses.append(f"Entities has {target_var}")
            sa_used.append("Entities")
        if "CompromisedEntity" in col_names and ioc_type != "cidr":
            sa_clauses.append(f"CompromisedEntity =~ {target_var}")
            sa_used.append("CompromisedEntity")
        if "ExtendedProperties" in col_names and ioc_type != "cidr":
            sa_clauses.append(f"ExtendedProperties has {target_var}")
            sa_used.append("ExtendedProperties")
        return (" or ".join(sa_clauses), sa_used) if sa_clauses else ("", [])

    if ioc_type in ("ipv4", "ipv6"):
        cols = list(schema.get("ip_columns") or [])
        if not cols:
            return "", []
        ip_clauses: list[str] = []
        for c in cols:
            ip_clauses.append(f"{c} == {target_var}")
            if tname == "OfficeActivity" and c in ("ClientIP", "ClientIP_"):
                ip_clauses.append(f'{c} startswith strcat({target_var}, ":")')
        return " or ".join(ip_clauses), cols

    if ioc_type == "cidr":
        cols = list(schema.get("ip_columns") or [])
        return (" or ".join(f"ipv4_is_in_range({c}, {target_var})" for c in cols), cols) if cols else ("", [])

    if ioc_type == "upn":
        cols = list(schema.get("user_columns") or [])
        clauses_u = [f"{c} =~ {target_var}" for c in cols]
        if tname == "AuditLogs":
            for dyn_col in ("InitiatedBy", "TargetResources"):
                if dyn_col in col_names:
                    clauses_u.append(f"{dyn_col} has {target_var}")
                    cols.append(dyn_col)
        if tname == "CloudAppEvents" and "RawEventData" in col_names:
            clauses_u.append(f"RawEventData has {target_var}")
            cols.append("RawEventData")
        return (" or ".join(clauses_u), cols) if clauses_u else ("", [])

    if ioc_type == "guid":
        g_cols = list(dict.fromkeys([
            *(schema.get("guid_columns") or []),
            *(c for c in (schema.get("user_columns") or []) if c in ("Caller", "Identity", "AccountId", "UserId")),
        ]))
        clauses_g = [f"{c} =~ {target_var}" for c in g_cols]
        for dyn_col in ("TargetResources", "InitiatedBy", "ServicePrincipal", "Entities", "RawEventData"):
            if dyn_col in col_names and dyn_col not in g_cols:
                clauses_g.append(f"{dyn_col} has {target_var}")
                g_cols.append(dyn_col)
        return (" or ".join(clauses_g), g_cols) if clauses_g else ("", [])

    if ioc_type == "account":
        cols = list(schema.get("user_columns") or [])
        h_cols = list(schema.get("host_columns") or [])
        clauses_acc: list[str] = []
        used_acc = list(cols)
        for c in cols:
            clauses_acc.append(f"{c} =~ {target_var}")
            if "upn" in c.lower() or "principal" in c.lower() or c in ("Caller", "UserPrincipalName", "UserId"):
                clauses_acc.append(f'{c} startswith strcat({target_var}, "@")')
        # Also match host columns for single-token identifiers so short corporate hostnames
        # without hyphens/dots (e.g. Linux/AEM/AS400 short names) are never missed.
        for hc in h_cols:
            if hc not in used_acc:
                used_acc.append(hc)
            clauses_acc.append(f"{hc} =~ {target_var}")
            clauses_acc.append(f'{hc} startswith strcat({target_var}, ".")')
        return (" or ".join(clauses_acc), used_acc) if clauses_acc else ("", [])

    if ioc_type == "hostname":
        cols = list(schema.get("host_columns") or [])
        for extra_col in ("Resource", "ResourceId", "_ResourceId"):
            if extra_col in col_names and extra_col not in cols:
                cols.append(extra_col)
        if not cols:
            return "", []
        clauses_h: list[str] = []
        for c in cols:
            if c in ("ResourceId", "_ResourceId"):
                clauses_h.append(f"{c} has {target_var}")
            else:
                clauses_h.append(f"{c} =~ {target_var}")
                clauses_h.append(f'{c} startswith strcat({target_var}, ".")')
        return " or ".join(clauses_h), cols

    if ioc_type in ("sha256", "sha1", "md5"):
        cols = list(schema.get("hash_columns") or [])
        return (" or ".join(f"{c} =~ {target_var}" for c in cols), cols) if cols else ("", [])

    if ioc_type in ("domain", "url"):
        cols = list(schema.get("domain_url_columns") or [])
        parts: list[str] = []
        for c in cols:
            parts.append(f"{c} has {target_var}" if ioc_type == "domain" else f"{c} contains {target_var}")
        if "ProcessCommandLine" in col_names:
            parts.append(f"ProcessCommandLine contains {target_var}")
            cols.append("ProcessCommandLine")
        return (" or ".join(parts), cols) if parts else ("", [])

    if ioc_type == "cloud_id":
        cloud_cols = [
            c
            for c in (
                "InstanceId",
                "InterfaceId",
                "VpcId",
                "UserIdentityArn",
                "SessionIssuerArn",
                "UserIdentityAccessKeyId",
                "_ResourceId",
                "ResourceId",
                "AzureResourceId",
                "Resource",
                "ServicePrincipalId",
                "AppId",
                "DeviceName",
                "Computer",
            )
            if c in col_names
        ]
        parts_c = [f"{c} =~ {target_var}" for c in cloud_cols]
        for has_col in ("RequestParameters", "TargetResources", "Entities"):
            if has_col in col_names:
                parts_c.append(f"{has_col} has {target_var}")
                cloud_cols.append(has_col)
        return (" or ".join(parts_c), cloud_cols) if parts_c else ("", [])

    return "", []


def compile_sweep_kql_batches(
    indicator: str,
    schemas: list[dict[str, Any]],
    *,
    lookback: str = "7d",
    batch_size: int = MAX_TABLES_PER_BATCH,
) -> tuple[str, str, list[str], list[str]]:
    """Compile batched ``union isfuzzy=true`` KQL queries for ``indicator``.

    Returns ``(clean_indicator, indicator_type, candidate_table_names, kql_batches)``.
    """
    clean_ioc, ioc_type = classify_indicator(indicator)
    kql_lb, _ = _normalize_lookback(lookback)
    has_volume_info = any(float(s.get("total_gb_14d") or 0.0) > 0.0 for s in schemas)

    legs: list[tuple[str, str]] = []
    for sch in schemas:
        tname = str(sch.get("table_name") or "")
        if not tname or tname in _SKIP_SWEEP_TABLES:
            continue
        # Never sweep Basic or Auxiliary tables automatically (prevents surprise scan bills)
        if str(sch.get("plan") or "Analytics") != "Analytics":
            continue
        # Skip empty 0-GB tables when workspace volume metadata is present
        if (
            has_volume_info
            and float(sch.get("total_gb_14d") or 0.0) <= 0.0
            and tname not in _ALWAYS_SWEEP_LOW_GB_TABLES
        ):
            continue
        where_expr, matched_cols = _build_table_filter(sch, ioc_type, "TargetIOC")
        if not where_expr:
            continue
        peer_expr, ctx_expr = _pick_peer_and_context_exprs(sch, matched_cols, "TargetIOC")
        has_tg = any(c.get("name") == "TimeGenerated" for c in (sch.get("columns") or []))
        time_line = (
            "    | where TimeGenerated > ago(Lookback)\n"
            if (has_tg and tname != "ThreatIntelIndicators")
            else ""
        )
        first_last = (
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated)"
            if has_tg
            else 'FirstSeen="", LastSeen=""'
        )
        leg = (
            "(\n"
            f"    {tname}\n"
            f"{time_line}"
            f"    | where {where_expr}\n"
            f"    | summarize Hits=count(), {first_last},\n"
            f"                SamplePeers=make_set({peer_expr}, 5),\n"
            f"                SampleContext=make_set({ctx_expr}, 5)\n"
            f'      by TableName="{tname}"\n'
            ")"
        )
        legs.append((tname, leg))

    # Isolate ultra-large tables (>=200 GB / 14d, e.g. multi-TB CommonSecurityLog) into
    # dedicated single-table batches so parallel workers never stall lightweight tables.
    vol_by_table = {
        str(s.get("table_name") or ""): float(s.get("total_gb_14d") or 0.0)
        for s in schemas
    }
    heavy_legs = [(t, lg) for t, lg in legs if vol_by_table.get(t, 0.0) >= 200.0]
    normal_legs = [(t, lg) for t, lg in legs if vol_by_table.get(t, 0.0) < 200.0]

    batches: list[str] = []
    step = max(1, min(batch_size, MAX_TABLES_PER_BATCH))
    for i in range(0, len(normal_legs), step):
        chunk = normal_legs[i : i + step]
        joined_legs = ",\n".join(leg_sql for _, leg_sql in chunk)
        batch_kql = (
            f"let TargetIOC = {_kql_quote(clean_ioc)};\n"
            f"let Lookback = {kql_lb};\n"
            "union isfuzzy=true\n"
            f"{joined_legs}\n"
            "| where Hits > 0\n"
            "| order by Hits desc"
        )
        batches.append(batch_kql)
    for _, heavy_sql in heavy_legs:
        batches.append(
            f"let TargetIOC = {_kql_quote(clean_ioc)};\n"
            f"let Lookback = {kql_lb};\n"
            "union isfuzzy=true\n"
            f"{heavy_sql}\n"
            "| where Hits > 0\n"
            "| order by Hits desc"
        )

    return clean_ioc, ioc_type, [t for t, _ in legs], batches


async def sweep_indicator(
    indicator: str,
    *,
    workspace_id: str | None = None,
    lookback: str = "7d",
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Execute a fast schema-exact multi-table IOC sweep across populated Analytics tables."""
    started = time.perf_counter()
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    _, iso_timespan = _normalize_lookback(lookback)

    schemas = await get_workspace_schemas(wid, db=db)
    clean_ioc, ioc_type, candidate_tables, batches = compile_sweep_kql_batches(
        indicator,
        schemas,
        lookback=lookback,
    )

    tables_matched: list[dict[str, Any]] = []
    total_scanned_bytes = 0
    errors: list[str] = []

    if len(batches) <= 1:
        batch_results = [
            await execute_guarded_kql(
                b_kql,
                workspace_id=wid,
                timespan=iso_timespan,
                max_rows=100,
                allow_paid_scan=False,
                purpose=f"IOC sweep for {clean_ioc}",
                db=db,
            )
            for b_kql in batches
        ]
    else:
        sem = asyncio.Semaphore(3)
        use_isolated = db is not None

        async def _run_batch(b_kql: str) -> dict[str, Any]:
            async with sem:
                if use_isolated:
                    async with SessionLocal() as sub_db:
                        return await execute_guarded_kql(
                            b_kql,
                            workspace_id=wid,
                            timespan=iso_timespan,
                            max_rows=100,
                            allow_paid_scan=False,
                            purpose=f"IOC sweep for {clean_ioc}",
                            db=sub_db,
                        )
                return await execute_guarded_kql(
                    b_kql,
                    workspace_id=wid,
                    timespan=iso_timespan,
                    max_rows=100,
                    allow_paid_scan=False,
                    purpose=f"IOC sweep for {clean_ioc}",
                    db=None,
                )

        batch_results = list(await asyncio.gather(*(_run_batch(b) for b in batches)))

    for res in batch_results:
        if not res.get("ok"):
            errors.append(str(res.get("error") or "Batch sweep failed"))
            continue
        total_scanned_bytes += int(res.get("scanned_bytes") or 0)
        for row in res.get("rows") or []:
            hits = int(row.get("Hits") or 0)
            if hits <= 0:
                continue
            tname_row = str(row.get("TableName") or "")
            entry_row: dict[str, Any] = {
                "table_name": tname_row,
                "hits": hits,
                "first_seen": row.get("FirstSeen"),
                "last_seen": row.get("LastSeen"),
                "sample_peers": _coerce_kusto_list(row.get("SamplePeers")),
                "sample_context": _coerce_kusto_list(row.get("SampleContext")),
            }
            if hits >= 100_000:
                entry_row["volume_tier"] = "shared_egress_or_high_volume"
            tables_matched.append(entry_row)

    tables_matched.sort(key=lambda item: (-item["hits"], item["table_name"]))
    total_hits = sum(item["hits"] for item in tables_matched)
    duration_ms = max(1, int((time.perf_counter() - started) * 1000))
    scanned_mb = round(total_scanned_bytes / (1024.0 * 1024.0), 4)

    high_volume_tables = [m["table_name"] for m in tables_matched if m["hits"] >= 100_000]
    extra_flags: dict[str, Any] = {}
    if high_volume_tables or total_hits >= 250_000:
        extra_flags["shared_infrastructure_likely"] = True
        extra_flags["high_fanout_warning"] = (
            f"High-volume activity detected ({total_hits:,} hits; heavy tables: {', '.join(high_volume_tables) or 'multiple'}). "
            "This indicator is likely a shared corporate NAT gateway, proxy, load balancer, or scanner rather than a dedicated C2 IP. "
            "Verify via sentinel_check_watchlists / sentinel_resolve_asset before proposing a block, and always scope follow-up KQL "
            "with narrow TimeGenerated + principal/port filters."
        )

    return {
        "ok": not errors or bool(tables_matched),
        "workspace_id": wid,
        "indicator": clean_ioc,
        "indicator_type": ioc_type,
        "lookback": lookback,
        "tables_scanned": len(candidate_tables),
        "total_hits": total_hits,
        "tables_matched": tables_matched,
        "scanned_bytes": total_scanned_bytes,
        "scanned_mb": scanned_mb,
        "duration_ms": duration_ms,
        "generated_kql": "\n\n".join(batches),
        **extra_flags,
        **({"errors": errors} if errors else {}),
    }
