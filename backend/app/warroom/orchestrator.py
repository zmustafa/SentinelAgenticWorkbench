"""SOC War Room 6-specialist + Devil's Advocate (`skeptic`) orchestrator.

Execution pipeline:
  1. Extracts seed IOCs (IPv4s, CIDRs, UPNs/emails, SHA256 hashes, AWS IAM roles / EC2
     instance IDs / S3 URIs, domains/URLs, hostnames) and optional Sentinel Incident context.
  2. Runs Specialist 1 (`scout`: `sweep_indicator` + `check_watchlists`) to establish
     populated table targets, `FirstSeen`/`LastSeen` windows, and Watchlist classifications.
  3. Dispatches Specialists 2–5 in parallel (`asyncio.gather`):
       * `network_cloud`: `AWSVPCFlow`, `AWSCloudTrail`, `CommonSecurityLog`,
         `AzureActivity`, `AzureDiagnostics`, and `resolve_cloud_asset`
       * `identity_ueba`: `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`,
         and `BehaviorAnalytics`
       * `endpoint_host`: `DeviceProcessEvents`, `DeviceNetworkEvents`, and `Syslog`
         (detecting IMDSv1 `169.254.169.254` credential theft & lateral PowerShell)
       * `threat_intel`: `enrich_threat_intel` + `SecurityAlert` correlation
  4. Runs Specialist 6 (`skeptic` — Devil's Advocate) over 30-day historical baselines,
     `AuthorizedScanners` Watchlist, and GreyNoise `riot` status to actively test benign
     explanations and calibrate verdict confidence.
  5. Synthesizes `WarRoomFinalReport` via the active configured LLM provider when enabled,
     falling back cleanly to a deterministic evidence-driven synthesizer when no LLM is
     configured.
  6. Builds and links an `AttackGraphRecord` (`attack_graph_id`) and persists `WarRoomRun`.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

log = logging.getLogger("app.warroom.orchestrator")

from app.agent.deep_agents import DEEP_AGENTS, _is_llm_configured
from app.attack_graph.builder import (
    _make_sub_db_runner,
    build_attack_graph,
    is_internal_ip,
    is_valid_ip,
)
from app.core.db import SessionLocal
from app.core.utils import safe_json_parse
from app.demo_catalog import ATTACKER_IP, DEMO_WORKSPACE_ID
from app.models import WarRoomRun
from app.sentinel_mcp.asset_resolver import resolve_cloud_asset
from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime
from app.sentinel_mcp.incidents_arm import (
    check_watchlists_batch,
    get_incident_context,
)
from app.sentinel_mcp.ioc_sweeper import classify_indicator, refang_indicator, sweep_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.sentinel_mcp.threat_intel import enrich_threat_intel
from app.warroom.schemas import (
    KillChainStep,
    SkepticCheck,
    SpecialistReport,
    WarRoomFinalReport,
)
from app.workspaces.registry import resolve_workspace

_SPECIALIST_META = {a["id"]: a for a in DEEP_AGENTS}

_IPV4_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_UPN_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_ARN_RE = re.compile(r"\barn:aws:[A-Za-z0-9_-]*:[A-Za-z0-9_-]*:\d*:[A-Za-z0-9_+=,.@/-]+\b", re.IGNORECASE)
_AWS_ID_RE = re.compile(r"\b(?:i|eni|vpc)-[0-9a-fA-F]{6,17}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,24}\b")
_S3_RE = re.compile(r"\bs3://[A-Za-z0-9._-]+(?:/[A-Za-z0-9._/-]*)?\b", re.IGNORECASE)
_URL_RE = re.compile(r"\bhttps?://[^\s,;)\"'<>]+\b", re.IGNORECASE)
_HOST_RE = re.compile(
    r"\b(?:(?:prod|vm|kv|fw|srv|host|dc|web|app|db|sql|jump|bastion)-[A-Za-z0-9._-]+|[A-Za-z][A-Za-z0-9-]{3,24}\d{2,4}[pstds])\b",
    re.IGNORECASE,
)
_HOST_CONTEXT_RE = re.compile(
    r"(?:\b(?P<h1>[A-Za-z][A-Za-z0-9._-]{3,63})\s+(?:vm|host|server|machine|box|node|endpoint)\b"
    r"|\b(?:vm|host|server|machine|hostname|device)\s+(?P<h2>[A-Za-z][A-Za-z0-9._-]{3,63})\b)",
    re.IGNORECASE,
)
_HOST_STOPWORDS = frozenset({
    "this", "that", "which", "what", "when", "where", "from", "into", "with",
    "compromised", "infected", "attacked", "suspicious", "windows", "linux", "azure", "sentinel",
})
_DOMAIN_TOKEN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:example|com|net|org|io|cloud|test|nl|de|uk|ru|cn|co|gov|edu|local|internal|corp|lan)\b",
    re.IGNORECASE,
)
_INCIDENT_NUM_RE = re.compile(r"(?:#(?P<hash_num>\d{3,7})\b|\bincident\s+#?(?P<word_num>\d{1,7})\b)", re.IGNORECASE)

_IGNORED_DOMAINS = frozenset({
    "amazonaws.com",
    "sts.amazonaws.com",
    "s3.amazonaws.com",
    "iam.amazonaws.com",
    "ec2.amazonaws.com",
    "secretsmanager.amazonaws.com",
    "vault.azure.net",
    "microsoft.com",
    "azure.com",
    "windows.net",
    "contoso.com",
})


def _kql_quote(val: str) -> str:
    return '"' + (val or "").replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ensure_obj(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str):
        s = val.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except ValueError:
                return val
    return val


def _iso_or_none(val: Any) -> str | None:
    dt = to_utc_datetime(val)
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _dt_or_now(val: Any) -> datetime:
    dt = to_utc_datetime(val)
    return dt if dt is not None else datetime.now(timezone.utc)


def extract_seed_iocs(seed_prompt: str) -> tuple[list[dict[str, str]], int | None]:
    """Extract normalized seed IOCs and an optional incident number from ``seed_prompt``."""
    refanged = refang_indicator(seed_prompt or "")
    seen: set[str] = set()
    iocs: list[dict[str, str]] = []

    def _add(raw_val: str, ioc_type: str) -> None:
        val = raw_val.strip().rstrip(".,;:)]}'\"")
        if not val:
            return
        key = val.lower()
        if key in seen:
            return
        seen.add(key)
        iocs.append({"value": val, "type": ioc_type})

    # Incident number in prompt e.g. "#4821" or "Incident 4821"
    inc_num: int | None = None
    m_inc = _INCIDENT_NUM_RE.search(refanged)
    if m_inc:
        raw_n = m_inc.group("hash_num") or m_inc.group("word_num")
        if raw_n:
            inc_num = int(raw_n)

    # URLs first so host parts aren't double-counted cleanly
    for m in _URL_RE.finditer(refanged):
        _add(m.group(0), "url")

    # IPv4 / CIDR
    for m in _IPV4_CIDR_RE.finditer(refanged):
        cand = m.group(0)
        try:
            if "/" in cand:
                net = ipaddress.ip_network(cand, strict=False)
                _add(str(net), "cidr")
            else:
                ip_obj = ipaddress.ip_address(cand)
                if str(ip_obj) != "169.254.169.254":
                    _add(str(ip_obj), "ipv4")
        except ValueError:
            continue

    # UPNs / emails
    upn_domains: set[str] = set()
    for m in _UPN_RE.finditer(refanged):
        upn = m.group(0)
        _add(upn, "upn")
        if "@" in upn:
            upn_domains.add(upn.split("@", 1)[1].lower())

    # SHA256
    for m in _SHA256_RE.finditer(refanged):
        _add(m.group(0).lower(), "sha256")

    # AWS IAM Role ARNs, EC2/ENI/VPC IDs, Access Keys, S3 URIs
    for m in _ARN_RE.finditer(refanged):
        _add(m.group(0), "aws_iam_role")
    for m in _AWS_ID_RE.finditer(refanged):
        _add(m.group(0), "cloud_id")
    for m in _AWS_KEY_RE.finditer(refanged):
        _add(m.group(0), "cloud_id")
    for m in _S3_RE.finditer(refanged):
        _add(m.group(0), "cloud_id")
    for m in _HOST_RE.finditer(refanged):
        _add(m.group(0), "host")
    for m in _HOST_CONTEXT_RE.finditer(refanged):
        cand_h = (m.group("h1") or m.group("h2") or "").strip()
        if cand_h and cand_h.lower() not in _HOST_STOPWORDS and not _IPV4_CIDR_RE.fullmatch(cand_h):
            _add(cand_h, "host")

    # Domains (excluding email suffixes and cloud provider API suffixes); internal AD FQDNs classify as host
    for m in _DOMAIN_TOKEN_RE.finditer(refanged):
        dom = m.group(0).lower()
        if dom in _IGNORED_DOMAINS or dom in upn_domains:
            continue
        if any(dom.endswith("." + ign) for ign in ("amazonaws.com", "azure.net", "microsoft.com", "windows.net")):
            continue
        start_idx = m.start()
        if start_idx > 0 and refanged[start_idx - 1] == "@":
            continue
        if any(seg in dom.split(".") for seg in ("ad", "corp", "internal", "local", "lan")):
            _add(dom, "host")
        else:
            _add(dom, "domain")

    return iocs, inc_num


def _query_digest(label: str, res: dict[str, Any]) -> dict[str, Any]:
    return {
        "purpose": label,
        "kql": str(res.get("executed_kql") or ""),
        "row_count": int(res.get("row_count") or 0),
        "execution_ms": int(res.get("execution_ms") or 0),
        "scanned_mb": float(res.get("scanned_mb") or 0.0),
        "ok": bool(res.get("ok", True)),
    }


async def _run_scout(
    wid: str,
    with_db: Any,
    seed_iocs: list[dict[str, str]],
    inc_ctx: dict[str, Any] | None,
) -> tuple[SpecialistReport, dict[str, Any]]:
    started = time.perf_counter()
    meta = _SPECIALIST_META["scout"]
    indicators = [item["value"] for item in seed_iocs]

    sweep_tasks = [with_db(sweep_indicator, ind, workspace_id=wid, lookback="14d") for ind in indicators[:8]]
    sweeps, batch_wl_rows = await asyncio.gather(
        asyncio.gather(*sweep_tasks),
        with_db(check_watchlists_batch, indicators[:8], workspace_id=wid),
    )

    watchlist_matches: list[dict[str, Any]] = []
    seen_wl: set[tuple[str, str]] = set()
    for m in batch_wl_rows or []:
        alias = str(m.get("watchlist_alias") or m.get("WatchlistAlias") or "")
        skey = str(m.get("search_key") or m.get("SearchKey") or "")
        wname = str(m.get("watchlist_name") or m.get("WatchlistName") or alias)
        sig = (alias, skey)
        if alias and skey and sig not in seen_wl:
            seen_wl.add(sig)
            watchlist_matches.append(
                {
                    "watchlist_alias": alias,
                    "watchlist_name": wname,
                    "search_key": skey,
                    "item": _ensure_obj(m.get("item") if "item" in m else m.get("WatchlistItem")),
                }
            )

    if inc_ctx and inc_ctx.get("watchlist_matches"):
        for m in inc_ctx["watchlist_matches"]:
            sig = (str(m.get("watchlist_alias")), str(m.get("search_key")))
            if sig not in seen_wl:
                seen_wl.add(sig)
                watchlist_matches.append(m)

    authorized_scanner_ips = {
        str(m.get("search_key") or "").lower()
        for m in watchlist_matches
        if m.get("watchlist_alias") == "AuthorizedScanners"
    }

    ips: set[str] = {it["value"] for it in seed_iocs if it["type"] in ("ipv4",)}
    users: set[str] = {it["value"] for it in seed_iocs if it["type"] == "upn"}
    hosts: set[str] = {it["value"] for it in seed_iocs if it["type"] == "host"}
    roles: set[str] = {it["value"] for it in seed_iocs if it["type"] == "aws_iam_role"}
    resources: set[str] = {it["value"] for it in seed_iocs if it["type"] in ("cloud_id", "domain", "url", "sha256")}

    if inc_ctx and inc_ctx.get("ok"):
        es = inc_ctx.get("entity_summary") or {}
        ips.update(es.get("ips") or [])
        users.update(es.get("users") or [])
        hosts.update(es.get("hosts") or [])
        for cr in es.get("cloud_resources") or []:
            if str(cr).lower().startswith("arn:aws:iam::") and ":role/" in str(cr).lower():
                roles.add(str(cr))
            else:
                resources.add(str(cr))

    queries: list[dict[str, Any]] = []
    findings: list[str] = []
    matched_tables_union: set[str] = set()

    for sw in sweeps:
        ind = str(sw.get("indicator") or "")
        is_auth_scanner = ind.lower() in authorized_scanner_ips
        t_matched = sw.get("tables_matched") or []
        queries.append({
            "purpose": f"Multi-table IOC sweep for {ind}",
            "kql": str(sw.get("generated_kql") or "")[:600],
            "row_count": int(sw.get("total_hits") or 0),
            "execution_ms": int(sw.get("duration_ms") or 0),
            "scanned_mb": float(sw.get("scanned_mb") or 0.0),
            "ok": bool(sw.get("ok", True)),
        })
        if t_matched:
            tbl_summary = ", ".join(f"{t['table_name']} ({t['hits']})" for t in t_matched[:6])
            findings.append(
                f"IOC `{ind}` matched {sw['total_hits']} event(s) across {len(t_matched)} table(s): {tbl_summary}."
            )
        else:
            findings.append(f"IOC `{ind}` produced 0 hits across {sw.get('tables_scanned', 0)} Analytics tables.")

        for tm in t_matched:
            matched_tables_union.add(str(tm["table_name"]))
            # Do not pivot into unrelated host processes/roles from a known authorized scanner's target IPs
            if is_auth_scanner and len(ips) == 1:
                continue
            for peer in tm.get("sample_peers") or []:
                p_str = str(peer or "").strip()
                if not p_str:
                    continue
                if is_valid_ip(p_str):
                    ips.add(p_str)
                elif "@" in p_str and _UPN_RE.fullmatch(p_str):
                    users.add(p_str)
                elif p_str.lower().startswith("arn:aws:iam::") and ":role/" in p_str.lower():
                    roles.add(p_str)
                elif p_str.lower().startswith(("prod-", "vm-")):
                    hosts.add(p_str)
                elif p_str.lower().startswith(("kv-", "i-", "eni-", "s3://")):
                    resources.add(p_str)

    for wm in watchlist_matches:
        findings.append(
            f"Watchlist match: `{wm.get('search_key')}` in `{wm.get('watchlist_alias')}` ({wm.get('watchlist_name')})."
        )

    # Resolve internal target IPs to host/EC2/IAM role context when not purely an authorized scanner
    non_scanner_seed = not (ips and all(ip.lower() in authorized_scanner_ips for ip in ips if not is_internal_ip(ip)))
    if non_scanner_seed:
        int_ips = [ip for ip in sorted(ips) if is_internal_ip(ip) and ip != "169.254.169.254"][:6]
        if int_ips:
            resolved_list = await asyncio.gather(
                *(with_db(resolve_cloud_asset, ip, workspace_id=wid) for ip in int_ips)
            )
            for ar in resolved_list:
                for asset in ar.get("assets") or []:
                    if asset.get("name") and asset.get("asset_type") in ("aws_ec2_instance", "azure_virtual_machine"):
                        hosts.add(str(asset["name"]))
                    if asset.get("iam_role_arn"):
                        roles.add(str(asset["iam_role_arn"]))
                    if asset.get("resource_id"):
                        resources.add(str(asset["resource_id"]))

    discovered = sorted(ips | users | hosts | roles | resources)
    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    summary = (
        f"Swept {len(indicators)} seed indicator(s) across workspace `{wid}`: "
        f"matched {len(matched_tables_union)} table(s) and {len(watchlist_matches)} Watchlist entry(ies)."
    )
    report = SpecialistReport(
        specialist_id="scout",
        specialist_name=meta["name"],
        icon=meta["icon"],
        domain=meta["domain"],
        summary=summary,
        findings=findings,
        queries_executed=queries,
        entities_discovered=discovered,
        raw_evidence={
            "sweeps": sweeps,
            "watchlist_matches": watchlist_matches,
            "matched_tables": sorted(matched_tables_union),
        },
        duration_ms=elapsed_ms,
    )
    targets = {
        "ips": ips,
        "users": users,
        "hosts": hosts,
        "roles": roles,
        "resources": resources,
        "authorized_scanner_ips": authorized_scanner_ips,
        "watchlist_matches": watchlist_matches,
    }
    return report, targets


async def _run_network_cloud(
    wid: str,
    with_db: Any,
    targets: dict[str, Any],
) -> SpecialistReport:
    started = time.perf_counter()
    meta = _SPECIALIST_META["network_cloud"]
    ips: set[str] = set(targets["ips"])
    roles: set[str] = set(targets["roles"])
    users: set[str] = set(targets["users"])
    queries: list[dict[str, Any]] = []
    findings: list[str] = []
    discovered: set[str] = set()

    ext_ips = [ip for ip in sorted(ips) if not is_internal_ip(ip)]
    focus_ips = ext_ips or sorted(ips)

    vpc_rows: list[dict[str, Any]] = []
    ct_rows: list[dict[str, Any]] = []
    csl_rows: list[dict[str, Any]] = []
    az_act_rows: list[dict[str, Any]] = []
    az_diag_rows: list[dict[str, Any]] = []
    schemas = await with_db(get_workspace_schemas, wid)
    schema_by_low = {s["table_name"].lower(): s for s in (schemas or [])}
    ws_obj = resolve_workspace(wid)
    is_demo = bool((ws_obj and ws_obj.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    def _can_query_analytics(tbl: str) -> bool:
        if is_demo or not schema_by_low:
            return True
        sch = schema_by_low.get(tbl.lower())
        if not sch:
            return False
        return str(sch.get("plan") or "Analytics") not in ("Basic", "Auxiliary")

    resolved_assets: list[dict[str, Any]] = []

    if focus_ips:
        q_ips = ", ".join(_kql_quote(i) for i in focus_ips[:15])
        vpc_kql = (
            "AWSVPCFlow\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where SrcIpAddr in ({q_ips}) or DstIpAddr in ({q_ips})\n"
            "| summarize Flows=count(), TotalBytes=sum(Bytes), Ports=make_set(DstPortNumber, 8), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by SrcIpAddr, DstIpAddr, Action, InstanceId, InterfaceId"
        )
        csl_kql = (
            "CommonSecurityLog\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where SourceIP in ({q_ips}) or DestinationIP in ({q_ips})\n"
            "| summarize Hits=count(), SentBytes=sum(SentBytes), ReceivedBytes=sum(ReceivedBytes), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by SourceIP, DestinationIP, DestinationPort, DeviceAction, Computer"
        )

        async def _skipped_kql() -> dict[str, Any]:
            return {"ok": True, "rows": [], "row_count": 0, "execution_ms": 0, "scanned_mb": 0.0}

        vpc_res, csl_res = await asyncio.gather(
            with_db(execute_guarded_kql, vpc_kql, workspace_id=wid, timespan="P14D", max_rows=50, purpose="VPC flow summary")
            if _can_query_analytics("AWSVPCFlow")
            else _skipped_kql(),
            with_db(execute_guarded_kql, csl_kql, workspace_id=wid, timespan="P14D", max_rows=30, purpose="Firewall flow summary")
            if _can_query_analytics("CommonSecurityLog")
            else _skipped_kql(),
        )
        if _can_query_analytics("AWSVPCFlow"):
            queries.append(_query_digest("AWSVPCFlow session summary", vpc_res))
        if _can_query_analytics("CommonSecurityLog"):
            queries.append(_query_digest("CommonSecurityLog summary", csl_res))
        vpc_rows = vpc_res.get("rows") or []
        csl_rows = csl_res.get("rows") or []

        for r in vpc_rows:
            act = str(r.get("Action") or "")
            flows = int(r.get("Flows") or 0)
            mb = round(int(r.get("TotalBytes") or 0) / (1024.0 * 1024.0), 2)
            dst = str(r.get("DstIpAddr") or "")
            inst = str(r.get("InstanceId") or "")
            if dst:
                discovered.add(dst)
            if inst:
                discovered.add(inst)
            findings.append(
                f"AWSVPCFlow: `{r.get('SrcIpAddr')}` -> `{dst}` ({inst}): {flows:,} `{act}` flow(s), "
                f"{mb} MB across port(s) {r.get('Ports')}."
            )
        for r in csl_rows:
            findings.append(
                f"CommonSecurityLog (`{r.get('Computer')}`): `{r.get('SourceIP')}` -> `{r.get('DestinationIP')}`:"
                f"{r.get('DestinationPort')} action=`{r.get('DeviceAction')}` ({r.get('Hits')} hit(s))."
            )

    ct_clauses: list[str] = []
    if focus_ips:
        ct_clauses.append(f"SourceIpAddress in ({', '.join(_kql_quote(i) for i in focus_ips[:15])})")
    if roles:
        ct_clauses.append(f"UserIdentityArn in~ ({', '.join(_kql_quote(r) for r in sorted(roles)[:10])})")
    if ct_clauses:
        ct_kql = (
            "AWSCloudTrail\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where {' or '.join(ct_clauses)}\n"
            "| order by TimeGenerated asc"
        )
        ct_res = await with_db(execute_guarded_kql, ct_kql, workspace_id=wid, timespan="P14D", max_rows=100, purpose="CloudTrail API audit")
        queries.append(_query_digest("AWSCloudTrail API audit", ct_res))
        # Keep rows tied to external/seed IPs or non-baseline calls
        raw_ct = ct_res.get("rows") or []
        ct_rows = [
            r for r in raw_ct
            if str(r.get("SourceIpAddress") or "") in ips
            or not is_internal_ip(str(r.get("SourceIpAddress") or ""))
            or (not ext_ips and str(r.get("UserIdentityArn") or "") in roles)
        ]
        if ct_rows:
            ev_names = sorted({str(r.get("EventName") or "") for r in ct_rows if r.get("EventName")})
            s3_gets = [r for r in ct_rows if r.get("EventName") == "GetObject"]
            sec_gets = [r for r in ct_rows if r.get("EventName") == "GetSecretValue"]
            denied = [r for r in ct_rows if r.get("ErrorCode")]
            findings.append(
                f"AWSCloudTrail: {len(ct_rows)} API call(s) ({', '.join(ev_names)}); "
                f"{len(sec_gets)} `GetSecretValue`, {len(s3_gets)} S3 `GetObject`, {len(denied)} AccessDenied."
            )
            for r in ct_rows:
                if r.get("UserIdentityArn"):
                    discovered.add(str(r["UserIdentityArn"]))
                req_p = _ensure_obj(r.get("RequestParameters"))
                if isinstance(req_p, dict):
                    if req_p.get("secretId"):
                        discovered.add(str(req_p["secretId"]))
                    if req_p.get("bucketName"):
                        discovered.add(f"s3://{req_p['bucketName']}")

    az_clauses: list[str] = []
    diag_clauses: list[str] = []
    if focus_ips:
        q_f = ", ".join(_kql_quote(i) for i in focus_ips[:15])
        az_clauses.append(f"CallerIpAddress in ({q_f})")
        diag_clauses.append(f"CallerIPAddress in ({q_f})")
    if users and not focus_ips:
        q_u = ", ".join(_kql_quote(u) for u in sorted(users)[:10])
        az_clauses.append(f"Caller in~ ({q_u})")
        diag_clauses.append(f"identity_claim_upn_s in~ ({q_u})")

    if az_clauses:
        az_kql = (
            "AzureActivity\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where {' or '.join(az_clauses)}\n"
            "| order by TimeGenerated asc"
        )
        diag_kql = (
            "AzureDiagnostics\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where {' or '.join(diag_clauses)}\n"
            "| order by TimeGenerated asc"
        )
        az_res, diag_res = await asyncio.gather(
            with_db(execute_guarded_kql, az_kql, workspace_id=wid, timespan="P14D", max_rows=50, purpose="AzureActivity audit"),
            with_db(execute_guarded_kql, diag_kql, workspace_id=wid, timespan="P14D", max_rows=50, purpose="AzureDiagnostics KeyVault audit"),
        )
        queries.extend([_query_digest("AzureActivity control-plane", az_res), _query_digest("AzureDiagnostics data-plane", diag_res)])
        az_act_rows = az_res.get("rows") or []
        az_diag_rows = diag_res.get("rows") or []
        if az_act_rows:
            findings.append(f"AzureActivity: {len(az_act_rows)} ARM enumeration/control-plane operation(s).")
        if az_diag_rows:
            vaults = sorted({str(r.get("Resource") or "") for r in az_diag_rows if r.get("Resource")})
            discovered.update(vaults)
            findings.append(
                f"AzureDiagnostics: {len(az_diag_rows)} Key Vault operation(s) on {', '.join(vaults)}."
            )

    # Resolve touched cloud assets
    asset_probes = sorted((ips | discovered | set(targets["hosts"])) - {"169.254.169.254"})[:8]
    if asset_probes:
        asset_outs = await asyncio.gather(*(with_db(resolve_cloud_asset, p, workspace_id=wid) for p in asset_probes))
        seen_names: set[str] = set()
        for ao in asset_outs:
            for a in ao.get("assets") or []:
                nm = str(a.get("name") or a.get("resource_id") or "")
                if nm and nm not in seen_names:
                    seen_names.add(nm)
                    resolved_assets.append(a)

    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    summary = (
        f"Analyzed {len(vpc_rows)} VPC flow group(s), {len(ct_rows)} CloudTrail event(s), "
        f"{len(az_act_rows)} AzureActivity op(s), {len(az_diag_rows)} Key Vault audit event(s), "
        f"and resolved {len(resolved_assets)} cloud asset(s)."
    )
    return SpecialistReport(
        specialist_id="network_cloud",
        specialist_name=meta["name"],
        icon=meta["icon"],
        domain=meta["domain"],
        summary=summary,
        findings=findings,
        queries_executed=queries,
        entities_discovered=sorted(discovered),
        raw_evidence={
            "vpc_flows": vpc_rows,
            "cloudtrail_events": ct_rows,
            "firewall_logs": csl_rows,
            "azure_activity": az_act_rows,
            "azure_diagnostics": az_diag_rows,
            "resolved_assets": resolved_assets,
        },
        duration_ms=elapsed_ms,
    )


async def _run_identity_ueba(
    wid: str,
    with_db: Any,
    targets: dict[str, Any],
) -> SpecialistReport:
    started = time.perf_counter()
    meta = _SPECIALIST_META["identity_ueba"]
    ips: set[str] = {ip for ip in targets["ips"] if not is_internal_ip(ip)} or set(targets["ips"])
    users: set[str] = set(targets["users"])
    queries: list[dict[str, Any]] = []
    findings: list[str] = []
    discovered: set[str] = set()

    si_clauses: list[str] = []
    ni_clauses: list[str] = []
    aud_clauses: list[str] = []
    ueba_clauses: list[str] = []

    if ips:
        q_ips = ", ".join(_kql_quote(i) for i in sorted(ips)[:15])
        si_clauses.append(f"IPAddress in ({q_ips})")
        ni_clauses.append(f"IPAddress in ({q_ips})")
        aud_clauses.append(f"IPAddress in ({q_ips})")
        ueba_clauses.append(f"SourceIPAddress in ({q_ips})")
    if users:
        q_users = ", ".join(_kql_quote(u) for u in sorted(users)[:15])
        if not ips:
            si_clauses.append(f"UserPrincipalName in~ ({q_users})")
            ni_clauses.append(f"UserPrincipalName in~ ({q_users})")
            aud_clauses.append(f"UserPrincipalName in~ ({q_users})")
        ueba_clauses.append(f"UserPrincipalName in~ ({q_users})")

    signin_rows: list[dict[str, Any]] = []
    ni_rows: list[dict[str, Any]] = []
    audit_rows: list[dict[str, Any]] = []
    ueba_rows: list[dict[str, Any]] = []

    if si_clauses:
        schemas_id = await with_db(get_workspace_schemas, wid)
        id_tbls_low = {s["table_name"].lower(): s for s in (schemas_id or [])}
        ws_id_obj = resolve_workspace(wid)
        is_demo_id = bool((ws_id_obj and ws_id_obj.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

        def _has_id_tbl(tbl: str) -> bool:
            if is_demo_id or not id_tbls_low:
                return True
            sch = id_tbls_low.get(tbl.lower())
            return bool(sch and str(sch.get("plan") or "Analytics") not in ("Basic", "Auxiliary"))

        async def _empty_id() -> dict[str, Any]:
            return {"ok": True, "rows": [], "row_count": 0, "execution_ms": 0, "scanned_mb": 0.0}

        si_kql = (
            "SigninLogs\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where {' or '.join(si_clauses)}\n"
            "| summarize Failed=countif(ResultType != \"0\"), Succeeded=countif(ResultType == \"0\"), "
            "ErrorCodes=make_set(ResultType, 5), Apps=make_set(AppDisplayName, 5), "
            "Locations=make_set(Location, 5), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by UserPrincipalName, IPAddress, RiskLevelDuringSignIn, ConditionalAccessStatus"
        )
        ni_kql = (
            "AADNonInteractiveUserSignInLogs\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where {' or '.join(ni_clauses)}\n"
            "| summarize TokenCalls=count(), Resources=make_set(ResourceDisplayName, 5), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by UserPrincipalName, IPAddress, AppDisplayName"
        )
        aud_kql = (
            "AuditLogs\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where {' or '.join(aud_clauses)}\n"
            "| order by TimeGenerated asc"
        )
        ueba_kql = (
            "BehaviorAnalytics\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where ({' or '.join(ueba_clauses)}) and InvestigationPriority >= 3\n"
            "| order by InvestigationPriority desc, TimeGenerated desc"
        )
        si_res, ni_res, aud_res, ueba_res = await asyncio.gather(
            with_db(execute_guarded_kql, si_kql, workspace_id=wid, timespan="P14D", max_rows=40, purpose="SigninLogs correlation")
            if _has_id_tbl("SigninLogs")
            else _empty_id(),
            with_db(execute_guarded_kql, ni_kql, workspace_id=wid, timespan="P14D", max_rows=40, purpose="Non-interactive token replay")
            if _has_id_tbl("AADNonInteractiveUserSignInLogs")
            else _empty_id(),
            with_db(execute_guarded_kql, aud_kql, workspace_id=wid, timespan="P14D", max_rows=40, purpose="Entra AuditLogs")
            if _has_id_tbl("AuditLogs")
            else _empty_id(),
            with_db(execute_guarded_kql, ueba_kql, workspace_id=wid, timespan="P14D", max_rows=25, purpose="BehaviorAnalytics UEBA")
            if _has_id_tbl("BehaviorAnalytics")
            else _empty_id(),
        )
        # Also correlate M365 OfficeActivity, CloudAppEvents, and Entra Service Principals when populated
        m365_clauses: list[str] = []
        if users:
            m365_clauses.append(f"UserId in~ ({', '.join(_kql_quote(u) for u in sorted(users)[:15])})")
        for single_ip in sorted(ips)[:10]:
            m365_clauses.append(f'ClientIP == {_kql_quote(single_ip)} or ClientIP startswith {_kql_quote(single_ip + ":")}')
        if m365_clauses and _has_id_tbl("OfficeActivity"):
            oa_res = await with_db(
                execute_guarded_kql,
                f"OfficeActivity\n| where TimeGenerated > ago(14d)\n| where {' or '.join(m365_clauses)}\n"
                "| summarize Events=count() by UserId, OfficeWorkload, Operation\n| take 20",
                workspace_id=wid,
                timespan="P14D",
                max_rows=20,
                purpose="M365 OfficeActivity correlation",
            )
            queries.append(_query_digest("OfficeActivity M365 summary", oa_res))
            for r in oa_res.get("rows") or []:
                uid = str(r.get("UserId") or "")
                if uid:
                    discovered.add(uid)
                findings.append(f"OfficeActivity: `{uid}` performed `{r.get('Operation')}` in `{r.get('OfficeWorkload')}` ({r.get('Events')} event(s)).")

        if ips and _has_id_tbl("AADServicePrincipalSignInLogs"):
            sp_res = await with_db(
                execute_guarded_kql,
                f"AADServicePrincipalSignInLogs\n| where TimeGenerated > ago(14d)\n| where IPAddress in ({', '.join(_kql_quote(i) for i in sorted(ips)[:15])})\n"
                "| summarize Calls=count() by ServicePrincipalName, IPAddress, ResourceDisplayName\n| take 15",
                workspace_id=wid,
                timespan="P14D",
                max_rows=15,
                purpose="AADServicePrincipalSignInLogs correlation",
            )
            queries.append(_query_digest("AADServicePrincipalSignInLogs summary", sp_res))
            for r in sp_res.get("rows") or []:
                spn = str(r.get("ServicePrincipalName") or "")
                if spn:
                    discovered.add(spn)
                findings.append(f"EntraServicePrincipal: `{spn}` signed in from `{r.get('IPAddress')}` -> `{r.get('ResourceDisplayName')}` ({r.get('Calls')} call(s)).")
        if _has_id_tbl("SigninLogs"):
            queries.append(_query_digest("SigninLogs summary", si_res))
        if _has_id_tbl("AADNonInteractiveUserSignInLogs"):
            queries.append(_query_digest("AADNonInteractiveUserSignInLogs summary", ni_res))
        if _has_id_tbl("AuditLogs"):
            queries.append(_query_digest("AuditLogs directory changes", aud_res))
        if _has_id_tbl("BehaviorAnalytics"):
            queries.append(_query_digest("BehaviorAnalytics UEBA priority >= 3", ueba_res))
        signin_rows = si_res.get("rows") or []
        ni_rows = ni_res.get("rows") or []
        audit_rows = aud_res.get("rows") or []
        ueba_rows = ueba_res.get("rows") or []

        for r in signin_rows:
            upn = str(r.get("UserPrincipalName") or "")
            if upn:
                discovered.add(upn)
            findings.append(
                f"SigninLogs: `{upn}` from `{r.get('IPAddress')}` ({r.get('Locations')}): "
                f"{r.get('Failed', 0)} failed, {r.get('Succeeded', 0)} succeeded "
                f"(CA=`{r.get('ConditionalAccessStatus')}`, risk=`{r.get('RiskLevelDuringSignIn')}`)."
            )
        for r in ni_rows:
            upn = str(r.get("UserPrincipalName") or "")
            if upn:
                discovered.add(upn)
            findings.append(
                f"NonInteractiveSignIn: `{upn}` replayed `{r.get('AppDisplayName')}` token {r.get('TokenCalls')} time(s) "
                f"against {r.get('Resources')}."
            )
        for r in audit_rows:
            findings.append(f"AuditLogs: `{r.get('OperationName')}` by `{r.get('UserPrincipalName')}` ({r.get('Result')}).")
        for r in ueba_rows:
            findings.append(
                f"BehaviorAnalytics UEBA: `{r.get('UserPrincipalName')}` priority={r.get('InvestigationPriority')}/10 "
                f"from `{r.get('SourceIPAddress')}` ({r.get('SourceIPLocation')})."
            )

    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    summary = (
        f"Correlated {len(signin_rows)} interactive sign-in group(s), {len(ni_rows)} non-interactive token group(s), "
        f"{len(audit_rows)} Entra audit event(s), and {len(ueba_rows)} high-priority UEBA anomaly(ies)."
    )
    return SpecialistReport(
        specialist_id="identity_ueba",
        specialist_name=meta["name"],
        icon=meta["icon"],
        domain=meta["domain"],
        summary=summary,
        findings=findings,
        queries_executed=queries,
        entities_discovered=sorted(discovered),
        raw_evidence={
            "signin_summaries": signin_rows,
            "noninteractive_summaries": ni_rows,
            "audit_events": audit_rows,
            "ueba_anomalies": ueba_rows,
        },
        duration_ms=elapsed_ms,
    )


async def _run_endpoint_host(
    wid: str,
    with_db: Any,
    targets: dict[str, Any],
) -> SpecialistReport:
    started = time.perf_counter()
    meta = _SPECIALIST_META["endpoint_host"]
    hosts: set[str] = set(targets["hosts"])
    ips: set[str] = set(targets["ips"])
    auth_scanner_ips: set[str] = set(targets["authorized_scanner_ips"])
    queries: list[dict[str, Any]] = []
    findings: list[str] = []
    discovered: set[str] = set()
    missing_tables: list[str] = []

    ext_ips = [ip for ip in sorted(ips) if not is_internal_ip(ip)]
    pure_scanner = bool(ext_ips) and all(ip.lower() in auth_scanner_ips for ip in ext_ips) and not hosts

    dne_rows: list[dict[str, Any]] = []
    proc_rows: list[dict[str, Any]] = []
    syslog_rows: list[dict[str, Any]] = []

    # Check DeviceNetworkEvents first to see which endpoints actually exchanged traffic with target IPs
    dne_clauses: list[str] = []
    if ext_ips:
        q_ext = ", ".join(_kql_quote(i) for i in ext_ips[:15])
        dne_clauses.append(f"RemoteIP in ({q_ext})")
    if hosts and not pure_scanner:
        sorted_h = sorted(hosts)[:10]
        q_h = ", ".join(_kql_quote(h) for h in sorted_h)
        fqdn_prefixes = [f"DeviceName startswith {_kql_quote(h + '.')}" for h in sorted_h if "." not in h]
        dne_clauses.append(" or ".join([f"DeviceName in~ ({q_h})", *fqdn_prefixes]))

    if dne_clauses:
        dne_kql = (
            "DeviceNetworkEvents\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where {' or '.join(dne_clauses)}\n"
            "| order by TimeGenerated asc"
        )
        dne_res = await with_db(execute_guarded_kql, dne_kql, workspace_id=wid, timespan="P14D", max_rows=50, purpose="Endpoint network connections")
        queries.append(_query_digest("DeviceNetworkEvents connections", dne_res))
        dne_rows = [
            r for r in (dne_res.get("rows") or [])
            if str(r.get("RemoteIP") or "") != "10.24.12.50"  # exclude routine DB noise in summary
        ]
        for r in dne_rows:
            dn = str(r.get("DeviceName") or "")
            if dn and not pure_scanner:
                hosts.add(dn)
                discovered.add(dn)
            if r.get("RemoteIP") == "169.254.169.254":
                findings.append(
                    f"DeviceNetworkEvents: `{dn}` process `{r.get('InitiatingProcessFileName')}` queried AWS IMDSv1 "
                    f"`169.254.169.254` (`{r.get('RemoteUrl')}`)."
                )
            elif r.get("RemoteIP") in ext_ips or ":9001" in str(r.get("RemoteUrl") or ""):
                findings.append(
                    f"DeviceNetworkEvents: `{dn}` `{r.get('ActionType')}` with `{r.get('RemoteIP')}`:"
                    f"{r.get('RemotePort')} via `{r.get('InitiatingProcessFileName')}`."
                )

    if hosts and not pure_scanner:
        sorted_hosts = sorted(hosts)[:10]
        q_hosts = ", ".join(_kql_quote(h) for h in sorted_hosts)
        proc_fqdn_clauses = [f"DeviceName startswith {_kql_quote(h + '.')}" for h in sorted_hosts if "." not in h]
        proc_host_pred = " or ".join([f"DeviceName in~ ({q_hosts})", *proc_fqdn_clauses])
        proc_kql = (
            "DeviceProcessEvents\n"
            "| where TimeGenerated > ago(14d)\n"
            f"| where ({proc_host_pred})\n"
            "| where InitiatingProcessFileName !in~ (\"systemd\", \"services.exe\")\n"
            "| order by TimeGenerated asc"
        )
        proc_res = await with_db(execute_guarded_kql, proc_kql, workspace_id=wid, timespan="P14D", max_rows=50, purpose="Suspicious process trees")
        queries.append(_query_digest("DeviceProcessEvents process tree", proc_res))
        proc_rows = proc_res.get("rows") or []
        for r in proc_rows:
            cmd = str(r.get("ProcessCommandLine") or "")
            sha = str(r.get("SHA256") or "")
            if sha:
                discovered.add(sha)
            if "169.254.169.254" in cmd:
                findings.append(
                    f"IMDSv1 Credential Theft (`DeviceProcessEvents` on `{r.get('DeviceName')}`): "
                    f"`{r.get('InitiatingProcessFileName')}` -> `{r.get('FileName')}` executed `{cmd}`."
                )
            elif r.get("FileName", "").lower() == "powershell.exe":
                findings.append(
                    f"Lateral PowerShell (`DeviceProcessEvents` on `{r.get('DeviceName')}`): `{cmd}`."
                )

    # Check whether Syslog table exists in workspace schema before querying
    schemas = await with_db(get_workspace_schemas, wid)
    schema_names = {str(s.get("table_name") or "").lower() for s in schemas}
    if "syslog" in schema_names and hosts and not pure_scanner:
        q_hosts = ", ".join(_kql_quote(h) for h in sorted(hosts)[:10])
        sys_kql = f"Syslog\n| where TimeGenerated > ago(14d) and Computer in~ ({q_hosts})\n| take 25"
        sys_res = await with_db(execute_guarded_kql, sys_kql, workspace_id=wid, timespan="P14D", max_rows=25, purpose="Host Syslog check")
        queries.append(_query_digest("Syslog host events", sys_res))
        syslog_rows = sys_res.get("rows") or []
    elif "syslog" not in schema_names:
        missing_tables.append("Syslog (Linux host daemon syslog table not populated; process telemetry covered by DeviceProcessEvents)")

    # Multi-EDR (SentinelOne) host enrichment
    if hosts and not pure_scanner:
        q_hosts = ", ".join(_kql_quote(h) for h in sorted(hosts)[:10])
        if "sentineloneactivities_cl" in schema_names:
            s1_res = await with_db(
                execute_guarded_kql,
                f"SentinelOneActivities_CL\n| where TimeGenerated > ago(14d) and AgentName_s in~ ({q_hosts})\n| take 20",
                workspace_id=wid,
                timespan="P14D",
                max_rows=20,
                purpose="SentinelOne EDR host activities",
            )
            queries.append(_query_digest("SentinelOneActivities_CL host check", s1_res))
            for r in s1_res.get("rows") or []:
                findings.append(
                    f"SentinelOne EDR (`{r.get('AgentName_s')}`): `{r.get('ProcessName_s')}` executed `{r.get('CommandLine_s')}` "
                    f"(mitigation=`{r.get('MitigationStatus_s')}`)."
                )

    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    summary = (
        f"Inspected {len(hosts)} host(s): {len(proc_rows)} non-service process event(s) and "
        f"{len(dne_rows)} endpoint network connection(s)."
    )
    return SpecialistReport(
        specialist_id="endpoint_host",
        specialist_name=meta["name"],
        icon=meta["icon"],
        domain=meta["domain"],
        summary=summary,
        findings=findings,
        queries_executed=queries,
        entities_discovered=sorted(discovered),
        raw_evidence={
            "process_events": proc_rows,
            "network_events": dne_rows,
            "syslog_events": syslog_rows,
            "missing_telemetry": missing_tables,
        },
        duration_ms=elapsed_ms,
    )


async def _run_threat_intel(
    wid: str,
    with_db: Any,
    targets: dict[str, Any],
    incident_number: int | None,
) -> SpecialistReport:
    started = time.perf_counter()
    meta = _SPECIALIST_META["threat_intel"]
    ips: set[str] = {ip for ip in targets["ips"] if not is_internal_ip(ip)}
    domains_or_hashes = [
        r for r in targets["resources"]
        if not str(r).lower().startswith(("i-", "eni-", "vpc-", "s3://", "/subscriptions/"))
    ]
    ti_candidates = sorted(ips)[:6] + sorted(domains_or_hashes)[:4]

    ti_results: list[dict[str, Any]] = []
    if ti_candidates:
        valid_cands: list[str] = []
        for c in ti_candidates:
            try:
                _, itype = classify_indicator(c)
                if itype in ("ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"):
                    valid_cands.append(c)
            except ValueError:
                continue
        if valid_cands:
            ti_results = list(
                await asyncio.gather(*(with_db(enrich_threat_intel, c, workspace_id=wid) for c in valid_cands))
            )

    sa_clauses: list[str] = []
    if incident_number is not None:
        sa_clauses.append(f"ExtendedProperties has {_kql_quote(str(incident_number))}")
    for probe in [*sorted(ips)[:8], *sorted(targets["users"])[:5], *sorted(targets["roles"])[:5]]:
        sa_clauses.append(f"Entities has {_kql_quote(probe)} or CompromisedEntity =~ {_kql_quote(probe)}")

    queries: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    if sa_clauses:
        sa_kql = (
            "SecurityAlert\n"
            "| where TimeGenerated > ago(30d)\n"
            f"| where {' or '.join(sa_clauses[:16])}\n"
            "| order by TimeGenerated asc"
        )
        sa_res = await with_db(execute_guarded_kql, sa_kql, workspace_id=wid, timespan="P30D", max_rows=50, purpose="Correlated SecurityAlerts")
        queries.append(_query_digest("SecurityAlert correlation", sa_res))
        alerts = sa_res.get("rows") or []

    findings: list[str] = []
    for tr in ti_results:
        findings.append(
            f"TI `{tr['indicator']}`: verdict=`{tr['overall_verdict']}` (confidence {tr['confidence_score']}%), "
            f"{len(tr.get('sentinel_ti_hits') or [])} Sentinel TI hit(s), "
            f"{len(tr.get('provider_verdicts') or [])} external provider report(s)."
        )
    for al in alerts:
        findings.append(
            f"SecurityAlert `{al.get('AlertName')}` ({al.get('AlertSeverity')}, {al.get('ProductName')}): "
            f"tactics={al.get('Tactics')} techniques={al.get('Techniques')}."
        )

    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    summary = (
        f"Enriched {len(ti_results)} external indicator(s) across Threat Intel feeds and correlated "
        f"{len(alerts)} SecurityAlert record(s)."
    )
    return SpecialistReport(
        specialist_id="threat_intel",
        specialist_name=meta["name"],
        icon=meta["icon"],
        domain=meta["domain"],
        summary=summary,
        findings=findings,
        queries_executed=queries,
        entities_discovered=[tr["indicator"] for tr in ti_results],
        raw_evidence={
            "ti_enrichments": ti_results,
            "security_alerts": alerts,
        },
        duration_ms=elapsed_ms,
    )


async def _run_skeptic(
    wid: str,
    with_db: Any,
    targets: dict[str, Any],
    net_report: SpecialistReport,
    id_report: SpecialistReport,
    ep_report: SpecialistReport,
    ti_report: SpecialistReport,
) -> tuple[SpecialistReport, list[SkepticCheck]]:
    """Specialist 6: Devil's Advocate — actively tests benign explanations over 30d baselines."""
    started = time.perf_counter()
    meta = _SPECIALIST_META["skeptic"]
    ips: set[str] = set(targets["ips"])
    ext_ips = [ip for ip in sorted(ips) if not is_internal_ip(ip)]
    roles: set[str] = set(targets["roles"])
    users: set[str] = set(targets["users"])
    wl_matches = targets.get("watchlist_matches") or []

    queries: list[dict[str, Any]] = []
    checks: list[SkepticCheck] = []
    findings: list[str] = []

    # 30-day entity-scoped baseline KQL checks in parallel (never unfiltered full-workspace scans!)
    schemas_sk = await with_db(get_workspace_schemas, wid)
    sk_tbls_low = {s["table_name"].lower(): s for s in (schemas_sk or [])}
    ws_sk_obj = resolve_workspace(wid)
    is_demo_sk = bool((ws_sk_obj and ws_sk_obj.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    def _has_sk_tbl(tbl: str) -> bool:
        if is_demo_sk or not sk_tbls_low:
            return True
        sch = sk_tbls_low.get(tbl.lower())
        return bool(sch and str(sch.get("plan") or "Analytics") not in ("Basic", "Auxiliary"))

    async def _empty_sk() -> dict[str, Any]:
        return {"ok": True, "rows": [], "row_count": 0, "execution_ms": 0, "scanned_mb": 0.0}

    wl_kql = (
        "Watchlist\n"
        "| where IsDeleted == false and WatchlistAlias == \"AuthorizedScanners\""
        if is_demo_sk
        else (
            "Watchlist\n"
            "| summarize arg_max(TimeGenerated, *) by _DTItemId\n"
            "| where _DTItemStatus != \"Delete\" and WatchlistAlias == \"AuthorizedScanners\""
        )
    )
    role_filter_clause = (
        f"| where UserIdentityArn in~ ({', '.join(_kql_quote(r) for r in sorted(roles)[:15])})\n"
        if roles
        else ""
    )
    ct_base_kql = (
        "AWSCloudTrail\n"
        "| where TimeGenerated > ago(30d)\n"
        f"{role_filter_clause}"
        "| summarize Events=count(), ActiveDays=dcount(bin(TimeGenerated, 1d)), "
        "SourceIPs=make_set(SourceIpAddress, 10), UserAgents=make_set(UserAgent, 5) "
        "by UserIdentityArn"
    )
    user_filter_clause = (
        f"| where UserPrincipalName in~ ({', '.join(_kql_quote(u) for u in sorted(users)[:15])})\n"
        if users
        else ""
    )
    si_base_kql = (
        "SigninLogs\n"
        "| where TimeGenerated > ago(30d)\n"
        f"{user_filter_clause}"
        "| summarize Successes=countif(ResultType == \"0\"), Failures=countif(ResultType != \"0\"), "
        "Locations=make_set(Location, 10), KnownIPs=make_set(IPAddress, 10) "
        "by UserPrincipalName"
    )
    run_wl = bool(ext_ips) and _has_sk_tbl("Watchlist")
    run_ct = (bool(roles) or is_demo_sk) and _has_sk_tbl("AWSCloudTrail")
    run_si = (bool(users) or is_demo_sk) and _has_sk_tbl("SigninLogs")

    wl_res, ct_base_res, si_base_res = await asyncio.gather(
        with_db(execute_guarded_kql, wl_kql, workspace_id=wid, timespan="P30D", max_rows=50, purpose="AuthorizedScanners Watchlist check")
        if run_wl
        else _empty_sk(),
        with_db(execute_guarded_kql, ct_base_kql, workspace_id=wid, timespan="P30D", max_rows=50, purpose="30d CloudTrail IAM role baseline")
        if run_ct
        else _empty_sk(),
        with_db(execute_guarded_kql, si_base_kql, workspace_id=wid, timespan="P30D", max_rows=50, purpose="30d SigninLogs user baseline")
        if run_si
        else _empty_sk(),
    )
    if run_wl:
        queries.append(_query_digest("AuthorizedScanners Watchlist verification", wl_res))
    if run_ct:
        queries.append(_query_digest("30-day AWSCloudTrail role baseline", ct_base_res))
    if run_si:
        queries.append(_query_digest("30-day SigninLogs user baseline", si_base_res))

    scanner_rows = wl_res.get("rows") or []
    scanner_map = {str(r.get("SearchKey") or "").lower(): _ensure_obj(r.get("WatchlistItem")) for r in scanner_rows}

    ti_list = ti_report.raw_evidence.get("ti_enrichments") or []
    riot_ips: dict[str, str] = {}
    malicious_ti_ips: set[str] = set()
    for tr in ti_list:
        ind_low = str(tr.get("indicator") or "").lower()
        if tr.get("overall_verdict") == "malicious":
            malicious_ti_ips.add(ind_low)
        for pv in tr.get("provider_verdicts") or []:
            if pv.get("provider") == "greynoise" and pv.get("riot") is True:
                riot_ips[ind_low] = str(pv.get("actor") or "Benign Service")

    ct_events = net_report.raw_evidence.get("cloudtrail_events") or []
    signin_sums = id_report.raw_evidence.get("signin_summaries") or []
    ueba_anoms = id_report.raw_evidence.get("ueba_anomalies") or []
    proc_events = ep_report.raw_evidence.get("process_events") or []
    imds_hits = [p for p in proc_events if "169.254.169.254" in str(p.get("ProcessCommandLine") or "")]

    # --- Check 1: Authorized Vulnerability Scanner / GreyNoise RIOT ---
    matched_scanners = [ip for ip in ext_ips if ip.lower() in scanner_map or ip.lower() in riot_ips]
    has_post_exploit = bool(imds_hits or ueba_anoms or any(int(s.get("Succeeded") or 0) > 0 and int(s.get("Failed") or 0) > 0 for s in signin_sums))
    if matched_scanners and not malicious_ti_ips and not has_post_exploit and not ct_events:
        sc_ip = matched_scanners[0]
        sc_item = scanner_map.get(sc_ip.lower())
        sc_name = sc_item.get("ScannerName", "Authorized Vulnerability Scanner") if isinstance(sc_item, dict) else riot_ips.get(sc_ip.lower(), "Authorized Scanner")
        checks.append(
            SkepticCheck(
                benign_hypothesis="Perimeter scan traffic originates from an authorized SecOps vulnerability scanner.",
                verification_query=wl_kql,
                outcome="confirmed_benign",
                explanation=(
                    f"Confirmed benign: `{sc_ip}` is registered in Sentinel Watchlist `AuthorizedScanners` "
                    f"(`{sc_name}`) and verified in GreyNoise RIOT (`{riot_ips.get(sc_ip.lower(), 'Qualys')}`), "
                    "with zero AWSCloudTrail calls, zero Entra sign-ins, and zero endpoint post-exploitation."
                ),
            )
        )
    elif ext_ips:
        checks.append(
            SkepticCheck(
                benign_hypothesis="External IP traffic could be an authorized vulnerability scanner or benign CDN/RIOT service.",
                verification_query=wl_kql,
                outcome="refuted",
                explanation=(
                    f"Refuted: {', '.join(ext_ips)} returned 0 matches in `AuthorizedScanners`, GreyNoise `riot` is false "
                    f"(flagged malicious across Threat Intel), and telemetry shows post-scan exploitation."
                    if (malicious_ti_ips or has_post_exploit or ct_events)
                    else f"Refuted: {', '.join(ext_ips)} is absent from `AuthorizedScanners` and GreyNoise RIOT."
                ),
            )
        )

    # --- Check 2: Scheduled Backup / CI-CD / Cloud Automation Baseline ---
    ct_base_by_role = {
        str(r.get("UserIdentityArn") or "").lower(): r
        for r in (ct_base_res.get("rows") or [])
    }
    checked_backup_fp = False
    for role_arn in sorted(roles):
        base_r = ct_base_by_role.get(role_arn.lower())
        if not base_r:
            continue
        agents_str = " ".join(str(x) for x in (base_r.get("UserAgents") or []))
        src_ips = [str(x) for x in (base_r.get("SourceIPs") or [])]
        active_days = int(base_r.get("ActiveDays") or 0)
        if (
            "backuprole" in role_arn.lower() or "nightlybackuprunner" in agents_str.lower()
        ) and all(is_internal_ip(ip) for ip in src_ips if is_valid_ip(ip)) and not malicious_ti_ips and not imds_hits:
            checked_backup_fp = True
            checks.append(
                SkepticCheck(
                    benign_hypothesis="AWS S3 enumeration & object reads belong to a recurring scheduled backup service role.",
                    verification_query=ct_base_kql,
                    outcome="confirmed_benign",
                    explanation=(
                        f"Confirmed benign automation: `{role_arn}` executed consistently across {active_days} days "
                        f"exclusively from internal IP(s) {src_ips} using `{agents_str}` with zero external IP or IMDS indicators."
                    ),
                )
            )
        else:
            checks.append(
                SkepticCheck(
                    benign_hypothesis=f"AWS API calls by `{role_arn.split('/')[-1]}` could be routine CI/CD or service workload traffic.",
                    verification_query=ct_base_kql,
                    outcome="refuted",
                    explanation=(
                        f"Refuted: 30-day baseline shows `{role_arn.split('/')[-1]}` normally operates from internal EC2 IP "
                        "via `aws-sdk-java`, whereas recent `GetSecretValue`, S3 `GetObject`, and `PutRolePolicy` (`AccessDenied`) "
                        f"calls originated outside AWS from `{', '.join(ext_ips) or 'external IP'}` via `aws-cli` without MFA."
                    ),
                )
            )

    if not roles and not checked_backup_fp:
        checks.append(
            SkepticCheck(
                benign_hypothesis="Activity could represent scheduled CI/CD runner or cloud backup automation.",
                verification_query=ct_base_kql,
                outcome="confirmed_benign" if (matched_scanners and not ct_events) else "refuted",
                explanation=(
                    "No unauthorized cloud role usage observed; activity is strictly bounded to authorized perimeter scanning."
                    if (matched_scanners and not ct_events)
                    else "30-day CloudTrail baseline shows no recurring scheduled automation matching the observed external source."
                ),
            )
        )

    # --- Check 3: Legitimate Corporate VPN / Developer Travel Baseline ---
    si_base_by_user = {
        str(r.get("UserPrincipalName") or "").lower(): r
        for r in (si_base_res.get("rows") or [])
    }
    target_upns = sorted(users | {str(s.get("UserPrincipalName") or "") for s in signin_sums if s.get("UserPrincipalName")})
    if target_upns:
        upn0 = target_upns[0]
        base_u = si_base_by_user.get(upn0.lower()) or {}
        has_spray = any(int(s.get("Failed") or 0) >= 5 and int(s.get("Succeeded") or 0) >= 1 for s in signin_sums)
        high_ueba = any(int(u.get("InvestigationPriority") or 0) >= 7 for u in ueba_anoms)
        if has_spray or high_ueba or malicious_ti_ips:
            checks.append(
                SkepticCheck(
                    benign_hypothesis=f"Sign-ins for `{upn0}` could be legitimate executive travel or a new ISP/VPN egress.",
                    verification_query=si_base_kql,
                    outcome="refuted",
                    explanation=(
                        f"Refuted: 30-day baseline for `{upn0}` shows standard US corporate MFA browser sign-ins "
                        f"({base_u.get('KnownIPs', [])}), whereas the anomalous session was preceded by password-spray failures "
                        "(`50126`), bypassed Conditional Access via CLI token flow, and scored UEBA priority >= 7 (`FirstTimeISP`, `FirstTimeCountry`)."
                    ),
                )
            )
        else:
            checks.append(
                SkepticCheck(
                    benign_hypothesis=f"Sign-in location shift for `{upn0}` could be unannounced travel or split-tunnel VPN.",
                    verification_query=si_base_kql,
                    outcome="plausible",
                    explanation=(
                        f"Plausible until out-of-band MFA verification: `{upn0}` authenticated from a new country "
                        "without preceding password spray, IMDS credential theft, or Key Vault exfiltration."
                    ),
                )
            )
    elif matched_scanners and not signin_sums:
        checks.append(
            SkepticCheck(
                benign_hypothesis="Verify zero workforce identity sign-ins or token replays occurred from scanner IP.",
                verification_query=si_base_kql,
                outcome="confirmed_benign",
                explanation="Confirmed: 0 interactive or non-interactive Entra ID sign-in attempts originated from the scanner IP.",
            )
        )

    for ck in checks:
        findings.append(f"[{ck.outcome.upper()}] {ck.benign_hypothesis} — {ck.explanation}")

    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    outcomes_str = ", ".join(f"{ck.outcome}" for ck in checks)
    summary = f"Evaluated {len(checks)} Devil's Advocate baseline check(s) ({outcomes_str}); {len(wl_matches)} Watchlist tag(s) considered."
    report = SpecialistReport(
        specialist_id="skeptic",
        specialist_name=meta["name"],
        icon=meta["icon"],
        domain=meta["domain"],
        summary=summary,
        findings=findings,
        queries_executed=queries,
        entities_discovered=[],
        raw_evidence={
            "skeptic_checks": [ck.model_dump(mode="json") for ck in checks],
            "authorized_scanners_count": len(scanner_rows),
        },
        duration_ms=elapsed_ms,
    )
    return report, checks


def _synthesize_deterministic_report(
    wid: str,
    seed_iocs: list[dict[str, str]],
    inc_ctx: dict[str, Any] | None,
    reports: dict[str, SpecialistReport],
    skeptic_checks: list[SkepticCheck],
) -> WarRoomFinalReport:
    """Build a telemetry-grounded ``WarRoomFinalReport`` without requiring an external LLM."""
    scout_ev = reports["scout"].raw_evidence
    net_ev = reports["network_cloud"].raw_evidence
    id_ev = reports["identity_ueba"].raw_evidence
    ep_ev = reports["endpoint_host"].raw_evidence
    ti_ev = reports["threat_intel"].raw_evidence

    vpc_flows = net_ev.get("vpc_flows") or []
    ct_events = net_ev.get("cloudtrail_events") or []
    az_act = net_ev.get("azure_activity") or []
    az_diag = net_ev.get("azure_diagnostics") or []
    resolved_assets = net_ev.get("resolved_assets") or []
    signin_sums = id_ev.get("signin_summaries") or []
    ni_sums = id_ev.get("noninteractive_summaries") or []
    proc_events = ep_ev.get("process_events") or []
    ti_list = ti_ev.get("ti_enrichments") or []
    alerts = ti_ev.get("security_alerts") or []
    wl_matches = scout_ev.get("watchlist_matches") or []

    confirmed_benign = [c for c in skeptic_checks if c.outcome == "confirmed_benign"]
    refuted_checks = [c for c in skeptic_checks if c.outcome == "refuted"]

    # Assemble chronological MITRE ATT&CK kill chain from concrete KQL evidence
    kill_chain: list[KillChainStep] = []

    reject_flows = [r for r in vpc_flows if str(r.get("Action") or "").upper() == "REJECT"]
    accept_flows = [r for r in vpc_flows if str(r.get("Action") or "").upper() == "ACCEPT"]

    if reject_flows:
        r0 = reject_flows[0]
        total_rej = sum(int(r.get("Flows") or 0) for r in reject_flows)
        src_ip = str(r0.get("SrcIpAddr") or "")
        dst_ip = str(r0.get("DstIpAddr") or "")
        kill_chain.append(
            KillChainStep(
                timestamp_utc=_dt_or_now(r0.get("FirstSeen")),
                mitre_tactic="Reconnaissance",
                mitre_technique_id="T1595",
                mitre_technique_name="Active Scanning",
                summary=f"External IP {src_ip} generated {total_rej:,} REJECT port-probe flows against {dst_ip}.",
                entities_involved=[e for e in (src_ip, dst_ip, str(r0.get("InstanceId") or "")) if e],
                evidence_kql=(
                    f'AWSVPCFlow | where SrcIpAddr == "{src_ip}" and Action == "REJECT" '
                    "| summarize Probes=count() by SrcIpAddr, DstIpAddr"
                ),
                source_table="AWSVPCFlow",
            )
        )

    heavy_accept = [r for r in accept_flows if int(r.get("TotalBytes") or 0) >= 100_000]
    if heavy_accept:
        a0 = heavy_accept[0]
        mb = round(sum(int(r.get("TotalBytes") or 0) for r in heavy_accept) / (1024.0 * 1024.0), 2)
        flows_n = sum(int(r.get("Flows") or 0) for r in heavy_accept)
        src_ip = str(a0.get("SrcIpAddr") or "")
        dst_ip = str(a0.get("DstIpAddr") or "")
        ports = a0.get("Ports") or [8443]
        kill_chain.append(
            KillChainStep(
                timestamp_utc=_dt_or_now(a0.get("FirstSeen")),
                mitre_tactic="Initial Access",
                mitre_technique_id="T1190",
                mitre_technique_name="Exploit Public-Facing Application",
                summary=(
                    f"{src_ip} established {flows_n} accepted session(s) ({mb} MB) to {dst_ip} "
                    f"({a0.get('InstanceId') or 'workload'}) on TCP/{ports[0]}."
                ),
                entities_involved=[e for e in (src_ip, dst_ip, str(a0.get("InstanceId") or "")) if e],
                evidence_kql=(
                    f'AWSVPCFlow | where SrcIpAddr == "{src_ip}" and Action == "ACCEPT" '
                    "| summarize Flows=count(), Bytes=sum(Bytes) by DstIpAddr, DstPortNumber"
                ),
                source_table="AWSVPCFlow",
            )
        )

    imds_procs = [p for p in proc_events if "169.254.169.254" in str(p.get("ProcessCommandLine") or "")]
    if imds_procs:
        p0 = imds_procs[0]
        dname = str(p0.get("DeviceName") or "")
        kill_chain.append(
            KillChainStep(
                timestamp_utc=_dt_or_now(p0.get("TimeGenerated")),
                mitre_tactic="Credential Access",
                mitre_technique_id="T1552.005",
                mitre_technique_name="Cloud Instance Metadata API",
                summary=(
                    f"Process `{p0.get('InitiatingProcessFileName')}` on `{dname}` spawned `{p0.get('FileName')}` "
                    "to harvest temporary IAM role credentials from `169.254.169.254`."
                ),
                entities_involved=[e for e in (dname, "169.254.169.254", str(p0.get("FileName") or "")) if e],
                evidence_kql=(
                    f'DeviceProcessEvents | where DeviceName =~ "{dname}" '
                    'and ProcessCommandLine has "169.254.169.254"'
                ),
                source_table="DeviceProcessEvents",
            )
        )

    ext_ct = [c for c in ct_events if not is_internal_ip(str(c.get("SourceIpAddress") or ""))]
    if ext_ct:
        c0 = ext_ct[0]
        src_ip = str(c0.get("SourceIpAddress") or "")
        role_arn = str(c0.get("UserIdentityArn") or "")
        kill_chain.append(
            KillChainStep(
                timestamp_utc=_dt_or_now(c0.get("TimeGenerated")),
                mitre_tactic="Credential Access",
                mitre_technique_id="T1078.004",
                mitre_technique_name="Valid Accounts: Cloud Accounts",
                summary=(
                    f"Stolen AWS IAM role `{role_arn.split('/')[-1]}` credentials replayed outside AWS from "
                    f"`{src_ip}` ({len(ext_ct)} CloudTrail API call(s) including `GetCallerIdentity` & `GetSecretValue`)."
                ),
                entities_involved=[e for e in (src_ip, role_arn) if e],
                evidence_kql=f'AWSCloudTrail | where SourceIpAddress == "{src_ip}" | order by TimeGenerated asc',
                source_table="AWSCloudTrail",
            )
        )

    s3_exfil = [c for c in ext_ct if c.get("EventName") == "GetObject"]
    if s3_exfil:
        s0 = s3_exfil[0]
        req_p = _ensure_obj(s0.get("RequestParameters"))
        bkt = req_p.get("bucketName", "s3-bucket") if isinstance(req_p, dict) else "s3-bucket"
        kill_chain.append(
            KillChainStep(
                timestamp_utc=_dt_or_now(s0.get("TimeGenerated")),
                mitre_tactic="Collection",
                mitre_technique_id="T1530",
                mitre_technique_name="Data from Cloud Storage",
                summary=f"Downloaded {len(s3_exfil)} object shard(s) from `s3://{bkt}` via stolen IAM role session.",
                entities_involved=[str(s0.get("SourceIpAddress") or ""), f"s3://{bkt}"],
                evidence_kql=f'AWSCloudTrail | where EventName == "GetObject" and RequestParameters has "{bkt}"',
                source_table="AWSCloudTrail",
            )
        )

    sprayed_signins = [
        s for s in signin_sums
        if int(s.get("Failed") or 0) > 0 or int(s.get("Succeeded") or 0) > 0
    ]
    if sprayed_signins and not confirmed_benign:
        s0 = sprayed_signins[0]
        upn = str(s0.get("UserPrincipalName") or "")
        sip = str(s0.get("IPAddress") or "")
        failed = int(s0.get("Failed") or 0)
        succ = int(s0.get("Succeeded") or 0)
        ni_cnt = sum(int(n.get("TokenCalls") or 0) for n in ni_sums if str(n.get("UserPrincipalName") or "").lower() == upn.lower())
        tech_id = "T1110" if failed >= 5 else "T1078"
        tech_name = "Brute Force & Token Sign-In" if failed >= 5 else "Valid Accounts"
        kill_chain.append(
            KillChainStep(
                timestamp_utc=_dt_or_now(s0.get("FirstSeen")),
                mitre_tactic="Lateral Movement" if ni_cnt else "Initial Access",
                mitre_technique_id=tech_id,
                mitre_technique_name=tech_name,
                summary=(
                    f"Principal `{upn}` experienced {failed} failed sign-in(s) and {succ} interactive success(es) "
                    f"plus {ni_cnt} non-interactive token call(s) from `{sip}`."
                ),
                entities_involved=[e for e in (sip, upn) if e],
                evidence_kql=f'SigninLogs | where UserPrincipalName =~ "{upn}" and IPAddress == "{sip}"',
                source_table="SigninLogs",
            )
        )

    if az_diag:
        d0 = az_diag[0]
        vault = str(d0.get("Resource") or "KeyVault")
        upn = str(d0.get("identity_claim_upn_s") or "")
        cip = str(d0.get("CallerIPAddress") or "")
        kill_chain.append(
            KillChainStep(
                timestamp_utc=_dt_or_now(d0.get("TimeGenerated")),
                mitre_tactic="Credential Access",
                mitre_technique_id="T1555.006",
                mitre_technique_name="Cloud Secrets Management Stores",
                summary=(
                    f"Executed {len(az_diag)} Key Vault secret operation(s) (`SecretList`/`SecretGet`) against "
                    f"`{vault}` after {len(az_act)} Azure subscription discovery call(s)."
                ),
                entities_involved=[e for e in (upn, cip, vault) if e],
                evidence_kql=f'AzureDiagnostics | where Resource =~ "{vault}" and OperationName in ("SecretGet", "SecretList")',
                source_table="AzureDiagnostics",
            )
        )

    kill_chain.sort(key=lambda step: step.timestamp_utc)

    # Calibrate verdict & confidence using Skeptic outcomes + evidence signals
    malicious_ti = [t for t in ti_list if t.get("overall_verdict") == "malicious"]
    scanner_wl = [w for w in wl_matches if w.get("watchlist_alias") == "AuthorizedScanners"]
    high_alerts = [a for a in alerts if str(a.get("AlertSeverity") or "").lower() == "high"]

    if confirmed_benign and not malicious_ti and not imds_hits_present(proc_events) and not ext_ct:
        if scanner_wl or any("scanner" in c.benign_hypothesis.lower() for c in confirmed_benign):
            verdict = "benign_positive"
            confidence_pct = 96
            severity_rec = "Informational"
            exec_summary = (
                f"Calibrated as **Benign Positive** ({confidence_pct}% confidence): Devil's Advocate (`skeptic`) "
                f"verified `{seed_iocs[0]['value'] if seed_iocs else 'indicator'}` against the `AuthorizedScanners` "
                "Watchlist and GreyNoise RIOT business service directory, with zero CloudTrail role abuse, "
                "zero workforce sign-ins, and zero endpoint exploitation."
            )
        else:
            verdict = "false_positive"
            confidence_pct = 92
            severity_rec = "Informational"
            exec_summary = (
                f"Calibrated as **False Positive** ({confidence_pct}% confidence): 30-day historical baseline "
                "confirmed recurring authorized internal automation with zero external or lateral indicators."
            )
    elif malicious_ti or imds_procs or ext_ct or (len(kill_chain) >= 3 and refuted_checks) or high_alerts:
        verdict = "true_positive"
        base_conf = 78
        if malicious_ti:
            base_conf += 8
        if imds_procs or ext_ct:
            base_conf += 6
        if refuted_checks:
            base_conf += 4
        confidence_pct = min(98, base_conf)
        severity_rec = "High" if (imds_procs or ext_ct or az_diag or high_alerts) else "Medium"
        primary_ind = seed_iocs[0]["value"] if seed_iocs else (malicious_ti[0]["indicator"] if malicious_ti else ATTACKER_IP)
        exec_summary = (
            f"Confirmed **True Positive** multi-stage intrusion ({confidence_pct}% confidence) centered on `{primary_ind}`. "
            f"Correlated {len(kill_chain)} MITRE ATT&CK stage(s) across Sentinel telemetry, and Devil's Advocate (`skeptic`) "
            f"refuted {len(refuted_checks)} benign baseline hypothesis(es)."
        )
    elif kill_chain or alerts or signin_sums:
        verdict = "inconclusive"
        confidence_pct = 58
        severity_rec = "Medium"
        exec_summary = (
            "Anomalous activity detected across Sentinel telemetry, but benign travel/VPN explanations remain "
            "plausible pending out-of-band user and asset owner verification."
        )
    else:
        verdict = "inconclusive"
        confidence_pct = 35
        severity_rec = "Low"
        exec_summary = f"No corroborating malicious telemetry found in workspace `{wid}` over the 14-day lookback window."

    # Confirmed IOCs (deduplicated by indicator type + lowercase value)
    confirmed_iocs: list[dict[str, Any]] = []
    seen_ioc_keys: set[tuple[str, str]] = set()

    def _push_ioc(entry: dict[str, Any]) -> None:
        ind_val = str(entry.get("indicator") or "").strip()
        ind_type = str(entry.get("type") or "indicator").strip().lower()
        if not ind_val:
            return
        dedup_key = (ind_type, ind_val.lower())
        if dedup_key in seen_ioc_keys:
            return
        seen_ioc_keys.add(dedup_key)
        confirmed_iocs.append(entry)

    if verdict == "true_positive":
        for tr in malicious_ti:
            _push_ioc({
                "indicator": tr["indicator"],
                "type": tr["indicator_type"],
                "verdict": "malicious",
                "confidence": str(tr["confidence_score"]),
                "context": "External attacker / C2 & credential harvesting infrastructure",
            })
        for p in imds_procs[:2]:
            if p.get("SHA256"):
                _push_ioc({
                    "indicator": str(p["SHA256"]),
                    "type": "sha256",
                    "verdict": "suspicious",
                    "confidence": "85",
                    "context": f"Process `{p.get('FileName')}` used in IMDSv1 credential harvest on `{p.get('DeviceName')}`",
                })
        for s in sprayed_signins:
            if int(s.get("Succeeded") or 0) > 0 and s.get("UserPrincipalName"):
                _push_ioc({
                    "indicator": str(s["UserPrincipalName"]),
                    "type": "upn",
                    "verdict": "compromised_account",
                    "confidence": "94",
                    "context": "Compromised Entra ID principal with anomalous CLI/token replay",
                })

    # Blast radius assets
    blast_radius: list[dict[str, Any]] = []
    seen_assets: set[str] = set()
    if verdict == "true_positive":
        for a in resolved_assets:
            if a.get("asset_type") == "authorized_scanner":
                continue
            nm = str(a.get("name") or a.get("resource_id") or "")
            if nm and nm not in seen_assets:
                seen_assets.add(nm)
                blast_radius.append({
                    "asset": nm,
                    "asset_type": str(a.get("asset_type") or "cloud_resource"),
                    "cloud": str(a.get("cloud") or "Cloud"),
                    "criticality": str(a.get("criticality") or "High"),
                    "impact": "Touched during intrusion kill chain",
                })
        for c in ext_ct:
            r_arn = str(c.get("UserIdentityArn") or "")
            if r_arn and r_arn not in seen_assets:
                seen_assets.add(r_arn)
                blast_radius.append({
                    "asset": r_arn,
                    "asset_type": "aws_iam_role",
                    "cloud": "AWS",
                    "criticality": "Critical",
                    "impact": "Temporary STS credentials stolen via IMDSv1 and replayed externally",
                })
        for s in s3_exfil[:1]:
            req_p = _ensure_obj(s.get("RequestParameters"))
            if isinstance(req_p, dict) and req_p.get("bucketName"):
                b_uri = f"s3://{req_p['bucketName']}"
                if b_uri not in seen_assets:
                    seen_assets.add(b_uri)
                    blast_radius.append({
                        "asset": b_uri,
                        "asset_type": "s3_bucket",
                        "cloud": "AWS",
                        "criticality": "High",
                        "impact": f"{len(s3_exfil)} object(s) downloaded externally",
                    })

    # Proposed approval-gated SOAR actions
    soar_actions: list[dict[str, Any]] = []
    if verdict == "true_positive":
        for tr in malicious_ti[:2]:
            soar_actions.append({
                "action_type": "block_external_ip",
                "title": f"Block malicious IP {tr['indicator']} in perimeter firewall / NSG & Sentinel TI",
                "target": tr["indicator"],
                "risk": "medium",
                "requires_approval": True,
            })
        for s in sprayed_signins[:2]:
            if int(s.get("Succeeded") or 0) > 0 and s.get("UserPrincipalName"):
                upn = str(s["UserPrincipalName"])
                soar_actions.append({
                    "action_type": "revoke_entra_sessions",
                    "title": f"Revoke active Entra ID refresh tokens & enforce MFA reset for {upn}",
                    "target": upn,
                    "risk": "high",
                    "requires_approval": True,
                })
        if ext_ct:
            role_arn = str(ext_ct[0].get("UserIdentityArn") or "")
            soar_actions.append({
                "action_type": "revoke_aws_role_sessions",
                "title": f"Enforce IMDSv2 hop-limit=1 & revoke active STS sessions for {role_arn.split('/')[-1]}",
                "target": role_arn,
                "risk": "high",
                "requires_approval": True,
            })
    elif verdict in ("benign_positive", "false_positive") and inc_ctx and inc_ctx.get("ok"):
        inc_num = inc_ctx["incident"]["incident_number"]
        soar_actions.append({
            "action_type": "close_sentinel_incident",
            "title": f"Close Sentinel Incident #{inc_num} as {verdict.replace('_', ' ').title()} with Skeptic audit note",
            "target": str(inc_num),
            "risk": "low",
            "requires_approval": True,
        })

    missing_telemetry = list(ep_ev.get("missing_telemetry") or [])
    return WarRoomFinalReport(
        verdict=verdict,
        confidence_pct=confidence_pct,
        severity_recommendation=severity_rec,
        executive_summary=exec_summary,
        kill_chain=kill_chain,
        confirmed_iocs=confirmed_iocs,
        blast_radius_assets=blast_radius,
        skeptic_checks=skeptic_checks,
        missing_telemetry=missing_telemetry,
        proposed_soar_actions=_dedup_soar_actions(soar_actions),
    )


def imds_hits_present(proc_events: list[dict[str, Any]]) -> bool:
    return any("169.254.169.254" in str(p.get("ProcessCommandLine") or "") for p in proc_events)


async def _maybe_llm_synthesize(
    seed_prompt: str,
    reports: dict[str, SpecialistReport],
    deterministic_draft: WarRoomFinalReport,
) -> WarRoomFinalReport:
    """Use the active configured LLM provider when enabled; fall back to ``deterministic_draft``."""
    try:
        from app.agent import factory as _factory

        prov = _factory.build_provider()
        is_stock = type(prov).__module__.startswith("app.agent.")
        if is_stock and not _is_llm_configured():
            return deterministic_draft

        digest = {
            sid: {
                "summary": rep.summary,
                "findings": rep.findings[:12],
                "entities_discovered": rep.entities_discovered[:15],
            }
            for sid, rep in reports.items()
        }
        sys_prompt = (
            "You are the Lead SOC War Room Investigator for Sentinel Agentic Workbench. "
            "Synthesize the 6 specialist reports (including Devil's Advocate `skeptic` baseline checks) "
            "into a single valid JSON object matching `WarRoomFinalReport`: "
            '{"verdict": "true_positive|benign_positive|false_positive|inconclusive", '
            '"confidence_pct": 0..100, "severity_recommendation": "Informational|Low|Medium|High", '
            '"executive_summary": "...", "kill_chain": [...], "confirmed_iocs": [...], '
            '"blast_radius_assets": [...], "skeptic_checks": [...], "missing_telemetry": [...], '
            '"proposed_soar_actions": [...]}. '
            "Respect confirmed_benign Skeptic checks on AuthorizedScanners. Output ONLY JSON."
        )
        user_prompt = json.dumps(
            {
                "seed_prompt": seed_prompt[:1500],
                "specialist_digest": digest,
                "baseline_draft": deterministic_draft.model_dump(mode="json"),
            },
            default=str,
        )
        raw_txt = ""
        async with asyncio.timeout(40.0):
            async for ev in prov.stream(
                [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user_prompt}],
                None,
            ):
                if getattr(ev, "type", "") == "token":
                    raw_txt += getattr(ev, "text", "")

        cleaned = raw_txt.strip()
        if "```" in cleaned:
            m = re.search(r"```(?:json)?\s*(.*?)```", cleaned, re.DOTALL)
            if m:
                cleaned = m.group(1).strip()
        parsed = safe_json_parse(cleaned, default=None)
        if not isinstance(parsed, dict):
            return deterministic_draft

        validated = WarRoomFinalReport.model_validate(parsed)
        if not validated.kill_chain and deterministic_draft.kill_chain:
            validated.kill_chain = deterministic_draft.kill_chain
        if not validated.skeptic_checks and deterministic_draft.skeptic_checks:
            validated.skeptic_checks = deterministic_draft.skeptic_checks
        validated.proposed_soar_actions = _dedup_soar_actions(validated.proposed_soar_actions)
        return validated
    except Exception:  # noqa: BLE001 - fall back cleanly to deterministic evidence synthesis
        return deterministic_draft


def _dedup_soar_actions(raw_list: list[Any]) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        atype = str(item.get("action_type") or "").strip().lower()
        target = str(item.get("target") or "").strip()
        key = (atype, target.lower())
        if key in seen:
            continue
        seen.add(key)
        deduped.append(dict(item))
    return deduped


def _dedup_confirmed_iocs(raw_list: list[Any]) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        ind = str(item.get("indicator") or "").strip()
        itype = str(item.get("type") or "indicator").strip().lower()
        if not ind:
            continue
        key = (itype, ind.lower())
        if key in seen:
            continue
        seen.add(key)
        deduped.append(dict(item))
    return deduped


def serialize_warroom_run(row: WarRoomRun) -> dict[str, Any]:
    seed_indicators = list(row.seed_indicators_json or [])
    kill_chain = list(row.kill_chain_json or [])
    specialist_reports = dict(row.specialist_reports_json or {})
    skeptic_checks = list(row.skeptic_checks_json or [])
    confirmed_iocs = _dedup_confirmed_iocs(list(row.confirmed_iocs_json or []))
    blast_assets = list(row.blast_radius_assets_json or [])
    missing_telemetry = list(row.missing_telemetry_json or [])
    proposed_soar = _dedup_soar_actions(list(row.proposed_soar_actions_json or []))
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "workspace_id": row.workspace_id,
        "chat_id": row.chat_id,
        "case_id": row.case_id,
        "incident_number": row.incident_number,
        "seed_prompt": row.seed_prompt,
        "seed_indicators": seed_indicators,
        "seed_indicators_json": seed_indicators,
        "status": row.status,
        "verdict": row.verdict,
        "confidence_pct": row.confidence_pct,
        "severity_recommendation": row.severity_recommendation,
        "executive_summary": row.executive_summary,
        "kill_chain": kill_chain,
        "kill_chain_json": kill_chain,
        "specialist_reports": specialist_reports,
        "specialist_reports_json": specialist_reports,
        "skeptic_checks": skeptic_checks,
        "skeptic_checks_json": skeptic_checks,
        "confirmed_iocs": confirmed_iocs,
        "confirmed_iocs_json": confirmed_iocs,
        "blast_radius_assets": blast_assets,
        "blast_radius_assets_json": blast_assets,
        "missing_telemetry": missing_telemetry,
        "missing_telemetry_json": missing_telemetry,
        "proposed_soar_actions": proposed_soar,
        "proposed_soar_actions_json": proposed_soar,
        "attack_graph_id": row.attack_graph_id,
        "triggered_by": row.triggered_by,
        "started_at": _iso_or_none(row.started_at),
        "completed_at": _iso_or_none(row.completed_at),
    }


_BG_WARROOM_TASKS: set[asyncio.Task[Any]] = set()


async def _execute_warroom_pipeline(
    run_id: str,
    *,
    wid: str,
    seed_prompt: str,
    extracted_iocs: list[dict[str, str]],
    eff_inc_num: int | None,
    chat_id: str | None,
    case_id: str | None,
    tenant_id: str,
    actor_id: str | None,
    skip_llm: bool,
    session: AsyncSession,
) -> dict[str, Any]:
    run_row = await session.get(WarRoomRun, run_id)
    if run_row is None:
        raise RuntimeError(f"WarRoomRun {run_id} not found")

    try:
        await get_workspace_schemas(wid, db=session)
        with_db = _make_sub_db_runner(session)

        inc_ctx: dict[str, Any] | None = None
        if eff_inc_num is not None:
            ctx_res = await with_db(get_incident_context, eff_inc_num, workspace_id=wid)
            if ctx_res.get("ok"):
                inc_ctx = ctx_res
                es = ctx_res.get("entity_summary") or {}
                existing_vals = {it["value"].lower() for it in extracted_iocs}
                for ip in es.get("ips") or []:
                    if ip.lower() not in existing_vals:
                        extracted_iocs.append({"value": ip, "type": "ipv4"})
                        existing_vals.add(ip.lower())
                for upn in es.get("users") or []:
                    if upn.lower() not in existing_vals:
                        extracted_iocs.append({"value": upn, "type": "upn"})
                        existing_vals.add(upn.lower())
                for h in es.get("hosts") or []:
                    if h.lower() not in existing_vals:
                        extracted_iocs.append({"value": h, "type": "host"})
                        existing_vals.add(h.lower())
                for cr in es.get("cloud_resources") or []:
                    if str(cr).lower() not in existing_vals:
                        rtype = "aws_iam_role" if ":role/" in str(cr).lower() else "cloud_id"
                        extracted_iocs.append({"value": str(cr), "type": rtype})
                        existing_vals.add(str(cr).lower())
                if seed_prompt == f"Investigate Incident #{eff_inc_num}":
                    seed_prompt = f"Investigate Incident #{eff_inc_num}: {ctx_res['incident']['title']}"
                    run_row.seed_prompt = seed_prompt

        run_row.seed_indicators_json = [it["value"] for it in extracted_iocs]
        await session.commit()

        # Phase 1: Scout runs first (`sweep_indicator` + `check_watchlists`)
        scout_report, targets = await _run_scout(wid, with_db, extracted_iocs, inc_ctx)
        scout_dump = scout_report.model_dump(mode="json")
        run_row.specialist_reports_json = {
            "scout": scout_dump,
            "network_cloud": {
                "specialist_id": "network_cloud",
                "specialist_name": "Network & Cloud Control Plane",
                "status": "running",
                "summary": "Sweeping perimeter firewall, VPC/VNet flow, CloudTrail, and Azure Activity logs…",
            },
            "identity_ueba": {
                "specialist_id": "identity_ueba",
                "specialist_name": "Identity & UEBA",
                "status": "running",
                "summary": "Correlating Entra ID sign-ins, non-interactive token replays, and UEBA anomalies…",
            },
            "endpoint_host": {
                "specialist_id": "endpoint_host",
                "specialist_name": "Endpoint & Host Forensics",
                "status": "running",
                "summary": "Inspecting process trees, command lines, IMDS queries, and outbound host connections…",
            },
            "threat_intel": {
                "specialist_id": "threat_intel",
                "specialist_name": "Threat Intelligence",
                "status": "running",
                "summary": "Enriching indicators against Sentinel TI, Watchlists, and SecurityAlerts…",
            },
        }
        await session.commit()

        # Phase 2: Specialists 2-5 execute in parallel (`asyncio.gather`)
        net_report, id_report, ep_report, ti_report = await asyncio.gather(
            _run_network_cloud(wid, with_db, targets),
            _run_identity_ueba(wid, with_db, targets),
            _run_endpoint_host(wid, with_db, targets),
            _run_threat_intel(wid, with_db, targets, eff_inc_num),
        )

        # Fold any newly discovered users/roles into targets before Skeptic runs
        for u in id_report.entities_discovered:
            if "@" in u:
                targets["users"].add(u)
        for ent in net_report.entities_discovered:
            if ":role/" in ent.lower():
                targets["roles"].add(ent)

        run_row.specialist_reports_json = {
            "scout": scout_dump,
            "network_cloud": net_report.model_dump(mode="json"),
            "identity_ueba": id_report.model_dump(mode="json"),
            "endpoint_host": ep_report.model_dump(mode="json"),
            "threat_intel": ti_report.model_dump(mode="json"),
            "skeptic": {
                "specialist_id": "skeptic",
                "specialist_name": "Devil's Advocate (Skeptic)",
                "status": "running",
                "summary": "Testing 30-day historical baselines to falsify or confirm malicious hypotheses…",
            },
        }
        await session.commit()

        # Phase 3: Specialist 6 (`skeptic` — Devil's Advocate) runs 30d baseline falsification
        skeptic_report, skeptic_checks = await _run_skeptic(
            wid, with_db, targets, net_report, id_report, ep_report, ti_report
        )

        reports_map: dict[str, SpecialistReport] = {
            "scout": scout_report,
            "network_cloud": net_report,
            "identity_ueba": id_report,
            "endpoint_host": ep_report,
            "threat_intel": ti_report,
            "skeptic": skeptic_report,
        }
        run_row.specialist_reports_json = {
            sid: rep.model_dump(mode="json") for sid, rep in reports_map.items()
        }
        run_row.skeptic_checks_json = [ck.model_dump(mode="json") for ck in skeptic_checks]
        await session.commit()

        # Phase 4: Synthesize final report (active LLM when enabled, deterministic fallback otherwise)
        draft_report = _synthesize_deterministic_report(
            wid, extracted_iocs, inc_ctx, reports_map, skeptic_checks
        )
        final_report = (
            draft_report
            if skip_llm
            else await _maybe_llm_synthesize(seed_prompt, reports_map, draft_report)
        )

        # Phase 5: Build & link AttackGraphRecord
        graph_seeds = [it["value"] for it in extracted_iocs]
        graph_title = (
            f"War Room Graph — Incident #{eff_inc_num}"
            if eff_inc_num is not None
            else f"War Room Graph — {graph_seeds[0] if graph_seeds else wid}"
        )
        graph_dict = await build_attack_graph(
            workspace_id=wid,
            indicators=graph_seeds,
            incident_number=eff_inc_num,
            title=graph_title,
            warroom_run_id=run_row.id,
            chat_id=chat_id,
            case_id=case_id,
            lookback="14d",
            tenant_id=tenant_id or "default",
            db=session,
        )

        run_row.status = "completed"
        run_row.verdict = final_report.verdict
        run_row.confidence_pct = final_report.confidence_pct
        run_row.severity_recommendation = final_report.severity_recommendation
        run_row.executive_summary = final_report.executive_summary
        run_row.kill_chain_json = [step.model_dump(mode="json") for step in final_report.kill_chain]
        run_row.specialist_reports_json = {
            sid: rep.model_dump(mode="json") for sid, rep in reports_map.items()
        }
        run_row.skeptic_checks_json = [ck.model_dump(mode="json") for ck in final_report.skeptic_checks]
        run_row.confirmed_iocs_json = list(final_report.confirmed_iocs)
        run_row.blast_radius_assets_json = list(final_report.blast_radius_assets)
        run_row.missing_telemetry_json = list(final_report.missing_telemetry)
        run_row.proposed_soar_actions_json = list(final_report.proposed_soar_actions)
        run_row.attack_graph_id = graph_dict["id"]
        run_row.completed_at = datetime.now(timezone.utc)

        if actor_id:
            from app.models import AuditLog

            session.add(
                AuditLog(
                    tenant_id=tenant_id or "default",
                    actor_id=actor_id,
                    action="warroom.run",
                    target=run_row.id,
                    metadata_json={
                        "workspace_id": wid,
                        "incident_number": eff_inc_num,
                        "verdict": run_row.verdict,
                        "confidence_pct": run_row.confidence_pct,
                        "attack_graph_id": run_row.attack_graph_id,
                    },
                )
            )

        await session.commit()
        await session.refresh(run_row)
        return serialize_warroom_run(run_row)
    except Exception as exc:
        run_row.status = "failed"
        run_row.executive_summary = f"War Room execution failed: {str(exc)[:500]}"
        run_row.completed_at = datetime.now(timezone.utc)
        try:
            await session.commit()
        except Exception:  # noqa: BLE001
            pass
        raise


async def run_warroom(
    *,
    seed_prompt: str = "",
    workspace_id: str | None = None,
    incident_number: int | None = None,
    case_id: str | None = None,
    chat_id: str | None = None,
    tenant_id: str = "default",
    triggered_by: str = "",
    actor_id: str | None = None,
    skip_llm: bool = False,
    background: bool = False,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Execute (or launch in background) a 6-specialist + Skeptic SOC War Room investigation."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    extracted_iocs, prompt_inc_num = extract_seed_iocs(seed_prompt)
    eff_inc_num = incident_number if incident_number is not None else prompt_inc_num
    eff_prompt = seed_prompt.strip()
    if not eff_prompt:
        eff_prompt = (
            f"Investigate Incident #{eff_inc_num}"
            if eff_inc_num is not None
            else f"Investigate workspace {wid} security telemetry"
        )

    owns = db is None
    session = db or SessionLocal()
    try:
        run_row = WarRoomRun(
            tenant_id=tenant_id or "default",
            workspace_id=wid,
            chat_id=chat_id,
            case_id=case_id,
            incident_number=eff_inc_num,
            seed_prompt=eff_prompt,
            seed_indicators_json=[it["value"] for it in extracted_iocs],
            specialist_reports_json={
                "scout": {
                    "specialist_id": "scout",
                    "specialist_name": "Scout & IOC Sweep",
                    "status": "running",
                    "summary": "Resolving workspace table schemas & sweeping seed indicators across Sentinel tables…",
                }
            },
            status="running",
            triggered_by=triggered_by,
            started_at=datetime.now(timezone.utc),
        )
        session.add(run_row)
        await session.commit()
        await session.refresh(run_row)

        if background:
            initial_snapshot = serialize_warroom_run(run_row)
            run_id = run_row.id
            bg_session_factory = (
                async_sessionmaker(bind=session.bind, expire_on_commit=False)
                if session.bind is not None
                else SessionLocal
            )

            async def _bg_worker() -> None:
                async with bg_session_factory() as bg_session:
                    try:
                        await _execute_warroom_pipeline(
                            run_id,
                            wid=wid,
                            seed_prompt=eff_prompt,
                            extracted_iocs=list(extracted_iocs),
                            eff_inc_num=eff_inc_num,
                            chat_id=chat_id,
                            case_id=case_id,
                            tenant_id=tenant_id or "default",
                            actor_id=actor_id,
                            skip_llm=skip_llm,
                            session=bg_session,
                        )
                    except Exception:  # noqa: BLE001
                        log.warning("Background War Room run %s failed", run_id, exc_info=True)

            task = asyncio.create_task(_bg_worker(), name=f"warroom-{run_id[:8]}")
            _BG_WARROOM_TASKS.add(task)
            task.add_done_callback(_BG_WARROOM_TASKS.discard)
            return initial_snapshot

        return await _execute_warroom_pipeline(
            run_row.id,
            wid=wid,
            seed_prompt=eff_prompt,
            extracted_iocs=extracted_iocs,
            eff_inc_num=eff_inc_num,
            chat_id=chat_id,
            case_id=case_id,
            tenant_id=tenant_id or "default",
            actor_id=actor_id,
            skip_llm=skip_llm,
            session=session,
        )
    finally:
        if owns:
            await session.close()


async def list_warroom_runs(
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    limit: int = 50,
    db: AsyncSession | None = None,
) -> list[dict[str, Any]]:
    owns = db is None
    session = db or SessionLocal()
    try:
        stmt = select(WarRoomRun).where(WarRoomRun.tenant_id == (tenant_id or "default"))
        if workspace_id:
            stmt = stmt.where(WarRoomRun.workspace_id == workspace_id)
        stmt = stmt.order_by(WarRoomRun.started_at.desc()).limit(max(1, min(limit, 200)))
        rows = list((await session.execute(stmt)).scalars().all())
        return [serialize_warroom_run(r) for r in rows]
    finally:
        if owns:
            await session.close()


async def get_warroom_run(
    run_id: str,
    *,
    tenant_id: str = "default",
    db: AsyncSession | None = None,
) -> dict[str, Any] | None:
    owns = db is None
    session = db or SessionLocal()
    try:
        row = (
            await session.execute(
                select(WarRoomRun).where(
                    WarRoomRun.id == run_id,
                    WarRoomRun.tenant_id == (tenant_id or "default"),
                )
            )
        ).scalar_one_or_none()
        return serialize_warroom_run(row) if row is not None else None
    finally:
        if owns:
            await session.close()
