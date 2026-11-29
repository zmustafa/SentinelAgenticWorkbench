""""Attack in Progress?" Live Campaign & Wave Monitor service (`app/live_watch/service.py`).

Persists tenant-scoped watch campaigns to ``.data/live_watch_campaigns.json`` via
:mod:`app.core.jsonstore`, auto-seeds the default *Operation CloudPivot* demo campaign when
empty on demo-enabled workspaces, and runs bounded delta KQL probes across populated
Sentinel workspace tables via :func:`app.sentinel_mcp.kql_guard.execute_guarded_kql`.
"""
from __future__ import annotations

import math
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import jsonstore
from app.demo_catalog import (
    ATTACKER_IP,
    DEMO_WORKSPACE_ID,
    JUMP_HOST,
    VICTIM_HOST,
    VICTIM_INSTANCE_ID,
    VICTIM_ROLE_ARN,
    VICTIM_UPN,
    is_demo_loaded,
)
from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.registry import resolve_workspace

_PATH = Path(__file__).resolve().parents[2] / ".data" / "live_watch_campaigns.json"

DEMO_CAMPAIGN_ID = "demo-cloudpivot-wave-watch"
DEMO_CAMPAIGN_NAME = "Operation CloudPivot — Active Wave Watch"
MAX_POLL_HISTORY = 10
DEFAULT_FIRST_POLL_MINUTES = 360
MIN_DELTA_MINUTES = 5
MAX_DELTA_MINUTES = 1440


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _clean_str_list(values: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values or []:
        s = str(raw or "").strip()
        if not s:
            continue
        low = s.lower()
        if low in seen:
            continue
        seen.add(low)
        out.append(s)
    return out


def _kql_quote(val: str) -> str:
    escaped = str(val).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _kql_list(values: list[str]) -> str:
    return ", ".join(_kql_quote(v) for v in values)


def _default_demo_campaign_doc(tenant_id: str) -> dict[str, Any]:
    now_s = _iso_z(_now_utc())
    cid = DEMO_CAMPAIGN_ID if tenant_id == "default" else f"{DEMO_CAMPAIGN_ID}-{tenant_id[:12]}"
    return {
        "id": cid,
        "tenant_id": tenant_id,
        "workspace_id": DEMO_WORKSPACE_ID,
        "name": DEMO_CAMPAIGN_NAME,
        "description": (
            "Continuous multi-plane wave monitor tracking compromised EC2 & jump hosts, "
            "VIP/IAM credentials, and staging C2 infrastructure for Operation CloudPivot."
        ),
        "watched_hosts": [VICTIM_HOST, JUMP_HOST, VICTIM_INSTANCE_ID],
        "watched_accounts": [VICTIM_UPN, VICTIM_ROLE_ARN],
        "watched_ips": [ATTACKER_IP],
        "poll_interval_sec": 60,
        "enabled": True,
        "is_demo": True,
        "last_polled_at_utc": None,
        "last_status": "never_polled",
        "history": [],
        "created_at": now_s,
        "updated_at": now_s,
    }


def _should_auto_seed_demo(tenant_id: str, workspace_id: str | None = None) -> bool:
    if workspace_id == DEMO_WORKSPACE_ID:
        return True
    try:
        status = is_demo_loaded(tenant_id)
        if status.get("loaded"):
            return True
    except Exception:  # noqa: BLE001
        pass
    ws = resolve_workspace(workspace_id)
    return bool(ws and (ws.get("is_demo") or ws.get("id") == DEMO_WORKSPACE_ID))


def _ensure_demo_seeded(tenant_id: str, workspace_id: str | None = None) -> None:
    tid = tenant_id or "default"
    if not _should_auto_seed_demo(tid, workspace_id):
        return

    def _mutate(data: dict[str, Any]) -> Any:
        campaigns = data.setdefault("campaigns", {})
        dismissed = data.setdefault("dismissed_demo_tenants", {})
        has_tenant_campaigns = any(
            isinstance(c, dict) and str(c.get("tenant_id") or "default") == tid
            for c in campaigns.values()
        )
        if has_tenant_campaigns or dismissed.get(tid):
            return jsonstore.NO_CHANGE
        seed_doc = _default_demo_campaign_doc(tid)
        cid = seed_doc["id"]
        campaigns[cid] = seed_doc
        return None

    jsonstore.mutate_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}}, _mutate)


def seed_demo_campaign(tenant_id: str = "default") -> dict[str, Any]:
    """Explicitly seed/reset the Operation CloudPivot demo campaign on Demo Data load."""
    tid = tenant_id or "default"
    seed_doc = _default_demo_campaign_doc(tid)

    def _mutate(data: dict[str, Any]) -> None:
        campaigns = data.setdefault("campaigns", {})
        dismissed = data.setdefault("dismissed_demo_tenants", {})
        dismissed.pop(tid, None)
        campaigns[seed_doc["id"]] = seed_doc

    jsonstore.mutate_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}}, _mutate)
    return dict(seed_doc)


def has_demo_campaign(tenant_id: str = "default") -> bool:
    """Return True if a demo campaign is currently stored on disk for ``tenant_id``."""
    tid = tenant_id or "default"
    raw = jsonstore.read_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}})
    campaigns_map = (raw.get("campaigns") or {}) if isinstance(raw, dict) else {}
    return any(
        isinstance(c, dict)
        and str(c.get("tenant_id") or "default") == tid
        and (bool(c.get("is_demo")) or str(c.get("workspace_id") or "") == DEMO_WORKSPACE_ID)
        for c in campaigns_map.values()
    )


def purge_demo_campaigns(tenant_id: str = "default") -> int:
    """Remove all demo-scoped Live Watch campaigns for ``tenant_id``."""
    tid = tenant_id or "default"
    removed = 0

    def _mutate(data: dict[str, Any]) -> Any:
        nonlocal removed
        campaigns = data.setdefault("campaigns", {})
        dismissed = data.setdefault("dismissed_demo_tenants", {})
        for cid, cdoc in list(campaigns.items()):
            if not isinstance(cdoc, dict):
                continue
            if str(cdoc.get("tenant_id") or "default") != tid:
                continue
            if bool(cdoc.get("is_demo")) or str(cdoc.get("workspace_id") or "") == DEMO_WORKSPACE_ID:
                del campaigns[cid]
                removed += 1
        dismissed.pop(tid, None)
        return None

    jsonstore.mutate_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}}, _mutate)
    return removed


def list_campaigns(
    tenant_id: str = "default",
    *,
    workspace_id: str | None = None,
) -> list[dict[str, Any]]:
    tid = tenant_id or "default"
    _ensure_demo_seeded(tid, workspace_id)
    raw = jsonstore.read_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}})
    campaigns_map = (raw.get("campaigns") or {}) if isinstance(raw, dict) else {}
    out: list[dict[str, Any]] = []
    for cid, cdoc in campaigns_map.items():
        if not isinstance(cdoc, dict):
            continue
        if str(cdoc.get("tenant_id") or "default") != tid:
            continue
        if workspace_id and str(cdoc.get("workspace_id") or "") != workspace_id:
            continue
        item = dict(cdoc)
        item["id"] = str(item.get("id") or cid)
        item["history"] = list(item.get("history") or [])[:MAX_POLL_HISTORY]
        out.append(item)
    out.sort(key=lambda c: (not bool(c.get("is_demo")), str(c.get("created_at") or "")))
    return out


def get_campaign(tenant_id: str, campaign_id: str) -> dict[str, Any] | None:
    tid = tenant_id or "default"
    _ensure_demo_seeded(tid)
    raw = jsonstore.read_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}})
    cdoc = ((raw.get("campaigns") or {}) if isinstance(raw, dict) else {}).get(campaign_id)
    if not isinstance(cdoc, dict) or str(cdoc.get("tenant_id") or "default") != tid:
        return None
    item = dict(cdoc)
    item["id"] = str(item.get("id") or campaign_id)
    item["history"] = list(item.get("history") or [])[:MAX_POLL_HISTORY]
    return item


def create_campaign(
    tenant_id: str,
    *,
    name: str,
    workspace_id: str | None = None,
    description: str | None = "",
    watched_hosts: list[str] | None = None,
    watched_accounts: list[str] | None = None,
    watched_ips: list[str] | None = None,
    poll_interval_sec: int | None = 60,
) -> dict[str, Any]:
    tid = tenant_id or "default"
    clean_name = (name or "").strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Campaign name must not be empty.")

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    cid = f"lw-{uuid.uuid4().hex[:12]}"
    now_s = _iso_z(_now_utc())
    interval = max(10, min(int(poll_interval_sec or 60), 86400))

    doc: dict[str, Any] = {
        "id": cid,
        "tenant_id": tid,
        "workspace_id": wid,
        "name": clean_name,
        "description": str(description or "").strip(),
        "watched_hosts": _clean_str_list(watched_hosts),
        "watched_accounts": _clean_str_list(watched_accounts),
        "watched_ips": _clean_str_list(watched_ips),
        "poll_interval_sec": interval,
        "enabled": True,
        "is_demo": False,
        "last_polled_at_utc": None,
        "last_status": "never_polled",
        "history": [],
        "created_at": now_s,
        "updated_at": now_s,
    }

    def _mutate(data: dict[str, Any]) -> None:
        campaigns = data.setdefault("campaigns", {})
        campaigns[cid] = doc

    jsonstore.mutate_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}}, _mutate)
    return dict(doc)


def update_campaign(
    tenant_id: str,
    campaign_id: str,
    updates: dict[str, Any],
) -> dict[str, Any]:
    tid = tenant_id or "default"
    _ensure_demo_seeded(tid)
    updated_doc: dict[str, Any] = {}

    def _mutate(data: dict[str, Any]) -> Any:
        campaigns = data.setdefault("campaigns", {})
        existing = campaigns.get(campaign_id)
        if not isinstance(existing, dict) or str(existing.get("tenant_id") or "default") != tid:
            return jsonstore.NO_CHANGE
        merged = dict(existing)
        if "name" in updates and updates["name"] is not None:
            nm = str(updates["name"]).strip()
            if not nm:
                raise HTTPException(status_code=400, detail="Campaign name must not be empty.")
            merged["name"] = nm
        if "description" in updates and updates["description"] is not None:
            merged["description"] = str(updates["description"]).strip()
        if "workspace_id" in updates and updates["workspace_id"]:
            merged["workspace_id"] = str(updates["workspace_id"]).strip()
        if "watched_hosts" in updates and updates["watched_hosts"] is not None:
            merged["watched_hosts"] = _clean_str_list(updates["watched_hosts"])
        if "watched_accounts" in updates and updates["watched_accounts"] is not None:
            merged["watched_accounts"] = _clean_str_list(updates["watched_accounts"])
        if "watched_ips" in updates and updates["watched_ips"] is not None:
            merged["watched_ips"] = _clean_str_list(updates["watched_ips"])
        if "poll_interval_sec" in updates and updates["poll_interval_sec"] is not None:
            merged["poll_interval_sec"] = max(10, min(int(updates["poll_interval_sec"]), 86400))
        if "enabled" in updates and updates["enabled"] is not None:
            merged["enabled"] = bool(updates["enabled"])
        merged["updated_at"] = _iso_z(_now_utc())
        campaigns[campaign_id] = merged
        updated_doc.update(merged)
        return None

    jsonstore.mutate_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}}, _mutate)
    if not updated_doc:
        raise HTTPException(status_code=404, detail=f"Live watch campaign '{campaign_id}' not found.")
    return updated_doc


def delete_campaign(tenant_id: str, campaign_id: str) -> bool:
    tid = tenant_id or "default"
    _ensure_demo_seeded(tid)
    deleted = False

    def _mutate(data: dict[str, Any]) -> Any:
        nonlocal deleted
        campaigns = data.setdefault("campaigns", {})
        existing = campaigns.get(campaign_id)
        if not isinstance(existing, dict) or str(existing.get("tenant_id") or "default") != tid:
            return jsonstore.NO_CHANGE
        if existing.get("is_demo"):
            data.setdefault("dismissed_demo_tenants", {})[tid] = True
        del campaigns[campaign_id]
        deleted = True
        return None

    jsonstore.mutate_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}}, _mutate)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Live watch campaign '{campaign_id}' not found.")
    return True


def _resolve_poll_window(
    campaign: dict[str, Any],
    *,
    window_minutes: int | None = None,
    since_utc: str | None = None,
    now_utc: datetime | None = None,
) -> tuple[datetime, datetime, str]:
    end_dt = (now_utc or _now_utc()).astimezone(timezone.utc)

    if window_minutes is not None:
        mins = max(1, min(int(window_minutes), 10080))
        start_dt = end_dt - timedelta(minutes=mins)
    elif since_utc:
        parsed_since = to_utc_datetime(since_utc)
        if parsed_since is None:
            raise HTTPException(status_code=400, detail=f"Invalid since_utc timestamp '{since_utc}'.")
        raw_mins = math.ceil(max(1.0, (end_dt - parsed_since).total_seconds()) / 60.0)
        mins = max(MIN_DELTA_MINUTES, min(MAX_DELTA_MINUTES, raw_mins))
        start_dt = end_dt - timedelta(minutes=mins)
    else:
        last_polled = to_utc_datetime(campaign.get("last_polled_at_utc"))
        if last_polled is None:
            mins = DEFAULT_FIRST_POLL_MINUTES
        else:
            raw_mins = math.ceil(max(1.0, (end_dt - last_polled).total_seconds()) / 60.0)
            mins = max(MIN_DELTA_MINUTES, min(MAX_DELTA_MINUTES, raw_mins))
        start_dt = end_dt - timedelta(minutes=mins)

    cushion_mins = mins + 10
    if cushion_mins >= 1440:
        iso_timespan = f"P{math.ceil(cushion_mins / 1440.0)}D"
    else:
        iso_timespan = f"PT{max(10, cushion_mins)}M"
    return start_dt, end_dt, iso_timespan


def _extract_entities_hit(rows: list[dict[str, Any]], candidates: list[str]) -> list[str]:
    if not rows or not candidates:
        return []
    blob = "\n".join(str(r) for r in rows).lower()
    matched: list[str] = []
    for cand in candidates:
        c_low = cand.lower()
        if c_low in blob:
            matched.append(cand)
            continue
        # Match EC2 instance short hex suffix e.g. i-0987fedc -> 0987fedc in DeviceId
        if c_low.startswith("i-") and len(c_low) > 4 and c_low[2:] in blob:
            matched.append(cand)
            continue
        # Match IAM role short name from ARN
        if ":role/" in c_low and c_low.rsplit(":role/", 1)[-1] in blob:
            matched.append(cand)
    return matched


def _latest_row_timestamp(rows: list[dict[str, Any]], fallback_iso: str) -> str:
    best_dt: datetime | None = None
    best_raw = fallback_iso
    for r in rows:
        raw_ts = r.get("TimeGenerated")
        dt = to_utc_datetime(raw_ts)
        if dt is not None and (best_dt is None or dt > best_dt):
            best_dt = dt
            best_raw = _iso_z(dt)
    return best_raw


def _build_process_kql(
    table_name: str,
    col_set: set[str],
    hosts: list[str],
    start_iso: str,
    end_iso: str,
) -> str:
    if table_name == "DeviceProcessEvents":
        host_clauses = [f"DeviceName in~ ({_kql_list(hosts)})"]
        ec2_suffixes = [h[2:] for h in hosts if h.lower().startswith("i-") and len(h) > 4]
        if ec2_suffixes and "DeviceId" in col_set:
            host_clauses.append(f"DeviceId has_any ({_kql_list(ec2_suffixes)})")
        host_pred = " or ".join(host_clauses)
        susp_pred = (
            'ProcessCommandLine has_any ("/dev/shm", "169.254.169.254", "curl", "wget", '
            '"base64", "whoami", "Hidden", "Get-AzKeyVault", "Get-AzKeyVaultSecret") '
            'or ProcessCommandLine contains "-enc" '
            'or FileName in~ ("curl", "wget", "whoami") '
            'or (InitiatingProcessFileName in~ ("java", "java.exe", "w3wp", "w3wp.exe", "nginx", "tomcat", "httpd", "apache2") '
            'and FileName in~ ("sh", "bash", "dash", "cmd.exe", "powershell.exe", "pwsh", "env", "python", "python3", "perl")) '
            'or InitiatingProcessCommandLine contains ".jsp"'
        )
        return (
            "DeviceProcessEvents\n"
            f'| where TimeGenerated >= datetime("{start_iso}") and TimeGenerated <= datetime("{end_iso}")\n'
            f"| where ({host_pred})\n"
            f"| where ({susp_pred})\n"
            "| order by TimeGenerated desc\n"
            "| take 50"
        )

    # Syslog fallback for Linux hosts without MDE
    host_col = "Computer" if "Computer" in col_set else ("HostName" if "HostName" in col_set else "")
    msg_col = "SyslogMessage" if "SyslogMessage" in col_set else ""
    if not host_col or not msg_col:
        return ""
    return (
        "Syslog\n"
        f'| where TimeGenerated >= datetime("{start_iso}") and TimeGenerated <= datetime("{end_iso}")\n'
        f"| where {host_col} in~ ({_kql_list(hosts)})\n"
        f'| where ({msg_col} has_any ("/dev/shm", "169.254.169.254", "curl", "wget", "base64", "whoami", "jsp") '
        f'or {msg_col} contains "-enc")\n'
        "| order by TimeGenerated desc\n"
        "| take 50"
    )


def _build_identity_kql(
    table_name: str,
    col_set: set[str],
    accounts: list[str],
    ips: list[str],
    start_iso: str,
    end_iso: str,
) -> str:
    clauses: list[str] = []
    entra_accounts = [a for a in accounts if not a.lower().startswith("arn:aws:")]
    if table_name in ("AADServicePrincipalSignInLogs", "AADManagedIdentitySignInLogs"):
        if entra_accounts and "ServicePrincipalName" in col_set:
            clauses.append(f"ServicePrincipalName in~ ({_kql_list(entra_accounts)})")
        if entra_accounts and "ServicePrincipalId" in col_set:
            clauses.append(f"ServicePrincipalId in~ ({_kql_list(entra_accounts)})")
        if ips and "IPAddress" in col_set:
            clauses.append(f"IPAddress in~ ({_kql_list(ips)})")
    else:
        if entra_accounts and "UserPrincipalName" in col_set:
            clauses.append(f"UserPrincipalName in~ ({_kql_list(entra_accounts)})")
            short_users = [a for a in entra_accounts if "@" not in a and "\\" not in a]
            for su in short_users:
                clauses.append(f"UserPrincipalName startswith {_kql_quote(su + '@')}")
        if ips and "IPAddress" in col_set:
            clauses.append(f"IPAddress in~ ({_kql_list(ips)})")
    if not clauses:
        return ""
    return (
        f"{table_name}\n"
        f'| where TimeGenerated >= datetime("{start_iso}") and TimeGenerated <= datetime("{end_iso}")\n'
        f"| where ({' or '.join(clauses)})\n"
        "| order by TimeGenerated desc\n"
        "| take 50"
    )


def _build_cloud_kql(
    table_name: str,
    col_set: set[str],
    accounts: list[str],
    ips: list[str],
    start_iso: str,
    end_iso: str,
) -> str:
    clauses: list[str] = []
    if table_name == "AWSCloudTrail":
        if accounts:
            if "UserIdentityArn" in col_set:
                clauses.append(f"UserIdentityArn in~ ({_kql_list(accounts)})")
            role_names = [
                a.rsplit("/", 1)[-1] if ":role/" in a.lower() else a
                for a in accounts
                if "@" not in a
            ]
            if role_names and "UserIdentityUserName" in col_set:
                clauses.append(f"UserIdentityUserName in~ ({_kql_list(role_names)})")
        if ips and "SourceIpAddress" in col_set:
            clauses.append(f"SourceIpAddress in~ ({_kql_list(ips)})")
    elif table_name == "AzureActivity":
        entra_accounts = [a for a in accounts if not a.lower().startswith("arn:aws:")]
        if entra_accounts and "Caller" in col_set:
            clauses.append(f"Caller in~ ({_kql_list(entra_accounts)})")
            for su in (a for a in entra_accounts if "@" not in a and "\\" not in a):
                clauses.append(f"Caller startswith {_kql_quote(su + '@')}")
    elif table_name == "OfficeActivity":
        entra_accounts = [a for a in accounts if not a.lower().startswith("arn:aws:")]
        if entra_accounts and "UserId" in col_set:
            clauses.append(f"UserId in~ ({_kql_list(entra_accounts)})")
        if ips and "ClientIP" in col_set:
            clauses.append(f"ClientIP in~ ({_kql_list(ips)})")
            for single_ip in ips[:15]:
                clauses.append(f'ClientIP startswith {_kql_quote(single_ip + ":")}')
    elif table_name == "CloudAppEvents":
        entra_accounts = [a for a in accounts if not a.lower().startswith("arn:aws:")]
        if entra_accounts and "AccountDisplayName" in col_set:
            clauses.append(f"AccountDisplayName in~ ({_kql_list(entra_accounts)})")
        if entra_accounts and "AccountId" in col_set:
            clauses.append(f"AccountId in~ ({_kql_list(entra_accounts)})")
        if ips and "IPAddress" in col_set:
            clauses.append(f"IPAddress in~ ({_kql_list(ips)})")
    elif table_name == "StorageBlobLogs":
        if ips and "CallerIpAddress" in col_set:
            clauses.append(f"CallerIpAddress in~ ({_kql_list(ips)})")

    if not clauses:
        return ""
    return (
        f"{table_name}\n"
        f'| where TimeGenerated >= datetime("{start_iso}") and TimeGenerated <= datetime("{end_iso}")\n'
        f"| where ({' or '.join(clauses)})\n"
        "| order by TimeGenerated desc\n"
        "| take 50"
    )


def _build_perimeter_kql(
    table_name: str,
    schema: dict[str, Any],
    ips: list[str],
    start_iso: str,
    end_iso: str,
) -> str:
    if not ips:
        return ""
    ip_cols = list(schema.get("ip_columns") or [])
    if not ip_cols:
        col_set = {str(c.get("name") or "") for c in (schema.get("columns") or [])}
        ip_cols = [
            c
            for c in ("SourceIP", "DestinationIP", "SrcIpAddr", "DstIpAddr", "ClientIp", "ClientIP")
            if c in col_set
        ]
    if not ip_cols:
        return ""
    clauses = [f"{col} in~ ({_kql_list(ips)})" for col in ip_cols]
    return (
        f"{table_name}\n"
        f'| where TimeGenerated >= datetime("{start_iso}") and TimeGenerated <= datetime("{end_iso}")\n'
        f"| where ({' or '.join(clauses)})\n"
        "| order by TimeGenerated desc\n"
        "| take 50"
    )


async def poll_campaign(
    tenant_id: str,
    campaign_id: str,
    *,
    window_minutes: int | None = None,
    since_utc: str | None = None,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Run bounded KQL wave-detection probes across all 5 telemetry planes for ``campaign_id``."""
    started = time.perf_counter()
    tid = tenant_id or "default"
    campaign = get_campaign(tid, campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail=f"Live watch campaign '{campaign_id}' not found.")

    wid = str(campaign.get("workspace_id") or DEMO_WORKSPACE_ID)
    hosts = _clean_str_list(campaign.get("watched_hosts"))
    accounts = _clean_str_list(campaign.get("watched_accounts"))
    ips = _clean_str_list(campaign.get("watched_ips"))
    all_entities = _clean_str_list([*hosts, *accounts, *ips])

    start_dt, end_dt, iso_timespan = _resolve_poll_window(
        campaign,
        window_minutes=window_minutes,
        since_utc=since_utc,
    )
    start_iso = _iso_z(start_dt)
    end_iso = _iso_z(end_dt)

    schemas = await get_workspace_schemas(wid, db=db)
    schema_by_table: dict[str, dict[str, Any]] = {
        str(s.get("table_name") or ""): s
        for s in schemas
        if str(s.get("plan") or "Analytics") == "Analytics"
    }

    probes: list[tuple[str, str, str]] = []

    # 1) Process & Webshell/IMDS Execution (DeviceProcessEvents / Syslog)
    if hosts:
        for proc_tbl in ("DeviceProcessEvents", "Syslog"):
            sch = schema_by_table.get(proc_tbl)
            if not sch:
                continue
            col_set = {str(c.get("name") or "") for c in (sch.get("columns") or [])}
            kql = _build_process_kql(proc_tbl, col_set, hosts, start_iso, end_iso)
            if kql:
                probes.append(("process_execution", proc_tbl, kql))

    # 2) New Alerts & Incidents (SecurityAlert)
    if all_entities and "SecurityAlert" in schema_by_table:
        sa_sch = schema_by_table["SecurityAlert"]
        sa_cols = {str(c.get("name") or "") for c in (sa_sch.get("columns") or [])}
        sa_clauses: list[str] = []
        if "CompromisedEntity" in sa_cols:
            sa_clauses.append(f"CompromisedEntity in~ ({_kql_list(all_entities)})")
        if "Entities" in sa_cols:
            sa_clauses.append(f"Entities has_any ({_kql_list(all_entities)})")
        if "ExtendedProperties" in sa_cols:
            sa_clauses.append(f"ExtendedProperties has_any ({_kql_list(all_entities)})")
        if sa_clauses:
            sa_kql = (
                "SecurityAlert\n"
                f'| where TimeGenerated >= datetime("{start_iso}") and TimeGenerated <= datetime("{end_iso}")\n'
                f"| where ({' or '.join(sa_clauses)})\n"
                "| order by TimeGenerated desc\n"
                "| take 50"
            )
            probes.append(("security_alerts", "SecurityAlert", sa_kql))

    # 3) Identity & Token Activity (SigninLogs, Non-Interactive, Service Principals, Managed Identities)
    if accounts or ips:
        for id_tbl in (
            "SigninLogs",
            "AADNonInteractiveUserSignInLogs",
            "AADServicePrincipalSignInLogs",
            "AADManagedIdentitySignInLogs",
        ):
            sch = schema_by_table.get(id_tbl)
            if not sch:
                continue
            col_set = {str(c.get("name") or "") for c in (sch.get("columns") or [])}
            kql = _build_identity_kql(id_tbl, col_set, accounts, ips, start_iso, end_iso)
            if kql:
                probes.append(("identity_token", id_tbl, kql))

    # 4) Cloud & M365/SaaS Control/Data Plane (AzureActivity, OfficeActivity, CloudAppEvents, StorageBlobLogs, AWSCloudTrail)
    if accounts or ips:
        for cloud_tbl in ("AzureActivity", "OfficeActivity", "CloudAppEvents", "StorageBlobLogs", "AWSCloudTrail"):
            sch = schema_by_table.get(cloud_tbl)
            if not sch:
                continue
            col_set = {str(c.get("name") or "") for c in (sch.get("columns") or [])}
            kql = _build_cloud_kql(cloud_tbl, col_set, accounts, ips, start_iso, end_iso)
            if kql:
                probes.append(("cloud_control_plane", cloud_tbl, kql))

    # 5) Perimeter / Firewall / WAF (CommonSecurityLog, AZFWNetworkRule, AZFWApplicationRule, AWSWAF)
    if ips:
        for net_tbl in ("CommonSecurityLog", "AZFWNetworkRule", "AZFWApplicationRule", "AWSWAF"):
            sch = schema_by_table.get(net_tbl)
            if not sch:
                continue
            kql = _build_perimeter_kql(net_tbl, sch, ips, start_iso, end_iso)
            if kql:
                probes.append(("perimeter_network", net_tbl, kql))

    checked_tables: list[str] = []
    findings: list[dict[str, Any]] = []
    total_events = 0

    for category, table_name, proof_kql in probes:
        if table_name not in checked_tables:
            checked_tables.append(table_name)
        res = await execute_guarded_kql(
            proof_kql,
            workspace_id=wid,
            timespan=iso_timespan,
            max_rows=50,
            allow_paid_scan=False,
            purpose=f"Live Watch poll ({campaign['name']}) on {table_name}",
            db=db,
        )
        if not res.get("ok"):
            continue
        rows = list(res.get("rows") or [])
        if not rows:
            continue

        row_count = len(rows)
        total_events += row_count
        entities_hit = _extract_entities_hit(rows, all_entities)
        ts_utc = _latest_row_timestamp(rows, end_iso)
        severity, title, summary = _classify_finding(
            category=category,
            table_name=table_name,
            rows=rows,
            entities_hit=entities_hit,
            watched_ips=ips,
        )
        findings.append({
            "id": f"lwf-{uuid.uuid4().hex[:10]}",
            "category": category,
            "severity": severity,
            "title": title,
            "summary": summary,
            "timestamp_utc": ts_utc,
            "entities_hit": entities_hit,
            "source_table": table_name,
            "row_count": row_count,
            "proof_kql": proof_kql,
            "sample_rows": rows[:5],
        })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "info": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f["severity"], 0), -int(f["row_count"])))

    if not findings:
        status = "quiet"
    elif any(f["severity"] == "critical" for f in findings) or (
        sum(1 for f in findings if f["severity"] in ("critical", "high")) >= 2
    ):
        status = "critical_wave"
    else:
        status = "activity_detected"

    duration_ms = max(1, int((time.perf_counter() - started) * 1000))
    poll_id = f"poll-{uuid.uuid4().hex[:12]}"

    poll_result: dict[str, Any] = {
        "poll_id": poll_id,
        "campaign_id": campaign_id,
        "workspace_id": wid,
        "window_start_utc": start_iso,
        "window_end_utc": end_iso,
        "status": status,
        "total_events": total_events,
        "findings": findings,
        "checked_tables": checked_tables,
        "duration_ms": duration_ms,
    }

    history_entry = {
        "poll_id": poll_id,
        "polled_at_utc": end_iso,
        "window_start_utc": start_iso,
        "window_end_utc": end_iso,
        "status": status,
        "total_events": total_events,
        "findings_count": len(findings),
        "checked_tables": checked_tables,
        "duration_ms": duration_ms,
    }

    def _update_after_poll(data: dict[str, Any]) -> Any:
        campaigns = data.setdefault("campaigns", {})
        stored = campaigns.get(campaign_id)
        if not isinstance(stored, dict) or str(stored.get("tenant_id") or "default") != tid:
            return jsonstore.NO_CHANGE
        stored["last_polled_at_utc"] = end_iso
        stored["last_status"] = status
        stored["updated_at"] = end_iso
        prior_hist = list(stored.get("history") or [])
        stored["history"] = [history_entry, *prior_hist][:MAX_POLL_HISTORY]
        return None

    jsonstore.mutate_json(_PATH, {"campaigns": {}, "dismissed_demo_tenants": {}}, _update_after_poll)
    return poll_result


def _classify_finding(
    *,
    category: str,
    table_name: str,
    rows: list[dict[str, Any]],
    entities_hit: list[str],
    watched_ips: list[str],
) -> tuple[str, str, str]:
    blob = "\n".join(str(r) for r in rows)
    blob_low = blob.lower()
    ent_str = ", ".join(entities_hit[:4]) or "watched entities"

    if category == "process_execution":
        has_imds_or_shm = re.search(r"(?:169\.254\.169\.254|/dev/[s]hm)", blob_low) is not None
        has_webshell = bool(
            re.search(r"\b(java|w3wp|nginx|tomcat|httpd)\b", blob_low)
            and re.search(r"\b(sh|bash|cmd\.exe|powershell\.exe|curl|wget)\b", blob_low)
        )
        sev = "critical" if (has_imds_or_shm or has_webshell) else "high"
        cmds = list(dict.fromkeys(str(r.get("FileName") or r.get("SyslogMessage") or "")[:48] for r in rows[:4] if r))
        title = f"Suspicious Process / Shell Execution on {ent_str} ({table_name})"
        summary = (
            f"Detected {len(rows)} suspicious process execution event(s) across {ent_str} "
            f"(binaries: {', '.join(c for c in cmds if c)})."
        )
        return sev, title, summary

    if category == "security_alerts":
        severities = {str(r.get("AlertSeverity") or "").lower() for r in rows}
        sev = "critical" if ("critical" in severities or ("high" in severities and len(rows) >= 2)) else (
            "high" if "high" in severities else "medium"
        )
        names = list(dict.fromkeys(str(r.get("AlertName") or r.get("DisplayName") or "") for r in rows[:3]))
        title = f"{len(rows)} Active Security Alert(s) Matching Campaign Scope"
        summary = f"Matched alerts on {ent_str}: {'; '.join(n for n in names if n)}."
        return sev, title, summary

    if category == "identity_token":
        watched_ip_low = {ip.lower() for ip in watched_ips}
        watched_ip_hit = any(str(r.get("IPAddress") or "").lower() in watched_ip_low for r in rows)
        success_from_watched_ip = any(
            str(r.get("IPAddress") or "").lower() in watched_ip_low and str(r.get("ResultType") or "") == "0"
            for r in rows
        )
        failures = sum(1 for r in rows if str(r.get("ResultType") or "0") != "0")
        if success_from_watched_ip:
            sev = "critical"
        elif watched_ip_hit or failures >= 3:
            sev = "high"
        else:
            sev = "medium"
        title = f"Identity & Token Activity in {table_name} ({len(rows)} event(s))"
        summary = (
            f"Observed {len(rows)} sign-in/token event(s) ({failures} failed) touching {ent_str}."
        )
        return sev, title, summary

    if category == "cloud_control_plane":
        watched_ip_low = {ip.lower() for ip in watched_ips}
        sensitive_ops = ("getsecretvalue", "putrolepolicy", "getobject", "keyvault", "roleassignments")
        has_sensitive = any(op in blob_low for op in sensitive_ops)
        from_watched_ip = any(
            str(r.get("SourceIpAddress") or r.get("CallerIpAddress") or "").lower() in watched_ip_low
            for r in rows
        )
        sev = "critical" if (has_sensitive and from_watched_ip) else "high"
        ops = list(
            dict.fromkeys(
                str(r.get("EventName") or r.get("OperationNameValue") or "")
                for r in rows[:4]
            )
        )
        title = f"Cloud Control-Plane Wave Activity in {table_name}"
        summary = (
            f"Recorded {len(rows)} {table_name} API call(s) involving {ent_str} "
            f"(operations: {', '.join(o for o in ops if o)})."
        )
        return sev, title, summary

    # perimeter_network
    allow_hits = sum(
        1
        for r in rows
        if str(r.get("DeviceAction") or r.get("Action") or "").lower() in ("allow", "accept", "allowed")
    )
    sev = "high" if allow_hits > 0 else "medium"
    title = f"Perimeter / Firewall Traffic Matching Watched IPs ({table_name})"
    summary = (
        f"Observed {len(rows)} perimeter session(s) ({allow_hits} allowed) involving {ent_str}."
    )
    return sev, title, summary
