"""Bulk Compromised-Cohort Assessment service (`app/cohort/service.py`).

Supports:
  * ``parse_cohort_upload_bytes``: extracts deduplicated UPNs, short corporate usernames,
    IPv4, IPv6, hostnames, and AWS IAM ARNs from ``.csv``, ``.xlsx`` (via ``openpyxl``),
    and ``.txt`` uploads.
  * ``assess_cohort``: converts ``anchor_time_local`` in ``timezone_name`` (default
    ``America/Chicago``) to exact UTC ``t0_utc`` and evaluates pre-T0 baseline, incident
    window, and post-containment activity across Sentinel telemetry tables.
"""
from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import openpyxl
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.demo_catalog import DEMO_WORKSPACE_ID
from app.sentinel_mcp.demo_kql_emulator import to_utc_datetime
from app.sentinel_mcp.incidents_arm import check_watchlists
from app.sentinel_mcp.ioc_sweeper import classify_indicator, refang_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
from app.workspaces.registry import resolve_workspace

MAX_COHORT_INDICATORS = 100

COHORT_TARGET_TABLES: tuple[str, ...] = (
    "SigninLogs",
    "AADNonInteractiveUserSignInLogs",
    "AADServicePrincipalSignInLogs",
    "AADManagedIdentitySignInLogs",
    "OfficeActivity",
    "CloudAppEvents",
    "EmailEvents",
    "UrlClickEvents",
    "SecurityEvent",
    "DeviceLogonEvents",
    "DeviceProcessEvents",
    "Syslog",
    "AzureActivity",
    "StorageBlobLogs",
    "AZFWNetworkRule",
    "CommonSecurityLog",
    "AWSCloudTrail",
)

_HEADER_OR_STOPWORDS = frozenset({
    "indicator",
    "indicators",
    "ioc",
    "iocs",
    "value",
    "values",
    "entity",
    "entities",
    "user",
    "users",
    "username",
    "usernames",
    "upn",
    "email",
    "mail",
    "account",
    "accounts",
    "samaccountname",
    "ip",
    "ips",
    "ipv4",
    "ipv6",
    "ip_address",
    "ipaddress",
    "source_ip",
    "src_ip",
    "host",
    "hosts",
    "hostname",
    "hostnames",
    "device",
    "computer",
    "arn",
    "role",
    "cloud_id",
    "type",
    "category",
    "notes",
    "note",
    "comment",
    "comments",
    "description",
    "status",
    "severity",
    "timestamp",
    "date",
    "time",
    "department",
    "environment",
    "env",
    "owner",
    "source",
    "reason",
    "action",
    "true",
    "false",
    "yes",
    "no",
    "null",
    "none",
    "na",
    "n/a",
    "tbd",
    "unknown",
    "high",
    "medium",
    "low",
    "critical",
    "info",
    "active",
    "closed",
    "resolved",
    "new",
    "prod",
    "production",
    "nonprod",
    "staging",
    "dev",
})

_INDICATOR_COL_HEADERS = frozenset({
    "indicator",
    "indicators",
    "ioc",
    "iocs",
    "value",
    "entity",
    "user",
    "username",
    "upn",
    "email",
    "mail",
    "account",
    "samaccountname",
    "principal",
    "ip",
    "ip_address",
    "ipaddress",
    "source_ip",
    "src_ip",
    "host",
    "hostname",
    "device",
    "computer",
    "arn",
    "role",
    "role_arn",
    "target",
})

_METADATA_ONLY_HEADERS = frozenset({
    "type",
    "indicator_type",
    "category",
    "notes",
    "note",
    "comment",
    "comments",
    "description",
    "status",
    "severity",
    "timestamp",
    "date",
    "time",
    "department",
    "environment",
    "env",
    "reason",
    "ticket",
    "wave",
    "cohort",
})

_SPLIT_TOKENS_RE = re.compile(r"[,;\r\n\t\s]+")


def _iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _kql_quote(val: str) -> str:
    escaped = str(val).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _kql_list(values: list[str]) -> str:
    return ", ".join(_kql_quote(v) for v in values)


def classify_cohort_indicator(raw: str) -> tuple[str, str]:
    """Normalize and classify a cohort indicator (supporting UPN, short account, IPv4, IPv6, hostname, ARN)."""
    cleaned = refang_indicator(raw).strip().strip("\"'`<>()[]{}")
    if not cleaned:
        raise ValueError("Indicator must not be empty.")
    return classify_indicator(cleaned)


def _is_strong_indicator(norm: str, itype: str) -> bool:
    if itype in ("upn", "ipv4", "ipv6", "cidr", "cloud_id", "hostname", "domain", "sha256", "sha1", "md5", "url"):
        return True
    if itype == "account":
        # Strong account pattern: service/admin prefix, DOMAIN\user, or mixed alpha+digit employee ID like 00824575p
        low = norm.lower()
        if "\\" in low or low.startswith(("svc-", "svc_", "sa-", "sa_", "adm-", "adm_", "spn-", "usr-", "bot-")):
            return True
        has_digit = any(c.isdigit() for c in low)
        has_alpha = any(c.isalpha() for c in low)
        if has_digit and has_alpha and len(low) >= 4:
            return True
    return False


def _clean_token_candidate(token: str, *, allow_plain_account: bool) -> tuple[str, str] | None:
    tok = refang_indicator(token).strip().strip("\"'`<>()[]{},;")
    if not tok or len(tok) < 2 or len(tok) > 256:
        return None
    low = tok.lower()
    if low in _HEADER_OR_STOPWORDS:
        return None
    # Pure small numbers (row indices, counts, years) are not indicators
    if tok.isdigit():
        return None
    # ISO timestamps / dates are not indicators
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?", tok):
        return None
    try:
        norm, itype = classify_cohort_indicator(tok)
    except ValueError:
        return None
    if norm.lower() in _HEADER_OR_STOPWORDS:
        return None
    if allow_plain_account or _is_strong_indicator(norm, itype):
        return norm, itype
    return None


def _extract_from_grid_rows(rows: list[list[str]]) -> tuple[list[str], dict[str, int]]:
    non_empty_rows = [[str(c or "").strip() for c in r] for r in rows if any(str(c or "").strip() for c in r)]
    if not non_empty_rows:
        return [], {}

    first_row = [c.lower().strip().replace(" ", "_") for c in non_empty_rows[0]]
    has_header = any(
        h in _INDICATOR_COL_HEADERS or h in _METADATA_ONLY_HEADERS
        for h in first_row
        if h
    )
    data_rows = non_empty_rows[1:] if (has_header and len(non_empty_rows) > 1) else non_empty_rows

    indicator_cols: set[int] = set()
    metadata_cols: set[int] = set()
    if has_header:
        for idx, h in enumerate(first_row):
            if h in _INDICATOR_COL_HEADERS:
                indicator_cols.add(idx)
            elif h in _METADATA_ONLY_HEADERS:
                metadata_cols.add(idx)

    seen_low: set[str] = set()
    indicators: list[str] = []
    by_type: dict[str, int] = {}

    for row in data_rows:
        non_blank_cells = [idx for idx, c in enumerate(row) if c]
        single_col_row = len(non_blank_cells) == 1 and not has_header
        for col_idx, cell in enumerate(row):
            if not cell:
                continue
            if indicator_cols and col_idx in metadata_cols:
                continue
            is_ind_col = (col_idx in indicator_cols) or single_col_row or (not indicator_cols and col_idx not in metadata_cols)
            # Multi-word prose in a non-indicator / notes column: only scan for strong embedded tokens
            has_spaces = " " in cell and "," not in cell and ";" not in cell
            allow_plain = is_ind_col and not has_spaces and (col_idx not in metadata_cols)
            for sub_tok in _SPLIT_TOKENS_RE.split(cell):
                if not sub_tok:
                    continue
                parsed = _clean_token_candidate(sub_tok, allow_plain_account=allow_plain)
                if parsed is None:
                    continue
                norm, itype = parsed
                key = norm.lower()
                if key in seen_low:
                    continue
                seen_low.add(key)
                indicators.append(norm)
                by_type[itype] = by_type.get(itype, 0) + 1

    return indicators, by_type


def parse_cohort_upload_bytes(filename: str, data: bytes) -> dict[str, Any]:
    """Parse ``.csv``, ``.xlsx``, or ``.txt`` bytes into deduplicated indicators and type breakdown."""
    fname_low = (filename or "upload.txt").strip().lower()
    if not data:
        return {"count": 0, "indicators": [], "by_type": {}}

    rows: list[list[str]] = []
    if fname_low.endswith(".xlsx"):
        try:
            wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=f"Invalid .xlsx workbook: {exc}") from exc
        try:
            for sheet in wb.worksheets:
                for xl_row in sheet.iter_rows(values_only=True):
                    rows.append(["" if v is None else str(v).strip() for v in xl_row])
        finally:
            wb.close()
    elif fname_low.endswith((".csv", ".tsv")):
        text = _decode_text(data)
        delim = "\t" if fname_low.endswith(".tsv") else _sniff_csv_delimiter(text)
        reader = csv.reader(io.StringIO(text), delimiter=delim)
        for csv_row in reader:
            rows.append([str(c or "").strip() for c in csv_row])
    elif fname_low.endswith((".txt", ".log", ".list")) or "." not in fname_low:
        text = _decode_text(data)
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for tok in _SPLIT_TOKENS_RE.split(stripped):
                if tok:
                    rows.append([tok])
    else:
        raise HTTPException(
            status_code=400,
            detail="Unsupported cohort upload extension. Upload a .csv, .xlsx, or .txt file.",
        )

    indicators, by_type = _extract_from_grid_rows(rows)
    return {
        "count": len(indicators),
        "indicators": indicators,
        "by_type": by_type,
    }


def _decode_text(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace")


def _sniff_csv_delimiter(text: str) -> str:
    sample = "\n".join(text.splitlines()[:5])
    for cand in (",", ";", "\t"):
        if cand in sample:
            return cand
    return ","


def parse_raw_indicators(
    indicators: list[str] | None = None,
    raw_text: str | None = None,
    *,
    limit: int = MAX_COHORT_INDICATORS,
) -> list[tuple[str, str]]:
    """Combine ``indicators`` + ``raw_text``, deduplicate, classify, and cap at ``limit``."""
    tokens: list[str] = []
    for item in indicators or []:
        for sub in _SPLIT_TOKENS_RE.split(str(item or "").strip()):
            if sub:
                tokens.append(sub)
    if raw_text:
        for line in raw_text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            for sub in _SPLIT_TOKENS_RE.split(s):
                if sub:
                    tokens.append(sub)

    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for tok in tokens:
        cleaned = refang_indicator(tok).strip().strip("\"'`<>()[]{},;")
        if not cleaned or cleaned.lower() in _HEADER_OR_STOPWORDS:
            continue
        try:
            norm, itype = classify_cohort_indicator(cleaned)
        except ValueError:
            continue
        key = norm.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append((norm, itype))
        if len(out) >= limit:
            break
    return out


def parse_anchor_time(anchor_time_local: str, timezone_name: str | None = None) -> tuple[str, datetime, datetime]:
    """Parse ``anchor_time_local`` in ``timezone_name`` -> ``(tz_name, t0_local_dt, t0_utc_dt)``."""
    tz_name = (timezone_name or "America/Chicago").strip() or "America/Chicago"
    try:
        zi = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IANA timezone '{tz_name}'.") from exc

    raw = (anchor_time_local or "").strip()
    if not raw:
        raise HTTPException(status_code=400, detail="anchor_time_local is required.")

    normalized = raw.replace("Z", "+00:00") if raw.endswith(("Z", "z")) else raw
    if len(normalized) == 10 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", normalized):
        normalized = f"{normalized}T00:00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid anchor_time_local '{anchor_time_local}'. Expected ISO format e.g. '2026-11-22T10:00'.",
        ) from exc

    if parsed.tzinfo is None:
        local_dt = parsed.replace(tzinfo=zi)
    else:
        local_dt = parsed.astimezone(zi)
    utc_dt = local_dt.astimezone(timezone.utc)
    return tz_name, local_dt, utc_dt


def _normalize_ip_safe(val: str) -> str | None:
    try:
        return str(ipaddress.ip_address(val.strip()))
    except ValueError:
        return None


def _build_cohort_table_query(
    table_name: str,
    schema: dict[str, Any],
    parsed_cohort: list[tuple[str, str]],
    baseline_iso: str,
    t0_iso: str,
    win_end_iso: str,
) -> tuple[str, list[str]]:
    """Build one schema-exact ``summarize`` query for ``table_name`` covering the whole cohort."""
    col_set = {str(c.get("name") or "") for c in (schema.get("columns") or [])}

    upns_and_accounts = [n for n, t in parsed_cohort if t in ("upn", "account")]
    short_accounts = [n.split("\\")[-1] for n, t in parsed_cohort if t == "account"]
    ips = [n for n, t in parsed_cohort if t in ("ipv4", "ipv6")]
    cidrs = [n for n, t in parsed_cohort if t == "cidr"]
    hosts = [n for n, t in parsed_cohort if t in ("hostname", "domain")]
    cloud_ids = [n for n, t in parsed_cohort if t == "cloud_id"]

    where_parts: list[str] = []
    group_cols: list[str] = []

    def _add_group(c: str) -> None:
        if c in col_set and c not in group_cols:
            group_cols.append(c)

    if table_name in ("SigninLogs", "AADNonInteractiveUserSignInLogs"):
        _add_group("UserPrincipalName")
        _add_group("IPAddress")
        if "ResourceDisplayName" in col_set:
            _add_group("ResourceDisplayName")
        elif "AppDisplayName" in col_set:
            _add_group("AppDisplayName")

        if upns_and_accounts and "UserPrincipalName" in col_set:
            where_parts.append(f"UserPrincipalName in~ ({_kql_list(upns_and_accounts)})")
            for sa in short_accounts:
                if "@" not in sa:
                    where_parts.append(f"UserPrincipalName startswith {_kql_quote(sa + '@')}")
        if ips and "IPAddress" in col_set:
            where_parts.append(f"IPAddress in~ ({_kql_list(ips)})")
        for cidr_v in cidrs:
            if "IPAddress" in col_set and ":" not in cidr_v:
                where_parts.append(f"ipv4_is_in_range(IPAddress, {_kql_quote(cidr_v)})")

    elif table_name == "DeviceProcessEvents":
        for c in ("DeviceName", "DeviceId", "AccountName", "AccountUpn"):
            _add_group(c)
        if hosts and "DeviceName" in col_set:
            where_parts.append(f"DeviceName in~ ({_kql_list(hosts)})")
        ec2_ids = [cid[2:] if cid.lower().startswith("i-") else cid for cid in cloud_ids if not cid.lower().startswith("arn:")]
        if ec2_ids and "DeviceId" in col_set:
            where_parts.append(f"DeviceId has_any ({_kql_list(ec2_ids)})")
        if upns_and_accounts:
            if "AccountUpn" in col_set:
                where_parts.append(f"AccountUpn in~ ({_kql_list(upns_and_accounts)})")
                for sa in short_accounts:
                    if "@" not in sa:
                        where_parts.append(f"AccountUpn startswith {_kql_quote(sa + '@')}")
            acct_locals = list(dict.fromkeys([*short_accounts, *(u.split("@", 1)[0] for u in upns_and_accounts if "@" in u)]))
            if acct_locals and "AccountName" in col_set:
                where_parts.append(f"AccountName in~ ({_kql_list(acct_locals)})")

    elif table_name == "AWSCloudTrail":
        for c in ("UserIdentityArn", "UserIdentityUserName", "SourceIpAddress"):
            _add_group(c)
        arns_and_users = [*cloud_ids, *upns_and_accounts]
        if arns_and_users and "UserIdentityArn" in col_set:
            where_parts.append(f"UserIdentityArn in~ ({_kql_list(arns_and_users)})")
        role_or_user_names = list(
            dict.fromkeys(
                [
                    *(c.rsplit("/", 1)[-1] for c in cloud_ids if ":role/" in c.lower() or ":user/" in c.lower()),
                    *short_accounts,
                ]
            )
        )
        if role_or_user_names and "UserIdentityUserName" in col_set:
            where_parts.append(f"UserIdentityUserName in~ ({_kql_list(role_or_user_names)})")
        if ips and "SourceIpAddress" in col_set:
            where_parts.append(f"SourceIpAddress in~ ({_kql_list(ips)})")
        for cidr_v in cidrs:
            if "SourceIpAddress" in col_set and ":" not in cidr_v:
                where_parts.append(f"ipv4_is_in_range(SourceIpAddress, {_kql_quote(cidr_v)})")

    elif table_name == "AzureActivity":
        for c in ("Caller", "CallerIpAddress", "ResourceGroup", "ResourceId"):
            _add_group(c)
        if upns_and_accounts and "Caller" in col_set:
            where_parts.append(f"Caller in~ ({_kql_list(upns_and_accounts)})")
            for sa in short_accounts:
                if "@" not in sa:
                    where_parts.append(f"Caller startswith {_kql_quote(sa + '@')}")
        if ips and "CallerIpAddress" in col_set:
            where_parts.append(f"CallerIpAddress in~ ({_kql_list(ips)})")
        res_targets = [*hosts, *cloud_ids]
        if res_targets and "ResourceId" in col_set:
            where_parts.append(f"ResourceId has_any ({_kql_list(res_targets)})")

    elif table_name == "CommonSecurityLog":
        for c in ("Computer", "SourceIP", "DestinationIP"):
            _add_group(c)
        if hosts and "Computer" in col_set:
            where_parts.append(f"Computer in~ ({_kql_list(hosts)})")
        if ips:
            if "SourceIP" in col_set:
                where_parts.append(f"SourceIP in~ ({_kql_list(ips)})")
            if "DestinationIP" in col_set:
                where_parts.append(f"DestinationIP in~ ({_kql_list(ips)})")
        for cidr_v in cidrs:
            if ":" not in cidr_v:
                if "SourceIP" in col_set:
                    where_parts.append(f"ipv4_is_in_range(SourceIP, {_kql_quote(cidr_v)})")
                if "DestinationIP" in col_set:
                    where_parts.append(f"ipv4_is_in_range(DestinationIP, {_kql_quote(cidr_v)})")

    else:
        # Generic schema-driven support for SecurityEvent, DeviceLogonEvents, etc.
        u_cols = list(schema.get("user_columns") or [])[:2]
        ip_cols = list(schema.get("ip_columns") or [])[:2]
        h_cols = list(schema.get("host_columns") or [])[:2]
        for c in (*u_cols, *ip_cols, *h_cols):
            _add_group(c)
        if upns_and_accounts:
            for uc in u_cols:
                where_parts.append(f"{uc} in~ ({_kql_list(upns_and_accounts)})")
                if short_accounts:
                    where_parts.append(f"{uc} in~ ({_kql_list(short_accounts)})")
        if ips:
            for ic in ip_cols:
                where_parts.append(f"{ic} in~ ({_kql_list(ips)})")
                if table_name == "OfficeActivity" and ic in ("ClientIP", "ClientIP_"):
                    for single_ip in ips[:25]:
                        where_parts.append(f'{ic} startswith {_kql_quote(single_ip + ":")}')
        if hosts:
            for hc in h_cols:
                where_parts.append(f"{hc} in~ ({_kql_list(hosts)})")

    if not where_parts or not group_cols:
        return "", []

    extra_aggs = ""
    if table_name == "AWSCloudTrail" and "RequestParameters" in col_set:
        extra_aggs = (
            ",\n            Buckets=make_set(tostring(RequestParameters.bucketName), 5)"
            ",\n            Secrets=make_set(tostring(RequestParameters.secretId), 5)"
        )

    kql = (
        f"{table_name}\n"
        f'| where TimeGenerated >= datetime("{baseline_iso}")\n'
        f"| where ({' or '.join(dict.fromkeys(where_parts))})\n"
        f"| summarize PreT0=countif(TimeGenerated < datetime(\"{t0_iso}\")),\n"
        f"            InWindow=countif(TimeGenerated >= datetime(\"{t0_iso}\") and TimeGenerated <= datetime(\"{win_end_iso}\")),\n"
        f"            PostT0=countif(TimeGenerated > datetime(\"{win_end_iso}\")),\n"
        f"            FirstSeen=min(TimeGenerated),\n"
        f"            LastSeen=max(TimeGenerated){extra_aggs}\n"
        f"  by {', '.join(group_cols)}"
    )
    return kql, group_cols


def _row_matches_indicator(row: dict[str, Any], norm_ind: str, itype: str) -> bool:
    ind_low = norm_ind.lower()

    if itype in ("ipv4", "ipv6"):
        target_ip = _normalize_ip_safe(norm_ind)
        for col in ("IPAddress", "SourceIpAddress", "CallerIpAddress", "SourceIP", "DestinationIP", "RemoteIP", "IpAddress"):
            val = str(row.get(col) or "").strip()
            if not val:
                continue
            if val.lower() == ind_low or (target_ip and _normalize_ip_safe(val) == target_ip):
                return True
        return False

    if itype == "cidr":
        try:
            net = ipaddress.ip_network(norm_ind, strict=False)
        except ValueError:
            return False
        for col in ("IPAddress", "SourceIpAddress", "CallerIpAddress", "SourceIP", "DestinationIP", "RemoteIP", "IpAddress"):
            val = str(row.get(col) or "").strip()
            if not val:
                continue
            try:
                ip_obj = ipaddress.ip_address(val)
                if ip_obj.version == net.version and ip_obj in net:
                    return True
            except ValueError:
                continue
        return False

    if itype == "upn":
        local_part = ind_low.split("@", 1)[0]
        for col in ("UserPrincipalName", "AccountUpn", "Caller"):
            val = str(row.get(col) or "").strip().lower()
            if val == ind_low:
                return True
        # DeviceProcessEvents row where AccountUpn is populated or AccountName matches local part
        acc_upn = str(row.get("AccountUpn") or "").strip().lower()
        acc_name = str(row.get("AccountName") or "").strip().lower()
        if acc_upn == ind_low or (not acc_upn and acc_name == local_part and "DeviceName" in row):
            return True
        return False

    if itype == "account":
        bare = ind_low.split("\\")[-1]
        for col in ("AccountName", "UserIdentityUserName", "TargetUserName", "SubjectUserName", "Account", "UserPrincipalName", "AccountUpn", "Caller"):
            val = str(row.get(col) or "").strip().lower()
            if not val:
                continue
            if val in (ind_low, bare) or val.split("\\")[-1] == bare or val.startswith(f"{bare}@"):
                return True
        return False

    if itype in ("hostname", "domain"):
        short_host = ind_low.split(".", 1)[0]
        for col in ("DeviceName", "Computer", "WorkstationName"):
            val = str(row.get(col) or "").strip().lower()
            if val and (val == ind_low or val == short_host or val.split(".", 1)[0] == short_host):
                return True
        rid = str(row.get("ResourceId") or "").strip().lower()
        if rid and (rid.endswith(f"/{ind_low}") or rid.endswith(f"/{short_host}")):
            return True
        return False

    # cloud_id / ARN / EC2 instance ID
    for col in ("UserIdentityArn", "ResourceId", "DeviceId", "DeviceName"):
        val = str(row.get(col) or "").strip().lower()
        if not val:
            continue
        if val == ind_low or ind_low in val:
            return True
        if ind_low.startswith("i-") and len(ind_low) > 4 and ind_low[2:] in val:
            return True
    if ":role/" in ind_low:
        role_leaf = ind_low.rsplit(":role/", 1)[-1]
        if str(row.get("UserIdentityUserName") or "").strip().lower() == role_leaf:
            return True
    return False


def _collect_row_context(
    table_name: str,
    row: dict[str, Any],
    *,
    hosts_acc: list[str],
    ips_acc: list[str],
    envs_acc: list[str],
) -> None:
    def _add_unique(target: list[str], value: str) -> None:
        v = (value or "").strip()
        if v and v.lower() not in {x.lower() for x in target}:
            target.append(v)

    for hcol in ("DeviceName", "Computer"):
        if row.get(hcol):
            _add_unique(hosts_acc, str(row[hcol]))
    rid = str(row.get("ResourceId") or "").strip()
    if rid:
        leaf = rid.rstrip("/").rsplit("/", 1)[-1]
        if leaf:
            _add_unique(hosts_acc, leaf)
    if table_name == "AWSCloudTrail" and row.get("UserIdentityArn"):
        arn = str(row["UserIdentityArn"])
        if ":role/" in arn:
            _add_unique(hosts_acc, arn.rsplit(":role/", 1)[-1])

    for ipcol in ("IPAddress", "SourceIpAddress", "CallerIpAddress", "SourceIP", "RemoteIP", "IpAddress"):
        if row.get(ipcol):
            _add_unique(ips_acc, str(row[ipcol]))

    # Environment inference
    row_text = " ".join(str(v) for v in row.values() if v is not None).lower()
    if "nonprod" in row_text or "non-prod" in row_text or "staging" in row_text or "-dev" in row_text:
        _add_unique(envs_acc, "nonprod")
    # Remove nonprod substrings before checking for prod
    scrubbed_for_prod = row_text.replace("nonprod", "").replace("non-prod", "")
    if (
        "prod" in scrubbed_for_prod
        or "rg-contoso-corp" in scrubbed_for_prod
        or "customer-exports" in scrubbed_for_prod
        or "fw-dc-" in scrubbed_for_prod
    ):
        _add_unique(envs_acc, "prod")
    if table_name in ("SigninLogs", "AADNonInteractiveUserSignInLogs"):
        _add_unique(envs_acc, "entra_id")
    if table_name == "AWSCloudTrail":
        _add_unique(envs_acc, "aws")
    if table_name == "AzureActivity":
        _add_unique(envs_acc, "azure")
    if "jump" in row_text or "corp" in row_text:
        _add_unique(envs_acc, "corp")


def _build_indicator_proof_kql(
    indicator: str,
    itype: str,
    touched_tables: list[str],
    baseline_iso: str,
    t0_iso: str,
    win_end_iso: str,
) -> str:
    q_ind = _kql_quote(indicator)
    tables = touched_tables or ["SigninLogs", "DeviceProcessEvents", "AWSCloudTrail"]
    legs: list[str] = []
    for tbl in tables[:6]:
        if tbl in ("SigninLogs", "AADNonInteractiveUserSignInLogs"):
            pred = f"IPAddress == {q_ind}" if itype in ("ipv4", "ipv6") else f"UserPrincipalName =~ {q_ind} or UserPrincipalName startswith strcat({q_ind}, \"@\")"
        elif tbl == "DeviceProcessEvents":
            pred = (
                f"DeviceName =~ {q_ind} or DeviceId has {q_ind}"
                if itype in ("hostname", "domain", "cloud_id")
                else f"AccountUpn =~ {q_ind} or AccountName =~ {q_ind}"
            )
        elif tbl == "AWSCloudTrail":
            pred = (
                f"SourceIpAddress == {q_ind}"
                if itype in ("ipv4", "ipv6")
                else f"UserIdentityArn =~ {q_ind} or UserIdentityUserName =~ {q_ind}"
            )
        elif tbl == "AzureActivity":
            pred = f"CallerIpAddress == {q_ind}" if itype in ("ipv4", "ipv6") else f"Caller =~ {q_ind} or ResourceId has {q_ind}"
        elif tbl == "CommonSecurityLog":
            pred = f"Computer =~ {q_ind}" if itype in ("hostname", "domain") else f"SourceIP == {q_ind} or DestinationIP == {q_ind}"
        else:
            pred = f"tostring(pack_array(*)) has {q_ind}"
        legs.append(f"    ({tbl} | where TimeGenerated >= datetime(\"{baseline_iso}\") | where {pred})")

    union_body = ",\n".join(legs)
    return (
        f"let T0 = datetime(\"{t0_iso}\");\n"
        f"let WindowEnd = datetime(\"{win_end_iso}\");\n"
        "union isfuzzy=true\n"
        f"{union_body}\n"
        "| summarize PreT0=countif(TimeGenerated < T0),\n"
        "            InWindow=countif(TimeGenerated >= T0 and TimeGenerated <= WindowEnd),\n"
        "            PostT0=countif(TimeGenerated > WindowEnd),\n"
        "            FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated)\n"
        "| order by PostT0 desc, InWindow desc"
    )


async def assess_cohort(
    *,
    workspace_id: str | None = None,
    indicators: list[str] | None = None,
    raw_text: str | None = None,
    anchor_time_local: str,
    timezone_name: str | None = "America/Chicago",
    baseline_days: int | None = 14,
    incident_window_hours: int | None = 12,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Assess up to 100 cohort indicators relative to ``anchor_time_local`` (``T0``)."""
    parsed_cohort = parse_raw_indicators(indicators, raw_text, limit=MAX_COHORT_INDICATORS)
    if not parsed_cohort:
        raise HTTPException(status_code=400, detail="Provide at least one valid indicator in 'indicators' or 'raw_text'.")

    tz_name, t0_local_dt, t0_utc_dt = parse_anchor_time(anchor_time_local, timezone_name)
    b_days = max(1, min(int(baseline_days or 14), 90))
    win_hours = max(1, min(int(incident_window_hours or 12), 720))

    baseline_start_utc = t0_utc_dt - timedelta(days=b_days)
    window_end_utc = t0_utc_dt + timedelta(hours=win_hours)
    now_utc = datetime.now(timezone.utc)

    baseline_iso = _iso_z(baseline_start_utc)
    t0_iso = _iso_z(t0_utc_dt)
    win_end_iso = _iso_z(window_end_utc)
    t0_local_iso = t0_local_dt.isoformat()

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    is_demo_ws = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    schemas = await get_workspace_schemas(wid, db=db)
    schema_by_table = {
        str(s.get("table_name") or ""): s
        for s in schemas
        if str(s.get("plan") or "Analytics") == "Analytics"
        and (
            is_demo_ws
            or float(s.get("total_gb_14d") or 0.0) > 0.0
            or str(s.get("table_name") or "") in ("SecurityAlert", "SigninLogs", "DeviceProcessEvents", "DeviceNetworkEvents")
        )
    }

    span_sec = max(86400.0, (max(now_utc, window_end_utc) - baseline_start_utc).total_seconds())
    span_days = max(1, min(90, math.ceil(span_sec / 86400.0) + 1))
    iso_timespan = f"P{span_days}D"

    planned_queries: list[tuple[str, str]] = []
    for tname in COHORT_TARGET_TABLES:
        sch = schema_by_table.get(tname)
        if not sch:
            continue
        kql, _ = _build_cohort_table_query(
            tname,
            sch,
            parsed_cohort,
            baseline_iso,
            t0_iso,
            win_end_iso,
        )
        if kql:
            planned_queries.append((tname, kql))

    cohort_sem = asyncio.Semaphore(6)

    async def _run_cohort_table(tname: str, kql_q: str) -> tuple[str, dict[str, Any]]:
        async with cohort_sem:
            return tname, await execute_guarded_kql(
                kql_q,
                workspace_id=wid,
                timespan=iso_timespan,
                max_rows=500,
                allow_paid_scan=False,
                purpose=f"Cohort T0 assessment on {tname}",
                db=None,
            )

    cohort_results = await asyncio.gather(*(_run_cohort_table(tn, q) for tn, q in planned_queries))
    table_rows_map: dict[str, list[dict[str, Any]]] = {
        tn: list(res["rows"])
        for tn, res in cohort_results
        if res.get("ok") and res.get("rows")
    }

    rows_out: list[dict[str, Any]] = []
    for norm_ind, itype in parsed_cohort:
        pre_hits = 0
        win_hits = 0
        post_hits = 0
        first_dt: datetime | None = None
        last_dt: datetime | None = None
        touched_hosts: list[str] = []
        touched_tables: list[str] = []
        environments: list[str] = []
        source_ips: list[str] = []

        for tname, agg_rows in table_rows_map.items():
            matched_table = False
            for r in agg_rows:
                if not _row_matches_indicator(r, norm_ind, itype):
                    continue
                p_c = int(r.get("PreT0") or 0)
                w_c = int(r.get("InWindow") or 0)
                a_c = int(r.get("PostT0") or 0)
                if (p_c + w_c + a_c) <= 0:
                    continue
                matched_table = True
                pre_hits += p_c
                win_hits += w_c
                post_hits += a_c

                fs = to_utc_datetime(r.get("FirstSeen"))
                ls = to_utc_datetime(r.get("LastSeen"))
                if fs is not None and (first_dt is None or fs < first_dt):
                    first_dt = fs
                if ls is not None and (last_dt is None or ls > last_dt):
                    last_dt = ls

                _collect_row_context(
                    tname,
                    r,
                    hosts_acc=touched_hosts,
                    ips_acc=source_ips,
                    envs_acc=environments,
                )
            if matched_table and tname not in touched_tables:
                touched_tables.append(tname)

        # Check CrownJewelAssets watchlist for touched hosts or the indicator itself
        if pre_hits + win_hits + post_hits > 0:
            for probe_val in [norm_ind, *touched_hosts[:3]]:
                wl = await check_watchlists(probe_val, workspace_id=wid, db=db)
                for m in wl.get("matches") or []:
                    item = m.get("item") or {}
                    env_val = str(item.get("Environment") or "").lower()
                    if "prod" in env_val and "nonprod" not in env_val and "prod" not in environments:
                        environments.append("prod")

        if post_hits > 0:
            status = "active_post_containment"
        elif win_hits > 0:
            status = "abused_in_window"
        elif pre_hits > 0:
            status = "baseline_only"
        else:
            status = "dormant_untouched"

        prod_crossover = bool(
            status in ("active_post_containment", "abused_in_window")
            and "prod" in {e.lower() for e in environments}
        )

        proof_kql = _build_indicator_proof_kql(
            norm_ind,
            itype,
            touched_tables,
            baseline_iso,
            t0_iso,
            win_end_iso,
        )

        rows_out.append({
            "indicator": norm_ind,
            "indicator_type": itype,
            "status": status,
            "pre_t0_hits": pre_hits,
            "window_hits": win_hits,
            "post_t0_hits": post_hits,
            "first_seen_utc": _iso_z(first_dt) if first_dt else None,
            "last_seen_utc": _iso_z(last_dt) if last_dt else None,
            "touched_hosts": touched_hosts,
            "touched_tables": touched_tables,
            "environments": environments,
            "prod_crossover": prod_crossover,
            "source_ips": source_ips,
            "proof_kql": proof_kql,
        })

    status_order = {
        "active_post_containment": 0,
        "abused_in_window": 1,
        "baseline_only": 2,
        "dormant_untouched": 3,
    }
    rows_out.sort(key=lambda r: (status_order.get(r["status"], 9), -(r["post_t0_hits"] + r["window_hits"])))

    summary = {
        "total_assessed": len(rows_out),
        "active_post_containment": sum(1 for r in rows_out if r["status"] == "active_post_containment"),
        "abused_in_window": sum(1 for r in rows_out if r["status"] == "abused_in_window"),
        "prod_crossover_count": sum(1 for r in rows_out if r["prod_crossover"]),
        "baseline_only": sum(1 for r in rows_out if r["status"] == "baseline_only"),
        "dormant_untouched": sum(1 for r in rows_out if r["status"] == "dormant_untouched"),
    }

    return {
        "ok": True,
        "workspace_id": wid,
        "timezone_name": tz_name,
        "t0_local": t0_local_iso,
        "t0_utc": t0_iso,
        "window_end_utc": win_end_iso,
        "summary": summary,
        "rows": rows_out,
    }
