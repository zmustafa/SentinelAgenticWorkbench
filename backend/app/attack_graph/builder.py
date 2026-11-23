"""Canonical Attack & Blast-Radius Graph builder and 1-hop KQL node expander.

Constructs deduplicated ``GraphNode`` (``id = "{kind}:{normalized_value}"``) and
chronological ``GraphEdge`` structures directly from Microsoft Sentinel workspace
telemetry (``AWSVPCFlow``, ``AWSCloudTrail``, ``SigninLogs``, ``DeviceProcessEvents``,
``DeviceNetworkEvents``, ``AzureActivity``, ``AzureDiagnostics``, ``CommonSecurityLog``,
``AuditLogs``, and ``SecurityAlert``) and persists :class:`app.models.AttackGraphRecord`.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.db import SessionLocal
from app.demo_catalog import ATTACKER_IP, DEMO_WORKSPACE_ID, SCANNER_IP
from app.models import AttackGraphRecord
from app.sentinel_mcp.asset_resolver import resolve_cloud_asset
from app.sentinel_mcp.demo_kql_emulator import parse_timespan, to_utc_datetime
from app.sentinel_mcp.incidents_arm import (
    check_watchlists,
    get_incident_context,
    list_incidents,
)
from app.sentinel_mcp.ioc_sweeper import refang_indicator, sweep_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.threat_intel import enrich_threat_intel
from app.workspaces.registry import resolve_workspace

VALID_NODE_KINDS: frozenset[str] = frozenset({
    "external_ip",
    "internal_ip",
    "user",
    "service_principal",
    "aws_iam_role",
    "host_vm",
    "cloud_resource",
    "process",
    "file_hash",
    "url_domain",
    "alert",
})

_RISK_ORDER: dict[str, int] = {
    "benign_context": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# Explicit RFC 1918 / RFC 6598 / loopback / link-local ranges so RFC 5737 documentation
# public IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are properly classified as
# external_ip rather than Python ipaddress.is_private's non-global umbrella.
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

_GEO_FIXTURES: dict[str, dict[str, Any]] = {
    ATTACKER_IP: {
        "country_iso2": "NL",
        "country_name": "Netherlands",
        "lat": 52.3676,
        "lon": 4.9041,
        "asn": "AS20473 The Constant Company / Vultr",
    },
    "198.51.100.204": {
        "country_iso2": "SG",
        "country_name": "Singapore",
        "lat": 1.3521,
        "lon": 103.8198,
        "asn": "AS138915 Kaopu Cloud HK",
    },
    SCANNER_IP: {
        "country_iso2": "US",
        "country_name": "United States",
        "lat": 37.5585,
        "lon": -122.2711,
        "asn": "AS27357 Qualys Inc.",
    },
    "52.94.133.10": {
        "country_iso2": "US",
        "country_name": "United States",
        "lat": 39.0438,
        "lon": -77.4874,
        "asn": "AS16509 Amazon.com Inc.",
    },
    "20.60.128.14": {
        "country_iso2": "US",
        "country_name": "United States",
        "lat": 36.6677,
        "lon": -78.3875,
        "asn": "AS8075 Microsoft Corporation",
    },
}

_COUNTRY_CENTROIDS: dict[str, tuple[str, float, float]] = {
    "NL": ("Netherlands", 52.3676, 4.9041),
    "SG": ("Singapore", 1.3521, 103.8198),
    "US": ("United States", 39.8283, -98.5795),
    "DE": ("Germany", 50.1109, 8.6821),
    "RO": ("Romania", 44.4268, 26.1025),
    "HK": ("Hong Kong", 22.3193, 114.1694),
    "GB": ("United Kingdom", 51.5072, -0.1276),
    "FR": ("France", 48.8566, 2.3522),
    "JP": ("Japan", 35.6762, 139.6503),
    "BR": ("Brazil", -23.5505, -46.6333),
    "CA": ("Canada", 43.6532, -79.3832),
    "AU": ("Australia", -33.8688, 151.2093),
    "IN": ("India", 19.0760, 72.8777),
    "SE": ("Sweden", 59.3293, 18.0686),
    "CH": ("Switzerland", 47.3769, 8.5417),
    "IE": ("Ireland", 53.3498, -6.2603),
}

_FALLBACK_HUBS: tuple[tuple[str, str, float, float, str], ...] = (
    ("DE", "Germany", 50.1109, 8.6821, "AS24940 Hetzner Online GmbH"),
    ("RO", "Romania", 44.4268, 26.1025, "AS9009 M247 Europe SRL"),
    ("HK", "Hong Kong", 22.3193, 114.1694, "AS45102 Alibaba Cloud"),
    ("BR", "Brazil", -23.5505, -46.6333, "AS28573 Claro S.A."),
    ("GB", "United Kingdom", 51.5072, -0.1276, "AS14061 DigitalOcean LLC"),
    ("JP", "Japan", 35.6762, 139.6503, "AS2516 KDDI Corporation"),
)

_UPN_RE = re.compile(r"^[^@\s]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _iso_or_none(value: Any) -> str | None:
    dt = to_utc_datetime(value)
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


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


def is_internal_ip(ip_str: str) -> bool:
    """Return True if ``ip_str`` is RFC 1918, CGNAT, loopback, or link-local (incl. IMDS)."""
    try:
        addr = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS)


def is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address((ip_str or "").strip())
        return True
    except ValueError:
        return False


def resolve_ip_geo(
    ip_str: str,
    *,
    country_iso2: str | None = None,
    asn: str | None = None,
) -> dict[str, Any] | None:
    """Return Geo-IP metadata for an external IP address (or ``None`` for internal IPs)."""
    clean = (ip_str or "").strip()
    if not is_valid_ip(clean) or is_internal_ip(clean):
        return None
    if clean in _GEO_FIXTURES:
        base = dict(_GEO_FIXTURES[clean])
        if asn:
            base["asn"] = asn
        return base
    if clean.startswith("203.0.113."):
        return {
            "country_iso2": "US",
            "country_name": "United States",
            "lat": 41.8781,
            "lon": -87.6298,
            "asn": asn or "AS7922 Contoso Corporate Edge",
        }
    iso = (country_iso2 or "").strip().upper()
    if iso in _COUNTRY_CENTROIDS:
        cname, lat, lon = _COUNTRY_CENTROIDS[iso]
        return {
            "country_iso2": iso,
            "country_name": cname,
            "lat": lat,
            "lon": lon,
            "asn": asn or "AS64500 External Transit",
        }
    idx = sum(ord(ch) for ch in clean) % len(_FALLBACK_HUBS)
    f_iso, f_name, f_lat, f_lon, f_asn = _FALLBACK_HUBS[idx]
    return {
        "country_iso2": f_iso,
        "country_name": f_name,
        "lat": f_lat,
        "lon": f_lon,
        "asn": asn or f_asn,
    }


def classify_entity_kind(raw_value: str, hint_kind: str | None = None) -> tuple[str, str, str]:
    """Canonicalize ``(kind, normalized_value, display_label)`` for graph deduplication."""
    val = refang_indicator(raw_value or "")
    low = val.lower()

    if hint_kind == "alert":
        return "alert", low, val

    if is_valid_ip(val):
        ip_norm = str(ipaddress.ip_address(val))
        kind = "internal_ip" if is_internal_ip(ip_norm) else "external_ip"
        lbl = f"{ip_norm} (IMDS)" if ip_norm == "169.254.169.254" else ip_norm
        return kind, ip_norm.lower(), lbl

    if low.startswith("arn:aws:iam::") and ":role/" in low:
        role_leaf = val.split("/")[-1]
        return "aws_iam_role", low, role_leaf or val

    if low.startswith("arn:aws:sts::") and ":assumed-role/" in low:
        parts = val.split("/")
        role_name = parts[1] if len(parts) >= 2 else val
        acct = val.split(":")[4] if len(val.split(":")) > 4 else "123456789012"
        canonical_arn = f"arn:aws:iam::{acct}:role/{role_name}"
        return "aws_iam_role", canonical_arn.lower(), role_name

    if low.startswith("/subscriptions/"):
        if "/virtualmachines/" in low:
            vm_leaf = val.rstrip("/").split("/")[-1]
            return "host_vm", vm_leaf.lower(), vm_leaf
        if "/vaults/" in low:
            kv_leaf = val.rstrip("/").split("/")[-1]
            return "cloud_resource", kv_leaf.lower(), kv_leaf
        leaf = val.rstrip("/").split("/")[-1]
        return "cloud_resource", low, leaf or val

    if low.startswith("s3://"):
        bucket = val[5:].split("/")[0]
        norm_s3 = f"s3://{bucket.lower()}"
        return "cloud_resource", norm_s3, f"s3://{bucket}"

    if _UPN_RE.fullmatch(val):
        if low.startswith(("spn-", "svc-")):
            return (hint_kind or "user"), low, val
        return (hint_kind or "user"), low, val

    if len(val) in (32, 40, 64) and _HEX_RE.fullmatch(val):
        return "file_hash", low, f"{low[:12]}…"

    if low.startswith(("http://", "https://")):
        return "url_domain", low, val

    if hint_kind in VALID_NODE_KINDS:
        return hint_kind, low, val

    if re.match(r"^(?:i|eni|vpc|subnet|sg)-[0-9a-fA-F]{6,17}$", val):
        return "cloud_resource", low, val

    if "." in val and not val.endswith((".exe", ".dll", ".jar", ".sh", ".ps1", ".py")):
        return "url_domain", low, val

    return "host_vm", low, val


def _lookback_pair(lookback: str) -> tuple[str, str]:
    td = parse_timespan(lookback or "14d")
    if td is None or td.total_seconds() <= 0:
        return "14d", "P14D"
    total_s = int(td.total_seconds())
    if total_s % 86400 == 0:
        d = max(1, min(90, total_s // 86400))
        return f"{d}d", f"P{d}D"
    h = max(1, min(90 * 24, total_s // 3600))
    return f"{h}h", f"PT{h}H"


class GraphAccumulator:
    """In-memory deduplicating builder for ``GraphNode`` and ``GraphEdge`` items."""

    def __init__(
        self,
        existing_nodes: list[dict[str, Any]] | None = None,
        existing_edges: list[dict[str, Any]] | None = None,
    ) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}
        for n in existing_nodes or []:
            if isinstance(n, dict) and n.get("id"):
                self.nodes[str(n["id"])] = dict(n)
        for e in existing_edges or []:
            if isinstance(e, dict) and e.get("id"):
                self.edges[str(e["id"])] = dict(e)

    def upsert_node(
        self,
        value: str,
        *,
        kind: str | None = None,
        label: str | None = None,
        risk_level: str = "low",
        badges: list[str] | None = None,
        first_seen_utc: Any = None,
        last_seen_utc: Any = None,
        geo: dict[str, Any] | None = None,
        force_risk: bool = False,
    ) -> str:
        raw = str(value or "").strip()
        if not raw:
            return ""
        resolved_kind, norm_val, auto_label = classify_entity_kind(raw, hint_kind=kind)
        node_id = f"{resolved_kind}:{norm_val}"
        canonical_value = norm_val if resolved_kind in ("external_ip", "internal_ip", "user", "file_hash") else raw
        if resolved_kind == "aws_iam_role" and raw.lower().startswith("arn:aws:sts::"):
            canonical_value = norm_val
        if resolved_kind == "host_vm" and raw.lower().startswith("/subscriptions/"):
            canonical_value = auto_label
        if resolved_kind == "cloud_resource" and "/vaults/" in raw.lower():
            canonical_value = auto_label

        risk = risk_level if risk_level in _RISK_ORDER else "low"
        fs_iso = _iso_or_none(first_seen_utc)
        ls_iso = _iso_or_none(last_seen_utc) or fs_iso
        resolved_geo = geo
        if resolved_geo is None and resolved_kind == "external_ip":
            resolved_geo = resolve_ip_geo(canonical_value)

        cur = self.nodes.get(node_id)
        if cur is None:
            node_dict: dict[str, Any] = {
                "id": node_id,
                "kind": resolved_kind,
                "label": label or auto_label,
                "value": canonical_value,
                "risk_level": risk,
                "badges": list(dict.fromkeys(b for b in (badges or []) if b)),
                "first_seen_utc": fs_iso,
                "last_seen_utc": ls_iso,
            }
            if resolved_geo is not None:
                node_dict["geo"] = resolved_geo
            self.nodes[node_id] = node_dict
            return node_id

        if label and (len(label) > len(str(cur.get("label") or "")) or cur.get("label") == cur.get("value")):
            cur["label"] = label
        if force_risk or _RISK_ORDER.get(risk, 1) > _RISK_ORDER.get(str(cur.get("risk_level") or "low"), 1):
            cur["risk_level"] = risk

        merged_badges = list(cur.get("badges") or [])
        for b in badges or []:
            if b and b not in merged_badges:
                merged_badges.append(b)
        cur["badges"] = merged_badges

        if fs_iso:
            old_fs = to_utc_datetime(cur.get("first_seen_utc"))
            new_fs = to_utc_datetime(fs_iso)
            if old_fs is None or (new_fs is not None and new_fs < old_fs):
                cur["first_seen_utc"] = fs_iso
        if ls_iso:
            old_ls = to_utc_datetime(cur.get("last_seen_utc"))
            new_ls = to_utc_datetime(ls_iso)
            if old_ls is None or (new_ls is not None and new_ls > old_ls):
                cur["last_seen_utc"] = ls_iso

        if resolved_geo and not cur.get("geo"):
            cur["geo"] = resolved_geo
        return node_id

    def upsert_edge(
        self,
        source_id: str,
        target_id: str,
        *,
        verb: str,
        source_table: str,
        timestamp_utc: Any = None,
        volume_label: str = "",
        evidence_kql: str = "",
        sample_rows: list[dict[str, Any]] | None = None,
    ) -> str:
        if not source_id or not target_id or source_id == target_id:
            return ""
        edge_id = f"edge:{source_id}->{verb}->{target_id}@{source_table}"
        ts_iso = _iso_or_none(timestamp_utc) or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        # Update endpoint sighting timestamps so time scrubber stays consistent
        for nid in (source_id, target_id):
            node = self.nodes.get(nid)
            if node is not None:
                old_fs = to_utc_datetime(node.get("first_seen_utc"))
                old_ls = to_utc_datetime(node.get("last_seen_utc"))
                cur_dt = to_utc_datetime(ts_iso)
                if cur_dt is not None:
                    if old_fs is None or cur_dt < old_fs:
                        node["first_seen_utc"] = ts_iso
                    if old_ls is None or cur_dt > old_ls:
                        node["last_seen_utc"] = ts_iso

        cur = self.edges.get(edge_id)
        bounded_samples = [dict(r) for r in (sample_rows or [])[:3] if isinstance(r, dict)]
        if cur is None:
            self.edges[edge_id] = {
                "id": edge_id,
                "source": source_id,
                "target": target_id,
                "source_node_id": source_id,
                "target_node_id": target_id,
                "verb": verb,
                "timestamp_utc": ts_iso,
                "volume_label": volume_label,
                "source_table": source_table,
                "evidence_kql": evidence_kql,
                "sample_rows": bounded_samples,
            }
            return edge_id

        old_dt = to_utc_datetime(cur.get("timestamp_utc"))
        new_dt = to_utc_datetime(ts_iso)
        if old_dt is None or (new_dt is not None and new_dt < old_dt):
            cur["timestamp_utc"] = ts_iso
        if volume_label and not cur.get("volume_label"):
            cur["volume_label"] = volume_label
        if evidence_kql and not cur.get("evidence_kql"):
            cur["evidence_kql"] = evidence_kql
        if bounded_samples and not cur.get("sample_rows"):
            cur["sample_rows"] = bounded_samples
        return edge_id

    def finalize(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]], datetime | None, datetime | None]:
        all_dts: list[datetime] = []
        for n in self.nodes.values():
            for key in ("first_seen_utc", "last_seen_utc"):
                dt = to_utc_datetime(n.get(key))
                if dt is not None:
                    all_dts.append(dt)
        for e in self.edges.values():
            dt = to_utc_datetime(e.get("timestamp_utc"))
            if dt is not None:
                all_dts.append(dt)

        far_future = datetime(9999, 12, 31, tzinfo=timezone.utc)
        sorted_nodes = sorted(
            self.nodes.values(),
            key=lambda n: (to_utc_datetime(n.get("first_seen_utc")) or far_future, str(n["id"])),
        )
        sorted_edges = sorted(
            self.edges.values(),
            key=lambda e: (to_utc_datetime(e.get("timestamp_utc")) or far_future, str(e["id"])),
        )
        t_min = min(all_dts) if all_dts else None
        t_max = max(all_dts) if all_dts else None
        return sorted_nodes, sorted_edges, t_min, t_max


def _make_sub_db_runner(session: AsyncSession):
    """Run parallel read coroutines with isolated per-task sessions on ``session.bind``."""
    from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

    raw_bind = session.bind
    if isinstance(raw_bind, (AsyncEngine, AsyncConnection)):
        maker = async_sessionmaker(raw_bind, expire_on_commit=False, class_=AsyncSession)
    else:
        maker = SessionLocal
    sem = asyncio.Semaphore(4)

    async def _with_db(fn, *args: Any, **kwargs: Any) -> Any:
        async with sem:
            async with maker() as sub_db:
                return await fn(*args, db=sub_db, **kwargs)

    return _with_db


async def _enrich_ip_into_graph(
    acc: GraphAccumulator, ip_val: str, wid: str, with_db: Any
) -> None:
    ti = await with_db(enrich_threat_intel, ip_val, workspace_id=wid)
    verdict = str(ti.get("overall_verdict") or "unknown")
    badges: list[str] = []
    country_hint: str | None = None
    asn_hint: str | None = None

    for wl in ti.get("watchlist_matches") or []:
        alias = str(wl.get("watchlist_alias") or "")
        if alias and alias not in badges:
            badges.append(alias)

    for pv in ti.get("provider_verdicts") or []:
        prov_name = str(pv.get("provider") or "")
        if prov_name == "abuseipdb" and int(pv.get("abuse_confidence_score") or 0) > 0:
            badges.append(f"AbuseIPDB: {pv['abuse_confidence_score']}%")
            country_hint = country_hint or str(pv.get("country") or "")
        elif prov_name == "greynoise":
            if pv.get("riot"):
                badges.append(f"GreyNoise RIOT: {pv.get('actor') or 'Benign'}")
            elif pv.get("classification") == "malicious":
                badges.append("GreyNoise: Malicious")
        elif prov_name == "virustotal":
            if pv.get("as_owner"):
                asn_hint = str(pv["as_owner"])
            country_hint = country_hint or str(pv.get("country") or "")
            if int(pv.get("malicious_votes") or 0) > 0:
                badges.append(f"VT: {pv['malicious_votes']} engines")

    for sh in ti.get("sentinel_ti_hits") or []:
        badges.append(f"Sentinel TI: {sh.get('confidence', 90)}%")

    if verdict == "benign_authorized_scanner" or "AuthorizedScanners" in badges:
        risk = "benign_context"
        force = True
    elif verdict == "malicious":
        risk = "critical" if int(ti.get("confidence_score") or 0) >= 90 else "high"
        force = False
    elif verdict == "suspicious":
        risk = "medium"
        force = False
    else:
        risk = "low"
        force = False

    geo = resolve_ip_geo(ip_val, country_iso2=country_hint, asn=asn_hint)
    acc.upsert_node(
        ip_val,
        kind="internal_ip" if is_internal_ip(ip_val) else "external_ip",
        risk_level=risk,
        badges=badges,
        geo=geo,
        force_risk=force,
    )


async def _collect_telemetry_into_graph(
    acc: GraphAccumulator,
    *,
    wid: str,
    with_db: Any,
    ips: set[str],
    users: set[str],
    hosts: set[str],
    roles: set[str],
    resources: set[str],
    incident_number: int | None = None,
    lookback: str = "14d",
    include_internal_peers: bool = False,
) -> dict[str, set[str]]:
    """Query Sentinel tables around the entity sets and populate ``acc``.

    Returns newly discovered entity sets ``{ips, users, hosts, roles, resources}`` for
    optional 2nd-hop pivoting.
    """
    kql_lb, iso_ts = _lookback_pair(lookback)
    disc_ips: set[str] = set()
    disc_users: set[str] = set()
    disc_hosts: set[str] = set()
    disc_roles: set[str] = set()
    disc_resources: set[str] = set()

    # 1. Enrich external IPs & Watchlists
    ext_ips = [ip for ip in ips if is_valid_ip(ip) and not is_internal_ip(ip)]
    if ext_ips:
        await asyncio.gather(*(_enrich_ip_into_graph(acc, ip, wid, with_db) for ip in ext_ips[:8]))

    # 2. AWSVPCFlow
    vpc_filters: list[str] = []
    if ips:
        q_ips = ", ".join(_kql_quote(i) for i in sorted(ips)[:20])
        vpc_filters.append(f"SrcIpAddr in ({q_ips}) or DstIpAddr in ({q_ips})")
    inst_ids = [r for r in resources if r.lower().startswith(("i-", "eni-"))]
    if inst_ids:
        q_inst = ", ".join(_kql_quote(r) for r in inst_ids[:10])
        vpc_filters.append(f"InstanceId in~ ({q_inst}) or InterfaceId in~ ({q_inst})")

    if vpc_filters:
        vpc_sum_kql = (
            "AWSVPCFlow\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' or '.join(vpc_filters)}\n"
            "| summarize Flows=count(), TotalBytes=sum(Bytes), Ports=make_set(DstPortNumber, 5), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by SrcIpAddr, DstIpAddr, Action, InstanceId, InterfaceId"
        )
        vpc_res = await with_db(execute_guarded_kql, vpc_sum_kql, workspace_id=wid, timespan=iso_ts, max_rows=50)
        for row in vpc_res.get("rows") or []:
            src_ip = str(row.get("SrcIpAddr") or "")
            dst_ip = str(row.get("DstIpAddr") or "")
            if not src_ip or not dst_ip:
                continue
            if not include_internal_peers and is_internal_ip(src_ip) and is_internal_ip(dst_ip):
                if src_ip not in ips or dst_ip not in ips:
                    if not (src_ip in ips and dst_ip not in ips):
                        continue
            action = str(row.get("Action") or "ACCEPT").upper()
            flows = int(row.get("Flows") or 0)
            total_b = int(row.get("TotalBytes") or 0)
            mb = round(total_b / (1024.0 * 1024.0), 2)
            ports = row.get("Ports") or []
            fs = row.get("FirstSeen")
            ls = row.get("LastSeen")

            src_nid = acc.upsert_node(src_ip, first_seen_utc=fs, last_seen_utc=ls)
            dst_nid = acc.upsert_node(
                dst_ip,
                risk_level="high" if (action == "ACCEPT" and not is_internal_ip(src_ip)) else "low",
                first_seen_utc=fs,
                last_seen_utc=ls,
            )
            disc_ips.update({src_ip, dst_ip})
            inst = str(row.get("InstanceId") or "")
            if inst:
                disc_resources.add(inst)

            verb = "accepted_flow" if action == "ACCEPT" else "scanned"
            port_txt = f" · TCP/{ports[0]}" if len(ports) == 1 else (f" · {len(ports)} ports" if ports else "")
            vol = (
                f"{flows:,} ACCEPT flows · {mb} MB{port_txt}"
                if action == "ACCEPT"
                else f"{flows:,} REJECT probes{port_txt}"
            )
            ev_kql = (
                "AWSVPCFlow\n"
                f"| where TimeGenerated > ago({kql_lb})\n"
                f"| where SrcIpAddr == {_kql_quote(src_ip)} and DstIpAddr == {_kql_quote(dst_ip)} "
                f"and Action == {_kql_quote(action)}"
            )
            acc.upsert_edge(
                src_nid,
                dst_nid,
                verb=verb,
                source_table="AWSVPCFlow",
                timestamp_utc=fs,
                volume_label=vol,
                evidence_kql=ev_kql,
                sample_rows=[row],
            )

    # Resolve assets for internal IPs / EC2 instance IDs to link IP -> host_vm -> IAM role
    asset_targets = sorted(
        {ip for ip in (ips | disc_ips) if is_internal_ip(ip) and ip != "169.254.169.254"}
        | {r for r in (resources | disc_resources) if r.lower().startswith("i-")}
        | set(hosts)
    )[:10]
    if asset_targets:
        asset_results = await asyncio.gather(
            *(with_db(resolve_cloud_asset, t, workspace_id=wid) for t in asset_targets)
        )
        for ar in asset_results:
            wl_badges = [str(w.get("watchlist_alias")) for w in (ar.get("watchlist_matches") or []) if w.get("watchlist_alias")]
            for asset in ar.get("assets") or []:
                hname = str(asset.get("name") or "")
                priv_ip = str(asset.get("private_ip") or "")
                iam_arn = str(asset.get("iam_role_arn") or "")
                crit = str(asset.get("criticality") or "").lower()
                risk = "high" if crit in ("critical", "high") else "medium"
                badges = list(wl_badges)
                if asset.get("resource_id") and str(asset["resource_id"]).startswith("i-"):
                    badges.append(f"EC2: {asset['resource_id']}")
                if hname and asset.get("asset_type") in ("aws_ec2_instance", "azure_virtual_machine"):
                    h_nid = acc.upsert_node(hname, kind="host_vm", label=hname, risk_level=risk, badges=badges)
                    disc_hosts.add(hname)
                    if priv_ip:
                        ip_nid = acc.upsert_node(priv_ip, kind="internal_ip", risk_level=risk, badges=wl_badges)
                        acc.upsert_edge(
                            ip_nid,
                            h_nid,
                            verb="assigned_to",
                            source_table="AWSVPCFlow",
                            volume_label=f"{asset.get('cloud', 'Cloud')} NIC {asset.get('interface_id') or ''}".strip(),
                            evidence_kql=f"AWSVPCFlow | where DstIpAddr == {_kql_quote(priv_ip)} | take 5",
                        )
                    if iam_arn:
                        disc_roles.add(iam_arn)

    # 3. AWSCloudTrail
    all_ips = ips | (disc_ips if include_internal_peers else {i for i in disc_ips if not is_internal_ip(i)})
    all_roles = roles | disc_roles
    ct_clauses: list[str] = []
    if all_ips:
        ct_clauses.append(f"SourceIpAddress in ({', '.join(_kql_quote(i) for i in sorted(all_ips)[:20])})")
    if all_roles:
        ct_clauses.append(f"UserIdentityArn in~ ({', '.join(_kql_quote(r) for r in sorted(all_roles)[:10])})")

    if ct_clauses:
        ct_kql = (
            "AWSCloudTrail\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' or '.join(ct_clauses)}\n"
            "| order by TimeGenerated asc"
        )
        ct_res = await with_db(execute_guarded_kql, ct_kql, workspace_id=wid, timespan=iso_ts, max_rows=80)
        ct_rows = ct_res.get("rows") or []
        s3_counts: dict[tuple[str, str], list[dict[str, Any]]] = {}
        role_assumptions: dict[tuple[str, str], list[dict[str, Any]]] = {}

        for row in ct_rows:
            src_ip = str(row.get("SourceIpAddress") or "")
            role_arn = str(row.get("UserIdentityArn") or "")
            ev_name = str(row.get("EventName") or "")
            tg = row.get("TimeGenerated")
            req_p = _ensure_obj(row.get("RequestParameters"))
            req_dict = req_p if isinstance(req_p, dict) else {}

            if not include_internal_peers and is_internal_ip(src_ip) and src_ip not in ips and role_arn not in roles:
                continue

            src_nid = acc.upsert_node(src_ip, first_seen_utc=tg, last_seen_utc=tg) if src_ip else ""
            role_nid = ""
            if role_arn:
                role_risk = "high" if (src_ip and not is_internal_ip(src_ip)) else "medium"
                role_nid = acc.upsert_node(
                    role_arn,
                    kind="aws_iam_role",
                    risk_level=role_risk,
                    badges=["AWS IAM Role"],
                    first_seen_utc=tg,
                    last_seen_utc=tg,
                )
                disc_roles.add(role_arn)
                if src_nid:
                    role_assumptions.setdefault((src_nid, role_nid), []).append(row)

            secret_id = str(req_dict.get("secretId") or "")
            if secret_id and ev_name == "GetSecretValue" and (role_nid or src_nid):
                sec_nid = acc.upsert_node(
                    secret_id,
                    kind="cloud_resource",
                    label=f"Secret: {secret_id}",
                    risk_level="critical",
                    badges=["AWS Secrets Manager"],
                    first_seen_utc=tg,
                    last_seen_utc=tg,
                )
                disc_resources.add(secret_id)
                acc.upsert_edge(
                    role_nid or src_nid,
                    sec_nid,
                    verb="read_secret",
                    source_table="AWSCloudTrail",
                    timestamp_utc=tg,
                    volume_label="GetSecretValue",
                    evidence_kql=(
                        "AWSCloudTrail\n"
                        f"| where EventName == \"GetSecretValue\" and RequestParameters has {_kql_quote(secret_id)}"
                    ),
                    sample_rows=[row],
                )

            bucket = str(req_dict.get("bucketName") or "")
            if bucket and ev_name == "GetObject" and (role_nid or src_nid):
                s3_uri = f"s3://{bucket}"
                s3_counts.setdefault((role_nid or src_nid, s3_uri), []).append(row)

        for (src_nid, role_nid), r_rows in role_assumptions.items():
            first_ts = r_rows[0].get("TimeGenerated")
            ev_set = sorted({str(r.get("EventName") or "") for r in r_rows if r.get("EventName")})
            acc.upsert_edge(
                src_nid,
                role_nid,
                verb="assumed_role",
                source_table="AWSCloudTrail",
                timestamp_utc=first_ts,
                volume_label=f"{len(r_rows)} CloudTrail calls ({', '.join(ev_set[:3])})",
                evidence_kql=(
                    "AWSCloudTrail\n"
                    f"| where TimeGenerated > ago({kql_lb})\n"
                    f"| where UserIdentityArn =~ {_kql_quote(str(r_rows[0].get('UserIdentityArn') or ''))}"
                ),
                sample_rows=r_rows[:3],
            )

        for (actor_nid, s3_uri), b_rows in s3_counts.items():
            first_ts = b_rows[0].get("TimeGenerated")
            s3_nid = acc.upsert_node(
                s3_uri,
                kind="cloud_resource",
                label=s3_uri,
                risk_level="critical" if len(b_rows) >= 5 else "medium",
                badges=["AWS S3 Bucket"],
                first_seen_utc=first_ts,
                last_seen_utc=b_rows[-1].get("TimeGenerated"),
            )
            disc_resources.add(s3_uri)
            acc.upsert_edge(
                actor_nid,
                s3_nid,
                verb="exfiltrated_s3" if len(b_rows) >= 5 else "read_s3",
                source_table="AWSCloudTrail",
                timestamp_utc=first_ts,
                volume_label=f"{len(b_rows)} GetObject downloads",
                evidence_kql=(
                    "AWSCloudTrail\n"
                    f"| where EventName == \"GetObject\" and RequestParameters has {_kql_quote(s3_uri.removeprefix('s3://'))}"
                ),
                sample_rows=b_rows[:3],
            )

    # 4. SigninLogs & AADNonInteractiveUserSignInLogs & AuditLogs
    signin_clauses: list[str] = []
    if ips:
        signin_clauses.append(f"IPAddress in ({', '.join(_kql_quote(i) for i in sorted(ips)[:20])})")
    if users:
        signin_clauses.append(f"UserPrincipalName in~ ({', '.join(_kql_quote(u) for u in sorted(users)[:20])})")

    if signin_clauses:
        si_kql = (
            "SigninLogs\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' or '.join(signin_clauses)}\n"
            "| summarize Failed=countif(ResultType != \"0\"), Succeeded=countif(ResultType == \"0\"), "
            "Apps=make_set(AppDisplayName, 5), Locations=make_set(Location, 5), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by UserPrincipalName, IPAddress"
        )
        si_res = await with_db(execute_guarded_kql, si_kql, workspace_id=wid, timespan=iso_ts, max_rows=40)
        for row in si_res.get("rows") or []:
            upn = str(row.get("UserPrincipalName") or "")
            ip_addr = str(row.get("IPAddress") or "")
            if not upn or not ip_addr:
                continue
            failed = int(row.get("Failed") or 0)
            succ = int(row.get("Succeeded") or 0)
            locs = row.get("Locations") or []
            loc_iso = str(locs[0]) if locs else None
            fs = row.get("FirstSeen")
            ls = row.get("LastSeen")

            wl = await with_db(check_watchlists, upn, workspace_id=wid)
            u_badges = [
                "VIP Watchlist" if m.get("watchlist_alias") == "VIPUsers" else str(m.get("watchlist_alias"))
                for m in (wl.get("matches") or [])
                if m.get("watchlist_alias")
            ]
            u_risk = "critical" if (failed >= 5 and succ >= 1) else ("high" if u_badges else "medium")

            ip_nid = acc.upsert_node(
                ip_addr,
                geo=resolve_ip_geo(ip_addr, country_iso2=loc_iso),
                first_seen_utc=fs,
                last_seen_utc=ls,
            )
            u_nid = acc.upsert_node(
                upn,
                kind="user",
                label=upn,
                risk_level=u_risk,
                badges=u_badges,
                first_seen_utc=fs,
                last_seen_utc=ls,
            )
            disc_users.add(upn)
            disc_ips.add(ip_addr)

            apps = row.get("Apps") or []
            app_str = f" · {apps[0]}" if apps else ""
            verb = "signed_in_as" if succ > 0 else "password_sprayed"
            vol_parts = []
            if failed:
                vol_parts.append(f"{failed} failed")
            if succ:
                vol_parts.append(f"{succ} success")
            acc.upsert_edge(
                ip_nid,
                u_nid,
                verb=verb,
                source_table="SigninLogs",
                timestamp_utc=fs,
                volume_label=f"{' + '.join(vol_parts)} sign-in(s){app_str}",
                evidence_kql=(
                    "SigninLogs\n"
                    f"| where UserPrincipalName =~ {_kql_quote(upn)} and IPAddress == {_kql_quote(ip_addr)}"
                ),
                sample_rows=[row],
            )

        if include_internal_peers and users:
            aud_kql = (
                "AuditLogs\n"
                f"| where TimeGenerated > ago({kql_lb})\n"
                f"| where UserPrincipalName in~ ({', '.join(_kql_quote(u) for u in sorted(users)[:10])})"
            )
            aud_res = await with_db(execute_guarded_kql, aud_kql, workspace_id=wid, timespan=iso_ts, max_rows=20)
            for row in aud_res.get("rows") or []:
                upn = str(row.get("UserPrincipalName") or "")
                op_name = str(row.get("OperationName") or "")
                tg = row.get("TimeGenerated")
                targets = _ensure_obj(row.get("TargetResources"))
                if not upn or not isinstance(targets, list):
                    continue
                u_nid = acc.upsert_node(upn, kind="user", first_seen_utc=tg, last_seen_utc=tg)
                for tgt in targets:
                    if not isinstance(tgt, dict) or not tgt.get("displayName"):
                        continue
                    t_name = str(tgt["displayName"])
                    t_type = str(tgt.get("type") or "").lower()
                    t_kind = "service_principal" if t_type in ("serviceprincipal", "application") else "cloud_resource"
                    t_nid = acc.upsert_node(
                        t_name,
                        kind=t_kind,
                        label=t_name,
                        risk_level="medium",
                        badges=[str(tgt.get("type") or "Entra Resource")],
                        first_seen_utc=tg,
                        last_seen_utc=tg,
                    )
                    acc.upsert_edge(
                        u_nid,
                        t_nid,
                        verb="audited_action",
                        source_table="AuditLogs",
                        timestamp_utc=tg,
                        volume_label=op_name,
                        evidence_kql=f"AuditLogs | where UserPrincipalName =~ {_kql_quote(upn)}",
                        sample_rows=[row],
                    )

    # 5. AzureActivity, AzureDiagnostics & CommonSecurityLog
    all_users = users | disc_users
    az_act_clauses: list[str] = []
    if ips:
        az_act_clauses.append(f"CallerIpAddress in ({', '.join(_kql_quote(i) for i in sorted(ips)[:20])})")
    if all_users:
        az_act_clauses.append(f"Caller in~ ({', '.join(_kql_quote(u) for u in sorted(all_users)[:20])})")

    if az_act_clauses:
        az_kql = (
            "AzureActivity\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' or '.join(az_act_clauses)}\n"
            "| summarize Ops=count(), OpNames=make_set(OperationNameValue, 5), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by Caller, CallerIpAddress, ResourceId"
        )
        az_res = await with_db(execute_guarded_kql, az_kql, workspace_id=wid, timespan=iso_ts, max_rows=30)
        for row in az_res.get("rows") or []:
            caller = str(row.get("Caller") or "")
            caller_ip = str(row.get("CallerIpAddress") or "")
            res_id = str(row.get("ResourceId") or "")
            if not caller or not res_id:
                continue
            if not include_internal_peers and caller_ip and caller_ip not in ips and caller not in users:
                continue
            fs = row.get("FirstSeen")
            ls = row.get("LastSeen")
            u_nid = acc.upsert_node(caller, kind="user", first_seen_utc=fs, last_seen_utc=ls)
            r_nid = acc.upsert_node(res_id, risk_level="high", first_seen_utc=fs, last_seen_utc=ls)
            if "/virtualmachines/" in res_id.lower():
                disc_hosts.add(res_id.rstrip("/").split("/")[-1])
            else:
                disc_resources.add(res_id)
            acc.upsert_edge(
                u_nid,
                r_nid,
                verb="enumerated_azure",
                source_table="AzureActivity",
                timestamp_utc=fs,
                volume_label=f"{row.get('Ops', 1)} ARM control-plane op(s)",
                evidence_kql=f"AzureActivity | where Caller =~ {_kql_quote(caller)}",
                sample_rows=[row],
            )

    diag_clauses: list[str] = []
    if ips:
        diag_clauses.append(f"CallerIPAddress in ({', '.join(_kql_quote(i) for i in sorted(ips)[:20])})")
    if all_users:
        diag_clauses.append(f"identity_claim_upn_s in~ ({', '.join(_kql_quote(u) for u in sorted(all_users)[:20])})")
    if diag_clauses:
        diag_kql = (
            "AzureDiagnostics\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' or '.join(diag_clauses)}\n"
            "| summarize SecretOps=count(), Ops=make_set(OperationName, 5), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by identity_claim_upn_s, CallerIPAddress, Resource"
        )
        diag_res = await with_db(execute_guarded_kql, diag_kql, workspace_id=wid, timespan=iso_ts, max_rows=30)
        for row in diag_res.get("rows") or []:
            upn = str(row.get("identity_claim_upn_s") or "")
            cip = str(row.get("CallerIPAddress") or "")
            vault = str(row.get("Resource") or "")
            if not vault or (not upn and not cip):
                continue
            if not include_internal_peers and is_internal_ip(cip) and cip not in ips:
                continue
            fs = row.get("FirstSeen")
            ls = row.get("LastSeen")
            actor_nid = acc.upsert_node(upn or cip, kind="user" if upn else None, first_seen_utc=fs, last_seen_utc=ls)
            kv_nid = acc.upsert_node(
                vault,
                kind="cloud_resource",
                label=vault,
                risk_level="critical",
                badges=["Azure Key Vault", "CrownJewelAssets"],
                first_seen_utc=fs,
                last_seen_utc=ls,
            )
            disc_resources.add(vault)
            acc.upsert_edge(
                actor_nid,
                kv_nid,
                verb="read_secret",
                source_table="AzureDiagnostics",
                timestamp_utc=fs,
                volume_label=f"{row.get('SecretOps', 1)} Key Vault operation(s)",
                evidence_kql=(
                    "AzureDiagnostics\n"
                    f"| where Resource =~ {_kql_quote(vault)} and OperationName in (\"SecretGet\", \"SecretList\")"
                ),
                sample_rows=[row],
            )

    if ips:
        csl_kql = (
            "CommonSecurityLog\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where SourceIP in ({', '.join(_kql_quote(i) for i in sorted(ips)[:20])}) "
            f"or DestinationIP in ({', '.join(_kql_quote(i) for i in sorted(ips)[:20])})\n"
            "| summarize Hits=count(), TotalSent=sum(SentBytes), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by SourceIP, DestinationIP, DestinationPort, DeviceAction"
        )
        csl_res = await with_db(execute_guarded_kql, csl_kql, workspace_id=wid, timespan=iso_ts, max_rows=20)
        for row in csl_res.get("rows") or []:
            s_ip = str(row.get("SourceIP") or "")
            d_ip = str(row.get("DestinationIP") or "")
            if not s_ip or not d_ip:
                continue
            s_nid = acc.upsert_node(s_ip, first_seen_utc=row.get("FirstSeen"), last_seen_utc=row.get("LastSeen"))
            d_nid = acc.upsert_node(d_ip, first_seen_utc=row.get("FirstSeen"), last_seen_utc=row.get("LastSeen"))
            disc_ips.update({s_ip, d_ip})
            act = str(row.get("DeviceAction") or "allow").lower()
            acc.upsert_edge(
                s_nid,
                d_nid,
                verb="accepted_flow" if act == "allow" else "scanned",
                source_table="CommonSecurityLog",
                timestamp_utc=row.get("FirstSeen"),
                volume_label=f"Firewall {act} · TCP/{row.get('DestinationPort', '')} ({row.get('Hits', 1)} hit(s))",
                evidence_kql=f"CommonSecurityLog | where SourceIP == {_kql_quote(s_ip)} and DestinationIP == {_kql_quote(d_ip)}",
                sample_rows=[row],
            )

    # 6. DeviceProcessEvents & DeviceNetworkEvents
    target_hosts = hosts | disc_hosts
    if target_hosts:
        q_hosts = ", ".join(_kql_quote(h) for h in sorted(target_hosts)[:15])
        proc_kql = (
            "DeviceProcessEvents\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where DeviceName in~ ({q_hosts})\n"
            "| order by TimeGenerated asc"
        )
        proc_res = await with_db(execute_guarded_kql, proc_kql, workspace_id=wid, timespan=iso_ts, max_rows=40)
        for row in proc_res.get("rows") or []:
            dname = str(row.get("DeviceName") or "")
            fname = str(row.get("FileName") or "")
            cmdline = str(row.get("ProcessCommandLine") or "")
            tg = row.get("TimeGenerated")
            is_imds = "169.254.169.254" in cmdline
            is_susp_ps = fname.lower() == "powershell.exe" and ("keyvault" in cmdline.lower() or "hidden" in cmdline.lower())
            if not (is_imds or is_susp_ps or (include_internal_peers and fname in ("sh", "env", "curl", "powershell.exe"))):
                continue
            h_nid = acc.upsert_node(dname, kind="host_vm", label=dname, risk_level="high", first_seen_utc=tg, last_seen_utc=tg)
            p_label = f"{fname} (IMDSv1)" if is_imds else fname
            p_nid = acc.upsert_node(
                f"{dname}:{fname}",
                kind="process",
                label=p_label,
                risk_level="critical" if is_imds else "high",
                badges=["IMDSv1 Credential Theft"] if is_imds else ["Suspicious Process"],
                first_seen_utc=tg,
                last_seen_utc=tg,
            )
            acc.upsert_edge(
                h_nid,
                p_nid,
                verb="spawned",
                source_table="DeviceProcessEvents",
                timestamp_utc=tg,
                volume_label=cmdline[:90],
                evidence_kql=(
                    "DeviceProcessEvents\n"
                    f"| where DeviceName =~ {_kql_quote(dname)} and FileName =~ {_kql_quote(fname)}"
                ),
                sample_rows=[row],
            )
            if is_imds:
                imds_nid = acc.upsert_node(
                    "169.254.169.254",
                    kind="internal_ip",
                    label="169.254.169.254 (IMDSv1)",
                    risk_level="critical",
                    badges=["AWS Instance Metadata API"],
                    first_seen_utc=tg,
                    last_seen_utc=tg,
                )
                acc.upsert_edge(
                    p_nid,
                    imds_nid,
                    verb="queried_imds",
                    source_table="DeviceProcessEvents",
                    timestamp_utc=tg,
                    volume_label="HTTP GET /latest/meta-data/iam/security-credentials",
                    evidence_kql="DeviceProcessEvents | where ProcessCommandLine has \"169.254.169.254\"",
                    sample_rows=[row],
                )
                m_role = re.search(r"security-credentials/([A-Za-z0-9_+=,.@-]+)", cmdline)
                if m_role:
                    r_name = m_role.group(1)
                    matching_arn = next(
                        (r for r in (roles | disc_roles) if r.lower().endswith(f"/{r_name.lower()}")),
                        f"arn:aws:iam::123456789012:role/{r_name}",
                    )
                    r_nid = acc.upsert_node(matching_arn, kind="aws_iam_role", risk_level="critical", first_seen_utc=tg)
                    disc_roles.add(matching_arn)
                    acc.upsert_edge(
                        imds_nid,
                        r_nid,
                        verb="minted_sts_token",
                        source_table="DeviceProcessEvents",
                        timestamp_utc=tg,
                        volume_label=f"Stolen role {r_name}",
                        evidence_kql="DeviceProcessEvents | where ProcessCommandLine has \"security-credentials\"",
                        sample_rows=[row],
                    )

        if include_internal_peers:
            dne_kql = (
                "DeviceNetworkEvents\n"
                f"| where TimeGenerated > ago({kql_lb})\n"
                f"| where DeviceName in~ ({q_hosts})\n"
                "| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
                "by DeviceName, RemoteIP, RemotePort, RemoteUrl, ActionType"
            )
            dne_res = await with_db(execute_guarded_kql, dne_kql, workspace_id=wid, timespan=iso_ts, max_rows=25)
            for row in dne_res.get("rows") or []:
                dname = str(row.get("DeviceName") or "")
                rip = str(row.get("RemoteIP") or "")
                rurl = str(row.get("RemoteUrl") or "")
                fs = row.get("FirstSeen")
                ls = row.get("LastSeen")
                if not dname or not rip:
                    continue
                h_nid = acc.upsert_node(dname, kind="host_vm", first_seen_utc=fs, last_seen_utc=ls)
                rip_nid = acc.upsert_node(rip, first_seen_utc=fs, last_seen_utc=ls)
                acc.upsert_edge(
                    h_nid,
                    rip_nid,
                    verb="accepted_flow",
                    source_table="DeviceNetworkEvents",
                    timestamp_utc=fs,
                    volume_label=f"TCP/{row.get('RemotePort', '')} ({row.get('Events', 1)} event(s))",
                    evidence_kql=f"DeviceNetworkEvents | where DeviceName =~ {_kql_quote(dname)} and RemoteIP == {_kql_quote(rip)}",
                    sample_rows=[row],
                )
                if rurl:
                    url_nid = acc.upsert_node(rurl, kind="url_domain", risk_level="high" if ":9001" in rurl else "low", first_seen_utc=fs)
                    acc.upsert_edge(
                        h_nid,
                        url_nid,
                        verb="connected_url",
                        source_table="DeviceNetworkEvents",
                        timestamp_utc=fs,
                        volume_label=rurl[:80],
                        evidence_kql=f"DeviceNetworkEvents | where RemoteUrl == {_kql_quote(rurl)}",
                        sample_rows=[row],
                    )

    # 7. SecurityAlert correlation
    sa_clauses: list[str] = []
    if incident_number is not None:
        sa_clauses.append(f"ExtendedProperties has {_kql_quote(str(incident_number))}")
    for probe in [*sorted(ips)[:6], *sorted(all_users)[:4], *sorted(target_hosts)[:4], *sorted(all_roles)[:4]]:
        sa_clauses.append(f"Entities has {_kql_quote(probe)} or CompromisedEntity =~ {_kql_quote(probe)}")

    if sa_clauses:
        sa_kql = (
            "SecurityAlert\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' or '.join(sa_clauses[:16])}\n"
            "| order by TimeGenerated asc"
        )
        sa_res = await with_db(execute_guarded_kql, sa_kql, workspace_id=wid, timespan=iso_ts, max_rows=25)
        for row in sa_res.get("rows") or []:
            aid = str(row.get("SystemAlertId") or row.get("AlertName") or "")
            aname = str(row.get("DisplayName") or row.get("AlertName") or aid)
            sev = str(row.get("AlertSeverity") or "Medium").lower()
            tg = row.get("TimeGenerated")
            comp = str(row.get("CompromisedEntity") or "")
            if not aid:
                continue
            a_risk = "critical" if sev == "high" else ("medium" if sev == "medium" else "low")
            tactics = [t.strip() for t in str(row.get("Tactics") or "").split(",") if t.strip()]
            a_nid = acc.upsert_node(
                aid,
                kind="alert",
                label=aname[:90],
                risk_level=a_risk,
                badges=[str(row.get("ProductName") or "Sentinel"), *tactics[:2]],
                first_seen_utc=tg,
                last_seen_utc=tg,
            )
            if comp:
                c_nid = acc.upsert_node(comp, first_seen_utc=tg, last_seen_utc=tg)
                acc.upsert_edge(
                    c_nid,
                    a_nid,
                    verb="triggered_alert",
                    source_table="SecurityAlert",
                    timestamp_utc=tg,
                    volume_label=f"{row.get('AlertSeverity', 'Medium')} · {row.get('ProductName', 'Alert')}",
                    evidence_kql=f"SecurityAlert | where SystemAlertId == {_kql_quote(aid)}",
                    sample_rows=[row],
                )

    return {
        "ips": disc_ips,
        "users": disc_users,
        "hosts": disc_hosts,
        "roles": disc_roles,
        "resources": disc_resources,
    }


def serialize_attack_graph(record: AttackGraphRecord, *, summary_only: bool = False) -> dict[str, Any]:
    """Serialize an :class:`AttackGraphRecord` to API JSON."""
    nodes = list(record.nodes_json or [])
    edges = list(record.edges_json or [])
    out: dict[str, Any] = {
        "id": record.id,
        "tenant_id": record.tenant_id,
        "workspace_id": record.workspace_id,
        "title": record.title,
        "warroom_run_id": record.warroom_run_id,
        "chat_id": record.chat_id,
        "case_id": record.case_id,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "time_min_utc": _iso_or_none(record.time_min_utc),
        "time_max_utc": _iso_or_none(record.time_max_utc),
        "updated_at": _iso_or_none(record.updated_at),
    }
    if not summary_only:
        out["nodes"] = nodes
        out["edges"] = edges
    return out


def _seed_bucket_add(
    raw: str,
    *,
    ips: set[str],
    users: set[str],
    hosts: set[str],
    roles: set[str],
    resources: set[str],
    acc: GraphAccumulator,
) -> None:
    clean = refang_indicator(raw)
    if not clean:
        return
    kind, _, _ = classify_entity_kind(clean)
    acc.upsert_node(clean, kind=kind)
    if kind in ("external_ip", "internal_ip"):
        ips.add(clean)
    elif kind == "user":
        users.add(clean)
    elif kind == "aws_iam_role":
        roles.add(clean)
    elif kind == "host_vm":
        hosts.add(clean)
    else:
        resources.add(clean)


async def build_attack_graph(
    *,
    workspace_id: str | None = None,
    indicator: str | None = None,
    indicators: list[str] | None = None,
    incident_number: int | None = None,
    title: str | None = None,
    warroom_run_id: str | None = None,
    chat_id: str | None = None,
    case_id: str | None = None,
    lookback: str = "14d",
    tenant_id: str = "default",
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Build, deduplicate, and persist an :class:`AttackGraphRecord`."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)

    owns = db is None
    session = db or SessionLocal()
    try:
        from app.sentinel_mcp.schema_index import get_workspace_schemas

        await get_workspace_schemas(wid, db=session)
        with_db = _make_sub_db_runner(session)

        acc = GraphAccumulator()
        ips: set[str] = set()
        users: set[str] = set()
        hosts: set[str] = set()
        roles: set[str] = set()
        resources: set[str] = set()

        seed_list = [s.strip() for s in (indicators or []) if s and s.strip()]
        if indicator and indicator.strip() and indicator.strip() not in seed_list:
            seed_list.insert(0, indicator.strip())

        inc_title = ""
        if incident_number is not None:
            inc_ctx = await with_db(get_incident_context, incident_number, workspace_id=wid)
            if inc_ctx.get("ok"):
                inc = inc_ctx["incident"]
                inc_title = f"Incident #{inc['incident_number']}: {inc['title']}"
                summary = inc_ctx.get("entity_summary") or {}
                for ip in summary.get("ips") or []:
                    _seed_bucket_add(ip, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)
                for u in summary.get("users") or []:
                    _seed_bucket_add(u, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)
                for h in summary.get("hosts") or []:
                    _seed_bucket_add(h, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)
                for cr in summary.get("cloud_resources") or []:
                    _seed_bucket_add(cr, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)

        for s_val in seed_list:
            _seed_bucket_add(s_val, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)

        if not (ips or users or hosts or roles or resources):
            recent = await with_db(list_incidents, wid, status="New,Active", limit=1)
            inc_rows = recent.get("incidents") or []
            if inc_rows and inc_rows[0].get("incident_number"):
                incident_number = int(inc_rows[0]["incident_number"])
                inc_ctx = await with_db(get_incident_context, incident_number, workspace_id=wid)
                if inc_ctx.get("ok"):
                    inc_title = f"Incident #{incident_number}: {inc_ctx['incident']['title']}"
                    for ip in (inc_ctx.get("entity_summary") or {}).get("ips") or []:
                        _seed_bucket_add(ip, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)
            if not (ips or users or hosts or roles or resources):
                _seed_bucket_add(ATTACKER_IP, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)

        hop1 = await _collect_telemetry_into_graph(
            acc,
            wid=wid,
            with_db=with_db,
            ips=ips,
            users=users,
            hosts=hosts,
            roles=roles,
            resources=resources,
            incident_number=incident_number,
            lookback=lookback,
            include_internal_peers=False,
        )

        # When building for a War Room run or an Incident, follow discovered IAM roles & hosts
        # so the full cross-cloud kill chain is connected immediately.
        extra_roles = hop1["roles"] - roles
        extra_hosts = hop1["hosts"] - hosts
        if (warroom_run_id or incident_number is not None) and (extra_roles or extra_hosts):
            await _collect_telemetry_into_graph(
                acc,
                wid=wid,
                with_db=with_db,
                ips=ips,
                users=users | hop1["users"],
                hosts=hosts | hop1["hosts"],
                roles=roles | hop1["roles"],
                resources=resources | hop1["resources"],
                incident_number=incident_number,
                lookback=lookback,
                include_internal_peers=False,
            )

        nodes, edges, t_min, t_max = acc.finalize()
        resolved_title = (
            (title or "").strip()
            or inc_title
            or (f"Attack Graph: {seed_list[0]}" if seed_list else "Investigation Attack Graph")
        )[:256]

        record = AttackGraphRecord(
            tenant_id=tenant_id or "default",
            workspace_id=wid,
            title=resolved_title,
            warroom_run_id=warroom_run_id,
            chat_id=chat_id,
            case_id=case_id,
            nodes_json=nodes,
            edges_json=edges,
            time_min_utc=t_min,
            time_max_utc=t_max,
            updated_at=datetime.now(timezone.utc),
        )
        session.add(record)
        await session.commit()
        await session.refresh(record)
        return serialize_attack_graph(record)
    finally:
        if owns:
            await session.close()


async def expand_node(
    graph_id: str,
    node_id: str,
    *,
    lookback: str = "7d",
    tenant_id: str = "default",
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Run a 1-hop KQL sweep & pivot around ``node_id`` and merge new nodes/edges."""
    owns = db is None
    session = db or SessionLocal()
    try:
        record = (
            await session.execute(
                select(AttackGraphRecord).where(
                    AttackGraphRecord.id == graph_id,
                    AttackGraphRecord.tenant_id == (tenant_id or "default"),
                )
            )
        ).scalar_one_or_none()
        if record is None:
            raise LookupError(f"Attack graph '{graph_id}' not found.")

        wid = record.workspace_id or DEMO_WORKSPACE_ID
        existing_nodes = list(record.nodes_json or [])
        existing_edges = list(record.edges_json or [])
        before_node_ids = {str(n.get("id")) for n in existing_nodes if isinstance(n, dict)}
        before_edge_ids = {str(e.get("id")) for e in existing_edges if isinstance(e, dict)}

        target_node = next(
            (n for n in existing_nodes if str(n.get("id", "")).lower() == (node_id or "").strip().lower()),
            None,
        )
        if target_node is None:
            if ":" in (node_id or ""):
                raw_kind, raw_val = node_id.split(":", 1)
                entity_val = raw_val.strip()
                entity_kind = raw_kind.strip().lower()
            else:
                raise ValueError(f"Node '{node_id}' does not exist in attack graph '{graph_id}'.")
        else:
            entity_val = str(target_node.get("value") or "").strip()
            entity_kind = str(target_node.get("kind") or "").strip().lower()
            if entity_kind == "process" and ":" in entity_val:
                entity_val = entity_val.split(":", 1)[0]
                entity_kind = "host_vm"

        acc = GraphAccumulator(existing_nodes, existing_edges)
        ips: set[str] = set()
        users: set[str] = set()
        hosts: set[str] = set()
        roles: set[str] = set()
        resources: set[str] = set()
        _seed_bucket_add(
            entity_val,
            ips=ips,
            users=users,
            hosts=hosts,
            roles=roles,
            resources=resources,
            acc=acc,
        )

        # Multi-table 1-hop sweep to discover peer indicators across all Analytics tables
        from app.sentinel_mcp.schema_index import get_workspace_schemas

        await get_workspace_schemas(wid, db=session)
        with_db = _make_sub_db_runner(session)

        anchor_id = next(
            (str(n["id"]) for n in acc.nodes.values() if str(n["id"]).lower() == (node_id or "").strip().lower()),
            "",
        )
        try:
            sweep_res = await with_db(sweep_indicator, entity_val, workspace_id=wid, lookback=lookback)
        except ValueError:
            sweep_res = {"tables_matched": []}

        for tm in sweep_res.get("tables_matched") or []:
            tname = str(tm.get("table_name") or "")
            fs = tm.get("first_seen")
            ls = tm.get("last_seen")
            for peer in tm.get("sample_peers") or []:
                peer_str = str(peer or "").strip()
                if not peer_str or peer_str.lower() == entity_val.lower():
                    continue
                p_kind, _, _ = classify_entity_kind(peer_str)
                peer_nid = acc.upsert_node(peer_str, kind=p_kind, first_seen_utc=fs, last_seen_utc=ls)
                if p_kind in ("external_ip", "internal_ip"):
                    ips.add(peer_str)
                elif p_kind == "user":
                    users.add(peer_str)
                elif p_kind == "aws_iam_role":
                    roles.add(peer_str)
                elif p_kind == "host_vm":
                    hosts.add(peer_str)
                if anchor_id and peer_nid and anchor_id != peer_nid:
                    acc.upsert_edge(
                        anchor_id,
                        peer_nid,
                        verb="pivoted_to",
                        source_table=tname or "Sweep",
                        timestamp_utc=fs,
                        volume_label=f"{tm.get('hits', 1)} hit(s) in {tname}",
                        evidence_kql=f"{tname}\n| where TimeGenerated > ago({ _lookback_pair(lookback)[0] }) | take 20",
                    )

        await _collect_telemetry_into_graph(
            acc,
            wid=wid,
            with_db=with_db,
            ips=ips,
            users=users,
            hosts=hosts,
            roles=roles,
            resources=resources,
            lookback=lookback,
            include_internal_peers=True,
        )

        nodes, edges, t_min, t_max = acc.finalize()
        record.nodes_json = nodes
        record.edges_json = edges
        record.time_min_utc = t_min
        record.time_max_utc = t_max
        record.updated_at = datetime.now(timezone.utc)
        await session.commit()
        await session.refresh(record)

        after_node_ids = {str(n["id"]) for n in nodes}
        after_edge_ids = {str(e["id"]) for e in edges}
        return {
            "graph": serialize_attack_graph(record),
            "added_nodes": len(after_node_ids - before_node_ids),
            "added_edges": len(after_edge_ids - before_edge_ids),
        }
    finally:
        if owns:
            await session.close()


async def list_attack_graphs(
    *,
    tenant_id: str = "default",
    workspace_id: str | None = None,
    limit: int = 50,
    db: AsyncSession | None = None,
) -> list[dict[str, Any]]:
    owns = db is None
    session = db or SessionLocal()
    try:
        stmt = select(AttackGraphRecord).where(
            AttackGraphRecord.tenant_id == (tenant_id or "default")
        )
        if workspace_id:
            stmt = stmt.where(AttackGraphRecord.workspace_id == workspace_id)
        stmt = stmt.order_by(AttackGraphRecord.updated_at.desc()).limit(max(1, min(limit, 200)))
        rows = list((await session.execute(stmt)).scalars().all())
        return [serialize_attack_graph(r) for r in rows]
    finally:
        if owns:
            await session.close()


async def get_attack_graph(
    graph_id: str,
    *,
    tenant_id: str = "default",
    db: AsyncSession | None = None,
) -> dict[str, Any] | None:
    owns = db is None
    session = db or SessionLocal()
    try:
        row = (
            await session.execute(
                select(AttackGraphRecord).where(
                    AttackGraphRecord.id == graph_id,
                    AttackGraphRecord.tenant_id == (tenant_id or "default"),
                )
            )
        ).scalar_one_or_none()
        return serialize_attack_graph(row) if row is not None else None
    finally:
        if owns:
            await session.close()
