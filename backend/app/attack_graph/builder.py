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
    check_watchlists_batch,
    extract_sentinel_alert_entities,
    get_incident_context,
    list_incidents,
)
from app.sentinel_mcp.ioc_sweeper import refang_indicator, sweep_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.sentinel_mcp.schema_index import get_workspace_schemas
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

_BOGUS_ENTITY_VALUES: frozenset[str] = frozenset(
    {
        "n/a",
        "na",
        "none",
        "null",
        "unknown",
        "-",
        "--",
        "unassigned",
        "not applicable",
        "undefined",
        "empty",
    }
)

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
    try:
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.version == 4 and ip_obj in ipaddress.ip_network("140.82.112.0/20"):
            return {
                "country_iso2": "US",
                "country_name": "United States",
                "lat": 37.7749,
                "lon": -122.4194,
                "asn": asn or "AS36459 GitHub, Inc.",
            }
    except ValueError:
        pass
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
    prefix_key = ".".join(clean.split(".")[:3]) if "." in clean else clean
    idx = sum(ord(ch) for ch in prefix_key) % len(_FALLBACK_HUBS)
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
        if not raw or raw.lower() in _BOGUS_ENTITY_VALUES:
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
    incident_alert_ids: list[str] | None = None,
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

    schemas = await with_db(get_workspace_schemas, wid)
    schema_by_low = {s["table_name"].lower(): s for s in (schemas or [])}
    ws_obj = resolve_workspace(wid)
    is_demo = bool((ws_obj and ws_obj.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    def _analytics_available(tbl: str) -> bool:
        if is_demo or not schema_by_low:
            return True
        sch = schema_by_low.get(tbl.lower())
        if not sch or str(sch.get("plan") or "Analytics") in ("Basic", "Auxiliary"):
            return False
        return float(sch.get("total_gb_14d") or 0.0) > 0.0 or tbl in (
            "SecurityAlert",
            "OfficeActivity",
            "AzureActivity",
            "AuditLogs",
        )

    # 1. Enrich external IPs & Watchlists
    ext_ips = [ip for ip in ips if is_valid_ip(ip) and not is_internal_ip(ip)]
    if ext_ips:
        await asyncio.gather(*(_enrich_ip_into_graph(acc, ip, wid, with_db) for ip in ext_ips[:8]))

    # 2. AWSVPCFlow (only when on Analytics tier or demo workspace)
    vpc_filters: list[str] = []
    if ips:
        q_ips = ", ".join(_kql_quote(i) for i in sorted(ips)[:20])
        vpc_filters.append(f"SrcIpAddr in ({q_ips}) or DstIpAddr in ({q_ips})")
    inst_ids = [r for r in resources if r.lower().startswith(("i-", "eni-"))]
    if inst_ids:
        q_inst = ", ".join(_kql_quote(r) for r in inst_ids[:10])
        vpc_filters.append(f"InstanceId in~ ({q_inst}) or InterfaceId in~ ({q_inst})")

    if vpc_filters and _analytics_available("AWSVPCFlow"):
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
            ports_raw = _ensure_obj(row.get("Ports"))
            ports = [p for p in ports_raw if p not in (None, "")] if isinstance(ports_raw, list) else []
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

    if ct_clauses and _analytics_available("AWSCloudTrail"):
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

    if signin_clauses and _analytics_available("SigninLogs"):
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
        si_rows = list(si_res.get("rows") or [])
        si_upns = list(dict.fromkeys(str(r.get("UserPrincipalName") or "") for r in si_rows if r.get("UserPrincipalName")))
        wl_batch = await with_db(check_watchlists_batch, si_upns, workspace_id=wid) if si_upns else []
        wl_aliases_by_upn: dict[str, list[str]] = {}
        for m in wl_batch or []:
            sk = str(m.get("search_key") or m.get("SearchKey") or "").lower()
            al = str(m.get("watchlist_alias") or m.get("WatchlistAlias") or "")
            if sk and al:
                wl_aliases_by_upn.setdefault(sk, []).append(
                    "VIP Watchlist" if al == "VIPUsers" else al
                )

        for row in si_rows:
            upn = str(row.get("UserPrincipalName") or "")
            ip_addr = str(row.get("IPAddress") or "")
            if not upn or not ip_addr:
                continue
            failed = int(row.get("Failed") or 0)
            succ = int(row.get("Succeeded") or 0)
            locs_raw = _ensure_obj(row.get("Locations"))
            locs = [x for x in locs_raw if x not in (None, "")] if isinstance(locs_raw, list) else []
            loc_iso = str(locs[0]) if locs else None
            fs = row.get("FirstSeen")
            ls = row.get("LastSeen")

            u_badges = list(dict.fromkeys(wl_aliases_by_upn.get(upn.lower(), [])))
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

            apps_raw = _ensure_obj(row.get("Apps"))
            apps = [x for x in apps_raw if x not in (None, "")] if isinstance(apps_raw, list) else []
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

        if include_internal_peers and users and _analytics_available("AuditLogs"):
            q_aud_users = ", ".join(_kql_quote(u) for u in sorted(users)[:10])
            aud_kql = (
                f"AuditLogs\n| where TimeGenerated > ago({kql_lb})\n| where UserPrincipalName in~ ({q_aud_users})"
                if is_demo
                else (
                    "AuditLogs\n"
                    f"| where TimeGenerated > ago({kql_lb})\n"
                    '| extend _ActorUpn = tostring(InitiatedBy.user.userPrincipalName)\n'
                    f"| where _ActorUpn in~ ({q_aud_users})"
                )
            )
            aud_res = await with_db(execute_guarded_kql, aud_kql, workspace_id=wid, timespan=iso_ts, max_rows=20)
            for row in aud_res.get("rows") or []:
                upn = str(row.get("_ActorUpn") or row.get("UserPrincipalName") or "")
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

    if az_act_clauses and _analytics_available("AzureActivity"):
        az_kql = (
            "AzureActivity\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' or '.join(az_act_clauses)}\n"
            '| extend NormResourceId = coalesce(column_ifexists("ResourceId", ""), column_ifexists("_ResourceId", ""))\n'
            "| summarize Ops=count(), OpNames=make_set(OperationNameValue, 5), "
            "FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by Caller, CallerIpAddress, ResourceId=NormResourceId"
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
    if diag_clauses and _analytics_available("AzureDiagnostics"):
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

    if ips and _analytics_available("CommonSecurityLog"):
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

    # 5b. Azure Firewall (AZFWNetworkRule), Azure Storage (StorageBlobLogs), Entra Service Principals, M365 OfficeActivity/CloudAppEvents & Defender Email/Click
    if ips and _analytics_available("AZFWNetworkRule"):
        q_ips_azfw = ", ".join(_kql_quote(i) for i in sorted(ips)[:20])
        azfw_kql = (
            "AZFWNetworkRule\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where SourceIp in ({q_ips_azfw}) or DestinationIp in ({q_ips_azfw})\n"
            "| summarize Hits=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by SourceIp, DestinationIp, DestinationPort, Action"
        )
        azfw_res = await with_db(execute_guarded_kql, azfw_kql, workspace_id=wid, timespan=iso_ts, max_rows=20)
        for row in azfw_res.get("rows") or []:
            s_ip = str(row.get("SourceIp") or "")
            d_ip = str(row.get("DestinationIp") or "")
            if not s_ip or not d_ip:
                continue
            s_nid = acc.upsert_node(s_ip, first_seen_utc=row.get("FirstSeen"), last_seen_utc=row.get("LastSeen"))
            d_nid = acc.upsert_node(d_ip, first_seen_utc=row.get("FirstSeen"), last_seen_utc=row.get("LastSeen"))
            disc_ips.update({s_ip, d_ip})
            act = str(row.get("Action") or "Allow").lower()
            acc.upsert_edge(
                s_nid,
                d_nid,
                verb="accepted_flow" if "allow" in act else "scanned",
                source_table="AZFWNetworkRule",
                timestamp_utc=row.get("FirstSeen"),
                volume_label=f"Azure FW {act} · TCP/{row.get('DestinationPort', '')} ({row.get('Hits', 1)} hit(s))",
                evidence_kql=f"AZFWNetworkRule | where SourceIp == {_kql_quote(s_ip)} and DestinationIp == {_kql_quote(d_ip)}",
                sample_rows=[row],
            )

    if (ips or all_users) and _analytics_available("AADServicePrincipalSignInLogs"):
        sp_clauses: list[str] = []
        if ips:
            sp_clauses.append(f"IPAddress in ({', '.join(_kql_quote(i) for i in sorted(ips)[:15])})")
        if all_users:
            sp_clauses.append(f"ServicePrincipalName in~ ({', '.join(_kql_quote(u) for u in sorted(all_users)[:15])})")
        sp_res = await with_db(
            execute_guarded_kql,
            f"AADServicePrincipalSignInLogs\n| where TimeGenerated > ago({kql_lb})\n| where {' or '.join(sp_clauses)}\n"
            "| summarize Calls=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by ServicePrincipalName, IPAddress, ResourceDisplayName",
            workspace_id=wid,
            timespan=iso_ts,
            max_rows=20,
        )
        for row in sp_res.get("rows") or []:
            spn = str(row.get("ServicePrincipalName") or "")
            sip = str(row.get("IPAddress") or "")
            res_disp = str(row.get("ResourceDisplayName") or "")
            if not spn:
                continue
            sp_nid = acc.upsert_node(
                spn,
                kind="service_principal",
                label=spn,
                risk_level="medium",
                badges=["Entra Service Principal"],
                first_seen_utc=row.get("FirstSeen"),
                last_seen_utc=row.get("LastSeen"),
            )
            if sip:
                ip_nid = acc.upsert_node(sip, first_seen_utc=row.get("FirstSeen"), last_seen_utc=row.get("LastSeen"))
                acc.upsert_edge(
                    ip_nid,
                    sp_nid,
                    verb="authenticated_spn",
                    source_table="AADServicePrincipalSignInLogs",
                    timestamp_utc=row.get("FirstSeen"),
                    volume_label=f"{row.get('Calls', 1)} SPN sign-in(s) -> {res_disp}",
                    evidence_kql=f"AADServicePrincipalSignInLogs | where ServicePrincipalName =~ {_kql_quote(spn)}",
                    sample_rows=[row],
                )

    if (ips or all_users) and _analytics_available("OfficeActivity"):
        oa_clauses: list[str] = []
        if all_users:
            oa_clauses.append(f"UserId in~ ({', '.join(_kql_quote(u) for u in sorted(all_users)[:15])})")
        for single_ip in sorted(ips)[:10]:
            oa_clauses.append(f'ClientIP == {_kql_quote(single_ip)} or ClientIP startswith {_kql_quote(single_ip + ":")}')
        oa_res = await with_db(
            execute_guarded_kql,
            f"OfficeActivity\n| where TimeGenerated > ago({kql_lb})\n| where {' or '.join(oa_clauses)}\n"
            "| summarize Events=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by UserId, OfficeWorkload, Operation",
            workspace_id=wid,
            timespan=iso_ts,
            max_rows=20,
        )
        for row in oa_res.get("rows") or []:
            uid = str(row.get("UserId") or "")
            wl = str(row.get("OfficeWorkload") or "M365")
            op = str(row.get("Operation") or "Access")
            if not uid:
                continue
            u_nid = acc.upsert_node(uid, kind="user", first_seen_utc=row.get("FirstSeen"), last_seen_utc=row.get("LastSeen"))
            m_nid = acc.upsert_node(
                f"m365:{wl}",
                kind="cloud_resource",
                label=f"M365 {wl}",
                risk_level="high" if op in ("MailItemsAccessed", "FileDownloaded", "New-InboxRule", "Add-MailboxPermission") else "medium",
                badges=["Microsoft 365", wl],
                first_seen_utc=row.get("FirstSeen"),
                last_seen_utc=row.get("LastSeen"),
            )
            acc.upsert_edge(
                u_nid,
                m_nid,
                verb=op,
                source_table="OfficeActivity",
                timestamp_utc=row.get("FirstSeen"),
                volume_label=f"{op} ({row.get('Events', 1)} event(s))",
                evidence_kql=f"OfficeActivity | where UserId =~ {_kql_quote(uid)} and Operation == {_kql_quote(op)}",
                sample_rows=[row],
            )

    if all_users and _analytics_available("UrlClickEvents"):
        q_u_click = ", ".join(_kql_quote(u) for u in sorted(all_users)[:15])
        uc_res = await with_db(
            execute_guarded_kql,
            f"UrlClickEvents\n| where TimeGenerated > ago({kql_lb})\n| where AccountUpn in~ ({q_u_click})\n"
            "| summarize Clicks=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by AccountUpn, Url, ActionType",
            workspace_id=wid,
            timespan=iso_ts,
            max_rows=15,
        )
        for row in uc_res.get("rows") or []:
            upn_c = str(row.get("AccountUpn") or "")
            url_c = str(row.get("Url") or "")
            if not upn_c or not url_c:
                continue
            u_nid = acc.upsert_node(upn_c, kind="user", first_seen_utc=row.get("FirstSeen"), last_seen_utc=row.get("LastSeen"))
            url_nid = acc.upsert_node(url_c, kind="url_domain", label=url_c[:72], risk_level="high", badges=["SafeLinks Click"], first_seen_utc=row.get("FirstSeen"))
            acc.upsert_edge(
                u_nid,
                url_nid,
                verb="clicked_url",
                source_table="UrlClickEvents",
                timestamp_utc=row.get("FirstSeen"),
                volume_label=f"{row.get('ActionType')} ({row.get('Clicks', 1)} click(s))",
                evidence_kql=f"UrlClickEvents | where AccountUpn =~ {_kql_quote(upn_c)}",
                sample_rows=[row],
            )

    if ips and _analytics_available("StorageBlobLogs"):
        q_ips_sb = ", ".join(_kql_quote(i) for i in sorted(ips)[:15])
        sb_res = await with_db(
            execute_guarded_kql,
            f"StorageBlobLogs\n| where TimeGenerated > ago({kql_lb})\n| where CallerIpAddress in ({q_ips_sb})\n"
            "| summarize Ops=count(), TotalBytes=sum(ResponseBodySize), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by CallerIpAddress, AccountName, OperationName",
            workspace_id=wid,
            timespan=iso_ts,
            max_rows=15,
        )
        for row in sb_res.get("rows") or []:
            cip = str(row.get("CallerIpAddress") or "")
            acct_n = str(row.get("AccountName") or "")
            if not cip or not acct_n:
                continue
            ip_nid = acc.upsert_node(cip, first_seen_utc=row.get("FirstSeen"), last_seen_utc=row.get("LastSeen"))
            st_nid = acc.upsert_node(acct_n, kind="cloud_resource", label=f"blob://{acct_n}", risk_level="high", badges=["Azure Blob Storage"], first_seen_utc=row.get("FirstSeen"))
            acc.upsert_edge(
                ip_nid,
                st_nid,
                verb=str(row.get("OperationName") or "GetBlob"),
                source_table="StorageBlobLogs",
                timestamp_utc=row.get("FirstSeen"),
                volume_label=f"{row.get('Ops', 1)} op(s)",
                evidence_kql=f"StorageBlobLogs | where AccountName =~ {_kql_quote(acct_n)}",
                sample_rows=[row],
            )

    # 6. DeviceLogonEvents, DeviceProcessEvents & DeviceNetworkEvents
    target_hosts = hosts | disc_hosts
    dle_clauses: list[str] = []
    if all_users:
        short_users = {u.split("@", 1)[0].split("\\")[-1].lower() for u in all_users if u.strip()}
        q_full_u = ", ".join(_kql_quote(u) for u in sorted(all_users)[:15])
        q_short_u = ", ".join(_kql_quote(u) for u in sorted(short_users)[:15])
        dle_clauses.append(
            f'AccountUpn in~ ({q_full_u}) or AccountName in~ ({q_short_u}) or AccountName in~ ({q_full_u})'
        )
    if ips:
        dle_clauses.append(f"RemoteIP in ({', '.join(_kql_quote(i) for i in sorted(ips)[:15])})")
    if target_hosts and include_internal_peers:
        dle_clauses.append(f"DeviceName in~ ({', '.join(_kql_quote(h) for h in sorted(target_hosts)[:10])})")

    if dle_clauses and _analytics_available("DeviceLogonEvents"):
        dle_kql = (
            "DeviceLogonEvents\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' or '.join(dle_clauses)}\n"
            '| summarize Failed=countif(ActionType =~ "LogonFailed"), '
            'Succeeded=countif(ActionType =~ "LogonSuccess"), '
            "LogonTypes=make_set(LogonType, 5), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) "
            "by AccountName, AccountUpn, DeviceName, RemoteIP"
        )
        dle_res = await with_db(execute_guarded_kql, dle_kql, workspace_id=wid, timespan=iso_ts, max_rows=35)
        for row in dle_res.get("rows") or []:
            acct = str(row.get("AccountUpn") or row.get("AccountName") or "").strip()
            dev = str(row.get("DeviceName") or "").strip()
            rip = str(row.get("RemoteIP") or "").strip()
            failed = int(row.get("Failed") or 0)
            succ = int(row.get("Succeeded") or 0)
            fs = row.get("FirstSeen")
            ls = row.get("LastSeen")
            if not acct and not dev:
                continue
            u_risk = "critical" if (failed >= 5 and succ >= 1) else ("high" if failed >= 5 else "medium")
            u_nid = acc.upsert_node(acct, kind="user", label=acct, risk_level=u_risk, first_seen_utc=fs, last_seen_utc=ls) if acct else ""
            h_nid = acc.upsert_node(dev, kind="host_vm", label=dev, risk_level="high" if succ > 0 else "medium", first_seen_utc=fs, last_seen_utc=ls) if dev else ""
            if acct:
                disc_users.add(acct)
            if dev:
                disc_hosts.add(dev)
                target_hosts.add(dev)
            vol_parts = []
            if failed:
                vol_parts.append(f"{failed} failed")
            if succ:
                vol_parts.append(f"{succ} success")
            vol_lbl = f"{' + '.join(vol_parts) or '1'} host logon(s)"
            ev_kql = (
                "DeviceLogonEvents\n"
                f"| where TimeGenerated > ago({kql_lb})\n"
                + (f"| where AccountName =~ {_kql_quote(str(row.get('AccountName') or acct))}" if acct else f"| where DeviceName =~ {_kql_quote(dev)}")
            )
            if rip and is_valid_ip(rip) and rip not in ("127.0.0.1", "::1", "0.0.0.0"):  # nosec B104
                ip_nid = acc.upsert_node(rip, first_seen_utc=fs, last_seen_utc=ls)
                disc_ips.add(rip)
                if u_nid:
                    acc.upsert_edge(
                        ip_nid,
                        u_nid,
                        verb="signed_in_as" if succ > 0 else "password_sprayed",
                        source_table="DeviceLogonEvents",
                        timestamp_utc=fs,
                        volume_label=vol_lbl,
                        evidence_kql=ev_kql,
                        sample_rows=[row],
                    )
            if u_nid and h_nid:
                acc.upsert_edge(
                    u_nid,
                    h_nid,
                    verb="authenticated_on" if succ > 0 else "failed_logon",
                    source_table="DeviceLogonEvents",
                    timestamp_utc=fs,
                    volume_label=vol_lbl,
                    evidence_kql=ev_kql,
                    sample_rows=[row],
                )

    if target_hosts and _analytics_available("DeviceProcessEvents"):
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

        if include_internal_peers and _analytics_available("DeviceNetworkEvents"):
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

    # 7. SecurityAlert correlation (exact SystemAlertId on live workspaces; never substring-scan ExtendedProperties on live tenants)
    sa_clauses: list[str] = []
    clean_alert_ids = [str(a).strip() for a in (incident_alert_ids or []) if str(a).strip()]
    if clean_alert_ids:
        sa_clauses.append(
            f"SystemAlertId in ({', '.join(_kql_quote(a) for a in clean_alert_ids[:40])})"
        )
    elif incident_number is not None and is_demo:
        sa_clauses.append(f"ExtendedProperties has {_kql_quote(str(incident_number))}")
    for probe in [*sorted(ips)[:6], *sorted(all_users)[:4], *sorted(target_hosts)[:4], *sorted(all_roles)[:4]]:
        if probe.lower() not in _BOGUS_ENTITY_VALUES:
            sa_clauses.append(f"Entities has {_kql_quote(probe)} or CompromisedEntity =~ {_kql_quote(probe)}")

    if sa_clauses and _analytics_available("SecurityAlert"):
        sa_kql = (
            "SecurityAlert\n"
            f"| where TimeGenerated > ago({kql_lb})\n"
            f"| where {' or '.join(sa_clauses[:16])}\n"
            "| summarize arg_max(TimeGenerated, *) by SystemAlertId\n"
            "| order by TimeGenerated asc"
        )
        sa_res = await with_db(
            execute_guarded_kql,
            sa_kql,
            workspace_id=wid,
            timespan=iso_ts,
            max_rows=25,
            max_serialized_bytes=524_288,
            max_cell_chars=32_768,
        )
        _ingest_alert_rows_into_graph(
            acc,
            sa_res.get("rows") or [],
            disc_ips=disc_ips,
            disc_users=disc_users,
            disc_hosts=disc_hosts,
            disc_resources=disc_resources,
        )

    return {
        "ips": disc_ips,
        "users": disc_users,
        "hosts": disc_hosts,
        "roles": disc_roles,
        "resources": disc_resources,
    }


def _ingest_alert_rows_into_graph(
    acc: GraphAccumulator,
    alert_rows: list[dict[str, Any]],
    *,
    disc_ips: set[str] | None = None,
    disc_users: set[str] | None = None,
    disc_hosts: set[str] | None = None,
    disc_resources: set[str] | None = None,
) -> list[str]:
    """Add SecurityAlert / ARM alert rows and their structured entities into ``acc``."""
    created_alert_nids: list[str] = []
    for row in alert_rows:
        aid = str(row.get("SystemAlertId") or row.get("AlertName") or "").strip()
        aname = str(row.get("DisplayName") or row.get("AlertName") or aid).strip()
        sev = str(row.get("AlertSeverity") or "Medium").lower()
        tg = row.get("TimeGenerated") or row.get("StartTime")
        comp = str(row.get("CompromisedEntity") or "").strip()
        if not aid:
            continue
        a_risk = "critical" if sev == "high" else ("medium" if sev == "medium" else "low")
        raw_tactics = row.get("Tactics")
        if isinstance(raw_tactics, list):
            tactics = [str(t).strip() for t in raw_tactics if str(t).strip()]
        else:
            tactics = [t.strip() for t in str(raw_tactics or "").split(",") if t.strip()]
        a_nid = acc.upsert_node(
            aid,
            kind="alert",
            label=aname[:90],
            risk_level=a_risk,
            badges=[str(row.get("ProductName") or "Sentinel"), *tactics[:2]],
            first_seen_utc=tg,
            last_seen_utc=tg,
        )
        if not a_nid:
            continue
        created_alert_nids.append(a_nid)
        ev_alert_kql = f"SecurityAlert | where SystemAlertId == {_kql_quote(aid)}"
        vol_alert = f"{row.get('AlertSeverity', 'Medium')} · {row.get('ProductName', 'Alert')}"
        linked_entity_nids: list[str] = []
        if comp and comp.lower() not in _BOGUS_ENTITY_VALUES:
            c_nid = acc.upsert_node(comp, first_seen_utc=tg, last_seen_utc=tg)
            if c_nid:
                linked_entity_nids.append(c_nid)

        row_ents, r_ips, r_users, r_hosts, r_cloud = extract_sentinel_alert_entities([row])
        if disc_ips is not None:
            disc_ips.update(x for x in r_ips if x.lower() not in _BOGUS_ENTITY_VALUES)
        if disc_users is not None:
            disc_users.update(x for x in r_users if x.lower() not in _BOGUS_ENTITY_VALUES)
        if disc_hosts is not None:
            disc_hosts.update(x for x in r_hosts if x.lower() not in _BOGUS_ENTITY_VALUES)
        if disc_resources is not None:
            disc_resources.update(x for x in r_cloud if x.lower() not in _BOGUS_ENTITY_VALUES)
        host_nid_in_alert = ""
        for ent in row_ents[:12]:
            et = str(ent.get("Type") or ent.get("type") or "").lower()
            e_nid = ""
            if et == "ip" and ent.get("Address"):
                e_nid = acc.upsert_node(str(ent["Address"]), first_seen_utc=tg, last_seen_utc=tg)
            elif et in ("account", "mailbox"):
                u_val = str(ent.get("UserPrincipalName") or ent.get("MailboxPrimaryAddress") or ent.get("Name") or "").strip()
                if u_val:
                    e_nid = acc.upsert_node(u_val, kind="user", label=u_val, risk_level="medium", first_seen_utc=tg, last_seen_utc=tg)
            elif et == "host" and ent.get("HostName"):
                h_val = str(ent["HostName"]).strip()
                e_nid = acc.upsert_node(h_val, kind="host_vm", label=h_val, risk_level="high", first_seen_utc=tg, last_seen_utc=tg)
                host_nid_in_alert = e_nid
            elif et == "process":
                p_name = str(ent.get("Name") or ent.get("ImageFileName") or ent.get("ProcessId") or "").strip()
                if p_name:
                    p_short = p_name.split("/")[-1].split("\\")[-1]
                    e_nid = acc.upsert_node(
                            p_name,
                            kind="process",
                            label=p_short[:48],
                            risk_level="high",
                            badges=[f"PID {ent['ProcessId']}"] if ent.get("ProcessId") else None,
                            first_seen_utc=tg,
                            last_seen_utc=tg,
                    )
                    if host_nid_in_alert and e_nid:
                            acc.upsert_edge(
                                host_nid_in_alert,
                                e_nid,
                                verb="spawned",
                                source_table="SecurityAlert",
                                timestamp_utc=tg,
                                volume_label=str(ent.get("CommandLine") or p_name)[:80],
                                evidence_kql=ev_alert_kql,
                                sample_rows=[row],
                            )
            elif et == "filehash" and str(ent.get("Algorithm") or "").upper() == "SHA256" and ent.get("Value"):
                e_nid = acc.upsert_node(
                    str(ent["Value"]),
                    kind="file_hash",
                    badges=["SHA256"],
                    first_seen_utc=tg,
                    last_seen_utc=tg,
                )
            if e_nid and e_nid not in linked_entity_nids:
                linked_entity_nids.append(e_nid)

        for e_nid in linked_entity_nids:
            acc.upsert_edge(
                e_nid,
                a_nid,
                verb="triggered_alert",
                source_table="SecurityAlert",
                timestamp_utc=tg,
                volume_label=vol_alert,
                evidence_kql=ev_alert_kql,
                sample_rows=[row],
            )
    return created_alert_nids


_FALLBACK_ASNS: frozenset[str] = frozenset(h[4] for h in _FALLBACK_HUBS)


def _normalize_serialized_node(raw_node: Any) -> Any:
    if not isinstance(raw_node, dict):
        return raw_node
    if str(raw_node.get("kind") or "").lower() != "external_ip":
        return raw_node
    ip_val = str(raw_node.get("value") or raw_node.get("label") or "").strip()
    geo = raw_node.get("geo")
    if not ip_val or not isinstance(geo, dict):
        return raw_node
    # Refresh synthetic fallback-hub geo or known SaaS CIDRs (e.g. GitHub 140.82.112.0/20)
    # so every IP in a /24 subnet shares coherent ASN/country metadata.
    if str(geo.get("asn") or "") in _FALLBACK_ASNS:
        refreshed = resolve_ip_geo(ip_val)
        if refreshed:
            return {**raw_node, "geo": refreshed}
    return raw_node


def serialize_attack_graph(record: AttackGraphRecord, *, summary_only: bool = False) -> dict[str, Any]:
    """Serialize an :class:`AttackGraphRecord` to API JSON."""
    raw_nodes = [_normalize_serialized_node(n) for n in (record.nodes_json or [])]
    alert_values_low = {
        str(n.get("value") or "").strip().lower()
        for n in raw_nodes
        if isinstance(n, dict) and str(n.get("kind") or "").lower() == "alert" and n.get("value")
    }
    # Filter out any legacy host_vm:<alert-guid> stub artifacts created when an alert GUID was previously swept as a host
    nodes = [
        n
        for n in raw_nodes
        if not (
            isinstance(n, dict)
            and str(n.get("kind") or "").lower() == "host_vm"
            and str(n.get("value") or "").strip().lower() in alert_values_low
        )
    ]
    valid_ids = {str(n.get("id")) for n in nodes if isinstance(n, dict) and n.get("id")}
    edges = [
        e
        for e in (record.edges_json or [])
        if not isinstance(e, dict)
        or (str(e.get("source") or e.get("source_node_id") or "") in valid_ids and str(e.get("target") or e.get("target_node_id") or "") in valid_ids)
    ]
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
    hint_kind: str | None = None,
) -> None:
    clean = refang_indicator(raw)
    if not clean or clean.lower() in _BOGUS_ENTITY_VALUES:
        return
    kind, _, _ = classify_entity_kind(clean, hint_kind=hint_kind)
    acc.upsert_node(clean, kind=kind)
    if kind in ("external_ip", "internal_ip"):
        ips.add(clean)
    elif kind in ("user", "service_principal"):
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

        is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
        has_explicit_request = bool(seed_list) or (incident_number is not None)
        incident_alert_ids: list[str] = []
        inc_title = ""
        inc_meta: dict[str, Any] | None = None
        inc_alert_nids: list[str] = []
        if incident_number is not None:
            inc_ctx = await with_db(get_incident_context, incident_number, workspace_id=wid)
            if inc_ctx.get("ok"):
                inc_meta = inc_ctx["incident"]
                inc_title = f"Incident #{inc_meta['incident_number']}: {inc_meta['title']}"
                incident_alert_ids = [
                    str(a).strip() for a in (inc_meta.get("alert_ids") or []) if str(a).strip()
                ]
                summary = inc_ctx.get("entity_summary") or {}
                for ip in summary.get("ips") or []:
                    _seed_bucket_add(ip, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)
                for u in summary.get("users") or []:
                    _seed_bucket_add(u, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc, hint_kind="user")
                for h in summary.get("hosts") or []:
                    _seed_bucket_add(h, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc, hint_kind="host_vm")
                for cr in summary.get("cloud_resources") or []:
                    _seed_bucket_add(cr, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc, hint_kind="cloud_resource")
                # Ingest the incident's own alerts directly (covers ARM-only / Defender XDR alerts even when KQL SecurityAlert has 0 entity mappings)
                inc_alert_nids = _ingest_alert_rows_into_graph(
                    acc,
                    list(inc_ctx.get("alerts") or []),
                    disc_ips=ips,
                    disc_users=users,
                    disc_hosts=hosts,
                    disc_resources=resources,
                )

        for s_val in seed_list:
            _seed_bucket_add(s_val, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)

        # Only auto-select a default active incident or demo IP when NO specific incident or indicator was requested.
        if not has_explicit_request and not (ips or users or hosts or roles or resources):
            recent = await with_db(list_incidents, wid, status="New,Active", limit=1)
            inc_rows = recent.get("incidents") or []
            if inc_rows and inc_rows[0].get("incident_number"):
                incident_number = int(inc_rows[0]["incident_number"])
                inc_ctx = await with_db(get_incident_context, incident_number, workspace_id=wid)
                if inc_ctx.get("ok"):
                    inc_meta = inc_ctx["incident"]
                    inc_title = f"Incident #{incident_number}: {inc_meta['title']}"
                    incident_alert_ids = [
                        str(a).strip() for a in (inc_meta.get("alert_ids") or []) if str(a).strip()
                    ]
                    for ip in (inc_ctx.get("entity_summary") or {}).get("ips") or []:
                        _seed_bucket_add(ip, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)
            if is_demo and not (ips or users or hosts or roles or resources):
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
            incident_alert_ids=incident_alert_ids,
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
                incident_alert_ids=incident_alert_ids,
                lookback=lookback,
                include_internal_peers=False,
            )

        # If an explicit Sentinel Incident has alerts with zero entity mappings (no edges yet),
        # anchor those alerts to an incident node so the graph faithfully depicts ONLY that incident.
        if inc_meta is not None and not acc.edges and inc_alert_nids:
            inc_num_str = str(inc_meta["incident_number"])
            inc_sev = str(inc_meta.get("severity") or "Medium").lower()
            inc_risk = "critical" if inc_sev in ("high", "critical") else ("medium" if inc_sev == "medium" else "low")
            inc_nid = acc.upsert_node(
                f"incident-{inc_num_str}",
                kind="cloud_resource",
                label=f"Incident #{inc_num_str}: {str(inc_meta.get('title') or '')[:64]}",
                risk_level=inc_risk,
                badges=["Sentinel Incident", str(inc_meta.get("status") or "Active")],
                first_seen_utc=inc_meta.get("first_activity_utc") or inc_meta.get("created_time_utc"),
                last_seen_utc=inc_meta.get("last_activity_utc") or inc_meta.get("last_modified_utc"),
            )
            if inc_nid:
                for a_nid in inc_alert_nids:
                    acc.upsert_edge(
                        a_nid,
                        inc_nid,
                        verb="grouped_into_incident",
                        source_table="SecurityIncident",
                        timestamp_utc=inc_meta.get("created_time_utc"),
                        volume_label=f"Correlated into Sentinel Incident #{inc_num_str}",
                        evidence_kql=f"SecurityIncident | where IncidentNumber == {inc_num_str} | summarize arg_max(TimeGenerated, *) by IncidentNumber",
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

        # Multi-table 1-hop sweep to discover peer indicators across all Analytics tables
        from app.sentinel_mcp.schema_index import get_workspace_schemas

        await get_workspace_schemas(wid, db=session)
        with_db = _make_sub_db_runner(session)

        if entity_kind == "alert":
            # Never seed an Alert GUID as a host_vm; resolve its SecurityAlert entities and pivot on them!
            al_kql = (
                "SecurityAlert\n"
                f"| where TimeGenerated > ago({_lookback_pair(lookback)[0]})\n"
                f"| where SystemAlertId == {_kql_quote(entity_val)}\n"
                "| summarize arg_max(TimeGenerated, *) by SystemAlertId"
            )
            al_res = await with_db(
                execute_guarded_kql,
                al_kql,
                workspace_id=wid,
                timespan=_lookback_pair(lookback)[1],
                max_rows=5,
                max_serialized_bytes=524_288,
                max_cell_chars=32_768,
            )
            _, al_ips, al_users, al_hosts, al_cloud = extract_sentinel_alert_entities(al_res.get("rows") or [])
            for ip in al_ips:
                _seed_bucket_add(ip, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc)
            for u in al_users:
                _seed_bucket_add(u, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc, hint_kind="user")
            for h in al_hosts:
                _seed_bucket_add(h, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc, hint_kind="host_vm")
            for cr in al_cloud:
                _seed_bucket_add(cr, ips=ips, users=users, hosts=hosts, roles=roles, resources=resources, acc=acc, hint_kind="cloud_resource")
        else:
            _seed_bucket_add(
                entity_val,
                ips=ips,
                users=users,
                hosts=hosts,
                roles=roles,
                resources=resources,
                acc=acc,
                hint_kind=entity_kind if entity_kind in VALID_NODE_KINDS else None,
            )

        anchor_id = next(
            (str(n["id"]) for n in acc.nodes.values() if str(n["id"]).lower() == (node_id or "").strip().lower()),
            "",
        )
        sweep_targets = (
            [*(sorted(ips)[:2]), *(sorted(users)[:2]), *(sorted(hosts)[:2])]
            if entity_kind == "alert"
            else [entity_val]
        )
        sweep_res: dict[str, Any] = {"tables_matched": []}
        for st_val in sweep_targets[:3]:
            try:
                part_sw = await with_db(sweep_indicator, st_val, workspace_id=wid, lookback=lookback)
                sweep_res["tables_matched"].extend(part_sw.get("tables_matched") or [])
            except ValueError:
                pass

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


async def compute_sweep_diagnostics(
    workspace_id: str | None,
    *,
    db: AsyncSession,
) -> dict[str, Any]:
    """Summarize which Sentinel tables are swept vs. skipped (Basic/Auxiliary or empty) for a graph."""
    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)
    core_candidates = (
        "SigninLogs",
        "AADNonInteractiveUserSignInLogs",
        "AADServicePrincipalSignInLogs",
        "AuditLogs",
        "OfficeActivity",
        "CloudAppEvents",
        "EmailEvents",
        "UrlClickEvents",
        "DeviceLogonEvents",
        "DeviceProcessEvents",
        "DeviceNetworkEvents",
        "AzureActivity",
        "StorageBlobLogs",
        "AZFWNetworkRule",
        "CommonSecurityLog",
        "AWSVPCFlow",
        "AWSCloudTrail",
        "SecurityAlert",
    )
    if is_demo:
        return {
            "workspace_id": wid,
            "analytics_tables_swept": list(core_candidates),
            "skipped_paid_tables": [],
            "unpopulated_tables": [],
        }
    schemas = await get_workspace_schemas(wid, db=db)
    by_low = {s["table_name"].lower(): s for s in schemas}
    swept: list[str] = []
    skipped_paid: list[dict[str, Any]] = []
    unpopulated: list[str] = []
    for tbl in core_candidates:
        meta = by_low.get(tbl.lower())
        if meta is None:
            unpopulated.append(tbl)
            continue
        plan = str(meta.get("plan") or "Analytics")
        gb_14d = float(meta.get("total_gb_14d") or 0.0)
        daily_est = round(float(meta.get("daily_gb_estimate") or (gb_14d / 14.0)), 2)
        if plan in ("Basic", "Auxiliary"):
            skipped_paid.append(
                {
                    "table_name": tbl,
                    "plan": plan,
                    "daily_gb": daily_est,
                    "reason": f"{plan} tier incurs per-GB interactive scan charges (~{daily_est} GB/d)",
                }
            )
        elif gb_14d <= 0.0 and tbl not in ("SecurityAlert",):
            unpopulated.append(tbl)
        else:
            swept.append(tbl)
    return {
        "workspace_id": wid,
        "analytics_tables_swept": swept,
        "skipped_paid_tables": skipped_paid,
        "unpopulated_tables": unpopulated,
    }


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
        if row is None:
            return None
        serialized = serialize_attack_graph(row)
        serialized["sweep_diagnostics"] = await compute_sweep_diagnostics(
            row.workspace_id, db=session
        )
        return serialized
    finally:
        if owns:
            await session.close()


async def update_attack_graph(
    graph_id: str,
    *,
    title: str | None = None,
    case_id: str | None = None,
    tenant_id: str = "default",
    db: AsyncSession | None = None,
) -> dict[str, Any]:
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
        if row is None:
            raise LookupError(f"Attack graph '{graph_id}' not found.")
        if title is not None and title.strip():
            row.title = title.strip()[:256]
        if case_id is not None:
            row.case_id = case_id.strip() or None
        row.updated_at = datetime.now(timezone.utc)
        await session.commit()
        await session.refresh(row)
        out = serialize_attack_graph(row)
        out["sweep_diagnostics"] = await compute_sweep_diagnostics(row.workspace_id, db=session)
        return out
    finally:
        if owns:
            await session.close()


async def delete_attack_graph(
    graph_id: str,
    *,
    tenant_id: str = "default",
    db: AsyncSession | None = None,
) -> bool:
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
        if row is None:
            return False
        await session.delete(row)
        await session.commit()
        return True
    finally:
        if owns:
            await session.close()


async def prune_stub_attack_graphs(
    *,
    workspace_id: str | None = None,
    tenant_id: str = "default",
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Delete unlinked single-node / zero-edge stub graphs so only meaningful graphs remain."""
    owns = db is None
    session = db or SessionLocal()
    try:
        stmt = select(AttackGraphRecord).where(
            AttackGraphRecord.tenant_id == (tenant_id or "default")
        )
        if workspace_id:
            stmt = stmt.where(AttackGraphRecord.workspace_id == workspace_id)
        rows = list((await session.execute(stmt)).scalars().all())
        deleted_ids: list[str] = []
        for r in rows:
            nodes = list(r.nodes_json or [])
            edges = list(r.edges_json or [])
            if len(edges) == 0 and len(nodes) <= 1 and not r.warroom_run_id and not r.case_id:
                deleted_ids.append(r.id)
                await session.delete(r)
        if deleted_ids:
            await session.commit()
        return {"deleted_count": len(deleted_ids), "deleted_ids": deleted_ids}
    finally:
        if owns:
            await session.close()


async def merge_attack_graphs(
    graph_ids: list[str],
    *,
    title: str | None = None,
    tenant_id: str = "default",
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Merge 2+ AttackGraphRecords into a deduplicated cross-incident campaign graph."""
    clean_ids = list(dict.fromkeys(g.strip() for g in graph_ids if g and g.strip()))
    if len(clean_ids) < 2:
        raise ValueError("Provide at least two distinct Attack Graph IDs to merge.")
    owns = db is None
    session = db or SessionLocal()
    try:
        rows = list(
            (
                await session.execute(
                    select(AttackGraphRecord).where(
                        AttackGraphRecord.id.in_(clean_ids),
                        AttackGraphRecord.tenant_id == (tenant_id or "default"),
                    )
                )
            )
            .scalars()
            .all()
        )
        if len(rows) < 2:
            raise LookupError("One or more selected Attack Graphs could not be found.")
        by_id = {r.id: r for r in rows}
        ordered = [by_id[gid] for gid in clean_ids if gid in by_id]
        acc = GraphAccumulator()
        shared_counts: dict[str, int] = {}
        for r in ordered:
            seen_in_this: set[str] = set()
            for n in r.nodes_json or []:
                if not isinstance(n, dict):
                    continue
                nid = acc.upsert_node(
                    str(n.get("value") or n.get("label") or n.get("id") or ""),
                    kind=n.get("kind"),
                    label=n.get("label"),
                    risk_level=str(n.get("risk_level") or "low"),
                    badges=list(n.get("badges") or []),
                    geo=n.get("geo") if isinstance(n.get("geo"), dict) else None,
                    first_seen_utc=n.get("first_seen_utc"),
                    last_seen_utc=n.get("last_seen_utc"),
                )
                if nid and nid not in seen_in_this:
                    seen_in_this.add(nid)
                    shared_counts[nid] = shared_counts.get(nid, 0) + 1
            for e in r.edges_json or []:
                if not isinstance(e, dict):
                    continue
                src = str(e.get("source_node_id") or e.get("source") or "")
                dst = str(e.get("target_node_id") or e.get("target") or "")
                if src and dst:
                    acc.upsert_edge(
                        src,
                        dst,
                        verb=str(e.get("verb") or "related_to"),
                        source_table=str(e.get("source_table") or ""),
                        timestamp_utc=e.get("timestamp_utc"),
                        volume_label=str(e.get("volume_label") or ""),
                        evidence_kql=str(e.get("evidence_kql") or ""),
                        sample_rows=list(e.get("sample_rows") or e.get("sample_rows_json") or []),
                    )

        # Tag cross-graph pivot entities that appeared in >= 2 merged graphs
        shared_node_ids: list[str] = []
        for nid, cnt in shared_counts.items():
            if cnt >= 2 and nid in acc.nodes:
                shared_node_ids.append(nid)
                badges = list(acc.nodes[nid].get("badges") or [])
                cross_badge = f"Shared across {cnt} graphs"
                if cross_badge not in badges:
                    badges.insert(0, cross_badge)
                acc.nodes[nid]["badges"] = badges
                if _RISK_ORDER.get(str(acc.nodes[nid].get("risk_level") or "low"), 1) < 3:
                    acc.nodes[nid]["risk_level"] = "high"

        nodes, edges, t_min, t_max = acc.finalize()
        default_title = f"Merged Campaign Graph ({len(ordered)} graphs · {len(shared_node_ids)} shared pivot(s))"
        merged_rec = AttackGraphRecord(
            tenant_id=tenant_id or "default",
            workspace_id=ordered[0].workspace_id,
            title=((title or "").strip() or default_title)[:256],
            warroom_run_id=ordered[0].warroom_run_id,
            case_id=ordered[0].case_id,
            nodes_json=nodes,
            edges_json=edges,
            time_min_utc=t_min,
            time_max_utc=t_max,
            updated_at=datetime.now(timezone.utc),
        )
        session.add(merged_rec)
        await session.commit()
        await session.refresh(merged_rec)
        out = serialize_attack_graph(merged_rec)
        out["shared_node_ids"] = shared_node_ids
        out["sweep_diagnostics"] = await compute_sweep_diagnostics(merged_rec.workspace_id, db=session)
        return out
    finally:
        if owns:
            await session.close()


def build_stix_bundle_for_graph(graph: dict[str, Any]) -> dict[str, Any]:
    """Serialize an Attack Graph dictionary into a standards-compliant STIX 2.1 Bundle."""
    import uuid

    ns = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    gid = str(graph.get("id") or "graph")
    bundle_id = f"bundle--{uuid.uuid5(ns, f'saw-attack-graph:{gid}')}"

    objects: list[dict[str, Any]] = []
    node_stix_id: dict[str, str] = {}
    nodes = list(graph.get("nodes") or graph.get("nodes_json") or [])
    edges = list(graph.get("edges") or graph.get("edges_json") or [])

    for n in nodes:
        if not isinstance(n, dict):
            continue
        nid = str(n.get("id") or "")
        kind = str(n.get("kind") or "entity").lower()
        val = str(n.get("value") or n.get("label") or nid)
        label = str(n.get("label") or val)
        u5 = str(uuid.uuid5(ns, f"saw-node:{gid}:{nid}"))

        if kind in ("external_ip", "internal_ip"):
            stix_type = "ipv6-addr" if ":" in val else "ipv4-addr"
            sid = f"{stix_type}--{u5}"
            obj: dict[str, Any] = {
                "type": stix_type,
                "spec_version": "2.1",
                "id": sid,
                "value": val,
                "x_saw_risk_level": n.get("risk_level") or "low",
            }
            if isinstance(n.get("geo"), dict):
                obj["x_saw_geo"] = n["geo"]
        elif kind in ("user", "service_principal", "aws_iam_role"):
            sid = f"user-account--{u5}"
            obj = {
                "type": "user-account",
                "spec_version": "2.1",
                "id": sid,
                "user_id": val,
                "account_login": label,
                "account_type": kind,
                "x_saw_risk_level": n.get("risk_level") or "medium",
            }
        elif kind == "process":
            sid = f"process--{u5}"
            obj = {
                "type": "process",
                "spec_version": "2.1",
                "id": sid,
                "command_line": label,
            }
        elif kind == "url_domain":
            stix_type = "url" if "://" in val else "domain-name"
            sid = f"{stix_type}--{u5}"
            obj = {"type": stix_type, "spec_version": "2.1", "id": sid, "value": val}
        elif kind == "file_hash":
            sid = f"file--{u5}"
            obj = {
                "type": "file",
                "spec_version": "2.1",
                "id": sid,
                "hashes": {"SHA-256": val},
            }
        else:
            sid = f"infrastructure--{u5}"
            obj = {
                "type": "infrastructure",
                "spec_version": "2.1",
                "id": sid,
                "created": now_iso,
                "modified": now_iso,
                "name": label,
                "infrastructure_types": [kind.replace("_", "-")],
                "x_saw_risk_level": n.get("risk_level") or "medium",
            }
        node_stix_id[nid] = sid
        objects.append(obj)

    for idx, e in enumerate(edges):
        if not isinstance(e, dict):
            continue
        src = str(e.get("source_node_id") or e.get("source") or "")
        dst = str(e.get("target_node_id") or e.get("target") or "")
        if src not in node_stix_id or dst not in node_stix_id:
            continue
        verb = str(e.get("verb") or "related-to").replace("_", "-")
        rel_id = f"relationship--{uuid.uuid5(ns, f'saw-edge:{gid}:{e.get('id') or idx}')}"
        rel_obj: dict[str, Any] = {
            "type": "relationship",
            "spec_version": "2.1",
            "id": rel_id,
            "created": now_iso,
            "modified": now_iso,
            "relationship_type": verb,
            "source_ref": node_stix_id[src],
            "target_ref": node_stix_id[dst],
            "description": str(e.get("volume_label") or verb),
        }
        if e.get("timestamp_utc"):
            rel_obj["start_time"] = e["timestamp_utc"]
        if e.get("source_table"):
            rel_obj["x_sentinel_table"] = e["source_table"]
        if e.get("evidence_kql"):
            rel_obj["x_sentinel_kql"] = e["evidence_kql"]
        objects.append(rel_obj)

    if objects:
        rep_id = f"report--{uuid.uuid5(ns, f'saw-report:{gid}')}"
        objects.insert(
            0,
            {
                "type": "report",
                "spec_version": "2.1",
                "id": rep_id,
                "created": now_iso,
                "modified": now_iso,
                "name": str(graph.get("title") or "SAW Attack Graph"),
                "published": now_iso,
                "report_types": ["attack-pattern", "intrusion-set"],
                "object_refs": [o["id"] for o in objects],
            },
        )

    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }
