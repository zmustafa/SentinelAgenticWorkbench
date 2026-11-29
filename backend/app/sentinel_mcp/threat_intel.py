"""Threat Intelligence Enrichment Layer (`enrich_threat_intel`).

Queries Sentinel ``ThreatIntelIndicators`` + ``Watchlist`` AND all configured BYO Threat
Intelligence APIs (VirusTotal v3, AbuseIPDB v2, GreyNoise v3, Shodan, AlienVault OTX,
Defender TI) in parallel with:
  * SSRF protection via :func:`app.core.ssrf.check_url`
  * 10-second HTTP timeout & per-provider token-bucket rate limiting
  * SQLite/Postgres :class:`app.models.TiCache` persistence (default 6h TTL)
  * High-fidelity Demo Mode fixtures for *Operation CloudPivot* (``198.51.100.77``,
    ``192.0.2.250``, ``entra-token-sync.evil.example``).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import SessionLocal
from app.core.http_pool import shared_async_client
from app.core.ssrf import check_url
from app.demo_catalog import ATTACKER_IP, DEMO_WORKSPACE_ID, SCANNER_IP
from app.models import TiCache
from app.sentinel_mcp.incidents_arm import check_watchlists
from app.sentinel_mcp.ioc_sweeper import classify_indicator
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.workspaces.registry import resolve_workspace
from app.workspaces.ti_registry import (
    enabled_ti_providers,
    get_ti_provider,
    update_ti_status,
)

HTTP_TIMEOUT_S = 10.0

# In-process token-bucket rate limiter per provider_type
_BUCKETS: dict[str, tuple[float, float]] = {}  # provider_type -> (tokens, last_refill_monotonic)


def _consume_rate_token(provider_type: str, rate_per_min: int) -> bool:
    cap = float(max(1, rate_per_min))
    now = time.monotonic()
    tokens, last_ts = _BUCKETS.get(provider_type, (cap, now))
    elapsed = max(0.0, now - last_ts)
    tokens = min(cap, tokens + elapsed * (cap / 60.0))
    if tokens < 1.0:
        _BUCKETS[provider_type] = (tokens, now)
        return False
    _BUCKETS[provider_type] = (tokens - 1.0, now)
    return True


def _cache_key(provider_type: str, ioc_type: str, indicator: str) -> str:
    raw = f"{provider_type}:{ioc_type}:{indicator.lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


async def _read_ti_cache(
    provider_type: str,
    ioc_type: str,
    indicator: str,
    db: AsyncSession | None = None,
) -> dict[str, Any] | None:
    ck = _cache_key(provider_type, ioc_type, indicator)
    now = datetime.now(timezone.utc)
    owns = db is None
    session = db or SessionLocal()
    try:
        row = (
            await session.execute(
                select(TiCache).where(TiCache.cache_key == ck, TiCache.expires_at > now)
            )
        ).scalar_one_or_none()
        if row is None:
            return None
        return {
            "provider": row.provider_type,
            "verdict": row.verdict,
            "confidence_score": row.confidence_score,
            "cached": True,
            **(row.payload_json or {}),
        }
    finally:
        if owns:
            await session.close()


async def _write_ti_cache(
    provider_type: str,
    ioc_type: str,
    indicator: str,
    verdict: str,
    confidence_score: int,
    payload: dict[str, Any],
    ttl_seconds: int = 21600,
    db: AsyncSession | None = None,
) -> None:
    ck = _cache_key(provider_type, ioc_type, indicator)
    expires = datetime.now(timezone.utc) + timedelta(seconds=max(60, ttl_seconds))
    owns = db is None
    session = db or SessionLocal()
    try:
        await session.execute(delete(TiCache).where(TiCache.cache_key == ck))
        session.add(
            TiCache(
                cache_key=ck,
                indicator=indicator[:512],
                indicator_type=ioc_type[:32],
                provider_type=provider_type[:32],
                verdict=verdict[:32],
                confidence_score=int(confidence_score),
                payload_json=payload,
                expires_at=expires,
            )
        )
        await session.commit()
    except Exception:  # noqa: BLE001 - best-effort cache persistence
        pass
    finally:
        if owns:
            await session.close()


def _demo_ti_fixtures(indicator: str, ioc_type: str) -> list[dict[str, Any]]:
    low = indicator.lower()
    if low == ATTACKER_IP:
        return [
            {
                "provider": "abuseipdb",
                "verdict": "malicious",
                "confidence_score": 96,
                "abuse_confidence_score": 96,
                "total_reports": 142,
                "usage_type": "Data Center/Web Hosting/Transit",
                "isp": "Choopa / Vultr Holdings LLC",
                "domain": "vultr.com",
                "country": "NL",
                "is_tor": False,
                "source": "demo_fixture",
            },
            {
                "provider": "greynoise",
                "verdict": "malicious",
                "confidence_score": 92,
                "noise": True,
                "riot": False,
                "classification": "malicious",
                "actor": "UNC-CloudPivot / Cloud Metadata Harvester",
                "cve_list": ["CVE-2024-38816"],
                "source": "demo_fixture",
            },
            {
                "provider": "virustotal",
                "verdict": "malicious",
                "confidence_score": 88,
                "malicious_votes": 14,
                "suspicious_votes": 3,
                "harmless_votes": 75,
                "total_engines": 92,
                "summary_ratio": "14/92 malicious",
                "reputation": -47,
                "as_owner": "AS20473 The Constant Company LLC",
                "country": "NL",
                "tags": ["cloud-scanner", "c2", "credential-harvesting"],
                "source": "demo_fixture",
            },
            {
                "provider": "shodan",
                "verdict": "suspicious",
                "confidence_score": 80,
                "open_ports": [22, 443, 8443, 9001],
                "vulns": [],
                "os": "Linux",
                "org": "Vultr Amsterdam",
                "hostnames": ["stage-nl-77.cloudsync-edge.example"],
                "banners_summary": "OpenSSH 9.6p1; nginx TLS reverse proxy on 443/8443; custom Python listener on 9001",
                "source": "demo_fixture",
            },
        ]
    if low == SCANNER_IP:
        return [
            {
                "provider": "greynoise",
                "verdict": "benign",
                "confidence_score": 98,
                "noise": True,
                "riot": True,
                "classification": "benign",
                "actor": "Qualys",
                "cve_list": [],
                "source": "demo_fixture",
            },
            {
                "provider": "abuseipdb",
                "verdict": "benign",
                "confidence_score": 0,
                "abuse_confidence_score": 0,
                "total_reports": 2,
                "usage_type": "Commercial",
                "isp": "Qualys Inc.",
                "domain": "qualys.com",
                "is_tor": False,
                "source": "demo_fixture",
            },
            {
                "provider": "virustotal",
                "verdict": "benign",
                "confidence_score": 0,
                "malicious_votes": 0,
                "suspicious_votes": 0,
                "harmless_votes": 89,
                "total_engines": 92,
                "summary_ratio": "0/92 malicious",
                "as_owner": "Qualys Inc.",
                "tags": ["scanner", "authorized"],
                "source": "demo_fixture",
            },
        ]
    if low == "entra-token-sync.evil.example":
        return [
            {
                "provider": "virustotal",
                "verdict": "malicious",
                "confidence_score": 91,
                "malicious_votes": 19,
                "suspicious_votes": 4,
                "harmless_votes": 68,
                "total_engines": 91,
                "tags": ["aitm", "phishing", "oauth-token-theft"],
                "source": "demo_fixture",
            }
        ]
    return []


async def _query_external_provider(
    prov: dict[str, Any],
    indicator: str,
    ioc_type: str,
    *,
    db: AsyncSession | None = None,
    bypass_cache: bool = False,
) -> dict[str, Any]:
    ptype = prov["provider_type"]
    if ioc_type not in (prov.get("supported_indicators") or []):
        return {"provider": ptype, "skipped": True, "reason": f"Unsupported indicator type '{ioc_type}'."}

    if not bypass_cache:
        cached = await _read_ti_cache(ptype, ioc_type, indicator, db=db)
        if cached is not None:
            return cached

    base = str(prov.get("base_url") or "").rstrip("/")
    ssrf_err = check_url(base, require_https=True, allow_private=False)
    if ssrf_err:
        return {"provider": ptype, "error": f"SSRF guard blocked provider URL: {ssrf_err}"}

    if not _consume_rate_token(ptype, int(prov.get("rate_limit_per_min") or 10)):
        return {"provider": ptype, "error": "Rate limit exceeded for provider; try again shortly."}

    api_key = str(prov.get("api_key") or "").strip()
    headers: dict[str, str] = {"Accept": "application/json", "User-Agent": "SentinelAgenticWorkbench/1.0"}
    params: dict[str, str] = {}
    url = ""

    if ptype == "virustotal":
        headers["x-apikey"] = api_key
        if ioc_type in ("ipv4", "ipv6"):
            url = f"{base}/ip_addresses/{quote(indicator, safe='')}"
        elif ioc_type == "domain":
            url = f"{base}/domains/{quote(indicator, safe='')}"
        elif ioc_type == "url":
            uid = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
            url = f"{base}/urls/{uid}"
        else:
            url = f"{base}/files/{quote(indicator, safe='')}"
    elif ptype == "abuseipdb":
        headers["Key"] = api_key
        url = f"{base}/check"
        params = {"ipAddress": indicator, "maxAgeInDays": "90"}
    elif ptype == "greynoise":
        headers["key"] = api_key
        tier = str(prov.get("tier") or "community").lower()
        path = f"/v2/noise/context/{quote(indicator, safe='')}" if tier == "enterprise" else f"/v3/community/{quote(indicator, safe='')}"
        url = f"{base}{path}"
    elif ptype == "shodan":
        url = f"{base}/shodan/host/{quote(indicator, safe='')}"
        params = {"key": api_key}
    elif ptype == "otx":
        headers["X-OTX-API-KEY"] = api_key
        otx_map = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "url": "url", "sha256": "file", "sha1": "file", "md5": "file"}
        url = f"{base}/indicators/{otx_map.get(ioc_type, 'IPv4')}/{quote(indicator, safe='')}/general"
    elif ptype == "defender_ti":
        headers["Authorization"] = f"Bearer {api_key}"
        url = f"{base}/hosts/{quote(indicator, safe='')}"
    else:
        return {"provider": ptype, "error": f"Unknown provider '{ptype}'."}

    url_err = check_url(url, require_https=True, allow_private=False)
    if url_err:
        return {"provider": ptype, "error": f"SSRF guard blocked request URL: {url_err}"}

    try:
        async with shared_async_client(timeout=HTTP_TIMEOUT_S, caller_httpx=httpx) as client:
            resp = await client.get(url, headers=headers, params=params or None, follow_redirects=False)
        if resp.status_code == 404:
            payload_404 = {"status_code": 404, "found": False}
            await _write_ti_cache(ptype, ioc_type, indicator, "unknown", 0, payload_404, int(prov.get("ttl_seconds") or 21600), db=db)
            return {"provider": ptype, "verdict": "unknown", "confidence_score": 0, **payload_404}
        if resp.status_code >= 400:
            return {"provider": ptype, "error": f"HTTP {resp.status_code} from {ptype}"}
        body = resp.json()
    except Exception as exc:  # noqa: BLE001
        return {"provider": ptype, "error": f"{ptype} query failed: {str(exc)[:200]}"}

    verdict, score, normalized = _normalize_provider_payload(ptype, body)
    await _write_ti_cache(
        ptype,
        ioc_type,
        indicator,
        verdict,
        score,
        normalized,
        int(prov.get("ttl_seconds") or 21600),
        db=db,
    )
    return {"provider": ptype, "verdict": verdict, "confidence_score": score, "cached": False, **normalized}


def _normalize_provider_payload(ptype: str, body: dict[str, Any]) -> tuple[str, int, dict[str, Any]]:
    if ptype == "virustotal":
        attrs = ((body.get("data") or {}).get("attributes") or {})
        stats = attrs.get("last_analysis_stats") or {}
        mal = int(stats.get("malicious") or 0)
        susp = int(stats.get("suspicious") or 0)
        harm = int(stats.get("harmless") or 0)
        undet = int(stats.get("undetected") or 0)
        total = max(1, mal + susp + harm + undet)
        verdict = "malicious" if mal >= 3 else ("suspicious" if (mal >= 1 or susp >= 2) else "benign")
        score = min(100, mal * 10 + susp * 5) if verdict != "benign" else 0
        return verdict, score, {
            "malicious_votes": mal,
            "suspicious_votes": susp,
            "harmless_votes": harm,
            "total_engines": total,
            "reputation": attrs.get("reputation", 0),
            "as_owner": attrs.get("as_owner", ""),
            "country": attrs.get("country", ""),
            "tags": list(attrs.get("tags") or [])[:10],
        }
    if ptype == "abuseipdb":
        data = body.get("data") or {}
        score = int(data.get("abuseConfidenceScore") or 0)
        verdict = "malicious" if score >= 75 else ("suspicious" if score >= 25 else "benign")
        return verdict, score, {
            "abuse_confidence_score": score,
            "total_reports": int(data.get("totalReports") or 0),
            "usage_type": data.get("usageType", ""),
            "isp": data.get("isp", ""),
            "domain": data.get("domain", ""),
            "country": data.get("countryCode", ""),
            "is_tor": bool(data.get("isTor")),
        }
    if ptype == "greynoise":
        cls_val = str(body.get("classification") or "unknown").lower()
        riot = bool(body.get("riot"))
        noise = bool(body.get("noise"))
        if riot or cls_val == "benign":
            verdict, score = "benign", 95
        elif cls_val == "malicious":
            verdict, score = "malicious", 90
        else:
            verdict, score = "unknown", 20
        return verdict, score, {
            "noise": noise,
            "riot": riot,
            "classification": cls_val,
            "actor": body.get("name") or body.get("actor") or "",
            "cve_list": list(body.get("cve") or [])[:10],
        }
    if ptype == "shodan":
        ports = list(body.get("ports") or [])
        vulns = list(body.get("vulns") or [])
        verdict = "suspicious" if vulns else "informational"
        score = min(90, len(vulns) * 20 + (15 if ports else 0))
        return verdict, score, {
            "open_ports": ports[:30],
            "vulns": vulns[:20],
            "os": body.get("os") or "",
            "org": body.get("org") or "",
            "hostnames": list(body.get("hostnames") or [])[:10],
        }
    if ptype == "otx":
        pulse_info = body.get("pulse_info") or {}
        count = int(pulse_info.get("count") or 0)
        pulses = [p.get("name", "") for p in (pulse_info.get("pulses") or [])[:5] if isinstance(p, dict)]
        verdict = "malicious" if count >= 3 else ("suspicious" if count >= 1 else "unknown")
        score = min(95, count * 15)
        return verdict, score, {
            "pulse_count": count,
            "pulse_names": pulses,
            "country": body.get("country_code") or "",
        }
    return "unknown", 0, {"raw_keys": list(body.keys())[:10]}


async def enrich_threat_intel(
    indicator: str,
    indicator_type: str | None = None,
    *,
    workspace_id: str | None = None,
    db: AsyncSession | None = None,
    preloaded_watchlist_matches: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Query Sentinel TI + Watchlists + configured BYO Threat Intel providers."""
    clean_ioc, detected_type = classify_indicator(indicator)
    ioc_type = (indicator_type or detected_type).strip().lower()

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    # 1. Sentinel ThreatIntelIndicators KQL check (schema-aware: skip absent/0-GB tables and handle v2 vs classic columns)
    escaped_ioc = clean_ioc.replace("\\", "\\\\").replace('"', '\\"')
    has_ti_table = True
    has_network_ip_col = is_demo
    has_observable_col = True
    if not is_demo:
        from app.sentinel_mcp.schema_index import get_workspace_schemas

        schemas = await get_workspace_schemas(wid, db=db)
        if schemas:
            ti_schema = next(
                (
                    s
                    for s in schemas
                    if s["table_name"].lower() == "threatintelindicators"
                    and float(s.get("total_gb_14d") or 0) > 0
                ),
                None,
            )
            has_ti_table = ti_schema is not None
            if ti_schema is not None:
                ti_cols_low = {
                    str(c.get("name") or "").lower()
                    for c in (ti_schema.get("columns") or [])
                    if isinstance(c, dict)
                }
                if ti_cols_low:
                    has_network_ip_col = "networkip" in ti_cols_low
                    has_observable_col = "observablevalue" in ti_cols_low

    if has_ti_table and (has_observable_col or has_network_ip_col):
        time_pred = "" if is_demo else "TimeGenerated > ago(30d) and "
        if has_observable_col and has_network_ip_col:
            ioc_pred = f'(ObservableValue =~ "{escaped_ioc}" or NetworkIP == "{escaped_ioc}")'
        elif has_observable_col:
            ioc_pred = f'ObservableValue =~ "{escaped_ioc}"'
        else:
            ioc_pred = f'NetworkIP == "{escaped_ioc}"'
        ti_kql = f"ThreatIntelIndicators\n| where {time_pred}IsActive == true and {ioc_pred}"
        sentinel_res = await execute_guarded_kql(
            ti_kql,
            workspace_id=wid,
            timespan="P90D" if is_demo else "P30D",
            max_rows=10,
            purpose=f"Sentinel TI lookup for {clean_ioc}",
            db=db,
        )
    else:
        sentinel_res = {"ok": True, "rows": []}
    sentinel_hits = [
        {
            "indicator_id": r.get("IndicatorId", ""),
            "threat_type": r.get("ThreatType", ""),
            "confidence": int(r.get("ConfidenceScore") or 0),
            "tlp_level": r.get("TlpLevel", ""),
            "description": r.get("Description", ""),
            "expiration_utc": r.get("ExpirationDateTime"),
            "source_system": r.get("SourceSystem", ""),
        }
        for r in (sentinel_res.get("rows") or [])
    ]

    # 2. Watchlist check (e.g. AuthorizedScanners / VIPUsers / CrownJewelAssets)
    if preloaded_watchlist_matches is not None:
        wl_matches = list(preloaded_watchlist_matches)
    else:
        wl_res = await check_watchlists(clean_ioc, workspace_id=wid, db=db)
        wl_matches = wl_res.get("matches") or []

    # 3. External BYO TI Providers (parallel with isolated DB sessions to avoid AsyncSession races)
    configured = enabled_ti_providers()
    provider_results: list[dict[str, Any]] = []
    if configured:
        if len(configured) == 1:
            gathered = [await _query_external_provider(configured[0], clean_ioc, ioc_type, db=db)]
        else:
            from app.core.db import SessionLocal

            async def _run_ext_isolated(prov_cfg: dict[str, Any]) -> dict[str, Any]:
                async with SessionLocal() as sub_db:
                    return await _query_external_provider(prov_cfg, clean_ioc, ioc_type, db=sub_db)

            gathered = list(await asyncio.gather(*(_run_ext_isolated(p) for p in configured)))
        provider_results.extend(g for g in gathered if not g.get("skipped"))

    # Merge Demo Mode fixtures for unconfigured providers when running on the Demo Workspace
    if is_demo:
        present_providers = {str(pr.get("provider")) for pr in provider_results}
        for demo_pr in _demo_ti_fixtures(clean_ioc, ioc_type):
            if demo_pr["provider"] not in present_providers:
                provider_results.append(demo_pr)

    # Aggregate overall verdict & max confidence
    overall_verdict = "unknown"
    max_conf = 0
    if any(m.get("watchlist_alias") == "AuthorizedScanners" for m in wl_matches):
        overall_verdict = "benign_authorized_scanner"
        max_conf = 98
    else:
        for sh in sentinel_hits:
            overall_verdict = "malicious"
            max_conf = max(max_conf, int(sh.get("confidence") or 80))
        for pr in provider_results:
            pv = str(pr.get("verdict") or "unknown")
            pc = int(pr.get("confidence_score") or 0)
            if pv == "malicious":
                overall_verdict = "malicious"
                max_conf = max(max_conf, pc)
            elif pv == "suspicious" and overall_verdict not in ("malicious",):
                overall_verdict = "suspicious"
                max_conf = max(max_conf, pc)
            elif pv == "benign" and overall_verdict == "unknown":
                overall_verdict = "benign"
                max_conf = max(max_conf, pc)

    results_map: dict[str, Any] = {
        "sentinel_ti": sentinel_hits,
        "watchlists": wl_matches,
    }
    for pr in provider_results:
        pname = str(pr.get("provider") or "external")
        results_map[pname] = pr

    return {
        "ok": True,
        "workspace_id": wid,
        "indicator": clean_ioc,
        "indicator_type": ioc_type,
        "verdict": overall_verdict,
        "overall_verdict": overall_verdict,
        "confidence_score": max_conf,
        "sentinel_ti_hits": sentinel_hits,
        "watchlist_matches": wl_matches,
        "provider_verdicts": provider_results,
        "results": results_map,
    }


async def enrich_threat_intel_batch(
    indicators: list[str],
    *,
    workspace_id: str | None = None,
    db: AsyncSession | None = None,
    watchlist_rows_by_key: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Batch-enrich multiple indicators using a SINGLE Sentinel ThreatIntelIndicators KQL query."""
    ordered: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for raw in indicators or []:
        clean_ioc, detected_type = classify_indicator(raw)
        if not clean_ioc:
            continue
        low = clean_ioc.lower()
        if low in seen:
            continue
        seen.add(low)
        ordered.append((raw, clean_ioc, detected_type.strip().lower()))
        if len(ordered) >= 50:
            break

    if not ordered:
        return {}

    ws = resolve_workspace(workspace_id)
    wid = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    is_demo = bool((ws and ws.get("is_demo")) or wid == DEMO_WORKSPACE_ID)

    # 1. Single batched ThreatIntelIndicators KQL query across all indicators
    has_ti_table = True
    has_network_ip_col = is_demo
    has_observable_col = True
    if not is_demo:
        from app.sentinel_mcp.schema_index import get_workspace_schemas

        schemas = await get_workspace_schemas(wid, db=db)
        if schemas:
            ti_schema = next(
                (
                    s
                    for s in schemas
                    if s["table_name"].lower() == "threatintelindicators"
                    and float(s.get("total_gb_14d") or 0) > 0
                ),
                None,
            )
            has_ti_table = ti_schema is not None
            if ti_schema is not None:
                ti_cols_low = {
                    str(c.get("name") or "").lower()
                    for c in (ti_schema.get("columns") or [])
                    if isinstance(c, dict)
                }
                if ti_cols_low:
                    has_network_ip_col = "networkip" in ti_cols_low
                    has_observable_col = "observablevalue" in ti_cols_low

    hits_by_ioc_low: dict[str, list[dict[str, Any]]] = {}
    if has_ti_table and (has_observable_col or has_network_ip_col):
        quoted_list = ", ".join(
            '"' + clean_ioc.replace("\\", "\\\\").replace('"', '\\"') + '"'
            for _, clean_ioc, _ in ordered
        )
        time_pred = "" if is_demo else "TimeGenerated > ago(30d) and "
        if has_observable_col and has_network_ip_col:
            ioc_pred = f"(ObservableValue in~ ({quoted_list}) or NetworkIP in ({quoted_list}))"
        elif has_observable_col:
            ioc_pred = f"ObservableValue in~ ({quoted_list})"
        else:
            ioc_pred = f"NetworkIP in ({quoted_list})"
        ti_kql = f"ThreatIntelIndicators\n| where {time_pred}IsActive == true and {ioc_pred}"
        sentinel_res = await execute_guarded_kql(
            ti_kql,
            workspace_id=wid,
            timespan="P90D" if is_demo else "P30D",
            max_rows=200,
            purpose=f"Batched Sentinel TI lookup ({len(ordered)} indicators)",
            db=db,
        )
        for r in sentinel_res.get("rows") or []:
            obs = str(r.get("ObservableValue") or r.get("NetworkIP") or "").strip().lower()
            if not obs:
                continue
            hits_by_ioc_low.setdefault(obs, []).append({
                "indicator_id": r.get("IndicatorId", ""),
                "threat_type": r.get("ThreatType", ""),
                "confidence": int(r.get("ConfidenceScore") or 0),
                "tlp_level": r.get("TlpLevel", ""),
                "description": r.get("Description", ""),
                "expiration_utc": r.get("ExpirationDateTime"),
                "source_system": r.get("SourceSystem", ""),
            })

    # 2. Optional configured external BYO TI providers (only if user configured API keys)
    configured = enabled_ti_providers()
    ext_by_ioc_low: dict[str, list[dict[str, Any]]] = {}
    if configured:
        from app.core.db import SessionLocal

        ext_sem = asyncio.Semaphore(6)

        async def _query_one_ext(clean_ioc: str, ioc_type: str, prov_cfg: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            async with ext_sem:
                async with SessionLocal() as sub_db:
                    res = await _query_external_provider(prov_cfg, clean_ioc, ioc_type, db=sub_db)
                    return clean_ioc.lower(), res

        tasks = [
            _query_one_ext(clean_ioc, ioc_type, p)
            for _, clean_ioc, ioc_type in ordered[:15]
            for p in configured
        ]
        for low_key, res_item in await asyncio.gather(*tasks):
            if not res_item.get("skipped"):
                ext_by_ioc_low.setdefault(low_key, []).append(res_item)

    # 3. Assemble per-indicator verdicts identically to enrich_threat_intel
    out: dict[str, dict[str, Any]] = {}
    for raw_key, clean_ioc, ioc_type in ordered:
        low = clean_ioc.lower()
        sentinel_hits = list(hits_by_ioc_low.get(low) or [])
        wl_matches = list((watchlist_rows_by_key or {}).get(low) or [])
        provider_results = list(ext_by_ioc_low.get(low) or [])
        if is_demo:
            present_providers = {str(pr.get("provider")) for pr in provider_results}
            for demo_pr in _demo_ti_fixtures(clean_ioc, ioc_type):
                if demo_pr["provider"] not in present_providers:
                    provider_results.append(demo_pr)

        overall_verdict = "unknown"
        max_conf = 0
        if any(m.get("watchlist_alias") == "AuthorizedScanners" for m in wl_matches):
            overall_verdict = "benign_authorized_scanner"
            max_conf = 98
        else:
            for sh in sentinel_hits:
                overall_verdict = "malicious"
                max_conf = max(max_conf, int(sh.get("confidence") or 80))
            for pr in provider_results:
                pv = str(pr.get("verdict") or "unknown")
                pc = int(pr.get("confidence_score") or 0)
                if pv == "malicious":
                    overall_verdict = "malicious"
                    max_conf = max(max_conf, pc)
                elif pv == "suspicious" and overall_verdict not in ("malicious",):
                    overall_verdict = "suspicious"
                    max_conf = max(max_conf, pc)
                elif pv == "benign" and overall_verdict == "unknown":
                    overall_verdict = "benign"
                    max_conf = max(max_conf, pc)

        results_map: dict[str, Any] = {
            "sentinel_ti": sentinel_hits,
            "watchlists": wl_matches,
        }
        for pr in provider_results:
            results_map[str(pr.get("provider") or "external")] = pr

        enriched_obj = {
            "ok": True,
            "workspace_id": wid,
            "indicator": clean_ioc,
            "indicator_type": ioc_type,
            "verdict": overall_verdict,
            "overall_verdict": overall_verdict,
            "confidence_score": max_conf,
            "sentinel_ti_hits": sentinel_hits,
            "watchlist_matches": wl_matches,
            "provider_verdicts": provider_results,
            "results": results_map,
        }
        out[raw_key] = enriched_obj
        out[clean_ioc] = enriched_obj

    return out


async def test_ti_provider(provider_type: str, *, db: AsyncSession | None = None) -> dict[str, Any]:
    """Validate configuration, SSRF safety, and live connectivity for a BYO TI provider."""
    prov = get_ti_provider(provider_type)
    if prov is None:
        return {"ok": False, "detail": f"Unknown Threat Intel provider '{provider_type}'."}
    if not prov.get("api_key"):
        update_ti_status(provider_type, "error", "No API key configured.")
        return {"ok": False, "detail": f"Configure an API key for {prov['label']} first."}

    ssrf_err = check_url(prov["base_url"], require_https=True, allow_private=False)
    if ssrf_err:
        update_ti_status(provider_type, "error", ssrf_err)
        return {"ok": False, "detail": ssrf_err}

    res = await _query_external_provider(
        prov,
        "8.8.8.8",
        "ipv4",
        db=db,
        bypass_cache=True,
    )
    if res.get("error"):
        update_ti_status(provider_type, "error", str(res["error"]))
        return {"ok": False, "detail": str(res["error"])}

    detail = f"Connected to {prov['label']} (probe verdict: {res.get('verdict', 'ok')})"
    update_ti_status(provider_type, "ok", detail)
    return {"ok": True, "detail": detail, "probe": res}
