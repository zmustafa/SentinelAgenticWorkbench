"""BYO Threat Intelligence Provider registry (encrypted API keys at rest).

Persisted to ``backend/.data/ti_providers.json`` via :mod:`app.core.jsonstore`.
All providers default to ``enabled: False`` until an administrator configures them.
API keys are encrypted with :mod:`app.core.crypto` and NEVER returned in plaintext.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core import jsonstore
from app.core.crypto import decrypt, encrypt

_PATH = Path(__file__).resolve().parents[2] / ".data" / "ti_providers.json"

TI_PROVIDER_SPECS: dict[str, dict[str, Any]] = {
    "virustotal": {
        "label": "VirusTotal v3",
        "description": "Multi-engine IP, domain, URL, and SHA256/SHA1/MD5 file reputation & ASN context.",
        "default_base_url": "https://www.virustotal.com/api/v3",
        "supported_indicators": ["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"],
        "default_rate_limit_per_min": 4,
    },
    "abuseipdb": {
        "label": "AbuseIPDB v2",
        "description": "Crowd-sourced IP abuse confidence score, ISP, usage type, and Tor classification.",
        "default_base_url": "https://api.abuseipdb.com/api/v2",
        "supported_indicators": ["ipv4", "ipv6"],
        "default_rate_limit_per_min": 30,
    },
    "greynoise": {
        "label": "GreyNoise v3",
        "description": "Distinguishes mass internet background scanners (noise) and benign business services (RIOT) from targeted threats.",
        "default_base_url": "https://api.greynoise.io",
        "supported_indicators": ["ipv4"],
        "default_rate_limit_per_min": 30,
    },
    "shodan": {
        "label": "Shodan",
        "description": "Internet-wide exposed ports, service banners, TLS certificates, and CVE vulnerabilities.",
        "default_base_url": "https://api.shodan.io",
        "supported_indicators": ["ipv4"],
        "default_rate_limit_per_min": 20,
    },
    "otx": {
        "label": "AlienVault OTX",
        "description": "Open Threat Exchange community pulses, adversary attribution, and malware families.",
        "default_base_url": "https://otx.alienvault.com/api/v1",
        "supported_indicators": ["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"],
        "default_rate_limit_per_min": 30,
    },
    "defender_ti": {
        "label": "Microsoft Defender Threat Intelligence",
        "description": "Microsoft Graph Security Threat Intelligence articles, host components, and reputation scores.",
        "default_base_url": "https://graph.microsoft.com/v1.0/security/threatIntelligence",
        "supported_indicators": ["ipv4", "ipv6", "domain", "url", "sha256"],
        "default_rate_limit_per_min": 30,
    },
}

TI_PROVIDER_TYPES: tuple[str, ...] = tuple(TI_PROVIDER_SPECS.keys())


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _mask(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return "••••"
    return value[:3] + "…" + value[-3:]


def _read() -> dict[str, Any]:
    data = jsonstore.read_json(_PATH, {"providers": {}})
    return data if isinstance(data, dict) else {"providers": {}}


def _build_record(provider_type: str, stored: dict[str, Any] | None) -> dict[str, Any]:
    spec = TI_PROVIDER_SPECS[provider_type]
    raw = stored or {}
    return {
        "provider_type": provider_type,
        "label": spec["label"],
        "description": spec["description"],
        "supported_indicators": list(spec["supported_indicators"]),
        "enabled": bool(raw.get("enabled", False)),
        "api_key": decrypt(str(raw.get("api_key") or "")),
        "base_url": str(raw.get("base_url") or spec["default_base_url"]).rstrip("/"),
        "tier": str(raw.get("tier") or "community"),
        "rate_limit_per_min": int(raw.get("rate_limit_per_min") or spec["default_rate_limit_per_min"]),
        "ttl_seconds": int(raw.get("ttl_seconds") or 21600),
        "status": str(raw.get("status") or "unknown"),
        "status_detail": str(raw.get("status_detail") or ""),
        "last_tested": str(raw.get("last_tested") or ""),
        "updated_at": str(raw.get("updated_at") or ""),
    }


def list_ti_providers() -> list[dict[str, Any]]:
    """Return all supported TI providers with decrypted API keys (internal server use only)."""
    stored_map = _read().get("providers") or {}
    return [_build_record(ptype, stored_map.get(ptype)) for ptype in TI_PROVIDER_TYPES]


def get_ti_provider(provider_type: str) -> dict[str, Any] | None:
    ptype = (provider_type or "").strip().lower()
    if ptype not in TI_PROVIDER_SPECS:
        return None
    stored_map = _read().get("providers") or {}
    return _build_record(ptype, stored_map.get(ptype))


def enabled_ti_providers() -> list[dict[str, Any]]:
    return [p for p in list_ti_providers() if p.get("enabled") and p.get("api_key")]


def upsert_ti_provider(provider_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Update a BYO Threat Intel provider configuration with encrypted API key storage."""
    ptype = (provider_type or "").strip().lower()
    if ptype not in TI_PROVIDER_SPECS:
        raise ValueError(f"Unsupported TI provider '{provider_type}'.")

    spec = TI_PROVIDER_SPECS[ptype]
    saved_raw: dict[str, Any] = {}

    def _mutate(data: dict[str, Any]) -> None:
        providers = data.setdefault("providers", {})
        existing = dict(providers.get(ptype) or {})

        if "enabled" in payload and payload["enabled"] is not None:
            existing["enabled"] = bool(payload["enabled"])
        else:
            existing.setdefault("enabled", False)

        if "base_url" in payload and payload["base_url"] is not None:
            val = str(payload["base_url"]).strip().rstrip("/")
            existing["base_url"] = val or spec["default_base_url"]
        else:
            existing.setdefault("base_url", spec["default_base_url"])

        if "tier" in payload and payload["tier"] is not None:
            existing["tier"] = str(payload["tier"]).strip() or "community"
        else:
            existing.setdefault("tier", "community")

        rpm_in = payload.get("rate_limit_per_min")
        if rpm_in is None:
            rpm_in = payload.get("rate_limit_rpm")
        if rpm_in is not None:
            existing["rate_limit_per_min"] = max(1, min(600, int(rpm_in)))
        else:
            existing.setdefault("rate_limit_per_min", spec["default_rate_limit_per_min"])

        ttl_in = payload.get("ttl_seconds")
        if ttl_in is None:
            ttl_in = payload.get("cache_ttl_seconds")
        if ttl_in is not None:
            existing["ttl_seconds"] = max(60, min(604800, int(ttl_in)))
        else:
            existing.setdefault("ttl_seconds", 21600)

        incoming_key = payload.get("api_key")
        if payload.get("clear_api_key"):
            existing["api_key"] = ""
        elif incoming_key:
            existing["api_key"] = encrypt(str(incoming_key).strip())
        else:
            existing["api_key"] = existing.get("api_key", "")

        existing["updated_at"] = _now()
        providers[ptype] = existing
        saved_raw.update(existing)

    jsonstore.mutate_json(_PATH, {"providers": {}}, _mutate)
    return _build_record(ptype, saved_raw)


def update_ti_status(provider_type: str, status: str, detail: str = "") -> None:
    ptype = (provider_type or "").strip().lower()
    if ptype not in TI_PROVIDER_SPECS:
        return

    def _mutate(data: dict[str, Any]) -> None:
        providers = data.setdefault("providers", {})
        entry = providers.setdefault(ptype, {"enabled": False})
        entry["status"] = status
        entry["status_detail"] = detail
        entry["last_tested"] = _now()
        entry["updated_at"] = _now()

    jsonstore.mutate_json(_PATH, {"providers": {}}, _mutate)


def public_ti_provider(prov: dict[str, Any]) -> dict[str, Any]:
    """Safe, secret-scrubbed representation of a BYO TI provider (never returns plaintext key)."""
    key = str(prov.get("api_key") or "")
    rpm = int(prov.get("rate_limit_per_min") or 10)
    ttl = int(prov.get("ttl_seconds") or 21600)
    last_t = prov.get("last_tested") or ""
    return {
        "provider_type": prov["provider_type"],
        "label": prov["label"],
        "description": prov["description"],
        "supported_indicators": list(prov.get("supported_indicators") or []),
        "enabled": bool(prov.get("enabled", False)),
        "has_api_key": bool(key),
        "api_key_hint": _mask(key),
        "base_url": prov.get("base_url", ""),
        "tier": prov.get("tier", "community"),
        "rate_limit_per_min": rpm,
        "rate_limit_rpm": rpm,
        "ttl_seconds": ttl,
        "cache_ttl_seconds": ttl,
        "status": prov.get("status", "unknown"),
        "status_detail": prov.get("status_detail", ""),
        "last_tested": last_t,
        "last_verified_at": last_t or None,
        "updated_at": prov.get("updated_at", ""),
    }


def public_ti_providers() -> list[dict[str, Any]]:
    return [public_ti_provider(p) for p in list_ti_providers()]
