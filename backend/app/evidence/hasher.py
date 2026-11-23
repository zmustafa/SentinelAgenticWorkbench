"""Deterministic SHA-256 forensic chain-of-custody envelope for KQL evidence."""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import decrypt, encrypt, is_encrypted
from app.demo_catalog import DEMO_CUSTOMER_ID, DEMO_WORKSPACE_ID
from app.evidence import registry
from app.sentinel_mcp.demo_kql_emulator import parse_timespan
from app.sentinel_mcp.kql_guard import execute_guarded_kql
from app.workspaces.registry import resolve_workspace


def _iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _infer_columns(rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    if not rows or not isinstance(rows[0], dict):
        return []
    cols: list[dict[str, str]] = []
    for key, val in rows[0].items():
        if isinstance(val, bool):
            col_type = "bool"
        elif isinstance(val, int):
            col_type = "long"
        elif isinstance(val, float):
            col_type = "real"
        elif isinstance(val, (dict, list)):
            col_type = "dynamic"
        else:
            col_type = "string"
        cols.append({"name": str(key), "type": col_type})
    return cols


def build_canonical_envelope(
    *,
    workspace_customer_id: str,
    kql_query: str,
    timespan_start: datetime | str,
    timespan_end: datetime | str,
    captured_at: datetime | str,
    columns: list[dict[str, Any]],
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    ts_start = timespan_start if isinstance(timespan_start, str) else _iso_utc(timespan_start)
    ts_end = timespan_end if isinstance(timespan_end, str) else _iso_utc(timespan_end)
    cap_utc = captured_at if isinstance(captured_at, str) else _iso_utc(captured_at)
    return {
        "schema_version": 1,
        "workspace_customer_id": str(workspace_customer_id or ""),
        "kql_query": (kql_query or "").strip(),
        "timespan_start": ts_start,
        "timespan_end": ts_end,
        "captured_at_utc": cap_utc,
        "columns": list(columns or []),
        "rows": list(rows or []),
    }


def serialize_canonical_envelope(envelope: dict[str, Any]) -> bytes:
    return json.dumps(
        envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def hash_canonical_bytes(canonical_bytes: bytes) -> str:
    return hashlib.sha256(canonical_bytes).hexdigest()


async def capture_kql_evidence(
    *,
    tenant_id: str,
    workspace_id: str,
    title: str,
    kql_query: str,
    created_by: str,
    timespan: str | None = None,
    case_id: str | None = None,
    rows: list[dict[str, Any]] | None = None,
    columns: list[dict[str, Any]] | None = None,
    scanned_bytes: int | None = None,
    tags: list[str] | None = None,
    db: AsyncSession | None = None,
) -> dict[str, Any]:
    """Capture a canonical SHA-256 KQL evidence snapshot encrypted at rest."""
    cleaned_kql = (kql_query or "").strip()
    if not cleaned_kql:
        raise ValueError("kql_query is required.")

    ws = resolve_workspace(workspace_id)
    resolved_ws_id = ws["id"] if ws else (workspace_id or DEMO_WORKSPACE_ID)
    customer_id = str(
        (ws or {}).get("customer_id")
        or (DEMO_CUSTOMER_ID if resolved_ws_id == DEMO_WORKSPACE_ID else resolved_ws_id)
    )
    eff_timespan = (timespan or "P7D").strip() or "P7D"

    if rows is None:
        kql_res = await execute_guarded_kql(
            cleaned_kql,
            workspace_id=resolved_ws_id,
            timespan=eff_timespan,
            max_rows=500,
            allow_paid_scan=False,
            purpose=f"Forensic evidence capture: {title or 'KQL Snapshot'}",
            db=db,
        )
        if not kql_res.get("ok"):
            raise ValueError(str(kql_res.get("error") or "KQL execution failed during capture."))
        final_rows = list(kql_res.get("rows") or [])
        final_cols = list(kql_res.get("columns") or _infer_columns(final_rows))
        eff_scanned = int(kql_res.get("scanned_bytes") or 0)
    else:
        final_rows = list(rows)
        final_cols = list(columns) if columns is not None else _infer_columns(final_rows)
        eff_scanned = int(scanned_bytes or 0)

    captured_dt = datetime.now(timezone.utc)
    td = parse_timespan(eff_timespan) or timedelta(days=7)
    start_dt = captured_dt - td

    envelope = build_canonical_envelope(
        workspace_customer_id=customer_id,
        kql_query=cleaned_kql,
        timespan_start=start_dt,
        timespan_end=captured_dt,
        captured_at=captured_dt,
        columns=final_cols,
        rows=final_rows,
    )
    canonical_bytes = serialize_canonical_envelope(envelope)
    sha256_digest = hash_canonical_bytes(canonical_bytes)
    if eff_scanned <= 0:
        eff_scanned = len(canonical_bytes)

    encrypted_payload = encrypt(canonical_bytes.decode("utf-8"))
    item_meta = registry.store_kql_envelope(
        tenant_id=tenant_id,
        title=title or "Pinned KQL Evidence",
        workspace_id=resolved_ws_id,
        workspace_customer_id=customer_id,
        kql_query=cleaned_kql,
        timespan=eff_timespan,
        timespan_start=_iso_utc(start_dt),
        timespan_end=_iso_utc(captured_dt),
        captured_at=_iso_utc(captured_dt),
        row_count=len(final_rows),
        scanned_bytes=eff_scanned,
        sha256_digest=sha256_digest,
        encrypted_envelope=encrypted_payload,
        created_by=created_by,
        case_id=case_id,
        tags=tags,
    )
    return {
        "item": item_meta,
        "sha256_digest": sha256_digest,
    }


def verify_evidence_sha256(tenant_id: str, item_id: str) -> dict[str, Any] | None:
    """Decrypt stored evidence blob and verify constant-time SHA-256 integrity."""
    meta = registry.get_meta(tenant_id, item_id)
    if meta is None:
        return None

    expected = str(meta.get("sha256_digest") or meta.get("sha256") or "")
    captured_at = str(meta.get("captured_at") or meta.get("created_at") or "")
    fallback_rows = int(meta.get("row_count") or (meta.get("section_counts") or {}).get("kql") or 0)

    raw_blob = registry.read_raw_blob(item_id)
    if not isinstance(raw_blob, dict):
        return {
            "verified": False,
            "expected_sha256": expected,
            "computed_sha256": "",
            "row_count": fallback_rows,
            "captured_at": captured_at,
        }

    if meta.get("kind") == "kql_envelope" or "encrypted_envelope" in raw_blob:
        enc_token = raw_blob.get("encrypted_envelope")
        if not isinstance(enc_token, str) or not is_encrypted(enc_token):
            return {
                "verified": False,
                "expected_sha256": expected,
                "computed_sha256": "",
                "row_count": fallback_rows,
                "captured_at": captured_at,
            }
        decrypted_str = decrypt(enc_token)
        if not decrypted_str:
            return {
                "verified": False,
                "expected_sha256": expected,
                "computed_sha256": "",
                "row_count": fallback_rows,
                "captured_at": captured_at,
            }
        canonical_bytes = decrypted_str.encode("utf-8")
        computed = hash_canonical_bytes(canonical_bytes)
        verified = bool(expected) and hmac.compare_digest(computed, expected)
        row_count = fallback_rows
        try:
            parsed = json.loads(decrypted_str)
            if isinstance(parsed, dict):
                if isinstance(parsed.get("rows"), list):
                    row_count = len(parsed["rows"])
                if parsed.get("captured_at_utc"):
                    captured_at = str(parsed["captured_at_utc"])
        except ValueError:
            verified = False
        return {
            "verified": verified,
            "expected_sha256": expected,
            "computed_sha256": computed,
            "row_count": row_count,
            "captured_at": captured_at,
        }

    # Legacy multi-section snapshot verification
    computed_legacy = registry.compute_sha(raw_blob)
    verified_legacy = bool(expected) and hmac.compare_digest(computed_legacy, expected)
    return {
        "verified": verified_legacy,
        "expected_sha256": expected,
        "computed_sha256": computed_legacy,
        "row_count": fallback_rows,
        "captured_at": captured_at,
    }
