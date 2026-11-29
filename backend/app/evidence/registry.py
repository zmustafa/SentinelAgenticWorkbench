"""Immutable snapshot store + locker index.

Index at ``.data/evidence_locker.json`` (append-only metadata); each snapshot's full content
is a write-once blob at ``.data/evidence/<id>.json``. The SHA-256 is computed over the
canonicalized content at creation and never recomputed-to-overwrite; ``verify_sha`` re-hashes
the stored blob on read to prove integrity. Content is never mutated after write; the only
removal is retention-expiry purge of non-audit-class snapshots."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core import jsonstore

_INDEX = Path(__file__).resolve().parents[2] / ".data" / "evidence_locker.json"
_BLOB_DIR = Path(__file__).resolve().parents[2] / ".data" / "evidence"

RETENTION_CLASSES = ("standard", "audit")
INCLUDE_KEYS = (
    "kql", "incidents", "case",
    "inventory", "properties", "changes", "metrics", "findings", "identity",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_index() -> dict[str, Any]:
    data = jsonstore.read_json(_INDEX, {"snapshots": {}})
    return data if isinstance(data, dict) else {"snapshots": {}}


def _canonical(content: dict[str, Any]) -> str:
    """Stable canonical JSON for hashing (sorted keys, compact)."""
    return json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_sha(content: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(content).encode("utf-8")).hexdigest()


def _blob_path(snapshot_id: str) -> Path:
    return _BLOB_DIR / f"{snapshot_id}.json"


def blob_path(snapshot_id: str) -> Path:
    """Return the filesystem path of the write-once evidence blob for ``snapshot_id``."""
    return _blob_path(snapshot_id)


def read_raw_blob(snapshot_id: str) -> dict[str, Any] | None:
    """Read the raw on-disk JSON blob without decrypting envelope ciphertext."""
    raw = jsonstore.read_json(_blob_path(snapshot_id), None)
    return raw if isinstance(raw, dict) else None


def store_kql_envelope(
    *,
    tenant_id: str,
    title: str,
    workspace_id: str,
    workspace_customer_id: str,
    kql_query: str,
    timespan: str,
    timespan_start: str,
    timespan_end: str,
    captured_at: str,
    row_count: int,
    scanned_bytes: int,
    sha256_digest: str,
    encrypted_envelope: str,
    created_by: str,
    case_id: str | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Persist an encrypted canonical KQL evidence envelope and index metadata."""
    sid = str(uuid.uuid4())
    blob_payload = {
        "schema": "kql_envelope_v1",
        "encrypted_envelope": encrypted_envelope,
    }
    jsonstore.write_json(_blob_path(sid), blob_payload, indent=None, separators=(",", ":"))
    size = _blob_path(sid).stat().st_size

    scope = {
        "kind": "case" if case_id else "workspace",
        "id": case_id or workspace_id,
        "workspace_id": workspace_id,
        "case_id": case_id,
        "kql_query": kql_query,
    }
    cleaned_tags = [str(t).strip() for t in (tags or []) if str(t).strip()]
    is_demo_env = bool(
        workspace_id == "contoso-global-sec-ws"
        or any(t.lower() == "demo" for t in cleaned_tags)
    )
    meta = {
        "id": sid,
        "tenant_id": tenant_id,
        "kind": "kql_envelope",
        "name": title or "Pinned KQL Evidence",
        "title": title or "Pinned KQL Evidence",
        "scope": scope,
        "workspace_id": workspace_id,
        "workspace_customer_id": workspace_customer_id,
        "case_id": case_id,
        "kql_query": kql_query,
        "timespan": timespan,
        "timespan_start": timespan_start,
        "timespan_end": timespan_end,
        "captured_at": captured_at,
        "row_count": int(row_count),
        "scanned_bytes": int(scanned_bytes),
        "included": ["kql"],
        "retention_class": "audit",
        "tags": cleaned_tags,
        "finding_links": [],
        "sha256": sha256_digest,
        "sha256_digest": sha256_digest,
        "size": size,
        "section_counts": {"kql": int(row_count)},
        "created_by": created_by,
        "created_at": captured_at,
        "attachments": [],
        "shares": [],
        "demo": is_demo_env,
    }

    def _mutate(data: dict[str, Any]) -> None:
        data.setdefault("snapshots", {})[sid] = meta

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    return meta


def create_snapshot(
    *,
    tenant_id: str,
    name: str,
    scope: dict[str, Any],
    included: list[str],
    retention_class: str,
    tags: list[str],
    content: dict[str, Any],
    created_by: str,
    finding_links: list[str] | None = None,
    demo: bool = False,
) -> dict[str, Any]:
    """Write a write-once content blob + an immutable index entry. Returns the metadata."""
    sid = str(uuid.uuid4())
    sha = compute_sha(content)
    # Write the content blob once.
    jsonstore.write_json(_blob_path(sid), content, indent=None, separators=(",", ":"))
    size = _blob_path(sid).stat().st_size

    meta = {
        "id": sid,
        "tenant_id": tenant_id,
        "name": name or "Snapshot",
        "scope": scope or {},
        "included": [k for k in included if k in INCLUDE_KEYS],
        "retention_class": retention_class if retention_class in RETENTION_CLASSES else "standard",
        "tags": [str(t).strip() for t in (tags or []) if str(t).strip()],
        "finding_links": finding_links or [],
        "sha256": sha,
        "size": size,
        "section_counts": {k: _section_count(v) for k, v in content.items()},
        "created_by": created_by,
        "created_at": _now(),
        "attachments": [],   # appended on attach (ticket refs); does not change content/SHA
        "shares": [],        # share tokens (metadata only)
        "demo": demo,
    }
    def _mutate(data: dict[str, Any]) -> None:
        data.setdefault("snapshots", {})[sid] = meta

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    return meta


def _section_count(section: Any) -> int:
    if isinstance(section, list):
        return len(section)
    if isinstance(section, dict):
        for k in ("resources", "items", "findings", "changes", "rows"):
            if isinstance(section.get(k), list):
                return len(section[k])
        return len(section)
    return 0


def get_meta(tenant_id: str, snapshot_id: str) -> dict[str, Any] | None:
    m = _read_index().get("snapshots", {}).get(snapshot_id)
    if m and m.get("tenant_id") == tenant_id:
        return m
    return None


def get_content(snapshot_id: str) -> dict[str, Any] | None:
    content = jsonstore.read_json(_blob_path(snapshot_id), None)
    if not isinstance(content, dict):
        return None
    if "encrypted_envelope" in content:
        from app.core.crypto import decrypt, is_encrypted

        enc = content.get("encrypted_envelope")
        if not isinstance(enc, str) or not is_encrypted(enc):
            return None
        dec = decrypt(enc)
        if not dec:
            return None
        try:
            env = json.loads(dec)
        except ValueError:
            return None
        if not isinstance(env, dict):
            return None
        return {
            "kql": {
                "workspace_customer_id": env.get("workspace_customer_id", ""),
                "query": env.get("kql_query", ""),
                "timespan_start": env.get("timespan_start", ""),
                "timespan_end": env.get("timespan_end", ""),
                "captured_at": env.get("captured_at_utc", ""),
                "columns": env.get("columns", []),
                "rows": env.get("rows", []),
                "row_count": len(env.get("rows") or []),
            },
            "envelope": env,
        }
    return content


def verify_sha(meta: dict[str, Any]) -> bool:
    """Re-hash the stored blob and compare to the recorded SHA (integrity proof)."""
    if meta.get("kind") == "kql_envelope":
        import hmac as _hmac
        from app.core.crypto import decrypt, is_encrypted

        raw = read_raw_blob(meta["id"])
        if not isinstance(raw, dict):
            return False
        enc = raw.get("encrypted_envelope")
        if not isinstance(enc, str) or not is_encrypted(enc):
            return False
        dec = decrypt(enc)
        if not dec:
            return False
        expected = str(meta.get("sha256_digest") or meta.get("sha256") or "")
        computed = hashlib.sha256(dec.encode("utf-8")).hexdigest()
        return bool(expected) and _hmac.compare_digest(computed, expected)
    content = get_content(meta["id"])
    if content is None:
        return False
    import hmac as _hmac

    expected_legacy = str(meta.get("sha256") or "")
    return bool(expected_legacy) and _hmac.compare_digest(compute_sha(content), expected_legacy)


def list_snapshots(
    tenant_id: str,
    *,
    workspace_id: str | None = None,
    case_id: str | None = None,
    workload_id: str | None = None,
    creator: str | None = None,
    tag: str | None = None,
    finding: str | None = None,
    retention_class: str | None = None,
    include_deleted: bool = False,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in _read_index().get("snapshots", {}).values():
        if m.get("tenant_id") != tenant_id:
            continue
        if not include_deleted and m.get("deleted_at"):
            continue
        sc = m.get("scope") or {}
        if workspace_id and sc.get("workspace_id") != workspace_id and not (
            sc.get("kind") == "workspace" and sc.get("id") == workspace_id
        ):
            continue
        if case_id and sc.get("case_id") != case_id and not (
            sc.get("kind") == "case" and sc.get("id") == case_id
        ):
            continue
        if workload_id and (sc.get("kind") != "workload" or sc.get("id") != workload_id):
            continue
        if creator and m.get("created_by") != creator:
            continue
        if tag and tag not in (m.get("tags") or []):
            continue
        if finding and finding not in (m.get("finding_links") or []):
            continue
        if retention_class and m.get("retention_class") != retention_class:
            continue
        out.append(m)
    out.sort(key=lambda m: m.get("created_at", ""), reverse=True)
    return out


def list_trashed(tenant_id: str) -> list[dict[str, Any]]:
    """Soft-deleted snapshots for the tenant, most-recently-trashed first."""
    out = [
        m for m in _read_index().get("snapshots", {}).values()
        if m.get("tenant_id") == tenant_id and m.get("deleted_at")
    ]
    out.sort(key=lambda m: m.get("deleted_at", ""), reverse=True)
    return out


def soft_delete(tenant_id: str, snapshot_id: str, *, actor: str = "") -> dict[str, Any] | None:
    """Move a snapshot to Trash (sets deleted_at; content blob + SHA are preserved)."""
    result: dict[str, Any] = {}

    def _mutate(data: dict[str, Any]) -> None:
        meta = data.get("snapshots", {}).get(snapshot_id)
        if not meta or meta.get("tenant_id") != tenant_id:
            return
        meta["deleted_at"] = _now()
        meta["deleted_by"] = actor
        result.update(meta)

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    return result or None


def restore(tenant_id: str, snapshot_id: str) -> dict[str, Any] | None:
    """Restore a trashed snapshot back to the locker."""
    result: dict[str, Any] = {}

    def _mutate(data: dict[str, Any]) -> None:
        meta = data.get("snapshots", {}).get(snapshot_id)
        if not meta or meta.get("tenant_id") != tenant_id or not meta.get("deleted_at"):
            return
        meta.pop("deleted_at", None)
        meta.pop("deleted_by", None)
        result.update(meta)

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    return result or None


def purge(tenant_id: str, snapshot_id: str) -> bool:
    """Permanently delete a snapshot (metadata + content blob). Tenant-scoped."""
    deleted = False

    def _mutate(data: dict[str, Any]) -> None:
        nonlocal deleted
        meta = data.get("snapshots", {}).get(snapshot_id)
        if meta and meta.get("tenant_id") == tenant_id:
            del data["snapshots"][snapshot_id]
            deleted = True

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    if deleted:
        try:
            _blob_path(snapshot_id).unlink(missing_ok=True)
        except OSError:
            pass
    return deleted


def _is_demo_snapshot(meta: dict[str, Any], demo_workspace_id: str = "contoso-global-sec-ws") -> bool:
    if bool(meta.get("demo")):
        return True
    tags = [str(t).strip().lower() for t in (meta.get("tags") or [])]
    if "demo" in tags:
        return True
    if str(meta.get("workspace_id") or "") == demo_workspace_id:
        return True
    sc = meta.get("scope") or {}
    if str(sc.get("workspace_id") or "") == demo_workspace_id:
        return True
    if sc.get("kind") == "workspace" and str(sc.get("id") or "") == demo_workspace_id:
        return True
    return False


def has_demo_snapshots(tenant_id: str, demo_workspace_id: str = "contoso-global-sec-ws") -> bool:
    for m in _read_index().get("snapshots", {}).values():
        if m.get("tenant_id") == tenant_id and not m.get("deleted_at") and _is_demo_snapshot(m, demo_workspace_id):
            return True
    return False


def purge_demo_snapshots(tenant_id: str, demo_workspace_id: str = "contoso-global-sec-ws") -> list[str]:
    """Permanently purge all demo snapshots (including trashed ones) for ``tenant_id``."""
    removed_ids: list[str] = []

    def _mutate(data: dict[str, Any]) -> None:
        snaps = data.get("snapshots") or {}
        for sid, meta in list(snaps.items()):
            if isinstance(meta, dict) and meta.get("tenant_id") == tenant_id and _is_demo_snapshot(meta, demo_workspace_id):
                del snaps[sid]
                removed_ids.append(sid)

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    for sid in removed_ids:
        try:
            _blob_path(sid).unlink(missing_ok=True)
        except OSError:
            pass
    return removed_ids


def empty_trash(tenant_id: str) -> int:
    """Permanently delete all trashed snapshots for the tenant. Returns the count."""
    removed: list[str] = []

    def _mutate(data: dict[str, Any]) -> None:
        for sid, meta in list(data.get("snapshots", {}).items()):
            if meta.get("tenant_id") == tenant_id and meta.get("deleted_at"):
                del data["snapshots"][sid]
                removed.append(sid)

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    for sid in removed:
        try:
            _blob_path(sid).unlink(missing_ok=True)
        except OSError:
            pass
    return len(removed)



def add_attachment(tenant_id: str, snapshot_id: str, attachment: dict[str, Any]) -> dict[str, Any] | None:
    """Record a ticket/RCA attachment on the metadata (does NOT touch the content blob/SHA)."""
    result: dict[str, Any] = {}

    def _mutate(data: dict[str, Any]) -> None:
        meta = data.get("snapshots", {}).get(snapshot_id)
        if not meta or meta.get("tenant_id") != tenant_id:
            return
        meta.setdefault("attachments", []).append({**attachment, "at": _now()})
        result.update(meta)

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    return result or None


def add_share(tenant_id: str, snapshot_id: str, share: dict[str, Any]) -> dict[str, Any] | None:
    result: dict[str, Any] = {}

    def _mutate(data: dict[str, Any]) -> None:
        meta = data.get("snapshots", {}).get(snapshot_id)
        if not meta or meta.get("tenant_id") != tenant_id:
            return
        meta.setdefault("shares", []).append(share)
        result.update(meta)

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    return result or None


def find_by_share_token(token: str) -> dict[str, Any] | None:
    for m in _read_index().get("snapshots", {}).values():
        for s in m.get("shares", []) or []:
            if s.get("token") == token:
                return m
    return None


def purge_expired(*, standard_days: int) -> int:
    """Remove non-audit-class snapshots older than ``standard_days``. Audit-class is never
    auto-purged here. Returns the number removed."""
    from datetime import timedelta

    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, standard_days))
    removed: list[str] = []

    def _mutate(data: dict[str, Any]) -> None:
        for sid, meta in list(data.get("snapshots", {}).items()):
            if meta.get("retention_class") == "audit":
                continue
            try:
                created = datetime.fromisoformat(meta.get("created_at", ""))
            except (ValueError, TypeError):
                continue
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            if created < cutoff:
                del data["snapshots"][sid]
                removed.append(sid)

    jsonstore.mutate_json(_INDEX, {"snapshots": {}}, _mutate)
    for sid in removed:
        try:
            _blob_path(sid).unlink(missing_ok=True)
        except OSError:
            pass
    return len(removed)
