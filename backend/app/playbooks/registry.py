"""Playbooks: chain workbooks into a sequential flow with conditional steps.

A *playbook* runs an ordered list of steps. Each step invokes a workbook with parameters
that may be static or mapped from a previous step's structured output. A step can be
gated on the running severity (e.g. only run a remediation step if a prior step reported
``>= error``). The highest step severity becomes the playbook's overall severity, and a
playbook can emit a notification event on completion.

Definitions persist as backend/.data/playbooks.json (no secrets). Run history is light
(kept in-memory return value + per-workbook WorkbookRun rows)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core import jsonstore

_PATH = Path(__file__).resolve().parents[2] / ".data" / "playbooks.json"

DEFAULTS: dict[str, Any] = {
    "name": "",
    "description": "",
    # Tenant scope. Blank = global/seeded (visible to all); non-blank isolates to a tenant.
    "tenant_id": "",
    "connection_id": "",
    # Steps: [{id, workbook_id, name, params (static dict),
    #          param_map ({param_key: "prevStepId.structuredKey"}),
    #          run_if ("always" | "info" | "warning" | "error" | "critical")}]
    "steps": [],
    "alert": {"enabled": False, "min_severity": "warning"},
    "enabled": True,
    "starter": False,
    "created_by": "",
    "created_at": "",
    "updated_at": "",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read() -> dict[str, Any]:
    data = jsonstore.read_json(_PATH, {"playbooks": {}})
    return data if isinstance(data, dict) else {"playbooks": {}}


def _merge(stored: dict[str, Any]) -> dict[str, Any]:
    merged = json.loads(json.dumps(DEFAULTS))
    for k, v in stored.items():
        if k == "alert" and isinstance(v, dict):
            merged[k].update(v)
        else:
            merged[k] = v
    return merged


def list_playbooks() -> list[dict[str, Any]]:
    data = _read()
    out: list[dict[str, Any]] = []
    for pid, pb in data.get("playbooks", {}).items():
        merged = _merge(pb)
        merged["id"] = pid
        out.append(merged)
    out.sort(key=lambda p: p.get("name", "").lower())
    return out


def get_playbook(playbook_id: str) -> dict[str, Any] | None:
    if not playbook_id:
        return None
    for p in list_playbooks():
        if p["id"] == playbook_id:
            return p
    return None


def upsert_playbook(pb: dict[str, Any]) -> dict[str, Any]:
    pid = pb.get("id") or str(uuid.uuid4())
    result: dict[str, Any] = {}

    def _mutate(data: dict[str, Any]) -> None:
        playbooks = data.setdefault("playbooks", {})
        existing = playbooks.get(pid, {})
        merged = dict(existing)
        for key in DEFAULTS:
            if key in pb and pb[key] is not None:
                merged[key] = pb[key]
        merged["created_at"] = existing.get("created_at") or _now()
        merged["updated_at"] = _now()
        merged.pop("id", None)
        playbooks[pid] = merged
        result.update(_merge(merged))
        result["id"] = pid

    jsonstore.mutate_json(_PATH, {"playbooks": {}}, _mutate)
    return result


def delete_playbook(playbook_id: str) -> bool:
    deleted = False

    def _mutate(data: dict[str, Any]) -> None:
        nonlocal deleted
        if playbook_id in data.get("playbooks", {}):
            del data["playbooks"][playbook_id]
            deleted = True

    jsonstore.mutate_json(_PATH, {"playbooks": {}}, _mutate)
    return deleted


def _resolve_starter_workbook_ids() -> dict[str, str]:
    """Ensure starter KQL workbooks exist and return a map from starter key/name -> live id."""
    from app.workbooks import registry as wb_registry
    from app.workbooks.starters import STARTER_WORKBOOKS

    if not wb_registry.list_workbooks():
        wb_registry.seed_if_empty()

    existing = wb_registry.list_workbooks()
    by_id = {w["id"]: w["id"] for w in existing}
    by_name = {str(w.get("name") or "").strip().lower(): w["id"] for w in existing}

    resolved: dict[str, str] = {}
    for starter in STARTER_WORKBOOKS:
        sid = str(starter.get("id") or "")
        sname = str(starter.get("name") or "").strip()
        found_id = by_id.get(sid) or by_name.get(sname.lower())
        if not found_id and sname:
            payload = dict(starter)
            payload["starter"] = True
            payload["created_by"] = "system"
            created = wb_registry.upsert_workbook(payload)
            found_id = created["id"]
        if found_id:
            if sid:
                resolved[sid] = found_id
            if sname:
                resolved[sname] = found_id
    return resolved


def _build_starter_playbooks(wb_ids: dict[str, str]) -> list[dict[str, Any]]:
    return [
        {
            "id": "playbook-external-ip-full-sweep",
            "name": "External Threat Actor IP Full Sweep",
            "description": (
                "Multi-step external threat actor IP hunt chaining multi-table IOC sweep, "
                "AWS VPC Flow probe/exfiltration analysis, and endpoint PowerShell/IMDS process triage."
            ),
            "steps": [
                {
                    "id": "s1",
                    "name": "Sweep external IP across SigninLogs, firewall & endpoint network telemetry",
                    "workbook_id": wb_ids.get("wb-ioc-sweep-multitable", ""),
                    "params": {"indicator": "198.51.100.77"},
                    "param_map": {},
                    "run_if": "always",
                },
                {
                    "id": "s2",
                    "name": "Inspect AWS VPC Flow port probes and high-byte accepted sessions",
                    "workbook_id": wb_ids.get("wb-aws-vpc-sweep-24h", ""),
                    "params": {"indicator": "198.51.100.77"},
                    "param_map": {"indicator": "s1.indicator"},
                    "run_if": "always",
                },
                {
                    "id": "s3",
                    "name": "Check endpoints for encoded PowerShell and IMDS credential harvesting",
                    "workbook_id": wb_ids.get("wb-encoded-powershell-24h", ""),
                    "params": {},
                    "param_map": {},
                    "run_if": "always",
                },
            ],
            "alert": {"enabled": True, "min_severity": "warning"},
            "enabled": True,
        },
        {
            "id": "playbook-compromised-cloud-iam-entra-pivot",
            "name": "Compromised Cloud IAM & Entra Pivot",
            "description": (
                "Correlates AWS CloudTrail IAM role & secret abuse with risky Entra ID "
                "interactive sign-ins and service principal credential persistence."
            ),
            "steps": [
                {
                    "id": "s1",
                    "name": "Audit AWS CloudTrail IAM policy, secret & trail tampering events (24h)",
                    "workbook_id": wb_ids.get("wb-aws-cloudtrail-iam-24h", ""),
                    "params": {},
                    "param_map": {},
                    "run_if": "always",
                },
                {
                    "id": "s2",
                    "name": "Correlate medium/high-risk Entra ID interactive sign-ins (24h)",
                    "workbook_id": wb_ids.get("wb-risky-signins-24h", ""),
                    "params": {},
                    "param_map": {},
                    "run_if": "always",
                },
                {
                    "id": "s3",
                    "name": "Hunt Entra service principal secret additions and role grants (7d)",
                    "workbook_id": wb_ids.get("wb-spn-credential-adds-7d", ""),
                    "params": {},
                    "param_map": {},
                    "run_if": "always",
                },
            ],
            "alert": {"enabled": True, "min_severity": "warning"},
            "enabled": True,
        },
        {
            "id": "playbook-daily-silent-connector-zombie-audit",
            "name": "Daily Silent Connector & Zombie Table Audit",
            "description": (
                "Daily SOC engineering hygiene flow auditing log forwarder heartbeats, "
                "14-day billable Sentinel GB burn, and unreferenced custom _CL Zombie Tables."
            ),
            "steps": [
                {
                    "id": "s1",
                    "name": "Check log forwarder & data connector heartbeat freshness (7d)",
                    "workbook_id": wb_ids.get("wb-silent-connector-heartbeat-7d", ""),
                    "params": {},
                    "param_map": {},
                    "run_if": "always",
                },
                {
                    "id": "s2",
                    "name": "Rank top billable Sentinel tables & 14-day GB ingestion",
                    "workbook_id": wb_ids.get("wb-top-billable-tables-14d", ""),
                    "params": {},
                    "param_map": {},
                    "run_if": "always",
                },
                {
                    "id": "s3",
                    "name": "Audit custom _CL billable volume for Zombie Table waste (30d)",
                    "workbook_id": wb_ids.get("wb-custom-cl-zombie-audit-30d", ""),
                    "params": {},
                    "param_map": {},
                    "run_if": "always",
                },
            ],
            "alert": {"enabled": True, "min_severity": "warning"},
            "enabled": True,
        },
    ]


def seed_if_empty() -> int:
    """Seed 3 curated multi-step Hunting Playbooks on first run when the registry is empty.

    Idempotent: once any playbook exists in ``playbooks.json``, never overwrites or re-adds
    deleted starters. Resolves step ``workbook_id`` links against the starter KQL Workbooks."""
    if _read().get("playbooks"):
        return 0

    wb_ids = _resolve_starter_workbook_ids()
    starters = _build_starter_playbooks(wb_ids)
    seeded = 0

    def _mutate(data: dict[str, Any]) -> None:
        nonlocal seeded
        if data.get("playbooks"):
            return
        playbooks = data.setdefault("playbooks", {})
        now = _now()
        for pb in starters:
            pid = str(pb.get("id") or uuid.uuid4())
            merged = _merge(pb)
            merged.pop("id", None)
            merged["tenant_id"] = ""
            merged["starter"] = True
            merged["created_by"] = "system"
            merged["created_at"] = now
            merged["updated_at"] = now
            playbooks[pid] = merged
        seeded = len(starters)

    jsonstore.mutate_json(_PATH, {"playbooks": {}}, _mutate)
    return seeded
