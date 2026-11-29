"""Synthetic SOC forensic evidence snapshots for review without a live Sentinel workspace.

Creates two snapshots of ``contoso-global-sec-ws`` a few moments apart with an indicator
and triage delta so Evidence Locker list, detail tabs, SHA-256 verification, and field-level
diffs are reviewable out of the box. Marked ``demo=True``.
"""
from __future__ import annotations

from typing import Any

from app.evidence import registry

DEMO_SCOPE = {"kind": "workspace", "id": "contoso-global-sec-ws", "workspace_id": "contoso-global-sec-ws"}


def _content(*, variant: str) -> dict[str, Any]:
    kql_rows = [
        {
            "TimeGenerated": "2026-11-22T08:14:02Z",
            "UserPrincipalName": "alex.wilber@contoso.com",
            "IPAddress": "198.51.100.42",
            "AppDisplayName": "Azure Portal",
            "ResultType": "0",
            "RiskLevelDuringSignIn": "high",
        },
        {
            "TimeGenerated": "2026-11-22T08:16:19Z",
            "UserPrincipalName": "alex.wilber@contoso.com",
            "IPAddress": "198.51.100.42",
            "AppDisplayName": "Microsoft Graph",
            "ResultType": "0",
            "RiskLevelDuringSignIn": "medium" if variant == "before" else "high",
        },
    ]
    if variant == "after":
        kql_rows.append(
            {
                "TimeGenerated": "2026-11-22T08:19:44Z",
                "UserPrincipalName": "svc-deploy-prod@contoso.com",
                "IPAddress": "203.0.113.88",
                "AppDisplayName": "Azure Resource Manager",
                "ResultType": "0",
                "RiskLevelDuringSignIn": "high",
            }
        )

    findings_before = [
        {
            "check_id": "soc_aitm_session_replay",
            "title": "AiTM session token replay suspected on Azure Portal sign-in",
            "status": "fail",
            "severity": "critical",
            "tactic": "Credential Access",
            "technique": "T1539",
        },
    ]
    findings_after = [
        {
            "check_id": "soc_aitm_session_replay",
            "title": "AiTM session token replay confirmed and user session revoked",
            "status": "pass",
            "severity": "critical",
            "tactic": "Credential Access",
            "technique": "T1539",
        },
        {
            "check_id": "soc_sp_credential_addition",
            "title": "New client secret added to svc-deploy-prod service principal",
            "status": "fail",
            "severity": "error",
            "tactic": "Persistence",
            "technique": "T1098",
        },
    ]
    return {
        "_meta": {"scope": DEMO_SCOPE, "connection_configured": False, "demo": True},
        "kql": {
            "workspace_id": "contoso-global-sec-ws",
            "query": "SigninLogs | where TimeGenerated >= ago(24h) and RiskLevelDuringSignIn in ('medium', 'high')",
            "row_count": len(kql_rows),
            "rows": kql_rows,
        },
        "findings": {"items": findings_before if variant == "before" else findings_after},
    }


def seed_demo(*, tenant_id: str = "default") -> dict[str, Any]:
    for snap in registry.list_snapshots(tenant_id, creator="system-demo", include_deleted=True):
        registry.purge(tenant_id, snap["id"])
    before = registry.create_snapshot(
        tenant_id=tenant_id,
        name="DEMO — Contoso AiTM Incident #1042 (initial triage)",
        scope=DEMO_SCOPE,
        included=["kql", "findings"],
        retention_class="audit",
        tags=["demo", "baseline", "incident-1042"],
        content=_content(variant="before"),
        created_by="system-demo",
        finding_links=["soc_aitm_session_replay"],
        demo=True,
    )
    after = registry.create_snapshot(
        tenant_id=tenant_id,
        name="DEMO — Contoso AiTM Incident #1042 (post-containment)",
        scope=DEMO_SCOPE,
        included=["kql", "findings"],
        retention_class="standard",
        tags=["demo", "after", "incident-1042"],
        content=_content(variant="after"),
        created_by="system-demo",
        demo=True,
    )
    return {"before_id": before["id"], "after_id": after["id"]}
