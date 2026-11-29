"""Selective & Fresh-Start workspace data reset service.

Deletes operational history across SQLite tables, `.data/` JSON registries, disk blob
directories, and in-memory runtime caches while strictly preserving:
  * Sentinel / Azure workspace connections, bearer/CLI tokens, and Threat Intel keys
  * AI / LLM provider configurations, API keys, OAuth tokens, and active model choices
  * External integration connectors (Teams, Slack, Jira, ServiceNow, PagerDuty, Webhooks)
  * Encryption key (`secret.key`), core settings (`app_settings.json`, `ai_prompts.json`),
    security policies, network allowlists, users, roles, groups, and active login sessions
"""
from __future__ import annotations

import asyncio
import logging
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import jsonstore
from app.core.llm_config import public_config
from app.core.security import Principal
from app.demo_catalog import (
    DEMO_WORKSPACE_ID,
    is_demo_loaded,
    purge_demo_db_records_async,
    unload_demo_workspace,
)
from app.models import (
    Approval,
    AttackGraphRecord,
    AuditLog,
    Case,
    CaseEvent,
    Chat,
    ConnectorHealthRun,
    DurableJob,
    DurableJobEvent,
    DurableJobSlot,
    FinOpsSnapshot,
    FolderWorkspace,
    FolderWorkspaceFile,
    FolderWorkspaceFileVersion,
    IncidentFile,
    IncidentQuery,
    Message,
    MitreCoverageRun,
    Notification,
    NotificationDelivery,
    NotificationRule,
    PlaybookRun,
    RecentItem,
    Role,
    RuleBacktestRun,
    RuleTuningProposal,
    ScheduledTask,
    SentinelIncidentCache,
    SoarAction,
    TaskRun,
    TiCache,
    ToolCall,
    Usage,
    User,
    WarRoomRun,
    WorkBatch,
    WorkBatchItem,
    WorkbookRun,
    WorkspaceTableSchema,
)
from app.workspaces.registry import list_workspaces

log = logging.getLogger("app.admin_reset")

DATA_DIR = Path(__file__).resolve().parents[2] / ".data"
_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]")


def _safe_tenant_segment(tenant_id: str) -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", (tenant_id or "default").strip())
    if not cleaned or set(cleaned) <= {"."}:
        return "default"
    return cleaned


RESET_CATEGORY_SPECS: tuple[dict[str, Any], ...] = (
    {
        "id": "chats",
        "label": "Hunt Chats & Investigation Turns",
        "icon": "💬",
        "description": "All Hunt Chat threads, analyst prompts, assistant responses, KQL/tool call logs, and active chat turn jobs.",
        "default_fresh_start": True,
        "destructive": True,
        "group": "investigations",
    },
    {
        "id": "incidents_cache",
        "label": "Synced Sentinel Incidents & Schema/TI Caches",
        "icon": "🚨",
        "description": "Local Sentinel incident cache, discovered table schema index, and Threat Intel lookup cache (live Sentinel data in Azure is untouched).",
        "default_fresh_start": True,
        "destructive": False,
        "group": "caches",
    },
    {
        "id": "cases",
        "label": "Incident Workspaces (Cases), Queries & Uploaded Files",
        "icon": "🗂️",
        "description": "Forensic Case workspaces, timeline events, saved investigation queries, and uploaded attachment files.",
        "default_fresh_start": True,
        "destructive": True,
        "group": "investigations",
    },
    {
        "id": "folder_workspaces",
        "label": "Folder Workspaces & Chat File Trees",
        "icon": "📁",
        "description": "Persistent Folder Workspaces, uploaded/indexed documents, CSV logs, and AI-generated workspace files.",
        "default_fresh_start": True,
        "destructive": True,
        "group": "investigations",
    },
    {
        "id": "warroom_and_graphs",
        "label": "SOC War Room Runs & Attack Graphs",
        "icon": "🕸️",
        "description": "Multi-specialist SOC War Room investigations and saved blast-radius Attack Graphs.",
        "default_fresh_start": True,
        "destructive": True,
        "group": "investigations",
    },
    {
        "id": "evidence_locker",
        "label": "Evidence Locker Snapshots",
        "icon": "🗄️",
        "description": "Pinned SHA-256 KQL & forensic snapshots stored in the local Evidence Locker.",
        "default_fresh_start": True,
        "destructive": True,
        "group": "investigations",
    },
    {
        "id": "soar_and_approvals",
        "label": "SOAR Actions & Pending Approvals",
        "icon": "✅",
        "description": "Proposed, approved, rejected, and rolled-back SOAR containment records and approval queue items.",
        "default_fresh_start": True,
        "destructive": True,
        "group": "investigations",
    },
    {
        "id": "live_watch",
        "label": "Live Campaign Watch Monitors",
        "icon": "📡",
        "description": "Active campaign watchlists and multi-plane polling wave history.",
        "default_fresh_start": True,
        "destructive": True,
        "group": "investigations",
    },
    {
        "id": "proactive_soc",
        "label": "Proactive SOC Snapshots, Posture & Run History",
        "icon": "🧬",
        "description": "MITRE coverage runs, KQL backtests, rule-tuning proposals, FinOps & connector health snapshots, Insight Pack runs, Entra posture cache, and playbook/workbook/task run logs.",
        "default_fresh_start": True,
        "destructive": False,
        "group": "caches",
    },
    {
        "id": "notifications_and_recents",
        "label": "Notifications, Recent Items & UI State",
        "icon": "🔔",
        "description": "In-app notification inbox, delivery logs, recently visited items, and transient browser view state.",
        "default_fresh_start": True,
        "destructive": False,
        "group": "caches",
    },
    {
        "id": "usage_and_audit",
        "label": "LLM Token Usage & Historical Audit Log",
        "icon": "📊",
        "description": "Historical token consumption metrics and prior audit entries (writes one fresh audit record logging this reset).",
        "default_fresh_start": True,
        "destructive": True,
        "group": "telemetry",
    },
    {
        "id": "demo_workspace",
        "label": "Synthetic Demo Dataset (contoso-global-sec-ws)",
        "icon": "🎬",
        "description": "Unloads the Operation CloudPivot synthetic demo workspace if currently loaded.",
        "default_fresh_start": True,
        "destructive": False,
        "group": "caches",
    },
    {
        "id": "automation_definitions",
        "label": "Saved Schedules, Notification Rules & Custom Sub-Agents",
        "icon": "⚙️",
        "description": "Optional: scheduled automation definitions, notification routing rules, and user-created custom sub-agents (unchecked in standard Fresh Start).",
        "default_fresh_start": False,
        "destructive": True,
        "group": "optional_definitions",
    },
)

VALID_CATEGORY_IDS: frozenset[str] = frozenset(spec["id"] for spec in RESET_CATEGORY_SPECS)
DESTRUCTIVE_CATEGORY_IDS: frozenset[str] = frozenset(
    spec["id"] for spec in RESET_CATEGORY_SPECS if spec["destructive"]
)


async def _scalar_count(db: AsyncSession, stmt: Any) -> int:
    val = (await db.execute(stmt)).scalar()
    return int(val or 0)


def _count_evidence_snapshots(tenant_id: str) -> int:
    idx_path = DATA_DIR / "evidence_locker.json"
    data = jsonstore.read_json(idx_path, {"snapshots": {}})
    snaps = (data.get("snapshots") if isinstance(data, dict) else None) or {}
    if not isinstance(snaps, dict):
        return 0
    return sum(
        1
        for meta in snaps.values()
        if isinstance(meta, dict) and (meta.get("tenant_id") or "default") == tenant_id
    )


def _count_live_watch_campaigns(tenant_id: str) -> int:
    lw_path = DATA_DIR / "live_watch_campaigns.json"
    data = jsonstore.read_json(lw_path, {"campaigns": {}})
    if not isinstance(data, dict):
        return 0
    camps = data.get("campaigns")
    if isinstance(camps, dict):
        return sum(
            1
            for c in camps.values()
            if isinstance(c, dict) and (c.get("tenant_id") or "default") == tenant_id
        )
    if isinstance(camps, list):
        return sum(
            1
            for c in camps
            if isinstance(c, dict) and (c.get("tenant_id") or "default") == tenant_id
        )
    return 0


def _count_insight_and_entra_files(tenant_id: str) -> int:
    safe_tid = _safe_tenant_segment(tenant_id)
    runs_path = DATA_DIR / "insight_runs" / f"{safe_tid}.json"
    runs_data = jsonstore.read_json(runs_path, [])
    runs_cnt = len(runs_data) if isinstance(runs_data, list) else 0

    snaps_path = DATA_DIR / "insight_snapshots.json"
    snaps_data = jsonstore.read_json(snaps_path, {})
    prefix = f"{tenant_id or 'default'}|"
    snaps_cnt = (
        sum(1 for k in snaps_data if str(k).startswith(prefix))
        if isinstance(snaps_data, dict)
        else 0
    )

    entra_idx = DATA_DIR / "entra" / "index.json"
    entra_data = jsonstore.read_json(entra_idx, {})
    entra_cnt = len(entra_data) if isinstance(entra_data, dict) and entra_data else 0
    return runs_cnt + snaps_cnt + (1 if entra_cnt > 0 else 0)


def _count_custom_agents() -> int:
    try:
        from app.automations.agents import list_agents

        return sum(1 for a in list_agents() if not a.get("builtin"))
    except Exception:  # noqa: BLE001
        return 0


def _build_protected_summary(user_count: int, role_count: int) -> dict[str, Any]:
    real_workspaces = [
        w
        for w in list_workspaces()
        if not (bool(w.get("is_demo")) or str(w.get("id")) == DEMO_WORKSPACE_ID)
    ]
    ws_labels = [
        str(w.get("display_name") or w.get("workspace_name") or w.get("id"))
        for w in real_workspaces
    ]

    llm_pub = public_config()
    active_provider = str(llm_pub.get("active_provider") or "")
    providers_map = llm_pub.get("providers") or {}
    configured_providers: list[str] = []
    active_model = ""
    if isinstance(providers_map, dict):
        for pid, pconf in providers_map.items():
            if not isinstance(pconf, dict):
                continue
            if pid == active_provider:
                active_model = str(pconf.get("model") or "")
            if pconf.get("has_key") or pconf.get("configured") or pconf.get("enabled"):
                configured_providers.append(pid)

    real_connectors_cnt = 0
    try:
        from app.connectors.registry import list_connectors

        real_connectors_cnt = sum(
            1 for c in list_connectors() if not bool(c.get("is_demo"))
        )
    except Exception:  # noqa: BLE001
        real_connectors_cnt = 0

    return {
        "sentinel_workspaces_count": len(real_workspaces),
        "sentinel_workspace_names": ws_labels[:8],
        "active_llm_provider": active_provider,
        "active_llm_model": active_model,
        "configured_llm_providers_count": len(configured_providers),
        "configured_llm_providers": configured_providers[:10],
        "connectors_count": real_connectors_cnt,
        "users_count": user_count,
        "roles_count": role_count,
        "encryption_key_present": (DATA_DIR / "secret.key").exists(),
    }


async def get_reset_preview(db: AsyncSession, tenant_id: str) -> dict[str, Any]:
    """Return live item counts for every selectable reset category plus protected vault summary."""
    tid = tenant_id or "default"

    chats_cnt = await _scalar_count(db, select(func.count()).select_from(Chat).where(Chat.tenant_id == tid))
    chat_ids_subq = select(Chat.id).where(Chat.tenant_id == tid)
    msgs_cnt = await _scalar_count(
        db, select(func.count()).select_from(Message).where(Message.chat_id.in_(chat_ids_subq))
    )
    tcs_cnt = await _scalar_count(
        db, select(func.count()).select_from(ToolCall).where(ToolCall.tenant_id == tid)
    )

    inc_cache_cnt = await _scalar_count(
        db,
        select(func.count())
        .select_from(SentinelIncidentCache)
        .where(SentinelIncidentCache.tenant_id == tid),
    )
    schema_cnt = await _scalar_count(db, select(func.count()).select_from(WorkspaceTableSchema))
    ti_cnt = await _scalar_count(db, select(func.count()).select_from(TiCache))

    cases_cnt = await _scalar_count(db, select(func.count()).select_from(Case).where(Case.tenant_id == tid))
    case_q_cnt = await _scalar_count(
        db, select(func.count()).select_from(IncidentQuery).where(IncidentQuery.tenant_id == tid)
    )
    case_f_cnt = await _scalar_count(
        db, select(func.count()).select_from(IncidentFile).where(IncidentFile.tenant_id == tid)
    )

    fw_cnt = await _scalar_count(
        db, select(func.count()).select_from(FolderWorkspace).where(FolderWorkspace.tenant_id == tid)
    )
    fw_file_cnt = await _scalar_count(
        db,
        select(func.count())
        .select_from(FolderWorkspaceFile)
        .where(FolderWorkspaceFile.tenant_id == tid, FolderWorkspaceFile.is_folder.is_(False)),
    )

    wr_cnt = await _scalar_count(
        db, select(func.count()).select_from(WarRoomRun).where(WarRoomRun.tenant_id == tid)
    )
    ag_cnt = await _scalar_count(
        db, select(func.count()).select_from(AttackGraphRecord).where(AttackGraphRecord.tenant_id == tid)
    )

    soar_cnt = await _scalar_count(
        db, select(func.count()).select_from(SoarAction).where(SoarAction.tenant_id == tid)
    )
    app_cnt = await _scalar_count(
        db, select(func.count()).select_from(Approval).where(Approval.tenant_id == tid)
    )

    cov_cnt = await _scalar_count(
        db, select(func.count()).select_from(MitreCoverageRun).where(MitreCoverageRun.tenant_id == tid)
    )
    bt_cnt = await _scalar_count(
        db, select(func.count()).select_from(RuleBacktestRun).where(RuleBacktestRun.tenant_id == tid)
    )
    rt_cnt = await _scalar_count(
        db, select(func.count()).select_from(RuleTuningProposal).where(RuleTuningProposal.tenant_id == tid)
    )
    fin_cnt = await _scalar_count(
        db, select(func.count()).select_from(FinOpsSnapshot).where(FinOpsSnapshot.tenant_id == tid)
    )
    ch_cnt = await _scalar_count(
        db, select(func.count()).select_from(ConnectorHealthRun).where(ConnectorHealthRun.tenant_id == tid)
    )
    pb_run_cnt = await _scalar_count(
        db, select(func.count()).select_from(PlaybookRun).where(PlaybookRun.tenant_id == tid)
    )
    wb_run_cnt = await _scalar_count(
        db, select(func.count()).select_from(WorkbookRun).where(WorkbookRun.tenant_id == tid)
    )
    task_run_cnt = await _scalar_count(
        db, select(func.count()).select_from(TaskRun).where(TaskRun.tenant_id == tid)
    )
    batch_cnt = await _scalar_count(
        db, select(func.count()).select_from(WorkBatch).where(WorkBatch.tenant_id == tid)
    )

    notif_cnt = await _scalar_count(
        db, select(func.count()).select_from(Notification).where(Notification.tenant_id == tid)
    )
    recent_cnt = await _scalar_count(
        db, select(func.count()).select_from(RecentItem).where(RecentItem.tenant_id == tid)
    )

    usage_cnt = await _scalar_count(
        db, select(func.count()).select_from(Usage).where(Usage.tenant_id == tid)
    )
    audit_cnt = await _scalar_count(
        db, select(func.count()).select_from(AuditLog).where(AuditLog.tenant_id == tid)
    )

    sched_cnt = await _scalar_count(
        db, select(func.count()).select_from(ScheduledTask).where(ScheduledTask.tenant_id == tid)
    )
    nrule_cnt = await _scalar_count(
        db, select(func.count()).select_from(NotificationRule).where(NotificationRule.tenant_id == tid)
    )

    user_cnt = await _scalar_count(db, select(func.count()).select_from(User))
    role_cnt = await _scalar_count(db, select(func.count()).select_from(Role))

    ev_cnt, lw_cnt, ins_entra_cnt, custom_ag_cnt, demo_state = await asyncio.gather(
        asyncio.to_thread(_count_evidence_snapshots, tid),
        asyncio.to_thread(_count_live_watch_campaigns, tid),
        asyncio.to_thread(_count_insight_and_entra_files, tid),
        asyncio.to_thread(_count_custom_agents),
        asyncio.to_thread(is_demo_loaded, tid),
    )
    demo_loaded = bool(demo_state.get("loaded"))

    proactive_total = (
        cov_cnt
        + bt_cnt
        + rt_cnt
        + fin_cnt
        + ch_cnt
        + pb_run_cnt
        + wb_run_cnt
        + task_run_cnt
        + batch_cnt
        + ins_entra_cnt
    )

    counts_by_id: dict[str, tuple[int, str]] = {
        "chats": (
            chats_cnt,
            f"{chats_cnt} chat(s) · {msgs_cnt} msg(s) · {tcs_cnt} tool call(s)",
        ),
        "incidents_cache": (
            inc_cache_cnt + schema_cnt + ti_cnt,
            f"{inc_cache_cnt} incident(s) · {schema_cnt} table schema(s) · {ti_cnt} TI item(s)",
        ),
        "cases": (
            cases_cnt + case_q_cnt + case_f_cnt,
            f"{cases_cnt} workspace(s) · {case_q_cnt} saved queries · {case_f_cnt} file(s)",
        ),
        "folder_workspaces": (
            fw_cnt + fw_file_cnt,
            f"{fw_cnt} folder workspace(s) · {fw_file_cnt} file(s)",
        ),
        "warroom_and_graphs": (
            wr_cnt + ag_cnt,
            f"{wr_cnt} War Room run(s) · {ag_cnt} Attack Graph(s)",
        ),
        "evidence_locker": (
            ev_cnt,
            f"{ev_cnt} SHA-256 snapshot(s)",
        ),
        "soar_and_approvals": (
            soar_cnt + app_cnt,
            f"{soar_cnt} SOAR action(s) · {app_cnt} approval(s)",
        ),
        "live_watch": (
            lw_cnt,
            f"{lw_cnt} campaign watch(es)",
        ),
        "proactive_soc": (
            proactive_total,
            f"{cov_cnt + bt_cnt + rt_cnt + fin_cnt + ch_cnt} snapshot(s) · {pb_run_cnt + wb_run_cnt + task_run_cnt} run(s) · {ins_entra_cnt} briefing/posture file(s)",
        ),
        "notifications_and_recents": (
            notif_cnt + recent_cnt,
            f"{notif_cnt} notification(s) · {recent_cnt} recent item(s)",
        ),
        "usage_and_audit": (
            usage_cnt + audit_cnt,
            f"{usage_cnt} usage row(s) · {audit_cnt} audit row(s)",
        ),
        "demo_workspace": (
            1 if demo_loaded else 0,
            "Loaded (contoso-global-sec-ws)" if demo_loaded else "Not currently loaded",
        ),
        "automation_definitions": (
            sched_cnt + nrule_cnt + custom_ag_cnt,
            f"{sched_cnt} schedule(s) · {nrule_cnt} alert rule(s) · {custom_ag_cnt} custom agent(s)",
        ),
    }

    categories_out: list[dict[str, Any]] = []
    for spec in RESET_CATEGORY_SPECS:
        cid = spec["id"]
        cnt, detail = counts_by_id.get(cid, (0, "0 items"))
        categories_out.append({
            **spec,
            "count": cnt,
            "count_detail": detail,
        })

    protected = await asyncio.to_thread(_build_protected_summary, user_cnt, role_cnt)
    return {
        "categories": categories_out,
        "protected": protected,
    }


def _purge_evidence_for_tenant(tenant_id: str) -> int:
    idx_path = DATA_DIR / "evidence_locker.json"
    blob_dir = DATA_DIR / "evidence"
    removed_ids: list[str] = []

    def _mutate(data: dict[str, Any]) -> None:
        snaps = data.get("snapshots")
        if not isinstance(snaps, dict):
            return
        for sid in list(snaps.keys()):
            meta = snaps.get(sid)
            if isinstance(meta, dict) and (meta.get("tenant_id") or "default") == tenant_id:
                snaps.pop(sid, None)
                removed_ids.append(sid)

    jsonstore.mutate_json(idx_path, {"snapshots": {}}, _mutate)
    for sid in removed_ids:
        for suffix in (".json", ".json.lock"):
            p = blob_dir / f"{sid}{suffix}"
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass
    return len(removed_ids)


def _purge_live_watch_for_tenant(tenant_id: str) -> int:
    lw_path = DATA_DIR / "live_watch_campaigns.json"
    removed = 0

    def _mutate(data: dict[str, Any]) -> None:
        nonlocal removed
        camps = data.get("campaigns")
        if isinstance(camps, dict):
            for cid in list(camps.keys()):
                c = camps.get(cid)
                if isinstance(c, dict) and (c.get("tenant_id") or "default") == tenant_id:
                    camps.pop(cid, None)
                    removed += 1
        elif isinstance(camps, list):
            kept = []
            for c in camps:
                if isinstance(c, dict) and (c.get("tenant_id") or "default") == tenant_id:
                    removed += 1
                else:
                    kept.append(c)
            data["campaigns"] = kept

    jsonstore.mutate_json(lw_path, {"campaigns": {}}, _mutate)
    return removed


def _purge_folder_workspace_blobs_on_disk(tenant_id: str) -> int:
    from app.folder_workspaces.service import folder_workspaces_root

    root = folder_workspaces_root()
    t_dir = (root / _safe_tenant_segment(tenant_id)).resolve()
    if root not in t_dir.parents or not t_dir.exists():
        return 0
    file_cnt = sum(1 for p in t_dir.rglob("*") if p.is_file())
    shutil.rmtree(t_dir, ignore_errors=True)
    return file_cnt


def _purge_case_files_on_disk(tenant_id: str) -> int:
    from app.cases.hub import incident_files_root

    root = incident_files_root()
    t_dir = (root / _safe_tenant_segment(tenant_id)).resolve()
    if root not in t_dir.parents:
        return 0
    if not t_dir.exists():
        return 0
    file_cnt = sum(1 for p in t_dir.rglob("*") if p.is_file())
    shutil.rmtree(t_dir, ignore_errors=True)
    return file_cnt


def _purge_proactive_files_on_disk(tenant_id: str) -> int:
    removed = 0
    safe_tid = _safe_tenant_segment(tenant_id)
    runs_path = DATA_DIR / "insight_runs" / f"{safe_tid}.json"
    if runs_path.exists():
        jsonstore.write_json(runs_path, [])
        removed += 1

    snaps_path = DATA_DIR / "insight_snapshots.json"
    prefix = f"{tenant_id or 'default'}|"

    def _mutate_snaps(data: dict[str, Any]) -> None:
        nonlocal removed
        if not isinstance(data, dict):
            return
        for k in list(data.keys()):
            if str(k).startswith(prefix):
                data.pop(k, None)
                removed += 1

    if snaps_path.exists():
        jsonstore.mutate_json(snaps_path, {}, _mutate_snaps)

    entra_root = DATA_DIR / "entra"
    entra_idx = entra_root / "index.json"
    if entra_idx.exists():
        jsonstore.write_json(entra_idx, {})
        removed += 1
    if entra_root.exists():
        for child in entra_root.iterdir():
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
                removed += 1
    try:
        from app.entra import cache as entra_cache

        entra_cache._memo.clear()  # noqa: SLF001
    except Exception:  # noqa: BLE001
        pass
    return removed


def _purge_custom_agents_on_disk() -> int:
    removed = 0
    try:
        from app.automations.agents import delete_agent, list_agents

        for ag in list(list_agents()):
            if not ag.get("builtin") and ag.get("id"):
                if delete_agent(str(ag["id"])):
                    removed += 1
    except Exception:  # noqa: BLE001
        pass
    return removed


async def _delete_durable_jobs_for_features(
    db: AsyncSession, tenant_id: str, features: tuple[str, ...]
) -> int:
    if not features:
        return 0
    job_ids = list(
        (
            await db.execute(
                select(DurableJob.id).where(
                    DurableJob.tenant_id == tenant_id,
                    DurableJob.feature.in_(features),
                )
            )
        ).scalars().all()
    )
    await db.execute(
        delete(DurableJobSlot).where(
            DurableJobSlot.tenant_id == tenant_id,
            DurableJobSlot.feature.in_(features),
        )
    )
    if job_ids:
        await db.execute(delete(DurableJobEvent).where(DurableJobEvent.job_id.in_(job_ids)))
    res = await db.execute(
        delete(DurableJob).where(
            DurableJob.tenant_id == tenant_id,
            DurableJob.feature.in_(features),
        )
    )
    return int(res.rowcount or 0)


def _invalidate_incident_and_soc_caches() -> None:
    try:
        from app.incidents import service as inc_service

        inc_service._RECENT_SLICE_SYNC.clear()  # noqa: SLF001
        inc_service._WS_ENRICH_CACHE.clear()  # noqa: SLF001
    except Exception:  # noqa: BLE001
        pass
    try:
        from app.sentinel_mcp import schema_index

        schema_index._MEM_SCHEMA_CACHE.clear()  # noqa: SLF001
    except Exception:  # noqa: BLE001
        try:
            from app.sentinel_mcp.schema_index import invalidate_schema_cache

            for w in list_workspaces():
                if w.get("id"):
                    invalidate_schema_cache(str(w["id"]))
        except Exception:  # noqa: BLE001
            pass
    try:
        from app.api.dashboard import _SOC_TELEMETRY_CACHE

        _SOC_TELEMETRY_CACHE.clear()
    except Exception:  # noqa: BLE001
        pass


def _cancel_in_memory_tasks(tenant_id: str, *, cancel_chats: bool, cancel_jobs: bool) -> None:
    """Cancel active in-process asyncio tasks without opening nested SQLite write sessions."""
    if cancel_chats:
        try:
            from app.agent.question_broker import broker as q_broker

            q_broker.cancel_for_tenant(tenant_id)
        except Exception:  # noqa: BLE001
            pass
        try:
            from app.agent.turn_runner import registry as turn_registry

            for run in list(turn_registry._runs.values()):  # noqa: SLF001
                if getattr(run, "tenant_id", "default") == tenant_id and not getattr(run, "done", True):
                    run.cancelled = True
                    task = getattr(run, "task", None)
                    if task is not None and not task.done():
                        task.cancel()
        except Exception:  # noqa: BLE001
            pass
    if cancel_jobs:
        try:
            from app.core.durable_jobs import _EXECUTORS

            for executor in list(_EXECUTORS):
                for pair, task in list(getattr(executor, "tasks", {}).items()):
                    if (pair[0] or "default") == tenant_id and task is not None and not task.done():
                        task.cancel()
        except Exception:  # noqa: BLE001
            pass


async def execute_selective_reset(
    db: AsyncSession,
    principal: Principal,
    *,
    categories: list[str],
    confirm_token: str | None = None,
) -> dict[str, Any]:
    """Execute selective or full Fresh Start data purge while preserving connections & tokens."""
    tid = principal.tenant_id or "default"
    normalized = [c.strip() for c in categories if isinstance(c, str) and c.strip()]
    unknown = [c for c in normalized if c not in VALID_CATEGORY_IDS]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown reset category: {', '.join(unknown)}",
        )
    selected = list(dict.fromkeys(normalized))
    if not selected:
        raise HTTPException(status_code=400, detail="Select at least one category to delete.")

    requires_token = any(c in DESTRUCTIVE_CATEGORY_IDS for c in selected)
    if requires_token and (confirm_token or "").strip().upper() != "RESET":
        raise HTTPException(
            status_code=400,
            detail='Confirmation text "RESET" is required when deleting permanent investigation records.',
        )

    # Phase A: Cancel active in-memory tasks & unload demo disk registries BEFORE acquiring any DB write lock
    _cancel_in_memory_tasks(
        tid,
        cancel_chats="chats" in selected,
        cancel_jobs=("warroom_and_graphs" in selected or "proactive_soc" in selected),
    )

    purged_demo_ev: list[str] | None = None
    demo_was_loaded = False
    if "demo_workspace" in selected:
        demo_state = await asyncio.to_thread(is_demo_loaded, tid)
        demo_was_loaded = bool(demo_state.get("loaded"))
        if demo_was_loaded:
            unload_res = await asyncio.to_thread(unload_demo_workspace, tid, skip_db=True)
            purged_demo_ev = unload_res.pop("purged_evidence_ids", None)

    deleted_counts: dict[str, int] = {}

    # Phase B: Single fast SQLite/DB transaction (strictly single-session SQL — zero nested SessionLocal or disk I/O)
    if "demo_workspace" in selected:
        demo_db_counts = await purge_demo_db_records_async(
            db, tid, extra_evidence_ids=purged_demo_ev
        )
        deleted_counts["demo_workspace"] = (
            1 if demo_was_loaded else sum(int(v or 0) for v in demo_db_counts.values())
        )

    if "chats" in selected:
        from app.models import AgentQuestion

        chat_ids = list(
            (await db.execute(select(Chat.id).where(Chat.tenant_id == tid))).scalars().all()
        )
        await _delete_durable_jobs_for_features(db, tid, ("chat-turn",))
        if chat_ids:
            await db.execute(
                delete(AgentQuestion).where(
                    or_(AgentQuestion.tenant_id == tid, AgentQuestion.chat_id.in_(chat_ids))
                )
            )
            await db.execute(
                delete(ToolCall).where(
                    or_(ToolCall.tenant_id == tid, ToolCall.chat_id.in_(chat_ids))
                )
            )
            await db.execute(delete(Message).where(Message.chat_id.in_(chat_ids)))
        else:
            await db.execute(delete(AgentQuestion).where(AgentQuestion.tenant_id == tid))
            await db.execute(delete(ToolCall).where(ToolCall.tenant_id == tid))
        res_chats = await db.execute(delete(Chat).where(Chat.tenant_id == tid))
        deleted_counts["chats"] = int(res_chats.rowcount or 0)

    if "incidents_cache" in selected:
        r_inc = await db.execute(
            delete(SentinelIncidentCache).where(SentinelIncidentCache.tenant_id == tid)
        )
        r_sch = await db.execute(delete(WorkspaceTableSchema))
        r_ti = await db.execute(delete(TiCache))
        deleted_counts["incidents_cache"] = (
            int(r_inc.rowcount or 0) + int(r_sch.rowcount or 0) + int(r_ti.rowcount or 0)
        )

    if "cases" in selected:
        r_ce = await db.execute(delete(CaseEvent).where(CaseEvent.tenant_id == tid))
        r_iq = await db.execute(delete(IncidentQuery).where(IncidentQuery.tenant_id == tid))
        r_if = await db.execute(delete(IncidentFile).where(IncidentFile.tenant_id == tid))
        r_c = await db.execute(delete(Case).where(Case.tenant_id == tid))
        deleted_counts["cases"] = (
            int(r_c.rowcount or 0)
            + int(r_iq.rowcount or 0)
            + int(r_if.rowcount or 0)
            + int(r_ce.rowcount or 0)
        )

    if "folder_workspaces" in selected:
        from sqlalchemy import text as sql_text, update as sql_update

        fw_ids = list(
            (await db.execute(select(FolderWorkspace.id).where(FolderWorkspace.tenant_id == tid))).scalars().all()
        )
        if fw_ids:
            await db.execute(
                sql_update(Chat).where(Chat.folder_workspace_id.in_(fw_ids)).values(folder_workspace_id=None)
            )
            await db.execute(
                delete(FolderWorkspaceFileVersion).where(FolderWorkspaceFileVersion.workspace_id.in_(fw_ids))
            )
            if getattr(getattr(getattr(db, "bind", None), "dialect", None), "name", "") == "sqlite":
                for fwid in fw_ids:
                    try:
                        await db.execute(
                            sql_text("DELETE FROM folder_workspace_fts WHERE workspace_id = :wid"),
                            {"wid": fwid},
                        )
                    except Exception:  # noqa: BLE001
                        pass
        r_fwf = await db.execute(delete(FolderWorkspaceFile).where(FolderWorkspaceFile.tenant_id == tid))
        r_fw = await db.execute(delete(FolderWorkspace).where(FolderWorkspace.tenant_id == tid))
        deleted_counts["folder_workspaces"] = int(r_fw.rowcount or 0) + int(r_fwf.rowcount or 0)

    if "warroom_and_graphs" in selected:
        await _delete_durable_jobs_for_features(db, tid, ("warroom", "warroom-run"))
        r_wr = await db.execute(delete(WarRoomRun).where(WarRoomRun.tenant_id == tid))
        r_ag = await db.execute(
            delete(AttackGraphRecord).where(AttackGraphRecord.tenant_id == tid)
        )
        deleted_counts["warroom_and_graphs"] = int(r_wr.rowcount or 0) + int(r_ag.rowcount or 0)

    if "soar_and_approvals" in selected:
        r_ap = await db.execute(delete(Approval).where(Approval.tenant_id == tid))
        r_sa = await db.execute(delete(SoarAction).where(SoarAction.tenant_id == tid))
        deleted_counts["soar_and_approvals"] = int(r_sa.rowcount or 0) + int(r_ap.rowcount or 0)

    if "proactive_soc" in selected:
        await _delete_durable_jobs_for_features(
            db, tid, ("insights", "insight-run", "entra", "entra-collect")
        )
        batch_ids = list(
            (await db.execute(select(WorkBatch.id).where(WorkBatch.tenant_id == tid))).scalars().all()
        )
        if batch_ids:
            await db.execute(delete(WorkBatchItem).where(WorkBatchItem.batch_id.in_(batch_ids)))
        r_wb = await db.execute(delete(WorkBatch).where(WorkBatch.tenant_id == tid))
        r_cov = await db.execute(
            delete(MitreCoverageRun).where(MitreCoverageRun.tenant_id == tid)
        )
        r_bt = await db.execute(
            delete(RuleBacktestRun).where(RuleBacktestRun.tenant_id == tid)
        )
        r_rt = await db.execute(
            delete(RuleTuningProposal).where(RuleTuningProposal.tenant_id == tid)
        )
        r_fin = await db.execute(
            delete(FinOpsSnapshot).where(FinOpsSnapshot.tenant_id == tid)
        )
        r_ch = await db.execute(
            delete(ConnectorHealthRun).where(ConnectorHealthRun.tenant_id == tid)
        )
        r_pr = await db.execute(delete(PlaybookRun).where(PlaybookRun.tenant_id == tid))
        r_wr_run = await db.execute(delete(WorkbookRun).where(WorkbookRun.tenant_id == tid))
        r_tr = await db.execute(delete(TaskRun).where(TaskRun.tenant_id == tid))
        deleted_counts["proactive_soc"] = (
            int(r_cov.rowcount or 0)
            + int(r_bt.rowcount or 0)
            + int(r_rt.rowcount or 0)
            + int(r_fin.rowcount or 0)
            + int(r_ch.rowcount or 0)
            + int(r_pr.rowcount or 0)
            + int(r_wr_run.rowcount or 0)
            + int(r_tr.rowcount or 0)
            + int(r_wb.rowcount or 0)
        )

    if "notifications_and_recents" in selected:
        await db.execute(
            delete(NotificationDelivery).where(NotificationDelivery.tenant_id == tid)
        )
        r_nf = await db.execute(delete(Notification).where(Notification.tenant_id == tid))
        r_rc = await db.execute(delete(RecentItem).where(RecentItem.tenant_id == tid))
        deleted_counts["notifications_and_recents"] = int(r_nf.rowcount or 0) + int(
            r_rc.rowcount or 0
        )

    if "automation_definitions" in selected:
        r_st = await db.execute(delete(ScheduledTask).where(ScheduledTask.tenant_id == tid))
        r_nr = await db.execute(
            delete(NotificationRule).where(NotificationRule.tenant_id == tid)
        )
        deleted_counts["automation_definitions"] = int(r_st.rowcount or 0) + int(
            r_nr.rowcount or 0
        )

    if "usage_and_audit" in selected:
        r_us = await db.execute(delete(Usage).where(Usage.tenant_id == tid))
        r_au = await db.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
        deleted_counts["usage_and_audit"] = int(r_us.rowcount or 0) + int(r_au.rowcount or 0)

    await db.commit()

    # Phase C: Clean disk JSON stores, blob folders & in-memory caches AFTER DB commit releases write lock
    if "cases" in selected:
        await asyncio.to_thread(_purge_case_files_on_disk, tid)
    if "folder_workspaces" in selected:
        await asyncio.to_thread(_purge_folder_workspace_blobs_on_disk, tid)
    if "evidence_locker" in selected:
        deleted_counts["evidence_locker"] = await asyncio.to_thread(
            _purge_evidence_for_tenant, tid
        )
    if "live_watch" in selected:
        deleted_counts["live_watch"] = await asyncio.to_thread(
            _purge_live_watch_for_tenant, tid
        )
    if "proactive_soc" in selected:
        disk_cnt = await asyncio.to_thread(_purge_proactive_files_on_disk, tid)
        deleted_counts["proactive_soc"] = deleted_counts.get("proactive_soc", 0) + disk_cnt
    if "automation_definitions" in selected:
        ag_removed = await asyncio.to_thread(_purge_custom_agents_on_disk)
        deleted_counts["automation_definitions"] = (
            deleted_counts.get("automation_definitions", 0) + ag_removed
        )
    if "incidents_cache" in selected or "proactive_soc" in selected or "demo_workspace" in selected:
        _invalidate_incident_and_soc_caches()
    if "soar_and_approvals" in selected:
        try:
            from app.response.service import clear_demo_soar_state

            clear_demo_soar_state(tenant_id=tid)
        except Exception:  # noqa: BLE001
            pass

    # Record audit log entry with final counts (db + disk) in a clean tiny commit
    db.add(
        AuditLog(
            tenant_id=tid,
            actor_id=principal.subject,
            action="admin.workspace.reset",
            target="fresh_start" if len(selected) >= 10 else "selective",
            metadata_json={
                "categories": selected,
                "deleted_counts": deleted_counts,
                "reset_at": datetime.now(timezone.utc).isoformat(),
            },
        )
    )
    await db.commit()

    user_cnt = await _scalar_count(db, select(func.count()).select_from(User))
    role_cnt = await _scalar_count(db, select(func.count()).select_from(Role))
    protected = await asyncio.to_thread(_build_protected_summary, user_cnt, role_cnt)

    return {
        "ok": True,
        "categories": selected,
        "deleted_counts": deleted_counts,
        "total_deleted": sum(deleted_counts.values()),
        "protected": protected,
    }
