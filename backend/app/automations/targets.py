"""Schedule target registry — what a ScheduledTask invokes when it fires.

A ScheduledTask has a ``target_type`` (``agent`` | ``workbook`` | ``playbook`` |
``insight_pack``) and a ``target_config`` payload. The scheduler is target-agnostic: it
finds due tasks and asks the matching target to execute. Each target returns an
:class:`ExecResult` describing the outcome (status, summary, and a deep-link
``result_ref`` to the produced artifact) which the scheduler records on a TaskRun row.

Targets reuse the existing executors:
- agent        -> app.automations.runner.run_task (chat-thread SOC agent turn)
- workbook     -> app.workbooks.executor.run_workbook (KQL/az/PowerShell + AI'fy)
- playbook     -> app.playbooks.runner.run_playbook (chained hunting workbooks)
- insight_pack -> app.insights.runner.run_pack (SOC shift briefing / digest pack)
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("app.automations.targets")

TARGET_TYPES = ("agent", "workbook", "playbook", "insight_pack")

TARGET_META: dict[str, dict[str, str]] = {
    "agent": {"label": "Sub Agent", "icon": "🤖"},
    "workbook": {"label": "KQL Workbook", "icon": "📓"},
    "playbook": {"label": "Hunting Playbook", "icon": "📋"},
    "insight_pack": {"label": "SOC Insight Pack", "icon": "🧠"},
}


@dataclass
class ExecResult:
    status: str  # succeeded | failed | skipped
    summary: str = ""
    error: str | None = None
    result_ref: dict[str, Any] | None = None  # {kind, id} deep-link to the artifact
    thread_id: str | None = None  # agent runs produce a chat thread


class Target:
    """Base strategy for a schedulable target type."""

    type_name: str = ""

    def validate(self, cfg: dict[str, Any]) -> str | None:
        """Return an error string if the config is invalid, else None."""
        raise NotImplementedError

    def label(self, cfg: dict[str, Any]) -> str:
        """A human-readable description of what will be invoked."""
        raise NotImplementedError

    async def execute(self, task: Any) -> ExecResult:
        """Run the target for a ScheduledTask ORM row. Must not raise; capture errors."""
        raise NotImplementedError


# --------------------------------------------------------------------- agent
class AgentTarget(Target):
    type_name = "agent"

    def validate(self, cfg: dict[str, Any]) -> str | None:
        _ = cfg
        return None

    def label(self, cfg: dict[str, Any]) -> str:
        from app.automations import agents as agents_registry

        agent = agents_registry.get_agent(cfg.get("agent_id") or "") or {}
        name = agent.get("name") or "agent"
        return f"Run sub agent: {name}"

    async def execute(self, task: Any) -> ExecResult:
        from app.automations.runner import run_task

        run_id = await run_task(task.id, trigger="schedule")
        return ExecResult(status="succeeded", result_ref={"kind": "task_run", "id": run_id})


# ------------------------------------------------------------------- workbook
class WorkbookTarget(Target):
    type_name = "workbook"

    def validate(self, cfg: dict[str, Any]) -> str | None:
        if not cfg.get("workbook_id"):
            return "Select a workbook to schedule."
        from app.workbooks import registry as wb_registry

        if wb_registry.get_workbook(cfg["workbook_id"]) is None:
            return "The selected workbook no longer exists."
        return None

    def label(self, cfg: dict[str, Any]) -> str:
        from app.workbooks import registry as wb_registry

        wb = wb_registry.get_workbook(cfg.get("workbook_id") or "") or {}
        return f"Run workbook: {wb.get('name', 'workbook')}"

    async def execute(self, task: Any) -> ExecResult:
        from app.workbooks.executor import run_workbook

        cfg = task.target_config or {}
        try:
            result = await run_workbook(
                cfg["workbook_id"],
                tenant_id=task.tenant_id,
                actor=f"schedule:{task.id}",
                params=cfg.get("params") or {},
                connection_id=cfg.get("connection_id") or task.connection_id or None,
                trigger="schedule",
                confirm=bool(cfg.get("confirm", False)),
            )
        except Exception as exc:  # noqa: BLE001
            return ExecResult(status="failed", error=str(exc)[:1000])
        status = "succeeded" if result.get("status") == "succeeded" else "failed"
        return ExecResult(
            status=status,
            summary=(result.get("narrative") or "")[:1000],
            error=result.get("error"),
            result_ref={"kind": "workbook_run", "id": result.get("id", "")},
        )


# ------------------------------------------------------------------- playbook
class PlaybookTarget(Target):
    type_name = "playbook"

    def validate(self, cfg: dict[str, Any]) -> str | None:
        if not cfg.get("playbook_id"):
            return "Select a playbook to schedule."
        from app.playbooks import registry as pb_registry

        if pb_registry.get_playbook(cfg["playbook_id"]) is None:
            return "The selected playbook no longer exists."
        return None

    def label(self, cfg: dict[str, Any]) -> str:
        from app.playbooks import registry as pb_registry

        pb = pb_registry.get_playbook(cfg.get("playbook_id") or "") or {}
        return f"Run playbook: {pb.get('name', 'playbook')}"

    async def execute(self, task: Any) -> ExecResult:
        from app.playbooks.runner import run_playbook

        cfg = task.target_config or {}
        try:
            result = await run_playbook(
                cfg["playbook_id"],
                tenant_id=task.tenant_id,
                actor=f"schedule:{task.id}",
                trigger="schedule",
            )
        except Exception as exc:  # noqa: BLE001
            return ExecResult(status="failed", error=str(exc)[:1000])
        status = "succeeded" if result.get("status") in ("succeeded", "ok", None) else "failed"
        steps = result.get("steps") or []
        summary = f"Ran {len(steps)} step(s); severity {result.get('severity', 'info')}"
        return ExecResult(
            status=status,
            summary=summary,
            result_ref={"kind": "playbook_run", "id": result.get("run_id") or cfg["playbook_id"], "playbook_id": cfg["playbook_id"]},
        )


# -------------------------------------------------------------- insight_pack
class InsightPackTarget(Target):
    """Runs a SOC Insight Pack on a cadence against a workspace, subscription, or tenant scope."""

    type_name = "insight_pack"

    def validate(self, cfg: dict[str, Any]) -> str | None:
        from app.insights import registry as packs

        pid = cfg.get("pack_id") or ""
        if not pid:
            return "Select an insight pack to schedule."
        if packs.get_pack(pid) is None:
            return "The selected insight pack no longer exists."
        scope = cfg.get("scope") or {}
        mode = scope.get("mode", "workspace")
        if mode == "subscription" and not scope.get("subscription_id"):
            return "Select a subscription for the insight pack scope."
        if mode == "workspace" and not (
            scope.get("workspace_ids") or scope.get("workspace_id")
            or scope.get("workload_ids") or scope.get("workload_id")
        ):
            return "Select at least one Sentinel workspace for the insight pack scope."
        return None

    def label(self, cfg: dict[str, Any]) -> str:
        from app.insights import registry as packs
        from app.insights import sources as sources_mod

        pack = packs.get_pack(cfg.get("pack_id") or "") or {}
        scope = cfg.get("scope") or {}
        return f"Insight Pack: {pack.get('name', 'pack')} · {sources_mod.scope_label(scope)}"

    async def execute(self, task: Any) -> ExecResult:
        from app.insights import registry as packs
        from app.insights.runner import run_pack

        cfg = task.target_config or {}
        pack = packs.get_pack(cfg.get("pack_id") or "")
        if pack is None:
            return ExecResult(status="failed", error="Insight pack not found.")
        try:
            digest = await run_pack(
                pack, cfg.get("scope") or {}, tenant_id=task.tenant_id or "default",
                overrides=cfg.get("overrides") or {}, trigger="schedule",
                notify=True, notify_connector_ids=list(task.notify_connector_ids or []),
                task_id=task.id,
            )
        except Exception as exc:  # noqa: BLE001
            return ExecResult(status="failed", error=str(exc)[:1000])
        verdict = digest.get("verdict", "nothing_notable")
        notified = "notified" if digest.get("notified") else "no notification"
        summary = f"[{verdict}] {digest.get('headline', '')} ({notified})"
        return ExecResult(
            status="succeeded",
            summary=summary[:1000],
            result_ref={"kind": "insight_run", "id": digest.get("id", ""), "pack_id": pack["id"]},
        )


_REGISTRY: dict[str, Target] = {
    "agent": AgentTarget(),
    "workbook": WorkbookTarget(),
    "playbook": PlaybookTarget(),
    "insight_pack": InsightPackTarget(),
}


def get_target(target_type: str) -> Target:
    return _REGISTRY.get(target_type, _REGISTRY["agent"])


def validate_config(target_type: str, cfg: dict[str, Any]) -> str | None:
    if target_type not in _REGISTRY:
        return f"Unknown schedule type '{target_type}'."
    return _REGISTRY[target_type].validate(cfg or {})


def target_label(target_type: str, cfg: dict[str, Any]) -> str:
    try:
        return _REGISTRY.get(target_type, _REGISTRY["agent"]).label(cfg or {})
    except Exception:  # noqa: BLE001
        return TARGET_META.get(target_type, {}).get("label", target_type)
