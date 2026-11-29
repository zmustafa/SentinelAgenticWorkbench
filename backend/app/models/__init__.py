"""SQLAlchemy ORM models.

Mirrors the data model in docs/TECHNICAL_SPEC.md §5. Strict tenant scoping is
enforced at the query layer (every read filters by tenant_id).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    JSON,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Chat(Base):
    __tablename__ = "chats"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    user_id: Mapped[str] = mapped_column(String(128), index=True)
    title: Mapped[str] = mapped_column(String(256), default="New Chat")
    system_prompt: Mapped[str | None] = mapped_column(Text, nullable=True)
    # AI provider + model this chat uses (persisted so each chat keeps its own model).
    provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Azure connection (tenant) this chat is bound to (persisted so it sticks).
    connection_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # Reasoning effort for this chat: "normal" (standard turn) or "deep" (structured
    # multi-phase deep investigation). Persisted so it stays on for subsequent messages.
    thinking_level: Mapped[str] = mapped_column(String(16), default="normal")
    # Optional custom agent (persona + tools + model) applied to this chat's turns.
    # When set, the chat runs as that agent; when None it's the default assistant.
    agent_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # Sentinel Workspace scope for this hunt session.
    workspace_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    incident_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    case_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    folder_workspace_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    workload_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    archived: Mapped[bool] = mapped_column(default=False)
    pinned: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    messages: Mapped[list["Message"]] = relationship(
        back_populates="chat", cascade="all, delete-orphan", order_by="Message.created_at"
    )


class RecentItem(Base):
    """A user's bounded, cross-device navigation history.

    This is deliberately separate from ``AuditLog``: viewing a page is personalization,
    not a security event.  The API accepts only typed, allowlisted internal routes and
    re-applies the current permission set on every read, so a role downgrade cannot turn
    an old recent entry into an authorization bypass.
    """

    __tablename__ = "recent_items"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    user_id: Mapped[str] = mapped_column(String(128), index=True)
    kind: Mapped[str] = mapped_column(String(48))
    item_key: Mapped[str] = mapped_column(String(256))
    title: Mapped[str] = mapped_column(String(256))
    subtitle: Mapped[str] = mapped_column(String(256), default="")
    route: Mapped[str] = mapped_column(String(1024))
    connection_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    workspace_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    workload_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    pinned: Mapped[bool] = mapped_column(Boolean, default=False)
    visit_count: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_visited_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "user_id", "kind", "item_key",
            name="uq_recent_item_user_kind_key",
        ),
        Index(
            "ix_recent_items_user_visited",
            "tenant_id", "user_id", "last_visited_at",
        ),
    )


class Message(Base):
    __tablename__ = "messages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    chat_id: Mapped[str] = mapped_column(ForeignKey("chats.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(32))  # user | assistant | system | tool
    content: Mapped[str] = mapped_column(Text, default="")
    token_count: Mapped[int] = mapped_column(Integer, default=0)
    # Activity timeline (reasoning + tool calls) captured for assistant messages so
    # it survives navigation/reload. List of step dicts; null for user messages.
    activity_json: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Base64 data-URL images attached to a user message (vision input). Persisted so
    # they survive reload/navigation and are re-sent to the model on later turns.
    images_json: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Provider/model that produced an assistant message (for attribution in the UI).
    provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Wall-clock processing time for an assistant turn, in milliseconds.
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Structured deep-investigation result (phases + hypothesis tree + conclusion),
    # persisted for assistant messages produced in "deep" mode so the investigation
    # panel survives reload. Null for normal turns.
    investigation_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Persisted follow-up investigation leads generated for this assistant turn:
    # list of {id, text, status: "open"|"asked"|"dismissed", child_chat_id?, asked_message_id?}.
    suggestions_json: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Folder Workspace @file mentions (on user messages) or created/edited file artifacts (on assistant messages).
    workspace_refs_json: Mapped[list | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    chat: Mapped["Chat"] = relationship(back_populates="messages")

    __table_args__ = (
        Index("ix_messages_chat_created", "chat_id", "created_at"),
    )


class ToolCall(Base):
    __tablename__ = "tool_calls"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    message_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    chat_id: Mapped[str] = mapped_column(String(36), index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    tool_name: Mapped[str] = mapped_column(String(256))
    arguments_json: Mapped[dict] = mapped_column(JSON, default=dict)
    result_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    subscription_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    kind: Mapped[str] = mapped_column(String(16), default="read")  # read | write
    status: Mapped[str] = mapped_column(String(32), default="pending")
    # pending | running | succeeded | failed | awaiting_approval | rejected
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_tool_calls_tenant_created", "tenant_id", "created_at"),
        Index(
            "ix_tool_calls_tenant_status_created",
            "tenant_id", "status", "created_at",
        ),
    )


class DurableJobSlot(Base):
    """The single coordination row for one tenant/feature/key job scope.

    The slot makes lease acquisition atomic on both PostgreSQL and SQLite. ``current_job_id``
    points at the latest attempt while the lease fields fence the replica allowed to execute it.
    """

    __tablename__ = "durable_job_slots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128))
    feature: Mapped[str] = mapped_column(String(64))
    job_key: Mapped[str] = mapped_column(String(512))
    current_job_id: Mapped[str | None] = mapped_column(
        ForeignKey("durable_jobs.id", ondelete="SET NULL"), nullable=True
    )
    lease_owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_token: Mapped[str | None] = mapped_column(String(36), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "feature", "job_key", name="uq_durable_job_slot_scope"
        ),
        Index("ix_durable_job_slots_lease", "lease_expires_at"),
    )


class DurableJob(Base):
    """Durable metadata for one generic job or chat turn execution."""

    __tablename__ = "durable_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128))
    feature: Mapped[str] = mapped_column(String(64))
    job_key: Mapped[str] = mapped_column(String(512))
    status: Mapped[str] = mapped_column(String(16), default="running")
    owner_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_token: Mapped[str | None] = mapped_column(String(36), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    lease_heartbeat_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    attempt: Mapped[int] = mapped_column(Integer, default=1)
    next_event_seq: Mapped[int] = mapped_column(Integer, default=0)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)
    result_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index(
            "ix_durable_jobs_scope_started",
            "tenant_id", "feature", "job_key", "started_at",
        ),
        Index("ix_durable_jobs_active", "tenant_id", "feature", "status"),
        Index("ix_durable_jobs_cleanup", "status", "expires_at"),
    )


class DurableJobEvent(Base):
    """One ordered, replayable progress or SSE event for a durable job."""

    __tablename__ = "durable_job_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    job_id: Mapped[str] = mapped_column(
        ForeignKey("durable_jobs.id", ondelete="CASCADE"), index=True
    )
    seq: Mapped[int] = mapped_column(Integer)
    event_type: Mapped[str] = mapped_column(String(64))
    data_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        UniqueConstraint("job_id", "seq", name="uq_durable_job_event_seq"),
        Index("ix_durable_job_events_job_seq", "job_id", "seq"),
    )


class Approval(Base):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tool_call_id: Mapped[str] = mapped_column(String(36), index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    requested_by: Mapped[str] = mapped_column(String(128))
    approver_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decision: Mapped[str] = mapped_column(String(16), default="pending")  # pending|approved|rejected
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index(
            "ix_approvals_tenant_decision_created",
            "tenant_id", "decision", "created_at",
        ),
    )


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    actor_id: Mapped[str] = mapped_column(String(128), index=True)
    action: Mapped[str] = mapped_column(String(128))
    target: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # AI provider + model active when the action occurred (for accountability).
    provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_audit_tenant_created", "tenant_id", "created_at"),
    )


class IpBlockEvent(Base):
    """Aggregated record of requests refused (or that would be refused) by the IP allowlist.

    Deliberately NOT the audit log. A single internet scanner produces tens of thousands of
    hits, which would bury genuine operator actions and make the audit view useless; this table
    also needs its own retention and its own pagination for the "Recent blocks" panel.

    One row per source IP per flush window, not one row per request, for the same reason.

    ``mode`` distinguishes a real block from a monitor-mode *would-be* block. Those two are
    opposite facts about the system and must never be conflated — a monitor-mode entry means
    "this WOULD have been refused if you were enforcing", and reading it as a block would make
    the whole point of monitor mode misleading.
    """

    __tablename__ = "ip_block_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    # "enforce" = actually refused. "monitor" = would have been refused.
    mode: Mapped[str] = mapped_column(String(16), default="enforce", index=True)
    hits: Mapped[int] = mapped_column(Integer, default=1)
    last_path: Mapped[str] = mapped_column(String(512), default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class SoarAction(Base):
    """Approval-gated SOAR / Sentinel / Entra / Network response action with encrypted rollback state."""

    __tablename__ = "soar_actions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    workspace_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    case_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    incident_arm_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    tool_call_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action_type: Mapped[str] = mapped_column(String(48), index=True)
    target_type: Mapped[str] = mapped_column(String(48), default="incident")
    target_id: Mapped[str] = mapped_column(String(1024), index=True)
    operation: Mapped[str] = mapped_column(String(24), default="update")
    status: Mapped[str] = mapped_column(String(24), default="proposed", index=True)
    risk: Mapped[str] = mapped_column(String(16), default="medium")
    summary_json: Mapped[dict] = mapped_column(JSON, default=dict)
    blast_radius_json: Mapped[dict] = mapped_column(JSON, default=dict)
    desired_encrypted: Mapped[str] = mapped_column(Text, default="")
    before_encrypted: Mapped[str] = mapped_column(Text, default="")
    after_encrypted: Mapped[str] = mapped_column(Text, default="")
    expected_state_hash: Mapped[str] = mapped_column(String(64), default="")
    requires_dual_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    requested_by: Mapped[str] = mapped_column(String(128))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    decided_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    second_approver: Mapped[str | None] = mapped_column(String(128), nullable=True)
    second_approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    applied_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rolled_back_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    rolled_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    rollback_of: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    evidence_id: Mapped[str | None] = mapped_column(String(36), nullable=True)

    __table_args__ = (
        Index("ix_soar_actions_tenant_requested", "tenant_id", "requested_at"),
        Index("ix_soar_actions_tenant_status", "tenant_id", "status"),
        Index("ix_soar_actions_tenant_status_req", "tenant_id", "status", "requested_at"),
    )


class Usage(Base):
    __tablename__ = "usage"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    user_id: Mapped[str] = mapped_column(String(128), index=True)
    chat_id: Mapped[str] = mapped_column(String(36), index=True)
    provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model: Mapped[str] = mapped_column(String(128))
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_usage_tenant_created", "tenant_id", "created_at"),
        Index(
            "ix_usage_tenant_provider_model",
            "tenant_id", "provider", "model",
        ),
        Index(
            "ix_usage_tenant_model_created",
            "tenant_id", "model", "created_at",
        ),
    )


class ScheduledTask(Base):
    """A recurring automation: trigger → custom agent → tools → notify.

    The schedule is either a simple recurrence (daily/weekly + time) or a custom cron
    expression. Each run creates a chat thread and a TaskRun row (history preserved
    across edits)."""

    __tablename__ = "scheduled_tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    name: Mapped[str] = mapped_column(String(256))
    instructions: Mapped[str] = mapped_column(Text, default="")
    agent_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    connection_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # What this schedule invokes. Default 'agent' so existing rows keep their behavior.
    target_type: Mapped[str] = mapped_column(String(16), default="agent")  # agent|assessment|workbook|playbook
    target_config: Mapped[dict] = mapped_column(JSON, default=dict)  # type-specific payload
    # Scheduling.
    schedule_kind: Mapped[str] = mapped_column(String(16), default="daily")  # daily|weekly|cron
    cron_expr: Mapped[str | None] = mapped_column(String(128), nullable=True)
    time_of_day: Mapped[str | None] = mapped_column(String(8), nullable=True)  # "08:00"
    weekday: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 0=Mon..6=Sun
    timezone: Mapped[str] = mapped_column(String(64), default="UTC")
    start_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    max_runs: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Behavior.
    run_mode: Mapped[str] = mapped_column(String(16), default="review")  # review|autonomous
    message_grouping: Mapped[str] = mapped_column(String(16), default="new_thread")  # new_thread|same_thread
    thread_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # Connector ids to deliver the run result to after each run (notification targets).
    notify_connector_ids: Mapped[list] = mapped_column(JSON, default=list)
    # Lifecycle.
    status: Mapped[str] = mapped_column(String(16), default="on")  # on|off|ended|failed|deleted
    completed_runs: Mapped[int] = mapped_column(Integer, default=0)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_token: Mapped[str | None] = mapped_column(String(36), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_occurrence_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_scheduled_tasks_due_claim", "status", "next_run_at", "lease_expires_at"),
        Index("ix_scheduled_tasks_occurrence_claim", "status", "lease_occurrence_at", "lease_expires_at"),
    )


class TaskRun(Base):
    """One execution of a scheduled task (history; never overwritten on edit)."""

    __tablename__ = "task_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(String(36), index=True)
    task_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    thread_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    target_type: Mapped[str] = mapped_column(String(16), default="agent")  # agent|assessment|workbook|playbook
    # Deep-link to the produced artifact: {kind, id} (assessment run, workbook run, etc.)
    result_ref: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    trigger: Mapped[str] = mapped_column(String(16), default="schedule")  # schedule|manual
    status: Mapped[str] = mapped_column(String(16), default="queued")
    # queued|running|succeeded|failed|skipped
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    __table_args__ = (
        Index("ix_taskruns_task_started", "task_id", "started_at"),
        Index("ix_taskruns_tenant_started", "tenant_id", "started_at"),
    )


class WorkBatch(Base):
    """Generic durable control plane for non-profiler fleet/background work.

    Feature-specific results stay in their native stores. These rows own admission, progress,
    retry, cancellation and restart recovery so a browser or process restart cannot lose the
    unstarted tail of a multi-item operation.
    """

    __tablename__ = "work_batches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    feature: Mapped[str] = mapped_column(String(48), index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    config_json: Mapped[dict] = mapped_column(JSON, default=dict)
    total: Mapped[int] = mapped_column(Integer, default=0)
    completed: Mapped[int] = mapped_column(Integer, default=0)
    succeeded: Mapped[int] = mapped_column(Integer, default=0)
    partial: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    cancelled: Mapped[int] = mapped_column(Integer, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    triggered_by: Mapped[str] = mapped_column(String(128), default="")
    trigger: Mapped[str] = mapped_column(String(24), default="manual")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("tenant_id", "feature", "idempotency_key", name="uq_work_batch_tenant_feature_idempotency"),
        Index("ix_work_batch_tenant_feature_created", "tenant_id", "feature", "created_at"),
        Index("ix_work_batch_status_created", "status", "created_at"),
    )


class WorkBatchItem(Base):
    """One durable unit of work within a :class:`WorkBatch`."""

    __tablename__ = "work_batch_items"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    batch_id: Mapped[str] = mapped_column(ForeignKey("work_batches.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    item_key: Mapped[str] = mapped_column(String(256))
    workload_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    workload_name: Mapped[str] = mapped_column(String(256), default="")
    connection_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    attempt: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    progress_current: Mapped[int] = mapped_column(Integer, default=0)
    progress_total: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str] = mapped_column(Text, default="")
    result_ref: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    result_json: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    retryable: Mapped[bool] = mapped_column(Boolean, default=False)
    available_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_token: Mapped[str | None] = mapped_column(String(36), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    __table_args__ = (
        UniqueConstraint("batch_id", "item_key", name="uq_work_batch_item_key"),
        Index("ix_work_batch_items_batch_status", "batch_id", "status"),
        Index("ix_work_batch_items_status_started", "status", "started_at"),
        Index("ix_work_batch_items_status_available", "status", "available_at"),
        Index("ix_work_batch_items_lane", "tenant_id", "connection_id", "status"),
        Index("ix_work_batch_items_claim", "status", "lease_expires_at", "available_at"),
    )


class DistributedRateLimit(Base):
    """Cross-replica sliding-window and hard-block state for an external principal quota."""

    __tablename__ = "distributed_rate_limits"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    starts_json: Mapped[list] = mapped_column(JSON, default=list)
    blocked_until_epoch: Mapped[float] = mapped_column(Float, default=0.0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class WorkbookRun(Base):
    """One execution of a workbook (az/KQL/PowerShell snippet) with AI'fied output.

    History is preserved (never overwritten) so runs can be charted and diffed over
    time. ``structured_json`` holds the AI-extracted schema; ``narrative`` the human
    summary; ``severity`` the AI classification used for dashboard tiles + events."""

    __tablename__ = "workbook_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    workbook_id: Mapped[str] = mapped_column(String(36), index=True)
    workbook_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    connection_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    runtime: Mapped[str] = mapped_column(String(16), default="az")  # az|kql|powershell
    command: Mapped[str | None] = mapped_column(Text, nullable=True)  # rendered command
    params_json: Mapped[dict] = mapped_column(JSON, default=dict)
    trigger: Mapped[str] = mapped_column(String(16), default="manual")  # manual|schedule|playbook|tile
    status: Mapped[str] = mapped_column(String(16), default="running")  # running|succeeded|failed
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    output: Mapped[str | None] = mapped_column(Text, nullable=True)  # raw stdout (truncated)
    structured_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # AI extract
    narrative: Mapped[str | None] = mapped_column(Text, nullable=True)  # AI summary
    severity: Mapped[str] = mapped_column(String(16), default="info")  # info|warning|error|critical
    diff_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # change vs previous run
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    triggered_by: Mapped[str] = mapped_column(String(128), default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_workbookruns_wb_started", "workbook_id", "started_at"),
    )


class PlaybookRun(Base):
    """One execution of a playbook (a chained sequence of workbook steps).

    History is preserved so playbook runs can be reviewed over time. ``steps_json``
    holds the per-step outcomes (id, name, workbook run id, severity, status,
    narrative, or skip reason); ``severity`` is the worst step severity."""

    __tablename__ = "playbook_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    playbook_id: Mapped[str] = mapped_column(String(36), index=True)
    playbook_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    connection_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    trigger: Mapped[str] = mapped_column(String(16), default="manual")  # manual|schedule
    status: Mapped[str] = mapped_column(String(16), default="running")  # running|succeeded|failed
    severity: Mapped[str] = mapped_column(String(16), default="info")  # info|warning|error|critical
    steps_json: Mapped[list] = mapped_column(JSON, default=list)  # per-step outcomes
    step_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    triggered_by: Mapped[str] = mapped_column(String(128), default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_playbookruns_pb_started", "playbook_id", "started_at"),
    )


class Notification(Base):
    """A normalized event published to the notification engine (in-app + channels)."""

    __tablename__ = "notifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    type: Mapped[str] = mapped_column(String(64), index=True)  # e.g. task.failed, workbook.severity
    source: Mapped[str] = mapped_column(String(64), default="")  # workbook|task|investigation|...
    severity: Mapped[str] = mapped_column(String(16), default="info")
    title: Mapped[str] = mapped_column(String(512), default="")
    body: Mapped[str] = mapped_column(Text, default="")
    facts_json: Mapped[dict] = mapped_column(JSON, default=dict)
    links_json: Mapped[dict] = mapped_column(JSON, default=dict)
    fingerprint: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    read: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_notif_tenant_read", "tenant_id", "read"),
        Index("ix_notifications_tenant_created", "tenant_id", "created_at"),
    )


class NotificationDelivery(Base):
    """One channel delivery attempt for a notification (in-app or a connector)."""

    __tablename__ = "notification_deliveries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    notification_id: Mapped[str] = mapped_column(String(36), index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    channel: Mapped[str] = mapped_column(String(64), default="")  # "in_app" | connector id
    channel_label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|sent|failed
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index(
            "ix_notification_deliveries_tenant_channel_notification",
            "tenant_id", "channel", "notification_id",
        ),
    )


class NotificationRule(Base):
    """A global routing rule: match events by type/severity/source → deliver to channels."""

    __tablename__ = "notification_rules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    name: Mapped[str] = mapped_column(String(256), default="")
    enabled: Mapped[bool] = mapped_column(default=True)
    # Match criteria.
    event_types: Mapped[list] = mapped_column(JSON, default=list)  # [] = any
    sources: Mapped[list] = mapped_column(JSON, default=list)  # [] = any
    min_severity: Mapped[str] = mapped_column(String(16), default="warning")
    # Targets.
    in_app: Mapped[bool] = mapped_column(default=True)
    connector_ids: Mapped[list] = mapped_column(JSON, default=list)
    created_by: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Case(Base):
    """A durable investigation case file — the persistent spine of an incident."""

    __tablename__ = "cases"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    title: Mapped[str] = mapped_column(String(512), default="Untitled case")
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info")
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    confidence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Sentinel workspace & incident linkage.
    workspace_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    workspace_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    sentinel_incident_arm_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sentinel_incident_number: Mapped[int | None] = mapped_column(Integer, index=True, nullable=True)
    linked_sentinel_incidents_json: Mapped[list] = mapped_column(JSON, default=list)
    mitre_tactics_json: Mapped[list] = mapped_column(JSON, default=list)
    mitre_techniques_json: Mapped[list] = mapped_column(JSON, default=list)
    iocs_json: Mapped[list] = mapped_column(JSON, default=list)
    # Compatibility scope linkage.
    workload_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    workload_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    connection_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    architecture_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # The identity a case is ABOUT, when it is about one. Indexed because "every case
    # concerning this principal" is the question an investigator asks second, right after
    # opening the case — and carrying the subject only in the summary makes it unanswerable.
    principal_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    principal_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    principal_kind: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # Cross-feature attachments that stitch the estate operations loop together.
    finding_uids: Mapped[list] = mapped_column(JSON, default=list)  # assessment/identity finding keys
    change_event_ids: Mapped[list] = mapped_column(JSON, default=list)  # change-explorer ids
    investigation_chat_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    investigation_message_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    evidence_snapshot_ids: Mapped[list] = mapped_column(JSON, default=list)
    remediation_task_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    verification_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # post-fix recheck result
    # Ownership + lifecycle timestamps.
    assignee: Mapped[str | None] = mapped_column(String(256), nullable=True)
    opened_by: Mapped[str] = mapped_column(String(128), default="")
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index(
            "ix_cases_tenant_deleted_status_updated",
            "tenant_id", "deleted_at", "status", "updated_at",
        ),
    )


class CaseEvent(Base):
    """One append-only entry in a Case's timeline.

    Records status changes, attachments, notes and handoffs so the full history of an
    incident is reconstructable and auditable, independent of any chat thread."""

    __tablename__ = "case_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    case_id: Mapped[str] = mapped_column(String(36), index=True)
    # opened|status|note|attach|investigation|handoff|resolved|reopened|assigned
    kind: Mapped[str] = mapped_column(String(32), default="note")
    actor: Mapped[str] = mapped_column(String(256), default="")
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index(
            "ix_case_events_tenant_case_created",
            "tenant_id", "case_id", "created_at",
        ),
    )


class IncidentQuery(Base):
    """Saved KQL / SQL / CloudWatch / Splunk / Sigma query attached to an Incident Workspace."""

    __tablename__ = "incident_queries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    case_id: Mapped[str] = mapped_column(String(36), index=True)
    workspace_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    title: Mapped[str] = mapped_column(String(256), default="Saved Hunt Query")
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    language: Mapped[str] = mapped_column(String(32), default="kql")
    query_text: Mapped[str] = mapped_column(Text, default="")
    origin_chat_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    origin_message_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    origin_tool_call_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    evidence_snapshot_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), default="unverified")  # hit|negative_proof|context|unverified
    pinned: Mapped[bool] = mapped_column(Boolean, default=False)
    tags_json: Mapped[list] = mapped_column(JSON, default=list)
    tables_touched_json: Mapped[list] = mapped_column(JSON, default=list)
    last_row_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_bytes_scanned: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sample_rows_json: Mapped[list] = mapped_column(JSON, default=list)
    saved_by: Mapped[str] = mapped_column(String(256), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index(
            "ix_incident_queries_tw_case_created",
            "tenant_id", "case_id", "created_at",
        ),
    )


class IncidentFile(Base):
    """Forensic artifact, screenshot, CSV/XLSX cohort, or log uploaded to an Incident Workspace."""

    __tablename__ = "incident_files"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True)
    case_id: Mapped[str] = mapped_column(String(36), index=True)
    filename: Mapped[str] = mapped_column(String(256))
    content_type: Mapped[str] = mapped_column(String(128), default="application/octet-stream")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    storage_relpath: Mapped[str] = mapped_column(String(512))
    category: Mapped[str] = mapped_column(String(32), default="artifact")  # screenshot|log_export|ioc_list|pcap|malware_sample|report|artifact
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags_json: Mapped[list] = mapped_column(JSON, default=list)
    extracted_iocs_count: Mapped[int] = mapped_column(Integer, default=0)
    is_quarantined: Mapped[bool] = mapped_column(Boolean, default=False)
    origin_chat_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    uploaded_by: Mapped[str] = mapped_column(String(256), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index(
            "ix_incident_files_tw_case_created",
            "tenant_id", "case_id", "created_at",
        ),
    )


class WorkspaceTableSchema(Base):
    """Cached Log Analytics / Microsoft Sentinel table schema & column role classification."""

    __tablename__ = "workspace_table_schemas"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    workspace_id: Mapped[str] = mapped_column(String(64), index=True)
    table_name: Mapped[str] = mapped_column(String(256), index=True)
    plan: Mapped[str] = mapped_column(String(32), default="Analytics")
    retention_days: Mapped[int] = mapped_column(Integer, default=90)
    total_gb_14d: Mapped[float] = mapped_column(Float, default=0.0)
    last_ingested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_asim_parser: Mapped[bool] = mapped_column(Boolean, default=False)
    columns_json: Mapped[list] = mapped_column(JSON, default=list)
    sample_dynamic_keys_json: Mapped[dict] = mapped_column(JSON, default=dict)
    indexed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        UniqueConstraint("workspace_id", "table_name", name="uq_ws_table_schema"),
    )


class TiCache(Base):
    """TTL cache for external and Sentinel Threat Intelligence enrichment."""

    __tablename__ = "ti_cache"

    cache_key: Mapped[str] = mapped_column(String(128), primary_key=True)
    indicator: Mapped[str] = mapped_column(String(512), index=True)
    indicator_type: Mapped[str] = mapped_column(String(32))
    provider_type: Mapped[str] = mapped_column(String(32), index=True)
    verdict: Mapped[str] = mapped_column(String(32), default="unknown")
    confidence_score: Mapped[int] = mapped_column(Integer, default=0)
    payload_json: Mapped[dict] = mapped_column(JSON, default=dict)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class SentinelIncidentCache(Base):
    """Deduplicated local view of Microsoft Sentinel incidents across workspaces."""

    __tablename__ = "sentinel_incidents_cache"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    workspace_id: Mapped[str] = mapped_column(String(64), index=True)
    workspace_name: Mapped[str] = mapped_column(String(256), default="")
    incident_number: Mapped[int] = mapped_column(Integer, index=True)
    incident_arm_id: Mapped[str] = mapped_column(String(512), default="")
    etag: Mapped[str] = mapped_column(String(128), default="")
    title: Mapped[str] = mapped_column(String(512), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(24), default="Medium", index=True)
    status: Mapped[str] = mapped_column(String(24), default="New", index=True)
    classification: Mapped[str | None] = mapped_column(String(64), nullable=True)
    owner_upn: Mapped[str | None] = mapped_column(String(256), nullable=True)
    alert_count: Mapped[int] = mapped_column(Integer, default=1)
    entities_json: Mapped[list] = mapped_column(JSON, default=list)
    alerts_json: Mapped[list] = mapped_column(JSON, default=list)
    mitre_tactics_json: Mapped[list] = mapped_column(JSON, default=list)
    mitre_techniques_json: Mapped[list] = mapped_column(JSON, default=list)
    watchlist_tags_json: Mapped[list] = mapped_column(JSON, default=list)
    metadata_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ai_triage_score: Mapped[int] = mapped_column(Integer, default=50)
    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_time_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_modified_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        UniqueConstraint("workspace_id", "incident_number", name="uq_ws_incident_number"),
        Index("ix_sentinel_inc_ws_num", "workspace_id", "incident_number"),
        Index("ix_sentinel_inc_tw_status_num", "tenant_id", "workspace_id", "status", "incident_number"),
    )


class WarRoomRun(Base):
    """Durable multi-agent SOC War Room investigation run."""

    __tablename__ = "warroom_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    workspace_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    chat_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    case_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    incident_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    seed_prompt: Mapped[str] = mapped_column(Text, default="")
    seed_indicators_json: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(24), default="running", index=True)
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence_pct: Mapped[int | None] = mapped_column(Integer, nullable=True)
    severity_recommendation: Mapped[str | None] = mapped_column(String(24), nullable=True)
    executive_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    kill_chain_json: Mapped[list] = mapped_column(JSON, default=list)
    specialist_reports_json: Mapped[dict] = mapped_column(JSON, default=dict)
    skeptic_checks_json: Mapped[list] = mapped_column(JSON, default=list)
    confirmed_iocs_json: Mapped[list] = mapped_column(JSON, default=list)
    blast_radius_assets_json: Mapped[list] = mapped_column(JSON, default=list)
    missing_telemetry_json: Mapped[list] = mapped_column(JSON, default=list)
    proposed_soar_actions_json: Mapped[list] = mapped_column(JSON, default=list)
    attack_graph_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    triggered_by: Mapped[str] = mapped_column(String(128), default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_warroom_runs_tw_started", "tenant_id", "workspace_id", "started_at"),
    )


class AttackGraphRecord(Base):
    """Interactive entity & chronological kill-chain graph."""

    __tablename__ = "attack_graphs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    workspace_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    title: Mapped[str] = mapped_column(String(256), default="Investigation Attack Graph")
    warroom_run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    chat_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    case_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    nodes_json: Mapped[list] = mapped_column(JSON, default=list)
    edges_json: Mapped[list] = mapped_column(JSON, default=list)
    time_min_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    time_max_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_attack_graphs_tw_updated", "tenant_id", "workspace_id", "updated_at"),
    )


class MitreCoverageRun(Base):
    """Telemetry-grounded MITRE ATT&CK coverage snapshot for a workspace."""

    __tablename__ = "mitre_coverage_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    workspace_id: Mapped[str] = mapped_column(String(64), index=True)
    matrix_json: Mapped[list] = mapped_column(JSON, default=list)
    active_rules_count: Mapped[int] = mapped_column(Integer, default=0)
    populated_tables_count: Mapped[int] = mapped_column(Integer, default=0)
    broken_rules_count: Mapped[int] = mapped_column(Integer, default=0)
    untapped_count: Mapped[int] = mapped_column(Integer, default=0)
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_mitre_cov_tw_computed", "tenant_id", "workspace_id", "computed_at"),
    )


class RuleBacktestRun(Base):
    """Historical KQL simulation run from the AI Rule Studio."""

    __tablename__ = "rule_backtest_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    workspace_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_title: Mapped[str] = mapped_column(String(256), default="")
    kql_query: Mapped[str] = mapped_column(Text, default="")
    lookback_days: Mapped[int] = mapped_column(Integer, default=30)
    daily_buckets_json: Mapped[list] = mapped_column(JSON, default=list)
    total_simulated_hits: Mapped[int] = mapped_column(Integer, default=0)
    sample_entities_json: Mapped[list] = mapped_column(JSON, default=list)
    scanned_bytes: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_rule_backtest_tw_created", "tenant_id", "workspace_id", "created_at"),
    )


class FinOpsSnapshot(Base):
    """Sentinel & Log Analytics ingestion cost, Zombie Table, and DCR optimization snapshot."""

    __tablename__ = "finops_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    workspace_id: Mapped[str] = mapped_column(String(64), index=True)
    lookback_days: Mapped[int] = mapped_column(Integer, default=30)
    total_billable_gb: Mapped[float] = mapped_column(Float, default=0.0)
    avg_daily_gb: Mapped[float] = mapped_column(Float, default=0.0)
    estimated_monthly_usd: Mapped[float] = mapped_column(Float, default=0.0)
    current_tier_gb: Mapped[int] = mapped_column(Integer, default=0)
    recommended_tier_gb: Mapped[int] = mapped_column(Integer, default=0)
    potential_monthly_savings_usd: Mapped[float] = mapped_column(Float, default=0.0)
    table_breakdown_json: Mapped[list] = mapped_column(JSON, default=list)
    spikes_json: Mapped[list] = mapped_column(JSON, default=list)
    zombie_tables_json: Mapped[list] = mapped_column(JSON, default=list)
    dcr_recommendations_json: Mapped[list] = mapped_column(JSON, default=list)
    ai_summary_json: Mapped[dict | None] = mapped_column(JSON, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_finops_snap_tw_created", "tenant_id", "workspace_id", "created_at"),
    )


class ConnectorHealthRun(Base):
    """Connector EPS & Silent Log Source anomaly scan result."""

    __tablename__ = "connector_health_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    workspace_id: Mapped[str] = mapped_column(String(64), index=True)
    connectors_json: Mapped[list] = mapped_column(JSON, default=list)
    silent_sources_json: Mapped[list] = mapped_column(JSON, default=list)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_conn_health_tw_checked", "tenant_id", "workspace_id", "checked_at"),
    )


class RuleTuningProposal(Base):
    """False-positive Analytics Rule exclusion proposal with backtest precision metrics."""

    __tablename__ = "rule_tuning_proposals"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    workspace_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_arm_id: Mapped[str] = mapped_column(String(512), default="")
    rule_name: Mapped[str] = mapped_column(String(256), default="")
    fp_rate_pct: Mapped[float] = mapped_column(Float, default=0.0)
    analyzed_incidents_count: Mapped[int] = mapped_column(Integer, default=0)
    root_cause_summary: Mapped[str] = mapped_column(Text, default="")
    original_kql: Mapped[str] = mapped_column(Text, default="")
    proposed_kql: Mapped[str] = mapped_column(Text, default="")
    backtest_reduction_pct: Mapped[float] = mapped_column(Float, default=0.0)
    tp_retention_pct: Mapped[float] = mapped_column(Float, default=100.0)
    soar_action_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_rule_tuning_tw_fp_created", "tenant_id", "workspace_id", "fp_rate_pct", "created_at"),
    )


class FolderWorkspace(Base):
    """Persistent hierarchical Folder Workspace mountable by Hunt Chats."""

    __tablename__ = "folder_workspaces"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    owner_user_id: Mapped[str] = mapped_column(String(128), index=True)
    owner_email: Mapped[str] = mapped_column(String(256), default="")
    name: Mapped[str] = mapped_column(String(256))
    slug: Mapped[str] = mapped_column(String(128), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    icon: Mapped[str] = mapped_column(String(16), default="📁")
    color: Mapped[str] = mapped_column(String(32), default="indigo")
    visibility: Mapped[str] = mapped_column(String(24), default="tenant")  # tenant | private
    write_policy: Mapped[str] = mapped_column(String(32), default="auto_versioned")  # auto_versioned | confirm_overwrite | read_only
    linked_case_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    sentinel_workspace_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pinned: Mapped[bool] = mapped_column(Boolean, default=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    file_count: Mapped[int] = mapped_column(Integer, default=0)
    folder_count: Mapped[int] = mapped_column(Integer, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_folder_workspaces_tenant_updated", "tenant_id", "updated_at"),
    )


class FolderWorkspaceFile(Base):
    """Virtual file or directory node inside a FolderWorkspace, backed by content-addressed SHA-256 blobs."""

    __tablename__ = "folder_workspace_files"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("folder_workspaces.id", ondelete="CASCADE"), index=True
    )
    path: Mapped[str] = mapped_column(String(512))  # canonical POSIX relative path (no leading slash)
    parent_dir: Mapped[str] = mapped_column(String(512), default="", index=True)
    name: Mapped[str] = mapped_column(String(256))
    is_folder: Mapped[bool] = mapped_column(Boolean, default=False)
    mime_type: Mapped[str] = mapped_column(String(128), default="text/plain")
    extension: Mapped[str] = mapped_column(String(32), default="")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), default="")
    storage_blob_key: Mapped[str] = mapped_column(String(256), default="")
    parse_status: Mapped[str] = mapped_column(String(32), default="indexed")  # indexed | tabular | document | binary | quarantined | folder
    line_count: Mapped[int] = mapped_column(Integer, default=0)
    row_count: Mapped[int] = mapped_column(Integer, default=0)
    page_count: Mapped[int] = mapped_column(Integer, default=0)
    columns_json: Mapped[list] = mapped_column(JSON, default=list)
    extracted_iocs_json: Mapped[dict] = mapped_column(JSON, default=dict)
    summary_hint: Mapped[str] = mapped_column(String(512), default="")
    extracted_text: Mapped[str] = mapped_column(Text, default="")
    created_by_kind: Mapped[str] = mapped_column(String(32), default="user")  # user | assistant | kql_export | demo
    created_by_id: Mapped[str] = mapped_column(String(128), default="")
    source_chat_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    source_message_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    version_num: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        UniqueConstraint("workspace_id", "path", name="uq_folder_ws_file_path"),
        Index("ix_folder_ws_files_ws_parent", "workspace_id", "parent_dir", "is_folder", "name"),
    )


class FolderWorkspaceFileVersion(Base):
    """Immutable point-in-time revision snapshot for 1-click Diff & Restore."""

    __tablename__ = "folder_workspace_file_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("folder_workspaces.id", ondelete="CASCADE"), index=True
    )
    file_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("folder_workspace_files.id", ondelete="CASCADE"), index=True
    )
    version_num: Mapped[int] = mapped_column(Integer, default=1)
    path: Mapped[str] = mapped_column(String(512))
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), default="")
    storage_blob_key: Mapped[str] = mapped_column(String(256), default="")
    extracted_text_preview: Mapped[str] = mapped_column(Text, default="")
    actor_kind: Mapped[str] = mapped_column(String(32), default="user")
    actor_id: Mapped[str] = mapped_column(String(128), default="")
    change_summary: Mapped[str] = mapped_column(String(512), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        Index("ix_folder_ws_file_ver_file_num", "file_id", "version_num"),
    )


class AgentQuestion(Base):
    """Structured mid-turn clarification prompt (`ask_user`) & auditable analyst decision."""

    __tablename__ = "agent_questions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, default="default")
    chat_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("chats.id", ondelete="CASCADE"), index=True
    )
    assistant_message_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    tool_call_id: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(
        String(24), default="pending", index=True
    )  # pending | answered | skipped | cancelled | timed_out
    title: Mapped[str] = mapped_column(String(280), default="Clarification needed")
    context_summary: Mapped[str] = mapped_column(Text, default="")
    fields_json: Mapped[list] = mapped_column(JSON, default=list)
    answers_json: Mapped[dict] = mapped_column(JSON, default=dict)
    analyst_note: Mapped[str] = mapped_column(Text, default="")
    summary_receipt: Mapped[str] = mapped_column(String(512), default="")
    answered_by: Mapped[str] = mapped_column(String(128), default="")
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=300)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    answered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_agent_questions_chat_status_created", "tenant_id", "chat_id", "status", "created_at"),
    )


# Auth / access-control models (users, roles, groups, sessions, identity providers).
# Imported here so they register on Base.metadata for create_all / schema sync.
from app.models.auth import (  # noqa: E402,F401
    Group,
    IdentityProvider,
    Role,
    Session,
    User,
    UserGroup,
    UserRole,
)
