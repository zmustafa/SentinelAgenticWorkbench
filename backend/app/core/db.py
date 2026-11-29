"""Async SQLAlchemy engine and session management."""
from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.core.config import get_settings

settings = get_settings()

_db_url = settings.resolved_database_url
_is_sqlite = _db_url.startswith("sqlite")
# For SQLite, give writers a generous busy timeout so concurrent background workers
# (e.g. batched assessment runs) wait for the single-writer lock instead of erroring
# with "database is locked".
_connect_args = {"timeout": 30} if _is_sqlite else {}

# `pool_pre_ping` issues a `SELECT 1` on every connection checkout to detect a connection the
# server has dropped underneath us — a real hazard for a NETWORK database behind a firewall or
# an idle timeout, and meaningless for a local SQLite file, which cannot go stale.
#
# It is not free, and its cost is worst exactly when it hurts most. Measured here: a database
# round trip costs ~0 ms idle and **210 ms while one CPU-bound worker thread holds the GIL**, so
# on SQLite the pre-ping doubles the round trips of every authenticated request precisely while
# a heavy IAM analysis is running. Kept for Postgres, where it earns its cost.
#
# The pool is sized EXPLICITLY. Left at SQLAlchemy's defaults it was 5 + 10 overflow with a 30
# second wait, which produced both failure modes at once on a small deployment: four background
# workers exhausted the fifteen slots, every request then queued for thirty seconds before
# failing, and four replicas together asked the server for sixty connections. SQLite ignores
# pool sizing (it uses a different pool class), so these only apply to a real server.
def pool_kwargs(is_sqlite: bool) -> dict[str, object]:
    """Engine pool arguments for this backend. A pure function so it is testable without
    building an engine or reloading this module."""
    if is_sqlite:
        return {}
    return {
        "pool_size": settings.db_pool_size,
        "max_overflow": settings.db_max_overflow,
        "pool_timeout": settings.db_pool_timeout,
        "pool_recycle": settings.db_pool_recycle_s,
    }


engine = create_async_engine(
    _db_url, echo=False, pool_pre_ping=not _is_sqlite, connect_args=_connect_args,
    **pool_kwargs(_is_sqlite),
)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

#: Admission control for background loops. Created lazily because a semaphore binds to the
#: running loop, and this module is imported long before one exists.
_background_gate: asyncio.Semaphore | None = None


def background_slots() -> asyncio.Semaphore:
    global _background_gate
    if _background_gate is None:
        _background_gate = asyncio.Semaphore(max(1, settings.db_background_slots))
    return _background_gate


@asynccontextmanager
async def background_session() -> AsyncGenerator[AsyncSession, None]:
    """A database session for a background loop, behind an admission gate.

    The gate is the point: background work and HTTP requests share one pool, and the workers
    are in a loop while a person is not. Without a cap the loops win every race and the login
    page is what fails."""
    async with background_slots():
        async with SessionLocal() as session:
            yield session


def reset_background_gate() -> None:
    """Drop the semaphore so the next caller rebinds it. For tests and for a fresh loop."""
    global _background_gate
    _background_gate = None

if _is_sqlite:
    @event.listens_for(engine.sync_engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):  # noqa: ANN001
        """Enable WAL + 32 MB page cache + busy timeout so concurrent readers/writers stay fast."""
        cur = dbapi_conn.cursor()
        try:
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA cache_size=-32000")
            cur.execute("PRAGMA temp_store=MEMORY")
        finally:
            cur.close()



class Base(DeclarativeBase):
    pass


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with SessionLocal() as session:
        yield session


#: Arbitrary but STABLE key for the schema advisory lock. Every replica must pick the same
#: number or the lock serialises nothing.
_SCHEMA_LOCK_KEY = 6_419_882_301_774_921


async def ensure_schema() -> None:
    """Create missing tables and indexes idempotently from canonical SQLAlchemy metadata.

    Works on both SQLite (local dev) and PostgreSQL (deployed). On PostgreSQL the DDL runs
    under an advisory transaction lock so concurrent Container App replicas never race on
    startup ``create_all`` locks.
    """
    import app.models  # noqa: F401 - registers every table & index on Base.metadata

    async with engine.begin() as conn:
        if not _is_sqlite:
            await conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _SCHEMA_LOCK_KEY})
        await conn.run_sync(Base.metadata.create_all)

        if _is_sqlite:
            try:
                await conn.exec_driver_sql(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS folder_workspace_fts USING fts5("
                    "workspace_id UNINDEXED, file_id UNINDEXED, path, "
                    "start_line UNINDEXED, end_line UNINDEXED, content, tokenize='unicode61')"
                )
            except Exception:  # noqa: BLE001 - fallback to line-indexed regex/keyword scan if FTS5 disabled
                pass
