"""Pytest bootstrap: make the `app` package importable when tests run from any CWD."""
import asyncio
import atexit
import glob as _glob
import os
import sys

import pytest

# backend/ (the dir that contains the `app` package) — one level up from tests/.
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

# Isolate pytest from the live production `.data/saw.db` by default, and give each
# pytest-xdist worker (`gw0`, `gw1`, ...) its own SQLite file so parallel `-n` runs
# never contend on single-writer SQLite locks.
_XDIST_WORKER = os.environ.get("PYTEST_XDIST_WORKER", "").strip()
_AUTO_CLEANUP_DB_PATHS: list[str] = []


def _configure_isolated_test_db() -> None:
    raw_url = os.environ.get("DATABASE_URL", "").strip()
    data_dir = os.path.join(_BACKEND_DIR, ".data")
    os.makedirs(data_dir, exist_ok=True)
    if not raw_url:
        suffix = f"{_XDIST_WORKER}_{os.getpid()}" if _XDIST_WORKER else f"local_{os.getpid()}"
        db_file = os.path.join(data_dir, f"pytest_isolated_{suffix}.db").replace("\\", "/")
        os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_file}"
        _AUTO_CLEANUP_DB_PATHS.append(db_file)
    elif _XDIST_WORKER and raw_url.startswith("sqlite") and ":memory:" not in raw_url and _XDIST_WORKER not in raw_url:
        base, ext = os.path.splitext(raw_url)
        ext = ext or ".db"
        worker_url = f"{base}_{_XDIST_WORKER}{ext}"
        os.environ["DATABASE_URL"] = worker_url
        raw_path = worker_url.split("///", 1)[-1]
        if raw_path:
            _AUTO_CLEANUP_DB_PATHS.append(os.path.abspath(raw_path))


_configure_isolated_test_db()


def _cleanup_isolated_db_files() -> None:
    for db_path in _AUTO_CLEANUP_DB_PATHS:
        for candidate in _glob.glob(f"{db_path}*"):
            try:
                os.remove(candidate)
            except OSError:
                pass


atexit.register(_cleanup_isolated_db_files)

# ---------------------------------------------------------------- fast vs. full test runs
# The default `pytest` run (see pyproject ``addopts = -m 'not slow'``) executes a fast core
# suite — the unit logic that guards day-to-day development. The heavier / lower-frequency
# suites below (PDF rendering, broad estate/coverage/RBAC/assessment matrices, integration
# bridges) are auto-tagged ``slow`` here and excluded by default, so the inner-loop test run
# builds and finishes quickly. Run EVERYTHING with ``pytest -m ""`` (CI), or just the heavy
# suites with ``pytest -m slow``. This keeps full coverage available while making the common
# case fast — no tests were deleted.
_SLOW_TEST_FILES: set[str] = {
    "test_arm_rest_bridge.py",
    "test_tool_protocol.py",
    "test_backup_restore.py",
}


# ------------------------------------------------------- tests that need a live Azure env
# These assert behavior that can only be exercised against a real Azure connection: they
# shell out to `az` or resolve a configured connection, and fail with "Please run 'az login'"
# or "No Azure connection is configured for this scope" when neither exists.
#
# They pass on a developer machine (which has an az session and .data/azure_connections.json,
# both gitignored) and cannot pass in CI. Skipping on the ACTUAL condition rather than tagging
# the whole file `slow` keeps them in the fast local loop, where they still catch regressions,
# while giving CI an honest skip instead of a failure.
_AZURE_REQUIRED_TESTS: set[str] = {
    "test_rule_apply_blocks_stale_state",
    "test_update_change_blocks_stale_azure_state",
    "test_bulk_simulator_resolves_visible_cross_subscription_group",
    "test_submit_and_plan_decision_create_only_approval_ledger_rows",
    "test_plan_decision_rejects_child_from_different_connection",
    "test_selected_gap_plan_is_server_built_approval_gated_and_status_is_ledger_aware",
}


def _azure_env_available() -> bool:
    """True when at least one Azure connection is configured for these tests to use."""
    try:
        from app.core.azure_connections import list_connections

        return bool(list_connections())
    except Exception:  # noqa: BLE001 - absence is the answer we want
        return False


@pytest.fixture(scope="session", autouse=True)
def _ensure_test_schema():
    """Create the database schema once before any test runs.

    Some tests write through a background job rather than an HTTP request, so they never
    start the app lifespan and never trigger ``ensure_schema()``. On a developer machine
    that goes unnoticed because .data/app.db already exists from earlier runs; on a fresh
    clone (or CI) those tests fail with "no such table: audit_log".

    Uses a SYNCHRONOUS engine on purpose. Creating the schema through the app's async
    engine binds it to whichever loop happens to be active at session setup, which is the
    "bound to a different event loop" failure this suite has hit before. ``create_all`` is
    idempotent, so this is a no-op when the tables already exist.
    """
    from sqlalchemy import create_engine

    from app.core.config import Settings
    from app.core.db import Base

    import app.models  # noqa: F401 - registers every table on Base.metadata

    url = Settings().database_url
    # Only SQLite is set up here; a Postgres-backed run is expected to be migrated already.
    if url.startswith("sqlite"):
        sync_url = url.replace("+aiosqlite", "")
        path = sync_url.split("///", 1)[-1]
        if path and path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        engine = create_engine(sync_url, connect_args={"timeout": 30})
        try:
            with engine.connect() as conn:
                conn.exec_driver_sql("PRAGMA journal_mode=WAL")
                conn.exec_driver_sql("PRAGMA busy_timeout=30000")
            try:
                Base.metadata.create_all(engine)
            except Exception as exc:  # noqa: BLE001 - xdist workers racing on a brand-new SQLite file
                if "already exists" not in str(exc).lower():
                    raise
        finally:
            engine.dispose()
    yield


@pytest.fixture
async def durable_job_registry_factory(tmp_path):
    """Create JobRegistry instances on a per-test WAL database.

    Durable registry tests must not share the application's SQLite file across xdist workers;
    unlike the former in-memory implementation, progress and leases are real writes.
    """
    from sqlalchemy import event
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.core.db import Base
    from app.core.genjob import JobRegistry

    engine = create_async_engine(
        f"sqlite+aiosqlite:///{tmp_path / 'route-durable-jobs.db'}",
        connect_args={"timeout": 30},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _connection_record):  # noqa: ANN001
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    registries = []

    def create(name: str) -> JobRegistry:
        registry = JobRegistry(name, session_factory=sessions, poll_seconds=0.01)
        registries.append(registry)
        return registry

    yield create
    tasks = [task for registry in registries for task in registry._tasks.values()]  # noqa: SLF001
    for task in tasks:
        if not task.done():
            task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    await engine.dispose()


@pytest.fixture
async def durable_job_sessions(tmp_path):
    """Per-test WAL database for feature adapters backed by DurableJobExecutor."""
    from sqlalchemy import event
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.core.db import Base

    engine = create_async_engine(
        f"sqlite+aiosqlite:///{tmp_path / 'feature-durable-jobs.db'}",
        connect_args={"timeout": 30},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _connection_record):  # noqa: ANN001
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    yield sessions
    from app.core.durable_jobs import shutdown_executors

    await shutdown_executors()
    await engine.dispose()


@pytest.fixture(autouse=True)
def _isolate_membership_index():
    """The reverse-membership memo is keyed on (tenant, snapshot stamp), and fixtures across
    the suite share tenant "t" with no stamp. Without this, whichever test ran first decides
    what every later one sees."""
    from app.entra import investigate_members

    investigate_members.reset_membership_index()
    yield
    investigate_members.reset_membership_index()


@pytest.fixture(autouse=True)
def _isolate_workspace_registries(tmp_path_factory, monkeypatch):
    """Isolate sentinel_workspaces.json, ti_providers.json, and llm_config.json from developer .data/ state."""
    from app.core import llm_config as llm_cfg
    from app.workspaces import registry as ws_reg
    from app.workspaces import ti_registry as ti_reg

    reg_dir = tmp_path_factory.mktemp("saw_ws_reg")
    monkeypatch.setattr(ws_reg, "_PATH", reg_dir / "sentinel_workspaces.json")
    monkeypatch.setattr(ti_reg, "_PATH", reg_dir / "ti_providers.json")
    monkeypatch.setattr(llm_cfg, "_CONFIG_PATH", reg_dir / "llm_config.json")


@pytest.fixture(autouse=True)
def _no_azure_cli(monkeypatch):
    """Never let a unit test shell out to the Azure CLI.

    `credentials._cli_token` is the last resort of the default credential chain, and it runs
    `az account get-access-token` with a 40-second timeout. A test that forgets to stub its
    token path does not fail — it *waits*, and on a host where process start is slow that is
    40 seconds per occurrence. Measured on this suite: the ten slowest tests were every one of
    them a multiple of that timeout, together ~650 seconds.

    Tests that need a working token stub `get_arm_token` (or the connection) themselves.
    """
    from app.azure import credentials

    async def _blocked(*_args, **_kwargs):
        return None, "Azure CLI is unavailable to tests; stub the token instead."

    monkeypatch.setattr(credentials, "_cli_token", _blocked)


def pytest_collection_modifyitems(config, items):  # noqa: ARG001
    """Auto-tag the heavy suites as ``slow`` so the default ``-m 'not slow'`` run is fast,
    and skip the Azure-dependent tests when no connection is configured."""
    slow = pytest.mark.slow
    azure_ok = _azure_env_available()
    needs_azure = pytest.mark.skip(
        reason="needs a configured Azure connection (az session + .data/azure_connections.json)"
    )
    for item in items:
        if os.path.basename(str(item.fspath)) in _SLOW_TEST_FILES:
            item.add_marker(slow)
        if not azure_ok and item.name.split("[")[0] in _AZURE_REQUIRED_TESTS:
            item.add_marker(needs_azure)
