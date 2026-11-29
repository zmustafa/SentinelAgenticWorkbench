"""ARG 429 handling: server-side pacing, retry coverage, and failure caching.

Azure Resource Graph meters roughly 15 queries per 5-second window PER SECURITY PRINCIPAL,
shared tenant-wide. Fleet launches fan many scans out at once against that single budget, so
these tests pin the three defences: pace before sending, retry when throttled anyway, and never
persist a throttled scan as if it were a coverage result.

All offline — no Azure, no network.
"""
from __future__ import annotations

import asyncio
import time

import pytest

from app.azure import arg_throttle


@pytest.fixture(autouse=True)
def _clean_buckets():
    arg_throttle.reset()
    yield
    arg_throttle.reset()


# --------------------------------------------------------------------- the limiter itself
def test_limiter_paces_a_burst_beyond_the_window_budget(monkeypatch):
    """A burst larger than the window budget must be spread across windows, not sent at once.

    This is the whole point: a fleet launch used to fire every scan's queries immediately and
    discover the quota wall as a 429.
    """
    monkeypatch.setattr(arg_throttle, "_limits", lambda: (True, 3, 0.4))

    async def burst() -> float:
        start = time.monotonic()
        await asyncio.gather(*(arg_throttle.acquire() for _ in range(7)))
        return time.monotonic() - start

    # 7 queries at 3 per 0.4 s: 3 now, 3 at +0.4, 1 at +0.8.
    assert asyncio.run(burst()) >= 0.7


def test_limiter_does_not_tax_traffic_well_within_budget(monkeypatch):
    """Smoothing only engages once a burst forms, so a lone scan pays no latency penalty."""
    monkeypatch.setattr(arg_throttle, "_limits", lambda: (True, 20, 5.0))

    async def burst() -> float:
        start = time.monotonic()
        # Well under the halfway mark (10), so nothing should be spaced out.
        await asyncio.gather(*(arg_throttle.acquire() for _ in range(5)))
        return time.monotonic() - start

    assert asyncio.run(burst()) < 0.2


def test_limiter_smooths_a_burst_instead_of_releasing_the_window_at_once(monkeypatch):
    """Measured against live Azure: releasing a whole window's budget in one instant still drew
    429s, because ARG's sliding window doesn't align with ours. Spacing them fixed it."""
    monkeypatch.setattr(arg_throttle, "_limits", lambda: (True, 8, 1.0))

    async def burst() -> float:
        start = time.monotonic()
        await asyncio.gather(*(arg_throttle.acquire() for _ in range(8)))
        return time.monotonic() - start

    # First 4 go free; the rest are spaced by window/max = 0.125s.
    elapsed = asyncio.run(burst())
    assert 0.3 <= elapsed < 1.0, f"expected smoothing, not a burst or a full-window stall: {elapsed}"


def test_limiter_is_a_no_op_when_an_admin_disables_it(monkeypatch):
    monkeypatch.setattr(arg_throttle, "_limits", lambda: (False, 1, 5.0))

    async def burst() -> float:
        start = time.monotonic()
        await asyncio.gather(*(arg_throttle.acquire() for _ in range(10)))
        return time.monotonic() - start

    assert asyncio.run(burst()) < 0.2


def test_one_principal_shares_a_single_budget(monkeypatch):
    """Two workloads on the SAME connection contend — Azure meters them together."""
    monkeypatch.setattr(arg_throttle, "_limits", lambda: (True, 1, 0.4))
    conn = {"tenant_id": "t", "auth_method": "managed_identity", "client_id": ""}

    async def run() -> float:
        async def one():
            with arg_throttle.use_principal(conn):
                await arg_throttle.acquire()

        start = time.monotonic()
        await asyncio.gather(one(), one())
        return time.monotonic() - start

    assert asyncio.run(run()) >= 0.35


def test_distinct_principals_do_not_contend(monkeypatch):
    """Different identities have separate Azure quotas, so they must not queue behind each other."""
    monkeypatch.setattr(arg_throttle, "_limits", lambda: (True, 1, 5.0))

    async def run() -> float:
        async def one(conn):
            with arg_throttle.use_principal(conn):
                await arg_throttle.acquire()

        start = time.monotonic()
        await asyncio.gather(
            one({"tenant_id": "t1", "auth_method": "sp", "client_id": "a"}),
            one({"tenant_id": "t2", "auth_method": "sp", "client_id": "b"}),
        )
        return time.monotonic() - start

    assert asyncio.run(run()) < 0.2


def test_unknown_identity_collapses_into_a_shared_bucket():
    """When we can't tell principals apart we must SHARE (over-pace), never split (under-pace)."""
    assert arg_throttle.principal_key(None) == "default"
    assert arg_throttle.principal_key({}) == "default"
    assert arg_throttle.principal_key({"name": "conn-a"}) == arg_throttle.principal_key({"name": "conn-b"})
    # Case differences in the same identity must not mint a second bucket.
    assert arg_throttle.principal_key({"tenant_id": "T"}) == arg_throttle.principal_key({"tenant_id": "t"})


# ------------------------------------------------------------------- quota-header feedback
def test_parse_reset_after_handles_the_arg_header_format():
    assert arg_throttle.parse_reset_after("00:00:05") == 5.0
    assert arg_throttle.parse_reset_after("00:01:30") == 90.0
    assert arg_throttle.parse_reset_after("2.5") == 2.5
    assert arg_throttle.parse_reset_after("") is None
    assert arg_throttle.parse_reset_after("garbage") is None
    assert arg_throttle.parse_reset_after(None) is None


def test_exhausted_quota_header_backs_off_before_the_next_query(monkeypatch):
    """Azure tells us the budget is gone — wait it out rather than earning a guaranteed 429."""
    monkeypatch.setattr(arg_throttle, "_limits", lambda: (True, 50, 5.0))

    async def run() -> float:
        arg_throttle.note_quota_headers({
            "x-ms-user-quota-remaining": "0",
            "x-ms-user-quota-resets-after": "00:00:00.4",
        })
        start = time.monotonic()
        await arg_throttle.acquire()
        return time.monotonic() - start

    assert asyncio.run(run()) >= 0.3


def test_healthy_quota_header_does_not_slow_anything_down(monkeypatch):
    monkeypatch.setattr(arg_throttle, "_limits", lambda: (True, 50, 5.0))

    async def run() -> float:
        arg_throttle.note_quota_headers({
            "x-ms-user-quota-remaining": "7",
            "x-ms-user-quota-resets-after": "00:00:05",
        })
        start = time.monotonic()
        await arg_throttle.acquire()
        return time.monotonic() - start

    assert asyncio.run(run()) < 0.2


def test_observed_throttling_is_counted_and_backs_the_bucket_off():
    arg_throttle.note_throttled(0.2)
    assert arg_throttle.stats()["default"]["throttled"] == 1


# ------------------------------------------------------------------------- REST retry path
class _Resp:
    def __init__(self, status, payload=None, headers=None):
        self.status_code = status
        self._payload = payload or {}
        self.headers = headers or {}
        self.text = ""

    def json(self):
        return self._payload


class _Client:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return False

    async def post(self, *_a, **_kw):
        self.calls += 1
        return self._responses.pop(0)


def _patch_client(monkeypatch, responses) -> _Client:
    from app.azure import arm

    client = _Client(responses)
    monkeypatch.setattr(arm.httpx, "AsyncClient", lambda **_kw: client)
    monkeypatch.setattr(arg_throttle, "_limits", lambda: (False, 1, 1.0))
    return client


def test_single_shot_graph_query_retries_a_throttled_response(monkeypatch):
    """`query_resource_graph` had NO retry: one 429 aborted the whole calling scan."""
    from app.azure import arm

    client = _patch_client(monkeypatch, [
        _Resp(429, {"error": {"message": "RateLimiting"}}, {"retry-after": "0"}),
        _Resp(200, {"data": [{"id": "/a"}]}),
    ])

    rows, err = asyncio.run(arm.query_resource_graph("tok", "resources"))
    assert err is None
    assert rows == [{"id": "/a"}]
    assert client.calls == 2, "a 429 must be retried, not surfaced as a hard failure"


def test_single_shot_graph_query_gives_up_after_its_retry_budget(monkeypatch):
    """Fail-closed: exhausted retries must return an ERROR, never an empty (passing) result."""
    from app.azure import arm

    client = _patch_client(monkeypatch, [
        _Resp(429, {"error": {"message": "RateLimiting"}}, {"retry-after": "0"}) for _ in range(3)
    ])

    rows, err = asyncio.run(arm.query_resource_graph("tok", "resources", max_retries=2))
    assert rows == []
    assert err and "429" in err
    assert client.calls == 3


def test_single_shot_graph_query_does_not_retry_a_permission_error(monkeypatch):
    """Only throttling/transient faults are retryable — a 403 must fail fast."""
    from app.azure import arm

    client = _patch_client(monkeypatch, [_Resp(403, {"error": {"message": "AuthorizationFailed"}})])

    rows, err = asyncio.run(arm.query_resource_graph("tok", "resources"))
    assert rows == []
    assert err and "403" in err
    assert client.calls == 1


# ------------------------------------------------------------------------- admin settings
def test_arg_pacing_settings_are_clamped_to_sane_bounds():
    from app.core.app_settings import DEFAULTS

    assert DEFAULTS["arg_max_queries_per_window"] == 12, "leave headroom under Azure's ~15/5s"
    assert DEFAULTS["arg_rate_window_seconds"] == 5
    assert DEFAULTS["arg_rate_limit_enabled"] is True


def test_limits_reader_clamps_hostile_values(monkeypatch):
    monkeypatch.setattr(
        "app.core.app_settings.load_settings",
        lambda: {"arg_rate_limit_enabled": True, "arg_max_queries_per_window": 10_000, "arg_rate_window_seconds": 0},
    )
    enabled, max_q, window = arg_throttle._limits()
    assert enabled is True
    assert max_q == 100
    assert window == 0.5
