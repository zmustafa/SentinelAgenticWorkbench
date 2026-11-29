"""Loop-aware shared ``httpx.AsyncClient`` connection pool.

Reuses keep-alive TLS connections across ARM, Log Analytics, Microsoft Graph, and Threat
Intelligence HTTP calls while remaining 100% transparent to unit tests that monkeypatch
``httpx.AsyncClient`` or create multiple ``asyncio`` event loops.
"""
from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import weakref

import httpx

_REAL_ASYNC_CLIENT = httpx.AsyncClient
_LIMITS = httpx.Limits(max_connections=100, max_keepalive_connections=30, keepalive_expiry=45.0)
_POOL_BY_LOOP: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[tuple[str, str], httpx.AsyncClient]] = (
    weakref.WeakKeyDictionary()
)


def _timeout_key(timeout: float | httpx.Timeout) -> str:
    if isinstance(timeout, httpx.Timeout):
        return f"T:{timeout.connect}:{timeout.read}:{timeout.write}:{timeout.pool}"
    return f"F:{round(float(timeout), 1)}"


@asynccontextmanager
async def shared_async_client(
    *,
    timeout: float | httpx.Timeout = 20.0,
    base_url: str = "",
    caller_httpx: object = httpx,
) -> AsyncIterator[httpx.AsyncClient]:
    """Yield a keep-alive pooled ``httpx.AsyncClient`` (or the caller's monkeypatched client)."""
    client_cls = getattr(caller_httpx, "AsyncClient", httpx.AsyncClient)
    extra_kwargs = {"base_url": base_url} if base_url else {}
    if client_cls is not _REAL_ASYNC_CLIENT or httpx.AsyncClient is not _REAL_ASYNC_CLIENT:
        patched_cls = client_cls if client_cls is not _REAL_ASYNC_CLIENT else httpx.AsyncClient
        async with patched_cls(timeout=timeout, **extra_kwargs) as temp_client:
            yield temp_client
        return

    loop = asyncio.get_running_loop()
    bucket = _POOL_BY_LOOP.get(loop)
    if bucket is None:
        bucket = {}
        _POOL_BY_LOOP[loop] = bucket

    pool_key = (base_url, _timeout_key(timeout))
    client = bucket.get(pool_key)
    if client is None or client.is_closed:
        eff_timeout = round(float(timeout), 1) if isinstance(timeout, (int, float)) else timeout
        client = _REAL_ASYNC_CLIENT(timeout=eff_timeout, limits=_LIMITS, **extra_kwargs)
        bucket[pool_key] = client

    yield client


async def close_all_clients() -> None:
    """Close pooled ``httpx.AsyncClient`` instances bound to the current event loop."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    bucket = _POOL_BY_LOOP.pop(loop, None)
    if not bucket:
        return
    for client in list(bucket.values()):
        if not client.is_closed:
            try:
                await client.aclose()
            except Exception:  # noqa: BLE001
                pass
