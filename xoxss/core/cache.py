"""Optional shared response cache.

The in-process TTL cache in :mod:`xoxss.core.http` is per scan process.  When
XOXSS runs as several workers (mass mode, CI sharding, a queue of targets), each
worker re-fetches the same pages.  This module adds a small, dependency-free
interface for a shared cache and an optional Redis implementation.

Redis is imported lazily: a deployment that does not install ``redis`` keeps the
in-process cache and logs one debug line instead of failing.  Any runtime Redis
error permanently degrades that engine to the process-local cache, so a flaky
cache server can slow a scan but never corrupt it.

Enable with ``--cache-url redis://host:6379/0`` or ``XOXSS_CACHE_URL``.
"""

from __future__ import annotations

import logging
import time
from collections import OrderedDict
from typing import Optional, Protocol, runtime_checkable

_LOGGER = logging.getLogger(__name__)

MAX_CACHED_VALUE_BYTES = 1 * 1024 * 1024


@runtime_checkable
class CacheBackend(Protocol):
    """A minimal async cache contract used by the HTTP engine."""

    async def get(self, key: str) -> Optional[str]:
        ...

    async def set(self, key: str, value: str, ttl: float) -> None:
        ...

    async def close(self) -> None:
        ...


class NullCache:
    """A cache that never stores anything (the default)."""

    async def get(self, key: str) -> Optional[str]:
        return None

    async def set(self, key: str, value: str, ttl: float) -> None:
        return None

    async def close(self) -> None:
        return None


class MemoryCache:
    """Bounded TTL + LRU cache implementing the async contract.

    Used as the local layer for :class:`RedisCache` and as a directly testable
    backend; it deliberately has no background eviction task.
    """

    def __init__(self, max_entries: int = 512, default_ttl: float = 60.0) -> None:
        self.max_entries = max(1, int(max_entries))
        self.default_ttl = float(default_ttl)
        self._entries: "OrderedDict[str, tuple[float, str]]" = OrderedDict()

    async def get(self, key: str) -> Optional[str]:
        entry = self._entries.get(key)
        if entry is None:
            return None
        expiry, value = entry
        if expiry <= time.monotonic():
            self._entries.pop(key, None)
            return None
        self._entries.move_to_end(key)
        return value

    async def set(self, key: str, value: str, ttl: float) -> None:
        if len(value.encode("utf-8", "replace")) > MAX_CACHED_VALUE_BYTES:
            return None
        while len(self._entries) >= self.max_entries:
            self._entries.popitem(last=False)
        self._entries[key] = (
            time.monotonic() + (ttl or self.default_ttl),
            value,
        )

    async def close(self) -> None:
        self._entries.clear()


class RedisCache:
    """Redis-backed cache with a process-local fallback on any failure."""

    def __init__(
        self,
        url: str,
        *,
        prefix: str = "xoxss",
        fallback: Optional[CacheBackend] = None,
        socket_timeout: float = 2.0,
    ) -> None:
        self.url = url
        self.prefix = prefix.strip(":")
        self.fallback = fallback or NullCache()
        self.socket_timeout = socket_timeout
        self._client: Optional[object] = None
        self._degraded = False

    def _key(self, key: str) -> str:
        return f"{self.prefix}:{key}" if self.prefix else key

    async def _ensure_client(self) -> Optional[object]:
        if self._degraded:
            return None
        if self._client is not None:
            return self._client
        try:
            from redis.asyncio import Redis  # type: ignore import-not-found
        except Exception:
            _LOGGER.debug("redis package is not installed; using the local cache")
            self._degraded = True
            return None
        try:
            self._client = Redis.from_url(
                self.url,
                decode_responses=True,
                socket_connect_timeout=self.socket_timeout,
                socket_timeout=self.socket_timeout,
            )
        except Exception as exc:
            _LOGGER.debug("could not configure Redis cache (%s); using local cache", exc)
            self._degraded = True
            return None
        return self._client

    def _degrade(self, exc: Exception) -> None:
        if not self._degraded:
            _LOGGER.debug("Redis cache failed (%s); using the local cache", exc)
        self._degraded = True

    async def get(self, key: str) -> Optional[str]:
        client = await self._ensure_client()
        if client is None:
            return await self.fallback.get(key)
        try:
            value = await client.get(self._key(key))  # type: ignore[attr-defined]
        except Exception as exc:
            self._degrade(exc)
            return await self.fallback.get(key)
        if value is None:
            return None
        return str(value)

    async def set(self, key: str, value: str, ttl: float) -> None:
        await self.fallback.set(key, value, ttl)
        client = await self._ensure_client()
        if client is None:
            return
        if len(value.encode("utf-8", "replace")) > MAX_CACHED_VALUE_BYTES:
            return
        try:
            await client.set(self._key(key), value, ex=max(1, int(ttl or 1)))  # type: ignore[attr-defined]
        except Exception as exc:
            self._degrade(exc)

    async def close(self) -> None:
        await self.fallback.close()
        if self._client is not None:
            try:
                await self._client.aclose()  # type: ignore[attr-defined]
            except Exception:
                pass
        self._client = None


def create_cache(
    url: str = "",
    *,
    max_entries: int = 512,
    default_ttl: float = 60.0,
    namespace: str = "xoxss",
) -> CacheBackend:
    """Build the configured cache backend, falling back to a null cache."""
    if not url:
        return NullCache()
    local = MemoryCache(max_entries=max_entries, default_ttl=default_ttl)
    return RedisCache(url, prefix=namespace, fallback=local)


__all__ = [
    "CacheBackend",
    "MemoryCache",
    "NullCache",
    "RedisCache",
    "create_cache",
]
