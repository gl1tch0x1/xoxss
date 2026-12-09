"""Shared cache contract and HTTP cache serialisation."""

from __future__ import annotations

import asyncio
from typing import Any, Optional

from xoxss.core.cache import MemoryCache, NullCache, RedisCache, create_cache
from xoxss.core.http import HttpEngine, HttpResponse


class _Console:
    quiet = True

    def debug(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def warn(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def raw(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class _Stats:
    errors = 0
    requests = 0
    blocked = 0
    truncated_responses = 0


def _engine() -> HttpEngine:
    return HttpEngine(_Console(), _Stats(), cache_ttl=10.0, cache_size=4)


def test_memory_cache_round_trip_and_miss() -> None:
    cache = MemoryCache(max_entries=4, default_ttl=10)

    async def scenario() -> None:
        assert await cache.get("missing") is None
        await cache.set("a", "value", 10)
        assert await cache.get("a") == "value"

    asyncio.run(scenario())


def test_memory_cache_expires_and_is_bounded() -> None:
    cache = MemoryCache(max_entries=2, default_ttl=10)

    async def scenario() -> None:
        await cache.set("a", "1", 10)
        await cache.set("b", "2", 10)
        await cache.set("c", "3", 10)
        # ``a`` was evicted as the least-recently inserted entry.
        assert await cache.get("a") is None
        assert await cache.get("b") == "2"
        assert await cache.get("c") == "3"
        await cache.set("expired", "x", -1)
        assert await cache.get("expired") is None

    asyncio.run(scenario())


def test_memory_cache_skips_oversized_values() -> None:
    cache = MemoryCache()

    async def scenario() -> None:
        await cache.set("big", "x" * (1024 * 1024 + 1), 10)
        assert await cache.get("big") is None

    asyncio.run(scenario())


def test_null_cache_never_stores() -> None:
    cache = NullCache()

    async def scenario() -> None:
        await cache.set("a", "b", 10)
        assert await cache.get("a") is None
        await cache.close()

    asyncio.run(scenario())


def test_factory_returns_null_for_empty_url() -> None:
    assert isinstance(create_cache(""), NullCache)


def test_redis_cache_degrades_to_local_when_redis_is_unavailable(
    monkeypatch: Any,
) -> None:
    # Simulate a deployment without the optional ``redis`` package.
    import builtins

    real_import = builtins.__import__

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("redis"):
            raise ImportError("redis is not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    local = MemoryCache()
    cache = RedisCache("redis://127.0.0.1:1/0", fallback=local)

    async def scenario() -> None:
        await cache.set("key", "value", 10)
        assert await cache.get("key") == "value"
        assert cache._degraded is True
        await cache.close()

    asyncio.run(scenario())


def test_redis_cache_degrades_when_the_server_errors() -> None:
    class _Broken:
        async def get(self, _key: str) -> Optional[str]:
            raise ConnectionError("server gone")

        async def set(self, *_args: Any, **_kwargs: Any) -> None:
            raise ConnectionError("server gone")

        async def aclose(self) -> None:
            return None

    local = MemoryCache()
    cache = RedisCache("redis://127.0.0.1:1/0", fallback=local)
    cache._client = _Broken()  # bypass the optional import

    async def scenario() -> None:
        await cache.set("key", "value", 10)
        assert cache._degraded is True
        # The local fallback still serves the value written before the failure.
        assert await cache.get("key") == "value"
        await cache.close()

    asyncio.run(scenario())


def test_http_engine_serialises_and_restores_cached_responses() -> None:
    engine = _engine()
    response = HttpResponse(
        url="https://target.test/",
        status=200,
        headers={"content-type": "text/html"},
        text="<html>hi</html>",
        raw=b"<html>hi</html>",
        request_method="GET",
        request_url="https://target.test/",
        request_headers={"host": "target.test"},
    )

    encoded = engine._encode_cached(response)
    assert encoded
    restored = engine._decode_cached(encoded)
    assert restored is not None
    assert restored.url == response.url
    assert restored.text == response.text
    assert restored.raw == response.raw
    assert restored.from_cache is True


def test_http_engine_shared_cache_round_trip() -> None:
    engine = _engine()
    engine._cache_backend = MemoryCache()

    response = HttpResponse(url="https://t/", status=200, text="hello", raw=b"hello")

    async def scenario() -> None:
        await engine._cache_put("k", response)
        # Clear the process-local layer to prove the shared backend is used.
        engine._cache.clear()
        hit = await engine._cache_get("k")
        assert hit is not None
        assert hit.text == "hello"
        assert hit.from_cache is True
        await engine.close()

    asyncio.run(scenario())
