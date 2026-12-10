"""BrowserPool lifecycle and match_token telemetry classification."""

from __future__ import annotations

import asyncio
from typing import Any, List, cast

from xoxss.core.browser import BrowserPool, match_token
from xoxss.utils.console import Console


class _FakeEngine:
    created = 0

    def __init__(self) -> None:
        type(self).created += 1
        self.navigation_count = 0
        self.alive = True
        self.stopped = False

    async def start(self) -> bool:
        return True

    async def stop(self) -> None:
        self.stopped = True

    def is_alive(self) -> bool:
        return self.alive


def test_match_token_classifies_channels() -> None:
    token = "zxmatch123"
    verified = match_token({"verifications": [{"x": token}], "html": f"<p>{token}</p>"}, token)
    assert verified is not None
    assert verified["executed"] == "yes"
    assert verified["verified"] == "yes"
    assert verified["in_dom"] == "yes"

    sink_only = match_token(
        {"sinks": [{"sink": "innerHTML", "dom_path": "#out", "executed": True, "blob": token}]},
        token,
    )
    assert sink_only is not None
    assert sink_only["executed"] == "yes"
    assert sink_only["sink"] == "innerHTML"
    assert sink_only["dom_path"] == "#out"

    dialog = match_token({"dialogs": [token]}, token)
    assert dialog is not None and dialog["executed"] == "yes"

    assert match_token({"html": token}, token) is None
    assert match_token({"dialogs": ["other"]}, token) is None


def test_pool_borrow_recycles_after_limit() -> None:
    _FakeEngine.created = 0

    async def scenario() -> List[int]:
        pool = BrowserPool(Console(quiet=True, log_file=None), 1, cast(Any, _FakeEngine), recycle_after=1)
        started = await pool.start()
        assert started == 1
        async with pool.borrow() as engine:
            engine.navigation_count = 1
        # recycle_after=1: the returned engine was replaced on release.
        assert _FakeEngine.created == 2
        async with pool.borrow() as engine2:
            assert engine2 is not engine
        await pool.stop()
        return [started]

    asyncio.run(scenario())


def test_pool_borrow_times_out_when_worker_is_wedged() -> None:
    """A held worker must not block acquisition forever (regression: the
    borrow loop had no overall deadline)."""
    import time

    async def scenario() -> None:
        pool = BrowserPool(Console(quiet=True, log_file=None), 1, cast(Any, _FakeEngine), recycle_after=90)
        await pool.start()
        async with pool.borrow():
            started = time.monotonic()
            try:
                async with pool.borrow(timeout=0.5):
                    raise AssertionError("second borrow should have timed out")
            except TimeoutError:
                pass
            assert time.monotonic() - started < 5
        await pool.stop()

    asyncio.run(scenario())


def test_pool_replaces_crashed_engine() -> None:
    _FakeEngine.created = 0

    async def scenario() -> None:
        pool = BrowserPool(Console(quiet=True, log_file=None), 1, cast(Any, _FakeEngine), recycle_after=90)
        await pool.start()
        async with pool.borrow() as engine:
            cast(Any, engine).alive = False
        assert _FakeEngine.created == 2
        await pool.stop()

    asyncio.run(scenario())
