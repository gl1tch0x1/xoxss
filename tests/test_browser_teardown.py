"""Clean cancellation teardown for the Playwright backend.

Regression coverage for the reported post-Ctrl+C noise:

.. code-block:: text

    Future exception was never retrieved
    future: <Future finished exception=Exception('Connection closed while reading from the driver')>

Dialog handler tasks are now tracked with consumed exceptions, and
driver-closed protocol futures are filtered at the loop handler during
teardown (everything else still delegates to the previous handler).
"""

from __future__ import annotations

import asyncio
import gc
from typing import Any, Dict, List

from xoxss.core.browser import PlaywrightEngine, _install_driver_future_filter
from xoxss.utils.console import Console


def test_driver_future_filter_swallows_only_driver_closed() -> None:
    loop = asyncio.new_event_loop()
    seen: List[Dict[str, Any]] = []
    loop.set_exception_handler(lambda lp, ctx: seen.append(ctx))
    try:
        _install_driver_future_filter(loop)
        handler = loop.get_exception_handler()
        assert handler is not None
        handler(loop, {
            "message": "Future exception was never retrieved",
            "exception": Exception("Connection closed while reading from the driver"),
        })
        assert seen == []
        handler(loop, {"message": "other failure", "exception": ValueError("boom")})
        assert len(seen) == 1
        # Idempotent: a second install must not stack wrappers.
        _install_driver_future_filter(loop)
        handler2 = loop.get_exception_handler()
        assert handler2 is not None
        handler2(loop, {"message": "other failure", "exception": ValueError("boom")})
        assert len(seen) == 2
    finally:
        loop.close()


def test_dialog_task_exception_is_consumed() -> None:
    async def _run() -> List[Dict[str, Any]]:
        loop = asyncio.get_running_loop()
        seen: List[Dict[str, Any]] = []
        loop.set_exception_handler(lambda lp, ctx: seen.append(ctx))
        engine = PlaywrightEngine(Console(log_file=None))

        async def _boom(dialog: Any) -> None:
            raise RuntimeError("driver went away")

        engine._on_dialog = _boom  # type: ignore[method-assign]
        engine._start_dialog_task(object())
        await asyncio.sleep(0.2)
        gc.collect()
        await asyncio.sleep(0.05)
        loop.set_exception_handler(None)
        assert engine._dialog_tasks == set()
        return seen

    assert asyncio.run(_run()) == []


def test_engine_stop_installs_driver_filter() -> None:
    async def _run() -> Any:
        loop = asyncio.get_running_loop()
        seen: List[Dict[str, Any]] = []
        loop.set_exception_handler(lambda lp, ctx: seen.append(ctx))
        engine = PlaywrightEngine(Console(log_file=None))
        await engine.stop()
        handler = loop.get_exception_handler()
        assert handler is not None
        handler(loop, {
            "message": "Future exception was never retrieved",
            "exception": Exception("Connection closed while reading from the driver"),
        })
        assert seen == []
        handler(loop, {"message": "other", "exception": ValueError("x")})
        assert len(seen) == 1
        loop.set_exception_handler(None)
        return handler

    asyncio.run(_run())
