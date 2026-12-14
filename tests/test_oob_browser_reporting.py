"""Single-line failure reporting for OOB transports and the browser pool.

Regression coverage for the crowded recon-phase output:
- one interactsh failure produced three warnings (client, manager, scanner)
  and an empty reason when the transport exception stringified to "";
- every browser engine logged its own "browser ready" ok line.

Now the client records a detailed ``last_error`` (with one retry round),
the manager emits exactly one actionable warning carrying that reason,
the scanner stays silent, and the pool logs ready exactly once.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, List, cast

import pytest

from xoxss.core.browser import BrowserPool
from xoxss.core.config import ScanConfig
from xoxss.oob.base import OOBManager
from xoxss.oob.interactsh import InteractshClient, _format_error_detail
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console, strip_ansi


def test_format_error_detail_never_empty() -> None:
    class _SilentError(Exception):
        pass

    assert _format_error_detail(_SilentError()) == "_SilentError"
    assert _format_error_detail(ValueError("boom")) == "ValueError: boom"
    assert _format_error_detail(TimeoutError()) == "TimeoutError"


class _FakeSource:
    name = "interactsh"
    last_error = "http://127.0.0.1:9: ClientConnectorError: refused"

    async def start(self) -> bool:
        return False

    async def close(self) -> None:
        return None

    def callback_for(self, marker: str) -> str:
        return marker


def test_oob_manager_emits_one_warning_with_reason(capsys: pytest.CaptureFixture) -> None:
    console = Console(log_file=None)
    manager = OOBManager(console, _FakeSource())  # type: ignore[arg-type]
    assert asyncio.run(manager.start()) is False
    out = " ".join(strip_ansi(capsys.readouterr().out).split())
    assert out.count("unavailable") == 1
    assert "ClientConnectorError" in out
    assert "blind callbacks will not be confirmed" in out
    assert "registration failed" not in out


def test_interactsh_failure_reports_once_via_scanner(
    capsys: pytest.CaptureFixture, tmp_path: Any
) -> None:
    config = ScanConfig(
        target="http://127.0.0.1:9/",
        interactsh="http://127.0.0.1:9",
        no_browser=True,
        no_state=True,
        remote_payloads=False,
        report="none",
        timeout=2.0,
        retries=0,
        state_dir=str(tmp_path / "state"),
        report_dir=str(tmp_path / "reports"),
    )
    scanner = XSSScanner(config.target, config, Console(log_file=None))
    started = time.monotonic()
    asyncio.run(scanner._start_oob())
    elapsed = time.monotonic() - started
    out = " ".join(strip_ansi(capsys.readouterr().out).split())
    assert scanner.oob is None
    assert out.count("unavailable") == 1
    assert "will not be confirmed" in out
    assert "127.0.0.1:9" in out  # failure reason/label preserved, not empty
    assert "registration failed:" not in out.splitlines()[0] or out.count("[!]") == 1
    # One retry round after a short backoff before giving up.
    assert elapsed >= 1.4


def test_interactsh_client_last_error_property() -> None:
    client = InteractshClient(Console(log_file=None), server="http://127.0.0.1:9")
    assert client.last_error == ""


class _StubEngine:
    kind = "playwright"
    headless = True

    async def start(self) -> bool:
        return True

    async def stop(self) -> None:
        return None

    def is_alive(self) -> bool:
        return True


def test_browser_pool_logs_ready_once_for_all_workers(
    capsys: pytest.CaptureFixture,
) -> None:
    created: List[_StubEngine] = []

    def factory() -> _StubEngine:
        engine = _StubEngine()
        created.append(engine)
        return engine

    pool = BrowserPool(Console(log_file=None), 3, cast(Any, factory))
    started = asyncio.run(pool.start())
    assert started == 3
    assert len(created) == 3
    out = strip_ansi(capsys.readouterr().out)
    assert out.count("browser ready") == 1
    assert "playwright browser ready (headless) x3" in out
