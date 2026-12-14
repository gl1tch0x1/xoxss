"""Moderate-cleanup console noise controls (deduped repeats, dim notes).

Pins the behavior behind the crowded-terminal report: identical ok/info/warn
lines print once and flush as a dim "(repeated ×N more)" note at phase
boundaries; ``note_once`` aggregates per-host warnings (CSP) the same way;
non-actionable recon source failures render dim; the live status elapsed
uses a compact human format instead of unbounded ``MM:SS``.
"""

from __future__ import annotations

import asyncio
from typing import Any, ClassVar

import pytest

from xoxss.core.config import ScanConfig
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console, strip_ansi
from xoxss.utils.helpers import fmt_elapsed_compact


def test_identical_ok_lines_print_once_and_flush_at_rule(capsys: pytest.CaptureFixture) -> None:
    console = Console(log_file=None)
    for _ in range(4):
        console.ok("playwright browser ready (headless)", important=False)
    out = capsys.readouterr().out
    assert out.count("playwright browser ready") == 1

    console.rule("attack")
    out = capsys.readouterr().out
    assert "repeated ×3 more" in out
    # Flush note lands before the phase header it belongs to.
    assert out.index("repeated") < out.index("ATTACK")


def test_distinct_lines_are_not_suppressed(capsys: pytest.CaptureFixture) -> None:
    console = Console(log_file=None)
    console.ok("browser ready headless", important=False)
    console.ok("browser ready headed", important=False)
    console.flush_repeats()
    out = capsys.readouterr().out
    assert out.count("browser ready") == 2
    assert "repeated" not in out


def test_note_once_aggregates_per_host_warnings(capsys: pytest.CaptureFixture) -> None:
    console = Console(log_file=None)
    for host in ("a.test", "b.test", "c.test", "d.test"):
        console.note_once(
            "csp-bypass:enforced",
            f"CSP bypass possible (enforced): http://{host}/ [base-uri hijack]",
            level="warn",
        )
    out = capsys.readouterr().out
    assert out.count("CSP bypass possible") == 1
    assert "a.test" in out

    console.flush_repeats()
    out = capsys.readouterr().out
    assert "(+3 more)" in out


def test_dim_level_visible_unless_quiet(capsys: pytest.CaptureFixture) -> None:
    console = Console(log_file=None)
    console.dim("Subdomain source failed: otx: HTTP 403")
    out = capsys.readouterr().out
    assert "Subdomain source failed" in out
    assert "\033[1m" in Console._prefix("dim")

    quiet = Console(quiet=True, log_file=None)
    quiet.dim("should not appear")
    quiet.flush_repeats()
    assert "should not appear" not in capsys.readouterr().out


class _FakeMiner:
    """ParameterMiner stand-in returning a scripted discovery list."""

    results: ClassVar[list] = []

    def __init__(self, http: object, console: object, **kwargs: object) -> None:
        pass

    async def mine(self, targets: list, names: list) -> list:
        return list(self.results)


def _mine_scanner(tmp_path: Any) -> XSSScanner:
    config = ScanConfig(
        target="https://target.test/",
        mine_params=True,
        no_browser=True,
        no_state=True,
        remote_payloads=False,
        timeout=3,
        state_dir=str(tmp_path / "state"),
        report_dir=str(tmp_path / "reports"),
    )
    return XSSScanner(config.target, config, Console(log_file=None))


def test_parameter_mining_zero_result_is_dim_not_ok(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from types import SimpleNamespace

    from xoxss.scan import recon_ops

    _FakeMiner.results = []
    monkeypatch.setattr(recon_ops, "ParameterMiner", _FakeMiner)
    scanner = _mine_scanner(tmp_path)
    assert asyncio.run(scanner._recon_mine()) == []
    out = strip_ansi(capsys.readouterr().out)
    assert "[+] Parameter mining complete: 0" not in out
    assert "Parameter mining: 0 parameter(s) discovered" in out
    assert "probed" in out

    found = SimpleNamespace(
        url="https://target.test/", name="id", to_dict=lambda: {"name": "id"}
    )
    _FakeMiner.results = [found]
    assert asyncio.run(scanner._recon_mine()) == ["https://target.test/?id=1"]
    out = strip_ansi(capsys.readouterr().out)
    assert "[+] Parameter mining complete: 1 parameter(s) discovered" in out


def test_fmt_elapsed_compact() -> None:
    assert fmt_elapsed_compact(0) == "0s"
    assert fmt_elapsed_compact(45) == "45s"
    assert fmt_elapsed_compact(75) == "1m15s"
    assert fmt_elapsed_compact(3661) == "1h01m"
    assert fmt_elapsed_compact(2777 * 60 + 42) == "46h17m"


def test_render_status_elapsed_is_compact() -> None:
    from types import SimpleNamespace

    stats = SimpleNamespace(
        requests=24915,
        elapsed=float(2777 * 60 + 42),
        urls_total=0,
        urls_done=0,
    )

    fake = SimpleNamespace(findings=[], leads=[object(), object()], stats=stats)

    text = strip_ansi(XSSScanner._render_status(fake, 1, 0))  # type: ignore[arg-type]
    assert "46h17m" in text
    assert "2777" not in text
    assert "109 leads" not in text  # leads come from the fake list (2)
    assert "2 leads" in text
    assert "24,915 req" in text
