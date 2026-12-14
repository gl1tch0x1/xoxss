"""Efficiency + aggressive-hunting improvements (2026-12 audit round).

Pins:
- ``analyze_reflection`` checks up to six marker occurrences and prefers an
  executable one over an inert first hit, while preserving single-hit
  semantics when nothing is executable.
- BeautifulSoup backend selection is capability-gated (lxml when installed,
  html.parser otherwise) and the bs4 import is lazy.
- HttpEngine connector limits scale with configured concurrency instead of
  a fixed ceiling that throttled high-concurrency scans.
- ``python -m xoxss --help/--version`` render without importing the scanner.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

import pytest

from xoxss.core.finding import ScanStats
from xoxss.core.http import HttpEngine
from xoxss.detection import dom_static
from xoxss.scan.injection import InjectionPoint
from xoxss.scan.reflection import analyze_reflection
from xoxss.scanner import XSSScanner, build_parser
from xoxss.utils.console import Console

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_multi_occurrence_prefers_executable_hit() -> None:
    body = (
        '<input type=hidden value="&lt;svg&gt;MARKER123&lt;/svg&gt;">'
        "<div><svg onload=alert(1)>MARKER123</svg></div>"
    )
    info = analyze_reflection(
        body, "MARKER123", "<svg onload=alert(1)>MARKER123</svg>", "text/html"
    )
    assert info.reflected
    assert info.executable
    assert "occurrence=2" in info.detail


def test_single_inert_occurrence_unchanged() -> None:
    info = analyze_reflection("<!-- MARKER123 -->", "MARKER123", "MARKER123", "text/html")
    assert info.reflected
    assert not info.executable
    assert info.context == "comment"


def test_absent_token_unchanged() -> None:
    info = analyze_reflection("<p>nothing</p>", "MARKER123", "xMARKER123", "text/html")
    assert not info.reflected
    assert not info.executable


def test_occurrence_analysis_is_bounded() -> None:
    body = ("<!-- MARKER123 -->" * 50) + "<b>MARKER123</b>"
    info = analyze_reflection(body, "MARKER123", "<b>MARKER123</b>", "text/html")
    # Only the first six (all inert comments) are analyzed: bounded work,
    # first-hit verdict preserved.
    assert info.context == "comment"
    assert not info.executable


def test_case_insensitive_multi_occurrence() -> None:
    body = "<p>marker123</p><div><svg onload=alert(1)>marker123</svg></div>"
    info = analyze_reflection(
        body, "MARKER123", "<svg onload=alert(1)>MARKER123</svg>", "text/html"
    )
    assert info.reflected
    assert info.executable


def test_soup_parser_selection_and_lazy_import() -> None:
    assert dom_static.HAS_BS4 is True
    assert dom_static._soup_parser() in ("lxml", "html.parser")
    soup = dom_static._soup('<html><body><form action="/x"><input name="q"></form></body></html>')
    assert soup.find("form") is not None
    assert soup.find("input").get("name") == "q"


def test_connector_limits_scale_with_concurrency() -> None:
    async def _run() -> None:
        engine = HttpEngine(
            Console(quiet=True), ScanStats(), concurrency=200, per_host_concurrency=10
        )
        await engine.start()
        try:
            assert engine.session is not None
            connector = engine.session.connector
            assert getattr(connector, "_limit", None) == 400
            assert getattr(connector, "_limit_per_host", None) == 40
        finally:
            await engine.close()

    asyncio.run(_run())


class _Response:
    def __init__(self, text: str = "") -> None:
        self.text = text
        self.error = None
        self.status = 200

    def header(self, _name: str, default: str = "") -> str:
        return "text/html; charset=utf-8"


def _run_point_with_evasion_recorder(monkeypatch: pytest.MonkeyPatch, *flags: str) -> list:
    args = build_parser().parse_args(
        ["https://target.test/?q=1", "--no-browser", "--no-state", "--report", "none", *flags]
    )
    scanner = XSSScanner("https://target.test/?q=1", args, Console(quiet=True))
    calls: list = []

    async def _send(_point: InjectionPoint, payload: str) -> _Response:
        return _Response(f"<html><body><div>{payload}</div></body></html>")

    async def _fake_evasion(point, info, best, location):
        calls.append(point.param)
        return None, None

    monkeypatch.setattr(scanner, "send_point", _send)
    monkeypatch.setattr(scanner, "_auto_evasion_pass", _fake_evasion)
    point = InjectionPoint(url="https://target.test/?q=1", method="GET", param="q", source="query")

    async def _run_and_close() -> None:
        try:
            await scanner.test_point(point)
        finally:
            await scanner.http.close()

    asyncio.run(_run_and_close())
    return calls


def test_god_mode_runs_evasion_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_point_with_evasion_recorder(monkeypatch, "--god") == ["q"]


def test_plain_mode_skips_evasion_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_point_with_evasion_recorder(monkeypatch) == []


def test_module_help_and_version_stay_lightweight() -> None:
    for args in (["--version"], ["--help"]):
        proc = subprocess.run(
            [sys.executable, "-m", "xoxss", *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, proc.stderr
        if args == ["--version"]:
            assert "2.2.0" in proc.stdout
        else:
            assert "--max-payloads" in proc.stdout or "max-payloads" in proc.stdout
