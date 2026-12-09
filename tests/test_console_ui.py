"""Console UI regressions from the reported screenshot.

Covers the briefing panel (alignment, solid background fill, VECTORS
overflow text, EVIDENCE showing the real value, concurrency labelling),
section rules, ANSI-aware status fitting, and bold log prefixes.
"""

from __future__ import annotations

from typing import Any, cast

import pytest

from xoxss.core.config import ScanConfig
from xoxss.scanner import XSSScanner
from xoxss.utils import ui
from xoxss.utils.console import Console, briefing_rows, strip_ansi


@pytest.fixture(autouse=True)
def _force_ui_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ui, "_ENABLE", True)


def test_panel_rows_align_and_carry_solid_background() -> None:
    card = ui.panel("Operation Briefing", ["TARGET  ›  https://example.test/", "PROFILE › balanced"], width=64)
    lines = card.splitlines()
    widths = {len(strip_ansi(line)) for line in lines}
    assert len(widths) == 1, f"panel rows misaligned: {widths}"
    assert lines[0].startswith("\033[38;5;196m") or "╭" in strip_ansi(lines[0])
    # Solid dark fill behind body rows (readable on transparent terminals).
    assert "\033[48;5;235m" in card


def test_panel_clamps_to_terminal_width() -> None:
    card = ui.panel("T", ["x" * 30], width=90)
    widths = [len(strip_ansi(line)) for line in card.splitlines()]
    assert max(widths) <= ui.safe_width() - 2


def test_rule_is_visible_and_exact_width() -> None:
    line = ui.rule("recon & waf fingerprint", width=60)
    assert len(strip_ansi(line)) == 60
    assert "RECON & WAF FINGERPRINT" in strip_ansi(line)
    # Brand-red rule, not dim grey.
    assert "\033[38;5;124m" in line


def test_fit_truncates_ansi_text_to_visible_width() -> None:
    text = ui.paint("x" * 100, ui.BRAND_BRIGHT, ui.BOLD)
    fitted = ui.fit(text, 40)
    assert len(strip_ansi(fitted)) == 40
    assert fitted.endswith("\u2026" + ui.RESET)
    assert ui.fit("short", 40) == "short"


def test_console_status_is_fitted_to_width() -> None:
    console = Console(quiet=True, log_file=None)
    console._width = lambda: 40  # type: ignore[method-assign]
    long_status = ui.paint("req 610 | urls 0/0 | points 0 | payloads 0 | findings 0", ui.WHITE)
    fitted = console._fit_status(long_status)
    assert len(strip_ansi(fitted)) <= 39


def test_log_prefixes_are_bold() -> None:
    for level in ("info", "ok", "warn", "error"):
        prefix = Console._prefix(level)
        assert "\033[1m" in prefix, level


def _briefing_scanner(tmp_path) -> XSSScanner:
    config = ScanConfig(
        target="https://example.test/",
        no_browser=False,
        browser=cast(Any, "playwright"),
        headless=True,
        threads=32,
        concurrency=48,
        crawl=True,
        dom=True,
        scan_headers=True,
        fuzz_params=True,
        fuzz_paths=True,
        path_xss=True,
        fragment_xss=True,
        stored=True,
        subdomains=True,
        passive_urls=True,
        openapi=True,
        hybrid=True,
        proto_pollution=True,
        postmessage=True,
        graphql=True,
        websocket=True,
        oracle_verify=True,
        screenshot=True,
        char_matrix=True,
        blind="oast.pro",
        no_state=True,
        state_dir=str(tmp_path / "state"),
        report_dir=str(tmp_path / "reports"),
    )
    return XSSScanner(config.target, config, Console(verbose=False, log_file=None))


def test_briefing_vectors_overflow_and_labels_render_correctly(tmp_path, capsys) -> None:
    scanner = _briefing_scanner(tmp_path)
    assert scanner._print_briefing() is True
    out = capsys.readouterr().out
    plain = strip_ansi(out)

    assert "(+11 more)" in plain
    assert "more) more" not in plain
    assert "48 concurrent" in plain
    assert "48 req" not in plain
    # The real evidence value is shown (oracle/screenshots suffixes intact),
    # not replaced by a hard-coded string.
    assert "oracle" in plain
    assert "screenshots" in plain
    # Solid panel background + brand accent border.
    assert "\033[48;5;235m" in out
    assert "\033[38;5;196m" in out

    panel_lines = [line for line in plain.splitlines() if "│" in line or line.startswith(("╭", "╰"))]
    widths = {len(line) for line in panel_lines}
    assert len(widths) == 1, f"briefing panel misaligned: {widths}"


def test_briefing_rows_label_concurrency_not_requests() -> None:
    config = ScanConfig(target="https://example.test/", threads=4, concurrency=7)
    rows = dict(briefing_rows(config, "https://example.test/"))
    assert "7 concurrent" in rows["PROFILE"]
    assert "7 req" not in rows["PROFILE"]
