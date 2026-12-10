"""Detector failures must be visible in stats, the summary, reports and --doctor.

The failure mode this guards against: a detector raises, the scan catches it,
reports "no findings", and the operator reads that as a clean target.
"""

from __future__ import annotations

import asyncio
import importlib
import re
from dataclasses import asdict
from pathlib import Path
from typing import Any, List, Optional

from xoxss.analysis import cst_taint, dfg_slicer
from xoxss.analysis.ast_taint import analyze_javascript
from xoxss.analysis.dfg_slicer import DfgSlicer
from xoxss.analysis.llm_triage import LLMTriageEngine
from xoxss.cli_parser import build_parser
from xoxss.core.diagnostics import Diagnostics
from xoxss.core.finding import ScanStats
from xoxss.reports.html import write_html_report
from xoxss.reports.json import report_payload
from xoxss.reports.markdown import write_markdown_report
from xoxss.scanner import (
    APP_NAME,
    DEFAULT_STATE_DIR,
    TAMPERS,
    USER_AGENT,
    VERSION,
    XSSScanner,
    run_doctor,
)
from xoxss.utils.console import Console

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _scanner(*flags: str) -> XSSScanner:
    parser = build_parser(
        APP_NAME, VERSION, DEFAULT_STATE_DIR, USER_AGENT, TAMPERS.keys()
    )
    args = parser.parse_args(
        ["https://target.test/?q=1", "--no-browser", "--no-state", "--report", "none", *flags]
    )
    return XSSScanner("https://target.test/?q=1", args, Console(quiet=True))


class _Recorder:
    """A Console stand-in that keeps every rendered line."""

    quiet = False
    verbose = False

    def __init__(self) -> None:
        self.lines: List[str] = []

    def _render(self, message: str) -> None:
        self.lines.append(ANSI.sub("", str(message)))

    def raw(self, message: str = "") -> None:
        self._render(message)

    def rule(self, message: str = "") -> None:
        self._render(message)

    def warn(self, message: str, **_: Any) -> None:
        self._render(message)

    def info(self, message: str, **_: Any) -> None:
        self._render(message)

    def ok(self, message: str, **_: Any) -> None:
        self._render(message)

    def error(self, message: str, **_: Any) -> None:
        self._render(message)

    def debug(self, message: str, **_: Any) -> None:
        self._render(message)

    def _width(self) -> int:
        return 120

    def __getattr__(self, name: str) -> Any:  # pragma: no cover - unexpected call
        raise AssertionError(f"summary used an unexpected console method: {name}")

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


# --------------------------------------------------------------------------- #
# The ledger itself
# --------------------------------------------------------------------------- #


def test_record_captures_detector_stage_url_and_error() -> None:
    ledger = Diagnostics()

    failure = ledger.record(
        "csp_bypass", ValueError("bad header"), stage="page analysis", url="https://t/"
    )

    assert ledger.count == 1
    assert failure.to_dict() == {
        "detector": "csp_bypass",
        "error": "ValueError: bad header",
        "stage": "page analysis",
        "url": "https://t/",
    }


def test_error_text_is_single_line_and_bounded() -> None:
    failure = Diagnostics().record(
        "hpp", RuntimeError("first line\nsecond line " + "x" * 900)
    )

    assert "\n" not in failure.error
    assert len(failure.error) <= 300


def test_counts_per_detector_and_summary_orders_by_frequency() -> None:
    ledger = Diagnostics()
    ledger.record("hpp", ValueError("a"))
    ledger.record("hpp", ValueError("b"))
    ledger.record("csp", ValueError("c"))

    assert ledger.count == 3
    assert ledger.counts() == {"hpp": 2, "csp": 1}
    assert ledger.summary() == "3 detector failure(s): hpp (2), csp"


def test_clean_ledger_summarises_to_nothing() -> None:
    assert Diagnostics().summary() == ""


def test_traceback_is_captured_only_for_live_exceptions() -> None:
    ledger = Diagnostics()
    try:
        raise ValueError("bad header")
    except ValueError as exc:
        failure = ledger.record("csp", exc)

    assert "ValueError: bad header" in failure.trace
    assert "Traceback (most recent call last)" in failure.trace
    assert failure.to_debug_dict()["traceback"] == failure.trace
    # The public report shape stays stable: no traceback unless requested.
    assert "traceback" not in failure.to_dict()


def test_plain_string_errors_have_no_traceback() -> None:
    failure = Diagnostics().record("hpp", "detector unavailable")

    assert failure.trace == ""
    assert "traceback" not in failure.to_debug_dict()


def test_recording_updates_an_attached_stats_block_live() -> None:
    stats = ScanStats()
    ledger = Diagnostics(stats)

    ledger.record("storage_xss", ValueError("a"))
    ledger.record("storage_xss", ValueError("b"))
    ledger.record("cst_taint", ValueError("c"))

    assert stats.analyzer_errors == 3
    assert stats.analyzer_failure_kinds == {"storage_xss": 2, "cst_taint": 1}


def test_new_stats_fields_serialise_through_asdict() -> None:
    stats = ScanStats()
    stats.analyzer_errors = 2
    stats.analyzer_failure_kinds = {"hpp": 2}

    payload = asdict(stats)

    assert payload["analyzer_errors"] == 2
    assert payload["analyzer_failure_kinds"] == {"hpp": 2}


def test_detector_failed_helper_records_on_the_scanner() -> None:
    scanner = _scanner()

    scanner._detector_failed("hpp", RuntimeError("boom"), stage="unit", url="https://t/")

    assert scanner.diagnostics.counts() == {"hpp": 1}
    assert scanner.diagnostics.failures[0].url == "https://t/"
    assert scanner.stats.analyzer_errors == 1


def test_two_scanners_do_not_share_failures() -> None:
    first = _scanner()
    second = _scanner()

    first._detector_failed("hpp", RuntimeError("boom"))

    assert first.stats.analyzer_errors == 1
    assert second.stats.analyzer_errors == 0
    assert second.diagnostics.failures == ()


def test_library_callers_may_run_without_a_ledger() -> None:
    """Detectors are usable outside a scan; no ledger simply means no reporting."""
    DfgSlicer("var x = location.hash;").analyze()
    LLMTriageEngine(provider="none")._record_failure("response parse", ValueError("x"))


# --------------------------------------------------------------------------- #
# Every silent fallback reports to the run it ran in
# --------------------------------------------------------------------------- #


def test_a_crashed_tree_sitter_backend_is_recorded_and_falls_back(
    monkeypatch: Any,
) -> None:
    """An installed-but-broken CST backend used to look like a script with no flows."""
    scanner = _scanner()

    def exploding_cst(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("tree-sitter binding is broken")

    monkeypatch.delenv("XOXSS_AST_BACKEND", raising=False)
    monkeypatch.setattr(cst_taint, "AVAILABLE", True)
    monkeypatch.setattr(cst_taint, "analyze_javascript_cst", exploding_cst)

    flows = analyze_javascript(
        "var alias = location.hash;\ndocument.body.innerHTML = alias;",
        "https://target.test/app.js",
        diagnostics=scanner.diagnostics,
    )

    assert flows, "the regex backend must still report the flow"
    assert scanner.diagnostics.counts() == {"cst_taint": 1}
    failure = scanner.diagnostics.failures[0]
    assert failure.stage == "ast backend fallback"
    assert failure.url == "https://target.test/app.js"
    assert "tree-sitter binding is broken" in failure.error
    assert scanner.stats.analyzer_errors == 1


def test_a_crashed_enhanced_slice_is_recorded_and_falls_back(
    monkeypatch: Any,
) -> None:
    """The lexical DFG fallback must not hide a broken enhanced slice."""
    scanner = _scanner()

    def exploding_enhanced(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("slicer exploded")

    monkeypatch.setattr(dfg_slicer, "HAS_TREE_SITTER", True)
    monkeypatch.setattr(dfg_slicer, "analyze_javascript_cst", exploding_enhanced)

    flows = DfgSlicer(
        "var alias = location.hash;\ndocument.body.innerHTML = alias;",
        "https://target.test/app.js",
        diagnostics=scanner.diagnostics,
    ).analyze()

    assert flows, "the lexical slicer must still report the flow"
    assert scanner.diagnostics.counts() == {"dfg_slicer": 1}
    assert scanner.diagnostics.failures[0].stage == "enhanced slice fallback"
    assert scanner.stats.analyzer_errors == 1


def test_an_unparseable_llm_response_is_recorded(monkeypatch: Any) -> None:
    """A garbled LLM reply silently degraded to heuristics before."""
    ledger = Diagnostics()
    engine = LLMTriageEngine(
        provider="openai", api_key="unit-test-key", diagnostics=ledger
    )
    monkeypatch.setattr(engine, "_chat_completion", lambda *_a, **_k: "no JSON here")

    result = engine.analyze_custom_sanitizer("function clean(s) { return s; }")

    assert result.bypass_possible, "the heuristic fallback must still answer"
    assert ledger.counts() == {"llm_triage": 1}
    assert ledger.failures[0].stage == "sanitizer response parse"
    assert "JSONDecodeError" in ledger.failures[0].error


# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #


def test_summary_warns_loudly_when_a_detector_failed() -> None:
    scanner = _scanner()
    recorder = _Recorder()
    scanner.console = recorder  # type: ignore[assignment]
    scanner.diagnostics.record("csp_bypass", ValueError("bad"), url="https://t/")

    scanner.print_summary()

    text = recorder.text
    assert "Detector failures" in text
    assert "csp_bypass: 1" in text
    assert "does not mean a clean target" in text


def test_summary_stays_quiet_when_every_detector_ran() -> None:
    scanner = _scanner()
    recorder = _Recorder()
    scanner.console = recorder  # type: ignore[assignment]

    scanner.print_summary()

    assert "Detector failures" in recorder.text  # the zero row is always shown
    assert "does not mean a clean target" not in recorder.text


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #


def test_json_report_lists_failures_and_flags_incomplete_coverage() -> None:
    scanner = _scanner()
    scanner.diagnostics.record("cst_taint", ValueError("no tree-sitter"), url="https://t/x")

    payload = report_payload(scanner)

    assert payload["stats"]["analyzer_errors"] == 1
    assert payload["detector_failures"] == [
        {
            "detector": "cst_taint",
            "error": "ValueError: no tree-sitter",
            "url": "https://t/x",
        }
    ]
    assert any(
        "detector(s) failed" in note for note in payload["coverage_notes"]
    ), "the JSON report must say the run's coverage is incomplete"


def test_markdown_report_shows_the_detector_failure_count(tmp_path: Path) -> None:
    scanner = _scanner()
    scanner.diagnostics.record("hpp", ValueError("x"))

    path = tmp_path / "report.md"
    write_markdown_report(path, scanner)

    assert "**Detector failures:** 1" in path.read_text(encoding="utf-8")


def test_html_report_shows_the_detector_failure_count(tmp_path: Path) -> None:
    scanner = _scanner()
    scanner.diagnostics.record("hpp", ValueError("x"))

    path = tmp_path / "report.html"
    write_html_report(path, scanner)

    assert "Detector failures" in path.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# --doctor
# --------------------------------------------------------------------------- #


def _doctor_args(tmp_path: Path) -> Any:
    parser = build_parser(
        APP_NAME, VERSION, DEFAULT_STATE_DIR, USER_AGENT, TAMPERS.keys()
    )
    return parser.parse_args(
        [
            "https://target.test/",
            "--no-browser",
            "--no-state",
            "--doctor",
            "--state-dir",
            str(tmp_path),
        ]
    )


def test_doctor_reports_a_detector_module_that_cannot_import(
    tmp_path: Path, monkeypatch: Any
) -> None:
    real_import = importlib.import_module

    def fake_import(name: str, package: Optional[str] = None) -> Any:
        if name == "xoxss.analysis.csp":
            raise ImportError("cannot import name 'CSPAnalyzer'")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", fake_import)
    recorder = _Recorder()

    code = run_doctor(recorder, _doctor_args(tmp_path))  # type: ignore[arg-type]

    assert code == 1, "a detector that cannot import must fail the health check"
    assert "failed to import" in recorder.text
    assert "xoxss.analysis.csp" in recorder.text


def test_doctor_passes_when_every_detector_imports(tmp_path: Path) -> None:
    recorder = _Recorder()

    code = run_doctor(recorder, _doctor_args(tmp_path))  # type: ignore[arg-type]

    assert code == 0
    assert "modules import" in recorder.text


# --------------------------------------------------------------------------- #
# A crashing detector during a scan
# --------------------------------------------------------------------------- #


class _Page:
    error = ""
    text = "<html><body><p>hello</p></body></html>"

    def header(self, name: str, default: str = "") -> str:
        return "text/html; charset=utf-8" if name.lower() == "content-type" else default


class _ExplodingDetector:
    def scan_for_hpp_vulnerabilities(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("detector is broken")


def test_a_crashing_detector_is_recorded_and_does_not_abort_the_scan(
    monkeypatch: Any,
) -> None:
    scanner = _scanner()
    scanner.extended_detectors = {"hpp": _ExplodingDetector()}

    async def fetch(_url: str, cache: bool = True) -> _Page:
        return _Page()

    monkeypatch.setattr(scanner, "fetch_page", fetch)

    asyncio.run(scanner._run_extended_surface_analysis("https://target.test/"))

    assert scanner.stats.analyzer_errors == 1
    assert scanner.stats.analyzer_failure_kinds == {"hpp": 1}
    assert "detector is broken" in scanner.diagnostics.failures[0].error
