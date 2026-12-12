"""Scan-engine control flow: the evidence ladder inside ``XSSScanner.test_point``.

The dangling-markup regression lived here, so these tests pin the ladder itself:
deterministic evidence first, weaker fallbacks only afterwards, and an explicit
expectation about what must *not* happen at each step.  A scripted transport
replaces the network, so every case is exact and fast.
"""

from __future__ import annotations

import asyncio
import html
from typing import Any, Callable, List, Optional

from xoxss.cli_parser import build_parser
from xoxss.core.finding import Finding
from xoxss.scan.injection import InjectionPoint
from xoxss.scanner import (
    APP_NAME,
    DEFAULT_STATE_DIR,
    TAMPERS,
    USER_AGENT,
    VERSION,
    XSSScanner,
)
from xoxss.utils.console import Console

TARGET = "https://target.test/?q=1"

#: Dangling probes open a tag and point the attribute at a same-page fragment.
_DANGLING_PREFIXES = ("<img src='#", "<a href='#", "<form action='#")

#: Server markup a dangling attribute can swallow (>= analysis.dangling.MIN_CAPTURED).
_TRAILING = "<p>csrf_token=SECRETVALUE1234567890</p></body></html>"

#: Marker the rendered corpus payloads carry; the probe and dangling probes do not.
_CORPUS_MARKER = "__xoxss_hits"


class _Response:
    """Minimal HttpResponse stand-in: the engine reads ``text``/``error``/``header``."""

    def __init__(self, text: str = "", error: Optional[str] = None) -> None:
        self.text = text
        self.error = error
        self.status = 200

    def header(self, _name: str, default: str = "") -> str:
        return default if self.error else "text/html; charset=utf-8"


def _reflect_raw(payload: str) -> str:
    """Reflect everything verbatim, so the corpus can produce executable evidence."""
    return f"<html><body><div>{payload}</div>{_TRAILING}"


def _reflect_nothing(_payload: str) -> str:
    return "<html><body><p>static page</p></body></html>"


def _reflect_escaped(payload: str) -> str:
    """Reflect the marker but escape every delimiter: an inert reflection."""
    return f"<html><body><div>{html.escape(payload)}</div>{_TRAILING}"


def _reflect_inert(payload: str) -> str:
    """Reflect the probe, block complete tags, allow markup capture.

    ``<`` and quotes survive while ``>`` does not, which is exactly the shape
    dangling markup is for: no corpus payload can be verified as executable.
    """
    if payload.startswith(_DANGLING_PREFIXES):
        return f"<html><body><div>{payload}</div>{_TRAILING}"
    if _CORPUS_MARKER in payload:
        return "<html><body><div>blocked</div></body></html>"
    return f"<html><body><div>{payload.replace('>', '')}</div>{_TRAILING}"


class _Engine:
    """A real ``XSSScanner`` with a scripted, recording transport."""

    def __init__(
        self,
        monkeypatch: Any,
        reflect: Callable[[str], str],
        *flags: str,
    ) -> None:
        parser = build_parser(
            APP_NAME, VERSION, DEFAULT_STATE_DIR, USER_AGENT, TAMPERS.keys()
        )
        args = parser.parse_args(
            [TARGET, "--no-browser", "--no-state", "--report", "none", *flags]
        )
        self.scanner = XSSScanner(TARGET, args, Console(quiet=True))
        self.sent: List[str] = []

        async def send(_point: InjectionPoint, payload: str) -> _Response:
            self.sent.append(payload)
            return _Response(reflect(payload))

        monkeypatch.setattr(self.scanner, "send_point", send)
        self.point = InjectionPoint(
            url=TARGET, method="GET", param="q", source="query"
        )

    def run(self) -> List[Any]:
        async def _run_and_close() -> None:
            try:
                await self.scanner.test_point(self.point)
            finally:
                await self.scanner.http.close()

        asyncio.run(_run_and_close())
        return self.scanner.findings

    @property
    def kinds(self) -> List[str]:
        return [finding.kind for finding in self.scanner.findings]

    @property
    def corpus_payloads(self) -> List[str]:
        return [payload for payload in self.sent if _CORPUS_MARKER in payload]

    @property
    def dangling_payloads(self) -> List[str]:
        return [payload for payload in self.sent if payload.startswith(_DANGLING_PREFIXES)]


class _FakeAI:
    """Records whether the optional LLM fallback was consulted."""

    def __init__(self) -> None:
        self.calls = 0

    def available(self) -> bool:
        return True

    async def generate_payloads(self, **_kwargs: Any) -> List[str]:
        self.calls += 1
        return []


def test_corpus_evidence_preempts_the_dangling_fallback(monkeypatch: Any) -> None:
    """A page that can execute a payload must be reported as XSS, not capture."""
    engine = _Engine(monkeypatch, _reflect_raw)

    findings = engine.run()

    assert engine.corpus_payloads, "payload corpus never ran"
    assert engine.kinds == ["Reflected XSS (HTTP evidence)"]
    assert findings[0].confidence == "high"
    assert not engine.dangling_payloads, "dangling probe must not run after strong evidence"


def test_dangling_markup_is_the_fallback_when_only_capture_is_provable(
    monkeypatch: Any,
) -> None:
    """The case the regression broke: corpus first, then attribute capture."""
    engine = _Engine(monkeypatch, _reflect_inert)

    findings = engine.run()

    assert engine.corpus_payloads, "payload corpus never ran"
    assert [finding.kind for finding in findings] == ["Dangling Markup Injection"]
    assert findings[0].confidence == "medium"


def test_finding_reports_the_injection_context_not_the_payload_context(
    monkeypatch: Any,
) -> None:
    """The corpus payload is a ``<script>``; the injection point is ``html``."""
    engine = _Engine(monkeypatch, _reflect_raw)

    findings = engine.run()

    assert findings[0].context == "html"


def test_marker_not_reflected_stops_at_the_first_gate(monkeypatch: Any) -> None:
    engine = _Engine(monkeypatch, _reflect_nothing)

    assert engine.run() == []
    assert not engine.corpus_payloads
    assert not engine.dangling_payloads


def test_corpus_respects_the_payload_budget(monkeypatch: Any) -> None:
    engine = _Engine(monkeypatch, _reflect_raw, "--max-payloads", "2")

    engine.run()

    assert 1 <= len(engine.corpus_payloads) <= 2


def test_dangling_fallback_respects_no_dangling_markup(monkeypatch: Any) -> None:
    engine = _Engine(monkeypatch, _reflect_inert, "--no-dangling-markup")

    assert engine.run() == []


def test_inert_reflection_is_not_reported_without_opt_in(monkeypatch: Any) -> None:
    engine = _Engine(monkeypatch, _reflect_inert, "--no-dangling-markup")

    assert engine.run() == []


def test_report_reflections_is_the_only_way_an_inert_reflection_is_reported(
    monkeypatch: Any,
) -> None:
    default_engine = _Engine(monkeypatch, _reflect_escaped, "--no-dangling-markup")
    assert default_engine.run() == []
    assert default_engine.scanner.leads == []

    opt_in = _Engine(
        monkeypatch, _reflect_escaped, "--no-dangling-markup", "--report-reflections"
    )
    findings = opt_in.run()

    # The opt-in collects the inert reflection as an unverified lead — it is
    # reported, but never as a finding.
    assert findings == []
    assert [lead.kind for lead in opt_in.scanner.leads] == [
        "Reflected XSS (unconfirmed reflection)"
    ]
    assert opt_in.scanner.leads[0].confidence == "low"


def test_stop_event_prevents_corpus_requests(monkeypatch: Any) -> None:
    engine = _Engine(monkeypatch, _reflect_raw)
    engine.scanner._stop.set()

    engine.run()

    assert not engine.corpus_payloads


def test_repeated_point_yields_a_single_finding(monkeypatch: Any) -> None:
    engine = _Engine(monkeypatch, _reflect_raw)

    engine.run()
    engine.run()

    assert len(engine.scanner.findings) == 1


def test_ai_fallback_is_skipped_when_deterministic_evidence_exists(
    monkeypatch: Any,
) -> None:
    engine = _Engine(monkeypatch, _reflect_raw)
    ai = _FakeAI()
    engine.scanner.ai = ai

    engine.run()

    assert ai.calls == 0


def _finding(confidence: str) -> Finding:
    """Same finding identity, different evidence grade.

    ``evidence`` is required: ``enforce_finding_policy`` downgrades a claim that
    records no supporting evidence, which is the behaviour we want.
    """
    return Finding(
        kind="Reflected XSS",
        url=TARGET,
        parameter="q",
        method="GET",
        payload="<script>x</script>",
        evidence="marker reflected with surviving delimiters",
        confidence=confidence,
    )


def test_add_finding_upgrades_in_place_and_never_downgrades(monkeypatch: Any) -> None:
    scanner = _Engine(monkeypatch, _reflect_nothing).scanner

    assert scanner.add_finding(_finding("high")) is True
    # A weaker duplicate must be suppressed, not merged over the stronger claim.
    assert scanner.add_finding(_finding("low")) is False
    assert [finding.confidence for finding in scanner.findings] == ["high"]

    # A confirmed runtime sink replaces the HTTP lead in place.
    assert scanner.add_finding(_finding("confirmed")) is True
    assert [finding.confidence for finding in scanner.findings] == ["confirmed"]


def test_ai_fallback_runs_when_nothing_else_is_found(monkeypatch: Any) -> None:
    engine = _Engine(monkeypatch, _reflect_inert, "--no-dangling-markup")
    ai = _FakeAI()
    engine.scanner.ai = ai

    engine.run()

    assert ai.calls == 1
