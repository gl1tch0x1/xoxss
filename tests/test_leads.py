"""Unverified-candidate routing: low-confidence output is leads, not findings.

Regression coverage for the false-positive flood where inert reflections and
static pattern hits were first-class findings: they inflated counts, printed
full finding blocks, persisted into checkpoints, resurrected on resume, and
could fail runs via ``--fail-on``.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict

from xoxss.core.config import ScanConfig
from xoxss.core.finding import Finding, meets_fail_threshold
from xoxss.scanner import XSSScanner
from xoxss.tools.external import ToolRunner
from xoxss.utils.console import Console


def _scanner(tmp_path: Path, target: str = "http://127.0.0.1:9/") -> XSSScanner:
    config = ScanConfig(
        target=target,
        no_browser=True,
        no_resume=True,
        remote_payloads=False,
        payload_catalog=False,
        lazy_payloads=False,
        discover=False,
        crawl=False,
        dom=False,
        ast_analysis=False,
        check_libs=False,
        threads=1,
        concurrency=2,
        max_payloads=4,
        timeout=3,
        retries=0,
        state_dir=str(tmp_path / "state"),
    )
    return XSSScanner(config.target, config, Console(quiet=True, log_file=None))


def _finding(confidence: str, subkey: str, **overrides: Any) -> Finding:
    kwargs: Dict[str, Any] = dict(
        kind="Reflected XSS (unconfirmed reflection)",
        url="http://127.0.0.1:9/search?q=1",
        parameter="q",
        method="GET",
        payload="<img src=x onerror=alert(1)>",
        evidence="marker reflected (context=html)",
        confidence=confidence,
        subkey=subkey,
        source="test",
    )
    kwargs.update(overrides)
    return Finding(**kwargs)


def _checkpoint(scanner: XSSScanner) -> Dict[str, Any]:
    scanner.state.save(force=True)
    return json.loads(Path(scanner.state.path).read_text(encoding="utf-8"))


def test_low_confidence_candidates_route_to_leads(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    scanner.add_finding(_finding("low", "lead-1"))
    scanner.add_finding(_finding("medium", "med-1", kind="Stored XSS (persistence verified)"))
    scanner.add_finding(_finding("confirmed", "conf-1", kind="Reflected XSS"))

    assert [f.confidence for f in scanner.findings] == ["medium", "confirmed"]
    assert [lead.confidence for lead in scanner.leads] == ["low"]
    assert scanner.stats.findings == 2
    assert scanner.stats.leads == 1
    # Leads alone can never fail a run.
    assert meets_fail_threshold(scanner.findings, "any") is True  # medium+ present
    only_lead = _scanner(tmp_path, target="http://127.0.0.1:9/other")
    only_lead.add_finding(_finding("low", "lead-only"))
    assert only_lead.findings == []
    assert meets_fail_threshold(only_lead.findings, "any") is False

    checkpoint = _checkpoint(scanner)
    assert {item["confidence"] for item in checkpoint["findings"]} == {"medium", "confirmed"}
    stored_leads = checkpoint["extra"].get("leads") or []
    assert len(stored_leads) == 1
    assert stored_leads[0]["confidence"] == "low"


def test_stronger_duplicate_upgrades_lead_to_finding(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    assert scanner.add_finding(_finding("low", "dup"))
    assert scanner.leads and not scanner.findings

    assert scanner.add_finding(
        _finding("confirmed", "dup", kind="Reflected XSS", evidence="js-executed: token")
    )
    assert not scanner.leads
    assert [f.confidence for f in scanner.findings] == ["confirmed"]
    assert scanner.stats.leads == 0

    checkpoint = _checkpoint(scanner)
    assert [item["confidence"] for item in checkpoint["findings"]] == ["confirmed"]
    assert checkpoint["extra"].get("leads") == []


def test_weaker_duplicate_never_downgrades_a_finding(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    assert scanner.add_finding(
        _finding("confirmed", "dup2", kind="Reflected XSS", evidence="js-executed: token")
    )
    assert not scanner.add_finding(_finding("low", "dup2"))
    assert [f.confidence for f in scanner.findings] == ["confirmed"]
    assert scanner.leads == []


def test_resume_restores_legacy_lows_as_leads_not_findings(tmp_path: Path) -> None:
    target = "http://127.0.0.1:9/legacy"
    first = _scanner(tmp_path, target=target)
    # Simulate an older checkpoint that stored the lead inside findings.
    first.state.findings = [_finding("low", "legacy").to_dict()]
    first.state.save(force=True)

    resumed = _scanner(tmp_path, target=target)
    assert resumed.state.load()
    resumed._load_state()

    assert resumed.findings == []
    assert [lead.confidence for lead in resumed.leads] == ["low"]
    assert resumed.stats.findings == 0
    assert resumed.stats.leads == 1
    # The checkpoint is pruned so the separation survives the next save.
    assert resumed.state.findings == []
    assert len(resumed.state.extra.get("leads") or []) == 1


def test_json_report_separates_leads_from_findings(tmp_path: Path) -> None:
    from xoxss.reports.json import report_payload

    scanner = _scanner(tmp_path)
    scanner.add_finding(_finding("low", "rep-lead"))
    scanner.add_finding(_finding("confirmed", "rep-conf", kind="Reflected XSS"))

    payload = report_payload(scanner)
    assert payload["findings_total"] == 1
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["confidence"] == "confirmed"
    assert payload["leads_total"] == 1
    assert len(payload["leads"]) == 1
    assert payload["leads"][0]["confidence"] == "low"
    assert payload["stats"]["leads"] == 1


def test_smart_rate_limiter_does_not_collapse_on_answered_requests() -> None:
    """404-heavy probing must not drag the adaptive rate to the floor.

    Regression: 4xx counted as failures and limiter waits fed the
    response-time signal, collapsing --god scans to ~1 req/s with
    multi-second queued waits per request.
    """
    from xoxss.analysis.rate_limit import SmartRateLimiter

    limiter = SmartRateLimiter(initial_rate=10.0)
    for _ in range(200):
        limiter.record_request(success=True, elapsed=0.01)
    assert limiter.current_rate >= 10.0

    # And the windowed error rate recovers once a failure burst ages out.
    burst = SmartRateLimiter(initial_rate=10.0)
    for _ in range(50):
        burst.record_request(success=False, elapsed=0.01)
    assert burst.get_stats().error_rate == 1.0
    for _ in range(150):
        burst.record_request(success=True, elapsed=0.01)
    burst._adjust_rate()
    assert burst.get_stats().error_rate < 0.3


def test_browser_rejected_reflection_is_a_lead_not_a_medium_finding() -> None:
    """Browser loaded the PoC and nothing executed: rejection evidence."""
    from xoxss.core.finding import reflection_confidence
    from xoxss.scan.reflection import ReflectionInfo

    info = ReflectionInfo(
        reflected=True,
        executable=True,
        context="html",
        raw_specials=["<", ">", '"', "'"],
    )
    confidence, _rationale, _detail = reflection_confidence(
        info, requested=True, available=True, content_type="text/html; charset=utf-8"
    )
    assert confidence == "low"


def test_js_secret_pattern_hits_are_leads(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    secret = type(
        "S",
        (),
        {
            "severity": "critical",
            "kind": "aws-key",
            "value": "AKIAIOSFODNN7EXAMPLE",
            "masked": lambda self: "AKIA****MPLE",
            "context": "const k = 'AKIAIOSFODNN7EXAMPLE'",
            "line": 4,
        },
    )()
    scanner._record_secret("http://127.0.0.1:9/app.js", secret)
    assert scanner.findings == []
    assert [lead.kind for lead in scanner.leads] == ["JavaScript secret exposure"]
    assert scanner.leads[0].confidence == "low"
    assert "AKIAIOSFODNN7EXAMPLE" not in scanner.leads[0].evidence


def test_tool_runner_times_out_a_wedged_child() -> None:
    """The deadline must cover stream collection, not just proc.wait()."""
    runner = ToolRunner(Console(quiet=True, log_file=None), timeout=30.0)
    runner.which = lambda name: sys.executable  # type: ignore[method-assign]
    started = time.monotonic()
    result = asyncio.run(
        runner.run("python", ["-c", "import time; time.sleep(60)"], timeout=1.5)
    )
    assert result.timed_out is True
    assert result.returncode == -1
    assert time.monotonic() - started < 20
