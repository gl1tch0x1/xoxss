"""Phase 7: PoC generation gating, fresh-marker validation, lifecycle."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional

from xoxss.core.config import ScanConfig
from xoxss.core.finding import Finding
from xoxss.core.finding_db import LIFECYCLE_CONFIRMED, POC_FAILED, POC_INCONCLUSIVE, POC_VERIFIED
from xoxss.scan.poc import freshen_payload
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console


class _FakeEngine:
    def __init__(self, executed: bool = True) -> None:
        self.executed = executed
        self.navigated: List[str] = []
        self.kind = "fake-chromium"
        self.navigation_count = 0

    async def navigate(self, url: str) -> None:
        self.navigated.append(url)

    async def check_token(self, token: str, timeout: Any = None) -> Optional[Dict[str, Any]]:
        if self.executed and self.navigated and token in self.navigated[-1]:
            return {"executed": "yes", "evidence": f"js-executed: {token}"}
        return None


class _FakePool:
    def __init__(self, engine: _FakeEngine) -> None:
        self.engines = [engine]

    @asynccontextmanager
    async def borrow(self, timeout: Any = None) -> AsyncIterator[_FakeEngine]:
        yield self.engines[0]


def _scanner(tmp_path: Path) -> XSSScanner:
    config = ScanConfig(
        target="http://127.0.0.1:9/",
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


def _confirmed(tmp_path: Path, **overrides: Any) -> Finding:
    kwargs: Dict[str, Any] = dict(
        kind="Reflected XSS",
        url="http://127.0.0.1:9/search?q=hello",
        parameter="q",
        method="GET",
        payload="<img src=x onerror=/*oldtoken99*/String.fromCharCode(111,108,100,116,111,107,101,110,57,57)>",
        evidence="js-executed: oldtoken99",
        confidence="confirmed",
        source="query",
        poc_url="http://127.0.0.1:9/search?q=%3Cimg+src%3Dx+onerror%3Doldtoken99%3E",
    )
    kwargs.update(overrides)
    return Finding(**kwargs)


def test_freshen_payload_replaces_all_marker_forms() -> None:
    old_codes = ",".join(str(ord(ch)) for ch in "oldtoken99")
    payload = f"<svg onload=/*oldtoken99*/x(String.fromCharCode({old_codes}))>oldtoken99"
    fresh = freshen_payload(payload, "oldtoken99", "freshpoc123")
    assert "oldtoken99" not in fresh
    assert "/*freshpoc123*/" in fresh
    assert "freshpoc123" in fresh
    assert ",".join(str(ord(ch)) for ch in "freshpoc123") in fresh


def test_poc_generation_requires_confirmation(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    medium = _confirmed(tmp_path, confidence="medium", kind="Reflected XSS (HTTP evidence)")
    scanner._generate_poc_record(medium)
    assert medium.poc_status == ""
    assert scanner.finding_db is not None
    if scanner.finding_db:
        assert scanner.finding_db.poc_for_finding(medium.finding_id) is None

    confirmed = _confirmed(tmp_path)
    scanner._generate_poc_record(confirmed)
    assert confirmed.poc_type == "url"
    assert confirmed.poc_status == "validation_pending"
    if scanner.finding_db:
        record = scanner.finding_db.poc_for_finding(confirmed.finding_id)
        assert record is not None and record["status"] == "validation_pending"


def test_stored_and_authenticated_pocs_are_instructions_only(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    stored = _confirmed(
        tmp_path,
        kind="Stored XSS (confirmed)",
        method="POST",
        poc_url="",
        request={"headers": {"Authorization": "Bearer SECRET-TOKEN-123"}, "url": "http://127.0.0.1:9/comment"},
    )
    scanner._generate_poc_record(stored)
    assert stored.poc_type == "instructions"
    assert stored.poc_status == "generated"
    instructions = scanner._poc_instructions(stored)
    assert "127.0.0.1:9" in instructions

    authed = _confirmed(
        tmp_path,
        kind="Reflected XSS",
        method="POST",
        poc_url="",
        request={"headers": {"Authorization": "Bearer SECRET-TOKEN-123"}, "url": "http://127.0.0.1:9/comment"},
    )
    scanner._generate_poc_record(authed)
    assert authed.poc_type == "request_template"
    text = scanner._poc_instructions(authed)
    assert "SECRET-TOKEN-123" not in text
    assert "[REDACTED" in text


def test_poc_validation_verified_with_fresh_marker(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    engine = _FakeEngine(executed=True)
    scanner.pool = _FakePool(engine)  # type: ignore[assignment]
    scanner.args.no_browser = False
    finding = _confirmed(tmp_path)
    assert scanner.add_finding(finding) is True
    assert finding.poc_status == "validation_pending"

    asyncio.run(scanner._validate_pending_pocs())

    assert finding.poc_status == POC_VERIFIED
    assert finding.validated_at
    assert finding.confidence == "confirmed"
    assert engine.navigated and "oldtoken99" not in engine.navigated[-1]
    if scanner.finding_db:
        record = scanner.finding_db.poc_for_finding(finding.finding_id)
        assert record is not None and record["status"] == POC_VERIFIED


def test_failed_poc_reproduction_keeps_finding_confirmed(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    scanner.pool = _FakePool(_FakeEngine(executed=False))  # type: ignore[assignment]
    scanner.args.no_browser = False
    finding = _confirmed(tmp_path)
    assert scanner.add_finding(finding) is True
    asyncio.run(scanner._validate_pending_pocs())
    assert finding.poc_status == POC_FAILED
    assert finding in scanner.findings
    assert finding.confidence == "confirmed"


def test_poc_validation_without_browser_is_inconclusive(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    scanner.pool = None  # no_browser stays True in this config
    finding = _confirmed(tmp_path)
    assert scanner.add_finding(finding) is True
    asyncio.run(scanner._validate_pending_pocs())
    assert finding.poc_status == POC_INCONCLUSIVE
    assert finding.confidence == "confirmed"


def test_dom_source_poc_validates_via_url_substitution(tmp_path: Path) -> None:
    """Stage-built PoC URLs (fragment/DOM) must freshen in place, not rebuild."""
    scanner = _scanner(tmp_path)
    engine = _FakeEngine(executed=True)
    scanner.pool = _FakePool(engine)  # type: ignore[assignment]
    scanner.args.no_browser = False
    finding = _confirmed(
        tmp_path,
        kind="DOM XSS (runtime sink)",
        url="http://127.0.0.1:9/dom-page",
        source="dom",
        poc_url="http://127.0.0.1:9/dom-page#oldtoken99",
    )
    assert scanner.add_finding(finding) is True
    assert finding.poc_type == "url"
    asyncio.run(scanner._validate_pending_pocs())
    assert finding.poc_status == POC_VERIFIED
    navigated = engine.navigated[-1]
    assert "oldtoken99" not in navigated
    assert navigated.startswith("http://127.0.0.1:9/dom-page#")


def test_post_finding_gets_request_template_not_url_poc(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    finding = _confirmed(tmp_path, method="POST", poc_url="http://127.0.0.1:9/submit")
    scanner._generate_poc_record(finding)
    assert finding.poc_type == "request_template"
    assert finding.poc_status == "generated"


def test_poc_validation_respects_scope(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    engine = _FakeEngine(executed=True)
    scanner.pool = _FakePool(engine)  # type: ignore[assignment]
    scanner.args.no_browser = False
    finding = _confirmed(
        tmp_path,
        url="http://127.0.0.1:9/search?q=hello",
        poc_url="http://127.0.0.1:9/search?q=oldtoken99",
    )
    # Restrict scope to a different host so the finding URL is out of scope.
    from xoxss.core.scope import Scope

    scanner.scope = Scope("http://example.test/")
    assert scanner.add_finding(finding) is True
    asyncio.run(scanner._validate_pending_pocs())
    assert finding.poc_status == POC_INCONCLUSIVE
    assert engine.navigated == []


def test_oob_upgrade_syncs_database_and_poc(tmp_path: Path) -> None:
    from types import SimpleNamespace

    scanner = _scanner(tmp_path)
    blind = _confirmed(
        tmp_path,
        kind="Blind XSS (DNS callback)",
        confidence="high",
        payload="blind-payload",
        subkey="oob:marker123",
        poc_url="",
    )
    assert scanner.add_finding(blind) is True
    assert scanner.finding_db is not None
    assert scanner.finding_db.get_finding(blind.finding_id)["lifecycle"] == "pending_validation"

    registration = SimpleNamespace(
        url="http://127.0.0.1:9/comment",
        method="POST",
        parameter="comment",
        payload="blind-payload",
        callback="https://oob.example/marker123",
    )
    scanner.oob = SimpleNamespace(  # type: ignore[assignment]
        registrations={"marker123": registration},
        source=SimpleNamespace(name="fake-oob"),
    )
    hit = SimpleNamespace(
        marker="marker123",
        protocol="http",
        raw="{}",
        remote_address="203.0.113.9",
        timestamp="2026-12-11T00:00:00Z",
        full_id="marker123.oob.example",
        source="fake-oob",
    )
    scanner._confirm_oob(hit)

    assert blind.confidence == "confirmed"
    row = scanner.finding_db.get_finding(blind.finding_id)
    assert row is not None and row["lifecycle"] == "confirmed" and row["confidence"] == "confirmed"
    poc = scanner.finding_db.poc_for_finding(blind.finding_id)
    assert poc is not None and poc["poc_type"] == "instructions"


def test_revalidation_upgrades_due_candidate(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    engine = _FakeEngine(executed=True)
    scanner.pool = _FakePool(engine)  # type: ignore[assignment]
    scanner.args.no_browser = False
    # A pending candidate recorded in a previous run (DB only).
    candidate = _confirmed(
        tmp_path,
        confidence="low",
        kind="Reflected XSS (unconfirmed reflection)",
        evidence="marker reflected",
    )
    assert scanner.finding_db is not None
    scanner._record_candidate_db(candidate)
    assert scanner.finding_db.get_finding(candidate.finding_id)["lifecycle"] == "pending_validation"

    asyncio.run(scanner._revalidate_due_candidates())

    assert scanner.finding_db.get_finding(candidate.finding_id)["lifecycle"] == LIFECYCLE_CONFIRMED
    assert any(f.finding_id == candidate.finding_id and f.confidence == "confirmed" for f in scanner.findings)
