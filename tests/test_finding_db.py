"""Phase 6: temporary candidate-finding database and validation lifecycle."""

from __future__ import annotations

from pathlib import Path

import pytest

from xoxss.core.config import ScanConfig
from xoxss.core.finding import Finding
from xoxss.core.finding_db import (
    LIFECYCLE_CONFIRMED,
    LIFECYCLE_EXPIRED,
    LIFECYCLE_INCONCLUSIVE,
    LIFECYCLE_PENDING,
    LIFECYCLE_REJECTED,
    POC_VERIFIED,
    FindingDB,
    lifecycle_for,
)
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console


def _row(db: "FindingDB | None", finding_id: str) -> dict:
    assert db is not None
    row = db.get_finding(finding_id)
    assert row is not None
    return row


def _finding(confidence: str = "low", kind: str = "Reflected XSS (unconfirmed reflection)", **overrides: object) -> Finding:
    kwargs: dict = dict(
        kind=kind,
        url="http://127.0.0.1:9/search?q=1",
        parameter="q",
        method="GET",
        payload="<img src=x onerror=alert(1)>",
        evidence="marker reflected",
        confidence=confidence,
        source="test",
    )
    kwargs.update(overrides)
    return Finding(**kwargs)


def test_lifecycle_derivation() -> None:
    assert lifecycle_for(_finding("confirmed")) == LIFECYCLE_CONFIRMED
    assert lifecycle_for(_finding("low")) == LIFECYCLE_PENDING
    rejected = _finding(
        "low",
        detail="Browser verification attempted but did not confirm execution",
    )
    assert lifecycle_for(rejected) == LIFECYCLE_REJECTED


def test_record_and_transitions(tmp_path: Path) -> None:
    db = FindingDB(str(tmp_path / "findings.db"))
    finding = _finding("low")
    assert db.record_finding(finding) == LIFECYCLE_PENDING
    row = _row(db, finding.finding_id)
    assert row is not None and row["lifecycle"] == LIFECYCLE_PENDING

    # Illegal jump pending -> (nothing terminal except via allowed set)
    assert db.transition(finding.finding_id, LIFECYCLE_CONFIRMED, "manual proof") is True
    # Confirmed is terminal for transition()
    assert db.transition(finding.finding_id, LIFECYCLE_REJECTED) is False
    assert _row(db, finding.finding_id)["lifecycle"] == LIFECYCLE_CONFIRMED

    history = db.history(finding.finding_id)
    assert [h["to_state"] for h in history] == [LIFECYCLE_PENDING, LIFECYCLE_CONFIRMED]


def test_stronger_evidence_upgrades_and_supersedes(tmp_path: Path) -> None:
    db = FindingDB(str(tmp_path / "findings.db"))
    lead = _finding("low")
    db.record_finding(lead)
    # Same finding family => same stable identity; stronger evidence upgrades
    # the existing row in place.
    confirmed = _finding("confirmed", kind="Reflected XSS", evidence="js-executed: token")
    assert confirmed.finding_id == lead.finding_id
    assert db.record_finding(confirmed) == LIFECYCLE_CONFIRMED
    assert _row(db, lead.finding_id)["confidence"] == "confirmed"
    # A weaker re-record must not downgrade the confirmed row.
    weaker = _finding("low", kind="Reflected XSS")
    db.record_finding(weaker)
    assert _row(db, confirmed.finding_id)["lifecycle"] == LIFECYCLE_CONFIRMED
    # Distinct weaker candidate superseded by the confirmed one.
    other = _finding("low", parameter="other")
    db.record_finding(other)
    assert db.supersede(other.finding_id, confirmed.finding_id) is True
    assert _row(db, other.finding_id)["lifecycle"] == LIFECYCLE_REJECTED


def test_persistence_across_instances_and_recovery(tmp_path: Path) -> None:
    path = str(tmp_path / "findings.db")
    first = FindingDB(path)
    finding = _finding("medium", kind="Stored XSS (persistence verified)")
    first.record_finding(finding)

    second = FindingDB(path)
    row = second.get_finding(finding.finding_id)
    assert row is not None
    assert row["confidence"] == "medium"
    assert second.counts() == {LIFECYCLE_PENDING: 1}


def test_due_candidates_attempts_and_backoff(tmp_path: Path) -> None:
    db = FindingDB(str(tmp_path / "findings.db"))
    finding = _finding("low")
    db.record_finding(finding)
    assert [r["finding_id"] for r in db.due_candidates(limit=5)] == [finding.finding_id]

    outcome = db.record_attempt(finding.finding_id, LIFECYCLE_INCONCLUSIVE, "browser unavailable", backoff_seconds=3600)
    assert outcome == LIFECYCLE_INCONCLUSIVE
    row = _row(db, finding.finding_id)
    assert row["attempts"] == 1
    assert row["next_attempt_at"]  # backoff scheduled
    # Not due again until the backoff instant passes.
    assert db.due_candidates(limit=5) == []

    assert db.record_attempt(finding.finding_id, LIFECYCLE_REJECTED, "browser rejected") == LIFECYCLE_REJECTED
    assert db.due_candidates(limit=5) == []


def test_expire_stale_sweep(tmp_path: Path) -> None:
    db = FindingDB(str(tmp_path / "findings.db"))
    stale = _finding("low", timestamp="2020-01-01T00:00:00Z")
    fresh = _finding("low", subkey="fresh")
    db.record_finding(stale)
    db.record_finding(fresh)
    assert db.expire_stale(retention_days=30) == 1
    assert _row(db, stale.finding_id)["lifecycle"] == LIFECYCLE_EXPIRED
    assert _row(db, fresh.finding_id)["lifecycle"] == LIFECYCLE_PENDING


def test_poc_records_preserve_history(tmp_path: Path) -> None:
    db = FindingDB(str(tmp_path / "findings.db"))
    finding = _finding("confirmed", kind="Reflected XSS")
    db.record_finding(finding)
    poc_id = db.record_poc(
        finding.finding_id,
        {
            "poc_type": "url",
            "status": "generated",
            "original_payload": finding.payload,
            "reproduction_url": finding.poc_url,
        },
    )
    generated = db.poc_for_finding(finding.finding_id)
    assert generated is not None and generated["status"] == "generated"
    assert db.update_poc_status(poc_id, POC_VERIFIED, browser_metadata="chromium test", detail="marker observed") is True
    poc = db.poc_for_finding(finding.finding_id)
    assert poc is not None and poc["status"] == POC_VERIFIED
    assert poc["validated_at"]
    events = [h["event"] for h in db.history(finding.finding_id)]
    assert "poc_generated" in events and "poc_validation" in events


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


def test_scanner_records_candidates_and_supersession(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    assert scanner.finding_db is not None
    lead = _finding("low", subkey="dup")
    assert scanner.add_finding(lead) is True
    assert _row(scanner.finding_db, lead.finding_id)["lifecycle"] == LIFECYCLE_PENDING

    confirmed = _finding("confirmed", kind="Reflected XSS", subkey="dup", evidence="js-executed: t")
    assert scanner.add_finding(confirmed) is True
    assert scanner.findings[0].confidence == "confirmed"
    assert _row(scanner.finding_db, confirmed.finding_id)["lifecycle"] == LIFECYCLE_CONFIRMED
    # Same finding identity: the single DB row was upgraded in place.
    assert lead.finding_id == confirmed.finding_id
    assert _row(scanner.finding_db, lead.finding_id)["confidence"] == "confirmed"

    # The DB file lives in the per-target report tree and survives a fresh handle.
    assert scanner.target_report_dir is not None
    db_file = scanner.target_report_dir / "temp" / "findings.db"
    assert db_file.is_file()
    reopened = FindingDB(str(db_file))
    assert _row(reopened, confirmed.finding_id)["lifecycle"] == LIFECYCLE_CONFIRMED


@pytest.mark.parametrize("state", [LIFECYCLE_PENDING, LIFECYCLE_INCONCLUSIVE])
def test_due_candidates_respect_attempt_cap(tmp_path: Path, state: str) -> None:
    db = FindingDB(str(tmp_path / "findings.db"))
    finding = _finding("low")
    db.record_finding(finding)
    if state == LIFECYCLE_INCONCLUSIVE:
        db.transition(finding.finding_id, LIFECYCLE_INCONCLUSIVE, "transient")
    for _ in range(3):
        db.record_attempt(finding.finding_id, LIFECYCLE_INCONCLUSIVE, "timeout", backoff_seconds=0)
    assert db.due_candidates(limit=5) == []
