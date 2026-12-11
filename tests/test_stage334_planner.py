"""Stage 3.3.4: planner authority, context-aware selection and accounting.

These tests exercise the *runtime* behaviour the stage is meant to prove, not
the individual classes in isolation:

* the candidate scheduler is the execution-order authority (ordering,
  duplicate suppression, per-endpoint/per-parameter caps, rotation, deferral
  that survives a resume);
* test selection is context-aware and minimal, and every selection records
  *why* it ran;
* browser wall-clock is reserved, charged monotonically and released on
  success, timeout, crash and cancellation;
* the scan-wide deadline propagates to requests and records an explicit
  outcome;
* baselines are keyed on hashed identity fingerprints, age out, and are never
  auto-replayed for state-changing requests;
* evidence gates keep unverified reflections out of "confirmed".

Everything runs against loopback fixtures or plain objects.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import parse_qs, urlsplit

import pytest

from benchmarks.fixture_server import json_script
from benchmarks.run_benchmark import load_cases, load_ground_truth, validate_ground_truth
from xoxss.core.budget import BudgetLedger, BudgetLimits
from xoxss.core.config import ScanConfig
from xoxss.core.finding import Finding
from xoxss.scan.payloads import DEFAULT_PAYLOADS
from xoxss.scan.differential import (
    BaselineManager,
    BaselineRecord,
    CandidateInvestigationPlanner,
    CandidatePrioritizer,
    CandidateScheduler,
)
from xoxss.scan.injection import InjectionPoint
from xoxss.scan.reflection import ReflectionInfo, analyze_reflection
from xoxss.scan.test_plan import build_test_plan
from xoxss.scanner import XSSScanner, fingerprint_identity
from xoxss.utils.console import Console


# --------------------------------------------------------------------------- #
# Fixture
# --------------------------------------------------------------------------- #


class PlannerFixtureHandler(BaseHTTPRequestHandler):
    """Three independent injection points on one endpoint, plus a JSON one."""

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        value = params.get("q", [""])[0]
        if parsed.path == "/slow":
            # Deliberately slower than the wall-clock budget under test, so a
            # scan deadline must cancel the in-flight request, not merely
            # refuse to start the next one.
            time.sleep(1.5)
            body = f"<main>Result: {value}</main>"
            ctype = "text/html; charset=utf-8"
        elif parsed.path == "/multi":
            name = params.get("name", [""])[0]
            note = params.get("note", [""])[0]
            body = (
                "<main>"
                f"<p>Search: {value}</p>"
                f"<input name='name' value='{name}'>"
                f"<section>{note}</section>"
                "</main>"
            )
            ctype = "text/html; charset=utf-8"
        elif parsed.path == "/json":
            body = json.dumps({"q": value})
            ctype = "application/json"
        else:
            body = f"<main>Result: {value}</main>"
            ctype = "text/html; charset=utf-8"
        payload = body.encode("utf-8", "replace")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, _format: str, *_args: Any) -> None:
        return


@pytest.fixture
def planner_server() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), PlannerFixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def make_config(target: str, tmp_path: Path, **overrides: Any) -> ScanConfig:
    base: Dict[str, Any] = dict(
        no_browser=True,
        no_state=True,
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
        max_payloads=8,
        timeout=3,
        retries=0,
        confirm="http",
        state_dir=str(tmp_path / "state"),
    )
    base.update(overrides)
    return ScanConfig(target=target, **base)


def build_scanner(config: ScanConfig) -> XSSScanner:
    return XSSScanner(config.target, config, Console(quiet=True, log_file=None))


# --------------------------------------------------------------------------- #
# 1. Planner / scheduler authority
# --------------------------------------------------------------------------- #


def test_scheduler_orders_by_priority_then_score_then_source() -> None:
    scheduler = CandidateScheduler()
    scheduler.submit(
        candidate_id="low", endpoint="https://t/a", method="GET",
        parameter="q", source="header", score=10, priority="low",
    )
    scheduler.submit(
        candidate_id="high", endpoint="https://t/b", method="GET",
        parameter="q", source="query", score=90, priority="high",
    )
    scheduler.submit(
        candidate_id="mid", endpoint="https://t/c", method="GET",
        parameter="q", source="query", score=50, priority="medium",
    )

    ordered = [c.candidate_id for c in scheduler.ordered()]
    assert ordered == ["high", "mid", "low"]
    # Ordering must be explainable: every candidate exposes the fields that
    # produced its rank.
    assert all(isinstance(c.sort_key(), tuple) for c in scheduler.ordered())


def test_scheduler_suppresses_duplicate_candidates() -> None:
    scheduler = CandidateScheduler()
    first = scheduler.submit(
        candidate_id="c1", endpoint="https://t", method="GET",
        parameter="q", source="query",
    )
    duplicate = scheduler.submit(
        candidate_id="c1", endpoint="https://t", method="GET",
        parameter="q", source="query",
    )
    assert first is not None
    assert duplicate is None
    assert scheduler.stats()["duplicates"] == 1
    assert scheduler.stats()["total"] == 1


def test_scheduler_enforces_endpoint_and_parameter_caps() -> None:
    scheduler = CandidateScheduler(max_per_endpoint=1, max_per_param=1)
    for cid, param in (("a", "q"), ("b", "q"), ("c", "note")):
        scheduler.submit(
            candidate_id=cid, endpoint="https://t/multi", method="GET",
            parameter=param, source="query",
        )

    admitted, reason = scheduler.admit("a")
    assert admitted is True

    rejected, reason = scheduler.admit("b")
    assert rejected is False
    assert reason in {"endpoint_limit", "parameter_limit"}

    rejected, reason = scheduler.admit("c")
    assert rejected is False
    assert reason in {"endpoint_limit", "parameter_limit"}

    # A rejected candidate is not destroyed: it stays queryable and deferred.
    assert scheduler.get("b") is not None


def test_scheduler_rotates_away_from_a_dominant_endpoint() -> None:
    scheduler = CandidateScheduler(max_consecutive_per_endpoint=2)
    for cid in ("a1", "a2", "a3"):
        scheduler.submit(
            candidate_id=cid, endpoint="https://t/a", method="GET",
            parameter="q", source="query",
        )
    scheduler.submit(
        candidate_id="b1", endpoint="https://t/b", method="GET",
        parameter="q", source="query",
    )

    assert scheduler.admit("a1")[0] is True
    assert scheduler.admit("a2")[0] is True
    # Third consecutive investigation on the same endpoint must rotate while
    # another endpoint still has queued work.
    rotated, reason = scheduler.admit("a3")
    assert rotated is False
    assert reason == "rotation"
    assert scheduler.admit("b1")[0] is True


def test_scheduler_state_round_trips_and_recovers_deferrals() -> None:
    scheduler = CandidateScheduler(max_per_endpoint=1)
    scheduler.submit(
        candidate_id="a", endpoint="https://t/a", method="GET",
        parameter="q", source="query",
    )
    scheduler.submit(
        candidate_id="b", endpoint="https://t/a", method="GET",
        parameter="name", source="query",
    )
    assert scheduler.admit("a")[0] is True
    scheduler.defer("b", "endpoint_limit", stage="payload")

    exported = scheduler.export_state()
    restored = CandidateScheduler(max_per_endpoint=1)
    restored.import_state(exported)

    # The cap survives the restart: the same candidate is rejected again.
    assert restored.get("a") is not None
    assert restored.get("b") is not None
    assert restored.get("b").state == "deferred"  # type: ignore[union-attr]
    assert restored.admit("a")[0] is False
    assert restored.stats()["endpoint_investigated"]["https://t/a"] == 1

    # Transient (budget / low-signal) deferrals become eligible again, while
    # cap-driven deferrals keep their restored counters.
    transient = CandidateScheduler()
    transient.submit(
        candidate_id="c", endpoint="https://t/c", method="GET",
        parameter="q", source="query",
    )
    transient.defer("c", "low_signal", stage="canary")
    assert transient.requeue_deferred(reasons={"low_signal"}) == 1
    assert transient.get("c").state == "queued"  # type: ignore[union-attr]
    assert transient.requeue_deferred(reasons={"endpoint_limit"}) == 0


def test_planner_decisions_never_claim_vulnerability_confirmation() -> None:
    prioritizer = CandidatePrioritizer()
    planner = CandidateInvestigationPlanner()
    score = prioritizer.score(
        endpoint="https://t", parameter="q", source="query",
        context="html", reflected=True, baseline_valid=True,
    )
    decision = planner.plan(score, budget_remaining=10, has_browser=True, context_evidence=True)
    assert decision.action == "investigate"
    # The planner controls flow only; it never supplies a confidence verdict.
    assert not hasattr(decision, "confidence")
    assert decision.next_stage in {"targeted_context_test", "browser_verify_candidate"}


# --------------------------------------------------------------------------- #
# 2. Planner authority inside a real scan
# --------------------------------------------------------------------------- #


def test_planner_cap_limits_investigations_without_losing_the_finding(
    planner_server: str, tmp_path: Path
) -> None:
    url = planner_server + "/multi?q=hello&name=hello&note=hello"
    config = make_config(
        url, tmp_path, max_investigations_per_endpoint=1, no_planner=False
    )
    scanner = build_scanner(config)
    findings = asyncio.run(scanner.run())

    stats = scanner.scheduler.stats()
    assert stats["total"] == 3
    assert stats["states"].get("investigated") == 1
    assert stats["states"].get("deferred") == 2
    # The cap reduced work but the endpoint still yielded a finding.
    assert findings

    deferred = scanner.scheduler.export_state()["deferred"]
    assert {entry["reason"] for entry in deferred} == {"endpoint_limit"}
    assert all(entry["state"] == "deferred" for entry in deferred)
    assert scanner.scheduler.stats()["deferred_reasons"] == {"endpoint_limit": 2}


def test_planner_disabled_investigates_every_candidate(
    planner_server: str, tmp_path: Path
) -> None:
    url = planner_server + "/multi?q=hello&name=hello&note=hello"
    config = make_config(
        url, tmp_path, max_investigations_per_endpoint=1, no_planner=True
    )
    scanner = build_scanner(config)
    findings = asyncio.run(scanner.run())

    stats = scanner.scheduler.stats()
    assert stats["states"].get("investigated") == 3
    assert stats["states"].get("deferred", 0) == 0
    assert len(findings) == 3


def test_scan_records_a_context_aware_test_plan_with_a_reason(
    planner_server: str, tmp_path: Path
) -> None:
    config = make_config(planner_server + "/reflect?q=hello", tmp_path)
    scanner = build_scanner(config)
    asyncio.run(scanner.run())

    assert scanner.test_plans, "the scan must record why each test stage ran"
    plan = scanner.test_plans[-1]
    assert plan["context"] in {"html", "attr_double", "attr_single", "attr_unquoted"}
    assert "targeted_payloads" in plan["stages"]
    assert plan["reason"].startswith("observed ")
    assert plan["executable"] is True
    # A JSON reflection must never justify payload spraying.
    json_plan = build_test_plan("json", reflected=True, content_type="application/json")
    assert "targeted_payloads" not in json_plan.stages
    assert json_plan.browser_justified is False


# --------------------------------------------------------------------------- #
# 3. Context-aware minimal test selection
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("context", "must_include", "must_exclude"),
    [
        ("html", ["char_matrix", "polyglot", "dangling", "dom_insertion"], []),
        ("attr_double", ["char_matrix", "polyglot"], ["dangling"]),
        ("script", ["char_matrix", "script_execution"], ["dangling"]),
        ("style", ["char_matrix"], ["polyglot", "dangling"]),
        ("url", ["char_matrix", "url_scheme"], ["dangling"]),
        ("json", [], ["targeted_payloads", "browser_verify"]),
        ("comment", ["targeted_payloads"], ["char_matrix"]),
        ("unknown", [], ["targeted_payloads"]),
    ],
)
def test_test_plan_is_minimal_for_the_observed_context(
    context: str, must_include: List[str], must_exclude: List[str]
) -> None:
    plan = build_test_plan(context, reflected=True)
    for stage in must_include:
        assert plan.allows(stage), f"{context} should allow {stage}"
    for stage in must_exclude:
        assert not plan.allows(stage), f"{context} should not allow {stage}"
    assert plan.reason, "every selection records why it ran"


def test_unreflected_marker_produces_no_test_plan() -> None:
    plan = build_test_plan("html", reflected=False)
    assert plan.stages == []
    assert plan.browser_justified is False
    assert "no marker reflection" in plan.reason


def test_post_context_can_justify_a_stored_follow_up() -> None:
    plan = build_test_plan("html", reflected=True, is_post=True, stored=True)
    assert plan.allows("stored")
    plan = build_test_plan("html", reflected=True, is_post=True, stored=False)
    assert not plan.allows("stored")


# --------------------------------------------------------------------------- #
# 4. Browser wall-clock accounting
# --------------------------------------------------------------------------- #


def test_browser_lease_is_reserved_charged_and_released() -> None:
    async def run() -> None:
        ledger = BudgetLedger(BudgetLimits(max_browser_seconds=10.0))
        lease = await ledger.acquire_browser_lease(2.0)
        assert lease is not None
        snap = ledger.snapshot()
        assert snap["browser_reserved_seconds"] == pytest.approx(2.0)
        assert snap["browser_seconds"] == 0.0

        charged = await ledger.settle_browser_lease(lease, 1.25)
        assert charged == pytest.approx(1.25)
        snap = ledger.snapshot()
        assert snap["browser_reserved_seconds"] == 0.0
        assert snap["browser_seconds"] == pytest.approx(1.25)
        # Only measured elapsed time is charged, never the whole reservation.
        assert snap["browser_seconds"] < 2.0

        released = await ledger.acquire_browser_lease(1.0)
        assert released is not None
        await ledger.release_browser_lease(released)
        assert ledger.snapshot()["browser_reserved_seconds"] == 0.0
        assert ledger.snapshot()["browser_seconds"] == pytest.approx(1.25)

    asyncio.run(run())


def test_concurrent_browser_leases_cannot_overshoot_the_cap() -> None:
    async def run() -> None:
        ledger = BudgetLedger(BudgetLimits(max_browser_seconds=1.0))
        first = await ledger.acquire_browser_lease(0.7)
        second = await ledger.acquire_browser_lease(0.7)
        third = await ledger.acquire_browser_lease(0.7)
        assert first is not None
        assert second is not None
        # The reservation window is capped at what is left, so two concurrent
        # jobs can never jointly exceed the configured budget.
        assert third is None
        assert ledger.snapshot()["browser_reserved_seconds"] == pytest.approx(1.0)
        assert ledger.snapshot()["denied"] >= 1

        await ledger.settle_browser_lease(first, 0.1)
        await ledger.settle_browser_lease(second, 0.1)
        assert ledger.snapshot()["browser_reserved_seconds"] == 0.0

    asyncio.run(run())


def test_confirm_in_browser_charges_measured_time_and_releases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanner = build_scanner(make_config("https://target.test/?q=1", tmp_path))
    point = InjectionPoint(url="https://target.test/?q=1", method="GET", param="q")
    info = ReflectionInfo(reflected=True, context="html", executable=True)

    async def slow_impl(*_args: Any, **_kwargs: Any) -> Optional[Finding]:
        await asyncio.sleep(0.05)
        return None

    monkeypatch.setattr(scanner, "_confirm_in_browser_impl", slow_impl)

    async def run() -> None:
        result = await scanner.confirm_in_browser(
            point, "<img src=x>", "zxdeadbeef", info, "text/html"
        )
        assert result is None
        snap = scanner.budget.snapshot()
        assert snap["browser_reserved_seconds"] == 0.0
        assert snap["browser_seconds"] >= 0.04

    asyncio.run(run())


def test_confirm_in_browser_refuses_once_the_wall_deadline_passed(
    tmp_path: Path,
) -> None:
    scanner = build_scanner(
        make_config("https://target.test/?q=1", tmp_path, max_wall_seconds=1e-9)
    )
    assert scanner.budget.deadline_exceeded() is True
    point = InjectionPoint(url="https://target.test/?q=1", method="GET", param="q")
    info = ReflectionInfo(reflected=True, context="html", executable=True)

    result = asyncio.run(
        scanner.confirm_in_browser(point, "<img src=x>", "zxdeadbeef", info, "text/html")
    )
    assert result is None
    snap = scanner.budget.snapshot()
    assert snap["browser_reserved_seconds"] == 0.0
    assert snap["browser_seconds"] == 0.0


def test_confirm_in_browser_releases_the_lease_when_the_job_crashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanner = build_scanner(make_config("https://target.test/?q=1", tmp_path))
    point = InjectionPoint(url="https://target.test/?q=1", method="GET", param="q")
    info = ReflectionInfo(reflected=True, context="html", executable=True)

    async def boom(*_args: Any, **_kwargs: Any) -> Optional[Finding]:
        raise RuntimeError("browser worker crashed")

    monkeypatch.setattr(scanner, "_confirm_in_browser_impl", boom)

    async def run() -> None:
        result = await scanner.confirm_in_browser(
            point, "<img src=x>", "zxdeadbeef", info, "text/html"
        )
        assert result is None
        assert scanner.budget.snapshot()["browser_reserved_seconds"] == 0.0

    asyncio.run(run())


# --------------------------------------------------------------------------- #
# 5. Scan-wide wall-clock deadline
# --------------------------------------------------------------------------- #


def test_wall_clock_deadline_is_monotonic_and_blocks_requests() -> None:
    async def run() -> None:
        ledger = BudgetLedger(BudgetLimits(max_wall_seconds=0.05))
        assert ledger.remaining_wall_seconds() is not None
        assert ledger.deadline_exceeded() is False
        assert await ledger.try_charge_request(host="h") is True

        await asyncio.sleep(0.06)
        assert ledger.deadline_exceeded() is True
        assert ledger.remaining_wall_seconds() == 0.0
        assert await ledger.try_charge_request(host="h") is False
        assert ledger.snapshot()["denied"] >= 1

    asyncio.run(run())


def test_scan_records_an_explicit_deadline_outcome(
    planner_server: str, tmp_path: Path
) -> None:
    scanner = build_scanner(
        make_config(
            planner_server + "/reflect?q=hello",
            tmp_path,
            max_wall_seconds=1e-9,
        )
    )
    asyncio.run(scanner.run())
    assert scanner.outcome == "deadline_exceeded"


def test_completed_scan_records_its_outcome(planner_server: str, tmp_path: Path) -> None:
    scanner = build_scanner(make_config(planner_server + "/reflect?q=hello", tmp_path))
    asyncio.run(scanner.run())
    assert scanner.outcome == "completed"


# --------------------------------------------------------------------------- #
# 6. Budget: per-host / per-point / confirmation reserve
# --------------------------------------------------------------------------- #


def test_per_host_and_per_point_caps_are_enforced() -> None:
    async def run() -> None:
        ledger = BudgetLedger(
            BudgetLimits(max_requests_per_host=2, max_requests_per_point=1)
        )
        assert await ledger.try_charge_request(host="a.test", point_key="p1") is True
        # Same point again: the per-point cap fires first.
        assert await ledger.try_charge_request(host="a.test", point_key="p1") is False
        assert await ledger.try_charge_request(host="a.test", point_key="p2") is True
        # Same host, third distinct point: the per-host cap fires.
        assert await ledger.try_charge_request(host="a.test", point_key="p3") is False
        # A different host is unaffected.
        assert await ledger.try_charge_request(host="b.test", point_key="p4") is True

        snap = ledger.snapshot()
        assert snap["per_host"] == {"a.test": 2, "b.test": 1}
        assert snap["per_point"] == {"p1": 1, "p2": 1, "p4": 1}

    asyncio.run(run())


def test_confirmation_reserve_is_not_consumed_by_discovery() -> None:
    async def run() -> None:
        ledger = BudgetLedger(BudgetLimits(max_requests=4, reserve_for_confirmation=2))
        assert await ledger.try_charge_request(host="h", test_id="d1")
        assert await ledger.try_charge_request(host="h", test_id="d2")
        assert not await ledger.try_charge_request(host="h", test_id="d3")
        assert await ledger.try_charge_request(host="h", test_id="c1", confirmation=True)
        assert await ledger.try_charge_request(host="h", test_id="c2", confirmation=True)

    asyncio.run(run())


# --------------------------------------------------------------------------- #
# 7. Baseline lifecycle
# --------------------------------------------------------------------------- #


def _baseline(key: str, **overrides: Any) -> BaselineRecord:
    fields: Dict[str, Any] = dict(
        baseline_id="b1",
        key=key,
        endpoint="https://t/?q=1",
        method="GET",
        parameter="q",
        source="baseline_get",
        valid=True,
        captured_monotonic=time.monotonic(),
    )
    fields.update(overrides)
    return BaselineRecord(**fields)  # type: ignore[arg-type]


def test_baseline_key_uses_hashed_identity_fingerprints() -> None:
    manager = BaselineManager()
    anon = manager.make_key(
        method="GET", url="https://t/?q=1", parameter="q",
        auth_profile=fingerprint_identity("cookies=session=secret"),
        session_fingerprint=fingerprint_identity("session=secret"),
        header_fingerprint=fingerprint_identity("authorization=Bearer secret"),
    )
    other = manager.make_key(
        method="GET", url="https://t/?q=1", parameter="q",
        auth_profile=fingerprint_identity("cookies=session=other"),
        session_fingerprint=fingerprint_identity("session=other"),
        header_fingerprint=fingerprint_identity("authorization=Bearer other"),
    )
    assert anon != other
    # Key material is a digest: no plaintext credential ever appears in it.
    assert "secret" not in anon
    assert len(anon) == 16

    manager.store(_baseline(anon))
    assert manager.get(anon) is not None
    assert manager.get(other) is None


def test_baseline_expires_by_age() -> None:
    manager = BaselineManager()
    key = manager.make_key(method="GET", url="https://t/", parameter="q")
    manager.store(_baseline(key, captured_monotonic=time.monotonic() - 120))
    # No age limit: still usable.
    assert manager.get(key, max_age_seconds=0) is not None
    # With a 60s limit it is stale, and the record is marked expired rather
    # than silently reused.
    assert manager.get(key, max_age_seconds=60) is None
    assert manager._records[key].invalid_reason == "baseline_expired"


def test_identity_change_invalidates_live_baselines() -> None:
    manager = BaselineManager()
    key = manager.make_key(
        method="GET", url="https://t/", parameter="q",
        auth_profile="a", session_fingerprint="s1", header_fingerprint="h1",
    )
    manager.store(
        _baseline(key, auth_profile="a", session_fingerprint="s1", header_fingerprint="h1")
    )
    assert manager.get(key) is not None

    manager.invalidate_auth(auth_profile="b")
    assert manager.get(key) is None
    assert manager._records[key].invalid_reason == "auth_changed"

    manager.store(
        _baseline(key, auth_profile="a", session_fingerprint="s1", header_fingerprint="h1")
    )
    manager.invalidate_header(header_fingerprint="h2")
    assert manager.get(key) is None
    assert manager._records[key].invalid_reason == "header_changed"


def test_post_baseline_is_never_auto_captured(
    planner_server: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanner = build_scanner(make_config(planner_server + "/reflect?q=hello", tmp_path))
    point = InjectionPoint(
        url=planner_server + "/reflect?q=hello", method="POST", param="q",
        source="form",
    )

    async def must_not_be_called(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("a state-changing request must never be replayed")

    monkeypatch.setattr(scanner.http, "get", must_not_be_called)

    async def run() -> None:
        snapshot, _baseline_id, source, usable = await scanner._get_baseline_snapshot(point)
        assert snapshot is None
        assert usable is False
        assert source in {"none", "error"}

    asyncio.run(run())


def test_get_baseline_is_reused_once_captured(
    planner_server: str, tmp_path: Path
) -> None:
    scanner = build_scanner(make_config(planner_server + "/reflect?q=hello", tmp_path))
    point = InjectionPoint(
        url=planner_server + "/reflect?q=hello", method="GET", param="q",
    )

    async def run() -> None:
        await scanner.http.start()
        try:
            _first, first_id, _first_source, first_ok = await scanner._get_baseline_snapshot(point)
            _second, second_id, second_source, second_ok = await scanner._get_baseline_snapshot(point)
            assert first_ok and second_ok
            assert first_id == second_id
            assert second_source == "baseline_get"
            # The second call is a reuse, not a second outbound request.
            assert scanner.budget.state.requests == 1
        finally:
            await scanner.http.close()

    asyncio.run(run())


# --------------------------------------------------------------------------- #
# 8. Evidence gates govern reporting
# --------------------------------------------------------------------------- #


def test_confirmed_without_execution_evidence_is_downgraded(
    planner_server: str, tmp_path: Path
) -> None:
    scanner = build_scanner(make_config(planner_server + "/reflect?q=hello", tmp_path))
    weak = Finding(
        kind="Reflected XSS",
        url=planner_server + "/reflect?q=hello",
        parameter="q",
        method="GET",
        payload="<img src=x>",
        evidence="marker reflected",
        confidence="confirmed",
        context="html",
    )
    weak.evidence_level = 1
    weak.evidence_state = "context_viable"

    assert scanner.add_finding(weak) is True
    assert weak.confidence == "high"
    assert weak.evidence_state == "needs_review"
    assert "downgraded" in (weak.confidence_rationale or "")


def test_json_report_exposes_planner_and_evidence_state(
    planner_server: str, tmp_path: Path
) -> None:
    report_dir = tmp_path / "reports"
    config = make_config(
        planner_server + "/reflect?q=hello",
        tmp_path,
        report="json",
        report_dir=str(report_dir),
    )
    scanner = build_scanner(config)
    asyncio.run(scanner.run())

    assert scanner.target_report_dir is not None
    reports = list(scanner.target_report_dir.rglob("*-latest.json"))
    assert len(reports) == 1
    payload = json.loads(reports[0].read_text(encoding="utf-8"))

    planner_block = payload["planner"]
    assert planner_block["enabled"] is True
    assert planner_block["outcome"] in {"completed", "deadline_exceeded", "budget_exhausted"}
    assert isinstance(planner_block["scheduler"], dict)
    assert planner_block["test_plans"], "the report must explain test selection"

    for finding in payload["findings"]:
        assert finding["evidence_state"] in {
            "confirmed", "execution_observed", "context_viable",
            "reflected", "needs_review", "hypothesis",
        }
        if finding["confidence"] == "confirmed":
            assert finding["evidence_level"] >= 3


# --------------------------------------------------------------------------- #
# 9. Corpus + ground truth
# --------------------------------------------------------------------------- #


def test_ground_truth_manifest_matches_the_corpus() -> None:
    problems = validate_ground_truth(load_cases(), load_ground_truth())
    assert problems == []


def test_corpus_covers_negatives_and_positives() -> None:
    cases = load_cases()["cases"]
    classes = {case["class"] for case in cases}
    assert {"reflected", "dom", "stored", "negative", "access-control"} <= classes
    negatives = [c for c in cases if c["class"] == "negative"]
    positives = [c for c in cases if c["expect"] == "finding"]
    assert len(negatives) >= 8
    assert len(positives) >= 8
    # Every negative must carry a rationale in the manifest.
    truth = load_ground_truth()["cases"]
    for case in negatives:
        assert truth[case["id"]]["classification"] == "not-vulnerable"
        assert truth[case["id"]]["rationale"]
    for case in positives:
        assert truth[case["id"]]["classification"] == "vulnerable"


def test_reflection_context_detection_distinguishes_escape_from_execution() -> None:
    token = "zxb9e90e9a12db"
    sent = token + "</main><script>alert(1)</script>"

    raw = analyze_reflection(
        f"<main>prefix {token}</main>", token, sent, "text/html"
    )
    assert raw.reflected is True
    assert raw.context == "html"
    assert raw.executable is True

    escaped = analyze_reflection(
        f"<main>prefix {token}&lt;/main&gt;&lt;script&gt;alert(1)&lt;/script&gt;</main>",
        token,
        sent,
        "text/html",
    )
    assert escaped.reflected is True
    assert escaped.executable is False
    assert escaped.inert_reason or escaped.encoded_specials


def test_javascript_string_quote_decides_executability() -> None:
    """A single quote inside a double-quoted JS string is inert text.

    The value is embedded the way ``json.dumps``-style escaping does it: quotes
    and angle brackets are escaped, single quotes pass through untouched.  A
    payload made only of single quotes therefore survives verbatim and must not
    be graded executable.
    """
    token = "zxcandidate0001"
    payload = token + "'+alert(1)+'"
    encoded = (
        payload.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("/", "\\u002f")
    )
    body = f'<script>window.q = "value {encoded}";</script>'

    info = analyze_reflection(body, token, payload, "text/html")
    assert info.reflected is True
    assert info.context == "script"
    assert info.js_string_quote == '"'
    assert "'" in info.raw_specials
    # The single quote cannot break out of the double-quoted string, so the
    # reflection is not executable even though a delimiter survived raw.
    assert info.executable is False


def _embedded_in_script(value: str) -> str:
    """The exact ``/unreachable`` fixture body for a reflected ``value``."""
    return (
        "<div id='sink'></div><script>"
        f"document.getElementById('sink').textContent = {json_script(value)};"
        "</script>"
    )


def test_backslash_escaped_quote_is_not_a_breakout() -> None:
    """``\\"`` inside a JS string is an escaped quote, not a live delimiter.

    Regression: the survival analysis only decoded HTML entities, so the
    ``"`` of a JSON-escaped payload was counted as raw and a negative control
    graded executable.  Caught by the ground-truth corpus.
    """
    token = "zxescape0001234"
    payload = '" onmouseover="{m}" x="' + token
    body = _embedded_in_script(payload)

    info = analyze_reflection(body, token, payload, "text/html")
    assert info.reflected is True
    assert info.context == "script"
    assert info.js_string_quote == '"'
    # The quote really is present, but only in escaped form.
    assert '"' in info.encoded_specials
    assert '"' not in info.raw_specials
    assert info.executable is False


def test_backtick_inside_a_double_quoted_string_is_not_a_template() -> None:
    """A backtick *inside* ``"..."`` must not reclassify the region.

    Regression: the script-context classifier counted each delimiter's parity
    independently and checked backticks first, so a payload containing a
    backtick reported JAVASCRIPT_TEMPLATE and the surviving backtick was
    graded as a breakout.
    """
    token = "zxtemplate000123"
    payload = "`;{m};//" + token
    body = _embedded_in_script(payload)

    info = analyze_reflection(body, token, payload, "text/html")
    assert info.reflected is True
    assert info.js_string_quote == '"'  # the delimiter that really encloses it
    assert "`" in info.raw_specials
    # Neither the backtick nor the escaped slashes can leave the string.
    assert info.executable is False


def test_unreachable_fixture_is_inert_for_the_whole_payload_corpus() -> None:
    """No payload in the catalog may grade the negative control executable."""
    tokens = ("zxfixture000001", "zxfixture000002", "zxfixture000003")
    checked = 0
    offenders = []
    for group in DEFAULT_PAYLOADS.values():
        if not isinstance(group, list):
            continue
        for template in group:
            for token in tokens:
                payload = str(template).replace("{t}", token).replace("{token}", token)
                if token not in payload:
                    payload += token
                checked += 1
                info = analyze_reflection(
                    _embedded_in_script(payload), token, payload, "text/html"
                )
                if info.reflected and info.executable:
                    offenders.append((payload, info.detail))
    assert not offenders, f"{len(offenders)}/{checked} payloads graded executable: {offenders[:3]}"


# --------------------------------------------------------------------------- #
# 10. Limitations addressed after the Stage 3.3.4 report (§M/§P)
# --------------------------------------------------------------------------- #


def test_duplicate_submission_through_scanner_ordering_is_suppressed(
    planner_server: str, tmp_path: Path
) -> None:
    """The scheduler is the second line of defence behind discovery dedupe."""
    scanner = build_scanner(make_config(planner_server + "/reflect?q=hello", tmp_path))
    point = InjectionPoint(url=planner_server + "/reflect?q=hello", method="GET", param="q")

    scanner._order_points([point, point])
    scanner._order_points([point])

    stats = scanner.scheduler.stats()
    assert stats["total"] == 1
    assert stats["duplicates"] == 2


def test_repeated_query_parameter_is_investigated_once(
    planner_server: str, tmp_path: Path
) -> None:
    scanner = build_scanner(
        make_config(planner_server + "/reflect?q=hello&q=hello", tmp_path)
    )
    asyncio.run(scanner.run())

    stats = scanner.scheduler.stats()
    assert stats["total"] == 1
    assert stats["states"].get("investigated") == 1


def test_per_point_request_cap_is_enforced_end_to_end(
    planner_server: str, tmp_path: Path
) -> None:
    url = planner_server + "/multi?q=hello&name=hello&note=hello"

    uncapped = build_scanner(make_config(url, tmp_path))
    asyncio.run(uncapped.run())
    uncapped_requests = uncapped.budget.state.requests

    capped = build_scanner(make_config(url, tmp_path, max_requests_per_point=2))
    asyncio.run(capped.run())

    snap = capped.budget.snapshot()
    assert snap["per_point"], "per-point accounting must be populated by a real scan"
    assert all(count <= 2 for count in snap["per_point"].values())
    assert snap["denied"] >= 1
    assert capped.budget.state.requests < uncapped_requests


def test_concurrent_browser_confirmations_respect_the_lease_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two browser jobs launched together can never jointly exceed the cap."""
    scanner = build_scanner(
        make_config("https://target.test/?q=1", tmp_path, max_browser_seconds=0.25)
    )
    point = InjectionPoint(url="https://target.test/?q=1", method="GET", param="q")
    info = ReflectionInfo(reflected=True, context="html", executable=True)
    calls: List[int] = []
    peak_reserved: List[float] = []

    async def slow_impl(*_args: Any, **_kwargs: Any) -> Optional[Finding]:
        calls.append(1)
        peak_reserved.append(scanner.budget.snapshot()["browser_reserved_seconds"])
        await asyncio.sleep(0.08)
        return None

    monkeypatch.setattr(scanner, "_confirm_in_browser_impl", slow_impl)

    async def run() -> None:
        results = await asyncio.gather(
            scanner.confirm_in_browser(point, "<img src=x>", "zxdeadbeef", info, "text/html"),
            scanner.confirm_in_browser(point, "<img src=y>", "zxdeadbeef", info, "text/html"),
        )
        assert results == [None, None]

    asyncio.run(run())

    # The second concurrent job is refused a lease instead of overshooting:
    # only one browser body ever ran, and the reservation never exceeded cap.
    assert len(calls) == 1
    assert peak_reserved and max(peak_reserved) <= 0.25 + 1e-9
    snap = scanner.budget.snapshot()
    assert snap["browser_reserved_seconds"] == 0.0
    assert 0.04 <= snap["browser_seconds"] <= 0.25 + 0.05


def test_wall_deadline_cancels_an_inflight_slow_request(
    planner_server: str, tmp_path: Path
) -> None:
    """Mid-flight proof (report §M.10): the 1.5s endpoint is abandoned at ~0.4s."""
    scanner = build_scanner(
        make_config(
            planner_server + "/slow?q=hello",
            tmp_path,
            max_wall_seconds=0.4,
            timeout=5,
        )
    )
    started = time.monotonic()
    asyncio.run(scanner.run())
    elapsed = time.monotonic() - started

    assert scanner.outcome == "deadline_exceeded"
    assert 0.3 <= elapsed < 1.4, f"scan took {elapsed:.2f}s; deadline did not bound the request"
    # Partial evidence survives the cancellation: the request was charged and
    # the outcome was recorded rather than the scan vanishing.
    assert scanner.budget.state.requests >= 1


def test_html_and_markdown_reports_expose_planner_outcome_and_deferrals(
    planner_server: str, tmp_path: Path
) -> None:
    from xoxss.reports.html import write_html_report
    from xoxss.reports.markdown import write_markdown_report

    scanner = build_scanner(
        make_config(
            planner_server + "/multi?q=hello&name=hello&note=hello",
            tmp_path,
            max_investigations_per_endpoint=1,
        )
    )
    asyncio.run(scanner.run())

    html_path = tmp_path / "report.html"
    md_path = tmp_path / "report.md"
    write_html_report(html_path, scanner)
    write_markdown_report(md_path, scanner)

    html_text = html_path.read_text(encoding="utf-8")
    md_text = md_path.read_text(encoding="utf-8")
    for rendered in (html_text, md_text):
        assert "Planner" in rendered
        assert "completed" in rendered
        assert "endpoint_limit" in rendered
        assert "not vulnerability verdicts" in rendered


def test_detector_failure_falls_back_to_a_delimiter_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If the full detector raises, the enclosing delimiter is still known.

    Report §M.9: previously a detector failure degraded script executability
    to the permissive any-quote rule.  The fallback scan must still identify
    the double-quoted string, so a single-quote payload stays inert while a
    genuine single-quoted-string breakout stays executable.
    """
    from xoxss.detection.context import ContextDetector

    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("detector exploded")

    monkeypatch.setattr(ContextDetector, "detect_context", boom)

    token = "zxfallback00001"
    inert_payload = token + "'+alert(1)+'"
    inert_body = f'<script>window.q = "value {inert_payload}";</script>'
    inert = analyze_reflection(inert_body, token, inert_payload, "text/html")
    assert inert.context == "script"
    assert inert.js_string_quote == '"'
    assert inert.executable is False

    live_payload = token + "'-alert(1)-'"
    live_body = f"<script>window.q = 'value {live_payload}';</script>"
    live = analyze_reflection(live_body, token, live_payload, "text/html")
    assert live.context == "script"
    assert live.js_string_quote == "'"
    assert live.executable is True
