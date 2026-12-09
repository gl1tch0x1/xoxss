import asyncio
import hashlib
import json
from argparse import Namespace
from types import SimpleNamespace
from typing import Any, cast

from xoxss.core.budget import BudgetLedger, BudgetLimits
from xoxss.core.finding import Finding
from xoxss.core.http import HttpEngine, HttpResponse
from xoxss.utils.console import Console
from xoxss import doctor
from xoxss.core.evidence_store import EvidenceStore
from xoxss.core.markers import MarkerRegistry
from xoxss.core.state_machine import FindingStateMachine
from xoxss.scan.differential import (
    BaselineManager,
    CandidateInvestigationPlanner,
    CandidatePrioritizer,
    DifferentialAnalyzer,
    ResponseSnapshot,
    normalize_body,
)


class DummyStats:
    requests = 0
    errors = 0


def test_budget_ledger_denies_when_request_limit_reached():
    async def run():
        ledger = BudgetLedger(BudgetLimits(max_requests=2))
        assert await ledger.try_charge_request(host="example.test", point_key="p1", test_id="t1")
        assert await ledger.try_charge_request(host="example.test", point_key="p1", test_id="t2")
        assert not await ledger.try_charge_request(host="example.test", point_key="p1", test_id="t3")
        snap = ledger.snapshot()
        assert snap["requests"] == 2
        assert snap["denied"] == 1

    asyncio.run(run())


def test_budget_ledger_reserves_confirmation_budget():
    async def run():
        ledger = BudgetLedger(BudgetLimits(max_requests=3, reserve_for_confirmation=1))
        assert await ledger.try_charge_request(host="example.test", test_id="discovery")
        assert await ledger.try_charge_request(host="example.test", test_id="discovery2")
        # last slot is reserved for confirmation
        assert not await ledger.try_charge_request(host="example.test", test_id="discovery3")
        assert await ledger.try_charge_request(host="example.test", test_id="confirm", confirmation=True)

    asyncio.run(run())


def test_console_event_is_hash_chained(tmp_path):
    events = tmp_path / "events.jsonl"
    console = Console(events_file=str(events))
    console.event("run.start", target="https://example.test")
    console.event("finding.transition", finding_id="abc", to="reflected")
    lines = events.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    second = json.loads(lines[1])
    assert first["prev_hash"] == "0" * 64
    assert first["event_id"] == "ev_000001"
    assert second["prev_hash"] == first["hash"]
    # verify hash
    copy = dict(first)
    seen_hash = copy.pop("hash")
    canonical = json.dumps(copy, ensure_ascii=False, sort_keys=True, default=str)
    assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == seen_hash


def test_http_engine_enforces_budget_before_request(monkeypatch):
    async def run():
        console = Console()
        stats = DummyStats()
        ledger = BudgetLedger(BudgetLimits(max_requests=0))  # unlimited
        http = HttpEngine(console, stats, budget=ledger)

        async def fake_start():
            http.session = cast(Any, object())

        called = {"n": 0}

        async def fake_aiohttp(*args, **kwargs):
            called["n"] += 1
            return HttpResponse(url="https://example.test", status=200, text="ok")

        monkeypatch.setattr(http, "start", fake_start)
        monkeypatch.setattr(http, "_request_aiohttp", fake_aiohttp)
        resp = await http.get("https://example.test")
        assert resp.status == 200
        assert called["n"] == 1

        # now exhausted budget
        ledger2 = BudgetLedger(BudgetLimits(max_requests=1))
        http2 = HttpEngine(console, stats, budget=ledger2)
        monkeypatch.setattr(http2, "start", fake_start)
        monkeypatch.setattr(http2, "_request_aiohttp", fake_aiohttp)
        ok = await http2.get("https://example.test/1")
        assert ok.status == 200
        blocked = await http2.get("https://example.test/2")
        assert blocked.error == "request budget exhausted"
        assert called["n"] == 2  # second engine made only one real call

    asyncio.run(run())


def test_finding_has_additive_evidence_fields():
    f = Finding(
        kind="Reflected XSS",
        url="https://example.test/?q=x",
        parameter="q",
        method="GET",
        payload="<script>alert(1)</script>",
        evidence="dialog",
        confidence="confirmed",
        context="html_body",
    )
    d = f.to_dict()
    assert d["evidence_state"] == "confirmed"
    assert d["evidence_level"] == 3
    assert d["root_cause_key"] == f.root_cause_key
    assert len(d["root_cause_key"]) == 40

    low = Finding(
        kind="Reflected XSS",
        url="https://example.test/?q=x",
        parameter="q",
        method="GET",
        payload="test",
        evidence="reflected",
        confidence="low",
        context="html_body",
    )
    assert low.evidence_state == "hypothesis"
    assert low.evidence_level >= 0


def test_doctor_browser_reports_missing_playwright_binary(monkeypatch):
    args = cast(Namespace, SimpleNamespace(no_browser=False, browser="playwright", doctor_browser_probe="auto"))
    report = doctor.DoctorReport(Console())
    monkeypatch.setattr(doctor, "_probe_playwright_browser", lambda: (False, "Playwright package present but browser binary missing (Executable doesn't exist)"))
    doctor.doctor_browser(report, args)
    assert report.warnings == 1
    assert report.problems == 0


def test_doctor_browser_reports_selenium_probe_failure(monkeypatch):
    args = cast(Namespace, SimpleNamespace(no_browser=False, browser="firefox", doctor_browser_probe="auto"))
    report = doctor.DoctorReport(Console())
    real_import = __import__

    def fake_import(name, *a, **k):
        if name == "selenium":
            return object()
        return real_import(name, *a, **k)

    monkeypatch.setattr("builtins.__import__", fake_import)
    monkeypatch.setattr(doctor, "_probe_selenium_browser", lambda backend: (False, f"{backend} launch probe failed (boom)"))
    doctor.doctor_browser(report, args)
    assert report.warnings == 1


def test_marker_registry_is_deterministic_and_collision_safe():
    reg = MarkerRegistry("seed123")
    a = reg.marker(endpoint="https://t/?q=1", parameter="q", source="query", stage="canary", attempt=0, extra="x")
    b = reg.marker(endpoint="https://t/?q=1", parameter="q", source="query", stage="canary", attempt=0, extra="x")
    c = reg.marker(endpoint="https://t/?q=1", parameter="q", source="query", stage="payload", attempt=0, extra="x")
    assert a.marker == b.marker
    assert a.test_id == b.test_id
    assert c.marker != a.marker
    assert a.marker.startswith("zx")
    found = reg.lookup_marker(a.marker)
    assert found is not None
    assert found.test_id == a.test_id


def test_marker_registry_resume_import_preserves_records():
    reg = MarkerRegistry("seed123")
    rec = reg.marker(endpoint="https://t/", parameter="id", source="query", stage="canary")
    exported = reg.export_state()
    reg2 = MarkerRegistry("seed123")
    reg2.import_state(exported)
    found_by_marker = reg2.lookup_marker(rec.marker)
    assert found_by_marker is not None
    assert found_by_marker.parameter == "id"
    found_by_test = reg2.lookup_test(rec.test_id)
    assert found_by_test is not None
    assert found_by_test.marker == rec.marker


def test_finding_state_machine_rejects_invalid_transition():
    sm = FindingStateMachine()
    f = Finding(kind="Reflected XSS", url="https://t/?q=1", parameter="q", method="GET", payload="p", confidence="low")
    res = sm.apply(f, "confirmed", evidence_level=1, reason="no execution")
    assert not res.ok
    assert f.evidence_state != "confirmed"
    res2 = sm.apply(f, "reflected", evidence_level=1, reason="marker seen")
    assert res2.ok
    assert f.evidence_state == "reflected"


def test_finding_state_machine_allows_confirmed_only_with_execution_evidence():
    sm = FindingStateMachine()
    f = Finding(kind="Reflected XSS", url="https://t/?q=1", parameter="q", method="GET", payload="p", confidence="high", evidence="dialog", context="html")
    # move through valid states
    sm.apply(f, "reflected", evidence_level=1)
    sm.apply(f, "context_viable", evidence_level=2)
    sm.apply(f, "execution_observed", evidence_level=3)
    ok = sm.apply(f, "confirmed", evidence_level=3, reason="replayed")
    assert ok.ok
    assert f.evidence_state == "confirmed"
    assert f.evidence_level >= 3


def test_evidence_store_writes_and_verifies_bundle(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")
    f = Finding(kind="Reflected XSS", url="https://t/?q=1", parameter="q", method="GET", payload="<svg onload=1>", evidence="dialog", confidence="confirmed", context="html")
    f.request = {"method": "GET", "url": "https://t/?q=1", "headers": {"Cookie": "session=secret"}, "body": ""}
    bundle = store.save_finding_bundle(f, scan={"target": "https://t"})
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    names = {a["name"] for a in manifest["artifacts"]}
    assert "finding.json" in names
    assert "request.json" in names
    req = json.loads((bundle / "request.json").read_text(encoding="utf-8"))
    assert req["headers"]["Cookie"] == "[REDACTED]"
    verdict = store.verify_bundle(f.finding_id)
    assert verdict["ok"] is True


def test_evidence_store_detects_tampering(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")
    f = Finding(kind="Reflected XSS", url="https://t/?q=1", parameter="q", method="GET", payload="p", evidence="reflected", confidence="medium", context="html")
    bundle = store.save_finding_bundle(f)
    req = bundle / "request.json"
    req.write_text(req.read_text(encoding="utf-8") + "\n ", encoding="utf-8")
    verdict = store.verify_bundle(f.finding_id)
    assert verdict["ok"] is False
    assert any(p.startswith("hash:") or p.startswith("size:") for p in verdict["problems"])


def test_normalize_body_masks_volatile_values_but_preserves_marker():
    body = "csrf=abc123 token=xyz id=550e8400-e29b-41d4-a716-446655440000 time=2026-12-08T10:00:00Z markerZX"
    out = normalize_body(body, preserve=["markerZX"])
    assert "markerZX" in out
    assert "550e8400-e29b-41d4-a716-446655440000" not in out
    assert "2026-12-08T10:00:00Z" not in out
    assert "__XOXSS_VOLATILE__" in out


def test_differential_analyzer_classifies_reflection_and_noise():
    base = ResponseSnapshot(url="https://t", method="GET", status=200, content_type="text/html", body="<html>hello csrf=aaa</html>")
    base.normalized_hash = __import__("xoxss.scan.differential", fromlist=["fingerprint"]).fingerprint(normalize_body(base.body))
    probe = ResponseSnapshot(url="https://t", method="GET", status=200, content_type="text/html", body="<html>hello csrf=bbb MARK</html>")
    probe.normalized_hash = __import__("xoxss.scan.differential", fromlist=["fingerprint"]).fingerprint(normalize_body(probe.body, preserve=["MARK"]))
    da = DifferentialAnalyzer()
    obs = da.classify(baseline=base, probe=probe, marker="MARK", reflected=True, context_hint="html_body", test_id="t1", endpoint="https://t", parameter="q", source="query")
    assert obs.classification == "exact_reflection"
    assert obs.evidence_level == 1
    # no reflection, only volatile diff
    probe2 = ResponseSnapshot(url="https://t", method="GET", status=200, content_type="text/html", body="<html>hello csrf=bbb</html>")
    probe2.normalized_hash = __import__("xoxss.scan.differential", fromlist=["fingerprint"]).fingerprint(normalize_body(probe2.body))
    obs2 = da.classify(baseline=base, probe=probe2, marker="", reflected=False, test_id="t2", endpoint="https://t", parameter="q", source="query")
    # without a trusted baseline this is inconclusive by design (safer)
    assert obs2.classification == "inconclusive"
    obs3 = da.classify(baseline=base, probe=probe2, marker="", reflected=False, test_id="t3", endpoint="https://t", parameter="q", source="query", baseline_valid=True)
    assert obs3.classification in {"no_observable_change", "unrelated_response_variation", "response_template_change"}


def test_baseline_manager_reuses_only_valid_equivalent_key():
    bm = BaselineManager()
    key = bm.make_key(method="GET", url="https://t/?q=1", parameter="q", auth_profile="anon")
    assert bm.get(key) is None
    rec = __import__("xoxss.scan.differential", fromlist=["BaselineRecord"]).BaselineRecord(
        baseline_id="b1", key=key, endpoint="https://t/?q=1", method="GET", parameter="q", source="baseline_get", valid=True
    )
    bm.store(rec)
    stored = bm.get(key)
    assert stored is not None
    assert stored.baseline_id == "b1"
    other = bm.make_key(method="GET", url="https://t/?q=1", parameter="q", auth_profile="admin")
    assert bm.get(other) is None
    bm.invalidate(key, "session_changed")
    assert bm.get(key) is None


def test_candidate_prioritizer_is_explainable_and_not_confirmation():
    p = CandidatePrioritizer()
    s = p.score(endpoint="https://t", parameter="q", source="query", context="html_body", reflected=True, encoded=False, transformed=False, baseline_valid=True)
    assert s.score >= 60
    assert "reflection_observed" in s.reasons
    assert s.evidence_confidence != "confirmed"
    low = p.score(endpoint="https://t", parameter="q", source="query", context="", reflected=False, encoded=True, transformed=False, baseline_valid=False)
    assert low.score < s.score


def test_candidate_investigation_planner_makes_budget_and_browser_decisions():
    p = CandidatePrioritizer()
    planner = CandidateInvestigationPlanner()
    score = p.score(endpoint="https://t", parameter="q", source="query", context="html_body", reflected=True, baseline_valid=True)
    d = planner.plan(score, budget_remaining=10, browser_budget_remaining=5.0, has_browser=True, context_evidence=True)
    assert d.action == "investigate"
    assert d.next_stage == "browser_verify_candidate"
    d2 = planner.plan(score, budget_remaining=0, has_browser=True, context_evidence=True)
    assert d2.action == "skip_budget"


def test_candidate_investigation_planner_defers_low_signal():
    p = CandidatePrioritizer()
    planner = CandidateInvestigationPlanner()
    score = p.score(endpoint="https://t", parameter="q", source="query", context="", reflected=False, encoded=False, transformed=False, baseline_valid=False)
    d = planner.plan(score, budget_remaining=10, has_browser=False, context_evidence=False)
    assert d.action in {"defer", "skip_budget"}
