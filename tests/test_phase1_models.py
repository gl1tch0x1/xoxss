"""Phase 1: spec models, transport adapter, scan-id resume resolution."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Dict, List

from xoxss.analysis.per_char import ProbeAnalysis, ProbeContext
from xoxss.core.finding import Finding
from xoxss.core.state import (
    StateStore,
    checkpoint_scan_id,
    find_checkpoint,
    list_checkpoints,
    load_checkpoint_target,
)
from xoxss.models import (
    AttackClass,
    CharState,
    EvidenceGrade,
    FilterProfile,
    InjectionLocation,
    attack_class_for,
    evidence_grade_for,
    injection_location_for,
    spec_finding,
)
from xoxss.transport import (
    HTTPX_AVAILABLE,
    TransportAdapter,
    origin_of,
    strip_cross_origin_credentials,
)
def _analysis(**overrides: Any) -> ProbeAnalysis:
    kwargs: Dict[str, Any] = dict(
        detected_context=ProbeContext.HTML,
        surviving_chars={"<", ">"},
        escaped_chars={'"'},
        encoded_chars={"'"},
        blocked_chars={"/"},
        confidence=0.9,
        snippet="<p><marker></p>",
        position=3,
        suggested_payloads=[],
    )
    kwargs.update(overrides)
    return ProbeAnalysis(**kwargs)


def test_filter_profile_from_probe_analysis() -> None:
    profile = FilterProfile.from_probe_analysis(_analysis(), url="https://t/x", parameter="q")
    assert profile.state_of("<") is CharState.UNENCODED
    assert profile.state_of(">") is CharState.UNENCODED
    assert profile.state_of('"') is CharState.HTML_ENCODED
    assert profile.state_of("'") is CharState.URL_ENCODED
    assert profile.state_of("/") is CharState.BLOCKED
    assert profile.state_of("\\") is CharState.STRIPPED
    assert profile.context == "html"
    assert profile.unencoded_chars() == "<>"


def test_filter_profile_early_exit_per_context() -> None:
    open_profile = FilterProfile(states={"<": CharState.UNENCODED, ">": CharState.UNENCODED})
    assert open_profile.is_blocked_for("html") is False

    escaped = FilterProfile(
        states={"<": CharState.HTML_ENCODED, ">": CharState.HTML_ENCODED}
    )
    assert escaped.is_blocked_for("html") is True

    attr = FilterProfile(
        states={"<": CharState.UNENCODED, ">": CharState.UNENCODED, '"': CharState.HTML_ENCODED}
    )
    assert attr.is_blocked_for("attr_double") is True
    assert attr.is_blocked_for("html") is False

    # Unknown contexts never early-exit (no required set defined).
    assert escaped.is_blocked_for("unknown-context") is False


def test_filter_profile_from_char_matrix_bridge() -> None:
    profile = FilterProfile.from_char_matrix(
        {"<": "raw", ">": "escaped", '"': "url-encoded", "'": "stripped", "(": "blocked"},
        url="https://t/x",
        parameter="q",
        context="html",
    )
    assert profile.state_of("<") is CharState.UNENCODED
    assert profile.state_of(">") is CharState.HTML_ENCODED
    assert profile.state_of('"') is CharState.URL_ENCODED
    assert profile.state_of("'") is CharState.STRIPPED
    assert profile.state_of("(") is CharState.BLOCKED


def _finding(kind: str, confidence: str = "low", **overrides: Any) -> Finding:
    kwargs: Dict[str, Any] = dict(
        kind=kind,
        url="https://target.test/x?q=1",
        parameter="q",
        method="GET",
        payload="<svg onload=alert(1)>",
        evidence="marker reflected",
        confidence=confidence,
        source="query",
    )
    kwargs.update(overrides)
    return Finding(**kwargs)


def test_attack_class_mapping() -> None:
    assert attack_class_for(_finding("Reflected XSS")) is AttackClass.REFLECTED
    assert attack_class_for(_finding("Stored XSS (confirmed)")) is AttackClass.STORED
    assert attack_class_for(_finding("DOM XSS (runtime sink)")) is AttackClass.DOM
    assert attack_class_for(_finding("Template injection")) is AttackClass.CSTI
    assert attack_class_for(_finding("Blind XSS (callback confirmed)")) is AttackClass.BLIND
    assert attack_class_for(_finding("GraphQL XSS")) is AttackClass.GRAPHQL
    assert attack_class_for(_finding("SOAP injection")) is AttackClass.SOAP


def test_evidence_grade_mapping() -> None:
    assert evidence_grade_for(_finding("Reflected XSS", confidence="low")) is EvidenceGrade.REFLECTED_UNVERIFIED
    high = _finding("Reflected XSS (HTTP evidence)", confidence="high")
    assert evidence_grade_for(high) is EvidenceGrade.AST_VERIFIED
    confirmed = _finding("Reflected XSS", confidence="confirmed")
    assert evidence_grade_for(confirmed) is EvidenceGrade.EXECUTION_CONFIRMED
    blind = _finding("Blind XSS (callback confirmed)", confidence="confirmed", oob={"marker": "m1"})
    assert evidence_grade_for(blind) is EvidenceGrade.OOB_CONFIRMED


def test_injection_location_and_spec_finding() -> None:
    assert injection_location_for("query") is InjectionLocation.QUERY
    assert injection_location_for("header") is InjectionLocation.HEADER
    assert injection_location_for("graphql") is InjectionLocation.GRAPHQL
    assert injection_location_for("unknown-thing") is InjectionLocation.FUZZ

    finding = _finding(
        "Reflected XSS",
        confidence="confirmed",
        char_matrix={"<": "raw", ">": "raw", '"': "escaped"},
    )
    view = spec_finding(finding)
    assert view["attack_class"] == "reflected"
    assert view["evidence_grade"] == "execution_confirmed"
    assert view["injection_point"]["location"] == "query"
    assert view["filter_profile"]["states"]["<"] == "unencoded"
    assert view["filter_profile"]["states"]['"'] == "html_encoded"


def test_transport_credential_stripping() -> None:
    headers = {
        "Authorization": "Bearer secret",
        "Cookie": "session=abc",
        "X-Custom": "keep",
    }
    same = strip_cross_origin_credentials(
        headers, "https://a.test/x", "https://a.test/y"
    )
    assert same == headers
    cross = strip_cross_origin_credentials(
        headers, "https://a.test/x", "https://b.test/y"
    )
    assert cross == {"X-Custom": "keep"}
    port_change = strip_cross_origin_credentials(
        headers, "https://a.test/x", "https://a.test:8443/y"
    )
    assert "Authorization" not in port_change
    assert origin_of("https://Example.COM/path") == ("https", "example.com", 443)
    assert origin_of("http://example.com:8080/") == ("http", "example.com", 8080)
    # httpx is genuinely absent in this environment; capability is reported honestly.
    assert HTTPX_AVAILABLE is False


class _FakeEngine:
    def __init__(self) -> None:
        self.calls: List[tuple] = []

    async def request(self, method: str, url: str, **kwargs: Any) -> str:
        self.calls.append((method, url, kwargs))
        return f"{method} {url}"


def test_transport_adapter_delegates() -> None:
    engine = _FakeEngine()
    adapter = TransportAdapter(engine)
    result = asyncio.run(adapter.get("https://target.test/x", scope_exempt=True))
    assert result == "GET https://target.test/x"
    assert engine.calls[0][2]["scope_exempt"] is True
    assert adapter.http2_supported is False  # curl_cffi absent in this env


def test_scan_id_checkpoint_resolution(tmp_path: Path) -> None:
    store = StateStore("https://target.test/search?q=1", str(tmp_path / "state"), enabled=True)
    store.save(force=True)
    scan_id = checkpoint_scan_id(store.path)
    assert find_checkpoint(str(tmp_path / "state"), scan_id) == store.path
    digest = scan_id.rsplit("-", 1)[-1]
    assert find_checkpoint(str(tmp_path / "state"), digest[:6]) == store.path
    assert find_checkpoint(str(tmp_path / "state"), "deadbeef") is None
    assert load_checkpoint_target(store.path) == "https://target.test/search?q=1"
    assert list_checkpoints(str(tmp_path / "state")) == [store.path]


def test_cli_resume_flag_parsing() -> None:
    from xoxss.cli_parser import build_parser
    from xoxss.scanner import APP_NAME, DEFAULT_STATE_DIR, VERSION
    from xoxss.detection.tamper import TAMPERS

    parser = build_parser(APP_NAME, VERSION, DEFAULT_STATE_DIR, "UA", TAMPERS.keys())
    bare = parser.parse_args(["https://target.test", "--resume"])
    assert bare.resume == ""
    explicit = parser.parse_args(["--resume", "abc1234"])
    assert explicit.resume == "abc1234"
    assert explicit.target == []
    unset = parser.parse_args(["https://target.test"])
    assert unset.resume is None
