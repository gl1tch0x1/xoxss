"""Phase 2: character probing, placement classification, JS sinks, CSTI."""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from xoxss.models import CharState, EvidenceGrade, FilterProfile
from xoxss.verifier.ast_analyzer import (
    analyze_js,
    classify_placement,
    detect_csti,
    grade_evidence,
)
from xoxss.verifier.prober import breakout_blocked, probe_parameter


class _Resp:
    def __init__(self, text: str = "", status: int = 200, error: Optional[str] = None) -> None:
        self.text = text
        self.status = status
        self.error = error
        self.url = ""
        self.headers: Dict[str, str] = {}


class _ReflectHttp:
    """Reflects the q parameter verbatim unless the test overrides behavior."""

    def __init__(self, transform: Any = None) -> None:
        self.transform = transform
        self.calls: List[str] = []

    async def get(self, url: str, **kwargs: Any) -> _Resp:
        self.calls.append(url)
        from urllib.parse import parse_qs, urlsplit

        value = parse_qs(urlsplit(url).query).get("q", [""])[0]
        if self.transform is not None:
            value = self.transform(value)
        return _Resp(f"<html><body>{value}</body></html>")

    async def post(self, url: str, **kwargs: Any) -> _Resp:
        return await self.get(url, **kwargs)


def test_canary_probe_builds_filter_profile() -> None:
    http = _ReflectHttp()
    profile, analysis = asyncio.run(
        probe_parameter(http, "https://target.test/s", "q")
    )
    assert profile.state_of("<") is CharState.UNENCODED
    assert profile.state_of(">") is CharState.UNENCODED
    assert profile.is_blocked_for("html") is False
    assert analysis.surviving_chars  # existing analyzer produced sets


def test_canary_probe_escaped_reflection_blocks_breakout() -> None:
    def escape(value: str) -> str:
        return (
            value.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    profile, _ = asyncio.run(
        probe_parameter(_ReflectHttp(escape), "https://target.test/s", "q")
    )
    assert profile.state_of("<") is CharState.HTML_ENCODED
    assert breakout_blocked(profile, "html") is True


def test_placement_classification() -> None:
    m = "MARKER9"
    cases = [
        (f"<div>{m}</div>", "text"),
        (f'<div title="{m}">x</div>', "attr_double"),
        (f"<div title='{m}'>x</div>", "attr_single"),
        (f"<div title={m}>x</div>", "attr_unquoted"),
        (f"<script>var a='{m}';</script>", "script_string"),
        (f"<script>var a={m};</script>", "script"),
        (f"<!-- {m} --><p>x</p>", "comment"),
        (f'<a href="{m}">x</a>', "uri_attribute"),
        (f"<div>{{{{ {m} }}}}</div>", "template"),
        (f"<style>{m}</style>", "style"),
    ]
    for html, expected in cases:
        placement = classify_placement(html, m)
        assert placement.kind == expected, (html, placement)
    assert classify_placement("<p>nothing</p>", m).kind == "absent"


def test_js_sink_detection_tree_sitter_and_regex() -> None:
    source = (
        "el.innerHTML = userInput;\n"
        "eval(userInput);\n"
        "setTimeout('alert(1)', 10);\n"
        "document.write(userInput);\n"
        "const t = 'prefix-' + markerValue;\n"
    )
    analyzed = analyze_js(source, marker="userInput")
    kinds = {sink.kind for sink in analyzed.sinks}
    assert analyzed.parser_used == "tree-sitter"
    assert {"innerHTML assignment", "eval", "setTimeout", "write"} <= kinds

    fallback = analyze_js(source, marker="userInput", use_tree_sitter=False)
    assert fallback.parser_used == "regex"
    fb_kinds = {sink.kind for sink in fallback.sinks}
    assert "eval" in fb_kinds
    assert "innerHTML assignment" in fb_kinds


def test_csti_detection() -> None:
    found = detect_csti("<div>{{7*7}}</div><p>${name}</p>", "https://target.test/")
    assert found
    assert all(item["expression"] for item in found)


def test_grade_evidence() -> None:
    open_profile = FilterProfile(states={"<": CharState.UNENCODED, ">": CharState.UNENCODED})
    text_placement = classify_placement("<div>MARKER9</div>", "MARKER9")
    assert grade_evidence(text_placement, open_profile) is EvidenceGrade.AST_VERIFIED

    comment = classify_placement("<!-- MARKER9 -->", "MARKER9")
    assert grade_evidence(comment, open_profile) is EvidenceGrade.REFLECTED_UNVERIFIED

    blocked = FilterProfile(
        states={"<": CharState.HTML_ENCODED, ">": CharState.HTML_ENCODED}
    )
    assert grade_evidence(text_placement, blocked) is EvidenceGrade.REFLECTED_UNVERIFIED
