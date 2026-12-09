"""Coverage and behaviour tests for remaining audit-gap modules.

Targets the modules called out as under-covered in the architecture audit:

* ``xoxss.scan.parameters``
* ``xoxss.tools.external``
* ``xoxss.recon.openapi``
* ``xoxss.analysis.cst_taint``
* ``xoxss.core.browser``
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, List, Optional

import pytest

from xoxss.analysis import cst_taint
from xoxss.analysis.cst_taint import (
    AVAILABLE as CST_AVAILABLE,
    _sanitizer_name,
    _source_name,
    analyze_javascript_cst,
)
from xoxss.core.browser import (
    _truncate,
    _url_is_allowed,
    chromium_candidates,
    detect_chromium_binary,
    headed_diagnostic,
    match_token,
)
from xoxss.recon.openapi import (
    APIParameter,
    OpenAPIFinder,
    parse_openapi,
    parse_spec_text,
)
from xoxss.scan.parameters import (
    ParameterCandidate,
    ParameterHarvester,
    ParameterReport,
    ReflectionProbe,
)
from xoxss.tools.external import (
    ExternalFinding,
    parse_dalfox,
    parse_ffuf,
    parse_katana,
    parse_kxss,
    parse_lines,
    parse_nuclei,
    parse_subfinder,
    parse_url_lines,
    parse_wfuzz_json,
    parse_x8_json,
)


class _SilentConsole:
    quiet = True

    def debug(self, *_a: Any, **_k: Any) -> None:
        return None

    def info(self, *_a: Any, **_k: Any) -> None:
        return None

    def warn(self, *_a: Any, **_k: Any) -> None:
        return None

    def ok(self, *_a: Any, **_k: Any) -> None:
        return None

    def error(self, *_a: Any, **_k: Any) -> None:
        return None

    def raw(self, *_a: Any, **_k: Any) -> None:
        return None


class _Resp:
    def __init__(
        self,
        text: str = "",
        *,
        status: int = 200,
        error: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.text = text
        self.status = status
        self.error = error
        self.headers = headers or {"content-type": "application/json"}

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


class _FakeHttp:
    def __init__(self, mapping: Optional[Dict[str, _Resp]] = None, default: Optional[_Resp] = None) -> None:
        self.mapping = mapping or {}
        self.default = default or _Resp("{}")
        self.calls: List[str] = []

    async def get(self, url: str, **_kwargs: Any) -> _Resp:
        self.calls.append(url)
        return self.mapping.get(url, self.default)

    async def request(self, method: str, url: str, **kwargs: Any) -> _Resp:
        self.calls.append(f"{method}:{url}")
        return self.default

    async def post(self, url: str, **kwargs: Any) -> _Resp:
        return await self.request("POST", url, **kwargs)


# ---------------------------------------------------------------------------
# scan.parameters
# ---------------------------------------------------------------------------
def test_parse_wayback_shapes_and_filters() -> None:
    json_rows = json.dumps(
        [
            ["https://ex.test/a?q=1"],
            {"original": "https://ex.test/b?x=1"},
            "https://ex.test/static.png",
            "https://other.test/c?y=1",
            "not-a-url",
        ]
    )
    urls = ParameterHarvester.parse_wayback(json_rows, domain="ex.test")
    assert urls == ["https://ex.test/a?q=1", "https://ex.test/b?x=1"]

    line_mode = ParameterHarvester.parse_wayback(
        "https://ex.test/a?q=1\nhttps://ex.test/a?q=1\nhttps://ex.test/b.js?v=1",
        domain="ex.test",
    )
    assert line_mode == ["https://ex.test/a?q=1", "https://ex.test/b.js?v=1"]
    assert ParameterHarvester.parse_wayback("", "ex.test") == []
    assert ParameterHarvester.parse_wayback("{not-json", "ex.test") == []


def test_harvester_extracts_and_ranks_parameters() -> None:
    http = _FakeHttp()
    harvester = ParameterHarvester(http, _SilentConsole(), limit=10)
    report = harvester.harvest(
        [
            "https://t.test/search?q=1&utm_source=x",
            "https://t.test/search?q=2",
            "https://t.test/go?redirect=https://x",
            "ftp://bad",
            "https://t.test/search?q=1",
        ],
        domain="t.test",
        source="wayback",
    )
    names = [c.name for c in report.candidates]
    assert names[0] in {"q", "redirect"}
    assert report.sources["wayback"] >= 1
    assert report.to_dict()["domain"] == "t.test"
    assert ParameterReport(candidates=[ParameterCandidate(name="q", reflected=True)]).reflected()


def test_harvester_from_pairs_and_names() -> None:
    harvester = ParameterHarvester(_FakeHttp(), _SilentConsole())
    pairs = harvester.from_pairs("https://t.test/form", [("q", "1"), ("", "x"), ("msg", "hi")])
    assert [c.name for c in pairs.candidates] == ["msg", "q"] or [c.name for c in pairs.candidates] == [
        "q",
        "msg",
    ]
    names = harvester.from_names("https://t.test/?a=1", ["callback", "q", "q", "x" * 90])
    assert {c.name for c in names.candidates} == {"callback", "q"}
    assert names.sources["external"] == 1


def test_reflection_probe_helpers() -> None:
    probe = ReflectionProbe(_FakeHttp(), _SilentConsole(), marker="Tok!")
    assert probe.marker == "Tok"
    assert probe._new_marker().startswith("Tok")

    url = probe._query_url(
        "https://t.test/a?keep=1&q=old",
        [("keep", "1"), ("q", "old")],
        {"q": "new"},
    )
    assert "q=new" in url and "keep=1" in url
    assert probe._normalized_body("aaMARKERbbMARKER", ["MARKER"]) == "aa<XOXSS_MARKER>bb<XOXSS_MARKER>"

    paths = probe._json_leaf_paths({"a": {"b": 1}, "c": [2, {"d": 3}]})
    assert paths["a.b"] == ("a", "b")
    assert paths["c[1].d"] == ("c", 1, "d")
    doc = {"a": {"b": "old"}}
    probe._set_json_path(doc, ("a", "b"), "new")
    assert doc["a"]["b"] == "new"

    baseline = _Resp("same", headers={"content-type": "text/html"})
    similar, dynamic = probe._baseline_state([baseline, baseline], [])
    assert similar == 1.0
    assert dynamic is False
    changed = probe._response_changed(
        _Resp("totally different body content here", headers={"content-type": "text/html"}),
        [baseline, baseline],
        [],
        dynamic=False,
    )
    assert changed is True


def test_wayback_harvester_returns_on_first_success() -> None:
    domain = "ex.test"
    payload = "https://ex.test/a?q=1\nhttps://ex.test/b?x=1"
    http = _FakeHttp(default=_Resp(payload, status=200))
    harvester = ParameterHarvester(http, _SilentConsole(), limit=5)

    async def scenario() -> None:
        urls = await harvester.wayback(domain, include_subdomains=False)
        assert urls == ["https://ex.test/a?q=1", "https://ex.test/b?x=1"]
        assert await harvester.wayback("") == []

    asyncio.run(scenario())


def test_reflection_probe_get_batch_marks_reflected() -> None:
    class _ReflectHttp(_FakeHttp):
        async def get(self, url: str, **_kwargs: Any) -> _Resp:
            from urllib.parse import parse_qs, urlsplit

            pairs = parse_qs(urlsplit(url).query, keep_blank_values=True)
            body_parts: List[str] = []
            for values in pairs.values():
                body_parts.extend(values)
            body = " ".join(body_parts)
            return _Resp(f"<html>{body}</html>", headers={"content-type": "text/html"})

        async def request(self, method: str, url: str, **kwargs: Any) -> _Resp:
            return await self.get(url)

    candidate = ParameterCandidate(
        name="q",
        sample_url="https://t.test/search?q=1",
        urls=["https://t.test/search?q=1"],
        risk="high",
    )
    probe = ReflectionProbe(
        _ReflectHttp(), _SilentConsole(), marker="Tok", concurrency=1, batch_size=2
    )

    async def scenario() -> None:
        out = await probe.probe_candidates([candidate])
        assert out[0].reflected is True
        assert out[0].marker

    asyncio.run(scenario())

# ---------------------------------------------------------------------------
# tools.external
# ---------------------------------------------------------------------------
def test_external_line_and_subfinder_parsers() -> None:
    assert parse_lines("a\n\nb\n") == ["a", "b"]
    assert parse_subfinder("a.ex.test\nother.test\n.ex.test\n", domain="ex.test") == ["a.ex.test", "ex.test"]
    assert parse_url_lines("https://a/\nftp://x\nhttps://b/") == ["https://a/", "https://b/"]


def test_parse_katana_json_and_plain() -> None:
    crawl = parse_katana(
        "\n".join(
            [
                json.dumps({"request": {"endpoint": "https://t/a"}, "form": {"action": "/login"}}),
                "https://t/b",
                json.dumps({"url": "https://t/c", "forms": [{"action": "/x"}]}),
                "not-json-or-url",
            ]
        )
    )
    assert crawl.urls == ["https://t/a", "https://t/b", "https://t/c"]
    assert len(crawl.forms) == 2
    assert crawl.to_dict()["tool"] == "katana"


def test_parse_dalfox_and_nuclei() -> None:
    dalfox = parse_dalfox(
        "\n".join(
            [
                json.dumps(
                    {
                        "url": "https://t/?q=1",
                        "param": "q",
                        "payload": "<svg>",
                        "method": "get",
                        "severity": "High",
                        "evidence": "reflected",
                    }
                ),
                "[VULN] https://t/?x=1 found",
                "noise",
            ]
        )
    )
    assert dalfox[0].parameter == "q"
    assert dalfox[0].to_dict()["tool"] == "dalfox"
    assert any(f.url.startswith("https://t/") for f in dalfox)

    nuclei = parse_nuclei(
        "\n".join(
            [
                json.dumps(
                    {
                        "template-id": "generic-xss",
                        "info": {"name": "Reflected XSS", "severity": "high"},
                        "matched-at": "https://t/?q=1",
                        "matcher-name": "q",
                    }
                ),
                json.dumps({"template-id": "sqli", "info": {"name": "SQLi"}, "matched-at": "https://t/"}),
                "{bad",
            ]
        )
    )
    assert len(nuclei) == 1
    assert nuclei[0].template == "generic-xss"


def test_parse_ffuf_arjun_x8_kxss_wfuzz() -> None:
    ffuf = parse_ffuf(
        'noise {"results":[{"url":"https://t/a","status":200,"length":10,"words":1,'
        '"content-type":"text/html","redirectlocation":""}]}'
    )
    assert ffuf == [
        {
            "url": "https://t/a",
            "status": 200,
            "length": 10,
            "words": 1,
            "content_type": "text/html",
            "redirect": "",
        }
    ]
    assert parse_ffuf("") == []
    assert parse_ffuf("not-json") == []

    x8 = parse_x8_json('{"parameters":["q","callback"]}', url="https://t/")
    assert x8["https://t/"] == ["callback", "q"]

    kxss = parse_kxss(
        "URL: https://t/?q=1 Param: q Unfiltered: [<>\"']\nhttps://t/?x=1 [<>]"
    )
    assert kxss[0][1] == "q"
    assert "<>" in kxss[1][2]

    wfuzz = parse_wfuzz_json(
        json.dumps([{"url": "https://t/", "payload": "x", "code": 200}])
    )
    assert wfuzz[0].tool == "wfuzz"
    assert isinstance(wfuzz[0], ExternalFinding)


# ---------------------------------------------------------------------------
# recon.openapi
# ---------------------------------------------------------------------------
def test_parse_openapi_v3_and_swagger2() -> None:
    v3 = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.test/v1"}],
        "paths": {
            "/users/{id}": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                ],
                "get": {
                    "operationId": "getUser",
                    "parameters": [
                        {"name": "q", "in": "query", "schema": {"type": "string", "example": "hi"}}
                    ],
                },
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {
                                        "name": {"type": "string"},
                                        "active": {"type": "boolean"},
                                    },
                                }
                            }
                        }
                    }
                },
            }
        },
    }
    ops = parse_openapi(v3, "https://api.test/openapi.json")
    assert len(ops) == 2
    get_op = next(o for o in ops if o.method == "GET")
    assert "q=hi" in get_op.url
    assert "1" in get_op.url  # path param example
    assert get_op.operation_id == "getUser"
    post_op = next(o for o in ops if o.method == "POST")
    assert post_op.content_type == "application/json"
    assert "name" in post_op.body_names()
    assert APIParameter(name="q").to_dict()["location"] == "query"

    swagger = {
        "swagger": "2.0",
        "host": "legacy.test",
        "basePath": "/api",
        "schemes": ["https"],
        "paths": {
            "/echo": {
                "get": {
                    "parameters": [
                        {"name": "msg", "in": "query", "type": "string", "default": "x"},
                        {
                            "name": "body",
                            "in": "body",
                            "schema": {
                                "type": "object",
                                "properties": {"title": {"type": "string"}},
                            },
                        },
                    ]
                }
            }
        },
    }
    legacy = parse_openapi(swagger, "https://ignored.test/swagger.json")
    assert legacy[0].url.startswith("https://legacy.test/api/echo")
    assert "msg=x" in legacy[0].url


def test_parse_spec_text_and_finder() -> None:
    assert parse_spec_text("", "https://t/openapi.json") == []
    assert parse_spec_text('{"foo":1}', "https://t/openapi.json") == []
    assert parse_spec_text("{", "https://t/openapi.json") == []
    doc = {"openapi": "3.0.0", "paths": {"/a": {"get": {}}}}
    assert parse_spec_text(json.dumps(doc), "https://t/openapi.json")

    http = _FakeHttp(
        {
            "https://t.test/openapi.json": _Resp(
                json.dumps(
                    {
                        "openapi": "3.0.0",
                        "paths": {"/ping": {"get": {"parameters": [{"name": "q", "in": "query"}]}}},
                    }
                )
            ),
            "https://t.test/swagger.json": _Resp("<html>not a spec</html>", headers={"content-type": "text/html"}),
        },
        default=_Resp("", status=404, error="missing"),
    )
    finder = OpenAPIFinder(http, _SilentConsole(), paths=["/openapi.json", "/swagger.json"], max_operations=10)

    async def run() -> None:
        ops = await finder.discover("https://t.test/")
        assert len(ops) == 1
        assert ops[0].method == "GET"

    asyncio.run(run())


# ---------------------------------------------------------------------------
# analysis.cst_taint
# ---------------------------------------------------------------------------
def test_cst_helper_source_and_sanitizer_names() -> None:
    assert _source_name("location.hash") == "location.hash"
    assert _source_name("window.location.search") == "location.search"
    assert _source_name("document.cookie") == "document.cookie"
    assert _source_name("safe.value") == ""
    assert _sanitizer_name("DOMPurify.sanitize") == "DOMPurify"
    assert _sanitizer_name("encodeURIComponent") == "encodeURIComponent"
    assert _sanitizer_name("noop") == ""


def test_analyze_javascript_cst_empty_and_taint_flow() -> None:
    assert analyze_javascript_cst("") == []
    if not CST_AVAILABLE:
        assert analyze_javascript_cst("el.innerHTML = location.hash") == []
        return
    flows = analyze_javascript_cst(
        "var x = location.hash;\nel.innerHTML = x;",
        url="https://t/app.js",
    )
    assert flows
    assert any(flow.sink for flow in flows)


def test_cst_text_helper_tolerates_bad_nodes() -> None:
    assert cst_taint._text(object()) == ""
    assert cst_taint._line(object()) == 1


# ---------------------------------------------------------------------------
# core.browser helpers
# ---------------------------------------------------------------------------
def test_match_token_channels_and_sink_metadata() -> None:
    token = "TOK123"
    assert match_token({}, token) is None
    hit = match_token(
        {
            "hits": [f"executed {token}"],
            "verifications": [{"token": token}],
            "sinks": [{"sink": "innerHTML", "dom_path": "#app", "executed": True, "value": token}],
            "html": f"<div>{token}</div>",
        },
        token,
    )
    assert hit is not None
    assert hit["executed"] == "yes"
    assert hit["verified"] == "yes"
    assert hit["in_dom"] == "yes"
    assert hit["sink"] == "innerHTML"
    assert hit["dom_path"] == "#app"

    sink_only = match_token({"sinks": [{"sink": "eval", "value": token}]}, token)
    assert sink_only is not None
    assert sink_only["executed"] == "no"


def test_browser_scope_and_chromium_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _truncate("abcdef", 4) == "abc…"
    assert _truncate("ab", 10) == "ab"
    assert _url_is_allowed("https://t/", None) is True
    assert _url_is_allowed("https://t/", lambda u: u.startswith("https://t/")) is True
    assert _url_is_allowed("https://t/", lambda _u: (_ for _ in ()).throw(RuntimeError("boom"))) is False

    monkeypatch.setenv("XOXSS_CHROMIUM", "C:/fake/chrome.exe")
    candidates = chromium_candidates()
    assert candidates[0].endswith("chrome.exe") or "fake" in candidates[0].lower()
    # detect should skip missing files
    assert detect_chromium_binary() is None or isinstance(detect_chromium_binary(), str)

    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    if __import__("os").name != "nt":
        assert "headed mode" in headed_diagnostic()
    else:
        assert headed_diagnostic() == ""
