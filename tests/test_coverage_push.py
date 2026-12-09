from __future__ import annotations

import json

from xoxss.recon.openapi import (
    _body_from_request_body,
    parse_openapi,
    parse_spec_text,
)
from xoxss.scan.parameters import ParameterHarvester, ParameterReport
from xoxss.tools.external import (
    parse_arjun_json,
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


class _Console:
    quiet = False
    def ok(self,*a,**k): return None
    def error(self,*a,**k): return None
    def info(self,*a,**k): return None
    def debug(self,*a,**k): return None
    def warn(self,*a,**k): return None
    def raw(self,*a,**k): return None


class _Http:
    async def get(self,*a,**k): raise AssertionError
    async def post(self,*a,**k): raise AssertionError


def test_external_more_shapes() -> None:
    # dalfox JSON shape
    dalfox_json = parse_dalfox(json.dumps({"url":"http://t/?q=1","param":"q","payload":"<x>","severity":"high"}))
    assert dalfox_json and dalfox_json[0].parameter == "q"
    # nuclei list/shape (parser is tolerant; just ensure it doesn't crash)
    nuclei = parse_nuclei(json.dumps({"matched-at":"http://t/?q=1","template-id":"t","info":{"severity":"medium","name":"n"}}))
    assert isinstance(nuclei, list)
    # ffuf empty/bad
    assert parse_ffuf("not json") == []
    # wfuzz bad/shape
    wf = parse_wfuzz_json('[{"url":"http://t/","payload":"x","code":302}]')
    assert wf and wf[0].evidence == "HTTP 302"
    assert parse_wfuzz_json("nope") == []
    # kxss alternate
    kxss = parse_kxss("http://t/?q=1 [<>\"]")
    assert kxss and kxss[0][0].startswith("http://t/")
    # arjun/x8 variants
    assert parse_arjun_json('') == {}
    assert parse_arjun_json('{"http://t/":["q"]}') == {"http://t/": ["q"]}
    assert parse_x8_json('{"params":["a","b"]}', 'http://t/') == {"http://t/": ["a","b"]}
    # katana plain line
    crawl = parse_katana("http://plain.test/\n")
    assert crawl.urls == ["http://plain.test/"]
    # subfinder filters domain
    assert parse_subfinder("sub.example.com\nbad.other.com\n", "example.com") == ["sub.example.com"]
    assert parse_url_lines("") == []
    assert parse_lines("\n\n") == []


def test_openapi_more_cases() -> None:
    doc = {
        "swagger": "2.0",
        "host": "api.test",
        "basePath": "/v1",
        "schemes": ["https"],
        "paths": {
            "/users": {
                "get": {
                    "parameters": [
                        {"name": "id", "in": "query", "type": "integer", "required": True},
                        {"name": "body", "in": "body", "schema": {"type": "object", "properties": {"name": {"type": "string"}}}},
                    ]
                }
            }
        },
    }
    ops = parse_openapi(doc, "https://api.test/swagger.json")
    assert ops
    op = ops[0]
    assert op.url.startswith("https://api.test/v1/users")
    assert any(p.name == "id" for p in op.parameters)

    # request body ref/array handling
    document = {"components": {"schemas": {"X": {"type":"object","properties":{"a":{"type":"string"}}}}}}
    ctype, sample, params = _body_from_request_body(document, {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/X"}}}})
    assert ctype == "application/json"
    assert "a" in sample
    assert params and params[0].name == "a"

    # unresolved/empty
    assert parse_openapi({}, "https://x/spec.json") == []
    assert parse_spec_text("", "https://x/spec.json") == []
    assert parse_spec_text("not json", "https://x/spec.json") == []


def test_parameter_more() -> None:
    h = ParameterHarvester(_Http(), _Console(), limit=10)
    report = h.harvest(["http://example.com/?utm_source=x&q=1", "not-a-url"], domain="example.com", source="s")
    names = {c.name for c in report.candidates}
    assert "q" in names
    # utm_source may be classified low but still collected
    assert report.urls

    r = ParameterReport(domain="d")
    c = r  # just ensure object
    assert c.reflected() == []

    # from_pairs keeps sample
    rp = h.from_pairs("http://e/", [("a","1")], source="manual")
    assert rp.candidates[0].sample_url == "http://e/"
    assert rp.candidates[0].count == 1

def test_cst_taint_helpers() -> None:
    from xoxss.analysis.cst_taint import (
        _line, _pattern_names, _sanitizer_name, _snippet, _source_name, _text,
        analyze_javascript_cst,
    )

    class N:
        def __init__(self, text='', type='identifier', children=None, start_point=(0,0), end_point=(0,0)):
            self.text = text.encode() if isinstance(text, str) else text
            self.type = type
            self.children = children or []
            self.named_children = self.children
            self.start_point = start_point
            self.end_point = end_point

    n = N('location.hash')
    assert _text(n) == 'location.hash'
    assert _line(N(start_point=(3, 1))) == 4
    assert _source_name('location.hash') == 'location.hash'
    assert _sanitizer_name('DOMPurify.sanitize')
    assert _pattern_names(N('x', children=[N('y')])) == ['x']
    assert _snippet('hello world', N(start_point=(0,0), end_point=(0,5)), limit=5)

    # Should not crash when tree-sitter is unavailable or on plain code.
    flows = analyze_javascript_cst('var a = location.hash; document.body.innerHTML = a;', url='http://t/')
    assert isinstance(flows, list)

def test_cst_taint_more_helpers() -> None:
    from xoxss.analysis.cst_taint import (
        _Taint, _source_name, _sanitizer_name, _text, _line, _pattern_names,
        analyze_javascript_cst,
    )

    assert _source_name("location.search") == "location.search"
    assert _source_name("foo") == ""
    assert _sanitizer_name("DOMPurify.sanitize") == "DOMPurify"
    assert _sanitizer_name("escapeHtml") in ("escapeHTML", "escapeHtml")
    assert _sanitizer_name("nope") == ""

    taint = _Taint(source="location.hash", line=1, sanitized=False, path=["location.hash"])
    assert taint.source == "location.hash"
    assert taint.line == 1
    assert taint.sanitized is False

    class N:
        def __init__(self, text="", type="identifier", children=None, start_point=(0,0), end_point=(0,0)):
            self.text = text.encode() if isinstance(text, str) else text
            self.type = type
            self.children = children or []
            self.named_children = self.children
            self.start_point = start_point
            self.end_point = end_point

    assert _pattern_names(N("x", children=[N("y"), N("z")])) == ["x"]
    assert _text(N("hello")) == "hello"
    assert _line(N(start_point=(2, 0))) == 3

    assert analyze_javascript_cst("") == []
    assert analyze_javascript_cst("   ") == []

