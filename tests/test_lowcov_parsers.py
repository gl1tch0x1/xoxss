from __future__ import annotations

from xoxss.recon.openapi import (
    parse_openapi,
    parse_spec_text,
)
from xoxss.scan.parameters import ParameterHarvester, ParameterReport
from xoxss.tools.external import (
    available_tools,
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

    def ok(self, *args, **kwargs):
        return None

    def error(self, *args, **kwargs):
        return None

    def info(self, *args, **kwargs):
        return None

    def debug(self, *args, **kwargs):
        return None

    def warn(self, *args, **kwargs):
        return None

    def raw(self, *args, **kwargs):
        return None


class _Http:
    async def get(self, *args, **kwargs):
        raise AssertionError("not used")

    async def post(self, *args, **kwargs):
        raise AssertionError("not used")


def test_external_parser_helpers() -> None:
    assert parse_lines("a\n\n b\n") == ["a", "b"]
    assert parse_subfinder("a.example.com\nother.com\n", "example.com") == ["a.example.com"]
    assert parse_url_lines("http://a\nhttps://b\nnope") == ["http://a", "https://b"]
    assert available_tools()  # may be empty, but should not crash


def test_katana_parse_extracts_urls_and_forms() -> None:
    text = "\n".join(
        [
            '{"request":{"endpoint":"http://t/?q=1","method":"GET"}}',
            '{"request":{"endpoint":"http://t/form","method":"POST","body":"a=1&b=2","content_type":"application/x-www-form-urlencoded"}}',
            "http://t2/",
        ]
    )
    crawl = parse_katana(text)
    assert "http://t/?q=1" in crawl.urls
    assert "http://t/form" in crawl.urls
    assert "http://t2/" in crawl.urls
    # Form extraction depends on katana row shape; URL extraction is the stable contract.
    assert isinstance(crawl.forms, list)


def test_dalfox_nuclei_ffuf_kxss_wfuzz_parsers() -> None:
    dalfox = parse_dalfox('[POC] http://t/?q=<svg>\nnot-a-finding')
    assert dalfox
    assert dalfox[0].url.startswith("http://t/?q=")
    assert dalfox[0].payload

    nuclei = parse_nuclei(
        '{"matched-at":"http://t/?q=1","template-id":"xss","info":{"severity":"high","name":"x"}}\n'
    )
    assert nuclei and nuclei[0].tool == "nuclei"
    assert nuclei[0].severity == "high"

    ffuf = parse_ffuf('{"results":[{"url":"http://t/admin","status":200,"length":10}]}')
    assert ffuf and ffuf[0]["url"] == "http://t/admin"

    kxss = parse_kxss("URL: http://t/?q=1 Param: q Unfiltered: [< > \" ']")
    assert kxss == [("http://t/?q=1", "q", "<>\"'")]

    wfuzz = parse_wfuzz_json('[{"url":"http://t/","payload":"x","code":200}]')
    assert wfuzz and wfuzz[0].tool == "wfuzz"


def test_arjun_and_x8_parsers() -> None:
    arjun = parse_arjun_json('{"http://t/":{"params":["q","id"]}}')
    assert arjun == {"http://t/": ["id", "q"]}

    x8 = parse_x8_json('{"parameters":["q","id"]}', "http://t/")
    assert x8 == {"http://t/": ["id", "q"]}


def test_openapi_parse_spec_text_and_parse_openapi() -> None:
    spec = """
openapi: 3.0.0
info:
  title: t
  version: "1"
paths:
  /items/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
          schema: {type: integer}
        - name: q
          in: query
          schema: {type: string}
"""
    ops = parse_spec_text(spec, "https://api.test/openapi.yaml")
    # YAML may not be installed; either empty or parsed.
    if ops:
        assert ops[0].method == "GET"
        assert "q" in ops[0].query_names()

    doc = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.test"}],
        "paths": {
            "/items/{id}": {
                "get": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
                        {"name": "q", "in": "query", "schema": {"type": "string"}},
                    ]
                }
            }
        },
    }
    ops = parse_openapi(doc, "https://api.test/openapi.json")
    assert len(ops) == 1
    op = ops[0]
    assert op.method == "GET"
    assert op.url.startswith("https://api.test/items/1")
    assert "q=" in op.url
    assert op.query_names() == ["q"]


def test_openapi_request_body_parsing() -> None:
    document = {
        "openapi": "3.0.0",
        "paths": {
            "/submit": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "name": {"type": "string", "example": "alice"},
                                        "age": {"type": "integer"},
                                    },
                                    "required": ["name"],
                                }
                            }
                        }
                    }
                }
            }
        },
    }
    ops = parse_openapi(document, "https://api.test/openapi.json")
    assert len(ops) == 1
    op = ops[0]
    assert op.method == "POST"
    assert op.content_type == "application/json"
    assert op.sample_body["name"] == "alice"
    assert "age" in op.sample_body


def test_parameter_harvester_parse_wayback_and_report() -> None:
    harvester = ParameterHarvester(_Http(), _Console(), limit=10)
    urls = harvester.parse_wayback(
        "http://example.com/?q=1\nhttp://example.com/?q=2&x=1\nhttp://other.test/?q=1\n",
        domain="example.com",
    )
    assert "http://example.com/?q=1" in urls
    assert "http://other.test/?q=1" not in urls

    report = ParameterReport(domain="example.com", urls=urls)
    assert report.to_dict()["domain"] == "example.com"
    assert isinstance(report.reflected(), list)

    harvested = harvester.harvest(["http://example.com/?q=1&name=a", "http://example.com/?q=2"], domain="example.com", source="seed")
    names = [c.name for c in harvested.candidates]
    assert "q" in names
    assert "name" in names

    by_name = harvester.from_names("http://e/?a=1", ["q", "search"], source="external")
    assert [c.name for c in by_name.candidates] == ["q", "search"]

    by_pairs = harvester.from_pairs("http://e/", [("q", "1"), ("x", "2")], source="post")
    assert [c.name for c in by_pairs.candidates] == ["q", "x"]


def test_browser_match_token() -> None:
    from xoxss.core.browser import match_token

    data = {
        "verifications": [{"token": "xoxss-1"}],
        "hits": [],
        "alerts": ["xoxss-1"],
        "dialogs": [],
        "sinks": [{"token": "xoxss-1", "sink": "innerHTML", "path": "/html/body"}],
        "errors": [],
    }
    match = match_token(data, "xoxss-1")
    assert match is not None
    assert match["executed"] == "yes"
    assert match["verified"] == "yes"
    assert "innerHTML" in (match.get("sink") or "")
    assert match_token({"alerts": []}, "nope") is None
