"""Phase 6: deterministic end-to-end tests (loopback server only).

Covers the modernization spec's acceptance list:
1. reflected XSS + early-exit + inert comment non-false-positive
2. stored XSS via trigger URL + blind OOB callback correlation
3. DOM XSS + CSTI detection
4. GraphQL + SOAP structured injection
5. cross-origin credential stripping
6. SQLite/checkpoint resume + bounded-memory behavior
7. MCP handlers + SARIF v2.1.0 validation
"""

from __future__ import annotations

import asyncio
import json
import threading
import tracemalloc
from argparse import Namespace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import islice
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, cast
from urllib.parse import parse_qs, urlsplit

import pytest

from xoxss.core.config import ScanConfig
from xoxss.core.finding import Finding, ScanStats
from xoxss.core.http import HttpEngine
from xoxss.core.state import StateStore
from xoxss.models import FilterProfile
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console
from xoxss.verifier.ast_analyzer import classify_placement, grade_evidence
from xoxss.verifier.prober import probe_parameter


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *_args: Any) -> None:
        return None

    def _send(self, body: str, status: int = 200, ctype: str = "text/html; charset=utf-8") -> None:
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        value = query.get("q", [""])[0]
        state = self.server.state  # type: ignore[attr-defined]
        if parsed.path == "/cb":
            state["hits"].append(self.path)
            self._send("ok", ctype="text/plain")
        elif parsed.path == "/oob-poll":
            self._send("\n".join(state["hits"]), ctype="text/plain")
        elif parsed.path == "/search":
            self._send(f"<html><body>Result: {value}</body></html>")
        elif parsed.path == "/comment":
            import html as html_lib

            self._send(f"<html><!-- {html_lib.escape(value)} --><body>ok</body></html>")
        elif parsed.path == "/form":
            self._send(
                '<form method="POST" action="/submit">'
                '<input name="comment"><input type="submit"></form>'
            )
        elif parsed.path in ("/post", "/trigger"):
            comments = "".join(f"<div>{c}</div>" for c in state["comments"])
            self._send(f"<html><body>{comments}</body></html>")
        elif parsed.path == "/dom":
            self._send(
                "<html><body><div id='out'></div><script>"
                "document.getElementById('out').innerHTML = new URLSearchParams(location.search).get('q');"
                "</script></body></html>"
            )
        elif parsed.path == "/tpl":
            self._send(f"<html><body><div>{value}</div></body></html>")
        elif parsed.path == "/redir":
            self.send_response(302)
            self.send_header("Location", state["echo_url"])
            self.end_headers()
        else:
            self._send("not found", status=404)

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        state = self.server.state  # type: ignore[attr-defined]
        if parsed.path == "/submit":
            form = parse_qs(raw)
            state["comments"].append(form.get("comment", [""])[0])
            comments = "".join(f"<div>{c}</div>" for c in state["comments"])
            self._send(
                '<html><body><form method="POST" action="/submit">'
                f'<input name="comment"></form>{comments}</body></html>'
            )
        elif parsed.path == "/graphql":
            try:
                body = json.loads(raw or "{}")
            except Exception:
                body = {}
            query = str(body.get("query") or "")
            if "__schema" in query:
                schema = {
                    "types": [
                        {
                            "name": "Post",
                            "kind": "OBJECT",
                            "fields": [
                                {
                                    "name": "description",
                                    "args": [{"name": "input", "type": {"name": "String", "kind": "SCALAR"}}],
                                    "type": {"name": "String", "kind": "SCALAR"},
                                }
                            ],
                        }
                    ]
                }
                self._send(json.dumps({"data": {"__schema": schema}}), ctype="application/json")
                return
            variables = body.get("variables") or {}
            reflected = next(iter(variables.values()), "") if variables else ""
            self._send(json.dumps({"data": {"description": reflected}}), ctype="application/json")
        elif parsed.path == "/service.asmx":
            self._send(
                f"<soap:Envelope><soap:Body><result>{raw}</result></soap:Body></soap:Envelope>",
                ctype="text/xml",
            )
        elif parsed.path == "/echo":
            state["echo_headers"] = dict(self.headers.items())
            self._send("ok", ctype="text/plain")
        else:
            self._send("not found", status=404)


class _EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *_args: Any) -> None:
        return None

    def do_GET(self) -> None:
        self.server.state["headers"] = dict(self.headers.items())  # type: ignore[attr-defined]
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.state = {"comments": [], "hits": [], "echo_url": ""}  # type: ignore[attr-defined]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    host, port = srv.server_address[:2]
    yield srv, f"http://{host}:{port}"
    srv.shutdown()
    srv.server_close()


def _scanner(tmp_path: Path, target: str, **overrides: Any) -> XSSScanner:
    kwargs: Dict[str, Any] = dict(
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
        max_payloads=6,
        timeout=10,
        retries=0,
        report="none",
        state_dir=str(tmp_path / "state"),
        report_dir=str(tmp_path / "reports"),
    )
    kwargs.update(overrides)
    config = ScanConfig(target=target, **kwargs)  # type: ignore[arg-type]
    return XSSScanner(config.target, config, Console(quiet=True, log_file=None))


def _playwright_ready() -> bool:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            return Path(pw.chromium.executable_path).exists()
    except Exception:
        return False


requires_browser = pytest.mark.skipif(not _playwright_ready(), reason="Playwright Chromium not installed")


# --------------------------------------------------------------------------- #
# 1. Reflected + early-exit + inert comment
# --------------------------------------------------------------------------- #


def test_reflected_http_evidence_and_comment_inert(server, tmp_path: Path) -> None:
    _srv, base = server
    scanner = _scanner(tmp_path, base + "/search?q=hello")
    findings = asyncio.run(scanner.run())
    assert scanner.report_unverified or findings, "reflected payload produced no evidence"
    assert not [f for f in scanner.report_findings if "comment" in f.url]

    async def _probe_comment() -> FilterProfile:
        stats = ScanStats()
        engine = HttpEngine(Console(quiet=True, log_file=None), stats, timeout=10, retries=0)
        await engine.start()
        try:
            profile, _analysis = await probe_parameter(engine, base + "/comment", "q")
            return profile
        finally:
            await engine.close()

    profile = asyncio.run(_probe_comment())
    placement = classify_placement("<!-- MARKER -->", "MARKER")
    assert placement.kind == "comment"
    assert grade_evidence(placement, profile).value == "reflected_unverified"


# --------------------------------------------------------------------------- #
# 2. Stored via trigger URL + blind OOB correlation
# --------------------------------------------------------------------------- #


def test_stored_trigger_url_detection(server, tmp_path: Path) -> None:
    _srv, base = server
    _srv.state["echo_url"] = base + "/echo"
    scanner = _scanner(
        tmp_path,
        base + "/form",
        stored=True,
        sxss_trigger_urls=[base + "/post"],
        max_payloads=4,
    )
    asyncio.run(scanner.run())
    collected = [*scanner.findings, *scanner.report_unverified, *scanner.leads]
    assert any("Stored" in f.kind for f in collected), [
        (f.kind, f.confidence) for f in collected
    ]


@requires_browser
def test_blind_oob_callback_correlation(server, tmp_path: Path) -> None:
    _srv, base = server
    scanner = _scanner(
        tmp_path,
        base + "/form",
        no_browser=False,
        browser="playwright",
        headless=True,
        browser_workers=1,
        stored=True,
        blind=base + "/cb",
        interactsh=None,
        oob_poll=base + "/oob-poll",
    )
    asyncio.run(scanner.run())
    assert _srv.state["hits"], "blind payload never reached the callback endpoint"
    assert [f for f in scanner.findings if f.kind.startswith("Blind")]


# --------------------------------------------------------------------------- #
# 3. DOM + CSTI
# --------------------------------------------------------------------------- #


@requires_browser
def test_dom_xss_browser_confirmed(server, tmp_path: Path) -> None:
    _srv, base = server
    scanner = _scanner(
        tmp_path,
        base + "/dom?q=hello",
        no_browser=False,
        browser="playwright",
        headless=True,
        browser_workers=1,
        dom=True,
        dom_source_probes=True,
    )
    asyncio.run(scanner.run())
    assert [f for f in scanner.findings if "DOM" in f.kind and f.confidence == "confirmed"]


def test_csti_template_lead(server, tmp_path: Path) -> None:
    _srv, base = server
    scanner = _scanner(tmp_path, base + "/tpl?q={{7*7}}", extended_analysis=True)
    asyncio.run(scanner.run())
    collected = [*scanner.findings, *scanner.leads]
    assert any("Template" in f.kind for f in collected), [
        (f.kind, f.confidence) for f in collected
    ]


# --------------------------------------------------------------------------- #
# 4. GraphQL + SOAP structured injection (real loopback endpoints)
# --------------------------------------------------------------------------- #


def test_graphql_structured_delivery(server, tmp_path: Path) -> None:
    _srv, base = server
    scanner = _scanner(tmp_path, base + "/graphql", graphql_xss=True)
    try:
        asyncio.run(scanner._run_graphql_xss(base + "/graphql"))
    finally:
        asyncio.run(scanner.http.close())
    collected = [*scanner.findings, *scanner.leads]
    assert any(f.kind.startswith("GraphQL") for f in collected)


def test_soap_structured_probe(server, tmp_path: Path) -> None:
    _srv, base = server
    scanner = _scanner(tmp_path, base + "/service.asmx", soap=True)
    try:
        asyncio.run(scanner._run_soap_probe(base + "/service.asmx"))
    finally:
        asyncio.run(scanner.http.close())
    collected = [*scanner.findings, *scanner.leads]
    assert any(f.kind.startswith("SOAP") for f in collected)


# --------------------------------------------------------------------------- #
# 5. Cross-origin credential stripping (real redirect)
# --------------------------------------------------------------------------- #


def test_cross_origin_credential_stripping(server) -> None:
    srv_a, base_a = server
    echo = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    echo.state = {"headers": {}}  # type: ignore[attr-defined]
    thread = threading.Thread(target=echo.serve_forever, daemon=True)
    thread.start()
    host_b, port_b = echo.server_address[:2]
    try:
        srv_a.state["echo_url"] = f"http://{host_b}:{port_b}/echo"

        async def _run() -> None:
            engine = HttpEngine(
                Console(quiet=True, log_file=None),
                ScanStats(),
                headers={"Authorization": "Bearer SECRET", "X-Test": "1"},
                cookies={"session": "abc"},
                timeout=10,
                retries=0,
                auth_origin=base_a,
                redirect_scope=lambda url: True,
            )
            await engine.start()
            try:
                await engine.get(base_a + "/redir", allow_redirects=True)
            finally:
                await engine.close()

        asyncio.run(_run())
        seen = {k.lower(): v for k, v in cast(Any, echo).state["headers"].items()}
        assert "authorization" not in seen
        assert "cookie" not in seen
        assert seen.get("x-test") == "1"
    finally:
        echo.shutdown()
        echo.server_close()


# --------------------------------------------------------------------------- #
# 6. Resume (--resume scan-id) + bounded memory
# --------------------------------------------------------------------------- #


def test_resume_scan_id_resolution(tmp_path: Path) -> None:
    from xoxss.app import _resolve_resume_target

    store = StateStore("https://target.test/search?q=1", str(tmp_path / "state"), enabled=True)
    store.save(force=True)
    digest = store.path.stem.rsplit("-", 1)[-1]
    args = cast(Namespace, SimpleNamespace(state_dir=str(tmp_path / "state"), resume=digest[:6], target=[]))
    console = Console(quiet=True, log_file=None)
    assert _resolve_resume_target(args, console) is None
    assert args.target == ["https://target.test/search?q=1"]

    missing = cast(Namespace, SimpleNamespace(state_dir=str(tmp_path / "state"), resume="deadbeefcafe", target=[]))
    assert _resolve_resume_target(missing, console) == 2


def test_bounded_memory_wordlist_and_har_streaming(tmp_path: Path) -> None:
    from xoxss.ingestion.har import parse_har_entries
    from xoxss.scan.fuzzer import DIR_WORDS, load_wordlist

    tracemalloc.start()
    try:
        words = load_wordlist(None, DIR_WORDS, 500)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(words) <= 500
    assert peak < 8 * 1024 * 1024

    entries = [
        {
            "request": {"method": "GET", "url": f"https://t.test/{i}", "headers": []},
            "response": {"status": 200, "content": {"mimeType": "text/html", "text": "x"}},
        }
        for i in range(300)
    ]
    har_path = tmp_path / "many.har"
    har_path.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    first_two = list(islice(parse_har_entries(har_path), 2))
    assert len(first_two) == 2
    assert first_two[0]["url"] == "https://t.test/0"


# --------------------------------------------------------------------------- #
# 7. MCP handlers + SARIF validation
# --------------------------------------------------------------------------- #


def test_mcp_tool_call_get_findings(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    from xoxss.core.finding_db import FindingDB
    from xoxss.interfaces.mcp_server import build_mcp_server

    db = FindingDB(str(tmp_path / "temp" / "findings.db"))
    finding = Finding(
        kind="Reflected XSS",
        url="https://target.test/x?q=1",
        parameter="q",
        method="GET",
        payload="<svg onload=alert(1)>",
        evidence="js-executed: t",
        confidence="confirmed",
        source="query",
    )
    db.record_finding(finding)
    server = build_mcp_server()
    result = asyncio.run(server.call_tool("get_findings", {"state_dir": str(tmp_path), "limit": 10}))
    assert finding.finding_id in str(result)


def test_sarif_document_shape(tmp_path: Path) -> None:
    from xoxss.scan.reporting import build_sarif

    scanner = _scanner(tmp_path, "http://127.0.0.1:9/search?q=hello")
    finding = Finding(
        kind="Reflected XSS",
        url="http://127.0.0.1:9/search?q=1",
        parameter="q",
        method="GET",
        payload="<svg onload=alert(1)>",
        evidence="js-executed: t",
        confidence="confirmed",
        source="query",
    )
    assert scanner.add_finding(finding) is True
    document = build_sarif(scanner)
    assert document["version"] == "2.1.0"
    runs = document["runs"]
    assert runs and runs[0]["tool"]["driver"]["name"]
    assert runs[0]["results"], "confirmed finding must appear in SARIF results"
    assert runs[0]["results"][0]["message"]["text"]
