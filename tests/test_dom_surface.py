"""P0 DOM-surface stages: inventory, cross-origin postMessage, clipboard,
DOM clobbering and CSP JSONP gadgets — unit + browser integration tests
against a loopback fixture (skipped when no Playwright Chromium exists).
"""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List, cast

import pytest

from xoxss.core.config import ScanConfig
from xoxss.scan.dom_inventory import analyze_js_surface
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console


def _playwright_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as playwright:
            return Path(playwright.chromium.executable_path).exists()
    except Exception:
        return False


requires_browser = pytest.mark.skipif(
    not _playwright_available(), reason="Playwright Chromium binary not installed"
)


# --------------------------------------------------------------------------- #
# Static inventory (unit)
# --------------------------------------------------------------------------- #


class _Script:
    def __init__(self, url: str, content: str) -> None:
        self.url = url
        self.content = content


_UNCHECKED_LISTENER = """
addEventListener('message', event => {
  document.querySelector('#out').innerHTML = event.data;
});
"""

_CHECKED_LISTENER = """
window.addEventListener('message', function (event) {
  if (event.origin !== location.origin) { return; }
  document.querySelector('#out').innerHTML = event.data;
});
"""


def test_inventory_flags_unchecked_postmessage_listener() -> None:
    surface = analyze_js_surface(
        "https://example.test/page", [_Script("https://example.test/app.js", _UNCHECKED_LISTENER)]
    )
    assert surface.has_postmessage_listener
    assert surface.has_unchecked_postmessage_listener is True
    assert surface.postmessage_listeners[0]["origin_checked"] is False


def test_inventory_recognises_origin_checked_listener() -> None:
    surface = analyze_js_surface(
        "https://example.test/page", [_Script("https://example.test/app.js", _CHECKED_LISTENER)]
    )
    assert surface.postmessage_listeners[0]["origin_checked"] is True
    assert surface.has_unchecked_postmessage_listener is False


def test_inventory_finds_clobber_candidates_and_gadget_sinks() -> None:
    js = (
        "var s = document.createElement('script');"
        " s.src = window.mGlobals && window.mGlobals.nuanceLaunchJS;"
        " document.head.appendChild(s);"
        " fetch('/api/jsonp?callback=' + cb);"
        " document.addEventListener('paste', e => {"
        "   out.innerHTML = e.clipboardData.getData('text/html'); });"
    )
    surface = analyze_js_surface("https://example.test/page", [_Script("https://example.test/app.js", js)])
    candidates = {(c["global"], c["property"]) for c in surface.clobber_candidates}
    assert ("mGlobals", "nuanceLaunchJS") in candidates
    assert surface.jsonp_endpoints == ["/api/jsonp?callback="]
    assert surface.clipboard_handlers
    assert surface.script_src_sinks


def test_inventory_assigned_global_is_not_a_clobber_candidate() -> None:
    js = "window.appConfig = {url: '/x'}; load(window.appConfig.url);"
    surface = analyze_js_surface("https://example.test/", [_Script("https://example.test/a.js", js)])
    assert surface.clobber_candidates == []


# --------------------------------------------------------------------------- #
# Browser integration against a loopback fixture
# --------------------------------------------------------------------------- #


class DomFixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def _send(self, body: str, ctype: str = "text/html; charset=utf-8", headers: Dict[str, str] | None = None) -> None:
        payload = body.encode("utf-8", "replace")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        from urllib.parse import parse_qs, urlsplit

        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        value = params.get("q", [""])[0]
        if parsed.path == "/postmessage":
            self._send(
                "<main id='out'></main><script>"
                "addEventListener('message', event => {"
                " document.querySelector('#out').innerHTML = event.data; });"
                "</script>"
            )
        elif parsed.path == "/dom-message-checked":
            self._send(
                "<main id='out'></main><script>"
                "addEventListener('message', event => {"
                " if (event.origin !== location.origin) return;"
                " document.querySelector('#out').innerHTML = event.data; });"
                "</script>"
            )
        elif parsed.path == "/dom-paste":
            self._send(
                "<main id='out' tabindex='0'></main><script>"
                "document.addEventListener('paste', event => {"
                " const html = event.clipboardData && event.clipboardData.getData('text/html');"
                " if (html) document.querySelector('#out').innerHTML = html; });"
                "</script>"
            )
        elif parsed.path == "/clobber":
            self._send(
                f"<div id='slot'>{value}</div><script>"
                "window.addEventListener('load', function () {"
                "var s = document.createElement('script');"
                "s.src = window.mGlobals && window.mGlobals.nuanceLaunchJS;"
                "if (s.src) (document.head || document.documentElement).appendChild(s);"
                "});"
                "</script>"
            )
        elif parsed.path == "/api/jsonp":
            callback = params.get("callback", [""])[0]
            self._send(
                f"{callback}({json.dumps({'ok': True})});",
                ctype="application/javascript; charset=utf-8",
            )
        elif parsed.path == "/csp-gadget-loader.js":
            self._send(
                "const cb = new URLSearchParams(location.search).get('cb');"
                "const s = document.createElement('script');"
                "s.src = '/api/jsonp?callback=' + encodeURIComponent(cb || '');"
                "document.body.appendChild(s);",
                ctype="application/javascript; charset=utf-8",
            )
        elif parsed.path == "/csp-gadget":
            self._send(
                "<main id='out'></main><script src=\"/csp-gadget-loader.js\"></script>",
                headers={"Content-Security-Policy": "script-src 'self'"},
            )
        else:
            self._send(f"<main>{value}</main>")


@pytest.fixture
def dom_server() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), DomFixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _scanner(target: str, tmp_path: Path) -> XSSScanner:
    config = ScanConfig(
        target=target,
        no_browser=False,
        browser=cast(Any, "playwright"),
        headless=True,
        browser_workers=1,
        no_state=True,
        no_resume=True,
        remote_payloads=False,
        payload_catalog=False,
        lazy_payloads=False,
        discover=False,
        crawl=False,
        dom=True,
        dom_source_probes=True,
        threads=1,
        concurrency=2,
        max_payloads=4,
        timeout=20,
        retries=0,
        confirm=cast(Any, "browser"),
        state_dir=str(tmp_path / "state"),
    )
    return XSSScanner(config.target, config, Console(quiet=True, log_file=None))


def _run(scanner: XSSScanner) -> List[Any]:
    return asyncio.run(scanner.run())


@requires_browser
def test_cross_origin_postmessage_executes_in_unchecked_listener(dom_server: str, tmp_path: Path) -> None:
    scanner = _scanner(dom_server + "/postmessage", tmp_path)
    findings = _run(scanner)
    hits = [f for f in findings if "postmessage" in f"{f.kind} {f.parameter}".lower()]
    assert hits, [(f.kind, f.parameter, f.confidence) for f in findings]
    assert any(f.confidence == "confirmed" for f in hits)


@requires_browser
def test_origin_checked_postmessage_listener_rejects_spoofed_origin(dom_server: str, tmp_path: Path) -> None:
    scanner = _scanner(dom_server + "/dom-message-checked", tmp_path)
    findings = _run(scanner)
    hits = [
        f for f in findings
        if "postmessage" in f"{f.kind} {f.parameter}".lower() and f.confidence in ("confirmed", "high")
    ]
    assert hits == [], [(f.kind, f.parameter, f.confidence) for f in findings]


@requires_browser
def test_clipboard_paste_handler_executes(dom_server: str, tmp_path: Path) -> None:
    scanner = _scanner(dom_server + "/dom-paste", tmp_path)
    findings = _run(scanner)
    hits = [f for f in findings if "clipboard" in f"{f.kind} {f.parameter}".lower()]
    assert hits, [(f.kind, f.parameter, f.confidence) for f in findings]
    assert any(f.confidence == "confirmed" for f in hits)


@requires_browser
def test_dom_clobbering_chain_executes(dom_server: str, tmp_path: Path) -> None:
    scanner = _scanner(dom_server + "/clobber?q=hello", tmp_path)
    findings = _run(scanner)
    hits = [f for f in findings if "clobber" in f.kind.lower()]
    assert hits, [(f.kind, f.parameter, f.confidence) for f in findings]
    assert any(f.confidence == "confirmed" for f in hits)


@requires_browser
def test_csp_jsonp_gadget_executes(dom_server: str, tmp_path: Path) -> None:
    scanner = _scanner(dom_server + "/csp-gadget?cb=x", tmp_path)
    findings = _run(scanner)
    hits = [f for f in findings if "jsonp" in f.kind.lower() or "gadget" in f.kind.lower()]
    assert hits, [(f.kind, f.parameter, f.confidence) for f in findings]
