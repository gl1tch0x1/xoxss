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

    def do_POST(self) -> None:
        from urllib.parse import parse_qs as _parse_qs
        from urllib.parse import urlsplit as _urlsplit

        path = _urlsplit(self.path).path
        if path == "/upload":
            import re as _re

            ctype = self.headers.get("Content-Type", "")
            boundary = ""
            for part in ctype.split(";"):
                part = part.strip()
                if part.startswith("boundary="):
                    boundary = part[len("boundary="):].strip('"')
            try:
                length = min(1_000_000, max(0, int(self.headers.get("Content-Length", "0"))))
            except ValueError:
                length = 0
            body = self.rfile.read(length) if length else b""
            if boundary:
                for chunk in body.split(("--" + boundary).encode()):
                    if b"\r\n\r\n" not in chunk:
                        continue
                    head, _, data = chunk.partition(b"\r\n\r\n")
                    if data.endswith(b"\r\n"):
                        data = data[:-2]
                    head_text = head.decode("utf-8", "replace")
                    fname = _re.search(r'filename="([^"]+)"', head_text)
                    if fname:
                        safe = fname.group(1).replace("/", "_").replace("\\", "_")
                        self.server.state["uploads"][safe] = (data, "")  # type: ignore[attr-defined]
            links = "".join(
                f"<li><a href='/uploads/{name}'>{name}</a></li>"
                for name in self.server.state["uploads"]  # type: ignore[attr-defined]
            )
            self._send(f"<p>Uploaded</p><ul>{links}</ul>")
            return
        if path.rstrip("/") in ("/stored-print", "/stored-print/print", "/blind-store"):
            try:
                length = min(16_384, max(0, int(self.headers.get("Content-Length", "0"))))
                form = _parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
                comment = form.get("comment", [""])[0]
                if comment:
                    self.server.state["stored"].append(comment[:2000])  # type: ignore[attr-defined]
            except (ValueError, OSError):
                self._send("Bad request", ctype="text/plain")
                return
            self.send_response(303)
            self.send_header("Location", path)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send("Not found", ctype="text/plain")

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
        elif parsed.path == "/pp":
            self._send(
                "<main id='out'></main><script>"
                "function parseBracket(qs){ const o={};"
                " for (const pair of new URLSearchParams(qs)) {"
                "  const parts = pair[0].replace(/]/g, '').split(/\\[|\\./).filter(Boolean);"
                "  let cur = o;"
                "  for (let i = 0; i < parts.length - 1; i++) {"
                "    cur[parts[i]] = cur[parts[i]] || {}; cur = cur[parts[i]]; }"
                "  cur[parts[parts.length - 1]] = pair[1]; }"
                " return o; }"
                "function merge(t, s) { for (const k in s) {"
                "  if (s[k] && typeof s[k] === 'object') merge(t[k] = t[k] || {}, s[k]);"
                "  else t[k] = s[k]; } return t; }"
                "const opts = merge({}, parseBracket(location.search.slice(1)));"
                "const out = document.querySelector('#out');"
                "if (opts.html) out.innerHTML = opts.html;"
                "</script>"
            )
        elif parsed.path == "/upload":
            links = "".join(
                f"<li><a href='/uploads/{name}'>{name}</a></li>" for name in self.server.state["uploads"]  # type: ignore[attr-defined]
            )
            self._send(
                "<form method='post' enctype='multipart/form-data' action='/upload'>"
                "<input name='title'><input type='file' name='file'>"
                "<button>Upload</button></form><ul>" + links + "</ul>"
            )
        elif parsed.path.startswith("/uploads/"):
            name = parsed.path[len("/uploads/"):]
            entry = self.server.state["uploads"].get(name)  # type: ignore[attr-defined]
            if entry is None:
                self._send("Not found", ctype="text/plain")
            else:
                data, declared = entry
                ctype = "image/svg+xml" if name.endswith(".svg") else "text/html; charset=utf-8" if name.endswith(".html") else declared or "text/plain"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        elif parsed.path.rstrip("/") in ("/stored-print", "/stored-print/print", "/blind-store"):
            print_view = "print=1" in parsed.query or parsed.path.rstrip("/").endswith("/print")
            stored = self.server.state["stored"]  # type: ignore[attr-defined]
            rendered = "".join(
                f"<li>{item if (print_view or parsed.path == '/blind-store') else __import__('html').escape(item)}</li>"
                for item in stored
            )
            self._send(
                "<form method='post'><input name='comment'><button>Save</button></form>"
                f"<ul>{rendered}</ul>"
            )
        elif parsed.path == "/oob-poll":
            params = parse_qs(parsed.query, keep_blank_values=True)
            marker = params.get("m", [""])[0]
            hits = self.server.state["oob_hits"]  # type: ignore[attr-defined]
            if marker:
                hits.append({"marker": marker, "raw": f"callback m={marker}", "protocol": "http", "remote-address": "127.0.0.1"})
            self._send(json.dumps({"hits": hits}), ctype="application/json")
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
    server.state = {"uploads": {}, "stored": [], "oob_hits": []}  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _scanner(target: str, tmp_path: Path, **overrides: Any) -> XSSScanner:
    config_kwargs: Dict[str, Any] = dict(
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
    config_kwargs.update(overrides)
    config = ScanConfig(target=target, **config_kwargs)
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


# --------------------------------------------------------------------------- #
# P1: sanitizer fingerprinting + prototype-pollution inventory (unit)
# --------------------------------------------------------------------------- #


def test_inventory_fingerprints_dompurify_with_risky_config() -> None:
    js = (
        "window.DOMPurify = { version: '3.1.0' };\n"
        "const clean = DOMPurify.sanitize(dirty, {SAFE_FOR_XML: false, ADD_TAGS: ['math']});"
    )
    surface = analyze_js_surface(
        "https://example.test/page", [_Script("https://example.test/app.js", js)]
    )
    assert len(surface.sanitizers) == 1
    entry = surface.sanitizers[0]
    assert entry["name"] == "DOMPurify"
    assert entry["version"] == "3.1.0"
    assert "SAFE_FOR_XML" in entry["config_flags"]  # type: ignore[operator]
    assert entry["safe_for_xml_off"] is True


def test_inventory_detects_pp_sink_with_gadget() -> None:
    js = (
        "function merge(t, s) { for (const k in s) { t[k] = s[k]; } return t; }\n"
        "const opts = merge({}, JSON.parse(input));\n"
        "out.innerHTML = opts.html || '';"
    )
    surface = analyze_js_surface("https://example.test/", [_Script("https://example.test/a.js", js)])
    assert surface.pp_candidates
    assert surface.pp_candidates[0]["confidence"] >= 0.8  # type: ignore[operator]


# --------------------------------------------------------------------------- #
# P1: browser integration (PP, file upload, stored print view, blind OOB)
# --------------------------------------------------------------------------- #


@requires_browser
def test_proto_pollution_confirmed_on_fixture(dom_server: str, tmp_path: Path) -> None:
    scanner = _scanner(dom_server + "/pp", tmp_path)
    findings = _run(scanner)
    hits = [f for f in findings if "prototype pollution" in f.kind.lower()]
    assert hits, [(f.kind, f.parameter, f.confidence) for f in findings]
    assert any(f.confidence == "confirmed" for f in hits)


@requires_browser
def test_svg_file_upload_executes(dom_server: str, tmp_path: Path) -> None:
    scanner = _scanner(dom_server + "/upload", tmp_path, stored=True)
    findings = _run(scanner)
    hits = [f for f in findings if "file upload" in f.kind.lower()]
    assert hits, [(f.kind, f.parameter, f.confidence) for f in findings]
    assert any(f.confidence == "confirmed" for f in hits)


@requires_browser
def test_stored_payload_executes_in_print_view(dom_server: str, tmp_path: Path) -> None:
    scanner = _scanner(dom_server + "/stored-print", tmp_path, stored=True)
    findings = _run(scanner)
    hits = [f for f in findings if "stored" in f.kind.lower()]
    assert hits, [(f.kind, f.parameter, f.confidence) for f in findings]
    assert any(f.confidence == "confirmed" for f in hits)


@requires_browser
def test_blind_oob_callback_confirmed(dom_server: str, tmp_path: Path) -> None:
    poll_url = dom_server + "/oob-poll"
    scanner = _scanner(
        dom_server + "/blind-store",
        tmp_path,
        stored=True,
        oob_poll=poll_url,
        blind=poll_url,
        oob_interval=1,
        oob_wait=15,
    )
    findings = _run(scanner)
    hits = [f for f in findings if "blind" in f.kind.lower()]
    assert hits, [(f.kind, f.parameter, f.confidence) for f in findings]
