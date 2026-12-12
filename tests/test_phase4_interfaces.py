"""Phase 4: MCP handlers/server, hardened REST API, plugins."""

from __future__ import annotations

import asyncio
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

import pytest

from xoxss.core.config import ScanConfig
from xoxss.core.finding import Finding, ScanStats
from xoxss.core.finding_db import FindingDB
from xoxss.interfaces import handlers
from xoxss.interfaces.api_server import make_server
from xoxss.plugins import load_plugins
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *_args: Any) -> None:
        return None

    def do_GET(self) -> None:
        from urllib.parse import parse_qs, urlsplit

        value = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
        body = f"<html><body>{value}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def loopback():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    yield f"http://{host}:{port}"
    server.shutdown()
    server.server_close()


def test_inspect_filter_profile_handler(loopback: str) -> None:
    result = asyncio.run(
        handlers.inspect_filter_profile(loopback + "/search", "q")
    )
    assert result["profile"]["states"]["<"] == "unencoded"
    assert result["blocked_for_context"] is False


def test_scan_url_handler_returns_strict_views(loopback: str) -> None:
    result = asyncio.run(
        handlers.scan_url(loopback + "/search?q=hello", max_payloads=4, browser=False)
    )
    assert result["url"].startswith(loopback)
    # HTTP-only evidence: nothing confirmed, unverified evidence present.
    assert result["findings"] == []
    assert result["unverified_evidence"]


def test_get_findings_handler(tmp_path: Path) -> None:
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
    rows = handlers.get_findings(str(tmp_path), limit=10)
    assert [r["finding_id"] for r in rows] == [finding.finding_id]
    assert rows[0]["lifecycle"] == "confirmed"


def test_mcp_server_registers_tools() -> None:
    pytest.importorskip("mcp")
    from xoxss.interfaces.mcp_server import build_mcp_server

    server = build_mcp_server()
    tools = asyncio.run(server.list_tools())
    names = {getattr(t, "name", str(t)) for t in tools}
    assert {"scan_url", "inspect_filter_profile", "get_findings"} <= names


def test_rest_api_auth_and_scan_job(loopback: str) -> None:
    with pytest.raises(ValueError):
        make_server("127.0.0.1", 0, "")

    server = make_server("127.0.0.1", 0, "test-token-123")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(base + "/health", timeout=5) as resp:
            assert json.loads(resp.read())["status"] == "ok"

        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(base + "/findings", timeout=5)
        assert excinfo.value.code == 401

        auth = {"Authorization": "Bearer test-token-123"}
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(
                urllib.request.Request(base + "/findings?limit=abc", headers=auth), timeout=5
            )
        assert excinfo.value.code == 400
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(
                urllib.request.Request(
                    base + "/findings?state_dir=/definitely/not/a/dir/xoxss-test", headers=auth
                ),
                timeout=5,
            )
        assert excinfo.value.code == 400

        req = urllib.request.Request(
            base + "/scan",
            data=json.dumps({"url": "ftp://target.test/x"}).encode(),
            headers={"Authorization": "Bearer test-token-123", "Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(req, timeout=10)
        assert excinfo.value.code == 400

        req = urllib.request.Request(
            base + "/scan",
            data=json.dumps({"url": loopback + "/search?q=hello"}).encode(),
            headers={"Authorization": "Bearer test-token-123", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            assert resp.status == 202
            job_id = json.loads(resp.read())["job_id"]

        deadline_polls = 0
        job: Dict[str, Any] = {}
        while deadline_polls < 60:
            req = urllib.request.Request(
                base + f"/jobs/{job_id}", headers={"Authorization": "Bearer test-token-123"}
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                job = json.loads(resp.read())
            if job["status"] in ("complete", "error"):
                break
            deadline_polls += 1
            threading.Event().wait(0.5)
        assert job["status"] == "complete", job
        assert "unverified_evidence" in job["result"]
    finally:
        server.shutdown()
        server.server_close()


def test_plugin_loading_and_hooks(tmp_path: Path) -> None:
    marker = tmp_path / "analyzed.txt"
    plugin = tmp_path / "myplugin.py"
    plugin.write_text(
        "def extra_payloads():\n"
        "    return ['<svg onload=alert(1)>']\n"
        "def auth_headers():\n"
        "    return {'X-Plugin-Auth': 'yes'}\n"
        "def analyze_finding(finding):\n"
        f"    open({str(marker)!r}, 'a').write(finding.get('finding_id',''))\n"
        "    return {'seen': True}\n",
        encoding="utf-8",
    )
    console = Console(quiet=True, log_file=None)
    hooks = load_plugins([str(plugin)], console)
    assert "<svg onload=alert(1)>" in hooks.payloads
    assert hooks.auth_headers == {"X-Plugin-Auth": "yes"}
    assert hooks.analyzers

    config = ScanConfig(
        target="http://127.0.0.1:9/",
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
        max_payloads=4,
        timeout=3,
        retries=0,
        state_dir=str(tmp_path / "state"),
        report_dir=str(tmp_path / "reports"),
        plugins=[str(plugin)],
    )
    scanner = XSSScanner(config.target, config, console)
    assert "<svg onload=alert(1)>" in scanner.payloads.payloads.get("html", [])
    assert scanner.http.base_headers.get("X-Plugin-Auth") == "yes"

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
    assert marker.read_text(encoding="utf-8") == finding.finding_id
    assert ScanStats().requests == 0  # unrelated sanity: stats type intact
