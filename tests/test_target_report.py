"""Per-target report directories: one directory per target holds everything."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from xoxss.core.config import ScanConfig
from xoxss.scanner import XSSScanner, target_report_slug
from xoxss.utils.console import Console


def _scanner(tmp_path: Path, target: str = "http://127.0.0.1:9/search?q=hello", **overrides: Any) -> XSSScanner:
    kwargs: dict = dict(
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
        report="json",
        report_dir=str(tmp_path / "reports"),
        state_dir=str(tmp_path / "state"),
    )
    kwargs.update(overrides)
    config = ScanConfig(target=target, **kwargs)  # type: ignore[arg-type]
    return XSSScanner(config.target, config, Console(quiet=True, log_file=None))


def test_target_report_slug_is_stable_and_distinct() -> None:
    first = target_report_slug("http://127.0.0.1:9/search?q=hello")
    again = target_report_slug("http://127.0.0.1:9/search?q=hello")
    other_path = target_report_slug("http://127.0.0.1:9/other?q=hello")
    other_port = target_report_slug("http://127.0.0.1:10/search?q=hello")
    assert first == again
    assert first != other_path
    assert first != other_port
    assert "127.0.0.1" in first or "search" in first
    assert all(ch.isalnum() or ch in "._-" for ch in first)


def test_scanner_creates_target_directory_tree(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    target_dir = scanner.target_report_dir
    assert target_dir is not None
    assert target_dir.parent == tmp_path / "state" / "target_report"
    assert target_dir.name == target_report_slug(scanner.target)
    for sub in ("state", "temp", "evidence", "screenshots"):
        assert (target_dir / sub).is_dir()
    assert scanner.report_dir == str(target_dir)
    assert scanner.state.path.parent.parent == target_dir
    assert scanner.screenshot_dir == target_dir / "screenshots"


def test_target_report_disabled_restores_flat_layout(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path, target_report=False)
    assert scanner.target_report_dir is None
    assert scanner.report_dir == str(tmp_path / "reports")
    assert scanner.state.path.parent.parent == tmp_path / "state"


def test_target_report_dir_override(tmp_path: Path) -> None:
    root = tmp_path / "custom-root"
    scanner = _scanner(tmp_path, target_report_dir=str(root))
    assert scanner.target_report_dir is not None
    assert scanner.target_report_dir.parent == root
    assert scanner.target_report_dir.is_dir()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *_args: Any) -> None:
        return None

    def do_GET(self) -> None:
        from urllib.parse import parse_qs, urlsplit

        value = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
        body = f"<html><body>Result: {value}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_full_scan_stores_everything_in_target_directory(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    try:
        scanner = _scanner(
            tmp_path,
            target=f"http://{host}:{port}/search?q=hello",
            confirm="http",  # type: ignore[arg-type]
            max_urls=2,
        )
        asyncio.run(scanner.run())
        target_dir = scanner.target_report_dir
        assert target_dir is not None and target_dir.is_dir()
        reports = sorted(target_dir.glob("xoxss-*-latest.json"))
        assert len(reports) == 1
        payload = json.loads(reports[0].read_text(encoding="utf-8"))
        assert payload["findings_total"] == len(payload["findings"])
        # Checkpoint + finding DB live inside the same per-target tree.
        assert list((target_dir / "state").glob("*.json"))
        assert (target_dir / "temp" / "findings.db").is_file()
        assert (target_dir / "evidence").is_dir()
    finally:
        server.shutdown()
        server.server_close()
