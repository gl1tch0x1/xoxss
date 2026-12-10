"""Crawler engine coverage: seed dedupe/cluster caps, depth, robots/sitemap
seed discovery, and the non-crawl prepare_urls path — all loopback."""

from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator, List

import pytest

from xoxss.core.config import ScanConfig
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console


class CrawlHandler(BaseHTTPRequestHandler):
    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def _send(self, body: str) -> None:
        payload = body.encode("utf-8", "replace")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        from urllib.parse import urlsplit

        path = urlsplit(self.path).path
        if path == "/a":
            self._send(
                "<a href='/b?q=1'>1</a><a href='/b?q=2'>2</a><a href='/b?q=3'>3</a>"
                "<a href='/a'>self</a><a href='/c'>c</a>"
            )
        elif path == "/b":
            self._send("<a href='/deep'>deep</a>")
        elif path == "/robots.txt":
            self._send(
                "User-agent: *\nDisallow: /logout/\nAllow: /shop/\nSitemap: /sitemap.xml\n"
            )
        elif path == "/sitemap.xml":
            self._send(
                "<?xml version='1.0'?><urlset>"
                "<url><loc>/shop/item?q=1</loc></url>"
                "<url><loc>/plain</loc></url>"
                "</urlset>"
            )
        else:
            self._send("<main>ok</main>")


@pytest.fixture
def crawl_server() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), CrawlHandler)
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
    kwargs: dict = dict(
        no_browser=True,
        no_state=True,
        no_resume=True,
        crawl=True,
        crawl_depth=2,
        cluster_limit=2,
        max_urls=50,
        timeout=3,
        retries=0,
        state_dir=str(tmp_path / "state"),
    )
    kwargs.update(overrides)
    config = ScanConfig(target=target, **kwargs)
    return XSSScanner(config.target, config, Console(quiet=True, log_file=None))


async def _with_http(scanner: XSSScanner, scenario: Any) -> Any:
    await scanner.http.start()
    try:
        return await scenario()
    finally:
        await scanner.http.close()


def test_crawl_dedupes_and_caps_clusters(crawl_server: str, tmp_path: Path) -> None:
    scanner = _scanner(crawl_server + "/a", tmp_path, crawl_depth=1)

    async def scenario() -> List[str]:
        return await scanner.crawl([crawl_server + "/a"])

    urls = asyncio.run(_with_http(scanner, scenario))
    assert urls.count(crawl_server + "/a") == 1
    b_variants = [u for u in urls if "/b?" in u]
    assert len(b_variants) == 2
    assert crawl_server + "/c" in urls


def test_crawl_depth_limits_discovery(crawl_server: str, tmp_path: Path) -> None:
    shallow = _scanner(crawl_server + "/a", tmp_path, crawl_depth=1)

    async def shallow_run() -> List[str]:
        return await shallow.crawl([crawl_server + "/a"])

    urls = asyncio.run(_with_http(shallow, shallow_run))
    assert crawl_server + "/deep" not in urls

    deep = _scanner(crawl_server + "/a", tmp_path, crawl_depth=2)

    async def deep_run() -> List[str]:
        return await deep.crawl([crawl_server + "/a"])

    urls = asyncio.run(_with_http(deep, deep_run))
    assert crawl_server + "/deep" in urls


def test_discover_seeds_from_robots_and_sitemap(crawl_server: str, tmp_path: Path) -> None:
    scanner = _scanner(crawl_server + "/a", tmp_path)

    async def scenario() -> List[str]:
        return await scanner.discover_seeds()

    seeds = asyncio.run(_with_http(scanner, scenario))
    assert crawl_server + "/shop/item?q=1" in seeds
    assert not any("/logout" in seed for seed in seeds)


def test_prepare_urls_without_crawl_returns_target_only(crawl_server: str, tmp_path: Path) -> None:
    scanner = _scanner(crawl_server + "/a", tmp_path, crawl=False)

    async def scenario() -> List[str]:
        return await scanner.prepare_urls()

    urls = asyncio.run(_with_http(scanner, scenario))
    assert urls == [crawl_server + "/a"]
