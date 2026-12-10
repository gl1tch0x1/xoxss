"""OOB poller parsing/correlation: generic payload formats, CallbackPoller
against a loopback collector, FilePoller tailing, manager dedupe."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar, Iterator

import pytest

from xoxss.oob.base import OOBManager, extract_marker, parse_generic_payload
from xoxss.oob.poller import CallbackPoller, FilePoller
from xoxss.utils.console import Console


def test_extract_marker_known_and_regex_forms() -> None:
    assert extract_marker("prefix bknown123 suffix", ["bknown123"]) == "bknown123"
    assert extract_marker("https://cb.example/?m=zxabc12345") == "zxabc12345"
    assert extract_marker("callback m=zxabc12345") == "zxabc12345"
    assert extract_marker("nothing here") == ""


def test_parse_generic_payload_formats() -> None:
    hits = parse_generic_payload(
        json.dumps({"hits": [{"marker": "bmark11111", "raw": "x", "protocol": "http", "ip": "1.2.3.4"}]})
    )
    assert [h.marker for h in hits] == ["bmark11111"]
    assert hits[0].remote_address == "1.2.3.4"

    lines = parse_generic_payload("first line m=zxline12345\nsecond plain line\n")
    assert [h.marker for h in lines] == ["zxline12345"]

    single = parse_generic_payload(json.dumps({"marker": "bsingle222", "type": "dns"}))
    assert [h.marker for h in single] == ["bsingle222"]
    assert single[0].protocol == "dns"


class _PollHandler(BaseHTTPRequestHandler):
    hits: ClassVar[list] = []

    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def do_GET(self) -> None:
        from urllib.parse import parse_qs, urlsplit

        params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        marker = params.get("m", [""])[0]
        if marker:
            type(self).hits.append(
                {"marker": marker, "raw": f"callback m={marker}", "protocol": "http", "remote-address": "127.0.0.1"}
            )
        body = json.dumps({"hits": type(self).hits}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def poll_server() -> Iterator[str]:
    _PollHandler.hits = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _PollHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_callback_poller_and_manager_correlation(poll_server: str) -> None:
    async def scenario() -> None:
        console = Console(quiet=True, log_file=None)
        poller = CallbackPoller(console, poll_server + "/poll", timeout=5)
        assert await poller.start() is True
        try:
            manager = OOBManager(console, poller, poll_interval=1)
            manager.allocate("bmanager99", "https://target.test/?q=1", "q", "GET")
            import urllib.request

            await asyncio.to_thread(
                urllib.request.urlopen, poll_server + "/poll?m=bmanager99", timeout=5
            )
            fresh = await manager.poll_once()
            assert [h.marker for h in fresh] == ["bmanager99"]
            # Dedupe: a second poll returns nothing fresh.
            assert await manager.poll_once() == []
            assert manager.hits_for("bmanager99")
        finally:
            await poller.close()

    asyncio.run(scenario())


def test_file_poller_tails_appended_hits(tmp_path: Path) -> None:
    path = tmp_path / "collector.jsonl"
    path.write_text("seed line m=zxseed12345\n", encoding="utf-8")

    async def scenario() -> None:
        poller = FilePoller(Console(quiet=True, log_file=None), str(path))
        assert await poller.start() is True
        first = await poller.poll()
        assert [h.marker for h in first] == ["zxseed12345"]
        assert await poller.poll() == []
        with path.open("a", encoding="utf-8") as handle:
            handle.write("later m=zxlater67890\n")
        second = await poller.poll()
        assert [h.marker for h in second] == ["zxlater67890"]
        await poller.close()

    asyncio.run(scenario())
