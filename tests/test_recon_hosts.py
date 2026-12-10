"""Host-enumeration regressions: silent-zero recon sources and scope widening.

The collectors used to parse HTTP error bodies (401/403/429/502) as if they
were successful payloads, so a failing source contributed zero hosts/URLs
with no visible error.  These tests pin the status-aware fetch, the
transient retry, the blocked-target fuzzer signal, and passive-only scope
widening (subdomain URLs must survive `in_scope` when passive collection is
the only recon mode enabled).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Optional

from xoxss.core.config import ScanConfig
from xoxss.recon.passive import PassiveURLCollector
from xoxss.recon.subdomains import SubdomainFinder
from xoxss.scan.fuzzer import DirFuzzer
from xoxss.scanner import XSSScanner
from xoxss.utils.console import Console


class FakeResponse:
    def __init__(self, status: int = 200, text: str = "", url: str = "", error: Optional[str] = None):
        self.status = status
        self.text = text
        self.url = url
        self.headers: Dict[str, str] = {"content-type": "text/html"}
        self.error = error


class FakeHttp:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: List[str] = []
        self.kwargs_calls: List[Dict[str, Any]] = []

    async def get(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append(url)
        self.kwargs_calls.append(kwargs)
        return self.handler(url)


class FakeConsole:
    def debug(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def info(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def ok(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def warn(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def error(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def run(coro: Any) -> Any:
    return asyncio.run(coro)


# --------------------------------------------------------------------------- #
# Passive URL collection
# --------------------------------------------------------------------------- #


def test_passive_http_error_status_surfaces_as_source_error() -> None:
    http = FakeHttp(lambda url: FakeResponse(401, '{"error": "API key required"}', url))
    collector = PassiveURLCollector(http, FakeConsole(), sources=("urlscan",))
    report = run(collector.collect("example.test"))
    assert report.urls == []
    assert any("401" in error for error in report.errors)
    # Passive-API fetches are infrastructure lookups, not target traffic:
    # they must bypass the target-scope guard on the shared engine.
    assert http.kwargs_calls and all(
        kwargs.get("scope_exempt") is True for kwargs in http.kwargs_calls
    )


def test_passive_transient_503_is_retried_once() -> None:
    attempts = {"n": 0}

    def handler(url: str) -> FakeResponse:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return FakeResponse(503, "Service Unavailable", url)
        body = json.dumps([["https://example.test/search?q=x"]])
        return FakeResponse(200, body, url)

    collector = PassiveURLCollector(FakeHttp(handler), FakeConsole(), sources=("wayback",))
    report = run(collector.collect("example.test"))
    assert report.errors == []
    assert report.urls == ["https://example.test/search?q=x"]
    assert attempts["n"] == 2


# --------------------------------------------------------------------------- #
# Subdomain enumeration
# --------------------------------------------------------------------------- #


def test_rapiddns_is_a_default_subdomain_source() -> None:
    finder = SubdomainFinder(FakeHttp(lambda url: FakeResponse(200, "", url)), FakeConsole())
    assert "rapiddns" in finder.sources


def test_subdomain_http_error_status_surfaces_as_source_error() -> None:
    http = FakeHttp(lambda url: FakeResponse(429, "rate limited", url))
    finder = SubdomainFinder(http, FakeConsole(), sources=("urlscan",))
    report = run(finder.enumerate("example.test", resolve=False))
    assert report.hosts == []
    assert any("429" in error for error in report.errors)
    assert http.kwargs_calls and all(
        kwargs.get("scope_exempt") is True for kwargs in http.kwargs_calls
    )


def test_subdomain_transient_502_from_crtsh_is_retried() -> None:
    attempts = {"n": 0}

    def handler(url: str) -> FakeResponse:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return FakeResponse(502, "Bad Gateway", url)
        body = json.dumps([{"name_value": "www.example.test\napi.example.test"}])
        return FakeResponse(200, body, url)

    finder = SubdomainFinder(FakeHttp(handler), FakeConsole(), sources=("crtsh",))
    report = run(finder.enumerate("example.test", resolve=False))
    assert report.errors == []
    assert report.hosts == ["api.example.test", "www.example.test"]
    assert attempts["n"] == 2


# --------------------------------------------------------------------------- #
# Directory fuzzer on a WAF-blocked target
# --------------------------------------------------------------------------- #


def test_fuzzer_records_blocked_calibration_status() -> None:
    def handler(url: str) -> FakeResponse:
        return FakeResponse(403, "<h1>Access Denied</h1><p>edge error 8f3a91</p>", url)

    fuzzer = DirFuzzer(FakeHttp(handler), FakeConsole(), concurrency=4)
    fuzzer.words = ["admin", "api", "login"]
    assert run(fuzzer.discover("https://target.test")) == []
    assert fuzzer.baseline_status == 403


# --------------------------------------------------------------------------- #
# Scope widening for passive-only recon
# --------------------------------------------------------------------------- #


def _scanner(tmp_path: Path, **overrides: Any) -> XSSScanner:
    config = ScanConfig(
        target="https://example.test/",
        no_browser=True,
        no_state=True,
        no_resume=True,
        state_dir=str(tmp_path / "state"),
        **overrides,
    )
    return XSSScanner(config.target, config, Console(quiet=True, log_file=None))


def test_passive_only_recon_widens_scope_to_subdomains(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path, passive_urls=True)
    assert scanner.scope.allow_subdomains is True
    assert scanner.scope.in_scope("https://www.example.test/search?q=x") is True


def test_without_recon_scope_stays_exact_host(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path)
    assert scanner.scope.allow_subdomains is False
    assert scanner.scope.in_scope("https://www.example.test/search?q=x") is False
    assert scanner.scope.in_scope("https://example.test/search?q=x") is True


# --------------------------------------------------------------------------- #
# Scanner-level surfacing: recon source failures must be visible, not debug
# --------------------------------------------------------------------------- #


class _FakeSubdomainReport:
    resolved: ClassVar[List[str]] = []
    hosts: ClassVar[List[str]] = []
    errors: ClassVar[List[str]] = ["crtsh: HTTP 502 from crt.sh", "otx: HTTP 403 from otx.alienvault.com"]


class _FakeSubdomainFinder:
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def enumerate(self, _domain: str, brute_limit: int = 0) -> _FakeSubdomainReport:
        return _FakeSubdomainReport()


class _FakePassiveReport:
    urls: ClassVar[List[str]] = []
    parameters: ClassVar[List[str]] = []
    errors: ClassVar[List[str]] = ["wayback: HTTP 403 from web.archive.org"]


class _FakePassiveCollector:
    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def collect(self, _domain: str, scope_filter: Any = None) -> _FakePassiveReport:
        return _FakePassiveReport()


def test_scanner_warns_when_every_subdomain_source_fails(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    from xoxss.scan import recon_ops

    monkeypatch.setattr(recon_ops, "SubdomainFinder", _FakeSubdomainFinder)
    scanner = _scanner(tmp_path, subdomains=True)
    scanner.console = Console(quiet=False, log_file=None)
    result = run(scanner._recon_subdomains("example.test", "https"))
    assert result == []
    out = capsys.readouterr().out
    assert "Subdomain source failed: crtsh: HTTP 502" in out
    assert "Subdomain enumeration incomplete: all 2 source(s) failed" in out


def test_scanner_warns_when_every_passive_source_fails(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    from xoxss.scan import recon_ops

    monkeypatch.setattr(recon_ops, "PassiveURLCollector", _FakePassiveCollector)
    scanner = _scanner(tmp_path, passive_urls=True)
    scanner.console = Console(quiet=False, log_file=None)
    result = run(scanner._recon_passive("example.test"))
    assert result == []
    out = capsys.readouterr().out
    assert "Passive URL source failed: wayback: HTTP 403" in out
    assert "Passive URL collection incomplete: all 1 source(s) failed" in out
