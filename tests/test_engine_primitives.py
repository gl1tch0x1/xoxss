"""Scanner-engine primitives: request building, probing, validation, storage.

These cover the pieces ``test_point`` leans on, each in isolation and with an
exact expectation about the outgoing request or the verdict:

* ``send_point`` / ``poc_for_point`` for the query, form, JSON, header and
  cookie shapes;
* ``_probe_reflection`` for the same shapes, including a JSON response that
  must never look executable;
* ``validate_execution``'s gates (no browser, confirmed, missing reflection,
  navigation error, foreign dialog);
* the confirmation gates end to end (``validate_execution``,
  ``confirm_in_browser``, the stored path) against a scripted ``BrowserLike``
  engine;
* the stored-XSS path through ``test_point``.
"""

from __future__ import annotations

import asyncio
import itertools
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, cast

import pytest

from xoxss.cli_parser import build_parser
from xoxss.core.browser import BrowserPool, match_token
from xoxss.core.finding import (
    CONFIRMED_EXECUTION,
    FALSE_POSITIVE,
    NEEDS_MANUAL_TEST,
    REJECTED,
    UNVERIFIED,
)
from xoxss.scan.injection import FormField, InjectionPoint, build_poc
from xoxss.scan.reflection import analyze_reflection, browser_prequalified
from xoxss.scanner import (
    APP_NAME,
    DEFAULT_STATE_DIR,
    TAMPERS,
    USER_AGENT,
    VERSION,
    XSSScanner,
)
from xoxss.utils.console import Console

TARGET = "https://target.test/?q=1"
TOKEN = "probe123token"


class _Response:
    """Minimal HttpResponse stand-in."""

    def __init__(
        self,
        text: str = "",
        *,
        content_type: str = "text/html; charset=utf-8",
        error: Optional[str] = None,
    ) -> None:
        self.text = text
        self.error = error
        self.status = 200
        self._content_type = content_type

    def header(self, name: str, default: str = "") -> str:
        if name.lower() == "content-type" and not self.error:
            return self._content_type
        return default


class _FakeHttp:
    """Records outgoing requests; every call returns the same canned response."""

    def __init__(
        self,
        body: str = "",
        *,
        content_type: str = "text/html; charset=utf-8",
        error: Optional[str] = None,
    ) -> None:
        self.body = body
        self.content_type = content_type
        self.error = error
        self.calls: List[Dict[str, Any]] = []

    async def get(
        self, url: str, headers: Optional[Dict[str, str]] = None, cache: bool = True, **kwargs
    ) -> _Response:
        self.calls.append({"method": "GET", "url": url, "headers": dict(headers or {}), **kwargs})
        return _Response(self.body, content_type=self.content_type, error=self.error)

    async def request(
        self,
        method: str,
        url: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
        **kwargs,
    ) -> _Response:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "json_body": json_body,
                "data": data,
                "headers": dict(headers or {}),
                **kwargs,
            }
        )
        return _Response(self.body, content_type=self.content_type, error=self.error)


def _scanner(*flags: str) -> XSSScanner:
    parser = build_parser(
        APP_NAME, VERSION, DEFAULT_STATE_DIR, USER_AGENT, TAMPERS.keys()
    )
    args = parser.parse_args(
        [TARGET, "--no-browser", "--no-state", "--report", "none", *flags]
    )
    return XSSScanner(TARGET, args, Console(quiet=True))


def _query_point() -> InjectionPoint:
    return InjectionPoint(
        url="https://target.test/search?q=1&page=2",
        method="GET",
        param="q",
        source="query",
    )


def _form_point() -> InjectionPoint:
    return InjectionPoint(
        url="https://target.test/submit",
        method="POST",
        param="comment",
        source="form",
        page_url="https://target.test/submit",
        fields={
            "comment": FormField("comment", ""),
            "csrf": FormField("csrf", "csrf-token"),
        },
    )


# --------------------------------------------------------------------------- #
# send_point: the request each injection shape produces
# --------------------------------------------------------------------------- #


def test_send_point_get_replaces_only_the_injected_parameter(monkeypatch: Any) -> None:
    scanner = _scanner()
    http = _FakeHttp()
    monkeypatch.setattr(scanner, "http", http)

    asyncio.run(scanner.send_point(_query_point(), "MARKER"))

    call = http.calls[0]
    assert call["method"] == "GET"
    assert "q=MARKER" in call["url"]
    assert "page=2" in call["url"], "other query parameters must survive"


def test_send_point_form_post_preserves_every_other_field(monkeypatch: Any) -> None:
    scanner = _scanner()
    http = _FakeHttp()
    monkeypatch.setattr(scanner, "http", http)

    asyncio.run(scanner.send_point(_form_point(), "MARKER"))

    call = http.calls[0]
    assert call["method"] == "POST"
    assert call["data"] == {"comment": "MARKER", "csrf": "csrf-token"}


def test_send_point_json_point_writes_the_nested_path(monkeypatch: Any) -> None:
    scanner = _scanner()
    http = _FakeHttp()
    monkeypatch.setattr(scanner, "http", http)
    point = InjectionPoint(
        url="https://target.test/api",
        method="POST",
        param="q",
        source="json",
        json_body={"filter": {"q": "old", "safe": "1"}},
        extra={"json_path": ["filter", "q"]},
    )

    asyncio.run(scanner.send_point(point, "MARKER"))

    call = http.calls[0]
    assert call["json_body"] == {"filter": {"q": "MARKER", "safe": "1"}}
    assert call["headers"]["Content-Type"] == "application/json"
    # The point's template must not be mutated: it is reused for every payload.
    assert point.json_body["filter"]["q"] == "old"


def test_send_point_json_point_honours_a_custom_content_type(monkeypatch: Any) -> None:
    scanner = _scanner()
    http = _FakeHttp()
    monkeypatch.setattr(scanner, "http", http)
    point = InjectionPoint(
        url="https://target.test/api",
        method="POST",
        param="q",
        source="json",
        json_body={"q": "old"},
        content_type="application/vnd.api+json",
    )

    asyncio.run(scanner.send_point(point, "MARKER"))

    assert http.calls[0]["headers"]["Content-Type"] == "application/vnd.api+json"


# --------------------------------------------------------------------------- #
# poc_for_point: the reproduction proof per shape
# --------------------------------------------------------------------------- #


def test_poc_for_get_query_is_a_ready_url() -> None:
    url, command = _scanner().poc_for_point(_query_point(), "MARKER")

    assert command == ""
    assert "q=MARKER" in url


def test_poc_for_form_post_is_a_curl_one_liner() -> None:
    url, command = _scanner().poc_for_point(_form_point(), "MARKER")

    assert url == "https://target.test/submit"
    assert command.startswith("curl -sk -X POST")
    assert "comment=MARKER" in command


def test_poc_for_json_redacts_sensitive_keys() -> None:
    point = InjectionPoint(
        url="https://target.test/api",
        method="POST",
        param="q",
        source="json",
        json_body={"q": "old", "password": "hunter2"},
    )

    _url, command = _scanner().poc_for_point(point, "MARKER")

    assert "REDACTED" in command
    assert "hunter2" not in command, "a PoC must never embed a real secret"
    assert "--data-raw" in command


def test_poc_for_header_point_is_a_curl_header() -> None:
    point = InjectionPoint(
        url="https://target.test/",
        method="GET",
        param="X-Forwarded-Host",
        source="header",
    )

    url, command = _scanner().poc_for_point(point, "MARKER")

    assert url == "https://target.test/"
    assert "-H 'X-Forwarded-Host: MARKER'" in command


def test_poc_for_cookie_point_is_a_curl_cookie() -> None:
    point = InjectionPoint(
        url="https://target.test/", method="GET", param="session", source="cookie"
    )

    _url, command = _scanner().poc_for_point(point, "MARKER")

    assert "-H 'Cookie: session=MARKER'" in command


# --------------------------------------------------------------------------- #
# _probe_reflection: the shape does not change how a reflection is classified
# --------------------------------------------------------------------------- #


def _probe(scanner: XSSScanner, point: InjectionPoint):
    return asyncio.run(scanner._probe_reflection(point, TOKEN, "GET q"))


def test_probe_reflection_classifies_an_html_reflection(monkeypatch: Any) -> None:
    scanner = _scanner()
    monkeypatch.setattr(
        scanner, "http", _FakeHttp(f"<html><body>q={TOKEN}</body></html>")
    )

    out = _probe(scanner, _query_point())

    assert out is not None
    info, probe, response = out
    assert info.reflected
    assert info.context == "html"
    assert TOKEN in probe
    assert response.status == 200


def test_probe_reflection_returns_none_on_transport_error(monkeypatch: Any) -> None:
    scanner = _scanner()
    monkeypatch.setattr(scanner, "http", _FakeHttp("", error="connection reset"))

    assert _probe(scanner, _query_point()) is None


def test_probe_reflection_returns_none_on_an_empty_body(monkeypatch: Any) -> None:
    scanner = _scanner()
    monkeypatch.setattr(scanner, "http", _FakeHttp(""))

    assert _probe(scanner, _query_point()) is None


def test_probe_reflection_json_response_is_never_executable(monkeypatch: Any) -> None:
    scanner = _scanner()
    monkeypatch.setattr(
        scanner,
        "http",
        _FakeHttp('{"echo": "' + TOKEN + '"}', content_type="application/json"),
    )

    out = _probe(scanner, _query_point())

    assert out is not None
    info, _probe_payload, _response = out
    assert info.reflected
    assert not info.executable, "a JSON document cannot execute markup"


def test_probe_reflection_form_point_posts_the_probe(monkeypatch: Any) -> None:
    scanner = _scanner()
    http = _FakeHttp(f"<html><body>posted {TOKEN}</body></html>")
    monkeypatch.setattr(scanner, "http", http)

    out = _probe(scanner, _form_point())

    assert out is not None
    assert out[0].reflected
    call = http.calls[0]
    assert call["method"] == "POST"
    assert TOKEN in call["data"]["comment"]
    assert call["data"]["csrf"] == "csrf-token"


# --------------------------------------------------------------------------- #
# validate_execution: the confirmation gate
# --------------------------------------------------------------------------- #


class ScriptedBrowser:
    """A ``BrowserLike`` engine whose pages are scripted, not rendered.

    Each navigation replays one scripted page and the last page repeats, so a
    confirmation run that polls ``collect`` keeps seeing the settled DOM.  The
    page dicts use the same keys the real engines collect.
    """

    def __init__(self, *pages: Dict[str, Any], nav_error: str = "") -> None:
        self.pages = list(pages) or [{}]
        self.nav_error = nav_error
        self.navigations: List[str] = []
        self.screenshots: List[str] = []
        self.navigation_count = 0
        self.data: Dict[str, Any] = {}

    async def start(self) -> bool:
        return True

    async def stop(self) -> None:
        return None

    def is_alive(self) -> bool:
        return True

    async def navigate(self, url: str) -> str:
        self.navigations.append(url)
        self.navigation_count += 1
        self.data = self.pages[min(len(self.navigations) - 1, len(self.pages) - 1)]
        return self.nav_error

    async def collect(self) -> Dict[str, Any]:
        return self.data

    async def evaluate(self, script: str, arg: Any = None) -> Any:
        return None  # a scripted page runs no script of its own

    async def check_token(
        self, token: str, timeout: float = 2.5
    ) -> Optional[Dict[str, str]]:
        return match_token(await self.collect(), token)

    async def submit_form(
        self, form_index: int, field_name: str, value: str
    ) -> Dict[str, str]:
        return {"fill": "ok", "submit": "click"}

    async def screenshot(self, path: str) -> str:
        self.screenshots.append(path)
        return path


class SettlingBrowser(ScriptedBrowser):
    """A scripted engine whose page only carries the marker after N polls.

    A deferred sink appears a tick after load, so the confirmation loop has to
    keep collecting; a single ``collect()`` would see an empty page and reject.
    """

    def __init__(self, page: Dict[str, Any], *, polls_before: int) -> None:
        super().__init__({})
        self.settled = page
        self.polls_before = polls_before
        self.collects = 0

    async def collect(self) -> Dict[str, Any]:
        self.collects += 1
        return self.settled if self.collects > self.polls_before else {}


class _DeadEngine(ScriptedBrowser):
    """A scripted engine the pool finds gone: ``is_alive`` is False or raises."""

    def __init__(self, error: Optional[Exception] = None) -> None:
        super().__init__()
        self.error = error

    def is_alive(self) -> bool:
        if self.error is not None:
            raise self.error
        return False


class _UnstartableEngine(ScriptedBrowser):
    """A scripted engine that cannot start; the pool must retire it."""

    async def start(self) -> bool:
        return False


class _ExplodingBrowser(ScriptedBrowser):
    """A scripted engine whose navigation raises, as a crashed driver would."""

    async def navigate(self, url: str) -> str:
        raise RuntimeError("target crashed the page")


class ScriptedPool:
    """A ``BrowserPoolLike`` that leases one scripted engine.

    Assigning it to ``scanner.pool`` is what makes pyright hold both doubles to
    the protocols the scan coordinator is written against.
    """

    def __init__(self, browser: ScriptedBrowser) -> None:
        self.engines = [browser]
        self.leases = 0

    @asynccontextmanager
    async def borrow(self, timeout: Any = None) -> AsyncIterator[ScriptedBrowser]:
        self.leases += 1
        yield self.engines[0]

    async def start(self) -> int:
        return len(self.engines)

    async def stop(self) -> None:
        return None


def _scripted_pool(
    *engines: ScriptedBrowser, recycle_after: int = 90
) -> BrowserPool:
    """A real pool whose factory hands the given engines out in order."""
    spares = iter(engines)
    return BrowserPool(
        Console(quiet=True), 1, lambda: next(spares), recycle_after=recycle_after
    )


def _advancing_clock() -> Callable[[], float]:
    """A monotonic clock that jumps 100s per call, so the 3s poll ends at once."""
    ticks = itertools.count(0, 100)
    return lambda: float(next(ticks))


def _validate(scanner: XSSScanner, response_text: str = ""):
    return asyncio.run(
        scanner.validate_execution(
            _query_point(),
            "<script>MARKER</script>",
            TOKEN,
            response_text=response_text,
            content_type="text/html",
        )
    )


def test_validate_execution_without_a_browser_is_unverified() -> None:
    scanner = _scanner()
    scanner.pool = None

    result = _validate(scanner, response_text=TOKEN)

    assert result.status == UNVERIFIED
    assert result.classification == NEEDS_MANUAL_TEST
    assert "no active browser workers" in result.reason


def test_validate_execution_confirms_a_marker_hit() -> None:
    scanner = _scanner()
    browser = ScriptedBrowser({"hits": [f"js-executed: {TOKEN}"]})
    pool = ScriptedPool(browser)
    scanner.pool = pool

    result = _validate(scanner, response_text=TOKEN)

    assert result.status == CONFIRMED_EXECUTION
    assert result.in_response is True
    assert result.screenshot == browser.screenshots[0]
    assert pool.leases == 1, "the gate must lease an engine, not reach into the pool"


def test_real_browser_pool_services_the_confirm_gate() -> None:
    """The real ``BrowserPool``, not a double: a broken start/borrow fails here."""
    scanner = _scanner()
    engine = ScriptedBrowser({"hits": [f"js-executed: {TOKEN}"]})
    pool = BrowserPool(Console(quiet=True), 1, lambda: engine)
    payload = "<script>MARKER</script>"

    async def run():
        assert await pool.start() == 1
        assert pool.engines == [engine]
        scanner.pool = pool
        result = await scanner.validate_execution(
            _query_point(),
            payload,
            TOKEN,
            response_text=TOKEN,
            content_type="text/html",
        )
        # The gate's lease put the engine back, so the pool can hand it out again.
        async with pool.borrow() as leased:
            assert leased is engine
        await pool.stop()
        return result

    result = asyncio.run(run())

    assert result.status == CONFIRMED_EXECUTION
    assert engine.navigations == [scanner.build_get_url(_query_point(), payload)]
    assert scanner.stats.browser_checks == 1


@pytest.mark.parametrize(
    "error", [None, RuntimeError("driver died")], ids=["returns-false", "raises"]
)
def test_pool_replaces_a_dead_worker_with_a_fresh_engine(
    error: Optional[Exception],
) -> None:
    """A worker that is gone or crashes on the check is swapped for a new one."""
    dead = _DeadEngine(error)
    fresh = ScriptedBrowser({"hits": [f"js-executed: {TOKEN}"]})
    pool = _scripted_pool(dead, fresh)

    async def run() -> object:
        assert await pool.start() == 1
        async with pool.borrow() as leased:
            assert leased is dead, "a worker is handed out before it is checked"
        # Returning it found it dead, so the next lease must be the replacement.
        async with pool.borrow() as leased:
            return leased

    assert asyncio.run(run()) is fresh
    assert pool.engines == [fresh]


def test_pool_recycles_a_worker_past_its_navigation_budget() -> None:
    """A worker that used up its budget is swapped, not handed out again."""
    spent = ScriptedBrowser()
    fresh = ScriptedBrowser()
    pool = _scripted_pool(spent, fresh, recycle_after=2)

    async def run() -> object:
        assert await pool.start() == 1
        async with pool.borrow() as leased:
            await leased.navigate("https://target.test/a")
            await leased.navigate("https://target.test/b")
        async with pool.borrow() as leased:
            return leased

    assert asyncio.run(run()) is fresh
    assert pool.engines == [fresh]
    assert spent.navigations == ["https://target.test/a", "https://target.test/b"]


def test_pool_retires_a_worker_whose_replacement_cannot_start() -> None:
    """A dead worker with no startable spare is dropped and the pool empties."""
    pool = _scripted_pool(_DeadEngine(), _UnstartableEngine())

    async def run() -> None:
        assert await pool.start() == 1
        async with pool.borrow():
            pass
        assert pool.engines == [], "an unstartable replacement must not be kept"
        with pytest.raises(RuntimeError, match="browser pool"):
            async with pool.borrow():
                pass

    asyncio.run(run())


def test_validate_execution_polls_until_a_later_collect_shows_the_marker() -> None:
    scanner = _scanner()
    browser = SettlingBrowser({"hits": [f"js-executed: {TOKEN}"]}, polls_before=2)
    scanner.pool = ScriptedPool(browser)

    result = _validate(scanner, response_text=TOKEN)

    assert result.status == CONFIRMED_EXECUTION
    # Two empty collects, then the hit: one collect would have rejected it.
    assert browser.collects == 3


def test_validate_execution_rejects_a_missing_reflection(monkeypatch: Any) -> None:
    scanner = _scanner()
    scanner.pool = ScriptedPool(ScriptedBrowser({"html": ""}))
    monkeypatch.setattr(time, "monotonic", _advancing_clock())

    result = _validate(scanner, response_text="")

    assert result.status == REJECTED
    assert result.classification == FALSE_POSITIVE
    assert "not present" in result.reason


def test_validate_execution_navigation_error_is_unverified() -> None:
    scanner = _scanner()
    scanner.pool = ScriptedPool(
        ScriptedBrowser(nav_error="net::ERR_NAME_NOT_RESOLVED")
    )

    result = _validate(scanner, response_text=TOKEN)

    assert result.status == UNVERIFIED
    assert "navigation error" in result.reason


def test_validate_execution_rejects_a_foreign_dialog(monkeypatch: Any) -> None:
    """A dialog the page raised on its own must not confirm our payload."""
    scanner = _scanner()
    scanner.pool = ScriptedPool(
        ScriptedBrowser({"dialogs": ["welcome to the site"]})
    )
    monkeypatch.setattr(time, "monotonic", _advancing_clock())

    result = _validate(scanner, response_text=TOKEN)

    assert result.status == REJECTED
    assert "does NOT contain our marker" in result.reason


def test_confirm_in_browser_confirms_through_a_scripted_engine() -> None:
    """The confirmed-finding path, driven by a scripted page instead of a driver."""
    scanner = _scanner()
    payload = f"<img src=x onerror=alert('{TOKEN}')>"
    body = f"<html><body><div>{payload}</div></body></html>"
    browser = ScriptedBrowser(
        {
            "hits": [f"js-executed: {TOKEN}"],
            "sinks": [
                {
                    "sink": "innerHTML",
                    "executed": True,
                    "dom_path": "body > div",
                    "marker": TOKEN,
                }
            ],
            "html": body,
        }
    )
    pool = ScriptedPool(browser)
    scanner.pool = pool
    point = _query_point()
    info = analyze_reflection(body, TOKEN, payload, "text/html")
    assert browser_prequalified(info, "text/html"), "the fixture must reach the browser"

    finding = asyncio.run(
        scanner.confirm_in_browser(point, payload, TOKEN, info, "text/html")
    )

    assert finding is not None
    assert finding.kind == "Reflected XSS"
    assert finding.confidence == "confirmed"
    assert "sink=innerHTML at body > div" in finding.evidence
    assert finding.screenshot == browser.screenshots[0]
    assert browser.navigations == [scanner.build_get_url(point, payload)]
    assert scanner.stats.browser_checks == 1
    assert pool.leases == 1


# --------------------------------------------------------------------------- #
# Stored XSS through the engine
# --------------------------------------------------------------------------- #


def _stub_persistence(scanner: XSSScanner, monkeypatch: Any, page: str) -> None:
    """Make ``check_stored`` report the payload it was sent, echoed in a div."""

    async def check_stored(_point: InjectionPoint, token: str, payload: str) -> str:
        body = f"<html><body><div>{payload}</div></body></html>"
        scanner._stored_hit_response = cast(Any, _Response(body))
        scanner._stored_hit_info = analyze_reflection(body, token, payload, "text/html")
        scanner._stored_hit_stable = True
        return page

    monkeypatch.setattr(scanner, "check_stored", check_stored)


def test_stored_path_confirms_execution_through_a_scripted_engine(
    monkeypatch: Any,
) -> None:
    """Server-side persistence plus scripted execution is a confirmed stored XSS."""
    scanner = _scanner("--stored")
    payload = f"<img src=x onerror=alert('{TOKEN}')>"
    body = f"<html><body><div>{payload}</div></body></html>"
    stored_page = "https://target.test/comments"
    browser = ScriptedBrowser({"hits": [f"js-executed: {TOKEN}"], "html": body})
    pool = ScriptedPool(browser)
    scanner.pool = pool
    point = _form_point()

    _stub_persistence(scanner, monkeypatch, stored_page)
    info = analyze_reflection(body, TOKEN, payload, "text/html")

    stop = asyncio.run(
        scanner._test_stored_candidate(
            point,
            payload,
            TOKEN,
            cast(Any, _Response(body)),
            info,
        )
    )

    assert stop is True
    assert [finding.kind for finding in scanner.findings] == ["Stored XSS (confirmed)"]
    assert scanner.findings[0].screenshot == browser.screenshots[0]
    assert browser.navigations == [stored_page]
    assert TOKEN in scanner.findings[0].evidence
    assert scanner.stats.browser_checks == 1
    assert pool.leases == 1


def test_stored_path_polls_until_a_later_collect_shows_the_marker(
    monkeypatch: Any,
) -> None:
    """A stored payload that executes a tick late is still confirmed."""
    scanner = _scanner("--stored")
    payload = f"<img src=x onerror=alert('{TOKEN}')>"
    body = f"<html><body><div>{payload}</div></body></html>"
    stored_page = "https://target.test/comments"
    browser = SettlingBrowser({"hits": [f"js-executed: {TOKEN}"]}, polls_before=2)
    scanner.pool = ScriptedPool(browser)
    _stub_persistence(scanner, monkeypatch, stored_page)
    info = analyze_reflection(body, TOKEN, payload, "text/html")

    stop = asyncio.run(
        scanner._test_stored_candidate(
            _form_point(), payload, TOKEN, cast(Any, _Response(body)), info
        )
    )

    assert stop is True
    assert [finding.kind for finding in scanner.findings] == ["Stored XSS (confirmed)"]
    assert browser.collects == 3
    assert scanner.stats.browser_checks == 1


def test_confirm_http_leaves_a_live_pool_unused_on_the_stored_path(
    monkeypatch: Any,
) -> None:
    """``--confirm http`` must not open a browser even when workers exist."""
    scanner = _scanner("--stored", "--confirm", "http")
    payload = f"<img src=x onerror=alert('{TOKEN}')>"
    body = f"<html><body><div>{payload}</div></body></html>"
    stored_page = "https://target.test/comments"
    browser = ScriptedBrowser({"hits": [f"js-executed: {TOKEN}"], "html": body})
    pool = ScriptedPool(browser)
    scanner.pool = pool
    _stub_persistence(scanner, monkeypatch, stored_page)
    info = analyze_reflection(body, TOKEN, payload, "text/html")

    stop = asyncio.run(
        scanner._test_stored_candidate(
            _form_point(), payload, TOKEN, cast(Any, _Response(body)), info
        )
    )

    assert stop is True
    # HTTP-only evidence is reported, but never as browser-confirmed.
    assert [finding.kind for finding in scanner.findings] == [
        "Stored XSS (persistence verified)"
    ]
    assert browser.navigations == []
    assert pool.leases == 0
    assert scanner.stats.browser_checks == 0


def test_a_crashed_stored_browser_check_is_recorded(monkeypatch: Any) -> None:
    """A browser error on the stored path must reach the run's ledger."""
    scanner = _scanner("--stored")
    payload = f"<img src=x onerror=alert('{TOKEN}')>"
    body = f"<html><body><div>{payload}</div></body></html>"
    stored_page = "https://target.test/comments"
    scanner.pool = ScriptedPool(_ExplodingBrowser({"hits": []}))
    _stub_persistence(scanner, monkeypatch, stored_page)
    info = analyze_reflection(body, TOKEN, payload, "text/html")

    stop = asyncio.run(
        scanner._test_stored_candidate(
            _form_point(), payload, TOKEN, cast(Any, _Response(body)), info
        )
    )

    assert stop is True, "the HTTP persistence evidence still settles the point"
    assert [finding.kind for finding in scanner.findings] == [
        "Stored XSS (persistence verified)"
    ]
    failure = scanner.diagnostics.failures[0]
    assert failure.detector == "stored_browser"
    assert failure.stage == "browser validation"
    assert failure.url == stored_page
    assert "target crashed the page" in failure.error
    assert scanner.stats.analyzer_errors == 1
    assert scanner.stats.browser_checks == 1


def test_stored_post_is_reported_as_persistence_verified(monkeypatch: Any) -> None:
    scanner = _scanner("--stored")
    sent: List[str] = []

    async def send(_point: InjectionPoint, payload: str) -> _Response:
        sent.append(payload)
        return _Response(f"<html><body><div>{payload}</div></body></html>")

    monkeypatch.setattr(scanner, "send_point", send)
    _stub_persistence(scanner, monkeypatch, "https://target.test/comments")

    asyncio.run(scanner.test_point(_form_point()))

    kinds = [finding.kind for finding in scanner.findings]
    assert kinds == ["Stored XSS (persistence verified)"]
    assert scanner.findings[0].confidence == "medium"
    assert scanner.findings[0].source == "stored"
    # The injection point is the form field (html), not the payload's own context.
    assert scanner.findings[0].context == "html"
    # The point is settled: exactly one corpus payload is ever tested.
    assert len([payload for payload in sent if "__xoxss_hits" in payload]) == 1


def test_failed_persistence_check_falls_back_to_reflected_xss(monkeypatch: Any) -> None:
    scanner = _scanner("--stored")

    async def send(_point: InjectionPoint, payload: str) -> _Response:
        return _Response(f"<html><body><div>{payload}</div></body></html>")

    async def no_persistence(_point: InjectionPoint, _token: str, _payload: str):
        return None

    monkeypatch.setattr(scanner, "send_point", send)
    monkeypatch.setattr(scanner, "check_stored", no_persistence)

    asyncio.run(scanner.test_point(_form_point()))

    assert [finding.kind for finding in scanner.findings] == [
        "Reflected XSS (HTTP evidence)"
    ]
    # Bounded retries: a candidate can be filtered while a later one is stored.
    assert scanner._stored_attempts[_form_point().key()] == 3


def test_build_poc_is_the_same_proof_for_every_call() -> None:
    """``poc_for_point`` is a thin, side-effect-free delegate."""
    point = _query_point()
    assert build_poc(point, "MARKER") == _scanner().poc_for_point(point, "MARKER")
