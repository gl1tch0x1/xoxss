"""
Browser backends for JavaScript-execution confirmation.

Selenium is the default.  Playwright is an opt-in alternative with the same
surface (``--browser playwright``): it needs no driver binaries, boots faster
and works well in containers.  Keeping both out of the scan coordinator makes
them independently testable: the coordinator talks to
:class:`~xoxss.core.protocols.BrowserLike` / ``BrowserPoolLike`` only, so a
scripted engine can stand in for either driver.
"""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import json
import logging
import os
import re
import shutil
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, List, Optional

from xoxss.core.protocols import BrowserLike, ConsoleLike

#: Cleanup failures are expected (a driver may already be gone) but must stay
#: observable in debug logs instead of vanishing into ``pass``.
_LOGGER = logging.getLogger(__name__)

#: Whether the optional Playwright backend can be imported in this environment.
HAS_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None


def _truncate(text: Any, limit: int = 200) -> str:
    value = str(text or "")
    return value if len(value) <= limit else value[: limit - 1] + "\u2026"


def _url_is_allowed(url: str, url_allowed: Optional[Callable[[str], bool]]) -> bool:
    if url_allowed is None:
        return True
    try:
        return bool(url_allowed(url))
    except Exception:
        _LOGGER.exception("scan-scope validation failed for browser request")
        return False


from xoxss.core.cdp_hooks import build_cdp_instrumentation  # noqa: E402

HOOK_JS = build_cdp_instrumentation()

COLLECT_JS = r"""
return {
  hits: window.__xoxss_hits || [],
  alerts: window.__xoxss_alerts || [],
  sinks: window.__xoxss_sinks || [],
  errors: window.__xoxss_errors || [],
  requests: window.__xoxss_requests || [],
  telemetry: window.__xoxss_telemetry || null,
  verifications: (window.__xoxss_telemetry && window.__xoxss_telemetry.verified) || [],
  href: String(location.href || ''),
  title: String(document.title || ''),
  ready: String(document.readyState || '')
};
"""

FILL_JS = r"""
var index = arguments[0], name = arguments[1], value = arguments[2];
var forms = document.forms, form = forms[index];
if (!form) {
  for (var i = 0; i < forms.length; i++) {
    if (forms[i].elements[name]) { form = forms[i]; break; }
  }
}
if (!form) { return 'noform'; }
var found = 0;
for (var j = 0; j < form.elements.length; j++) {
  var element = form.elements[j];
  if (element.name !== name) { continue; }
  try {
    element.value = value;
    element.dispatchEvent(new Event('input', { bubbles: true }));
    element.dispatchEvent(new Event('change', { bubbles: true }));
    found++;
  } catch (e) {}
}
return found ? 'ok' : 'nofield';
"""

SUBMIT_JS = r"""
var index = arguments[0];
var forms = document.forms, form = forms[index];
if (!form) { return 'noform'; }
var button = form.querySelector('button[type=submit],input[type=submit],button:not([type])');
if (button) {
  try { button.click(); return 'click'; } catch (e) {}
}
if (form.requestSubmit) {
  try { form.requestSubmit(); return 'requestSubmit'; } catch (e) {}
}
try { form.submit(); return 'submit'; } catch (e) {}
return 'failed';
"""

CHROME_ARGS = [
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--disable-notifications",
    "--disable-popup-blocking",
    "--disable-background-networking",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--disable-blink-features=AutomationControlled",
    "--no-first-run",
    "--no-default-browser-check",
    "--window-size=1366,900",
]

# Well-known Chromium/Chrome locations.  Selenium Manager downloads a driver
# (and sometimes a browser) on demand; when a system Chromium already exists we
# point Selenium at it instead, which works offline and in hardened CI images.
CHROMIUM_CANDIDATES = [
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/snap/bin/chromium",
    "/usr/local/bin/chromium",
    "/usr/local/bin/chromium-browser",
    "/usr/local/bin/google-chrome",
    "/opt/google/chrome/chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
]

_WINDOWS_CHROMIUM = [
    r"ProgramFiles\Google\Chrome\Application\chrome.exe",
    r"ProgramFiles(x86)\Google\Chrome\Application\chrome.exe",
    r"LocalAppData\Chromium\Application\chrome.exe",
]


def chromium_candidates() -> List[str]:
    """Return candidate Chromium binaries in priority order."""
    candidates: List[str] = []
    for env_name in ("XOXSS_CHROMIUM", "CHROME_BIN", "CHROMIUM_BIN"):
        value = os.environ.get(env_name)
        if value:
            candidates.append(value)
    candidates.extend(CHROMIUM_CANDIDATES)
    if os.name == "nt":
        for relative in _WINDOWS_CHROMIUM:
            root = os.environ.get(relative.split("\\", 1)[0], "")
            if root:
                candidates.append(str(Path(root) / relative.split("\\", 1)[1]))
    for executable in ("chromium", "chromium-browser", "google-chrome", "chrome"):
        found = shutil.which(executable)
        if found:
            candidates.append(found)
    return list(dict.fromkeys(candidates))


def detect_chromium_binary() -> Optional[str]:
    """Locate a system Chromium/Chrome executable, if one is installed."""
    for candidate in chromium_candidates():
        try:
            if candidate and Path(candidate).is_file():
                return candidate
        except OSError:
            continue
    return None


def headed_diagnostic() -> str:
    """Explain why headed mode may fail on a headless Linux host."""
    if os.name == "nt":
        return ""
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        return ""
    return (
        "headed mode needs an X/Wayland display and none is set (DISPLAY is empty); "
        "use --headless, or wrap the command with `xvfb-run -a xoxss ...`"
    )


def match_token(
    data: Dict[str, Any], token: str
) -> Optional[Dict[str, str]]:
    """Decide whether collected browser telemetry contains our marker.

    Shared by both engines and by the scan coordinator, so the confirmation
    gate never depends on which concrete driver produced the data.
    """
    channels: List[str] = []
    executed: bool = False
    verified: bool = False
    sink_name: str = ""
    dom_path: str = ""
    for key, label in (
        ("verifications", "oracle-verified"),
        ("hits", "js-executed"),
        ("alerts", "alert"),
        ("dialogs", "alert"),
        ("sinks", "dom-sink"),
        ("errors", "js-error"),
    ):
        for item in data.get(key) or []:
            blob = item if isinstance(item, str) else json.dumps(item, ensure_ascii=False)
            if token not in blob:
                continue
            channels.append(f"{label}: {_truncate(blob, 200)}")
            if key in ("verifications", "hits", "alerts", "dialogs"):
                executed = True
            if key == "verifications":
                verified = True
            if key == "sinks" and isinstance(item, dict):
                # A sink entry only proves execution when the post-parse
                # DOM still contains the marker in an executable construct.
                if item.get("executed"):
                    executed = True
                if not sink_name and item.get("sink"):
                    sink_name = str(item["sink"])
                if not dom_path and item.get("dom_path"):
                    dom_path = str(item["dom_path"])
    if not channels:
        return None
    in_dom = "yes" if token in (data.get("html") or "") else "no"
    return {
        "evidence": " | ".join(channels[:4]),
        "executed": "yes" if executed else "no",
        "verified": "yes" if verified else "no",
        "in_dom": in_dom,
        "sink": sink_name,
        "dom_path": dom_path,
    }


class BrowserEngine:
    """Single Selenium driver guarded by an asyncio lock."""

    def __init__(
        self,
        console: ConsoleLike,
        kind: str = "firefox",
        headless: bool = False,
        page_timeout: float = 25.0,
        user_agent: Optional[str] = None,
        proxy: Optional[str] = None,
        binary: Optional[str] = None,
        insecure: bool = False,
        url_allowed: Optional[Callable[[str], bool]] = None,
        auth_state: Optional[str] = None,
    ):
        self.console = console
        self.kind = (kind or "firefox").lower()
        self.headless = headless
        self.page_timeout = page_timeout
        self.user_agent = user_agent
        self.proxy = proxy
        self.binary = binary
        self.insecure = insecure
        self.url_allowed = url_allowed
        self.auth_state = auth_state
        self.driver: Any = None
        self.navigation_count = 0
        self._lock = asyncio.Lock()
        self._cdp_hook = False
        self._suppress_dialogs = self.kind in ("chrome", "chromium", "edge")
        self.scope_blocked_requests = 0
        self._scope_guard_handler_id: Any = None

    # -- lifecycle --------------------------------------------------------------------
    async def start(self) -> bool:
        return await asyncio.to_thread(self._start_sync)

    def _start_sync(self) -> bool:
        try:
            from selenium import webdriver  # noqa: F401  # type: ignore[reportMissingImports]
        except Exception:
            self.console.warn("Selenium is not installed - browser verification disabled (pip install selenium)")
            return False

        try:
            driver = self._create_driver()
        except Exception as exc:
            self.console.error(f"Could not start {self.kind}: {exc}")
            hint = headed_diagnostic() if not self.headless else ""
            if hint:
                self.console.warn(hint)
            return False

        self.driver = driver
        try:
            driver.set_page_load_timeout(self.page_timeout)
            driver.set_script_timeout(self.page_timeout)
        except Exception as exc:
            _LOGGER.debug("could not apply Selenium timeouts: %s", exc)

        try:
            self._install_scope_guard(driver)
        except Exception as exc:
            self.driver = None
            try:
                driver.quit()
            except Exception:
                _LOGGER.debug("could not close Selenium after scope guard failure", exc_info=True)
            self.console.error(
                f"Browser scope interception is unavailable; verification disabled: {exc}"
            )
            return False

        if self.kind in ("chrome", "chromium", "edge"):
            try:
                driver.execute_cdp_cmd(
                    "Page.addScriptToEvaluateOnNewDocument", {"source": HOOK_JS}
                )
                self._cdp_hook = True
            except Exception:
                self._cdp_hook = False
        self.console.debug(f"{self.kind} browser ready ({'headless' if self.headless else 'headed'})")
        return True

    def _on_scope_request(self, request: Any) -> None:
        url = str(getattr(request, "url", "") or "")
        if _url_is_allowed(url, self.url_allowed):
            return
        self.scope_blocked_requests += 1
        fail = getattr(request, "fail", None) or getattr(request, "fail_request", None)
        if not callable(fail):
            raise RuntimeError("Selenium BiDi request interception cannot fail an out-of-scope request")
        fail()

    def _install_scope_guard(self, driver: Any) -> None:
        if self.url_allowed is None:
            return
        if self.kind in ("chrome", "chromium", "edge"):
            raise RuntimeError(
                "Selenium BiDi request continuation is unreliable for Chromium; "
                "use Firefox or Playwright for scoped browser verification"
            )
        network = getattr(driver, "network", None)
        add_handler = getattr(network, "add_request_handler", None)
        if not callable(add_handler):
            raise RuntimeError("Selenium WebDriver BiDi network interception is not supported")
        try:
            parameters = inspect.signature(add_handler).parameters
        except (TypeError, ValueError) as exc:
            raise RuntimeError("cannot determine Selenium BiDi request-handler API") from exc
        callback_parameter = parameters.get("callback")
        if callback_parameter is not None and callback_parameter.default is not inspect.Parameter.empty:
            self._scope_guard_handler_id = add_handler(self._on_scope_request)
        else:
            self._scope_guard_handler_id = add_handler(
                "before_request", self._on_scope_request
            )

    def _create_driver(self) -> Any:
        from selenium import webdriver  # type: ignore[reportMissingImports]
        from selenium.webdriver.chrome.options import Options as ChromeOptions  # type: ignore[reportMissingImports]
        from selenium.webdriver.firefox.options import Options as FirefoxOptions  # type: ignore[reportMissingImports]

        if self.kind in ("chrome", "chromium"):
            options = ChromeOptions()
            options.enable_bidi = False
            for arg in CHROME_ARGS:
                options.add_argument(arg)
            if self.headless:
                options.add_argument("--headless=new")
            if self.user_agent:
                options.add_argument(f"--user-agent={self.user_agent}")
            if self.proxy:
                options.add_argument(f"--proxy-server={self.proxy}")
            if self.binary:
                options.binary_location = self.binary
            else:
                detected = detect_chromium_binary()
                if detected:
                    options.binary_location = detected
                    self.console.debug(f"Using detected Chromium binary: {detected}")
            if self.insecure:
                options.add_argument("--ignore-certificate-errors")
            options.add_experimental_option("excludeSwitches", ["enable-automation"])
            options.add_experimental_option("useAutomationExtension", False)
            if not self.headless:
                options.add_argument("--start-maximized")
            try:
                return webdriver.Chrome(options=options)
            except Exception as first:
                self.console.debug(f"Selenium Manager failed ({first}); falling back to webdriver-manager")
                from selenium.webdriver.chrome.service import Service  # type: ignore[reportMissingImports]
                from webdriver_manager.chrome import ChromeDriverManager  # type: ignore[reportMissingImports]

                return webdriver.Chrome(service=Service(ChromeDriverManager().install()), options=options)

        if self.kind == "edge":
            from selenium.webdriver.edge.options import Options as EdgeOptions  # type: ignore[reportMissingImports]

            options = EdgeOptions()
            options.enable_bidi = False
            for arg in CHROME_ARGS:
                options.add_argument(arg)
            if self.headless:
                options.add_argument("--headless=new")
            if self.user_agent:
                options.add_argument(f"--user-agent={self.user_agent}")
            if self.proxy:
                options.add_argument(f"--proxy-server={self.proxy}")
            return webdriver.Edge(options=options)

        # Firefox
        options = FirefoxOptions()
        options.enable_bidi = self.url_allowed is not None
        if self.headless:
            options.add_argument("-headless")
        if self.binary:
            options.binary_location = self.binary
        if self.user_agent:
            options.set_preference("general.useragent.override", self.user_agent)
        if self.proxy:
            host, _, port = self.proxy.replace("http://", "").replace("https://", "").partition(":")
            options.set_preference("network.proxy.type", 1)
            options.set_preference("network.proxy.http", host)
            options.set_preference("network.proxy.http_port", int(port or 8080))
            options.set_preference("network.proxy.ssl", host)
            options.set_preference("network.proxy.ssl_port", int(port or 8080))
        options.set_preference("dom.webdriver.enabled", False)
        options.set_preference("useAutomationExtension", False)
        if self.insecure:
            options.accept_insecure_certs = True
        try:
            return webdriver.Firefox(options=options)
        except Exception as first:
            self.console.debug(f"Selenium Manager failed ({first}); falling back to webdriver-manager")
            from selenium.webdriver.firefox.service import Service  # type: ignore[reportMissingImports]
            from webdriver_manager.firefox import GeckoDriverManager  # type: ignore[reportMissingImports]

            return webdriver.Firefox(service=Service(GeckoDriverManager().install()), options=options)

    async def stop(self) -> None:
        if self.driver is None:
            return
        driver = self.driver
        self.driver = None
        try:
            await asyncio.to_thread(driver.quit)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOGGER.debug("Selenium quit failed (driver already closed?): %s", exc)

    def is_alive(self) -> bool:
        """Return True only if the driver process and session are responsive."""
        if self.driver is None:
            return False
        try:
            _ = self.driver.current_window_handle
            return True
        except Exception:
            return False

    # -- page interaction -------------------------------------------------------------
    async def navigate(self, url: str) -> str:
        if not _url_is_allowed(url, self.url_allowed):
            return "URL is outside the configured scan scope"
        async with self._lock:
            return await asyncio.to_thread(self._navigate_sync, url)

    def _navigate_sync(self, url: str) -> str:
        driver = self.driver
        self.navigation_count += 1
        error = ""
        try:
            driver.get(url)
        except Exception as exc:
            error = str(exc)
            self._drain_dialog_sync()
        try:
            driver.execute_script(HOOK_JS)
        except Exception as exc:
            _LOGGER.debug("instrumentation hook injection failed after load: %s", exc)
        deadline = time.time() + min(10.0, self.page_timeout)
        while time.time() < deadline:
            try:
                if driver.execute_script("return document.readyState") == "complete":
                    break
            except Exception as exc:
                _LOGGER.debug("readyState probe failed while loading: %s", exc)
            time.sleep(0.1)
        return error

    async def collect(self) -> Dict[str, Any]:
        async with self._lock:
            return await asyncio.to_thread(self._collect_sync)

    def _collect_sync(self) -> Dict[str, Any]:
        driver = self.driver
        dialog = self._drain_dialog_sync()
        data: Dict[str, Any] = {}
        try:
            data = driver.execute_script(COLLECT_JS) or {}
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        for key in ("hits", "alerts", "sinks", "errors"):
            if not isinstance(data.get(key), list):
                data[key] = []
        if not isinstance(data.get("requests"), list):
            data["requests"] = []
        dialogs = data.get("dialogs")
        if not isinstance(dialogs, list):
            dialogs = []
        if dialog:
            dialogs.append(dialog)
        data["dialogs"] = dialogs
        try:
            data["html"] = driver.page_source[:200000]
        except Exception:
            data["html"] = ""
        return data

    def _drain_dialog_sync(self) -> Optional[str]:
        try:
            alert = self.driver.switch_to.alert
            text = alert.text
            alert.accept()
            return text
        except Exception:
            return None

    async def evaluate(self, script: str, arg: Any = None) -> Any:
        """Evaluate a function expression with one JSON-serialisable argument."""
        async with self._lock:
            return await asyncio.to_thread(self._evaluate_sync, script, arg)

    def _evaluate_sync(self, script: str, arg: Any = None) -> Any:
        driver = self.driver
        if driver is None:
            return None
        try:
            return driver.execute_script("return (" + script + ")(arguments[0]);", arg)
        except Exception as exc:
            self.console.debug(f"Browser evaluate failed: {exc}")
            return None

    async def check_token(self, token: str, timeout: float = 2.5) -> Optional[Dict[str, str]]:
        deadline = time.monotonic() + timeout
        while True:
            data = await self.collect()
            hit = match_token(data, token)
            if hit:
                return hit
            if time.monotonic() >= deadline:
                return None
            await asyncio.sleep(0.15)

    async def submit_form(self, form_index: int, field_name: str, value: str) -> Dict[str, str]:
        async with self._lock:
            self.navigation_count += 1
            return await asyncio.to_thread(self._submit_sync, form_index, field_name, value)

    def _submit_sync(self, form_index: int, field_name: str, value: str) -> Dict[str, str]:
        driver = self.driver
        result = {"fill": "error", "submit": "error"}
        try:
            result["fill"] = str(driver.execute_script(FILL_JS, form_index, field_name, value))
        except Exception as exc:
            result["fill"] = f"error: {exc}"
        time.sleep(0.15)
        try:
            result["submit"] = str(driver.execute_script(SUBMIT_JS, form_index))
        except Exception as exc:
            result["submit"] = f"error: {exc}"
        deadline = time.time() + min(10.0, self.page_timeout)
        while time.time() < deadline:
            try:
                if driver.execute_script("return document.readyState") == "complete":
                    break
            except Exception as exc:
                _LOGGER.debug("readyState probe failed after form submit: %s", exc)
            time.sleep(0.1)
        self._drain_dialog_sync()
        try:
            driver.execute_script(HOOK_JS)
        except Exception as exc:
            _LOGGER.debug("instrumentation hook re-injection failed after submit: %s", exc)
        time.sleep(0.2)
        return result

    async def screenshot(self, path: str) -> str:
        async with self._lock:
            return await asyncio.to_thread(self._screenshot_sync, path)

    def _screenshot_sync(self, path: str) -> str:
        try:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            self.driver.save_screenshot(path)
            return path
        except Exception:
            return ""


def _install_driver_future_filter(loop: asyncio.AbstractEventLoop) -> None:
    """Swallow Playwright driver-closed future noise during teardown.

    When a scan is cancelled, Playwright's internal protocol futures fail
    with "Connection closed while reading from the driver" and asyncio
    reports them as "Future exception was never retrieved" when they are
    GC'd — after the scan has already shut down cleanly.  Filter exactly
    that signature (delegating everything else to the previous handler)
    so cancellation stays quiet.  Installed once per event loop.
    """
    if getattr(loop, "_xoxss_driver_filter_installed", False):
        return
    previous = loop.get_exception_handler()

    def _handler(lp: asyncio.AbstractEventLoop, context: Dict[str, Any]) -> None:
        exc = context.get("exception")
        message = str((exc if exc is not None else "") or context.get("message") or "")
        if "Connection closed while reading from the driver" in message:
            _LOGGER.debug("suppressed playwright driver-closed future: %s", context.get("message"))
            return
        if previous is not None:
            previous(lp, context)
        else:
            lp.default_exception_handler(context)

    loop.set_exception_handler(_handler)
    try:
        loop._xoxss_driver_filter_installed = True  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover - exotic loop implementations
        pass


class PlaywrightEngine:
    """
    Optional Playwright backend (Chromium) with the same surface as BrowserEngine.

    Playwright boots 3-4x faster than Selenium+webdriver_manager, needs no driver
    binaries, and works well in CI containers. It is opt-in via
    ``--browser playwright``; Selenium remains the default.
    """

    def __init__(
        self,
        console: "ConsoleLike",
        kind: str = "playwright",
        headless: bool = False,
        page_timeout: float = 25.0,
        user_agent: Optional[str] = None,
        proxy: Optional[str] = None,
        binary: Optional[str] = None,
        insecure: bool = False,
        url_allowed: Optional[Callable[[str], bool]] = None,
        auth_state: Optional[str] = None,
    ):
        self.console = console
        self.kind = kind or "playwright"
        self.headless = headless
        self.page_timeout = page_timeout
        self.user_agent = user_agent
        self.proxy = proxy
        self.binary = binary
        self.insecure = insecure
        self.url_allowed = url_allowed
        self.auth_state = auth_state
        self._lock = asyncio.Lock()
        self._pw: Any = None
        self._browser: Any = None
        self._context: Any = None
        self.page: Any = None
        self.navigation_count = 0
        self._dialogs: List[str] = []
        self._dialog_tasks: set = set()
        self._page_handler: Any = None
        self.observed_requests: List[str] = []
        self.observed_request_details: List[Dict[str, str]] = []
        self.scope_blocked_requests = 0

    async def _on_dialog(self, dialog: Any) -> None:
        try:
            self._dialogs.append(str(dialog.message))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOGGER.debug("could not record dialog message: %s", exc)
        try:
            await dialog.dismiss()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _LOGGER.debug("could not dismiss dialog: %s", exc)

    def _start_dialog_task(self, dialog: Any) -> None:
        """Run the dialog handler as a tracked task with a consumed exception.

        A bare ``asyncio.create_task`` here lost failures to the loop's
        "exception was never retrieved" reporter during cancellation
        teardown.  The done-callback always retrieves the exception
        (debug-logged) and untracks the task; :meth:`stop` also gathers
        any still-pending dialog tasks before closing the context.
        """
        try:
            task = asyncio.create_task(self._on_dialog(dialog))
        except RuntimeError:
            return  # loop already closing (teardown race)
        self._dialog_tasks.add(task)

        def _done(done: "asyncio.Task[Any]", _self: Any = self) -> None:
            _self._dialog_tasks.discard(done)
            if done.cancelled():
                return
            exc = done.exception()
            if exc is not None:
                _LOGGER.debug("playwright dialog handler failed: %s", exc)

        task.add_done_callback(_done)

    def _on_request(self, request: Any) -> None:
        """Keep a bounded list of app navigation and API request URLs."""
        try:
            if request.resource_type not in ("document", "xhr", "fetch"):
                return
            url = str(request.url)
            if url.startswith(("http://", "https://")):
                if url not in self.observed_requests and len(self.observed_requests) < 5000:
                    self.observed_requests.append(url)
                method = str(request.method or "GET").upper()
                post_data = str(request.post_data or "")[:16000]
                content_type = str(request.headers.get("content-type", ""))[:200]
                if method not in ("GET", "HEAD") and len(self.observed_request_details) < 3000:
                    detail = {"url": url, "method": method, "content_type": content_type, "post_data": post_data}
                    if detail not in self.observed_request_details:
                        self.observed_request_details.append(detail)
        except Exception as exc:
            _LOGGER.debug("could not record observed request: %s", exc)

    async def _guard_route(self, route: Any) -> None:
        url = str(getattr(route.request, "url", "") or "")
        if not _url_is_allowed(url, self.url_allowed):
            self.scope_blocked_requests += 1
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    async def start(self) -> bool:
        try:
            from playwright.async_api import async_playwright  # type: ignore[reportMissingImports]
        except asyncio.CancelledError:
            raise
        except Exception:
            self.console.warn(
                "Playwright is not installed - use --browser firefox or install it "
                "(pip install playwright && playwright install chromium)"
            )
            return False

        launch: Dict[str, Any] = {
            "headless": self.headless,
            "args": list(CHROME_ARGS),
        }
        if self.binary:
            launch["executable_path"] = self.binary

        try:
            self._pw = await async_playwright().start()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.console.error(f"Could not start Playwright: {exc}")
            return False

        attempts: List[Dict[str, Any]] = [launch]
        if not self.binary:
            # Branded builds are opportunistic fallbacks; with --binary the
            # operator pinned the executable and channels are irrelevant.
            attempts += [dict(launch, channel="chrome"), dict(launch, channel="msedge")]
            detected = detect_chromium_binary()
            if detected:
                attempts.append(dict(launch, executable_path=detected))
        last_error: Optional[Exception] = None
        first_error: Optional[Exception] = None
        for attempt in attempts:
            try:
                self._browser = await self._pw.chromium.launch(**attempt)
                break
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # try the next channel
                last_error = exc
                if first_error is None:
                    first_error = exc
        if self._browser is None:
            await self.stop()
            self._report_launch_failure(first_error or last_error)
            return False

        context_options: Dict[str, Any] = {
            "ignore_https_errors": self.insecure,
            "viewport": {"width": 1366, "height": 900},
            "service_workers": "block",
        }
        if self.auth_state:
            state_path = await asyncio.to_thread(self._resolve_auth_state)
            if state_path is None:
                self.console.error(
                    f"Browser auth state does not exist: {self.auth_state}"
                )
                await self.stop()
                return False
            context_options["storage_state"] = str(state_path)
        if self.user_agent:
            context_options["user_agent"] = self.user_agent
        if self.proxy:
            context_options["proxy"] = {"server": self.proxy}
        try:
            self._context = await self._browser.new_context(**context_options)
            if self.url_allowed is not None:
                await self._context.route("**/*", self._guard_route)
            await self._context.add_init_script("window.__xoxss_pw = true;\n" + HOOK_JS)
            self.page = await self._context.new_page()
            self.page.set_default_timeout(self.page_timeout * 1000)
            self.page.on("dialog", self._start_dialog_task)
            self.page.on("request", self._on_request)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.console.error(f"Playwright context failed: {exc}")
            await self.stop()
            return False

        self.console.debug(
            f"playwright browser ready ({'headless' if self.headless else 'headed'})"
        )
        return True

    def _resolve_auth_state(self) -> Optional[Path]:
        """Expand and validate the storage-state path off the event loop."""
        state = self.auth_state
        if not state:
            return None
        path = Path(state).expanduser()
        return path if path.is_file() else None

    def _report_launch_failure(self, error: Optional[Exception]) -> None:
        """Turn a raw playwright launch stack into an actionable diagnosis.

        The channel-fallback chain means the *last* exception often describes an
        unrelated branded build (chrome/msedge); the primary report therefore
        focuses on why the bundled Chromium failed and keeps stack details in
        the debug channel.
        """
        text = str(error or "").strip()
        lowered = text.lower()
        missing = (
            "executable doesn't exist" in lowered
            or "not found at" in lowered
            or "no such file" in lowered
        )
        if missing:
            channel: Optional[str] = None
            match = re.search(r"distribution '([^']+)'", text)
            if match:
                channel = match.group(1)
            if channel:
                hint = (
                    f"the '{channel}' Chromium build is not installed on this machine - "
                    "run `playwright install chromium` for the bundled build, "
                    f"or install {channel} system-wide"
                )
            elif "ms-playwright" in text or "chromium" in lowered:
                # The bundled download lives under ~/.cache/ms-playwright/.
                hint = (
                    "the bundled Chromium build is not downloaded - "
                    "run `playwright install chromium`"
                )
            else:
                hint = "no usable Chromium was found - run `playwright install chromium`"
            self.console.error(f"Could not start Playwright Chromium: {hint}")
            self.console.debug(f"playwright launch error: {text}")
        else:
            base = text.splitlines()[0] if text else "unknown error"
            self.console.error(f"Could not start Playwright Chromium: {base}")
            self.console.debug(f"playwright launch error: {text}")
        hint = headed_diagnostic() if not self.headless else ""
        if hint:
            self.console.warn(hint)

    async def stop(self) -> None:
        try:
            _install_driver_future_filter(asyncio.get_running_loop())
        except RuntimeError:  # pragma: no cover - stop outside a running loop
            pass
        if self._dialog_tasks:
            try:
                await asyncio.gather(*list(self._dialog_tasks), return_exceptions=True)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # pragma: no cover - defensive
                _LOGGER.debug("playwright dialog tasks did not settle: %s", exc)
        for resource in (self._context, self._browser):
            try:
                if resource is not None:
                    await resource.close()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _LOGGER.debug("Playwright resource close failed: %s", exc)
        self._context = None
        self._browser = None
        self.page = None
        if self._pw is not None:
            try:
                await self._pw.stop()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _LOGGER.debug("Playwright stop failed: %s", exc)
            self._pw = None

    def is_alive(self) -> bool:
        """Return True only if Playwright context and page are active."""
        if self._browser is None or self.page is None:
            return False
        try:
            return bool(self._browser.is_connected() and not self.page.is_closed())
        except Exception:
            return False

    async def navigate(self, url: str) -> str:
        if not _url_is_allowed(url, self.url_allowed):
            return "URL is outside the configured scan scope"
        async with self._lock:
            if self.page is None:
                return "no page"
            self.navigation_count += 1
            self._dialogs.clear()
            error = ""
            try:
                try:
                    await self.page.goto(url, wait_until="load", timeout=min(15000, self.page_timeout * 1000))
                except asyncio.CancelledError:
                    raise
                except Exception:
                    await self.page.goto(url, wait_until="domcontentloaded", timeout=self.page_timeout * 1000)
                await self.page.wait_for_timeout(200)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                error = str(exc)
            try:
                await self.page.evaluate(HOOK_JS)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _LOGGER.debug("Playwright hook injection failed after load: %s", exc)
            return error

    async def collect(self) -> Dict[str, Any]:
        async with self._lock:
            if self.page is None:
                return {"hits": [], "alerts": [], "sinks": [], "errors": [], "dialogs": [], "html": ""}
            data: Any = {}
            try:
                data = await self.page.evaluate("() => {" + COLLECT_JS + "}")
            except asyncio.CancelledError:
                raise
            except Exception:
                data = {}
            if not isinstance(data, dict):
                data = {}
            for key in ("hits", "alerts", "sinks", "errors"):
                if not isinstance(data.get(key), list):
                    data[key] = []
            if not isinstance(data.get("requests"), list):
                data["requests"] = []
            # Playwright's evaluate() routes through window.eval in the page,
            # so our own instrumentation/collection scripts show up as sinks.
            data["sinks"] = [
                item
                for item in data.get("sinks", [])
                if not any(
                    marker in str(item)
                    for marker in ("window.__xoxss_init", "window.__xoxss_hits || []")
                )
            ]
            data["dialogs"] = list(self._dialogs)
            data["requests"] = list(dict.fromkeys([
                *data.get("requests", []), *self.observed_requests
            ]))[:5000]
            data["request_details"] = list(self.observed_request_details)
            try:
                data["html"] = (await self.page.content())[:200000]
            except asyncio.CancelledError:
                raise
            except Exception:
                data["html"] = ""
            return data

    async def evaluate(self, script: str, arg: Any = None) -> Any:
        """Evaluate a function expression with one JSON-serialisable argument."""
        async with self._lock:
            if self.page is None:
                return None
            try:
                return await self.page.evaluate(script, arg)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.console.debug(f"Browser evaluate failed: {exc}")
                return None

    async def check_token(self, token: str, timeout: float = 2.5) -> Optional[Dict[str, str]]:
        deadline = time.monotonic() + timeout
        while True:
            data = await self.collect()
            hit = match_token(data, token)
            if hit:
                return hit
            if time.monotonic() >= deadline:
                return None
            await asyncio.sleep(0.15)

    async def submit_form(self, form_index: int, field_name: str, value: str) -> Dict[str, str]:
        async with self._lock:
            result = {"fill": "error", "submit": "error"}
            if self.page is None:
                return result
            self.navigation_count += 1
            fill_js = r"""
            ({index, name, value}) => {
              var forms = document.forms, form = forms[index];
              if (!form) {
                for (var i = 0; i < forms.length; i++) {
                  if (forms[i].elements[name]) { form = forms[i]; break; }
                }
              }
              if (!form) { return 'noform'; }
              var found = 0;
              for (var j = 0; j < form.elements.length; j++) {
                var element = form.elements[j];
                if (element.name !== name) { continue; }
                try {
                  element.value = value;
                  element.dispatchEvent(new Event('input', { bubbles: true }));
                  element.dispatchEvent(new Event('change', { bubbles: true }));
                  found++;
                } catch (e) {}
              }
              return found ? 'ok' : 'nofield';
            }
            """
            submit_js = r"""
            (index) => {
              var forms = document.forms, form = forms[index];
              if (!form) { return 'noform'; }
              var button = form.querySelector('button[type=submit],input[type=submit],button:not([type])');
              if (button) {
                try { button.click(); return 'click'; } catch (e) {}
              }
              if (form.requestSubmit) {
                try { form.requestSubmit(); return 'requestSubmit'; } catch (e) {}
              }
              try { form.submit(); return 'submit'; } catch (e) {}
              return 'failed';
            }
            """
            try:
                result["fill"] = str(
                    await self.page.evaluate(fill_js, {"index": form_index, "name": field_name, "value": value})
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                result["fill"] = f"error: {exc}"
            await asyncio.sleep(0.15)
            try:
                result["submit"] = str(await self.page.evaluate(submit_js, form_index))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                result["submit"] = f"error: {exc}"
            deadline = time.monotonic() + min(10.0, self.page_timeout)
            while time.monotonic() < deadline:
                try:
                    if await self.page.evaluate("document.readyState") == "complete":
                        break
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    _LOGGER.debug("Playwright readyState probe failed after submit: %s", exc)
                await asyncio.sleep(0.1)
            try:
                await self.page.evaluate(HOOK_JS)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _LOGGER.debug("Playwright hook re-injection failed after submit: %s", exc)
            return result

    async def screenshot(self, path: str) -> str:
        async with self._lock:
            if self.page is None:
                return ""
            try:
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                await self.page.screenshot(path=path, full_page=False)
                return path
            except asyncio.CancelledError:
                raise
            except Exception:
                return ""


class BrowserPool:
    """Small pool of drivers; each driver serialises its own work."""

    MAX_CONCURRENT_WORKERS = 8

    def __init__(
        self,
        console: ConsoleLike,
        size: int,
        factory: Callable[[], BrowserLike],
        recycle_after: int = 90,
    ):
        self.console = console
        if size > self.MAX_CONCURRENT_WORKERS:
            self.console.debug(
                f"Capping browser pool size from {size} to {self.MAX_CONCURRENT_WORKERS} "
                "to prevent excessive memory usage"
            )
            size = self.MAX_CONCURRENT_WORKERS
        self.size = max(1, size)
        self.factory = factory
        self.recycle_after = max(1, recycle_after)
        self.engines: List[BrowserLike] = []
        self._queue: Optional[asyncio.Queue] = None

    async def start(self) -> int:
        self._queue = asyncio.Queue()
        for _ in range(self.size):
            engine = self.factory()
            if await engine.start():
                self.engines.append(engine)
                self._queue.put_nowait(engine)
            else:
                break
        if not self.engines:
            self.console.warn("No browser available - falling back to HTTP-only verification")
        else:
            # Single pool-level ready line.  Individual engines log at debug
            # (including replacements started later by borrow()), so the
            # console shows exactly one ready line per pool start regardless
            # of worker count — previously one ok line per engine.
            first = self.engines[0]
            kind = str(getattr(first, "kind", "") or "browser")
            mode = "headless" if getattr(first, "headless", False) else "headed"
            suffix = f" x{len(self.engines)}" if len(self.engines) > 1 else ""
            self.console.ok(f"{kind} browser ready ({mode}){suffix}", important=False)
        return len(self.engines)

    # Overall ceiling for one queue acquisition.  Legitimate waits behind a
    # busy worker can be long, so this is generous — but bounded: a wedged
    # engine that never returns to the queue must not hang the whole scan.
    BORROW_TIMEOUT = 600.0

    @asynccontextmanager
    async def borrow(
        self, timeout: Optional[float] = None
    ) -> AsyncIterator[BrowserLike]:
        if self._queue is None or not self.engines:
            raise RuntimeError("browser pool is not running")
        effective = self.BORROW_TIMEOUT if timeout is None else timeout
        deadline = asyncio.get_running_loop().time() + effective if effective else None
        while True:
            if not self.engines:
                raise RuntimeError("browser pool has no active engines")
            wait = 1.0
            if deadline is not None:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise TimeoutError(
                        "timed out waiting for a browser worker to become available"
                    )
                wait = min(wait, remaining)
            try:
                engine = await asyncio.wait_for(self._queue.get(), timeout=wait)
                break
            except asyncio.TimeoutError:
                if not self.engines:
                    raise RuntimeError("browser pool has no active engines") from None
                if deadline is not None and asyncio.get_running_loop().time() >= deadline:
                    raise TimeoutError(
                        "timed out waiting for a browser worker to become available"
                    ) from None
                continue
        try:
            yield engine
        finally:
            # ``BrowserLike`` guarantees a synchronous ``is_alive``.
            try:
                alive = await asyncio.to_thread(engine.is_alive)
            except asyncio.CancelledError:
                raise
            except Exception:
                alive = False

            should_recycle = (engine.navigation_count >= self.recycle_after) or not alive

            if should_recycle:
                await engine.stop()
                new_engine = self.factory()
                if await new_engine.start():
                    new_engine.navigation_count = 0
                    if engine in self.engines:
                        idx = self.engines.index(engine)
                        self.engines[idx] = new_engine
                    else:
                        self.engines.append(new_engine)
                    engine = new_engine
                    if not alive:
                        self.console.debug("Crashed browser worker replaced with fresh instance")
                    else:
                        self.console.debug("Browser worker recycled after its navigation budget")
                else:
                    self.console.warn("Browser worker failed to restart and was retired")
                    if engine in self.engines:
                        self.engines.remove(engine)
                    engine = None

            # A driver or page that went away since the last lease cannot be
            # handed out again; ``getattr`` keeps the check engine-agnostic.
            dead = engine is not None and any(
                hasattr(engine, attribute) and getattr(engine, attribute) is None
                for attribute in ("driver", "page")
            )
            if engine is not None and engine in self.engines and not dead:
                self._queue.put_nowait(engine)

    async def stop(self) -> None:
        for engine in self.engines:
            await engine.stop()
        self.engines = []

