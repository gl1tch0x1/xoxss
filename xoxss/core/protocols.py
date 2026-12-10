"""Structural protocols shared by scanning subsystems.

Several modules accept narrow duck-typed collaborators — a console writer or an
async HTTP client — so they stay usable without importing the concrete
:class:`~xoxss.utils.console.Console` or :class:`~xoxss.core.http.HttpEngine`.
Those protocols had drifted into eight near-duplicate copies of ``ConsoleLike``
and five of ``HttpLike``; one canonical definition keeps their signatures from
skewing when a method changes.
"""

from __future__ import annotations

from typing import Any, AsyncContextManager, Dict, Optional, Protocol, Sequence


class ConsoleLike(Protocol):  # pragma: no cover - structural typing
    """Reporting surface used by scanners, probes and exporters."""

    def ok(self, message: str, important: bool = True) -> None: ...
    def info(self, message: str, important: bool = True) -> None: ...
    def warn(self, message: str, important: bool = True) -> None: ...
    def error(self, message: str, important: bool = True) -> None: ...
    def debug(self, message: str) -> None: ...


class HttpLike(Protocol):  # pragma: no cover - structural typing
    """Minimal async GET surface used by crawlers and harvesters."""

    async def get(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
        cache: bool = False,
        scope_exempt: bool = False,
    ) -> Any: ...


class BrowserLike(Protocol):  # pragma: no cover - structural typing
    """One page-driving engine, as the scan coordinator uses it.

    Selenium and Playwright engines both implement this surface; a scripted
    engine can implement it too, which is how the confirmation gates
    (``validate_execution``, ``confirm_in_browser``, the stored-XSS path) are
    tested without a driver.
    """

    navigation_count: int

    async def start(self) -> bool: ...
    async def stop(self) -> None: ...
    def is_alive(self) -> bool: ...
    async def navigate(self, url: str) -> str: ...
    async def collect(self) -> Dict[str, Any]: ...
    async def evaluate(self, script: str, arg: Any = None) -> Any: ...
    async def check_token(
        self, token: str, timeout: float = 2.5
    ) -> Optional[Dict[str, str]]: ...
    async def submit_form(
        self, form_index: int, field_name: str, value: str
    ) -> Dict[str, str]: ...
    async def screenshot(self, path: str) -> str: ...


class BrowserPoolLike(Protocol):  # pragma: no cover - structural typing
    """A pool of ``BrowserLike`` engines leased one at a time."""

    @property
    def engines(self) -> Sequence[BrowserLike]: ...

    def borrow(self, timeout: Any = None) -> AsyncContextManager[BrowserLike]: ...

    async def start(self) -> int: ...
    async def stop(self) -> None: ...


class HttpPostLike(HttpLike, Protocol):  # pragma: no cover - structural typing
    """``HttpLike`` plus the form/JSON POST used by reflection probes."""

    async def post(
        self,
        url: str,
        *,
        data: Optional[Dict[str, str]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
    ) -> Any: ...
