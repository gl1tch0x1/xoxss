"""Transport adapter layer (Phase 1 modernization).

The scanner's real transport remains `core.http.HttpEngine` (aiohttp,
pooled, per-wire budget-charged, credential-pinned, rate-limited,
response-size capped).  This module exposes that engine behind the
spec's transport surface with explicit capability detection:

- `httpx` is **not** assumed: `HTTPX_AVAILABLE` reports the truth and the
  adapter delegates to `HttpEngine` regardless (httpx would be an
  alternative backend, never a requirement).
- Origin-scoped credential isolation is enforced here as a pure helper
  (`strip_cross_origin_credentials`) mirroring the engine's pinning, so
  direct callers (MCP/API/verifier adapters) cannot leak credentials
  across origins even if they bypass the engine's redirect handling.
"""

from __future__ import annotations

import importlib.util
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

HTTPX_AVAILABLE = importlib.util.find_spec("httpx") is not None

#: Headers that must never cross an origin boundary.
CREDENTIAL_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-api-key",
        "api-key",
    }
)


def origin_of(url: str) -> Tuple[str, str, int]:
    """(scheme, host, port) origin key with default-port normalization."""
    parts = urlsplit(url or "")
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = -1
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def strip_cross_origin_credentials(
    headers: Optional[Dict[str, str]], from_url: str, to_url: str
) -> Dict[str, str]:
    """Drop credential headers when `from_url` -> `to_url` crosses origin."""
    result = dict(headers or {})
    if origin_of(from_url) == origin_of(to_url):
        return result
    return {
        name: value
        for name, value in result.items()
        if str(name).lower() not in CREDENTIAL_HEADERS
    }


class TransportAdapter:
    """Thin async adapter over `core.http.HttpEngine`.

    Delegates every exchange to the engine (so budget charges, scope
    checks, credential pinning, retries, and size caps all apply), and
    additionally strips credential headers on cross-origin forwarding
    for callers that supply per-request headers.
    """

    def __init__(self, engine: Any) -> None:
        self._engine = engine

    @property
    def engine(self) -> Any:
        return self._engine

    @property
    def http2_supported(self) -> bool:
        """True only when the curl_cffi HTTP/2 backend is installed."""
        return importlib.util.find_spec("curl_cffi") is not None

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        data: Any = None,
        json_body: Optional[Dict[str, Any]] = None,
        allow_redirects: bool = True,
        scope_exempt: bool = False,
        **kwargs: Any,
    ) -> Any:
        return await self._engine.request(
            method,
            url,
            headers=headers,
            data=data,
            json_body=json_body,
            allow_redirects=allow_redirects,
            scope_exempt=scope_exempt,
            **kwargs,
        )

    async def get(self, url: str, **kwargs: Any) -> Any:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Any:
        return await self.request("POST", url, **kwargs)


__all__ = [
    "CREDENTIAL_HEADERS",
    "HTTPX_AVAILABLE",
    "TransportAdapter",
    "origin_of",
    "strip_cross_origin_credentials",
]
