"""Request validation for the REST surface.

When ``pydantic`` is installed (``pip install 'xoxss[fast]'``) the scan
request is validated by a declarative model; otherwise the same rules are
enforced by a small hand-written validator.  Both paths produce the same
normalized dict and raise :class:`ValueError` on invalid input, so callers
never depend on the backend.
"""

from __future__ import annotations

from typing import Any, Dict
from urllib.parse import urlsplit

from xoxss.compat import PYDANTIC_AVAILABLE

MAX_PAYLOADS = 64
MIN_TIMEOUT = 1.0
MAX_TIMEOUT = 120.0


def _validate_url(value: str) -> str:
    url = str(value or "").strip()
    if not url:
        raise ValueError("url is required")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("url must be an http(s) URL")
    if parts.username is not None or parts.password is not None:
        raise ValueError("url must not contain userinfo credentials")
    return url


def _manual_validate(payload: Dict[str, Any]) -> Dict[str, Any]:
    url = _validate_url(payload.get("url", ""))
    try:
        max_payloads = int(payload.get("max_payloads", 4))
    except (TypeError, ValueError) as exc:
        raise ValueError("max_payloads must be an integer") from exc
    if not 1 <= max_payloads <= MAX_PAYLOADS:
        raise ValueError(f"max_payloads must be between 1 and {MAX_PAYLOADS}")
    try:
        timeout = float(payload.get("timeout", 15.0))
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout must be a number") from exc
    if not MIN_TIMEOUT <= timeout <= MAX_TIMEOUT:
        raise ValueError(f"timeout must be between {MIN_TIMEOUT} and {MAX_TIMEOUT} seconds")
    return {
        "url": url,
        "max_payloads": max_payloads,
        "browser": bool(payload.get("browser", False)),
        "timeout": timeout,
    }


if PYDANTIC_AVAILABLE:  # pragma: no cover - exercised when the extra is installed
    from pydantic import BaseModel, Field, ValidationError, field_validator

    class ScanRequest(BaseModel):
        """Validated body for ``POST /scan``."""

        url: str
        max_payloads: int = Field(default=4, ge=1, le=MAX_PAYLOADS)
        browser: bool = False
        timeout: float = Field(default=15.0, ge=MIN_TIMEOUT, le=MAX_TIMEOUT)

        @field_validator("url")
        @classmethod
        def _check_url(cls, value: str) -> str:
            return _validate_url(value)

    def validate_scan_request(payload: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and normalize a scan request body."""
        try:
            model = ScanRequest.model_validate(payload)
        except ValidationError as exc:
            raise ValueError(str(exc)) from exc
        return model.model_dump()

else:  # pragma: no cover - stdlib fallback
    def validate_scan_request(payload: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and normalize a scan request body (stdlib fallback)."""
        return _manual_validate(payload)


__all__ = ["MAX_PAYLOADS", "MAX_TIMEOUT", "MIN_TIMEOUT", "validate_scan_request"]
