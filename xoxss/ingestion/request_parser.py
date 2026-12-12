"""Raw HTTP request ingestion (Phase 3): Burp-style request text -> entry."""

from __future__ import annotations

from typing import Any, Dict


def parse_raw_request(text: str, *, default_scheme: str = "https") -> Dict[str, Any]:
    """Parse a raw HTTP request (request line + headers + body).

    Accepts absolute-form (`GET http://host/path HTTP/1.1`) and origin-form
    (`POST /path HTTP/1.1` with a `Host:` header).  Raises ValueError on a
    malformed request line or missing host.
    """
    head, _sep, body = (text or "").partition("\r\n\r\n")
    if not _sep:
        head, _sep, body = (text or "").partition("\n\n")
    lines = head.splitlines()
    if not lines:
        raise ValueError("empty request")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError(f"malformed request line: {lines[0]!r}")
    method = parts[0].upper()
    target = parts[1]
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line.strip():
            continue
        if line[0] in (" ", "\t") and headers:
            # Folded continuation line: append to the previous header.
            last = next(reversed(headers))
            headers[last] = (headers[last] + " " + line.strip()).strip()
            continue
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip()] = value.strip()
    if target.startswith(("http://", "https://")):
        url = target
    else:
        host = headers.get("Host") or headers.get("host") or ""
        if not host:
            raise ValueError("relative request without Host header")
        path = target if target.startswith("/") else "/" + target
        url = f"{default_scheme}://{host}{path}"
    return {
        "method": method,
        "url": url,
        "headers": headers,
        "body": body or "",
        "status": 0,
        "response_text": "",
        "content_type": str(headers.get("Content-Type") or headers.get("content-type") or ""),
    }


__all__ = ["parse_raw_request"]
