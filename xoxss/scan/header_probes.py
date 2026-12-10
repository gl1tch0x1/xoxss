"""Header/cookie/CRLF probe stages (mixin for XSSScanner)."""

from __future__ import annotations

import asyncio
from typing import Any, Dict, Optional, Set
from urllib.parse import parse_qsl, urlsplit

from xoxss.core.fingerprint import fingerprint_identity
from xoxss.core.finding import Finding
from xoxss.scan.injection import InjectionPoint, merge_query
from xoxss.scan.reflection import analyze_reflection
from xoxss.detection.header_injection import (
    build_split_values,
    find_injected_header,
    rank_header_candidates,
)
from xoxss.utils.console import unique_token
from xoxss.utils.helpers import truncate



class HeaderProbeMixin:
    """test_response_splitting/test_headers/_test_cookie_header for XSSScanner."""

    # Attributes/methods supplied by XSSScanner (see CrawlerMixin pattern).
    _detector_failed: Any
    _fingerprint_identity: Any
    _stop: Any
    _test_id: Any
    add_finding: Any
    args: Any
    console: Any
    evidence_from_response: Any
    http: Any
    payloads: Any
    poc_for_point: Any
    stats: Any
    transform_payload: Any

    async def test_response_splitting(self, url: str) -> None:
        """Probe query parameters for CRLF injection into response headers.

        Only parsed headers count: a payload echoed *inside* an existing header
        value is a lead, not a split.  Redirect-like parameter names are tried
        first because they are the ones that reach ``Location``/``Set-Cookie``.
        """
        if not getattr(self.args, "header_injection", True):
            return
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        if not pairs:
            return
        originals = {}
        for name, value in pairs:
            originals.setdefault(name, value)
        limit = max(1, int(getattr(self.args, "header_injection_limit", 12) or 12))
        budget = max(
            1, int(getattr(self.args, "header_injection_budget", 150) or 150)
        )
        for name in rank_header_candidates(list(originals))[:limit]:
            if self._stop.is_set():
                return
            token = unique_token("h", 10)
            for label, payload in build_split_values(token):
                if self.stats.header_injection_probes >= budget:
                    self.console.debug(
                        f"Header-injection budget ({budget}) reached; "
                        "raise --header-injection-budget to probe further"
                    )
                    return
                probe_url = merge_query(url, {name: f"{originals[name]}{payload}"})
                probe_key = fingerprint_identity(f"{url}|{name}|crlf")
                try:
                    response = await self.http.get(
                        probe_url,
                        cache=False,
                        allow_redirects=False,
                        test_id=self._test_id(url, name, "crlf", label),
                        point_key=probe_key,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.console.debug(
                        f"CRLF probe failed for {truncate(probe_url, 100)}: {exc}"
                    )
                    continue
                self.stats.header_injection_probes += 1
                if response is None or response.error:
                    continue
                injected = find_injected_header(response.headers, token)
                if not injected:
                    continue
                self.stats.response_splitting_hits += 1
                self.console.warn(
                    f"HTTP response splitting: parameter {name!r} on "
                    f"{truncate(url, 100)} ({label} variant)"
                )
                self.add_finding(
                    Finding(
                        kind="HTTP Response Splitting (CRLF injection)",
                        url=url,
                        parameter=name,
                        method="GET",
                        payload=payload,
                        evidence=(
                            f"injected header {injected!r} parsed by the HTTP client "
                            f"({label} variant)"
                        ),
                        confidence="high",
                        confidence_rationale=(
                            "The CRLF sequence was decoded and emitted into a response "
                            "header; a second sequence allows an attacker-controlled "
                            "response body, which is reflected XSS."
                        ),
                        context="header",
                        detail="response header injection",
                        poc_url=probe_url,
                        poc_command=f"curl -sk '{probe_url}' -D -",
                        source="query",
                        param_source="discovered",
                        **self.evidence_from_response(response, token, name),
                    )
                )
                return

    # -- header injection -------------------------------------------------------------
    async def test_headers(self, url: str) -> None:
        excluded = {
            str(name).strip().lower()
            for name in (getattr(self.args, "exclude_header", None) or [])
            if str(name).strip()
        }
        candidates = getattr(self.args, "header_list", None) or [
            "User-Agent",
            "Referer",
            "X-Forwarded-Host",
            "X-Forwarded-For",
            "X-Forwarded-Server",
            "X-Real-IP",
            "X-Client-IP",
            "True-Client-IP",
            "CF-Connecting-IP",
            "Forwarded",
            "X-Original-URL",
            "X-Rewrite-URL",
            "X-Forwarded-Uri",
            "X-Request-URI",
            "X-Original-URI",
            "Origin",
        ]
        headers = [
            header
            for header in dict.fromkeys(candidates)
            if header.lower() not in excluded and header.lower() != "cookie"
        ]
        for offset in range(0, len(headers), 10):
            if self._stop.is_set():
                return
            group = headers[offset:offset + 10]
            # Identify reflective headers with one harmless, unique marker per
            # candidate. Only headers whose marker comes back need the more
            # expensive executable-payload request.
            markers = {header: unique_token() for header in group}
            probe_headers: Dict[str, str] = {}
            for header, marker in markers.items():
                normalized = header.lower()
                if normalized == "origin":
                    value = f"https://{marker}.xoxss.invalid"
                elif normalized == "referer":
                    value = f"https://xoxss.invalid/{marker}"
                elif normalized in ("host", "x-forwarded-host"):
                    value = f"{marker}.xoxss.invalid"
                else:
                    value = marker
                probe_headers[header] = value
            try:
                response = await self.http.get(
                    url,
                    headers=probe_headers,
                    test_id=self._test_id(url, "", "header_reflection"),
                    point_key=self._fingerprint_identity(f"{url}|header|reflection"),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("header_probe", exc, url=url)
                continue
            if response.error or not response.text:
                continue
            reflected_headers = [
                header for header, marker in markers.items() if marker in response.text
            ]
            self.console.debug(
                f"Header marker probe: {len(reflected_headers)}/{len(markers)} candidate header(s) reflected"
            )
            for header in reflected_headers:
                if self._stop.is_set():
                    return
                token = unique_token()
                payload = self.transform_payload(
                    self.payloads.render("<script>{m}</script>", token)
                )
                try:
                    response = await self.http.get(
                        url,
                        headers={header: payload},
                        test_id=self._test_id(url, header, "header_validation"),
                        point_key=self._fingerprint_identity(f"{url}|{header}|header"),
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._detector_failed(
                        "header_probe", exc, stage="validation", url=url
                    )
                    continue
                if response.error or not response.text:
                    continue
                # Gate 1: Reject HTTP error status codes (4xx, 5xx)
                if response.status and response.status >= 400:
                    continue
                # Gate 2: Reject non-HTML content types (JSON, plain text, XML)
                content_type = response.header("content-type", "").lower()
                if not content_type.startswith(("text/html", "application/xhtml+xml")):
                    continue
                info = analyze_reflection(
                    response.text, token, payload, content_type
                )
                if not info.reflected or not info.executable:
                    if info.reflected and not info.executable:
                        self.console.debug(
                            f"Header {header} reflected but not executable; suppression: "
                            "no finding without executable context"
                        )
                    continue
                poc_url, poc_command = self.poc_for_point(
                    InjectionPoint(url=url, method="GET", param=header, source="header"), payload
                )
                self.add_finding(
                    Finding(
                        kind="Header XSS (reflection)",
                        url=url,
                        parameter=header,
                        method="GET",
                        payload=payload,
                        evidence=f"injected header reflected unescaped and executable ({info.detail})",
                        confidence="low",
                        confidence_rationale=(
                            "Header reflection observed in HTML response; custom headers are restricted "
                            "by browser CORS and execution cannot be verified without a proxy."
                        ),
                        context=info.context,
                        detail="Header reflections cannot be browser-verified without a proxy",
                        poc_url=poc_url,
                        poc_command=poc_command,
                        source="header",
                        **self.evidence_from_response(response, token, header),
                    )
                )

        await self._test_cookie_header(url, excluded)

    async def _test_cookie_header(self, url: str, excluded: Optional[Set[str]] = None) -> None:
        """Inject into existing session cookies through the ``Cookie`` header.

        The whole cookie jar is preserved and only one value is replaced, so the
        proof runs against the same authenticated session instead of a stripped
        request.
        """
        excluded = excluded or set()
        if "cookie" in excluded:
            return
        jar = dict(getattr(self, "_cookies", {}) or {})
        if not jar:
            return
        limit = max(1, int(getattr(self.args, "cookie_test_limit", 10) or 10))
        for name in list(jar)[:limit]:
            if self._stop.is_set():
                return
            marker = unique_token("c", 9)
            probe_jar = dict(jar)
            probe_jar[name] = marker
            cookie_header = "; ".join(f"{key}={value}" for key, value in probe_jar.items())
            try:
                response = await self.http.get(
                    url,
                    headers={"Cookie": cookie_header},
                    test_id=self._test_id(url, name, "cookie_reflection"),
                    point_key=self._fingerprint_identity(f"{url}|{name}|cookie"),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("cookie_probe", exc, url=url)
                continue
            if response.error or not response.text or marker not in response.text:
                continue

            token = unique_token()
            payload = self.transform_payload(
                self.payloads.render("<script>{m}</script>", token)
            )
            probe_jar[name] = payload
            cookie_header = "; ".join(f"{key}={value}" for key, value in probe_jar.items())
            try:
                response = await self.http.get(
                    url,
                    headers={"Cookie": cookie_header},
                    test_id=self._test_id(url, name, "cookie_validation"),
                    point_key=self._fingerprint_identity(f"{url}|{name}|cookie"),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed(
                    "cookie_probe", exc, stage="validation", url=url
                )
                continue
            if response.error or not response.text:
                continue
            # Gate 1: Reject HTTP error status codes (4xx, 5xx)
            if response.status and response.status >= 400:
                continue
            # Gate 2: Reject non-HTML content types (JSON, plain text, XML)
            content_type = response.header("content-type", "").lower()
            if not content_type.startswith(("text/html", "application/xhtml+xml")):
                continue
            info = analyze_reflection(
                response.text, token, payload, content_type
            )
            if not info.reflected or not info.executable:
                continue
            point = InjectionPoint(url=url, method="GET", param=name, source="cookie")
            poc_url, poc_command = self.poc_for_point(point, payload)
            self.add_finding(
                Finding(
                    kind="Cookie XSS (reflection)",
                    url=url,
                    parameter=name,
                    method="GET",
                    payload=payload,
                    evidence=(
                        "injected cookie reflected unescaped and executable "
                        f"({info.detail})"
                    ),
                    confidence="low",
                    confidence_rationale=(
                        "Cookie reflection observed in HTML response; browser execution "
                        "cannot be verified without a proxy."
                    ),
                    context=info.context,
                    detail="Cookie reflections cannot be browser-verified without a proxy",
                    poc_url=poc_url,
                    poc_command=poc_command,
                    source="cookie",
                    **self.evidence_from_response(response, token, name),
                )
            )

    # -- DOM XSS ----------------------------------------------------------------------
