"""Stored-XSS verification: persistence checks across render surfaces."""

from __future__ import annotations

import asyncio
import time
from typing import Any, List, Optional, Set
from urllib.parse import urlsplit, urlunsplit

from xoxss.core.browser import match_token
from xoxss.core.evidence import response_excerpt
from xoxss.core.finding import Finding
from xoxss.core.http import HttpResponse
from xoxss.core.scope import normalize_url
from xoxss.scan.injection import InjectionPoint, build_form_html_poc
from xoxss.scan.reflection import ReflectionInfo, analyze_reflection



class StoredMixin:
    """_test_stored_candidate/check_stored for XSSScanner."""

    # Attributes/methods supplied by XSSScanner (see CrawlerMixin pattern).
    _candidate_id_for_point: Any
    _detector_failed: Any
    _stored_attempts: Any
    _stored_checked: Any
    _stored_hit_info: Any
    _stored_hit_response: Any
    _stored_hit_stable: Any
    _test_id: Any
    add_finding: Any
    args: Any
    console: Any
    evidence_from_response: Any
    http: Any
    poc_for_point: Any
    pool: Any
    screenshot_dir: Any
    state: Any
    stats: Any

    async def _test_stored_candidate(
        self,
        point: InjectionPoint,
        payload: str,
        payload_token: str,
        result: HttpResponse,
        payload_info: ReflectionInfo,
        point_context: str = "",
    ) -> bool:
        """Persist one payload and verify it executes on a re-rendered page.

        Adds the finding (confirmed when execution is observed, an opt-in low
        lead otherwise) and returns ``True`` when the caller should stop
        testing this point.  A persisted-but-inert payload returns ``False``
        so the normal reflection loop continues.
        """
        # A failed persistence check must not poison later payloads on the same
        # point: the first candidate can be filtered while a later one is stored
        # and executed.  Retry a bounded number of times per point.
        self._stored_attempts[point.key()] = self._stored_attempts.get(point.key(), 0) + 1
        stored_page = await self.check_stored(point, payload_token, payload)
        if not stored_page:
            return False

        _, stored_poc_command = self.poc_for_point(point, payload)
        stored_response = getattr(self, "_stored_hit_response", None)
        stored_info = getattr(self, "_stored_hit_info", None)
        evidence_fields = self.evidence_from_response(result, payload_token, point.param)
        if stored_response is not None:
            evidence_fields["response_status"] = int(stored_response.status or 0)
            evidence_fields["response_excerpt"] = response_excerpt(
                stored_response.text, payload_token
            )

        # Optional cross-session check: re-fetch the stored page with a second
        # identity's Cookie header.  A payload that still renders executable
        # under a different session is a stronger stored-XSS claim; a miss is
        # inconclusive (the page may simply require authentication).
        stored_cross_session: Optional[bool] = None
        alt_cookies = str(getattr(self.args, "stored_alt_session", "") or "").strip()
        if alt_cookies and stored_page:
            try:
                alt = await self.http.get(
                    stored_page,
                    headers={"Cookie": alt_cookies},
                    cache=False,
                )
                if (
                    not alt.error
                    and alt.text
                    and not (alt.status and alt.status >= 400)
                    and (payload_token in alt.text or payload in alt.text)
                ):
                    alt_info = analyze_reflection(
                        alt.text,
                        payload_token,
                        payload,
                        alt.header("content-type", ""),
                    )
                    stored_cross_session = bool(
                        alt_info.reflected and alt_info.executable
                    )
                else:
                    stored_cross_session = False
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("stored_alt_session", exc, url=stored_page)
                stored_cross_session = None

        # Execution verification in browser for stored XSS: never report as
        # high/confirmed without verifying execution in a browser.
        stored_executed = False
        stored_screenshot = ""
        stored_stable = bool(getattr(self, "_stored_hit_stable", False))
        stability_note = (
            "reflection stable across two independent fetches"
            if stored_stable
            else "reflection observed on a single fetch (stability unconfirmed)"
        )
        if stored_cross_session is True:
            session_note = "renders under a second session (cross-session stored XSS)"
        elif stored_cross_session is False:
            session_note = "did not render under the alternate session (inconclusive)"
        else:
            session_note = "alternate-session check not performed"
        stored_evidence = (
            f"payload persisted and re-rendered on {stored_page} "
            f"({stability_note}; {session_note})"
        )
        stored_dialog_text = ""

        if self.pool is not None and self.pool.engines and self.args.confirm != "http":
            try:
                async with self.pool.borrow() as browser:
                    self.stats.browser_checks += 1
                    await browser.navigate(stored_page)
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        browser_data = await browser.collect()
                        raw_dialogs = [
                            str(d)
                            for d in (
                                browser_data.get("dialogs", [])
                                + browser_data.get("alerts", [])
                            )
                            if d is not None
                        ]
                        for dialog in raw_dialogs:
                            if payload_token in dialog:
                                stored_dialog_text = dialog
                                break
                        hit = match_token(browser_data, payload_token)
                        if (hit and hit.get("executed") == "yes") or stored_dialog_text:
                            stored_executed = True
                            stored_evidence = (
                                hit.get("evidence", "")
                                if hit
                                else f"dialog: {stored_dialog_text}"
                            )
                            break
                        await asyncio.sleep(0.25)

                    if stored_executed:
                        target_path = self.screenshot_dir / f"stored-{payload_token}.png"
                        stored_screenshot = await browser.screenshot(str(target_path))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed(
                    "stored_browser", exc, stage="browser validation", url=stored_page
                )

        if stored_executed:
            self.add_finding(
                Finding(
                    kind="Stored XSS (confirmed)",
                    url=stored_page,
                    parameter=point.param,
                    method="POST",
                    payload=payload,
                    evidence=stored_evidence,
                    confidence="confirmed",
                    confidence_rationale=(
                        "Persistence verified and JavaScript execution confirmed in browser: "
                        "marker dialog/sink observed."
                        + (
                            " Payload also rendered executable under a second session."
                            if stored_cross_session is True
                            else ""
                        )
                    ),
                    context=point_context
                    or (stored_info.context if stored_info else payload_info.context),
                    detail="Persistence and execution confirmed in headless browser",
                    screenshot=stored_screenshot,
                    poc_url=stored_page,
                    poc_command=stored_poc_command,
                    poc_html=build_form_html_poc(point, payload),
                    char_matrix=dict(point.extra.get("char_matrix") or {}),
                    source="stored",
                    **evidence_fields,
                )
            )
            self._stored_checked.add(point.key())
            return True
        persistence_is_executable = bool(
            stored_info is not None and stored_info.executable
        )
        if persistence_is_executable and stored_stable:
            # The payload survived two independent fetches in an executable
            # HTML context.  That is durable stored input, even when this
            # browser run did not observe the handler fire (for example a
            # CSP-blocked inline script).  Report it as stored evidence, never
            # as "Reflected XSS".
            self.add_finding(
                Finding(
                    kind="Stored XSS (persistence verified)",
                    url=stored_page,
                    parameter=point.param,
                    method="POST",
                    payload=payload,
                    evidence=(
                        f"payload persisted in executable context on {stored_page} "
                        f"({stability_note}; {session_note}); execution not observed "
                        "in this browser session"
                    ),
                    confidence="medium",
                    confidence_rationale=(
                        "Persistence verified over HTTP in executable HTML context "
                        f"({stability_note}), but browser execution was not observed. "
                        "Treat as stored-XSS evidence and confirm manually."
                    ),
                    context=point_context
                    or (stored_info.context if stored_info else payload_info.context),
                    detail=(
                        "Persistence verified over HTTP; execution not confirmed in "
                        "browser. Reported as stored evidence, not reflected XSS."
                    ),
                    poc_url=stored_page,
                    poc_command=stored_poc_command,
                    poc_html=build_form_html_poc(point, payload),
                    char_matrix=dict(point.extra.get("char_matrix") or {}),
                    source="stored",
                    **evidence_fields,
                )
            )
            self._stored_checked.add(point.key())
            return True

        if getattr(self.args, "report_reflections", False):
            # Surface only as a low-confidence lead when explicitly requested.
            self.add_finding(
                Finding(
                    kind="Stored XSS (unconfirmed persistence)",
                    url=stored_page,
                    parameter=point.param,
                    method="POST",
                    payload=payload,
                    evidence=(
                        f"payload persisted in executable context on {stored_page} "
                        "(execution not observed)"
                    ),
                    confidence="low",
                    confidence_rationale=(
                        "Persistence verified over HTTP in executable HTML context "
                        f"({stability_note}), but browser execution was not observed."
                    ),
                    context=point_context
                    or (stored_info.context if stored_info else payload_info.context),
                    detail="Persistence verified over HTTP; execution not confirmed in browser",
                    poc_url=stored_page,
                    poc_command=stored_poc_command,
                    poc_html=build_form_html_poc(point, payload),
                    char_matrix=dict(point.extra.get("char_matrix") or {}),
                    source="stored",
                    **evidence_fields,
                )
            )
            return True

        self.console.debug(
            f"Stored candidate persisted on {stored_page} but execution was not "
            "observed in browser; dropped false positive."
        )
        return False

    def _stored_candidate_pages(self, point: InjectionPoint) -> List[str]:
        """Pages to poll for stored persistence, trigger URLs first.

        `--sxss-trigger-url` pages (known render locations for stored
        input) are checked before the submission page's own render
        variants and previously discovered pages.
        """
        candidates: List[str] = []
        scope = getattr(self, "scope", None)
        for trigger in getattr(self.args, "sxss_trigger_urls", None) or []:
            if trigger and (scope is None or scope.in_scope(str(trigger))):
                candidates.append(str(trigger))
        if point.page_url:
            candidates.append(point.page_url)
            # Cross-surface render variants of the primary page: payloads
            # frequently render inertly on the main view but execute on a
            # print/export rendering of the same stored object.
            _parts = urlsplit(point.page_url)
            if _parts.scheme in ("http", "https"):
                _sep = "&" if _parts.query else "?"
                candidates.append(f"{point.page_url}{_sep}print=1")
                if not _parts.path.rstrip("/").endswith("/print"):
                    candidates.append(
                        urlunsplit(
                            (
                                _parts.scheme,
                                _parts.netloc,
                                _parts.path.rstrip("/") + "/print",
                                _parts.query,
                                "",
                            )
                        )
                    )
        candidates.extend(self.state.extra.get("discovered", [])[: self.args.stored_pages])
        candidates.extend(sorted(self.state.scanned)[: self.args.stored_pages])
        return candidates

    async def check_stored(self, point: InjectionPoint, token: str, payload: str) -> Optional[str]:
        if not self.args.stored:
            return None
        self._stored_hit_response = None
        self._stored_hit_info = None
        self._stored_hit_stable = False
        candidates = self._stored_candidate_pages(point)
        seen: Set[str] = set()
        for page in candidates[: self.args.stored_pages]:
            normalized = normalize_url(page)
            if normalized in seen:
                continue
            seen.add(normalized)
            # A candidate URL that already carries the token/payload would
            # reflect it trivially — that is request reflection, not
            # server-side persistence.
            if token in page or payload in page:
                continue
            response = await self.http.get(
                page,
                cache=False,
                test_id=self._test_id(page, point.param, "stored"),
                point_key=self._candidate_id_for_point(point),
            )
            if response.error or not response.text:
                continue
            # Gate 1: Drop error responses (4xx, 5xx) that merely reflect parameters
            if response.status and response.status >= 400:
                continue
            # Gate 2: Drop non-HTML responses (JSON, plain text, XML)
            content_type = response.header("content-type", "").lower()
            if not content_type.startswith(("text/html", "application/xhtml+xml")):
                continue
            # Gate 3: Verify reflection and executability (escaped or dead-zone reflections are rejected)
            if token in response.text or payload in response.text:
                stored_info = analyze_reflection(response.text, token, payload, content_type)
                if not stored_info.reflected or not stored_info.executable:
                    continue
                # Stability re-check: fetch the page once more and require the
                # same executable reflection.  A payload that only appears on
                # one fetch is more likely a transient/cache artifact than
                # durable server-side storage.
                stable = False
                try:
                    confirm = await self.http.get(
                        page,
                        cache=False,
                        test_id=self._test_id(page, point.param, "stored_confirm"),
                        point_key=self._candidate_id_for_point(point),
                        confirmation=True,
                    )
                    if (
                        not confirm.error
                        and confirm.text
                        and not (confirm.status and confirm.status >= 400)
                        and (token in confirm.text or payload in confirm.text)
                    ):
                        confirm_info = analyze_reflection(
                            confirm.text, token, payload,
                            confirm.header("content-type", ""),
                        )
                        stable = bool(
                            confirm_info.reflected and confirm_info.executable
                        )
                except asyncio.CancelledError:
                    raise
                except Exception:
                    stable = False
                self._stored_hit_response = response
                self._stored_hit_info = stored_info
                self._stored_hit_stable = stable
                return page
        return None

    # -- summary ----------------------------------------------------------------------
