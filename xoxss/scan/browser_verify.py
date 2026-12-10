"""Browser execution verification: validate_execution + confirm_in_browser.

Extracted from ``xoxss/scanner.py``; ``XSSScanner`` inherits these methods
through :class:`BrowserVerifyMixin`, so the public surface is unchanged.
The browser wall-clock lease accounting lives in ``confirm_in_browser``.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, List, Optional

from xoxss.core.browser import match_token
from xoxss.core.finding import (
    CONFIRMED_EXECUTION,
    FALSE_POSITIVE,
    NEEDS_MANUAL_TEST,
    REJECTED,
    UNVERIFIED,
    Finding,
    ValidationResult,
)
from xoxss.core.http import HttpResponse
from xoxss.scan.injection import InjectionPoint, build_form_html_poc
from xoxss.scan.reflection import ReflectionInfo, analyze_reflection, browser_prequalified


class BrowserVerifyMixin:
    """Browser execution verification for XSSScanner."""

    # Attributes/methods supplied by XSSScanner (see CrawlerMixin pattern).
    _detector_failed: Any
    _record_validation_rejection: Any
    _stored_checked: Any
    args: Any
    budget: Any
    build_get_url: Any
    console: Any
    evidence_from_response: Any
    http: Any
    poc_for_point: Any
    pool: Any
    screenshot_dir: Any
    stats: Any

    async def validate_execution(
        self,
        point: InjectionPoint,
        payload: str,
        token: str,
        response_text: str = "",
        content_type: str = "",
    ) -> ValidationResult:
        """Execution-based validation gate before confirming any finding.

        A finding is only marked CONFIRMED when BOTH conditions are met:
          (a) REFLECTION: The unique per-payload marker string is present in the HTTP
              response body or in the live DOM. Never rely on confidence scores.
          (b) EXECUTION: A headless browser (Playwright / Chromium) loads the URL with
              the payload and observes execution:
                - Hook window.alert/confirm/prompt before page JS runs,
                - Listen for the Playwright 'dialog' event,
                - Reject if observed dialog text does NOT contain our marker.

        Waits for 'load' plus an extra ~3s to catch deferred/DOM-based sinks.
        Returns one of: CONFIRMED_EXECUTION, REJECTED, or UNVERIFIED (navigation error).
        """
        if self.pool is None or not self.pool.engines:
            return ValidationResult(
                status=UNVERIFIED,
                classification=NEEDS_MANUAL_TEST,
                reason="browser verification unavailable (no active browser workers)",
            )
        try:
            async with self.pool.borrow() as browser:
                self.stats.browser_checks += 1
                target_url = (
                    self.build_get_url(point, payload)
                    if point.method.upper() == "GET"
                    else (point.page_url or point.url)
                )

                # Navigation (waiting for page load)
                nav_err = ""
                try:
                    if point.method.upper() == "GET":
                        nav_err = await browser.navigate(target_url)
                    else:
                        await browser.navigate(point.page_url or point.url)
                        submitted = await browser.submit_form(
                            point.form_index if point.form_index is not None else 0,
                            point.param,
                            payload,
                        )
                        self.console.debug(f"Form submit result: {submitted}")
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    return ValidationResult(
                        status=UNVERIFIED,
                        classification=NEEDS_MANUAL_TEST,
                        reason=f"navigation error: {exc}",
                    )

                if nav_err and ("crash" in nav_err.lower() or "closed" in nav_err.lower() or "net::" in nav_err.lower()):
                    return ValidationResult(
                        status=UNVERIFIED,
                        classification=NEEDS_MANUAL_TEST,
                        reason=f"navigation error: {nav_err}",
                    )

                # Wait for 'load' plus an extra ~3s to catch deferred/DOM-based sinks
                deadline = time.monotonic() + 3.0
                hit: Optional[Dict[str, str]] = None
                browser_data: Dict[str, Any] = {}
                matching_dialog: Optional[str] = None
                foreign_dialogs: List[str] = []

                while True:
                    browser_data = await browser.collect()
                    raw_dialogs = [
                        str(d) for d in (browser_data.get("dialogs", []) + browser_data.get("alerts", []))
                        if d is not None
                    ]
                    for d in raw_dialogs:
                        if token in d:
                            matching_dialog = d
                            break
                        elif d not in foreign_dialogs:
                            foreign_dialogs.append(d)

                    hit = match_token(browser_data, token)
                    if (hit and hit.get("executed") == "yes") or matching_dialog:
                        break
                    if time.monotonic() >= deadline:
                        break
                    await asyncio.sleep(0.25)

                live_dom = str(browser_data.get("html") or "")
                in_response = bool(response_text and token in response_text)
                in_dom = bool(live_dom and token in live_dom)
                reflected = in_response or in_dom

                # Gate (a): REFLECTION check
                if not reflected:
                    return ValidationResult(
                        status=REJECTED,
                        classification=FALSE_POSITIVE,
                        reason="marker string not present in response body or live DOM",
                        in_dom=in_dom,
                        in_response=in_response,
                    )

                # Gate (b): EXECUTION check
                # Reject if foreign dialog observed and none contained our marker
                if foreign_dialogs and not matching_dialog and not (hit and hit.get("executed") == "yes"):
                    return ValidationResult(
                        status=REJECTED,
                        classification=FALSE_POSITIVE,
                        reason="observed dialog text does NOT contain our marker (coincidental page dialog)",
                        dialog_text=foreign_dialogs[0],
                        in_dom=in_dom,
                        in_response=in_response,
                    )

                execution_observed = bool(matching_dialog) or bool(hit and hit.get("executed") == "yes")
                if not execution_observed:
                    return ValidationResult(
                        status=REJECTED,
                        classification=FALSE_POSITIVE,
                        reason="execution was not observed in browser within 3s",
                        in_dom=in_dom,
                        in_response=in_response,
                    )

                # Both gates satisfied: CONFIRMED_EXECUTION
                target_path = self.screenshot_dir / f"{token}.png"
                screenshot = await browser.screenshot(str(target_path))
                hit_dict: Dict[str, str] = hit or {}
                sink: str = hit_dict.get("sink", "")
                dom_path: str = hit_dict.get("dom_path", "")
                raw_evidence: str = hit_dict.get("evidence", "") if hit else (f"dialog: {matching_dialog}" if matching_dialog else "")
                if sink:
                    sink_desc = f"sink={sink}" + (f" at {dom_path}" if dom_path else "")
                    evidence = f"{sink_desc}; {raw_evidence}" if raw_evidence else sink_desc
                else:
                    evidence = raw_evidence
                return ValidationResult(
                    status=CONFIRMED_EXECUTION,
                    classification=None,
                    reason="execution and reflection verified in browser",
                    evidence=evidence,
                    dialog_text=matching_dialog,
                    in_dom=in_dom,
                    in_response=in_response,
                    screenshot=screenshot,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return ValidationResult(
                status=UNVERIFIED,
                classification=NEEDS_MANUAL_TEST,
                reason=f"browser validation error: {exc}",
            )

    async def confirm_in_browser(
        self,
        point: InjectionPoint,
        payload: str,
        token: str,
        info: ReflectionInfo,
        content_type: str = "",
        response: Optional[HttpResponse] = None,
        point_context: str = "",
    ) -> Optional[Finding]:
        # Reserve shared browser wall-clock capacity before launching.  The
        # reservation is settled with the measured elapsed time in ``finally``,
        # so concurrent jobs cannot jointly overshoot the configured cap.
        lease = None
        if self.budget is not None:
            requested = float(getattr(self.args, "timeout", 20.0) or 20.0)
            try:
                lease = await self.budget.acquire_browser_lease(requested)
            except Exception:
                lease = None
            if lease is None:
                self.console.warn(
                    "Browser verification budget exhausted; skipping browser confirmation",
                    important=False,
                )
                return None

        start = time.monotonic()
        try:
            timeout: Optional[float] = None
            limits = getattr(self.budget, "limits", None) if self.budget is not None else None
            if lease is not None and limits is not None and getattr(limits, "max_browser_seconds", 0.0):
                timeout = max(0.001, lease.seconds)
            remaining_wall = self.budget.remaining_wall_seconds() if self.budget is not None else None
            if remaining_wall is not None:
                timeout = remaining_wall if timeout is None else min(timeout, remaining_wall)
            coro = self._confirm_in_browser_impl(
                point, payload, token, info, content_type, response, point_context
            )
            if timeout is not None:
                return await asyncio.wait_for(coro, timeout=timeout)
            return await coro
        except asyncio.TimeoutError:
            self.console.warn(
                "Browser verification timed out; releasing its lease", important=False
            )
            return None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Launch failure, crash or interrupted cleanup must not escape the
            # accounting path; the lease is still released in ``finally``.
            self.console.debug(f"Browser verification failed: {exc}")
            return None
        finally:
            if self.budget is not None and lease is not None:
                elapsed = max(0.0, time.monotonic() - start)
                try:
                    await self.budget.settle_browser_lease(lease, elapsed)
                except Exception as exc:
                    # A failed settle leaks the reservation: record it so the
                    # accounting gap is visible instead of silently absorbed.
                    self._detector_failed("browser_lease_settle", exc, stage="finally")

    async def _confirm_in_browser_impl(
        self,
        point: InjectionPoint,
        payload: str,
        token: str,
        info: ReflectionInfo,
        content_type: str = "",
        response: Optional[HttpResponse] = None,
        point_context: str = "",
    ) -> Optional[Finding]:
        """Confirm execution in a browser.

        ``point_context`` is the injection point's reflection context.  The
        finding reports it instead of the payload's own context: a ``<script>``
        payload reflected into an HTML body makes the *payload* look like a
        ``script`` context even though the injection point is ``html``, and
        triage depends on the latter.
        """
        if not browser_prequalified(info, content_type):
            return None
        res_text = response.text if response else ""
        val = await self.validate_execution(point, payload, token, response_text=res_text, content_type=content_type)
        if val.status != CONFIRMED_EXECUTION:
            self._record_validation_rejection(val)
            return None

        # A POST payload that is re-rendered and executes on a fresh GET is
        # stored XSS, even if the earlier stored-candidate pass was skipped or
        # failed for a different payload.  Only confirmed POST execution pays
        # for the extra request.
        stored_page = ""
        if (
            point.method.upper() == "POST"
            and getattr(self.args, "stored", False)
            and point.key() not in self._stored_checked
        ):
            candidate = point.page_url or point.url
            if candidate and token not in candidate and payload not in candidate:
                try:
                    fresh = await self.http.get(candidate, cache=False)
                    if (
                        not fresh.error
                        and fresh.text
                        and not (fresh.status and fresh.status >= 400)
                        and (token in fresh.text or payload in fresh.text)
                    ):
                        fresh_info = analyze_reflection(
                            fresh.text, token, payload, fresh.header("content-type", "")
                        )
                        if fresh_info.reflected and fresh_info.executable:
                            stored_page = candidate
                            self._stored_checked.add(point.key())
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.console.debug(
                        f"Post-confirmation stored check failed: {exc}"
                    )

        poc_url, poc_command = self.poc_for_point(point, payload)
        evidence = val.evidence or f"dialog({val.dialog_text or token})"
        if stored_page:
            evidence = (
                f"payload persisted and re-rendered on {stored_page}; {evidence}"
            )
            detail = "Persistence and execution confirmed in headless browser"
            rationale = (
                "Persistence verified on a fresh GET and JavaScript execution "
                "confirmed in the browser with a unique marker."
            )
        else:
            detail = "JavaScript execution confirmed in browser"
            rationale = (
                "Execution confirmed in headless browser: dialog/sink hit "
                "observed with unique marker."
            )
        return Finding(
            kind="Stored XSS (confirmed)" if stored_page else "Reflected XSS",
            url=(
                stored_page
                if stored_page
                else (
                    self.build_get_url(point, payload)
                    if point.method.upper() == "GET"
                    else point.url
                )
            ),
            parameter=point.param,
            method=point.method.upper(),
            payload=payload,
            evidence=evidence,
            confidence="confirmed",
            confidence_rationale=rationale,
            context=point_context or info.context,
            detail=detail,
            screenshot=val.screenshot,
            poc_url=poc_url,
            poc_command=poc_command,
            poc_html=build_form_html_poc(point, payload),
            char_matrix=dict(point.extra.get("char_matrix") or {}),
            source="stored" if stored_page else point.source,
            param_source=getattr(point, "param_source", "discovered"),
            **self.evidence_from_response(response, token, point.param),
        )
