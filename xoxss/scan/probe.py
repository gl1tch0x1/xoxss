"""Payload-point execution: reflection probing and per-point test flow.

Extracted from ``xoxss/scanner.py``; ``XSSScanner`` inherits these methods
through :class:`ProbeMixin`, so the public surface is unchanged.
"""

from __future__ import annotations

import asyncio
from typing import Any, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

from xoxss.analysis.dangling import build_dangling_payloads, detect_dangling
from xoxss.analysis.mutation_probe import (
    MutationObservation,
    apply_observed_normalization,
    build_probes,
    observe,
    reverse_normalization,
)
from xoxss.analysis.payload_grammar import assemble_variants
from xoxss.core.evidence import canonical_finding_url
from xoxss.core.finding import Finding, reflection_confidence
from xoxss.core.http import HttpResponse
from xoxss.detection.matrix import (
    analyze_character_matrix,
    build_matrix_probe,
    format_matrix_summary,
)
from xoxss.scan.injection import InjectionPoint
from xoxss.scan.reflection import ReflectionInfo, analyze_reflection
from xoxss.scan.test_plan import build_test_plan
from xoxss.utils.console import mark_ai_payload, unique_token
from xoxss.utils.helpers import truncate

try:  # presence probe mirroring scanner.HAS_ADVANCED semantics
    from xoxss.detection.payload import PAYLOAD_CATALOG as _PAYLOAD_CATALOG  # noqa: F401

    HAS_ADVANCED = True
except Exception:  # pragma: no cover - partial install degradation
    HAS_ADVANCED = False

#: Reflection contexts in which a delimiting prefix can open a real tag.
_DANGLING_CONTEXTS: frozenset = frozenset(
    {
        "html",
        "attr_double",
        "attr_single",
        "attr_unquoted",
        "script",
        "style",
        "textarea",
        "comment",
    }
)


_MXSS_SHAPE_MARKERS = (
    "<math",
    "<mglyph",
    "selectedcontent",
    "<template for=",
    "<template patchsrc",
    "annotation-xml",
    "foreignobject",
    "</noscript><img",
    "</textarea><img",
    "constructor.constructor",
)


def _is_mxss_shape(template: str) -> bool:
    lowered = template.lower()
    if any(marker in lowered for marker in _MXSS_SHAPE_MARKERS):
        return True
    # Depth-flattening shape: hundreds of nested <svg> opens.
    return lowered.count("<svg>") >= 20


def prioritize_mxss_payloads(templates: Sequence[str], sanitizers: Sequence[str]) -> List[str]:
    """Stable-partition mXSS shapes first when the target uses a known
    sanitizer (from the DOM-surface fingerprint): against a sanitizing
    renderer those shapes are the ones that can mutate into execution,
    so they deserve the front of the payload budget."""
    items = list(templates)
    if not sanitizers:
        return items
    mxss = [t for t in items if _is_mxss_shape(t)]
    rest = [t for t in items if not _is_mxss_shape(t)]
    return [*mxss, *rest]


class ProbeMixin:
    """Reflection probing and per-point execution for XSSScanner."""

    # Attributes/methods supplied by XSSScanner (see CrawlerMixin pattern).
    _admit_point: Any
    _ai_only: Any
    _browser_state: Any
    _candidate_id_for_point: Any
    _clobber_templates_for_point: Any
    _confirmed_contexts: Any
    _defer_point: Any
    _detector_failed: Any
    _get_baseline_snapshot: Any
    _last_decision: Any
    _mark_point_investigated: Any
    _marker: Any
    _mutation_observations: Any
    _mutation_probed: Any
    _mxss_analysis: Any
    _mxss_for_point: Any
    _record_diff_observation: Any
    _stop: Any
    _stored_attempts: Any
    _stored_checked: Any
    _test_stored_candidate: Any
    add_finding: Any
    ai: Any
    args: Any
    confirm_in_browser: Any
    console: Any
    evidence_from_response: Any
    inject_blind: Any
    mutation_findings: Any
    payloads: Any
    planner_enabled: Any
    poc_for_point: Any
    pool: Any
    send_point: Any
    state: Any
    stats: Any
    test_plans: Any
    transform_payload: Any
    waf: Any

    def _prioritize_sanitizer_payloads(self, templates: List[str]) -> List[str]:
        sanitizers = self.state.extra.get("dom_surface_sanitizers") or []
        if not sanitizers:
            return templates
        return prioritize_mxss_payloads(templates, [str(s) for s in sanitizers])

    async def _probe_reflection(
        self,
        point: InjectionPoint,
        token: str,
        location: str,
    ) -> Optional[Tuple[ReflectionInfo, str, HttpResponse]]:
        """Send the initial probe and classify the reflection.

        Returns ``(info, payload, response)``, or ``None`` when no analyzable
        response was received.  With ``--per-char-probe`` the context detected
        by the character probe refines the reflection context.
        """
        self._last_decision = None
        if HAS_ADVANCED and getattr(self.args, "per_char_probe", False):
            from xoxss.analysis.per_char import PerCharProbe, ProbeContext

            probe_engine = PerCharProbe()
            probe = probe_engine.generate_probe_string(token)
            response = await self.send_point(point, probe)
            if response is None or response.error or not response.text:
                reason = (
                    response.error
                    if response is not None and response.error
                    else "empty response body"
                )
                self.console.debug(
                    f"Rejected candidate (no analyzable response: {reason}): {location}"
                )
                return None

            probe_analysis = probe_engine.analyze_probe(response.text, token)
            info = analyze_reflection(
                response.text, token, probe, response.header("content-type", "")
            )
            if probe_analysis.detected_context != ProbeContext.UNKNOWN:
                info.context = probe_analysis.detected_context.value
        else:
            probe = self.payloads.probe(token)
            response = await self.send_point(point, probe)
            if response is None or response.error or not response.text:
                reason = (
                    response.error
                    if response is not None and response.error
                    else "empty response body"
                )
                self.console.debug(
                    f"Rejected candidate (no analyzable response: {reason}): {location}"
                )
                return None

            info = analyze_reflection(
                response.text, token, probe, response.header("content-type", "")
            )
        try:
            baseline_snap, baseline_id, baseline_source, baseline_valid = await self._get_baseline_snapshot(point)
            self._record_diff_observation(
                point=point,
                marker=token,
                baseline_response=baseline_snap or response,
                probe_response=response,
                reflected=bool(getattr(info, "reflected", False)),
                encoded=bool(getattr(info, "encoded_specials", None)),
                transformed=False,
                context_hint=str(getattr(info, "context", "") or ""),
                probe_type="canary",
                baseline_id=baseline_id,
                baseline_source=baseline_source,
                baseline_valid=baseline_valid,
            )
            # Planner-controlled execution: the planner decides whether to
            # continue into the targeted/browser investigation or defer/skip.
            decision = getattr(self, "_last_decision", None)
            if self.planner_enabled and decision is not None:
                action = str(getattr(decision, "action", "") or "")
                if action == "skip_budget":
                    self._defer_point(
                        point, "budget_exhausted", context=getattr(info, "context", ""), stage="canary"
                    )
                    self.console.debug(
                        f"Planner skipped candidate (budget): {truncate(location, 120)}"
                    )
                    return None
                if action == "defer" and not getattr(info, "reflected", False):
                    self._defer_point(
                        point, "low_signal", context=getattr(info, "context", ""), stage="canary"
                    )
                    self.console.debug(
                        f"Planner deferred low-signal candidate: {truncate(location, 120)}"
                    )
                    return None
        except Exception as exc:
            # Baseline/observation/planner failure must not kill the probe,
            # but it must be visible: falling through continues the
            # investigation, so record it instead of swallowing it.
            self._detector_failed("reflection_planner", exc, stage="canary decision", url=location)
        return info, probe, response

    async def _try_polyglots(
        self,
        point: InjectionPoint,
        token: str,
        info: ReflectionInfo,
        dedup_key: Tuple[str, str, str],
    ) -> bool:
        """Run polyglot candidates when enabled.

        Returns ``True`` only when the point was handled: a finding was added or
        the scan stopped.  When polyglots are generated but none confirms, the
        caller must continue with the standard corpus instead of treating the
        point as tested.
        """
        if not (HAS_ADVANCED and getattr(self.args, "polyglot", False)):
            return False
        if self._ai_only:
            return False
        from xoxss.analysis.polyglot import (
            PolyglotContext,
            PolyglotGenerator as PolyglotPayloadGenerator,
        )

        polyglot_gen = PolyglotPayloadGenerator()
        target_context = next(
            (context for context in PolyglotContext if context.value == info.context),
            PolyglotContext.HTML,
        )
        polyglots = polyglot_gen.generate_polyglots(
            token, [target_context], self.args.max_payloads
        )
        for polyglot in polyglots:
            if self._stop.is_set():
                return True
            payload = self.transform_payload(polyglot.payload)
            result = await self.send_point(point, payload)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            polyglot_info = analyze_reflection(
                result.text, token, payload, result.header("content-type", "")
            )
            if self.pool is not None and self.pool.engines and self.args.confirm != "http":
                finding = await self.confirm_in_browser(
                    point,
                    payload,
                    token,
                    polyglot_info,
                    result.header("content-type", ""),
                    response=result,
                    point_context=info.context,
                )
                if finding:
                    if dedup_key not in self._confirmed_contexts:
                        self._confirmed_contexts.add(dedup_key)
                        self.add_finding(finding)
                    return True
        # No polyglot confirmed: fall through to the standard loop so the
        # injection point is never left untested.
        return False

    async def _probe_dangling(
        self,
        point: InjectionPoint,
        info: ReflectionInfo,
        response: Optional[HttpResponse],
        location: str,
    ) -> bool:
        """Try to capture server-generated markup in an injected tag attribute.

        Dangling markup is the fallback when markup survives but a complete
        executable tag does not (for example, ``<`` and quotes pass through
        while ``>`` is stripped).  The probe attribute points at a fragment on
        the current page, so nothing is sent to a third party during the scan;
        the finding explains how to turn the fragment into an exfiltration URL.
        """
        if not getattr(self.args, "dangling_markup", True):
            return False
        if info.context not in _DANGLING_CONTEXTS or info.static_dead_zone:
            return False
        # Without a surviving ``<`` no new tag can be parsed, so no attribute
        # can dangle.  This also keeps the probe off JSON and URL contexts.
        if "<" not in info.raw_specials:
            return False
        content_type = response.header("content-type", "") if response else ""
        mime = (content_type or "").split(";", 1)[0].strip().lower()
        if mime not in {"", "text/html", "application/xhtml+xml", "image/svg+xml"}:
            return False

        token = unique_token("d", 10)
        for payload, tag, attribute in build_dangling_payloads(info.context, token):
            if self._stop.is_set():
                return False
            result = await self.send_point(point, payload)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            capture = detect_dangling(result.text, payload, token)
            if not capture.detected:
                self.console.debug(
                    f"Dangling markup probe rejected ({capture.reason}): {location}"
                )
                continue

            self.stats.dangling_hits += 1
            poc_url, poc_command = self.poc_for_point(point, payload)
            self.console.warn(
                f"Dangling markup injection: {location} "
                f"({capture.captured_length} chars captured into {tag}[{attribute}])"
            )
            self.add_finding(
                Finding(
                    kind="Dangling Markup Injection",
                    url=point.url,
                    parameter=point.param,
                    method=point.method.upper(),
                    payload=payload,
                    evidence=(
                        f"{capture.tag}[{capture.attribute}] captured "
                        f"{capture.captured_length} character(s) of following markup: "
                        f"{capture.captured_preview}"
                    ),
                    # HTTP attribute-capture evidence only (no browser run):
                    # real but unexecuted, so medium, not high.
                    confidence="medium",
                    confidence_rationale=(
                        "The injected tag is parsed as a real element and its attribute "
                        "swallowed server-generated markup. A browser loads this element, "
                        "so replacing the same-page fragment with an attacker URL "
                        "exfiltrates the captured content. Execution was not confirmed "
                        "in a browser."
                    ),
                    context=info.context,
                    detail="dangling markup (attribute capture)",
                    poc_url=poc_url,
                    poc_command=poc_command,
                    source=point.source,
                    param_source=getattr(point, "param_source", "discovered"),
                    **self.evidence_from_response(result, token, point.param),
                )
            )
            return True
        return False

    async def _auto_evasion_pass(
        self,
        point: InjectionPoint,
        info: ReflectionInfo,
        best: Optional[
            Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]
        ],
        location: str,
    ) -> Tuple[
        Optional[Finding],
        Optional[Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]],
    ]:
        """Mutate the strongest reflected payload and retry it (``--auto``/``--god``).

        The corpus proves the point reflects; the mutation engine then tries
        the encodings, wrappers and breakouts a fixed list cannot enumerate.
        Every variant still has to reflect with surviving delimiters and, when
        a browser is available, execute before it becomes a finding.

        Returns ``(confirmed_finding, improved_candidate)``.  The caller keeps
        the improved candidate for the HTTP-only evidence path.
        """
        try:
            from xoxss.auto.mutations import MutationEngine
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - optional dependency
            self._detector_failed("auto_evasion", exc, stage="init")
            return None, None

        limit = max(
            1, min(int(getattr(self.args, "auto_evasion_limit", 48) or 48), 64)
        )
        if best is not None:
            seed, old_token = best[0], best[1]
        else:
            templates = self.payloads.payloads_for(info.context, 1)
            if not templates:
                return None, None
            old_token = unique_token()
            seed = self.transform_payload(
                self.payloads.render(templates[0], old_token, info.context)
            )

        engine = MutationEngine()
        waf_names = list(getattr(self.waf, "names", []) or [])
        best_mutation: Optional[
            Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]
        ] = None
        executable_seen = 0
        for mutation in engine.mutate(
            seed, context=info.context, limit=limit, waf=waf_names
        ):
            if self._stop.is_set():
                break
            new_token = unique_token()
            payload = (
                mutation.payload.replace(old_token, new_token)
                if old_token
                else mutation.payload
            )
            if old_token and new_token not in payload:
                continue
            result = await self.send_point(point, payload)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            content_type = result.header("content-type", "")
            mutation_info = analyze_reflection(
                result.text, new_token, payload, content_type
            )
            if not mutation_info.reflected or not mutation_info.executable:
                continue
            candidate = (payload, new_token, mutation_info, content_type, result)
            if best_mutation is None:
                best_mutation = candidate
            executable_seen += 1
            if self.pool is not None and self.pool.engines and self.args.confirm != "http":
                finding = await self.confirm_in_browser(
                    point, payload, new_token, mutation_info, content_type,
                    response=result,
                    point_context=info.context,
                )
                if finding:
                    self.console.info(
                        f"auto evasion confirmed ({mutation.name}): {location}",
                        important=False,
                    )
                    return finding, candidate
            if executable_seen >= 2:
                break
        return None, best_mutation

    async def test_point(self, point: InjectionPoint) -> None:
        self.stats.points += 1

        # Out-of-band injection does not need a reflection: the payload may be
        # stored and executed later by an admin/back-office view.
        await self.inject_blind(point)

        try:
            await self._test_point_core(point)
        finally:
            self._mark_point_investigated(point)

    async def _test_point_core(self, point: InjectionPoint) -> None:  # noqa: C901
        location = f"{point.method} {point.param} @ {truncate(point.url, 110)}"

        token = unique_token()
        probed = await self._probe_reflection(point, token, location)
        if probed is None:
            return
        info, probe, response = probed
        if not info.reflected:
            # Gate (a): Reflection check failed on initial probe - drop silently
            self.console.debug(f"Rejected candidate (marker not reflected): {location}")
            self.stats.rejected_candidates += 1
            self.stats.rejections["marker not reflected in response body or live DOM"] = (
                self.stats.rejections.get("marker not reflected in response body or live DOM", 0) + 1
            )
            return

        # Deduplication Gate: Deduplicate by (endpoint, injection point, context)
        # so the same context is reported once.
        canonical_ep = canonical_finding_url(point.url, point.source)
        dedup_key = (canonical_ep, point.param, info.context)
        if dedup_key in self._confirmed_contexts:
            self.console.debug(
                f"Context {info.context} already confirmed on {canonical_ep} ({point.param}); skipping"
            )
            return

        # Context-aware, minimal test plan.  The plan is recorded so the
        # operator can see why each stage ran (or did not).
        response_content_type = response.header("content-type", "") if response else ""
        plan = build_test_plan(
            info.context,
            reflected=bool(info.reflected),
            executable=bool(getattr(info, "executable", False)),
            content_type=response_content_type,
            is_post=point.method.upper() == "POST",
            stored=bool(getattr(self.args, "stored", False)),
        )
        self.test_plans.append(
            {"candidate_id": self._candidate_id_for_point(point), **plan.to_dict()}
        )
        self.state.extra["test_plans"] = self.test_plans[-500:]
        self.console.event(
            "candidate.test_plan",
            candidate_id=self._candidate_id_for_point(point),
            endpoint=point.url,
            parameter=point.param,
            context=plan.context,
            stages=plan.stages,
            reason=plan.reason,
        )

        # The planner/scheduler is authoritative over whether this candidate
        # receives an investigation at all (per-endpoint/parameter caps and
        # budget).  Rejection is a deferral, never a silent drop.
        if self.planner_enabled:
            admitted, why = self._admit_point(point)
            if not admitted:
                self._defer_point(
                    point, why or "scheduler_rejected", context=info.context, stage="payload"
                )
                self.console.debug(
                    f"Planner deferred candidate ({why}): {location}"
                )
                return

        # Strongest executable reflection that no browser confirmed.  Tracked
        # so HTTP-only evidence can still be reported instead of being thrown
        # away when execution verification is unavailable.
        best_unconfirmed: Optional[
            Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]
        ] = None

        # Optional special-character matrix: one extra probe maps which
        # delimiters survive at this point.  The plan decides whether the
        # context makes that mapping useful.
        if getattr(self.args, "char_matrix", False) and plan.allows("char_matrix"):
            matrix_token = unique_token("m", 8)
            matrix_probe = build_matrix_probe(matrix_token)
            matrix_response = await self.send_point(point, matrix_probe)
            if (
                matrix_response is not None
                and not matrix_response.error
                and matrix_response.text
            ):
                self.stats.payloads += 1
                matrix = analyze_character_matrix(matrix_response.text, matrix_token)
                point.extra["char_matrix"] = matrix
                groups = format_matrix_summary(matrix)
                summary = "; ".join(
                    f"{status}={''.join(chars)}"
                    for status, chars in groups.items()
                    if chars
                )
                self.console.debug(f"Character matrix {location}: {summary}")

        if getattr(self.args, "mutation_probes", False):
            await self._probe_mutations(point)

        self.console.debug(f"Reflected ({info.detail}): {location}")

        # Use polyglot payloads if enabled (skipped in AI-only mode and for
        # contexts where a polyglot cannot change the outcome).
        if plan.allows("polyglot") and await self._try_polyglots(point, token, info, dedup_key):
            return

        # Standard payload testing
        templates = (
            []
            if self._ai_only or not plan.allows("targeted_payloads")
            else self._prioritize_sanitizer_payloads(
                self.payloads.payloads_for(info.context, self.args.max_payloads)
            )
        )
        if getattr(self.args, "adaptive_payloads", False):
            probe_templates = list(templates)
            base_key = self._mutation_key(point.url)
            observations = self._mutation_observations.get(base_key, [])
            if observations:
                probe_templates.extend(
                    apply_observed_normalization(template, observations)
                    for template in templates
                )
            variants = assemble_variants(
                probe_templates,
                info.raw_specials,
                limit=max(1, self.args.max_payloads * 2),
            )
            templates = list(dict.fromkeys([*templates, *variants]))

        # mXSS delivery: pages flagged by --mxss analysis get their mutation
        # payloads appended, but only for HTML-body reflections — the payloads
        # are full elements that must survive parsing to mutate.  ``{t}`` is
        # the marker placeholder render() substitutes per attempt.
        if HAS_ADVANCED and self._mxss_analysis and info.context == "html":
            mxss_analysis = self._mxss_for_point(point)
            if mxss_analysis is not None:
                try:
                    from xoxss.analysis.mxss import MXSSDetector

                    mxss_templates = MXSSDetector().generate_test_payloads(
                        mxss_analysis, "{t}"
                    )
                    templates = list(dict.fromkeys([*templates, *mxss_templates]))
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._detector_failed("mxss", exc, stage="payload generation")

        # DOM-clobbering chain: when the page already exposes clobberable
        # window properties, reflected HTML can inject an element that
        # overrides them — deliver one payload per property (capped).
        if info.context == "html":
            clobber_templates = self._clobber_templates_for_point(point)
            if clobber_templates:
                templates = list(dict.fromkeys([*templates, *clobber_templates]))
        for template_index, template in enumerate(templates):
            if self._stop.is_set():
                return
            point_key = point.key() if callable(getattr(point, "key", None)) else getattr(point, "url", "")
            payload_token = self._marker("p", point_key, getattr(point, "param", ""), template_index)
            payload = self.transform_payload(
                self.payloads.render(template, payload_token, info.context)
            )
            result = await self.send_point(point, payload)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            payload_info = analyze_reflection(
                result.text, payload_token, payload, result.header("content-type", "")
            )
            normalized_payload = reverse_normalization(
                payload, self._mutation_observations.get(self._mutation_key(point.url), [])
            )
            normalization_confirmed = normalized_payload != payload and normalized_payload in result.text
            if normalization_confirmed:
                payload_info = analyze_reflection(
                    result.text, payload_token, normalized_payload,
                    result.header("content-type", ""),
                )
            if not payload_info.reflected:
                continue
            if payload_info.executable and best_unconfirmed is None:
                best_unconfirmed = (
                    payload,
                    payload_token,
                    payload_info,
                    result.header("content-type", ""),
                    result,
                )

            if (
                point.method.upper() == "POST"
                and self.args.stored
                and plan.allows("stored")
                and point.key() not in self._stored_checked
                and self._stored_attempts.get(point.key(), 0) < 3
            ):
                if await self._test_stored_candidate(
                    point,
                    payload,
                    payload_token,
                    result,
                    payload_info,
                    point_context=info.context,
                ):
                    return

            content_type = result.header("content-type", "")
            if not payload_info.executable and not self.args.report_reflections:
                reason = payload_info.inert_reason or (
                    f"context={payload_info.context} has no surviving breakout delimiter"
                )
                self.console.debug(
                    f"Rejected candidate ({reason}): {location}; "
                    f"raw={''.join(payload_info.raw_specials) or 'none'} "
                    f"encoded={''.join(payload_info.encoded_specials) or 'none'}"
                )
                continue

            if (
                self.pool is not None
                and self.pool.engines
                and self.args.confirm != "http"
                and plan.browser_justified
            ):
                finding = await self.confirm_in_browser(
                    point, payload, payload_token, payload_info,
                    content_type,
                    response=result,
                    point_context=info.context,
                )
                if finding:
                    if dedup_key not in self._confirmed_contexts:
                        self._confirmed_contexts.add(dedup_key)
                        self.add_finding(finding)
                    return
                self.console.debug(
                    f"Browser attempted but did not confirm execution: {location}"
                )
            # Unconfirmed candidate: do not mark confirmed, continue trying remaining templates
            continue

        # -- auto evasion --------------------------------------------------------
        # ``--auto`` (and the ``--god`` aggressive preset) keep going after the
        # fixed corpus: mutate the strongest reflected payload with the
        # deterministic evasion engine and retry.  The pass is bounded
        # (auto_evasion_limit) and every variant still needs executable
        # reflection (and browser execution when available) to count.
        if (
            getattr(self.args, "auto", False) or getattr(self.args, "god", False)
        ) and not self._stop.is_set():
            evasion_finding, evasion_best = await self._auto_evasion_pass(
                point, info, best_unconfirmed, location
            )
            if evasion_best is not None:
                best_unconfirmed = evasion_best
            if evasion_finding is not None:
                if dedup_key not in self._confirmed_contexts:
                    self._confirmed_contexts.add(dedup_key)
                    self.add_finding(evasion_finding)
                return

        # -- HTTP-only evidence --------------------------------------------------
        # Report the strongest executable reflection that the browser did not
        # confirm.  `high` evidence (browser requested but unavailable, or HTTP
        # verification explicitly selected) is reported by default; inert
        # reflections and browser-attempted-but-unconfirmed candidates stay
        # opt-in via --report-reflections.  This runs *before* the AI fallback's
        # early returns so an unavailable AI service can never hide it.
        lead_candidate = best_unconfirmed
        if (
            lead_candidate is None
            and getattr(self.args, "report_reflections", False)
            and info.reflected
        ):
            # The probe proves delimiter survival but is not itself an exploit;
            # surface it only as an explicitly requested lead.
            lead_candidate = (
                probe,
                token,
                info,
                response.header("content-type", "") if response else "",
                response,
            )
        # Deterministic evidence is emitted before any optional fallback, so an
        # unavailable AI service can never hide it.
        strong = self._report_reflection_lead(
            point, lead_candidate, point_context=info.context
        )

        # -- dangling markup fallback -------------------------------------------
        # Dangling markup is a *fallback*, never a pre-emptive pass.  It is the
        # only class that can succeed when ``<`` survives but ``>`` (or the
        # event handler/``javascript:`` needed for execution) is filtered -- yet
        # on the far more common page where a complete tag is possible it used
        # to run first and return, suppressing the payload corpus and reporting
        # attribute capture instead of the actual, executable XSS.
        if not strong and not self._stop.is_set() and plan.allows("dangling"):
            if await self._probe_dangling(point, info, response, location):
                self._confirmed_contexts.add(dedup_key)
                return

        # -- AI fallback ---------------------------------------------------------
        # Reached only when the deterministic corpus produced no finding.  AI
        # output is a candidate: it must still reflect with surviving delimiters
        # and, when a browser is available, execute in the instrumented sink.
        if strong or self.ai is None or not self.ai.available():
            return
        ai_payloads = await self.ai.generate_payloads(
            endpoint=point.url,
            param_name=point.param,
            location=point.method.upper(),
            context=info.context,
            char_matrix=point.extra.get("char_matrix") or {},
            snippet=info.snippet,
            reflected_token=token,
            limit=max(1, min(8, int(getattr(self.args, "max_payloads", 20) or 20))),
        )
        if not ai_payloads:
            return
        self.console.info(
            f"AI fallback produced {len(ai_payloads)} candidate(s) for {location}",
            important=False,
        )
        for candidate in ai_payloads:
            if self._stop.is_set():
                return
            ai_token = unique_token("a", 9)
            marked = mark_ai_payload(candidate, ai_token)
            result = await self.send_point(point, marked)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            ai_info = analyze_reflection(
                result.text, ai_token, marked, result.header("content-type", "")
            )
            if not ai_info.reflected or not ai_info.executable:
                self.console.debug(
                    f"Rejected AI candidate "
                    f"({ai_info.inert_reason or ai_info.context}): {location}"
                )
                continue
            content_type = result.header("content-type", "")
            if (
                self.pool is not None
                and self.pool.engines
                and self.args.confirm != "http"
                and plan.browser_justified
            ):
                finding = await self.confirm_in_browser(
                    point, marked, ai_token, ai_info, content_type, response=result,
                    point_context=info.context,
                )
                if finding:
                    if dedup_key not in self._confirmed_contexts:
                        self._confirmed_contexts.add(dedup_key)
                        finding.kind = "Reflected XSS (AI-assisted)"
                        finding.detail = (
                            "AI candidate; "
                            + (finding.detail or "execution confirmed in browser")
                        )
                        self.add_finding(finding)
                    return
                self.console.debug(
                    f"AI candidate did not confirm in browser: {location}"
                )
                continue

        # Nothing executed: the HTTP-only lead was already emitted above.

    def _report_reflection_lead(
        self,
        point: InjectionPoint,
        candidate: Optional[
            Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]
        ],
        point_context: str = "",
    ) -> bool:
        """Report an unconfirmed reflection only when its evidence justifies it.

        ``high`` confidence (executable delimiters, browser verification not
        available/requested) is reported by default because it is the strongest
        evidence obtainable without execution.  Everything weaker - inert
        reflections, and candidates a browser actively failed to execute - is a
        lead and requires the explicit ``--report-reflections`` opt-in.

        Returns ``True`` only when a ``high`` finding was recorded: that is the
        caller's signal that no weaker class (dangling markup) can say more.
        ``point_context`` is the *injection point's* reflection context; the
        payload's own context describes the payload, not where it landed.
        """
        if candidate is None:
            return False
        payload, token, info, content_type, response = candidate
        requested, available = self._browser_state()
        confidence, rationale, detail = reflection_confidence(
            info, requested=requested, available=available, content_type=content_type
        )
        opt_in = bool(getattr(self.args, "report_reflections", False))
        if confidence != "high" and not opt_in:
            self.console.debug(
                f"Suppressed unconfirmed reflection ({confidence}) on "
                f"{truncate(point.url, 100)}; pass --report-reflections to include leads"
            )
            return False
        if not info.executable and not opt_in:
            return False
        kind = (
            "Reflected XSS (HTTP evidence)"
            if confidence == "high"
            else "Reflected XSS (unconfirmed reflection)"
        )
        poc_url, poc_command = self.poc_for_point(point, payload)
        self.add_finding(
            Finding(
                kind=kind,
                url=point.url,
                parameter=point.param,
                method=point.method.upper(),
                payload=payload,
                evidence=(
                    "marker reflected with surviving delimiters "
                    f"({info.detail})"
                ),
                confidence=confidence,
                confidence_rationale=rationale,
                context=point_context or info.context,
                detail=detail,
                poc_url=poc_url,
                poc_command=poc_command,
                source=point.source,
                param_source=getattr(point, "param_source", "discovered"),
                **self.evidence_from_response(response, token, point.param),
            )
        )
        # Duplicate suppression does not weaken the evidence: a point already
        # reported at this confidence is still strong for the caller.
        return confidence == "high"

    @staticmethod
    def _mutation_key(url: str) -> str:
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))

    async def _probe_mutations(self, point: InjectionPoint) -> None:
        """Record observed transformations without labeling them XSS by themselves."""
        key = self._mutation_key(point.url)
        if key in self._mutation_probed:
            return
        self._mutation_probed.add(key)
        marker = unique_token("m", 10)
        observations: List[MutationObservation] = []
        for probe in build_probes(
            marker, int(getattr(self.args, "mutation_probe_limit", 12) or 12)
        ):
            if self._stop.is_set():
                break
            try:
                response = await self.send_point(point, probe.sent)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.console.debug(
                    f"Mutation probe {probe.name} failed for {truncate(point.url, 100)}: "
                    f"{str(exc)[:160]}"
                )
                continue
            self.stats.payloads += 1
            if response is None or response.error or not response.text:
                continue
            observation = observe(response.text, probe)
            if observation is not None:
                observations.append(observation)
                self.mutation_findings.append(
                    {
                        "url": point.url,
                        "parameter": point.param,
                        "name": observation.name,
                        "kind": observation.kind,
                        "sent": observation.sent,
                        "transformed": observation.transformed,
                        "evidence": observation.evidence,
                    }
                )
                self.console.warn(
                    f"Input transformation observed ({observation.name}) at "
                    f"{truncate(point.url, 100)}; this is a signal, not an XSS finding"
                )
        if observations:
            self._mutation_observations[key] = observations
            self.state.extra["transform_observations"] = self.mutation_findings[:1000]
