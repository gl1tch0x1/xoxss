"""Verified PoC generation and validation (mixin for XSSScanner).

PoCs are generated only for findings with execution-grade evidence
(confidence ``confirmed`` / evidence level >= 3).  Generation assigns a
type + lifecycle status and persists a record; it never marks a PoC
verified.  URL-reproducible PoCs are then independently re-executed with a
*fresh* marker token: only an observed execution flips the PoC (and its
record) to ``verified``.  A failed reproduction leaves the finding
confirmed (the original evidence stands) but marks the PoC ``failed``.
Stored / blind / authenticated findings get reproduction instructions or a
sanitized request template instead of a fabricated URL.

Revalidation (Phase 6/7 scheduler): candidates left ``pending_validation``
or ``inconclusive`` in the finding database are retried a bounded number of
times with exponential backoff; timeouts and unavailable browsers classify
as ``inconclusive``, never ``rejected``.
"""

from __future__ import annotations

import asyncio
import json
import re
from contextlib import suppress
from typing import Any, Dict, Optional, Tuple
from urllib.parse import quote

from xoxss.core.finding import CONFIDENCE_RANK, Finding
from xoxss.core.finding_db import (
    LIFECYCLE_CONFIRMED,
    LIFECYCLE_INCONCLUSIVE,
    LIFECYCLE_REJECTED,
    POC_FAILED,
    POC_GENERATED,
    POC_INCONCLUSIVE,
    POC_TYPE_INSTRUCTIONS,
    POC_TYPE_REQUEST_TEMPLATE,
    POC_TYPE_URL,
    POC_VALIDATION_PENDING,
    POC_VERIFIED,
)
from xoxss.scan.injection import InjectionPoint
from xoxss.utils.helpers import now_iso, truncate
from xoxss.utils.console import unique_token

_CHARCODE_RE = re.compile(r"String\.fromCharCode\(\s*([0-9][0-9,\s]*)\)")
_AUTH_HEADER_NAMES = {"authorization", "cookie", "proxy-authorization", "x-api-key"}


def _decode_charcode(codes: str) -> str:
    try:
        return "".join(chr(int(part)) for part in codes.replace(" ", "").split(",") if part)
    except (TypeError, ValueError):
        return ""


def freshen_payload(payload: str, old_token: str, fresh_token: str) -> str:
    """Swap the embedded marker token for a fresh one (all payload forms)."""
    if not payload or not old_token:
        return payload
    fresh_codes = ",".join(str(ord(ch)) for ch in fresh_token)

    def _sub(match: Any) -> str:
        return f"String.fromCharCode({fresh_codes})" if _decode_charcode(match.group(1)) == old_token else match.group(0)

    updated = _CHARCODE_RE.sub(_sub, payload)
    updated = re.sub(r"/\*\s*" + re.escape(old_token) + r"\s*\*/", f"/*{fresh_token}*/", updated)
    return updated.replace(old_token, fresh_token)


class PocMixin:
    """PoC generation/validation + candidate revalidation for XSSScanner."""

    # Attributes supplied by XSSScanner (see CrawlerMixin pattern).
    args: Any
    console: Any
    findings: Any
    leads: Any
    pool: Any
    finding_db: Any
    poc_for_point: Any
    scope: Any
    stats: Any
    state: Any
    target: Any
    _finding_keys: Any
    _finding_index: Any
    _persist_finding_evidence: Any
    _stop: Any

    # -- generation -----------------------------------------------------------

    def _poc_type_for(self, finding: Finding) -> str:
        if finding.oob:
            return POC_TYPE_INSTRUCTIONS
        kind = (finding.kind or "").lower()
        if kind.startswith("stored") or "file upload" in kind:
            return POC_TYPE_INSTRUCTIONS
        headers = finding.request.get("headers") if isinstance(finding.request, dict) else None
        if isinstance(headers, dict) and any(
            str(name).lower() in _AUTH_HEADER_NAMES for name in headers
        ):
            return POC_TYPE_REQUEST_TEMPLATE
        if (finding.method or "GET").upper() in ("GET", "HEAD") and finding.poc_url:
            return POC_TYPE_URL
        if (finding.method or "GET").upper() in ("GET", "HEAD"):
            return POC_TYPE_URL
        # Non-GET reproduction needs a submitted request, not navigation:
        # issue a sanitized request template instead of a fake URL PoC.
        return POC_TYPE_REQUEST_TEMPLATE

    def _poc_instructions(self, finding: Finding) -> str:
        if finding.oob:
            callback = str(finding.oob.get("callback") or "your configured callback endpoint")
            return (
                "Blind/OOB finding: the payload beacons to the operator callback; "
                f"search the callback log for this finding's marker via {callback} "
                "(identifier only — no credentials are included)."
            )
        kind = (finding.kind or "").lower()
        if kind.startswith("stored") or "file upload" in kind:
            return (
                f"1. Submit the payload at {finding.url} (parameter {finding.parameter or 'n/a'}) "
                "using your own authorized test account/session.\n"
                f"2. Open the affected page {finding.url} in a browser.\n"
                "3. Observe the harmless execution marker described in the evidence."
            )
        headers = finding.request if isinstance(finding.request, dict) else {}
        header_lines = []
        for name in (headers.get("headers") or {}):
            value = "[REDACTED — supply your own authorized session]"
            header_lines.append(f"{name}: {value}")
        template_head = "\n".join(
            part
            for part in [
                f"{finding.method} {finding.poc_url or finding.url}",
                *header_lines,
            ]
            if part
        )
        return (
            "Authenticated/request-template finding (no URL PoC is issued):\n"
            f"{template_head}\n"
            "Replay with your own authorized session headers; never reuse "
            "credentials from a report."
        )

    def _generate_poc_record(self, finding: Finding) -> None:
        """Create the PoC record for a confirmed finding (never verified)."""
        if str(finding.confidence or "").lower() != "confirmed" and int(finding.evidence_level or 0) < 3:
            return
        poc_type = self._poc_type_for(finding)
        finding.poc_type = poc_type
        finding.poc_status = (
            POC_VALIDATION_PENDING if poc_type == POC_TYPE_URL else POC_GENERATED
        )
        db = getattr(self, "finding_db", None)
        if db is None:
            return
        try:
            # PoC rows FK-reference the finding row; recording is idempotent.
            db.record_finding(finding)
            existing = db.poc_for_finding(finding.finding_id)
            if existing:
                finding.poc_status = str(existing.get("status") or finding.poc_status)
                finding.poc_type = str(existing.get("poc_type") or poc_type)
                return
            db.record_poc(
                finding.finding_id,
                {
                    "poc_type": poc_type,
                    "status": finding.poc_status,
                    "original_payload": finding.payload or "",
                    "encoded_payload": quote(finding.payload or "", safe="")[:4000],
                    "reproduction_url": finding.poc_url or "",
                    "instructions": self._poc_instructions(finding) if poc_type != POC_TYPE_URL else "",
                    "evidence_refs": finding.screenshot or "",
                },
            )
        except Exception as exc:  # pragma: no cover - DB must never break a scan
            self.console.debug(f"PoC record failed for {finding.finding_id}: {exc}")

    # -- validation -------------------------------------------------------------

    _RECONSTRUCTABLE_SOURCES = ("query", "form", "api", "path", "fragment")

    def _fresh_poc_url(
        self, finding: Finding, fresh_payload: str, old_token: str = "", fresh_token: str = ""
    ) -> Tuple[str, str]:
        # Stage-built PoC URLs (DOM dispatch, clobbering, gadgets) embed the
        # payload in source-specific places (fragment, route, probe URL)
        # that poc_for_point reconstruction cannot reproduce.  For those,
        # swap the marker inside the existing reproduction URL instead.
        if finding.poc_url and (finding.source or "") not in self._RECONSTRUCTABLE_SOURCES:
            from urllib.parse import quote, unquote

            decoded = unquote(finding.poc_url)
            swapped = freshen_payload(decoded, old_token, fresh_token)
            return quote(swapped, safe=":/?&=%#@+"), ""
        point = InjectionPoint(
            url=finding.url,
            method=(finding.method or "GET").upper(),
            param=finding.parameter or "",
            source=finding.source or "query",
            param_source=getattr(finding, "param_source", "discovered") or "discovered",
        )
        return self.poc_for_point(point, fresh_payload)

    async def _validate_poc_url(
        self, finding: Finding, fresh_url: str, fresh_token: str
    ) -> Tuple[str, str, str]:
        """Re-execute a URL PoC with a fresh marker in an isolated lease.

        Returns ``(outcome, browser_metadata, evidence_refs)`` where outcome
        is one of verified/failed/inconclusive.
        """
        pool = getattr(self, "pool", None)
        if pool is None or getattr(self.args, "no_browser", False):
            return POC_INCONCLUSIVE, "", "browser unavailable"
        scope = getattr(self, "scope", None)
        if scope is not None and not scope.in_scope(finding.url):
            return POC_INCONCLUSIVE, "", "finding URL is outside the configured scope"
        try:
            async with pool.borrow(timeout=30.0) as engine:
                metadata = str(
                    getattr(engine, "kind", "") or type(engine).__name__ or "browser"
                )
                await engine.navigate(fresh_url)
                hit = await engine.check_token(fresh_token, timeout=3.0)
                if hit and hit.get("executed") == "yes":
                    refs = str(finding.screenshot or "")
                    return POC_VERIFIED, metadata, refs
                return POC_FAILED, metadata, "fresh marker not observed on re-execution"
        except asyncio.TimeoutError:
            return POC_INCONCLUSIVE, "", "validation timed out"
        except Exception as exc:
            return POC_INCONCLUSIVE, "", f"validation error: {truncate(str(exc), 160)}"

    async def _validate_pending_pocs(self) -> None:
        """Independently validate generated URL PoCs for confirmed findings."""
        pending = [
            finding
            for finding in list(getattr(self, "findings", []) or [])
            if finding.poc_type == POC_TYPE_URL and finding.poc_status == POC_VALIDATION_PENDING
        ]
        if not pending:
            return
        self.console.info(
            f"PoC validation: {len(pending)} URL PoC(s) pending independent reproduction",
            important=False,
        )
        for finding in pending:
            if self._stop.is_set():
                break
            outcome = await self._run_poc_validation(finding)
            finding.poc_status = outcome  # type: ignore[assignment]
            if outcome == POC_VERIFIED:
                finding.validated_at = now_iso()

    async def _run_poc_validation(self, finding: Finding) -> str:
        db = getattr(self, "finding_db", None)
        poc_id = ""
        old_token = ""
        if db is not None:
            try:
                record = db.poc_for_finding(finding.finding_id)
                if record:
                    poc_id = str(record.get("poc_id") or "")
            except Exception:
                poc_id = ""
        try:
            from xoxss.replay import _replay_token

            old_token = _replay_token(finding.payload or "")
        except Exception:
            old_token = ""
        fresh_token = unique_token("poc")
        fresh_payload = freshen_payload(finding.payload or "", old_token, fresh_token)
        try:
            fresh_url, _command = self._fresh_poc_url(finding, fresh_payload, old_token, fresh_token)
        except Exception as exc:
            fresh_url = ""
            self.console.debug(f"PoC URL reconstruction failed for {finding.finding_id}: {exc}")
        if not fresh_url:
            outcome, metadata, refs = POC_INCONCLUSIVE, "", "could not reconstruct reproduction URL"
        else:
            async def _attempt() -> Tuple[str, str, str]:
                return await self._validate_poc_url(finding, fresh_url, fresh_token)

            budget_timeout = max(30.0, float(getattr(self.args, "timeout", 20.0) or 20.0) * 3)
            try:
                outcome, metadata, refs = await asyncio.wait_for(_attempt(), timeout=budget_timeout)
            except asyncio.TimeoutError:
                outcome, metadata, refs = POC_INCONCLUSIVE, "", "validation timed out"
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                outcome, metadata, refs = POC_INCONCLUSIVE, "", f"validation error: {truncate(str(exc), 160)}"
        if db is not None and poc_id:
            with suppress(Exception):
                db.update_poc_status(
                    poc_id,
                    outcome,
                    browser_metadata=metadata or refs,
                    evidence_refs=finding.screenshot or "",
                    detail=refs,
                )
        if outcome != POC_VERIFIED and db is not None:
            # A failed/inconclusive PoC never invalidates the finding itself.
            self.console.debug(
                f"PoC {outcome} for {finding.finding_id}: {refs}"
            )
        return outcome

    # -- candidate revalidation ---------------------------------------------------

    async def _revalidate_due_candidates(self) -> None:
        """Bounded retry of due pending/inconclusive candidates from the DB."""
        db = getattr(self, "finding_db", None)
        if db is None:
            return
        limit = max(0, int(getattr(self.args, "revalidate_limit", 10) or 0))
        if limit <= 0:
            return
        try:
            due = db.due_candidates(limit=limit)
        except Exception as exc:  # pragma: no cover - defensive
            self.console.debug(f"Revalidation scheduling failed: {exc}")
            return
        if not due:
            return
        self.console.info(
            f"Revalidating {len(due)} due candidate(s) from the finding database",
            important=False,
        )
        known_ids = {f.finding_id for f in self.findings} | {f.finding_id for f in self.leads}
        for row in due:
            if self._stop.is_set():
                break
            finding_id = str(row.get("finding_id") or "")
            try:
                finding = self._finding_from_db_row(row)
            except Exception:
                continue
            if finding is None:
                continue
            if CONFIDENCE_RANK.get(str(finding.confidence or "low").lower(), 0) < 1:
                continue
            poc_type = self._poc_type_for(finding)
            if poc_type != POC_TYPE_URL or not finding.payload:
                with suppress(Exception):
                    db.record_attempt(
                        finding_id, LIFECYCLE_INCONCLUSIVE,
                        "not URL-reproducible; manual validation required",
                    )
                continue
            finding.poc_type = poc_type
            outcome = await self._run_poc_validation(finding)
            if outcome == POC_VERIFIED:
                finding.confidence = "confirmed"
                finding.evidence_level = 3
                finding.evidence_state = "confirmed"
                finding.poc_status = POC_VERIFIED
                finding.validated_at = now_iso()
                with suppress(Exception):
                    db.record_attempt(finding_id, LIFECYCLE_CONFIRMED, "fresh-marker PoC reproduction")
                    db.record_finding(finding)
                if finding_id not in known_ids:
                    self.findings.append(finding)
                    self._finding_keys.add(finding.key())
                    self._finding_index[finding.dedupe_key()] = finding
                    self.stats.findings = len(self.findings)
                    self.state.add_finding(finding)
                    self._persist_finding_evidence(finding)
                    self.console.event("finding", target=self.target, finding=finding.to_dict())
                    self.console.finding(finding)
            elif outcome == POC_FAILED:
                with suppress(Exception):
                    db.record_attempt(finding_id, LIFECYCLE_REJECTED, "fresh-marker PoC did not execute")
            else:
                with suppress(Exception):
                    db.record_attempt(finding_id, LIFECYCLE_INCONCLUSIVE, "revalidation inconclusive")

    def _finding_from_db_row(self, row: Dict[str, Any]) -> Optional[Finding]:
        raw = row.get("finding_json") or ""
        data: Dict[str, Any] = {}
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    data = parsed
            except Exception:
                data = {}
        fields = set(Finding.__dataclass_fields__)
        try:
            return Finding(**{k: v for k, v in data.items() if k in fields})
        except Exception:
            return None


__all__ = ["PocMixin", "freshen_payload"]
