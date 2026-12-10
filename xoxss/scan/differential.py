"""Unified differential analysis for XSS probing.

Compares baseline/control/probe responses to classify meaningful differences
without treating ordinary dynamic noise as a vulnerability.
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Iterable, List, Optional, Sequence

from xoxss.utils.helpers import now_iso


_VOLATILE_PATTERNS = [
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I),
    re.compile(r"\b\d{10,13}\b"),  # epoch timestamps
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b"),
    re.compile(r"(?im)(name=['\"](?:csrfmiddlewaretoken|__requestverificationtoken|csrf_token|_csrf|nonce|xsrf_token)['\"][^>]*value=['\"])([^'\"]+)(['\"])", re.I),
    re.compile(r"(?i)\b(csrf|nonce|xsrf|request_id)=([A-Za-z0-9._:-]{8,})"),
]


def normalize_body(text: str, *, preserve: Sequence[str] = ()) -> str:
    """Mask obvious volatile values while preserving security-relevant markers."""
    if not text:
        return ""
    out = text
    placeholders: Dict[str, str] = {}
    for i, token in enumerate(preserve):
        token = str(token or "")
        if not token:
            continue
        key = f"__XOXSS_PRESERVE_{i}__"
        placeholders[key] = token
        out = out.replace(token, key)
    for pat in _VOLATILE_PATTERNS:
        # preserve capture-group boundaries for known field patterns
        if pat.groups >= 3:
            out = pat.sub(lambda m: m.group(1) + "__XOXSS_VOLATILE__" + m.group(3), out)
        elif pat.groups == 2:
            out = pat.sub(lambda m: m.group(1) + "=__XOXSS_VOLATILE__", out)
        else:
            out = pat.sub("__XOXSS_VOLATILE__", out)
    for key, token in placeholders.items():
        out = out.replace(key, token)
    return out


def fingerprint(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()


@dataclass
class ResponseSnapshot:
    url: str
    method: str
    status: int = 0
    content_type: str = ""
    body: str = ""
    length: int = 0
    normalized_hash: str = ""
    raw_hash: str = ""
    headers_subset: Dict[str, str] = field(default_factory=dict)
    error: str = ""
    captured_at: str = field(default_factory=now_iso)
    source: str = "probe"  # probe|baseline|control|crawler

    @classmethod
    def from_response(cls, response: Any, *, url: str, method: str, preserve: Sequence[str] = (), source: str = "probe") -> "ResponseSnapshot":
        body = str(getattr(response, "text", "") or "")
        ctype = ""
        try:
            ctype = str(response.header("content-type", ""))
        except Exception:
            headers = getattr(response, "headers", {}) or {}
            ctype = str(headers.get("content-type", "") if isinstance(headers, dict) else "")
        norm = normalize_body(body, preserve=preserve)
        return cls(
            url=url,
            method=method.upper(),
            status=int(getattr(response, "status", 0) or 0),
            content_type=ctype,
            body=body,
            length=len(body),
            normalized_hash=fingerprint(norm),
            raw_hash=fingerprint(body),
            headers_subset={"content-type": ctype},
            error=str(getattr(response, "error", "") or ""),
            source=source,
        )

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d.pop("body", None)  # never persist full body in observation metadata
        return d


@dataclass
class BaselineRecord:
    baseline_id: str
    key: str
    endpoint: str
    method: str
    parameter: str
    source: str
    auth_profile: str = ""
    session_fingerprint: str = ""
    content_type: str = ""
    status: int = 0
    normalized_hash: str = ""
    raw_hash: str = ""
    captured_at: str = field(default_factory=now_iso)
    request_identity: Dict[str, Any] = field(default_factory=dict)
    valid: bool = True
    invalid_reason: str = ""
    captured_monotonic: float = 0.0
    header_fingerprint: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "BaselineRecord":
        fields = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in raw.items() if k in fields})


class BaselineManager:
    """Stores/reuses baselines only when request context is equivalent."""

    def __init__(self):
        self._records: Dict[str, BaselineRecord] = {}
        # Telemetry for the --baseline-max-age default decision: hit/miss/
        # expiry/invalidation rates over real scans (see roadmap P6 note).
        self._stats: Dict[str, int] = {
            "captures": 0,
            "hits": 0,
            "misses": 0,
            "expired": 0,
            "invalidated": 0,
            "restored": 0,
        }

    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    @staticmethod
    def make_key(*, method: str, url: str, parameter: str = "", auth_profile: str = "", session_fingerprint: str = "", body_shape: str = "", content_type: str = "", header_fingerprint: str = "") -> str:
        # Never store raw secrets; caller should pass fingerprints only.
        material = "|".join([method.upper(), url, parameter, auth_profile, session_fingerprint, body_shape, content_type, header_fingerprint])
        return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]

    def get(self, key: str, *, max_age_seconds: float = 0.0) -> Optional[BaselineRecord]:
        rec = self._records.get(key)
        if rec is None or not rec.valid:
            self._stats["misses"] += 1
            return None
        if max_age_seconds and rec.captured_monotonic:
            if time.monotonic() - rec.captured_monotonic > max_age_seconds:
                rec.valid = False
                rec.invalid_reason = "baseline_expired"
                self._stats["expired"] += 1
                self._stats["misses"] += 1
                return None
        self._stats["hits"] += 1
        return rec

    def store(self, record: BaselineRecord) -> None:
        if not record.captured_monotonic:
            record.captured_monotonic = time.monotonic()
        self._records[record.key] = record
        self._stats["captures"] += 1

    def invalidate(self, key: str, reason: str) -> None:
        rec = self._records.get(key)
        if rec:
            if rec.valid:
                self._stats["invalidated"] += 1
            rec.valid = False
            rec.invalid_reason = reason

    def invalidate_auth(self, auth_profile: str = "", session_fingerprint: str = "") -> None:
        for rec in self._records.values():
            if auth_profile and rec.auth_profile and rec.auth_profile != auth_profile:
                if rec.valid:
                    self._stats["invalidated"] += 1
                rec.valid = False
                rec.invalid_reason = "auth_changed"
            if session_fingerprint and rec.session_fingerprint and rec.session_fingerprint != session_fingerprint:
                if rec.valid:
                    self._stats["invalidated"] += 1
                rec.valid = False
                rec.invalid_reason = "session_changed"

    def invalidate_header(self, header_fingerprint: str = "") -> None:
        for rec in self._records.values():
            if header_fingerprint and rec.header_fingerprint and rec.header_fingerprint != header_fingerprint:
                if rec.valid:
                    self._stats["invalidated"] += 1
                rec.valid = False
                rec.invalid_reason = "header_changed"

    def export_state(self) -> Dict[str, Any]:
        return {"records": [r.to_dict() for r in self._records.values()]}

    def import_state(self, raw: Dict[str, Any]) -> int:
        restored = 0
        for item in raw.get("records", []) or []:
            try:
                rec = BaselineRecord.from_dict(item)
            except Exception:
                continue
            self._records[rec.key] = rec
            restored += 1
        self._stats["restored"] += restored
        return restored


@dataclass
class DifferentialObservation:
    test_id: str
    marker: str
    endpoint: str
    parameter: str
    source: str
    probe_type: str
    baseline: Dict[str, Any]
    control: Dict[str, Any]
    probe: Dict[str, Any]
    classification: str
    confidence: str
    evidence_level: int
    reasons: List[str] = field(default_factory=list)
    reflected: bool = False
    transformed: bool = False
    encoded: bool = False
    context_hint: str = ""
    baseline_id: str = ""
    baseline_source: str = ""
    baseline_valid: bool = False
    comparison_valid: bool = True
    created_at: str = field(default_factory=now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DifferentialAnalyzer:
    """Compare baseline/control/probe responses and classify the delta."""

    def classify(
        self,
        *,
        baseline: ResponseSnapshot,
        probe: ResponseSnapshot,
        control: Optional[ResponseSnapshot] = None,
        marker: str = "",
        reflected: bool = False,
        context_hint: str = "",
        encoded: bool = False,
        transformed: bool = False,
        test_id: str = "",
        endpoint: str = "",
        parameter: str = "",
        source: str = "",
        probe_type: str = "canary",
        baseline_id: str = "",
        baseline_source: str = "",
        baseline_valid: bool = False,
    ) -> DifferentialObservation:
        reasons: List[str] = []
        if probe.error:
            return DifferentialObservation(
                test_id=test_id, marker=marker, endpoint=endpoint, parameter=parameter, source=source,
                probe_type=probe_type, baseline=baseline.to_dict(), control=(control.to_dict() if control else {}),
                probe=probe.to_dict(), classification="inconclusive", confidence="low", evidence_level=0,
                reasons=[f"probe_error:{probe.error}"], reflected=reflected, transformed=transformed, encoded=encoded,
                context_hint=context_hint, baseline_id=baseline_id, baseline_source=baseline_source,
                baseline_valid=baseline_valid, comparison_valid=False,
            )

        same_as_baseline = probe.normalized_hash == baseline.normalized_hash
        same_as_control = bool(control and probe.normalized_hash == control.normalized_hash)
        status_changed = probe.status != baseline.status
        ctype_changed = (probe.content_type or "").split(";")[0].lower() != (baseline.content_type or "").split(";")[0].lower()
        if status_changed:
            reasons.append(f"status:{baseline.status}->{probe.status}")
        if ctype_changed:
            reasons.append(f"content_type:{baseline.content_type}->{probe.content_type}")
        if not same_as_baseline:
            reasons.append("body_delta")
        if control and same_as_control:
            reasons.append("matches_control")
        if not baseline_valid:
            reasons.append("baseline_unverified")

        if reflected and transformed:
            classification = "partially_transformed_reflection"
            confidence = "medium"
            level = 1
        elif reflected and encoded:
            classification = "encoded_reflection"
            confidence = "low"
            level = 1
        elif reflected:
            classification = "exact_reflection"
            confidence = "medium" if baseline_valid else "low"
            level = 1
        elif not baseline_valid and not reflected:
            classification = "inconclusive"
            confidence = "low"
            level = 0
        elif same_as_baseline and not status_changed and not ctype_changed:
            classification = "no_observable_change"
            confidence = "low"
            level = 0
        elif control and same_as_control and not reflected:
            classification = "unrelated_response_variation"
            confidence = "low"
            level = 0
        elif status_changed or ctype_changed or not same_as_baseline:
            classification = "response_template_change"
            confidence = "low"
            level = 0
        else:
            classification = "inconclusive"
            confidence = "low"
            level = 0

        return DifferentialObservation(
            test_id=test_id,
            marker=marker,
            endpoint=endpoint,
            parameter=parameter,
            source=source,
            probe_type=probe_type,
            baseline=baseline.to_dict(),
            control=(control.to_dict() if control else {}),
            probe=probe.to_dict(),
            classification=classification,
            confidence=confidence,
            evidence_level=level,
            reasons=reasons,
            reflected=reflected,
            transformed=transformed,
            encoded=encoded,
            context_hint=context_hint,
            baseline_id=baseline_id,
            baseline_source=baseline_source,
            baseline_valid=baseline_valid,
            comparison_valid=bool(baseline_valid or reflected),
        )


@dataclass
class CandidateScore:
    candidate_id: str
    endpoint: str
    parameter: str
    source: str
    context: str
    score: int
    discovery_priority: str
    investigation_priority: str
    evidence_confidence: str
    reasons: List[str] = field(default_factory=list)
    next_step: str = "manual_review"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class CandidatePrioritizer:
    """Explainable prioritization (not vulnerability confirmation)."""

    def score(self, *, endpoint: str, parameter: str, source: str, context: str = "", reflected: bool = False, encoded: bool = False, transformed: bool = False, baseline_valid: bool = False, budget_remaining: Optional[int] = None) -> CandidateScore:
        score = 0
        reasons: List[str] = []
        if reflected:
            score += 40
            reasons.append("reflection_observed")
        if context:
            score += 10
            reasons.append(f"context:{context}")
        if transformed:
            score += 15
            reasons.append("input_transformed")
        if encoded and reflected:
            score -= 10
            reasons.append("encoded_output")
        if baseline_valid:
            score += 5
            reasons.append("baseline_valid")
        if source in ("query", "form", "json", "path"):
            score += 5
            reasons.append(f"source:{source}")
        if budget_remaining is not None and budget_remaining <= 0:
            score -= 50
            reasons.append("budget_exhausted")
        score = max(0, min(100, score))
        if score >= 60:
            prio = "high"
            next_step = "targeted_context_test"
        elif score >= 30:
            prio = "medium"
            next_step = "controlled_probe"
        else:
            prio = "low"
            next_step = "defer"
        cid = hashlib.sha256(f"{endpoint}|{parameter}|{source}|{context}".encode("utf-8", "replace")).hexdigest()[:16]
        return CandidateScore(
            candidate_id=cid,
            endpoint=endpoint,
            parameter=parameter,
            source=source,
            context=context,
            score=score,
            discovery_priority=prio,
            investigation_priority=prio,
            evidence_confidence="low" if encoded else ("medium" if reflected else "low"),
            reasons=reasons,
            next_step=next_step,
        )


@dataclass
class InvestigationDecision:
    candidate_id: str
    endpoint: str
    parameter: str
    source: str
    context: str
    score: int
    priority: str
    action: str  # investigate|browser_verify|defer|reject|skip_budget
    reasons: List[str] = field(default_factory=list)
    next_stage: str = ""
    estimated_cost: int = 1
    budget_available: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class CandidateInvestigationPlanner:
    """Turns candidate scores into explainable execution decisions.

    This does not confirm vulnerabilities; it only controls investigation flow.
    """

    def __init__(self):
        self._seen: Dict[str, InvestigationDecision] = {}

    def plan(self, score: CandidateScore, *, budget_remaining: Optional[int] = None, browser_budget_remaining: Optional[float] = None, has_browser: bool = False, context_evidence: bool = False) -> InvestigationDecision:
        reasons = list(score.reasons)
        action = "defer"
        next_stage = score.next_step
        est = 1
        budget_ok = budget_remaining is None or budget_remaining > 0
        browser_budget_ok = browser_budget_remaining is None or browser_budget_remaining > 0

        if not budget_ok:
            action = "skip_budget"
            next_stage = "defer"
            reasons.append("no_request_budget")
        elif score.score < 20 and not score.reasons.count("reflection_observed"):
            action = "defer"
            next_stage = "defer"
            reasons.append("low_signal")
        elif "reflection_observed" in score.reasons and score.score >= 30:
            action = "investigate"
            next_stage = "targeted_context_test"
            est = 2
        else:
            action = "defer"
            next_stage = "defer"

        # Browser verification only for meaningful candidates.
        if action == "investigate" and has_browser and browser_budget_ok and (context_evidence or score.score >= 60):
            next_stage = "browser_verify_candidate"
            reasons.append("browser_verification_justified")
        elif action == "investigate" and (context_evidence or score.score >= 60) and not has_browser:
            reasons.append("browser_unavailable")

        decision = InvestigationDecision(
            candidate_id=score.candidate_id,
            endpoint=score.endpoint,
            parameter=score.parameter,
            source=score.source,
            context=score.context,
            score=score.score,
            priority=score.discovery_priority,
            action=action,
            reasons=reasons,
            next_stage=next_stage,
            estimated_cost=est,
            budget_available=budget_ok,
        )
        self._seen[decision.candidate_id] = decision
        return decision

    def should_skip_duplicate(self, candidate_id: str) -> bool:
        return candidate_id in self._seen

    def decisions(self) -> List[Dict[str, Any]]:
        return [d.to_dict() for d in self._seen.values()]


_PRIORITY_RANK = {"high": 3, "medium": 2, "low": 1}
_SOURCE_RANK = {"query": 4, "form": 3, "json": 3, "path": 2, "header": 1, "cookie": 1}


@dataclass
class ScheduledCandidate:
    """A candidate that the scheduler can order, defer and resume."""

    candidate_id: str
    endpoint: str
    method: str
    parameter: str
    source: str
    context: str = ""
    score: int = 0
    priority: str = "low"
    state: str = "queued"  # queued|investigating|investigated|deferred|skipped
    reason: str = ""
    attempts: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ScheduledCandidate":
        fields = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in raw.items() if k in fields})

    def sort_key(self) -> tuple:
        return (
            _PRIORITY_RANK.get(self.priority, 0),
            int(self.score or 0),
            _SOURCE_RANK.get(self.source, 0),
            -self.attempts,
            self.candidate_id,
        )


class CandidateScheduler:
    """Planner-controlled candidate queue.

    The scheduler is the execution-order authority: it suppresses duplicates,
    enforces per-endpoint/per-parameter investigation caps, rotates endpoints to
    avoid starvation, and keeps deferred candidates recoverable across a resume.
    """

    def __init__(
        self,
        *,
        max_per_endpoint: int = 0,
        max_per_param: int = 0,
        max_consecutive_per_endpoint: int = 0,
        console: Any = None,
    ) -> None:
        self.max_per_endpoint = max(0, int(max_per_endpoint or 0))
        self.max_per_param = max(0, int(max_per_param or 0))
        self.max_consecutive_per_endpoint = max(0, int(max_consecutive_per_endpoint or 0))
        self.console = console
        self._candidates: Dict[str, ScheduledCandidate] = {}
        self._order: List[str] = []
        self._deferred: Dict[str, ScheduledCandidate] = {}
        self._endpoint_investigated: Dict[str, int] = {}
        self._param_investigated: Dict[str, int] = {}
        self._last_endpoint = ""
        self._consecutive = 0
        self._duplicates = 0
        self._skipped = 0

    # -- submission / lookup -------------------------------------------------
    def submit(
        self,
        *,
        candidate_id: str,
        endpoint: str,
        method: str,
        parameter: str,
        source: str,
        context: str = "",
        score: int = 0,
        priority: str = "low",
    ) -> Optional[ScheduledCandidate]:
        """Enqueue a candidate, suppressing duplicates by ``candidate_id``."""
        if candidate_id in self._candidates:
            self._duplicates += 1
            return None
        candidate = ScheduledCandidate(
            candidate_id=candidate_id,
            endpoint=endpoint,
            method=str(method or "GET").upper(),
            parameter=parameter,
            source=source,
            context=context,
            score=int(score or 0),
            priority=priority,
        )
        self._candidates[candidate_id] = candidate
        self._order.append(candidate_id)
        return candidate

    def get(self, candidate_id: str) -> Optional[ScheduledCandidate]:
        return self._candidates.get(candidate_id) or self._deferred.get(candidate_id)

    def has(self, candidate_id: str) -> bool:
        return candidate_id in self._candidates or candidate_id in self._deferred

    def ordered(self) -> List[ScheduledCandidate]:
        queued = [c for c in self._candidates.values() if c.state == "queued"]
        return sorted(queued, key=lambda c: c.sort_key(), reverse=True)

    def ordered_candidates(self, candidates: Sequence[ScheduledCandidate]) -> List[ScheduledCandidate]:
        return sorted(candidates, key=lambda c: c.sort_key(), reverse=True)

    # -- execution control ---------------------------------------------------
    def admit(self, candidate_id: str) -> tuple[bool, str]:
        """Decide whether an investigation may start for this candidate."""
        candidate = self.get(candidate_id)
        if candidate is None:
            return True, ""
        if candidate.state in ("investigated", "skipped"):
            return False, "already_" + candidate.state
        if self.max_per_endpoint:
            used = self._endpoint_investigated.get(candidate.endpoint, 0)
            if used >= self.max_per_endpoint:
                return False, "endpoint_limit"
        if self.max_per_param:
            used = self._param_investigated.get(candidate.parameter, 0)
            if used >= self.max_per_param:
                return False, "parameter_limit"
        if self.max_consecutive_per_endpoint and candidate.endpoint == self._last_endpoint:
            if self._consecutive >= self.max_consecutive_per_endpoint:
                # Only rotate while another endpoint still has queued work.
                if any(c.endpoint != candidate.endpoint and c.state == "queued" for c in self._candidates.values()):
                    return False, "rotation"
        candidate.state = "investigating"
        candidate.attempts += 1
        self._endpoint_investigated[candidate.endpoint] = self._endpoint_investigated.get(candidate.endpoint, 0) + 1
        self._param_investigated[candidate.parameter] = self._param_investigated.get(candidate.parameter, 0) + 1
        if candidate.endpoint == self._last_endpoint:
            self._consecutive += 1
        else:
            self._last_endpoint = candidate.endpoint
            self._consecutive = 1
        return True, ""

    def defer(self, candidate_id: str, reason: str, *, stage: str = "") -> Optional[ScheduledCandidate]:
        candidate = self.get(candidate_id)
        if candidate is None:
            return None
        candidate.state = "deferred"
        candidate.reason = reason
        self._deferred[candidate_id] = candidate
        self._event("candidate.deferred", candidate, reason=reason, stage=stage)
        return candidate

    def mark_investigated(self, candidate_id: str, reason: str = "") -> None:
        candidate = self.get(candidate_id)
        if candidate is None:
            return
        if candidate.state not in ("investigating", "queued"):
            return
        candidate.state = "investigated"
        if reason:
            candidate.reason = reason

    def requeue_deferred(self, *, reasons: Optional[Iterable[str]] = None) -> int:
        """Put recoverable deferrals back on the queue in deterministic order.

        Only deferrals caused by *transient* conditions (budget exhausted, low
        signal on a first pass) are re-examined on a later run; cap-driven
        deferrals keep their restored per-endpoint counters and stay deferred,
        so a resumed scan repeats exactly the decisions the first run made.
        """
        recoverable = set(reasons) if reasons is not None else None
        count = 0
        for candidate_id in sorted(self._order):
            candidate = self._candidates.get(candidate_id)
            if candidate is None or candidate.state != "deferred":
                continue
            if recoverable is not None and candidate.reason not in recoverable:
                continue
            candidate.state = "queued"
            self._deferred.pop(candidate_id, None)
            count += 1
            self._event("candidate.requeued", candidate, reason=candidate.reason)
        return count

    def mark_skipped(self, candidate_id: str, reason: str) -> None:
        candidate = self.get(candidate_id)
        if candidate is None:
            return
        candidate.state = "skipped"
        candidate.reason = reason
        self._skipped += 1
        self._event("candidate.skipped", candidate, reason=reason)

    def submit_object(self, candidate: ScheduledCandidate) -> Optional[ScheduledCandidate]:
        if candidate.candidate_id in self._candidates:
            self._duplicates += 1
            return None
        self._candidates[candidate.candidate_id] = candidate
        self._order.append(candidate.candidate_id)
        return candidate

    # -- persistence ---------------------------------------------------------
    def export_state(self) -> Dict[str, Any]:
        return {
            "candidates": [c.to_dict() for c in self._candidates.values()],
            "deferred": [c.to_dict() for c in self._deferred.values()],
            "endpoint_investigated": dict(self._endpoint_investigated),
            "param_investigated": dict(self._param_investigated),
            "duplicates": self._duplicates,
            "skipped": self._skipped,
        }

    def import_state(self, raw: Dict[str, Any]) -> int:
        """Restore candidates (including deferred ones) from a checkpoint."""
        restored = 0
        for item in raw.get("candidates", []) or []:
            try:
                candidate = ScheduledCandidate.from_dict(item)
            except Exception:
                continue
            if candidate.candidate_id not in self._candidates:
                self._candidates[candidate.candidate_id] = candidate
                self._order.append(candidate.candidate_id)
                restored += 1
        for item in raw.get("deferred", []) or []:
            try:
                candidate = ScheduledCandidate.from_dict(item)
            except Exception:
                continue
            self._deferred[candidate.candidate_id] = candidate
            self._candidates.setdefault(candidate.candidate_id, candidate)
            if candidate.candidate_id not in self._order:
                self._order.append(candidate.candidate_id)
            restored += 1
        for key, value in (raw.get("endpoint_investigated") or {}).items():
            self._endpoint_investigated[str(key)] = int(value or 0)
        for key, value in (raw.get("param_investigated") or {}).items():
            self._param_investigated[str(key)] = int(value or 0)
        self._duplicates = int(raw.get("duplicates", 0) or 0)
        self._skipped = int(raw.get("skipped", 0) or 0)
        return restored

    def stats(self) -> Dict[str, Any]:
        states: Dict[str, int] = {}
        for candidate in self._candidates.values():
            states[candidate.state] = states.get(candidate.state, 0) + 1
        deferred_reasons: Dict[str, int] = {}
        for candidate in self._deferred.values():
            key = candidate.reason or "unspecified"
            deferred_reasons[key] = deferred_reasons.get(key, 0) + 1
        return {
            "total": len(self._candidates),
            "states": states,
            "deferred": len(self._deferred),
            "deferred_reasons": deferred_reasons,
            "duplicates": self._duplicates,
            "skipped": self._skipped,
            "endpoint_investigated": dict(self._endpoint_investigated),
            "param_investigated": dict(self._param_investigated),
        }

    def _event(self, name: str, candidate: ScheduledCandidate, **extra: Any) -> None:
        if self.console is None:
            return
        try:
            self.console.event(name, **candidate.to_dict(), **extra)
        except Exception:
            pass

