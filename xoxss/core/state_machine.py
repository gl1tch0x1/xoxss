"""Finding evidence state machine.

This enforces evidence-gated transitions. It is intentionally deterministic and
auditable; confidence is separate from evidence state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from xoxss.utils.helpers import now_iso


STATES = {
    "hypothesis",
    "reflected",
    "context_viable",
    "execution_observed",
    "confirmed",
    "rejected",
    "inconclusive",
    "needs_review",
    "duplicate",
    "out_of_scope",
}

# allowed transitions: (from, to) -> required evidence level
_ALLOWED: Dict[Tuple[str, str], int] = {
    ("hypothesis", "reflected"): 1,
    ("hypothesis", "out_of_scope"): 0,
    ("hypothesis", "rejected"): 0,
    ("hypothesis", "needs_review"): 0,
    ("reflected", "context_viable"): 2,
    ("reflected", "rejected"): 1,
    ("reflected", "inconclusive"): 1,
    ("reflected", "needs_review"): 1,
    ("context_viable", "execution_observed"): 3,
    ("context_viable", "needs_review"): 2,
    ("context_viable", "rejected"): 2,
    ("context_viable", "inconclusive"): 2,
    ("execution_observed", "confirmed"): 3,
    ("execution_observed", "needs_review"): 3,
    ("execution_observed", "rejected"): 3,
    ("confirmed", "duplicate"): 3,
    ("confirmed", "needs_review"): 3,
    ("needs_review", "confirmed"): 3,
    ("needs_review", "rejected"): 0,
    ("needs_review", "inconclusive"): 0,
    ("inconclusive", "needs_review"): 0,
    ("inconclusive", "rejected"): 0,
}


@dataclass
class TransitionResult:
    ok: bool
    from_state: str
    to_state: str
    reason: str
    event: Dict[str, Any] = field(default_factory=dict)


class FindingStateMachine:
    def __init__(self, *, console: Any = None):
        self.console = console
        self.history: List[Dict[str, Any]] = []

    def can_transition(self, from_state: str, to_state: str, *, evidence_level: int) -> Tuple[bool, str]:
        src = (from_state or "hypothesis").strip().lower()
        dst = (to_state or "").strip().lower()
        if dst not in STATES:
            return False, f"unknown state: {dst}"
        if src not in STATES:
            src = "hypothesis"
        if src == dst:
            return True, "no-op"
        required = _ALLOWED.get((src, dst))
        if required is None:
            return False, f"transition {src} -> {dst} is not allowed"
        if int(evidence_level) < required:
            return False, f"evidence level {evidence_level} < required {required} for {src} -> {dst}"
        # hard confirmation guard
        if dst == "confirmed" and int(evidence_level) < 3:
            return False, "confirmed requires evidence_level >= 3"
        return True, "ok"

    def apply(
        self,
        finding: Any,
        to_state: str,
        *,
        evidence_level: Optional[int] = None,
        reason: str = "",
        actor: str = "scanner",
        evidence_ids: Optional[List[str]] = None,
    ) -> TransitionResult:
        src = str(getattr(finding, "evidence_state", "") or "hypothesis").lower()
        dst = str(to_state or "").lower()
        level = int(getattr(finding, "evidence_level", 0) if evidence_level is None else evidence_level)
        ok, why = self.can_transition(src, dst, evidence_level=level)
        event = {
            "timestamp": now_iso(),
            "from": src,
            "to": dst if ok else src,
            "requested": dst,
            "ok": ok,
            "reason": reason or why,
            "actor": actor,
            "evidence_level": level,
            "evidence_ids": list(evidence_ids or []),
        }
        self.history.append(event)
        if ok and src != dst:
            finding.evidence_state = dst
            finding.evidence_level = max(int(getattr(finding, "evidence_level", 0)), level)
            # keep legacy confidence/status aligned but do not over-promote
            if dst == "confirmed":
                finding.confidence = "confirmed"
            elif dst == "context_viable" and str(getattr(finding, "confidence", "low")) not in ("confirmed", "high"):
                finding.confidence = "high"
            elif dst == "reflected" and str(getattr(finding, "confidence", "low")) == "low":
                finding.confidence = "medium"
            elif dst in ("rejected", "out_of_scope"):
                if str(getattr(finding, "confidence", "low")) == "confirmed":
                    finding.confidence = "high"
        if self.console is not None:
            try:
                self.console.event(
                    "finding.transition",
                    finding_id=getattr(finding, "finding_id", ""),
                    ok=ok,
                    from_state=src,
                    to_state=getattr(finding, "evidence_state", src),
                    requested=dst,
                    reason=event["reason"],
                    evidence_level=level,
                )
            except Exception:
                pass
        return TransitionResult(ok=ok, from_state=src, to_state=str(getattr(finding, "evidence_state", src)), reason=event["reason"], event=event)
