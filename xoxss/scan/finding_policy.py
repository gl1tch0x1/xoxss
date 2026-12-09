"""Finding evidence normalization and the confirmed-evidence guard.

Extracted from ``XSSScanner.add_finding`` so the evidence-state rules live in
one testable place instead of inside the coordinator.  The scanner still owns
dedupe, persistence and reporting; this module owns only the per-finding
state transitions that must hold before a finding may be recorded:

* missing ``root_cause_key`` / ``evidence_level`` / ``evidence_state`` are
  defaulted (backward compatibility with older findings and test doubles);
* ``confirmed`` requires execution evidence (level >= 3) — anything weaker
  is downgraded to ``high`` / ``needs_review`` with the reason appended to
  the rationale, so an unverified reflection can never be silently confirmed;
* a bounded state-history entry is appended for every recorded finding.
"""

from __future__ import annotations

from typing import Any


def normalize_finding_evidence(finding: Any) -> None:
    """Normalize evidence fields and enforce the confirmed-evidence guard."""
    if not getattr(finding, "root_cause_key", ""):
        finding.root_cause_key = finding.dedupe_key()
    if getattr(finding, "evidence_level", -1) < 0:
        finding.evidence_level = finding._default_evidence_level()
    if not getattr(finding, "evidence_state", ""):
        finding.evidence_state = finding._default_evidence_state()
    # Hard guard: "confirmed" requires execution evidence level.
    if str(getattr(finding, "confidence", "")).lower() == "confirmed" and int(
        getattr(finding, "evidence_level", 0)
    ) < 3:
        finding.evidence_state = "needs_review"
        finding.confidence = "high"
        finding.confidence_rationale = (
            finding.confidence_rationale or ""
        ) + " [downgraded: missing execution evidence]"
    # Record transition/history.  Narrow catch: only attribute/type problems
    # on exotic finding doubles should skip history, never mask real bugs.
    try:
        history = list(getattr(finding, "state_history", []) or [])
        history.append(
            {
                "timestamp": finding.timestamp,
                "to": finding.evidence_state,
                "evidence_level": finding.evidence_level,
                "confidence": finding.confidence,
            }
        )
        finding.state_history = history[-50:]  # type: ignore[attr-defined]
    except (AttributeError, TypeError, ValueError):
        pass


__all__ = ["normalize_finding_evidence"]
