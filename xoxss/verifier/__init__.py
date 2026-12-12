"""Verification engine package (Phase 2).

Adapters over the scanner's existing, tested machinery:
- `prober.probe_parameter` wraps `analysis.per_char.PerCharProbe`
- `ast_analyzer` classifies placement, analyzes JS sinks (tree-sitter
  when installed, regex fallback otherwise), detects CSTI, and grades
  static evidence.  Browser-confirmed execution stays with the scanner's
  oracle/`check_token` path (`scan/browser_verify.py`); this package
  never manufactures execution claims from static analysis alone.
"""

from xoxss.verifier.ast_analyzer import (
    JSAnalysis,
    Placement,
    SinkHit,
    analyze_js,
    classify_placement,
    detect_csti,
    grade_evidence,
)
from xoxss.verifier.prober import breakout_blocked, probe_parameter

__all__ = [
    "JSAnalysis",
    "Placement",
    "SinkHit",
    "analyze_js",
    "breakout_blocked",
    "classify_placement",
    "detect_csti",
    "grade_evidence",
    "probe_parameter",
]
