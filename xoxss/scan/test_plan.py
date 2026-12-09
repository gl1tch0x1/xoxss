"""Context-aware, minimal test selection for reflected-XSS investigation.

Given the *observed* reflection context of a marker, this module decides which
follow-up stages are worth running.  It is a selection policy, not a
vulnerability verdict: a context hit only justifies a targeted test, never a
finding.  The plan is recorded so an operator can see why a stage ran (or was
skipped).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List

#: Reflection contexts produced by ``xoxss.scan.reflection.analyze_reflection``.
HTML_CONTEXTS = frozenset({"html"})
ATTRIBUTE_CONTEXTS = frozenset({"attr_double", "attr_single", "attr_unquoted"})
SCRIPT_CONTEXTS = frozenset({"script"})
STYLE_CONTEXTS = frozenset({"style"})
URL_CONTEXTS = frozenset({"url"})
INERT_CONTEXTS = frozenset({"comment", "textarea", "json", "unknown"})

EXECUTABLE_CONTEXTS = HTML_CONTEXTS | ATTRIBUTE_CONTEXTS | SCRIPT_CONTEXTS | STYLE_CONTEXTS | URL_CONTEXTS

#: Human-readable labels used in the recorded reason.
_CONTEXT_LABEL = {
    "html": "HTML text",
    "attr_double": "double-quoted HTML attribute",
    "attr_single": "single-quoted HTML attribute",
    "attr_unquoted": "unquoted HTML attribute",
    "script": "JavaScript string/expression",
    "style": "CSS",
    "url": "URL-bearing attribute",
    "comment": "HTML comment",
    "textarea": "textarea body",
    "json": "embedded JSON",
    "unknown": "unclassified reflection",
}


@dataclass
class TestPlan:
    """The minimal set of follow-up stages justified by an observed context."""

    context: str
    stages: List[str]
    reason: str
    browser_justified: bool = False
    executable: bool = False
    inert: bool = False
    notes: List[str] = field(default_factory=list)

    def allows(self, stage: str) -> bool:
        return stage in self.stages

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def build_test_plan(
    context: str,
    *,
    reflected: bool,
    executable: bool = False,
    content_type: str = "",
    is_post: bool = False,
    stored: bool = False,
) -> TestPlan:
    """Choose a context-appropriate, minimal test plan.

    * JSON/comment/textarea/unknown reflections never justify payload spraying;
      they remain observations (or candidates for a DOM/stored workflow).
    * Executable HTML/attribute/script/style/URL contexts get targeted payloads
      and, when a browser is available, execution verification.
    """
    ctx = (context or "unknown").strip().lower()
    label = _CONTEXT_LABEL.get(ctx, ctx)
    stages: List[str] = ["marker"]
    notes: List[str] = []
    browser = False
    inert = ctx in INERT_CONTEXTS
    executable_ctx = ctx in EXECUTABLE_CONTEXTS

    if not reflected:
        return TestPlan(
            context=ctx,
            stages=[],
            reason=f"no marker reflection observed in {label}",
            browser_justified=False,
            executable=False,
            inert=True,
        )

    if ctx == "json":
        stages.append("json_observation")
        notes.append(
            "JSON reflection is inert over HTTP; it is preserved for API-to-DOM "
            "and stored workflows instead of payload spraying"
        )
    elif ctx in ("comment", "textarea"):
        # The probe landed inside an inert region, but a breakout payload may
        # still close it; allow the targeted corpus and browser check while
        # recording that the observed position itself is inert.
        stages.extend(["targeted_payloads", "browser_verify"])
        browser = True
        notes.append(
            f"{label} is inert unless the payload closes the region; only breakout "
            "payloads are meaningful"
        )
    elif ctx in ("unknown",):
        stages.append("json_observation")
        notes.append("unclassified context: keep as an observation, do not spray")
    else:
        stages.extend(["targeted_payloads", "browser_verify"])
        browser = True
        if ctx in HTML_CONTEXTS:
            stages.extend(["char_matrix", "polyglot", "dangling", "dom_insertion"])
        elif ctx in ATTRIBUTE_CONTEXTS:
            stages.extend(["char_matrix", "polyglot", "dom_insertion"])
        elif ctx in SCRIPT_CONTEXTS:
            stages.extend(["char_matrix", "polyglot", "script_execution"])
        elif ctx in STYLE_CONTEXTS:
            stages.extend(["char_matrix"])
        elif ctx in URL_CONTEXTS:
            stages.extend(["char_matrix", "url_scheme"])

    if is_post and stored and ctx in (HTML_CONTEXTS | ATTRIBUTE_CONTEXTS):
        stages.append("stored")
        notes.append("POST reflection can persist; stored re-render check is justified")

    reason = (
        f"observed {label}"
        + (f" ({content_type.split(';')[0]})" if content_type else "")
        + "; selected "
        + ", ".join(stages)
    )
    return TestPlan(
        context=ctx,
        stages=stages,
        reason=reason,
        browser_justified=browser,
        executable=bool(executable or executable_ctx),
        inert=inert,
        notes=notes,
    )


__all__ = ["EXECUTABLE_CONTEXTS", "INERT_CONTEXTS", "TestPlan", "build_test_plan"]
