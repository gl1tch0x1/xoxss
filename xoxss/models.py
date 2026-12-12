"""Spec-level data models for XOXSS (Phase 1 modernization).

These types give the modernization spec (`models.py`, `FilterProfile`,
`AttackClass`, `EvidenceGrade`) a precise, tested vocabulary that maps
onto the existing scanner internals (`core.finding.Finding`,
`analysis.per_char.ProbeAnalysis`, `Finding.char_matrix`) without
duplicating them.  `Finding` remains the canonical record; helpers here
derive the spec views (`attack_class_for`, `evidence_grade_for`,
`injection_location_for`, `spec_finding`) for interfaces (MCP/REST),
ingestion, and reporting.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


class CharState(Enum):
    """Survival state of one probed character after reflection."""

    UNENCODED = "unencoded"
    HTML_ENCODED = "html_encoded"
    URL_ENCODED = "url_encoded"
    STRIPPED = "stripped"
    BLOCKED = "blocked"


class AttackClass(Enum):
    """XSS attack-surface classification for a finding."""

    REFLECTED = "reflected"
    STORED = "stored"
    DOM = "dom"
    CSTI = "csti"
    BLIND = "blind"
    GRAPHQL = "graphql"
    SOAP = "soap"


class EvidenceGrade(Enum):
    """How strongly execution/impact was verified.

    Superset of the spec's three grades: `EXECUTION_CONFIRMED` separates
    browser-observed execution from static AST verification so the two are
    never conflated (spec: distinguish static from runtime evidence).
    """

    REFLECTED_UNVERIFIED = "reflected_unverified"
    AST_VERIFIED = "ast_verified"
    EXECUTION_CONFIRMED = "execution_confirmed"
    OOB_CONFIRMED = "oob_confirmed"


class InjectionLocation(Enum):
    """Where the payload is delivered."""

    QUERY = "query"
    FORM = "form"
    MULTIPART = "multipart"
    HEADER = "header"
    COOKIE = "cookie"
    PATH = "path"
    JSON = "json"
    GRAPHQL = "graphql"
    SOAP = "soap"
    FUZZ = "fuzz"


#: Characters every context probe must classify.
PROBE_CHARS: tuple = ("<", ">", '"', "'", "/", "\\", "(", ")")

#: Breakout characters a context needs to become executable markup/code.
REQUIRED_BREAKOUT: Dict[str, tuple] = {
    "html": ("<", ">"),
    "attr_double": ('"', ">"),
    "attr_single": ("'", ">"),
    "attr_unquoted": (">",),
    "script": (";", "(", ")"),
    "style": (";",),
    "comment": ("-", ">"),
    "json": ('"',),
    "url": ("/", "\\"),
}


@dataclass(slots=True)
class FilterProfile:
    """Per-parameter character-survival profile for one injection point."""

    url: str = ""
    parameter: str = ""
    context: str = "unknown"
    states: Dict[str, CharState] = field(default_factory=dict)

    def state_of(self, char: str) -> CharState:
        return self.states.get(char, CharState.STRIPPED)

    def is_blocked_for(self, context: Optional[str] = None) -> bool:
        """Early-exit predicate: this context cannot break out.

        A character counts as usable only when it survived *unencoded*.
        Markup/attribute contexts need *every* required char usable (an
        encoded `<` or closing quote makes tag injection impossible);
        script/style contexts need only *any one* usable separator, so they
        block only when all required chars are inert.
        """
        name = (context or self.context or "").lower()
        required = REQUIRED_BREAKOUT.get(name, ())
        if not required:
            return False
        usable = [
            self.state_of(char) is CharState.UNENCODED for char in required
        ]
        if name in ("script", "style"):
            return not any(usable)
        return not all(usable)

    def unencoded_chars(self) -> str:
        return "".join(
            char for char in PROBE_CHARS if self.state_of(char) is CharState.UNENCODED
        )

    @classmethod
    def from_probe_analysis(cls, analysis: Any, url: str = "", parameter: str = "") -> "FilterProfile":
        """Build from `analysis.per_char.ProbeAnalysis` survival sets."""
        states: Dict[str, CharState] = {}
        for char in getattr(analysis, "surviving_chars", set()) or set():
            states[str(char)] = CharState.UNENCODED
        for char in getattr(analysis, "escaped_chars", set()) or set():
            states.setdefault(str(char), CharState.HTML_ENCODED)
        for char in getattr(analysis, "encoded_chars", set()) or set():
            states.setdefault(str(char), CharState.URL_ENCODED)
        for char in getattr(analysis, "blocked_chars", set()) or set():
            states.setdefault(str(char), CharState.BLOCKED)
        detected = getattr(analysis, "detected_context", None)
        context = getattr(detected, "value", str(detected or "unknown"))
        return cls(url=url, parameter=parameter, context=str(context), states=states)

    @classmethod
    def from_char_matrix(
        cls, matrix: Dict[str, Any], url: str = "", parameter: str = "", context: str = ""
    ) -> "FilterProfile":
        """Bridge the legacy `Finding.char_matrix` status strings."""
        states: Dict[str, CharState] = {}
        for char, status in (matrix or {}).items():
            text = str(status or "").lower()
            if text in ("raw", "unencoded", "survived", "surviving", "verbatim"):
                state = CharState.UNENCODED
            elif "url" in text or "percent" in text:
                state = CharState.URL_ENCODED
            elif "escap" in text or "html" in text or "entity" in text:
                state = CharState.HTML_ENCODED
            elif "block" in text:
                state = CharState.BLOCKED
            else:
                state = CharState.STRIPPED
            states[str(char)] = state
        return cls(url=url, parameter=parameter, context=context, states=states)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "parameter": self.parameter,
            "context": self.context,
            "states": {char: state.value for char, state in sorted(self.states.items())},
            "unencoded_chars": self.unencoded_chars(),
        }


def attack_class_for(finding: Any) -> AttackClass:
    """Map a Finding (or finding-like dict) to its AttackClass."""
    kind = str(getattr(finding, "kind", "") or (finding.get("kind") if isinstance(finding, dict) else "") or "").lower()
    if "graphql" in kind:
        return AttackClass.GRAPHQL
    if "soap" in kind:
        return AttackClass.SOAP
    if kind.startswith("blind") or "blind" in kind:
        return AttackClass.BLIND
    if "template" in kind or "csti" in kind:
        return AttackClass.CSTI
    if kind.startswith("stored"):
        return AttackClass.STORED
    if kind.startswith("dom") or "dom xss" in kind:
        return AttackClass.DOM
    return AttackClass.REFLECTED


def evidence_grade_for(finding: Any) -> EvidenceGrade:
    """Grade verification strength without conflating static vs runtime."""
    oob = getattr(finding, "oob", None)
    if isinstance(finding, dict):
        oob = finding.get("oob") or oob
    if oob:
        return EvidenceGrade.OOB_CONFIRMED
    confidence = str(
        getattr(finding, "confidence", "") or (finding.get("confidence") if isinstance(finding, dict) else "") or ""
    ).lower()
    level = int(
        getattr(finding, "evidence_level", 0)
        or (finding.get("evidence_level") if isinstance(finding, dict) else 0)
        or 0
    )
    if confidence == "confirmed" or level >= 3:
        return EvidenceGrade.EXECUTION_CONFIRMED
    if level >= 2:
        return EvidenceGrade.AST_VERIFIED
    return EvidenceGrade.REFLECTED_UNVERIFIED


_LOCATION_BY_SOURCE = {
    "query": InjectionLocation.QUERY,
    "form": InjectionLocation.FORM,
    "multipart": InjectionLocation.MULTIPART,
    "header": InjectionLocation.HEADER,
    "cookie": InjectionLocation.COOKIE,
    "path": InjectionLocation.PATH,
    "json": InjectionLocation.JSON,
    "graphql": InjectionLocation.GRAPHQL,
    "soap": InjectionLocation.SOAP,
    "fragment": InjectionLocation.QUERY,
    "dom": InjectionLocation.QUERY,
    "api": InjectionLocation.JSON,
    "websocket": InjectionLocation.FUZZ,
    "fuzz": InjectionLocation.FUZZ,
}


def injection_location_for(source: str, kind: str = "") -> InjectionLocation:
    lowered = (source or "").lower()
    if "graphql" in lowered or "graphql" in (kind or "").lower():
        return InjectionLocation.GRAPHQL
    if "soap" in lowered:
        return InjectionLocation.SOAP
    if "multipart" in lowered or "upload" in (kind or "").lower():
        return InjectionLocation.MULTIPART
    return _LOCATION_BY_SOURCE.get(lowered, InjectionLocation.FUZZ)


def spec_finding(finding: Any) -> Dict[str, Any]:
    """Spec-shaped dict view of a Finding for MCP/REST/reporting adapters."""
    getter = (lambda name, default=None: finding.get(name, default)) if isinstance(finding, dict) else (
        lambda name, default=None: getattr(finding, name, default)
    )
    profile = FilterProfile.from_char_matrix(
        dict(getter("char_matrix", {}) or {}),
        url=str(getter("url", "") or ""),
        parameter=str(getter("parameter", "") or ""),
        context=str(getter("context", "") or ""),
    )
    return {
        "finding_id": getter("finding_id", ""),
        "target_url": getter("url", ""),
        "attack_class": attack_class_for(finding).value,
        "injection_point": {
            "location": injection_location_for(
                str(getter("source", "") or ""), str(getter("kind", "") or "")
            ).value,
            "parameter": getter("parameter", ""),
            "node_path": getter("dom_path", "") or getter("sink", "") or "",
        },
        "context": getter("context", ""),
        "filter_profile": profile.to_dict(),
        "evidence_grade": evidence_grade_for(finding).value,
        "confidence": getter("confidence", ""),
        "evidence_level": getter("evidence_level", 0),
        "evidence_state": getter("evidence_state", ""),
        "method": getter("method", ""),
        "poc_type": getter("poc_type", ""),
        "poc_status": getter("poc_status", ""),
        "poc_url": getter("poc_url", ""),
        "validated_at": getter("validated_at", ""),
        "timestamp": getter("timestamp", ""),
    }


__all__ = [
    "PROBE_CHARS",
    "REQUIRED_BREAKOUT",
    "AttackClass",
    "CharState",
    "EvidenceGrade",
    "FilterProfile",
    "InjectionLocation",
    "attack_class_for",
    "evidence_grade_for",
    "injection_location_for",
    "spec_finding",
]
