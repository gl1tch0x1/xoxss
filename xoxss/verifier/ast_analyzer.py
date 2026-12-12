"""HTML placement classification + JS sink analysis + CSTI detection.

Capability contract (verified in-environment):
- `tree_sitter` + `tree_sitter_javascript` are installed → real CST walk.
  When absent, a deterministic regex fallback runs instead (never a guess:
  `JSAnalysis.parser_used` records which path produced the result).
- `selectolax`/`lxml` are absent; placement classification therefore uses
  a raw-text scanner (quote/comment/script/tag context from the byte
  stream), which is the only approach that preserves attribute quote
  style — DOM parsers normalize quotes away.
- CSTI delegates to the existing `TemplateInjectionDetector` when
  importable, with a regex expression finder as fallback.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from xoxss.models import EvidenceGrade, FilterProfile

_MAX_JS_NODES = 10_000

_SINK_CALLS = {
    "eval",
    "Function",
    "setTimeout",
    "setInterval",
}

_REGEX_SINKS: List[tuple] = [
    (r"\beval\s*\(", "eval"),
    (r"\bFunction\s*\(", "Function"),
    (r"\bsetTimeout\s*\(\s*['\"`]", "setTimeout(string)"),
    (r"\bsetInterval\s*\(\s*['\"`]", "setInterval(string)"),
    (r"\.innerHTML\s*=", "innerHTML assignment"),
    (r"\.outerHTML\s*=", "outerHTML assignment"),
    (r"\binsertAdjacentHTML\s*\(", "insertAdjacentHTML"),
    (r"\bdocument\.write(?:ln)?\s*\(", "document.write"),
    (r"dangerouslySetInnerHTML", "dangerouslySetInnerHTML"),
    (r"""['"`]\s*javascript:""", "javascript: URI"),
]

_URI_ATTRS = {"href", "src", "action", "formaction", "xlink:href", "data"}


@dataclass(slots=True)
class Placement:
    kind: str = "absent"  # text|comment|script|style|attr_double|attr_single|attr_unquoted|uri_attribute|tag_name|template|absent
    tag: str = ""
    attribute: str = ""
    quote: str = ""
    snippet: str = ""


@dataclass(slots=True)
class SinkHit:
    kind: str
    callee: str = ""
    snippet: str = ""
    line: int = 0


@dataclass(slots=True)
class JSAnalysis:
    sinks: List[SinkHit] = field(default_factory=list)
    string_literals: List[str] = field(default_factory=list)
    parser_used: str = "regex"


def classify_placement(html: str, marker: str) -> Placement:
    """Classify exactly where `marker` landed in the raw response text."""
    text = html or ""
    idx = text.find(marker) if marker else -1
    if idx < 0:
        return Placement(kind="absent")
    prefix = text[:idx]
    snippet = text[max(0, idx - 40): idx + len(marker) + 40]

    lowered = prefix.lower()
    if lowered.rfind("<!--") > lowered.rfind("-->"):
        return Placement(kind="comment", snippet=snippet)

    script_open = lowered.rfind("<script")
    script_close = lowered.rfind("</script")
    if script_open > script_close and script_open >= 0:
        segment = prefix[script_open:]
        single = len(re.findall(r"(?<!\\)'", segment)) % 2 == 1
        double = len(re.findall(r'(?<!\\)"', segment)) % 2 == 1
        quote = "'" if single else '"' if double else ""
        kind = "script_string" if quote else "script"
        return Placement(kind=kind, tag="script", quote=quote, snippet=snippet)

    style_open = lowered.rfind("<style")
    style_close = lowered.rfind("</style")
    if style_open > style_close and style_open >= 0:
        return Placement(kind="style", tag="style", snippet=snippet)

    # Template expression: nearest opener without its closer before marker.
    template_open = max(prefix.rfind("{{"), prefix.rfind("${"), prefix.rfind("<%"), prefix.rfind("#{"))
    if template_open >= 0:
        closers = [prefix.find(c, template_open) for c in ("}}", "}", "%>", "}")]
        nearest_close = min((c for c in closers if c >= 0), default=-1)
        if nearest_close < 0 or template_open > nearest_close:
            return Placement(kind="template", snippet=snippet)

    tag_start = prefix.rfind("<")
    tag_end = prefix.rfind(">")
    if tag_start > tag_end and tag_start >= 0:
        segment = prefix[tag_start:]
        tag_match = re.match(r"<\s*([A-Za-z][\w-]*)", segment)
        tag_name = (tag_match.group(1).lower() if tag_match else "")
        attr_match = re.search(r"""([\w:-]+)\s*=\s*("[^"]*|'[^']*|[^\s>]*)$""", segment)
        if attr_match:
            attr = attr_match.group(2)
            attr_name = attr_match.group(1).lower()
            quote = '"' if attr.startswith('"') else "'" if attr.startswith("'") else ""
            if attr_name in _URI_ATTRS:
                return Placement(
                    kind="uri_attribute", tag=tag_name, attribute=attr_name,
                    quote=quote, snippet=snippet,
                )
            kind = "attr_double" if quote == '"' else "attr_single" if quote == "'" else "attr_unquoted"
            return Placement(kind=kind, tag=tag_name, attribute=attr_name, quote=quote, snippet=snippet)
        if re.match(r"<\s*/?\s*[\w-]*$", segment):
            return Placement(kind="tag_name", tag=tag_name, snippet=snippet)

    return Placement(kind="text", snippet=snippet)


def _line_of(source: str, offset: int) -> int:
    return source.count("\n", 0, max(0, offset)) + 1


def _analyze_js_tree_sitter(source: str, marker: str) -> Optional[JSAnalysis]:
    try:
        import tree_sitter
        import tree_sitter_javascript as tsj
    except Exception:
        return None
    try:
        parser = tree_sitter.Parser()
        parser.language = tree_sitter.Language(tsj.language())
        tree = parser.parse(source.encode("utf-8", "replace"))
    except Exception:
        return None
    analysis = JSAnalysis(parser_used="tree-sitter")
    budget = [_MAX_JS_NODES]

    def visit(node: Any) -> None:
        if budget[0] <= 0:
            return
        budget[0] -= 1
        node_text = node.text.decode("utf-8", "replace") if node.text else ""
        if node.type == "string" and marker and marker in node_text:
            if len(analysis.string_literals) < 25:
                analysis.string_literals.append(node_text[:200])
        if node.type == "call_expression" and node.children:
            callee = node.children[0].text.decode("utf-8", "replace") if node.children[0].text else ""
            tail = callee.rsplit(".", 1)[-1]
            if tail in _SINK_CALLS or callee in ("document.write", "document.writeln"):
                analysis.sinks.append(SinkHit(
                    kind=tail or callee, callee=callee,
                    snippet=node_text[:160], line=node.start_point[0] + 1,
                ))
            elif tail in ("insertAdjacentHTML", "write", "writeln") and "document" in callee:
                analysis.sinks.append(SinkHit(
                    kind=tail, callee=callee, snippet=node_text[:160],
                    line=node.start_point[0] + 1,
                ))
        if node.type == "assignment_expression" and node.children:
            left = node.children[0].text.decode("utf-8", "replace") if node.children[0].text else ""
            for prop in ("innerHTML", "outerHTML"):
                if left.endswith("." + prop):
                    analysis.sinks.append(SinkHit(
                        kind=f"{prop} assignment", callee=left,
                        snippet=node_text[:160], line=node.start_point[0] + 1,
                    ))
        if "dangerouslySetInnerHTML" in node_text and node.type == "pair":
            analysis.sinks.append(SinkHit(
                kind="dangerouslySetInnerHTML", snippet=node_text[:160],
                line=node.start_point[0] + 1,
            ))
        for child in node.children:
            visit(child)

    visit(tree.root_node)
    return analysis


def _analyze_js_regex(source: str, marker: str) -> JSAnalysis:
    analysis = JSAnalysis(parser_used="regex")
    for pattern, kind in _REGEX_SINKS:
        for match in re.finditer(pattern, source):
            analysis.sinks.append(SinkHit(
                kind=kind, snippet=match.group(0)[:80],
                line=_line_of(source, match.start()),
            ))
            if len(analysis.sinks) >= 50:
                break
    if marker:
        for match in re.finditer(r"""(['"`])(?:(?!\1).){0,200}\1""", source):
            if marker in match.group(0):
                analysis.string_literals.append(match.group(0)[:200])
                if len(analysis.string_literals) >= 25:
                    break
    return analysis


def analyze_js(source: str, *, marker: str = "", use_tree_sitter: bool = True) -> JSAnalysis:
    """Detect executable sinks + marker-bearing string literals in JS."""
    if use_tree_sitter:
        analyzed = _analyze_js_tree_sitter(source or "", marker)
        if analyzed is not None:
            return analyzed
    return _analyze_js_regex(source or "", marker)


_CSTI_PATTERNS = [
    (r"\{\{[^}]{1,200}\}\}", "mustache/handlebars"),
    (r"\$\{[^}]{1,200}\}", "template-literal"),
    (r"<%[-=]?[^%]{1,200}%>", "ejs/erb"),
    (r"#\{[^}]{1,200}\}", "pug/coffee"),
    (r"\[\[[^\]]{1,200}\]\]", "wiki/bracket"),
]


def detect_csti(text: str, url: str = "") -> List[Dict[str, Any]]:
    """Detect client-side template injection expressions in text.

    Delegates to the existing TemplateInjectionDetector when importable;
    otherwise falls back to delimiter expression extraction.
    """
    body = text or ""
    try:
        from xoxss.analysis.template_injection import TemplateInjectionDetector

        found = TemplateInjectionDetector().scan_for_template_injection(body, url or "https://target.test/")
        results: List[Dict[str, Any]] = []
        for item in found or []:
            framework = getattr(item, "framework", None)
            results.append({
                "framework": getattr(framework, "value", str(framework or "generic")),
                "expression": str(getattr(item, "payload", "") or "")[:200],
                "severity": str(getattr(item, "severity", "medium") or "medium"),
                "confidence": getattr(item, "confidence", None),
                "parser": "template_injection",
            })
        if results:
            return results
    except Exception:
        pass
    results = []
    for pattern, label in _CSTI_PATTERNS:
        for match in re.finditer(pattern, body):
            results.append({
                "framework": label,
                "expression": match.group(0)[:200],
                "severity": "medium",
                "confidence": None,
                "parser": "regex",
            })
            if len(results) >= 25:
                return results
    return results


_EXECUTABLE_PLACEMENTS = {
    "text", "attr_double", "attr_single", "attr_unquoted",
    "uri_attribute", "script", "script_string", "template", "tag_name",
}


def grade_evidence(
    placement: Placement, profile: Optional[FilterProfile], js: Optional[JSAnalysis] = None
) -> EvidenceGrade:
    """Grade static evidence: executable placement + unblocked breakout → AST_VERIFIED."""
    if placement.kind in ("absent", "comment", "style"):
        return EvidenceGrade.REFLECTED_UNVERIFIED
    if placement.kind not in _EXECUTABLE_PLACEMENTS:
        return EvidenceGrade.REFLECTED_UNVERIFIED
    context = {
        "attr_double": "attr_double",
        "attr_single": "attr_single",
        "attr_unquoted": "attr_unquoted",
        "script": "script",
        "script_string": "script",
        "uri_attribute": "url",
        "template": "html",
    }.get(placement.kind, "html")
    if profile is not None and profile.is_blocked_for(context):
        return EvidenceGrade.REFLECTED_UNVERIFIED
    if js is not None and js.sinks:
        return EvidenceGrade.AST_VERIFIED
    return EvidenceGrade.AST_VERIFIED


__all__ = [
    "JSAnalysis",
    "Placement",
    "SinkHit",
    "analyze_js",
    "classify_placement",
    "detect_csti",
    "grade_evidence",
]
