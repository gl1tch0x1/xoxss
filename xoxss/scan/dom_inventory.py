"""Static DOM attack-surface inventory for JavaScript bundles.

Extracted from the techniques behind the disclosed-report corpus: before
fuzzing payloads, enumerate *sources* (location, storage, postMessage,
clipboard, window.name, referrer…) and *sinks* (`innerHTML`, `document.write`,
`$.html()`, …) in the page's scripts, note which postMessage listeners lack
origin validation, which globals are read-but-never-assigned (DOM-clobbering
candidates), where `script.src` is assigned from data (JSONP/CSP gadgets),
and which JSONP-ish endpoints the code references.  Pure regex/brace
analysis over already-fetched script text — no network, no execution.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Sequence


from xoxss.analysis.proto_pollution import PrototypePollutionDetector


@dataclass
class DomSurface:
    url: str
    sources: List[Dict[str, object]] = field(default_factory=list)
    sinks: List[Dict[str, object]] = field(default_factory=list)
    postmessage_listeners: List[Dict[str, object]] = field(default_factory=list)
    clobber_candidates: List[Dict[str, object]] = field(default_factory=list)
    jsonp_endpoints: List[str] = field(default_factory=list)
    script_src_sinks: List[Dict[str, object]] = field(default_factory=list)
    clipboard_handlers: List[Dict[str, object]] = field(default_factory=list)
    csp_gadget_pages: List[Dict[str, object]] = field(default_factory=list)
    sanitizers: List[Dict[str, object]] = field(default_factory=list)
    pp_candidates: List[Dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "url": self.url,
            "sources": self.sources,
            "sinks": self.sinks,
            "postmessage_listeners": self.postmessage_listeners,
            "clobber_candidates": self.clobber_candidates,
            "jsonp_endpoints": self.jsonp_endpoints,
            "script_src_sinks": self.script_src_sinks,
            "clipboard_handlers": self.clipboard_handlers,
            "csp_gadget_pages": self.csp_gadget_pages,
            "sanitizers": self.sanitizers,
            "pp_candidates": self.pp_candidates,
        }

    @property
    def has_postmessage_listener(self) -> bool:
        return bool(self.postmessage_listeners)

    @property
    def has_unchecked_postmessage_listener(self) -> bool:
        return any(not bool(item.get("origin_checked")) for item in self.postmessage_listeners)


_SOURCE_PATTERNS = (
    ("location.hash", re.compile(r"location\s*\.\s*hash\b")),
    ("location.search", re.compile(r"location\s*\.\s*search\b")),
    ("location.href", re.compile(r"location\s*\.\s*href\b")),
    ("document.referrer", re.compile(r"document\s*\.\s*referrer\b")),
    ("document.URL", re.compile(r"document\s*\.\s*URL\b")),
    ("window.name", re.compile(r"window\s*\.\s*name\b")),
    ("localStorage", re.compile(r"localStorage\s*\.\s*(?:getItem|key)\s*\(")),
    ("sessionStorage", re.compile(r"sessionStorage\s*\.\s*(?:getItem|key)\s*\(")),
    ("document.cookie", re.compile(r"document\s*\.\s*cookie\b")),
    ("postMessage.data", re.compile(r"\b(?:event|e|evt|message)\s*\.\s*data\b")),
    ("clipboardData", re.compile(r"clipboardData\s*\.\s*(?:getData|types)")),
    ("URLSearchParams(location)", re.compile(r"URLSearchParams\s*\(\s*(?:location|window\.location)")),
    ("DOMParser", re.compile(r"new\s+DOMParser\s*\(")),
    ("srcdoc", re.compile(r"\.srcdoc\b")),
)

_SINK_PATTERNS = (
    ("innerHTML", re.compile(r"\.innerHTML\s*=(?!=)")),
    ("outerHTML", re.compile(r"\.outerHTML\s*=(?!=)")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document.write", re.compile(r"document\s*\.\s*write(?:ln)?\s*\(")),
    ("jquery.html()", re.compile(r"\.\s*html\s*\(")),
    ("eval", re.compile(r"(?<![\w$])eval\s*\(")),
    ("Function constructor", re.compile(r"new\s+Function\s*\(")),
    ("setTimeout(string)", re.compile(r"setTimeout\s*\(\s*['\"]")),
    ("location assignment", re.compile(r"(?:window\.)?location(?:\.href)?\s*=(?!=)")),
    ("form.action", re.compile(r"\.action\s*=(?!=)")),
    ("src assignment", re.compile(r"\.\s*src\s*=(?!=)")),
    ("href assignment", re.compile(r"\.\s*href\s*=(?!=)")),
    ("setAttribute(href/src)", re.compile(r"setAttribute\s*\(\s*['\"](?:href|src|xlink:href)['\"]")),
)

# Globals that are always defined by the platform; never clobber candidates.
_BUILTIN_GLOBALS = frozenset(
    {
        "location", "document", "window", "navigator", "console", "Math", "JSON",
        "Object", "Array", "String", "Number", "Boolean", "Symbol", "Promise",
        "Error", "RegExp", "Date", "Map", "Set", "WeakMap", "WeakSet", "Proxy",
        "Reflect", "Intl", "URL", "URLSearchParams", "history", "screen",
        "localStorage", "sessionStorage", "performance", "crypto", "fetch",
        "alert", "confirm", "prompt", "parseInt", "parseFloat", "isNaN",
        "encodeURIComponent", "decodeURIComponent", "setTimeout", "setInterval",
        "clearTimeout", "clearInterval", "requestAnimationFrame", "getComputedStyle",
        "scrollTo", "open", "close", "print", "stop", "focus", "blur",
        "addEventListener", "removeEventListener", "dispatchEvent", "postMessage",
        "btoa", "atob", "undefined", "NaN", "Infinity", "globalThis", "self",
        "parent", "top", "opener", "frames", "length", "name", "origin",
    }
)

_GLOBAL_READ_RE = re.compile(r"\bwindow\s*\.\s*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)")
_GLOBAL_ASSIGN_RE = re.compile(r"\bwindow\s*\.\s*([A-Za-z_$][\w$]*)\s*(?:=(?!=)|\|\|=|&&=)")
_DECL_RE = re.compile(r"\b(?:var|let|const|function)\s+([A-Za-z_$][\w$]*)")
_SCRIPT_SRC_RE = re.compile(r"\.\s*src\s*=(?!=)\s*([^;\n]{0,120})")
_URL_IN_JS_RE = re.compile(r"['\"`](/[A-Za-z0-9_\-./]+(?:\?[A-Za-z0-9_\-./=&%]*)?)['\"`]")
_MESSAGE_LISTENER_RE = re.compile(
    r"(?:addEventListener\s*\(\s*['\"]message['\"]|onmessage\s*=)"
)
_CLIPBOARD_RE = re.compile(r"clipboardData\s*\.\s*getData\s*\(\s*['\"]([^'\"]+)['\"]")
_PASTE_RE = re.compile(r"addEventListener\s*\(\s*['\"]paste['\"]")

# Sanitizer fingerprints (presence + version + risky config keys near the
# sanitize call).  Config-audit leads, not findings by themselves.
_SANITIZER_PATTERNS = (
    ("DOMPurify", re.compile(r"DOMPurify")),
    ("sanitize-html", re.compile(r"sanitize[- ]?html|sanitizeHtml", re.I)),
    ("js-xss", re.compile(r"filterXSS|js-xss")),
)
_SANITIZER_VERSION_RE = re.compile(r"version\s*[:=]\s*['\"](\d+\.\d+\.\d+)['\"]")
_SANITIZE_CALL_RE = re.compile(r"\.sanitize\s*\(")
_SANITIZER_CONFIG_KEYS = (
    "SAFE_FOR_XML", "SAFE_FOR_TEMPLATES", "ADD_TAGS", "ADD_ATTR", "FORBID_TAGS",
    "FORBID_ATTR", "ALLOWED_TAGS", "ALLOWED_ATTR", "USE_PROFILES",
    "CUSTOM_ELEMENT_HANDLING", "ALLOW_UNKNOWN_PROTOCOLS", "ADD_URI_SAFE_ATTR",
    "ADD_DATA_URI_TAGS", "WHOLE_DOCUMENT", "IN_PLACE", "RETURN_DOM",
    "SANITIZE_DOM", "SANITIZE_NAMED_PROPS",
)


def _detect_sanitizers(content: str, script_url: str) -> List[Dict[str, object]]:
    found: List[Dict[str, object]] = []
    for name, pattern in _SANITIZER_PATTERNS:
        match = pattern.search(content)
        if not match:
            continue
        version = ""
        if name == "DOMPurify":
            version_match = _SANITIZER_VERSION_RE.search(content, max(0, match.start() - 200), match.start() + 600)
            if version_match:
                version = version_match.group(1)
        flags: List[str] = []
        call = _SANITIZE_CALL_RE.search(content, match.start())
        if call:
            options_text = content[call.start() : call.start() + 2000]
            flags = [key for key in _SANITIZER_CONFIG_KEYS if key in options_text]
        found.append(
            {
                "name": name,
                "version": version,
                "url": script_url,
                "line": _line_of(content, match.start()),
                "config_flags": flags,
                "safe_for_xml_off": bool(flags and "SAFE_FOR_XML" in flags and re.search(r"SAFE_FOR_XML\s*:\s*false", content)),
            }
        )
    return found


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _brace_body(text: str, start: int, limit: int = 4000) -> str:
    """Return the brace-delimited body following ``start`` (best effort)."""
    brace = text.find("{", start, start + 200)
    if brace < 0:
        return text[start : start + limit]
    depth = 0
    for index in range(brace, min(len(text), brace + limit)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[brace : index + 1]
    return text[brace : brace + limit]


def _origin_checked(body: str) -> bool:
    """Heuristic: does the handler compare/check the message origin?"""
    if ".origin" not in body:
        return False
    return bool(
        re.search(
            r"\.origin\s*(?:===|!==|==|!=|\)|\.includes\(|\.indexOf\(|\.startsWith\(|\.endsWith\()"
            r"|\.(?:includes|indexOf|startsWith|endsWith)\s*\(|allowed|whitelist|trusted",
            body,
        )
    )


def analyze_js_surface(page_url: str, scripts: Sequence[object]) -> DomSurface:
    """Inventory sources/sinks/listeners across ``scripts``.

    ``scripts`` are DomScript-like objects with ``url`` and ``content``
    attributes (the shape ``detection.dom_static.extract_scripts`` returns).
    """
    surface = DomSurface(url=page_url)
    assigned_globals = set(_BUILTIN_GLOBALS)
    clobber_reads: Dict[tuple, Dict[str, object]] = {}
    seen_endpoints = set()
    pp_detector = PrototypePollutionDetector()

    for script in scripts:
        content = getattr(script, "content", "") or ""
        script_url = str(getattr(script, "url", "") or page_url)
        if not content:
            continue

        for name, pattern in _SOURCE_PATTERNS:
            for match in pattern.finditer(content):
                surface.sources.append(
                    {"kind": name, "url": script_url, "line": _line_of(content, match.start())}
                )
        for name, pattern in _SINK_PATTERNS:
            for match in pattern.finditer(content):
                surface.sinks.append(
                    {"kind": name, "url": script_url, "line": _line_of(content, match.start())}
                )

        for match in _MESSAGE_LISTENER_RE.finditer(content):
            body = _brace_body(content, match.start())
            surface.postmessage_listeners.append(
                {
                    "url": script_url,
                    "line": _line_of(content, match.start()),
                    "origin_checked": _origin_checked(body),
                }
            )

        for match in _CLIPBOARD_RE.finditer(content):
            surface.clipboard_handlers.append(
                {
                    "url": script_url,
                    "line": _line_of(content, match.start()),
                    "mime": match.group(1),
                }
            )
        if not surface.clipboard_handlers:
            paste_match = _PASTE_RE.search(content)
            if paste_match:
                surface.clipboard_handlers.append(
                    {"url": script_url, "line": _line_of(content, paste_match.start()), "mime": ""}
                )

        for match in _GLOBAL_ASSIGN_RE.finditer(content):
            assigned_globals.add(match.group(1))
        for match in _DECL_RE.finditer(content):
            assigned_globals.add(match.group(1))
        for match in _GLOBAL_READ_RE.finditer(content):
            global_name, prop = match.group(1), match.group(2)
            key = (global_name, prop, script_url)
            clobber_reads.setdefault(
                key,
                {
                    "global": global_name,
                    "property": prop,
                    "url": script_url,
                    "line": _line_of(content, match.start()),
                },
            )

        for match in _SCRIPT_SRC_RE.finditer(content):
            surface.script_src_sinks.append(
                {
                    "url": script_url,
                    "line": _line_of(content, match.start()),
                    "rhs": match.group(1).strip()[:120],
                }
            )

        for match in _URL_IN_JS_RE.finditer(content):
            candidate = match.group(1)
            lowered = candidate.lower()
            if "callback" in lowered or "jsonp" in lowered or "/jsonp" in lowered:
                if candidate not in seen_endpoints:
                    seen_endpoints.add(candidate)
                    surface.jsonp_endpoints.append(candidate)

    surface.clobber_candidates = [
        read
        for (global_name, _prop, _url), read in sorted(clobber_reads.items())
        if global_name not in assigned_globals
    ]

    # CSP-gadget sink pages: a script.src assignment whose RHS mentions a
    # URLSearchParams/param read or a JSONP-ish endpoint string.
    surface.sanitizers = [
        item
        for script in scripts
        for item in _detect_sanitizers(getattr(script, "content", "") or "", str(getattr(script, "url", "") or page_url))
    ]
    surface.pp_candidates = []
    for script in scripts:
        content = getattr(script, "content", "") or ""
        if not content:
            continue
        try:
            analysis = pp_detector.detect_prototype_pollution(
                content, str(getattr(script, "url", "") or page_url)
            )
        except Exception:
            continue
        if analysis.has_pollution_sources:
            surface.pp_candidates.append(
                {
                    "url": str(getattr(script, "url", "") or page_url),
                    "sources": [source.value for source in analysis.pollution_sources],
                    "gadgets": list(analysis.gadgets),
                    "frameworks": list(analysis.frameworks),
                    "confidence": analysis.confidence,
                }
            )
    for sink in surface.script_src_sinks:
        rhs = str(sink.get("rhs") or "")
        if "callback" in rhs or "jsonp" in rhs or "location.search" in rhs or "URLSearchParams" in rhs:
            surface.csp_gadget_pages.append(sink)

    return surface


__all__ = [
    "DomSurface",
    "analyze_js_surface",
]
