"""Static DOM source→sink candidate extraction.

Pulled out of :mod:`xoxss.scanner` so the HTML/script heuristics stay
unit-testable without importing the full scan coordinator.
"""

from __future__ import annotations

import importlib.util
import re
import warnings
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urljoin

from xoxss.compat import SELECTOLAX_AVAILABLE, html_scripts
from xoxss.scan.injection import FormField, default_field_value


def _spec_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):  # pragma: no cover - broken installs
        return False


#: Capability flag without paying the bs4 import cost at module load: the
#: parser itself is imported lazily on first use (see :func:`_load_bs4`), so
#: HTTP-only scans that never parse HTML don't pay ~0.5 s of import time.
HAS_BS4 = _spec_available("bs4")

#: Preferred BeautifulSoup backend.  ``lxml`` is several times faster than the
#: pure-Python ``html.parser`` on large pages; fall back when it is absent (or
#: when bs4 cannot use it at runtime, handled in :func:`_soup`).
_BS4_PARSER = "lxml" if _spec_available("lxml") else "html.parser"

_BeautifulSoup: Optional[Any] = None
_bs4_loaded = False


def _load_bs4() -> Optional[Any]:
    """Import BeautifulSoup on first use and normalize its warnings once."""
    global _BeautifulSoup, _bs4_loaded
    if _bs4_loaded:
        return _BeautifulSoup
    _bs4_loaded = True
    try:
        from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning

        try:
            from bs4 import XMLParsedAsHTMLWarning
        except ImportError:  # pragma: no cover - older BeautifulSoup
            XMLParsedAsHTMLWarning = None

        warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)
        if XMLParsedAsHTMLWarning is not None:
            warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
        warnings.filterwarnings("ignore", module=r"bs4(\..*)?")
        _BeautifulSoup = BeautifulSoup
    except Exception:  # pragma: no cover - dependency-free installations
        _BeautifulSoup = None
    return _BeautifulSoup

#: Any parser capable of the script/link harvesting in this module.
HAS_HTML_PARSER = HAS_BS4 or SELECTOLAX_AVAILABLE


DOM_SOURCES = [
    "document.url",
    "document.documenturi",
    "document.baseuri",
    "location.hash",
    "location.search",
    "location.href",
    "location.ancestororigins",
    "document.referrer",
    "window.name",
    "window.opener",
    "document.cookie",
    "localstorage",
    "sessionstorage",
    "history.state",
    "postmessage",
    "event.data",
    "messageevent",
    "urlsearchparams",
    "window.location",
]

DOM_SINKS = [
    ("innerHTML", r"\.innerHTML\s*="),
    ("outerHTML", r"\.outerHTML\s*="),
    ("insertAdjacentHTML", r"insertAdjacentHTML\s*\("),
    ("setHTMLUnsafe", r"\.setHTMLUnsafe\s*\("),
    ("setHTML", r"\.setHTML\s*\("),
    ("parseHTMLUnsafe", r"\.parseHTMLUnsafe\s*\("),
    ("createContextualFragment", r"createContextualFragment\s*\("),
    ("parseFromString", r"\.parseFromString\s*\("),
    ("document.write", r"document\.write\s*\("),
    ("document.writeln", r"document\.writeln\s*\("),
    ("eval", r"\beval\s*\("),
    ("Function", r"\bnew\s+Function\s*\("),
    ("setTimeout", r"\bsetTimeout\s*\("),
    ("setInterval", r"\bsetInterval\s*\("),
    ("location.assign", r"location\.(?:assign|replace)\s*\("),
    ("window.open", r"window\.open\s*\("),
    ("jQuery.html", r"(?:\$|jQuery)\s*\([^)]*\)\s*\.\s*html\s*\("),
    ("jQuery.append", r"(?:\$|jQuery)\s*\([^)]*\)\s*\.\s*(?:append|prepend|after|before)\s*\("),
    ("jQuery.parseHTML", r"(?:\$|jQuery)\.parseHTML\s*\("),
    ("jQuery.globalEval", r"(?:\$|jQuery)\.globalEval\s*\("),
    ("execCommand", r"execCommand\s*\(\s*['\"]insertHTML"),
    ("importScripts", r"importScripts\s*\("),
    ("Worker", r"new\s+(?:Shared)?Worker\s*\("),
    ("setAttribute", r"\.setAttribute\s*\(\s*['\"](?:href|src|srcdoc|action|formaction|style|on\w+)['\"]"),
    ("srcdoc", r"\.srcdoc\s*="),
]


@dataclass
class DomScript:
    url: str
    content: str
    inline: bool = True


def _soup_parser() -> str:
    """Name of the BeautifulSoup backend in use (diagnostics/tests)."""
    return _BS4_PARSER


def _soup(html_text: str) -> Any:
    """Parse HTML, raising a clear error when BeautifulSoup is unavailable."""
    soup_class = _load_bs4()
    if soup_class is None:
        raise RuntimeError("beautifulsoup4 is required: pip install -r requirements.txt")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return soup_class(html_text, _BS4_PARSER)
        except Exception:
            if _BS4_PARSER == "html.parser":
                raise
            # lxml spec-present but unusable in this bs4 build: same trees,
            # just slower — degrade instead of failing the parse.
            return soup_class(html_text, "html.parser")


def extract_scripts(base_url: str, html_text: str) -> List[DomScript]:
    # selectolax fast path: pull src/content without building a full soup.
    fast = html_scripts(html_text)
    if fast is not None:
        return [
            DomScript(
                url=urljoin(base_url, item["src"]) if item["src"] else base_url,
                content="" if item["src"] else item.get("content", ""),
                inline=not item["src"],
            )
            for item in fast
            if item.get("src") or item.get("content")
        ]
    if not HAS_BS4:
        return []
    soup = _soup(html_text)
    scripts: List[DomScript] = []
    for tag in soup.find_all("script"):
        src = tag.get("src")
        if isinstance(src, str) and src:
            scripts.append(DomScript(url=urljoin(base_url, src), content="", inline=False))
        elif tag.string:
            scripts.append(DomScript(url=base_url, content=tag.string, inline=True))
    return scripts


def static_dom_candidates(scripts: Sequence[DomScript]) -> List[Dict[str, str]]:
    from xoxss.analysis.framework_sinks import (
        is_framework_internal_sink,
        is_sanitizer_barrier,
        is_static_or_feature_detection,
        is_third_party_analytics,
    )

    candidates: List[Dict[str, str]] = []
    for script in scripts:
        content = script.content or ""
        if not content:
            continue
        if is_third_party_analytics(script.url or "", content):
            continue

        for sink_name, sink_re in DOM_SINKS:
            for match in re.finditer(sink_re, content, re.IGNORECASE):
                snippet = re.sub(
                    r"\s+",
                    " ",
                    content[max(0, match.start() - 80) : match.end() + 120],
                )

                if is_static_or_feature_detection(snippet):
                    continue
                if is_framework_internal_sink(content, snippet, match.start()):
                    continue

                local_window = content[max(0, match.start() - 300) : match.end() + 120]
                lowered_window = local_window.lower()
                source = next((src for src in DOM_SOURCES if src in lowered_window), "")
                if not source:
                    continue

                sanitized, _ = is_sanitizer_barrier(local_window)
                if sanitized:
                    continue

                candidates.append(
                    {
                        "source": source,
                        "sink": sink_name,
                        "script": script.url,
                        "snippet": snippet,
                    }
                )
                break
    return candidates


def has_dom_sink(content: str) -> bool:
    return any(re.search(pattern, content, re.IGNORECASE) for _, pattern in DOM_SINKS)


def parse_form(form: Any, page_url: str) -> Tuple[str, str, Dict[str, FormField]]:
    action = urljoin(page_url, form.get("action") or page_url)
    method = (form.get("method") or "get").strip().lower()
    fields: Dict[str, FormField] = {}

    for element in form.find_all(["input", "textarea", "select"]):
        name = element.get("name")
        if not name:
            continue
        tag = element.name.lower()
        field_type = (element.get("type") or ("text" if tag == "input" else tag)).lower()
        if tag == "input" and field_type in ("submit", "button", "reset", "image", "file"):
            continue
        if tag == "input" and field_type in ("checkbox", "radio") and not element.has_attr("checked"):
            continue
        if tag == "select":
            option = element.find("option", selected=True) or element.find("option")
            value = ""
            if option is not None:
                value = option.get("value", option.get_text(strip=True))
        elif tag == "textarea":
            value = element.get_text()
        else:
            value = element.get("value")
            if value is None:
                value = default_field_value(field_type, name)
        fields[name] = FormField(name=name, value=value, type=field_type, tag=tag)

    return action, method, fields


__all__ = [
    "DOM_SINKS",
    "DOM_SOURCES",
    "HAS_BS4",
    "HAS_HTML_PARSER",
    "DomScript",
    "extract_scripts",
    "has_dom_sink",
    "parse_form",
    "static_dom_candidates",
]
