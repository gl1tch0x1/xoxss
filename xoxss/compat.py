"""Optional acceleration backends with honest capability detection.

The scanner never *requires* a fast parser or serializer: every helper in
this module has a stdlib fallback and the capability flags are computed at
import time.  When the optional packages are installed (``pip install
'xoxss[fast]'``) the hot paths use them transparently:

- **orjson** — JSON decode/encode for ingestion, the REST API and reports.
- **lxml** — XML parsing for SOAP/WSDL envelopes (with entity/DTD
  resolution disabled); ``xml.etree`` is the fallback.
- **selectolax** — fast HTML script/link harvesting in the crawler;
  BeautifulSoup remains the fallback (and the DOM analyzer still needs it
  for full form/sink inspection).
- **pydantic** — request validation for the REST interface when present;
  hand-written validation otherwise.

``httpx`` is reported for completeness (see ``xoxss.transport``) but is
deliberately *not* a substitute for ``HttpEngine``: the engine is where
per-wire budgets, scope checks, credential pinning and rate limiting live,
so swapping the transport would bypass the safety contract.  ``httpx`` is
therefore only an optional dependency of adapters that explicitly request
it, never the scanner's default transport.
"""

from __future__ import annotations

import importlib.util
import json
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional


def _available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):  # pragma: no cover - broken installs
        return False


HTTPX_AVAILABLE = _available("httpx")
ORJSON_AVAILABLE = _available("orjson")
LXML_AVAILABLE = _available("lxml")
SELECTOLAX_AVAILABLE = _available("selectolax")
PYDANTIC_AVAILABLE = _available("pydantic")

try:  # pragma: no cover - exercised only when the extra is installed
    import orjson as _orjson
except Exception:  # pragma: no cover
    _orjson = None  # type: ignore[assignment]

try:  # pragma: no cover - exercised only when the extra is installed
    from lxml import etree as _lxml_etree  # type: ignore
except Exception:  # pragma: no cover
    _lxml_etree = None  # type: ignore[assignment]

try:  # pragma: no cover - exercised only when the extra is installed
    from selectolax.parser import HTMLParser as _SelectolaxParser  # type: ignore
except Exception:  # pragma: no cover
    _SelectolaxParser = None  # type: ignore[assignment]

#: JSON backend label for diagnostics/tests.
JSON_BACKEND = "orjson" if _orjson is not None else "stdlib"
XML_BACKEND = "lxml" if _lxml_etree is not None else "stdlib"
HTML_BACKEND = "selectolax" if _SelectolaxParser is not None else "bs4"


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def json_loads(data: Any) -> Any:
    """Decode JSON from ``str``/``bytes`` using orjson when available."""
    if _orjson is not None:
        try:
            return _orjson.loads(data)
        except TypeError:  # pragma: no cover - orjson type mismatch
            pass
    if isinstance(data, (bytes, bytearray, memoryview)):
        data = bytes(data).decode("utf-8", "replace")
    return json.loads(data)


def json_dumps(
    value: Any,
    *,
    indent: Optional[int] = None,
    ensure_ascii: bool = False,
    sort_keys: bool = False,
    default: Optional[Callable[[Any], Any]] = None,
    separators: Optional[tuple] = None,
) -> str:
    """Encode JSON using orjson when available, falling back to stdlib.

    ``orjson`` always emits UTF-8 and has no ``ensure_ascii`` switch; the
    ``ensure_ascii``/``separators`` arguments are honoured only by the
    stdlib fallback.  Unsupported object types fall back automatically.
    """
    if _orjson is not None:
        option = 0
        if indent:
            option |= _orjson.OPT_INDENT_2
        if sort_keys:
            option |= _orjson.OPT_SORT_KEYS
        if ensure_ascii:  # orjson has no escaping mode; use stdlib for parity
            option = -1
        if option >= 0:
            try:
                return _orjson.dumps(value, default=default, option=option).decode("utf-8")
            except (TypeError, ValueError):  # pragma: no cover - unsupported types
                pass
    kwargs: Dict[str, Any] = {
        "ensure_ascii": ensure_ascii,
        "sort_keys": sort_keys,
    }
    if indent is not None:
        kwargs["indent"] = indent
    if default is not None:
        kwargs["default"] = default
    if separators is not None:
        kwargs["separators"] = separators
    return json.dumps(value, **kwargs)


# ---------------------------------------------------------------------------
# XML
# ---------------------------------------------------------------------------

MAX_XML_BYTES = 1_000_000


def xml_fromstring(text: str, *, max_bytes: int = MAX_XML_BYTES) -> Any:
    """Parse XML with entity/DTD expansion disabled.

    DOCTYPE/ENTITY declarations are rejected outright (XXE / billion
    laughs) before either parser sees the document.  lxml additionally
    disables network access and DTD loading.
    """
    raw = (text or "").strip()
    if len(raw.encode("utf-8", "replace")) > max_bytes:
        raise ValueError(f"XML document exceeds {max_bytes} byte cap")
    lowered = raw.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError("XML with DOCTYPE/ENTITY declarations is rejected")
    if _lxml_etree is not None:
        parser = _lxml_etree.XMLParser(
            resolve_entities=False,
            no_network=True,
            load_dtd=False,
            huge_tree=False,
            recover=False,
        )
        return _lxml_etree.fromstring(raw.encode("utf-8", "replace"), parser=parser)
    return ET.fromstring(raw)


def xml_tostring(root: Any) -> str:
    """Serialize an XML element back to text."""
    if _lxml_etree is not None and hasattr(root, "getroottree"):
        return _lxml_etree.tostring(root, encoding="unicode")
    return ET.tostring(root, encoding="unicode")


def xml_localname(tag: Any) -> str:
    """Best-effort local name for namespaced tags and comment nodes."""
    if not isinstance(tag, str):
        return ""
    if tag.startswith("{"):
        return tag.rsplit("}", 1)[-1]
    return tag.rsplit(":", 1)[-1]


# ---------------------------------------------------------------------------
# HTML (selectolax fast path)
# ---------------------------------------------------------------------------

def html_scripts(html_text: str) -> Optional[List[Dict[str, str]]]:
    """Return ``[{src, content}]`` for ``<script>`` tags via selectolax.

    Returns ``None`` when selectolax is unavailable so callers can fall
    back to the BeautifulSoup path.
    """
    if _SelectolaxParser is None:
        return None
    try:
        tree = _SelectolaxParser(html_text or "")
        scripts: List[Dict[str, str]] = []
        for node in tree.css("script"):
            attrs = node.attributes or {}
            src = str(attrs.get("src") or "")
            content = "" if src else (node.text() or "")
            scripts.append({"src": src, "content": content})
        return scripts
    except Exception:  # pragma: no cover - malformed HTML
        return None


def html_links(html_text: str) -> Optional[List[Dict[str, str]]]:
    """Return ``[{tag, attr, value}]`` for navigable URLs via selectolax."""
    if _SelectolaxParser is None:
        return None
    selectors = (
        ("a", "href"),
        ("area", "href"),
        ("link", "href"),
        ("iframe", "src"),
        ("frame", "src"),
        ("form", "action"),
        ("object", "data"),
    )
    try:
        tree = _SelectolaxParser(html_text or "")
        found: List[Dict[str, str]] = []
        for tag, attr in selectors:
            for node in tree.css(tag):
                value = (node.attributes or {}).get(attr)
                if isinstance(value, str) and value:
                    found.append({"tag": tag, "attr": attr, "value": value})
        for node in tree.css("meta[http-equiv]"):
            attrs = node.attributes or {}
            if str(attrs.get("http-equiv", "")).lower() == "refresh":
                found.append(
                    {"tag": "meta", "attr": "content", "value": str(attrs.get("content", ""))}
                )
        return found
    except Exception:  # pragma: no cover - malformed HTML
        return None


__all__ = [
    "HTML_BACKEND",
    "HTTPX_AVAILABLE",
    "JSON_BACKEND",
    "LXML_AVAILABLE",
    "MAX_XML_BYTES",
    "ORJSON_AVAILABLE",
    "PYDANTIC_AVAILABLE",
    "SELECTOLAX_AVAILABLE",
    "XML_BACKEND",
    "html_links",
    "html_scripts",
    "json_dumps",
    "json_loads",
    "xml_fromstring",
    "xml_localname",
    "xml_tostring",
]
