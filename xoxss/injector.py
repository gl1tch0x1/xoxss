"""Structured injection builders (Phase 3).

Pure request-construction helpers for structured surfaces that the
form/query pipeline cannot express: FUZZ-marker templates, JSON body
paths, GraphQL operations/variables, SOAP envelopes, and multipart
bodies.  Builders are deterministic and bounded; XML parsing rejects
entity declarations outright (XXE / billion-laughs guard) and caps input
size before parsing.
"""

from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from typing import Any, Dict, Optional, Tuple

FUZZ_MARKER = "FUZZ"
MAX_XML_BYTES = 1_000_000
MAX_MULTIPART_BYTES = 10_000_000


def apply_fuzz_marker(template: str, payload: str) -> str:
    """Replace every FUZZ marker token in a template with `payload`."""
    return (template or "").replace(FUZZ_MARKER, payload)


def set_json_path(body: Any, dotted_path: str, value: Any) -> Any:
    """Return a deep copy of `body` with `value` set at `dotted_path`.

    Path segments address dict keys or list indexes (`a.b.0.c`); missing
    dict levels are created.  Non-dict/list roots are returned unchanged
    apart from a direct-key set when the root is a dict.
    """
    result = copy.deepcopy(body)
    parts = [part for part in (dotted_path or "").split(".") if part != ""]
    if not parts:
        return value
    current = result
    for position, part in enumerate(parts[:-1]):
        if isinstance(current, dict):
            nxt = current.get(part)
            if not isinstance(nxt, (dict, list)):
                nxt = [] if parts[position + 1].isdigit() else {}
                current[part] = nxt
            current = nxt
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            while len(current) <= index:
                current.append({})
            if not isinstance(current[index], (dict, list)):
                current[index] = {}
            current = current[index]
        else:
            return result
    last = parts[-1]
    if isinstance(current, dict):
        current[last] = value
    elif isinstance(current, list) and last.isdigit():
        index = int(last)
        while len(current) <= index:
            current.append(None)
        current[index] = value
    return result


def build_graphql_request(
    query: str,
    variables: Optional[Dict[str, Any]] = None,
    *,
    payload: Optional[str] = None,
    variable: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a GraphQL POST body, optionally placing a payload in a variable."""
    body: Dict[str, Any] = {"query": query}
    merged: Dict[str, Any] = dict(variables or {})
    if payload is not None and variable:
        merged[variable] = payload
    if merged:
        body["variables"] = merged
    return body


def _localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def build_soap_envelope(
    template_xml: Optional[str], payload: str, *, element: Optional[str] = None
) -> str:
    """Build a SOAP envelope carrying `payload` in an element/attribute text.

    With a template, the first element whose local name matches `element`
    (or the first `Body` child) receives the payload as its text.  Without
    a template a minimal envelope is generated.  Entity declarations are
    rejected before parsing.
    """
    if not template_xml:
        return (
            '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            f"<soap:Body><FuzzRequest>{_xml_escape(payload)}</FuzzRequest></soap:Body>"
            "</soap:Envelope>"
        )
    if len(template_xml.encode("utf-8", "replace")) > MAX_XML_BYTES:
        raise ValueError("SOAP template exceeds size cap")
    if "<!ENTITY" in template_xml or "<!DOCTYPE" in template_xml:
        raise ValueError("SOAP template with DOCTYPE/ENTITY declarations is rejected")
    root = ET.fromstring(template_xml)
    target = None
    if element:
        wanted = element.lower()
        for node in root.iter():
            if _localname(node.tag).lower() == wanted:
                target = node
                break
    if target is None:
        for node in root.iter():
            if _localname(node.tag).lower() == "body" and len(node):
                target = node[0]
                break
    if target is None:
        target = root
    target.text = payload
    return ET.tostring(root, encoding="unicode")


def _xml_escape(value: str) -> str:
    return (
        (value or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def build_multipart(
    fields: Dict[str, str],
    files: Optional[Dict[str, Tuple[str, bytes, str]]] = None,
    *,
    boundary: str = "xoxss-boundary-7d1a",
) -> Tuple[bytes, str]:
    """Compose a multipart/form-data body (fields + files), size-capped."""
    chunks: list = []
    for name, value in (fields or {}).items():
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n".encode(
                "utf-8", "replace"
            )
        )
    for name, (filename, content, content_type) in (files or {}).items():
        header = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; "
            f"filename=\"{filename}\"\r\nContent-Type: {content_type or 'application/octet-stream'}\r\n\r\n"
        ).encode("utf-8", "replace")
        chunks.append(header + (content or b"") + b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("ascii"))
    body = b"".join(chunks)
    if len(body) > MAX_MULTIPART_BYTES:
        raise ValueError("multipart body exceeds size cap")
    return body, f"multipart/form-data; boundary={boundary}"


__all__ = [
    "FUZZ_MARKER",
    "MAX_MULTIPART_BYTES",
    "MAX_XML_BYTES",
    "apply_fuzz_marker",
    "build_graphql_request",
    "build_multipart",
    "build_soap_envelope",
    "set_json_path",
]
