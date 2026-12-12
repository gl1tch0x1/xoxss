"""WSDL-driven SOAP operation enumeration (Phase 3 follow-up).

The original SOAP probe only reflected a payload into a generated
envelope.  This module parses WSDL 1.1 documents so ``--soap`` can send a
*valid* request for every declared operation (document/literal and RPC
styles), with the correct endpoint, SOAPAction and body element names.

Design constraints:

- Pure parser over already-decoded XML; the caller decides how to fetch a
  WSDL document (file or HTTP) and enforces scope.
- Entity/DTD declarations are rejected and input size is capped by
  :func:`xoxss.compat.xml_fromstring`.
- WSDL 1.1 has no read/write marker on operations, so every declared
  operation is enumerated.  Callers must treat automatic delivery as
  potentially state-changing and only run it against an authorized target.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from xoxss.compat import xml_fromstring, xml_localname

SOAP11_BINDING = "http://schemas.xmlsoap.org/wsdl/soap/"
SOAP12_BINDING = "http://schemas.xmlsoap.org/wsdl/soap12/"
MAX_WSDL_BYTES = 1_000_000

#: Element names interpolated into a generated envelope must be plain XML
#: names.  A hostile WSDL could otherwise smuggle markup through a ``name=``
#: attribute value (attribute values are not restricted to NCNames).
_XML_NAME = re.compile(r"^(?:[A-Za-z_]|[^\W\d_])[\w.\-]*$")


def _safe_xml_name(name: str) -> str:
    name = (name or "").strip()
    if not _XML_NAME.match(name):
        raise ValueError(f"invalid XML element name in WSDL: {name!r}")
    return name


def _safe_header_value(value: str) -> str:
    """Strip characters that could break out of a quoted header value."""
    cleaned = "".join(ch for ch in (value or "") if ch not in '\r\n"')
    return cleaned.strip()


@dataclass(frozen=True)
class SoapOperation:
    """One callable SOAP operation extracted from a WSDL document."""

    name: str
    endpoint: str = ""
    soap_action: str = ""
    input_element: str = ""
    input_namespace: str = ""
    input_parts: Tuple[str, ...] = ()
    style: str = "document"
    soap_version: str = "1.1"
    documentation: str = ""

    def request_headers(self) -> Dict[str, str]:
        """Headers for a SOAP request to this operation."""
        action = _safe_header_value(self.soap_action)
        if self.soap_version == "1.2":
            content_type = f'application/soap+xml; charset=utf-8; action="{action}"'
            return {"Content-Type": content_type}
        headers = {"Content-Type": "text/xml; charset=utf-8"}
        if action:
            headers["SOAPAction"] = f'"{action}"'
        return headers

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "endpoint": self.endpoint,
            "soap_action": self.soap_action,
            "input_element": self.input_element,
            "input_namespace": self.input_namespace,
            "input_parts": list(self.input_parts),
            "style": self.style,
            "soap_version": self.soap_version,
        }


@dataclass
class _Binding:
    style: str = "document"
    soap_version: str = "1.1"
    actions: Dict[str, str] = field(default_factory=dict)
    # Per-operation style overrides are legal in WSDL; keep them separate
    # from the binding default so a mixed binding stays accurate.
    styles: Dict[str, str] = field(default_factory=dict)
    is_soap: bool = False


def _attr(node: Any, name: str) -> str:
    try:
        return str(node.get(name) or "")
    except Exception:  # pragma: no cover - non-element nodes
        return ""


def _children(node: Any, local: str) -> List[Any]:
    return [child for child in list(node) if xml_localname(getattr(child, "tag", "")) == local]


def _iter_local(root: Any, local: str) -> Iterable[Any]:
    for node in root.iter():
        if xml_localname(getattr(node, "tag", "")) == local:
            yield node


def _local_ref(value: str) -> str:
    """``tns:GetUser`` / ``{ns}GetUser`` / ``GetUser`` -> ``GetUser``."""
    if not value:
        return ""
    if value.startswith("{"):
        return value.rsplit("}", 1)[-1]
    return value.rsplit(":", 1)[-1]


def _soap_extension_version(tag: Any) -> str:
    """Return ``"1.1"``/``"1.2"`` when *tag* is a SOAP binding extension.

    Matching on the URI (not just the substring ``soap``) matters because
    ``schemas.xmlsoap.org`` also hosts the plain HTTP binding namespace.
    """
    text = str(tag)
    if SOAP12_BINDING in text or text.startswith("soap12:"):
        return "1.2"
    if SOAP11_BINDING in text or text.startswith("soap:"):
        return "1.1"
    return ""


def _container_parts(node: Any) -> Tuple[str, ...]:
    """Child element names of the first sequence/choice/all under *node*."""
    for container in node.iter():
        if xml_localname(getattr(container, "tag", "")) not in ("sequence", "choice", "all"):
            continue
        parts: List[str] = []
        for child in list(container):
            if xml_localname(getattr(child, "tag", "")) != "element":
                continue
            child_name = _attr(child, "name") or _local_ref(_attr(child, "ref"))
            if child_name and child_name not in parts:
                parts.append(child_name)
        if parts:
            return tuple(parts)
    return ()


def _element_index(root: Any, default_namespace: str) -> Dict[str, Tuple[str, Tuple[str, ...]]]:
    """Map XSD element name -> (namespace, direct child element names).

    Named wrapper elements commonly use ``type="tns:Foo"`` rather than an
    inline anonymous complexType, so named complexTypes are resolved in a
    first pass and reused in the second.
    """
    type_parts: Dict[str, Tuple[str, ...]] = {}
    for types in _iter_local(root, "types"):
        for schema in _children(types, "schema"):
            for node in schema.iter():
                if xml_localname(getattr(node, "tag", "")) != "complexType":
                    continue
                name = _attr(node, "name")
                if name and name not in type_parts:
                    type_parts[name] = _container_parts(node)

    index: Dict[str, Tuple[str, Tuple[str, ...]]] = {}
    for types in _iter_local(root, "types"):
        for schema in _children(types, "schema"):
            namespace = _attr(schema, "targetNamespace") or default_namespace
            for node in schema.iter():
                if xml_localname(getattr(node, "tag", "")) != "element":
                    continue
                name = _attr(node, "name")
                if not name:
                    continue
                parts = _container_parts(node)
                if not parts:
                    parts = type_parts.get(_local_ref(_attr(node, "type")), ())
                index[name] = (namespace, parts)
    return index


def _message_parts(root: Any) -> Dict[str, Tuple[str, Tuple[str, ...]]]:
    """Map message name -> (wrapper element, part names)."""
    messages: Dict[str, Tuple[str, Tuple[str, ...]]] = {}
    for message in _iter_local(root, "message"):
        name = _attr(message, "name")
        if not name:
            continue
        part_names: List[str] = []
        wrapper = ""
        for part in _children(message, "part"):
            part_names.append(_attr(part, "name"))
            if not wrapper:
                # Document/literal targets the part's element; RPC parts use
                # `type` and are wrapped by the operation name instead.
                wrapper = _local_ref(_attr(part, "element"))
        messages[name] = (wrapper, tuple(p for p in part_names if p))
    return messages


def _porttype_inputs(root: Any) -> Dict[str, str]:
    """Map portType operation name -> input message local name."""
    inputs: Dict[str, str] = {}
    for port_type in _iter_local(root, "portType"):
        for operation in _children(port_type, "operation"):
            name = _attr(operation, "name")
            if not name:
                continue
            input_nodes = _children(operation, "input")
            if input_nodes:
                inputs[name] = _local_ref(_attr(input_nodes[0], "message"))
    return inputs


def _bindings(root: Any) -> Dict[str, _Binding]:
    """Map binding name -> SOAP binding details (non-SOAP bindings skipped).

    WSDLs published by .NET/Java stacks usually expose Soap, Soap12 and
    plain HTTP bindings side by side.  Only SOAP bindings can consume an
    envelope, so HTTP GET/POST ports are deliberately not enumerated.
    """
    bindings: Dict[str, _Binding] = {}
    for binding in _iter_local(root, "binding"):
        name = _attr(binding, "name")
        if not name:
            continue
        parsed = _Binding()
        for child in list(binding):
            tag = getattr(child, "tag", "")
            local = xml_localname(tag)
            version = _soap_extension_version(tag)
            if local == "binding":
                parsed.style = _attr(child, "style") or parsed.style
                if version:
                    parsed.is_soap = True
                    parsed.soap_version = version
            elif local == "operation":
                op_name = _attr(child, "name")
                if not op_name:
                    continue
                style = _attr(child, "style") or parsed.style
                if style in ("document", "rpc"):
                    parsed.styles[op_name] = style
                action = ""
                for operation_child in list(child):
                    operation_tag = str(getattr(operation_child, "tag", ""))
                    if xml_localname(operation_tag) == "operation":
                        operation_version = _soap_extension_version(operation_tag)
                        if operation_version:
                            parsed.is_soap = True
                            parsed.soap_version = operation_version
                        action = _attr(operation_child, "soapAction")
                        break
                parsed.actions[op_name] = action
        if parsed.is_soap:
            bindings[name] = parsed
    return bindings


def _services(root: Any) -> List[Tuple[str, str]]:
    """Return (binding local name, endpoint URL) pairs from service ports."""
    endpoints: List[Tuple[str, str]] = []
    for service in _iter_local(root, "service"):
        for port in _children(service, "port"):
            binding = _local_ref(_attr(port, "binding"))
            address = ""
            for child in list(port):
                if xml_localname(getattr(child, "tag", "")) == "address":
                    address = _attr(child, "location")
                    break
            if binding and address:
                endpoints.append((binding, address))
    return endpoints


def parse_wsdl(xml_text: str, *, default_endpoint: str = "") -> List[SoapOperation]:
    """Parse a WSDL 1.1 document into callable operations.

    ``default_endpoint`` is used when the document declares no service
    address (common for test fixtures and partial specs).
    """
    if not xml_text or not xml_text.strip():
        raise ValueError("empty WSDL document")
    if len(xml_text.encode("utf-8", "replace")) > MAX_WSDL_BYTES:
        raise ValueError(f"WSDL document exceeds {MAX_WSDL_BYTES} byte cap")
    root = xml_fromstring(xml_text)
    target_namespace = _attr(root, "targetNamespace")
    elements = _element_index(root, target_namespace)
    messages = _message_parts(root)
    inputs = _porttype_inputs(root)
    bindings = _bindings(root)
    services = _services(root)

    operations: List[SoapOperation] = []
    seen: set = set()

    def build(
        op_name: str,
        *,
        binding: Optional[_Binding],
        endpoint: str,
    ) -> Optional[SoapOperation]:
        message_name = inputs.get(op_name, "")
        wrapper, part_names = messages.get(message_name, ("", ()))
        style = (
            binding.styles.get(op_name, binding.style) if binding else "document"
        )
        namespace = target_namespace
        if style == "rpc":
            wrapper = op_name
            children: Tuple[str, ...] = part_names
        else:
            wrapper = wrapper or op_name
            children = ()
            if wrapper in elements:
                namespace, children = elements[wrapper]
            if not children:
                children = part_names
        operation = SoapOperation(
            name=op_name,
            endpoint=endpoint or default_endpoint,
            soap_action=(binding.actions.get(op_name, "") if binding else ""),
            input_element=wrapper or op_name,
            input_namespace=namespace,
            input_parts=tuple(children),
            style=style,
            soap_version=(binding.soap_version if binding else "1.1"),
        )
        key = (operation.name, operation.endpoint, operation.soap_action)
        if key in seen:
            return None
        seen.add(key)
        return operation

    if services:
        for binding_name, endpoint in services:
            binding = bindings.get(binding_name)
            if binding is None:
                continue
            for op_name in binding.actions:
                operation = build(op_name, binding=binding, endpoint=endpoint)
                if operation is not None:
                    operations.append(operation)
    if not operations and bindings:
        # No service/address block: enumerate binding operations against the
        # caller-supplied endpoint.
        for binding in bindings.values():
            for op_name in binding.actions:
                operation = build(op_name, binding=binding, endpoint=default_endpoint)
                if operation is not None:
                    operations.append(operation)
    if not operations:
        # Minimal/fragment WSDL: enumerate portType operations only.
        for op_name in inputs:
            operation = build(op_name, binding=None, endpoint=default_endpoint)
            if operation is not None:
                operations.append(operation)
    return operations


def load_wsdl_file(path: Any, *, default_endpoint: str = "") -> List[SoapOperation]:
    """Read and parse a WSDL file from disk."""
    file_path = Path(path)
    if file_path.stat().st_size > MAX_WSDL_BYTES:
        raise ValueError(f"WSDL file exceeds {MAX_WSDL_BYTES} byte cap: {file_path}")
    text = file_path.read_text(encoding="utf-8-sig", errors="replace")
    return parse_wsdl(text, default_endpoint=default_endpoint)


def build_operation_envelope(operation: SoapOperation, payload: str) -> str:
    """Build a SOAP envelope targeting one declared operation.

    The payload is XML-escaped and placed in the first declared child
    element (or as the wrapper's text when the operation declares no
    parts).  Escaping is mandatory because the body must remain well-formed
    XML; the server's parser decodes the entities before reflecting them.
    """
    from xoxss.injector import _xml_escape

    wrapper = _safe_xml_name(operation.input_element or operation.name)
    namespace = operation.input_namespace or ""
    prefix = "tns" if namespace else ""
    qualified = f"{prefix}:{wrapper}" if prefix else wrapper
    xmlns = f' xmlns:{prefix}="{_xml_escape(namespace)}"' if namespace else ""
    escaped = _xml_escape(payload)
    if operation.input_parts:
        safe_parts = [_safe_xml_name(part) for part in operation.input_parts]
        inner = "".join(
            f"<{prefix + ':' if prefix else ''}{name}>"
            f"{escaped if position == 0 else ''}"
            f"</{prefix + ':' if prefix else ''}{name}>"
            for position, name in enumerate(safe_parts)
        )
    else:
        inner = escaped
    return (
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
        f"<soap:Body><{qualified}{xmlns}>{inner}</{qualified}></soap:Body>"
        "</soap:Envelope>"
    )


__all__ = [
    "MAX_WSDL_BYTES",
    "SOAP11_BINDING",
    "SOAP12_BINDING",
    "SoapOperation",
    "build_operation_envelope",
    "load_wsdl_file",
    "parse_wsdl",
]
