"""OpenAPI/Swagger and Postman spec ingestion (Phase 3).

Pure parsers over already-decoded JSON documents.  Each returns
HAR-shaped entries ({method, url, headers, body, ...}) plus implied
parameter names, feeding the same `targets_and_params` aggregation as
HAR/raw-request ingestion.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Set

from xoxss.compat import json_dumps
from xoxss.ingestion.har import _load_json_capped


def _entry(method: str, url: str, body: str = "") -> Dict[str, Any]:
    return {
        "method": (method or "GET").upper(),
        "url": url,
        "headers": {},
        "body": body,
        "status": 0,
        "response_text": "",
        "content_type": "",
    }


def _schema_property_names(schema: Any, depth: int = 0) -> Set[str]:
    names: Set[str] = set()
    if depth > 6 or not isinstance(schema, dict):
        return names
    props = schema.get("properties")
    if isinstance(props, dict):
        for key, child in props.items():
            names.add(str(key))
            names |= _schema_property_names(child, depth + 1)
    for key in ("items", "allOf", "oneOf", "anyOf"):
        child = schema.get(key)
        if isinstance(child, dict):
            names |= _schema_property_names(child, depth + 1)
        elif isinstance(child, list):
            for sub in child:
                names |= _schema_property_names(sub, depth + 1)
    return names


def parse_openapi_spec(spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """OpenAPI 3 / Swagger 2 document -> normalized entries."""
    servers = spec.get("servers") or []
    base = ""
    if servers and isinstance(servers[0], dict):
        base = str(servers[0].get("url") or "")
    if not base and isinstance(spec.get("host"), str):
        scheme = (spec.get("schemes") or ["https"])[0]
        base_url = f"{scheme}://{spec['host']}"
        base_path = str(spec.get("basePath") or "")
        base = base_url + (base_path if base_path.startswith("/") else "")
    entries: List[Dict[str, Any]] = []
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return entries
    for path, operations in paths.items():
        if not isinstance(operations, dict):
            continue
        for method, operation in operations.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            if not isinstance(operation, dict):
                continue
            url = (base.rstrip("/") + (path if path.startswith("/") else "/" + str(path))) if base else str(path)
            body = ""
            request_body = operation.get("requestBody") or {}
            content = request_body.get("content") or {}
            for media in content.values():
                if isinstance(media, dict):
                    schema = media.get("schema") or {}
                    keys = sorted(_schema_property_names(schema))
                    if keys:
                        body = json_dumps({key: "" for key in keys})
                    break
            entries.append(_entry(method, url, body))
    return entries


def _postman_url(raw: Any) -> str:
    if isinstance(raw, str):
        return raw
    if not isinstance(raw, dict):
        return ""
    if raw.get("raw"):
        return str(raw["raw"])
    host = raw.get("host") or []
    path = raw.get("path") or []
    host_text = ".".join(str(part) for part in host) if isinstance(host, list) else str(host)
    path_text = "/" + "/".join(str(part) for part in path) if path else "/"
    query = raw.get("query") or []
    suffix = ""
    if query:
        from urllib.parse import urlencode

        suffix = "?" + urlencode(
            [(str(q.get("key")), str(q.get("value") or "")) for q in query if isinstance(q, dict)]
        )
    return f"https://{host_text}{path_text}{suffix}"


def _postman_body(request: Dict[str, Any]) -> str:
    body = request.get("body") or {}
    if not isinstance(body, dict):
        return ""
    mode = str(body.get("mode") or "")
    if mode == "raw":
        return str(body.get("raw") or "")
    if mode == "urlencoded":
        from urllib.parse import urlencode

        return urlencode(
            [
                (str(f.get("key")), str(f.get("value") or ""))
                for f in (body.get("urlencoded") or [])
                if isinstance(f, dict)
            ]
        )
    if mode == "formdata":
        from urllib.parse import urlencode

        return urlencode(
            [
                (str(f.get("key")), str(f.get("value") or ""))
                for f in (body.get("formdata") or [])
                if isinstance(f, dict) and f.get("value") is not None
            ]
        )
    if mode == "graphql":
        graphql = body.get("graphql") or {}
        return json_dumps(
            {
                "query": str(graphql.get("query") or ""),
                "variables": str(graphql.get("variables") or ""),
            }
        )
    return ""


def parse_postman_collection(collection: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Postman v2.1 collection -> normalized entries (recursive folders)."""
    entries: List[Dict[str, Any]] = []

    def walk(items: Any) -> None:
        if not isinstance(items, list):
            return
        for item in items:
            if not isinstance(item, dict):
                continue
            request = item.get("request")
            if isinstance(request, dict):
                entries.append(
                    _entry(
                        str(request.get("method") or "GET"),
                        _postman_url(request.get("url")),
                        _postman_body(request),
                    )
                )
            walk(item.get("item") or [])

    walk(collection.get("item") or [])
    return entries


def load_spec_entries(path: Any, kind: str) -> List[Dict[str, Any]]:
    """Load an OpenAPI/Swagger JSON file or Postman collection file."""
    data = _load_json_capped(path)
    if not isinstance(data, dict):
        raise ValueError("spec document must be a JSON object")
    if kind == "postman":
        return parse_postman_collection(data)
    return parse_openapi_spec(data)


def spec_param_names(entries: Iterable[Dict[str, Any]]) -> List[str]:
    """Parameter names implied by spec entries (query + JSON/form body keys)."""
    from xoxss.ingestion.har import params_from_entry

    names: Set[str] = set()
    for entry in entries:
        names |= params_from_entry(entry)
    return sorted(names)


__all__ = [
    "load_spec_entries",
    "parse_openapi_spec",
    "parse_postman_collection",
    "spec_param_names",
]
