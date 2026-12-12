"""HAR archive ingestion (Phase 3): stream entries, extract targets/params."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Set, Tuple
from urllib.parse import parse_qsl, urlsplit

from xoxss.compat import json_loads

MAX_INGESTION_BYTES = 100_000_000


def _load_json_capped(path: Any, max_bytes: int = MAX_INGESTION_BYTES) -> Any:
    file_path = Path(path)
    if file_path.stat().st_size > max_bytes:
        raise ValueError(f"ingestion file exceeds {max_bytes} byte cap: {file_path}")
    return json_loads(file_path.read_text(encoding="utf-8-sig", errors="replace"))


def parse_har_entries(path: Any, max_bytes: int = MAX_INGESTION_BYTES) -> Iterator[Dict[str, Any]]:
    """Yield normalized request entries from a HAR file, one at a time."""
    data = _load_json_capped(path, max_bytes)
    entries = ((data.get("log") or {}).get("entries") if isinstance(data, dict) else None) or []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        content = response.get("content") or {}
        text = content.get("text") or ""
        if content.get("encoding") == "base64" and text:
            try:
                text = base64.b64decode(text).decode("utf-8", "replace")
            except Exception:
                text = ""
        post_data = request.get("postData") or {}
        yield {
            "method": str(request.get("method") or "GET").upper(),
            "url": str(request.get("url") or ""),
            "headers": {
                str(h.get("name")): str(h.get("value"))
                for h in (request.get("headers") or [])
                if isinstance(h, dict) and h.get("name")
            },
            "body": str(post_data.get("text") or ""),
            "status": int(response.get("status") or 0),
            "response_text": text,
            "content_type": str(content.get("mimeType") or ""),
        }


def _json_keys(value: Any, depth: int = 0) -> Set[str]:
    keys: Set[str] = set()
    if depth > 6:
        return keys
    if isinstance(value, dict):
        for key, child in value.items():
            keys.add(str(key))
            keys |= _json_keys(child, depth + 1)
    elif isinstance(value, list):
        for child in value[:50]:
            keys |= _json_keys(child, depth + 1)
    return keys


def params_from_entry(entry: Dict[str, Any]) -> Set[str]:
    """Parameter names implied by one entry: query, form body, JSON body."""
    params: Set[str] = set()
    url = str(entry.get("url") or "")
    for key, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        params.add(key)
    body = str(entry.get("body") or "")
    if body:
        stripped = body.lstrip()
        if stripped[:1] in ("{", "["):
            try:
                params |= _json_keys(json_loads(body))
            except Exception:
                pass
        elif "=" in body:
            for key, _value in parse_qsl(body, keep_blank_values=True):
                params.add(key)
    return params


def targets_and_params(
    entries: Iterable[Dict[str, Any]],
) -> Tuple[List[str], List[str]]:
    """Aggregate (targets, parameter-names) from normalized entries."""
    targets: List[str] = []
    seen_targets: Set[str] = set()
    params: Set[str] = set()
    for entry in entries:
        url = str(entry.get("url") or "")
        parts = urlsplit(url)
        if parts.scheme in ("http", "https") and parts.netloc:
            origin = f"{parts.scheme}://{parts.netloc}/"
            if origin not in seen_targets:
                seen_targets.add(origin)
                targets.append(origin)
        params |= params_from_entry(entry)
    return targets, sorted(params)


__all__ = [
    "MAX_INGESTION_BYTES",
    "params_from_entry",
    "parse_har_entries",
    "targets_and_params",
]
