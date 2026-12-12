"""Plugin hooks (Phase 4): `--plugin <path.py>`.

A plugin is a plain Python module that may define any of:

- `extra_payloads() -> list[str]` — payload templates appended to the
  HTML payload pool (sanitized like every other loaded payload).
- `auth_headers() -> dict[str, str]` — headers merged into the HTTP
  engine's base headers at scan start.
- `refresh_auth() -> dict[str, str]` — called at scan start; returned
  headers are merged into the engine (credential pinning still applies
  per-request).
- `analyze_finding(finding: dict) -> object` — called for every accepted
  candidate; return value is debug-logged only.

Loading is fail-soft per plugin: a broken plugin warns and is skipped,
never aborting the scan.  Hooks are plain callables — no registration
boilerplate, no network access implied.
"""

from __future__ import annotations

import importlib.util
from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, cast


@dataclass
class PluginHooks:
    payloads: List[str] = field(default_factory=list)
    auth_headers: Dict[str, str] = field(default_factory=dict)
    refreshers: List[Callable[[], Dict[str, str]]] = field(default_factory=list)
    analyzers: List[Callable[[Dict[str, Any]], Any]] = field(default_factory=list)
    loaded: List[str] = field(default_factory=list)


def _call_headers(func: Callable[[], Any], console: Any, label: str) -> Dict[str, str]:
    try:
        result = func()
    except Exception as exc:
        console.debug(f"Plugin {label} failed: {exc}")
        return {}
    if not isinstance(result, dict):
        return {}
    return {str(k): str(v) for k, v in result.items()}


def load_plugins(paths: Optional[List[str]], console: Any = None) -> PluginHooks:
    hooks = PluginHooks()
    for raw_path in paths or []:
        path = Path(str(raw_path)).expanduser()
        if not path.is_file():
            if console is not None:
                console.warn(f"Plugin not found, skipping: {path}")
            continue
        module_name = f"xoxss_plugin_{abs(hash(str(path))) % 10**8}"
        try:
            loader = SourceFileLoader(module_name, str(path))
            spec = importlib.util.spec_from_loader(module_name, loader)
            if spec is None:
                raise ImportError(f"cannot load plugin spec for {path}")
            module = importlib.util.module_from_spec(spec)
            loader.exec_module(module)
        except Exception as exc:
            if console is not None:
                console.warn(f"Plugin {path} failed to load, skipping: {exc}")
            continue
        hooks.loaded.append(str(path))
        extra = getattr(module, "extra_payloads", None)
        if callable(extra):
            try:
                produced_raw: Any = extra() or []
                produced = produced_raw if isinstance(produced_raw, (list, tuple)) else []
                for item in produced:
                    if isinstance(item, str) and item:
                        hooks.payloads.append(item)
            except Exception as exc:
                if console is not None:
                    console.debug(f"Plugin {path} extra_payloads failed: {exc}")
        auth = getattr(module, "auth_headers", None)
        if callable(auth):
            hooks.auth_headers.update(_call_headers(auth, console, f"{path} auth_headers"))
        refresh = getattr(module, "refresh_auth", None)
        if callable(refresh):
            hooks.refreshers.append(cast(Callable[[], Dict[str, str]], refresh))
        analyze = getattr(module, "analyze_finding", None)
        if callable(analyze):
            hooks.analyzers.append(analyze)
    return hooks


def collect_refresh_headers(hooks: PluginHooks, console: Any = None) -> Dict[str, str]:
    merged: Dict[str, str] = {}
    for refresher in hooks.refreshers:
        merged.update(_call_headers(refresher, console, "refresh_auth"))
    return merged


def run_analyzers(hooks: PluginHooks, finding: Dict[str, Any], console: Any = None) -> None:
    for analyzer in hooks.analyzers:
        try:
            result = analyzer(dict(finding))
        except Exception as exc:  # pragma: no cover - plugin fault isolation
            if console is not None:
                console.debug(f"Plugin analyzer failed: {exc}")
            continue
        if result is not None and console is not None:
            console.debug(f"Plugin analyzer result for {finding.get('finding_id', '?')}: {result!r}")


__all__ = ["PluginHooks", "collect_refresh_headers", "load_plugins", "run_analyzers"]
