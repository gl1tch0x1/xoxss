"""``--god`` / ``--yolo`` supreme capability preset.

Extracted from :mod:`xoxss.scanner` so the preset logic can evolve without
growing the scan coordinator further.  Capability flags (HAS_*) are read
lazily from the scanner module to avoid import cycles.
"""

from __future__ import annotations

import argparse
import os
import shutil
from contextlib import suppress
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from xoxss.utils.console import Console

_GOD_BROWSERS: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "chrome": (
        ("chrome", "chrome.exe", "google-chrome", "google-chrome-stable"),
        (r"Google\Chrome\Application\chrome.exe",),
    ),
    "chromium": (
        ("chromium", "chromium.exe", "chromium-browser"),
        (r"Chromium\Application\chromium.exe",),
    ),
    "edge": (
        ("msedge", "msedge.exe", "microsoft-edge", "microsoft-edge-stable"),
        (r"Microsoft\Edge\Application\msedge.exe",),
    ),
    "firefox": (
        ("firefox", "firefox.exe"),
        (r"Mozilla Firefox\firefox.exe",),
    ),
}


def locate_browser(kind: str) -> Optional[str]:
    """Find a local browser binary: PATH name first, then common install dirs."""
    names, locations = _GOD_BROWSERS.get(kind, ((kind,), ()))
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    bases: List[Path] = []
    if os.name == "nt":
        for env in ("ProgramFiles", "ProgramFiles(x86)", "LocalAppData"):
            value = os.environ.get(env)
            if value and Path(value).is_dir():
                bases.append(Path(value))
    for relative in locations:
        for base in bases:
            candidate = base / relative
            if candidate.is_file():
                return str(candidate)
    return None


def god_browser_choice() -> Optional[Tuple[str, Optional[str]]]:
    """Best browser backend for god mode: Playwright first, then local engines."""
    with suppress(ImportError):
        import playwright  # noqa: F401  # type: ignore[reportMissingImports]

        return "playwright", None
    for kind in ("chrome", "edge", "firefox", "chromium"):
        binary = locate_browser(kind)
        if binary:
            return kind, binary
    return None


def apply_god_preset(
    args: argparse.Namespace,
    console: Console,
    user_flags: Set[str],
) -> None:
    """``--god`` / ``--yolo``: every capability on, budgets at the ceiling.

    God mode is the supreme preset: every HTTP-level scanner, static analyser,
    browser verifier, out-of-band channel and corpus is enabled, and every
    budget is raised.  Explicit command-line flags always win, including the
    ``--no-*`` opt-outs, so ``--god --no-browser`` is still an HTTP-only scan
    and ``--god --max-urls 500`` keeps the tighter budget.
    """
    # Lazy imports keep this module free of a hard dependency on scanner state
    # while still letting tests monkeypatch scanner._god_browser_choice.
    from xoxss import scanner as scanner_mod

    def claimed(*flags: str) -> bool:
        return any(flag in user_flags for flag in flags)

    def enable(dest: str) -> None:
        if not claimed(f"--no-{dest.replace('_', '-')}"):
            setattr(args, dest, True)

    def bump(attr: str, value: Any, flag: Optional[str] = None) -> None:
        if flag and claimed(flag):
            return
        current = getattr(args, attr, None)
        if current is None:
            setattr(args, attr, value)
        else:
            setattr(args, attr, max(current, value))

    recon = bool(getattr(scanner_mod, "HAS_RECON", False))
    has_hybrid = bool(getattr(scanner_mod, "HAS_HYBRID", False))
    has_ai = bool(getattr(scanner_mod, "HAS_AI", False))
    resolve_ai_key = getattr(scanner_mod, "resolve_ai_key", lambda *_a, **_k: "")
    interactsh_client = getattr(scanner_mod, "InteractshClient", None)
    browser_choice = getattr(scanner_mod, "_god_browser_choice", god_browser_choice)
    available_tools = getattr(scanner_mod, "available_tools", lambda: {})
    external_toolkit = getattr(scanner_mod, "ExternalToolkit", None)

    # -- discovery ----------------------------------------------------------------
    args.crawl = True
    enable("discover")
    args.discover_paths = True
    bump("crawl_depth", 8, "--crawl-depth")
    bump("max_urls", 5000, "--max-urls")
    bump("js_files", 100, "--js-files")
    bump("cluster_limit", 25, "--cluster-limit")
    args.fuzz_paths = True
    enable("fuzz")
    args.fuzz_recursive = True
    enable("fuzz_params")
    bump("fuzz_targets", 24, "--fuzz-targets")
    bump("fuzz_words", 800, "--fuzz-words")
    bump("fuzz_hosts", 8, "--fuzz-hosts")
    bump("fuzz_param_limit", 40, "--fuzz-param-limit")
    bump("fuzz_budget", 1500, "--fuzz-budget")
    bump("fuzz_param_targets", 40, "--fuzz-param-targets")
    enable("bypass_403")
    args.bypass_aggressive = True
    bump("bypass_attempts", 64, "--bypass-attempts")
    if recon:
        enable("subdomains")
        enable("passive_urls")
        enable("openapi")
        enable("mine_params")
        if args.subdomains:
            args.allow_subdomains = True
            bump("subdomain_brute", 100, "--subdomain-brute")

    # -- injection ----------------------------------------------------------------
    bump("max_payloads", 24, "--max-payloads")
    if getattr(args, "remote_payloads", True):
        bump("payload_limit", 2500, "--payload-limit")
    args.scan_headers = True
    args.stored = True
    bump("stored_pages", 30, "--stored-pages")
    args.report_reflections = True
    args.mutation_probes = True
    args.adaptive_payloads = True
    args.char_matrix = True
    args.per_char_probe = True
    enable("path_xss")
    enable("dangling_markup")
    enable("header_injection")
    bump("header_injection_limit", 25, "--header-injection-limit")
    bump("header_injection_budget", 1000, "--header-injection-budget")
    bump("param_wordlist_limit", 150, "--param-wordlist-limit")

    # -- analyzers ----------------------------------------------------------------
    args.polyglot = True
    args.jsonp = True
    args.csp_analyze = True
    args.csp_bypass = True
    args.cors_analyze = True
    args.proto_pollution = True
    args.mxss = True
    args.smart_rate = True
    args.dom_clobbering = True
    args.trusted_types = True
    args.graphql = True
    args.graphql_xss = True
    args.soap = True
    args.websocket = True
    args.ws_active = True
    args.file_upload = True
    args.postmessage = True
    enable("service_worker")
    args.enhanced_sinks = True
    args.storage_xss = True
    args.framework_bypass = True
    args.dom_source_probes = True
    enable("dom")
    enable("ast_analysis")
    enable("check_libs")

    # -- transport ----------------------------------------------------------------
    args.http2 = True
    if has_hybrid:
        args.hybrid = True
        args.oracle_verify = True

    bump("threads", 32, "--threads")
    bump("concurrency", 48, "--concurrency")
    bump("timeout", 45.0, "--timeout")
    bump("retries", 3, "--retries")

    # -- browser / evidence -------------------------------------------------------
    browser_off = bool(args.no_browser) or claimed("--no-browser")
    http_only = claimed("--confirm") and str(getattr(args, "confirm", "")).lower() == "http"
    if browser_off or http_only:
        args.confirm = "http"
    else:
        if not claimed("--browser"):
            choice = browser_choice()
            if choice is not None:
                kind, binary = choice
                args.browser = kind
                if binary and not args.binary and not claimed("--binary"):
                    args.binary = binary
            else:
                console.warn(
                    "God mode: no local browser found - continuing HTTP-only (equivalent to --no-browser)"
                )
                args.no_browser = True
                args.confirm = "http"
    if not args.no_browser and not http_only:
        bump("browser_workers", 3, "--browser-workers")
        bump("browser_discovery_pages", 25, "--browser-discovery-pages")
        args.headless = True
        args.screenshot = True
        args.browser_discovery = True
        args.spa_crawl = True
        args.fragment_xss = True

    # -- AI fallback --------------------------------------------------------------
    if has_ai and not claimed("--no-ai") and not getattr(args, "ai", False):
        ai_key = ""
        with suppress(Exception):
            ai_key = resolve_ai_key(getattr(args, "ai_key", None)) or ""
        if ai_key:
            args.ai = True
            bump("ai_timeout", 90, "--ai-timeout")

    # -- blind XSS / out-of-band --------------------------------------------------
    configured_oob = bool(
        getattr(args, "blind", None)
        or getattr(args, "interactsh", None)
        or getattr(args, "oob_poll", None)
        or getattr(args, "oob_file", None)
    )
    if (
        not configured_oob
        and recon
        and interactsh_client is not None
        and not claimed("--interactsh")
    ):
        try:
            import cryptography  # noqa: F401  # type: ignore[reportMissingImports]
        except ImportError:
            console.warn("God mode: cryptography missing - automatic blind-XSS callbacks disabled")
        else:
            args.interactsh = "oast.pro"
            bump("oob_wait", 60.0, "--oob-wait")

    # -- external tools -----------------------------------------------------------
    if (
        recon
        and external_toolkit is not None
        and not claimed("--no-external-tools")
        and not getattr(args, "external_tools", False)
    ):
        tools: Dict[str, Any] = {}
        with suppress(Exception):
            tools = available_tools() or {}
        if any(
            name in tools
            for name in ("dalfox", "nuclei", "subfinder", "gau", "katana", "arjun", "x8")
        ):
            args.external_tools = True


# Back-compat private names expected by older tests / re-exports
_locate_browser = locate_browser
_god_browser_choice = god_browser_choice

__all__ = [
    "apply_god_preset",
    "god_browser_choice",
    "locate_browser",
]
