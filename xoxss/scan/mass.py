"""Stateless mass mode and shared target/header/cookie parsing helpers.

Extracted from ``xoxss/scanner.py`` (which re-exports these names so existing
imports keep working).  Header/cookie parsing lives here because both mass
mode and the main scanner need it; the scanner's static helpers delegate to
these implementations.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit

from xoxss.core.evidence import response_excerpt
from xoxss.core.finding import Finding, ScanStats
from xoxss.core.http import HttpEngine
from xoxss.core.scope import Scope
from xoxss.detection.tamper import apply_tamper
from xoxss.scan.injection import replace_query_param
from xoxss.scan.payloads import PayloadEngine
from xoxss.scan.reflection import analyze_reflection, http_executable
from xoxss.utils.console import Console, unique_token

try:  # optional encoder chain (same guard as the main scanner)
    from xoxss.detection.encoders import apply_chain as apply_encoder_chain

    _HAS_ENCODERS = True
except Exception:  # pragma: no cover - optional dependency
    apply_encoder_chain = None  # type: ignore[assignment]
    _HAS_ENCODERS = False


# --------------------------------------------------------------------------- #
# Header / cookie parsing (shared with XSSScanner's static helpers)
# --------------------------------------------------------------------------- #


def parse_headers(values: Optional[Sequence[str]]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for item in values or []:
        if ":" in item:
            name, value = item.split(":", 1)
            headers[name.strip()] = value.strip()
    return headers


def cookies_from_text(text: str) -> Dict[str, str]:
    """Parse ``name=value`` pairs from a header string or line set."""
    cookies: Dict[str, str] = {}
    value = (text or "").strip()
    if value.lower().startswith("cookie:"):
        value = value.split(":", 1)[1]
    for chunk in re.split(r"[;\r\n]+", value):
        chunk = chunk.strip()
        if not chunk or chunk.startswith("#") or "=" not in chunk:
            continue
        name, cookie_value = chunk.split("=", 1)
        name = name.strip()
        if name:
            cookies[name] = cookie_value.strip()
    return cookies


def parse_cookie_file(path: Path) -> Dict[str, str]:
    """Parse JSON, Netscape or header/line cookie files.

    Supported shapes:

    * JSON object ``{"name": "value"}`` or Playwright-style
      ``{"cookies": [{"name": ..., "value": ...}]}``
    * JSON array of ``[name, value]`` pairs or ``{"name", "value"}`` objects
    * Netscape ``cookies.txt`` (7 tab-separated fields)
    * plain ``name=value`` lines (or a ``Cookie:`` header)
    """
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except Exception:
        return {}
    stripped = text.lstrip()
    if stripped.startswith(("[", "{")):
        try:
            payload = json.loads(stripped)
        except Exception:
            payload = None
        cookies: Dict[str, str] = {}
        if isinstance(payload, dict):
            raw = payload.get("cookies")
            if isinstance(raw, list):
                for item in raw:
                    if isinstance(item, dict) and item.get("name"):
                        cookies[str(item["name"])] = str(item.get("value", ""))
            else:
                for name, value in payload.items():
                    if isinstance(value, (str, int, float)):
                        cookies[str(name)] = str(value)
        elif isinstance(payload, list):
            for item in payload:
                if isinstance(item, dict) and item.get("name"):
                    cookies[str(item["name"])] = str(item.get("value", ""))
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    cookies[str(item[0])] = str(item[1])
        if cookies:
            return cookies
    cookies = {}
    for line in text.splitlines():
        line = line.rstrip("\r\n")
        if not line.strip():
            continue
        # Netscape format: #HttpOnly_ prefix is data, plain # is a comment.
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_"):]
        elif line.lstrip().startswith("#"):
            continue
        if "\t" in line:
            fields = line.split("\t")
            if len(fields) >= 7 and fields[5].strip():
                cookies[fields[5].strip()] = fields[6].strip()
                continue
        cookies.update(cookies_from_text(line))
    return cookies


def parse_cookies(
    values: Optional[Sequence[str]],
    files: Optional[Sequence[str]] = None,
) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    for item in values or []:
        if not item:
            continue
        candidate = Path(item).expanduser()
        try:
            is_file = candidate.is_file()
        except OSError:
            is_file = False
        if is_file:
            cookies.update(parse_cookie_file(candidate))
            continue
        cookies.update(cookies_from_text(item))
    for item in files or []:
        candidate = Path(item).expanduser()
        cookies.update(parse_cookie_file(candidate))
    return cookies


# --------------------------------------------------------------------------- #
# Target gathering (shared by mass mode and the auto pipeline)
# --------------------------------------------------------------------------- #


def gather_targets(args: argparse.Namespace, console: Console) -> Optional[List[str]]:
    """Read targets from arguments, ``--target-list`` or a piped stdin stream."""
    targets: List[str] = []
    if args.target_list:
        try:
            with open(args.target_list, "r", encoding="utf-8-sig", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
        except OSError as exc:
            console.error(f"Cannot read target list {args.target_list}: {exc}")
            return None
    targets.extend(args.target or [])

    if not targets and not sys.stdin.isatty():
        try:
            targets.extend(
                line.strip()
                for line in sys.stdin
                if line.strip() and not line.lstrip().startswith("#")
            )
            if targets:
                console.info(f"Read {len(targets)} target(s) from stdin", important=False)
        except OSError as exc:
            console.error(f"Cannot read targets from stdin: {exc}")
            return None

    unique_targets: List[str] = []
    seen_targets = set()
    for target in targets:
        cleaned = target.strip()
        key = cleaned.lower().rstrip("/")
        if cleaned and key not in seen_targets:
            seen_targets.add(key)
            unique_targets.append(cleaned)
    return unique_targets


# Stateless "mass" mode: one request per parameter, no crawl, no browser, no state.
# Payloads use the same quote-free marker as the full scanner so a hit is still
# distinguishable from a benign reflection, but the check stays substring-based.
MASS_PAYLOADS: Tuple[str, ...] = (
    "<script>{m}</script>",
    '\"><img src=x onerror={m}>',
    "'>\"><svg onload={m}>",
    "javascript:{m}//",
)

MASS_PARAMETERS: Tuple[str, ...] = (
    "q",
    "s",
    "search",
    "query",
    "id",
    "pagina",
    "page",
    "lang",
    "callback",
    "url",
    "redirect",
    "next",
)


def _mass_scope_predicate(scopes):
    """Return a predicate admitting only candidates in scope for mass mode.

    A candidate is in scope when any per-target ``Scope`` admits it; with
    per-target scopes built from the listed URLs themselves this enforces
    the operator's ``--include``/``--exclude`` patterns, scheme and port
    sanity, and rejects userinfo URLs on the input list (previously only
    redirects were checked, so listed URLs matching ``--exclude`` were
    still swept).
    """

    def _in_scope(candidate: str) -> bool:
        normalized = (
            candidate
            if re.match(r"^https?://", candidate, re.IGNORECASE)
            else "http://" + candidate
        )
        return any(scope.in_scope(normalized) for scope in scopes)

    return _in_scope


async def run_mass(args: argparse.Namespace, console: Console) -> Tuple[int, int]:
    """Fast reflected-XSS sweep for very large URL lists.

    Deliberately narrow: existing query parameters are rewritten one at a time,
    URLs without a query get a short list of common parameter names, and only
    HTTP evidence is collected.  This is the path for tens of thousands of URLs;
    the full scanner remains the path for browser-confirmed findings.

    Every listed target is validated through its ``Scope`` before enqueueing:
    ``--include``/``--exclude`` rules, userinfo and malformed ports are
    enforced on the input list itself, not just on redirects (a per-target
    scope would otherwise tautologically admit its own target while ignoring
    exclude patterns on listed URLs).
    """
    targets = gather_targets(args, console)
    if targets is None:
        return 1, 0
    if not targets:
        console.error("No target supplied. Run with --help for usage.")
        return 1, 0

    stats = ScanStats(urls_total=len(targets))
    engine = PayloadEngine(
        console,
        args.payload_file,
        remote_files=getattr(args, "payload_files", None),
        corpus_dirs=getattr(args, "payload_dir", None),
        lazy_payloads=getattr(args, "lazy_payloads", True),
        catalog_payloads=getattr(args, "payload_catalog", True),
    )
    scopes = [
        Scope(target, args.allow_subdomains, args.include, args.exclude)
        for target in targets
    ]

    _in_scope = _mass_scope_predicate(scopes)

    kept_targets = [target for target in targets if _in_scope(target)]
    skipped = len(targets) - len(kept_targets)
    if skipped:
        console.warn(
            f"mass: skipped {skipped} out-of-scope URL(s) (scope/include/exclude rules)",
            important=False,
        )
    targets = kept_targets
    if not targets:
        console.error("mass: no in-scope targets remain after scope filtering")
        return 1, 0
    stats.urls_total = len(targets)

    http = HttpEngine(
        console,
        stats,
        headers=parse_headers(args.headers),
        cookies=parse_cookies(args.cookies, getattr(args, "cookie_file", None)),
        timeout=args.timeout,
        retries=args.retries,
        rate=args.rate_limit,
        concurrency=args.concurrency,
        proxy=args.proxy,
        insecure=args.insecure,
        redirect_scope=lambda candidate: any(scope.in_scope(candidate) for scope in scopes),
        max_response_bytes=getattr(args, "max_response_bytes", 5 * 1024 * 1024),
        cache_url=getattr(args, "cache_url", ""),
        cache_ttl=getattr(args, "cache_ttl", 60.0),
        cache_size=getattr(args, "cache_size", 512),
        http2=getattr(args, "http2", False),
        impersonate=getattr(args, "impersonate", None),
    )
    custom_params = [
        item.strip()
        for item in str(getattr(args, "mass_params", "") or "").split(",")
        if item.strip()
    ]
    fallback_params = custom_params or list(MASS_PARAMETERS)
    payload_budget = max(1, int(getattr(args, "mass_payloads", 4) or 4))
    templates = list(MASS_PAYLOADS)[:payload_budget]
    if len(templates) < payload_budget:
        templates.extend(engine.payloads_for("generic", limit=payload_budget - len(templates)))
    templates = list(dict.fromkeys(templates))

    jsonl_path = getattr(args, "jsonl", None)
    jsonl_handle = None
    if jsonl_path:
        try:
            Path(jsonl_path).parent.mkdir(parents=True, exist_ok=True)
            # Findings stream to a local operator file; each append is a
            # line-buffered write (microseconds on local disk) and awaiting a
            # worker thread per finding would serialise the scan hot path.
            jsonl_handle = open(jsonl_path, "a", encoding="utf-8")  # noqa: ASYNC230
        except OSError as exc:
            console.error(f"Cannot write JSONL output {jsonl_path}: {exc}")
            return 1, 0

    actionable = 0
    lock = asyncio.Lock()

    def emit(finding: Finding) -> None:
        nonlocal actionable
        stats.findings += 1
        if finding.confidence in ("confirmed", "high"):
            actionable += 1
        if jsonl_handle is not None:
            jsonl_handle.write(json.dumps(finding.to_dict(), ensure_ascii=False) + "\n")
            jsonl_handle.flush()

    async def sweep(url: str) -> None:
        if not re.match(r"^https?://", url, re.IGNORECASE):
            url = "http://" + url
        if not _in_scope(url):
            return
        parts = urlsplit(url)
        params = [name for name, _value in parse_qsl(parts.query, keep_blank_values=True)]
        if not params:
            params = fallback_params[:6]
        for param in dict.fromkeys(params):
            for template in templates:
                token = unique_token("m", 8)
                payload = engine.render(template, token, "html")
                payload = apply_tamper(payload, getattr(args, "tamper", None))
                chain = getattr(args, "encoder", None) or []
                if chain and _HAS_ENCODERS and apply_encoder_chain is not None:
                    payload = apply_encoder_chain(payload, chain)
                probe_url = replace_query_param(url, param, payload)
                response = await http.get(probe_url, cache=False)
                if response.error or not response.text:
                    continue
                content_type = response.header("content-type", "")
                info = analyze_reflection(
                    response.text, token, payload, content_type
                )
                if not http_executable(info, content_type):
                    # Mass mode never launches a browser, so a candidate that
                    # cannot execute as a document (JSON, text/plain, dead zone)
                    # would be an inflated find.
                    continue
                finding = Finding(
                    kind="Reflected XSS (HTTP evidence)",
                    url=probe_url,
                    parameter=param,
                    method="GET",
                    payload=payload,
                    evidence=f"marker reflected unescaped ({info.detail})",
                    confidence="high",
                    confidence_rationale=(
                        "Delimiters survived verbatim in an executable context; mass mode "
                        "does not attempt browser confirmation."
                    ),
                    context=info.context,
                    detail="mass mode: browser confirmation not attempted",
                    tags=["mass"],
                    subkey=param,
                    source="query",
                    poc_url=probe_url,
                    request=response.request_dict(param),
                    response_status=response.status or 0,
                    response_excerpt=response_excerpt(response.text, token),
                )
                async with lock:
                    console.finding(finding)
                    emit(finding)
                break

    try:
        await http.start()
        semaphore = asyncio.Semaphore(max(1, args.concurrency))

        async def worker(target: str) -> None:
            async with semaphore:
                try:
                    await sweep(target)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    console.debug(f"mass: {target}: {exc}")
                finally:
                    stats.urls_done += 1
                    if stats.urls_done % 500 == 0:
                        console.info(
                            f"mass: {stats.urls_done}/{len(targets)} URLs, "
                            f"{stats.findings} finding(s)",
                            important=False,
                        )

        await asyncio.gather(*(worker(target) for target in targets))
        console.info(
            f"mass complete: {stats.urls_done} URL(s), {stats.requests} request(s), "
            f"{actionable} actionable finding(s)",
            important=True,
        )
    finally:
        await http.close()
        if jsonl_handle is not None:
            jsonl_handle.close()
    return 0, actionable


__all__ = [
    "MASS_PARAMETERS",
    "MASS_PAYLOADS",
    "cookies_from_text",
    "gather_targets",
    "parse_cookie_file",
    "parse_cookies",
    "parse_headers",
    "run_mass",
]
