"""
Console abstraction, ANSI styling, live progress status line, and briefing UI.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import shutil
import string
import sys
import textwrap
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

if TYPE_CHECKING:
    from xoxss.core.finding import Finding

try:
    from xoxss.utils import ui as _ui
except Exception:  # pragma: no cover
    _ui = None

from xoxss import __version__
from xoxss.utils.helpers import fmt_duration, fmt_elapsed_compact, now_iso, strip_ansi, truncate

APP_NAME = "XOX$$"
# Single source of truth: the package version in ``xoxss/__init__.py`` (mirrored
# by ``pyproject.toml``).  Keeping a second literal here silently drifted every
# release, so the CLI, reports and ``--version`` output could disagree.
VERSION = __version__
CODENAME = "PERSISTENT"


class bcolors:
    """ANSI colour codes for terminal styling."""
    HEADER = "\033[95m"
    OKBLUE = "\033[94m"
    OKCYAN = "\033[96m"
    OKGREEN = "\033[92m"
    WARNING = "\033[93m"
    FAIL = "\033[91m"
    ENDC = "\033[0m"
    BOLD = "\033[1m"
    UNDERLINE = "\033[4m"
    DIM = "\033[2m"
    PURPLE = "\033[95m"
    PARAM = "\033[96m"
    CYAN = "\033[96m"
    GREY = "\033[90m"

    @classmethod
    def disable(cls) -> None:
        for name in list(vars(cls)):
            if name.isupper():
                setattr(cls, name, "")


def slugify(value: str, maxlen: int = 48) -> str:
    """Convert arbitrary string into filesystem-safe identifier."""
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", value).strip("-")
    return (slug or "target")[:maxlen]


def sanitize_text(text: Any, limit: int = 100000) -> str:
    """Escape control characters but keep newlines and SGR colour codes."""
    s = str(text).replace("\r", "\\r").replace("\x00", "\\0")
    s = re.sub(r"\x1b(?!\[[0-9;]*m)", lambda m: "\\x1b", s)
    s = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]", lambda m: "\\x%02x" % ord(m.group()), s)
    return s[:limit]


def unique_token(prefix: str = "z", length: int = 9) -> str:
    """Generate a random alphanumeric token for injection tracking."""
    alphabet = string.ascii_lowercase + string.digits
    return prefix + "".join(random.choice(alphabet) for _ in range(length))


def js_marker(token: str) -> str:
    """Quote-free JS snippet that records token in window.__xoxss_hits and triggers alert."""
    codes = ",".join(str(ord(ch)) for ch in token)
    return (
        f"/*{token}*/window.__xoxss_hits=(window.__xoxss_hits||[]);"
        f"window.__xoxss_hits.push(String.fromCharCode({codes}));"
        f"try{{window.alert(String.fromCharCode({codes}))}}catch(e){{}}"
    )


_DIALOG_CALL_RE = re.compile(
    r"\b(?P<fn>alert|confirm|prompt)\s*(?:`\s*1\s*`|\(\s*(?:1|'1'|\"1\"|`1`|)\s*\))",
    re.I,
)


def mark_ai_payload(payload: str, token: str) -> str:
    """Make an AI candidate attributable without breaking syntax."""
    codes = ",".join(str(ord(ch)) for ch in token)
    call = f"/*{token}*/String.fromCharCode({codes})"
    replaced = _DIALOG_CALL_RE.sub(lambda match: f"{match.group('fn')}({call})", payload)
    if replaced != payload:
        return replaced
    return (
        payload
        + f";/*{token}*/window.__xoxss_hits=(window.__xoxss_hits||[]);"
        + f"window.__xoxss_hits.push(String.fromCharCode({codes}));"
        + f"try{{window.alert(String.fromCharCode({codes}))}}catch(e){{}}"
    )


class Console:
    """Thread-safe console with optional live status line and file logging."""

    def __init__(
        self,
        verbose: bool = False,
        quiet: bool = False,
        log_file: Optional[str] = None,
        events_file: Optional[str] = None,
    ) -> None:
        self.verbose = verbose
        self.quiet = quiet
        self._lock = threading.RLock()
        self._status_text = ""
        self._status_thread: Optional[threading.Thread] = None
        self._status_stop = threading.Event()
        self._status_enabled = (not quiet) and sys.stdout.isatty()
        self.counts: Counter = Counter()
        self._phase_no = 0
        # Identical-line suppression (moderate-cleanup UX): the first
        # occurrence of an ok/info/warn message prints; repeats are counted
        # and flushed as one dim "(repeated xN more)" note at phase changes.
        self._seen_messages: set = set()
        self._repeat_counts: Dict[Tuple[str, str], int] = {}
        self._repeat_order: List[Tuple[str, str]] = []
        # note_once() aggregates: key -> [first_message, total_count]
        self._notes: Dict[str, List[Any]] = {}
        self._log_path: Optional[Path] = None
        self._events_path: Optional[Path] = Path(events_file) if events_file else None
        self._events_error_reported = False
        self._events_prev_hash = "0" * 64
        self._events_count = 0
        self._width_cache: Tuple[float, int] = (0.0, 100)
        if log_file:
            self._log_path = Path(log_file)
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                self._log_path.write_text("", encoding="utf-8")
            except OSError:
                self._log_path = None

    def event(self, name: str, **fields: Any) -> None:
        """Write one versioned JSONL event for automation and live monitoring."""
        if self._events_path is None:
            return
        event = {
            "schema_version": 1,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": name,
            **fields,
        }
        try:
            self._events_path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                self._events_count += 1
                event["event_id"] = f"ev_{self._events_count:06d}"
                event["prev_hash"] = self._events_prev_hash
                canonical = json.dumps(event, ensure_ascii=False, sort_keys=True, default=str)
                event_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                event["hash"] = event_hash
                with self._events_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
                self._events_prev_hash = event_hash
        except OSError as exc:
            if not self._events_error_reported:
                self._events_error_reported = True
                self.warn(f"Cannot write event stream {self._events_path}: {exc}")

    def audit_summary(self) -> Dict[str, Any]:
        """Hash-chain head for the JSONL event stream (finalize/audit)."""
        return {"events": self._events_count, "head": self._events_prev_hash}

    def start_status(self) -> None:
        if not self._status_enabled or self._status_thread is not None:
            return
        self._status_stop.clear()
        self._status_thread = threading.Thread(target=self._status_loop, daemon=True)
        self._status_thread.start()

    def stop_status(self) -> None:
        self._status_stop.set()
        if self._status_thread is not None:
            self._status_thread.join(timeout=1.0)
            self._status_thread = None
        with self._lock:
            self._clear_status_locked()

    def set_status(self, text: str) -> None:
        with self._lock:
            self._status_text = text

    def _fit_status(self, text: str) -> str:
        """Fit the live status line to the terminal width.

        An over-wide status wraps to a second row and every redraw then
        smears the display (the bottom line in the reported screenshot).
        """
        width = max(20, self._width() - 1)
        if _ui is not None:
            return _ui.fit(text, width)
        plain = strip_ansi(text)
        return text if len(plain) <= width else plain[: width - 1] + "\u2026"

    def _status_loop(self) -> None:
        last_drawn = ""
        while not self._status_stop.wait(0.5):
            with self._lock:
                try:
                    if self._status_text and self._status_text != last_drawn:
                        sys.stdout.write("\r\033[K" + self._fit_status(self._status_text))
                        sys.stdout.flush()
                        last_drawn = self._status_text
                except Exception:
                    pass

    def _clear_status_locked(self) -> None:
        if self._status_enabled:
            try:
                sys.stdout.write("\r\033[K")
                sys.stdout.flush()
            except Exception:
                pass

    def _width(self) -> int:
        now = time.monotonic()
        cached_at, cached = self._width_cache
        if now - cached_at < 1.0:
            return cached
        try:
            width = max(60, shutil.get_terminal_size((110, 30)).columns)
        except Exception:
            width = 100
        self._width_cache = (now, width)
        return width

    @staticmethod
    def _prefix(level: str) -> str:
        labels = {"info": "[*]", "ok": "[+]", "warn": "[!]", "error": "[-]", "debug": "[>]", "dim": "[·]", "raw": ""}
        # Bold symbols: the previous plain/dim rendering washed out on dark
        # and transparent terminal themes.
        colors = {
            "info": f"{bcolors.OKBLUE}{bcolors.BOLD}",
            "ok": f"{bcolors.OKGREEN}{bcolors.BOLD}",
            "warn": f"{bcolors.WARNING}{bcolors.BOLD}",
            "error": f"{bcolors.FAIL}{bcolors.BOLD}",
            "debug": f"{bcolors.GREY}{bcolors.BOLD}",
            "dim": f"{bcolors.GREY}{bcolors.BOLD}",
            "raw": "",
        }
        label = labels.get(level, "")
        if not label:
            return ""
        colour = colors.get(level, "")
        if not colour:
            return f"{label} "
        return (
            f"{bcolors.GREY}[{bcolors.ENDC}{colour}{label[1]}{bcolors.ENDC}"
            f"{bcolors.GREY}]{bcolors.ENDC} "
        )

    def rule(self, text: str = "", *, important: bool = True) -> None:
        """Numbered minimal phase header: ``01  TITLE .........``."""
        if self.quiet:
            return
        self.flush_repeats()
        self._phase_no += 1
        width = max(24, self._width() - 1)
        title = text.upper().strip()
        if not title:
            line = f"{bcolors.DIM}{'-' * width}{bcolors.ENDC}"
        else:
            label = f"{self._phase_no:02d}  {title}"
            dots = "." * max(3, width - len(label) - 1)
            line = (
                f"{bcolors.FAIL}{bcolors.BOLD}{self._phase_no:02d}{bcolors.ENDC}"
                f"  {bcolors.BOLD}{title}{bcolors.ENDC} "
                f"{bcolors.DIM}{dots}{bcolors.ENDC}"
            )
        self._emit("raw", line, important=True)

    def _wrap(self, message: str, width: int) -> str:
        lines: List[str] = []
        for raw in message.splitlines() or [""]:
            wrapped = textwrap.wrap(
                raw,
                width=max(20, width),
                break_long_words=False,
                break_on_hyphens=False,
            )
            lines.extend(wrapped or [""])
        return "\n".join(lines)

    def _emit(self, level: str, message: str, important: bool = False) -> None:
        if self.quiet and not important:
            return
        if level == "debug" and not self.verbose:
            return
        # Minimal default posture: routine info chatter is verbose-only.
        # Warnings, errors, phase completions (ok) and important lines
        # always show.
        if level == "info" and not important and not self.verbose:
            return
        if level in ("ok", "info", "warn"):
            key = (level, message)
            with self._lock:
                if key in self._seen_messages:
                    self._repeat_counts[key] = self._repeat_counts.get(key, 0) + 1
                    return
                self._seen_messages.add(key)
                self._repeat_order.append(key)
        width = self._width()
        prefix = self._prefix(level)
        if level == "raw":
            body_lines = sanitize_text(message).split("\n")
        else:
            body = self._wrap(sanitize_text(message), width - 4)
            body_lines = body.split("\n")
        if level == "raw":
            # Preformatted blocks (panels, banner art, JSON dumps, tracebacks)
            # carry their own alignment; a continuation indent would shift
            # every line after the first by four columns and break the box.
            text = "\n".join(body_lines)
        else:
            text = prefix + body_lines[0]
            for line in body_lines[1:]:
                text += "\n    " + line

        with self._lock:
            self.counts[level] += 1
            self._clear_status_locked()
            try:
                sys.stdout.write(text + "\n")
                sys.stdout.flush()
            except UnicodeEncodeError:
                enc = getattr(sys.stdout, "encoding", "ascii") or "ascii"
                sys.stdout.write(text.encode(enc, "replace").decode(enc, "replace") + "\n")
                sys.stdout.flush()
            except Exception:
                pass
            if self._status_text and self._status_enabled:
                try:
                    sys.stdout.write("\r\033[K" + self._fit_status(self._status_text))
                    sys.stdout.flush()
                except Exception:
                    pass
            if self._log_path is not None:
                try:
                    with self._log_path.open("a", encoding="utf-8", errors="replace") as handle:
                        handle.write(f"{now_iso()} {strip_ansi(text)}\n")
                except OSError:
                    pass

    def info(self, message: str, important: bool = False) -> None:
        self._emit("info", message, important)

    def ok(self, message: str, important: bool = True) -> None:
        self._emit("ok", message, important)

    def warn(self, message: str, important: bool = True) -> None:
        self._emit("warn", message, important)

    def error(self, message: str, important: bool = True) -> None:
        self._emit("error", message, important)

    def debug(self, message: str) -> None:
        self._emit("debug", message)

    def raw(self, message: str = "") -> None:
        self._emit("raw", message, important=True)

    def dim(self, message: str) -> None:
        """Quiet always-visible line for non-actionable summaries/notes."""
        if self.quiet:
            return
        self._emit("dim", message, important=True)

    def note_once(self, key: str, message: str, level: str = "warn") -> None:
        """Emit ``message`` for ``key`` once; count later calls for a flush note.

        For per-host/per-item findings that would otherwise spam one warning
        per entry (e.g. CSP bypass possible on every subdomain): the first
        call prints at ``level``, repeats are aggregated and reported by
        :meth:`flush_repeats` as ``(+N more)``.
        """
        with self._lock:
            entry = self._notes.get(key)
            if entry is not None:
                entry[1] += 1
                return
            self._notes[key] = [message, 1]
        self._emit(level, message, important=True)

    def flush_repeats(self) -> None:
        """Print one dim summary per suppressed-repeat group, then reset counts."""
        if self.quiet:
            return
        with self._lock:
            repeats = [
                (key, self._repeat_counts.pop(key, 0)) for key in self._repeat_order
            ]
            notes: List[Tuple[str, int]] = []
            for entry in self._notes.values():
                if entry[1] > 1:
                    notes.append((str(entry[0]), int(entry[1]) - 1))
                    entry[1] = 1
        for (_level, message), extra in repeats:
            if extra:
                self.dim(f"{truncate(strip_ansi(message), 100)} (repeated ×{extra} more)")
        for message, extra in notes:
            self.dim(f"{truncate(strip_ansi(message), 100)} (+{extra} more)")

    def finding(self, finding: Finding) -> None:
        """Display an actionable finding report in console.

        Minimal posture: confirmed findings render as a compact three-line
        block (severity line, inline payload, evidence/PoC line); verbose
        mode expands to the full block.  Unconfirmed medium/high evidence
        gets a one-line notice so live output stays trustworthy.
        """
        self.flush_repeats()
        confidence = finding.confidence or "low"
        confidence_style = {
            "confirmed": f"{bcolors.FAIL}{bcolors.BOLD}",
            "high": f"{bcolors.WARNING}{bcolors.BOLD}",
            "medium": f"{bcolors.WARNING}",
            "low": f"{bcolors.GREY}",
        }.get(confidence, bcolors.ENDC)
        if confidence != "confirmed" and not self.verbose:
            self._emit(
                "ok",
                f"{confidence_style}[{confidence.upper()}]{bcolors.ENDC} "
                f"{bcolors.GREY}(unconfirmed){bcolors.ENDC} {finding.kind} - "
                f"{finding.parameter} ({finding.method}) "
                f"{bcolors.DIM}{truncate(finding.url, 140)}{bcolors.ENDC} "
                f"id={finding.finding_id}",
                important=True,
            )
            return
        if confidence == "confirmed" and not self.verbose:
            poc_status = str(getattr(finding, "poc_status", "") or "")
            poc_type = str(getattr(finding, "poc_type", "") or "")
            parts = []
            if finding.context:
                parts.append(f"context {finding.context}")
            if finding.evidence:
                parts.append(truncate(finding.evidence, 70))
            if poc_status:
                parts.append(
                    f"PoC {poc_status.upper()}" + (f" ({poc_type})" if poc_type else "")
                )
            if finding.finding_id:
                parts.append(f"id {finding.finding_id}")
            payload_inline = " ".join(str(finding.payload or "").split())
            lines = [
                f"{confidence_style}[CONFIRMED]{bcolors.ENDC} "
                f"{bcolors.BOLD}{finding.kind}{bcolors.ENDC} — "
                f"{finding.parameter} ({finding.method})",
            ]
            if payload_inline:
                lines.append(
                    f"{bcolors.DIM}{truncate(payload_inline, 100)}{bcolors.ENDC}"
                )
            lines.append(
                f"{bcolors.GREY}{' · '.join(parts)}{bcolors.ENDC}"
                if parts
                else f"{bcolors.DIM}{truncate(finding.url, 120)}{bcolors.ENDC}"
            )
            self._emit("ok", "\n".join(lines), important=True)
            return
        lines = [
            f"{bcolors.BOLD}{finding.kind}{bcolors.ENDC}  "
            f"{confidence_style}[{confidence.upper()}]{bcolors.ENDC}",
            f"{bcolors.GREY}URL        :{bcolors.ENDC} {finding.url}",
            f"{bcolors.GREY}Parameter  :{bcolors.ENDC} {finding.parameter} ({finding.method})",
            f"{bcolors.GREY}Payload    :{bcolors.ENDC} {finding.payload}",
        ]
        if finding.context:
            lines.append(f"{bcolors.GREY}Context    :{bcolors.ENDC} {finding.context}")
        if finding.evidence:
            lines.append(f"{bcolors.GREY}Evidence   :{bcolors.ENDC} {truncate(finding.evidence, 240)}")
        if finding.detail:
            lines.append(f"{bcolors.GREY}Detail     :{bcolors.ENDC} {finding.detail}")
        if self.verbose and finding.confidence_rationale:
            lines.append(f"{bcolors.GREY}Rationale  :{bcolors.ENDC} {finding.confidence_rationale}")
        if finding.screenshot:
            lines.append(f"{bcolors.GREY}Screenshot :{bcolors.ENDC} {finding.screenshot}")
        poc_status = str(getattr(finding, "poc_status", "") or "")
        if poc_status:
            poc_type = str(getattr(finding, "poc_type", "") or "")
            lines.append(
                f"{bcolors.GREY}PoC        :{bcolors.ENDC} "
                f"{poc_status.upper()}" + (f" ({poc_type})" if poc_type else "")
            )
        if finding.poc_url:
            lines.append(f"{bcolors.GREY}PoC URL    :{bcolors.ENDC} {finding.poc_url}")
        if finding.poc_command:
            lines.append(f"{bcolors.GREY}PoC command:{bcolors.ENDC} {finding.poc_command}")
        if finding.finding_id:
            lines.append(f"{bcolors.GREY}Id         :{bcolors.ENDC} {finding.finding_id}")
        self._emit("ok", "\n".join(lines), important=True)


BANNER_UNICODE = r"""
██╗  ██╗ ██████╗ ██╗  ██╗ ███████╗ ███████╗
╚██╗██╔╝██╔═══██╗╚██╗██╔╝ ██╔════╝ ██╔════╝
 ╚███╔╝ ██║   ██║ ╚███╔╝  ███████╗ ███████╗
 ██╔██╗ ██║   ██║ ██╔██╗  ╚════██║ ╚════██║
██╔╝ ██╗╚██████╔╝██╔╝ ██╗ ███████║ ███████║
╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝ ╚══════╝ ╚══════╝
"""

BANNER_ASCII = r"""
 __  __  ____  __  __   ___   ___
 \ \/ / / __ \ \ \/ /  / _ \ / _ \
  \  / | |  | | \  /  | | | | | | |
  /  \ | |__| | /  \  | |_| | |_| |
 /_/\_\ \____/ /_/\_\  \___/ \___/
"""


def banner(console: Optional[Console] = None) -> None:
    """Print the XOXSS header: block-pixel logo with a white-to-red ramp."""
    art = BANNER_UNICODE
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        art.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        art = BANNER_ASCII

    painted = _ui.paint_ramp(art) if _ui is not None else None
    if painted is None:
        painted = f"{bcolors.OKCYAN}{art}{bcolors.ENDC}"

    subtitle = (
        f"{bcolors.FAIL}{bcolors.BOLD}{APP_NAME}{bcolors.ENDC}  "
        f"{bcolors.BOLD}ADVANCED XSS SCANNER{bcolors.ENDC}  "
        f"{bcolors.DIM}v{VERSION}{bcolors.ENDC}"
    )
    meta = f"{bcolors.DIM}AUTHORIZED TARGETS ONLY{bcolors.ENDC}"
    if _ui is not None and _ui.enabled():
        underline = _ui.rule("", width=54)
    else:
        underline = f"{bcolors.DIM}{'-' * 54}{bcolors.ENDC}"
    text = f"{painted}\n{subtitle}\n{meta}\n{underline}"
    if console is not None:
        console.raw(text)
    else:
        print(text)


def briefing_rows(args: Any, target: str) -> List[Tuple[str, str]]:
    """Return compact metadata rows shown in the pre-scan operation briefing."""
    profile = str(getattr(args, "profile", "balanced") or "balanced")
    if getattr(args, "no_browser", False):
        mode = "http-only"
    else:
        browser = str(getattr(args, "browser", "firefox") or "firefox")
        visibility = "headless" if getattr(args, "headless", False) else "headed"
        mode = f"{browser} ({visibility})"

    pacing = []
    if getattr(args, "threads", None):
        pacing.append(f"{args.threads} workers")
    if getattr(args, "concurrency", None):
        pacing.append(f"{args.concurrency} concurrent")
    if pacing:
        mode += " / " + " / ".join(str(item) for item in pacing)

    vectors = ["query/form"]
    vector_flags = (
        ("crawl", "crawl"),
        ("dom", "DOM"),
        ("scan_headers", "headers"),
        ("fuzz_params", "fuzz"),
        ("fuzz_paths", "paths"),
        ("path_xss", "path-xss"),
        ("fragment_xss", "fragment"),
        ("stored", "stored"),
        ("subdomains", "subdomains"),
        ("passive_urls", "passive-urls"),
        ("openapi", "openapi"),
        ("hybrid", "hybrid-zero-fp"),
        ("proto_pollution", "proto-pollution"),
        ("postmessage", "postMessage"),
        ("graphql", "graphql"),
        ("websocket", "websocket"),
    )
    for attr, label in vector_flags:
        if getattr(args, attr, False):
            vectors.append(label)
    vector_text = ", ".join(vectors[:6])
    if len(vectors) > 6:
        vector_text += f" (+{len(vectors) - 6} more)"

    evidence = "browser-verified" if not getattr(args, "no_browser", False) else "HTTP-only"
    if getattr(args, "oracle_verify", False):
        evidence += " + oracle"
    if getattr(args, "screenshot", False):
        evidence += " + screenshots"
    if getattr(args, "char_matrix", False):
        evidence += " + char-matrix"

    reports = getattr(args, "report", "all")
    artifacts = f"reports: {reports} -> {getattr(args, 'report_dir', '.xoxss/reports')}"
    if not getattr(args, "no_state", False):
        artifacts += f" | state: {getattr(args, 'state_dir', '.xoxss')}"

    rows = [
        ("TARGET", target),
        ("PROFILE", f"{profile} / {mode}"),
        ("VECTORS", vector_text),
        ("EVIDENCE", evidence),
        ("ARTIFACTS", artifacts),
    ]
    oob = getattr(args, "blind", None) or getattr(args, "interactsh", None)
    if oob:
        rows.append(("OOB", str(oob)))
    return rows


__all__ = [
    "APP_NAME",
    "CODENAME",
    "VERSION",
    "Console",
    "banner",
    "bcolors",
    "briefing_rows",
    "fmt_duration",
    "fmt_elapsed_compact",
    "js_marker",
    "mark_ai_payload",
    "now_iso",
    "sanitize_text",
    "slugify",
    "strip_ansi",
    "truncate",
    "unique_token",
]

