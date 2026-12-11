"""Operation briefing rendering (mixin for XSSScanner).

Minimal posture: two lines — target/profile, then vectors/evidence/output —
instead of a boxed panel.  Full detail remains in the JSON report.
"""

from __future__ import annotations

import textwrap
from typing import Any

from xoxss.utils.console import bcolors, briefing_rows, strip_ansi


class BriefingMixin:
    """``_print_briefing`` for :class:`xoxss.scanner.XSSScanner`."""

    # Attributes supplied by XSSScanner (see CrawlerMixin pattern).
    args: Any
    console: Any
    target: str

    def _fit(self, text: str) -> str:
        width = max(24, self.console._width() - 1)
        plain = strip_ansi(text)
        if len(plain) <= width:
            return text
        return plain[: width - 1] + "…"

    def _print_briefing(self) -> bool:
        """Render the two-line operation briefing; False when quiet/empty."""
        if self.console.quiet:
            return False
        rows = dict(briefing_rows(self.args, self.target))
        if not rows:
            return False
        profile_parts = [
            part.strip()
            for part in str(rows.get("PROFILE") or "").split("/")
            if part.strip()
        ]
        evidence = str(rows.get("EVIDENCE") or "")
        line1 = f"{bcolors.BOLD}{self.target}{bcolors.ENDC}"
        if profile_parts:
            line1 += f" · {bcolors.WARNING}{profile_parts[0]}{bcolors.ENDC}"
            if len(profile_parts) > 1:
                line1 += f" {bcolors.DIM}· {' · '.join(profile_parts[1:])}{bcolors.ENDC}"
        parts = []
        vectors = str(rows.get("VECTORS") or "").strip()
        if vectors:
            parts.append(f"vectors {vectors}")
        if evidence:
            parts.append(f"evidence {evidence}")
        oob = str(rows.get("OOB") or "").strip()
        if oob:
            parts.append(f"oob {oob}")
        artifacts = str(rows.get("ARTIFACTS") or "")
        dest = artifacts.split("->")[-1].strip() if "->" in artifacts else artifacts.strip()
        if dest:
            parts.append(f"output {dest}")
        self.console.raw("")
        self.console.raw(self._fit(line1))
        if parts:
            width = max(24, self.console._width() - 1)
            for chunk in textwrap.wrap(
                " · ".join(parts),
                width=width,
                break_long_words=False,
                break_on_hyphens=False,
            ):
                self.console.raw(self._fit(f"{bcolors.DIM}{chunk}{bcolors.ENDC}"))
        self.console.raw("")
        return True
