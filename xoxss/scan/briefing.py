"""Operation briefing rendering (mixin for XSSScanner).

Kept out of ``xoxss/scanner.py`` so the coordinator stays focused on scan
orchestration; the rendering itself is pure console/UI composition over
``briefing_rows`` and the shared ``ui.panel`` widget.
"""

from __future__ import annotations

from typing import Any, List

from xoxss.utils import ui as _ui
from xoxss.utils.console import briefing_rows


class BriefingMixin:
    """``_print_briefing`` for :class:`xoxss.scanner.XSSScanner`."""

    # Attributes supplied by XSSScanner (see CrawlerMixin for the pattern).
    args: Any
    console: Any
    target: str

    def _print_briefing(self) -> bool:
        """Render the operation briefing; returns False when output is plain."""
        if self.console.quiet or _ui is None or not _ui.enabled():
            return False
        rows = briefing_rows(self.args, self.target)
        if not rows:
            return False

        label_width = max(len(label) for label, _ in rows)
        width = min(88, max(56, self.console._width() - 2))
        # panel() clamps to the terminal width (and floors at 34); value
        # truncation must use that effective outer width or long values
        # overflow the right border and wrap the box.
        outer = max(34, min(width, _ui.safe_width() - 2))
        max_val_len = outer - label_width - 10

        formatted_lines: List[str] = []
        for label, raw_val in rows:
            lbl = _ui.paint(label.ljust(label_width), _ui.CYAN, _ui.BOLD)
            sep = _ui.paint("›", "\033[38;5;242m")

            if label == "TARGET":
                styled_val = _ui.paint(raw_val, _ui.WHITE, _ui.BOLD)
            elif label == "PROFILE":
                parts = [p.strip() for p in raw_val.split("/") if p.strip()]
                if len(parts) >= 1:
                    prof = _ui.paint(parts[0], _ui.YELLOW, _ui.BOLD)
                    rest_parts = [prof]
                    for p in parts[1:]:
                        if "headless" in p or "headed" in p or "http-only" in p:
                            rest_parts.append(_ui.paint(p, _ui.WHITE))
                        else:
                            rest_parts.append(_ui.paint(p, _ui.GREY))
                    styled_val = f" {_ui.paint('•', _ui.GREY_DARK)} ".join(rest_parts)
                else:
                    styled_val = raw_val
            elif label == "VECTORS":
                if "(+" in raw_val:
                    base, extra = raw_val.rsplit("(+", 1)
                    count = extra.strip().split()[0].rstrip(")") if extra.strip() else ""
                    styled_val = _ui.paint(base.rstrip(), _ui.WHITE) + " " + _ui.paint(f"(+{count} more)", _ui.CYAN, _ui.BOLD)
                else:
                    styled_val = _ui.paint(raw_val, _ui.WHITE)
            elif label == "EVIDENCE":
                dot_color = _ui.YELLOW if "HTTP-only" in raw_val else _ui.GREEN
                styled_val = _ui.paint("\u25cf", dot_color) + " " + _ui.paint(raw_val, _ui.WHITE)
            elif label == "ARTIFACTS":
                if "->" in raw_val:
                    fmt, dest = raw_val.split("->", 1)
                    styled_val = _ui.paint(fmt.strip(), _ui.GREY) + " " + _ui.paint("→", _ui.BRAND_BRIGHT) + " " + _ui.paint(dest.strip(), _ui.CYAN)
                else:
                    styled_val = _ui.paint(raw_val, _ui.GREY)
            elif label == "OOB":
                styled_val = _ui.paint(raw_val, _ui.CYAN, _ui.BOLD)
            else:
                styled_val = raw_val

            vis_len = len(_ui.strip_ansi(styled_val))
            if vis_len > max_val_len and max_val_len > 10:
                plain = _ui.strip_ansi(styled_val)
                styled_val = plain[:max_val_len - 1] + "…"

            formatted_lines.append(f" {lbl}  {sep}  {styled_val}")

        self.console.raw("")
        card = _ui.panel("Operation Briefing", formatted_lines, width=width, accent=_ui.BRAND, style="badge")
        self.console.raw(card)
        self.console.raw("")
        return True
