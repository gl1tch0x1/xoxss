"""Allow ``python -m xoxss`` to run the scanner.

``--help``/``--version`` are answered here with the light parser module only:
importing :mod:`xoxss.scanner` (aiohttp, bs4, payload corpora, ...) costs
~2 s and is pointless just to render help text.  Every other invocation
delegates to the scanner entry point unchanged.
"""

from __future__ import annotations

import sys
from typing import Optional, Sequence

_FAST_PATH_FLAGS = frozenset({"-h", "--help", "--version"})


def _wants_fast_path(argv: Sequence[str]) -> bool:
    for token in argv:
        if token == "--":
            break
        if token in ("mcp", "server"):
            # Subcommand interception lives in the app layer; never shortcut it.
            return False
        if token in _FAST_PATH_FLAGS:
            return True
    return False


def _render_lightweight(argv: Sequence[str]) -> None:
    """Parse with the light parser module; argparse exits for help/version."""
    from xoxss.cli_parser import build_parser
    from xoxss.core.config import USER_AGENT
    from xoxss.detection.tamper import TAMPERS
    from xoxss.utils.console import APP_NAME, VERSION

    # ".xoxss" mirrors scanner.DEFAULT_STATE_DIR (the parser default shown
    # in help text); kept literal so this path stays import-light.
    parser = build_parser(APP_NAME, VERSION, ".xoxss", USER_AGENT, TAMPERS.keys())
    parser.parse_args(list(argv))


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if _wants_fast_path(args):
        _render_lightweight(args)  # argparse exits with help/version output
    from xoxss.scanner import main as _scanner_main

    return _scanner_main(args)


if __name__ == "__main__":
    sys.exit(main())
