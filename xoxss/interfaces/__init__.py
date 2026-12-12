"""External interfaces (Phase 4): MCP server + hardened REST API.

Both transports delegate to the shared, transport-agnostic handlers in
`interfaces/handlers.py`; neither duplicates scan logic.
"""

from xoxss.interfaces import handlers

__all__ = ["handlers"]
