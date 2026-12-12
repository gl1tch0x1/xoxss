"""MCP server (Phase 4): `xoxss mcp` over stdio.

Capability-gated on the optional `mcp` package (extra: `xoxss[mcp]`).
Supports both SDK generations with verified APIs:
- mcp 2.x: `mcp.server.mcpserver.MCPServer` with `tool()` + `run(transport=...)`
- mcp 1.x: `mcp.server.fastmcp.FastMCP` with the same surface

Tool handlers live in `interfaces/handlers.py` and are transport-free;
when the SDK is absent, importing this module still works and `serve()`
fails with a clear install hint instead of a fabricated transport.
"""

from __future__ import annotations

from typing import Any

from xoxss.interfaces import handlers


def _load_server_class() -> Any:
    # Dynamic import: supports both SDK generations without assuming the
    # installed layout (and without static-analysis resolution needs).
    import importlib

    for module_name, class_name in (
        ("mcp.server.mcpserver", "MCPServer"),  # mcp >= 2
        ("mcp.server.fastmcp", "FastMCP"),  # mcp 1.x
    ):
        try:
            module = importlib.import_module(module_name)
        except ImportError:
            continue
        server_cls = getattr(module, class_name, None)
        if server_cls is not None:
            return server_cls
    raise RuntimeError(
        "The 'mcp' package is not installed; install with: pip install 'xoxss[mcp]'"
    )


def build_mcp_server() -> Any:
    """Construct the MCP server with the three XOXSS tools registered."""
    server_cls = _load_server_class()
    server = server_cls("xoxss")

    @server.tool()
    async def scan_url(url: str, max_payloads: int = 4, browser: bool = False) -> dict:
        """Scan one URL (bounded, HTTP by default) and return confirmed findings plus unverified evidence."""
        return await handlers.scan_url(url, max_payloads=max_payloads, browser=browser)

    @server.tool()
    async def inspect_filter_profile(url: str, parameter: str, method: str = "GET") -> dict:
        """Canary-probe one parameter and return its character-survival FilterProfile."""
        return await handlers.inspect_filter_profile(url, parameter, method=method)

    @server.tool()
    async def get_findings(state_dir: str = ".xoxss", limit: int = 100) -> list:
        """List candidate findings (lifecycle + PoC status) from local finding databases."""
        return handlers.get_findings(state_dir, limit=limit)

    return server


def serve() -> None:
    """Run the MCP server on stdio (blocking)."""
    server = build_mcp_server()
    server.run(transport="stdio")


__all__ = ["build_mcp_server", "serve"]
