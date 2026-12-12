"""Shared tool handlers for the MCP server and REST API (Phase 4).

Transport-agnostic async functions (`scan_url`, `inspect_filter_profile`,
`get_findings`) with no MCP/HTTP dependencies, so both interfaces — and
tests — call exactly the same code.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from xoxss.core.config import ScanConfig
from xoxss.core.finding import ScanStats
from xoxss.core.http import HttpEngine
from xoxss.models import spec_finding
from xoxss.utils.console import Console
from xoxss.verifier.prober import probe_parameter


async def scan_url(
    url: str,
    *,
    max_payloads: int = 4,
    browser: bool = False,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Run a bounded single-target scan; return confirmed + unverified views."""
    from xoxss.scanner import XSSScanner

    console = Console(quiet=True, log_file=None)
    with tempfile.TemporaryDirectory(prefix="xoxss-mcp-") as tmp:
        config = ScanConfig(
            target=url,
            no_browser=not browser,
            browser="playwright" if browser else "firefox",  # type: ignore[arg-type]
            headless=True,
            browser_workers=1,
            no_state=True,
            no_resume=True,
            remote_payloads=False,
            payload_catalog=False,
            lazy_payloads=False,
            discover=False,
            crawl=False,
            dom=False,
            ast_analysis=False,
            check_libs=False,
            threads=1,
            concurrency=2,
            max_payloads=max(1, int(max_payloads)),
            timeout=max(3.0, float(timeout)),
            retries=0,
            report="none",
            state_dir=str(Path(tmp) / "state"),
            report_dir=str(Path(tmp) / "reports"),
        )
        scanner = XSSScanner(config.target, config, console)
        try:
            findings = await scanner.run()
            return {
                "url": url,
                "findings": [spec_finding(f) for f in scanner.report_findings],
                "unverified_evidence": [spec_finding(f) for f in scanner.report_unverified],
                "collected": len(findings),
                "leads": len(scanner.leads),
                "stats": {
                    "requests": scanner.stats.requests,
                    "payloads": scanner.stats.payloads,
                    "browser_checks": scanner.stats.browser_checks,
                    "errors": scanner.stats.errors,
                },
            }
        finally:
            db = getattr(scanner, "finding_db", None)
            if db is not None:
                db.close()


async def inspect_filter_profile(
    url: str,
    parameter: str,
    *,
    method: str = "GET",
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Canary-probe one parameter and return its FilterProfile as a dict."""
    console = Console(quiet=True, log_file=None)
    stats = ScanStats()
    engine = HttpEngine(
        console,
        stats,
        timeout=max(3.0, float(timeout)),
        retries=0,
        concurrency=1,
    )
    await engine.start()
    try:
        profile, analysis = await probe_parameter(
            engine, url, parameter, method=(method or "GET").upper(), timeout=max(3.0, float(timeout))
        )
    finally:
        await engine.close()
    return {
        "url": url,
        "parameter": parameter,
        "method": (method or "GET").upper(),
        "profile": profile.to_dict(),
        "context": analysis.detected_context.value
        if hasattr(analysis.detected_context, "value")
        else str(analysis.detected_context),
        "blocked_for_context": profile.is_blocked_for(),
        "confidence": analysis.confidence,
    }


def _discover_db_paths(state_dir: Path, report_dir: Optional[Path], target_root: Optional[Path]) -> List[Path]:
    paths: List[Path] = []
    seen: set = set()

    def _add(candidate: Path) -> None:
        if candidate.is_file() and str(candidate) not in seen:
            seen.add(str(candidate))
            paths.append(candidate)

    _add(state_dir / "temp" / "findings.db")
    roots = [state_dir / "target_report"]
    if report_dir is not None:
        roots.append(report_dir)
    if target_root is not None:
        roots.append(target_root)
    for root in roots:
        if root.is_dir():
            for candidate in sorted(root.rglob("findings.db")):
                _add(candidate)
    return paths


def get_findings(
    state_dir: str = ".xoxss",
    *,
    report_dir: Optional[str] = None,
    target_report_dir: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """List candidate findings (lifecycle + PoC status) across local DBs."""
    from xoxss.core.finding_db import FindingDB

    root = Path(state_dir)
    paths = _discover_db_paths(
        root,
        Path(report_dir) if report_dir else None,
        Path(target_report_dir) if target_report_dir else None,
    )
    rows: List[Dict[str, Any]] = []
    for path in paths:
        db = FindingDB(str(path))
        for row in db.list_findings(limit=max(1, int(limit))):
            poc = db.poc_for_finding(str(row.get("finding_id") or ""))
            rows.append(
                {
                    "finding_id": row.get("finding_id"),
                    "kind": row.get("kind"),
                    "url": row.get("url"),
                    "parameter": row.get("parameter"),
                    "method": row.get("method"),
                    "confidence": row.get("confidence"),
                    "evidence_level": row.get("evidence_level"),
                    "lifecycle": row.get("lifecycle"),
                    "poc_status": (poc or {}).get("status", ""),
                    "poc_type": (poc or {}).get("poc_type", ""),
                    "first_seen": row.get("first_seen"),
                    "last_validated": row.get("last_validated"),
                }
            )
    rows.sort(key=lambda item: str(item.get("first_seen") or ""), reverse=True)
    return rows[: max(1, int(limit))]


__all__ = ["get_findings", "inspect_filter_profile", "scan_url"]
