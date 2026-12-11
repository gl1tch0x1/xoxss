"""JSON report data model and writer."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict

from xoxss.reports.common import APP_NAME, VERSION, iter_report_findings, iter_report_leads, iter_report_unverified, now_iso

if TYPE_CHECKING:
    from xoxss.scanner import XSSScanner


def report_payload(scanner: XSSScanner) -> Dict[str, Any]:
    args = getattr(scanner, "args", None)
    pool = getattr(scanner, "pool", None)
    scope_blocked_requests = sum(
        int(getattr(engine, "scope_blocked_requests", 0) or 0)
        for engine in (getattr(pool, "engines", None) or [])
    )
    browser_requested = not bool(getattr(args, "no_browser", False))
    browser_available = bool(pool and pool.engines)
    coverage_notes = []
    if not browser_requested:
        coverage_notes.append("Browser execution verification was disabled by configuration")
    elif not browser_available:
        coverage_notes.append("Browser execution verification was requested but no browser worker started")
    if not bool(getattr(args, "crawl", False)):
        coverage_notes.append("Crawling was disabled; only the target and enabled recon seeds were scanned")
    fuzz_requested = getattr(args, "fuzz", None)
    if fuzz_requested is None:
        fuzz_requested = bool(getattr(args, "crawl", False))
    if not fuzz_requested:
        coverage_notes.append("Post-crawl path and hidden-parameter fuzzing was disabled")
    if not bool(getattr(args, "browser_discovery", False)):
        coverage_notes.append("Runtime SPA route and XHR/fetch discovery was disabled")
    if not bool(getattr(args, "stored", False)):
        coverage_notes.append("Stored-XSS follow-up checks were disabled")
    if not bool(getattr(args, "dom_source_probes", False)):
        coverage_notes.append("Storage, window.name, and postMessage DOM source probes were disabled")
    if not bool(getattr(args, "dangling_markup", True)):
        coverage_notes.append("Dangling markup injection probes were disabled")
    if not bool(getattr(args, "header_injection", True)):
        coverage_notes.append("CRLF/HTTP response-splitting probes were disabled")
    if not bool(getattr(args, "external_tools", False)):
        coverage_notes.append("Optional external recon and verification tools were disabled")
    if not getattr(args, "auth_state", None) and not (
        getattr(args, "headers", None) or getattr(args, "cookies", None)
    ):
        coverage_notes.append("No authenticated session material was supplied; access-controlled routes may be missing")
    if scanner.stats.truncated_responses:
        coverage_notes.append(
            f"{scanner.stats.truncated_responses} response(s) were truncated at the configured byte limit"
        )
    if scope_blocked_requests:
        coverage_notes.append(
            f"{scope_blocked_requests} browser request(s) to out-of-scope URLs were blocked"
        )
    if scanner.stats.errors:
        coverage_notes.append(
            f"{scanner.stats.errors} HTTP request(s) failed; affected endpoints may have incomplete coverage"
        )
    if getattr(scanner.stats, "redirects_blocked", 0):
        coverage_notes.append(
            f"{scanner.stats.redirects_blocked} redirect(s) left the configured scope and were not followed"
        )
    if scanner.stats.urls_failed:
        coverage_notes.append(
            f"{scanner.stats.urls_failed} URL(s) did not complete and remain retryable in the checkpoint"
        )
    if scanner.mutation_findings:
        coverage_notes.append(
            f"{len(scanner.mutation_findings)} response transformation(s) were observed; these are signals, not XSS findings"
        )
    recon_errors = scanner.state.extra.get("recon_errors", [])
    if recon_errors:
        coverage_notes.append(f"{len(recon_errors)} optional recon source(s) failed; successful sources continued")
    statuses = getattr(scanner.state, "url_status", {})
    status_counts: Dict[str, int] = {}
    for status in statuses.values():
        name = str(status.get("status", "unknown")) if isinstance(status, dict) else "unknown"
        status_counts[name] = status_counts.get(name, 0) + 1
    # Detector failures make the run's coverage incomplete; a report that omits
    # them reads as "nothing to find" when the truth is "we stopped looking".
    if scanner.stats.analyzer_errors:
        coverage_notes.append(
            f"{scanner.stats.analyzer_errors} detector(s) failed during the scan; "
            "coverage is incomplete and a clean result is not evidence of a clean target"
        )
    return {
        "tool": APP_NAME,
        "version": VERSION,
        "target": scanner.target,
        "finished": now_iso(),
        "duration_seconds": round(scanner.stats.elapsed, 2),
        "coverage_notes": coverage_notes,
        "verification": {
            "browser_requested": browser_requested,
            "browser_available": browser_available,
            "browser_checks": scanner.stats.browser_checks,
            "scope_blocked_requests": scope_blocked_requests,
            "http_errors": scanner.stats.errors,
            "truncated_responses": scanner.stats.truncated_responses,
        },
        "coverage": {
            "url_status_counts": status_counts,
            "failed_urls": [
                {"url": url, **status}
                for url, status in statuses.items()
                if isinstance(status, dict) and status.get("status") == "failed"
            ][:5000],
            "recon_errors": recon_errors[:100] if isinstance(recon_errors, list) else [],
            "browser_discovered_requests": scanner.state.extra.get("browser_discovered_requests", [])[:5000],
        },
        "waf": scanner.waf.names,
        "waf_blocking": scanner.waf.blocking,
        "stats": asdict(scanner.stats),
        "detector_failures": [
            failure.to_dict() for failure in scanner.diagnostics.failures
        ],
        "endpoint_count": len(scanner.endpoints),
        "endpoints": sorted(scanner.endpoints)[:5000],
        "recon": {
            "subdomains": scanner.subdomains[:5000],
            "passive_urls": scanner.passive_urls[:5000],
            "openapi_operations": [
                operation.to_dict() for operation in scanner.api_operations[:500]
            ],
            "external_tools": scanner.external_summary,
            "js_intel": [
                intel.to_dict(reveal=bool(getattr(args, "show_secrets", False)))
                for intel in scanner.js_intel[:25]
            ],
            "endpoint_sources": scanner.state.extra.get("endpoint_sources", {}),
            "external_parameters": scanner.state.extra.get("external_parameters", {}),
        },
        "oob": scanner.oob.to_dict() if scanner.oob is not None else {},
        "external_findings": [item.to_dict() for item in scanner.external_findings[:500]],
        "vulnerable_libraries": [
            {
                "name": lib.name,
                "version": lib.version,
                "cve": lib.cve,
                "severity": lib.severity,
                "url": lib.url,
            }
            for lib in scanner.vulnerable_libs
        ],
        "jsonp_findings": scanner.jsonp_findings,
        "csp_issues": scanner.csp_issues,
        "cors_issues": scanner.cors_issues,
        "proto_pollution_sources": scanner.proto_pollution_findings,
        "trusted_types_issues": scanner.policy_issues,
        "dom_clobbering": scanner.dom_clobber_findings,
        "postmessage": scanner.postmessage_findings,
        "websocket": scanner.websocket_findings,
        "file_upload": scanner.file_upload_findings,
        "graphql": scanner.graphql_endpoints,
        "blind_markers": list(scanner.blind_markers)[:500],
        "findings": [finding.to_dict() for finding in iter_report_findings(scanner)],
        "findings_total": len(iter_report_findings(scanner)),
        # Unconfirmed medium/high evidence, explicitly separated from the
        # confirmed findings above (strict normal reporting).
        "unverified_evidence": [finding.to_dict() for finding in iter_report_unverified(scanner)],
        "unverified_total": len(iter_report_unverified(scanner)),
        # Unverified low-confidence candidates, kept apart from findings so
        # consumers never mistake inert reflections / static pattern hits for
        # actionable vulnerabilities.
        "leads": [finding.to_dict() for finding in iter_report_leads(scanner)],
        "leads_total": len(getattr(scanner, "leads", []) or []),
        "min_confidence": getattr(getattr(scanner, "args", None), "min_confidence", None),
        "transformation_observations": scanner.mutation_findings[:300],
        "planner": {
            "enabled": bool(getattr(scanner, "planner_enabled", True)),
            "outcome": str(getattr(scanner, "outcome", "") or ""),
            "scheduler": _safe_scheduler_stats(scanner),
            "test_plans": list(getattr(scanner, "test_plans", []) or [])[-200:],
        },
        "audit": _audit_summary(scanner),
        "dom_surface": (scanner.state.extra.get("dom_surface") or {}),
        "sanitizers": list(scanner.state.extra.get("dom_surface_sanitizers") or []),
        "csp_gadgets": list(scanner.state.extra.get("csp_gadgets") or []),
        "baselines": {"stats": _baseline_stats(scanner)},
    }


def _audit_summary(scanner: XSSScanner) -> Dict[str, Any]:
    """Hash-chain head/count for the JSONL event stream, when available."""
    console = getattr(scanner, "console", None)
    summary = getattr(console, "audit_summary", None)
    if callable(summary):
        try:
            result = summary()
            if isinstance(result, dict):
                return result
        except Exception:
            pass
    state = getattr(scanner, "state", None)
    extra = getattr(state, "extra", {}) or {}
    return {
        "events": int(extra.get("audit_events") or 0),
        "head": str(extra.get("audit_head") or ""),
    }


def _baseline_stats(scanner: XSSScanner) -> Dict[str, Any]:
    baselines = getattr(scanner, "baselines", None)
    stats = getattr(baselines, "stats", None)
    if callable(stats):
        try:
            result = stats()
            if isinstance(result, dict):
                return result
        except Exception:
            pass
    state = getattr(scanner, "state", None)
    extra = getattr(state, "extra", {}) or {}
    stored = extra.get("baseline_stats")
    return stored if isinstance(stored, dict) else {}


def _safe_scheduler_stats(scanner: XSSScanner) -> Dict[str, Any]:
    scheduler = getattr(scanner, "scheduler", None)
    stats = getattr(scheduler, "stats", None)
    if not callable(stats):
        return {}
    try:
        result = stats()
        return result if isinstance(result, dict) else {}
    except Exception:
        return {}


def write_json_report(path: Path, scanner: XSSScanner) -> None:
    path.write_text(json.dumps(report_payload(scanner), indent=2, ensure_ascii=False), encoding="utf-8")
