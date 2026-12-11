"""Markdown scan report renderer."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from xoxss.reports.common import APP_NAME, fmt_duration, iter_report_findings, iter_report_leads, iter_report_unverified
from xoxss.reports.json import report_payload

if TYPE_CHECKING:
    from xoxss.scanner import XSSScanner


def write_markdown_report(path: Path, scanner: XSSScanner) -> None:  # noqa: C901
    # Report rendering is a flat sequence of optional sections; the branch
    # count is inherent to the report schema rather than tangled logic.
    # Tracked for section-helper extraction with the other report writers.
    data = report_payload(scanner)
    lines = [
        f"# {APP_NAME} scan report",
        "",
        f"- **Target:** `{scanner.target}`",
        f"- **Finished:** {data['finished']}",
        f"- **Duration:** {fmt_duration(scanner.stats.elapsed)}",
        f"- **URLs scanned:** {scanner.stats.urls_done}/{scanner.stats.urls_total}",
        f"- **URLs failed:** {scanner.stats.urls_failed}",
        f"- **WAF:** {scanner.waf.label()}",
        f"- **Requests:** {scanner.stats.requests}",
        f"- **Endpoints discovered:** {len(scanner.endpoints)}",
        f"- **Injection points:** {scanner.stats.points}",
        f"- **Payloads sent:** {scanner.stats.payloads}",
        f"- **Vulnerable libraries:** {len(scanner.vulnerable_libs)}",
        f"- **JSONP findings:** {len(scanner.jsonp_findings)}",
        f"- **CSP issues:** {len(scanner.csp_issues)}",
        f"- **CORS issues:** {len(scanner.cors_issues)}",
        f"- **Redirects blocked:** {scanner.stats.redirects_blocked}",
        f"- **Dangling markup:** {scanner.stats.dangling_hits}",
        f"- **Response splitting:** {scanner.stats.response_splitting_hits}",
        f"- **Detector failures:** {data['stats'].get('analyzer_errors', 0)}",
        f"- **XSS Findings:** {len(iter_report_findings(scanner))}",
        f"- **Unverified leads:** {len(iter_report_leads(scanner))}",
        f"- **Unverified evidence:** {len(iter_report_unverified(scanner))}",
        "",
    ]
    if data.get("coverage_notes"):
        lines += ["## Coverage notes", ""]
        lines.extend(f"- {note}" for note in data["coverage_notes"])
        lines.append("")
    planner_block = data.get("planner") or {}
    scheduler_stats = planner_block.get("scheduler") or {}
    if scheduler_stats:
        deferred_reasons = scheduler_stats.get("deferred_reasons") or {}
        if isinstance(deferred_reasons, dict) and deferred_reasons:
            reasons_text = ", ".join(
                f"{reason}×{count}" for reason, count in sorted(deferred_reasons.items())
            )
        else:
            reasons_text = "none"
        lines += [
            "## Planner",
            "",
            f"- **Enabled:** {planner_block.get('enabled')}",
            f"- **Outcome:** {planner_block.get('outcome') or 'n/a'}",
            f"- **Candidates:** {scheduler_stats.get('total', 0)} "
            f"(deferred: {scheduler_stats.get('deferred', 0)}; reasons: {reasons_text})",
            f"- **Duplicates suppressed:** {scheduler_stats.get('duplicates', 0)}",
            "",
            "Planner decisions control scheduling only; they are not vulnerability verdicts.",
            "",
        ]
    dom_surface = data.get("dom_surface") or {}
    csp_gadgets = data.get("csp_gadgets") or []
    if dom_surface or csp_gadgets:
        lines += ["## DOM surface", ""]
        sanitizers = data.get("sanitizers") or []
        if sanitizers:
            lines.append(f"- **Sanitizers:** {', '.join(str(s) for s in sanitizers)}")
        clobber = dom_surface.get("clobber_candidates") or []
        if clobber:
            lines.append(f"- **DOM-clobbering candidates:** {len(clobber)}")
        pp_candidates = dom_surface.get("pp_candidates") or []
        if pp_candidates:
            lines.append(f"- **Prototype-pollution candidates:** {len(pp_candidates)}")
        for gadget in csp_gadgets[:5]:
            if isinstance(gadget, dict):
                lines.append(f"- **CSP gadget:** {gadget.get('endpoint', '')}")
        lines.append("")
    if scanner.mutation_findings:
        lines += ["## Input transformation observations", ""]
        for item in scanner.mutation_findings[:100]:
            lines.append(
                f"- `{item['name']}` on `{item['parameter']}` at `{item['url']}`: {item['evidence']}"
            )
        lines += ["", "These observations are not XSS findings by themselves.", ""]

    if scanner.policy_issues:
        lines += ["## Trusted Types issues", "",
                  "| # | URL | Issue |", "|---|-----|-------|"]
        for index, item in enumerate(scanner.policy_issues[:100], 1):
            lines.append(f"| {index} | {item['url']} | {'; '.join(item['issues'])} |")
        if len(scanner.policy_issues) > 100:
            lines.append(f"... and {len(scanner.policy_issues) - 100} more (see JSON report)")
        lines += [""]

    if scanner.dom_clobber_findings:
        lines += ["## DOM clobbering", "",
                  "| # | URL | Type | Property | Element | Severity |",
                  "|---|-----|------|----------|---------|----------|"]
        for index, item in enumerate(scanner.dom_clobber_findings[:100], 1):
            lines.append(
                f"| {index} | {item['url']} | {item['type']} | {item['property']} "
                f"| {item['element'].replace('|', '%7C')} | {item['severity']} |"
            )
        if len(scanner.dom_clobber_findings) > 100:
            lines.append(f"... and {len(scanner.dom_clobber_findings) - 100} more (see JSON report)")
        lines += [""]

    if scanner.postmessage_findings:
        lines += ["## postMessage sinks", "",
                  "| # | Script | Sink | Origin validated | Description |",
                  "|---|--------|------|------------------|-------------|"]
        for index, item in enumerate(scanner.postmessage_findings[:100], 1):
            origin = "yes" if item['origin_validated'] else "**no**"
            lines.append(
                f"| {index} | {item['url']} | {item['sink']} | {origin} "
                f"| {item['description'].replace('|', '%7C')} |"
            )
        if len(scanner.postmessage_findings) > 100:
            lines.append(f"... and {len(scanner.postmessage_findings) - 100} more (see JSON report)")
        lines += [""]

    if scanner.websocket_findings:
        lines += ["## WebSocket sinks", "",
                  "| # | Script | Sink | Snippet | Description |", "|---|--------|------|---------|-------------|"]
        for index, item in enumerate(scanner.websocket_findings[:100], 1):
            lines.append(
                f"| {index} | {item['url']} | {item['sink']} "
                f"| {item['location'].replace('|', '%7C')} "
                f"| {item['description'].replace('|', '%7C')} |"
            )
        if len(scanner.websocket_findings) > 100:
            lines.append(f"... and {len(scanner.websocket_findings) - 100} more (see JSON report)")
        lines += [""]

    if scanner.file_upload_findings:
        lines += ["## File upload forms", ""]
        for item in scanner.file_upload_findings[:100]:
            lines.append(f"- {item['url']}")
        if len(scanner.file_upload_findings) > 100:
            lines.append(f"... and {len(scanner.file_upload_findings) - 100} more (see JSON report)")
        lines += [""]

    if scanner.graphql_endpoints:
        lines += ["## GraphQL endpoints", "",
                  "| # | URL | Introspection open |", "|---|-----|--------------------|"]
        for index, item in enumerate(scanner.graphql_endpoints[:100], 1):
            lines.append(
                f"| {index} | {item['url']} | {'**yes**' if item['introspection'] else 'no'} |"
            )
        if len(scanner.graphql_endpoints) > 100:
            lines.append(f"... and {len(scanner.graphql_endpoints) - 100} more (see JSON report)")
        lines += [""]

    if scanner.vulnerable_libs:
        lines += [
            "## Vulnerable JavaScript Libraries",
            "",
            "| # | Library | Version | Severity | CVE | URL |",
            "|---|---------|---------|----------|-----|-----|",
        ]
        for index, lib in enumerate(scanner.vulnerable_libs[:100], 1):
            url = lib.url.replace("|", "%7C")
            lines.append(
                f"| {index} | {lib.name} | {lib.version} | {lib.severity} | {lib.cve} | {url} |"
            )
        if len(scanner.vulnerable_libs) > 100:
            lines.append(f"... and {len(scanner.vulnerable_libs) - 100} more (see JSON report)")
        lines += [""]

    if scanner.jsonp_findings:
        lines += [
            "## JSONP XSS Findings",
            "",
            "| # | URL | Callback Parameter | PoC URL | Evidence |",
            "|---|-----|-------------------|---------|---------|",
        ]
        for index, finding in enumerate(scanner.jsonp_findings[:100], 1):
            url = finding['url'].replace("|", "%7C")
            poc = str(finding.get('poc_url', '') or '').replace("|", "%7C")
            lines.append(
                f"| {index} | {url} | {finding['callback_param']} | {poc} | {finding['evidence'][:80]} |"
            )
        if len(scanner.jsonp_findings) > 100:
            lines.append(f"... and {len(scanner.jsonp_findings) - 100} more (see JSON report)")
        lines += [""]

    if scanner.csp_issues:
        lines += [
            "## CSP Bypass Opportunities",
            "",
            "| # | URL | Issues |",
            "|---|-----|-------|",
        ]
        for index, issue in enumerate(scanner.csp_issues[:100], 1):
            url = issue['url'].replace("|", "%7C")
            issues_str = ", ".join(issue['issues'][:2])
            lines.append(f"| {index} | {url} | {issues_str} |")
        if len(scanner.csp_issues) > 100:
            lines.append(f"... and {len(scanner.csp_issues) - 100} more (see JSON report)")
        lines += [""]

    if scanner.cors_issues:
        lines += [
            "## CORS Misconfigurations",
            "",
            "| # | URL | Issues |",
            "|---|-----|-------|",
        ]
        for index, issue in enumerate(scanner.cors_issues[:100], 1):
            url = issue['url'].replace("|", "%7C")
            issues_str = ", ".join(issue['issues'][:2])
            lines.append(f"| {index} | {url} | {issues_str} |")
        if len(scanner.cors_issues) > 100:
            lines.append(f"... and {len(scanner.cors_issues) - 100} more (see JSON report)")
        lines += [""]

    if iter_report_findings(scanner):
        lines += [
            "## XSS Findings",
            "",
            "| # | ID | Severity | Type | Method | Parameter | URL |",
            "|---|----|----------|------|--------|-----------|-----|",
        ]
        for index, finding in enumerate(iter_report_findings(scanner), 1):
            url = finding.url.replace("|", "%7C")
            lines.append(
                f"| {index} | `{finding.finding_id}` | {finding.confidence} | {finding.kind} | "
                f"{finding.method} | `{finding.parameter}` | {url} |"
            )
        lines += ["", "## Details", ""]
        for index, finding in enumerate(iter_report_findings(scanner), 1):
            lines += [
                f"### {index}. {finding.kind} ({finding.confidence})",
                "",
                f"- **Finding ID:** `{finding.finding_id}`",
                f"- **URL:** {finding.url}",
                f"- **Parameter:** `{finding.parameter}` ({finding.method})",
                f"- **Source:** {finding.source or 'n/a'}",
                f"- **Context:** {finding.context or 'n/a'}",
                f"- **Evidence:** {finding.evidence or 'n/a'}",
                f"- **Confidence:** {finding.confidence_rationale or 'n/a'}",
                f"- **Detail:** {finding.detail or 'n/a'}",
            ]
            if finding.char_matrix:
                groups: dict = {}
                for char, status in finding.char_matrix.items():
                    groups.setdefault(status, []).append(char)
                rendered_matrix = "; ".join(
                    f"{status}: {''.join(chars)}" for status, chars in groups.items()
                )
                lines.append(f"- **Character matrix:** {rendered_matrix}")
            if finding.sink:
                lines.append(
                    f"- **Sink:** `{finding.sink}`"
                    + (f" at `{finding.dom_path}`" if finding.dom_path else "")
                )
            if finding.request:
                request = finding.request
                lines.append(
                    f"- **Request:** `{request.get('method', finding.method)} "
                    f"{request.get('url', finding.url)}`"
                )
                request_headers = request.get("headers") or {}
                if request_headers:
                    rendered = "; ".join(
                        f"{name}: {value}" for name, value in request_headers.items()
                    )
                    lines.append(f"- **Request headers:** `{rendered}`")
                if request.get("body"):
                    lines += ["", "```http", str(request["body"]), "```", ""]
            if finding.response_status:
                lines.append(f"- **Response status:** {finding.response_status}")
            if finding.response_excerpt:
                lines += ["", "**Response excerpt** (around the marker):", "", "```html", finding.response_excerpt, "```", ""]
            if finding.oob:
                oob = finding.oob
                lines.append(f"- **OOB callback:** {oob.get('callback', 'n/a')}")
                if oob.get("page_url"):
                    lines.append(f"- **Callback page URL:** {oob['page_url']}")
                if oob.get("cookies"):
                    lines.append(f"- **Callback cookies:** {'; '.join(oob['cookies'])}")
                if oob.get("timestamp"):
                    lines.append(f"- **Callback time:** {oob['timestamp']}")
            if finding.poc_url:
                lines.append(f"- **PoC URL:** {finding.poc_url}")
            else:
                lines.append("- **PoC URL:** n/a")
            if finding.poc_curl:
                lines += ["", "```bash", finding.poc_curl, "```", ""]
            elif finding.poc_command:
                lines += ["", "```bash", finding.poc_command, "```", ""]
            if finding.poc_html:
                lines.append(
                    "- **Browser form PoC:** base64 data URL "
                    f"({len(finding.poc_html)} chars) included in the JSON report"
                )
            lines += [
                f"- **Screenshot:** {finding.screenshot or 'n/a'}",
                "",
                "```html",
                finding.payload,
                "```",
                "",
            ]
    else:
        lines.append("No XSS findings.")

    if iter_report_leads(scanner):
        lines += [
            "## Unverified Leads",
            "",
            "Low-confidence candidates without execution proof (inert "
            "reflections, static pattern hits). These are **not** findings "
            "and are excluded from the XSS Findings count above.",
            "",
            "| # | Type | Method | Parameter | URL | Why unverified |",
            "|---|------|--------|-----------|-----|----------------|",
        ]
        for index, lead in enumerate(iter_report_leads(scanner), 1):
            url = lead.url.replace("|", "%7C")
            why = (lead.detail or lead.evidence or "").replace("|", "%7C").replace("\n", " ")
            lines.append(
                f"| {index} | {lead.kind} | {lead.method} | `{lead.parameter}` | {url} | {why} |"
            )
        lines.append("")

    if iter_report_unverified(scanner):
        lines += [
            "## Unverified Evidence",
            "",
            "Medium/high-confidence candidates with supporting evidence but no "
            "execution-grade confirmation. These are **not** confirmed findings "
            "and are excluded from the XSS Findings count above.",
            "",
            "| # | Type | Method | Parameter | URL | Evidence |",
            "|---|------|--------|-----------|-----|----------|",
        ]
        for index, item in enumerate(iter_report_unverified(scanner), 1):
            url = item.url.replace("|", "%7C")
            why = (item.detail or item.evidence or "").replace("|", "%7C").replace("\n", " ")
            lines.append(
                f"| {index} | {item.kind} | {item.method} | `{item.parameter}` | {url} | {why} |"
            )
        lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
