"""Console summary rendering for :class:`xoxss.scanner.XSSScanner`.

Kept as a mixin so the summary layout can change without touching the scanning
engine, and so the scanner module stays focused on detection and orchestration.
"""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Any, List, Tuple

try:
    from xoxss.utils import ui as _ui
except Exception:  # pragma: no cover - standalone checkout edge case
    _ui = None

from xoxss.core.finding import CONFIDENCE_LEVELS
from xoxss.utils.console import bcolors, fmt_duration, strip_ansi
from xoxss.utils.helpers import truncate


class SummaryMixin:
    """Renders ``print_summary``; relies on scanner attributes at runtime."""

    if TYPE_CHECKING:  # pragma: no cover - annotations only
        console: Any
        stats: Any
        target: str
        endpoints: Any
        findings: List[Any]
        leads: List[Any]
        vulnerable_libs: List[Any]
        jsonp_findings: List[Any]
        csp_issues: List[Any]
        cors_issues: List[Any]
        policy_issues: List[Any]
        dom_clobber_findings: List[Any]
        postmessage_findings: List[Any]
        websocket_findings: List[Any]
        storage_findings: List[Any]
        service_worker_findings: List[Any]
        file_upload_findings: List[Any]
        graphql_endpoints: List[Any]
        detected_frameworks: Any
        diagnostics: Any
        waf: Any
        state: Any

    def print_summary(self) -> None:
        if self.console.quiet:
            return
        stats = self.stats
        console = self.console
        console.raw("")
        console.rule("scan summary")
        console.raw("")
        total = self._print_summary_header(stats)
        self._print_summary_rows()
        self._print_summary_verdict(total)
        self._print_detector_failures(stats)
        self._print_findings_section()
        self._print_unverified_section()
        self._print_leads_section()
        if getattr(console, "verbose", False):
            self._print_vulnerable_libs_section()
            self._print_jsonp_section()
            self._print_issue_sections()
            self._print_dom_clobber_section()
            self._print_postmessage_section()
            self._print_dom_surface_section()
            self._print_websocket_section()
            self._print_file_upload_section()
            self._print_graphql_section()
        else:
            self._print_observations_line()

    def _reported_findings(self) -> List[Any]:
        """Findings for normal output (strict: confirmed unless diagnostic floor)."""
        reported = getattr(self, "report_findings", None)
        if reported is not None:
            return list(reported)
        return [
            finding
            for finding in self.findings
            if str(getattr(finding, "confidence", "") or "").lower() == "confirmed"
        ]

    def _unverified_findings(self) -> List[Any]:
        unverified = getattr(self, "report_unverified", None)
        if unverified is not None:
            return list(unverified)
        reported_ids = {id(finding) for finding in self._reported_findings()}
        return [finding for finding in self.findings if id(finding) not in reported_ids]

    def _print_summary_header(self, stats: Any) -> int:
        console = self.console
        reported = self._reported_findings()
        confidence_counts = Counter(
            finding.confidence or "low" for finding in reported
        )
        total = sum(
            1
            for finding in reported
            if str(getattr(finding, "confidence", "") or "").lower() == "confirmed"
        )
        tally = " / ".join(
            f"{confidence_counts[level]} {level}"
            for level in CONFIDENCE_LEVELS
            if confidence_counts[level]
        )
        finding_style = f"{bcolors.FAIL}{bcolors.BOLD}" if total else bcolors.GREY
        findings_value = f"{total}" + (f"  [{tally}]" if tally else "")
        if len(reported) > total:
            findings_value += f" (+{len(reported) - total} unverified shown via --min-confidence)"
        header = [
            ("TARGET", self.target, ""),
            ("DURATION", fmt_duration(stats.elapsed), ""),
            (
                "FINDINGS",
                findings_value,
                finding_style,
            ),
            ("PAYLOADS TESTED", f"{stats.payloads} / {stats.payload_pool or 'unknown'}", ""),
        ]
        unverified_count = len(self._unverified_findings())
        if unverified_count:
            header.append(
                (
                    "UNVERIFIED EVIDENCE",
                    f"{unverified_count} (not confirmed findings)",
                    bcolors.GREY,
                )
            )
        lead_count = len(getattr(self, "leads", []) or [])
        if lead_count:
            header.append(
                (
                    "UNVERIFIED LEADS",
                    f"{lead_count} (not counted as findings)",
                    bcolors.GREY,
                )
            )
        header_width = max(len(label) for label, _, _ in header)
        for label, value, style in header:
            reset = bcolors.ENDC if style else ""
            console.raw(
                f"  {bcolors.DIM}{label.rjust(header_width)}{bcolors.ENDC}  "
                f"{style}{value}{reset}"
            )
        console.raw("")
        return total

    def _summary_rows(self) -> List[Tuple[str, str]]:
        stats = self.stats
        return [
            ("URLs scanned", f"{stats.urls_done}/{stats.urls_total}"),
            ("Endpoints", str(len(self.endpoints))),
            ("Subdomains", str(stats.subdomains)),
            ("Passive URLs", str(stats.passive_urls)),
            ("Fuzz hits / params", f"{stats.fuzzed_paths} / {stats.discovered_params}"),
            ("Fuzz probes", str(getattr(stats, "fuzz_probed", 0))),
            ("JS files / secrets", f"{stats.js_files} / {stats.js_exposures}"),
            (
                "Access bypasses",
                f"{stats.access_bypasses} ({stats.bypass_attempts} probe(s))",
            ),
            ("AST taint flows", str(stats.ast_flows)),
            ("OOB markers / hits", f"{stats.oob_registered} / {stats.oob_hits}"),
            ("External findings", str(stats.external_findings)),
            ("Injection points", str(stats.points)),
            ("Unverified leads", str(len(getattr(self, "leads", []) or []))),
            ("Payloads sent", str(stats.payloads)),
            ("HTTP requests", str(stats.requests)),
            ("HTTP errors", str(stats.errors)),
            ("Redirects blocked", str(stats.redirects_blocked)),
            ("Dangling markup", str(stats.dangling_hits)),
            ("Response splitting", str(stats.response_splitting_hits)),
            ("Truncated responses", str(stats.truncated_responses)),
            ("Detector failures", str(stats.analyzer_errors)),
            ("Browser checks", str(stats.browser_checks)),
            ("WAF", self.waf.label()),
            ("Vulnerable libs", str(len(self.vulnerable_libs))),
            ("JSONP findings", str(len(self.jsonp_findings))),
            ("CSP issues", str(len(self.csp_issues))),
            ("CORS issues", str(len(self.cors_issues))),
            ("Trusted Types issues", str(len(self.policy_issues))),
            ("DOM clobbering", str(len(self.dom_clobber_findings))),
            ("postMessage sinks", str(len(self.postmessage_findings))),
            ("WebSocket sinks", str(len(self.websocket_findings))),
            ("Storage sinks", str(len(self.storage_findings))),
            ("Service workers", str(len(self.service_worker_findings))),
            ("Frameworks", ", ".join(sorted(self.detected_frameworks)) or "none"),
            ("File upload forms", str(len(self.file_upload_findings))),
            ("GraphQL endpoints", str(len(self.graphql_endpoints))),
            ("State file", str(self.state.path) if self.state.enabled else "disabled"),
        ]

    def _print_summary_rows(self) -> None:
        console = self.console
        rows = self._summary_rows()
        label_width = max(len(label) for label, _ in rows)
        waf_label = self.waf.label().strip().lower()
        waf_clear = waf_label in ("", "none", "none detected", "not detected")

        def value_style(label: str, value: str) -> str:
            if label == "WAF" and not waf_clear:
                return bcolors.WARNING
            if label in (
                "HTTP errors",
                "Truncated responses",
                "Redirects blocked",
                "Dangling markup",
                "Response splitting",
                "Detector failures",
            ) and value not in ("0", ""):
                return bcolors.WARNING
            if (
                label in ("Vulnerable libs", "External findings", "JSONP findings")
                and value not in ("0", "")
            ):
                return bcolors.WARNING
            if label == "State file" and value == "disabled":
                return bcolors.GREY
            return ""

        def render_row(label: str, value: str) -> str:
            style = value_style(label, value)
            reset = bcolors.ENDC if style else ""
            return (
                f"  {bcolors.DIM}{label.rjust(label_width)}{bcolors.ENDC}  "
                f"{style}{value}{reset}"
            )

        rendered = [render_row(label, value) for label, value in rows]
        visible = [strip_ansi(item) for item in rendered]
        half = (len(rendered) + 1) // 2
        left, right = rendered[:half], rendered[half:]
        left_visible, right_visible = visible[:half], visible[half:]
        column_width = max((len(item) for item in left_visible), default=0) + 4
        right_width = max((len(item) for item in right_visible), default=0)
        if console._width() >= column_width + right_width + 2:
            for index, row in enumerate(left):
                gap = " " * max(1, column_width - len(left_visible[index]))
                other = right[index] if index < len(right) else ""
                console.raw(row + gap + other)
        else:
            for row in rendered:
                console.raw(row)
        console.raw("")

    def _print_summary_verdict(self, total: int) -> None:
        console = self.console
        glyph = _ui.glyphs()["tick"] if _ui is not None else "ok"
        if total:
            console.raw(
                f"  {bcolors.FAIL}{bcolors.BOLD}{glyph} {total} confirmed "
                f"finding(s){bcolors.ENDC}  "
                f"{bcolors.DIM}replay: xoxss --replay <finding-id>{bcolors.ENDC}"
            )
        elif self._reported_findings():
            console.raw(
                f"  {bcolors.GREY}{glyph} no confirmed findings "
                f"({len(self._reported_findings())} unverified evidence item(s) "
                f"shown via --min-confidence){bcolors.ENDC}"
            )
        else:
            console.raw(
                f"  {bcolors.OKGREEN}{glyph} no verified findings in this pass{bcolors.ENDC}"
            )
            lead_count = len(getattr(self, "leads", []) or [])
            if lead_count:
                console.raw(
                    f"  {bcolors.GREY}{lead_count} unverified lead(s) recorded "
                    f"separately (see report leads / summary below){bcolors.ENDC}"
                )
            console.raw(
                f"  {bcolors.GREY}add --blind/--interactsh for out-of-band coverage; "
                f"--report-reflections also collects inert-reflection leads{bcolors.ENDC}"
            )

    def _print_detector_failures(self, stats: Any) -> None:
        if not stats.analyzer_errors:
            return
        console = self.console
        console.raw("")
        console.warn(
            self.diagnostics.summary()
            + " - coverage is incomplete; a clean result here does not mean a clean target."
        )
        for detector, count in sorted(
            stats.analyzer_failure_kinds.items(), key=lambda item: (-item[1], item[0])
        ):
            console.raw(f"  {bcolors.GREY}{detector}: {count}{bcolors.ENDC}")
        console.raw(
            f"  {bcolors.GREY}rerun with -v for the exception text, "
            f"or run --doctor to check detector imports{bcolors.ENDC}"
        )

    def _print_findings_section(self) -> None:
        reported = self._reported_findings()
        if not reported:
            return
        console = self.console
        console.raw("")
        console.raw(f"{bcolors.BOLD}XSS findings{bcolors.ENDC}")
        ordered = {"confirmed": 0, "high": 1, "medium": 2, "low": 3}
        for finding in sorted(
            reported, key=lambda item: ordered.get(item.confidence, 9)
        ):
            colour = {
                "confirmed": bcolors.FAIL,
                "high": bcolors.OKGREEN,
                "medium": bcolors.WARNING,
                "low": bcolors.GREY,
            }.get(finding.confidence, bcolors.ENDC)
            console.raw(
                f"  {colour}[{finding.confidence.upper()}]{bcolors.ENDC} "
                f"{finding.kind} - {finding.parameter} ({finding.method})"
            )
            console.raw(
                f"      {truncate(finding.url, 150)}  "
                f"{bcolors.DIM}id={finding.finding_id}{bcolors.ENDC}"
            )

    def _print_unverified_section(self) -> None:
        """Compact list of unconfirmed evidence (never presented as findings)."""
        unverified = self._unverified_findings()
        if not unverified:
            return
        console = self.console
        console.raw("")
        console.raw(
            f"{bcolors.BOLD}Unverified evidence{bcolors.ENDC} "
            f"{bcolors.GREY}({len(unverified)} candidate(s) without execution-grade "
            f"confirmation - not confirmed findings){bcolors.ENDC}"
        )
        for finding in unverified[:5]:
            console.raw(
                f"  {bcolors.GREY}[{str(finding.confidence or 'low').upper()}]{bcolors.ENDC} "
                f"{finding.kind} - {finding.parameter} ({finding.method})"
            )
            console.raw(f"      {truncate(finding.url, 150)}")
        if len(unverified) > 5:
            console.raw(
                f"  {bcolors.GREY}... and {len(unverified) - 5} more "
                f"(full list in the JSON report 'unverified_evidence' array){bcolors.ENDC}"
            )

    def _print_leads_section(self) -> None:
        leads = list(getattr(self, "leads", []) or [])
        if not leads:
            return
        console = self.console
        console.raw("")
        console.raw(
            f"{bcolors.BOLD}Unverified leads{bcolors.ENDC} "
            f"{bcolors.GREY}({len(leads)} candidate(s) without execution proof - "
            f"not findings){bcolors.ENDC}"
        )
        for lead in leads[:5]:
            console.raw(
                f"  {bcolors.GREY}[LOW]{bcolors.ENDC} "
                f"{lead.kind} - {lead.parameter} ({lead.method})"
            )
            console.raw(f"      {truncate(lead.url, 150)}")
        if len(leads) > 5:
            console.raw(
                f"  {bcolors.GREY}... and {len(leads) - 5} more "
                f"(full list in the JSON report 'leads' array){bcolors.ENDC}"
            )

    def _print_observations_line(self) -> None:
        """Compact non-verbose rollup of auxiliary observation lists.

        The per-list sections are verbose-only breakdowns; by default the
        summary carries one counts line so a clean scan stays readable and
        observation volume cannot drown the findings verdict.
        """
        items: List[str] = []

        def add(label: str, value: Any) -> None:
            try:
                count = len(value) if value is not None else 0
            except TypeError:
                count = 0
            if count:
                items.append(f"{label} {count}")

        add("vulnerable libs", getattr(self, "vulnerable_libs", None))
        add("JSONP", getattr(self, "jsonp_findings", None))
        add("CSP issues", getattr(self, "csp_issues", None))
        add("CORS issues", getattr(self, "cors_issues", None))
        add("Trusted Types issues", getattr(self, "policy_issues", None))
        add("DOM clobbering", getattr(self, "dom_clobber_findings", None))
        add("postMessage sinks", getattr(self, "postmessage_findings", None))
        add("WebSocket sinks", getattr(self, "websocket_findings", None))
        add("storage sinks", getattr(self, "storage_findings", None))
        add("service workers", getattr(self, "service_worker_findings", None))
        add("file upload forms", getattr(self, "file_upload_findings", None))
        add("GraphQL endpoints", getattr(self, "graphql_endpoints", None))
        extra = getattr(getattr(self, "state", None), "extra", {}) or {}
        surface = extra.get("dom_surface") or {}
        if isinstance(surface, dict):
            add("clobber candidates", surface.get("clobber_candidates"))
            add("PP candidates", surface.get("pp_candidates"))
        add("CSP gadgets", extra.get("csp_gadgets"))
        add("sanitizers", extra.get("dom_surface_sanitizers"))
        if not items:
            return
        console = self.console
        console.raw("")
        console.raw(
            f"{bcolors.BOLD}Observations{bcolors.ENDC} "
            f"{bcolors.GREY}({'; '.join(items)}; full detail in reports, "
            f"rerun with --verbose for the breakdown){bcolors.ENDC}"
        )

    def _print_vulnerable_libs_section(self) -> None:
        if not self.vulnerable_libs:
            return
        console = self.console
        console.raw("")
        console.raw(f"{bcolors.BOLD}Vulnerable JavaScript libraries{bcolors.ENDC}")
        for vuln in self.vulnerable_libs:
            colour = {
                "high": bcolors.FAIL,
                "medium": bcolors.WARNING,
                "low": bcolors.GREY,
            }.get(vuln.severity, bcolors.ENDC)
            console.raw(
                f"  {colour}[{vuln.severity}]{bcolors.ENDC} "
                f"{vuln.name} {vuln.version} - {vuln.cve}"
            )
            console.raw(f"      {truncate(vuln.url, 160)}")

    def _print_jsonp_section(self) -> None:
        if not self.jsonp_findings:
            return
        console = self.console
        console.raw("")
        console.raw(f"{bcolors.BOLD}JSONP XSS findings{bcolors.ENDC}")
        for finding in self.jsonp_findings[:5]:
            console.raw(f"  URL: {truncate(finding['url'], 120)}")
            console.raw(f"  Callback: {finding['callback_param']}")

    def _print_issue_sections(self) -> None:
        console = self.console
        sections = (
            ("CSP bypass opportunities", self.csp_issues),
            ("CORS misconfigurations", self.cors_issues),
            ("Trusted Types issues", self.policy_issues),
        )
        for title, issues in sections:
            if not issues:
                continue
            console.raw("")
            console.raw(f"{bcolors.BOLD}{title}{bcolors.ENDC}")
            for issue in issues[:5]:
                console.raw(f"  URL: {truncate(issue['url'], 120)}")
                for sub_issue in issue["issues"][:2]:
                    console.raw(f"    - {sub_issue}")

    def _print_dom_clobber_section(self) -> None:
        if not self.dom_clobber_findings:
            return
        console = self.console
        console.raw("")
        console.raw(f"{bcolors.BOLD}DOM clobbering{bcolors.ENDC}")
        for item in self.dom_clobber_findings[:5]:
            console.raw(
                f"  [{item['severity']}] {item['type']} "
                f"-> {item['property']}  ({truncate(item['url'], 110)})"
            )

    def _print_postmessage_section(self) -> None:
        if not self.postmessage_findings:
            return
        console = self.console
        console.raw("")
        console.raw(f"{bcolors.BOLD}postMessage sinks{bcolors.ENDC}")
        for item in self.postmessage_findings[:5]:
            validated = (
                "origin validated" if item["origin_validated"] else "NO origin check"
            )
            console.raw(
                f"  {item['sink']} ({validated}) - {truncate(item['url'], 110)}"
            )

    def _print_dom_surface_section(self) -> None:
        extra = getattr(getattr(self, "state", None), "extra", {}) or {}
        surface = extra.get("dom_surface") or {}
        sanitizers = extra.get("dom_surface_sanitizers") or []
        gadgets = extra.get("csp_gadgets") or []
        if not surface and not sanitizers and not gadgets:
            return
        console = self.console
        console.raw("")
        console.raw(f"{bcolors.BOLD}DOM surface{bcolors.ENDC}")
        if sanitizers:
            console.raw(f"  sanitizers: {', '.join(str(s) for s in sanitizers)}")
        clobber = surface.get("clobber_candidates") or []
        if clobber:
            console.raw(f"  clobbering candidates: {len(clobber)}")
            for item in clobber[:3]:
                console.raw(
                    f"    window.{item.get('global')}.{item.get('property')} ({truncate(str(item.get('url', '')), 90)})"
                )
        pp = surface.get("pp_candidates") or []
        if pp:
            console.raw(f"  prototype-pollution candidates: {len(pp)}")
        if gadgets:
            console.raw(f"  CSP gadgets: {len(gadgets)}")
            for item in gadgets[:3]:
                console.raw(f"    {truncate(str(item.get('endpoint', '')), 110)}")

    def _print_websocket_section(self) -> None:
        if not self.websocket_findings:
            return
        console = self.console
        console.raw("")
        console.raw(f"{bcolors.BOLD}WebSocket sinks{bcolors.ENDC}")
        for item in self.websocket_findings[:5]:
            console.raw(f"  {item['sink']} - {truncate(item['url'], 110)}")
            console.raw(f"      {truncate(item['location'], 140)}")

    def _print_file_upload_section(self) -> None:
        if not self.file_upload_findings:
            return
        console = self.console
        console.raw("")
        console.raw(f"{bcolors.BOLD}File upload forms{bcolors.ENDC}")
        for item in self.file_upload_findings[:5]:
            console.raw(f"  {truncate(item['url'], 120)}")

    def _print_graphql_section(self) -> None:
        if not self.graphql_endpoints:
            return
        console = self.console
        console.raw("")
        console.raw(f"{bcolors.BOLD}GraphQL endpoints{bcolors.ENDC}")
        for item in self.graphql_endpoints[:5]:
            flag = (
                "introspection ENABLED"
                if item["introspection"]
                else "introspection off"
            )
            console.raw(f"  {flag} - {truncate(item['url'], 120)}")

