"""Report writing and PoC construction (mixin for XSSScanner)."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Tuple, cast
from urllib.parse import urlsplit

from xoxss.core.finding import CONFIDENCE_RANK, Finding
from xoxss.reports.collaboration import write_collaboration_report
from xoxss.reports.compliance import write_compliance_report
from xoxss.reports.html import write_html_report
from xoxss.reports.json import write_json_report
from xoxss.reports.markdown import write_markdown_report
from xoxss.reports.sarif import build_sarif_document
from xoxss.scan.injection import InjectionPoint, build_poc, merge_query, replace_query_param
from xoxss.scan.vectors import render_path_payload
from xoxss.utils.console import APP_NAME, VERSION, slugify

if TYPE_CHECKING:
    from xoxss.scanner import XSSScanner


def build_sarif(scanner: XSSScanner) -> Dict[str, Any]:
    """Thin adapter over :func:`xoxss.reports.sarif.build_sarif_document`."""
    return build_sarif_document(
        scanner.report_findings,
        target=scanner.target,
        waf_names=scanner.waf.names,
        duration_seconds=scanner.stats.elapsed,
        endpoint_count=len(scanner.endpoints),
        truncated_responses=getattr(scanner.stats, "truncated_responses", 0),
        blind_markers=scanner.blind_markers,
        tool_name=APP_NAME,
        tool_version=VERSION,
    )

def write_sarif_report(path: Path, scanner: XSSScanner) -> None:
    path.write_text(json.dumps(build_sarif(scanner), indent=2, ensure_ascii=False), encoding="utf-8")


# --------------------------------------------------------------------------------------


class ReportingMixin:
    """write_reports/report_findings/poc_for_point for XSSScanner."""

    # Attributes/methods supplied by XSSScanner (see CrawlerMixin pattern).
    args: Any
    console: Any
    findings: Any
    target: Any

    def build_get_url(self, point: InjectionPoint, payload: str) -> str:
        if point.source == "path":
            return render_path_payload(point.url, payload)
        if point.source == "fragment":
            base = point.url.split("#", 1)[0]
            return f"{base}#{payload}"
        if point.source == "query":
            return replace_query_param(point.url, point.param, payload)
        values = {name: spec.value for name, spec in point.fields.items()}
        values[point.param] = payload
        return merge_query(point.url, values)


    def poc_for_point(self, point: InjectionPoint, payload: str) -> Tuple[str, str]:
        """Reproduction proof for this point (module-level :func:`build_poc`)."""
        return build_poc(point, payload)

    @property
    def report_leads(self) -> List[Finding]:
        """Unverified leads-collected candidates (kept out of findings)."""
        return list(getattr(self, "leads", []) or [])

    @property
    def report_findings(self) -> List[Finding]:
        """Findings visible in normal reports.

        Strict rule: normal output contains only *confirmed* vulnerabilities.
        ``--min-confidence`` is the explicit diagnostic opt-in: passing
        ``low`` (or a medium/high floor) includes unconfirmed evidence in
        reports, clearly separated from confirmed findings by confidence.
        Collection, dedupe, stats and ``--fail-on`` still see every finding.
        """
        floor_name = str(getattr(self.args, "min_confidence", "") or "").strip().lower()
        if floor_name == "":
            return [
                finding
                for finding in self.findings
                if str(finding.confidence or "").lower() == "confirmed"
            ]
        if floor_name in ("any", "low"):
            return list(self.findings)
        floor = CONFIDENCE_RANK.get(floor_name, 0)
        if floor <= 0:
            return [
                finding
                for finding in self.findings
                if str(finding.confidence or "").lower() == "confirmed"
            ]
        return [
            finding
            for finding in self.findings
            if CONFIDENCE_RANK.get(str(finding.confidence or "low").lower(), 0) >= floor
        ]

    @property
    def report_unverified(self) -> List[Finding]:
        """Unconfirmed evidence excluded from normal findings output.

        These are medium/high candidates with supporting evidence but no
        execution-grade confirmation; reports surface them in a separate,
        explicitly labelled section — never as confirmed vulnerabilities.
        """
        reported_ids = {id(finding) for finding in self.report_findings}
        return [finding for finding in self.findings if id(finding) not in reported_ids]


    def write_reports(self) -> None:
        formats = [item.strip().lower() for item in str(self.args.report).split(",") if item.strip()]
        if "none" in formats or not formats:
            return
        if "all" in formats:
            formats = ["json", "md", "html", "sarif", "compliance", "collab"]
        report_dir = Path(getattr(self, "report_dir", None) or self.args.report_dir)
        try:
            report_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self.console.warn(f"Cannot create report directory {report_dir}: {exc}")
            return

        host = slugify(urlsplit(self.target).hostname or "target")
        tag = hashlib.sha1(self.target.encode("utf-8", "replace")).hexdigest()[:6]
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        written: List[str] = []
        for fmt in formats:
            if fmt not in ("json", "md", "html", "sarif", "compliance", "collab"):
                continue
            suffix = {"compliance": "compliance.json", "collab": "collab.json"}.get(fmt, fmt)
            path = report_dir / f"xoxss-{host}-{tag}-{stamp}.{suffix}"
            try:
                if fmt == "json":
                    write_json_report(path, cast(Any, self))
                elif fmt == "md":
                    write_markdown_report(path, cast(Any, self))
                elif fmt == "sarif":
                    write_sarif_report(path, cast(Any, self))
                elif fmt == "compliance":
                    write_compliance_report(path, cast(Any, self))
                elif fmt == "collab":
                    write_collaboration_report(path, cast(Any, self))
                else:
                    write_html_report(path, cast(Any, self))
                written.append(str(path))
                latest = report_dir / f"xoxss-{host}-{tag}-latest.{suffix}"
                try:
                    shutil.copyfile(path, latest)
                except OSError:
                    pass
            except Exception as exc:
                self.console.warn(f"Failed to write {fmt} report: {exc}")

        findings_jsonl = str(getattr(self.args, "findings_jsonl", "") or "")
        if findings_jsonl:
            try:
                jsonl_path = Path(findings_jsonl)
                jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with jsonl_path.open("a", encoding="utf-8") as handle:
                    for finding in self.report_findings:
                        handle.write(json.dumps(finding.to_dict(), ensure_ascii=False) + "\n")
            except OSError as exc:
                self.console.warn(f"Failed to write findings JSONL {findings_jsonl}: {exc}")

        if written:
            self.console.info("Reports: " + ", ".join(written), important=False)
