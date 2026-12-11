#!/usr/bin/env python3
"""Run the local XSS benchmark corpus against the fixture.

The corpus in ``cases.json`` describes expected detection per case.  This
runner turns each case into a real scanner invocation, reads the JSON report,
and compares the *evidence grade* with the expectation:

* ``finding``: at least one medium/high/confirmed finding.
* ``none``: no medium/high/confirmed finding (low informational leads allowed).

The fixture server is started automatically on loopback unless ``--base-url``
points at an already-running instance.  Only use this against the bundled
fixture or an application you are authorized to test.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
CASES_FILE = Path(__file__).resolve().parent / "cases.json"
GROUND_TRUTH_FILE = Path(__file__).resolve().parent / "ground_truth.json"
FIXTURE = Path(__file__).resolve().parent / "fixture_server.py"
STRONG: frozenset[str] = frozenset({"confirmed", "high", "medium"})


def load_cases() -> Dict[str, Any]:
    with CASES_FILE.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def load_ground_truth() -> Dict[str, Any]:
    with GROUND_TRUTH_FILE.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def validate_ground_truth(corpus: Dict[str, Any], truth: Dict[str, Any]) -> List[str]:
    """Return human-readable mismatches between the corpus and the manifest."""
    problems: List[str] = []
    cases = corpus.get("cases") or []
    entries = truth.get("cases") or {}
    seen: set = set()
    for case in cases:
        case_id = str(case.get("id") or "")
        seen.add(case_id)
        entry = entries.get(case_id)
        if not isinstance(entry, dict):
            problems.append(f"{case_id}: missing ground-truth entry")
            continue
        if str(entry.get("expected") or "") != str(case.get("expect") or ""):
            problems.append(
                f"{case_id}: corpus expect={case.get('expect')!r} "
                f"!= manifest expected={entry.get('expected')!r}"
            )
        if not str(entry.get("rationale") or "").strip():
            problems.append(f"{case_id}: manifest entry has no rationale")
    for case_id in entries:
        if case_id not in seen:
            problems.append(f"{case_id}: manifest entry has no corpus case")
    return problems


def extract_legacy_ref(ref: str) -> Path:
    """Materialise a historical build read-only via ``git archive``.

    This is the honest legacy baseline: the actual committed code at ``ref``
    (e.g. ``HEAD`` before the planner stages), extracted to a temporary
    directory.  No working-tree mutation, no stash/reset/checkout — the
    current tree is untouched and the fixture/corpus always come from it.
    """
    verify = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if verify.returncode != 0:
        raise ValueError(f"unknown git ref: {ref!r} ({verify.stderr.strip()[:200]})")
    archive = subprocess.run(
        ["git", "-C", str(ROOT), "archive", "--format=tar", ref],
        capture_output=True,
        check=False,
    )
    if archive.returncode != 0:
        raise ValueError(f"git archive failed for {ref!r}: {archive.stderr.decode('utf-8', 'replace')[:200]}")
    destination = Path(tempfile.mkdtemp(prefix=f"xoxss-legacy-{ref[:12]}-"))
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tar:
        tar.extractall(destination, filter="data")
    if not (destination / "xoxss" / "scanner.py").exists():
        shutil.rmtree(destination, ignore_errors=True)
        raise ValueError(f"ref {ref!r} does not contain the xoxss package")
    return destination


def wait_for_server(base_url: str, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(base_url, timeout=1.0):
                return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"fixture server did not become ready at {base_url}")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def latest_report(directory: Path) -> Optional[Path]:
    # Reports land in a per-target subdirectory of the report dir.
    reports = sorted(directory.rglob("*.json"), key=lambda path: path.stat().st_mtime)
    return reports[-1] if reports else None


def strongest(findings: List[Dict[str, Any]]) -> str:
    rank = {"confirmed": 4, "high": 3, "medium": 2, "low": 1}
    return max((str(item.get("confidence") or "low") for item in findings), key=lambda c: rank.get(c, 0), default="none")


# One subprocess invocation plus report parsing per case; the branch count is
# the command-construction matrix (planner modes x browser modes x caps).
def run_case(  # noqa: C901
    case: Dict[str, Any],
    base_url: str,
    *,
    browser: str,
    timeout: int,
    planner: bool = True,
    max_per_endpoint: int = 0,
    max_per_param: int = 0,
    max_requests_per_host: int = 0,
    max_requests_per_point: int = 0,
    reserve_for_confirmation: int = 0,
    legacy_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    started = time.monotonic()
    report_dir = Path(tempfile.mkdtemp(prefix=f"xoxss-bench-{case['id']}-"))
    command = [
        sys.executable,
        "-m",
        "xoxss",
        base_url.rstrip("/") + str(case.get("url") or "/"),
        "--no-state",
        "--no-color",
        "--quiet",
        "--report",
        "json",
        "--report-dir",
        str(report_dir),
        "--state-dir",
        str(report_dir / "state"),
        "--max-payloads",
        "8",
    ]
    # Planner-on and planner-off must share identical fixtures, scope, auth and
    # limits; only the scheduling policy differs.  The legacy path is selected
    # with --no-planner so the comparison stays honest.  A genuine historical
    # build (--legacy-ref) instead runs the committed code from a git archive
    # and receives no stage-3 flags at all, since it predates them.
    # Investigation caps are configuration, not policy: they are passed to both
    # modes so the only difference under test is whether the planner enforces
    # them (the legacy path ignores them by construction).  A case may pin its
    # own caps/crawl behaviour, which the CLI value overrides when set.
    effective_per_endpoint = int(max_per_endpoint or case.get("max_investigations_per_endpoint") or 0)
    effective_per_param = int(max_per_param or case.get("max_investigations_per_parameter") or 0)
    crawl_added = False
    if legacy_dir is None:
        if not planner:
            command += ["--no-planner"]
        if effective_per_endpoint:
            command += ["--max-investigations-per-endpoint", str(effective_per_endpoint)]
        if effective_per_param:
            command += ["--max-investigations-per-parameter", str(effective_per_param)]
        if max_requests_per_host:
            command += ["--max-requests-per-host", str(int(max_requests_per_host))]
        if max_requests_per_point:
            command += ["--max-requests-per-point", str(int(max_requests_per_point))]
        if reserve_for_confirmation:
            command += ["--reserve-for-confirmation", str(int(reserve_for_confirmation))]
        if case.get("proto_pollution"):
            command += ["--proto-pollution"]
        if case.get("oob_poll"):
            poll_url = base_url.rstrip("/") + "/oob-poll"
            command += [
                "--oob-poll", poll_url,
                "--blind", poll_url,
                "--oob-interval", "1",
                "--oob-wait", "15",
            ]
    if browser != "none" and case.get("browser"):
        command += ["--browser", browser, "--headless"]
        if case.get("dom_source_probes"):
            command += ["--dom", "--dom-source-probes"]
        elif case.get("stored"):
            command += ["--stored", "--crawl", "--max-urls", "4"]
            crawl_added = True
        else:
            command += ["--dom"]
    else:
        command += ["--confirm", "http", "--no-browser"]
    if case.get("stored") and browser == "none":
        command += ["--stored"]
    if case.get("crawl") and not crawl_added:
        command += ["--crawl", "--max-urls", "4"]
    if case.get("cookie"):
        command += ["--cookies", str(case["cookie"])]
    try:
        completed = subprocess.run(
            command,
            cwd=str(legacy_dir or ROOT),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(report_dir, ignore_errors=True)
        return {
            "case": case["id"],
            "status": "timeout",
            "expected": case.get("expect"),
            "outcome": "inconclusive",
            "duration_seconds": round(time.monotonic() - started, 2),
            "requests": None,
            "payloads": None,
            "http_errors": None,
            "browser_checks": None,
            "coverage_notes": ["Scanner process exceeded the per-case timeout"],
        }
    report = latest_report(report_dir)
    findings: List[Dict[str, Any]] = []
    payload: Dict[str, Any] = {}
    if report is not None:
        try:
            decoded = json.loads(report.read_text(encoding="utf-8"))
            if not isinstance(decoded, dict):
                raise ValueError("JSON report root must be an object")
            payload = decoded
            report_findings = payload.get("findings") or []
            if not isinstance(report_findings, list):
                raise ValueError("JSON report findings must be an array")
            if any(not isinstance(item, dict) for item in report_findings):
                raise ValueError("JSON report findings must contain objects")
            # Normal reports carry confirmed findings only; detection
            # evaluation also counts the separately-labelled unverified
            # evidence (medium/high) so TP/FP measurement stays comparable
            # with the pre-strict-reporting baseline.  Confirmed counts are
            # tracked separately in the result metrics.
            unverified = payload.get("unverified_evidence") or []
            if not isinstance(unverified, list):
                unverified = []
            findings = [
                item for item in report_findings if isinstance(item, dict)
            ] + [item for item in unverified if isinstance(item, dict)]
        except (OSError, ValueError) as exc:
            shutil.rmtree(report_dir, ignore_errors=True)
            return {
                "case": case["id"],
                "status": "error",
                "expected": case.get("expect"),
                "outcome": "inconclusive",
                "duration_seconds": round(time.monotonic() - started, 2),
                "requests": None,
                "payloads": None,
                "http_errors": None,
                "browser_checks": None,
                "coverage_notes": [f"Could not read scanner report: {exc}"],
            }
    if report is None:
        shutil.rmtree(report_dir, ignore_errors=True)
        return {
            "case": case["id"],
            "status": "error",
            "expected": case.get("expect"),
            "outcome": "inconclusive",
            "duration_seconds": round(time.monotonic() - started, 2),
            "requests": None,
            "payloads": None,
            "http_errors": None,
            "browser_checks": None,
            "coverage_notes": ["Scanner did not produce a JSON report"],
            "exit": completed.returncode,
            "stderr": completed.stderr[-1200:],
        }
    confidence = strongest(findings)
    confirmed_count = sum(
        1 for f in findings if str(f.get("confidence") or "").lower() == "confirmed"
    )
    confidence_counts: Dict[str, int] = {}
    for finding in findings:
        grade = str(finding.get("confidence") or "low")
        confidence_counts[grade] = confidence_counts.get(grade, 0) + 1
    expected = str(case.get("expect") or "finding")
    outcome = "finding" if confidence in STRONG else "none"
    ok = outcome == expected
    # A case may pin the expected finding family.  Without this, a weaker
    # substitute with the same confidence grade (for example "Dangling Markup
    # Injection" where reflected XSS is required) would silently satisfy the
    # case and hide a detection regression.
    required_kind = str(case.get("require_kind") or "")
    if required_kind and expected == "finding":
        ok = ok and any(
            str(item.get("confidence") or "low") in STRONG
            and required_kind.lower() in str(item.get("kind") or "").lower()
            for item in findings
        )
    stats = payload.get("stats") or {}
    verification = payload.get("verification") or {}
    planner_block = payload.get("planner") or {}
    if not isinstance(stats, dict):
        stats = {}
    if not isinstance(verification, dict):
        verification = {}
    if not isinstance(planner_block, dict):
        planner_block = {}
    scheduler_stats = planner_block.get("scheduler") or {}
    if not isinstance(scheduler_stats, dict):
        scheduler_stats = {}
    candidates_total = int(scheduler_stats.get("total") or 0)
    candidates_investigated = int(
        (scheduler_stats.get("states") or {}).get("investigated") or 0
    )
    deferred = int(scheduler_stats.get("deferred") or 0)
    deferred_reasons = scheduler_stats.get("deferred_reasons") or {}
    if not isinstance(deferred_reasons, dict):
        deferred_reasons = {}
    duplicates = int(scheduler_stats.get("duplicates") or 0)
    requests_value = stats.get("requests")
    per_candidate = (
        round(int(requests_value) / candidates_investigated, 2)
        if isinstance(requests_value, (int, float)) and candidates_investigated
        else None
    )
    duplicate_rate = (
        round(duplicates / candidates_total, 4)
        if candidates_total
        else None
    )
    result = {
        "case": case["id"],
        "status": "pass" if ok else "fail",
        "expected": expected,
        "outcome": outcome,
        "confidence": confidence,
        "confirmed_findings": confirmed_count,
        "confidence_counts": confidence_counts,
        "findings": len(findings),
        "kinds": sorted({str(item.get("kind") or "") for item in findings}),
        "required_kind": required_kind,
        "duration_seconds": round(time.monotonic() - started, 2),
        "requests": stats.get("requests"),
        "payloads": stats.get("payloads"),
        "http_errors": verification.get("http_errors", stats.get("errors")),
        "browser_checks": verification.get("browser_checks", stats.get("browser_checks")),
        "planner_enabled": planner_block.get("enabled"),
        "legacy_build": legacy_dir is not None,
        "scan_outcome": planner_block.get("outcome"),
        "candidates_total": candidates_total,
        "candidates_investigated": candidates_investigated,
        "deferred": deferred,
        "deferred_reasons": deferred_reasons,
        "duplicates": duplicates,
        "duplicate_rate": duplicate_rate,
        "requests_per_candidate": per_candidate,
        "coverage_notes": payload.get("coverage_notes") or [],
        "exit": completed.returncode,
        "stderr": completed.stderr[-1200:] if not ok else "",
    }
    shutil.rmtree(report_dir, ignore_errors=True)
    return result


def summarize_results(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for result in results:
        expected = result.get("expected")
        outcome = result.get("outcome")
        if expected not in ("finding", "none") or outcome not in ("finding", "none"):
            continue
        if expected == "finding":
            counts["tp" if outcome == "finding" else "fn"] += 1
        else:
            counts["fp" if outcome == "finding" else "tn"] += 1

    def ratio(numerator: int, denominator: int) -> Optional[float]:
        return round(numerator / denominator, 4) if denominator else None

    measured = sum(counts.values())
    total_candidates = sum(
        int(result.get("candidates_total") or 0) for result in results
    )
    total_investigated = sum(
        int(result.get("candidates_investigated") or 0) for result in results
    )
    total_deferred = sum(int(result.get("deferred") or 0) for result in results)
    total_duplicates = sum(int(result.get("duplicates") or 0) for result in results)
    deferred_reasons: Dict[str, int] = {}
    for result in results:
        for reason, count in (result.get("deferred_reasons") or {}).items():
            deferred_reasons[str(reason)] = deferred_reasons.get(str(reason), 0) + int(count)
    return {
        "measured_cases": measured,
        "inconclusive_cases": len(results) - measured,
        **counts,
        "precision": ratio(counts["tp"], counts["tp"] + counts["fp"]),
        "recall": ratio(counts["tp"], counts["tp"] + counts["fn"]),
        "specificity": ratio(counts["tn"], counts["tn"] + counts["fp"]),
        "false_positive_rate": ratio(counts["fp"], counts["fp"] + counts["tn"]),
        "duration_seconds": round(
            sum(float(result.get("duration_seconds") or 0) for result in results), 2
        ),
        "requests": sum(
            int(result["requests"])
            for result in results
            if isinstance(result.get("requests"), (int, float))
        ),
        "payloads": sum(
            int(result["payloads"])
            for result in results
            if isinstance(result.get("payloads"), (int, float))
        ),
        "http_errors": sum(
            int(result["http_errors"])
            for result in results
            if isinstance(result.get("http_errors"), (int, float))
        ),
        "browser_checks": sum(
            int(result["browser_checks"])
            for result in results
            if isinstance(result.get("browser_checks"), (int, float))
        ),
        "candidates_total": total_candidates,
        "candidates_investigated": total_investigated,
        "deferred": total_deferred,
        "deferred_reasons": deferred_reasons,
        "duplicates": total_duplicates,
        "duplicate_rate": (
            ratio(total_duplicates, total_candidates) if total_candidates else None
        ),
        "requests_per_candidate": (
            ratio(
                sum(
                    int(result["requests"])
                    for result in results
                    if isinstance(result.get("requests"), (int, float))
                ),
                total_investigated,
            )
            if total_investigated
            else None
        ),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", help="use an already-running fixture instead of starting one")
    parser.add_argument("--browser", choices=("playwright", "none"), default="playwright")
    parser.add_argument("--quick", action="store_true", help="run only HTTP-level cases")
    parser.add_argument("--only", action="append", default=[], help="run specific case id(s)")
    parser.add_argument("--timeout", type=int, default=180, help="per-case timeout in seconds")
    parser.add_argument("--json-out", help="write machine-readable results to this path")
    parser.add_argument(
        "--no-planner",
        dest="planner",
        action="store_false",
        default=True,
        help="benchmark the legacy planner-disabled path (A/B comparison)",
    )
    parser.add_argument(
        "--max-investigations-per-endpoint",
        type=int,
        default=0,
        metavar="N",
        help="cap candidates investigated per endpoint (applied to both planner modes)",
    )
    parser.add_argument(
        "--max-investigations-per-parameter",
        type=int,
        default=0,
        metavar="N",
        help="cap candidates investigated per parameter (applied to both planner modes)",
    )
    parser.add_argument(
        "--max-requests-per-host",
        type=int,
        default=0,
        metavar="N",
        help="cap HTTP requests per host (budget flag, applied to both planner modes)",
    )
    parser.add_argument(
        "--max-requests-per-point",
        type=int,
        default=0,
        metavar="N",
        help="cap HTTP requests per injection point (budget flag, applied to both planner modes)",
    )
    parser.add_argument(
        "--reserve-for-confirmation",
        type=int,
        default=0,
        metavar="N",
        help="requests held back from discovery for confirmation (budget flag)",
    )
    parser.add_argument(
        "--legacy-ref",
        metavar="REF",
        help="run the genuine historical build committed at REF (e.g. HEAD) extracted "
        "via read-only git archive, instead of the current tree with --no-planner",
    )
    args = parser.parse_args(argv)

    if args.legacy_ref and not args.planner:
        print("--legacy-ref and --no-planner are mutually exclusive", file=sys.stderr)
        return 2
    legacy_dir: Optional[Path] = None
    if args.legacy_ref:
        try:
            legacy_dir = extract_legacy_ref(args.legacy_ref)
        except ValueError as exc:
            print(f"Could not extract legacy ref: {exc}", file=sys.stderr)
            return 2

    corpus = load_cases()
    truth = load_ground_truth()
    problems = validate_ground_truth(corpus, truth)
    if problems:
        print("Ground-truth manifest does not match the corpus:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 2
    cases: List[Dict[str, Any]] = list(corpus.get("cases") or [])
    if args.quick:
        cases = [case for case in cases if not case.get("browser")]
    if args.only:
        wanted = set(args.only)
        cases = [case for case in cases if case["id"] in wanted]
    if not cases:
        print("No benchmark cases selected.", file=sys.stderr)
        return 2

    process: Optional[subprocess.Popen[str]] = None
    base_url = args.base_url or str(corpus.get("base_url") or "http://127.0.0.1:8765")
    if not args.base_url:
        port = free_port()
        base_url = f"http://127.0.0.1:{port}"
        # The fixture binds 8765; a disposable copy keeps the runner from
        # fighting an operator's existing instance.
        env = dict(os.environ)
        env["XOXSS_BENCH_PORT"] = str(port)
        process = subprocess.Popen(
            [sys.executable, str(FIXTURE)],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    try:
        wait_for_server(base_url)
        results = [
            run_case(
                case,
                base_url,
                browser=args.browser,
                timeout=args.timeout,
                planner=args.planner,
                max_per_endpoint=args.max_investigations_per_endpoint,
                max_per_param=args.max_investigations_per_parameter,
                max_requests_per_host=args.max_requests_per_host,
                max_requests_per_point=args.max_requests_per_point,
                reserve_for_confirmation=args.reserve_for_confirmation,
                legacy_dir=legacy_dir,
            )
            for case in cases
        ]
    finally:
        if legacy_dir is not None:
            shutil.rmtree(legacy_dir, ignore_errors=True)
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()

    failed = [result for result in results if result["status"] != "pass"]
    if legacy_dir is not None:
        planner_label = f"legacy-{args.legacy_ref}"
    else:
        planner_label = "planner-on" if args.planner else "planner-off"
    for result in results:
        marker = "PASS" if result["status"] == "pass" else "FAIL"
        print(
            f"[{marker}] {result['case']:<28} expected={result['expected']:<7} "
            f"confidence={result.get('confidence', 'n/a'):<9} "
            f"findings={result.get('findings', 0)} "
            f"requests={result.get('requests', 'n/a')} "
            f"payloads={result.get('payloads', 'n/a')} "
            f"seconds={result.get('duration_seconds', 'n/a')}"
        )
    print(f"\n{len(results) - len(failed)}/{len(results)} case(s) passed [{planner_label}]")
    summary = summarize_results(results)
    print(
        "Measured: "
        f"TP={summary['tp']} FP={summary['fp']} FN={summary['fn']} TN={summary['tn']} "
        f"inconclusive={summary['inconclusive_cases']} "
        f"precision={summary['precision']} recall={summary['recall']} "
        f"specificity={summary['specificity']} "
        f"FPR={summary['false_positive_rate']}"
    )
    print(
        f"Totals: {summary['requests']} HTTP requests, {summary['payloads']} payloads, "
        f"{summary['http_errors']} HTTP errors, {summary['browser_checks']} browser checks, "
        f"{summary['duration_seconds']} seconds"
    )
    if legacy_dir is not None:
        # A historical build predates the planner report block entirely; the
        # zeroed counters would be misleading rather than merely unhelpful.
        print(f"Legacy: genuine historical build at {args.legacy_ref} (extracted via git archive, no planner block)")
    else:
        print(
            "Planner: "
            f"candidates={summary['candidates_total']} "
            f"investigated={summary['candidates_investigated']} "
            f"deferred={summary['deferred']} "
            f"deferred_reasons={summary['deferred_reasons']} "
            f"duplicates={summary['duplicates']} "
            f"duplicate_rate={summary['duplicate_rate']} "
            f"requests_per_candidate={summary['requests_per_candidate']}"
        )
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {"planner": planner_label, "legacy_ref": args.legacy_ref, "summary": summary, "results": results},
                indent=2,
            ),
            encoding="utf-8",
        )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
