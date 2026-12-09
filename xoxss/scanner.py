#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XOX$$ - Advanced, persistent, context-aware XSS scanner.

Highlights
----------
* Context-aware payload selection (HTML / attribute / script / comment / JSON / URL)
* HTTP-first probing, browser verification only for real candidates (fast + low FP)
* Runtime DOM sink instrumentation (innerHTML / eval / document.write / setTimeout ...)
* Persistent scan state: resume interrupted scans, dedupe findings across runs
* Retries, backoff, rate limiting, circuit-friendly HTTP engine with response cache
* Optional passive recon: subdomains, historic URLs, OpenAPI, JS intelligence
* WAF fingerprinting + tamper/encoder chains
* Blind-XSS confirmation through interactsh or callback/file pollers
* Reports: console, JSON, Markdown, self-contained HTML, optional screenshots
* Graceful degradation: works without Selenium (`--no-browser`) and without uvloop (Windows)

Authorised testing only. You are responsible for the targets you scan.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import json
import os
import re
import shutil
import shlex
import sys
import time
import traceback
from contextlib import suppress
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union, cast
from urllib.parse import (
    parse_qsl,
    urlencode,
    urljoin,
    urlsplit,
    urlunsplit,
)

# Advanced modules
try:
    from xoxss.analysis.proto_pollution import (
        PROTO_MARKER_KEY,
        PROTO_PROBE_JS,
        PrototypePollutionDetector,
        build_proto_exploit,
        build_proto_probes,
        gadget_exploit_names,
    )
    from xoxss.detection.payload import (
        CATALOG_SOURCE,
        PAYLOAD_CATALOG,
        build_blind_payloads,
        catalog_counts,
        catalog_total,
    )
    HAS_ADVANCED = True
except Exception:
    HAS_ADVANCED = False
    build_blind_payloads = None  # type: ignore
    CATALOG_SOURCE = ""
    PAYLOAD_CATALOG = ()  # type: ignore
    catalog_counts = None  # type: ignore
    catalog_total = None  # type: ignore
    PROTO_MARKER_KEY = "xoxss"  # type: ignore
    PROTO_PROBE_JS = ""  # type: ignore
    PrototypePollutionDetector = None  # type: ignore
    build_proto_exploit = None  # type: ignore
    build_proto_probes = None  # type: ignore
    gadget_exploit_names = None  # type: ignore

try:
    from xoxss.detection.waf import (
        BLOCK_WORDS,
        BODY_SIGNATURES,
        HEADER_SIGNATURES,
        fingerprint as fingerprint_waf,
        looks_blocked,
    )
except Exception:  # pragma: no cover - keeps the scanner importable in isolation
    HEADER_SIGNATURES = {}  # type: ignore
    BODY_SIGNATURES = {}  # type: ignore
    BLOCK_WORDS = ()  # type: ignore
    fingerprint_waf = None  # type: ignore
    looks_blocked = None  # type: ignore

from xoxss.tools.external import ExternalFinding, ExternalToolkit
from xoxss.tools.external import available_tools as available_tools
from xoxss.god_mode import _god_browser_choice as _god_browser_choice
from xoxss.god_mode import _locate_browser as _locate_browser
from xoxss.god_mode import apply_god_preset as apply_god_preset

# Recon / analysis / OOB / external-tool integration.  Imports are guarded so a
# partially installed checkout still exposes the core scanner.
try:
    from xoxss.analysis.ast_taint import analyze_javascript as analyze_js_taint
    from xoxss.analysis.ast_taint import summarize_flows as summarize_taint_flows
    from xoxss.analysis.csp_bypass import CSPBypassAutomator
    from xoxss.analysis.graphql_xss import GraphQLAnalyzer as GraphQLXSSAnalyzer
    from xoxss.analysis.enhanced_sinks import EnhancedSinkTracker
    from xoxss.analysis.storage_xss import StorageXSSAnalyzer
    from xoxss.analysis.framework_sinks import FrameworkSinkExploiter
    from xoxss.detection.encoders import (
        apply_chain as apply_encoder_chain,
        describe_encoders,
        encoder_names,
        get_encoder,
    )
    from xoxss.oob import CallbackPoller, FilePoller, InteractshClient, OOBManager
    from xoxss.recon.jsintel import (
        JSIntel,
        analyze_javascript_intel,
        extract_attr_urls,
        extract_html_parameters,
        extract_inline_scripts,
        extract_script_urls,
        sources_from_sourcemap,
    )
    from xoxss.recon.access import AccessBypassEngine
    from xoxss.recon.openapi import APIOperation, OpenAPIFinder
    from xoxss.recon.passive import PassiveURLCollector
    from xoxss.recon.subdomains import SubdomainFinder, root_domain
    from xoxss.scan.fuzzer import (
        FUZZ_EXTENSIONS,
        PARAM_WORDS,
        DirFuzzer,
        ParameterMiner,
    )
    HAS_RECON = True
except Exception as _recon_exc:  # pragma: no cover
    HAS_RECON = False
    _RECON_IMPORT_ERROR = str(_recon_exc)
    analyze_js_taint = None  # type: ignore
    summarize_taint_flows = None  # type: ignore
    apply_encoder_chain = None  # type: ignore
    describe_encoders = None  # type: ignore
    encoder_names = lambda: []  # type: ignore  # noqa: E731
    get_encoder = None  # type: ignore
    CallbackPoller = FilePoller = InteractshClient = OOBManager = None  # type: ignore
    JSIntel = object  # type: ignore
    analyze_javascript_intel = None  # type: ignore
    extract_attr_urls = extract_html_parameters = extract_inline_scripts = None  # type: ignore
    extract_script_urls = sources_from_sourcemap = None  # type: ignore
    APIOperation = object  # type: ignore
    OpenAPIFinder = None  # type: ignore
    PassiveURLCollector = None  # type: ignore
    SubdomainFinder = root_domain = None  # type: ignore
    FUZZ_EXTENSIONS = ()  # type: ignore
    PARAM_WORDS = ()  # type: ignore
    DirFuzzer = ParameterMiner = None  # type: ignore
    AccessBypassEngine = None  # type: ignore
    # These analysers live in the recon/analysis block above; their fallbacks
    # used to sit in the unrelated AI import handler, which both left the names
    # undefined on a partial recon import and silently disabled them whenever
    # the AI module failed to import.
    CSPBypassAutomator = None  # type: ignore
    GraphQLXSSAnalyzer = None  # type: ignore
    EnhancedSinkTracker = None  # type: ignore
    StorageXSSAnalyzer = None  # type: ignore
    FrameworkSinkExploiter = None  # type: ignore

try:
    from xoxss.scan.parameters import ParameterHarvester, ReflectionProbe
    HAS_PARAM_AUDIT = True
except Exception as _param_exc:  # pragma: no cover
    HAS_PARAM_AUDIT = False
    _PARAM_IMPORT_ERROR = str(_param_exc)
    ParameterHarvester = None  # type: ignore
    ReflectionProbe = None  # type: ignore

try:
    from xoxss.analysis.dfg_slicer import DfgSlicer
    from xoxss.analysis.context_mutator import ContextMutator
    from xoxss.analysis.llm_triage import LLMTriageEngine
    from xoxss.core.execution_oracle import ExecutionOracle, OracleVerdict
    HAS_HYBRID = True
except Exception as _hybrid_exc:  # pragma: no cover
    HAS_HYBRID = False
    DfgSlicer = None  # type: ignore
    ContextMutator = None  # type: ignore
    LLMTriageEngine = None  # type: ignore
    ExecutionOracle = None  # type: ignore
    OracleVerdict = None  # type: ignore

# Extended static surface analyzers (template injection, HPP, cookie XSS,
# WASM, web components, clipboard).  All are pure content analysis — no
# network — so they run against the already-fetched page for free.
try:
    from xoxss.analysis.template_injection import TemplateInjectionDetector
    from xoxss.analysis.hpp import HPPDetector
    from xoxss.analysis.cookie_xss import CookieXSSDetector
    from xoxss.analysis.wasm_xss import WASMXSSDetector
    from xoxss.analysis.web_components import WebComponentDetector
    from xoxss.analysis.clipboard_xss import ClipboardXSSDetector
    from xoxss.analysis.cst_taint import analyze_javascript_cst
    HAS_EXTENDED = True
except Exception as _extended_exc:  # pragma: no cover
    HAS_EXTENDED = False
    _EXTENDED_IMPORT_ERROR = str(_extended_exc)
    TemplateInjectionDetector = None  # type: ignore
    HPPDetector = None  # type: ignore
    CookieXSSDetector = None  # type: ignore
    WASMXSSDetector = None  # type: ignore
    WebComponentDetector = None  # type: ignore
    ClipboardXSSDetector = None  # type: ignore
    analyze_javascript_cst = None  # type: ignore


from xoxss.reports.sarif import (
    build_sarif_document,
)
from xoxss.reports.collaboration import write_collaboration_report
from xoxss.reports.compliance import write_compliance_report
from xoxss.reports.html import write_html_report
from xoxss.reports.json import write_json_report
from xoxss.reports.markdown import write_markdown_report
from xoxss.reports.summary import SummaryMixin
from xoxss.scan.differential import (
    BaselineManager,
    BaselineRecord,
    CandidateInvestigationPlanner,
    CandidatePrioritizer,
    CandidateScheduler,
    DifferentialAnalyzer,
    ResponseSnapshot,
)
from xoxss.scan.test_plan import build_test_plan
from xoxss.scan.reflection import (
    ReflectionInfo,
    analyze_reflection,
    browser_prequalified,
    http_executable,
)
from xoxss.analysis.dangling import build_dangling_payloads, detect_dangling
from xoxss.detection.header_injection import (
    build_split_values,
    find_injected_header,
    rank_header_candidates,
)
from xoxss.detection.matrix import (
    analyze_character_matrix,
    build_matrix_probe,
    format_matrix_summary,
)
from xoxss.scan.vectors import build_path_vectors, render_path_payload

try:
    from xoxss.analysis.ai import (
        DEFAULT_AI_ENDPOINT,
        DEFAULT_AI_MODEL,
        AIAnalyzer,
        resolve_ai_key,
        resolve_ai_model,
    )
    HAS_AI = True
except Exception:  # pragma: no cover - optional integration edge case
    HAS_AI = False
    AIAnalyzer = None  # type: ignore
    DEFAULT_AI_ENDPOINT = ""  # type: ignore
    DEFAULT_AI_MODEL = ""  # type: ignore
    resolve_ai_key = lambda *args, **kwargs: ""  # type: ignore  # noqa: E731
    resolve_ai_model = lambda *args, **kwargs: ""  # type: ignore  # noqa: E731
from xoxss.core.evidence import (
    canonical_finding_url,
    parse_oob_context,
    request_to_dict,
    response_excerpt,
)
from xoxss.core.browser import BrowserEngine, BrowserPool, PlaywrightEngine, match_token
from xoxss.core.protocols import BrowserLike, BrowserPoolLike
from xoxss.core.config import ScanConfig
from xoxss.core.finding import (
    CONFIDENCE_LEVELS,
    CONFIDENCE_RANK,
    CONFIRMED_EXECUTION,
    FALSE_POSITIVE,
    NEEDS_MANUAL_TEST,
    REJECTED,
    UNVERIFIED,
    Finding,
    ScanStats,
    ValidationResult,
    enforce_finding_policy,
    reflection_confidence,
)
from xoxss.core.budget import BudgetLedger, BudgetLimits
from xoxss.core.diagnostics import Diagnostics
from xoxss.core.evidence_store import EvidenceStore
from xoxss.core.markers import MarkerRegistry
from xoxss.core.state_machine import FindingStateMachine
from xoxss.core.scope import (
    Scope,
    looks_like_dangerous,
    looks_like_page,
    normalize_url,
)
from xoxss.scan.injection import (
    FormField,
    InjectionPoint,
    VulnerableLib,
    WAFDetector,
    WAFReport,
    build_form_html_poc,
    build_poc,
    check_vulnerable_libs,
    endpoint_accepts_query_params,
    extract_endpoints_from_text,
    merge_query,
    replace_query_param,
)
from xoxss.detection.tamper import (
    TAMPERS,
    apply_tamper,
)
from xoxss.scan.payloads import (
    FUZZ_PARAM_NAMES,
    PayloadEngine,
)
from xoxss.utils.console import (
    APP_NAME,
    VERSION,
    Console,
    bcolors,
    briefing_rows,
    mark_ai_payload,
    slugify,
    truncate,
    unique_token,
)
from xoxss.core.http import HttpEngine, HttpResponse, SENSITIVE_HEADERS, USER_AGENT
from xoxss.core.state import StateStore
# Re-exported for ``xoxss.app`` and the CLI; the implementation lives in
# :mod:`xoxss.replay` so this 6k-line module stays focused on scanning.
from xoxss.replay import load_replay_finding, run_replay  # noqa: F401
from xoxss.cli import build_parser as _build_cli_parser
from xoxss.analysis.mutation_probe import (
    MutationObservation,
    apply_observed_normalization,
    build_probes,
    observe,
    reverse_normalization,
)
from xoxss.analysis.payload_grammar import assemble_variants
from xoxss.engine.crawler import CrawlerMixin
from xoxss.detection.dom_static import (
    DomScript,
    HAS_BS4,
    _soup,
    extract_scripts,
    has_dom_sink,
    parse_form,
    static_dom_candidates,
)
from xoxss.doctor import run_doctor as _run_doctor_impl

try:
    from xoxss.utils import ui as _ui
except Exception:  # pragma: no cover - standalone checkout edge case
    _ui = None

try:  # required
    import aiohttp

    HAS_AIOHTTP = True
except Exception:  # pragma: no cover
    aiohttp = None  # type: ignore
    HAS_AIOHTTP = False

DEFAULT_STATE_DIR = ".xoxss"

#: Reflection contexts in which a delimiting prefix can open a real tag.  The
#: dangling-markup probe is skipped everywhere else (JSON, URL, inert zones).
_DANGLING_CONTEXTS: frozenset[str] = frozenset({
    "html",
    "attr_double",
    "attr_single",
    "attr_unquoted",
    "script",
    "style",
    "textarea",
    "comment",
})


def fingerprint_identity(material: str) -> str:
    """Hash credential/header material so only a fingerprint is retained.

    Module-level so probe helpers (and test doubles that do not subclass the
    scanner) can derive a stable point key without duplicating the hashing.
    """
    return hashlib.sha256((material or "anonymous").encode("utf-8", "replace")).hexdigest()[:16]


class XSSScanner(CrawlerMixin, SummaryMixin):
    def __init__(
        self,
        target: str,
        args: Union[argparse.Namespace, ScanConfig],
        console: Console,
    ):
        if isinstance(args, ScanConfig):
            self.config = args
            args = cast(argparse.Namespace, args.to_namespace())
        else:
            self.config = ScanConfig.from_namespace(args)
        if not re.match(r"^https?://", target, re.IGNORECASE):
            target = "http://" + target
        self.target = normalize_url(target)
        self.args = args
        self.console = console
        self.stats = ScanStats()
        self.run_seed = hashlib.sha256(
            f"{self.target}|{time.time_ns()}|{os.getpid()}".encode("utf-8", "replace")
        ).hexdigest()[:16]
        self.markers = MarkerRegistry(self.run_seed)
        self.finding_sm = FindingStateMachine(console=console)
        self.differential = DifferentialAnalyzer()
        self.baselines = BaselineManager()
        self.prioritizer = CandidatePrioritizer()
        self.investigation_planner = CandidateInvestigationPlanner()
        self.diff_observations = []  # type: ignore[var-annotated]
        self.candidate_scores = []  # type: ignore[var-annotated]
        self.investigation_decisions = []  # type: ignore[var-annotated]
        self.test_plans = []  # type: ignore[var-annotated]
        self._last_decision: Any = None
        self.outcome: str = ""
        self.planner_enabled = not bool(getattr(args, "no_planner", False))
        self.scheduler = CandidateScheduler(
            max_per_endpoint=int(getattr(args, "max_investigations_per_endpoint", 0) or 0),
            max_per_param=int(getattr(args, "max_investigations_per_parameter", 0) or 0),
            max_consecutive_per_endpoint=int(
                getattr(args, "max_consecutive_per_endpoint", 0) or 0
            ),
            console=console,
        )
        self.scope = Scope(
            self.target,
            allow_subdomains=getattr(args, "allow_subdomains", False),
            include=getattr(args, "include", None),
            exclude=getattr(args, "exclude", None),
            allow_scheme_downgrade=bool(
                getattr(args, "allow_scheme_downgrade", False)
            ),
        )
        # Subdomain/external recon is only useful when sibling hosts are in
        # scope; widen the base host to the registrable domain in that mode.
        if HAS_RECON and (
            getattr(args, "subdomains", False)
            or int(getattr(args, "subdomain_brute", 0) or 0) > 0
            or getattr(args, "external_tools", False)
            or getattr(args, "passive_urls", False)
        ):
            base_domain = root_domain(self.scope.host) if root_domain else self.scope.host
            if base_domain:
                self.scope.host = base_domain
                self.scope.allow_subdomains = True
        credential_inputs = [
            str(value)
            for value in (getattr(args, "headers", None) or [])
        ]
        has_credentials = bool(
            getattr(args, "cookies", None)
            or getattr(args, "cookie_file", None)
            or getattr(args, "auth_state", None)
        ) or any(
            value.split(":", 1)[0].strip().lower() in SENSITIVE_HEADERS
            for value in credential_inputs
            if ":" in value
        )
        if has_credentials and (self.scope.allow_subdomains or getattr(args, "subdomains", False)):
            self.console.warn(
                f"Credentials are pinned to {self.scope.origin}; sibling hosts in scope "
                "will be scanned without them",
                important=False,
            )
        self.state = StateStore(self.target, args.state_dir, enabled=not args.no_state, console=console)
        evidence_root = Path(getattr(args, "state_dir", ".xoxss")) / "evidence"
        self.evidence_store = EvidenceStore(evidence_root, console=console)
        # Resume marker registry/run seed for deterministic correlation.
        try:
            saved_seed = str(self.state.extra.get("run_seed") or "")
            if saved_seed:
                self.run_seed = saved_seed
                self.markers = MarkerRegistry(self.run_seed)
            mr = self.state.extra.get("marker_registry")
            if isinstance(mr, dict):
                self.markers.import_state(mr)
            saved_diffs = self.state.extra.get("diff_observations")
            if isinstance(saved_diffs, list):
                self.diff_observations = list(saved_diffs)[-500:]
        except Exception:
            pass
        # A corpus can hold thousands of entries; when several targets are scanned
        # in one run, parse it once and share the read-only engine.
        cached_payloads = getattr(args, "_payload_engine", None)
        if cached_payloads is None:
            cached_payloads = PayloadEngine(
                console,
                args.payload_file,
                remote_files=getattr(args, "payload_files", None),
                corpus_dirs=getattr(args, "payload_dir", None),
                lazy_payloads=getattr(args, "lazy_payloads", True),
                catalog_payloads=getattr(args, "payload_catalog", True),
            )
            try:
                args._payload_engine = cached_payloads
            except Exception:
                pass
        # Framework bypasses are registered per target; fork the cached engine
        # so one target's registrations never leak into the next target's pool.
        self.payloads = cached_payloads.clone()
        self.stats.payload_pool = cached_payloads.total_pool_size
        
        # Framework bypass detector
        self.framework_exploiter: Optional[Any] = None
        if HAS_ADVANCED and FrameworkSinkExploiter is not None:
            self.framework_exploiter = FrameworkSinkExploiter()
        self._cookies = self._parse_cookies(
            getattr(args, "cookies", None),
            getattr(args, "cookie_file", None),
        )
        # Non-reversible fingerprints for baseline equivalence.  Raw credential
        # values never enter the key material in plaintext beyond the hash input.
        self._auth_profile = self._fingerprint_identity(
            "|".join(
                [
                    "cookies=" + ";".join(f"{k}={v}" for k, v in sorted(self._cookies.items())),
                    "headers=" + ";".join(
                        f"{k.lower()}={v}" for k, v in sorted(self._parse_headers(args.headers).items())
                    ),
                    "auth_state=" + str(getattr(args, "auth_state", "") or ""),
                    "user_agent=" + str(getattr(args, "user_agent", "") or ""),
                ]
            )
        )
        self._session_fingerprint = self._fingerprint_identity(
            "|".join(f"{k}={v}" for k, v in sorted(self._cookies.items()))
        )
        self._header_fingerprint = self._fingerprint_identity(
            "|".join(
                f"{k.lower()}={v}"
                for k, v in sorted(self._parse_headers(args.headers).items())
            )
        )
        self.budget = BudgetLedger(
            BudgetLimits(
                max_requests=int(getattr(args, "max_requests", 0) or 0),
                max_browser_seconds=float(getattr(args, "max_browser_seconds", 0.0) or 0.0),
                max_wall_seconds=float(getattr(args, "max_wall_seconds", 0.0) or 0.0),
                max_oob_polls=int(getattr(args, "max_oob_polls", 0) or 0),
                max_requests_per_host=int(
                    getattr(args, "max_requests_per_host", 0) or 0
                ),
                max_requests_per_point=int(
                    getattr(args, "max_requests_per_point", 0) or 0
                ),
                reserve_for_confirmation=int(
                    getattr(args, "reserve_for_confirmation", 0) or 0
                ),
            ),
            console=console,
        )
        self.http = HttpEngine(
            console,
            self.stats,
            headers=self._parse_headers(args.headers),
            cookies=self._cookies,
            timeout=args.timeout,
            retries=args.retries,
            rate=args.rate_limit,
            concurrency=args.concurrency,
            per_host_concurrency=getattr(args, "per_host_concurrency", 4),
            proxy=args.proxy,
            insecure=args.insecure,
            redirect_scope=self.scope.in_scope,
            max_response_bytes=getattr(args, "max_response_bytes", 5 * 1024 * 1024),
            cache_url=getattr(args, "cache_url", ""),
            cache_ttl=getattr(args, "cache_ttl", 60.0),
            cache_size=getattr(args, "cache_size", 512),
            auth_state=getattr(args, "auth_state", None),
            http2=getattr(args, "http2", False),
            impersonate=getattr(args, "impersonate", None),
            auth_origin=self.target,
            budget=self.budget,
        )
        
        # Enable smart rate limiting if requested
        if HAS_ADVANCED and getattr(args, 'smart_rate', False):
            self.http.enable_smart_rate(args.rate_limit or 10.0)
        self.pool: Optional[BrowserPoolLike] = None
        # One ledger per run, wired to this run's stats so the counters cannot
        # drift out of sync with it.
        self.diagnostics = Diagnostics(self.stats)
        self.waf = WAFReport()
        self.findings: List[Finding] = []
        self._finding_keys: Set[str] = set()
        self._finding_index: Dict[str, Finding] = {}
        self._confirmed_contexts: Set[Tuple[str, str, str]] = set()
        
        # Initialize advanced analyzers.  The classes are imported behind
        # optional-dependency guards, so the attributes stay loosely typed.
        self.csp_bypass: Optional[Any] = None
        self.graphql_xss: Optional[Any] = None
        self.enhanced_sinks: Optional[Any] = None
        self.storage_xss: Optional[Any] = None
        self.interactsh_client: Optional[Any] = None
        
        if CSPBypassAutomator is not None:
            self.csp_bypass = CSPBypassAutomator()
        if GraphQLXSSAnalyzer is not None:
            self.graphql_xss = GraphQLXSSAnalyzer()
        if EnhancedSinkTracker is not None:
            self.enhanced_sinks = EnhancedSinkTracker()
        if StorageXSSAnalyzer is not None:
            self.storage_xss = StorageXSSAnalyzer()
        # Extended static surface detectors (Phase 1-4 modules).  Constructed
        # once; each scan_for_* call resets its own result list.
        self.extended_detectors: Dict[str, Any] = {}
        if HAS_EXTENDED:
            try:
                detector_classes = {
                    "template_injection": TemplateInjectionDetector,
                    "hpp": HPPDetector,
                    "cookie_xss": CookieXSSDetector,
                    "wasm_xss": WASMXSSDetector,
                    "web_components": WebComponentDetector,
                    "clipboard_xss": ClipboardXSSDetector,
                }
                self.extended_detectors = {
                    name: cls()
                    for name, cls in detector_classes.items()
                    if cls is not None
                }
            except Exception as exc:
                self._detector_failed("extended_detectors", exc, stage="init")
                self.extended_detectors = {}
        if InteractshClient is not None and getattr(args, 'interactsh', False):
            # ``--interactsh`` carries the server name (``nargs="?"``); the
            # constructor also needs the console, so calling it bare raised
            # TypeError whenever the flag was used.
            interactsh_server = getattr(args, "interactsh", "oast.pro")
            self.interactsh_client = InteractshClient(
                console,
                server=interactsh_server if isinstance(interactsh_server, str) else "oast.pro",
                token=getattr(args, "interactsh_token", "") or "",
                insecure=getattr(args, "insecure", False),
                timeout=getattr(args, "timeout", 15.0),
                proxy=getattr(args, "proxy", None),
            )
        # Opt-in AI fallback.  The key resolution order is CLI -> env -> .env;
        # the analyzer is only constructed when a key is actually available.
        self.ai: Any = None
        self._ai_disabled_reason = ""
        if HAS_AI and AIAnalyzer is not None and (getattr(args, "ai", False) or getattr(args, "ai_key", None)):
            ai_key = resolve_ai_key(getattr(args, "ai_key", None))
            if ai_key:
                ai_model = resolve_ai_model(
                    getattr(args, "ai_model", None) or DEFAULT_AI_MODEL
                )
                self.ai = AIAnalyzer(
                    ai_key,
                    model=ai_model,
                    endpoint=getattr(args, "ai_url", None) or DEFAULT_AI_ENDPOINT,
                    timeout=getattr(args, "ai_timeout", None) or 60.0,
                    console=console,
                )
                console.info(
                    f"AI fallback enabled ({ai_model}); candidates still require "
                    "deterministic reflection/execution evidence",
                    important=False,
                )
            else:
                self._ai_disabled_reason = (
                    "--ai requested but no key found (use --ai-key, XOXSS_AI_KEY, "
                    "OPENROUTER_API_KEY or .env)"
                )
                console.warn(self._ai_disabled_reason)
        self._ai_only = bool(getattr(args, "ai_only", False) and self.ai is not None)
        self._stop = asyncio.Event()
        self._status_task: Optional[asyncio.Task] = None
        self.screenshot_dir = Path(args.state_dir) / "screenshots"
        self._stored_checked: Set[str] = set()
        self._stored_attempts: Dict[str, int] = {}
        # Populated by check_stored() so _test_stored_candidate() can report the
        # exact response that proved persistence.  Declared here so the fields
        # exist (typed) even when the persistence check was never reached.
        self._stored_hit_response: Optional[HttpResponse] = None
        self._stored_hit_info: Optional[ReflectionInfo] = None
        self._stored_hit_stable: bool = False
        self.mutation_findings: List[Dict[str, str]] = []
        self._mutation_probed: Set[str] = set()
        self._mutation_observations: Dict[str, List[MutationObservation]] = {}
        self._proto_tested: Set[str] = set()
        self._proto_warned = False
        self.blind_url: Optional[str] = getattr(args, "blind", None)
        self.blind_markers: List[Dict[str, str]] = []
        self._blind_points: Set[str] = set()
        self.endpoints: Set[str] = set()
        self.endpoint_sources: Dict[str, Set[str]] = {}
        self._js_files_fetched: int = 0
        self._js_seen: Set[str] = set()
        self.vulnerable_libs: List[VulnerableLib] = []

        # Reconnaissance / JS intelligence / out-of-band state
        self.subdomains: List[str] = []
        self.passive_urls: List[str] = []
        self.js_intel: List[Any] = []
        self.api_operations: List[Any] = []
        self.external_findings: List[Any] = []
        self.external_summary: str = ""
        self._mined_params: Dict[str, List[str]] = {}
        self._browser_points: Dict[str, List[InjectionPoint]] = {}
        self.discovered_param_names: List[str] = []
        self._param_wordlist_cache: Optional[List[str]] = None
        self._ast_seen: Set[str] = set()

        # 401/403 access-control bypass engine (gobypass403/nomore403 style).
        # Results are cached per URL and replayed for discovery, crawling and
        # injection so a protected route is still scanned for XSS.
        self.access_bypass: Optional[Any] = None
        self.bypass_results: Dict[str, Any] = {}
        if AccessBypassEngine is not None and getattr(args, "bypass_403", False):
            self.access_bypass = AccessBypassEngine(
                self.http,
                console,
                max_attempts=int(getattr(args, "bypass_attempts", 24) or 24),
                concurrency=2,
                timeout=max(5.0, float(getattr(args, "timeout", 20.0) or 20.0)),
                techniques=getattr(args, "bypass_techniques", None),
                aggressive=bool(getattr(args, "bypass_aggressive", False)),
            )
        self.oob: Optional[OOBManager] = None  # type: ignore[valid-type]
        self._oob_task: Optional[asyncio.Task] = None
        
        # Advanced features (Phase 1 & 2)
        self.jsonp_findings: List[Dict] = []
        self.csp_issues: List[Dict] = []
        self.mxss_findings: List[Dict] = []
        # MXSSAnalysis objects keyed by page (scheme://host/path) for payload
        # delivery through reflection points on mXSS-flagged pages.
        self._mxss_analysis: Dict[str, Any] = {}
        # Clobberable window properties per page, for payload delivery.
        self._clobber_props: Dict[str, set] = {}
        self.proto_pollution_findings: List[Dict] = []
        self.cors_issues: List[Dict] = []
        self.policy_issues: List[Dict] = []
        self.dom_clobber_findings: List[Dict] = []
        self.postmessage_findings: List[Dict] = []
        self.websocket_findings: List[Dict] = []
        self.storage_findings: List[Dict] = []
        self.service_worker_findings: List[Dict] = []
        self.detected_frameworks: Set[str] = set()
        self.file_upload_findings: List[Dict] = []
        self.graphql_endpoints: List[Dict] = []

        # Hybrid detection pipeline
        self.hybrid_enabled: bool = bool(getattr(args, "hybrid", False))
        self.oracle_verify_enabled: bool = bool(getattr(args, "oracle_verify", False) or self.hybrid_enabled)
        self.dfg_slicer = DfgSlicer() if (HAS_HYBRID and DfgSlicer is not None) else None
        self.context_mutator = ContextMutator() if (HAS_HYBRID and ContextMutator is not None) else None
        self.llm_triage = (
            LLMTriageEngine(
                provider=str(getattr(args, "llm_provider", "") or "none"),
                api_key=getattr(args, "llm_api_key", None),
                model=getattr(args, "llm_model", None),
                endpoint=getattr(args, "llm_endpoint", None),
                diagnostics=self.diagnostics,
            )
            if (HAS_HYBRID and LLMTriageEngine is not None)
            else None
        )
        self.oracle = (
            ExecutionOracle(browser_pool=self.pool, timeout=getattr(args, "timeout", 15.0) or 15.0)
            if (HAS_HYBRID and ExecutionOracle is not None)
            else None
        )
        if self.hybrid_enabled:
            self.console.debug("Hybrid detection pipeline active (CDP hooks + AST/DFG slicer + execution oracle)")
        # Adaptive rate limiting is handled above via HttpEngine.enable_smart_rate(),
        # which installs an internal SmartRateLimiter and records every request;
        # replacing self.http.limiter here would bypass that mechanism.

    # -- setup ------------------------------------------------------------------------
    def _marker(self, prefix: str = "x", *parts: Any) -> str:
        """Deterministic marker for a test identity within this run.

        Uses the centralized MarkerRegistry so markers are traceable and
        collision-safe. Falls back to random unique_token only if registry fails.
        """
        try:
            endpoint = str(parts[0]) if len(parts) > 0 else str(getattr(self, "target", ""))
            parameter = str(parts[1]) if len(parts) > 1 else ""
            stage = str(prefix or "x")
            extra = "|".join(str(p) for p in parts[2:]) if len(parts) > 2 else ""
            rec = self.markers.marker(endpoint=endpoint, parameter=parameter, source="scan", stage=stage, attempt=0, extra=extra)
            return rec.marker
        except Exception:
            return unique_token(prefix, 10)

    def _test_id(self, *parts: Any) -> str:
        try:
            endpoint = str(parts[0]) if len(parts) > 0 else str(getattr(self, "target", ""))
            parameter = str(parts[1]) if len(parts) > 1 else ""
            stage = str(parts[2]) if len(parts) > 2 else "test"
            extra = "|".join(str(p) for p in parts[3:]) if len(parts) > 3 else ""
            return self.markers.test_id(endpoint=endpoint, parameter=parameter, source="scan", stage=stage, attempt=0, extra=extra)
        except Exception:
            material = "|".join([self.run_seed, *(str(p) for p in parts)])
            return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]

    @staticmethod
    def _fingerprint_identity(material: str) -> str:
        """Hash credential/header material so only a fingerprint is retained."""
        return fingerprint_identity(material)

    @staticmethod
    def _parse_headers(values: Optional[Sequence[str]]) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        for item in values or []:
            if ":" in item:
                name, value = item.split(":", 1)
                headers[name.strip()] = value.strip()
        return headers

    @staticmethod
    def _cookies_from_text(text: str) -> Dict[str, str]:
        """Parse ``name=value`` pairs from a header string or line set."""
        cookies: Dict[str, str] = {}
        value = (text or "").strip()
        if value.lower().startswith("cookie:"):
            value = value.split(":", 1)[1]
        for chunk in re.split(r"[;\r\n]+", value):
            chunk = chunk.strip()
            if not chunk or chunk.startswith("#") or "=" not in chunk:
                continue
            name, cookie_value = chunk.split("=", 1)
            name = name.strip()
            if name:
                cookies[name] = cookie_value.strip()
        return cookies

    @staticmethod
    def _parse_cookie_file(path: Path) -> Dict[str, str]:
        """Parse JSON, Netscape or header/line cookie files.

        Supported shapes:

        * JSON object ``{"name": "value"}`` or Playwright-style
          ``{"cookies": [{"name": ..., "value": ...}]}``
        * JSON array of ``[name, value]`` pairs or ``{"name", "value"}`` objects
        * Netscape ``cookies.txt`` (7 tab-separated fields)
        * plain ``name=value`` lines (or a ``Cookie:`` header)
        """
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except Exception:
            return {}
        stripped = text.lstrip()
        if stripped.startswith(("[", "{")):
            try:
                payload = json.loads(stripped)
            except Exception:
                payload = None
            cookies: Dict[str, str] = {}
            if isinstance(payload, dict):
                raw = payload.get("cookies")
                if isinstance(raw, list):
                    for item in raw:
                        if isinstance(item, dict) and item.get("name"):
                            cookies[str(item["name"])] = str(item.get("value", ""))
                else:
                    for name, value in payload.items():
                        if isinstance(value, (str, int, float)):
                            cookies[str(name)] = str(value)
            elif isinstance(payload, list):
                for item in payload:
                    if isinstance(item, dict) and item.get("name"):
                        cookies[str(item["name"])] = str(item.get("value", ""))
                    elif isinstance(item, (list, tuple)) and len(item) >= 2:
                        cookies[str(item[0])] = str(item[1])
            if cookies:
                return cookies
        cookies = {}
        for line in text.splitlines():
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            # Netscape format: #HttpOnly_ prefix is data, plain # is a comment.
            if line.startswith("#HttpOnly_"):
                line = line[len("#HttpOnly_"):]
            elif line.lstrip().startswith("#"):
                continue
            if "\t" in line:
                fields = line.split("\t")
                if len(fields) >= 7 and fields[5].strip():
                    cookies[fields[5].strip()] = fields[6].strip()
                    continue
            cookies.update(XSSScanner._cookies_from_text(line))
        return cookies

    @staticmethod
    def _parse_cookies(
        values: Optional[Sequence[str]],
        files: Optional[Sequence[str]] = None,
    ) -> Dict[str, str]:
        cookies: Dict[str, str] = {}
        for item in values or []:
            if not item:
                continue
            candidate = Path(item).expanduser()
            try:
                is_file = candidate.is_file()
            except OSError:
                is_file = False
            if is_file:
                cookies.update(XSSScanner._parse_cookie_file(candidate))
                continue
            cookies.update(XSSScanner._cookies_from_text(item))
        for item in files or []:
            candidate = Path(item).expanduser()
            cookies.update(XSSScanner._parse_cookie_file(candidate))
        return cookies

    def transform_payload(self, payload: str) -> str:
        """Apply the tamper transform and the optional encoder chain."""
        result = apply_tamper(payload, getattr(self.args, "tamper", None))
        chain = getattr(self.args, "encoder", None) or []
        if chain and HAS_RECON and apply_encoder_chain is not None:
            try:
                result = apply_encoder_chain(result, chain)
            except Exception as exc:  # unknown encoder / transform failure
                self._detector_failed("encoder_chain", exc, stage="payload generation")
        return result

    def _browser_factory(self) -> Any:
        requested = (self.args.browser or "").lower()
        from xoxss.core.browser import HAS_PLAYWRIGHT

        use_playwright = requested == "playwright" or bool(
            getattr(self.args, "auth_state", None)
        )
        # Selenium's Chromium BiDi request continuation cannot enforce the scan
        # scope reliably, so scoped Chrome/Chromium/Edge runs are routed through
        # Playwright (which intercepts every request) instead of failing closed.
        if requested in ("chrome", "chromium", "edge") and HAS_PLAYWRIGHT:
            use_playwright = True
            self.console.debug(
                f"{requested} requested: using Playwright Chromium for scoped "
                "request interception"
            )
        engine_class = PlaywrightEngine if use_playwright else BrowserEngine
        return engine_class(
            self.console,
            kind="playwright" if use_playwright else self.args.browser,
            headless=self.args.headless,
            page_timeout=max(10.0, self.args.timeout),
            user_agent=self.args.user_agent,
            proxy=self.args.proxy,
            binary=self.args.binary,
            insecure=self.args.insecure,
            url_allowed=self.scope.in_scope,
            auth_state=getattr(self.args, "auth_state", None),
        )

    # -- prototype pollution ----------------------------------------------------------
    async def test_proto_pollution(self, url: str) -> None:
        """Prove client-side prototype pollution and exercise known gadgets.

        Static source patterns are hints at best: they cannot show that a parser
        accepts ``__proto__`` or that the polluted property is later consumed.  This
        drives a real page, requires a unique marker to be visible on a *fresh*
        object, and only then tries gadget-specific exploit URLs.
        """
        if not HAS_ADVANCED or build_proto_probes is None or not PROTO_PROBE_JS:
            return
        if self.pool is None or not self.pool.engines:
            if not self._proto_warned:
                self.console.warn(
                    "--proto-pollution needs a browser for runtime verification; "
                    "static hints only"
                )
                self._proto_warned = True
            return
        if url in self._proto_tested:
            return
        self._proto_tested.add(url)

        marker = unique_token("pp", 10)
        probes = build_proto_probes(url, marker)
        try:
            async with self.pool.borrow() as browser:
                for probe_url, probe in probes:
                    if self._stop.is_set():
                        return
                    await browser.navigate(probe_url)
                    result = await browser.evaluate(PROTO_PROBE_JS, {"marker": marker})
                    self.stats.browser_checks += 1
                    if not isinstance(result, dict) or not result.get("polluted"):
                        continue

                    values = [str(item) for item in (result.get("values") or []) if item]
                    evidence = values[0] if values else marker
                    added = self.add_finding(
                        Finding(
                            kind="Prototype Pollution (confirmed)",
                            url=probe_url,
                            parameter=probe.parameter,
                            method="GET",
                            payload=f"{probe.parameter}={marker}",
                            evidence=f"Object.prototype.{PROTO_MARKER_KEY} == {evidence}",
                            confidence="confirmed",
                            context=f"client-side ({probe.location})",
                            detail=(
                                "A fresh object inherited the marker after the page consumed "
                                "the probe, so attacker-controlled input reaches a merge or "
                                "assignment sink that copies __proto__."
                            ),
                            tags=["prototype-pollution"],
                            subkey=probe.parameter,
                            poc_url=probe_url,
                            source="proto",
                            sink=f"Object.prototype.{PROTO_MARKER_KEY}",
                        )
                    )
                    if added:
                        self.console.ok(
                            f"Prototype pollution confirmed via {probe.location}: "
                            f"{truncate(url, 90)}"
                        )

                    gadgets = result.get("gadgets") or []
                    fingerprinted = [
                        str(item.get("name"))
                        for item in gadgets
                        if isinstance(item, dict) and item.get("name")
                    ]
                    self.console.debug(f"Gadgets on page: {', '.join(fingerprinted) or 'none'}")
                    names = gadget_exploit_names(gadgets) if gadget_exploit_names else []
                    await self._exploit_proto_gadgets(browser, url, names)
                    return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._detector_failed("proto_pollution", exc, url=url)

    async def _exploit_proto_gadgets(
        self, browser: BrowserLike, url: str, names: Sequence[str]
    ) -> None:
        """Turn a confirmed pollution primitive into a gadget-specific XSS proof."""
        if build_proto_exploit is None:
            return
        candidate: Optional[Tuple[str, str, str]] = None
        for name in list(dict.fromkeys(names))[:4]:
            if self._stop.is_set():
                return
            exploit_marker = unique_token("pg", 10)
            exploit_url, pairs = build_proto_exploit(url, name, exploit_marker)
            if not exploit_url:
                continue
            await browser.navigate(exploit_url)
            hit = await browser.check_token(exploit_marker, timeout=2.0)
            self.stats.browser_checks += 1
            if hit and hit.get("executed") == "yes":
                # Browser-confirmed execution always carries a screenshot.
                screenshot = await browser.screenshot(
                    str(self.screenshot_dir / f"proto-{exploit_marker}.png")
                )
                self.add_finding(
                    Finding(
                        kind="Prototype Pollution to XSS (gadget)",
                        url=exploit_url,
                        parameter="__proto__",
                        method="GET",
                        payload=urlencode(dict(pairs)),
                        evidence=hit.get("evidence", ""),
                        confidence="confirmed",
                        context=f"client-side (gadget: {name})",
                        detail=(
                            f"The {name} gadget consumed the polluted property and "
                            "executed attacker JavaScript in the page origin."
                        ),
                        tags=["prototype-pollution", "xss"],
                        subkey=f"gadget:{name}",
                        poc_url=exploit_url,
                        source="proto",
                        sink=hit.get("sink") or "gadget",
                        dom_path=hit.get("dom_path") or "",
                        screenshot=screenshot,
                    )
                )
                self.console.ok(f"Prototype pollution gadget fired: {name}")
                return
            if candidate is None:
                candidate = (name, exploit_url, urlencode(dict(pairs)))

        if candidate is not None:
            name, exploit_url, payload = candidate
            self.add_finding(
                Finding(
                    kind="Prototype Pollution gadget (candidate)",
                    url=exploit_url,
                    parameter="__proto__",
                    method="GET",
                    payload=payload,
                    evidence=f"{name} fingerprinted; gadget did not fire automatically",
                    confidence="low",
                    context=f"client-side (gadget: {name})",
                    detail=(
                        "Pollution is confirmed, but the gadget needs a user interaction "
                        "or a different sink. The URL is a reproducible starting point."
                    ),
                    tags=["prototype-pollution"],
                    subkey=f"candidate:{name}",
                    poc_url=exploit_url,
                    source="proto",
                )
            )

    # -- top level --------------------------------------------------------------------
    async def run(self) -> List[Finding]:
        browser_available = False
        try:
            await self.http.start()
            resumed = self.state.load()
            if resumed and not self.args.no_resume:
                self._load_state()
            elif self.args.no_resume:
                self.state.reset()

            if not self._print_briefing():
                self.console.info(f"Target: {self.target}")
            if self.state.scanned:
                self.console.info(
                    f"Resume checkpoint: {len(self.state.scanned)} URL(s), "
                    f"{len(self.findings)} stored finding(s)"
                )

            self.console.rule("recon & waf fingerprint")

            async def _prepare_and_scan() -> List[str]:
                nonlocal browser_available
                self.waf = await WAFDetector(self.http, self.console, self.target).detect()
                self.state.waf = list(self.waf.names)
                if not self.args.no_browser:
                    self.pool = BrowserPool(self.console, self.args.browser_workers, self._browser_factory)
                    await self.pool.start()
                    browser_available = bool(self.pool.engines)
                    if self.oracle is not None:
                        self.oracle.browser_pool = self.pool
                self._status_task = asyncio.create_task(self._status_loop())
                await self._start_oob()
                if self.oob is not None:
                    self._oob_task = asyncio.create_task(self._oob_loop())
                urls = await self.prepare_urls()
                self.stats.urls_total = len(urls)
                self.console.event(
                    "discovery_completed", target=self.target, urls=len(urls),
                    endpoints=len(self.endpoints), js_files=self.stats.js_files,
                )
                self.console.info(f"Scanning {len(urls)} URL(s) with {self.args.threads} worker(s)")
                self.console.rule("attack")
                await self._scan_urls(urls)
                return urls

            # The wall-clock deadline must bound *every* network phase, not
            # just the attack loop: on a slow target the WAF fingerprint and
            # URL preparation alone can consume the whole budget before
            # _scan_urls starts.  asyncio.wait_for cancels the helper, which
            # propagates CancelledError through WAF/prepare -> scan_url ->
            # send_point -> HttpEngine, so no worker keeps running past it.
            remaining = self.budget.remaining_wall_seconds()
            urls: List[str] = []
            if remaining is not None:
                try:
                    urls = await asyncio.wait_for(_prepare_and_scan(), timeout=remaining)
                except asyncio.TimeoutError:
                    self._stop.set()
                    self.outcome = "deadline_exceeded"
                    self.console.warn(
                        "Wall-clock deadline exceeded - cancelling workers and saving checkpoint"
                    )
                    self.state.extra["scan_outcome"] = self.outcome
                    self.state.save(force=True)
            else:
                urls = await _prepare_and_scan()
            if not self._stop.is_set():
                await self._run_external_findings(urls)
                await self._drain_oob()
                self.outcome = "completed"
        except asyncio.CancelledError:
            self.outcome = "cancelled"
            self.console.warn("Scan cancelled - saving checkpoint")
            self.state.extra["scan_outcome"] = self.outcome
            self.state.save(force=True)
            raise
        finally:
            self._stop.set()
            if self._oob_task is not None:
                self._oob_task.cancel()
                with suppress(asyncio.CancelledError, Exception):
                    await self._oob_task
                self._oob_task = None
            if self.oob is not None:
                self.state.extra["oob"] = self.oob.to_dict()
                with suppress(Exception):
                    await self.oob.close()
            if self._status_task:
                self._status_task.cancel()
                with suppress(asyncio.CancelledError, Exception):
                    await self._status_task
                self._status_task = None
            try:
                if self.access_bypass is not None:
                    self.stats.bypass_attempts = int(
                        getattr(self.access_bypass, "attempts", 0) or 0
                    )
                    self.stats.access_bypasses = max(
                        self.stats.access_bypasses,
                        len(self.access_bypass.export_results()),
                    )
                    self.state.extra["access_bypass_attempts"] = self.stats.bypass_attempts
                self.stats.endpoints = len(self.endpoints)
                self.state.extra["endpoints"] = sorted(self.endpoints)[:5000]
                self.state.extra["endpoint_sources"] = {
                    endpoint: sorted(sources)
                    for endpoint, sources in list(self.endpoint_sources.items())[:5000]
                }
                if not self.outcome:
                    self.outcome = "budget_exhausted" if self.budget.exhausted else "completed"
                self.state.extra["scan_outcome"] = self.outcome
                self.state.extra["scheduler"] = self.scheduler.export_state()
                self.state.extra["candidate_scores"] = self.candidate_scores[-500:]
                self.state.extra["investigation_decisions"] = self.investigation_decisions[-500:]
                self.state.extra["test_plans"] = self.test_plans[-500:]
                self.state.extra["baselines"] = self.baselines.export_state()
                self.state.save(force=True)
            finally:
                # Discovery and scanning can fail or be cancelled before the
                # success-only teardown below. Always release network/browser
                # resources so this scanner can be reused in the same process.
                if self.pool is not None:
                    with suppress(Exception):
                        await self.pool.stop()
                    self.pool = None
                    if self.oracle is not None:
                        self.oracle.browser_pool = None
                with suppress(Exception):
                    await self.http.close()

        if not getattr(self.args, "defer_reports", False):
            self.console.rule("reports & summary")
            self.print_summary()
            self.write_reports()
        self.console.event(
            "target_completed", target=self.target, findings=len(self.findings),
            stats=asdict(self.stats), browser_available=browser_available,
            outcome=self.outcome or "completed",
            scheduler=self.scheduler.stats(),
        )
        return self.findings

    def _load_state(self) -> None:
        fields = set(Finding.__dataclass_fields__)
        for raw in self.state.findings:
            try:
                finding = Finding(**{key: value for key, value in raw.items() if key in fields})
            except Exception:
                continue
            if not enforce_finding_policy(finding):
                continue
            if finding.key() in self._finding_keys:
                continue
            self.findings.append(finding)
            self._finding_keys.add(finding.key())
            self._finding_index[finding.dedupe_key()] = finding
        self.stats.findings = len(self.findings)
        if self.state.waf:
            self.waf = WAFReport(names=list(self.state.waf))
        if self.access_bypass is not None:
            raw_bypasses = self.state.extra.get("access_bypasses", [])
            if isinstance(raw_bypasses, list):
                restored = self.access_bypass.load_results(raw_bypasses)
                if restored:
                    self.stats.access_bypasses = restored
                    self.stats.bypass_attempts = int(
                        self.state.extra.get("access_bypass_attempts", 0) or 0
                    )
                    self.console.info(
                        f"Restored {restored} access-control bypass(es) from checkpoint",
                        important=False,
                    )
        # Restore planner/scheduler execution state so deferred candidates and
        # per-endpoint caps survive an interrupted scan.
        try:
            raw_sched = self.state.extra.get("scheduler")
            if isinstance(raw_sched, dict):
                restored = self.scheduler.import_state(raw_sched)
                if restored:
                    requeued = self.scheduler.requeue_deferred(
                        reasons={
                            "low_signal",
                            "budget_exhausted",
                            "skip_budget",
                            "no_request_budget",
                            "scheduler_rejected",
                        }
                    )
                    self.console.info(
                        f"Restored {restored} investigation candidate(s) from checkpoint"
                        + (f" ({requeued} deferred candidate(s) re-queued)" if requeued else ""),
                        important=False,
                    )
            raw_plans = self.state.extra.get("test_plans")
            if isinstance(raw_plans, list):
                self.test_plans = list(raw_plans)[-500:]
            raw_decisions = self.state.extra.get("investigation_decisions")
            if isinstance(raw_decisions, list):
                self.investigation_decisions = list(raw_decisions)[-500:]
            raw_scores = self.state.extra.get("candidate_scores")
            if isinstance(raw_scores, list):
                self.candidate_scores = list(raw_scores)[-500:]
            raw_baselines = self.state.extra.get("baselines")
            if isinstance(raw_baselines, dict):
                self.baselines.import_state(raw_baselines)
            if not self.outcome:
                self.outcome = str(self.state.extra.get("scan_outcome") or "")
        except Exception:
            pass

    # -- 401/403 access-control bypass --------------------------------------------------
    def _bypass_result_for(self, url: str) -> Optional[Any]:
        if self.access_bypass is None:
            return None
        try:
            return self.access_bypass.cached(url)
        except Exception:
            return None

    def _register_bypass(self, url: str, result: Any) -> None:
        """Record a verified bypass and expose the protected route to injection."""
        if result is None or url in self.bypass_results:
            return
        self.bypass_results[url] = result
        self.stats.access_bypasses = len(self.bypass_results)
        self.stats.bypass_attempts = int(getattr(self.access_bypass, "attempts", 0) or 0)
        stored = self.state.extra.setdefault("access_bypasses", [])
        if isinstance(stored, list):
            stored.append(result.to_dict())
            del stored[:-500]
        self.state.extra["access_bypass_attempts"] = self.stats.bypass_attempts
        self.console.ok(
            f"401/403 bypass via {result.technique} on {url} "
            f"(HTTP {result.status}, {result.confidence} confidence)"
        )
        self._record_bypass_finding(url, result)

    def _record_bypass_finding(self, url: str, result: Any) -> None:
        """Report a verified bypass; method-only probes stay informational."""
        if str(getattr(result, "confidence", "low")) == "low":
            return
        headers = result.replay_headers()
        header_summary = ", ".join(f"{name}: {value}" for name, value in headers.items())
        finding = Finding(
            kind="Access control bypass (401/403)",
            url=url,
            parameter="",
            method=str(getattr(result, "method", "GET") or "GET"),
            payload="",
            evidence=(
                f"{result.technique} returned HTTP {result.status} instead of "
                f"{result.baseline_status}; {result.reason}. "
                f"Request: {result.method} {result.request_url or url}"
                + (f"; headers: {header_summary}" if header_summary else "")
            ),
            confidence=(
                result.confidence
                if result.confidence in CONFIDENCE_LEVELS
                else "medium"
            ),
            context="server-side access control",
            detail=(
                "The protected route served content after the request shape was "
                "altered. XOXSS replayed the bypass while testing the route for "
                "XSS; verify whether it exposes privileged data or actions."
            ),
            tags=["access-control", "bypass", str(getattr(result, "category", "header"))],
            subkey=f"access-bypass:{result.technique}",
            source="access",
        )
        self.add_finding(finding)

    def _apply_bypass(self, url: str) -> Tuple[str, Dict[str, str], Optional[Any]]:
        """Return the replay URL/headers for a previously verified bypass."""
        result = self._bypass_result_for(url)
        if result is None:
            return url, {}, None
        return result.applied_url(url), result.replay_headers(), result

    async def fetch_page(
        self,
        url: str,
        *,
        cache: bool = True,
        allow_redirects: bool = True,
    ) -> HttpResponse:
        """Fetch a page, transparently trying a 401/403 bypass first.

        Used by crawling and injection-point discovery so protected pages are
        parsed and scanned instead of being skipped as forbidden.
        """
        result = self._bypass_result_for(url)
        if (
            result is None
            and self.access_bypass is not None
            and not self.access_bypass.is_known(url)
        ):
            baseline = await self.http.get(url, allow_redirects=allow_redirects)
            if (
                not getattr(baseline, "error", None)
                and int(getattr(baseline, "status", 0) or 0) in (401, 403)
            ):
                result = await self.access_bypass.probe(url, baseline)
                if result is not None:
                    self._register_bypass(url, result)
        if result is None:
            return await self.http.get(
                url, allow_redirects=allow_redirects, cache=cache
            )
        target, headers, _ = self._apply_bypass(url)
        method = "GET"
        if result.category == "method" and result.can_replay_method():
            method = result.method.upper()
        return await self.http.request(
            method,
            target,
            headers=headers or None,
            allow_redirects=allow_redirects,
            cache=cache,
        )

    # -- out-of-band verification -------------------------------------------------------
    async def _start_oob(self) -> None:
        """Create the configured OOB transport (interactsh / HTTP / file)."""
        requested = (
            getattr(self.args, "interactsh", None)
            or getattr(self.args, "oob_poll", None)
            or getattr(self.args, "oob_file", None)
        )
        if not requested:
            return
        if not HAS_RECON or OOBManager is None:
            self.console.warn(
                "Out-of-band polling is unavailable: the recon/OOB modules failed to import"
            )
            return

        source = None
        server = getattr(self.args, "interactsh", None)
        poll_url = getattr(self.args, "oob_poll", None)
        oob_file = getattr(self.args, "oob_file", None)
        if server and InteractshClient is not None:
            source = InteractshClient(
                self.console,
                server=server,
                proxy=getattr(self.args, "proxy", None),
                insecure=getattr(self.args, "insecure", False),
                timeout=max(8.0, self.args.timeout),
            )
        elif oob_file and FilePoller is not None:
            source = FilePoller(self.console, oob_file, callback_base=self.blind_url or "")
        elif poll_url and CallbackPoller is not None:
            source = CallbackPoller(
                self.console,
                poll_url,
                timeout=max(5.0, self.args.timeout),
                insecure=getattr(self.args, "insecure", False),
                proxy=getattr(self.args, "proxy", None),
            )
        if source is None:
            return

        manager = OOBManager(
            self.console,
            source,
            poll_interval=max(1.0, float(getattr(self.args, "oob_interval", 5.0) or 5.0)),
        )
        if await manager.start():
            self.oob = manager
            self.state.extra["oob_transport"] = source.name
            self.console.debug(f"Out-of-band transport: {source.name}")
        else:
            self.console.warn(
                f"Out-of-band transport {source.name} is unavailable; callbacks will not be confirmed"
            )

    async def _oob_loop(self) -> None:
        if self.oob is None:
            return
        interval = max(1.0, float(getattr(self.args, "oob_interval", 5.0) or 5.0))
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=interval)
                break
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                raise
            if self.budget is not None and not await self.budget.try_charge_oob_poll():
                self.console.warn("OOB poll budget exhausted; stopping OOB polling", important=False)
                return
            for hit in await self.oob.poll_once():
                self._confirm_oob(hit)

    def _confirm_oob(self, hit: Any) -> None:
        if self.oob is None:
            return
        registration = self.oob.registrations.get(hit.marker)
        if registration is None:
            return
        self.stats.oob_hits += 1
        self.state.extra["oob_hits"] = self.stats.oob_hits
        callback_context = parse_oob_context(hit.raw)
        cookies = callback_context.get("cookies") or []
        page_url = str(callback_context.get("page_url") or "")
        timestamp = str(hit.timestamp or "")
        evidence = (
            f"out-of-band callback observed via {hit.protocol or self.oob.source.name}"
            f" from {hit.remote_address or 'unknown'}"
            f"; page={page_url or 'n/a'}"
            f"; cookies={'; '.join(cookies) if cookies else 'none'}"
            + (f"; at {timestamp}" if timestamp else "")
        )
        detail = f"marker {hit.marker}; raw: {truncate(hit.raw, 300)}"
        oob_detail = {
            "marker": hit.marker,
            "protocol": hit.protocol,
            "callback": registration.callback,
            "remote_address": hit.remote_address,
            "timestamp": timestamp,
            "full_id": hit.full_id,
            "source": hit.source or getattr(self.oob.source, "name", ""),
            "page_url": page_url,
            "cookies": cookies,
            "user_agent": callback_context.get("user_agent", ""),
            "referer": callback_context.get("referer", ""),
            "method": callback_context.get("method", ""),
            "raw": str(hit.raw or "")[:4000],
        }
        subkey = f"oob:{hit.marker}"
        for finding in self.findings:
            if finding.subkey != subkey:
                continue
            finding.kind = "Blind XSS (callback confirmed)"
            finding.confidence = "confirmed"
            finding.confidence_rationale = (
                "The injected payload caused a real out-of-band callback carrying this "
                "run's marker; the callback context is recorded in the finding."
            )
            finding.evidence = evidence
            finding.detail = detail
            finding.payload = registration.payload or finding.payload
            finding.oob = oob_detail
            finding.sink = finding.sink or "oob-callback"
            finding.response_excerpt = finding.response_excerpt or str(hit.raw or "")[:400]
            finding.tags = list(dict.fromkeys([*finding.tags, "oob", "confirmed"]))
            self.state.findings = [item.to_dict() for item in self.findings]
            self.state.save(force=True)
            self.console.finding(finding)
            return
        blind_point = InjectionPoint(
            url=registration.url,
            method=registration.method,
            param=registration.parameter,
        )
        blind_poc_url, blind_poc_command = self.poc_for_point(
            blind_point, registration.payload
        )
        self.add_finding(
            Finding(
                kind="Blind XSS (callback confirmed)",
                url=registration.url,
                parameter=registration.parameter,
                method=registration.method,
                payload=registration.payload,
                evidence=evidence,
                confidence="confirmed",
                confidence_rationale=(
                    "The injected payload caused a real out-of-band callback carrying this "
                    "run's marker; the callback context is recorded in the finding."
                ),
                context="blind",
                detail=detail,
                subkey=subkey,
                tags=["blind", "oob", "confirmed"],
                poc_url=blind_poc_url,
                poc_command=blind_poc_command,
                source="blind",
                sink="oob-callback",
                oob=oob_detail,
                response_excerpt=str(hit.raw or "")[:400],
            )
        )

    async def _drain_oob(self) -> None:
        if self.oob is None:
            return
        if self.budget is None or await self.budget.try_charge_oob_poll():
            for hit in await self.oob.poll_once():
                self._confirm_oob(hit)
        wait = float(getattr(self.args, "oob_wait", 0.0) or 0.0)
        if wait <= 0:
            return
        interval = max(1.0, float(getattr(self.args, "oob_interval", 5.0) or 5.0))
        deadline = time.monotonic() + wait
        self.console.info(f"Waiting up to {wait:.0f}s for out-of-band callbacks", important=False)
        while time.monotonic() < deadline and not self._stop.is_set():
            await asyncio.sleep(min(interval, max(0.5, deadline - time.monotonic())))
            if self.budget is not None and not await self.budget.try_charge_oob_poll():
                self.console.warn("OOB poll budget exhausted; stopping OOB drain", important=False)
                return
            for hit in await self.oob.poll_once():
                self._confirm_oob(hit)
            if any(finding.kind == "Blind XSS (callback confirmed)" for finding in self.findings):
                break

    # -- external tool findings ---------------------------------------------------------
    async def _run_external_findings(self, urls: Sequence[str]) -> None:
        if not (
            getattr(self.args, "external_tools", False)
            and HAS_RECON
            and ExternalToolkit is not None
        ):
            return
        if self._stop.is_set():
            return
        toolkit = ExternalToolkit(
            self.console,
            timeout=max(60.0, self.args.timeout * 6),
            max_results=max(100, self.args.max_urls),
        )
        self.external_summary = toolkit.summary()
        self.console.debug(f"External verification tools: {self.external_summary}")
        findings: List[Any] = []
        try:
            findings = await toolkit.dalfox(self.target, blind=self.blind_url or "")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._detector_failed("dalfox", exc, stage="external tool")
        try:
            sample = [self.target, *list(urls)[:20]]
            findings.extend(await toolkit.nuclei(sample, tags="xss"))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._detector_failed("nuclei", exc, stage="external tool")
        try:
            kxss_sample = [self.target, *list(urls)[:50]]
            kxss_results = await toolkit.probe_kxss(kxss_sample)
            for k_url, k_param, k_unfiltered in kxss_results:
                findings.append(
                    ExternalFinding(
                        tool="kxss",
                        url=k_url,
                        parameter=k_param,
                        payload=k_unfiltered,
                        evidence=f"Unfiltered characters: {k_unfiltered}",
                        severity="medium" if any(c in k_unfiltered for c in "<>'\"") else "low",
                    )
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._detector_failed("kxss", exc, stage="external tool")
        try:
            if toolkit.enabled("wfuzz"):
                from xoxss.scan.fuzzer import PARAM_WORDS
                import tempfile
                with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as wf:
                    wf.write("\n".join(PARAM_WORDS[:100]) + "\n")
                    wf_path = wf.name
                try:
                    for u in [self.target, *list(urls)[:5]]:
                        wfuzz_hits = await toolkit.fuzz_wfuzz(u, wf_path)
                        findings.extend(wfuzz_hits)
                finally:
                    with suppress(OSError):
                        os.unlink(wf_path)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._detector_failed("wfuzz", exc, stage="external tool")
        for item in findings:
            self._record_external_finding(item)

    def _record_external_finding(self, item: Any) -> None:
        self.external_findings.append(item)
        self.stats.external_findings = len(self.external_findings)
        severity = str(getattr(item, "severity", "medium") or "medium").lower()
        # Strict evidence policy: a third-party tool's claim is not proof.
        # XOXSS did not independently verify it, so it ships as confidence=low
        # with an explicit "unverified" tag; the PoC URL lets the operator
        # reproduce the claim in one click.
        confidence = "low"
        digest = hashlib.sha1(
            f"{getattr(item, 'tool', '')}|{getattr(item, 'url', '')}|"
            f"{getattr(item, 'parameter', '')}|{getattr(item, 'payload', '')[:200]}".encode(
                "utf-8", "replace"
            )
        ).hexdigest()[:10]
        self.add_finding(
            Finding(
                kind=f"XSS ({getattr(item, 'tool', 'external')} finding)",
                url=getattr(item, "url", self.target),
                parameter=getattr(item, "parameter", "") or "N/A",
                method=(getattr(item, "method", "GET") or "GET").upper(),
                payload=getattr(item, "payload", ""),
                evidence=getattr(item, "evidence", ""),
                confidence=confidence,
                context="external",
                detail=f"Reported by {getattr(item, 'tool', 'external tool')}"
                + (
                    f" (template {getattr(item, 'template', '')})"
                    if getattr(item, "template", "")
                    else ""
                )
                + " - NOT independently confirmed by XOXSS; reproduce via the PoC URL",
                subkey=f"external:{getattr(item, 'tool', 'tool')}:{digest}",
                tags=[getattr(item, "tool", "external"), "external", severity, "unverified"],
                poc_url=str(getattr(item, "url", "") or ""),
                source="external",
            )
        )

    async def _status_loop(self) -> None:
        last = self.stats.requests
        tick = 0
        rps = 0
        spin = 0
        while not self._stop.is_set():
            await asyncio.sleep(0.25)
            tick += 1
            if tick % 4 == 0:
                rps = self.stats.requests - last
                last = self.stats.requests
            spin = (spin + 1) % 10
            self.console.set_status(self._render_status(rps, spin))

    def _render_status(self, rps: int, spin: int) -> str:
        s = self.stats
        dim = bcolors.DIM
        label = f"{bcolors.BOLD}{bcolors.GREY}"
        bold = bcolors.BOLD
        if _ui is not None and _ui.enabled():
            spinner = _ui.paint(_ui.SPINNER[spin % len(_ui.SPINNER)], _ui.BRAND_BRIGHT)
            sep = _ui.paint("|", bcolors.GREY)
        else:
            spinner = ""
            sep = "|"
        findings_word = "findings "
        findings_val = len(self.findings)
        findings_part = (
            f"{bcolors.FAIL}{bcolors.BOLD}{findings_word}{findings_val}{bcolors.ENDC}"
            if findings_val
            else f"{label}{findings_word}{findings_val}{bcolors.ENDC}"
        )
        return (
            f"{spinner} {dim}[ {bcolors.ENDC}"
            f"{label}rps{bcolors.ENDC} {bold}{rps:>3}{bcolors.ENDC} {dim}{sep}{bcolors.ENDC} "
            f"{label}req{bcolors.ENDC} {bold}{s.requests:>6}{bcolors.ENDC} {dim}{sep}{bcolors.ENDC} "
            f"{label}urls{bcolors.ENDC} {bold}{s.urls_done}/{s.urls_total}{bcolors.ENDC} {dim}{sep}{bcolors.ENDC} "
            f"{label}points{bcolors.ENDC} {bold}{s.points}{bcolors.ENDC} {dim}{sep}{bcolors.ENDC} "
            f"{label}payloads{bcolors.ENDC} {bold}{s.payloads}{bcolors.ENDC} {dim}{sep}{bcolors.ENDC} "
            f"{findings_part} "
            f"{dim}]{bcolors.ENDC}"
        )

    # -- discovery --------------------------------------------------------------------
    async def discover_browser_requests(self, urls: Sequence[str]) -> List[str]:
        """Visit a bounded route sample and merge same-scope browser API traffic."""
        discovered: List[str] = []
        budget = min(25, max(1, int(getattr(self.args, "browser_discovery_pages", 10))))
        for url in urls[:budget]:
            if self._stop.is_set():
                break
            try:
                async with self.pool.borrow() as browser:  # type: ignore[union-attr]
                    await browser.navigate(url)
                    browser_data = await browser.collect()
                    observed = getattr(browser, "observed_requests", [])
                    self._ingest_browser_traffic(browser_data, observed, url, discovered)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed(
                    "browser_discovery", exc, stage="route discovery", url=url
                )
        if discovered:
            self.state.extra["browser_discovered_requests"] = discovered[:5000]
            self.console.debug(f"Browser observed {len(discovered)} in-scope route/API URL(s)")
        return discovered

    def _ingest_browser_traffic(
        self,
        browser_data: Dict[str, Any],
        observed: Sequence[str],
        page_url: str,
        discovered: List[str],
    ) -> None:
        """Merge observed navigation and API traffic into the endpoint set."""
        for candidate in [*browser_data.get("requests", []), *observed]:
            normalized = self._normalize_browser_url(candidate)
            if normalized is None or normalized in discovered:
                continue
            discovered.append(normalized)
            self._record_endpoint(normalized, "browser-request")
        for detail in browser_data.get("request_details", []):
            if isinstance(detail, dict):
                self._ingest_browser_detail(detail, page_url)

    def _normalize_browser_url(self, candidate: Any) -> Optional[str]:
        """Return an in-scope, normalized URL (skips dangerous schemes)."""
        if not isinstance(candidate, str):
            return None
        if not self.scope.in_scope(candidate) or looks_like_dangerous(candidate):
            return None
        try:
            return normalize_url(candidate)
        except ValueError:
            return None

    def _ingest_browser_detail(self, detail: Dict[str, Any], page_url: str) -> None:
        """Turn one observed POST into JSON/form injection points."""
        endpoint = self._normalize_browser_url(detail.get("url"))
        if endpoint is None:
            return
        method = str(detail.get("method") or "GET").upper()
        # Browser discovery can observe state-changing verbs; only replay POST
        # bodies, matching the scanner's existing form workflow and avoiding
        # accidental PUT/PATCH/DELETE mutations during discovery.
        if method != "POST":
            return
        body_text = str(detail.get("post_data") or "")[:16000]
        if not body_text:
            return
        content_type = str(detail.get("content_type") or "").lower()
        body, is_json = self._parse_browser_body(body_text, content_type)
        if body is None:
            return
        if is_json:
            self._add_browser_json_points(endpoint, method, body, page_url)
        else:
            self._add_browser_form_points(endpoint, method, body, content_type, page_url)

    @staticmethod
    def _parse_browser_body(
        body_text: str, content_type: str
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        """Parse a POST body into a mapping; ``(None, _)`` means unusable."""
        is_json = "json" in content_type or body_text.lstrip().startswith("{")
        if is_json:
            try:
                parsed_body = json.loads(body_text)
            except (TypeError, ValueError):
                return None, True
            if not isinstance(parsed_body, dict):
                return None, True
            return parsed_body, True
        body = dict(parse_qsl(body_text, keep_blank_values=True))
        return (body or None), False

    @classmethod
    def _json_leaves(
        cls,
        value: Any,
        path: Tuple[str, ...] = (),
        depth: int = 0,
    ) -> List[Tuple[Tuple[str, ...], Any]]:
        """Flatten nested JSON into ``(path, scalar)`` pairs (bounded)."""
        if depth >= 12:
            return []
        if isinstance(value, dict):
            return [
                item
                for key, child in value.items()
                for item in cls._json_leaves(child, (*path, str(key)), depth + 1)
            ]
        if isinstance(value, list):
            return [
                item
                for index, child in enumerate(value[:100])
                for item in cls._json_leaves(child, (*path, str(index)), depth + 1)
            ]
        if isinstance(value, (str, int, float, bool)):
            return [(path, value)]
        return []

    def _add_browser_json_points(
        self,
        endpoint: str,
        method: str,
        body: Dict[str, Any],
        page_url: str,
    ) -> None:
        for json_path, value in self._json_leaves(body):
            if not json_path:
                continue
            point = InjectionPoint(
                url=endpoint, method=method, param=".".join(json_path), value=str(value),
                source="json", page_url=page_url, json_body=dict(body),
                content_type="application/json", extra={"json_path": list(json_path)},
            )
            self._add_browser_point(endpoint, point)

    def _add_browser_form_points(
        self,
        endpoint: str,
        method: str,
        body: Dict[str, Any],
        content_type: str,
        page_url: str,
    ) -> None:
        fields = {
            str(name): FormField(name=str(name), value=str(field_value))
            for name, field_value in body.items()
        }
        for parameter, value in body.items():
            if not isinstance(value, (str, int, float, bool)):
                continue
            point = InjectionPoint(
                url=endpoint, method=method, param=str(parameter), value=str(value),
                source="form", page_url=page_url, fields=fields,
                content_type=content_type or "application/x-www-form-urlencoded",
            )
            self._add_browser_point(endpoint, point)

    def _add_browser_point(self, endpoint: str, point: InjectionPoint) -> None:
        candidates = self._browser_points.setdefault(endpoint, [])
        if all(existing.key() != point.key() for existing in candidates):
            candidates.append(point)

    async def recon_seeds(self) -> List[str]:
        """Run optional passive/active reconnaissance and return extra URLs."""
        if not HAS_RECON:
            return []
        modes = self._recon_modes()
        if not any(modes.values()):
            return []

        parts = urlsplit(self.target)
        host = parts.hostname or ""
        domain = root_domain(host) if root_domain else host
        scheme = parts.scheme or "https"
        extra: List[str] = []

        if modes["subdomains"] and SubdomainFinder is not None:
            extra.extend(await self._recon_subdomains(domain, scheme))
        if modes["passive"] and PassiveURLCollector is not None:
            extra.extend(await self._recon_passive(domain))
        if modes["openapi"] and OpenAPIFinder is not None:
            extra.extend(await self._recon_openapi())
        if modes["fuzz"] and DirFuzzer is not None:
            extra.extend(await self._recon_fuzz())
        if modes["mine"] and ParameterMiner is not None:
            extra.extend(await self._recon_mine())
        if modes["external"] and ExternalToolkit is not None:
            extra.extend(await self._recon_external(domain, scheme))

        return self._finalize_recon(extra)

    def _recon_modes(self) -> Dict[str, bool]:
        """Which optional recon sources the operator requested."""
        return {
            "subdomains": bool(getattr(self.args, "subdomains", False))
            or int(getattr(self.args, "subdomain_brute", 0) or 0) > 0,
            "passive": bool(getattr(self.args, "passive_urls", False)),
            "openapi": bool(getattr(self.args, "openapi", False)),
            "fuzz": bool(getattr(self.args, "fuzz_paths", False)),
            "mine": bool(getattr(self.args, "mine_params", False)),
            "external": bool(getattr(self.args, "external_tools", False)),
        }

    async def _recon_subdomains(self, domain: str, scheme: str) -> List[str]:
        self.console.rule("subdomain enumeration")
        try:
            assert SubdomainFinder is not None
            finder = SubdomainFinder(
                self.http,
                self.console,
                timeout=max(8.0, self.args.timeout),
                limit=max(100, self.args.max_urls * 2),
            )
            report = await finder.enumerate(
                domain, brute_limit=max(0, int(getattr(self.args, "subdomain_brute", 0) or 0))
            )
            self.subdomains = sorted(list(report.resolved))
            self.stats.subdomains = len(self.subdomains)
            self.state.extra["subdomains"] = self.subdomains[:5000]
            self.console.ok(
                f"Subdomain enumeration complete: {len(self.subdomains)} subdomain(s) discovered"
            )
            for error in report.errors[:5]:
                self.console.warn(f"Subdomain source failed: {error}", important=False)
            if not self.subdomains and report.errors:
                self.console.warn(
                    f"Subdomain enumeration incomplete: all {len(report.errors)} source(s) failed",
                    important=False,
                )
            return [urlunsplit((scheme, sub, "/", "", "")) for sub in self.subdomains]
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_recon_error("subdomain enumeration", exc)
            return []

    async def _recon_passive(self, domain: str) -> List[str]:
        self.console.rule("passive url collection")
        try:
            assert PassiveURLCollector is not None
            collector = PassiveURLCollector(
                self.http,
                self.console,
                timeout=max(10.0, self.args.timeout),
                limit=max(100, self.args.max_urls * 3),
            )
            report = await collector.collect(domain, scope_filter=self.scope.in_scope)
            self.passive_urls = sorted(list(report.urls))
            self.stats.passive_urls = len(self.passive_urls)
            self.stats.discovered_params = max(
                self.stats.discovered_params, len(report.parameters)
            )
            self.state.extra["passive_urls"] = self.passive_urls[:5000]
            self.state.extra["passive_parameters"] = report.parameters[:2000]
            self.console.ok(
                f"Passive URL collection complete: {len(self.passive_urls)} URL(s), "
                f"{len(report.parameters)} parameter(s) discovered"
            )
            for error in report.errors[:5]:
                self.console.warn(f"Passive URL source failed: {error}", important=False)
            if not self.passive_urls and report.errors:
                self.console.warn(
                    f"Passive URL collection incomplete: all {len(report.errors)} source(s) failed",
                    important=False,
                )
            return list(self.passive_urls)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_recon_error("passive URL collection", exc)
            return []

    async def _recon_openapi(self) -> List[str]:
        self.console.rule("openapi discovery")
        try:
            assert OpenAPIFinder is not None
            finder = OpenAPIFinder(
                self.http, self.console, timeout=max(5.0, self.args.timeout)
            )
            operations = await finder.discover(self.target)
            self.api_operations = list(operations)
            self.state.extra["openapi_operations"] = [
                operation.to_dict() for operation in operations[:500]
            ]
            if operations:
                self.console.ok(
                    f"OpenAPI discovery complete: {len(operations)} operation(s) discovered"
                )
            return [operation.url for operation in operations]
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_recon_error("OpenAPI discovery", exc)
            return []

    async def _recon_fuzz(self) -> List[str]:
        self.console.rule("path fuzzing")
        try:
            assert DirFuzzer is not None
            fuzzer = DirFuzzer(
                self.http,
                self.console,
                wordlist=getattr(self.args, "endpoint_wordlist", None),
                extensions=tuple(getattr(self.args, "fuzz_extensions", None) or ("",)),
                concurrency=min(10, max(1, self.args.concurrency)),
                limit=min(500, max(50, self.args.max_urls)),
                timeout=max(5.0, self.args.timeout),
            )
            fuzz_results = await fuzzer.discover(
                self.target,
                recursive=bool(getattr(self.args, "fuzz_recursive", False)),
                max_depth=max(1, int(getattr(self.args, "crawl_depth", 3) or 3)),
            )
            self.stats.fuzzed_paths = len(fuzz_results)
            self.state.extra["fuzz_results"] = [
                item.to_dict() for item in fuzz_results[:2000]
            ]
            for fuzz_result in fuzz_results:
                self._record_endpoint(fuzz_result.url, "fuzz")
            if (
                not fuzz_results
                and int(getattr(fuzzer, "baseline_status", 0) or 0) in (401, 403, 429)
            ):
                self.console.warn(
                    f"Path fuzzing indistinguishable: calibration and probe paths all "
                    f"returned HTTP {fuzzer.baseline_status} (target appears WAF-blocked); "
                    f"0 paths is not evidence that nothing exists",
                    important=False,
                )
            else:
                self.console.ok(
                    f"Path fuzzing complete: {len(fuzz_results)} path(s) discovered"
                )
            return [fuzz_result.url for fuzz_result in fuzz_results]
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_recon_error("path fuzzing", exc)
            return []

    async def _recon_mine(self) -> List[str]:
        self.console.rule("parameter mining")
        try:
            assert ParameterMiner is not None
            miner = ParameterMiner(
                self.http,
                self.console,
                marker=unique_token("p", 6),
                concurrency=min(8, max(1, self.args.concurrency)),
                timeout=max(5.0, self.args.timeout),
            )
            names = list(PARAM_WORDS)[
                : max(1, int(getattr(self.args, "fuzz_param_limit", 10)) * 4)
            ]
            # Mine every known parameterised URL, not only the seed: the passive
            # collector usually supplies the interesting ones.
            mine_targets: List[str] = [self.target]
            for candidate in self.passive_urls:
                if "?" in candidate and self.scope.in_scope(candidate):
                    mine_targets.append(candidate)
            mine_targets = list(dict.fromkeys(mine_targets))[
                : max(1, min(25, int(getattr(self.args, "max_param_targets", 100) or 100)))
            ]
            discovered = await miner.mine(mine_targets, names)
            self.stats.discovered_params = max(
                self.stats.discovered_params, len(discovered)
            )
            self.state.extra["mined_parameters"] = [
                item.to_dict() for item in discovered[:2000]
            ]
            mined_urls: List[str] = []
            for item in discovered:
                self._mined_params.setdefault(item.url, []).append(item.name)
                separator = "&" if "?" in item.url else "?"
                mined_urls.append(f"{item.url}{separator}{item.name}=1")
            self.console.ok(
                f"Parameter mining complete: {len(discovered)} parameter(s) discovered"
            )
            return mined_urls
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_recon_error("parameter mining", exc)
            return []

    async def _recon_external(self, domain: str, scheme: str) -> List[str]:
        extra: List[str] = []
        toolkit = ExternalToolkit(
            self.console,
            timeout=max(30.0, self.args.timeout * 6),
            max_results=max(100, self.args.max_urls * 2),
        )
        self.external_summary = toolkit.summary()
        self.console.info(
            f"External recon tools: {self.external_summary}", important=False
        )
        hosts = await self._recon_call(
            "external subdomain enumeration", toolkit.subdomains(domain), []
        )
        if hosts:
            live = await self._recon_call(
                "external live-host probing", toolkit.live_hosts(hosts), []
            )
            discovered_hosts = live or [
                urlunsplit((scheme, hostname, "/", "", "")) for hostname in hosts
            ]
            for url in discovered_hosts:
                hostname = urlsplit(url).hostname or ""
                if hostname and hostname not in self.subdomains:
                    self.subdomains.append(hostname)
            self.stats.subdomains = len(self.subdomains)
            self.state.extra["subdomains"] = self.subdomains[:5000]
            extra.extend(discovered_hosts)
        urls = await self._recon_call("external URL collection", toolkit.urls(domain), [])
        extra.extend(urls)
        crawl = await self._recon_call(
            "external browser-aware crawling",
            toolkit.crawl(self.target, depth=min(3, max(1, self.args.crawl_depth))),
            None,
        )
        if crawl is not None:
            extra.extend(crawl.urls)
        parameter_targets = list(dict.fromkeys(
            [self.target, *(url for url in self.passive_urls if self.scope.in_scope(url))]
        ))[: max(1, int(getattr(self.args, "max_param_targets", 100)))]
        discovered_parameters = await self._recon_call(
            "external parameter discovery", toolkit.parameters(parameter_targets), {}
        )
        external_parameter_state: Dict[str, List[str]] = {}
        for endpoint, names in discovered_parameters.items():
            if not self.scope.in_scope(endpoint):
                continue
            if HAS_PARAM_AUDIT and ParameterHarvester is not None:
                parameter_report = ParameterHarvester(
                    self.http, self.console, limit=max(1, self.args.max_urls)
                ).from_names(endpoint, names, source="arjun/x8")
                names = [candidate.name for candidate in parameter_report.candidates]
            self._mined_params.setdefault(endpoint, []).extend(names)
            self._mined_params[endpoint] = list(dict.fromkeys(self._mined_params[endpoint]))
            for name in names:
                if name not in self.discovered_param_names:
                    self.discovered_param_names.append(name)
            external_parameter_state[endpoint] = names
            extra.append(endpoint)
        if external_parameter_state:
            self.stats.discovered_params += sum(
                len(names) for names in external_parameter_state.values()
            )
            self.state.extra["external_parameters"] = external_parameter_state
            self.console.info(
                f"External parameter discovery: "
                f"{sum(len(names) for names in external_parameter_state.values())} name(s) "
                f"across {len(external_parameter_state)} endpoint(s)",
                important=False,
            )
        self.state.extra["external_tools"] = self.external_summary
        return extra

    def _finalize_recon(self, extra: Sequence[str]) -> List[str]:
        """Normalize, scope-check and deduplicate recon results."""
        result: List[str] = []
        seen: Set[str] = set()
        for url in extra:
            if not url or not self.scope.in_scope(url) or looks_like_dangerous(url):
                continue
            try:
                normalized = normalize_url(url)
            except ValueError:
                continue
            if not normalized or normalized in seen:
                continue
            seen.add(normalized)
            result.append(url)
            self._record_endpoint(url, "recon")
        if result:
            self.console.info(
                f"Reconnaissance added {len(result)} URL(s)", important=False
            )
        return result[: max(1, self.args.max_urls)]

    async def _recon_call(self, label: str, operation: Any, default: Any) -> Any:
        """Isolate optional recon source failures so one tool cannot suppress others."""
        try:
            return await operation
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_recon_error(label, exc)
            return default

    def _record_recon_error(self, label: str, error: Exception) -> None:
        errors = self.state.extra.setdefault("recon_errors", [])
        if isinstance(errors, list) and len(errors) < 100:
            errors.append({"source": label, "error": str(error)[:1000]})
        self.console.warn(f"{label} failed: {error}")

    async def _endpoints_from_scripts(self, scripts: Sequence[DomScript], page_url: str) -> List[str]:
        endpoints: List[str] = []
        for script in scripts:
            if script.inline:
                endpoints.extend(extract_endpoints_from_text(script.content, page_url))
            else:
                endpoints.extend(await self._endpoints_from_js_file(script.url))
        return endpoints

    async def _endpoints_from_js_file(self, url: str) -> List[str]:
        max_files = max(0, int(getattr(self.args, "js_files", 25)))
        if url in self._js_seen or self._js_files_fetched >= max_files:
            return []
        self._js_seen.add(url)
        self._js_files_fetched += 1
        response = await self.http.get(url, cache=True)
        if response.error or not response.text or len(response.text) > 2_000_000:
            return []

        self._note_vulnerable_libs(url, response.text)
        if HAS_ADVANCED and getattr(self.args, "mxss", False):
            await self._detect_mxss(url, response.text)
        if HAS_ADVANCED and getattr(self.args, "proto_pollution", False):
            await self._detect_proto_pollution(url, response.text)
        if HAS_ADVANCED:
            self._augment_framework_payloads(url, response.text)

        self.stats.js_files += 1
        return self._collect_js_endpoints(url, response.text)

    def _note_vulnerable_libs(self, url: str, text: str) -> None:
        """Record vulnerable JS libraries once, with a bounded console line."""
        if not getattr(self.args, "check_libs", True):
            return
        for vuln in check_vulnerable_libs(url, text):
            if vuln in self.vulnerable_libs:
                continue
            self.vulnerable_libs.append(vuln)
            self.console.warn(
                f"Vulnerable library: {vuln.name} {vuln.version} ({vuln.severity}) - "
                f"{vuln.cve} @ {truncate(vuln.url, 80)}"
            )

    def _augment_framework_payloads(self, url: str, text: str) -> None:
        """Register bypass templates for the framework detected in this bundle.

        Templates keep the ``{m}`` marker so the corpus grows only for sites
        that actually use the framework, without adding noise elsewhere.
        """
        try:
            from xoxss.analysis.framework_sinks import FrameworkSinkExploiter

            exploiter = FrameworkSinkExploiter()
            framework = exploiter.detect_framework(text)
        except Exception as exc:
            self._detector_failed(
                "framework_sinks", exc, stage="framework detection", url=url
            )
            return
        if framework is None:
            return
        self.detected_frameworks.add(framework.value)
        added = 0
        for bypass in exploiter.get_bypasses(framework):
            if "{m}" not in bypass.payload_template:
                continue
            if self.payloads._register("html", bypass.payload_template):
                added += 1
        if added:
            self.payloads._lazy_pool_cache.clear()
            self.console.debug(
                f"Framework {framework.value}: registered {added} bypass payload(s) from {url}"
            )

    def _collect_js_endpoints(self, url: str, text: str) -> List[str]:
        intel = None
        if HAS_RECON and analyze_javascript_intel is not None:
            try:
                intel = analyze_javascript_intel(
                    text,
                    url,
                    source=url,
                    include_dom=True,
                    diagnostics=self.diagnostics,
                )
            except Exception as exc:
                self._detector_failed("js_intel", exc, url=url)
        endpoints = (
            extract_endpoints_from_text(text, url)
            if intel is None
            else self._record_js_intel(url, intel)
        )
        self._augment_spa_routes(url, text, endpoints)
        return endpoints

    def _record_js_intel(self, url: str, intel: Any) -> List[str]:
        self.js_intel.append(intel)
        self.stats.js_exposures += len(intel.exposures)
        self.stats.ast_flows += len(intel.dom_flows)
        for secret in intel.exposures:
            self._record_secret(url, secret)
        for flow in intel.dom_flows:
            self._record_taint_flow(url, flow)
        if intel.parameters:
            for name in intel.parameters:
                if name not in self.discovered_param_names:
                    self.discovered_param_names.append(name)
            self.stats.discovered_params = max(
                self.stats.discovered_params, len(self.discovered_param_names)
            )
        return [*intel.endpoints, *intel.chunks]

    def _augment_spa_routes(self, url: str, text: str, endpoints: List[str]) -> None:
        try:
            from xoxss.crawler.spa import SPACrawler

            for route in SPACrawler().discover_routes(text):
                route_url = urljoin(url, route.path)
                if self.scope.in_scope(route_url) and route_url not in endpoints:
                    endpoints.append(route_url)
        except Exception as exc:
            self._detector_failed("spa_routes", exc, url=url)

    def _record_secret(self, url: str, secret: Any) -> None:
        severity = str(getattr(secret, "severity", "medium") or "medium").lower()
        confidence = "high" if severity in ("critical", "high") else "medium"
        digest = hashlib.sha1(
            str(getattr(secret, "value", "")).encode("utf-8", "replace")
        ).hexdigest()[:10]
        # Keep the surrounding code for triage but never echo the matched value
        # itself: reports are shareable artefacts and the value is still live
        # until the target rotates it.
        context = str(getattr(secret, "context", "") or "")
        value = str(getattr(secret, "value", "") or "")
        if value and value in context:
            context = context.replace(value, str(getattr(secret, "masked", lambda: "")()))
        self.add_finding(
            Finding(
                kind="JavaScript secret exposure",
                url=url,
                parameter=getattr(secret, "kind", "secret"),
                method="GET",
                payload=getattr(secret, "masked", lambda: "")(),
                evidence=(
                    f"{getattr(secret, 'kind', 'secret')} ({severity}) at line "
                    f"{getattr(secret, 'line', 0)}: {context}"
                ),
                confidence=confidence,
                context="js",
                detail="Credential-like value in a client-side bundle; verify it is live and scoped.",
                subkey=f"secret:{getattr(secret, 'kind', 'secret')}:{digest}",
                tags=["secret", severity],
                source="secret",
            )
        )

    def _record_taint_flow(self, url: str, flow: Any, *, source: str = "ast") -> None:
        key = (
            f"{getattr(flow, 'source', '')}|{getattr(flow, 'sink', '')}|"
            f"{getattr(flow, 'line', 0)}|{getattr(flow, 'snippet', '')[:120]}"
        )
        if key in self._ast_seen:
            return
        self._ast_seen.add(key)
        sanitized = bool(getattr(flow, "sanitized", False))
        if sanitized and not getattr(self.args, "report_reflections", False):
            return
        context = str(getattr(flow, "context", "dom") or "dom")
        if context == "third-party-analytics" and not getattr(self.args, "report_reflections", False):
            return

        snippet = str(getattr(flow, "snippet", "") or "")
        from xoxss.analysis.framework_sinks import is_framework_internal_sink, is_static_or_feature_detection
        if is_framework_internal_sink("", snippet) or is_static_or_feature_detection(snippet):
            return

        if sum(
            1
            for finding in self.findings
            if "ast" in finding.tags or "cst" in finding.tags
        ) >= 50:
            return
        score = float(getattr(flow, "confidence", 0.7) or 0.0)
        # Static AST taint flows are informational leads and must not be elevated
        # to high or medium severity without runtime browser execution verification.
        confidence = "low"
        digest = hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:10]
        path = ", ".join(getattr(flow, "path", []) or []) or "direct"
        self.add_finding(
            Finding(
                kind="DOM XSS (taint flow)",
                url=url,
                parameter=getattr(flow, "source", "source"),
                method="GET",
                payload=getattr(flow, "snippet", ""),
                evidence=(
                    f"{getattr(flow, 'source', 'source')} -> "
                    f"{getattr(flow, 'sink', 'sink')} ({getattr(flow, 'context', 'dom')})"
                ),
                confidence=confidence,
                context="dom",
                detail=(
                    f"line {getattr(flow, 'line', 0)}; path {path}; score {score:.2f}"
                    + (
                        f"; sanitizer {getattr(flow, 'sanitizer', '')}"
                        if getattr(flow, "sanitizer", "")
                        else ""
                    )
                ),
                subkey=f"ast:{getattr(flow, 'line', 0)}:{getattr(flow, 'sink', '')}:{digest}",
                tags=["dom", source],
                source=source,
                sink=str(getattr(flow, "sink", "") or ""),
                dom_path=str(getattr(flow, "context", "") or ""),
                confidence_rationale=(
                    "A static taint path connects an attacker-controlled source to this "
                    "DOM sink; runtime execution was not verified (static analysis lead)."
                    if not sanitized
                    else "A sanitizer was detected on the path; this flow needs manual review."
                ),
            )
        )

    async def _scan_urls(self, urls: Sequence[str]) -> None:
        # A fixed worker count avoids allocating one asyncio task per URL for
        # very large recon results. Workers also keep failures visible.
        url_iterator = iter(urls)

        async def worker() -> None:
            while True:
                if self._stop.is_set() or self.budget.deadline_exceeded():
                    if self.budget.deadline_exceeded() and not self.outcome:
                        self.outcome = "deadline_exceeded"
                    return
                try:
                    url = next(url_iterator)
                except StopIteration:
                    return
                try:
                    await self.scan_url(url)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.stats.urls_failed += 1
                    self.state.mark_url_status(url, "failed", str(exc))
                    self.state.save(force=True)
                    self.console.warn(f"URL scan failed ({truncate(url, 120)}): {exc}")

        await asyncio.gather(*(worker() for _ in range(min(max(1, self.args.threads), len(urls)))))

    async def _run_advanced_prepass(self, url: str) -> None:
        """Run the optional per-URL analyzers that must precede injection.

        These analyzers share one property: they inspect the landing page for
        sinks that are not reachable through parameter reflection (JSONP
        callbacks, CSP/CORS policy, GraphQL, RPC routes).  Keeping them in a
        dedicated method gives ``scan_url`` a readable injection flow.
        """
        if not HAS_ADVANCED:
            return
        if getattr(self.args, "jsonp", False):
            await self._test_jsonp(url)
        # CSP analysis also runs the Trusted Types audit.
        if getattr(self.args, "csp_analyze", False):
            await self._analyze_csp(url)
        if getattr(self.args, "cors_analyze", False):
            await self._analyze_cors(url)

        if getattr(self.args, "graphql", False):
            cached = await self.fetch_page(url, cache=True)
            if not cached.error and cached.text:
                self._analyze_graphql(
                    url, cached.text, cached.header("content-type", "")
                )

        if getattr(self.args, "graphql_xss", False) and self.graphql_xss:
            cached_page = await self.fetch_page(url, cache=True)
            if (
                not cached_page.error
                and cached_page.text
                and self.graphql_xss.detect_graphql_endpoint(cached_page.text)
            ):
                marker = unique_token("graphql", 10)
                vectors = self.graphql_xss.generate_xss_vectors([], marker)
                self.console.info(
                    f"GraphQL XSS: {len(vectors)} vectors detected for {url}"
                )

        if getattr(self.args, "csp_bypass", False) and self.csp_bypass:
            await self._report_csp_bypasses(url)

        if getattr(self.args, "proto_pollution", False):
            await self.test_proto_pollution(url)

        if getattr(self.args, "spa_crawl", False):
            await self._crawl_spa_routes(url)

    async def _run_extended_surface_analysis(self, url: str) -> None:
        """Run the extended static surface detectors on the landing page.

        These analyzers inspect already-fetched HTML/JS for attack surfaces
        that parameter reflection never reaches: template engines, HTTP
        parameter pollution, cookie/storage sinks, WASM, web components and
        clipboard APIs.  Every match is recorded as a low-confidence lead —
        a static pattern hit is not execution proof.
        """
        detectors = getattr(self, "extended_detectors", None)
        if not detectors or self._stop.is_set():
            return
        if not getattr(self.args, "extended_analysis", True):
            return
        page = await self._fetch_extended_page(url)
        if page is None:
            return
        html = page.text
        js = self._extended_inline_js(url, html)
        marker = unique_token("ext", 8)
        budget = [0]
        cap = 25
        self._emit_extended_detector_findings(
            url, detectors, html, js, marker, budget, cap
        )
        self._emit_hpp_findings(url, detectors, marker, budget, cap)
        if budget[0]:
            self.console.info(
                f"Extended surface analysis: {budget[0]} lead(s) on {url}",
                important=False,
            )

    async def _fetch_extended_page(self, url: str) -> Any:
        """Fetch and validate the HTML page the extended detectors inspect."""
        try:
            page = await self.fetch_page(url, cache=True)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._detector_failed("extended_analysis", exc, stage="page fetch", url=url)
            return None
        if page.error or not page.text:
            return None
        content_type = str(page.header("content-type", "") or "")
        if content_type and "html" not in content_type.lower():
            return None
        return page

    def _extended_inline_js(self, url: str, html: str) -> str:
        js_parts: List[str] = []
        try:
            if extract_inline_scripts is not None:
                js_parts.extend(extract_inline_scripts(html) or [])
        except Exception as exc:
            self._detector_failed(
                "extended_analysis", exc, stage="inline script extraction", url=url
            )
        if not js_parts:
            try:
                for script in extract_scripts(url, html):
                    if script.inline and script.content:
                        js_parts.append(script.content)
            except Exception as exc:
                self._detector_failed(
                    "extended_analysis", exc, stage="script extraction", url=url
                )
        return "\n".join(js_parts)

    @staticmethod
    def _extended_severity(vuln: Any) -> str:
        return str(getattr(vuln, "severity", "") or "")

    @staticmethod
    def _extended_context(vuln: Any) -> str:
        return str(
            getattr(vuln, "context", "")
            or getattr(vuln, "injection_point", "")
            or ""
        )

    def _emit_extended_detector_findings(
        self,
        url: str,
        detectors: Dict[str, Any],
        html: str,
        js: str,
        marker: str,
        budget: List[int],
        cap: int,
    ) -> None:
        runners = (
            ("template_injection", "Template injection", lambda: detectors["template_injection"].scan_for_template_injection(html, js, marker=marker)),
            ("cookie_xss", "Cookie-based XSS", lambda: detectors["cookie_xss"].scan_for_cookie_xss(js, html, marker=marker)),
            ("wasm_xss", "WASM XSS", lambda: detectors["wasm_xss"].scan_for_wasm_xss(html, js, marker=marker)),
            ("web_components", "Web component XSS", lambda: detectors["web_components"].scan_for_web_component_xss(html, js, marker=marker)),
            ("clipboard_xss", "Clipboard XSS", lambda: detectors["clipboard_xss"].scan_for_clipboard_xss(html, js, marker=marker)),
        )
        for name, label, runner in runners:
            if budget[0] >= cap:
                break
            if detectors.get(name) is None:
                continue
            try:
                vulns = runner() or []
            except Exception as exc:
                self._detector_failed(name, exc, url=url)
                continue
            self._emit_extended_vulns(url, label, vulns, budget, cap)

    def _emit_extended_vulns(
        self,
        url: str,
        label: str,
        vulns: Sequence[Any],
        budget: List[int],
        cap: int,
    ) -> None:
        for vuln in vulns:
            if budget[0] >= cap:
                break
            sink = str(
                getattr(getattr(vuln, "sink", ""), "value", getattr(vuln, "sink", ""))
                or ""
            )
            if not sink:
                sink = str(
                    getattr(
                        getattr(vuln, "component_type", ""),
                        "value",
                        getattr(vuln, "component_type", ""),
                    )
                    or ""
                )
            parameter = str(
                getattr(vuln, "parameter", "")
                or getattr(vuln, "injection_point", "")
                or getattr(vuln, "element_name", "")
                or "n/a"
            )
            payload = str(getattr(vuln, "payload", "") or "")
            extra = getattr(vuln, "category", "") or getattr(vuln, "pattern", "") or ""
            reflected = bool(getattr(vuln, "reflected", False))
            detail = (
                f"severity={self._extended_severity(vuln)}; "
                f"context={self._extended_context(vuln)}"
                + (f"; category={extra}" if extra else "")
                + ("; reflection confirmed in response" if reflected else "")
            )
            self._emit_extended_finding(
                url,
                budget,
                cap,
                label,
                parameter,
                f"{label} surface detected ({sink or 'pattern'})",
                detail,
                sink=sink,
                payload=payload,
            )

    def _emit_extended_finding(
        self,
        url: str,
        budget: List[int],
        cap: int,
        kind: str,
        parameter: str,
        evidence: str,
        detail: str,
        *,
        sink: str = "",
        payload: str = "",
        vuln_url: str = "",
    ) -> bool:
        """Record one extended-surface lead, respecting the per-URL budget."""
        if budget[0] >= cap:
            return False
        key_src = f"{url}|{kind}|{parameter}|{evidence}"
        digest = hashlib.sha1(key_src.encode("utf-8", "replace")).hexdigest()[:10]
        added = self.add_finding(
            Finding(
                kind=kind,
                url=vuln_url or url,
                parameter=parameter or "n/a",
                method="GET",
                payload=(payload or "")[:300],
                evidence=(evidence or "")[:500],
                confidence="low",
                confidence_rationale=(
                    "Static pattern match from extended surface analysis; "
                    "runtime execution was not verified."
                ),
                context="extended",
                detail=(detail or "")[:500],
                subkey=f"ext:{kind}:{digest}",
                tags=["extended", kind.lower().replace(" ", "_")],
                source="extended",
                sink=sink,
            )
        )
        # Only unique findings consume the per-URL budget — payload-variant
        # duplicates rejected by add_finding must not starve other surfaces.
        if added:
            budget[0] += 1
        return added

    def _emit_hpp_findings(
        self,
        url: str,
        detectors: Dict[str, Any],
        marker: str,
        budget: List[int],
        cap: int,
    ) -> None:
        """Emit confirmed duplicate-parameter leads (URL shape, not page body)."""
        hpp = detectors.get("hpp")
        if hpp is None or budget[0] >= cap:
            return
        try:
            hpp_vulns = hpp.scan_for_hpp_vulnerabilities(url, marker=marker) or []
        except Exception as exc:
            self._detector_failed("hpp", exc, url=url)
            return
        seen_hpp: Set[Tuple[str, str]] = set()
        for vuln in hpp_vulns:
            if budget[0] >= cap:
                break
            # Only report HPP when duplicate parameters were actually observed
            # in the URL.  "injection"-type vulns are generated for any
            # well-known parameter name without server evidence — pure
            # speculation, so they stay out of findings.
            if str(getattr(vuln, "pollution_type", "") or "") != "duplicate":
                continue
            # HPP emits one vuln per payload/variant pair; collapse to a single
            # lead per (parameter, pollution type) — the variants are replay
            # material, not separate findings.
            hpp_key = (
                str(getattr(vuln, "parameter", "") or ""),
                str(getattr(vuln, "pollution_type", "") or ""),
            )
            if hpp_key in seen_hpp:
                continue
            seen_hpp.add(hpp_key)
            variant = str(getattr(vuln, "url", "") or "")
            self._emit_extended_finding(
                url,
                budget,
                cap,
                "HTTP parameter pollution",
                str(getattr(vuln, "parameter", "") or "n/a"),
                f"Duplicate/polluted parameter '{getattr(vuln, 'parameter', '')}' "
                f"({getattr(vuln, 'pollution_type', 'duplicate')})",
                f"severity={self._extended_severity(vuln)}; "
                f"waf_bypass={bool(getattr(vuln, 'waf_bypass', False))}; "
                f"variant={variant[:200]}",
                payload=str(getattr(vuln, "payload", "") or ""),
            )

    async def _report_csp_bypasses(self, url: str) -> None:
        bypass = self.csp_bypass
        if bypass is None:
            return
        csp_header = ""
        try:
            csp_response = await self.http.get(url, cache=True)
            if not csp_response.error:
                csp_header = csp_response.header("content-security-policy", "")
        except asyncio.CancelledError:
            raise
        except Exception:
            return
        if not csp_header:
            return
        csp_dict = bypass.parse_csp(csp_header)
        weaknesses = bypass.analyze_weaknesses(csp_dict)
        if not weaknesses:
            return
        self.console.info(
            f"CSP: {len(weaknesses)} weakness(es) detected for {url}"
        )
        bypasses = bypass.get_applicable_bypasses(
            csp_dict, unique_token("csp", 8)
        )
        if bypasses:
            self.console.info(
                f"CSP: {len(bypasses)} bypass technique(s) applicable"
            )

    async def _crawl_spa_routes(self, url: str) -> None:
        from xoxss.crawler.spa import SPACrawler

        try:
            spa_crawler = SPACrawler()
            page_content = ""
            try:
                cached_page = await self.fetch_page(url, cache=True)
                if not cached_page.error and cached_page.text:
                    page_content = cached_page.text
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            routes = spa_crawler.discover_routes(page_content)
            if not routes:
                return
            self.console.info(f"SPA: {len(routes)} route(s) discovered for {url}")
            for route in routes:
                if route.router_type == "none":
                    continue
                test_url = (
                    f"{url}#{route.path}"
                    if route.router_type.value == "hash_router"
                    else f"{url}/{route.path}"
                )
                if not self.state.is_scanned(test_url):
                    await self.scan_url(test_url)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._detector_failed("spa_crawl", exc, url=url)

    async def scan_url(self, url: str) -> None:
        if self._stop.is_set():
            return
        if self.state.is_scanned(url) and not self.args.no_resume:
            self.console.debug(f"Skipping (already scanned): {url}")
            self.stats.urls_done += 1
            return

        self.console.info(f"Scanning {url}")
        completed = False
        interrupted = False
        error_message = ""
        self.state.mark_url_status(url, "running")
        try:
            await self._scan_url_body(url)
            completed = True
        except asyncio.CancelledError:
            interrupted = True
            self.state.mark_url_status(url, "interrupted", "scan cancelled")
            raise
        except Exception as exc:
            error_message = str(exc)
            self.console.warn(f"Error scanning {truncate(url, 120)}: {exc}")
        finally:
            self._finalize_url_status(url, completed, interrupted, error_message)

    async def _scan_url_body(self, url: str) -> None:
        """Run every per-URL stage in the order the pipeline expects."""
        # A 401/403 landing page still hides a scannable surface.  Attempt the
        # access-control bypass before the analyzers read the page so every
        # later fetch replays the successful request shape.
        if self.access_bypass is not None:
            await self.fetch_page(url, cache=True)

        await self._run_advanced_prepass(url)

        # CRLF/header injection is independent of body reflection: it only
        # needs the URL's own query parameters, so it runs before payload
        # discovery and cannot be reached by the reflection pipeline.
        if getattr(self.args, "header_injection", True):
            await self.test_response_splitting(url)

        points = await self.discover_points(url)
        points = self._order_points(points)
        self.console.debug(f"{len(points)} injection point(s) on {url}")
        for point in points:
            if self._stop.is_set() or self.budget.deadline_exceeded():
                return
            await self.test_point(point)
        if self.args.scan_headers:
            await self.test_headers(url)
        if self.args.dom:
            await self.test_dom(url)
        if getattr(self.args, "fragment_xss", False):
            await self.test_fragment(url)
        await self._run_optional_page_analyzers(url)

        # Extended static surface analysis: template injection, HPP,
        # cookie/storage sinks, WASM, web components, clipboard APIs.  Runs on
        # the cached page — no extra requests.
        await self._run_extended_surface_analysis(url)

    async def _cached_page_text(self, url: str) -> str:
        """Return the cached page body, or ``""`` if it could not be read."""
        try:
            cached_page = await self.fetch_page(url, cache=True)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._detector_failed("page_fetch", exc, url=url)
            return ""
        if cached_page.error or not cached_page.text:
            return ""
        return cached_page.text

    async def _run_optional_page_analyzers(self, url: str) -> None:
        # Advanced: Enhanced sink tracking
        if (
            HAS_ADVANCED
            and getattr(self.args, "enhanced_sinks", False)
            and self.enhanced_sinks
        ):
            try:
                page_text = await self._cached_page_text(url)
                enhanced_matches = self.enhanced_sinks.analyze(page_text, "")
                if enhanced_matches:
                    self.console.info(
                        f"Enhanced sinks: {len(enhanced_matches)} additional sink(s) detected"
                    )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("enhanced_sinks", exc, url=url)

        # Advanced: Storage XSS
        if (
            HAS_ADVANCED
            and getattr(self.args, "storage_xss", False)
            and self.storage_xss
        ):
            try:
                page_text = await self._cached_page_text(url)
                storage_vectors = self.storage_xss.analyze(page_text)
                if storage_vectors:
                    self.console.info(
                        f"Storage XSS: {len(storage_vectors)} vector(s) detected for {url}"
                    )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("storage_xss", exc, url=url)

    def _finalize_url_status(
        self,
        url: str,
        completed: bool,
        interrupted: bool,
        error_message: str,
    ) -> None:
        """Persist the terminal status for a URL, honoring stop/cancel."""
        if interrupted:
            self.state.save(force=True)
        elif self._stop.is_set() and not completed:
            self.state.mark_url_status(
                url, "interrupted", "scan stopped before completion"
            )
            self.state.save(force=True)
        elif not self._stop.is_set():
            if completed:
                self.state.mark_scanned(url)
            else:
                self.stats.urls_failed += 1
                self.state.mark_url_status(
                    url, "failed", error_message or "scan did not complete"
                )
            self.state.save(force=True)
            self.stats.urls_done += 1

    def _candidate_param_wordlist(self) -> List[str]:
        """Load the operator's parameter-name wordlist (one name per line)."""
        if self._param_wordlist_cache is not None:
            return self._param_wordlist_cache
        names: List[str] = []
        path = getattr(self.args, "param_wordlist", None)
        if path:
            try:
                text = Path(str(path)).expanduser().read_text(
                    encoding="utf-8-sig", errors="replace"
                )
            except Exception as exc:
                self.console.warn(f"Cannot read parameter wordlist {path}: {exc}")
                text = ""
            seen = set()
            for line in text.splitlines():
                name = line.strip().split("#", 1)[0].strip()
                if not name or len(name) > 80:
                    continue
                if "=" in name:
                    name = name.split("=", 1)[0].strip()
                if not name or name in seen:
                    continue
                seen.add(name)
                names.append(name)
            if names:
                self.console.info(
                    f"Loaded {len(names)} parameter name(s) from {path}",
                    important=False,
                )
        self._param_wordlist_cache = names
        return names

    async def discover_points(self, url: str) -> List[InjectionPoint]:
        points: List[InjectionPoint] = []
        seen: Set[str] = set()
        discovered_names: Set[str] = set()

        def add(point: InjectionPoint) -> None:
            key = point.key()
            if key not in seen:
                seen.add(key)
                points.append(point)

        # ----------------------------------------------------------------------
        # Parameter Discovery Phase 1: High-priority discovered parameters
        # ----------------------------------------------------------------------
        # 1. URL Query String
        for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            discovered_names.add(name)
            add(
                InjectionPoint(
                    url=url,
                    method="GET",
                    param=name,
                    value=value,
                    source="query",
                    param_source="discovered",
                    page_url=url,
                )
            )

        # 2. Browser-observed points
        for point in self._browser_points.get(url, []):
            discovered_names.add(point.param)
            point.param_source = "discovered"
            add(point)

        # 3. OpenAPI request bodies (JSON/form)
        for point in self._api_points(url):
            discovered_names.add(point.param)
            point.param_source = "discovered"
            add(point)

        # 4. JavaScript mined parameters
        for name in self._mined_params.get(url, [])[:25]:
            discovered_names.add(name)
            add(
                InjectionPoint(
                    url=url,
                    method="GET",
                    param=name,
                    value="",
                    source="query",
                    param_source="discovered",
                    page_url=url,
                )
            )

        # 5. Explicit parameter wordlists
        wordlist = self._candidate_param_wordlist()
        if wordlist:
            limit = max(1, int(getattr(self.args, "param_wordlist_limit", 50) or 50))
            for name in wordlist[:limit]:
                discovered_names.add(name)
                add(
                    InjectionPoint(
                        url=url,
                        method="GET",
                        param=name,
                        value="",
                        source="query",
                        param_source="discovered",
                        page_url=url,
                    )
                )

        # 6. Path-segment injection
        if getattr(self.args, "path_xss", False) and not looks_like_dangerous(url):
            for templated, path_index in build_path_vectors(url)[:8]:
                add(
                    InjectionPoint(
                        url=templated,
                        method="GET",
                        param="PATH",
                        value="",
                        source="path",
                        param_source="discovered",
                        path_index=path_index,
                        page_url=url,
                    )
                )

        response = await self.fetch_page(url, cache=True)
        resp_text = response.text if (response and not response.error and response.text) else ""

        # 7. HTML Forms and Links discovery
        if HAS_BS4 and resp_text:
            content_type = response.header("content-type", "").lower()
            if not content_type or "html" in content_type:
                soup = _soup(resp_text)
                for index, form in enumerate(soup.find_all("form")):
                    action, method, fields = parse_form(form, url)
                    if not self.scope.in_scope(action):
                        continue
                    for name, spec in list(fields.items())[:40]:
                        discovered_names.add(name)
                        add(
                            InjectionPoint(
                                url=action,
                                method=method.upper(),
                                param=name,
                                value=spec.value,
                                source="form",
                                param_source="discovered",
                                form_index=index,
                                fields=fields,
                                page_url=url,
                            )
                        )

                # Links carrying query strings
                if not self.args.crawl:
                    count = 0
                    for tag in soup.find_all("a", href=True):
                        href = tag.get("href")
                        if not isinstance(href, str):
                            continue
                        link = urljoin(url, href)
                        if "?" not in link or not self.scope.in_scope(link):
                            continue
                        if not looks_like_page(link):
                            continue
                        for name, value in parse_qsl(urlsplit(link).query, keep_blank_values=True):
                            discovered_names.add(name)
                            add(
                                InjectionPoint(
                                    url=link,
                                    method="GET",
                                    param=name,
                                    value=value,
                                    source="query",
                                    param_source="discovered",
                                    page_url=link,
                                )
                            )
                        count += 1
                        if count >= 25:
                            break

        # ----------------------------------------------------------------------
        # Parameter Discovery Phase 2: Gated fallback fuzzing
        # ----------------------------------------------------------------------
        # Gate: Do NOT fuzz invented parameter names blindly.
        # Only fuzz this list against an endpoint that shows evidence of accepting
        # query params (URL already has a query string, or the page/JS references
        # "?", location.search, or URLSearchParams).
        # Parameters discovered from HTML/forms/links/JS take precedence; the fuzz
        # list is used only as a fallback.
        if (
            getattr(self.args, "fuzz_params", False)
            and not looks_like_dangerous(url)
            and endpoint_accepts_query_params(url, resp_text)
        ):
            limit = max(1, int(getattr(self.args, "fuzz_param_limit", 10)))
            fallback_candidates = [
                name for name in FUZZ_PARAM_NAMES if name not in discovered_names
            ]
            for name in fallback_candidates[:limit]:
                add(
                    InjectionPoint(
                        url=url,
                        method="GET",
                        param=name,
                        value="",
                        source="query",
                        param_source="fuzzed",
                        page_url=url,
                    )
                )

        return points

    def _api_points(self, url: str) -> List[InjectionPoint]:
        """Build body injection points from discovered OpenAPI operations."""
        points: List[InjectionPoint] = []
        if not self.api_operations:
            return points
        target_path = urlsplit(url).path.rstrip("/") or "/"
        for operation in self.api_operations:
            operation_path = urlsplit(operation.url).path.rstrip("/") or "/"
            if operation_path != target_path:
                continue
            content_type = str(getattr(operation, "content_type", "") or "").lower()
            for parameter in getattr(operation, "parameters", []):
                if parameter.location not in ("body", "formData"):
                    continue
                sample = dict(getattr(operation, "sample_body", {}) or {})
                value = str(sample.get(parameter.name, parameter.example))
                method = str(getattr(operation, "method", "POST") or "POST").upper()
                if "json" in content_type:
                    points.append(
                        InjectionPoint(
                            url=operation.url,
                            method=method,
                            param=parameter.name,
                            value=value,
                            source="json",
                            json_body=sample or {parameter.name: value},
                            content_type=operation.content_type or "application/json",
                            page_url=url,
                        )
                    )
                else:
                    fields = {
                        name: FormField(name=name, value=str(item))
                        for name, item in sample.items()
                    } or {
                        parameter.name: FormField(name=parameter.name, value=value)
                    }
                    points.append(
                        InjectionPoint(
                            url=operation.url,
                            method=method,
                            param=parameter.name,
                            value=value,
                            source="form",
                            fields=fields,
                            content_type=operation.content_type,
                            page_url=url,
                        )
                    )
        return points

    # -- injection --------------------------------------------------------------------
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

    @staticmethod
    def evidence_from_response(
        response: Optional[HttpResponse], token: str, parameter: str = ""
    ) -> Dict[str, Any]:
        """Evidence fields shared by every HTTP-backed finding."""
        if response is None:
            return {}
        request: Dict[str, Any] = {}
        request_builder = getattr(response, "request_dict", None)
        if callable(request_builder):
            built = request_builder(parameter)
            request = built if isinstance(built, dict) else {}
        else:
            # Test doubles and third-party response objects may not implement
            # request_dict(); keep the evidence useful without inventing headers.
            url = str(
                getattr(response, "request_url", "")
                or getattr(response, "url", "")
                or ""
            )
            if url:
                request = request_to_dict(
                    str(getattr(response, "request_method", "GET") or "GET"),
                    url,
                    headers=dict(getattr(response, "request_headers", {}) or {}),
                    body=str(getattr(response, "request_body", "") or ""),
                    injected_parameter=parameter,
                )
        return {
            "request": request,
            "response_status": int(getattr(response, "status", 0) or 0),
            "response_excerpt": response_excerpt(
                str(getattr(response, "text", "") or ""), token
            ),
        }

    def _browser_state(self) -> Tuple[bool, bool]:
        """Return ``(requested, available)`` for confidence rationales."""
        requested = not bool(getattr(self.args, "no_browser", False)) and (
            getattr(self.args, "confirm", "auto") != "http"
        )
        available = bool(self.pool is not None and self.pool.engines)
        return requested, available

    def build_post_data(self, point: InjectionPoint, payload: str) -> Dict[str, str]:
        values = {name: spec.value for name, spec in point.fields.items()}
        values[point.param] = payload
        return values

    async def send_point(self, point: InjectionPoint, payload: str, *, test_id: str = "", point_key: str = "") -> Optional[HttpResponse]:
        method = point.method.upper()
        bypass = self._bypass_result_for(point.url)
        replay_headers: Dict[str, str] = (
            bypass.replay_headers() if bypass is not None else {}
        )
        point_key = point_key or (point.key() if callable(getattr(point, "key", None)) else "")
        test_id = test_id or self._test_id(getattr(point, "url", ""), getattr(point, "param", ""), "probe", point_key)
        if point.source == "json":
            body = copy.deepcopy(point.json_body or {})
            json_path = point.extra.get("json_path")
            if isinstance(json_path, list) and json_path:
                target: Any = body
                for segment in json_path[:-1]:
                    target = target[int(segment)] if isinstance(target, list) else target[segment]
                final = json_path[-1]
                if isinstance(target, list):
                    target[int(final)] = payload
                else:
                    target[final] = payload
            else:
                body[point.param] = payload
            url = bypass.applied_url(point.url) if bypass is not None else point.url
            headers = dict(replay_headers)
            headers.setdefault("Content-Type", point.content_type or "application/json")
            return await self.http.request(
                method,
                url,
                json_body=body,
                headers=headers,
                test_id=test_id,
                point_key=point_key,
            )
        if method == "GET":
            url = self.build_get_url(point, payload)
            if bypass is not None:
                url = bypass.applied_url(url)
            if (
                bypass is not None
                and bypass.category == "method"
                and bypass.can_replay_method()
            ):
                return await self.http.request(
                    bypass.method.upper(),
                    url,
                    headers=replay_headers or None,
                    test_id=test_id,
                    point_key=point_key,
                )
            return await self.http.get(url, headers=replay_headers or None, test_id=test_id, point_key=point_key)
        url = bypass.applied_url(point.url) if bypass is not None else point.url
        return await self.http.request(
            method,
            url,
            data=self.build_post_data(point, payload),
            headers=replay_headers or None,
            test_id=test_id,
            point_key=point_key,
        )

    async def inject_blind(self, point: InjectionPoint) -> None:
        """Send out-of-band payloads to a point, independent of reflection."""
        if (
            (not self.blind_url and self.oob is None)
            or not HAS_ADVANCED
            or build_blind_payloads is None
        ):
            return
        key = point.key()
        if key in self._blind_points:
            return
        self._blind_points.add(key)

        marker = unique_token("b", 10)
        callback = self.blind_url or ""
        registration = None
        if self.oob is not None:
            override = ""
            if self.blind_url:
                separator = "&" if "?" in self.blind_url else "?"
                override = f"{self.blind_url}{separator}m={marker}"
            try:
                registration = self.oob.allocate(
                    marker,
                    point.url,
                    point.param,
                    point.method,
                    callback=override or None,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("oob", exc, stage="allocation")
            if registration is not None:
                callback = self.blind_url or registration.callback
                self.stats.oob_registered = len(self.oob.registrations)
                self.state.extra["oob_registered"] = self.stats.oob_registered
        if not callback:
            return

        payloads = build_blind_payloads(callback, marker, "html")
        sent: List[str] = []
        # Script and attribute-breakout variants cover stored HTML and echo
        # contexts with two requests per injection point.
        for item in payloads[:2]:
            payload = self.transform_payload(item.template)
            result = await self.send_point(point, payload)
            self.stats.payloads += 1
            if result is not None and not result.error:
                sent.append(payload)

        if not sent:
            return

        if registration is not None:
            registration.payload = sent[0]

        self.blind_markers.append(
            {
                "marker": marker,
                "url": point.url,
                "parameter": point.param,
                "method": point.method.upper(),
                "callback": callback,
            }
        )
        # Policy: a blind probe is a *probe*, not a finding.  It only becomes a
        # report entry (Blind XSS - callback confirmed) when the out-of-band
        # endpoint actually answers with this marker - a payload being merely
        # "sent" proves nothing about execution or storage.
        self.console.debug(
            f"Blind XSS probe deployed: marker {marker} -> {callback} "
            "(finding is raised only if a callback is observed)"
        )

    # -- planner-controlled scheduling ------------------------------------------------
    def _candidate_id_for_point(self, point: Any) -> str:
        try:
            key = point.key() if callable(getattr(point, "key", None)) else ""
        except Exception:
            key = ""
        if not key:
            key = "|".join(
                [
                    str(getattr(point, "method", "GET")),
                    str(getattr(point, "url", "")),
                    str(getattr(point, "param", "")),
                    str(getattr(point, "source", "")),
                ]
            )
        return self._fingerprint_identity(str(key))

    def _submit_point_candidate(
        self,
        point: Any,
        *,
        context: str = "",
        score: int = 0,
        priority: str = "low",
    ) -> str:
        cid = self._candidate_id_for_point(point)
        self.scheduler.submit(
            candidate_id=cid,
            endpoint=str(getattr(point, "url", "")),
            method=str(getattr(point, "method", "GET")),
            parameter=str(getattr(point, "param", "")),
            source=str(getattr(point, "source", "")),
            context=context,
            score=score,
            priority=priority,
        )
        return cid

    def _admit_point(self, point: Any) -> tuple[bool, str]:
        """Ask the scheduler whether this candidate may start investigation."""
        cid = self._candidate_id_for_point(point)
        if not self.scheduler.has(cid):
            self._submit_point_candidate(point)
        return self.scheduler.admit(cid)

    def _defer_point(
        self,
        point: Any,
        reason: str,
        *,
        context: str = "",
        stage: str = "",
    ) -> None:
        """Persist a deferred candidate so it is recoverable on resume."""
        cid = self._candidate_id_for_point(point)
        if not self.scheduler.has(cid):
            self._submit_point_candidate(point, context=context)
        self.scheduler.defer(cid, reason, stage=stage)
        self.state.extra["scheduler"] = self.scheduler.export_state()
        self.console.event(
            "candidate.deferred",
            candidate_id=cid,
            endpoint=str(getattr(point, "url", "")),
            parameter=str(getattr(point, "param", "")),
            reason=reason,
            stage=stage or "investigation",
        )

    def _mark_point_investigated(self, point: Any, reason: str = "") -> None:
        cid = self._candidate_id_for_point(point)
        self.scheduler.mark_investigated(cid, reason)

    def _known_score_for(self, endpoint: str, parameter: str) -> Tuple[int, str]:
        """Most recent prioritizer score for a point, if one is already known.

        Scores are produced while probing, so a first pass orders by source
        rank alone; a resumed scan (or a re-visit) orders by the recorded
        score and discovery priority instead.
        """
        for entry in reversed(list(self.candidate_scores)[-500:]):
            if not isinstance(entry, dict):
                continue
            if entry.get("endpoint") == endpoint and entry.get("parameter") == parameter:
                try:
                    return int(entry.get("score") or 0), str(entry.get("discovery_priority") or "")
                except Exception:
                    return 0, ""
        return 0, ""

    def _order_points(self, points: Sequence[InjectionPoint]) -> List[InjectionPoint]:
        """Order injection points using the scheduler's explainable priority."""
        if not points:
            return []
        scheduled: List[Tuple[Any, InjectionPoint]] = []
        for point in points:
            endpoint = str(getattr(point, "url", ""))
            parameter = str(getattr(point, "param", ""))
            score, priority = self._known_score_for(endpoint, parameter)
            cid = self._submit_point_candidate(point, score=score, priority=priority)
            candidate = self.scheduler.get(cid)
            rank = candidate.sort_key() if candidate is not None else (0, 0, 0, 0, "")
            scheduled.append((rank, point))
        scheduled.sort(key=lambda item: item[0], reverse=True)
        return [point for _rank, point in scheduled]

    async def _probe_reflection(
        self,
        point: InjectionPoint,
        token: str,
        location: str,
    ) -> Optional[Tuple[ReflectionInfo, str, HttpResponse]]:
        """Send the initial probe and classify the reflection.

        Returns ``(info, payload, response)``, or ``None`` when no analyzable
        response was received.  With ``--per-char-probe`` the context detected
        by the character probe refines the reflection context.
        """
        self._last_decision = None
        if HAS_ADVANCED and getattr(self.args, "per_char_probe", False):
            from xoxss.analysis.per_char import PerCharProbe, ProbeContext

            probe_engine = PerCharProbe()
            probe = probe_engine.generate_probe_string(token)
            response = await self.send_point(point, probe)
            if response is None or response.error or not response.text:
                reason = (
                    response.error
                    if response is not None and response.error
                    else "empty response body"
                )
                self.console.debug(
                    f"Rejected candidate (no analyzable response: {reason}): {location}"
                )
                return None

            probe_analysis = probe_engine.analyze_probe(response.text, token)
            info = analyze_reflection(
                response.text, token, probe, response.header("content-type", "")
            )
            if probe_analysis.detected_context != ProbeContext.UNKNOWN:
                info.context = probe_analysis.detected_context.value
        else:
            probe = self.payloads.probe(token)
            response = await self.send_point(point, probe)
            if response is None or response.error or not response.text:
                reason = (
                    response.error
                    if response is not None and response.error
                    else "empty response body"
                )
                self.console.debug(
                    f"Rejected candidate (no analyzable response: {reason}): {location}"
                )
                return None

            info = analyze_reflection(
                response.text, token, probe, response.header("content-type", "")
            )
        try:
            baseline_snap, baseline_id, baseline_source, baseline_valid = await self._get_baseline_snapshot(point)
            self._record_diff_observation(
                point=point,
                marker=token,
                baseline_response=baseline_snap or response,
                probe_response=response,
                reflected=bool(getattr(info, "reflected", False)),
                encoded=bool(getattr(info, "encoded_specials", None)),
                transformed=False,
                context_hint=str(getattr(info, "context", "") or ""),
                probe_type="canary",
                baseline_id=baseline_id,
                baseline_source=baseline_source,
                baseline_valid=baseline_valid,
            )
            # Planner-controlled execution: the planner decides whether to
            # continue into the targeted/browser investigation or defer/skip.
            decision = getattr(self, "_last_decision", None)
            if self.planner_enabled and decision is not None:
                action = str(getattr(decision, "action", "") or "")
                if action == "skip_budget":
                    self._defer_point(
                        point, "budget_exhausted", context=getattr(info, "context", ""), stage="canary"
                    )
                    self.console.debug(
                        f"Planner skipped candidate (budget): {truncate(location, 120)}"
                    )
                    return None
                if action == "defer" and not getattr(info, "reflected", False):
                    self._defer_point(
                        point, "low_signal", context=getattr(info, "context", ""), stage="canary"
                    )
                    self.console.debug(
                        f"Planner deferred low-signal candidate: {truncate(location, 120)}"
                    )
                    return None
        except Exception:
            pass
        return info, probe, response

    async def _try_polyglots(
        self,
        point: InjectionPoint,
        token: str,
        info: ReflectionInfo,
        dedup_key: Tuple[str, str, str],
    ) -> bool:
        """Run polyglot candidates when enabled.

        Returns ``True`` only when the point was handled: a finding was added or
        the scan stopped.  When polyglots are generated but none confirms, the
        caller must continue with the standard corpus instead of treating the
        point as tested.
        """
        if not (HAS_ADVANCED and getattr(self.args, "polyglot", False)):
            return False
        if self._ai_only:
            return False
        from xoxss.analysis.polyglot import (
            PolyglotContext,
            PolyglotGenerator as PolyglotPayloadGenerator,
        )

        polyglot_gen = PolyglotPayloadGenerator()
        target_context = next(
            (context for context in PolyglotContext if context.value == info.context),
            PolyglotContext.HTML,
        )
        polyglots = polyglot_gen.generate_polyglots(
            token, [target_context], self.args.max_payloads
        )
        for polyglot in polyglots:
            if self._stop.is_set():
                return True
            payload = self.transform_payload(polyglot.payload)
            result = await self.send_point(point, payload)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            polyglot_info = analyze_reflection(
                result.text, token, payload, result.header("content-type", "")
            )
            if self.pool is not None and self.pool.engines and self.args.confirm != "http":
                finding = await self.confirm_in_browser(
                    point,
                    payload,
                    token,
                    polyglot_info,
                    result.header("content-type", ""),
                    response=result,
                    point_context=info.context,
                )
                if finding:
                    if dedup_key not in self._confirmed_contexts:
                        self._confirmed_contexts.add(dedup_key)
                        self.add_finding(finding)
                    return True
        # No polyglot confirmed: fall through to the standard loop so the
        # injection point is never left untested.
        return False

    async def _probe_dangling(
        self,
        point: InjectionPoint,
        info: ReflectionInfo,
        response: Optional[HttpResponse],
        location: str,
    ) -> bool:
        """Try to capture server-generated markup in an injected tag attribute.

        Dangling markup is the fallback when markup survives but a complete
        executable tag does not (for example, ``<`` and quotes pass through
        while ``>`` is stripped).  The probe attribute points at a fragment on
        the current page, so nothing is sent to a third party during the scan;
        the finding explains how to turn the fragment into an exfiltration URL.
        """
        if not getattr(self.args, "dangling_markup", True):
            return False
        if info.context not in _DANGLING_CONTEXTS or info.static_dead_zone:
            return False
        # Without a surviving ``<`` no new tag can be parsed, so no attribute
        # can dangle.  This also keeps the probe off JSON and URL contexts.
        if "<" not in info.raw_specials:
            return False
        content_type = response.header("content-type", "") if response else ""
        mime = (content_type or "").split(";", 1)[0].strip().lower()
        if mime not in {"", "text/html", "application/xhtml+xml", "image/svg+xml"}:
            return False

        token = unique_token("d", 10)
        for payload, tag, attribute in build_dangling_payloads(info.context, token):
            if self._stop.is_set():
                return False
            result = await self.send_point(point, payload)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            capture = detect_dangling(result.text, payload, token)
            if not capture.detected:
                self.console.debug(
                    f"Dangling markup probe rejected ({capture.reason}): {location}"
                )
                continue

            self.stats.dangling_hits += 1
            poc_url, poc_command = self.poc_for_point(point, payload)
            self.console.warn(
                f"Dangling markup injection: {location} "
                f"({capture.captured_length} chars captured into {tag}[{attribute}])"
            )
            self.add_finding(
                Finding(
                    kind="Dangling Markup Injection",
                    url=point.url,
                    parameter=point.param,
                    method=point.method.upper(),
                    payload=payload,
                    evidence=(
                        f"{capture.tag}[{capture.attribute}] captured "
                        f"{capture.captured_length} character(s) of following markup: "
                        f"{capture.captured_preview}"
                    ),
                    confidence="high",
                    confidence_rationale=(
                        "The injected tag is parsed as a real element and its attribute "
                        "swallowed server-generated markup. A browser loads this element, "
                        "so replacing the same-page fragment with an attacker URL "
                        "exfiltrates the captured content."
                    ),
                    context=info.context,
                    detail="dangling markup (attribute capture)",
                    poc_url=poc_url,
                    poc_command=poc_command,
                    source=point.source,
                    param_source=getattr(point, "param_source", "discovered"),
                    **self.evidence_from_response(result, token, point.param),
                )
            )
            return True
        return False

    async def _auto_evasion_pass(
        self,
        point: InjectionPoint,
        info: ReflectionInfo,
        best: Optional[
            Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]
        ],
        location: str,
    ) -> Tuple[
        Optional[Finding],
        Optional[Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]],
    ]:
        """Mutate the strongest reflected payload and retry it (``--auto`` only).

        The corpus proves the point reflects; the mutation engine then tries
        the encodings, wrappers and breakouts a fixed list cannot enumerate.
        Every variant still has to reflect with surviving delimiters and, when
        a browser is available, execute before it becomes a finding.

        Returns ``(confirmed_finding, improved_candidate)``.  The caller keeps
        the improved candidate for the HTTP-only evidence path.
        """
        try:
            from xoxss.auto.mutations import MutationEngine
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - optional dependency
            self._detector_failed("auto_evasion", exc, stage="init")
            return None, None

        limit = max(
            1, min(int(getattr(self.args, "auto_evasion_limit", 48) or 48), 64)
        )
        if best is not None:
            seed, old_token = best[0], best[1]
        else:
            templates = self.payloads.payloads_for(info.context, 1)
            if not templates:
                return None, None
            old_token = unique_token()
            seed = self.transform_payload(
                self.payloads.render(templates[0], old_token, info.context)
            )

        engine = MutationEngine()
        waf_names = list(getattr(self.waf, "names", []) or [])
        best_mutation: Optional[
            Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]
        ] = None
        executable_seen = 0
        for mutation in engine.mutate(
            seed, context=info.context, limit=limit, waf=waf_names
        ):
            if self._stop.is_set():
                break
            new_token = unique_token()
            payload = (
                mutation.payload.replace(old_token, new_token)
                if old_token
                else mutation.payload
            )
            if old_token and new_token not in payload:
                continue
            result = await self.send_point(point, payload)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            content_type = result.header("content-type", "")
            mutation_info = analyze_reflection(
                result.text, new_token, payload, content_type
            )
            if not mutation_info.reflected or not mutation_info.executable:
                continue
            candidate = (payload, new_token, mutation_info, content_type, result)
            if best_mutation is None:
                best_mutation = candidate
            executable_seen += 1
            if self.pool is not None and self.pool.engines and self.args.confirm != "http":
                finding = await self.confirm_in_browser(
                    point, payload, new_token, mutation_info, content_type,
                    response=result,
                    point_context=info.context,
                )
                if finding:
                    self.console.info(
                        f"auto evasion confirmed ({mutation.name}): {location}",
                        important=False,
                    )
                    return finding, candidate
            if executable_seen >= 2:
                break
        return None, best_mutation

    async def test_point(self, point: InjectionPoint) -> None:
        self.stats.points += 1

        # Out-of-band injection does not need a reflection: the payload may be
        # stored and executed later by an admin/back-office view.
        await self.inject_blind(point)

        try:
            await self._test_point_core(point)
        finally:
            self._mark_point_investigated(point)

    async def _test_point_core(self, point: InjectionPoint) -> None:  # noqa: C901
        location = f"{point.method} {point.param} @ {truncate(point.url, 110)}"

        token = unique_token()
        probed = await self._probe_reflection(point, token, location)
        if probed is None:
            return
        info, probe, response = probed
        if not info.reflected:
            # Gate (a): Reflection check failed on initial probe - drop silently
            self.console.debug(f"Rejected candidate (marker not reflected): {location}")
            self.stats.rejected_candidates += 1
            self.stats.rejections["marker not reflected in response body or live DOM"] = (
                self.stats.rejections.get("marker not reflected in response body or live DOM", 0) + 1
            )
            return

        # Deduplication Gate: Deduplicate by (endpoint, injection point, context)
        # so the same context is reported once.
        canonical_ep = canonical_finding_url(point.url, point.source)
        dedup_key = (canonical_ep, point.param, info.context)
        if dedup_key in self._confirmed_contexts:
            self.console.debug(
                f"Context {info.context} already confirmed on {canonical_ep} ({point.param}); skipping"
            )
            return

        # Context-aware, minimal test plan.  The plan is recorded so the
        # operator can see why each stage ran (or did not).
        response_content_type = response.header("content-type", "") if response else ""
        plan = build_test_plan(
            info.context,
            reflected=bool(info.reflected),
            executable=bool(getattr(info, "executable", False)),
            content_type=response_content_type,
            is_post=point.method.upper() == "POST",
            stored=bool(getattr(self.args, "stored", False)),
        )
        self.test_plans.append(
            {"candidate_id": self._candidate_id_for_point(point), **plan.to_dict()}
        )
        self.state.extra["test_plans"] = self.test_plans[-500:]
        self.console.event(
            "candidate.test_plan",
            candidate_id=self._candidate_id_for_point(point),
            endpoint=point.url,
            parameter=point.param,
            context=plan.context,
            stages=plan.stages,
            reason=plan.reason,
        )

        # The planner/scheduler is authoritative over whether this candidate
        # receives an investigation at all (per-endpoint/parameter caps and
        # budget).  Rejection is a deferral, never a silent drop.
        if self.planner_enabled:
            admitted, why = self._admit_point(point)
            if not admitted:
                self._defer_point(
                    point, why or "scheduler_rejected", context=info.context, stage="payload"
                )
                self.console.debug(
                    f"Planner deferred candidate ({why}): {location}"
                )
                return

        # Strongest executable reflection that no browser confirmed.  Tracked
        # so HTTP-only evidence can still be reported instead of being thrown
        # away when execution verification is unavailable.
        best_unconfirmed: Optional[
            Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]
        ] = None

        # Optional special-character matrix: one extra probe maps which
        # delimiters survive at this point.  The plan decides whether the
        # context makes that mapping useful.
        if getattr(self.args, "char_matrix", False) and plan.allows("char_matrix"):
            matrix_token = unique_token("m", 8)
            matrix_probe = build_matrix_probe(matrix_token)
            matrix_response = await self.send_point(point, matrix_probe)
            if (
                matrix_response is not None
                and not matrix_response.error
                and matrix_response.text
            ):
                self.stats.payloads += 1
                matrix = analyze_character_matrix(matrix_response.text, matrix_token)
                point.extra["char_matrix"] = matrix
                groups = format_matrix_summary(matrix)
                summary = "; ".join(
                    f"{status}={''.join(chars)}"
                    for status, chars in groups.items()
                    if chars
                )
                self.console.debug(f"Character matrix {location}: {summary}")

        if getattr(self.args, "mutation_probes", False):
            await self._probe_mutations(point)

        self.console.debug(f"Reflected ({info.detail}): {location}")

        # Use polyglot payloads if enabled (skipped in AI-only mode and for
        # contexts where a polyglot cannot change the outcome).
        if plan.allows("polyglot") and await self._try_polyglots(point, token, info, dedup_key):
            return

        # Standard payload testing
        templates = (
            []
            if self._ai_only or not plan.allows("targeted_payloads")
            else self.payloads.payloads_for(info.context, self.args.max_payloads)
        )
        if getattr(self.args, "adaptive_payloads", False):
            probe_templates = list(templates)
            base_key = self._mutation_key(point.url)
            observations = self._mutation_observations.get(base_key, [])
            if observations:
                probe_templates.extend(
                    apply_observed_normalization(template, observations)
                    for template in templates
                )
            variants = assemble_variants(
                probe_templates,
                info.raw_specials,
                limit=max(1, self.args.max_payloads * 2),
            )
            templates = list(dict.fromkeys([*templates, *variants]))

        # mXSS delivery: pages flagged by --mxss analysis get their mutation
        # payloads appended, but only for HTML-body reflections — the payloads
        # are full elements that must survive parsing to mutate.  ``{t}`` is
        # the marker placeholder render() substitutes per attempt.
        if HAS_ADVANCED and self._mxss_analysis and info.context == "html":
            mxss_analysis = self._mxss_for_point(point)
            if mxss_analysis is not None:
                try:
                    from xoxss.analysis.mxss import MXSSDetector

                    mxss_templates = MXSSDetector().generate_test_payloads(
                        mxss_analysis, "{t}"
                    )
                    templates = list(dict.fromkeys([*templates, *mxss_templates]))
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._detector_failed("mxss", exc, stage="payload generation")

        # DOM-clobbering chain: when the page already exposes clobberable
        # window properties, reflected HTML can inject an element that
        # overrides them — deliver one payload per property (capped).
        if info.context == "html":
            clobber_templates = self._clobber_templates_for_point(point)
            if clobber_templates:
                templates = list(dict.fromkeys([*templates, *clobber_templates]))
        for template_index, template in enumerate(templates):
            if self._stop.is_set():
                return
            point_key = point.key() if callable(getattr(point, "key", None)) else getattr(point, "url", "")
            payload_token = self._marker("p", point_key, getattr(point, "param", ""), template_index)
            payload = self.transform_payload(
                self.payloads.render(template, payload_token, info.context)
            )
            result = await self.send_point(point, payload)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            payload_info = analyze_reflection(
                result.text, payload_token, payload, result.header("content-type", "")
            )
            normalized_payload = reverse_normalization(
                payload, self._mutation_observations.get(self._mutation_key(point.url), [])
            )
            normalization_confirmed = normalized_payload != payload and normalized_payload in result.text
            if normalization_confirmed:
                payload_info = analyze_reflection(
                    result.text, payload_token, normalized_payload,
                    result.header("content-type", ""),
                )
            if not payload_info.reflected:
                continue
            if payload_info.executable and best_unconfirmed is None:
                best_unconfirmed = (
                    payload,
                    payload_token,
                    payload_info,
                    result.header("content-type", ""),
                    result,
                )

            if (
                point.method.upper() == "POST"
                and self.args.stored
                and plan.allows("stored")
                and point.key() not in self._stored_checked
                and self._stored_attempts.get(point.key(), 0) < 3
            ):
                if await self._test_stored_candidate(
                    point,
                    payload,
                    payload_token,
                    result,
                    payload_info,
                    point_context=info.context,
                ):
                    return

            content_type = result.header("content-type", "")
            if not payload_info.executable and not self.args.report_reflections:
                reason = payload_info.inert_reason or (
                    f"context={payload_info.context} has no surviving breakout delimiter"
                )
                self.console.debug(
                    f"Rejected candidate ({reason}): {location}; "
                    f"raw={''.join(payload_info.raw_specials) or 'none'} "
                    f"encoded={''.join(payload_info.encoded_specials) or 'none'}"
                )
                continue

            if (
                self.pool is not None
                and self.pool.engines
                and self.args.confirm != "http"
                and plan.browser_justified
            ):
                finding = await self.confirm_in_browser(
                    point, payload, payload_token, payload_info,
                    content_type,
                    response=result,
                    point_context=info.context,
                )
                if finding:
                    if dedup_key not in self._confirmed_contexts:
                        self._confirmed_contexts.add(dedup_key)
                        self.add_finding(finding)
                    return
                self.console.debug(
                    f"Browser attempted but did not confirm execution: {location}"
                )
            # Unconfirmed candidate: do not mark confirmed, continue trying remaining templates
            continue

        # -- auto evasion --------------------------------------------------------
        # ``--auto`` keeps going after the fixed corpus: mutate the strongest
        # reflected payload with the deterministic evasion engine and retry.
        if getattr(self.args, "auto", False) and not self._stop.is_set():
            evasion_finding, evasion_best = await self._auto_evasion_pass(
                point, info, best_unconfirmed, location
            )
            if evasion_best is not None:
                best_unconfirmed = evasion_best
            if evasion_finding is not None:
                if dedup_key not in self._confirmed_contexts:
                    self._confirmed_contexts.add(dedup_key)
                    self.add_finding(evasion_finding)
                return

        # -- HTTP-only evidence --------------------------------------------------
        # Report the strongest executable reflection that the browser did not
        # confirm.  `high` evidence (browser requested but unavailable, or HTTP
        # verification explicitly selected) is reported by default; inert
        # reflections and browser-attempted-but-unconfirmed candidates stay
        # opt-in via --report-reflections.  This runs *before* the AI fallback's
        # early returns so an unavailable AI service can never hide it.
        lead_candidate = best_unconfirmed
        if (
            lead_candidate is None
            and getattr(self.args, "report_reflections", False)
            and info.reflected
        ):
            # The probe proves delimiter survival but is not itself an exploit;
            # surface it only as an explicitly requested lead.
            lead_candidate = (
                probe,
                token,
                info,
                response.header("content-type", "") if response else "",
                response,
            )
        # Deterministic evidence is emitted before any optional fallback, so an
        # unavailable AI service can never hide it.
        strong = self._report_reflection_lead(
            point, lead_candidate, point_context=info.context
        )

        # -- dangling markup fallback -------------------------------------------
        # Dangling markup is a *fallback*, never a pre-emptive pass.  It is the
        # only class that can succeed when ``<`` survives but ``>`` (or the
        # event handler/``javascript:`` needed for execution) is filtered -- yet
        # on the far more common page where a complete tag is possible it used
        # to run first and return, suppressing the payload corpus and reporting
        # attribute capture instead of the actual, executable XSS.
        if not strong and not self._stop.is_set() and plan.allows("dangling"):
            if await self._probe_dangling(point, info, response, location):
                self._confirmed_contexts.add(dedup_key)
                return

        # -- AI fallback ---------------------------------------------------------
        # Reached only when the deterministic corpus produced no finding.  AI
        # output is a candidate: it must still reflect with surviving delimiters
        # and, when a browser is available, execute in the instrumented sink.
        if strong or self.ai is None or not self.ai.available():
            return
        ai_payloads = await self.ai.generate_payloads(
            endpoint=point.url,
            param_name=point.param,
            location=point.method.upper(),
            context=info.context,
            char_matrix=point.extra.get("char_matrix") or {},
            snippet=info.snippet,
            reflected_token=token,
            limit=max(1, min(8, int(getattr(self.args, "max_payloads", 20) or 20))),
        )
        if not ai_payloads:
            return
        self.console.info(
            f"AI fallback produced {len(ai_payloads)} candidate(s) for {location}",
            important=False,
        )
        for candidate in ai_payloads:
            if self._stop.is_set():
                return
            ai_token = unique_token("a", 9)
            marked = mark_ai_payload(candidate, ai_token)
            result = await self.send_point(point, marked)
            if result is None or result.error or not result.text:
                continue
            self.stats.payloads += 1
            ai_info = analyze_reflection(
                result.text, ai_token, marked, result.header("content-type", "")
            )
            if not ai_info.reflected or not ai_info.executable:
                self.console.debug(
                    f"Rejected AI candidate "
                    f"({ai_info.inert_reason or ai_info.context}): {location}"
                )
                continue
            content_type = result.header("content-type", "")
            if (
                self.pool is not None
                and self.pool.engines
                and self.args.confirm != "http"
                and plan.browser_justified
            ):
                finding = await self.confirm_in_browser(
                    point, marked, ai_token, ai_info, content_type, response=result,
                    point_context=info.context,
                )
                if finding:
                    if dedup_key not in self._confirmed_contexts:
                        self._confirmed_contexts.add(dedup_key)
                        finding.kind = "Reflected XSS (AI-assisted)"
                        finding.detail = (
                            "AI candidate; "
                            + (finding.detail or "execution confirmed in browser")
                        )
                        self.add_finding(finding)
                    return
                self.console.debug(
                    f"AI candidate did not confirm in browser: {location}"
                )
                continue

        # Nothing executed: the HTTP-only lead was already emitted above.

    def _report_reflection_lead(
        self,
        point: InjectionPoint,
        candidate: Optional[
            Tuple[str, str, ReflectionInfo, str, Optional[HttpResponse]]
        ],
        point_context: str = "",
    ) -> bool:
        """Report an unconfirmed reflection only when its evidence justifies it.

        ``high`` confidence (executable delimiters, browser verification not
        available/requested) is reported by default because it is the strongest
        evidence obtainable without execution.  Everything weaker - inert
        reflections, and candidates a browser actively failed to execute - is a
        lead and requires the explicit ``--report-reflections`` opt-in.

        Returns ``True`` only when a ``high`` finding was recorded: that is the
        caller's signal that no weaker class (dangling markup) can say more.
        ``point_context`` is the *injection point's* reflection context; the
        payload's own context describes the payload, not where it landed.
        """
        if candidate is None:
            return False
        payload, token, info, content_type, response = candidate
        requested, available = self._browser_state()
        confidence, rationale, detail = reflection_confidence(
            info, requested=requested, available=available, content_type=content_type
        )
        opt_in = bool(getattr(self.args, "report_reflections", False))
        if confidence != "high" and not opt_in:
            self.console.debug(
                f"Suppressed unconfirmed reflection ({confidence}) on "
                f"{truncate(point.url, 100)}; pass --report-reflections to include leads"
            )
            return False
        if not info.executable and not opt_in:
            return False
        kind = (
            "Reflected XSS (HTTP evidence)"
            if confidence == "high"
            else "Reflected XSS (unconfirmed reflection)"
        )
        poc_url, poc_command = self.poc_for_point(point, payload)
        self.add_finding(
            Finding(
                kind=kind,
                url=point.url,
                parameter=point.param,
                method=point.method.upper(),
                payload=payload,
                evidence=(
                    "marker reflected with surviving delimiters "
                    f"({info.detail})"
                ),
                confidence=confidence,
                confidence_rationale=rationale,
                context=point_context or info.context,
                detail=detail,
                poc_url=poc_url,
                poc_command=poc_command,
                source=point.source,
                param_source=getattr(point, "param_source", "discovered"),
                **self.evidence_from_response(response, token, point.param),
            )
        )
        # Duplicate suppression does not weaken the evidence: a point already
        # reported at this confidence is still strong for the caller.
        return confidence == "high"

    @staticmethod
    def _mutation_key(url: str) -> str:
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))

    async def _probe_mutations(self, point: InjectionPoint) -> None:
        """Record observed transformations without labeling them XSS by themselves."""
        key = self._mutation_key(point.url)
        if key in self._mutation_probed:
            return
        self._mutation_probed.add(key)
        marker = unique_token("m", 10)
        observations: List[MutationObservation] = []
        for probe in build_probes(
            marker, int(getattr(self.args, "mutation_probe_limit", 12) or 12)
        ):
            if self._stop.is_set():
                break
            try:
                response = await self.send_point(point, probe.sent)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.console.debug(
                    f"Mutation probe {probe.name} failed for {truncate(point.url, 100)}: "
                    f"{str(exc)[:160]}"
                )
                continue
            self.stats.payloads += 1
            if response is None or response.error or not response.text:
                continue
            observation = observe(response.text, probe)
            if observation is not None:
                observations.append(observation)
                self.mutation_findings.append(
                    {
                        "url": point.url,
                        "parameter": point.param,
                        "name": observation.name,
                        "kind": observation.kind,
                        "sent": observation.sent,
                        "transformed": observation.transformed,
                        "evidence": observation.evidence,
                    }
                )
                self.console.warn(
                    f"Input transformation observed ({observation.name}) at "
                    f"{truncate(point.url, 100)}; this is a signal, not an XSS finding"
                )
        if observations:
            self._mutation_observations[key] = observations
            self.state.extra["transform_observations"] = self.mutation_findings[:1000]

    def _record_validation_rejection(self, val: ValidationResult) -> None:
        """Record rejection reasons and non-fatal classifications for stats."""
        if val.classification == FALSE_POSITIVE:
            # A candidate rejected by the execution gate is not a "false
            # positive finding" (nothing was reported); it is a rejected lead.
            self.stats.rejected_candidates += 1
        elif val.classification == NEEDS_MANUAL_TEST:
            self.stats.needs_manual_test += 1
        if val.reason:
            self.stats.rejections[val.reason] = self.stats.rejections.get(val.reason, 0) + 1

    async def validate_execution(
        self,
        point: InjectionPoint,
        payload: str,
        token: str,
        response_text: str = "",
        content_type: str = "",
    ) -> ValidationResult:
        """Execution-based validation gate before confirming any finding.

        A finding is only marked CONFIRMED when BOTH conditions are met:
          (a) REFLECTION: The unique per-payload marker string is present in the HTTP
              response body or in the live DOM. Never rely on confidence scores.
          (b) EXECUTION: A headless browser (Playwright / Chromium) loads the URL with
              the payload and observes execution:
                - Hook window.alert/confirm/prompt before page JS runs,
                - Listen for the Playwright 'dialog' event,
                - Reject if observed dialog text does NOT contain our marker.

        Waits for 'load' plus an extra ~3s to catch deferred/DOM-based sinks.
        Returns one of: CONFIRMED_EXECUTION, REJECTED, or UNVERIFIED (navigation error).
        """
        if self.pool is None or not self.pool.engines:
            return ValidationResult(
                status=UNVERIFIED,
                classification=NEEDS_MANUAL_TEST,
                reason="browser verification unavailable (no active browser workers)",
            )
        try:
            async with self.pool.borrow() as browser:
                self.stats.browser_checks += 1
                target_url = (
                    self.build_get_url(point, payload)
                    if point.method.upper() == "GET"
                    else (point.page_url or point.url)
                )

                # Navigation (waiting for page load)
                nav_err = ""
                try:
                    if point.method.upper() == "GET":
                        nav_err = await browser.navigate(target_url)
                    else:
                        await browser.navigate(point.page_url or point.url)
                        submitted = await browser.submit_form(
                            point.form_index if point.form_index is not None else 0,
                            point.param,
                            payload,
                        )
                        self.console.debug(f"Form submit result: {submitted}")
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    return ValidationResult(
                        status=UNVERIFIED,
                        classification=NEEDS_MANUAL_TEST,
                        reason=f"navigation error: {exc}",
                    )

                if nav_err and ("crash" in nav_err.lower() or "closed" in nav_err.lower() or "net::" in nav_err.lower()):
                    return ValidationResult(
                        status=UNVERIFIED,
                        classification=NEEDS_MANUAL_TEST,
                        reason=f"navigation error: {nav_err}",
                    )

                # Wait for 'load' plus an extra ~3s to catch deferred/DOM-based sinks
                deadline = time.monotonic() + 3.0
                hit: Optional[Dict[str, str]] = None
                browser_data: Dict[str, Any] = {}
                matching_dialog: Optional[str] = None
                foreign_dialogs: List[str] = []

                while True:
                    browser_data = await browser.collect()
                    raw_dialogs = [
                        str(d) for d in (browser_data.get("dialogs", []) + browser_data.get("alerts", []))
                        if d is not None
                    ]
                    for d in raw_dialogs:
                        if token in d:
                            matching_dialog = d
                            break
                        elif d not in foreign_dialogs:
                            foreign_dialogs.append(d)

                    hit = match_token(browser_data, token)
                    if (hit and hit.get("executed") == "yes") or matching_dialog:
                        break
                    if time.monotonic() >= deadline:
                        break
                    await asyncio.sleep(0.25)

                live_dom = str(browser_data.get("html") or "")
                in_response = bool(response_text and token in response_text)
                in_dom = bool(live_dom and token in live_dom)
                reflected = in_response or in_dom

                # Gate (a): REFLECTION check
                if not reflected:
                    return ValidationResult(
                        status=REJECTED,
                        classification=FALSE_POSITIVE,
                        reason="marker string not present in response body or live DOM",
                        in_dom=in_dom,
                        in_response=in_response,
                    )

                # Gate (b): EXECUTION check
                # Reject if foreign dialog observed and none contained our marker
                if foreign_dialogs and not matching_dialog and not (hit and hit.get("executed") == "yes"):
                    return ValidationResult(
                        status=REJECTED,
                        classification=FALSE_POSITIVE,
                        reason="observed dialog text does NOT contain our marker (coincidental page dialog)",
                        dialog_text=foreign_dialogs[0],
                        in_dom=in_dom,
                        in_response=in_response,
                    )

                execution_observed = bool(matching_dialog) or bool(hit and hit.get("executed") == "yes")
                if not execution_observed:
                    return ValidationResult(
                        status=REJECTED,
                        classification=FALSE_POSITIVE,
                        reason="execution was not observed in browser within 3s",
                        in_dom=in_dom,
                        in_response=in_response,
                    )

                # Both gates satisfied: CONFIRMED_EXECUTION
                target_path = self.screenshot_dir / f"{token}.png"
                screenshot = await browser.screenshot(str(target_path))
                hit_dict: Dict[str, str] = hit or {}
                sink: str = hit_dict.get("sink", "")
                dom_path: str = hit_dict.get("dom_path", "")
                raw_evidence: str = hit_dict.get("evidence", "") if hit else (f"dialog: {matching_dialog}" if matching_dialog else "")
                if sink:
                    sink_desc = f"sink={sink}" + (f" at {dom_path}" if dom_path else "")
                    evidence = f"{sink_desc}; {raw_evidence}" if raw_evidence else sink_desc
                else:
                    evidence = raw_evidence
                return ValidationResult(
                    status=CONFIRMED_EXECUTION,
                    classification=None,
                    reason="execution and reflection verified in browser",
                    evidence=evidence,
                    dialog_text=matching_dialog,
                    in_dom=in_dom,
                    in_response=in_response,
                    screenshot=screenshot,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return ValidationResult(
                status=UNVERIFIED,
                classification=NEEDS_MANUAL_TEST,
                reason=f"browser validation error: {exc}",
            )

    async def confirm_in_browser(
        self,
        point: InjectionPoint,
        payload: str,
        token: str,
        info: ReflectionInfo,
        content_type: str = "",
        response: Optional[HttpResponse] = None,
        point_context: str = "",
    ) -> Optional[Finding]:
        # Reserve shared browser wall-clock capacity before launching.  The
        # reservation is settled with the measured elapsed time in ``finally``,
        # so concurrent jobs cannot jointly overshoot the configured cap.
        lease = None
        if self.budget is not None:
            requested = float(getattr(self.args, "timeout", 20.0) or 20.0)
            try:
                lease = await self.budget.acquire_browser_lease(requested)
            except Exception:
                lease = None
            if lease is None:
                self.console.warn(
                    "Browser verification budget exhausted; skipping browser confirmation",
                    important=False,
                )
                return None

        start = time.monotonic()
        try:
            timeout: Optional[float] = None
            if lease is not None and getattr(self.budget.limits, "max_browser_seconds", 0.0):
                timeout = max(0.001, lease.seconds)
            remaining_wall = self.budget.remaining_wall_seconds() if self.budget is not None else None
            if remaining_wall is not None:
                timeout = remaining_wall if timeout is None else min(timeout, remaining_wall)
            coro = self._confirm_in_browser_impl(
                point, payload, token, info, content_type, response, point_context
            )
            if timeout is not None:
                return await asyncio.wait_for(coro, timeout=timeout)
            return await coro
        except asyncio.TimeoutError:
            self.console.warn(
                "Browser verification timed out; releasing its lease", important=False
            )
            return None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Launch failure, crash or interrupted cleanup must not escape the
            # accounting path; the lease is still released in ``finally``.
            self.console.debug(f"Browser verification failed: {exc}")
            return None
        finally:
            if self.budget is not None and lease is not None:
                elapsed = max(0.0, time.monotonic() - start)
                try:
                    await self.budget.settle_browser_lease(lease, elapsed)
                except Exception:
                    pass

    async def _confirm_in_browser_impl(
        self,
        point: InjectionPoint,
        payload: str,
        token: str,
        info: ReflectionInfo,
        content_type: str = "",
        response: Optional[HttpResponse] = None,
        point_context: str = "",
    ) -> Optional[Finding]:
        """Confirm execution in a browser.

        ``point_context`` is the injection point's reflection context.  The
        finding reports it instead of the payload's own context: a ``<script>``
        payload reflected into an HTML body makes the *payload* look like a
        ``script`` context even though the injection point is ``html``, and
        triage depends on the latter.
        """
        if not browser_prequalified(info, content_type):
            return None
        res_text = response.text if response else ""
        val = await self.validate_execution(point, payload, token, response_text=res_text, content_type=content_type)
        if val.status != CONFIRMED_EXECUTION:
            self._record_validation_rejection(val)
            return None

        # A POST payload that is re-rendered and executes on a fresh GET is
        # stored XSS, even if the earlier stored-candidate pass was skipped or
        # failed for a different payload.  Only confirmed POST execution pays
        # for the extra request.
        stored_page = ""
        if (
            point.method.upper() == "POST"
            and getattr(self.args, "stored", False)
            and point.key() not in self._stored_checked
        ):
            candidate = point.page_url or point.url
            if candidate and token not in candidate and payload not in candidate:
                try:
                    fresh = await self.http.get(candidate, cache=False)
                    if (
                        not fresh.error
                        and fresh.text
                        and not (fresh.status and fresh.status >= 400)
                        and (token in fresh.text or payload in fresh.text)
                    ):
                        fresh_info = analyze_reflection(
                            fresh.text, token, payload, fresh.header("content-type", "")
                        )
                        if fresh_info.reflected and fresh_info.executable:
                            stored_page = candidate
                            self._stored_checked.add(point.key())
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.console.debug(
                        f"Post-confirmation stored check failed: {exc}"
                    )

        poc_url, poc_command = self.poc_for_point(point, payload)
        evidence = val.evidence or f"dialog({val.dialog_text or token})"
        if stored_page:
            evidence = (
                f"payload persisted and re-rendered on {stored_page}; {evidence}"
            )
            detail = "Persistence and execution confirmed in headless browser"
            rationale = (
                "Persistence verified on a fresh GET and JavaScript execution "
                "confirmed in the browser with a unique marker."
            )
        else:
            detail = "JavaScript execution confirmed in browser"
            rationale = (
                "Execution confirmed in headless browser: dialog/sink hit "
                "observed with unique marker."
            )
        return Finding(
            kind="Stored XSS (confirmed)" if stored_page else "Reflected XSS",
            url=(
                stored_page
                if stored_page
                else (
                    self.build_get_url(point, payload)
                    if point.method.upper() == "GET"
                    else point.url
                )
            ),
            parameter=point.param,
            method=point.method.upper(),
            payload=payload,
            evidence=evidence,
            confidence="confirmed",
            confidence_rationale=rationale,
            context=point_context or info.context,
            detail=detail,
            screenshot=val.screenshot,
            poc_url=poc_url,
            poc_command=poc_command,
            poc_html=build_form_html_poc(point, payload),
            char_matrix=dict(point.extra.get("char_matrix") or {}),
            source="stored" if stored_page else point.source,
            param_source=getattr(point, "param_source", "discovered"),
            **self.evidence_from_response(response, token, point.param),
        )

    def _persist_marker_state(self) -> None:
        try:
            self.state.extra["marker_registry"] = self.markers.export_state()
            self.state.extra.setdefault("run_seed", self.run_seed)
        except Exception:
            pass

    async def _get_baseline_snapshot(self, point) -> tuple[Optional[ResponseSnapshot], str, str, bool]:
        """Capture or reuse a safe baseline for a point.

        Only idempotent GET baselines are auto-captured. Other methods return an
        invalid baseline so comparisons are marked inconclusive rather than unsafe.
        Reuse is gated on an equivalence key that includes the auth/session/header
        fingerprints and the baseline's age.
        """
        method = str(getattr(point, "method", "GET") or "GET").upper()
        endpoint = str(getattr(point, "url", ""))
        param = str(getattr(point, "param", ""))
        content_type = str(getattr(point, "content_type", "") or "")
        key = self.baselines.make_key(
            method=method,
            url=endpoint,
            parameter=param,
            auth_profile=self._auth_profile,
            session_fingerprint=self._session_fingerprint,
            body_shape=content_type,
            content_type=content_type,
            header_fingerprint=self._header_fingerprint,
        )
        max_age = float(getattr(self.args, "baseline_max_age", 0.0) or 0.0)
        existing = self.baselines.get(key, max_age_seconds=max_age)
        if existing is not None:
            snap = ResponseSnapshot(
                url=endpoint, method=method, status=existing.status, content_type=existing.content_type,
                normalized_hash=existing.normalized_hash, raw_hash=existing.raw_hash, source=existing.source,
            )
            return snap, existing.baseline_id, existing.source, True
        if method != "GET":
            # Never auto-replay a state-changing request to obtain a baseline.
            return None, "", "none", False
        try:
            resp = await self.http.get(
                endpoint,
                allow_redirects=True,
                test_id=self._test_id(endpoint, param, "baseline"),
                point_key=self._fingerprint_identity(
                    f"{method}|{endpoint}|{param}|baseline"
                ),
            )
        except Exception:
            return None, "", "error", False
        if resp is None or getattr(resp, "error", None):
            return None, "", "error", False
        snap = ResponseSnapshot.from_response(resp, url=endpoint, method=method, source="baseline_get")
        rec = BaselineRecord(
            baseline_id=self._test_id(endpoint, param, "baseline"),
            key=key,
            endpoint=endpoint,
            method=method,
            parameter=param,
            source="baseline_get",
            auth_profile=self._auth_profile,
            session_fingerprint=self._session_fingerprint,
            content_type=snap.content_type,
            status=snap.status,
            normalized_hash=snap.normalized_hash,
            raw_hash=snap.raw_hash,
            request_identity={
                "method": method,
                "url": endpoint,
                "parameter": param,
                "header_fingerprint": self._header_fingerprint,
            },
            header_fingerprint=self._header_fingerprint,
            valid=True,
        )
        self.baselines.store(rec)
        return snap, rec.baseline_id, rec.source, True

    def _record_diff_observation(self, *, point, marker: str, baseline_response=None, probe_response=None, control_response=None, reflected: bool = False, encoded: bool = False, transformed: bool = False, context_hint: str = "", probe_type: str = "canary", baseline_id: str = "", baseline_source: str = "", baseline_valid: bool = False) -> None:
        try:
            test_id = self._test_id(getattr(point, "url", self.target), getattr(point, "param", ""), probe_type, marker)
            preserve = [marker] if marker else []
            if isinstance(baseline_response, ResponseSnapshot):
                base = baseline_response
            else:
                base = ResponseSnapshot.from_response(baseline_response or probe_response, url=getattr(point, "url", ""), method=getattr(point, "method", "GET"), preserve=preserve, source=baseline_source or "baseline")
            probe = ResponseSnapshot.from_response(probe_response, url=getattr(point, "url", ""), method=getattr(point, "method", "GET"), preserve=preserve, source="probe")
            control = ResponseSnapshot.from_response(control_response, url=getattr(point, "url", ""), method=getattr(point, "method", "GET"), preserve=preserve, source="control") if control_response is not None else None
            obs = self.differential.classify(
                baseline=base, probe=probe, control=control, marker=marker,
                reflected=reflected, encoded=encoded, transformed=transformed,
                test_id=test_id, endpoint=getattr(point, "url", ""), parameter=getattr(point, "param", ""),
                source=getattr(point, "source", ""), probe_type=probe_type, context_hint=context_hint,
                baseline_id=baseline_id, baseline_source=baseline_source, baseline_valid=baseline_valid,
            )
            # Candidate prioritization (explainable, not confirmation)
            try:
                remaining = None
                if getattr(self, "budget", None) is not None:
                    remaining = int(getattr(self.budget.limits, "max_requests", 0) or 0) - int(self.budget.state.requests)
                    if int(getattr(self.budget.limits, "max_requests", 0) or 0) == 0:
                        remaining = None
                score = self.prioritizer.score(
                    endpoint=getattr(point, "url", ""),
                    parameter=getattr(point, "param", ""),
                    source=getattr(point, "source", ""),
                    context=context_hint,
                    reflected=reflected,
                    encoded=encoded,
                    transformed=transformed,
                    baseline_valid=baseline_valid,
                    budget_remaining=remaining,
                )
                self.candidate_scores.append(score.to_dict())
                self.state.extra["candidate_scores"] = self.candidate_scores[-500:]
                # Feed the scheduler so the ordering it reports (and restores
                # on resume) reflects the evidence actually gathered.
                try:
                    candidate = self.scheduler.get(self._candidate_id_for_point(point))
                    if candidate is not None:
                        candidate.score = int(score.score)
                        candidate.priority = str(score.discovery_priority or candidate.priority)
                        candidate.context = str(context_hint or candidate.context)
                except Exception:
                    pass
                obs.reasons = [*list(obs.reasons), f"priority:{score.score}"]
                decision = self.investigation_planner.plan(
                    score,
                    budget_remaining=remaining,
                    browser_budget_remaining=None,
                    has_browser=bool(self.pool and getattr(self.pool, "engines", None)) and not getattr(self.args, "no_browser", False),
                    context_evidence=bool(context_hint),
                )
                self.investigation_decisions.append(decision.to_dict())
                self._last_decision = decision
                self.state.extra["investigation_decisions"] = self.investigation_decisions[-500:]
            except Exception:
                pass
            self.diff_observations.append(obs.to_dict())
            self.state.extra["diff_observations"] = self.diff_observations[-500:]
            self.state.extra["marker_registry"] = self.markers.export_state()
        except Exception as exc:
            self.console.debug(f"Differential observation failed: {exc}")

    def _persist_finding_evidence(self, finding: Finding) -> None:
        try:
            self._persist_marker_state()
            scan = {
                "target": self.target,
                "run_seed": getattr(self, "run_seed", ""),
                "budget": self.budget.snapshot() if getattr(self, "budget", None) else {},
                "diff_observations": self.diff_observations[-50:],
                "marker_count": len(getattr(self.markers, "_by_marker", {})),
            }
            self.evidence_store.save_finding_bundle(finding, scan=scan)
        except Exception as exc:
            self.console.debug(f"Evidence bundle save failed for {getattr(finding,'finding_id','')}: {exc}")

    def add_finding(self, finding: Finding) -> bool:
        if not enforce_finding_policy(finding):
            self.console.debug(
                f"Dropped malformed finding: kind={finding.kind!r} url={finding.url!r}"
            )
            return False
        # Evidence-state normalization/guard (backward compatible).
        if not getattr(finding, "root_cause_key", ""):
            finding.root_cause_key = finding.dedupe_key()
        if getattr(finding, "evidence_level", -1) < 0:
            finding.evidence_level = finding._default_evidence_level()
        if not getattr(finding, "evidence_state", ""):
            finding.evidence_state = finding._default_evidence_state()
        # Hard guard: "confirmed" requires execution evidence level.
        if str(getattr(finding, "confidence", "")).lower() == "confirmed" and int(getattr(finding, "evidence_level", 0)) < 3:
            # keep as observed but not confirmed
            finding.evidence_state = "needs_review"
            finding.confidence = "high"
            finding.confidence_rationale = (finding.confidence_rationale or "") + " [downgraded: missing execution evidence]"
        # Record transition/history
        try:
            history = list(getattr(finding, "state_history", []) or [])
            history.append({
                "timestamp": finding.timestamp,
                "to": finding.evidence_state,
                "evidence_level": finding.evidence_level,
                "confidence": finding.confidence,
            })
            finding.state_history = history[-50:]  # type: ignore[attr-defined]
        except Exception:
            pass
        dedupe = finding.dedupe_key()
        existing = self._finding_index.get(dedupe)
        if existing is not None:
            # Same issue, different evidence.  Keep the stronger claim: a
            # confirmed runtime sink must replace an earlier static taint-flow
            # lead rather than being suppressed by it (and vice versa, a weak
            # duplicate must never downgrade a confirmed finding).
            if CONFIDENCE_RANK.get(finding.confidence, 0) <= CONFIDENCE_RANK.get(
                existing.confidence, 0
            ):
                self.console.debug(
                    f"Suppressed duplicate finding ({finding.confidence} <= "
                    f"{existing.confidence}): {finding.kind} on {truncate(finding.url, 100)}"
                )
                return False
            try:
                index = self.findings.index(existing)
            except ValueError:
                index = -1
            if index >= 0:
                self.findings[index] = finding
            else:
                self.findings.append(finding)
            self._finding_index[dedupe] = finding
            self._finding_keys.add(finding.key())
            self.stats.findings = len(self.findings)
            self.state.replace_finding(existing, finding)
            self.state.save(force=True)
            self._persist_finding_evidence(finding)
            self.console.event("finding", target=self.target, finding=finding.to_dict())
            self.console.finding(finding)
            return True
        key = finding.key()
        if key in self._finding_keys:
            return False
        self._finding_keys.add(key)
        self._finding_index[dedupe] = finding
        self.findings.append(finding)
        self.stats.findings = len(self.findings)
        self.state.add_finding(finding)
        self.state.save(force=True)
        self._persist_finding_evidence(finding)
        self.console.event("finding", target=self.target, finding=finding.to_dict())
        self.console.finding(finding)
        return True

    # -- response splitting / CRLF header injection -----------------------------------
    async def test_response_splitting(self, url: str) -> None:
        """Probe query parameters for CRLF injection into response headers.

        Only parsed headers count: a payload echoed *inside* an existing header
        value is a lead, not a split.  Redirect-like parameter names are tried
        first because they are the ones that reach ``Location``/``Set-Cookie``.
        """
        if not getattr(self.args, "header_injection", True):
            return
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        if not pairs:
            return
        originals = {}
        for name, value in pairs:
            originals.setdefault(name, value)
        limit = max(1, int(getattr(self.args, "header_injection_limit", 12) or 12))
        budget = max(
            1, int(getattr(self.args, "header_injection_budget", 150) or 150)
        )
        for name in rank_header_candidates(list(originals))[:limit]:
            if self._stop.is_set():
                return
            token = unique_token("h", 10)
            for label, payload in build_split_values(token):
                if self.stats.header_injection_probes >= budget:
                    self.console.debug(
                        f"Header-injection budget ({budget}) reached; "
                        "raise --header-injection-budget to probe further"
                    )
                    return
                probe_url = merge_query(url, {name: f"{originals[name]}{payload}"})
                probe_key = fingerprint_identity(f"{url}|{name}|crlf")
                try:
                    response = await self.http.get(
                        probe_url,
                        cache=False,
                        allow_redirects=False,
                        test_id=self._test_id(url, name, "crlf", label),
                        point_key=probe_key,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.console.debug(
                        f"CRLF probe failed for {truncate(probe_url, 100)}: {exc}"
                    )
                    continue
                self.stats.header_injection_probes += 1
                if response is None or response.error:
                    continue
                injected = find_injected_header(response.headers, token)
                if not injected:
                    continue
                self.stats.response_splitting_hits += 1
                self.console.warn(
                    f"HTTP response splitting: parameter {name!r} on "
                    f"{truncate(url, 100)} ({label} variant)"
                )
                self.add_finding(
                    Finding(
                        kind="HTTP Response Splitting (CRLF injection)",
                        url=url,
                        parameter=name,
                        method="GET",
                        payload=payload,
                        evidence=(
                            f"injected header {injected!r} parsed by the HTTP client "
                            f"({label} variant)"
                        ),
                        confidence="high",
                        confidence_rationale=(
                            "The CRLF sequence was decoded and emitted into a response "
                            "header; a second sequence allows an attacker-controlled "
                            "response body, which is reflected XSS."
                        ),
                        context="header",
                        detail="response header injection",
                        poc_url=probe_url,
                        poc_command=f"curl -sk '{probe_url}' -D -",
                        source="query",
                        param_source="discovered",
                        **self.evidence_from_response(response, token, name),
                    )
                )
                return

    # -- header injection -------------------------------------------------------------
    async def test_headers(self, url: str) -> None:
        excluded = {
            str(name).strip().lower()
            for name in (getattr(self.args, "exclude_header", None) or [])
            if str(name).strip()
        }
        candidates = getattr(self.args, "header_list", None) or [
            "User-Agent",
            "Referer",
            "X-Forwarded-Host",
            "X-Forwarded-For",
            "X-Forwarded-Server",
            "X-Real-IP",
            "X-Client-IP",
            "True-Client-IP",
            "CF-Connecting-IP",
            "Forwarded",
            "X-Original-URL",
            "X-Rewrite-URL",
            "X-Forwarded-Uri",
            "X-Request-URI",
            "X-Original-URI",
            "Origin",
        ]
        headers = [
            header
            for header in dict.fromkeys(candidates)
            if header.lower() not in excluded and header.lower() != "cookie"
        ]
        for offset in range(0, len(headers), 10):
            if self._stop.is_set():
                return
            group = headers[offset:offset + 10]
            # Identify reflective headers with one harmless, unique marker per
            # candidate. Only headers whose marker comes back need the more
            # expensive executable-payload request.
            markers = {header: unique_token() for header in group}
            probe_headers: Dict[str, str] = {}
            for header, marker in markers.items():
                normalized = header.lower()
                if normalized == "origin":
                    value = f"https://{marker}.xoxss.invalid"
                elif normalized == "referer":
                    value = f"https://xoxss.invalid/{marker}"
                elif normalized in ("host", "x-forwarded-host"):
                    value = f"{marker}.xoxss.invalid"
                else:
                    value = marker
                probe_headers[header] = value
            try:
                response = await self.http.get(
                    url,
                    headers=probe_headers,
                    test_id=self._test_id(url, "", "header_reflection"),
                    point_key=self._fingerprint_identity(f"{url}|header|reflection"),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("header_probe", exc, url=url)
                continue
            if response.error or not response.text:
                continue
            reflected_headers = [
                header for header, marker in markers.items() if marker in response.text
            ]
            self.console.debug(
                f"Header marker probe: {len(reflected_headers)}/{len(markers)} candidate header(s) reflected"
            )
            for header in reflected_headers:
                if self._stop.is_set():
                    return
                token = unique_token()
                payload = self.transform_payload(
                    self.payloads.render("<script>{m}</script>", token)
                )
                try:
                    response = await self.http.get(
                        url,
                        headers={header: payload},
                        test_id=self._test_id(url, header, "header_validation"),
                        point_key=self._fingerprint_identity(f"{url}|{header}|header"),
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._detector_failed(
                        "header_probe", exc, stage="validation", url=url
                    )
                    continue
                if response.error or not response.text:
                    continue
                # Gate 1: Reject HTTP error status codes (4xx, 5xx)
                if response.status and response.status >= 400:
                    continue
                # Gate 2: Reject non-HTML content types (JSON, plain text, XML)
                content_type = response.header("content-type", "").lower()
                if not content_type.startswith(("text/html", "application/xhtml+xml")):
                    continue
                info = analyze_reflection(
                    response.text, token, payload, content_type
                )
                if not info.reflected or not info.executable:
                    if info.reflected and not info.executable:
                        self.console.debug(
                            f"Header {header} reflected but not executable; suppression: "
                            "no finding without executable context"
                        )
                    continue
                poc_url, poc_command = self.poc_for_point(
                    InjectionPoint(url=url, method="GET", param=header, source="header"), payload
                )
                self.add_finding(
                    Finding(
                        kind="Header XSS (reflection)",
                        url=url,
                        parameter=header,
                        method="GET",
                        payload=payload,
                        evidence=f"injected header reflected unescaped and executable ({info.detail})",
                        confidence="low",
                        confidence_rationale=(
                            "Header reflection observed in HTML response; custom headers are restricted "
                            "by browser CORS and execution cannot be verified without a proxy."
                        ),
                        context=info.context,
                        detail="Header reflections cannot be browser-verified without a proxy",
                        poc_url=poc_url,
                        poc_command=poc_command,
                        source="header",
                        **self.evidence_from_response(response, token, header),
                    )
                )

        await self._test_cookie_header(url, excluded)

    async def _test_cookie_header(self, url: str, excluded: Optional[Set[str]] = None) -> None:
        """Inject into existing session cookies through the ``Cookie`` header.

        The whole cookie jar is preserved and only one value is replaced, so the
        proof runs against the same authenticated session instead of a stripped
        request.
        """
        excluded = excluded or set()
        if "cookie" in excluded:
            return
        jar = dict(getattr(self, "_cookies", {}) or {})
        if not jar:
            return
        limit = max(1, int(getattr(self.args, "cookie_test_limit", 10) or 10))
        for name in list(jar)[:limit]:
            if self._stop.is_set():
                return
            marker = unique_token("c", 9)
            probe_jar = dict(jar)
            probe_jar[name] = marker
            cookie_header = "; ".join(f"{key}={value}" for key, value in probe_jar.items())
            try:
                response = await self.http.get(
                    url,
                    headers={"Cookie": cookie_header},
                    test_id=self._test_id(url, name, "cookie_reflection"),
                    point_key=self._fingerprint_identity(f"{url}|{name}|cookie"),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("cookie_probe", exc, url=url)
                continue
            if response.error or not response.text or marker not in response.text:
                continue

            token = unique_token()
            payload = self.transform_payload(
                self.payloads.render("<script>{m}</script>", token)
            )
            probe_jar[name] = payload
            cookie_header = "; ".join(f"{key}={value}" for key, value in probe_jar.items())
            try:
                response = await self.http.get(
                    url,
                    headers={"Cookie": cookie_header},
                    test_id=self._test_id(url, name, "cookie_validation"),
                    point_key=self._fingerprint_identity(f"{url}|{name}|cookie"),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed(
                    "cookie_probe", exc, stage="validation", url=url
                )
                continue
            if response.error or not response.text:
                continue
            # Gate 1: Reject HTTP error status codes (4xx, 5xx)
            if response.status and response.status >= 400:
                continue
            # Gate 2: Reject non-HTML content types (JSON, plain text, XML)
            content_type = response.header("content-type", "").lower()
            if not content_type.startswith(("text/html", "application/xhtml+xml")):
                continue
            info = analyze_reflection(
                response.text, token, payload, content_type
            )
            if not info.reflected or not info.executable:
                continue
            point = InjectionPoint(url=url, method="GET", param=name, source="cookie")
            poc_url, poc_command = self.poc_for_point(point, payload)
            self.add_finding(
                Finding(
                    kind="Cookie XSS (reflection)",
                    url=url,
                    parameter=name,
                    method="GET",
                    payload=payload,
                    evidence=(
                        "injected cookie reflected unescaped and executable "
                        f"({info.detail})"
                    ),
                    confidence="low",
                    confidence_rationale=(
                        "Cookie reflection observed in HTML response; browser execution "
                        "cannot be verified without a proxy."
                    ),
                    context=info.context,
                    detail="Cookie reflections cannot be browser-verified without a proxy",
                    poc_url=poc_url,
                    poc_command=poc_command,
                    source="cookie",
                    **self.evidence_from_response(response, token, name),
                )
            )

    # -- DOM XSS ----------------------------------------------------------------------
    async def _probe_websocket_frames(self, page_url: str, scripts: Sequence[DomScript]) -> None:
        """Actively inject marker frames into WebSocket endpoints found in page JS."""
        from xoxss.analysis.websocket import (
            WebSocketActiveProbe,
            extract_websocket_urls,
            websocket_http_equivalent,
        )

        js_text = "\n".join(script.content for script in scripts if script.content)
        endpoints = extract_websocket_urls(js_text, page_url)
        if not endpoints:
            return
        parts = urlsplit(page_url)
        origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        headers = self._parse_headers(self.args.headers)
        cookies = self._parse_cookies(getattr(self.args, "cookies", None), getattr(self.args, "cookie_file", None))
        probe = WebSocketActiveProbe(
            self.console,
            timeout=min(10.0, max(3.0, float(self.args.timeout))),
            headers=headers,
            cookies=cookies,
            origin=origin,
            insecure=bool(getattr(self.args, "insecure", False)),
            proxy=getattr(self.args, "proxy", None),
        )
        checked = 0
        for endpoint in endpoints:
            if checked >= 3 or self._stop.is_set():
                break
            if not self.scope.in_scope(websocket_http_equivalent(endpoint)):
                self.console.debug(f"Skipping out-of-scope WebSocket endpoint: {truncate(endpoint, 120)}")
                continue
            checked += 1
            marker = unique_token(prefix="ws")
            hits = await probe.probe(endpoint, markers=[marker])
            for hit in hits:
                if not hit.reflected:
                    if hit.error:
                        self.console.debug(
                            f"WebSocket probe failed for {truncate(endpoint, 120)}: {hit.error}"
                        )
                    continue
                poc_command = (
                    f"printf '%s' {shlex.quote(hit.payload)} | "
                    f"websocat -1 {shlex.quote(endpoint)}"
                )
                evidence = (
                    f"{hit.evidence}; response frame: "
                    f"{truncate(hit.response or '', 240)}"
                )
                self.websocket_findings.append({
                    "url": endpoint,
                    "sink": "frame-reflection",
                    "location": page_url[:500],
                    "description": evidence[:500],
                    "payload": hit.payload,
                })
                self.add_finding(
                    Finding(
                        kind="WebSocket frame reflection",
                        url=page_url,
                        parameter="websocket-frame",
                        method="WS",
                        payload=hit.payload,
                        evidence=evidence,
                        confidence="low",
                        confidence_rationale=(
                            "WebSocket frame echoed by endpoint; execution in client DOM depends "
                            "on application message handler and was not confirmed."
                        ),
                        context=hit.context,
                        detail=(
                            "The endpoint echoed the injected frame. Browser execution depends "
                            "on the page's message handler and sink; verify manually."
                        ),
                        poc_url=endpoint,
                        poc_command=poc_command,
                        source="websocket",
                        sink="frame-reflection",
                    )
                )
                return

    # -- DOM XSS ----------------------------------------------------------------------
    def dom_vectors(self, url: str, limit: int = 16) -> List[Tuple[str, str, str]]:
        vectors: List[Tuple[str, str, str]] = []
        templates = [("<img src=x onerror=\"{m}\">", "html"), ("{m}", "js")]
        params = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        for template, kind in templates:
            for name, _value in params[:8]:
                token = unique_token()
                payload = self.payloads.render(template, token)
                vectors.append((replace_query_param(url, name, payload), token, kind))
            token = unique_token()
            payload = self.payloads.render(template, token)
            parts = urlsplit(url)
            vectors.append((urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, payload)), token, kind))
        return vectors[:limit]

    def _static_enhanced_candidates(
        self, url: str, scripts: Sequence[DomScript]
    ) -> List[Dict[str, str]]:
        """Static source/sink hints from the enhanced and storage analyzers.

        These are hints that widen the runtime verification trigger; they are
        never reported as findings on their own.  Failures are non-fatal
        because both analyzers are optional enhancements.
        """
        candidates: List[Dict[str, str]] = []
        seen: Set[Tuple[str, str, str]] = set()

        def add(source: str, sink: str, script: str, snippet: str) -> None:
            key = (source, sink, script)
            if key in seen:
                return
            seen.add(key)
            candidates.append(
                {"source": source, "sink": sink, "script": script, "snippet": snippet[:240]}
            )

        try:
            from xoxss.analysis.enhanced_sinks import EnhancedSinkTracker

            tracker = EnhancedSinkTracker()
        except Exception as exc:  # pragma: no cover - optional module
            self._detector_failed("enhanced_sinks", exc, stage="init")
            tracker = None
        if tracker is not None:
            for script in scripts:
                if not script.content:
                    continue
                try:
                    matches = tracker.analyze(script.content, "application/javascript")
                except Exception as exc:
                    self._detector_failed("enhanced_sinks", exc, url=url)
                    continue
                for match in matches:
                    if tracker.get_sink_importance(match.sink) < 0.7:
                        continue
                    add(
                        match.sink.value,
                        match.sink.value,
                        script.url or url,
                        match.code.strip(),
                    )

        try:
            from xoxss.analysis.storage_xss import StorageXSSAnalyzer

            analyzer = StorageXSSAnalyzer()
        except Exception as exc:  # pragma: no cover - optional module
            self._detector_failed("storage_xss", exc, stage="init")
            analyzer = None
        if analyzer is not None:
            for script in scripts:
                if not script.content:
                    continue
                try:
                    vectors = analyzer.analyze(script.content)
                except Exception as exc:
                    self._detector_failed("storage_xss", exc, url=url)
                    continue
                for vector in vectors:
                    finding = {
                        "url": script.url or url,
                        "storage": vector.storage_type.value,
                        "key": vector.key,
                        "persistent": vector.persistent,
                        "description": vector.description,
                        "source_api": vector.source_api,
                        "sink_api": vector.sink_api,
                        "sink_snippet": vector.sink_snippet,
                        "attacker_reachable": vector.attacker_reachable,
                        "sanitized": vector.sanitized,
                    }
                    if finding not in self.storage_findings:
                        self.storage_findings.append(finding)
                    add(
                        vector.source_api or vector.storage_type.value,
                        vector.sink_api or "storage-sink",
                        script.url or url,
                        vector.sink_snippet or vector.description,
                    )
        return candidates

    async def _analyze_service_workers(
        self, url: str, scripts: Sequence[DomScript]
    ) -> None:
        """Fetch and statically analyse service workers registered by the page."""
        sw_urls: List[str] = []
        pattern = re.compile(
            r"serviceWorker\s*\.\s*register\s*\(\s*['\"]([^'\"]+)['\"]"
        )
        for script in scripts:
            if not script.content or len(sw_urls) >= 3:
                continue
            for match in pattern.finditer(script.content):
                sw_url = urljoin(url, match.group(1))
                if sw_url not in sw_urls:
                    sw_urls.append(sw_url)
        if not sw_urls:
            return
        try:
            from xoxss.analysis.service_worker import ServiceWorkerAnalyzer

            analyzer = ServiceWorkerAnalyzer()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - optional module
            self._detector_failed("service_worker", exc, stage="init")
            return
        for sw_url in sw_urls[:3]:
            if not self.scope.in_scope(sw_url):
                continue
            response = await self.http.get(sw_url, cache=True)
            if response.error or not response.text:
                continue
            try:
                vulnerabilities = analyzer.analyze(response.text, sw_url)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("service_worker", exc, url=sw_url)
                continue
            for vulnerability in vulnerabilities:
                item = {
                    "sw_url": sw_url,
                    "page": url,
                    "event": vulnerability.event_type.value,
                    "description": vulnerability.description,
                    "severity": vulnerability.severity,
                }
                if item not in self.service_worker_findings:
                    self.service_worker_findings.append(item)
                    self.console.debug(
                        f"Service worker sink ({vulnerability.event_type.value}) at {sw_url}"
                    )

    async def test_dom(self, url: str) -> None:
        """Static DOM analysis plus browser confirmation of source/sink flows."""
        response = await self.http.get(url, cache=True)
        if response.error or not response.text or not HAS_BS4:
            return

        self._probe_framework(url, response)
        scripts = await self._collect_dom_scripts(url, response)

        candidates = static_dom_candidates(scripts)
        # Enhanced coverage: sinks the basic DOM map does not model (postMessage,
        # Web Speech, WebGL, SVG, CSS, worker), storage reads, and service
        # workers registered by the page.
        candidates.extend(self._static_enhanced_candidates(url, scripts))
        if getattr(self.args, "service_worker", False):
            await self._analyze_service_workers(url, scripts)
        inline_sink = any(has_dom_sink(script.content) for script in scripts if script.content)

        await self._analyze_script_sinks(url, scripts, response)
        self._report_static_dom_candidates(url, candidates)

        if not candidates and not inline_sink:
            return
        if self.pool is None or not self.pool.engines:
            if candidates:
                self.console.info(
                    f"DOM sinks present on {url} - install Selenium to verify at runtime",
                    important=False,
                )
            return
        if await self._verify_dom_vectors(url):
            return
        if getattr(self.args, "dom_source_probes", False):
            await self._probe_dom_sources(url)

    def _probe_framework(self, url: str, response: HttpResponse) -> None:
        """Log framework-specific bypass vectors when the option is enabled."""
        if not (
            HAS_ADVANCED
            and getattr(self.args, "framework_bypass", False)
            and self.framework_exploiter
        ):
            return
        try:
            framework = self.framework_exploiter.detect_framework(response.text)
            if framework:
                self.console.info(f"Framework: {framework} detected on {url}")
                bypasses = self.framework_exploiter.generate_bypasses(
                    framework, unique_token("fw", 8)
                )
                if bypasses:
                    self.console.info(
                        f"Framework bypass: {len(bypasses)} bypass payload(s) for {framework}"
                    )
        except Exception as exc:
            self._detector_failed(
                "framework_sinks", exc, stage="bypass testing", url=url
            )

    async def _collect_dom_scripts(self, url: str, response: HttpResponse) -> List[DomScript]:
        """Extract page scripts, fetch remote bundles and run taint analyses."""
        scripts = extract_scripts(url, response.text)
        fetched = 0
        for script in scripts:
            if script.inline or fetched >= 12 or self._stop.is_set():
                continue
            if not self.scope.in_scope(script.url):
                continue
            remote = await self.http.get(script.url, cache=True)
            if remote.ok and remote.text:
                script.content = remote.text
                fetched += 1

        # AST taint analysis is on by default; ``--no-ast-analysis`` turns it
        # off.  The flag used to be accepted (and advertised) but never read,
        # so this gate is what makes it functional.
        if getattr(self.args, "ast_analysis", True) and HAS_RECON and analyze_js_taint is not None:
            for script in scripts:
                if not script.content:
                    continue
                try:
                    flows = analyze_js_taint(script.content, script.url or url)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._detector_failed("ast_taint", exc, url=url)
                    continue
                self.stats.ast_flows += len(flows)
                for flow in flows:
                    self._record_taint_flow(script.url or url, flow)

        # CST (concrete syntax tree) taint is a second, structurally different
        # pass over the same scripts.  It shares the AST dedupe key space so
        # identical flows collapse; divergent parses surface as separate
        # low-confidence leads.
        if (
            getattr(self.args, "ast_analysis", True)
            and HAS_EXTENDED
            and analyze_javascript_cst is not None
        ):
            for script in scripts:
                if not script.content:
                    continue
                try:
                    cst_flows = analyze_javascript_cst(script.content, script.url or url)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._detector_failed("cst_taint", exc, url=url)
                    continue
                for flow in cst_flows:
                    self._record_taint_flow(script.url or url, flow, source="cst")

        if self.dfg_slicer is not None and self.hybrid_enabled:
            for script in scripts:
                if not script.content:
                    continue
                try:
                    dfg_flows = self.dfg_slicer.analyze_script(
                        script.content, script.url or url, self.diagnostics
                    )
                    for flow in dfg_flows:
                        self._record_taint_flow(script.url or url, flow)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._detector_failed("dfg_slicer", exc, url=url)
        return scripts

    async def _analyze_script_sinks(
        self, url: str, scripts: Sequence[DomScript], response: HttpResponse
    ) -> None:
        """Run the opt-in analyzer passes (postMessage, WebSocket, uploads)."""
        # --postmessage / --websocket: analyze inline scripts for sink handlers
        if scripts and (self.args.postmessage or self.args.websocket):
            from xoxss.analysis.postmessage import PostMessageAnalyzer
            from xoxss.analysis.websocket import WebSocketAnalyzer

            marker = unique_token()
            for script in scripts:
                if not script.content or self._stop.is_set():
                    continue
                if self.args.postmessage:
                    try:
                        for vuln in PostMessageAnalyzer().analyze_postmessage_handlers(
                            script.content, marker
                        ):
                            self.postmessage_findings.append({
                                'url': script.url or url,
                                'sink': vuln.sink_type.value,
                                'origin_validated': vuln.has_origin_validation,
                                'description': vuln.description,
                            })
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        self._detector_failed("postmessage", exc, url=url)
                if self.args.websocket:
                    try:
                        for vuln in WebSocketAnalyzer().analyze_websocket_handlers(
                            script.content, marker
                        ):
                            self.websocket_findings.append({
                                'url': script.url or url,
                                'sink': vuln.sink_type.value,
                                'location': vuln.location[:160],
                                'description': vuln.description,
                            })
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        self._detector_failed("websocket", exc, url=url)
            if self.postmessage_findings or self.websocket_findings:
                self.console.debug(
                    f"postMessage/WebSocket sinks on {url}: "
                    f"{len(self.postmessage_findings)} pm, {len(self.websocket_findings)} ws"
                )
            if self.args.websocket and getattr(self.args, "ws_active", False):
                await self._probe_websocket_frames(url, scripts)

        # --dom-clobbering: static check on the page markup
        if self.args.dom_clobbering and response.text:
            from xoxss.analysis.dom_clobbering import DOMClobberingDetector

            try:
                page_props = self._clobber_props.setdefault(self._page_key(url), set())
                for vuln in DOMClobberingDetector().detect_dom_clobbering(response.text, url):
                    page_props.add(str(vuln.target_property))
                    self.dom_clobber_findings.append({
                        'url': url,
                        'type': vuln.clobbering_type.value,
                        'property': vuln.target_property,
                        'element': vuln.element[:120],
                        'severity': vuln.severity,
                    })
                    digest = hashlib.sha1(
                        f"clobber|{url}|{vuln.clobbering_type.value}|{vuln.target_property}".encode()
                    ).hexdigest()[:10]
                    self.add_finding(
                        Finding(
                            kind="DOM clobbering (static)",
                            url=url,
                            parameter=str(vuln.target_property),
                            method="GET",
                            payload="",
                            evidence=(
                                f"{vuln.clobbering_type.value}: element can clobber "
                                f"window.{vuln.target_property} ({vuln.context})"
                            )[:500],
                            confidence="low",
                            confidence_rationale=(
                                "Static markup match for a clobberable property; "
                                "script-side impact was not verified."
                            ),
                            context="dom_clobbering",
                            detail=f"severity={vuln.severity}; element={vuln.element[:120]}",
                            subkey=f"clobber:{digest}",
                            tags=["dom_clobbering", "dom", "static"],
                            source="dom_clobbering",
                            sink=str(vuln.target_property),
                        )
                    )
                    self.console.warn(
                        f"DOM clobbering ({vuln.clobbering_type.value}): "
                        f"{vuln.target_property} @ {truncate(url, 90)}"
                    )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("dom_clobbering", exc, url=url)

        # --file-upload: look for upload forms so the operator gets an endpoint list
        if self.args.file_upload and response.text:
            from xoxss.analysis.file_upload import FileUploadAnalyzer

            try:
                if FileUploadAnalyzer().detect_file_upload_endpoint(response.text):
                    self.file_upload_findings.append({'url': url})
                    self.console.debug(f"File upload form found: {url}")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("file_upload", exc, url=url)

    def _report_static_dom_candidates(
        self, url: str, candidates: Sequence[Dict[str, str]]
    ) -> None:
        """Log static candidates and emit low-confidence leads on request."""
        if not candidates:
            return
        self.console.debug(
            f"DOM source/sink candidates on {url}: "
            + "; ".join(f"{c['source']} -> {c['sink']}" for c in candidates[:4])
        )
        if not self.args.report_reflections:
            return
        for candidate in candidates[:3]:
            self.add_finding(
                Finding(
                    kind="DOM XSS (static candidate)",
                    url=url,
                    parameter="N/A",
                    method="GET",
                    payload=candidate.get("snippet", ""),
                    evidence=f"{candidate['source']} flows into {candidate['sink']}",
                    confidence="low",
                    context="dom",
                    detail=f"script: {candidate.get('script', '')}",
                    source="dom",
                    sink=candidate.get("sink", "") or "",
                    confidence_rationale=(
                        "A static source/sink pair exists in page scripts; no runtime "
                        "execution was observed."
                    ),
                )
            )

    async def _verify_dom_vectors(self, url: str) -> bool:
        """Navigate DOM vectors in a browser.

        Returns ``True`` when the caller should stop the DOM phase (a finding
        was recorded, the run was interrupted, or a browser error made further
        navigation pointless) and ``False`` when no vector fired.
        """
        for vector, token, kind in self.dom_vectors(url)[: self.args.max_payloads * 3]:
            if self._stop.is_set():
                return True
            try:
                async with self.pool.borrow() as browser:  # type: ignore[union-attr]
                    self.stats.browser_checks += 1
                    await browser.navigate(vector)
                    hit = await browser.check_token(token, timeout=2.0)
                    if not hit:
                        continue
                    executed = hit.get("executed") == "yes"
                    verified = hit.get("verified") == "yes"
                    if not executed and not getattr(self.args, "report_reflections", False):
                        continue
                    # Browser-confirmed execution always carries a screenshot.
                    screenshot = ""
                    if executed or self.args.screenshot:
                        screenshot = await browser.screenshot(
                            str(self.screenshot_dir / f"dom-{token}.png")
                        )
                    sink = str(hit.get("sink") or "")
                    dom_path = str(hit.get("dom_path") or "")
                    is_confirmed = verified or executed
                    self.add_finding(
                        Finding(
                            kind=(
                                "DOM XSS (oracle confirmed)"
                                if verified
                                else ("DOM XSS (runtime sink)" if executed else "DOM XSS (sink taint)")
                            ),
                            url=vector,
                            parameter="fragment" if kind == "js" else "query/fragment",
                            method="GET",
                            payload=payload_for_kind(kind),
                            evidence=(
                                (f"sink={sink}" + (f" at {dom_path}" if dom_path else "") + "; ")
                                if sink else ""
                            ) + hit.get("evidence", ""),
                            confidence="confirmed" if is_confirmed else "low",
                            confidence_rationale=(
                                "Execution strictly confirmed by Headless Execution Oracle (window.__xoxss_verify)."
                                if verified
                                else (
                                    "Attacker-controlled data reached an instrumented execution sink in a real browser."
                                    if executed
                                    else "Attacker-controlled data reached a DOM sink, but the instrumented sink did not confirm execution."
                                )
                            ),
                            context=f"dom/{kind}",
                            detail=(
                                f"Oracle confirmed execution via {sink}"
                                if verified and sink
                                else (
                                    f"Executed via {sink}"
                                    if executed and sink
                                    else (
                                        "Attacker-controlled data reached an instrumented DOM sink and executed"
                                        if executed
                                        else "Attacker-controlled data reached a DOM sink; execution not confirmed"
                                    )
                                )
                            ),
                            screenshot=screenshot,
                            poc_url=vector,
                            source="dom",
                            sink=sink,
                            dom_path=dom_path,
                        )
                    )
                    return True
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.console.debug(f"DOM verification error: {exc}")
                return True
        return False

    async def _probe_dom_sources(self, url: str) -> None:
        """Exercise non-URL sources that static analysis commonly sees in SPAs.

        These probes use unique per-run keys and stay within the existing
        browser-worker and same-origin scope controls.
        """
        marker = unique_token()
        runtime_value = self.payloads.render('<img src=x onerror="{m}">', marker)
        source_probes = (
            ("localStorage", "(v) => { localStorage.setItem('xss', v); }", True),
            ("sessionStorage", "(v) => { sessionStorage.setItem('xss', v); }", True),
            ("window.name", "(v) => { window.name = v; }", True),
            ("postMessage", "(v) => { window.postMessage(v, '*'); }", False),
        )
        for source_name, seed_script, reload_page in source_probes:
            if self._stop.is_set():
                return
            try:
                async with self.pool.borrow() as browser:  # type: ignore[union-attr]
                    await browser.navigate(url)
                    await browser.evaluate(seed_script, runtime_value)
                    if reload_page:
                        await browser.navigate(url)
                    else:
                        # postMessage delivery is asynchronous: yield to the
                        # event loop so the page's message handler runs before
                        # the sink is inspected.
                        await asyncio.sleep(0.3)
                    hit = await browser.check_token(marker, timeout=1.0)
                    if not hit:
                        continue
                    executed = hit.get("executed") == "yes"
                    if not executed and not getattr(self.args, "report_reflections", False):
                        continue
                    screenshot = ""
                    if executed or self.args.screenshot:
                        screenshot = await browser.screenshot(
                            str(self.screenshot_dir / f"dom-{source_name}-{marker}.png")
                        )
                    sink = str(hit.get("sink") or "")
                    dom_path = str(hit.get("dom_path") or "")
                    self.add_finding(
                        Finding(
                            kind="DOM XSS (runtime sink)" if executed else "DOM XSS (sink taint)",
                            url=url,
                            parameter=source_name,
                            method="BROWSER",
                            payload=runtime_value,
                            evidence=(
                                (f"sink={sink}" + (f" at {dom_path}" if dom_path else "") + "; ")
                                if sink else ""
                            ) + hit.get("evidence", ""),
                            confidence="confirmed" if executed else "low",
                            confidence_rationale=(
                                f"A payload seeded through {source_name} reached an instrumented "
                                "execution sink in a real browser."
                                if executed
                                else f"A payload seeded through {source_name} reached a DOM sink "
                                "but execution was not confirmed."
                            ),
                            context="dom/runtime-source",
                            detail=f"Payload seeded through {source_name} reached an instrumented sink",
                            screenshot=screenshot,
                            poc_url=url,
                            source="dom",
                            sink=sink,
                            dom_path=dom_path,
                        )
                    )
                    return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.console.debug(f"DOM {source_name} source verification error: {exc}")

    async def test_fragment(self, url: str) -> None:
        """Browser-only fragment/hash injection phase.

        URL fragments never reach the server, so this phase is meaningful only
        with a real browser.  A finding is raised only when the marker reaches
        an instrumented execution sink.
        """
        if self.pool is None or not self.pool.engines:
            self.console.debug("Fragment XSS needs a browser; skipping")
            return
        templates = self.payloads.payloads_for("html", 8)
        if not templates:
            return
        self.console.info(f"Testing fragment/hash vectors on {truncate(url, 110)}")
        base = url.split("#", 1)[0]
        for template in templates:
            if self._stop.is_set():
                return
            token = unique_token("f", 9)
            payload = self.payloads.render(template, token, "html")
            target = f"{base}#{payload.replace(' ', '%20')}"
            try:
                async with self.pool.borrow() as browser:
                    await browser.navigate(target)
                    hit = await browser.check_token(token, timeout=2.5)
                    self.stats.browser_checks += 1
                    if not hit or hit.get("executed") != "yes":
                        continue
                    screenshot_path = self.screenshot_dir / f"{token}.png"
                    screenshot = await browser.screenshot(str(screenshot_path))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("fragment_probe", exc, url=url)
                continue
            evidence = str(hit.get("evidence") or "")
            sink = str(hit.get("sink") or "")
            if sink:
                evidence = f"sink={sink}; {evidence}" if evidence else f"sink={sink}"
            self.add_finding(
                Finding(
                    kind="DOM XSS (fragment)",
                    url=target,
                    parameter="#hash",
                    method="GET",
                    payload=payload,
                    evidence=evidence,
                    confidence="confirmed",
                    confidence_rationale=(
                        "The fragment marker reached an instrumented execution sink "
                        "in a real browser."
                    ),
                    context="fragment",
                    detail=(
                        "URL fragment executed in the browser; fragments never reach "
                        "the server"
                    ),
                    screenshot=screenshot,
                    poc_url=target,
                    source="fragment",
                    sink=sink,
                    dom_path=str(hit.get("dom_path") or ""),
                )
            )
            return

    # -- stored XSS -------------------------------------------------------------------
    # -- Advanced feature methods (Phase 1 & 2) ----------------------------------------
    async def _test_jsonp(self, url: str) -> None:
        """Test URL for JSONP XSS vulnerabilities."""
        if not HAS_ADVANCED:
            return
        
        from xoxss.analysis.jsonp import JSONPAnalyzer as JSONPDetector
        
        detector = JSONPDetector()
        response = await self.http.get(url, cache=True)
        if response.error or not response.text:
            return

        endpoints = detector.discover_jsonp_endpoints(url, response.text, response.header("content-type", ""))
        for endpoint in endpoints:
            self.console.debug(f"JSONP endpoint found: {endpoint.url}")
            if not endpoint.callback_param or endpoint.callback_param == "inferred":
                continue  # cannot inject into an inferred callback name

            # Active same-origin test: replace the callback parameter with a
            # script payload and check whether it is reflected unescaped.
            marker = unique_token()
            payload = f"<script>alert('{marker}')</script>"
            try:
                parts = urlsplit(endpoint.url)
                query = parse_qsl(parts.query, keep_blank_values=True)
            except ValueError:
                continue
            query = [(k, payload if k == endpoint.callback_param else v) for k, v in query]
            if not any(k == endpoint.callback_param for k, _ in query):
                query.append((endpoint.callback_param, payload))
            test_url = urlunsplit(parts._replace(query=urlencode(query)))

            result = await self.http.get(
                test_url,
                test_id=self._test_id(test_url, endpoint.callback_param, "jsonp"),
                point_key=self._fingerprint_identity(
                    f"{endpoint.url}|{endpoint.callback_param}|jsonp"
                ),
            )
            if result.error or not result.text:
                continue
            # Strict evidence policy: the callback must be injected into an
            # actual JavaScript response (a real JSONP endpoint), never into an
            # HTML page that merely echoes the query string back.
            content_type = (result.header("content-type", "") or "").lower()
            if "javascript" not in content_type:
                self.console.debug(
                    f"JSONP candidate {endpoint.url} reflected into non-JS content-type "
                    f"({content_type or 'none'}); skipping"
                )
                continue
            # Raw payload present (not HTML-escaped and not URL-encoded)
            if payload in result.text and "&lt;" not in result.text[: result.text.find(payload) + len(payload) + 64]:
                self.jsonp_findings.append({
                    'url': endpoint.url,
                    'callback_param': endpoint.callback_param,
                    'evidence': f"callback parameter reflected unescaped with {payload[:48]}",
                    'poc_url': test_url,
                })
                self.console.warn(f"JSONP XSS found: {endpoint.url} - {endpoint.callback_param}")
    
    async def _analyze_csp(self, url: str) -> None:
        """Analyze CSP headers for bypass opportunities."""
        if not HAS_ADVANCED:
            return
        
        from xoxss.analysis.csp import CSPAnalyzer
        
        analyzer = CSPAnalyzer()
        response = await self.http.get(url, cache=True)
        if response.error:
            return
        
        # Extract both enforced and report-only policies.  A report-only policy
        # provides no protection, so its weaknesses are still actionable.
        csp_header = response.header("content-security-policy", "")
        report_only = response.header("content-security-policy-report-only", "")
        if not csp_header and not report_only:
            return

        policies = []
        if csp_header:
            policies.append(("enforced", csp_header))
        if report_only:
            policies.append(("report-only", report_only))

        for mode, header in policies:
            analysis = analyzer.analyze_csp(header)
            if analysis.bypass_possible or mode == "report-only":
                self.csp_issues.append({
                    'url': url,
                    'csp': header,
                    'mode': mode,
                    'issues': [f"{i.issue_type}: {i.description}" for i in analysis.issues],
                    'bypasses': [b.technique for b in analysis.bypasses],
                })
                if analysis.bypass_possible:
                    self.console.warn(
                        f"CSP bypass possible ({mode}): {url} "
                        f"[{', '.join(b.technique for b in analysis.bypasses)}]"
                    )
                elif mode == "report-only":
                    self.console.info(
                        f"CSP is report-only (not enforced): {url}", important=False
                    )

                # Suggest bypass payloads
                marker = unique_token()
                bypasses = analyzer.suggest_bypass_payloads(analysis, marker)
                for bypass in bypasses:
                    self.console.debug(f"CSP bypass suggestion: {bypass[:60]}...")

                try:
                    from xoxss.analysis.csp import CSPBypassAutomator

                    automator = CSPBypassAutomator()
                    parsed_policy = automator.parse_csp(header)
                    applicable = automator.get_applicable_bypasses(parsed_policy, marker)
                    extra_payloads = automator.generate_bypass_payloads(applicable, marker)
                    for bp in extra_payloads:
                        self.console.debug(f"Automated CSP vector: {bp[:60]}...")
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass

            # Trusted Types directive audit (--trusted-types)
            if getattr(self.args, "trusted_types", False):
                from xoxss.analysis.trusted_types import TrustedTypesAnalyzer
                tt_analysis = TrustedTypesAnalyzer().analyze_trusted_types(header)
                if tt_analysis.issues:
                    self.policy_issues.append({
                        'url': url,
                        'mode': mode,
                        'issues': [
                            f"{issue.issue_type} ({issue.severity}): {issue.description}"
                            for issue in tt_analysis.issues
                        ],
                    })
                    self.console.debug(f"Trusted Types audit: {len(tt_analysis.issues)} issue(s) on {url}")

    def _analyze_graphql(self, url: str, body: str, content_type: str) -> None:
        """Detect GraphQL endpoints and flag open introspection (--graphql)."""
        if not HAS_ADVANCED or not getattr(self.args, "graphql", False):
            return
        path = urlsplit(url).path.rstrip("/").lower()
        if ("application/json" not in content_type
                and not path.endswith(("graphql", "graphiql", "api/graphql"))):
            return
        from xoxss.analysis.graphql import GraphQLAnalyzer

        analyzer = GraphQLAnalyzer()
        try:
            if not analyzer.detect_graphql_endpoint(url, body):
                return
        except Exception as exc:
            self._detector_failed("graphql", exc, url=url)
            return
        if any(item.get("url") == url for item in self.graphql_endpoints):
            return
        introspection_open = False
        try:
            introspection_open = analyzer.check_introspection(body)
        except Exception:
            pass
        # Generate ready-to-run XSS test operations for the operator.  They are
        # intentionally not sent automatically: GraphQL mutations can change
        # state, so execution stays an explicit manual step.
        xss_queries: List[str] = []
        try:
            marker = unique_token("g", 8)
            xss_queries = [
                analyzer.test_inline_fragment_xss(marker),
                analyzer.test_subscription_xss(marker),
            ]
        except Exception as exc:
            self._detector_failed("graphql_xss", exc, url=url)
        self.graphql_endpoints.append({
            'url': url,
            'introspection': introspection_open,
            'xss_test_queries': xss_queries,
        })
        if introspection_open:
            self.console.warn(f"GraphQL introspection enabled: {url}")
        else:
            self.console.debug(f"GraphQL endpoint found: {url}")
    
    async def _analyze_cors(self, url: str) -> None:
        """Analyze CORS headers for misconfigurations."""
        if not HAS_ADVANCED:
            return
        
        from xoxss.analysis.cors import CORSAnalyzer
        
        analyzer = CORSAnalyzer()
        response = await self.http.get(url, cache=True)
        if response.error:
            return
        
        # Extract CORS headers
        cors_headers = {}
        for header, value in response.headers.items():
            if 'access-control' in header.lower():
                cors_headers[header] = value
        
        if not cors_headers:
            return
        
        analysis = analyzer.analyze_cors(cors_headers)
        if analysis.is_misconfigured:
            self.cors_issues.append({
                'url': url,
                'issues': [f"{i.issue_type}: {i.description}" for i in analysis.issues],
            })
            self.console.warn(f"CORS misconfiguration: {url}")
            
            # Check XSS exfiltration risk
            if analyzer.check_xss_data_exfiltration_risk(analysis):
                self.console.warn("  XSS data exfiltration possible via CORS")
    
    @staticmethod
    def _page_key(url: str) -> str:
        """Scheme://host/path identity for page-level analyses (query ignored)."""
        try:
            parts = urlsplit(url)
        except ValueError:
            return url
        return urlunsplit(
            (parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "", "")
        )

    def _mxss_for_point(self, point: InjectionPoint) -> Any:
        """Return the stored MXSSAnalysis for the page this point lands on."""
        if not self._mxss_analysis:
            return None
        for candidate in (point.page_url, point.url):
            if not candidate:
                continue
            analysis = self._mxss_analysis.get(self._page_key(candidate))
            if analysis is not None:
                return analysis
        return None

    def _clobber_templates_for_point(self, point: InjectionPoint) -> List[str]:
        """Clobbering payload templates for properties exposed by this page."""
        if not self._clobber_props:
            return []
        props: set = set()
        for candidate in (point.page_url, point.url):
            if candidate:
                props |= self._clobber_props.get(self._page_key(candidate), set())
        if not props:
            return []
        try:
            from xoxss.analysis.dom_clobbering import DOMClobberingDetector

            detector = DOMClobberingDetector()
            return [
                detector.generate_clobbering_payload(prop, "{t}")
                for prop in sorted(props)[:5]
            ]
        except Exception as exc:
            self._detector_failed("dom_clobbering", exc, stage="payload generation")
            return []

    async def _detect_mxss(self, url: str, js_content: str) -> None:
        """Detect mutation XSS vulnerabilities."""
        if not HAS_ADVANCED:
            return
        
        from xoxss.analysis.mxss import MXSSDetector
        
        detector = MXSSDetector()
        analysis = detector.detect_mutation_xss(js_content, url)
        
        if analysis.has_mutation_xss:
            self._mxss_analysis[self._page_key(url)] = analysis
            self.mxss_findings.append({
                'url': url,
                'sanitizer': analysis.sanitizer or 'unknown',
                'version': analysis.version or 'unknown',
                'vulnerable': analysis.vulnerable,
                'contexts': analysis.contexts,
            })
            self.console.warn(f"Mutation XSS possible: {url} - {analysis.sanitizer} {analysis.version}")

            # Generate test payloads
            marker = unique_token()
            payloads = detector.generate_test_payloads(analysis, marker)
            for payload in payloads[:3]:
                self.console.debug(f"mXSS test payload: {payload[:80]}...")

            # Static detection only — record as a low-confidence lead.  mXSS
            # confirmation requires a DOM-mutation browser probe, which needs
            # an injection point this content-level check does not have.
            cve_text = ", ".join(analysis.cve_ids) if analysis.cve_ids else "none"
            digest = hashlib.sha1(f"mxss|{url}|{analysis.sanitizer}|{analysis.version}".encode()).hexdigest()[:10]
            self.add_finding(
                Finding(
                    kind="Mutation XSS (static)",
                    url=url,
                    parameter="n/a",
                    method="GET",
                    payload=(payloads[0] if payloads else "")[:300],
                    evidence=(
                        f"{analysis.sanitizer or 'unknown'} {analysis.version or ''} "
                        f"sanitizer with mutation-prone contexts: "
                        f"{', '.join(analysis.contexts) or 'generic'}"
                    )[:500],
                    confidence="low",
                    confidence_rationale=(
                        "Static sanitizer/version and mutation-context match; "
                        "DOM mutation was not verified in a browser."
                    ),
                    context="mxss",
                    detail=(
                        f"vulnerable_version={analysis.vulnerable}; "
                        f"cves={cve_text}; contexts={', '.join(analysis.contexts)}"
                    )[:500],
                    subkey=f"mxss:{digest}",
                    tags=["mxss", "dom", "static"],
                    source="mxss",
                    sink=str(analysis.sanitizer or "sanitizer"),
                )
            )
    
    async def _detect_proto_pollution(self, url: str, js_content: str) -> None:
        """Detect prototype pollution vulnerabilities."""
        if not HAS_ADVANCED:
            return
        
        from xoxss.analysis.proto_pollution import PrototypePollutionDetector
        
        detector = PrototypePollutionDetector()
        analysis = detector.detect_prototype_pollution(js_content, url)
        
        if analysis.has_pollution_sources:
            if not any(item.get("url") == url for item in self.proto_pollution_findings):
                self.proto_pollution_findings.append({
                    'url': url,
                    'frameworks': analysis.frameworks,
                    'pollution_sources': [source.value for source in analysis.pollution_sources],
                    'has_gadget_chains': analysis.has_gadget_chains,
                })
                self.console.warn(f"Prototype pollution sources found: {url}")
            # Static source-pattern match — low-confidence lead only; gadget
            # reachability was not verified.
            sources_text = ", ".join(
                str(getattr(s, "value", s)) for s in analysis.pollution_sources
            )
            digest = hashlib.sha1(
                f"proto|{url}|{sources_text}".encode("utf-8", "replace")
            ).hexdigest()[:10]
            self.add_finding(
                Finding(
                    kind="Prototype pollution (static)",
                    url=url,
                    parameter="n/a",
                    method="GET",
                    payload="",
                    evidence=(
                        f"pollution sources: {sources_text}; "
                        f"frameworks: {', '.join(analysis.frameworks) or 'none'}"
                    )[:500],
                    confidence="low",
                    confidence_rationale=(
                        "Static pollution-source pattern match; gadget chain "
                        "execution was not verified."
                    ),
                    context="prototype_pollution",
                    detail=(
                        f"gadget_chains={analysis.has_gadget_chains}; "
                        f"sources={sources_text}"
                    )[:500],
                    subkey=f"proto:{digest}",
                    tags=["prototype_pollution", "dom", "static"],
                    source="proto_pollution",
                    sink="prototype_pollution",
                )
            )
            self.console.debug(
                "Proto hints: "
                + ", ".join(source.value for source in analysis.pollution_sources)
                + " | frameworks: "
                + (", ".join(analysis.frameworks) or "none")
            )
    
    # -- stored XSS -------------------------------------------------------------------
    async def _test_stored_candidate(
        self,
        point: InjectionPoint,
        payload: str,
        payload_token: str,
        result: HttpResponse,
        payload_info: ReflectionInfo,
        point_context: str = "",
    ) -> bool:
        """Persist one payload and verify it executes on a re-rendered page.

        Adds the finding (confirmed when execution is observed, an opt-in low
        lead otherwise) and returns ``True`` when the caller should stop
        testing this point.  A persisted-but-inert payload returns ``False``
        so the normal reflection loop continues.
        """
        # A failed persistence check must not poison later payloads on the same
        # point: the first candidate can be filtered while a later one is stored
        # and executed.  Retry a bounded number of times per point.
        self._stored_attempts[point.key()] = self._stored_attempts.get(point.key(), 0) + 1
        stored_page = await self.check_stored(point, payload_token, payload)
        if not stored_page:
            return False

        _, stored_poc_command = self.poc_for_point(point, payload)
        stored_response = getattr(self, "_stored_hit_response", None)
        stored_info = getattr(self, "_stored_hit_info", None)
        evidence_fields = self.evidence_from_response(result, payload_token, point.param)
        if stored_response is not None:
            evidence_fields["response_status"] = int(stored_response.status or 0)
            evidence_fields["response_excerpt"] = response_excerpt(
                stored_response.text, payload_token
            )

        # Optional cross-session check: re-fetch the stored page with a second
        # identity's Cookie header.  A payload that still renders executable
        # under a different session is a stronger stored-XSS claim; a miss is
        # inconclusive (the page may simply require authentication).
        stored_cross_session: Optional[bool] = None
        alt_cookies = str(getattr(self.args, "stored_alt_session", "") or "").strip()
        if alt_cookies and stored_page:
            try:
                alt = await self.http.get(
                    stored_page,
                    headers={"Cookie": alt_cookies},
                    cache=False,
                )
                if (
                    not alt.error
                    and alt.text
                    and not (alt.status and alt.status >= 400)
                    and (payload_token in alt.text or payload in alt.text)
                ):
                    alt_info = analyze_reflection(
                        alt.text,
                        payload_token,
                        payload,
                        alt.header("content-type", ""),
                    )
                    stored_cross_session = bool(
                        alt_info.reflected and alt_info.executable
                    )
                else:
                    stored_cross_session = False
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed("stored_alt_session", exc, url=stored_page)
                stored_cross_session = None

        # Execution verification in browser for stored XSS: never report as
        # high/confirmed without verifying execution in a browser.
        stored_executed = False
        stored_screenshot = ""
        stored_stable = bool(getattr(self, "_stored_hit_stable", False))
        stability_note = (
            "reflection stable across two independent fetches"
            if stored_stable
            else "reflection observed on a single fetch (stability unconfirmed)"
        )
        if stored_cross_session is True:
            session_note = "renders under a second session (cross-session stored XSS)"
        elif stored_cross_session is False:
            session_note = "did not render under the alternate session (inconclusive)"
        else:
            session_note = "alternate-session check not performed"
        stored_evidence = (
            f"payload persisted and re-rendered on {stored_page} "
            f"({stability_note}; {session_note})"
        )
        stored_dialog_text = ""

        if self.pool is not None and self.pool.engines and self.args.confirm != "http":
            try:
                async with self.pool.borrow() as browser:
                    self.stats.browser_checks += 1
                    await browser.navigate(stored_page)
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        browser_data = await browser.collect()
                        raw_dialogs = [
                            str(d)
                            for d in (
                                browser_data.get("dialogs", [])
                                + browser_data.get("alerts", [])
                            )
                            if d is not None
                        ]
                        for dialog in raw_dialogs:
                            if payload_token in dialog:
                                stored_dialog_text = dialog
                                break
                        hit = match_token(browser_data, payload_token)
                        if (hit and hit.get("executed") == "yes") or stored_dialog_text:
                            stored_executed = True
                            stored_evidence = (
                                hit.get("evidence", "")
                                if hit
                                else f"dialog: {stored_dialog_text}"
                            )
                            break
                        await asyncio.sleep(0.25)

                    if stored_executed:
                        target_path = self.screenshot_dir / f"stored-{payload_token}.png"
                        stored_screenshot = await browser.screenshot(str(target_path))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._detector_failed(
                    "stored_browser", exc, stage="browser validation", url=stored_page
                )

        if stored_executed:
            self.add_finding(
                Finding(
                    kind="Stored XSS (confirmed)",
                    url=stored_page,
                    parameter=point.param,
                    method="POST",
                    payload=payload,
                    evidence=stored_evidence,
                    confidence="confirmed",
                    confidence_rationale=(
                        "Persistence verified and JavaScript execution confirmed in browser: "
                        "marker dialog/sink observed."
                        + (
                            " Payload also rendered executable under a second session."
                            if stored_cross_session is True
                            else ""
                        )
                    ),
                    context=point_context
                    or (stored_info.context if stored_info else payload_info.context),
                    detail="Persistence and execution confirmed in headless browser",
                    screenshot=stored_screenshot,
                    poc_url=stored_page,
                    poc_command=stored_poc_command,
                    poc_html=build_form_html_poc(point, payload),
                    char_matrix=dict(point.extra.get("char_matrix") or {}),
                    source="stored",
                    **evidence_fields,
                )
            )
            self._stored_checked.add(point.key())
            return True
        persistence_is_executable = bool(
            stored_info is not None and stored_info.executable
        )
        if persistence_is_executable and stored_stable:
            # The payload survived two independent fetches in an executable
            # HTML context.  That is durable stored input, even when this
            # browser run did not observe the handler fire (for example a
            # CSP-blocked inline script).  Report it as stored evidence, never
            # as "Reflected XSS".
            self.add_finding(
                Finding(
                    kind="Stored XSS (persistence verified)",
                    url=stored_page,
                    parameter=point.param,
                    method="POST",
                    payload=payload,
                    evidence=(
                        f"payload persisted in executable context on {stored_page} "
                        f"({stability_note}; {session_note}); execution not observed "
                        "in this browser session"
                    ),
                    confidence="medium",
                    confidence_rationale=(
                        "Persistence verified over HTTP in executable HTML context "
                        f"({stability_note}), but browser execution was not observed. "
                        "Treat as stored-XSS evidence and confirm manually."
                    ),
                    context=point_context
                    or (stored_info.context if stored_info else payload_info.context),
                    detail=(
                        "Persistence verified over HTTP; execution not confirmed in "
                        "browser. Reported as stored evidence, not reflected XSS."
                    ),
                    poc_url=stored_page,
                    poc_command=stored_poc_command,
                    poc_html=build_form_html_poc(point, payload),
                    char_matrix=dict(point.extra.get("char_matrix") or {}),
                    source="stored",
                    **evidence_fields,
                )
            )
            self._stored_checked.add(point.key())
            return True

        if getattr(self.args, "report_reflections", False):
            # Surface only as a low-confidence lead when explicitly requested.
            self.add_finding(
                Finding(
                    kind="Stored XSS (unconfirmed persistence)",
                    url=stored_page,
                    parameter=point.param,
                    method="POST",
                    payload=payload,
                    evidence=(
                        f"payload persisted in executable context on {stored_page} "
                        "(execution not observed)"
                    ),
                    confidence="low",
                    confidence_rationale=(
                        "Persistence verified over HTTP in executable HTML context "
                        f"({stability_note}), but browser execution was not observed."
                    ),
                    context=point_context
                    or (stored_info.context if stored_info else payload_info.context),
                    detail="Persistence verified over HTTP; execution not confirmed in browser",
                    poc_url=stored_page,
                    poc_command=stored_poc_command,
                    poc_html=build_form_html_poc(point, payload),
                    char_matrix=dict(point.extra.get("char_matrix") or {}),
                    source="stored",
                    **evidence_fields,
                )
            )
            return True

        self.console.debug(
            f"Stored candidate persisted on {stored_page} but execution was not "
            "observed in browser; dropped false positive."
        )
        return False

    async def check_stored(self, point: InjectionPoint, token: str, payload: str) -> Optional[str]:
        if not self.args.stored:
            return None
        self._stored_hit_response = None
        self._stored_hit_info = None
        self._stored_hit_stable = False
        candidates: List[str] = []
        if point.page_url:
            candidates.append(point.page_url)
        candidates.extend(self.state.extra.get("discovered", [])[: self.args.stored_pages])
        candidates.extend(sorted(self.state.scanned)[: self.args.stored_pages])
        seen: Set[str] = set()
        for page in candidates[: self.args.stored_pages]:
            normalized = normalize_url(page)
            if normalized in seen:
                continue
            seen.add(normalized)
            # A candidate URL that already carries the token/payload would
            # reflect it trivially — that is request reflection, not
            # server-side persistence.
            if token in page or payload in page:
                continue
            response = await self.http.get(
                page,
                cache=False,
                test_id=self._test_id(page, point.param, "stored"),
                point_key=self._candidate_id_for_point(point),
            )
            if response.error or not response.text:
                continue
            # Gate 1: Drop error responses (4xx, 5xx) that merely reflect parameters
            if response.status and response.status >= 400:
                continue
            # Gate 2: Drop non-HTML responses (JSON, plain text, XML)
            content_type = response.header("content-type", "").lower()
            if not content_type.startswith(("text/html", "application/xhtml+xml")):
                continue
            # Gate 3: Verify reflection and executability (escaped or dead-zone reflections are rejected)
            if token in response.text or payload in response.text:
                stored_info = analyze_reflection(response.text, token, payload, content_type)
                if not stored_info.reflected or not stored_info.executable:
                    continue
                # Stability re-check: fetch the page once more and require the
                # same executable reflection.  A payload that only appears on
                # one fetch is more likely a transient/cache artifact than
                # durable server-side storage.
                stable = False
                try:
                    confirm = await self.http.get(
                        page,
                        cache=False,
                        test_id=self._test_id(page, point.param, "stored_confirm"),
                        point_key=self._candidate_id_for_point(point),
                        confirmation=True,
                    )
                    if (
                        not confirm.error
                        and confirm.text
                        and not (confirm.status and confirm.status >= 400)
                        and (token in confirm.text or payload in confirm.text)
                    ):
                        confirm_info = analyze_reflection(
                            confirm.text, token, payload,
                            confirm.header("content-type", ""),
                        )
                        stable = bool(
                            confirm_info.reflected and confirm_info.executable
                        )
                except asyncio.CancelledError:
                    raise
                except Exception:
                    stable = False
                self._stored_hit_response = response
                self._stored_hit_info = stored_info
                self._stored_hit_stable = stable
                return page
        return None

    # -- summary ----------------------------------------------------------------------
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

    def _detector_failed(
        self,
        detector: str,
        error: Any,
        *,
        stage: str = "",
        url: str = "",
    ) -> None:
        """Record a detector exception so it cannot pass for a clean result."""
        failure = self.diagnostics.record(detector, error, stage=stage, url=url)
        self.console.debug(f"{detector} {stage or 'analysis'} failed: {failure.error}")

    # -- reports ----------------------------------------------------------------------
    @property
    def report_findings(self) -> List[Finding]:
        """Findings visible in reports after the optional confidence floor.

        ``--min-confidence`` filters report output only — collection, dedupe,
        stats and ``--fail-on`` exit behavior still see every finding.
        """
        floor_name = str(getattr(self.args, "min_confidence", "") or "").strip().lower()
        if floor_name in ("", "any", "low"):
            return self.findings
        floor = CONFIDENCE_RANK.get(floor_name, 0)
        return [
            finding
            for finding in self.findings
            if CONFIDENCE_RANK.get(str(finding.confidence or "low").lower(), 0) >= floor
        ]

    def write_reports(self) -> None:
        formats = [item.strip().lower() for item in str(self.args.report).split(",") if item.strip()]
        if "none" in formats or not formats:
            return
        if "all" in formats:
            formats = ["json", "md", "html", "sarif", "compliance", "collab"]
        report_dir = Path(self.args.report_dir)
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
                    write_json_report(path, self)
                elif fmt == "md":
                    write_markdown_report(path, self)
                elif fmt == "sarif":
                    write_sarif_report(path, self)
                elif fmt == "compliance":
                    write_compliance_report(path, self)
                elif fmt == "collab":
                    write_collaboration_report(path, self)
                else:
                    write_html_report(path, self)
                written.append(str(path))
                latest = report_dir / f"xoxss-{host}-{tag}-latest.{suffix}"
                try:
                    shutil.copyfile(path, latest)
                except OSError:
                    pass
            except Exception as exc:
                self.console.warn(f"Failed to write {fmt} report: {exc}")

        if written:
            self.console.info("Reports: " + ", ".join(written), important=False)

# --------------------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------------------


def payload_for_kind(kind: str) -> str:
    if kind == "html":
        return '<img src=x onerror="/* XOX$$ marker */">'
    return "/* XOX$$ JavaScript marker */"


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
# CLI
# --------------------------------------------------------------------------------------

# God-mode preset lives in :mod:`xoxss.god_mode` and is re-exported above
# as ``apply_god_preset`` / ``_god_browser_choice`` / ``_locate_browser``.

def build_parser() -> argparse.ArgumentParser:
    """Compatibility wrapper around the dedicated CLI parser module."""
    return _build_cli_parser(APP_NAME, VERSION, DEFAULT_STATE_DIR, USER_AGENT, TAMPERS.keys())


from xoxss.cli_display import (  # noqa: E402
    print_encoders as print_encoders,
    print_payload_catalog as print_payload_catalog,
    print_payloads as print_payloads,
    print_tampers as print_tampers,
)


def run_doctor(console: Console, args: argparse.Namespace) -> int:
    """Report whether this installation can run the requested features."""
    return _run_doctor_impl(
        console,
        args,
        has_recon=HAS_RECON,
        recon_error=str(globals().get("_RECON_IMPORT_ERROR", "")),
    )



def install_uvloop() -> None:
    # uvloop's DNS path can leave an unobserved getaddrinfo exception on
    # Python 3.14 when DNS is temporarily unavailable. Keep asyncio's native
    # loop there until uvloop's 3.14 resolver behavior is reliable.
    if sys.platform == "win32" or sys.version_info >= (3, 14):
        return
    try:
        import uvloop  # type: ignore

        uvloop.install()
    except Exception:
        pass


def gather_targets(args: argparse.Namespace, console: Console) -> Optional[List[str]]:
    """Read targets from arguments, ``--target-list`` or a piped stdin stream."""
    targets: List[str] = []
    if args.target_list:
        try:
            with open(args.target_list, "r", encoding="utf-8-sig", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
        except OSError as exc:
            console.error(f"Cannot read target list {args.target_list}: {exc}")
            return None
    targets.extend(args.target or [])

    if not targets and not sys.stdin.isatty():
        try:
            targets.extend(
                line.strip()
                for line in sys.stdin
                if line.strip() and not line.lstrip().startswith("#")
            )
            if targets:
                console.info(f"Read {len(targets)} target(s) from stdin", important=False)
        except OSError as exc:
            console.error(f"Cannot read targets from stdin: {exc}")
            return None

    unique_targets: List[str] = []
    seen_targets: Set[str] = set()
    for target in targets:
        cleaned = target.strip()
        key = cleaned.lower().rstrip("/")
        if cleaned and key not in seen_targets:
            seen_targets.add(key)
            unique_targets.append(cleaned)
    return unique_targets


# Stateless "mass" mode: one request per parameter, no crawl, no browser, no state.
# Payloads use the same quote-free marker as the full scanner so a hit is still
# distinguishable from a benign reflection, but the check stays substring-based.
MASS_PAYLOADS: Tuple[str, ...] = (
    "<script>{m}</script>",
    '\"><img src=x onerror={m}>',
    "'>\"><svg onload={m}>",
    "javascript:{m}//",
)

MASS_PARAMETERS: Tuple[str, ...] = (
    "q",
    "s",
    "search",
    "query",
    "id",
    "pagina",
    "page",
    "lang",
    "callback",
    "url",
    "redirect",
    "next",
)




async def run_mass(args: argparse.Namespace, console: Console) -> Tuple[int, int]:
    """Fast reflected-XSS sweep for very large URL lists.

    Deliberately narrow: existing query parameters are rewritten one at a time,
    URLs without a query get a short list of common parameter names, and only
    HTTP evidence is collected.  This is the path for tens of thousands of URLs;
    the full scanner remains the path for browser-confirmed findings.
    """
    targets = gather_targets(args, console)
    if targets is None:
        return 1, 0
    if not targets:
        console.error("No target supplied. Run with --help for usage.")
        return 1, 0

    stats = ScanStats(urls_total=len(targets))
    engine = PayloadEngine(
        console,
        args.payload_file,
        remote_files=getattr(args, "payload_files", None),
        corpus_dirs=getattr(args, "payload_dir", None),
        lazy_payloads=getattr(args, "lazy_payloads", True),
        catalog_payloads=getattr(args, "payload_catalog", True),
    )
    scopes = [
        Scope(target, args.allow_subdomains, args.include, args.exclude)
        for target in targets
    ]
    http = HttpEngine(
        console,
        stats,
        headers=XSSScanner._parse_headers(args.headers),
        cookies=XSSScanner._parse_cookies(args.cookies, getattr(args, "cookie_file", None)),
        timeout=args.timeout,
        retries=args.retries,
        rate=args.rate_limit,
        concurrency=args.concurrency,
        proxy=args.proxy,
        insecure=args.insecure,
        redirect_scope=lambda candidate: any(scope.in_scope(candidate) for scope in scopes),
        max_response_bytes=getattr(args, "max_response_bytes", 5 * 1024 * 1024),
        cache_url=getattr(args, "cache_url", ""),
        cache_ttl=getattr(args, "cache_ttl", 60.0),
        cache_size=getattr(args, "cache_size", 512),
        http2=getattr(args, "http2", False),
        impersonate=getattr(args, "impersonate", None),
    )
    custom_params = [
        item.strip()
        for item in str(getattr(args, "mass_params", "") or "").split(",")
        if item.strip()
    ]
    fallback_params = custom_params or list(MASS_PARAMETERS)
    payload_budget = max(1, int(getattr(args, "mass_payloads", 4) or 4))
    templates = list(MASS_PAYLOADS)[:payload_budget]
    if len(templates) < payload_budget:
        templates.extend(engine.payloads_for("generic", limit=payload_budget - len(templates)))
    templates = list(dict.fromkeys(templates))

    jsonl_path = getattr(args, "jsonl", None)
    jsonl_handle = None
    if jsonl_path:
        try:
            Path(jsonl_path).parent.mkdir(parents=True, exist_ok=True)
            # Findings stream to a local operator file; each append is a
            # line-buffered write (microseconds on local disk) and awaiting a
            # worker thread per finding would serialise the scan hot path.
            jsonl_handle = open(jsonl_path, "a", encoding="utf-8")  # noqa: ASYNC230
        except OSError as exc:
            console.error(f"Cannot write JSONL output {jsonl_path}: {exc}")
            return 1, 0

    actionable = 0
    lock = asyncio.Lock()

    def emit(finding: Finding) -> None:
        nonlocal actionable
        stats.findings += 1
        if finding.confidence in ("confirmed", "high"):
            actionable += 1
        if jsonl_handle is not None:
            jsonl_handle.write(json.dumps(finding.to_dict(), ensure_ascii=False) + "\n")
            jsonl_handle.flush()

    async def sweep(url: str) -> None:
        if not re.match(r"^https?://", url, re.IGNORECASE):
            url = "http://" + url
        parts = urlsplit(url)
        params = [name for name, _value in parse_qsl(parts.query, keep_blank_values=True)]
        if not params:
            params = fallback_params[:6]
        for param in dict.fromkeys(params):
            for template in templates:
                token = unique_token("m", 8)
                payload = engine.render(template, token, "html")
                payload = apply_tamper(payload, getattr(args, "tamper", None))
                chain = getattr(args, "encoder", None) or []
                if chain and HAS_RECON and apply_encoder_chain is not None:
                    payload = apply_encoder_chain(payload, chain)
                probe_url = replace_query_param(url, param, payload)
                response = await http.get(probe_url, cache=False)
                if response.error or not response.text:
                    continue
                content_type = response.header("content-type", "")
                info = analyze_reflection(
                    response.text, token, payload, content_type
                )
                if not http_executable(info, content_type):
                    # Mass mode never launches a browser, so a candidate that
                    # cannot execute as a document (JSON, text/plain, dead zone)
                    # would be an inflated find.
                    continue
                finding = Finding(
                    kind="Reflected XSS (HTTP evidence)",
                    url=probe_url,
                    parameter=param,
                    method="GET",
                    payload=payload,
                    evidence=f"marker reflected unescaped ({info.detail})",
                    confidence="high",
                    confidence_rationale=(
                        "Delimiters survived verbatim in an executable context; mass mode "
                        "does not attempt browser confirmation."
                    ),
                    context=info.context,
                    detail="mass mode: browser confirmation not attempted",
                    tags=["mass"],
                    subkey=param,
                    source="query",
                    poc_url=probe_url,
                    request=response.request_dict(param),
                    response_status=response.status or 0,
                    response_excerpt=response_excerpt(response.text, token),
                )
                async with lock:
                    console.finding(finding)
                    emit(finding)
                break

    try:
        await http.start()
        semaphore = asyncio.Semaphore(max(1, args.concurrency))

        async def worker(target: str) -> None:
            async with semaphore:
                try:
                    await sweep(target)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    console.debug(f"mass: {target}: {exc}")
                finally:
                    stats.urls_done += 1
                    if stats.urls_done % 500 == 0:
                        console.info(
                            f"mass: {stats.urls_done}/{len(targets)} URLs, "
                            f"{stats.findings} finding(s)",
                            important=False,
                        )

        await asyncio.gather(*(worker(target) for target in targets))
        console.info(
            f"mass complete: {stats.urls_done} URL(s), {stats.requests} request(s), "
            f"{actionable} actionable finding(s)",
            important=True,
        )
    finally:
        await http.close()
        if jsonl_handle is not None:
            jsonl_handle.close()
    return 0, actionable


def _build_param_http(
    args: argparse.Namespace,
    console: Console,
    stats: ScanStats,
    scopes: Sequence[Scope],
) -> HttpEngine:
    """HTTP engine used by the standalone parameter-audit mode."""
    return HttpEngine(
        console,
        stats,
        headers=XSSScanner._parse_headers(args.headers),
        cookies=XSSScanner._parse_cookies(args.cookies, getattr(args, "cookie_file", None)),
        timeout=args.timeout,
        retries=args.retries,
        rate=args.rate_limit,
        concurrency=args.concurrency,
        proxy=args.proxy,
        insecure=args.insecure,
        redirect_scope=lambda candidate: any(scope.in_scope(candidate) for scope in scopes),
        max_response_bytes=getattr(args, "max_response_bytes", 5 * 1024 * 1024),
        cache_url=getattr(args, "cache_url", ""),
        cache_ttl=getattr(args, "cache_ttl", 60.0),
        cache_size=getattr(args, "cache_size", 512),
        http2=getattr(args, "http2", False),
        impersonate=getattr(args, "impersonate", None),
    )


def _param_audit_source(args: argparse.Namespace, console: Console) -> str:
    source = args.param_source or (
        "none" if (args.param_input or args.param_data) else "wayback"
    )
    if source in ("passive", "both") and not HAS_RECON:
        console.warn(
            "Passive URL collection is unavailable; scanning the supplied targets only"
        )
        source = "wayback" if source == "both" else "none"
    return source


async def _read_param_input(
    args: argparse.Namespace, console: Console
) -> Optional[List[str]]:
    if not args.param_input:
        return []
    try:
        text = await asyncio.to_thread(
            Path(args.param_input).read_text,
            encoding="utf-8-sig",
            errors="replace",
        )
    except OSError as exc:
        console.error(f"Cannot read --param-input {args.param_input}: {exc}")
        return None
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _param_domain(target: str, require_recon: bool = False) -> Optional[str]:
    host = (
        urlsplit(target if "://" in target else "http://" + target).hostname or ""
    ).lower()
    if not host:
        return None
    domain = host
    if root_domain is not None and (HAS_RECON or not require_recon):
        try:
            domain = root_domain(host) or host
        except Exception:
            domain = host
    return domain


async def _collect_param_seeds(
    args: argparse.Namespace,
    console: Console,
    targets: Sequence[str],
    http: HttpEngine,
    harvester: Any,
) -> Tuple[Optional[List[str]], List[str], str]:
    """Gather candidate URLs for the audit; ``None`` means the input failed."""
    seed_urls: List[str] = []
    source_errors: List[str] = []
    source = _param_audit_source(args, console)

    from_input = await _read_param_input(args, console)
    if from_input is None:
        return None, source_errors, source
    seed_urls.extend(from_input)

    for target in targets:
        candidate_target = (
            target
            if target.lower().startswith(("http://", "https://"))
            else "http://" + target
        )
        seed_urls.append(candidate_target)

    if source in ("wayback", "both"):
        seed_urls.extend(
            await _collect_wayback_seeds(args, console, targets, harvester)
        )

    if source in ("passive", "both") and HAS_RECON and PassiveURLCollector is not None:
        for target in targets:
            domain = _param_domain(target)
            if domain is None:
                continue
            try:
                collected = await PassiveURLCollector(
                    http,
                    console,
                    timeout=max(10.0, args.timeout * 2),
                    limit=max(1, args.param_limit),
                ).collect(domain)
                seed_urls.extend(collected.urls)
                source_errors.extend(collected.errors)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                source_errors.append(f"{domain}: {exc}"[:300])

    return seed_urls, source_errors, source


async def _collect_wayback_seeds(
    args: argparse.Namespace,
    console: Console,
    targets: Sequence[str],
    harvester: Any,
) -> List[str]:
    seeds: List[str] = []
    attempted = 0
    found_count = 0
    for target in targets:
        domain = _param_domain(target, require_recon=True)
        if domain is None:
            continue
        attempted += 1
        found = await harvester.wayback(
            domain, include_subdomains=bool(args.param_subs)
        )
        found_count += len(found)
        seeds.extend(found)
    if attempted and not found_count:
        console.warn(
            "Wayback returned no URLs for the target, or the CDX API is unavailable; "
            "use --param-input with a URL list to audit offline."
        )
    return seeds


def _param_report_from_args(
    args: argparse.Namespace,
    console: Console,
    seed_urls: Sequence[str],
    harvester: Any,
    source_errors: Sequence[str],
) -> Optional[Any]:
    if args.param_data:
        # Accept either URL-encoded form data or a JSON object on the first seed.
        if not seed_urls:
            console.error("--param-data requires at least one target URL")
            return None
        try:
            json_data = json.loads(args.param_data)
        except Exception:
            json_data = None
        if isinstance(json_data, dict):
            assert ReflectionProbe is not None
            paths = ReflectionProbe._json_leaf_paths(json_data)
            report = harvester.from_names(seed_urls[0], paths, source="json-post")
        else:
            try:
                pairs = parse_qsl(args.param_data, keep_blank_values=True)
            except Exception:
                pairs = []
            if not pairs:
                console.error(
                    "--param-data must be a form body such as 'user=test&pass=test' "
                    "or a JSON object such as '{\"user\":\"test\"}'"
                )
                return None
            report = harvester.from_pairs(seed_urls[0], pairs, source="post")
    else:
        report = harvester.harvest(seed_urls, domain="", source="audit")
    report.errors.extend(source_errors)
    return report


def _print_param_results(
    args: argparse.Namespace,
    console: Console,
    report: Any,
    candidates: Sequence[Any],
    reflected: Sequence[Any],
) -> None:
    console.info(
        f"Parameter audit: {len(report.urls)} URL(s), {len(candidates)} parameter(s), "
        f"{len(reflected)} reflecting",
        important=True,
    )
    for candidate in candidates:
        if args.quiet and not candidate.reflected:
            continue
        if candidate.reflected:
            console.ok(
                f"reflected: {candidate.name} "
                f"(risk={candidate.risk}, hits={candidate.count}, "
                f"context={candidate.context or 'unknown'})",
                important=True,
            )
        else:
            console.raw(
                f"  candidate: {candidate.name} "
                f"(risk={candidate.risk}, hits={candidate.count})"
            )
        if candidate.reflected and candidate.probe_url:
            console.raw(f"      {candidate.probe_url}")
        if args.verbose and candidate.evidence:
            console.raw(f"      {candidate.evidence}")


async def _write_param_outputs(
    args: argparse.Namespace,
    console: Console,
    targets: Sequence[str],
    source: str,
    stats: ScanStats,
    candidates: Sequence[Any],
    report: Any,
) -> None:
    audit_payload: Dict[str, Any] = {
        "tool": APP_NAME,
        "version": VERSION,
        "mode": "param-audit",
        "finished": datetime.now(timezone.utc).isoformat(),
        "targets": list(targets),
        "source": source,
        "stats": asdict(stats),
        "candidates": [candidate.to_dict() for candidate in candidates],
        "errors": report.errors,
    }
    if args.param_output:
        output_path = Path(args.param_output)
        try:
            await asyncio.to_thread(output_path.parent.mkdir, parents=True, exist_ok=True)
            await asyncio.to_thread(
                output_path.write_text,
                json.dumps(audit_payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            console.info(
                f"Parameter audit JSON written to {output_path}", important=False
            )
        except OSError as exc:
            console.warn(f"Cannot write parameter audit report {output_path}: {exc}")

    if args.jsonl:
        try:
            jsonl_path = Path(args.jsonl)
            await asyncio.to_thread(jsonl_path.parent.mkdir, parents=True, exist_ok=True)
            lines = "".join(
                json.dumps(candidate.to_dict(), ensure_ascii=False) + "\n"
                for candidate in candidates
            )

            def append_lines() -> None:
                with jsonl_path.open("a", encoding="utf-8") as handle:
                    handle.write(lines)

            await asyncio.to_thread(append_lines)
            console.info(
                f"Parameter audit JSONL written to {jsonl_path}", important=False
            )
        except OSError as exc:
            console.warn(f"Cannot write parameter audit JSONL {args.jsonl}: {exc}")


async def run_param_audit(args: argparse.Namespace, console: Console) -> Tuple[int, int]:
    """Collect candidate parameters (collector style) and probe reflection (Gxss style).

    This mode is intentionally independent from the full scanner: it performs no
    crawling, browser work, payload download or checkpointing.  It harvests URLs
    from Wayback (or an input file), extracts parameter names, then substitutes a
    unique marker into exactly one parameter per request and checks the response.
    """
    if not HAS_PARAM_AUDIT:
        console.error(
            "Parameter-audit modules failed to import: "
            + str(globals().get("_PARAM_IMPORT_ERROR", "unknown error"))
        )
        return 1, 0
    assert ParameterHarvester is not None and ReflectionProbe is not None

    targets = gather_targets(args, console)
    if targets is None:
        return 1, 0
    if not targets:
        console.error("No target supplied. Run with --help for usage.")
        return 1, 0

    stats = ScanStats(urls_total=len(targets))
    scopes = [
        Scope(target, args.allow_subdomains, args.include, args.exclude)
        for target in targets
    ]
    http = _build_param_http(args, console, stats, scopes)
    harvester = ParameterHarvester(
        http, console, limit=max(1, args.param_limit), timeout=max(10.0, args.timeout * 2)
    )
    probe = ReflectionProbe(
        http,
        console,
        marker=args.param_marker,
        concurrency=max(1, args.concurrency),
        batch_size=min(100, max(1, int(getattr(args, "param_batch_size", 100)))),
    )

    try:
        seed_urls, source_errors, source = await _collect_param_seeds(
            args, console, targets, http, harvester
        )
    finally:
        await http.close()
    if seed_urls is None:
        return 1, 0

    report = _param_report_from_args(
        args, console, seed_urls, harvester, source_errors
    )
    if report is None:
        return 1, 0

    if not report.candidates:
        console.warn(
            "No query parameters found. Supply URLs with parameters via --param-input, "
            "use --param-source passive, or pass a target URL with a query string."
        )
        return 0, 0

    max_checks = max(1, int(args.param_max_checks or 10000))
    candidates = report.candidates[:max_checks]
    # The HTTP engine was closed after harvesting; reopen it for the probe pass
    # so the session lifetime stays explicit and testable.
    http = _build_param_http(args, console, stats, scopes)
    probe.http = http
    try:
        candidates = await probe.probe_candidates(candidates, data=args.param_data or "")
    finally:
        await http.close()

    stats.passive_urls = len(report.urls)
    stats.discovered_params = len(report.candidates)
    reflected = [candidate for candidate in candidates if candidate.reflected]
    candidates.sort(key=lambda item: (not item.reflected, -item.count, item.name))

    _print_param_results(args, console, report, candidates, reflected)
    await _write_param_outputs(args, console, targets, source, stats, candidates, report)
    return 0, len(reflected)


async def run_targets(args: argparse.Namespace, console: Console) -> Tuple[int, int]:
    actionable = 0
    targets = gather_targets(args, console)
    if targets is None:
        return 1, 0

    if not targets:
        console.error("No target supplied. Run with --help for usage.")
        return 1, 0

    for index, target in enumerate(targets, 1):
        if len(targets) > 1:
            console.raw("")
            console.info(f"[{index}/{len(targets)}] {target}")
        scanner = XSSScanner(target, args, console)
        console.event("target_started", target=scanner.target, index=index, total=len(targets))
        try:
            findings = await scanner.run()
            # Blind injections are recorded immediately but only become real
            # findings after an out-of-band callback.  Don't let them fail CI.
            actionable += sum(1 for finding in findings if finding.confidence in ("confirmed", "high"))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            console.event("target_failed", target=scanner.target, error=f"{type(exc).__name__}: {exc}")
            console.error(f"Scan failed for {target}: {exc}")
            if args.verbose:
                console.raw(traceback.format_exc())
        finally:
            if scanner.pool is not None:
                await scanner.pool.stop()
                scanner.pool = None
            await scanner.http.close()

    return 0, actionable


# --------------------------------------------------------------------------------------
# Preset post-processing
# --------------------------------------------------------------------------------------

def resolve_headless(args: argparse.Namespace, explicit_flags: Set[str]) -> None:
    """Pick headless vs headed unless the operator was explicit.

    Headed is the friendly default on an interactive terminal; CI and
    non-interactive runs (pipes, cron, containers) stay headless so they never
    block on a display that does not exist.
    """
    if getattr(args, "no_browser", False):
        args.headless = True
        return
    if "--headless" in explicit_flags:
        args.headless = True
        if "--show-browser" in explicit_flags:
            args.show_browser = False
        return
    if "--show-browser" in explicit_flags or getattr(args, "show_browser", False):
        args.headless = False
        return
    # A preset (god mode) may have pinned headless internally; keep it unless
    # the operator asked for a visible window.
    if getattr(args, "headless", False):
        args.headless = True
        return
    ci = any(
        os.environ.get(name)
        for name in (
            "CI",
            "GITHUB_ACTIONS",
            "GITLAB_CI",
            "JENKINS_URL",
            "BUILDKITE",
            "TF_BUILD",
            "CIRCLECI",
            "TRAVIS",
            "TEAMCITY_VERSION",
        )
    )
    has_display = (
        os.name == "nt"
        or sys.platform == "darwin"
        or bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    )
    args.headless = not (sys.stdout.isatty() and not ci and has_display)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point.

    The implementation lives in :mod:`xoxss.app`; importing it lazily keeps
    ``import xoxss.scanner`` free of the argument-parsing/console layer and
    avoids an import cycle (``app`` imports the scanner's engine helpers).
    """
    from xoxss.app import main as _app_main

    return _app_main(argv)


if __name__ == "__main__":
    sys.exit(main())
