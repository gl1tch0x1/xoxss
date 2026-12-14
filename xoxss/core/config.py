"""
Configuration management for XOXSS scanner.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

#: Default User-Agent for HTTP probes.  Lives here (a stdlib-only module) so
#: lightweight entry points such as ``--help``/``--version`` rendering never
#: need to import the aiohttp-backed transport just for this string.
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)


def load_dotenv(
    custom_path: Optional[str | Path] = None,
    override: bool = False,
) -> Dict[str, str]:
    """
    Search and load environment variables from .env files.

    Order of discovery:
    1. custom_path (if provided)
    2. os.environ.get("XOXSS_ENV") or os.environ.get("XOXSS_CONFIG")
    3. Current working directory: .env
    4. Project/repository root: .env
    5. User home: ~/.xoxss/.env
    """
    import os

    loaded: Dict[str, str] = {}
    paths_to_check: List[Path] = []

    if custom_path:
        paths_to_check.append(Path(custom_path))

    for env_var in ("XOXSS_ENV", "XOXSS_CONFIG"):
        val = os.environ.get(env_var)
        if val:
            paths_to_check.append(Path(val))

    try:
        repo_root = Path(__file__).resolve().parents[2]
    except Exception:
        repo_root = Path.cwd()
    cwd = Path.cwd()

    candidates = [
        cwd / ".env",
        repo_root / ".env",
        Path.home() / ".xoxss" / ".env",
    ]
    for c in candidates:
        if c not in paths_to_check:
            paths_to_check.append(c)

    for path in paths_to_check:
        try:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                if "=" in line:
                    key, val = line.split("=", 1)
                elif ":" in line:
                    key, val = line.split(":", 1)
                else:
                    continue
                key = key.strip()
                val = val.strip().strip("'\"")
                if not key:
                    continue
                if override or key not in os.environ:
                    os.environ[key] = val
                loaded[key] = val
        except Exception:
            continue

    return loaded


# Backward compatibility alias
load_dotenv_or_config = load_dotenv


class ScanMode(Enum):
    """Scan operation modes."""
    CRAWL = "crawl"
    DEEP = "deep"
    TARGETED = "targeted"
    FUZZ = "fuzz"


class VerificationStrategy(Enum):
    """Browser verification strategies."""
    AUTO = "auto"
    BROWSER = "browser"
    HTTP = "http"


class BrowserType(Enum):
    """Supported browser types."""
    FIREFOX = "firefox"
    CHROME = "chrome"
    CHROMIUM = "chromium"
    EDGE = "edge"
    PLAYWRIGHT = "playwright"


@dataclass
class ScanConfig:
    """Comprehensive scan configuration."""
    # Target
    target: str = ""
    target_list: Optional[str] = None
    config: Optional[str] = None

    # Discovery
    crawl: bool = False
    deep: bool = False
    crawl_depth: int = 3
    max_urls: int = 500
    allow_subdomains: bool = False
    include: List[str] = field(default_factory=list)
    exclude: List[str] = field(default_factory=list)
    discover: bool = True
    discover_paths: bool = False
    endpoint_wordlist: Optional[str] = None
    js_files: int = 25
    fuzz_params: bool = False
    fuzz_param_limit: int = 10
    fuzz_paths: bool = False
    fuzz: Optional[bool] = None
    fuzz_targets: int = 8
    fuzz_hosts: int = 4
    revalidate_limit: int = 10
    list_findings: bool = False
    finding_id: str = ""
    target_report: bool = True
    target_report_dir: str = ""
    har_file: str = ""
    request_file: str = ""
    openapi_file: str = ""
    postman_file: str = ""
    ingested_params: Optional[List[str]] = None
    sxss_trigger_urls: Optional[List[str]] = None
    soap: bool = False
    wsdl: str = ""
    plugins: Optional[List[str]] = None
    sarif: bool = False
    findings_jsonl: str = ""
    mcp: bool = False
    serve: bool = False
    api_host: str = "127.0.0.1"
    api_port: int = 8787
    api_token: str = ""
    fuzz_words: int = 100
    fuzz_budget: int = 400
    fuzz_param_targets: int = 25
    fuzz_extensions: Optional[str] = None
    fuzz_recursive: bool = False
    cluster_limit: int = 5
    mine_params: bool = False
    subdomains: bool = False
    subdomain_brute: int = 0
    passive_urls: bool = False
    openapi: bool = False
    external_tools: bool = False

    # Injection
    payload_file: Optional[str] = None
    remote_payloads: bool = True
    payload_source: List[str] = field(default_factory=list)
    payload_limit: int = 600
    payload_tmp_dir: Optional[str] = None
    keep_payloads: bool = False
    tamper: List[str] = field(default_factory=list)
    encoder: List[str] = field(default_factory=list)
    max_payloads: int = 6
    scan_headers: bool = False
    header_list: List[str] = field(default_factory=list)
    exclude_header: List[str] = field(default_factory=list)
    path_xss: bool = False
    fragment_xss: bool = False
    char_matrix: bool = False
    param_wordlist: Optional[str] = None
    param_wordlist_limit: int = 50
    param_subs: bool = True
    dom: bool = True
    dangling_markup: bool = True
    header_injection: bool = True
    header_injection_limit: int = 12
    header_injection_budget: int = 150
    stored: bool = False
    stored_pages: int = 10
    stored_alt_session: Optional[str] = None
    report_reflections: bool = False
    check_libs: bool = True
    mutation_probes: bool = False
    mutation_probe_limit: int = 12
    adaptive_payloads: bool = False
    param_batch_size: int = 100
    lazy_payloads: bool = False
    payload_catalog: bool = True
    list_encoders: bool = False
    list_payload_catalog: bool = False
    cookie_test_limit: int = 10
    payload_dir: Optional[str] = None
    payload_files: List[str] = field(default_factory=list)
    _payload_engine: Optional[Any] = None

    # Access bypass (401/403 routes)
    bypass_403: bool = True
    bypass_aggressive: bool = False
    bypass_attempts: int = 24
    bypass_techniques: List[str] = field(default_factory=list)

    # Advanced Detection
    polyglot: bool = False
    per_char_probe: bool = False
    jsonp: bool = False
    csp_analyze: bool = False
    csp_bypass: bool = False
    mxss: bool = False
    proto_pollution: bool = False
    cors_analyze: bool = False
    smart_rate: bool = False
    dom_clobbering: bool = False
    trusted_types: bool = False
    graphql: bool = False
    graphql_xss: bool = False
    websocket: bool = False
    ws_active: bool = False
    file_upload: bool = False
    postmessage: bool = False
    enhanced_sinks: bool = False
    storage_xss: bool = False
    service_worker: bool = True
    framework_bypass: bool = False
    ast_analysis: bool = True
    extended_analysis: bool = True
    dom_source_probes: bool = False

    # AI fallback
    ai: bool = False
    ai_only: bool = False
    ai_key: Optional[str] = None
    ai_model: Optional[str] = None
    ai_url: Optional[str] = None
    ai_timeout: float = 60.0

    # Out-of-band verification
    blind: Optional[str] = None
    interactsh: Optional[str] = None
    interactsh_token: str = ""
    oob_poll: Optional[str] = None
    oob_file: Optional[str] = None
    oob_interval: float = 5.0
    oob_wait: float = 0.0

    # Browser
    browser: BrowserType = BrowserType.FIREFOX
    headless: bool = False
    show_browser: bool = False
    no_browser: bool = False
    browser_workers: int = 1
    browser_discovery: bool = False
    browser_discovery_pages: int = 10
    spa_crawl: bool = False
    confirm: VerificationStrategy = VerificationStrategy.AUTO
    screenshot: bool = False
    binary: Optional[str] = None
    user_agent: Optional[str] = None

    # Hybrid detection pipeline
    hybrid: bool = False
    oracle_verify: bool = False
    llm_provider: str = "none"
    llm_api_key: Optional[str] = None
    llm_model: Optional[str] = None
    llm_endpoint: Optional[str] = None

    # Network
    threads: int = 10
    concurrency: int = 16
    per_host_concurrency: int = 4
    timeout: float = 20.0
    retries: int = 2
    rate_limit: float = 0.0
    max_requests: int = 0
    max_requests_per_host: int = 0
    max_requests_per_point: int = 0
    reserve_for_confirmation: int = 0
    max_browser_seconds: float = 0.0
    max_wall_seconds: float = 0.0
    max_oob_polls: int = 0
    no_planner: bool = False
    max_investigations_per_endpoint: int = 0
    max_investigations_per_parameter: int = 0
    max_consecutive_per_endpoint: int = 0
    baseline_max_age: float = 0.0
    proxy: Optional[str] = None
    insecure: bool = False
    allow_scheme_downgrade: bool = False
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    cookie_file: Optional[str] = None
    auth_state: Optional[str] = None
    http2: bool = False
    impersonate: Optional[str] = None
    max_response_bytes: int = 5242880

    # Modes & Presets
    god: bool = False
    profile: str = "balanced"
    mass: bool = False
    mass_params: str = ""
    mass_payloads: int = 4
    param_audit: bool = False
    max_param_targets: int = 100
    doctor: bool = False
    replay: Optional[str] = None
    replay_report: Optional[str] = None

    # Output & Persistence
    output: Optional[str] = None
    report: str = "all"
    report_dir: str = ".xoxss/reports"
    min_confidence: Optional[str] = None
    show_secrets: bool = False
    verbose: bool = False
    quiet: bool = False
    no_color: bool = False
    fail_on_findings: bool = False
    fail_on: Optional[str] = None
    events_jsonl: Optional[str] = None
    jsonl: Optional[str] = None
    state_dir: str = ".xoxss"
    no_state: bool = False
    no_resume: bool = False
    resume: Optional[str] = None

    def __post_init__(self):
        """Validate and normalize configuration."""
        if self.config:
            load_dotenv(self.config, override=True)
        else:
            load_dotenv()
        if isinstance(self.browser, str):
            try:
                self.browser = BrowserType(self.browser)
            except ValueError:
                raise ValueError(f"unknown browser type: {self.browser!r}") from None
        if isinstance(self.confirm, str):
            try:
                self.confirm = VerificationStrategy(self.confirm)
            except ValueError:
                raise ValueError(f"unknown verification strategy: {self.confirm!r}") from None
        if self.deep:
            self.crawl_depth = max(self.crawl_depth, 5)
            self.max_urls = max(self.max_urls, 1500)
            self.discover = True
            self.discover_paths = True
            self.fuzz_params = True
            self.path_xss = True

        if self.no_browser:
            # DOM analysis runs static source/sink matching without a browser;
            # only execution confirmation requires one, so keep ``dom`` enabled.
            self.confirm = VerificationStrategy.HTTP

        bounded_positive = {
            "crawl_depth": self.crawl_depth,
            "max_urls": self.max_urls,
            "threads": self.threads,
            "concurrency": self.concurrency,
            "browser_workers": self.browser_workers,
            "timeout": self.timeout,
            "fuzz_targets": self.fuzz_targets,
            "fuzz_hosts": self.fuzz_hosts,
            "fuzz_words": self.fuzz_words,
            "fuzz_budget": self.fuzz_budget,
            "fuzz_param_targets": self.fuzz_param_targets,
            "cluster_limit": self.cluster_limit,
        }
        invalid = [name for name, value in bounded_positive.items() if value <= 0]
        if invalid:
            raise ValueError("configuration values must be positive: " + ", ".join(invalid))
        if self.retries < 0 or self.rate_limit < 0 or self.oob_interval <= 0 or self.oob_wait < 0:
            raise ValueError("retries, rate limits, and OOB timing must be non-negative (interval must be positive)")
        if self.bypass_attempts < 0:
            raise ValueError("bypass_attempts must be non-negative")
        if not 0 <= self.mutation_probe_limit <= 14:
            raise ValueError("mutation_probe_limit must be between 0 and 14")
        if not 1 <= self.param_batch_size <= 100:
            raise ValueError("param_batch_size must be between 1 and 100")

    def to_namespace(self) -> SimpleNamespace:
        """Return a plain argparse-compatible namespace for XSSScanner."""
        values = dataclasses.asdict(self)
        values["browser"] = self.browser.value if isinstance(self.browser, BrowserType) else self.browser
        values["confirm"] = self.confirm.value if isinstance(self.confirm, VerificationStrategy) else self.confirm
        return SimpleNamespace(**values)

    @classmethod
    def from_namespace(cls, namespace: Any) -> "ScanConfig":
        """Build a validated config from an argparse.Namespace-like object."""
        known = {f.name for f in dataclasses.fields(cls)}
        values: Dict[str, Any] = {}
        for name in known:
            if name == "target":
                continue
            if hasattr(namespace, name):
                val = getattr(namespace, name)
                if val is not None:
                    values[name] = val
        # ``target`` is nargs="*" on the CLI; ScanConfig keeps the single URL.
        target = getattr(namespace, "target", "")
        if isinstance(target, (list, tuple)):
            target = target[0] if target else ""
        values["target"] = str(target or "")
        return cls(**values)


__all__ = [
    "BrowserType",
    "ScanConfig",
    "ScanMode",
    "VerificationStrategy",
    "load_dotenv",
    "load_dotenv_or_config",
]
