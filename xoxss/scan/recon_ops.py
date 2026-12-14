"""Recon orchestration: subdomains, passive URLs, OpenAPI, fuzzing,
parameter mining and external tools (mixin for XSSScanner).

Extracted from ``xoxss/scanner.py``; method names and behaviour are unchanged
(the scanner inherits them through this mixin).  Imports are guarded exactly
like the scanner's own recon block so a partially installed checkout still
exposes the core scanner.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Sequence, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

from xoxss.core.scope import looks_like_dangerous, normalize_url
from xoxss.tools.external import ExternalToolkit
from xoxss.utils.console import unique_token

try:
    from xoxss.recon.openapi import OpenAPIFinder
    from xoxss.recon.passive import PassiveURLCollector
    from xoxss.recon.subdomains import SubdomainFinder, root_domain
    from xoxss.scan.fuzzer import PARAM_WORDS, DirFuzzer, ParameterMiner

    HAS_RECON = True
except Exception:  # pragma: no cover - partial install degradation
    HAS_RECON = False
    OpenAPIFinder = None  # type: ignore[assignment]
    PassiveURLCollector = None  # type: ignore[assignment]
    SubdomainFinder = root_domain = None  # type: ignore[assignment]
    PARAM_WORDS = ()  # type: ignore[assignment]
    DirFuzzer = ParameterMiner = None  # type: ignore[assignment]

try:
    from xoxss.scan.parameters import ParameterHarvester

    HAS_PARAM_AUDIT = True
except Exception:  # pragma: no cover - partial install degradation
    HAS_PARAM_AUDIT = False
    ParameterHarvester = None  # type: ignore[assignment]

# Extension variants probed by recon path fuzzing when the operator did not
# pass --fuzz-extensions.  Bare paths always come first (extension-major
# expansion), so this ordering is the priority order for truncated budgets.
RECON_FUZZ_EXTENSIONS = (
    "",
    ".php",
    ".json",
    ".txt",
    ".xml",
    ".html",
    ".bak",
    ".old",
    ".zip",
    ".sql",
    ".env",
    ".log",
    ".js",
    ".map",
    ".asp",
    ".aspx",
    ".jsp",
    ".yaml",
    ".yml",
)

# Subdomain-name keywords that make a host worth path-fuzzing first after
# enumeration: developer/ops surfaces tend to expose more than marketing or
# static-asset hosts.
_FUZZ_HOST_KEYWORDS: Tuple[Tuple[str, int], ...] = (
    ("admin", 5),
    ("api", 5),
    ("auth", 4),
    ("login", 4),
    ("sso", 4),
    ("gateway", 4),
    ("internal", 4),
    ("dev", 4),
    ("staging", 4),
    ("stage", 4),
    ("dashboard", 3),
    ("manage", 3),
    ("beta", 3),
    ("test", 3),
    ("uat", 3),
    ("qa", 3),
    ("sandbox", 3),
    ("portal", 2),
    ("app", 2),
    ("shop", 2),
    ("store", 2),
    ("account", 2),
    ("cdn", 1),
    ("static", 1),
    ("assets", 1),
    ("media", 1),
    ("img", 1),
    ("images", 1),
)


def _fuzz_host_score(hostname: str) -> int:
    labels = hostname.lower().split(".")
    score = 0
    for keyword, weight in _FUZZ_HOST_KEYWORDS:
        if any(keyword == label or keyword in label for label in labels[:-2] if label):
            score += weight
    return score


def _fuzz_host_origins(
    target: str,
    subdomains: Sequence[str],
    in_scope: Any,
    cap: int = 4,
) -> List[str]:
    """Origins worth path-fuzzing: target, apex, then best discovered hosts.

    Scope is authoritative — every origin must pass ``in_scope``.  Discovered
    subdomains are ranked by name keywords (api/admin/dev/… first) so a long
    enumeration list does not dilute the shared probe budget.
    """
    from urllib.parse import urlsplit as _urlsplit

    parts = _urlsplit(target)
    scheme = parts.scheme or "https"
    host = (parts.hostname or "").lower()
    origins: List[str] = []
    seen: Set[str] = set()

    def _add(origin_host: str) -> None:
        if not origin_host or len(origins) >= max(1, cap):
            return
        origin = urlunsplit((scheme, origin_host, "/", "", ""))
        if origin in seen or not in_scope(origin):
            return
        seen.add(origin)
        origins.append(origin)

    _add(parts.netloc.lower())
    apex = root_domain(host) if root_domain else ""
    if apex and apex.lower() != host:
        _add(apex.lower())
    ranked = sorted(
        {(name or "").lower().strip("[]") for name in subdomains if name},
        key=lambda name: (-_fuzz_host_score(name), name),
    )
    for name in ranked:
        _add(name)
        if len(origins) >= max(1, cap):
            break
    return origins


class ReconMixin:
    """Recon-seed orchestration for :class:`xoxss.scanner.XSSScanner`."""

    # Attributes supplied by XSSScanner (see CrawlerMixin for the pattern).
    args: Any
    console: Any
    scope: Any
    state: Any
    stats: Any
    http: Any
    target: str
    subdomains: Any
    passive_urls: Any
    api_operations: Any
    discovered_param_names: Any
    external_summary: Any
    _mined_params: Any
    _record_endpoint: Any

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
                self.console.dim(f"Subdomain source failed: {error}")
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
                self.console.dim(f"Passive URL source failed: {error}")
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
            else:
                self.console.info(
                    "OpenAPI discovery complete: 0 operation(s) discovered "
                    "(no parseable OpenAPI/Swagger document at common locations)",
                    important=False,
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
            hosts = _fuzz_host_origins(
                self.target,
                list(getattr(self, "subdomains", []) or []),
                self.scope.in_scope,
                cap=max(1, int(getattr(self.args, "fuzz_hosts", 4) or 1)),
            )
            # Probe budget is shared across hosts so multi-host fuzzing stays
            # bounded; the target host is probed first with an equal share.
            budget = max(600, int(getattr(self.args, "fuzz_budget", 400) or 400))
            fuzzer = DirFuzzer(
                self.http,
                self.console,
                wordlist=getattr(self.args, "endpoint_wordlist", None),
                extensions=tuple(
                    getattr(self.args, "fuzz_extensions", None) or RECON_FUZZ_EXTENSIONS
                ),
                concurrency=min(10, max(1, self.args.concurrency)),
                limit=1500,
                probe_limit=budget,
                timeout=max(5.0, self.args.timeout),
            )
            fuzz_results: List[Any] = []
            remaining = budget
            for index, origin in enumerate(hosts):
                if remaining <= 0:
                    break
                hosts_left = len(hosts) - index
                share = max(1, -(-remaining // hosts_left))
                hits = await fuzzer.discover(
                    origin,
                    recursive=bool(getattr(self.args, "fuzz_recursive", False)),
                    max_depth=max(1, int(getattr(self.args, "crawl_depth", 3) or 3)),
                    probe_limit=share,
                )
                probed_now = int(fuzzer.stats.get("probed", 0) or 0)
                remaining = max(0, budget - probed_now)
                fuzz_results.extend(hits)
            self.stats.fuzzed_paths = len(fuzz_results)
            self.stats.fuzz_probed = int(fuzzer.stats.get("probed", 0) or 0)
            self.state.extra["fuzz_results"] = [
                item.to_dict() for item in fuzz_results[:2000]
            ]
            self.state.extra["fuzz_stats"] = {
                "probed": int(fuzzer.stats.get("probed", 0) or 0),
                "errors": int(fuzzer.stats.get("errors", 0) or 0),
                "soft404_filtered": int(fuzzer.stats.get("soft404_filtered", 0) or 0),
                "status_counts": {
                    str(status): count
                    for status, count in sorted(
                        (fuzzer.stats.get("status_counts") or {}).items()
                    )
                },
                "baseline_status": int(getattr(fuzzer, "baseline_status", 0) or 0),
                "hosts": hosts,
                "wordlist_source": fuzzer.wordlist_source,
            }
            for fuzz_result in fuzz_results:
                self._record_endpoint(fuzz_result.url, "fuzz")
            probed = int(fuzzer.stats.get("probed", 0) or 0)
            filtered = int(fuzzer.stats.get("soft404_filtered", 0) or 0)
            errors = int(fuzzer.stats.get("errors", 0) or 0)
            baseline_status = int(getattr(fuzzer, "baseline_status", 0) or 0)
            host_note = f" on {len(hosts)} host(s)" if len(hosts) > 1 else ""
            source_note = f"wordlist: {fuzzer.wordlist_source}"
            if fuzz_results:
                self.console.ok(
                    f"Path fuzzing complete: {len(fuzz_results)} path(s) discovered "
                    f"(probed {probed}{host_note}; {source_note})"
                )
            elif baseline_status in (401, 403, 429):
                self.console.warn(
                    f"Path fuzzing indistinguishable: calibration and probe paths all "
                    f"returned HTTP {baseline_status} (target appears WAF-blocked); "
                    f"0 paths is not evidence that nothing exists ({fuzzer.summary()})",
                    important=False,
                )
            elif probed and filtered >= max(1, int(probed * 0.9)):
                self.console.warn(
                    f"Path fuzzing found 0 paths: every probed path returned the "
                    f"same response as the calibration path (catch-all soft-404 or "
                    f"bot-wall challenge page, baseline HTTP {baseline_status}); "
                    f"real paths cannot be distinguished - 0 is not evidence that "
                    f"nothing exists ({fuzzer.summary()})",
                    important=False,
                )
            elif probed and errors >= max(1, int(probed * 0.9)):
                self.console.warn(
                    f"Path fuzzing found 0 paths: all {probed} probes failed "
                    f"(connection errors/timeouts); the target may be dropping "
                    f"scanner traffic ({fuzzer.summary()})",
                    important=False,
                )
            else:
                self.console.ok(
                    f"Path fuzzing complete: 0 path(s) discovered "
                    f"(probed {probed}{host_note}; {source_note}; {fuzzer.summary()})"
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
            if discovered:
                self.console.ok(
                    f"Parameter mining complete: {len(discovered)} parameter(s) discovered"
                )
            else:
                # A zero result is the common case (no unknown parameter
                # reflects) and must not render as a green completion.
                self.console.dim(
                    f"Parameter mining: 0 parameter(s) discovered "
                    f"(probed {len(names)} name(s) on {len(mine_targets)} endpoint(s))"
                )
            return mined_urls
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_recon_error("parameter mining", exc)
            return []

    async def _recon_external(self, domain: str, scheme: str) -> List[str]:
        extra: List[str] = []
        try:
            toolkit = ExternalToolkit(
                self.console,
                timeout=max(30.0, self.args.timeout * 6),
                max_results=max(100, self.args.max_urls * 2),
            )
            self.external_summary = toolkit.summary()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_recon_error("external recon", exc)
            return []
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
