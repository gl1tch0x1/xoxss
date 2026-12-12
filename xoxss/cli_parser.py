"""Command-line parser construction for XOXSS.

The parser surface is large (every flag has help text and validation), so it is
kept in its own module instead of inflating :mod:`xoxss.cli`.  ``xoxss.cli``
re-exports :func:`build_parser` for compatibility.
"""

from __future__ import annotations

import argparse
import os
import re
from typing import Collection

try:  # stdlib-only UI helpers; safe to import before the package is installed
    from xoxss.utils import ui as _ui
except Exception:  # pragma: no cover - standalone checkout edge case
    _ui = None


EXAMPLES = """
examples:
  xoxss example.com --auto                          # domain in, full pipeline out
  xoxss https://target.tld --crawl --headless
  xoxss https://target.tld/?q=1 --browser chrome --headless --dom
  xoxss https://target.tld --god
  xoxss https://target.tld --deep --report all
  xoxss -l targets.txt --threads 20 --rate-limit 15 --report all
  xoxss https://target.tld --no-browser --report-reflections --report json
  xoxss https://target.tld --tamper all --max-payloads 12 --scan-headers
  xoxss https://target.tld --stored --stored-pages 20 --screenshot
  xoxss https://target.tld --show-browser          # visible Chromium/Selenium window
  xoxss --replay 1a2b3c4d5e6f7890 --replay-report .xoxss/reports/latest.json
  xoxss https://target.tld --ast-analysis --framework-bypass --spa-crawl
  xoxss https://target.tld --csp-bypass --graphql-xss --enhanced-sinks
  xoxss https://target.tld --storage-xss --service-worker --interactsh

evidence policy:
  default findings require a reflected payload whose breakout delimiters survive
  in an executable context.  Inert reflections and static DOM candidates are
  opt-in leads via --report-reflections; blind findings require a real callback.
"""

_HEADING_RE = re.compile(r"^([A-Za-z][A-Za-z0-9 &/_-]{1,40}):$")
_OPTION_RE = re.compile(r"^(  )(-\S.*?)(\s{2,})(\S.*)$")
_POSITIONAL_RE = re.compile(r"^(  )([A-Za-z][\w.-]*)(\s{2,})(\S.*)$")
_LONE_OPTION_RE = re.compile(r"^(  )(-\S.*)$")
_EXAMPLE_RE = re.compile(r"^(  )(xoxss)(\s+)(.*)$")


def _styled_help(text: str) -> str:
    """Colour an aligned argparse help block without breaking its columns."""
    if _ui is None or not _ui.enabled():
        return text

    out = []
    for line in text.splitlines():
        if line.startswith("usage:"):
            line = _ui.paint("usage:", _ui.BRAND, _ui.BOLD) + line[len("usage:"):]
        elif _HEADING_RE.match(line):
            arrow = _ui.glyphs().get("arrow", "->")
            line = (
                _ui.paint(f"{arrow} ", _ui.BRAND, _ui.BOLD)
                + _ui.paint(line, _ui.WHITE, _ui.BOLD)
            )
        else:
            example = _EXAMPLE_RE.match(line)
            option = _OPTION_RE.match(line)
            positional = _POSITIONAL_RE.match(line)
            if example:
                indent, prog, gap, rest = example.groups()
                comment = ""
                match = re.match(r"^(.*?)(\s+#.*)$", rest)
                if match:
                    rest, comment = match.groups()
                styled = _ui.paint(prog, _ui.BRAND, _ui.BOLD)
                styled += gap + _ui.paint(rest, _ui.WHITE)
                if comment:
                    styled += _ui.paint(comment, _ui.GREY)
                line = indent + styled
            elif option:
                indent, invocation, gap, body = option.groups()
                line = (
                    indent
                    + _ui.paint(invocation, _ui.WHITE, _ui.BOLD)
                    + gap
                    + body
                )
            elif _LONE_OPTION_RE.match(line):
                line = line[:2] + _ui.paint(line[2:], _ui.WHITE, _ui.BOLD)
            elif positional:
                indent, name, gap, body = positional.groups()
                line = (
                    indent
                    + _ui.paint(name, _ui.BRAND_BRIGHT)
                    + gap
                    + body
                )

        out.append(line)
    return "\n".join(out)


class XoxssHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Raw argparse help with a restrained red-team palette on a TTY."""

    def format_help(self) -> str:
        return _styled_help(super().format_help())


def build_parser(
    app_name: str,
    version: str,
    default_state_dir: str,
    user_agent: str,
    tamper_names: Collection[str],
) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xoxss",
        description=(
            f"{app_name} v{version} - evidence-first, context-aware XSS scanner\n"
            "authorised offensive testing only; every finding ships with a PoC"
        ),
        formatter_class=XoxssHelpFormatter,
        epilog=EXAMPLES,
    )
    parser.add_argument(
        "target",
        nargs="*",
        help="target URL(s) or bare domain(s), e.g. example.com; http:// is assumed when missing",
    )
    parser.add_argument("-l", "--target-list", help="file with one target URL/domain per line")
    parser.add_argument("--har", dest="har_file", metavar="PATH", default="", help="ingest targets/parameters from a HAR archive file")
    parser.add_argument("--request", dest="request_file", metavar="PATH", default="", help="ingest one raw HTTP request (Burp-style) from a file")
    parser.add_argument("--openapi-file", dest="openapi_file", metavar="PATH", default="", help="ingest targets/parameters from an OpenAPI/Swagger JSON file")
    parser.add_argument("--postman", dest="postman_file", metavar="PATH", default="", help="ingest targets/parameters from a Postman collection JSON file")
    parser.add_argument("--version", action="version", version=f"{app_name} {version}")
    parser.add_argument(
        "--profile", choices=("quick", "balanced", "deep"), default="balanced",
        help="scan preset: quick (HTTP-only, local payloads), balanced (default), or deep",
    )

    crawl = parser.add_argument_group("discovery", "map the attack surface before injecting")
    crawl.add_argument("--crawl", action="store_true", help="crawl the target before scanning")
    crawl.add_argument(
        "--deep",
        action="store_true",
        help="deep crawl preset: depth 5, 1500 URLs, robots/sitemap/JS + path discovery, parameter fuzzing",
    )
    godmode = parser.add_argument_group("god mode", "one flag for the full offensive workflow")
    godmode.add_argument(
        "--god",
        "--yolo",
        dest="god",
        action="store_true",
        help="supreme preset: every scanner, analyser, browser verifier and OOB channel "
        "with maximum budgets and no other flags needed (explicit flags and --no-* "
        "opt-outs still win)",
    )
    godmode.add_argument(
        "--auto",
        action="store_true",
        help="autonomous domain-first scan: recon, crawl, surface mapping, creative "
        "probes, mutation/evasion, browser verification and chain analysis with safe "
        "budgets; pass a bare domain and nothing else (explicit flags still win)",
    )
    crawl.add_argument("--crawl-depth", type=int, default=3, help="crawl depth (default: 3)")
    crawl.add_argument("--max-urls", type=int, default=500, help="maximum URLs to scan (default: 500)")
    crawl.add_argument(
        "--allow-subdomains", action="store_true", help="treat subdomains as in scope"
    )
    crawl.add_argument(
        "--allow-scheme-downgrade",
        action="store_true",
        help="allow https -> http requests in scope (off by default: leaks auth headers in cleartext)",
    )
    crawl.add_argument("--include", nargs="+", help="regexes URLs must match")
    crawl.add_argument("--exclude", nargs="+", help="regexes URLs must not match")
    crawl.add_argument(
        "--discover",
        dest="discover",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="discover endpoints from robots.txt, sitemaps and JavaScript "
        "(default: on; --no-discover disables)",
    )
    crawl.add_argument("--discover-paths", action="store_true", help="probe common endpoint paths")
    crawl.add_argument("--endpoint-wordlist", help="extra endpoint paths to probe, one per line (prepended; local SecLists installs and the bundled wordlist fill the rest)")
    crawl.add_argument("--js-files", type=int, default=25, help="maximum JavaScript files parsed per scan (default: 25)")
    crawl.add_argument(
        "--fuzz-params",
        dest="fuzz_params",
        action="store_true",
        default=False,
        help="test common parameter names on endpoints without a query string",
    )
    crawl.add_argument("--no-fuzz-params", dest="fuzz_params", action="store_false", help="disable parameter fuzzing")
    crawl.add_argument("--fuzz-param-limit", type=int, default=10, help="parameter names per endpoint (default: 10)")
    crawl.add_argument(
        "--fuzz-extensions",
        nargs="+",
        metavar="EXT",
        help="extensions appended during active path fuzzing, e.g. .php .bak (default: fuzzer built-ins)",
    )
    crawl.add_argument(
        "--fuzz-recursive",
        action="store_true",
        help="recurse into discovered directories while path fuzzing (bounded by --crawl-depth)",
    )
    crawl.add_argument(
        "--subdomains",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="enumerate passive subdomains (crt.sh, certspotter, OTX, urlscan) before scanning",
    )
    crawl.add_argument(
        "--subdomain-brute",
        type=int,
        default=0,
        metavar="N",
        help="also resolve the first N built-in/wordlist subdomain candidates",
    )
    crawl.add_argument(
        "--passive-urls",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="collect historic URLs from Wayback, Common Crawl, urlscan and OTX",
    )
    crawl.add_argument(
        "--openapi",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="discover OpenAPI/Swagger documents and test their query/body parameters",
    )
    crawl.add_argument(
        "--fuzz-paths",
        action="store_true",
        help="brute-force common paths with the internal soft-404-aware fuzzer",
    )
    crawl.add_argument(
        "--fuzz-hosts",
        type=int,
        default=4,
        help="hosts to path-fuzz after subdomain enumeration: target, apex and top-ranked discovered subdomains (default: 4)",
    )
    crawl.add_argument(
        "--fuzz",
        dest="fuzz",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="fuzz the crawled surface (paths + hidden parameters) before injection; "
        "on by default with --crawl (--no-fuzz disables)",
    )
    crawl.add_argument(
        "--cluster-limit",
        type=int,
        default=5,
        help="maximum sampled URLs per URL cluster during crawling (default: 5)",
    )
    crawl.add_argument(
        "--fuzz-targets",
        type=int,
        default=8,
        help="crawl-discovered directories to fuzz (default: 8)",
    )
    crawl.add_argument(
        "--fuzz-words",
        type=int,
        default=100,
        help="path words per fuzzed directory (default: 100)",
    )
    crawl.add_argument(
        "--fuzz-budget",
        type=int,
        default=400,
        help="maximum paths/parameters added by the fuzz phase (default: 400)",
    )
    crawl.add_argument(
        "--fuzz-param-targets",
        type=int,
        default=25,
        help="crawled URLs to mine for hidden parameters (default: 25)",
    )
    crawl.add_argument(
        "--mine-params",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="mine hidden query parameters by response delta and reflection",
    )
    crawl.add_argument(
        "--external-tools",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="use installed recon, parameter discovery (arjun/x8), and XSS verification tools",
    )
    crawl.add_argument(
        "--max-param-targets", type=int, default=100,
        help="maximum in-scope endpoints sent to external hidden-parameter tools (default: 100)",
    )

    injection = parser.add_argument_group("injection", "payload corpus, evasion and injection points")
    injection.add_argument(
        "--payload-file",
        help="custom payloads or JSON lists ('context|payload' supported; repeat with ':').",
    )
    injection.add_argument(
        "--payload-dir",
        action="append",
        metavar="DIR",
        help="load every .txt/.lst/.json payload corpus under DIR (repeatable)",
    )
    injection.add_argument(
        "--lazy-payloads",
        dest="lazy_payloads",
        action="store_true",
        default=True,
        help="load the bundled LazyXss payload pack (default: on)",
    )
    injection.add_argument(
        "--no-lazy-payloads",
        dest="lazy_payloads",
        action="store_false",
        help="disable the bundled LazyXss payload pack",
    )
    injection.add_argument(
        "--remote-payloads",
        dest="remote_payloads",
        action="store_true",
        default=False,
        help="download XSS payload lists from GitHub into temp storage (default: off; opt in explicitly)",
    )
    injection.add_argument(
        "--no-remote-payloads",
        dest="remote_payloads",
        action="store_false",
        help="disable the remote payload download",
    )
    injection.add_argument(
        "--payload-source",
        action="append",
        metavar="URL",
        help="extra GitHub raw payload URL (repeatable)",
    )
    injection.add_argument("--payload-limit", type=int, default=600, help="maximum remote payloads to keep (0 = unlimited, capped internally; default: 600)")
    injection.add_argument("--payload-tmp-dir", help="temp directory for downloaded payloads (default: system temp)")
    injection.add_argument("--keep-payloads", action="store_true", help="keep downloaded payloads after the scan")
    injection.add_argument(
        "--tamper",
        choices=[*sorted(tamper_names), "all"],
        help="payload evasion transform",
    )
    injection.add_argument(
        "--encoder",
        action="append",
        metavar="NAME",
        help="encoder registry transform applied after --tamper (repeatable; see --list-encoders)",
    )
    injection.add_argument("--max-payloads", type=int, default=6, help="payloads per injection point (default: 6)")
    injection.add_argument(
        "--payload-catalog",
        dest="payload_catalog",
        action="store_true",
        default=True,
        help="enable the bundled brokep/XSS-Payloads catalog (default)",
    )
    injection.add_argument(
        "--no-payload-catalog",
        dest="payload_catalog",
        action="store_false",
        help="disable the bundled brokep/XSS-Payloads vector catalog",
    )
    injection.add_argument("--mutation-probes", action="store_true", help="probe one endpoint for bounded Unicode, decoding, byte-mask, and multibyte transformations")
    injection.add_argument("--mutation-probe-limit", type=int, default=12, help="maximum transformation probes per endpoint (default: 12, hard cap: 14)")
    injection.add_argument("--adaptive-payloads", action="store_true", help="add bounded whitespace/quote and empirically observed Unicode payload variants")
    injection.add_argument("--scan-headers", action="store_true", help="test header reflection (one marker per header, batched)")
    injection.add_argument("--cookie-test-limit", type=int, default=10, help="maximum cookies to probe for cookie XSS (default: 10)")
    injection.add_argument("--header-list", nargs="+", help="custom header names to inject")
    injection.add_argument(
        "--exclude-header",
        nargs="+",
        metavar="NAME",
        help="header names to skip during header injection (case-insensitive)",
    )
    injection.add_argument(
        "--path-xss",
        dest="path_xss",
        action="store_true",
        default=False,
        help="test path segments for XSS (append, replace-last, and replace-each)",
    )
    injection.add_argument(
        "--no-path-xss", dest="path_xss", action="store_false", help="disable path-segment XSS testing"
    )
    injection.add_argument(
        "--fragment-xss",
        action="store_true",
        help="test URL fragment/hash vectors in a real browser (fragments never reach the server)",
    )
    injection.add_argument(
        "--char-matrix",
        action="store_true",
        help="probe which special characters survive at each reflection point (allowed/escaped/filtered/replaced)",
    )
    injection.add_argument(
        "--param-wordlist",
        metavar="PATH",
        help="parameter-name wordlist (one name per line) tested on every endpoint",
    )
    injection.add_argument(
        "--param-wordlist-limit",
        type=int,
        default=50,
        help="maximum wordlist parameter names per endpoint (default: 50)",
    )
    injection.add_argument("--dom", dest="dom", action="store_true", default=True, help="DOM XSS analysis (default: on)")
    injection.add_argument("--no-dom", dest="dom", action="store_false", help="disable DOM XSS analysis")
    injection.add_argument("--stored", action="store_true", help="look for persisted (stored) payloads")
    injection.add_argument("--stored-pages", type=int, default=10, help="pages checked for stored XSS (default: 10)")
    injection.add_argument("--sxss-trigger-url", action="append", metavar="URL", dest="sxss_trigger_urls", help="additional page(s) known to render stored input; checked first during stored tracing (repeatable)")
    injection.add_argument("--soap", action="store_true", help="probe SOAP/XML endpoints with envelope injection")
    injection.add_argument(
        "--wsdl",
        metavar="FILE|URL",
        default="",
        help=(
            "WSDL document (local file or http(s) URL) used to enumerate SOAP "
            "operations; without it --soap auto-fetches <endpoint>?wsdl"
        ),
    )
    injection.add_argument(
        "--stored-alt-session",
        metavar="COOKIE_HEADER",
        default=None,
        help=(
            "Cookie header for a second identity; stored hits are re-fetched "
            "with it to check whether the payload renders cross-session"
        ),
    )
    injection.add_argument(
        "--report-reflections",
        action="store_true",
        help="also collect reflections / static candidates that could not be executed as unverified leads (reported separately from findings)",
    )
    injection.add_argument(
        "--check-libs",
        dest="check_libs",
        action="store_true",
        default=True,
        help="check for vulnerable JavaScript libraries (default: on)",
    )
    injection.add_argument("--no-check-libs", dest="check_libs", action="store_false", help="disable library vulnerability checking")
    injection.add_argument(
        "--blind",
        metavar="CALLBACK_URL",
        help="blind XSS callback URL (XSS Hunter / Burp Collaborator / interactsh); "
        "injects out-of-band probes into every parameter and form",
    )

    oob = parser.add_argument_group("out-of-band", "confirm blind XSS through real callbacks")
    oob.add_argument(
        "--interactsh",
        nargs="?",
        const="oast.pro",
        metavar="SERVER",
        help="register with an interactsh server and poll it to confirm blind-XSS callbacks",
    )
    oob.add_argument(
        "--oob-poll",
        metavar="URL",
        help="poll a JSON/text collector endpoint for markers (XSS Hunter, Burp bridge, ...)",
    )
    oob.add_argument(
        "--oob-file",
        metavar="PATH",
        help="tail a local JSON-lines/text collector file (requires --blind or --interactsh for the callback)",
    )
    oob.add_argument(
        "--interactsh-token",
        metavar="TOKEN",
        default="",
        help="auth token for a self-hosted interactsh server (or set XOXSS_INTERACTSH_TOKEN)",
    )
    oob.add_argument("--oob-interval", type=float, default=5.0, help="seconds between OOB polls (default: 5)")
    oob.add_argument(
        "--oob-wait",
        type=float,
        default=0.0,
        help="seconds to wait after the scan for late out-of-band callbacks",
    )

    # Advanced features (Phase 1 & 2)
    advanced = parser.add_argument_group("advanced", "specialised XSS and browser-side analyses")
    advanced.add_argument("--polyglot", action="store_true", help="use polyglot payloads for faster scanning")
    advanced.add_argument("--per-char-probe", action="store_true", help="use per-character probing for precise context detection")
    advanced.add_argument("--jsonp", action="store_true", help="detect and test JSONP endpoints for XSS")
    advanced.add_argument("--csp-analyze", action="store_true", help="analyze CSP headers for bypass opportunities")
    advanced.add_argument("--mxss", action="store_true", help="detect mutation XSS vulnerabilities")
    advanced.add_argument("--proto-pollution", action="store_true", help="detect prototype pollution vulnerabilities")
    advanced.add_argument("--cors-analyze", action="store_true", help="analyze CORS misconfigurations")
    advanced.add_argument("--smart-rate", action="store_true", help="use adaptive smart rate limiting")
    advanced.add_argument("--dom-clobbering", action="store_true", help="detect DOM clobbering vulnerabilities")
    advanced.add_argument("--trusted-types", action="store_true", help="analyze Trusted Types CSP directive")
    advanced.add_argument("--graphql", action="store_true", help="detect GraphQL XSS vulnerabilities")
    advanced.add_argument("--websocket", action="store_true", help="detect WebSocket XSS vulnerabilities")
    advanced.add_argument(
        "--ws-active", action="store_true",
        help="actively inject marker frames into WebSocket endpoints discovered in page JavaScript (requires --websocket)",
    )
    advanced.add_argument("--file-upload", action="store_true", help="detect file upload XSS vulnerabilities")
    advanced.add_argument("--postmessage", action="store_true", help="detect postMessage XSS vulnerabilities")

    ai_group = parser.add_argument_group("ai fallback", "LLM candidates, still evidence-gated")
    ai_group.add_argument(
        "--ai",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="ask an LLM for breakout payloads when the standard corpus fails "
        "(candidates still require deterministic reflection/execution evidence); "
        "god mode enables it when a key is configured, --no-ai forces it off",
    )
    ai_group.add_argument(
        "--ai-only",
        action="store_true",
        help="skip the built-in payload corpus and test only AI-generated candidates (implies --ai)",
    )
    ai_group.add_argument(
        "--ai-key", metavar="KEY", help="API key (default: XOXSS_AI_KEY / OPENROUTER_API_KEY / .env)"
    )
    ai_group.add_argument(
        "--ai-model", metavar="MODEL", help="model id (default: deepseek/deepseek-chat)"
    )
    ai_group.add_argument(
        "--ai-url", metavar="URL", help="chat-completions endpoint (default: OpenRouter)"
    )
    ai_group.add_argument(
        "--ai-timeout", type=float, default=60.0, help="AI request timeout in seconds (default: 60)"
    )

    hybrid = parser.add_argument_group("hybrid pipeline", "CDP instrumentation, AST/CFG/DFG static slicing, and execution verification")
    hybrid.add_argument(
        "--hybrid",
        action="store_true",
        help="enable the hybrid detection pipeline: CDP runtime instrumentation + AST/CFG/DFG slicing + context mutation + execution oracle",
    )
    hybrid.add_argument(
        "--oracle-verify",
        action="store_true",
        help="strictly verify candidate DOM and reflected findings with headless execution oracle before reporting",
    )
    hybrid.add_argument(
        "--llm-provider",
        choices=["none", "openai", "gemini", "anthropic", "ollama"],
        default="none",
        help="LLM provider for semantic triage and multi-step stored payload planning (default: none)",
    )
    hybrid.add_argument(
        "--llm-api-key",
        metavar="KEY",
        help="API key for LLM triage (default: OPENAI_API_KEY, GEMINI_API_KEY, or ANTHROPIC_API_KEY env vars)",
    )
    hybrid.add_argument(
        "--llm-model",
        metavar="MODEL",
        help="model identifier for LLM triage (e.g. gpt-4o, gemini-1.5-pro, claude-3-5-sonnet-20241022, llama3)",
    )
    hybrid.add_argument(
        "--llm-endpoint",
        metavar="URL",
        help="custom LLM API base endpoint (e.g. http://localhost:11434 for Ollama or custom gateway)",
    )

    browser = parser.add_argument_group("browser", "execution verification and authenticated browsing")
    browser.add_argument(
        "--browser",
        choices=["firefox", "chrome", "chromium", "edge", "playwright"],
        default="firefox",
        help="browser backend for verification: selenium firefox/chrome/edge or playwright (default: firefox)",
    )
    browser.add_argument("--headless", action="store_true", help="run the browser headless (default: headless in CI/non-TTY, headed in a terminal)")
    browser.add_argument("--show-browser", action="store_true", help="force a visible (headed) browser window; implies --headless is off")
    browser.add_argument("--no-browser", action="store_true", help="HTTP-only mode (no Selenium)")
    browser.add_argument("--browser-workers", type=int, default=1, help="parallel browser instances (default: 1)")
    browser.add_argument("--browser-discovery", action="store_true", help="visit a bounded sample of crawled pages and scan same-scope XHR/fetch/navigation URLs")
    browser.add_argument("--browser-discovery-pages", type=int, default=10, help="maximum pages visited for browser route discovery (default: 10, max: 25)")
    browser.add_argument("--dom-source-probes", action="store_true", help="actively test storage, window.name, and postMessage DOM XSS sources (adds up to four browser reloads per candidate page)")
    browser.add_argument("--auth-state", metavar="PATH", help="Playwright storage-state JSON for authenticated browser discovery and verification")
    browser.add_argument("--confirm", choices=["auto", "browser", "http"], default="auto", help="verification strategy")
    browser.add_argument("--screenshot", action="store_true", help="save a screenshot for confirmed findings")
    browser.add_argument("--binary", help="explicit browser binary path")
    browser.add_argument("--user-agent", default=user_agent, help="User-Agent override")

    advanced = parser.add_argument_group("advanced analysis", "deep static and runtime detection")
    advanced.add_argument(
        "--ast-analysis",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="enable AST-based JavaScript taint analysis for DOM XSS (default: on; --no-ast-analysis disables)",
    )
    advanced.add_argument("--framework-bypass", action="store_true", help="enable framework-specific XSS bypass testing (React, Vue, Angular)")
    advanced.add_argument(
        "--extended-analysis",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "enable extended static surface analysis on the landing page "
            "(template injection, HPP, cookie XSS, WASM, web components, "
            "clipboard APIs; default: on; --no-extended-analysis disables)"
        ),
    )
    advanced.add_argument("--spa-crawl", action="store_true", help="enable SPA-aware hash route navigation and dynamic content discovery")
    advanced.add_argument("--csp-bypass", action="store_true", help="enable automated CSP bypass testing and payload generation")
    advanced.add_argument(
        "--dangling-markup",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "probe for dangling markup injection (attribute capture) when "
            "markup delimiters survive (default: on; --no-dangling-markup disables)"
        ),
    )
    advanced.add_argument(
        "--header-injection",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "probe query parameters for CRLF injection / HTTP response splitting "
            "(default: on; --no-header-injection disables)"
        ),
    )
    advanced.add_argument(
        "--header-injection-limit",
        type=int,
        default=12,
        metavar="N",
        help="maximum query parameters probed for header injection per URL (default: 12)",
    )
    advanced.add_argument(
        "--header-injection-budget",
        type=int,
        default=150,
        metavar="N",
        help=(
            "maximum CRLF/response-splitting requests per scan, so a large "
            "crawl cannot turn header probing into a flood (default: 150)"
        ),
    )
    advanced.add_argument("--graphql-xss", action="store_true", help="enable GraphQL schema introspection and XSS testing")
    advanced.add_argument("--enhanced-sinks", action="store_true", help="enable tracking of additional sinks (postMessage, Web Speech, WebGL, etc.)")
    advanced.add_argument("--storage-xss", action="store_true", help="enable storage-based XSS discovery (localStorage, sessionStorage, IndexedDB)")
    advanced.add_argument(
        "--service-worker",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Service Worker XSS detection and cache-poisoning analysis "
            "(default: on; --no-service-worker disables)"
        ),
    )
    advanced.add_argument(
        "--bypass-403",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="attempt 401/403 access-control bypasses before scanning protected routes (default: on; --no-bypass-403 disables)",
    )
    advanced.add_argument(
        "--bypass-attempts",
        type=int,
        default=24,
        metavar="N",
        help="maximum bypass request shapes per protected URL (default: 24, max: 64)",
    )
    advanced.add_argument(
        "--bypass-techniques",
        nargs="+",
        metavar="NAME",
        help="restrict bypasses to categories (header/path/method) or technique names",
    )
    advanced.add_argument(
        "--bypass-aggressive",
        action="store_true",
        help="also probe state-changing HTTP methods (POST/PUT/PATCH) while looking for a bypass",
    )

    network = parser.add_argument_group("network", "transport, pacing and concurrency")
    network.add_argument("--threads", type=int, default=10, help="parallel URL workers (default: 10)")
    network.add_argument("--concurrency", type=int, default=16, help="parallel HTTP requests (default: 16)")
    network.add_argument("--per-host-concurrency", type=int, default=4, help="maximum simultaneous HTTP requests per host (default: 4)")
    network.add_argument("--timeout", type=float, default=20.0, help="request/browser timeout in seconds")
    network.add_argument("--retries", type=int, default=2, help="retries per request (default: 2)")
    network.add_argument("--rate-limit", type=float, default=0.0, help="requests per second (0 = unlimited)")
    network.add_argument("--max-requests", type=int, default=0, help="maximum HTTP requests for the scan (0 = unlimited)")
    network.add_argument(
        "--max-requests-per-host", type=int, default=0,
        help="maximum HTTP requests per host (0 = unlimited)",
    )
    network.add_argument(
        "--max-requests-per-point", type=int, default=0,
        help="maximum HTTP requests per injection point (0 = unlimited)",
    )
    network.add_argument(
        "--reserve-for-confirmation", type=int, default=0,
        help="requests held back from discovery for confirmation checks (0 = none)",
    )
    network.add_argument(
        "--max-browser-seconds", type=float, default=0.0, help="maximum browser verification seconds (0 = unlimited)"
    )
    network.add_argument("--max-wall-seconds", type=float, default=0.0, help="maximum wall-clock seconds for the scan (0 = unlimited)")
    network.add_argument("--max-oob-polls", type=int, default=0, help="maximum OOB poll requests (0 = unlimited)")
    network.add_argument(
        "--no-planner",
        dest="no_planner",
        action="store_true",
        default=False,
        help="disable planner-driven scheduling/deferral (legacy investigation path; for A/B comparison)",
    )
    network.add_argument(
        "--max-investigations-per-endpoint", type=int, default=0,
        metavar="N",
        help="maximum candidates investigated per endpoint (0 = unlimited)",
    )
    network.add_argument(
        "--max-investigations-per-parameter", type=int, default=0,
        metavar="N",
        help="maximum candidates investigated per parameter name (0 = unlimited)",
    )
    network.add_argument(
        "--max-consecutive-per-endpoint", type=int, default=0,
        metavar="N",
        help="rotate away from an endpoint after N consecutive investigations (0 = no rotation)",
    )
    network.add_argument(
        "--baseline-max-age", type=float, default=0.0,
        metavar="SECONDS",
        help="invalidate a reused baseline older than this many seconds (0 = no age limit)",
    )
    network.add_argument("--proxy", help="HTTP(S) proxy, e.g. http://127.0.0.1:8080")
    network.add_argument("--insecure", action="store_true", help="ignore TLS certificate errors")
    network.add_argument(
        "--http2", action="store_true",
        help="multiplex requests over HTTP/2 via curl_cffi (requires the [http2] extra; falls back to aiohttp)",
    )
    network.add_argument(
        "--impersonate", metavar="PROFILE",
        help="curl_cffi browser TLS fingerprint to emulate, e.g. chrome124 or firefox133 (implies the curl transport)",
    )
    network.add_argument(
        "--max-response-bytes", type=int, default=5 * 1024 * 1024,
        metavar="N", help="maximum response body bytes analyzed (default: 5242880)",
    )
    network.add_argument(
        "--cache-url",
        default=os.environ.get("XOXSS_CACHE_URL", ""),
        metavar="URL",
        help=(
            "shared response cache, e.g. redis://127.0.0.1:6379/0 "
            "(default: $XOXSS_CACHE_URL, otherwise process-local only)"
        ),
    )
    network.add_argument(
        "--cache-ttl", type=float, default=60.0, metavar="SECONDS",
        help="TTL for cached responses (default: 60)",
    )
    network.add_argument(
        "--cache-size", type=int, default=512, metavar="N",
        help="maximum entries kept in the process-local cache (default: 512)",
    )
    network.add_argument(
        "--profile-run",
        action="store_true",
        help="profile the run with cProfile and print the hottest functions",
    )
    network.add_argument(
        "--profile-out",
        default="xoxss-profile.prof",
        metavar="FILE",
        help="where to write --profile-run stats (default: xoxss-profile.prof)",
    )
    network.add_argument("--headers", nargs="+", help="extra headers: 'Name: Value'")
    network.add_argument(
        "--cookies",
        nargs="+",
        help="cookies: 'name=value', 'a=b; c=d', or a JSON/Netscape cookies.txt path",
    )
    network.add_argument(
        "--cookie-file",
        metavar="PATH",
        help="cookie file (JSON, Playwright storage state, Netscape cookies.txt, or name=value lines)",
    )

    mass = parser.add_argument_group("mass mode", "stateless high-volume sweep")
    mass.add_argument(
        "--mass",
        action="store_true",
        help="stateless fast sweep: one request per parameter, no crawl/browser/state",
    )
    mass.add_argument(
        "--mass-params",
        metavar="NAMES",
        default="",
        help="comma-separated parameters tried on URLs without a query string",
    )
    mass.add_argument(
        "--mass-payloads",
        type=int,
        default=4,
        help="payloads tried per parameter in mass mode (default: 4)",
    )
    mass.add_argument(
        "--jsonl",
        metavar="PATH",
        help="append one JSON finding per line (mass mode or --param-audit)",
    )

    params = parser.add_argument_group("parameter audit", "harvest and reflection-check parameters")
    params.add_argument(
        "--param-audit",
        action="store_true",
        help="collect Wayback parameters and probe each one for reflection (collector + Gxss style) and exit",
    )
    params.add_argument(
        "--param-input",
        metavar="PATH",
        help="read seed URLs from a file (when set alone, Wayback harvesting is skipped)",
    )
    params.add_argument(
        "--param-source",
        choices=["wayback", "passive", "both", "none"],
        help="URL source for --param-audit (default: wayback, or none when --param-input is used)",
    )
    params.add_argument(
        "--param-limit",
        type=int,
        default=5000,
        help="maximum historic URLs to harvest for parameter audit (default: 5000)",
    )
    params.add_argument(
        "--param-max-checks",
        type=int,
        default=10000,
        help="maximum parameter reflection checks per audit (default: 10000)",
    )
    params.add_argument(
        "--param-batch-size", type=int, default=100,
        help="parameter names per reflection request (default: 100, max: 100)",
    )
    params.add_argument(
        "--param-marker",
        default="XoxssReflect",
        help="alphanumeric reflection marker used for each parameter (default: XoxssReflect)",
    )
    params.add_argument(
        "--param-data",
        metavar="BODY",
        help="POST URL-encoded form data or a JSON object for batched reflection checks",
    )
    params.add_argument(
        "--param-output",
        metavar="PATH",
        help="write the parameter-audit JSON report to this file",
    )
    params.add_argument(
        "--param-subs",
        dest="param_subs",
        action="store_true",
        default=True,
        help="include subdomains in Wayback harvesting (default: on)",
    )
    params.add_argument(
        "--no-param-subs",
        dest="param_subs",
        action="store_false",
        help="only harvest the exact host, not its subdomains",
    )

    output = parser.add_argument_group("output", "reports, logs and CI signals")
    output.add_argument(
        "--log-file",
        dest="output",
        metavar="PATH",
        help="write the full human-readable text log to this file (reports go to --report-dir)",
    )
    output.add_argument(
        "-o",
        "--output",
        dest="output",
        metavar="PATH",
        help=argparse.SUPPRESS,
    )
    output.add_argument("--report", default="all", help="json, md, html, sarif, compliance, collab, all or none (default: all)")
    output.add_argument(
        "--show-secrets",
        action="store_true",
        help="write raw JavaScript secret values into reports (default: masked)",
    )
    output.add_argument("--report-dir", default=os.path.join(default_state_dir, "reports"), help="report directory (used directly with --no-target-report; otherwise reports land in the per-target directory)")
    output.add_argument(
        "--target-report",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="store every scan artifact (reports, checkpoint, evidence, screenshots, finding DB) in one per-target directory (default: on; --no-target-report restores the flat layout)",
    )
    output.add_argument(
        "--target-report-dir",
        metavar="PATH",
        default="",
        help="root directory for per-target report directories (default: <state-dir>/target_report)",
    )
    output.add_argument(
        "--events-jsonl", metavar="PATH",
        help="write versioned JSONL scan lifecycle, discovery, and finding events",
    )
    output.add_argument("--verbose", action="store_true", help="verbose (debug) output")
    output.add_argument("--quiet", action="store_true", help="only print findings and errors")
    output.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    output.add_argument("--fail-on-findings", action="store_true", help="exit with status 2 when findings exist")
    output.add_argument(
        "--min-confidence",
        choices=("low", "medium", "high", "confirmed"),
        default=None,
        metavar="LEVEL",
        help=(
            "include unconfirmed evidence at or above this confidence level "
            "in reports as a diagnostic opt-in (low, medium, high, confirmed); "
            "by default reports contain confirmed findings only. Collection "
            "and exit-code behavior are unaffected"
        ),
    )
    output.add_argument(
        "--fail-on",
        choices=("any", "low", "medium", "high", "confirmed"),
        default=None,
        metavar="LEVEL",
        help=(
            "exit with status 2 when at least one finding meets this confidence "
            "floor (any, low, medium, high, confirmed); --fail-on-findings is "
            "shorthand for --fail-on any"
        ),
    )
    output.add_argument(
        "--replay",
        metavar="FINDING_ID",
        help="re-run one finding from a previous JSON report (one request + one browser check)",
    )
    output.add_argument(
        "--plugin",
        action="append",
        metavar="PATH",
        dest="plugins",
        help="load a plugin module (extra_payloads/auth_headers/refresh_auth/analyze_finding hooks); repeatable",
    )
    output.add_argument("--sarif", action="store_true", help="also write SARIF report (shorthand for --report ...,sarif)")
    output.add_argument("--findings-jsonl", metavar="PATH", default="", help="append confirmed findings as JSONL to PATH at scan end")
    output.add_argument("--mcp", action="store_true", help="run the MCP server over stdio (equivalent to the `mcp` subcommand)")
    output.add_argument("--serve", action="store_true", help="run the REST API server (equivalent to the `server` subcommand)")
    output.add_argument("--api-host", default="127.0.0.1", help="REST API bind host (default: 127.0.0.1 loopback only)")
    output.add_argument("--api-port", type=int, default=8787, help="REST API bind port (default: 8787)")
    output.add_argument("--api-token", default="", help="REST API bearer token (or XOXSS_API_TOKEN env; required to start)")
    output.add_argument(
        "--list-findings",
        action="store_true",
        help="list candidate findings from the local finding database (lifecycle + PoC status) and exit",
    )
    output.add_argument(
        "--finding-id",
        metavar="ID",
        help="filter --list-findings to one finding id (prefix match) with validation history",
    )
    output.add_argument(
        "--revalidate-limit",
        type=int,
        default=10,
        help="maximum pending/inconclusive database candidates revalidated per scan (default: 10)",
    )
    output.add_argument(
        "--replay-report",
        metavar="PATH",
        help="JSON report to load for --replay (default: newest *.json in --report-dir)",
    )

    persistence = parser.add_argument_group("persistence", "resume checkpoints and scan state")
    persistence.add_argument(
        "--env",
        "--config",
        dest="config",
        metavar="PATH",
        help="path to custom .env file (default: auto-discovers .env in working directory and user home)",
    )
    persistence.add_argument("--state-dir", default=default_state_dir, help="state/report root (default: .xoxss)")
    persistence.add_argument("--no-state", action="store_true", help="disable checkpoints")
    persistence.add_argument("--no-resume", action="store_true", help="ignore and reset the existing checkpoint")
    persistence.add_argument(
        "--resume",
        nargs="?",
        const="",
        default=None,
        metavar="SCAN_ID",
        dest="resume",
        help="resume a previous scan by checkpoint id (stem or digest prefix); bare --resume enables resume for the named target",
    )

    misc = parser.add_argument_group("misc", "utilities and diagnostics")
    misc.add_argument("--list-payloads", action="store_true", help="print built-in payloads and exit")
    misc.add_argument(
        "--list-payload-catalog",
        action="store_true",
        help="print every bundled repo catalog vector and exit",
    )
    misc.add_argument("--doctor", action="store_true", help="check the installation and exit")
    misc.add_argument("--list-tampers", action="store_true", help="print available tampers and exit")
    misc.add_argument(
        "--list-encoders", action="store_true", help="print the encoder registry and exit"
    )
    return parser
