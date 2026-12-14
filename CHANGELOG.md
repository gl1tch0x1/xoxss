# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Multi-occurrence reflection analysis (aggressive).** `analyze_reflection` now classifies up to six occurrences of the marker and prefers an executable one over an inert first hit (e.g. value escaped into a hidden field but raw in the body). When no occurrence is executable, the first occurrence's verdict is returned unchanged, so single-hit semantics and all evidence gates are preserved.
- **God-mode evasion pass.** `--god` now runs the bounded deterministic evasion pass (`--auto-evasion-limit`, default 48) after the fixed corpus, previously `--auto`-only. Every variant still requires executable reflection (and browser execution when available) to count.

### Changed
- **Efficiency/smoothness.** (1) `--help`/`--version` render through the light parser module without importing the scanner stack (~2.0 s → ~0.7 s; output byte-identical), and the console script now enters via `xoxss.__main__:main`. (2) BeautifulSoup imports lazily on first parse and prefers the `lxml` backend when installed (capability-gated, `html.parser` fallback). (3) Crawler page-surface extraction (links, script inventory, SPA routes, endpoint mining) runs in `asyncio.to_thread` so CPU-bound parsing no longer stalls the event loop. (4) aiohttp connector limits scale with configured concurrency (`limit = max(100, 2×concurrency)`, per-host `max(8, 4×per-host)`) instead of a fixed 100-socket ceiling that throttled high-concurrency scans. (5) `USER_AGENT` moved to stdlib-only `core/config.py` (re-exported from `core/http`). No checkpoint/report/DB formats change; resume compatibility is preserved.
- **Moderate console cleanup (deduped repeats, dim notes, compact status).** Identical ok/info/warn lines now print once and flush as a single dim `(repeated ×N more)` note at the next phase header or finding; per-host CSP bypass warnings aggregate via `Console.note_once` into one live warning plus a `(+N more)` note (every host remains in `csp_issues`/reports); passive-recon source failures render as dim `[·]` lines instead of orange warnings (totals still warn when *all* sources fail); new always-visible but quiet `dim` level respects `--quiet`. Live status elapsed uses a compact human format (`45s` / `1m15s` / `46h17m`) instead of unbounded `MM:SS`, and the progress bar widens to 18 cells. Phase structure (numbered dotted rules) and all data/report formats unchanged.
- **Minimal professional console (v3 design).** Default CLI output is now sparse and professional: a clean wordmark header (name, version, authorized-use line, hairline rule) replaces the block-letter art; section headers are numbered phase lines (`01  RECON & WAF FINGERPRINT .......`); routine `info` chatter is verbose-only (warnings, phase completions, and important lines always show); the operation briefing collapses from a boxed panel to two plain lines; confirmed findings render as a compact three-line block (severity line, inline payload, evidence/PoC line) with the full block reserved for `--verbose`; the live status line and scan summary collapse to single-line footers (`N confirmed · M leads · R req · rate/s · elapsed` + progress bar). No data or behavior changes — full detail remains in JSON reports and verbose mode.

### Added
- **WSDL-driven SOAP operation enumeration.** `--wsdl FILE|URL` (and automatic `<endpoint>?wsdl` discovery) parses WSDL 1.1 services, bindings, portType operations, message parts and XSD wrapper elements, then sends a well-formed envelope per declared operation with the correct endpoint, `SOAPAction` (or SOAP 1.2 action) and body element names. Declared endpoints are scope-filtered; document/literal and RPC styles are both supported. The previous generic envelope-reflection probe remains as the fallback when no WSDL is available.
- **Optional fast backends (`xoxss[fast]`).** New `xoxss/compat.py` capability-detects and uses `orjson` (JSON), `lxml` (XXE-hardened XML), `selectolax` (crawler script/link harvesting) and `pydantic` (REST request validation), each with a behavior-identical stdlib/BeautifulSoup fallback. Ingested HAR/spec JSON, the REST API, SOAP envelopes and the crawler use the fast paths when installed; `--doctor` reports which are present. `httpx` remains an explicitly optional adapter backend, never a replacement for the budget/scope-enforcing `HttpEngine`.
- **Bounded REST job retention.** Terminal scan jobs are capped (`MAX_TRACKED_JOBS`) so polling history cannot grow memory without bound, and `/findings` rejects malformed limits/non-existent state directories instead of raising a server-side traceback.
- **Modernization: spec models, verifier package, ingestion, structured injection, interfaces, plugins.** Additive modules over the existing engine (no CLI breakage): `xoxss/models.py` (slots `FilterProfile` with per-character survival states + early-exit, `AttackClass`/`EvidenceGrade`/`InjectionLocation` mappings onto `Finding`); `xoxss/transport.py` (adapter over `HttpEngine` with verified capability detection — httpx/curl_cffi absent are reported, never assumed — plus cross-origin credential stripping); `--resume <scan_id>` checkpoint resolution (`core/state.py` scan-id helpers); `xoxss/verifier/` (canary prober over `PerCharProbe`, raw-text placement classification, tree-sitter JS sink analysis with regex fallback, CSTI detection/grading); `xoxss/ingestion/` (`--har`, `--request`, `--openapi-file`, `--postman` → targets + parameter seeding); `xoxss/injector.py` (FUZZ markers, JSON paths, GraphQL bodies, XXE-guarded SOAP envelopes, multipart); GraphQL XSS vectors are now actually delivered (read-only queries only; previously generated and counted but never sent) and `--soap` envelope probing added; `--sxss-trigger-url` stored render targets checked first; blind payloads auto-drop into User-Agent/Referer/X-Forwarded-For; `xoxss mcp` / `--mcp` stdio MCP server (dual SDK v1/v2 adapter, verified against installed mcp 2.3) and `xoxss server` / `--serve` loopback REST API (mandatory bearer token, bounded job queue) sharing `interfaces/handlers.py`; `--plugin <path.py>` hooks (extra payloads, auth headers, auth refresh, per-finding analyzers); `--sarif` shorthand and `--findings-jsonl` streaming export; `mcp`/`dom` pip extras. Benchmark requests +48 (GraphQL delivery now sends its vectors); detection unchanged at 41/41.
- **Per-target report directories (`--target-report`, default on).** Every scan now creates one directory per target up front — `<state-dir>/target_report/<target-slug>/` (override root with `--target-report-dir`); slug is `<host>[-<path>]-<digest6>` of the normalized target. Reports (timestamped + `*-latest.*`), checkpoint state, finding DB (`temp/findings.db`), evidence bundles, and screenshots all live inside that single directory. `--no-target-report` restores the legacy flat layout under `--state-dir`/`--report-dir`. Replay's default report search and the `--list-findings` inspector now aggregate across per-target directories; the benchmark runner passes an isolated `--state-dir` per case.
- **Substantial path-fuzzing wordlist with SecLists auto-detection.** New bundled `xoxss/data/path_wordlist.txt` (1,025 curated high-value entries: API/Swagger/OpenAPI/GraphQL discovery, actuator/console surfaces, admin/auth panels, config & secret files, backups, CMS fingerprints, devops UIs, upload/media, REST resources, well-known/OIDC/SAML endpoints) replaces the heavily duplicated built-in list as the primary source. `load_wordlist` now merges, in priority order: `--endpoint-wordlist` file → local **SecLists** installs (auto-detected under `XOXSS_SECLIST_DIR`/`XOXSS_WORDLIST_DIR` or the usual `~/SecLists`, `/opt/SecLists`, `/usr/share/seclists` locations — `common.txt`, `raft-small-words.txt`, `quickhits.txt`, …) → bundled wordlist → built-in `DIR_WORDS` fallback. The active source is named in fuzzing output (`wordlist_source_label`).
- **Multi-host recon path fuzzing (`--fuzz-hosts`, default 4; god mode 8).** After subdomain enumeration, path fuzzing now probes the target, the apex domain, and the top-ranked discovered subdomains (ranked by name keywords: api/admin/auth/dev/staging/… first) under one shared probe budget (`--fuzz-budget`, god mode 1500), instead of only the target origin. Every origin is scope-checked.
- **Fuzz probe telemetry (`stats.fuzz_probed`, `state.extra["fuzz_stats"]`).** Both fuzz callers record probed/error/soft-404-filtered counts and the status histogram; the console summary gains a "Fuzz probes" row.
- **Temporary candidate-finding database (`xoxss/core/finding_db.py`).** SQLite (stdlib, WAL) store at `<state-dir>/temp/findings.db` (in-memory when `--no-state`) recording every accepted candidate — findings and leads — with a validation lifecycle (`detected → pending_validation → validating → confirmed`, plus `inconclusive` for transient failures, `rejected` for positive non-execution evidence or supersession, `expired` via a 30-day retention sweep). Transitions are guarded, append-only history is preserved, stronger evidence upgrades in place, and checkpoint state backfills the DB on resume. No credentials are stored.
- **Verified PoC lifecycle (`xoxss/scan/poc.py`).** PoCs are generated only for confirmed findings, typed by reproduction method (`url`, `instructions` for stored/blind, `request_template` for authenticated findings with redacted headers). URL PoCs start `validation_pending` and are independently re-executed with a **fresh marker token** (plain, comment, and `String.fromCharCode` forms) in a leased browser before being marked `verified`; `failed` reproductions leave the finding confirmed, timeouts/unavailable browsers are `inconclusive`. PoC state is persisted per finding and surfaced in console blocks and JSON (`poc_type`, `poc_status`, `validated_at`).
- **Bounded candidate revalidation (`--revalidate-limit`, default 10).** Due `pending_validation`/`inconclusive` DB candidates are retried at scan end with persisted attempts and exponential backoff (max 3 attempts); a fresh-marker proof upgrades the candidate to a confirmed finding in-run.
- **Findings inspector (`--list-findings`, `--finding-id`).** Diagnostic CLI view over the finding database: lifecycle counts, per-finding PoC status, and validation history without flooding normal scan output.

### Fixed
- **Quiet cancellation teardown (no unretrieved-future noise).** Ctrl+C during a scan previously printed `Future exception was never retrieved / Connection closed while reading from the driver` after the checkpoint lines: Playwright dialog handlers ran as untracked `create_task`s and driver protocol futures surfaced at GC during shutdown. Dialog tasks are now tracked with consumed exceptions and gathered at engine stop, and a loop exception-handler filter (installed once per loop at Playwright teardown) swallows exactly the driver-closed signature while delegating everything else. The app-layer interrupt line is now a dim resume hint (`checkpoint saved; rerun the same command to resume`) instead of a second warning duplicating the scanner's cancellation line. Regression-tested in `tests/test_browser_teardown.py` and verified with a live mid-scan cancellation (single ready/unavailable lines, checkpoint saved, zero loop-handler noise).
- **Zero-result parameter mining no longer renders as a green completion.** `_recon_mine` unconditionally logged `[+] Parameter mining complete: 0 parameter(s) discovered`; a zero result (the common case when no unknown parameter reflects) now renders as a dim line with probe context (`probed N name(s) on M endpoint(s)`), while nonzero discoveries keep the green completion line. (Path-fuzzing zero results already had dedicated WAF/soft-404/error branches and are unchanged.)
- **Single-line OOB/browser failure reporting (recon-phase noise).** One interactsh registration failure previously printed three warnings (client, `OOBManager`, scanner), and the reason could render empty (`https://oast.pro: `) when the transport exception stringified to `""`. Registration now formats non-empty error details (`_format_error_detail`), retries once after a 1.5 s backoff for transient fleet failures, and records the reason on `InteractshClient.last_error`; `OOBManager.start` emits the single actionable line (`OOB transport interactsh unavailable: <reason>; blind callbacks will not be confirmed`) and the scanner's duplicate warning is gone. Browser engines now log ready at debug level and `BrowserPool` logs exactly one `… browser ready (headless) xN` line per pool start (console dedupe remains as a safety net). Regression-tested in `tests/test_oob_browser_reporting.py`.
- **Post-implementation audit fixes.** (1) OOB in-place upgrades now sync the candidate DB and generate the PoC record — previously the DB row kept the pre-callback confidence/lifecycle and blind findings had no PoC record. (2) PoC validation for stage-built reproduction URLs (DOM dispatch, clobbering, gadgets) now swaps the fresh marker into the existing PoC URL instead of rebuilding it via `poc_for_point`, which silently dropped the payload for non-query/fragment/path sources and false-failed legitimate PoCs. (3) Non-GET findings now get `request_template` PoCs instead of URL PoCs that navigation cannot reproduce. (4) PoC validation re-checks target scope before navigating, so candidates recorded under a wider earlier scope cannot be executed out of scope after `--exclude` tightening. (5) `:memory:` finding databases keep one held connection (per-call connections each saw a fresh empty DB and the startup retention sweep failed with "no such table").
- **Strict normal reporting: confirmed findings only.** Default reports (JSON `findings`, HTML/Markdown tables, SARIF, console summary verdict/counts) now contain only confirmed vulnerabilities. Medium/high evidence moves to a clearly labelled `unverified_evidence` channel (JSON array + HTML/Markdown/console sections) and is excluded from finding counts; `--min-confidence` remains as the explicit diagnostic opt-in. Live console output prints full blocks only for confirmed findings (compact one-liners otherwise, full blocks in `--verbose`). The benchmark runner evaluates detection over confirmed ∪ unverified evidence (TP/FP unchanged: 41/41) and now also reports per-case `confirmed_findings` separately.
- **Residual unverified-output noise demoted (classification-only; no extra requests or browser work).** Browser-rejected reflections (executable reflection the browser loaded without executing) drop from `medium` findings to low-confidence leads — that is rejection evidence, not a finding. Dangling-markup HTTP captures drop `high`→`medium`, unproven CSP JSONP gadgets and served-but-unexecuted file uploads drop `high`→`medium` (unexecuted evidence is capped at medium), and JavaScript secret pattern hits drop to low leads (severity retained in tags/evidence; most bundle matches are public identifiers or fixtures). Console summaries collapse the auxiliary observation sections (JSONP/CSP/CORS/TT/clobber/postMessage/WebSocket/storage/service-worker/uploads/GraphQL/DOM-surface) into one counts line unless `--verbose`, and HTML/Markdown aux tables are capped at 100 rows with truncation notes (JSON remains full-fidelity). JSON report bloat trimmed: `blind_markers` and `external_findings` capped at 500, `transformation_observations` at 300, planner `test_plans` at the last 200. Benchmark unchanged at 41/41 with identical wire-request counts.
- **Path fuzzing silently reported "0 discovered" with no reason.** Recon fuzzing probed only bare words (extensions defaulted to `("",)`), capped by the unrelated `max_urls` knob, on the target host only; the post-crawl phase truncated the expanded list to the word limit so extension variants never ran. Worse, a bot-wall/challenge page served with HTTP 200 (e.g. DataDome-style) made every probe indistinguishable from calibration, yet the caller printed a green "Path fuzzing complete: 0" — the indistinguishability warning only fired for 401/403/429 baselines. Fixes: `DirFuzzer` separates word-load limit from `probe_limit` (bare-first expansion, generation bounded), recon fuzzing uses curated extension variants and the fuzz budget, the post-crawl phase shares a total probe budget across directories, and zero results are now diagnosed from probe telemetry (WAF-blocked baseline, soft-404/challenge catch-all, or all-probes-failed) instead of a misleading clean zero. Also fixed an off-by-one in `load_wordlist`'s fallback fill that could exceed the requested word cap by one.
- **Blank OPENAPI DISCOVERY section.** Recon now prints an explicit "0 operation(s) discovered" line instead of an empty section.
- **False-positive flood: unverified candidates are now leads, not findings.** Low-confidence candidates (inert/escaped reflections, static taint/clobber/mutation/PP pattern hits, extended-analyzer matches, external-tool matches, header/cookie reflections) are routed by `add_finding` into a separate `leads` channel instead of `findings`. Leads no longer inflate finding counts, print full console finding blocks, persist into checkpoint `findings`, resurrect as findings on resume, or trigger `--fail-on`. They remain fully visible in reports under their own sections: JSON `leads`/`leads_total`, HTML/Markdown "Unverified Leads" sections, and a compact console-summary section with an honest "no verified findings" verdict when only leads exist. A stronger duplicate (e.g. browser-confirmed execution) still upgrades a lead into a real finding and clears it from the checkpoint. Legacy checkpoints storing lows inside `findings` are migrated on load (lows restore as leads and the checkpoint is pruned). Verified empirically against the benchmark fixture's negative controls: `/escaped`, `/script-escaped`, `/comment`, `/textarea`, `/event-data`, `/unreachable` previously each emitted one low "unconfirmed reflection" finding under `--god`; now zero findings, one lead each. Benchmark unchanged at 41/41 (TP=27 FP=0 FN=0 TN=14).
- **`--god` scans no longer crawl at ~1 request/second.** The adaptive smart rate limiter collapsed under normal scanning traffic: 404 responses counted as limiter failures (`success = status < 400`), and measured response time included the limiter's own wait, feeding a self-reinforcing slowdown to the 1 req/s floor — with queued slot reservations every request appeared to take ~4 s, and a god-mode run against a loopback fixture wedged for over an hour. Fixes: only 5xx/transport errors count as failures; elapsed time is measured after rate limiting (both transports); exception paths no longer record synthetic retry backoff as response time; the error rate is a recent-outcomes window that can recover. The same fixture run now completes in ~350 s.
- **External-tool subprocess deadlines are now real.** `ToolRunner.run` awaited stdout/stderr EOF and stdin drain *before* arming its timeout, so a wedged child (e.g. dalfox/nuclei under `--god`) hung the scan forever. Stream collection, stdin write and process exit now run under one `wait_for` deadline with kill-and-reap on expiry.
- **`BrowserPool.borrow()` has an overall acquisition deadline** (default 600 s, overridable per call). Previously a wedged worker that never returned to the queue blocked acquisition indefinitely.
- **Silent optional-module failures are surfaced.** `HAS_ADVANCED`/`HAS_AI`/`HAS_HYBRID`/`HAS_EXTENDED`/WAF import errors are captured and warned about in `XSSScanner.__init__` — unconditionally for always-on subsystems (WAF fingerprinting, extended analyzers), and when the user requested the feature for opt-in ones (`--mxss`, `--proto-pollution`, `--graphql*`, `--ai`, `--hybrid`/`--oracle-verify`) — instead of silently no-op'ing with exit 0. The god-mode briefing no longer misreports a broken AI module as "off (no key)".
- **`--interactsh-token` flag added** (plus `ScanConfig.interactsh_token` and `XOXSS_INTERACTSH_TOKEN` env fallback): token-authenticated self-hosted interactsh servers were previously unreachable because the token was read from an attribute nothing ever set; the OOB setup path now passes it too.
- **`--cookie-test-limit` flag added** and the `ScanConfig` default aligned to the CLI's long-standing 10 (config said 5, CLI silently used 10).
- **`--no-color` honoured from the parsed namespace** as well as raw argv (programmatic use / `--no-color=true` previously ignored it).

## [2.2.0] - 2026-12-10

### Added
- Release automation for building distributions, publishing packages, and creating GitHub releases from version tags.
- Release documentation describing the versioning and publishing workflow.
- **Optional distributed response cache.** New `xoxss/core/cache.py` adds a `CacheBackend` protocol, an in-process `MemoryCache` (bounded TTL + LRU) and a lazy `RedisCache` backend with a process-local fallback on any failure; the HTTP engine serialises cached responses (1 MiB value cap) and honours `--cache-url` / `XOXSS_CACHE_URL`, `--cache-ttl S`, `--cache-size N` (package extra `xoxss[redis]`).
- **Performance profiling.** New `--profile-run` / `--profile-out FILE` CLI flags run the selected mode under `cProfile`, write stats and print the top functions (default output `xoxss-profile.prof`).
- **Structured detector failure logs.** Detector failures now capture a bounded stack trace (`MAX_TRACEBACK_LENGTH`) and emit a structured log record via `xoxss.core.diagnostics` (`DetectorFailure.to_debug_dict`, `trace` field).
- **MkDocs documentation.** Added `mkdocs.yml`, `docs/index.md`, `docs/ARCHITECTURE.md` (component map, scan lifecycle, failure isolation and cache flow diagrams) and `docs/api.md` (generated API reference pages).
- **Planner-authoritative scheduling (Stage 3.3.4).** New `CandidateScheduler` (`xoxss/scan/differential.py`) is the execution-order authority for injection-point investigations: explainable priority ordering (priority, score, source rank), duplicate suppression, per-endpoint/per-parameter investigation caps (`--max-investigations-per-endpoint`, `--max-investigations-per-parameter`), anti-starvation rotation (`--max-consecutive-per-endpoint`), and deferrals that persist across resume — transient (budget/low-signal) deferrals re-queue while cap deferrals keep their restored counters. Every decision is emitted as a hash-chained `candidate.*` event with its reason; the planner yields scheduling actions only, never a vulnerability verdict. `--no-planner` restores the legacy investigate-everything path for A/B comparison on identical fixtures and budgets.
- **Context-aware test plans.** New `xoxss/scan/test_plan.py` maps the observed reflection context to the minimal justified test set (char matrix, polyglot, dangling markup, DOM insertion, URL scheme, script execution, stored follow-up) with a recorded reason per plan; inert reflections (JSON, comments, escaped output) receive no payload corpus and no browser check. Plans gate execution, are persisted for resume, and are reported in the JSON `planner.test_plans` block.
- **Hard scan budgets, browser leases and a scan-wide deadline.** New `xoxss/core/budget.py` ledger enforced inside `HttpEngine` for every outbound request (`test_id`/`point_key`/`confirmation` correlated on injection, baseline, stored, header, cookie, JSONP and CRLF probes): `--max-requests`, `--max-requests-per-host`, `--max-requests-per-point`, `--reserve-for-confirmation`, `--max-oob-polls`, `--max-response-bytes`. Browser verification (`--max-browser-seconds`) reserves a lease before launch — capped so concurrent jobs cannot jointly overshoot — and settles by measured monotonic elapsed time on success, timeout, crash and cancellation. `--max-wall-seconds` is a monotonic scan-wide deadline propagated to HTTP, browser, OOB and workers; runs end with an explicit outcome (`completed`, `deadline_exceeded`, `budget_exhausted`, `cancelled`) and preserve partial evidence.
- **Baseline lifecycle hardening.** Differential baselines are keyed on hashed identity fingerprints (method, URL, parameter, auth profile, session, headers, content type, body shape — never plaintext secrets), expire by age (`--baseline-max-age`), invalidate on auth/session/header change, and persist across resume. Auto-capture stays GET-only: state-changing requests are never replayed, so non-GET comparisons remain inconclusive rather than silently equal.
- **Benchmark corpus expansion with ground truth.** Corpus grew to 33 cases (URL-attribute, SVG, comment/textarea/data-attribute inert controls, safe `textContent` sink, volatile-template negatives, API→DOM, delayed/framework DOM, duplicate-discovery self-link, per-case-capped multi-parameter endpoint) with a machine-readable manifest (`benchmarks/ground_truth.json`: expected outcome, vulnerable/not-vulnerable classification, rationale) validated by the runner before execution (exit 2 on mismatch). The runner records per-case planner metrics (candidates, investigated, deferred reasons, duplicates, requests per candidate), passes budget flags through to both planner modes, and supports `--legacy-ref REF` — the genuine historical build extracted read-only via `git archive` — for honest before/after comparison (HEAD: 29/33, TP=20 FP=1; current: 33/33, FP=0).
- **Recon robustness: status-aware passive/subdomain sources.** `PassiveURLCollector` and `SubdomainFinder` now surface HTTP status failures (401/403/429/5xx) as source errors instead of parsing error bodies into silent zero results, retry transient timeouts/429/5xx once (crt.sh and Wayback shed load with 502/503), and include RapidDNS in the default subdomain sources. The scanner warns per failed source (and when every source failed) instead of logging at debug level only, path fuzzing on a WAF-blocked target (calibration path returns 401/403/429 like every probe) reports "indistinguishable" rather than a clean zero, and passive-only recon now widens scope to sibling subdomains like subdomain mode does — previously passive-only runs dropped every non-apex URL at the scope filter.
- **Redesigned terminal UI.** The operation briefing is now a solid-filled, brand-red panel (readable on transparent/dark terminal themes) with the real evidence value and concurrency labelled as such; section rules are bright brand-red with bold white titles instead of dim grey; log-level symbols are bold; preformatted blocks (panels, banner art, JSON dumps, tracebacks) keep their own alignment (the raw-output continuation indent previously shifted every line after the first by four columns, breaking the briefing box); and the live status line is fitted to the terminal width instead of wrapping and smearing on redraw.
- **Per-wire budget accounting.** `HttpEngine` now charges the budget for every actual HTTP exchange — redirect hops and retry attempts included — via a per-request wire-charge context threaded through both the aiohttp and curl transports, so `--max-requests` (and the per-host/per-point/reserve limits) counts wire traffic, matching `stats.requests`. Previously only the first exchange of a logical call was charged, undercounting redirect chains and retries. The curl impersonate-fallback now also preserves budget correlation (`test_id`/`point_key`/`confirmation`) instead of dropping it.
- **Mass-mode scope enforcement.** `run_mass` validates every listed target through `Scope.in_scope` before enqueueing (and re-checks in `sweep`), so `--include`/`--exclude` patterns, userinfo URLs and malformed ports in large URL lists are actually enforced — previously scopes were built per-target (tautologically admitting each target) and only used for redirect checks, so excluded listed URLs were still swept. Out-of-scope skips are counted and reported.
- **Provable payload sanitization.** The sanitizer now rewrites *every* absolute/protocol-relative FQDN URL in a payload (XHR/fetch targets, `object`/`embed` data, stylesheet links, `window.open`, `view-source:` frames — not just known callback hosts and loading attributes), preserves `xmlns` namespace declarations and IANA documentation hosts, and then verifies the result in decoded forms (HTML entities, percent-encoding, `\uXXXX`/`\xXX` escapes, quote-concatenation of known callback hosts, nested schemes, numeric-IP hosts). Payloads whose exfiltration URL survives decoding are dropped at load (`sanitize_corpus` at every pool — built-in, catalog, lazy pack, custom/JSON/remote files, the detection catalog, and AI-generated payloads, which previously bypassed exfiltration sanitization entirely), so served pools are provably free of third-party FQDN fetch targets in raw and decoded forms. Audit before: 97 raw residual hits (e.g. `xssme.html5sec.org` XHR targets); after: only namespace declarations, IANA example hosts and non-host comment junk remain. Single-label intranet names constructed at runtime remain a documented residual.
- **Cross-surface stored-XSS tracing.** `check_stored` now also probes print/export render variants of the primary page (`?print=1`, `/print`) alongside the main view, catching payloads that are escaped on the normal page but execute in print/export renderings (the ASRS print-page class). Variants interleave right after the primary page within the existing stored-page budget.
- **File-upload XSS stage.** When a form carries a file field (discovered points or a stage-local form scan, since `parse_form` excludes file inputs from normal points), the scanner uploads marker SVG/HTML files via multipart, follows render candidates from the upload response, and confirms execution in the browser (or reports a high-confidence lead when the file is served back with an executable content type).
- **Prototype-pollution static→dynamic wiring.** The DOM inventory runs the existing static PP detector over page scripts (merge/extend sinks + gadget chains + confidence); high-confidence candidates trigger the runtime pollution proof and gadget exploitation stage even without `--proto-pollution`, closing the static-hint-only gap.
- **Sanitizer fingerprinting.** The inventory detects DOMPurify (with version and config keys near the sanitize call, including `SAFE_FOR_XML: false`), sanitize-html and js-xss usage in bundles, recorded as `sanitizers` leads — pointing mXSS payload selection at the sanitizer actually present.
- **Blind-XSS benchmark coverage.** The corpus gained a loopback generic-callback case (`/blind-store` + `/oob-poll`): stored blind payloads beacon to the fixture poller and are correlated into confirmed findings through the real `CallbackPoller`/`OOBManager` path (33 → 41 cases total with the proto-pollution, file-upload and print-view cases).
- **Advanced-tier payloads and blind CSS beacons.** Declarative-partial-updates (`<template for>`/`<template patchsrc>`) and template-expression-reassembly shapes joined the HTML/SVG pools. Blind payload generation gained a CSS `@import` beacon variant (sent alongside the JS beacons) that fires where JavaScript execution is blocked but style injection parses.
- **Sanitizer-targeted mXSS ordering.** When the DOM-surface inventory has fingerprinted a sanitizer on the target (DOMPurify/sanitize-html/js-xss), targeted payload lists stable-partition mutation-XSS shapes (namespace confusion, integration points, rawtext breakouts, selectedcontent re-clone, depth flattening, template reassembly) to the front of the per-point budget.
- **Blind callback classification and probe expiry.** DNS-only callbacks are capped at `high` (kind `Blind XSS (DNS callback)`) since resolution alone does not prove execution; HTTP(S) beacons carrying the marker still confirm. OOB registrations expire after 24 h by default (`OOBManager.registration_ttl`) so stale probes cannot correlate into later scans.
- **Audit-chain finalization and replay auth distinction.** Scans record the JSONL hash-chain head/count (`audit_head`/`audit_events`) into checkpoint state and the JSON report `audit` block. Replay results now carry `auth_expired` (HTTP 401/403) with an explicit warning, distinguishing credential expiry from a fixed vulnerability.
- **DOM-surface/baseline report surfacing.** JSON reports gained `dom_surface`, `sanitizers`, `csp_gadgets` and `baselines.stats` blocks; HTML/Markdown reports and the console summary gained matching DOM-surface sections (sanitizers, clobber/PP candidate counts, CSP gadgets). `BaselineManager` tracks captures/hits/misses/expiries/invalidations/restores as telemetry for future `--baseline-max-age` default decisions (default unchanged: no age limit).
- **DOM attack-surface inventory and dynamic stages.** New `xoxss/scan/dom_inventory.py` statically enumerates sources/sinks in page scripts (location/storage/referrer/`window.name` sources; `innerHTML`/`document.write`/jQuery sink families; postMessage listeners with an origin-checked flag; clipboard handlers; read-but-never-assigned `window.G.P` clobbering candidates; `script.src` assignments; JSONP-ish endpoints), persisted as `dom_surface` leads. New `xoxss/scan/dom_surface.py` mixin turns leads into browser-proven findings: cross-origin postMessage dispatch with a spoofed `MessageEvent` origin (the existing `--dom-source-probes` same-page dispatch could not distinguish origin-checked handlers), synthetic clipboard-paste dispatch via `DataTransfer`, DOM-clobbering payloads delivered through reflected points (`<iframe name=G>` + `<a id=P href=data:…>`) confirmed by the oracle, and CSP JSONP-gadget hunting (parse `script-src`, probe allowlisted-origin endpoints for callback reflection as JavaScript, prove execution end-to-end when a page loads the gadget into a script element). The existing postMessage source probe now also dispatches with a foreign origin instead of self-posting.
- **Mutation-XSS (mXSS) payload families.** Namespace-confusion (MathML `mtext/mglyph/style`), comment/CDATA-in-attribute, integration-point (`foreignObject`, `annotation-xml`), rawtext/RCDATA closing-tag-in-attribute, foster-parenting, `<selectedcontent>` engine-deferred re-clone, and depth-limit-flattening (600-deep nesting) shapes added to the HTML/SVG context pools in both `scan/payloads.py` and `detection/payload.py`. They are inert against non-sanitizing targets and execute only where a sanitizer's serialize/reparse round-trip mutates them — browser confirmation remains the arbiter. Benchmark corpus grew 33 → 37 cases with origin-checked-postMessage (negative), DOM-clobbering, CSP-JSONP-gadget and clipboard-paste fixtures.

### Changed
- **Browser confirmation is driven through protocols, so it is testable without a driver.** The scan coordinator now talks to `BrowserLike`/`BrowserPoolLike` (`xoxss/core/protocols.py`) instead of the Selenium and Playwright classes, and the marker matcher is a module-level function (`browser.match_token`) rather than a `BrowserEngine` staticmethod. `validate_execution`, `confirm_in_browser` and the stored-XSS path are covered end to end against a scripted engine, alongside new tests that make the tree-sitter fallback, the enhanced DFG slice and LLM triage actually raise and assert each failure reaches that run's ledger.
- The changelog is now maintained in one file. The detailed history that used to live in `docs/CHANGELOG.md` has been merged here, and `docs/CHANGELOG.md` now points at this file.
- **Hypothesis property tests and coverage ratchet.** Added `tests/test_properties.py` plus a coverage-boost suite covering cache round-trips, context mutator, payload grammar and rate limiting; the coverage gate remains a ratchet (currently satisfied at the measured baseline).
- **Additional coverage suite.** Added tests for path-vector injection, the special-character reflection matrix, parameter-risk/URL helpers and other low-coverage helpers; total coverage rose to the current measured baseline and the ratchet was lowered to the enforced floor.
- **Reports surface planner state.** JSON reports gained a top-level `planner` block (`enabled`, scan `outcome`, scheduler stats including deferred reasons and duplicates, `test_plans`); HTML reports add planner outcome/deferred cards and a Planner section, and Markdown reports a matching section. Existing finding evidence gates are unchanged: `confirmed` still requires execution evidence, and unverified reflections are downgraded to `needs_review` rather than silently confirmed.
- **Repo-wide lint/type cleanliness.** `ruff check` and `pyright` now pass over the whole tree (44 pre-existing findings fixed: dead/duplicate imports, `setattr`→attribute access in the finding state machine, mid-file imports hoisted, plus a `requeue_deferred` signature widened to `Iterable[str]`).
- **Scanner decomposed along its mixin architecture.** `scanner.py` shrank from 7,716 to 6,970 lines: mass mode + target gathering + header/cookie parsers moved to `xoxss/scan/mass.py`, operation briefing to `xoxss/scan/briefing.py` (`BriefingMixin`), recon orchestration (subdomains/passive/OpenAPI/fuzzing/mining/external) to `xoxss/scan/recon_ops.py` (`ReconMixin`), and finding evidence normalization to `xoxss/scan/finding_policy.py` (`normalize_finding_evidence`). `XSSScanner` remains the facade — method names, re-exports (`run_mass`, `gather_targets`, `MASS_*`) and public behaviour are unchanged.
- **Silent broad catches recorded or narrowed.** The remaining `except Exception: pass` sites in the scanner, HTTP engine and recon collectors now record through the diagnostics ledger (`_detector_failed`: SPA-crawl fetch, browser-lease settle, marker-state persistence, diff-observation/scheduler writeback, reflection-planner decision, GraphQL introspection, CSP bypass vectors, state-resume imports) or are narrowed to the specific exception types they actually tolerate (payload-engine cache attach, uvloop install, resolver fallback, byte-budget charge, CommonCrawl index parse), so intentional fallbacks no longer hide real bugs.
- **Coverage ratchet raised.** Measured total coverage rose 60% → 66.0% with the wire-budget, mass-scope, sanitizer-corpus-sweep, recon-surfacing, payload-engine load, DOM-surface and P1 tests (`core/http.py` 52% → 64%, `scanner.py` 39% → 49% at 3,770 → 2,845 statements, `engine/crawler.py` 14% → 62%, `oob/base.py` 29% → 87%, `core/browser.py` 32% → 46%); `fail_under` raised 50 → 62. The 70% audit target is unchanged.
- **Scanner decomposed further.** Payload-point execution (reflection probing, per-point test flow, polyglot/dangling/mutation passes) moved to `xoxss/scan/probe.py` (`ProbeMixin`, 829 lines) and browser verification (`validate_execution`, lease-accounted `confirm_in_browser`) to `xoxss/scan/browser_verify.py` (`BrowserVerifyMixin`). `scanner.py` is now under 5,900 lines; `XSSScanner` remains the facade with identical public methods.

### Fixed
- **Dangling-markup probing no longer preempts the payload corpus.** The probe ran before the corpus and returned on its first successful capture, so any page with markup after the injection point reported `Dangling Markup Injection` and never tested a payload: a textbook reflected XSS was reported as attribute capture, at `high` instead of `confirmed`, and `--fail-on confirmed` could not fire. Dangling markup is now a fallback that runs only when the corpus and the HTTP-evidence pass recorded no `high` finding. The AI fallback is likewise skipped when deterministic evidence already exists, and findings now report the *injection point's* reflection context rather than the payload's own context. Covered by a new benchmark case (`reflected-html-text-trailing-markup`, which requires a `Reflected XSS` finding rather than merely a strong one) and by `tests/test_point_flow.py`, which pins the whole evidence ladder.
- **A browser failure while confirming stored XSS is now recorded.** A driver error on the stored-XSS path was logged at debug level only, so a crashed browser read as "execution not observed"; it is now a `stored_browser` entry in the run's detector ledger.
- **The wall-clock deadline now bounds every network phase, not just the attack loop.** Previously only `_scan_urls` ran under `asyncio.wait_for`, while WAF fingerprinting and URL preparation fetched unbounded *before* the guarded section — on a slow target a 0.4s budget still took 1.62s. `run()` now wraps WAF detection, pool/OOB startup, URL preparation and scanning in one helper under a single monotonic deadline, and a mid-flight cancellation test (1.5s fixture endpoint) pins the behaviour.
- **Escaped delimiters inside JavaScript strings are no longer graded executable.** Two precision bugs, found by brute-forcing the reflection analysis against the inert `textContent` benchmark fixture (1200/14800 payload×token combinations initially graded executable on a page that cannot execute): (1) survival analysis decoded only HTML entities, so a `\"` in a JSON-embedded string counted as a raw quote — it now decodes backslash/`\uXXXX` escapes as *encoded* when the marker sits in a JS/JSON string; (2) script-context detection counted each delimiter's parity independently and checked backticks first, misclassifying a backtick inside `"…"` as a template literal — replaced with an escape- and comment-aware left-to-right scan reporting the region actually open at the sink, plus a delimiter-scan fallback if full detection raises. Delimiter-aware executability (`ReflectionInfo.js_string_quote`) requires the enclosing quote (or a raw `<`) to break out of a JS string. The historical build carries both bugs (FP on the negative control); the current build passes the full corpus with FP=0.
- **Generic OOB callback payloads with JSON `marker` fields or space-separated `m=` forms were dropped before correlation.** `parse_generic_payload` only extracted markers behind `?m=`/`&m=`; collector JSON such as `{"marker": "b…", "raw": "callback m=b…"}` yielded no marker and the hits were discarded before `OOBManager`'s known-marker fallback could see them, silently losing blind findings from generic pollers. Marker extraction now also accepts explicit marker/id/token fields and whitespace-separated `m=` forms.
- **Passive recon API fetches were rejected by the target-scope guard.** `HttpEngine.request` refuses any URL failing `redirect_scope`, and the scanner wires that to the target scope — so subdomain/passive collectors fetching crt.sh, CertSpotter, Wayback, Common Crawl, OTX, urlscan and RapidDNS all failed with "request target is outside the configured scan scope" (surfaced as every source failing in the recon error reporting). Passive-API fetches now pass `scope_exempt=True`: infrastructure lookups bypass the *target* scope (and its redirect checks) while remaining budget-charged and credential-pinned. Target traffic itself is still scope-enforced.

### Security
- **Payload sanitising now covers every loading attribute, not just a host denylist.** `src`, `action`, `formaction` and `poster` URLs pointing at any third-party host are rewritten to the reserved `xoxss.invalid` domain, so a corpus entry can no longer make the target's browser fetch remote code during verification. Previously 92 of the 6,987 bundled LazyXss entries still referenced arbitrary hosts (for example `<script src=http://xss.com/xss.js>`). XML namespace declarations (`xmlns`) and `xlink:href` are preserved verbatim so SVG payloads keep their executable shape.

## [2.1.1] - 2026-11-21

### Added

- **Standalone binaries in releases**: the Release workflow now builds
  single-file PyInstaller executables for Windows x86_64, Linux x86_64 and
  macOS (arm64 + x86_64) via `packaging/xoxss.spec` and attaches them to the
  GitHub Release alongside the sdist/wheel. Binaries bundle core
  dependencies only; optional extras degrade gracefully.

## [2.1.0] - 2026-11-21

### Added

- Hybrid evidence-based verification pipeline improvements, including CDP
  runtime hooks, AST/DFG slicing, framework sink suppression, context-aware
  mutation, and execution-oracle verification.
- Extended recon, fuzzing, endpoint discovery, and detection coverage across
  JavaScript intelligence, path/parameter wordlists, payloads, and sink
  tracking.
- Additional analysis modules and scan-pipeline integration for broader XSS
  and client-side security coverage.
- **Dangling markup injection detection** (`xoxss/analysis/dangling.py`). A
  browser-shaped tag/attribute tokenizer walks the injected tag the way an
  HTML5 parser does (quoted values swallow `>` and `<`; an unclosed quote runs
  to end of document), then reports how much server-generated markup the
  attribute captured. Probes point at a same-page `#token` fragment, so a scan
  never exfiltrates data to a third party; the finding explains how to swap the
  fragment for an attacker URL. Enabled by default
  (`--no-dangling-markup` disables), reported as `Dangling Markup Injection`
  with `HIGH` confidence and a captured-length/preview evidence line.
- **HTTP response splitting / CRLF header injection probes**
  (`xoxss/detection/header_injection.py`). Redirect-like parameters are probed
  first with `\r\n`, bare `\n` and obsolete-fold variants; a finding requires
  the injected header to be *parsed as a header* by the HTTP client, not merely
  echoed inside an existing value. `--no-header-injection` disables,
  `--header-injection-limit` and `--header-injection-budget` bound the work.
- **CSP3 semantics**: `script-src` falls back to `default-src` correctly,
  `'strict-dynamic'` with a nonce/hash suppresses the `unsafe-inline` false
  positive, short nonces are reported as guessable, `base-uri` absence is a
  `HIGH` issue with a bypass, and `object-src`/`unsafe-eval`/`base-uri` bypass
  gating is directive-aware. Enforcement and `Content-Security-Policy-Report-Only`
  policies are both analyzed.
- **Modern DOM sinks/sources**: `setHTMLUnsafe`, `Element.setHTML`,
  `parseHTMLUnsafe`, `createContextualFragment`, `parseFromString`,
  `execCommand('insertHTML')`, `importScripts`, `Worker`, `window.open`,
  `setAttribute` attribute sinks, plus `URLSearchParams`, `location.ancestorOrigins`,
  `messageEvent.data`, `caches`, `indexedDB` and `dataset` sources.
- `tests/test_dangling.py`, `tests/test_header_injection.py`,
  `tests/test_dom_sinks.py`; CSP tests extended for the new semantics.
- `tests/test_god_mode.py`: supremacy assertions for every capability flag,
  budget ceilings, `--no-*` opt-outs, browser/AI degradation, and a drift test
  that fails when a new capability flag is added without a god-mode decision.
- Stats/summary/report rows: "Dangling markup", "Response splitting" and
  "Redirects blocked" counters (also serialized through `stats` in JSON).
- **Extended surface analyzers wired into the scan pipeline**
  (`--extended-analysis`, on by default; `--no-extended-analysis` disables).
  Template injection, HTTP parameter pollution, cookie-based XSS, WASM,
  web-component and clipboard detectors now run against the already-fetched
  landing page — no extra requests — and emit deduplicated low-confidence
  leads with explicit "not runtime verified" rationales. HPP "injection"
  results are suppressed unless duplicate parameters are actually present
  in the scanned URL.
- **CST taint analysis** alongside the AST pass when tree-sitter is
  installed, sharing the taint-flow dedupe/cap path (`source="cst"`).
- **Stored-XSS hardening**: candidate URLs carrying the token/payload are
  rejected (request reflection is not persistence), and hits are re-fetched
  once to record whether the executable reflection is stable. New
  `--stored-alt-session COOKIE_HEADER` re-checks hits under a second
  identity for cross-session stored XSS evidence.
- **mXSS and prototype-pollution detections now produce findings**
  (low-confidence static leads) instead of console-only lists, and mXSS
  payloads are delivered through HTML-body reflection points on flagged
  pages with per-attempt tokens so browser confirmation still applies.
- **DOM-clobbering payload delivery**: clobberable window properties are
  collected per page and clobbering payloads are injected through
  html-context reflections; clobbering matches emit low-confidence findings.
- **`--min-confidence LEVEL`** filters findings at the report boundary
  (JSON/Markdown/HTML/SARIF/compliance/collaboration) without affecting
  collection, stats or `--fail-on` exit codes.
- **Recon/fuzzing expansion**: ~800 directory words, ~180 fuzz extensions,
  ~850 parameter names; JS intelligence now extracts EventSource,
  sendBeacon, dynamic import, Worker, service-worker and JSONP endpoints
  plus manifest/prefetch/form-action/meta-refresh/base-href resources, and
  ~87 curated credential patterns (values masked in reports by default).
  `expand_paths` ordering fixed so extension coverage is not starved by
  wordlist size.

### Changed

- `--god` / `--yolo` is now the supreme preset.  It enables every capability,
  including CSP-bypass automation, enhanced sinks, storage XSS, service-worker
  analysis, framework bypasses, active WebSocket frames, DOM source probes,
  per-character probes, dangling markup, CRLF probing, HTTP/2 and the hybrid
  CDP + AST/DFG pipeline, and raises budgets to depth 8 / 5000 URLs / 100 JS
  files, 24 payloads per point, 64 bypass shapes, 1000 CRLF probes, a
  1500-request fuzz budget, and 32 workers × 48 concurrent requests.
  Explicit flags and `--no-*` opt-outs still win, and safety switches
  (`--insecure`, `--allow-scheme-downgrade`, `--show-secrets`,
  `--fail-on-findings`) are never flipped.  AI fallback activates only when a
  key is actually configured; browser-only stages only with a usable browser.
- `--service-worker` now gates service-worker analysis instead of being a
  no-op flag: it is on by default (matching the previous unconditional
  behaviour) and `--no-service-worker` turns it off.
- `--ai` accepts `--no-ai` so the LLM fallback can be forced off, including
  under `--god`.
- `--subdomains`, `--passive-urls`, `--openapi`, `--mine-params` and
  `--external-tools` accept `--no-*` opt-outs, so every automatic god-mode
  stage can be pinned off without dropping the preset.
- `ScanConfig` exposes analyser toggles that were CLI-only
  (`csp_bypass`, `enhanced_sinks`, `storage_xss`, `service_worker`,
  `framework_bypass`, `graphql_xss`, `browser_discovery`, `spa_crawl`).
- Hardened stored-XSS verification and surfaced static leads as explicit
  low-confidence findings where runtime execution is not confirmed.
- Improved report filtering and delivery of analyzer-generated candidates
  through the scanning pipeline.

### Notes

- For a detailed commit-by-commit history, see the repository's Git history.

## [2.0.1] - 2026-11-16

### Added

- `tests/` unit and integration suite (144 tests): helpers, encoder registry,
  context detection, reflection scoring, WAF fingerprinting, finding identity,
  CLI parsing, report writers, payload catalog, version contract, `HttpEngine`
  transport behaviour (retry, redirect scoping, truncation, cache) and the CLI
  application layer.
- `xoxss/py.typed` (PEP 561 inline types).
- `.github/workflows/security.yml` (CodeQL + `pip-audit`) and
  `.github/dependabot.yml`.
- `xoxss/app.py`: CLI application layer (argument handling, profiles, mode
  dispatch) split out of `xoxss/scanner.py`.
- README/CONTRIBUTING: unit-test instructions and updated project tree.

### Changed

- `--ast-analysis` is now a real toggle.  AST taint analysis defaults to on and
  `--no-ast-analysis` disables it; the flag previously existed in the CLI but
  was never read by the scanner.
- `tests/` is no longer gitignored, and CI runs pytest with coverage plus the
  DOM-guard and hybrid-pipeline suites on Python 3.9–3.14 (and Windows).
- `requirements.txt` installs the project (`-e .`) instead of duplicating a
  dependency list that could drift.
- Coverage now has a floor (`fail_under = 26`, measured 28%) so it cannot
  silently regress.
- Report writer tests exercise JSON, Markdown, SARIF and HTML escaping.

### Fixed

- `--interactsh` no longer raises `TypeError` (the client was constructed
  without its required console argument).
- Optional payload families (polyglot/obfuscated/evasion) are additive instead
  of being truncated away whenever a context already had the requested count.
- `entity_encoded` no longer reports a false negative when wrapper markup such
  as `<div>` surrounds entity-encoded output.
- Encoders now preserve the empty-string contract instead of emitting
  `eval(atob(''))` scaffolding for empty input.
- Analyzer import fallbacks in `scanner.py` sat in the AI import handler, so a
  failed AI import silently disabled CSP/GraphQL/enhanced-sink/storage/framework
  analyzers.  They now live in the recon/analysis guard.
- SARIF reports use the package version instead of a hardcoded literal.
- Selenium/Playwright cleanup failures are logged at debug level instead of
  being swallowed by bare `pass` blocks.

### Removed

- Unused `xoxss/core/playwright_engine.py` shim.
- Dead `ContextType` members (`URL_PATH`, `URL_QUERY`, `URL_FRAGMENT`,
  `DATA_URI`, `SVG_DATA`, `MATHML`, `TEMPLATE_LITERAL`), the unused
  `CONTEXT_PATTERNS` table, `generate_catalog_payloads()` and
  `_CATALOG_PAYLOAD_CONTEXT`.

## [2.0.0]

Baseline release: evidence-first, context-aware XSS scanner with HTTP probing,
browser confirmation, DOM taint analysis, out-of-band verification and the
bundled 440-vector payload catalog.

[Unreleased]: https://github.com/gl1tch0x1/xoxss/compare/v2.1.1...HEAD
[2.1.1]: https://github.com/gl1tch0x1/xoxss/releases/tag/v2.1.1
[2.1.0]: https://github.com/gl1tch0x1/xoxss/releases/tag/v2.1.0
[2.0.1]: https://github.com/gl1tch0x1/xoxss/releases/tag/v2.0.1
[2.0.0]: https://github.com/gl1tch0x1/xoxss/releases/tag/v2.0.0
