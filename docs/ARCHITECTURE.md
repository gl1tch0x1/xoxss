# Architecture

XOXSS is split into a thin CLI application layer, a scanning engine, and
independent analysis/recon modules. Every detector can fail in isolation without
aborting the run, and every failure is attributed to the run that produced it.

## Component map

```mermaid
flowchart TB
    CLI["xoxss.app<br/>argument parsing, mode dispatch, findings inspector"]
    SCAN["xoxss.scanner<br/>XSSScanner orchestration (facade over scan/ mixins)"]
    HTTP["xoxss.core.http<br/>HttpEngine (aiohttp / curl_cffi)"]
    CACHE["xoxss.core.cache<br/>memory or Redis response cache"]
    CRAWL["xoxss.engine.crawler<br/>crawl + surface discovery"]
    RECON["xoxss.recon.*<br/>subdomains, passive, OpenAPI, JS intel"]
    ANALYSIS["xoxss.analysis.*<br/>context, taint, CSP, DOM sinks"]
    SCANMOD["xoxss.scan.*<br/>parameters, injection, payloads, probe, poc, reporting"]
    BROWSER["xoxss.core.browser<br/>Selenium / Playwright verification"]
    DIAG["xoxss.core.diagnostics<br/>per-run failure ledger"]
    BUDGET["xoxss.core.budget<br/>per-wire ledger, browser leases, deadline"]
    DB[("xoxss.core.finding_db<br/>SQLite candidate lifecycle + PoC records")]
    POC["xoxss.scan.poc<br/>fresh-marker PoC re-execution"]
    REPORT["xoxss.reports.*<br/>JSON, HTML, Markdown, SARIF (confirmed-only)"]

    CLI --> SCAN
    SCAN --> HTTP
    SCAN --> CRAWL
    SCAN --> RECON
    SCAN --> ANALYSIS
    SCAN --> SCANMOD
    SCAN --> BROWSER
    SCAN --> DIAG
    SCAN --> REPORT
    SCAN --> BUDGET
    SCAN --> DB
    SCAN --> POC
    POC --> BROWSER
    HTTP --> CACHE
    ANALYSIS --> DIAG
    REPORT --> DIAG
```

## Scan lifecycle

```mermaid
sequenceDiagram
    participant U as Operator
    participant A as app.main
    participant S as XSSScanner
    participant H as HttpEngine
    participant D as Detectors
    participant R as Reports

    U->>A: xoxss TARGET [options]
    A->>A: parse args, apply presets, validate inputs
    A->>S: construct scanner (scope, HTTP engine, ledger)
    S->>H: fetch seed page
    S->>S: crawl + recon (bounded by --max-urls)
    S->>D: per-page surface analysis
    D-->>S: findings (or a recorded failure)
    S->>H: parameter probes / payload delivery
    S->>D: context classification, taint flows
    S->>S: confirm evidence, deduplicate findings
    S->>S: record candidates in finding DB (lifecycle + history)
    S->>S: revalidate due candidates (bounded attempts/backoff)
    S->>S: validate URL PoCs with fresh-marker browser re-execution
    S->>R: write JSON / HTML / Markdown / SARIF (confirmed only; unverified + leads separate)
    S-->>U: summary, exit code
```

## Candidate lifecycle, PoCs, and storage layout

Every accepted candidate — confirmed findings and low-confidence leads — is
recorded in a local SQLite database (`xoxss.core.finding_db`, WAL mode) with a
guarded lifecycle:

```text
detected → pending_validation → validating → confirmed
                    ├→ inconclusive   (timeout / browser unavailable / auth: never rejected)
                    ├→ rejected       (positive non-execution evidence, or superseded)
                    └→ expired        (30-day retention sweep)
```

PoCs are generated only for confirmed findings (`poc_type`:
`url` | `instructions` | `request_template`). URL PoCs start
`validation_pending` and become `verified` only after independent
re-execution with a fresh marker; a failed reproduction marks the PoC
`failed` without invalidating the finding. Normal reports contain confirmed
findings only — medium/high evidence and low leads surface in separate
labelled channels (`unverified_evidence`, `leads`).

All artifacts for one target live in a single directory created at scan
start (`<state-dir>/target_report/<target-slug>/`, `--no-target-report`
restores the flat layout):

```text
<target-dir>/
  xoxss-<host>-<tag>-<stamp>.<ext>   reports (+ *-latest.* copies)
  state/<host>-<digest>.json         checkpoint / resume
  temp/findings.db                   candidate lifecycle + PoC records
  evidence/<finding-id>/…            per-finding bundles (SHA-256 manifest)
  screenshots/<token>.png            browser proof
```

## Failure isolation

```mermaid
flowchart LR
    F["detector raises"] --> G["guard: except Exception"]
    G --> L["Diagnostics.record()<br/>counts + bounded trace"]
    L --> STATS["ScanStats.analyzer_errors"]
    L --> CONSOLE["console summary warning"]
    L --> JSON["report detector_failures"]
    L --> DOC["--doctor import check"]
    G --> NEXT["continue with the next detector"]
```

The ledger stores at most `MAX_STORED_FAILURES` detail rows, but its counts stay
complete. A clean scan with a failed detector is therefore never presented as a
clean target.

## Shared cache

The in-process TTL cache (`HttpEngine._cache`) is always available. When
`--cache-url` or `XOXSS_CACHE_URL` is set, responses are also serialised into
Redis with a 1 MiB value cap. Any Redis failure permanently degrades that engine
to the local cache, so a flaky cache server can slow a scan but never corrupt it.

```mermaid
flowchart LR
    REQ["request(cache=True)"] --> LOCAL{"local hit?"}
    LOCAL -- yes --> HIT["return cached"]
    LOCAL -- no --> REDIS{"shared cache?"}
    REDIS -- hit --> WARM["warm local cache"] --> HIT
    REDIS -- miss --> NET["network request"] --> BOTH["store local + shared"] --> DONE["return"]
```

## Optional backends

`xoxss/compat.py` detects and uses acceleration libraries without making
them requirements. Every path has a fallback and the capability flags are
reported by `--doctor`.

| Package | Used for | Fallback |
| --- | --- | --- |
| `orjson` | HAR/OpenAPI/Postman decoding, REST responses | stdlib `json` |
| `lxml` | SOAP/WSDL XML parsing (entities/DTD disabled, no network) | `xml.etree` |
| `selectolax` | crawler `<script>`/link harvesting | BeautifulSoup |
| `pydantic` | `POST /scan` body validation | hand-written validator |
| `httpx` | optional adapter backend only; **not** the scanner transport | `aiohttp` `HttpEngine` |

The `HttpEngine` stays authoritative because scope checks, per-wire budget
charging, credential pinning, retries and response caps live there; swapping
the transport wholesale would bypass that contract.

## Structured protocol probes

- **SOAP** — `--soap` first tries an explicit `--wsdl FILE|URL`, then
  `<endpoint>?wsdl` (in scope), and finally the generic envelope probe.
  WSDL 1.1 Soap/Soap12 bindings are parsed; plain HTTP GET/POST binding
  ports are ignored. Declared service addresses are scope-filtered before
  delivery. WSDL has no read/write marker, so every declared operation is
  probed — run it only against authorized targets where state changes are
  acceptable.
- **GraphQL** — only the read-only introspection query and generated
  `query` operations are sent. `mutation` vectors are deliberately never
  delivered automatically because they can change server state; replay
  them by hand from the finding evidence.
- **REST jobs** — `xoxss server` runs scans in in-process daemon threads
  (no external queue), which matches the single-operator threat model.
  Concurrency is capped (`MAX_CONCURRENT_SCANS`) and terminal jobs are
  retained only up to `MAX_TRACKED_JOBS`.

## Resource bounds

| Resource | Bound |
| --- | --- |
| Response body analysed | `--max-response-bytes` (default 5 MiB) |
| Local response cache | `--cache-size` entries, `--cache-ttl` seconds |
| Shared cache value | 1 MiB, Redis-side TTL |
| Browser workers | 8 concurrent workers |
| Detector failure details | 200 rows, 4 KiB traceback each |
| Fuzz/passive URL persistence | 5 000 entries per state file |
| Candidate revalidation | ≤3 attempts, exponential backoff, `--revalidate-limit` per scan |
| PoC validation | 1 fresh-marker browser lease per confirmed URL PoC |
| Finding DB | SQLite WAL under the per-target `temp/` directory; 30-day candidate retention |
| REST scan jobs | 2 concurrent; 200 retained terminal jobs |
