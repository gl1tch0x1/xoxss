# Architecture

XOXSS is split into a thin CLI application layer, a scanning engine, and
independent analysis/recon modules. Every detector can fail in isolation without
aborting the run, and every failure is attributed to the run that produced it.

## Component map

```mermaid
flowchart TB
    CLI["xoxss.app<br/>argument parsing, mode dispatch"]
    SCAN["xoxss.scanner<br/>XSSScanner orchestration"]
    HTTP["xoxss.core.http<br/>HttpEngine (aiohttp / curl_cffi)"]
    CACHE["xoxss.core.cache<br/>memory or Redis response cache"]
    CRAWL["xoxss.engine.crawler<br/>crawl + surface discovery"]
    RECON["xoxss.recon.*<br/>subdomains, passive, OpenAPI, JS intel"]
    ANALYSIS["xoxss.analysis.*<br/>context, taint, CSP, DOM sinks"]
    SCANMOD["xoxss.scan.*<br/>parameters, injection, payloads"]
    BROWSER["xoxss.core.browser<br/>Selenium / Playwright verification"]
    DIAG["xoxss.core.diagnostics<br/>per-run failure ledger"]
    REPORT["xoxss.reports.*<br/>JSON, HTML, Markdown, SARIF"]

    CLI --> SCAN
    SCAN --> HTTP
    SCAN --> CRAWL
    SCAN --> RECON
    SCAN --> ANALYSIS
    SCAN --> SCANMOD
    SCAN --> BROWSER
    SCAN --> DIAG
    SCAN --> REPORT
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
    S->>R: write JSON / HTML / Markdown / SARIF
    S-->>U: summary, exit code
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

## Resource bounds

| Resource | Bound |
| --- | --- |
| Response body analysed | `--max-response-bytes` (default 5 MiB) |
| Local response cache | `--cache-size` entries, `--cache-ttl` seconds |
| Shared cache value | 1 MiB, Redis-side TTL |
| Browser workers | 8 concurrent workers |
| Detector failure details | 200 rows, 4 KiB traceback each |
| Fuzz/passive URL persistence | 5 000 entries per state file |
