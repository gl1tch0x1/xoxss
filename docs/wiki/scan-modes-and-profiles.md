# Scan modes & profiles

## Profiles (`--profile`)

| Profile | Behavior |
|---|---|
| `quick` | HTTP-only, local payloads, no crawl by default — fast triage / CI |
| `balanced` (default) | Normal defaults: discovery, browser confirmation when available, local + bundled corpora |
| `deep` | Deep crawl preset (see below) |

Explicit flags always override profile presets.

## Deep preset (`--deep`)

Depth-5 crawl, 1,500 URLs, robots/sitemap/JS + path discovery, parameter
fuzzing.

## God mode (`--god` / `--yolo`)

The supreme preset: every capability on, budgets at the ceiling — crawl
depth 8, 5,000 URLs, 100 JS files, 24 payloads/point, 32 workers × 48
concurrent requests, fuzz budget 1500, all analyzers, browser verification,
OOB (interactsh auto-registered when `cryptography` is installed), external
tools when present on `PATH`.

```bash
xoxss https://target.example --god
xoxss https://target.example --god --no-browser   # opt-outs still win
```

## Auto mode (`--auto`)

Autonomous domain-first pipeline: recon, crawl, surface mapping, creative
probes, mutation/evasion, browser verification, chain analysis — with safe
budgets. Pass a bare domain and little else. Mutually exclusive with
`--mass` and `--param-audit`.

## Mass mode (`--mass`)

Lightweight sweep engine for large URL lists (no browser by default):
per-target scope validation is enforced up front (`--include`/`--exclude`
apply to listed URLs too), findings stream to JSONL, budgets via
`--max-requests-per-host` etc.

## Parameter audit (`--param-audit`)

Collector-style parameter discovery + batched reflection probing (the
batching path shared by GET query params, form bodies, and JSON bodies),
optionally fed by Wayback/passive URL sources.

## Planner on/off (A/B)

The candidate scheduler is planner-authoritative by default: it orders,
dedupes, caps, rotates, and defers injection-point investigations within
budget. `--no-planner` restores the legacy investigate-everything path for
honest A/B comparison on identical fixtures and budgets. The planner
controls **scheduling only** — it never supplies vulnerability confidence.
