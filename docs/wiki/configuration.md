# Configuration

`xoxss --help` is the authoritative generated reference. This page covers
the configuration areas operators most often need to tune.

## Budgets (hard limits, enforced on the wire)

Budgets count **actual HTTP exchanges** (redirect hops and retries included),
not logical calls. `0` means unlimited for every budget flag.

| Flag | Meaning |
|---|---|
| `--max-requests` | Total wire requests for the scan |
| `--max-requests-per-host` / `--max-requests-per-point` | Per-host / per-point caps |
| `--reserve-for-confirmation` | Requests held back for browser confirmation |
| `--max-browser-seconds` | Browser lease budget (reserved before launch, settled by measured elapsed) |
| `--max-wall-seconds` | Scan-wide wall-clock deadline with explicit outcome (`completed` / `deadline_exceeded` / `budget_exhausted` / `cancelled`) |
| `--max-oob-polls` | Out-of-band poll budget |
| `--max-response-bytes` | Response body analysis cap (default 5 MiB) |

## Scope

Scope is host/port-based with include/exclude regexes, userinfo rejection,
and optional subdomain widening (`--allow-subdomains`, enabled by god mode
when subdomain enumeration is on). Credentials are pinned to the target
origin. Passive recon API fetches (crt.sh, Wayback, …) are the one
deliberate exception (`scope_exempt`): they are infrastructure lookups, not
target traffic, but remain budget-charged.

## Rate limiting

- `--rate-limit` (default `0` = unlimited; a finite default was considered
  and rejected as behavior-breaking).
- `--smart-rate` enables the adaptive limiter (god mode): it now counts only
  HTTP 5xx/transport errors as failures — 404-heavy probing must not collapse
  the rate — and measures response time excluding limiter wait.

## Browser verification

- `--browser playwright|selenium|chrome|edge|firefox|chromium`, `--headless`/`--show-browser`
- `--browser-workers` (pool capped at 8), `--confirm browser|http|auto`
- `--no-browser` for HTTP-only scans (highest HTTP evidence is `high`, never `confirmed` without a browser)

## Wordlists & payloads

- Built-in pools: curated corpus + bundled LazyXss pack (~7k vectors),
  catalog, remote lists (opt-in), custom `--payload-file`.
- Path fuzzing wordlists merge in order: `--endpoint-wordlist` file →
  local SecLists install (`XOXSS_SECLIST_DIR`/`XOXSS_WORDLIST_DIR`, or
  `~/SecLists`, `/usr/share/seclists`, …) → bundled
  `data/path_wordlist.txt` → built-in fallbacks. `--fuzz-words`,
  `--fuzz-extensions`, `--fuzz-budget`, `--fuzz-hosts` tune probing.
- All payloads pass the provable sanitizer: no external FQDN fetch targets
  survive in raw or decoded forms at load time.

## Environment variables

`XOXSS_AI_KEY` (AI fallback), `XOXSS_INTERACTSH_TOKEN` (self-hosted
interactsh), `XOXSS_CACHE_URL` / `XOXSS_SECLIST_DIR`, `XOXSS_TMPDIR`,
`NO_COLOR`, plus provider keys for AI features (OpenAI/Gemini/Anthropic/
Ollama) — see `.env.example` and README → Configuration.

## Proxy / auth / output

`--proxy`, `--insecure`, `--http2`, `--impersonate`, `--headers`,
`--cookies`, `--cookie-file`, `--auth-state` (browser session state),
`--report`/`--report-dir`, `--state-dir`, `--target-report`/
`--no-target-report`, `--target-report-dir`, `--events-jsonl`, `--output`.
