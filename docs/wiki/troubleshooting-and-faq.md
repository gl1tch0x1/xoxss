# Troubleshooting & FAQ

## Why did a scan report 0 findings?

Check the labelled channels before concluding the target is clean:

- `unverified_evidence` (JSON) / console section — medium/high evidence
  without execution proof. Re-run with a browser if the scan was HTTP-only.
- `leads` — low candidates; collect them with `--report-reflections`.
- Detector failures in the summary/JSON (`detector_failures`) — a failed
  detector means *incomplete coverage*, not a clean target. Run
  `xoxss --doctor` to check optional imports.

## Path fuzzing found 0 paths

The fuzzer now explains itself. Common causes, all surfaced in output:

- **Bot wall / challenge pages** (DataDome, Cloudflare Turnstile): every
  probe returns the same challenge page as the calibration request, so
  paths are indistinguishable — reported explicitly, not as a clean zero.
- **WAF-blocked probes** (baseline calibration returns 401/403/429):
  reported as “indistinguishable”, not “nothing exists”.
- **All probes error/timeout**: reported with counts.

Try `--tamper` chains, `--user-agent` variants, or authenticated requests
for WAF-fronted targets.

## 401/403 routes: bypass probing

With `--bypass-403`, the engine tries header spoofing (IP/URL/host/method),
path mutations (`/..;/`, encoded dots, semicolons, …), and safe method
probes against 401/403 baselines — ordered by shapes already learned per
host, bounded by `--bypass-attempts`, early-exiting on first acceptance.
Verified bypasses are replayed automatically while testing those routes
and reported as `Access control bypass (401/403)` findings. Manual
reproduction: use the finding's curl PoC (technique headers/method included)
or `--replay`.

## Browser problems

- **“No browser available”** — install Playwright (`pip install -e ".[playwright]"`
  + `playwright install chromium`) or a local Chrome/Edge/Firefox; god mode
  auto-selects. HTTP-only evidence caps at `high` without a browser.
- **Browser checks time out** — raise `--timeout` or lower
  `--browser-workers`; check `--max-browser-seconds` leases in the JSON
  `verification` block.
- **Selenium driver errors** — `--doctor` shows driver resolution; see
  README → Troubleshooting.

## Results look stale / duplicated across runs

Resume is on by default: re-running the same target loads the checkpoint
and dedupes findings. For a clean pass use `--no-resume` (resets checkpoint)
or `--no-state` (no persistence at all). Per-target directories make it
easy to compare: each run adds timestamped reports beside `-latest` copies.

## Passive sources failing (crt.sh, Wayback, OTX…)

Source failures are surfaced by name in the recon sections (HTTP status or
timeout). Common causes: OTX/urlscan need API keys (403), archive.org rate
limits/timeouts, no outbound internet from the scan host. Other sources
still contribute; a total source failure warns explicitly instead of
silently returning zero.

## Performance tuning

- Lower `--max-urls` / `--fuzz-budget` for quick triage; raise
  `--concurrency` for large crawls (bounded by `--per-host-concurrency`).
- `--cache-url redis://…` shares cached GET responses across scans.
- `--profile quick` for CI: HTTP-only, local payloads, SARIF out.

## Reporting a false positive

Open a False Positive issue (template in `.github/ISSUE_TEMPLATE/`) with the
finding JSON (redacted), the target context, and why the evidence does not
hold up. FP reductions are regression-tested against the benchmark corpus
before merging.
