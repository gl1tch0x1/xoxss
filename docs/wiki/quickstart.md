# Quickstart

## God mode (everything on)

```bash
xoxss https://target.example --god
```

Enables every scanner, analyser, browser verifier, and OOB channel at maximum
budgets. Explicit flags and `--no-*` opt-outs still win
(`--god --no-browser` stays HTTP-only).

## Auto mode (domain-first, autonomous)

```bash
xoxss target.example --auto
```

Recon → crawl → surface mapping → probes → browser verification → chaining →
reports, with safe budgets. Cannot be combined with `--mass` or
`--param-audit`.

## Fast HTTP-only triage

```bash
xoxss https://target.example/search?q=test --no-browser --confirm http
```

No browser launch; reflection evidence is reported as `high` (HTTP evidence)
instead of `confirmed`.

## CI usage

```bash
xoxss https://target.example --profile quick --report sarif --fail-on confirmed
echo $?   # 2 when a confirmed finding exists
```

SARIF goes to the per-target report directory (see
[Outputs & reports](outputs-and-reports.md)). Exit code `2` means the
`--fail-on` floor was met; `0` clean; `1` fatal/configuration error; `130`
interrupted (checkpoint saved).

## Where results land

Every artifact for the scan is stored in one per-target directory:

```text
.xoxss/target_report/<target-slug>/
├── xoxss-<host>-<tag>-<stamp>.json/.md/.html/.sarif  (+ *-latest.* copies)
├── state/          checkpoint / resume
├── temp/findings.db  candidate lifecycle + PoC records
├── evidence/         per-finding bundles (redacted, SHA-256 manifest)
└── screenshots/
```

## Inspecting candidates

Normal output contains **confirmed** findings only. To see the full
candidate lifecycle (pending/inconclusive/rejected, PoC status, validation
history):

```bash
xoxss --list-findings
xoxss --list-findings --finding-id <prefix>
```

See [Detection & verification](detection-and-verification.md) for the
confidence model behind this.
