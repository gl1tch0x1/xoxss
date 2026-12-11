# Outputs & reports

## Per-target directory layout

Every scan stores **all** artifacts in one directory per target, created at
scan start:

```text
<state-dir>/target_report/<target-slug>/        (default .xoxss/target_report/)
├── xoxss-<host>-<tag>-<YYYYmmdd-HHMMSS>.<ext>   timestamped reports
├── xoxss-<host>-<tag>-latest.<ext>              copies of the newest run
├── state/<host>-<digest>.json                   checkpoint / resume
├── temp/findings.db                             candidate lifecycle + PoC records
├── evidence/<finding-id>/                       per-finding bundles
└── screenshots/<token>.png                      browser proof images
```

The slug is `<host>[-<path>]-<digest6>` of the normalized target, so
same-host targets on different ports/paths never collide. Override the root
with `--target-report-dir PATH`; restore the legacy flat layout
(`<state-dir>/…` + `<report-dir>/…`) with `--no-target-report`.

## Report formats (`--report`, default `all`)

| Format | Extension | Contents |
|---|---|---|
| JSON | `.json` | Full payload: stats, recon, planner block, audit head, confirmed `findings`, `unverified_evidence`, `leads`, per-finding PoC state |
| Markdown | `.md` | Human-readable summary + per-finding evidence and PoC blocks |
| HTML | `.html` | Self-contained dark-theme report with screenshot lightbox |
| SARIF | `.sarif` | SARIF v2.1.0 for code-scanning platforms (confirmed findings by default) |
| Compliance | `.compliance.json` | OWASP/PCI/HIPAA control mapping per finding |
| Collaboration | `.collab.json` | Deduplicated triage bundle for team workflows |

`--report none` disables file reports (console only). `--report-dir`
controls the legacy flat layout root.

## Strict reporting rule

Normal reports contain **confirmed findings only**. Medium/high evidence is
in `unverified_evidence`; low candidates are in `leads`. Use
`--min-confidence low|medium|high` as the explicit diagnostic opt-in to
include unverified evidence in the main list. `findings_total` counts the
reported (confirmed) findings; `stats.findings` counts everything collected.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Completed; no finding met the `--fail-on` floor |
| `1` | Fatal error, missing dependency, invalid configuration, `--doctor` failure |
| `2` | A finding met the `--fail-on`/`--fail-on-findings` floor, or invalid CLI usage |
| `130` | Interrupted (Ctrl+C); checkpoint saved |

## Replay

Re-verify one reported finding (one request + one browser check):

```bash
xoxss --replay <finding-id-prefix>
xoxss --replay <id> --replay-report <path-to-report.json>
xoxss --replay <id> --cookies "session=YOUR_SESSION"
```

Redacted credentials are never replayed literally — supply your own session.

## Findings inspector

```bash
xoxss --list-findings                     # lifecycle counts + candidate list
xoxss --list-findings --finding-id <prefix>   # one candidate: PoC state + history
```

## Opt-in streams

- `--events-jsonl PATH` — hash-chained JSONL lifecycle/finding events (audit head also finalized into checkpoint + JSON `audit` block).
- `--output` / `--log-file PATH` — full text log.
