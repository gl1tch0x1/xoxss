# XOXSS Wiki

Welcome to the **XOX$$** wiki — the detailed companion to the
[README](https://github.com/gl1tch0x1/xoxss#readme). The README is the fast
overview; these pages go deeper on setup, scan modes, verification semantics,
outputs, and operations.

## Pages

| Page | What it covers |
|---|---|
| [Installation](installation.md) | Setup paths: automated installer, manual pip, Docker, verification |
| [Quickstart](quickstart.md) | First scans: god mode, auto mode, HTTP-only triage, CI usage |
| [Scan modes & profiles](scan-modes-and-profiles.md) | quick/balanced/deep profiles, `--god`, `--auto`, mass mode, parameter audit |
| [Detection & verification](detection-and-verification.md) | Confidence model, evidence levels, leads vs. unverified vs. confirmed, PoC lifecycle |
| [Outputs & reports](outputs-and-reports.md) | Per-target directory layout, formats, JSON structure, exit codes, inspector |
| [State, resume & database](state-resume-and-database.md) | Checkpoints, candidate lifecycle DB, revalidation, evidence bundles |
| [Configuration](configuration.md) | Budgets, browser verification, scope, wordlists, environment variables |
| [Troubleshooting & FAQ](troubleshooting-and-faq.md) | WAFs, 401/403 bypass, browser problems, common questions |

## What XOXSS is

XOXSS is an advanced, context-aware, browser-verified XSS scanner for
**authorized** security testing. It combines passive/active recon, crawling,
context-aware payload probing under a planner-governed budget harness, and
browser-confirmed execution evidence.

The defining property: **a finding is only called confirmed when execution
was actually observed** (browser dialog/sink oracle or an out-of-band
callback). Everything weaker is reported in separate, clearly labelled
channels — never silently promoted.

## Key facts

| Property | Detail |
|---|---|
| Evidence discipline | Confirmed / unverified evidence / leads are strictly separated |
| PoC verification | URL PoCs are re-executed with a fresh marker before being marked `verified` |
| Budgets | Per-wire request ledger, browser leases, wall-clock deadline (`--max-wall-seconds`) |
| Scheduling | Planner-authoritative ordering with caps, deferral, and resume (`--no-planner` A/B switch) |
| Storage | One directory per target holds reports, checkpoint, evidence, screenshots, and the finding DB |
| Resume | Checkpoint + candidate DB survive interruptions; due candidates are revalidated with bounded backoff |

Start with [Installation](installation.md), then [Quickstart](quickstart.md).
