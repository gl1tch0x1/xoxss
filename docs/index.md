# XOXSS

XOXSS is a context-aware, persistent cross-site scripting scanner for
**authorized** security testing. It combines crawling, parameter discovery,
reflection/context analysis, browser verification and evidence-backed reporting.

## Quick start

```bash
pip install xoxss
xoxss https://target.example/?q=1
```

Optional capabilities are installed as extras:

```bash
pip install "xoxss[ast]"        # tree-sitter taint analysis
pip install "xoxss[browser]"    # Selenium browser verification
pip install "xoxss[playwright]" # Playwright browser verification
pip install "xoxss[interactsh]" # out-of-band interaction server
pip install "xoxss[redis]"      # shared response cache
```

## Documentation map

- [Architecture](ARCHITECTURE.md) — component map, scan lifecycle and failure model.
- [XSS research program](xss-research/index.md) — methodology, evidence model, and
  twelve deliverables for finding and validating XSS.
- [XSS system design](xss-system/index.md) — engineering design for a repeatable,
  low-noise, evidence-gated XSS hunting system (12 deliverables).
- [API reference](api.md) — generated reference for the public Python surface.
- [Contributing](CONTRIBUTING.md) — development setup, tests and style.
- [Security](SECURITY.md) — reporting vulnerabilities and scope rules.
- [Changelog](CHANGELOG.md) — release history.

## Operating principles

1. **Evidence over signatures.** A finding must carry the request, the
   reflection context and a reproducible payload.
2. **Fail loudly.** A crashed detector is recorded and surfaced in the console,
   reports and `--doctor`; it never looks like a clean target.
3. **Bounded resources.** Responses, caches, browser workers and stored failure
   details all have explicit caps.
4. **Stay in scope.** Redirects, credentials and discovered hosts are checked
   against the configured scope before use.

Only scan systems you own or are explicitly authorized to test.
