# API reference

The public Python surface is intentionally small. Everything below is importable
from the installed package; private helpers (leading underscore) are not part of
the compatibility contract.

## Scanner

::: xoxss.scanner.XSSScanner
    options:
      members:
        - run
        - print_summary

::: xoxss.scanner.main

## HTTP engine

::: xoxss.core.http.HttpEngine
    options:
      members:
        - request
        - get
        - post
        - close

::: xoxss.core.http.HttpResponse

## Shared cache

::: xoxss.core.cache.create_cache

::: xoxss.core.cache.CacheBackend

## Diagnostics

::: xoxss.core.diagnostics.Diagnostics

::: xoxss.core.diagnostics.DetectorFailure

## Findings and reports

::: xoxss.core.finding.Finding

::: xoxss.core.finding.ScanStats

::: xoxss.reports.json.report_payload
