"""CLI display helpers (payload/tamper/encoder listings).

Separated from the scanner engine to keep `scanner.py` focused on detection.
"""

from __future__ import annotations


def print_payloads() -> None:
    from xoxss.detection.payload import CATALOG_SOURCE, catalog_counts, catalog_total
    from xoxss.scan.payloads import DEFAULT_PAYLOADS, LAZY_PAYLOAD_FILE, PayloadEngine

    for context in PayloadEngine.CONTEXTS:
        print(f"\n[{context}]")
        for template in DEFAULT_PAYLOADS[context]:
            print(f"  {template}")
    try:
        with open(LAZY_PAYLOAD_FILE, "r", encoding="utf-8-sig", errors="replace") as handle:
            bundled = sum(1 for line in handle if line.strip())
    except OSError:
        bundled = 0
    print(
        f"\n[Bundled LazyXss pack] {bundled} payload(s) at {LAZY_PAYLOAD_FILE} "
        "(enabled by default; disable with --no-lazy-payloads)"
    )
    if catalog_total is not None and catalog_counts is not None:
        print(f"\n[Bundled repo catalog] {catalog_total()} payload(s) from {CATALOG_SOURCE}")
        for category, count in catalog_counts().items():
            print(f"  {category:<16} {count:>3} payload(s)")
        print("  (dump every vector with --list-payload-catalog)")


def print_payload_catalog() -> None:
    from xoxss.detection.payload import CATALOG_SOURCE, PAYLOAD_CATALOG

    if not PAYLOAD_CATALOG:
        print("Bundled payload catalog unavailable.")
        return
    print(f"# Bundled payload catalog: {len(PAYLOAD_CATALOG)} payload(s)")
    print(f"# Source: {CATALOG_SOURCE}")
    current = ""
    for entry in PAYLOAD_CATALOG:
        if entry.category.value != current:
            current = entry.category.value
            print(f"\n[{current}]")
        print(f"  {entry.payload}")


def print_tampers() -> None:
    from xoxss.detection.tamper import TAMPER_CHAINS, TAMPERS

    print("Available tamper transforms:")
    for name in sorted(TAMPERS):
        print(f"  {name}")
    print(f"  all  (chain: {' -> '.join(TAMPER_CHAINS['all'])})")


def print_encoders() -> None:
    try:
        from xoxss.detection.encoders import describe_encoders
    except Exception:
        describe_encoders = None  # type: ignore[assignment]
    if describe_encoders is None:
        print("Encoder registry unavailable (recon modules failed to import).")
        return
    print("Available encoders (use --encoder NAME, repeatable):")
    print(describe_encoders())
