"""Stable identity fingerprints for credential/header material.

Module-level (no scanner imports) so probe helpers and test doubles can
derive a stable point key without duplicating the hashing.
"""

from __future__ import annotations

import hashlib


def fingerprint_identity(material: str) -> str:
    """Hash credential/header material so only a fingerprint is retained."""
    return hashlib.sha256((material or "anonymous").encode("utf-8", "replace")).hexdigest()[:16]


__all__ = ["fingerprint_identity"]
