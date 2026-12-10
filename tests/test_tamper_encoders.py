"""Tamper and encoder registries: every named transform applies cleanly."""

from __future__ import annotations

from xoxss.detection.encoders import apply_chain, encoder_names
from xoxss.detection.tamper import TAMPERS, apply_tamper


def test_every_tamper_transform_applies() -> None:
    payload = "<script>alert(1)</script>"
    for name in TAMPERS:
        out = apply_tamper(payload, name)
        assert isinstance(out, str) and out
    assert apply_tamper(payload, None) == payload
    assert apply_tamper(payload, "no-such-tamper") == payload


def test_every_encoder_applies() -> None:
    payload = "<script>alert(1)</script>"
    names = encoder_names()
    assert names
    for name in names:
        out = apply_chain(payload, [name])
        assert isinstance(out, str) and out
    assert apply_chain(payload, []) == payload
