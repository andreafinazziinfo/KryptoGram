#!/usr/bin/env python3
"""Genera (o verifica con --check) tests/vectors/sigil_vectors.json.

Corpus di conformita' CONGELATO per kryptogram.glyphs: Sigillo KryptoGram (randomart, nome, impronta)
e armatura kg32 (righe ASCII e a glifi). Una seconda implementazione (es. Web) deve riprodurlo bit a bit.
Formato e algoritmi: docs/spec-kg32.md. Cambiare l'output significa cambiare il formato: serve una nuova versione.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from kryptogram import glyphs as kg  # noqa: E402

VECTORS_PATH = Path(__file__).resolve().parent / "sigil_vectors.json"


def _keys() -> list[tuple[str, bytes]]:
    keys: list[tuple[str, bytes]] = [
        ("zeros", bytes(32)),
        ("ones", b"\xff" * 32),
        ("counting", bytes(range(32))),
        ("short-key", b"abc"),
    ]
    for i in range(6):
        keys.append((f"sha256-{i}", hashlib.sha256(b"KRYPTOGRAM-SIGIL-VECTOR-%d" % i).digest()))
    return keys


def _payloads() -> list[tuple[str, bytes]]:
    return [
        ("empty", b""),
        ("one-byte", b"\x00"),
        ("hello", b"hello world"),
        ("exact-line", bytes(range(40))),
        ("line-plus-one", bytes(range(41))),
        ("three-lines", hashlib.sha512(b"KRYPTOGRAM-KG32-VECTOR").digest() + bytes(range(50))),
    ]


def build() -> dict[str, Any]:
    sigils = []
    for name, key in _keys():
        digest = kg.sigil_digest(key)
        sigils.append(
            {
                "name": name,
                "key_hex": key.hex(),
                "digest_hex": digest.hex(),
                "pronounceable": kg.sigil_name(digest),
                "randomart_ascii": kg.render_randomart(digest, ascii_mode=True).split("\n"),
                "randomart_glyph": kg.render_randomart(digest, ascii_mode=False).split("\n"),
                "fingerprint_groups": kg.fingerprint_groups(digest),
                "fingerprint_string": kg.fingerprint_string(digest),
            }
        )
    armors = []
    for name, payload in _payloads():
        for kind in sorted(kg.KINDS):
            armors.append(
                {
                    "name": f"{name}-{kind}",
                    "kind": kind,
                    "payload_hex": payload.hex(),
                    "ascii": kg.armor_lines(payload, kind, ascii_mode=True),
                    "glyph": kg.armor_lines(payload, kind, ascii_mode=False),
                }
            )
    return {
        "format": "kryptogram-sigil-vectors",
        "version": 1,
        "sigil_context_hex": kg.SIGIL_CONTEXT.hex(),
        "glyph_table": kg.GLYPHS,
        "charset": kg.CHARSET,
        "glyph_ramp": kg.GLYPH_RAMP,
        "ascii_ramp": kg.ASCII_RAMP,
        "syllables": list(kg.SYLLABLES),
        "sigil": sigils,
        "armor": armors,
    }


def render(doc: dict[str, Any]) -> str:
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verifica che il file su disco coincida, senza scrivere")
    args = ap.parse_args(argv)
    text = render(build())
    if args.check:
        if not VECTORS_PATH.exists():
            print(f"MANCA {VECTORS_PATH}", file=sys.stderr)
            return 1
        if VECTORS_PATH.read_text(encoding="utf-8") != text:
            print(f"DIVERSO: {VECTORS_PATH} non coincide con l'output attuale di kryptogram.glyphs", file=sys.stderr)
            return 1
        print(f"OK: {VECTORS_PATH.name} coincide")
        return 0
    VECTORS_PATH.write_text(text, encoding="utf-8", newline="\n")
    print(f"Scritto {VECTORS_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
