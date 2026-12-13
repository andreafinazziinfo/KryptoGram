#!/usr/bin/env python3
"""Genera (o verifica con --check) tests/vectors/nxs3_vectors.json.

Vettori deterministici: salt/nonce/timestamp fissi, Argon2id m=8192 t=1 p=1 (solo per i test).
Formato: vedi docs/spec-nxs3.md, sezione "Vettori di test".
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from nexa_crypto_v2 import KDFParams, pack_nxs3_envelope  # noqa: E402

VECTORS_PATH = Path(__file__).resolve().parent / "nxs3_vectors.json"
FIXED_TS = 1700000000
KDF = {"m": 8192, "t": 1, "p": 1}
SEED = bytes(range(32))
UNICODE_TEXT = "Perché l'È così? àèìòù — 日本語 🔐"


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _cases() -> list[dict[str, Any]]:
    pattern = bytes((i * 31 + 7) % 251 for i in range(5000))
    return [
        {"name": "empty-payload", "passphrase": "vettore-uno", "payload": b"", "orig": None,
         "min_pad": 4096, "seed": None},
        {"name": "short-text", "passphrase": "correct horse battery", "payload": b"ciao mondo", "orig": None,
         "min_pad": 4096, "seed": None},
        {"name": "unicode-lossless", "passphrase": "pässwörd-日本", "payload": UNICODE_TEXT.encode("utf-8"),
         "orig": UNICODE_TEXT, "min_pad": 4096, "seed": None},
        {"name": "payload-above-min-pad", "passphrase": "grande", "payload": pattern, "orig": None,
         "min_pad": 4096, "seed": None},
        {"name": "signed", "passphrase": "firmato", "payload": b"messaggio firmato", "orig": None,
         "min_pad": 4096, "seed": SEED},
        {"name": "min-pad-256", "passphrase": "piccolo", "payload": b"x" * 10, "orig": None, "min_pad": 256,
         "seed": None},
    ]


def build_one(case: dict[str, Any]) -> dict[str, Any]:
    name: str = case["name"]
    salt = hashlib.sha256(b"salt:" + name.encode()).digest()[:16]
    nonce = hashlib.sha256(b"nonce:" + name.encode()).digest()[:24]
    seed: bytes | None = case["seed"]
    envelope = pack_nxs3_envelope(
        case["payload"],
        case["passphrase"],
        kdf_params=KDFParams(KDF["m"], KDF["t"], KDF["p"]),
        min_pad=case["min_pad"],
        signing_key=seed,
        lossless_orig_text=case["orig"],
        timestamp=FIXED_TS,
        _salt=salt,
        _nonce=nonce,
    )
    meta: dict[str, Any] = {"v": 3, "ts": FIXED_TS, "p": "custom"}
    if case["orig"] is not None:
        meta["orig"] = case["orig"]
    return {
        "name": name,
        "passphrase": case["passphrase"],
        "payload_hex": case["payload"].hex(),
        "meta": meta,
        "min_pad": case["min_pad"],
        "kdf": dict(KDF),
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "signing_seed_hex": seed.hex() if seed is not None else None,
        "envelope_b64url": _b64u(envelope),
    }


def build_vectors() -> list[dict[str, Any]]:
    return [build_one(c) for c in _cases()]


def render(vectors: list[dict[str, Any]]) -> str:
    return json.dumps(vectors, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verifica che il file sia aggiornato senza scriverlo")
    args = parser.parse_args()
    text = render(build_vectors())
    if args.check:
        if not VECTORS_PATH.exists() or VECTORS_PATH.read_text(encoding="utf-8") != text:
            print("nxs3_vectors.json non coincide con l'output del generatore", file=sys.stderr)
            return 1
        print("nxs3_vectors.json OK")
        return 0
    VECTORS_PATH.write_text(text, encoding="utf-8")
    print(f"Scritto {VECTORS_PATH} ({len(text)} byte)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
