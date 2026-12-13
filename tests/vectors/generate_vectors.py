#!/usr/bin/env python3
"""Genera (o verifica con --check) tests/vectors/nxs3_vectors.json.

Vettori deterministici: salt/nonce/timestamp fissi, Argon2id m=8192 t=1 p=1 (solo per i test).
Formato: vedi docs/spec-nxs3.md, sezione "Vettori di test".

Genera anche tests/vectors/nxs3_fido2_vectors.json (estensione FIDO2, docs/spec-nxs3-fido2.md) con un
FakePrfProvider a seed fisso: i vettori includono DEK, input PRF, nonce di wrap e output PRF finti, cosi' una
seconda implementazione (Web) puo' verificarli senza chiavetta.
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

from kryptogram.crypto import KDFParams, pack_nxs3_envelope  # noqa: E402
from kryptogram.fido2 import FakePrfProvider, Fido2EncryptParams, webauthn_prf_salt  # noqa: E402

VECTORS_PATH = Path(__file__).resolve().parent / "nxs3_vectors.json"
FIDO2_VECTORS_PATH = Path(__file__).resolve().parent / "nxs3_fido2_vectors.json"
FIDO2_FAKE_SEED = hashlib.sha256(b"KRYPTOGRAM-FIDO2-VECTORS-FAKE-SEED").digest()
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


class _RecordingRand:
    """Sorgente casuale deterministica per i vettori: registra DEK, input PRF e nonce di wrap."""

    def __init__(self, name: str) -> None:
        self._name = name
        self._counter = 0
        self.out: list[bytes] = []

    def __call__(self, n: int) -> bytes:
        block = hashlib.sha256(f"fido2-rand:{self._name}:{self._counter}".encode()).digest()
        self._counter += 1
        self.out.append(block[:n])
        return block[:n]


def _fido2_cases() -> list[dict[str, Any]]:
    return [
        {"name": "fido2-one-slot", "passphrase": "fido-uno", "payload": b"un solo slot", "creds": ["principale"],
         "seed": None},
        {"name": "fido2-two-slots", "passphrase": "fido-due", "payload": "due chiavette: àèì".encode(),
         "creds": ["principale", "riserva"], "seed": None},
        {"name": "fido2-signed", "passphrase": "fido-firmato", "payload": b"firmato e con YubiKey",
         "creds": ["principale"], "seed": SEED},
    ]


def build_fido2_one(case: dict[str, Any]) -> dict[str, Any]:
    name: str = case["name"]
    provider = FakePrfProvider(FIDO2_FAKE_SEED)
    creds = [provider.enroll("kryptogram.local", n) for n in case["creds"]]
    salt = hashlib.sha256(b"salt:" + name.encode()).digest()[:16]
    nonce = hashlib.sha256(b"nonce:" + name.encode()).digest()[:24]
    rand = _RecordingRand(name)
    envelope = pack_nxs3_envelope(
        case["payload"], case["passphrase"],
        kdf_params=KDFParams(KDF["m"], KDF["t"], KDF["p"]), min_pad=4096, signing_key=case["seed"],
        timestamp=FIXED_TS, fido2=Fido2EncryptParams(provider, creds),
        _salt=salt, _nonce=nonce, _fido2_rand=rand,
    )
    slots = []
    for i, cred in enumerate(creds):
        prf_input, wrap_nonce = rand.out[1 + 2 * i], rand.out[2 + 2 * i]
        _, prf_out = provider.evaluate(cred.rp_id, [cred.cred_id], {cred.cred_id: prf_input})
        slots.append({
            "name": cred.name, "rp_id": cred.rp_id, "cred_id_hex": cred.cred_id.hex(),
            "prf_input_hex": prf_input.hex(), "prf_salt_hex": webauthn_prf_salt(prf_input).hex(),
            "wrap_nonce_hex": wrap_nonce.hex(), "fake_prf_out_hex": prf_out.hex(),
        })
    seed: bytes | None = case["seed"]
    return {
        "name": name,
        "passphrase": case["passphrase"],
        "payload_hex": case["payload"].hex(),
        "meta": {"v": 3, "ts": FIXED_TS, "p": "custom"},
        "min_pad": 4096,
        "kdf": dict(KDF),
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "signing_seed_hex": seed.hex() if seed is not None else None,
        "fake_seed_hex": FIDO2_FAKE_SEED.hex(),
        "dek_hex": rand.out[0].hex(),
        "slots": slots,
        "envelope_b64url": _b64u(envelope),
    }


def build_fido2_vectors() -> list[dict[str, Any]]:
    return [build_fido2_one(c) for c in _fido2_cases()]


def render(vectors: list[dict[str, Any]]) -> str:
    return json.dumps(vectors, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verifica che i file siano aggiornati senza scriverli")
    args = parser.parse_args()
    targets = [(VECTORS_PATH, render(build_vectors())), (FIDO2_VECTORS_PATH, render(build_fido2_vectors()))]
    if args.check:
        rc = 0
        for path, text in targets:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                print(f"{path.name} non coincide con l'output del generatore", file=sys.stderr)
                rc = 1
            else:
                print(f"{path.name} OK")
        return rc
    for path, text in targets:
        path.write_text(text, encoding="utf-8")
        print(f"Scritto {path} ({len(text)} byte)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
