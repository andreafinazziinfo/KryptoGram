#!/usr/bin/env python3
"""Genera (o verifica con --check) tests/vectors/passphrase_unicode_vectors.json: passphrase Unicode -> byte (KI-26).

Regola: docs/spec-nxs3.md e docs/spec-krg4.md, sezione «Passphrase». Ogni caso contiene la passphrase, i byte
normalizzati (UTF-8(NFC)) e grezzi (UTF-8), l'Argon2id dei primi con sali da 16 (NXS3) e 32 byte (KRG4) e una busta
NXS3 deterministica. ``legacy`` = la busta e' stata cifrata con la forma grezza (come prima della normalizzazione): si
apre solo con il secondo tentativo. Le passphrase in ``rejected`` NON devono aprire la busta.

Solo caratteri presenti in Unicode da molte versioni, con normalizzazione stabile. Il JSON usa escape ``\\uXXXX``: un
editor non puo' ricomporre gli accenti per sbaglio. Le buste sono NXS3 perche' il formato e' deterministico; la stessa
regola per KRG4 e' provata nei test (Python e web), senza buste qui.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from kryptogram import crypto  # noqa: E402
from kryptogram.passphrase import passphrase_bytes, raw_passphrase_bytes  # noqa: E402

VECTORS_PATH = Path(__file__).resolve().parent / "passphrase_unicode_vectors.json"
KDF = crypto.KDFParams(8192, 1, 1)
FIXED_TS = 1700000000

NFC = "perch\u00e9 cos\u00ec"  # e con accento acuto, i con accento grave: un carattere ciascuna
NFD = "perche\u0301 cosi\u0300"  # stesse lettere: base + accento combinante
LIGATURE = "\ufb01losofia segreta"  # U+FB01, legatura "fi"
FULLWIDTH = "\uff30\uff41\uff53\uff53\uff11\uff12\uff13"  # "Pass123" a larghezza piena
OHM = "\u2126 resistenza"  # U+2126, segno di ohm: NFC lo cambia in U+03A9 (omega), stesso carattere
NBSP = "due\u00a0parole"  # spazio unificatore
HANGUL_NFD = "\u1112\u1161\u11ab\u1100\u1173\u11af"  # jamo separati (macOS) -> due sillabe

# (nome, seme di salt/nonce, passphrase, busta con la forma grezza?, passphrase che non devono aprire)
CASES: list[tuple[str, str, str, bool, list[str]]] = [
    ("ascii", "ascii", "correct horse battery staple 42!", False, ["correct horse battery staple 42"]),
    ("accents-precomposed", "accents", NFC, False, ["perche cosi"]),
    ("accents-combining", "accents", NFD, False, ["perche cosi"]),
    # caratteri di compatibilita': NFC NON li tocca (NFKC li cambierebbe), le due scritture restano passphrase diverse
    ("ligature-fi", "ligature", LIGATURE, False, ["filosofia segreta"]),
    ("fullwidth", "fullwidth", FULLWIDTH, False, ["Pass123"]),
    ("no-break-space", "nbsp", NBSP, False, ["due parole"]),
    # composizione canonica fuori dal latino
    ("hangul-jamo", "hangul", HANGUL_NFD, False, []),
    # buste cifrate prima della normalizzazione: la forma normalizzata (qui sotto in ``rejected``) non le apre
    ("legacy-accents-combining", "legacy-accents", NFD, True, [NFC]),
    ("legacy-ohm-sign", "legacy-ohm", OHM, True, ["\u03a9 resistenza"]),
]


def build_one(name: str, seed: str, passphrase: str, legacy: bool, rejected: list[str]) -> dict[str, Any]:
    digest = hashlib.sha512(b"passphrase-unicode:" + seed.encode()).digest()
    salt16, salt32, nonce = digest[:16], digest[:32], digest[32:56]
    payload = f"contenuto: {seed}".encode()
    encoder = raw_passphrase_bytes if legacy else passphrase_bytes
    with mock.patch.object(crypto, "passphrase_bytes", encoder):
        envelope = crypto.pack_nxs3_envelope(payload, passphrase, kdf_params=KDF, min_pad=256, timestamp=FIXED_TS,
                                             _salt=salt16, _nonce=nonce)
    normalized = passphrase_bytes(passphrase)
    return {
        "name": name,
        "passphrase": passphrase,
        "nfc_utf8_hex": normalized.hex(),
        "raw_utf8_hex": raw_passphrase_bytes(passphrase).hex(),
        "salt16_hex": salt16.hex(),
        "argon2id_nfc_salt16_hex": crypto._argon2id(normalized, salt16, KDF).hex(),
        "salt32_hex": salt32.hex(),
        "argon2id_nfc_salt32_hex": crypto._argon2id(normalized, salt32, KDF).hex(),
        "legacy": legacy,
        "rejected": rejected,
        "payload_hex": payload.hex(),
        "envelope_b64url": base64.urlsafe_b64encode(envelope).decode("ascii").rstrip("="),
    }


def render() -> str:
    doc = {"kdf": {"m": KDF.m_cost_kib, "t": KDF.t_cost, "p": KDF.parallelism}, "cases": [build_one(*c) for c in CASES]}
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verifica che il file sia aggiornato senza scriverlo")
    args = parser.parse_args()
    text = render()
    if args.check:
        if not VECTORS_PATH.exists() or VECTORS_PATH.read_text(encoding="utf-8") != text:
            print(f"{VECTORS_PATH.name} non coincide con l'output del generatore", file=sys.stderr)
            return 1
        print(f"{VECTORS_PATH.name} OK")
        return 0
    VECTORS_PATH.write_text(text, encoding="utf-8", newline="\n")
    print(f"Scritto {VECTORS_PATH} ({len(text)} byte)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
