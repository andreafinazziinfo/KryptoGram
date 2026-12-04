#!/usr/bin/env python3
"""Shim di compatibilita' per il vecchio strumento di cifratura NEXA1 (CLI 1.0), ora ``kryptogram.legacy_encrypt``.

Dalla v1.1 questo modulo NON contiene crittografia propria: scrive buste NXS3 e legge anche i formati
legacy tramite ``kryptogram.crypto``. Il vecchio ripiego casalingo (usato quando ``cryptography`` mancava) e'
stato eliminato: non era cifratura. Buste NEXA1 prodotte con quel ripiego non sono decifrabili.
"""

from __future__ import annotations

import sys

from .cli import main
from .crypto import KDFProfile, pack_nxs3_envelope, unpack_envelope

MAGIC_HEADER = b"NEXA1"  # solo per riconoscere le buste legacy


def encrypt_bytes(data: bytes, passphrase: str, target_pad: int = 4096) -> bytes:
    """Cifra in formato NXS3 (nome storico; ``target_pad`` = padding minimo, potenza di 2 >= 256)."""
    return pack_nxs3_envelope(data, passphrase, profile=KDFProfile.DESKTOP_VAULT, min_pad=target_pad)


def decrypt_bytes(envelope: bytes, passphrase: str) -> bytes:
    """Decifra NXS3 o buste legacy NXS2/NEXA1 (sola lettura) e restituisce il payload."""
    return unpack_envelope(envelope, passphrase).payload


if __name__ == "__main__":
    sys.exit(main())
