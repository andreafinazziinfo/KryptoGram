"""SOLO TEST: costruttore di buste KRG4 malevole o incoerenti (AUD-10), indipendente da ``v4.encrypt_stream``.

``encrypt_stream`` produce solo buste corrette. Qui ogni slot puo' avvolgere una DEK diversa e l'impegno sulla chiave
(``KEY_COMMIT``) puo' essere calcolato su una chiave qualsiasi, essere un valore dato o mancare; tutto il resto (AAD,
``content_key`` legata a ``PREFIX0``, secretstream) e' coerente, come farebbe un cifrante malevolo. L'impegno e la
chiave del contenuto sono ricalcolati qui con ``hmac``/``hashlib``: e' anche un controllo incrociato della specifica.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from collections.abc import Sequence
from dataclasses import dataclass

import nacl.bindings as nb

from kryptogram import kem
from kryptogram import v4 as kv4
from kryptogram.crypto import KDFParams, _argon2id, encrypt_xchacha20
from kryptogram.fido2 import Credential, FakePrfProvider

COMMIT_LABEL = b"KRG4 key commitment v1\x00"


def hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    """HKDF-SHA-512 con L = 32 (un solo blocco di expand)."""
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:32]


def commitment(key: bytes, header: bytes) -> bytes:
    return hkdf(key, header[18:50], COMMIT_LABEL + header[:58])


@dataclass(frozen=True)
class Slot:
    """Slot da creare: ``recipient`` (chiave pubblica), ``cred`` (FIDO2) o, se entrambi ``None``, PASS_SLOT."""

    dek: bytes
    recipient: kem.RecipientPublicKey | None = None
    cred: Credential | None = None


def forge(
    slots: Sequence[Slot],
    *,
    content_dek: bytes,
    commit_to: bytes | None = None,
    raw_commit: bytes | None = None,
    passphrase: str | None = None,
    provider: FakePrfProvider | None = None,
    kdf: KDFParams | None = None,
    payload: bytes = b"contenuto forgiato",
    chunk_size: int = 4096,
) -> bytes:
    """Busta non firmata. ``commit_to``: chiave su cui calcolare l'impegno; ``raw_commit``: valore diretto; nessuno dei
    due: TLV assente. Il contenuto e' cifrato con ``content_dek``."""
    params = kdf or KDFParams(8192, 1, 1)
    recips = [s for s in slots if s.recipient is not None]
    fidos = [s for s in slots if s.cred is not None]
    passes = [s for s in slots if s.recipient is None and s.cred is None]
    salt = os.urandom(32)
    pw_key = _argon2id(passphrase.encode("utf-8"), salt, params) if passphrase is not None else b""
    flags = (kv4.FLAG_FIDO2 if fidos else 0) | (kv4.FLAG_RECIPIENTS if recips else 0)
    has_commit = commit_to is not None or raw_commit is not None
    fido_len = sum(1 + len(s.cred.rp_id) + 2 + len(s.cred.cred_id) + 32 + 24 + 48 for s in fidos if s.cred)
    ext_len = ((6 + 1 + fido_len if fidos else 0) + (6 + 1 + 1738 * len(recips) if recips else 0)
               + (6 + 72) * len(passes) + (6 + 32 if has_commit else 0))
    m, t, p = (params.m_cost_kib, params.t_cost, params.parallelism) if passphrase is not None else (0, 0, 0)
    header = struct.pack(">4sBBHBBII32sII", b"KRG4", 4, flags, 1, 1 if passphrase is not None else 0, p, m, t, salt,
                         chunk_size, ext_len)

    def tlv(kind: int, value: bytes) -> bytes:
        return struct.pack(">HI", kind, len(value)) + value

    ext = b""
    if fidos:
        assert provider is not None
        block = bytes([len(fidos)])
        for s in fidos:
            assert s.cred is not None
            rp, prf_input, nonce = s.cred.rp_id.encode(), os.urandom(32), os.urandom(24)
            _, prf_out = provider.evaluate(s.cred.rp_id, [s.cred.cred_id], {s.cred.cred_id: prf_input})
            key = hkdf(pw_key + prf_out, salt, b"KRYPTOGRAM-KRG4-FIDO2-SLOT\x00" + rp + s.cred.cred_id)
            block += (bytes([len(rp)]) + rp + struct.pack(">H", len(s.cred.cred_id)) + s.cred.cred_id + prf_input
                      + nonce + encrypt_xchacha20(s.dek, key, nonce, aad=header))
        ext += tlv(1, block)
    if recips:
        block = bytes([len(recips)])
        for s in recips:
            assert s.recipient is not None
            ss, ct = kem.encapsulate(s.recipient)
            nonce = os.urandom(24)
            key = hkdf(ss, salt, b"KRYPTOGRAM-KRG4-RECIPIENT\x00" + ct)
            block += b"\x01" + ct + nonce + encrypt_xchacha20(s.dek, key, nonce, aad=header)
        ext += tlv(3, block)
    for s in passes:
        nonce = os.urandom(24)
        ext += tlv(4, nonce + encrypt_xchacha20(s.dek, hkdf(pw_key, salt, b"KRYPTOGRAM-KRG4-PASS-SLOT\x00"), nonce,
                                                aad=header))
    if has_commit:
        ext += tlv(5, raw_commit if raw_commit is not None else commitment(commit_to or b"", header))
    assert len(ext) == ext_len
    prefix0 = header + ext
    content_key = hkdf(content_dek, salt, b"KRYPTOGRAM-KRG4-CONTENT\x00" + hashlib.sha512(prefix0).digest())
    state = nb.crypto_secretstream_xchacha20poly1305_state()
    prefix = prefix0 + bytes(nb.crypto_secretstream_xchacha20poly1305_init_push(state, content_key))
    meta = f'{{"v":4,"size":{len(payload)},"ts":1700000000,"p":"custom"}}'.encode()
    plain = struct.pack(">I", len(meta)) + meta + payload
    plain += bytes(max(256, len(plain)) - len(plain))
    ad = hashlib.sha512(prefix).digest()
    out = prefix
    for start in range(0, len(plain), chunk_size):
        last = start + chunk_size >= len(plain)
        tag = (nb.crypto_secretstream_xchacha20poly1305_TAG_FINAL if last
               else nb.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE)
        out += bytes(nb.crypto_secretstream_xchacha20poly1305_push(state, plain[start : start + chunk_size], ad, tag))
    return out
