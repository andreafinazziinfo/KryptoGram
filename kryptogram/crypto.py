#!/usr/bin/env python3
"""KryptoGram - modulo crittografico (formato NXS3, v1.1).

NXS3 e' cifratura **simmetrica a passphrase** con firma Ed25519 opzionale.
Specifica normativa: ``docs/spec-nxs3.md``.

Primitive (nessun fallback: se mancano si ottiene un errore esplicito):
- KDF: Argon2id (``argon2-cffi``)
- AEAD: XChaCha20-Poly1305 IETF (``PyNaCl`` / libsodium)
- Firma: Ed25519 (``PyNaCl``)

NON c'e' alcun componente post-quantum ne' scambio di chiavi asimmetrico.

Estensione opzionale FIDO2 / YubiKey (flag bit 1, ``docs/spec-nxs3-fido2.md``): la chiave dei dati (DEK) e'
avvolta per ogni chiavetta registrata (slot); per decifrare servono passphrase **e** una delle chiavette.
La chiavetta e' fornita da un :class:`kryptogram.fido2.PrfProvider`; senza flag il formato e' invariato byte per byte.

Formati legacy (NXS2, NEXA1) sono solo leggibili, mai prodotti. Il plaintext e i buffer
Python ``bytes``/``str`` sono immutabili: non possono essere azzerati in memoria
(vedi :func:`secure_zero`, che opera solo su ``bytearray``).
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import importlib
import json
import os
import secrets
import struct
import sys
import time
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from ._memory import join_secret, wipe
from .fido2 import (
    Credential,
    Fido2EncryptParams,
    Fido2Error,
    Fido2NoDeviceError,
    OncePrfProvider,
    PrfProvider,
)
from .passphrase import open_with_passphrase, passphrase_bytes, raw_passphrase_bytes

# --------------------------------------------------------------------------------------
# Dipendenze obbligatorie (verificate all'uso, non all'import)
# --------------------------------------------------------------------------------------
NACL_AVAILABLE = False
try:
    import nacl.exceptions
    import nacl.signing
    from nacl.bindings import (
        crypto_aead_chacha20poly1305_ietf_decrypt,
        crypto_aead_xchacha20poly1305_ietf_decrypt,
        crypto_aead_xchacha20poly1305_ietf_encrypt,
    )

    NACL_AVAILABLE = True
except ImportError:  # pragma: no cover - dipendenza mancante
    pass

ARGON2_AVAILABLE = False
try:
    from argon2.low_level import Type, hash_secret_raw

    ARGON2_AVAILABLE = True
except ImportError:  # pragma: no cover - dipendenza mancante
    pass

# BLAKE3 e' opzionale ed e' usato SOLO per verificare l'hash interno di vecchie buste NXS2.
BLAKE3_AVAILABLE = False
_blake3: Any = None
try:
    _blake3 = importlib.import_module("blake3")
    BLAKE3_AVAILABLE = True
except ImportError:
    pass

# Compatibilita' di import: il post-quantum non e' mai stato implementato ed e' stato rimosso.
PQ_AVAILABLE = False

# --------------------------------------------------------------------------------------
# Costanti
# --------------------------------------------------------------------------------------
KEY_LEN = 32
NONCE_LEN = 24
SALT_LEN = 16
TAG_LEN = 16
PK_LEN = 32
SIG_LEN = 64

MAGIC_NXS3 = b"NXS3"
MAGIC_NXS2 = b"NXS2"  # legacy, sola lettura
MAGIC_LEGACY = b"NEXA1"  # legacy, sola lettura

NXS3_VERSION = 3
FLAG_SIGNED = 0x01
FLAG_FIDO2 = 0x02
KDF_ID_ARGON2ID = 0x01
HEADER_LEN = 56
SIG_CONTEXT = b"KRYPTOGRAM-NXS3-SIG\x00"

# Estensione FIDO2 (docs/spec-nxs3-fido2.md)
FIDO2_MAX_SLOTS = 8
FIDO2_RP_ID_MAX = 253
FIDO2_CRED_ID_MAX = 1023
FIDO2_PRF_INPUT_LEN = 32
FIDO2_WRAP_NONCE_LEN = NONCE_LEN
FIDO2_WRAPPED_DEK_LEN = KEY_LEN + TAG_LEN
FIDO2_SLOT_INFO = b"KRYPTOGRAM-NXS3-FIDO2-SLOT\x00"

# Limiti parametri KDF (difesa DoS: un attaccante controlla l'header)
M_COST_MIN, M_COST_MAX = 8192, 1_048_576
T_COST_MIN, T_COST_MAX = 1, 10
P_MIN, P_MAX = 1, 16
MIN_PAD_FLOOR = 256

_HEADER_STRUCT = struct.Struct(">4sBBBBII16s24s")
# `meta.ts` deve essere un intero sicuro per JavaScript (KI-16 / AUD-11), come nel Web Terminal.
META_TS_MAX = 2**53 - 1
_ALLOWED_META_KEYS = frozenset({"v", "ts", "p", "orig"})
_ALLOWED_PROFILES = frozenset({"desktop", "mobile", "custom"})

# Legacy NXS2
_NXS2_HEADER_LEN = 46
_NXS2_AAD = b"NEXA-S|v2|AEAD|ARGON2ID|KYBER768"


class KDFProfile(Enum):
    """Profili Argon2id predefiniti."""

    DESKTOP_VAULT = "desktop"  # 256 MiB, t=3, p=4
    MOBILE_TERMINAL = "mobile"  # 64 MiB, t=3, p=2


@dataclass(frozen=True)
class KDFParams:
    """Parametri Argon2id (memoria in KiB)."""

    m_cost_kib: int
    t_cost: int
    parallelism: int


KDF_PARAMS: dict[KDFProfile, KDFParams] = {
    KDFProfile.DESKTOP_VAULT: KDFParams(262144, 3, 4),
    KDFProfile.MOBILE_TERMINAL: KDFParams(65536, 3, 2),
}

# Parametri fissi delle vecchie buste NXS2 (modificabile solo dai test)
_LEGACY_NXS2_KDF: dict[KDFProfile, KDFParams] = dict(KDF_PARAMS)
_LEGACY_NEXA1_KDF = KDFParams(65536, 3, 4)


# --------------------------------------------------------------------------------------
# Errori
# --------------------------------------------------------------------------------------
class EnvelopeError(ValueError):
    """Busta malformata, non supportata o rifiutata dalla policy."""


class AuthenticationError(EnvelopeError):
    """Autenticazione AEAD fallita: passphrase errata oppure busta alterata."""


class SignatureError(EnvelopeError):
    """Firma Ed25519 assente, non valida o di un firmatario inatteso."""


@dataclass
class DecryptResult:
    """Esito della decifratura di una busta."""

    payload: bytes = field(repr=False)  # chiaro: mai in repr (log e traceback, AUD2-10)
    metadata: dict[str, Any] = field(default_factory=dict, repr=False)  # ``orig`` e ``name`` sono chiaro
    format: str = "NXS3"
    signed: bool = False
    signer_pk: bytes | None = None
    fido2_cred_id: bytes | None = None  # credenziale FIDO2 usata per aprire la busta (None = nessuna)
    legacy_passphrase: bool = False  # True = aperta solo con la passphrase non normalizzata (KI-26)


def _require_nacl() -> None:
    if not NACL_AVAILABLE:
        raise RuntimeError("PyNaCl e' obbligatorio per KryptoGram: installare con 'pip install PyNaCl'")


def _require_argon2() -> None:
    if not ARGON2_AVAILABLE:
        raise RuntimeError("argon2-cffi e' obbligatorio per KryptoGram: installare con 'pip install argon2-cffi'")


# --------------------------------------------------------------------------------------
# KDF
# --------------------------------------------------------------------------------------
def validate_kdf_params(params: KDFParams) -> None:
    """Rifiuta parametri Argon2 fuori intervallo (spec NXS3)."""
    if not P_MIN <= params.parallelism <= P_MAX:
        raise EnvelopeError(f"Parametro KDF parallelism fuori intervallo ({P_MIN}..{P_MAX})")
    if not M_COST_MIN <= params.m_cost_kib <= M_COST_MAX:
        raise EnvelopeError(f"Parametro KDF m_cost fuori intervallo ({M_COST_MIN}..{M_COST_MAX} KiB)")
    if not T_COST_MIN <= params.t_cost <= T_COST_MAX:
        raise EnvelopeError(f"Parametro KDF t_cost fuori intervallo ({T_COST_MIN}..{T_COST_MAX})")


def _argon2id(secret: bytes, salt: bytes, params: KDFParams) -> bytes:
    _require_argon2()
    return bytes(
        hash_secret_raw(
            secret=secret,
            salt=salt,
            time_cost=params.t_cost,
            memory_cost=params.m_cost_kib,
            parallelism=params.parallelism,
            hash_len=KEY_LEN,
            type=Type.ID,
        )
    )


def derive_key_argon2id(
    passphrase: str,
    salt: bytes,
    profile: KDFProfile = KDFProfile.DESKTOP_VAULT,
    pepper: bytes | None = None,
    params: KDFParams | None = None,
    normalize: bool = True,
) -> bytes:
    """Deriva una chiave a 256 bit con Argon2id (nessun fallback).

    La passphrase e' normalizzata NFC (KI-26). Qui non c'e' un dato autenticato che dica se la chiave e' giusta, quindi
    non c'e' un secondo tentativo: chi ha chiavi derivate in passato da una passphrase con caratteri che NFC modifica
    le ritrova con ``normalize=False`` (forma grezza). Per passphrase solo ASCII non cambia nulla.

    ``pepper`` (opzionale, segreto di infrastruttura) viene mescolato con HMAC-SHA256 prima della
    KDF. NXS3 NON usa il pepper: e' un helper separato per chi gestisce credenziali applicative.
    """
    effective = params if params is not None else KDF_PARAMS[profile]
    secret = passphrase_bytes(passphrase) if normalize else raw_passphrase_bytes(passphrase)
    if pepper is not None:
        secret = hmac.new(pepper, secret, hashlib.sha256).digest()
    return _argon2id(secret, salt, effective)


def generate_system_enclave_code() -> str:
    """Genera un codice casuale a 128 bit (CSPRNG) nel formato NXS-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX."""
    raw = secrets.token_hex(16).upper()
    chunks = [raw[i : i + 4] for i in range(0, len(raw), 4)]
    return f"NXS-{'-'.join(chunks)}"


def derive_dual_part_credential(
    user_passphrase: str,
    system_code: str,
    salt: bytes,
    pepper: bytes | None = None,
    profile: KDFProfile = KDFProfile.DESKTOP_VAULT,
    normalize: bool = True,
) -> bytes:
    """Deriva una chiave da passphrase utente + codice di sistema (+ pepper opzionale) con Argon2id.

    ``normalize``: vedi :func:`derive_key_argon2id`.
    """
    combined_secret = f"{user_passphrase}::{system_code}"
    return derive_key_argon2id(combined_secret, salt, profile=profile, pepper=pepper, normalize=normalize)


# --------------------------------------------------------------------------------------
# Hash
# --------------------------------------------------------------------------------------
def hash_blake2b(data: bytes) -> bytes:
    """BLAKE2b a 256 bit (stdlib, sempre disponibile, deterministico)."""
    return hashlib.blake2b(data, digest_size=32).digest()


def hash_blake3(data: bytes) -> bytes:
    """BLAKE3 a 256 bit. Richiede il pacchetto ``blake3``: nessun fallback silenzioso."""
    if not BLAKE3_AVAILABLE:
        raise RuntimeError("Pacchetto 'blake3' non installato (nessun fallback: l'output differirebbe)")
    return bytes(_blake3.blake3(data).digest())


# --------------------------------------------------------------------------------------
# Ed25519 (solo PyNaCl)
# --------------------------------------------------------------------------------------
def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Restituisce ``(verify_key, signing_key)``; la signing key e' il seed di 32 byte."""
    _require_nacl()
    sk = nacl.signing.SigningKey.generate()
    return bytes(sk.verify_key), bytes(sk)


def ed25519_keypair_from_seed(seed: bytes) -> tuple[bytes, bytes]:
    """Coppia ``(verify_key, signing_key)`` deterministica da un seed di 32 byte."""
    _require_nacl()
    if len(seed) != 32:
        raise ValueError("Il seed Ed25519 deve essere di 32 byte")
    sk = nacl.signing.SigningKey(seed)
    return bytes(sk.verify_key), bytes(sk)


def ed25519_public_key(signing_key: bytes) -> bytes:
    """Chiave pubblica corrispondente a un seed Ed25519."""
    return ed25519_keypair_from_seed(signing_key)[0]


def sign_detached(signing_key: bytes, message: bytes) -> bytes:
    """Firma Ed25519 pura, 64 byte."""
    _require_nacl()
    if len(signing_key) != 32:
        raise ValueError("La signing key Ed25519 deve essere di 32 byte")
    return bytes(nacl.signing.SigningKey(signing_key).sign(message).signature)


def verify_detached(verify_key: bytes, message: bytes, signature: bytes) -> bool:
    """True se la firma e' valida, False altrimenti (mai eccezioni per firma errata)."""
    _require_nacl()
    try:
        nacl.signing.VerifyKey(verify_key).verify(message, signature)
    except (nacl.exceptions.CryptoError, ValueError, TypeError):
        return False
    return True


def sign_data(signing_key_bytes: bytes, data: bytes) -> bytes:
    """Firma ``data`` e restituisce ``data || firma(64)`` (formato 'signed message' NaCl)."""
    return data + sign_detached(signing_key_bytes, data)


def verify_signature(verify_key_bytes: bytes, signed_data: bytes) -> bytes:
    """Verifica ``data || firma(64)`` e restituisce ``data``; ValueError se non valido."""
    if len(signed_data) < SIG_LEN:
        raise SignatureError("Dati firmati troppo corti")
    data, sig = signed_data[:-SIG_LEN], signed_data[-SIG_LEN:]
    if not verify_detached(verify_key_bytes, data, sig):
        raise SignatureError("Firma Ed25519 non valida")
    return data


# --------------------------------------------------------------------------------------
# AEAD (solo PyNaCl)
# --------------------------------------------------------------------------------------
def encrypt_xchacha20(plaintext: bytes, key: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    """XChaCha20-Poly1305 IETF (nonce 24 byte). Restituisce ciphertext || tag."""
    _require_nacl()
    if len(key) != KEY_LEN:
        raise ValueError(f"La chiave deve essere di {KEY_LEN} byte")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"Il nonce XChaCha20 deve essere di {NONCE_LEN} byte")
    return bytes(crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key))


def decrypt_xchacha20(ciphertext: bytes, key: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    """Decifra XChaCha20-Poly1305 IETF; AuthenticationError se il tag non torna."""
    _require_nacl()
    if len(key) != KEY_LEN:
        raise ValueError(f"La chiave deve essere di {KEY_LEN} byte")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"Il nonce XChaCha20 deve essere di {NONCE_LEN} byte")
    try:
        return bytes(crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, key))
    except nacl.exceptions.CryptoError as exc:
        raise AuthenticationError("Autenticazione fallita: passphrase errata o busta alterata") from exc


# --------------------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869)
# --------------------------------------------------------------------------------------
def hkdf_sha256(ikm: bytes | bytearray, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256 (RFC 5869, extract + expand)."""
    if not 0 < length <= 255 * hashlib.sha256().digest_size:
        raise ValueError("lunghezza HKDF non valida")
    prk = hmac.new(salt if salt else bytes(hashlib.sha256().digest_size), ikm, hashlib.sha256).digest()
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


# --------------------------------------------------------------------------------------
# NXS3: costruzione
# --------------------------------------------------------------------------------------
def _bucket_size(length: int, min_pad: int) -> int:
    """Lunghezza finale del plaintext: potenza di 2, almeno ``min_pad``."""
    return max(min_pad, 1 << (length - 1).bit_length())


def _check_min_pad(min_pad: int) -> None:
    if min_pad < MIN_PAD_FLOOR or (min_pad & (min_pad - 1)) != 0:
        raise ValueError(f"min_pad deve essere una potenza di 2 >= {MIN_PAD_FLOOR}")


def _build_plaintext(payload: bytes, meta: dict[str, Any], min_pad: int) -> bytes:
    meta_bytes = json.dumps(meta, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    body_len = 8 + len(meta_bytes) + len(payload)
    # un solo join: nessuna copia intermedia del chiaro (il risultato e' bytes perche' lo richiede PyNaCl)
    return b"".join((struct.pack(">II", len(meta_bytes), len(payload)), meta_bytes, payload,
                     bytes(_bucket_size(body_len, min_pad) - body_len)))


def _signed_message(prefix: bytes, ciphertext: bytes) -> bytes:
    return SIG_CONTEXT + prefix + ciphertext


def _slot_key(pw_key: bytes, prf_out: bytes, salt: bytes, rp_id: bytes, cred_id: bytes) -> bytes:
    """Chiave di slot: HKDF-SHA256(pw_key || prf_out, salt dell'header, info = contesto || rp_id || cred_id)."""
    ikm = join_secret(pw_key, prf_out)
    try:
        return hkdf_sha256(ikm, salt, FIDO2_SLOT_INFO + rp_id + cred_id, KEY_LEN)
    finally:
        wipe(ikm)


def _validate_fido2_credentials(credentials: list[Credential]) -> None:
    if not 1 <= len(credentials) <= FIDO2_MAX_SLOTS:
        raise ValueError(f"FIDO2: servono da 1 a {FIDO2_MAX_SLOTS} credenziali")
    seen: set[tuple[str, bytes]] = set()
    for cred in credentials:
        if not 1 <= len(cred.rp_id) <= FIDO2_RP_ID_MAX or not cred.rp_id.isascii():
            raise ValueError("FIDO2: rp_id non valido (1..253 caratteri ASCII)")
        if not 1 <= len(cred.cred_id) <= FIDO2_CRED_ID_MAX:
            raise ValueError("FIDO2: cred_id non valido (1..1023 byte)")
        if (cred.rp_id, cred.cred_id) in seen:
            raise ValueError("FIDO2: credenziale duplicata")
        seen.add((cred.rp_id, cred.cred_id))


def _build_fido2_slots(
    fido2: Fido2EncryptParams, pw_key: bytes, salt: bytes, header: bytes, rand: Callable[[int], bytes]
) -> tuple[bytes, bytes]:
    """Crea la DEK e il blocco slot. Restituisce ``(dek, slots_block)``; riempie ``fido2.skipped``."""
    credentials = list(fido2.credentials)
    dek = rand(KEY_LEN)
    fido2.skipped.clear()
    blocks: list[bytes] = []
    for cred in credentials:
        if fido2.confirm is not None and not fido2.confirm(cred):
            fido2.skipped.append(cred)
            continue
        prf_input = rand(FIDO2_PRF_INPUT_LEN)
        wrap_nonce = rand(FIDO2_WRAP_NONCE_LEN)
        try:
            used, prf_out = fido2.provider.evaluate(cred.rp_id, [cred.cred_id], {cred.cred_id: prf_input})
        except Fido2NoDeviceError:
            fido2.skipped.append(cred)
            continue
        if used != cred.cred_id or len(prf_out) != KEY_LEN:
            raise Fido2Error("la chiavetta ha restituito una credenziale o un output PRF inattesi")
        rp = cred.rp_id.encode("ascii")
        wrapped = encrypt_xchacha20(dek, _slot_key(pw_key, prf_out, salt, rp, cred.cred_id), wrap_nonce, aad=header)
        blocks.append(
            bytes([len(rp)]) + rp + struct.pack(">H", len(cred.cred_id)) + cred.cred_id
            + prf_input + wrap_nonce + wrapped
        )
    if not blocks:
        raise Fido2NoDeviceError("nessuna YubiKey disponibile: impossibile creare uno slot FIDO2")
    return dek, bytes([len(blocks)]) + b"".join(blocks)


def pack_nxs3_envelope(
    payload: bytes,
    passphrase: str,
    *,
    profile: KDFProfile = KDFProfile.DESKTOP_VAULT,
    kdf_params: KDFParams | None = None,
    min_pad: int = 4096,
    signing_key: bytes | None = None,
    lossless_orig_text: str | None = None,
    timestamp: int | None | Literal["now"] = "now",
    fido2: Fido2EncryptParams | None = None,
    _salt: bytes | None = None,
    _nonce: bytes | None = None,
    _fido2_rand: Callable[[int], bytes] | None = None,
) -> bytes:
    """Produce una busta NXS3 (unico formato di scrittura).

    ``kdf_params`` sostituisce il profilo (meta ``p`` = "custom"). ``timestamp``: int, None (omesso)
    oppure "now". ``fido2``: se presente aggiunge il secondo fattore YubiKey (flag bit 1): la chiave dei
    dati (DEK) e' casuale e viene avvolta per ogni credenziale con una chiave derivata da passphrase e
    output PRF della chiavetta; serve la chiavetta presente (PIN + tocco) per ogni slot. Le credenziali
    senza slot finiscono in ``fido2.skipped``; se nessuna riesce, ``Fido2NoDeviceError``.
    ``_salt``/``_nonce``/``_fido2_rand`` esistono solo per i vettori di test: in produzione sono sempre
    generati da CSPRNG.
    """
    _require_nacl()
    _require_argon2()
    if not passphrase:
        raise ValueError("Passphrase vuota non ammessa")
    _check_min_pad(min_pad)
    params = kdf_params if kdf_params is not None else KDF_PARAMS[profile]
    validate_kdf_params(params)
    if fido2 is not None:
        _validate_fido2_credentials(list(fido2.credentials))
    salt = _salt if _salt is not None else os.urandom(SALT_LEN)
    nonce = _nonce if _nonce is not None else os.urandom(NONCE_LEN)
    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN:
        raise ValueError("salt/nonce di lunghezza errata")

    meta: dict[str, Any] = {"v": NXS3_VERSION}
    if timestamp == "now":
        meta["ts"] = int(time.time())
    elif timestamp is not None:
        meta["ts"] = int(timestamp)
    if "ts" in meta and abs(meta["ts"]) > META_TS_MAX:
        raise ValueError(f"timestamp fuori intervallo (|ts| <= {META_TS_MAX}, 2^53-1)")
    meta["p"] = "custom" if kdf_params is not None else profile.value
    if lossless_orig_text is not None:
        meta["orig"] = lossless_orig_text

    flags = (FLAG_SIGNED if signing_key is not None else 0) | (FLAG_FIDO2 if fido2 is not None else 0)
    header = _HEADER_STRUCT.pack(
        MAGIC_NXS3, NXS3_VERSION, flags, KDF_ID_ARGON2ID, params.parallelism,
        params.m_cost_kib, params.t_cost, salt, nonce,
    )
    prefix = header + (ed25519_public_key(signing_key) if signing_key is not None else b"")

    key = _argon2id(passphrase_bytes(passphrase), salt, params)
    if fido2 is not None:
        key, slots_block = _build_fido2_slots(fido2, key, salt, header, _fido2_rand or os.urandom)
        prefix += slots_block  # key = DEK
    ciphertext = encrypt_xchacha20(_build_plaintext(payload, meta, min_pad), key, nonce, aad=prefix)
    envelope = prefix + ciphertext
    if signing_key is not None:
        envelope += sign_detached(signing_key, _signed_message(prefix, ciphertext))
    return envelope


# --------------------------------------------------------------------------------------
# NXS3: lettura
# --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class _Slot:
    rp_id: bytes
    cred_id: bytes
    prf_input: bytes
    wrap_nonce: bytes
    wrapped_dek: bytes


@dataclass(frozen=True)
class _ParsedNxs3:
    header: bytes
    prefix: bytes
    params: KDFParams
    salt: bytes
    nonce: bytes
    signed: bool
    signer_pk: bytes | None
    slots: tuple[_Slot, ...]
    ciphertext: bytes
    signature: bytes | None


def _parse_fido2_slots(envelope: bytes, offset: int, limit: int) -> tuple[tuple[_Slot, ...], int]:
    """Legge il blocco slot con limiti rigidi (nessuna KDF). ``limit`` = fine massima del blocco."""
    pos = offset

    def take(n: int) -> bytes:
        nonlocal pos
        if n < 0 or pos + n > limit:
            raise EnvelopeError("Blocco slot FIDO2 troncato o fuori limite")
        chunk = envelope[pos : pos + n]
        pos += n
        return chunk

    n_slots = take(1)[0]
    if not 1 <= n_slots <= FIDO2_MAX_SLOTS:
        raise EnvelopeError(f"Numero di slot FIDO2 non valido (1..{FIDO2_MAX_SLOTS})")
    slots: list[_Slot] = []
    seen: set[tuple[bytes, bytes]] = set()
    for _ in range(n_slots):
        rp_len = take(1)[0]
        if not 1 <= rp_len <= FIDO2_RP_ID_MAX:
            raise EnvelopeError("Lunghezza rp_id FIDO2 non valida")
        rp_id = take(rp_len)
        if not rp_id.isascii():
            raise EnvelopeError("rp_id FIDO2 non ASCII")
        (cred_len,) = struct.unpack(">H", take(2))
        if not 1 <= cred_len <= FIDO2_CRED_ID_MAX:
            raise EnvelopeError("Lunghezza cred_id FIDO2 non valida")
        cred_id = take(cred_len)
        slot = _Slot(rp_id, cred_id, take(FIDO2_PRF_INPUT_LEN), take(FIDO2_WRAP_NONCE_LEN), take(FIDO2_WRAPPED_DEK_LEN))
        if (rp_id, cred_id) in seen:
            raise EnvelopeError("Slot FIDO2 duplicato")
        seen.add((rp_id, cred_id))
        slots.append(slot)
    return tuple(slots), pos


def _parse_nxs3(envelope: bytes) -> _ParsedNxs3:
    """Parsing e controllo dei limiti: nessuna KDF e nessuna crittografia qui."""
    if len(envelope) < HEADER_LEN + TAG_LEN:
        raise EnvelopeError("Busta NXS3 troppo corta")
    magic, version, flags, kdf_id, par, m_cost, t_cost, salt, nonce = _HEADER_STRUCT.unpack_from(envelope)
    if magic != MAGIC_NXS3 or version != NXS3_VERSION:
        raise EnvelopeError("Magic o versione NXS3 non validi")
    if flags & ~(FLAG_SIGNED | FLAG_FIDO2):
        raise EnvelopeError("Flag riservati impostati: busta rifiutata")
    if kdf_id != KDF_ID_ARGON2ID:
        raise EnvelopeError("kdf_id non supportato")
    params = KDFParams(m_cost, t_cost, par)
    validate_kdf_params(params)

    signed = bool(flags & FLAG_SIGNED)
    pk_end = HEADER_LEN + (PK_LEN if signed else 0)
    tail = SIG_LEN if signed else 0
    limit = len(envelope) - tail - TAG_LEN  # il ciphertext occupa almeno TAG_LEN byte
    if limit < pk_end:
        raise EnvelopeError("Busta NXS3 troppo corta")
    slots: tuple[_Slot, ...] = ()
    prefix_len = pk_end
    if flags & FLAG_FIDO2:
        slots, prefix_len = _parse_fido2_slots(envelope, pk_end, limit)
    return _ParsedNxs3(
        header=envelope[:HEADER_LEN],
        prefix=envelope[:prefix_len],
        params=params,
        salt=salt,
        nonce=nonce,
        signed=signed,
        signer_pk=envelope[HEADER_LEN:pk_end] if signed else None,
        slots=slots,
        ciphertext=envelope[prefix_len : len(envelope) - tail],
        signature=envelope[len(envelope) - tail :] if signed else None,
    )


def _enforce_signer_policy(
    signed: bool, signer_pk: bytes | None, expected_signer: bytes | None, require_signature: bool
) -> None:
    if expected_signer is not None:
        if not signed or signer_pk is None:
            raise SignatureError("Firma richiesta ma la busta non e' firmata")
        if not hmac.compare_digest(signer_pk, expected_signer):
            raise SignatureError("Firmatario inatteso")
    elif require_signature and not signed:
        raise SignatureError("Firma richiesta ma la busta non e' firmata")


def load_json_metadata(raw: bytes | bytearray, error: str, **json_kw: Any) -> Any:
    """``json.loads`` dei metadati decifrati; ogni errore (sintassi, UTF-8, annidamento) e' ``EnvelopeError(error)``.

    L'eccezione nasce fuori dall'``except``: ``JSONDecodeError.doc`` e ``UnicodeDecodeError.object`` contengono i
    metadati in chiaro e non devono restare agganciati in ``__cause__`` o ``__context__`` (AUD2-10, AUD2-11).
    """
    try:
        return json.loads(raw.decode("utf-8"), **json_kw)
    except (ValueError, RecursionError):  # UnicodeDecodeError e JSONDecodeError sono ValueError
        pass
    raise EnvelopeError(error)


def _parse_plaintext(plaintext: bytes) -> tuple[bytes, dict[str, Any]]:
    if len(plaintext) < 8:
        raise EnvelopeError("Plaintext interno corrotto")
    meta_len, payload_len = struct.unpack_from(">II", plaintext)
    end = 8 + meta_len + payload_len
    if end > len(plaintext):
        raise EnvelopeError("Plaintext interno corrotto: lunghezze incoerenti")
    if any(plaintext[end:]):
        raise EnvelopeError("Padding non valido")
    meta = load_json_metadata(plaintext[8 : 8 + meta_len], "Metadata non validi")
    _validate_meta(meta)
    return plaintext[8 + meta_len : end], meta


def _validate_meta(meta: Any) -> None:
    if not isinstance(meta, dict) or not set(meta) <= _ALLOWED_META_KEYS:
        raise EnvelopeError("Metadata non validi")
    version = meta.get("v")
    if isinstance(version, bool) or version != NXS3_VERSION:
        raise EnvelopeError("Metadata non validi: versione")
    ts = meta.get("ts")
    if "ts" in meta and (isinstance(ts, bool) or not isinstance(ts, int) or abs(ts) > META_TS_MAX):
        raise EnvelopeError("Metadata non validi: ts")
    if "p" in meta and (not isinstance(meta["p"], str) or meta["p"] not in _ALLOWED_PROFILES):
        raise EnvelopeError("Metadata non validi: p")
    if "orig" in meta and not isinstance(meta["orig"], str):
        raise EnvelopeError("Metadata non validi: orig")


def _unwrap_fido2_dek(parsed: _ParsedNxs3, pw_key: bytes, provider: PrfProvider) -> tuple[bytes, bytes]:
    """Apre uno slot con la chiavetta. Restituisce ``(dek, cred_id_usata)``.

    Ogni errore di unwrap e' un :class:`AuthenticationError` generico (non rivela quale fattore sbagli).
    """
    by_rp: dict[bytes, list[_Slot]] = {}
    for slot in parsed.slots:
        by_rp.setdefault(slot.rp_id, []).append(slot)
    no_device: Fido2NoDeviceError | None = None
    for rp_bytes, group in by_rp.items():
        try:
            used, prf_out = provider.evaluate(
                rp_bytes.decode("ascii"), [s.cred_id for s in group], {s.cred_id: s.prf_input for s in group}
            )
        except Fido2NoDeviceError as exc:
            no_device = exc
            continue
        match = next((s for s in group if s.cred_id == used), None)
        if match is None or len(prf_out) != KEY_LEN:
            raise AuthenticationError("Autenticazione fallita: passphrase errata o busta alterata")
        slot_key = _slot_key(pw_key, prf_out, parsed.salt, match.rp_id, match.cred_id)
        try:
            dek = decrypt_xchacha20(match.wrapped_dek, slot_key, match.wrap_nonce, aad=parsed.header)
        except AuthenticationError:
            raise AuthenticationError("Autenticazione fallita: passphrase errata o busta alterata") from None
        return dek, match.cred_id
    raise no_device or Fido2NoDeviceError("nessuna chiavetta collegata contiene una credenziale di questa busta")


def _unpack_nxs3(
    envelope: bytes,
    passphrase: str,
    expected_signer: bytes | None,
    require_signature: bool,
    prf_provider: PrfProvider | None = None,
) -> DecryptResult:
    parsed = _parse_nxs3(envelope)  # (a) parsing e limiti (inclusi gli slot FIDO2)
    if parsed.signer_pk is not None and parsed.signature is not None:  # (b) firma PRIMA della KDF
        if not verify_detached(parsed.signer_pk, _signed_message(parsed.prefix, parsed.ciphertext), parsed.signature):
            raise SignatureError("Firma Ed25519 non valida")
    _enforce_signer_policy(parsed.signed, parsed.signer_pk, expected_signer, require_signature)  # (c)
    if parsed.slots and prf_provider is None:
        raise EnvelopeError("Questa busta richiede la YubiKey (secondo fattore FIDO2)")
    provider = OncePrfProvider(prf_provider) if parsed.slots and prf_provider is not None else None

    def attempt(secret: bytes) -> tuple[bytes, bytes | None]:  # (d) KDF, unwrap FIDO2, AEAD
        key = _argon2id(secret, parsed.salt, parsed.params)
        cred_used: bytes | None = None
        if provider is not None:
            key, cred_used = _unwrap_fido2_dek(parsed, key, provider)
        return decrypt_xchacha20(parsed.ciphertext, key, parsed.nonce, aad=parsed.prefix), cred_used

    (plaintext, cred_used), legacy = open_with_passphrase(passphrase, attempt, AuthenticationError)
    payload, meta = _parse_plaintext(plaintext)
    return DecryptResult(payload, meta, "NXS3", parsed.signed, parsed.signer_pk, cred_used, legacy)


# --------------------------------------------------------------------------------------
# Legacy (sola lettura)
# --------------------------------------------------------------------------------------
def unpad_payload(padded: bytes) -> bytes:
    """Rimuove il padding legacy (prefisso u32 con la lunghezza reale)."""
    if len(padded) < 4:
        raise EnvelopeError("Payload corrotto: dimensione inferiore all'header")
    actual_len = struct.unpack(">I", padded[:4])[0]
    if len(padded) < 4 + actual_len:
        raise EnvelopeError("Payload corrotto: lunghezza specificata superiore ai byte disponibili")
    return padded[4 : 4 + actual_len]


def _unpack_nexa1(envelope: bytes, passphrase: str) -> DecryptResult:
    """NEXA1 (CLI v1.0): ChaCha20-Poly1305 IETF, nonce 12 byte, AAD = magic.

    Le buste scritte dal vecchio fallback XOR (senza ``cryptography``) NON sono decifrabili: quel
    "cifrario" non era una cifratura.
    """
    _require_nacl()
    if len(envelope) < 33 + TAG_LEN:
        raise EnvelopeError("Busta NEXA1 troppo corta")
    salt, nonce, ciphertext = envelope[5:21], envelope[21:33], envelope[33:]

    def attempt(secret: bytes) -> bytes:
        candidates = [_argon2id(secret, salt, _LEGACY_NEXA1_KDF)]
        # Le vecchie versioni ripiegavano su PBKDF2 se argon2 mancava: la chiave dipendeva dalla macchina.
        candidates.append(hashlib.pbkdf2_hmac("sha256", secret, salt, 600000, dklen=KEY_LEN))
        for key in candidates:
            try:
                return bytes(crypto_aead_chacha20poly1305_ietf_decrypt(ciphertext, MAGIC_LEGACY, nonce, key))
            except nacl.exceptions.CryptoError:
                continue
        raise AuthenticationError("Autenticazione fallita: passphrase errata o busta alterata")

    padded, legacy = open_with_passphrase(passphrase, attempt, AuthenticationError)
    return DecryptResult(unpad_payload(padded), {"v": 1, "legacy": True}, "NEXA1", legacy_passphrase=legacy)


def _nxs2_hash_matches(expected_hex: str, payload: bytes) -> bool:
    if not expected_hex.isascii():  # compare_digest solleva TypeError sulle stringhe non ASCII
        return False
    if hmac.compare_digest(expected_hex, hash_blake2b(payload).hex()):
        return True
    return BLAKE3_AVAILABLE and hmac.compare_digest(expected_hex, hash_blake3(payload).hex())


def _unpack_nxs2(
    envelope: bytes, passphrase: str, expected_signer: bytes | None, require_signature: bool
) -> DecryptResult:
    """NXS2 (legacy, header non autenticato). La firma, se presente, viene verificata davvero."""
    if len(envelope) < _NXS2_HEADER_LEN + TAG_LEN or envelope[4] != 0x02:
        raise EnvelopeError("Busta NXS2 non valida")
    flags = envelope[5]
    if flags & 1:
        raise EnvelopeError(
            "Busta NXS2 con flag post-quantum: probabilmente creata dalla vecchia Web Terminal (AES-GCM/PBKDF2), "
            "formato non supportato. Decifrala con la vecchia versione e ricifrala in NXS3."
        )
    signed = bool(flags & 2)
    header = envelope[:_NXS2_HEADER_LEN]
    offset = _NXS2_HEADER_LEN
    signer_pk: bytes | None = None
    signature: bytes | None = None
    if signed:
        if len(envelope) < offset + PK_LEN + SIG_LEN + TAG_LEN:
            raise EnvelopeError("Busta NXS2 firmata troppo corta")
        signer_pk = envelope[offset : offset + PK_LEN]
        signature = envelope[offset + PK_LEN : offset + PK_LEN + SIG_LEN]
        offset += PK_LEN + SIG_LEN
    ciphertext = envelope[offset:]
    if signer_pk is not None and signature is not None:
        if not verify_detached(signer_pk, header + ciphertext, signature):
            raise SignatureError("Firma Ed25519 non valida")
    _enforce_signer_policy(signed, signer_pk, expected_signer, require_signature)

    profile = KDFProfile.MOBILE_TERMINAL if flags & 8 else KDFProfile.DESKTOP_VAULT

    def attempt(secret: bytes) -> bytes:
        return decrypt_xchacha20(ciphertext, _argon2id(secret, header[6:22], _LEGACY_NXS2_KDF[profile]),
                                 header[22:46], aad=_NXS2_AAD)

    padded, legacy = open_with_passphrase(passphrase, attempt, AuthenticationError)
    inner = unpad_payload(padded)
    if len(inner) < 2:
        raise EnvelopeError("Bundle NXS2 troppo corto")
    meta_len = struct.unpack(">H", inner[:2])[0]
    meta = load_json_metadata(inner[2 : 2 + meta_len], "Metadata NXS2 non validi")
    if not isinstance(meta, dict):
        raise EnvelopeError("Metadata NXS2 non validi")
    payload = inner[2 + meta_len :]
    h = meta.get("h")
    if isinstance(h, str) and not _nxs2_hash_matches(h, payload):
        raise EnvelopeError("Integrita' NXS2: hash interno non corrispondente (BLAKE3/BLAKE2b)")
    return DecryptResult(payload, meta, "NXS2", signed, signer_pk, legacy_passphrase=legacy)


# --------------------------------------------------------------------------------------
# API di alto livello
# --------------------------------------------------------------------------------------
def unpack_envelope(
    envelope: bytes,
    passphrase: str,
    *,
    expected_signer: bytes | None = None,
    require_signature: bool = False,
    prf_provider: PrfProvider | None = None,
) -> DecryptResult:
    """Decifra una busta NXS3 (o legacy NXS2 / NEXA1, sola lettura) applicando la policy firma.

    Se la busta ha il flag FIDO2 serve ``prf_provider`` (altrimenti ``EnvelopeError`` "richiede la YubiKey");
    senza chiavetta o con il fattore sbagliato la decifratura fallisce (``AuthenticationError`` generico se lo
    unwrap non riesce, ``Fido2NoDeviceError`` se nessuna chiavetta adatta e' presente).

    Passphrase (KI-26): si prova la forma normalizzata NFC; solo se l'autenticazione fallisce e la forma grezza e'
    diversa si prova anche quella (al massimo una KDF in piu'; ``legacy_passphrase`` = True nel risultato).
    """
    if not passphrase:
        raise ValueError("Passphrase vuota non ammessa")
    if envelope.startswith(MAGIC_NXS3):
        return _unpack_nxs3(envelope, passphrase, expected_signer, require_signature, prf_provider)
    if envelope.startswith(MAGIC_NXS2):
        return _unpack_nxs2(envelope, passphrase, expected_signer, require_signature)
    if envelope.startswith(MAGIC_LEGACY):
        if expected_signer is not None or require_signature:
            raise SignatureError("Le buste NEXA1 non sono firmate")
        return _unpack_nexa1(envelope, passphrase)
    raise EnvelopeError("Formato non riconosciuto (atteso NXS3, NXS2 o NEXA1)")


def pack_nxs2_envelope(
    payload_data: bytes,
    passphrase: str,
    target_pad: int = 4096,
    use_pq: bool = False,
    signing_key: bytes | None = None,
    lossless_orig_text: str | None = None,
    profile: KDFProfile = KDFProfile.DESKTOP_VAULT,
) -> bytes:
    """DEPRECATO: ora produce una busta NXS3. ``use_pq`` e' ignorato (il PQ non esiste)."""
    warnings.warn(
        "pack_nxs2_envelope e' deprecato: produce NXS3, usare pack_nxs3_envelope",
        DeprecationWarning,
        stacklevel=2,
    )
    if use_pq:
        warnings.warn("use_pq ignorato: nessun componente post-quantum in KryptoGram", DeprecationWarning,
                      stacklevel=2)
    min_pad = max(MIN_PAD_FLOOR, 1 << (max(target_pad, 1) - 1).bit_length())
    return pack_nxs3_envelope(
        payload_data,
        passphrase,
        profile=profile,
        min_pad=min_pad,
        signing_key=signing_key,
        lossless_orig_text=lossless_orig_text,
    )


def unpack_nxs2_envelope(
    envelope: bytes,
    passphrase: str,
    verify_key: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """DEPRECATO: usare :func:`unpack_envelope`. ``verify_key`` agisce come ``expected_signer``."""
    warnings.warn(
        "unpack_nxs2_envelope e' deprecato: usare unpack_envelope",
        DeprecationWarning,
        stacklevel=2,
    )
    res = unpack_envelope(envelope, passphrase, expected_signer=verify_key)
    return res.payload, res.metadata


def secure_zero(buffer: bytearray) -> None:
    """Azzera un ``bytearray`` sul posto (``ctypes.memset``).

    Limite: ``bytes`` e ``str`` Python sono immutabili e non possono essere azzerati; copie
    precedenti (plaintext, passphrase, oggetti intermedi) possono restare in memoria finche' il
    garbage collector / l'allocatore non le riusa. Questa funzione riduce, non elimina, l'esposizione.
    """
    if not isinstance(buffer, bytearray):
        raise TypeError("secure_zero accetta solo bytearray (bytes/str sono immutabili)")
    if not buffer:
        return
    view = (ctypes.c_char * len(buffer)).from_buffer(buffer)
    try:
        ctypes.memset(ctypes.addressof(view), 0, len(buffer))
    finally:
        del view


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(f"KryptoGram crypto (NXS3) | PyNaCl: {NACL_AVAILABLE} | argon2-cffi: {ARGON2_AVAILABLE}")
    sample = "Andrea conferma l'appuntamento per domani alle 18:30."
    env = pack_nxs3_envelope(sample.encode(), "MasterKey2026!", profile=KDFProfile.MOBILE_TERMINAL,
                             lossless_orig_text=sample)
    res = unpack_envelope(env, "MasterKey2026!")
    if res.payload != sample.encode() or res.format != "NXS3":
        raise SystemExit("Self-test NXS3 FALLITO")
    print(f"Self-test NXS3 OK: busta {len(env)} byte, metadata {res.metadata}")
