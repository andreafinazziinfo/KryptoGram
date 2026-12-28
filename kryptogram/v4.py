#!/usr/bin/env python3
"""KryptoGram - formato KRG4 (anteprima).

Specifica normativa: ``docs/spec-krg4.md``. Cifratura a blocchi in streaming (``crypto_secretstream_xchacha20poly1305``
di libsodium) di file di qualsiasi dimensione senza caricarli in memoria, padding Padme, nome e metadati sempre
cifrati, derivazioni HKDF-SHA-512, firma ibrida ML-DSA-87 + ECDSA P-384 opzionale (``kryptogram.pq``) ed estensioni
TLV autenticate (slot FIDO2, firmatario) e, dalla Fase C, destinatari a chiave pubblica (KEM ibrido ML-KEM-1024 +
ECDH P-384, ``docs/spec-krg4-recipients.md``): si cifra senza alcun segreto (modalita' "AI cieca", ``kdf_id`` 0),
solo per chiavi pubbliche, e si apre con un'identita' (anche derivata dal segreto di recupero) oppure, se prevista,
con la passphrase (``PASS_SLOT``).

Ogni busta contiene nel TLV ``KEY_COMMIT`` un impegno sulla chiave (AUD-10): chi apre lo verifica dopo aver ottenuto la
DEK (o la chiave della passphrase) e prima di decifrare qualsiasi blocco, quindi tutti gli slot devono portare la stessa
DEK. Le buste dell'anteprima precedente, senza impegno, sono rifiutate salvo ``allow_uncommitted=True``.

API:
- :func:`encrypt_stream` / :func:`decrypt_stream`: file object (la sorgente della decifratura deve essere
  ricercabile: la firma richiede due passate);
- :func:`encrypt_file` / :func:`decrypt_file`: percorsi; scrivono in ``<dst>.partial`` (0600) e rinominano in modo
  atomico solo a ``FINAL`` verificato, cancellando il parziale a ogni errore;
- :func:`pack_krg4` / :func:`unpack_krg4`: comodita' su ``bytes``.

``decrypt_stream`` scrive i dati man mano che i blocchi sono autenticati: **il chiamante non deve usare l'uscita
prima del ritorno senza eccezioni** (e' il blocco ``FINAL`` verificato). Usare :func:`decrypt_file` per avere la
garanzia.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import json
import os
import secrets
import stat
import struct
import time
import unicodedata
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, BinaryIO, Literal

from . import kem, pq
from ._memory import join_secret, wipe, wipe_bytesio
from .crypto import (
    FIDO2_CRED_ID_MAX,
    FIDO2_MAX_SLOTS,
    FIDO2_PRF_INPUT_LEN,
    FIDO2_RP_ID_MAX,
    FIDO2_WRAP_NONCE_LEN,
    FIDO2_WRAPPED_DEK_LEN,
    KDF_ID_ARGON2ID,
    KDF_PARAMS,
    KEY_LEN,
    MIN_PAD_FLOOR,
    AuthenticationError,
    DecryptResult,
    EnvelopeError,
    KDFParams,
    KDFProfile,
    SignatureError,
    _argon2id,
    _enforce_signer_policy,
    _parse_fido2_slots,
    _require_argon2,
    _require_nacl,
    _Slot,
    decrypt_xchacha20,
    encrypt_xchacha20,
    load_json_metadata,
    validate_kdf_params,
)
from .fido2 import (
    Credential,
    Fido2EncryptParams,
    Fido2Error,
    Fido2NoDeviceError,
    OncePrfProvider,
    PrfProvider,
)
from .passphrase import open_with_passphrase, passphrase_bytes, raw_passphrase_bytes

NACL_SECRETSTREAM_AVAILABLE = False
try:
    import nacl.bindings as _nb
    import nacl.exceptions as _nexc

    NACL_SECRETSTREAM_AVAILABLE = True
except ImportError:  # pragma: no cover - dipendenza mancante
    pass

__all__ = [
    "MAGIC_KRG4",
    "KRG4_VERSION",
    "SUITE_KRG4_1",
    "V4Info",
    "V4Result",
    "VerifiedSignature",
    "FLAG_RECIPIENTS",
    "FLAG_PSK",
    "TLV_KEY_COMMIT",
    "UNCOMMITTED_MESSAGE",
    "padme",
    "hkdf_sha512",
    "inspect_header",
    "encrypt_stream",
    "decrypt_stream",
    "verify_envelope_signature",
    "encrypt_file",
    "decrypt_file",
    "cleanup_orphan_partials",
    "ORPHAN_PARTIAL_MAX_AGE",
    "atomic_write",
    "pack_krg4",
    "unpack_krg4",
    "sanitize_restored_name",
]

# --------------------------------------------------------------------------------------
# Costanti (docs/spec-krg4.md)
# --------------------------------------------------------------------------------------
MAGIC_KRG4 = b"KRG4"
KRG4_VERSION = 0x04
SUITE_KRG4_1 = 0x0001
FLAG_SIGNED = 0x01
FLAG_FIDO2 = 0x02
FLAG_RECIPIENTS = 0x04
FLAG_PSK = 0x08
_KNOWN_FLAGS = FLAG_SIGNED | FLAG_FIDO2 | FLAG_RECIPIENTS | FLAG_PSK
KDF_ID_NONE = 0x00
FIXED_HEADER_LEN = 58
SS_HEADER_LEN = 24
SS_ABYTES = 17
SALT_LEN = 32
CHUNK_MIN, CHUNK_MAX, CHUNK_DEFAULT = 4096, 16_777_216, 1_048_576
EXT_MAX = 1_048_576
TLV_MAX_COUNT = 16
TLV_FIDO2_SLOTS = 0x0001
TLV_SIGNER = 0x0002
TLV_RECIPIENTS = 0x0003
TLV_PASS_SLOT = 0x0004
TLV_KEY_COMMIT = 0x0005
KEY_COMMIT_LEN = 32
RECIPIENTS_MAX = 16
WRAP_NONCE_LEN = 24
WRAPPED_DEK_LEN = KEY_LEN + 16
RECIPIENT_ENTRY_LEN = 1 + kem.CT_LEN + WRAP_NONCE_LEN + WRAPPED_DEK_LEN  # 1738
PASS_SLOT_LEN = WRAP_NONCE_LEN + WRAPPED_DEK_LEN  # 72
META_MAX = 65536
SIGNATURE_LEN = pq.SIGNATURE_LEN  # 4723
SIGNER_PK_LEN = pq.PUBLIC_KEY_LEN  # 2690
KEY_INFO_CONTENT = b"KRYPTOGRAM-KRG4-CONTENT\x00"
KEY_INFO_SLOT = b"KRYPTOGRAM-KRG4-FIDO2-SLOT\x00"
KEY_INFO_RECIPIENT = b"KRYPTOGRAM-KRG4-RECIPIENT\x00"
KEY_INFO_PASS_SLOT = b"KRYPTOGRAM-KRG4-PASS-SLOT\x00"
KEY_INFO_COMMIT = b"KRG4 key commitment v1\x00"
_HEADER_STRUCT = struct.Struct(">4sBBHBBII32sII")
# `meta.ts` deve essere un intero sicuro per JavaScript (|ts| <= 2^53-1): il Web Terminal rifiuta valori maggiori
# (KI-16 / AUD-11); Python e JS devono accettare e rifiutare le stesse buste.
META_TS_MAX = 2**53 - 1
_META_ORDER = ("v", "size", "name", "ts", "p", "orig")
_ALLOWED_PROFILES = frozenset({"desktop", "mobile", "custom"})
_READ_BLOCK = 1 << 20
_GENERIC_AUTH = "Autenticazione fallita: passphrase errata o busta alterata"
_GENERIC_AUTH_RECIPIENTS = "Autenticazione fallita: identità o passphrase errata, oppure busta alterata"
UNCOMMITTED_MESSAGE = ("busta KRG4 senza impegno sulla chiave: ricifra (creata da un'anteprima precedente; per "
                       "recuperarne il contenuto: 'kryptogram decrypt --allow-uncommitted')")

assert _HEADER_STRUCT.size == FIXED_HEADER_LEN  # noqa: S101  (controllo di costruzione del modulo)


def _require_secretstream() -> None:
    _require_nacl()
    if not NACL_SECRETSTREAM_AVAILABLE:  # pragma: no cover
        raise RuntimeError("PyNaCl e' obbligatorio per KryptoGram: installare con 'pip install PyNaCl'")


# --------------------------------------------------------------------------------------
# Primitive: Padme, HKDF-SHA-512
# --------------------------------------------------------------------------------------
def padme(length: int) -> int:
    """Padme (PURBs, Nikitin et al. 2019): arrotonda ``length`` perdendo al piu' ~12% (3% per lunghezze grandi)."""
    if length < 0:
        raise ValueError("lunghezza negativa")
    if length < 2:
        return length
    e = length.bit_length() - 1  # floor(log2 L)
    s = e.bit_length()  # floor(log2 E) + 1  (E >= 1)
    mask = (1 << (e - s)) - 1
    return (length + mask) & ~mask


def hkdf_sha512(ikm: bytes | bytearray, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA-512 (RFC 5869, extract + expand)."""
    digest = hashlib.sha512
    if not 0 < length <= 255 * digest().digest_size:
        raise ValueError("lunghezza HKDF non valida")
    prk = hmac.new(salt if salt else bytes(digest().digest_size), ikm, digest).digest()
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), digest).digest()
        okm += block
        counter += 1
    return okm[:length]


def _check_chunk_size(chunk_size: int) -> None:
    if not CHUNK_MIN <= chunk_size <= CHUNK_MAX or chunk_size & (chunk_size - 1):
        raise ValueError(f"chunk_size deve essere una potenza di 2 tra {CHUNK_MIN} e {CHUNK_MAX}")


def _check_min_pad(min_pad: int) -> None:
    if min_pad < MIN_PAD_FLOOR or min_pad & (min_pad - 1):
        raise ValueError(f"min_pad deve essere una potenza di 2 >= {MIN_PAD_FLOOR}")


# --------------------------------------------------------------------------------------
# Risultati e intestazione
# --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class V4Result:
    """Esito della decifratura KRG4 in streaming."""

    meta: dict[str, Any] = field(repr=False)  # ``name`` e ``orig`` sono chiaro (AUD2-10)
    signed: bool = False
    signer_pk: bytes | None = None
    fido2_cred_id: bytes | None = None
    signature_strength: pq.SignatureStrength = pq.SignatureStrength.NONE
    opened_with: str | None = None  # "passphrase", "fido2", "identity" o "pass-slot" (solo informativo)
    identity_index: int | None = None  # indice in ``identities`` dell'identita' che ha aperto la busta
    recipient_slot: int | None = None  # indice dello slot RECIPIENTS aperto
    legacy_passphrase: bool = False  # True = aperta solo con la passphrase non normalizzata (KI-26)


@dataclass(frozen=True)
class _RecipientSlot:
    ct: bytes
    wrap_nonce: bytes
    wrapped_dek: bytes


@dataclass(frozen=True)
class _PassSlot:
    wrap_nonce: bytes
    wrapped_dek: bytes


@dataclass(frozen=True)
class V4Info:
    """Contenuto verificato (struttura, senza crittografia) dell'intestazione KRG4."""

    flags: int
    params: KDFParams
    salt: bytes
    chunk_size: int
    ext_len: int
    header: bytes  # 58 byte
    ext: bytes
    slots: tuple[_Slot, ...] = ()
    signer_pk: bytes | None = None
    kdf_id: int = KDF_ID_ARGON2ID
    recipients: tuple[_RecipientSlot, ...] = ()
    pass_slot: _PassSlot | None = None
    key_commit: bytes | None = None  # None: busta di un'anteprima precedente (AUD-10), rifiutata in decifratura

    @property
    def signed(self) -> bool:
        return bool(self.flags & FLAG_SIGNED)

    @property
    def fido2(self) -> bool:
        return bool(self.flags & FLAG_FIDO2)

    @property
    def recipients_count(self) -> int:
        """Numero di destinatari a chiave pubblica (0 se manca il flag RECIPIENTS)."""
        return len(self.recipients)

    @property
    def has_pass_slot(self) -> bool:
        """True se la busta ha uno slot PASS_SLOT (la passphrase da sola apre la DEK)."""
        return self.pass_slot is not None

    @property
    def psk(self) -> bool:
        """True se la chiave dei destinatari e' legata alla passphrase (flag PSK: identita' **e** passphrase)."""
        return bool(self.flags & FLAG_PSK)

    @property
    def prefix0_len(self) -> int:
        return FIXED_HEADER_LEN + self.ext_len

    @property
    def prefix_len(self) -> int:
        return self.prefix0_len + SS_HEADER_LEN

    @property
    def tail_len(self) -> int:
        return SIGNATURE_LEN if self.signed else 0


def _parse_fixed_header(buf: bytes) -> tuple[int, KDFParams, bytes, int, int]:
    """Controlla i 58 byte fissi. Restituisce ``(flags, params, salt, chunk_size, ext_len)``."""
    if len(buf) < FIXED_HEADER_LEN:
        raise EnvelopeError("Busta KRG4 troppo corta")
    magic, version, flags, suite, kdf_id, par, m_cost, t_cost, salt, chunk_size, ext_len = _HEADER_STRUCT.unpack_from(
        buf
    )
    if magic != MAGIC_KRG4 or version != KRG4_VERSION:
        raise EnvelopeError("Magic o versione KRG4 non validi")
    if flags & ~_KNOWN_FLAGS:
        raise EnvelopeError("Flag riservati impostati: busta rifiutata")
    if suite != SUITE_KRG4_1:
        raise EnvelopeError(f"Suite KRG4 non supportata: 0x{suite:04x}")
    params = KDFParams(m_cost, t_cost, par)
    if flags & FLAG_PSK and not flags & FLAG_RECIPIENTS:
        raise EnvelopeError("Flag PSK senza destinatari (RECIPIENTS): busta rifiutata")
    if kdf_id == KDF_ID_NONE:  # nessuna KDF: solo destinatari a chiave pubblica, senza segreti di alcun tipo
        if m_cost or t_cost or par:
            raise EnvelopeError("kdf_id 0 richiede m, t e p uguali a 0")
        if not flags & FLAG_RECIPIENTS:
            raise EnvelopeError("kdf_id 0 e' ammesso solo con destinatari a chiave pubblica")
        if flags & (FLAG_FIDO2 | FLAG_PSK):
            raise EnvelopeError("kdf_id 0 non e' ammesso con FIDO2 o PSK (servono la passphrase e la KDF)")
    elif kdf_id == KDF_ID_ARGON2ID:
        validate_kdf_params(params)
    else:
        raise EnvelopeError("kdf_id non supportato")
    if not CHUNK_MIN <= chunk_size <= CHUNK_MAX or chunk_size & (chunk_size - 1):
        raise EnvelopeError("chunk_size non valido (potenza di 2 tra 4096 e 16777216)")
    if ext_len > EXT_MAX:
        raise EnvelopeError("Blocco estensioni troppo grande")
    return flags, params, bytes(salt), chunk_size, ext_len


def _parse_recipients(value: bytes) -> tuple[_RecipientSlot, ...]:
    """TLV RECIPIENTS: ``u8 n (1..16)`` e n voci ``kem_suite || ct (1665) || wrap_nonce (24) || wrapped_dek (48)``."""
    if not value:
        raise EnvelopeError("TLV RECIPIENTS vuoto")
    n = value[0]
    if not 1 <= n <= RECIPIENTS_MAX:
        raise EnvelopeError(f"Numero di destinatari non valido ({n}: ammessi da 1 a {RECIPIENTS_MAX})")
    if len(value) != 1 + n * RECIPIENT_ENTRY_LEN:
        raise EnvelopeError("TLV RECIPIENTS di lunghezza errata (troncato o con byte in eccesso)")
    out: list[_RecipientSlot] = []
    for i in range(n):
        entry = value[1 + i * RECIPIENT_ENTRY_LEN : 1 + (i + 1) * RECIPIENT_ENTRY_LEN]
        if entry[0] != kem.KEM_SUITE_MLKEM1024_P384:
            raise EnvelopeError(f"kem_suite sconosciuta nel destinatario {i + 1}: 0x{entry[0]:02x}")
        ct = bytes(entry[1 : 1 + kem.CT_LEN])
        try:
            kem.validate_ciphertext(ct)  # punto P-384 sulla curva (Python puro, nessun backend)
        except kem.KemError as exc:
            raise EnvelopeError(f"Destinatario {i + 1} non valido: {exc}") from exc
        nonce_end = 1 + kem.CT_LEN + WRAP_NONCE_LEN
        out.append(_RecipientSlot(ct, bytes(entry[1 + kem.CT_LEN : nonce_end]), bytes(entry[nonce_end:])))
    return tuple(out)


def _parse_tlvs(
    ext: bytes, flags: int, kdf_id: int = KDF_ID_ARGON2ID
) -> tuple[tuple[_Slot, ...], bytes | None, tuple[_RecipientSlot, ...], _PassSlot | None, bytes | None]:
    """TLV rigorosi: max 16, ordine crescente, unici, tipi noti, coerenti con i flag. Nessuna crittografia."""
    entries: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(ext):  # prima passata: solo struttura e conteggio
        if len(entries) >= TLV_MAX_COUNT:
            raise EnvelopeError("Troppe estensioni TLV (massimo 16)")
        if pos + 6 > len(ext):
            raise EnvelopeError("TLV troncato")
        tlv_type, tlv_len = struct.unpack_from(">HI", ext, pos)
        pos += 6
        if pos + tlv_len > len(ext):
            raise EnvelopeError("TLV fuori dal blocco estensioni")
        entries.append((tlv_type, ext[pos : pos + tlv_len]))
        pos += tlv_len
    slots_value: bytes | None = None
    signer_value: bytes | None = None
    recipients_value: bytes | None = None
    pass_value: bytes | None = None
    commit_value: bytes | None = None
    last_type = -1
    for tlv_type, value in entries:  # seconda passata: ordine, unicita', tipi
        if tlv_type == last_type:
            raise EnvelopeError("TLV duplicato")
        if tlv_type < last_type:
            raise EnvelopeError("TLV non in ordine crescente di tipo")
        last_type = tlv_type
        if tlv_type == TLV_FIDO2_SLOTS:
            slots_value = value
        elif tlv_type == TLV_SIGNER:
            signer_value = value
        elif tlv_type == TLV_RECIPIENTS:
            recipients_value = value
        elif tlv_type == TLV_PASS_SLOT:
            pass_value = value
        elif tlv_type == TLV_KEY_COMMIT:
            commit_value = value
        else:
            raise EnvelopeError(f"Estensione sconosciuta 0x{tlv_type:04x}: busta rifiutata")
    if bool(flags & FLAG_FIDO2) != (slots_value is not None):
        raise EnvelopeError("Flag FIDO2 e TLV FIDO2_SLOTS incoerenti")
    if bool(flags & FLAG_SIGNED) != (signer_value is not None):
        raise EnvelopeError("Flag SIGNED e TLV SIGNER incoerenti")
    if bool(flags & FLAG_RECIPIENTS) != (recipients_value is not None):
        raise EnvelopeError("Flag RECIPIENTS e TLV RECIPIENTS incoerenti")
    if pass_value is not None and not flags & FLAG_RECIPIENTS:
        raise EnvelopeError("TLV PASS_SLOT senza destinatari (RECIPIENTS)")
    if pass_value is not None and kdf_id == KDF_ID_NONE:
        raise EnvelopeError("TLV PASS_SLOT con kdf_id 0: nessuna KDF per la passphrase")
    slots: tuple[_Slot, ...] = ()
    if slots_value is not None:
        slots, end = _parse_fido2_slots(slots_value, 0, len(slots_value))
        if end != len(slots_value):
            raise EnvelopeError("Blocco slot FIDO2 con byte in eccesso")
    if signer_value is not None:
        if len(signer_value) != SIGNER_PK_LEN:
            raise EnvelopeError("Chiave del firmatario di lunghezza errata")
        try:
            pq.CompositePublicKey.from_bytes(signer_value)
        except pq.PQFormatError as exc:
            raise EnvelopeError(f"Chiave del firmatario non valida: {exc}") from exc
    recipients: tuple[_RecipientSlot, ...] = ()
    if recipients_value is not None:
        recipients = _parse_recipients(recipients_value)
    pass_slot: _PassSlot | None = None
    if pass_value is not None:
        if len(pass_value) != PASS_SLOT_LEN:
            raise EnvelopeError("TLV PASS_SLOT di lunghezza errata")
        pass_slot = _PassSlot(bytes(pass_value[:WRAP_NONCE_LEN]), bytes(pass_value[WRAP_NONCE_LEN:]))
    if commit_value is not None and len(commit_value) != KEY_COMMIT_LEN:
        raise EnvelopeError("TLV KEY_COMMIT di lunghezza errata")
    return slots, signer_value, recipients, pass_slot, commit_value


def inspect_header(head: bytes) -> V4Info:
    """Analizza intestazione e TLV da un buffer che inizia all'offset 0 (nessuna KDF, nessuna crittografia).

    ``head`` deve contenere almeno ``58 + ext_len`` byte, altrimenti ``EnvelopeError``. Una busta senza ``KEY_COMMIT``
    qui non e' un errore (``key_commit`` e' ``None``: serve a ``scan`` e agli ispettori); la rifiuta chi la apre.
    """
    flags, params, salt, chunk_size, ext_len = _parse_fixed_header(head)
    if len(head) < FIXED_HEADER_LEN + ext_len:
        raise EnvelopeError("Estensioni KRG4 troncate")
    ext = bytes(head[FIXED_HEADER_LEN : FIXED_HEADER_LEN + ext_len])
    kdf_id = head[8]
    slots, signer, recipients, pass_slot, key_commit = _parse_tlvs(ext, flags, kdf_id)
    return V4Info(flags, params, salt, chunk_size, ext_len, bytes(head[:FIXED_HEADER_LEN]), ext, slots, signer,
                  kdf_id, recipients, pass_slot, key_commit)


@dataclass(frozen=True)
class _Layout:
    cipher_len: int
    n_chunks: int
    plain_len: int  # P: lunghezza del flusso in chiaro


def stream_layout(info: V4Info, file_size: int) -> _Layout:
    """Verifica che la dimensione del file sia coerente con ``chunk_size`` (tutti i blocchi pieni tranne l'ultimo)."""
    cipher_len = file_size - info.prefix_len - info.tail_len
    full = info.chunk_size + SS_ABYTES
    if cipher_len < SS_ABYTES + 1:
        raise EnvelopeError("Busta KRG4 troncata")
    n_chunks = -(-cipher_len // full)
    last = cipher_len - (n_chunks - 1) * full
    if last < SS_ABYTES + 1:
        raise EnvelopeError("Busta KRG4 troncata o alterata: ultimo blocco troppo corto")
    return _Layout(cipher_len, n_chunks, cipher_len - SS_ABYTES * n_chunks)


# --------------------------------------------------------------------------------------
# Metadati
# --------------------------------------------------------------------------------------
class _Pairs(list[tuple[str, Any]]):
    """Marca gli oggetti JSON letti come liste di coppie (per rilevare duplicati e ordine)."""


def _check_text(value: Any, what: str) -> None:
    if not isinstance(value, str):
        raise EnvelopeError(f"Metadata non validi: {what}")
    try:
        value.encode("utf-8")
        return
    except UnicodeEncodeError:
        pass
    raise EnvelopeError(f"Metadata non validi: {what}")  # fuori dall'except: ``.object`` contiene il chiaro (AUD2-10)


def _reject_constant(_: str) -> Any:
    raise ValueError("costante JSON non ammessa")


def _parse_meta(raw: bytes | bytearray) -> dict[str, Any]:
    parsed = load_json_metadata(raw, "Metadata non validi", object_pairs_hook=_Pairs, parse_constant=_reject_constant)
    if not isinstance(parsed, _Pairs):
        raise EnvelopeError("Metadata non validi")
    keys = [k for k, _ in parsed]
    if len(set(keys)) != len(keys):
        raise EnvelopeError("Metadata non validi: chiave duplicata")
    if not set(keys) <= set(_META_ORDER):
        raise EnvelopeError("Metadata non validi: chiave sconosciuta")
    order = [_META_ORDER.index(k) for k in keys]
    if order != sorted(order):
        raise EnvelopeError("Metadata non validi: chiavi fuori ordine")
    meta: dict[str, Any] = dict(parsed)
    v = meta.get("v")
    if isinstance(v, bool) or not isinstance(v, int) or v != KRG4_VERSION:
        raise EnvelopeError("Metadata non validi: versione")
    size = meta.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise EnvelopeError("Metadata non validi: size")
    if "name" in meta:
        _check_text(meta["name"], "name")
    ts = meta.get("ts")
    if "ts" in meta and (isinstance(ts, bool) or not isinstance(ts, int) or abs(ts) > META_TS_MAX):
        raise EnvelopeError("Metadata non validi: ts")
    if "p" in meta and (not isinstance(meta["p"], str) or meta["p"] not in _ALLOWED_PROFILES):
        raise EnvelopeError("Metadata non validi: p")
    if "orig" in meta:
        _check_text(meta["orig"], "orig")
    return meta


def _build_meta(
    size: int, name: str | None, timestamp: int | None | Literal["now"], profile_tag: str, orig: str | None
) -> bytes:
    meta: dict[str, Any] = {"v": KRG4_VERSION, "size": size}
    if name is not None:
        if not isinstance(name, str) or not name:
            raise ValueError("name deve essere una stringa non vuota")
        meta["name"] = name
    if timestamp == "now":
        meta["ts"] = int(time.time())
    elif timestamp is not None:
        meta["ts"] = int(timestamp)
    if "ts" in meta and abs(meta["ts"]) > META_TS_MAX:
        raise ValueError(f"timestamp fuori intervallo (|ts| <= {META_TS_MAX}, 2^53-1)")
    meta["p"] = profile_tag
    if orig is not None:
        meta["orig"] = orig
    raw = json.dumps(meta, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > META_MAX:
        raise ValueError(f"metadati troppo grandi (massimo {META_MAX} byte)")
    return raw


# --------------------------------------------------------------------------------------
# Nome del file originale
# --------------------------------------------------------------------------------------
_WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
)
_WINDOWS_BAD_CHARS = frozenset('<>:"|?*')


def sanitize_restored_name(name: str) -> str:
    """Nome sicuro per ripristinare il file originale da ``meta.name``.

    Si tiene solo l'ultimo componente (``/`` e ``\\`` sono separatori); si rifiutano (``ValueError``): nome vuoto, ``.``
    o ``..``, caratteri di controllo/formato (inclusi NUL e override bidi), caratteri riservati di Windows,
    nomi di dispositivo Windows, punto o spazio finale, piu' di 255 byte UTF-8.
    """
    if not isinstance(name, str):
        raise ValueError("nome file non valido")
    parts = [p for p in name.replace("\\", "/").split("/") if p]
    base = parts[-1] if parts else ""
    if base in ("", ".", ".."):
        raise ValueError("nome file originale non utilizzabile")
    if any(unicodedata.category(ch).startswith("C") for ch in base):
        raise ValueError("il nome file originale contiene caratteri di controllo")
    if any(ch in _WINDOWS_BAD_CHARS for ch in base) or base.endswith((".", " ")):
        raise ValueError("il nome file originale contiene caratteri non ammessi")
    if base.split(".")[0].strip().lower() in _WINDOWS_RESERVED:
        raise ValueError("il nome file originale e' un nome riservato")
    if len(base.encode("utf-8")) > 255:
        raise ValueError("il nome file originale e' troppo lungo")
    return base


# --------------------------------------------------------------------------------------
# Derivazioni
# --------------------------------------------------------------------------------------
def _slot_key(pw_key: bytes, prf_out: bytes, salt: bytes, rp_id: bytes, cred_id: bytes) -> bytes:
    ikm = join_secret(pw_key, prf_out)
    try:
        return hkdf_sha512(ikm, salt, KEY_INFO_SLOT + rp_id + cred_id, KEY_LEN)
    finally:
        wipe(ikm)


def _content_key(ikm: bytes, salt: bytes, prefix0: bytes) -> bytes:
    return hkdf_sha512(ikm, salt, KEY_INFO_CONTENT + hashlib.sha512(prefix0).digest(), KEY_LEN)


def _key_commitment(ikm: bytes, salt: bytes, header: bytes) -> bytes:
    """Impegno sulla chiave (AUD-10): ``HKDF-SHA512(ikm, salt, KEY_INFO_COMMIT || header[0:58], 32)``.

    ``ikm`` e' la DEK o, senza slot, ``pw_key``. A differenza del tag Poly1305, trovare due ``ikm`` con lo stesso
    impegno richiede una collisione su 256 bit di uscita di HMAC-SHA-512 (circa 2^128 operazioni).
    """
    return hkdf_sha512(ikm, salt, KEY_INFO_COMMIT + header, KEY_COMMIT_LEN)


def _require_commitment(info: V4Info, allow_uncommitted: bool) -> None:
    """Rifiuta le buste senza ``KEY_COMMIT`` (dato pubblico: prima di firma e KDF), salvo richiesta esplicita."""
    if info.key_commit is None and not allow_uncommitted:
        raise EnvelopeError(UNCOMMITTED_MESSAGE)


def _generic_auth_message(info: V4Info) -> str:
    return _GENERIC_AUTH_RECIPIENTS if info.flags & FLAG_RECIPIENTS else _GENERIC_AUTH


def _check_commitment(info: V4Info, ikm: bytes) -> None:
    """Confronto a tempo costante; stesso errore di uno slot che non si apre o di un blocco alterato."""
    if info.key_commit is None:
        return  # possibile solo con allow_uncommitted: vedi _require_commitment
    if not hmac.compare_digest(_key_commitment(ikm, info.salt, info.header), info.key_commit):
        raise AuthenticationError(_generic_auth_message(info))


def _tlv(tlv_type: int, value: bytes) -> bytes:
    return struct.pack(">HI", tlv_type, len(value)) + value


def _validate_credentials(credentials: list[Credential]) -> None:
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


@dataclass
class _PendingSlot:
    rp_id: bytes
    cred_id: bytes
    prf_input: bytes
    wrap_nonce: bytes
    slot_key: bytes = field(repr=False)

    def block_len(self) -> int:
        return 1 + len(self.rp_id) + 2 + len(self.cred_id) + FIDO2_PRF_INPUT_LEN + FIDO2_WRAP_NONCE_LEN + (
            FIDO2_WRAPPED_DEK_LEN
        )


def _prepare_slots(fido2: Fido2EncryptParams, pw_key: bytes, salt: bytes) -> tuple[bytes, list[_PendingSlot]]:
    """Genera la DEK e valuta il PRF di ogni credenziale (la lunghezza del blocco serve prima dell'header)."""
    dek = os.urandom(KEY_LEN)
    fido2.skipped.clear()
    pending: list[_PendingSlot] = []
    for cred in list(fido2.credentials):
        if fido2.confirm is not None and not fido2.confirm(cred):
            fido2.skipped.append(cred)
            continue
        prf_input = os.urandom(FIDO2_PRF_INPUT_LEN)
        wrap_nonce = os.urandom(FIDO2_WRAP_NONCE_LEN)
        try:
            used, prf_out = fido2.provider.evaluate(cred.rp_id, [cred.cred_id], {cred.cred_id: prf_input})
        except Fido2NoDeviceError:
            fido2.skipped.append(cred)
            continue
        if used != cred.cred_id or len(prf_out) != KEY_LEN:
            raise Fido2Error("la chiavetta ha restituito una credenziale o un output PRF inattesi")
        rp = cred.rp_id.encode("ascii")
        pending.append(_PendingSlot(rp, cred.cred_id, prf_input, wrap_nonce,
                                    _slot_key(pw_key, prf_out, salt, rp, cred.cred_id)))
    if not pending:
        raise Fido2NoDeviceError("nessuna YubiKey disponibile: impossibile creare uno slot FIDO2")
    return dek, pending


def _slots_block(pending: list[_PendingSlot], dek: bytes, header: bytes) -> bytes:
    parts = [bytes([len(pending)])]
    for s in pending:
        wrapped = encrypt_xchacha20(dek, s.slot_key, s.wrap_nonce, aad=header)
        parts.append(bytes([len(s.rp_id)]) + s.rp_id + struct.pack(">H", len(s.cred_id)) + s.cred_id
                     + s.prf_input + s.wrap_nonce + wrapped)
    return b"".join(parts)


# --------------------------------------------------------------------------------------
# Cifratura
# --------------------------------------------------------------------------------------
def _plain_blocks(src: BinaryIO, size: int, head: bytes, total: int, chunk_size: int) -> Iterator[bytes]:
    """Spezza ``u32 meta_len || meta || dati || 0x00...`` in blocchi di ``chunk_size`` leggendo ``src`` a pezzi."""
    buf = bytearray(head)
    left = size
    emitted = 0
    try:
        while emitted < total:
            want = min(chunk_size, total - emitted)
            while len(buf) < want and left > 0:
                piece = src.read(min(want - len(buf), left))
                if not piece:
                    raise ValueError("la sorgente e' piu' corta della dimensione dichiarata")
                buf += piece
                left -= len(piece)
            if len(buf) < want:
                buf += bytes(want - len(buf))
            with memoryview(buf) as view:
                block = bytes(view[:want])  # bytes: lo richiede secretstream_push
                view[:want] = bytes(want)  # il chiaro non resta nel buffer di lavoro
            del buf[:want]
            yield block
            emitted += want
        if src.read(1):
            raise ValueError("la sorgente e' piu' lunga della dimensione dichiarata")
    finally:
        wipe(buf)


def _reject_psk_with_fido2(psk: bool, fido2: Fido2EncryptParams | None) -> None:
    """AUD-4: PSK promette "identita' E passphrase", ma gli slot FIDO2 aprono la DEK con passphrase + YubiKey senza
    identita'. La combinazione e' quindi rifiutata in cifratura (le buste legacy restano leggibili, vedi spec)."""
    if psk and fido2 is not None:
        raise ValueError("PSK non si combina con FIDO2: gli slot YubiKey aprirebbero la busta senza identita' "
                         "(servono identita' E passphrase); usare PSK oppure FIDO2")


def _recipient_key(ss: bytes, psk_key: bytes, salt: bytes, ct: bytes) -> bytes:
    ikm = join_secret(ss, psk_key)
    try:
        return hkdf_sha512(ikm, salt, KEY_INFO_RECIPIENT + ct, KEY_LEN)
    finally:
        wipe(ikm)


def _pass_slot_key(pw_key: bytes, salt: bytes) -> bytes:
    return hkdf_sha512(pw_key, salt, KEY_INFO_PASS_SLOT, KEY_LEN)


def _validate_recipients(recipients: Sequence[kem.RecipientPublicKey]) -> list[kem.RecipientPublicKey]:
    out = list(recipients)
    if len(out) > RECIPIENTS_MAX:
        raise ValueError(f"troppi destinatari (massimo {RECIPIENTS_MAX})")
    if not all(isinstance(r, kem.RecipientPublicKey) for r in out):
        raise TypeError("recipients deve contenere solo RecipientPublicKey")
    if len({r.rid for r in out}) != len(out):
        raise ValueError("destinatario duplicato")
    return out


def encrypt_stream(
    src: BinaryIO,
    size: int,
    dst: BinaryIO,
    passphrase: str | None = None,
    *,
    profile: KDFProfile = KDFProfile.DESKTOP_VAULT,
    kdf_params: KDFParams | None = None,
    chunk_size: int = CHUNK_DEFAULT,
    min_pad: int = 4096,
    name: str | None = None,
    timestamp: int | None | Literal["now"] = "now",
    lossless_orig_text: str | None = None,
    fido2: Fido2EncryptParams | None = None,
    signing_key: pq.CompositeSecretKey | None = None,
    recipients: Sequence[kem.RecipientPublicKey] = (),
    psk: bool = False,
) -> int:
    """Cifra ``size`` byte letti da ``src`` scrivendo una busta KRG4 su ``dst``; restituisce i byte scritti.

    ``size`` e' dichiarata prima (finisce nei metadati e determina il padding Padme): se ``src`` ne fornisce di
    piu' o di meno si solleva ``ValueError`` (``dst`` puo' contenere un parziale: usare :func:`encrypt_file`).
    ``kdf_params`` sostituisce il profilo (meta ``p`` = "custom"). ``fido2``: secondo fattore YubiKey (slot
    LUKS-style); le credenziali senza slot finiscono in ``fido2.skipped``. ``signing_key``: chiave composita
    ML-DSA-87 + ECDSA P-384 (richiede ``cryptography>=48``). La memoria usata e' O(``chunk_size``).

    ``recipients`` (1..16 :class:`~kryptogram.kem.RecipientPublicKey`): la busta usa una DEK casuale avvolta per ogni
    destinatario (KEM ibrido ML-KEM-1024 + P-384). ``passphrase`` diventa facoltativa: senza passphrase, FIDO2 e PSK
    non c'e' alcun segreto (``kdf_id`` 0, modalita' "AI cieca": la busta si apre solo con un'identita' o con il
    recupero). Con ``passphrase`` e senza FIDO2/PSK la passphrase apre la DEK da sola (``PASS_SLOT``). ``psk=True``:
    la chiave di ogni destinatario e' legata alla passphrase (servono identita' **e** passphrase, nessun PASS_SLOT).
    FIDO2 richiede sempre la passphrase. ``psk=True`` insieme a ``fido2`` e' rifiutato (AUD-4): gli slot FIDO2 aprono
    la DEK con passphrase + YubiKey senza identita', quindi la promessa "identita' **e** passphrase" non reggerebbe.
    """
    _require_secretstream()
    recips = _validate_recipients(recipients)
    if passphrase is not None and not passphrase:
        raise ValueError("Passphrase vuota non ammessa")
    if passphrase is None:
        if not recips:
            raise ValueError("Passphrase vuota non ammessa")
        if fido2 is not None:
            raise ValueError("FIDO2 richiede la passphrase")
        if psk:
            raise ValueError("PSK richiede la passphrase")
    if psk and not recips:
        raise ValueError("PSK richiede almeno un destinatario")
    _reject_psk_with_fido2(psk, fido2)
    use_kdf = passphrase is not None
    if use_kdf:
        _require_argon2()
    if size < 0:
        raise ValueError("size negativa")
    _check_chunk_size(chunk_size)
    _check_min_pad(min_pad)
    params = kdf_params if kdf_params is not None else KDF_PARAMS[profile]
    if use_kdf:
        validate_kdf_params(params)
    if fido2 is not None:
        _validate_credentials(list(fido2.credentials))
    signer_pk = signing_key.public_key().to_bytes() if signing_key is not None else None

    meta_raw = _build_meta(size, name, timestamp,
                           "custom" if kdf_params is not None or not use_kdf else profile.value, lossless_orig_text)
    head = struct.pack(">I", len(meta_raw)) + meta_raw
    logical = len(head) + size
    total = max(min_pad, padme(logical))

    salt = os.urandom(SALT_LEN)
    pw_key = _argon2id(passphrase_bytes(passphrase), salt, params) if passphrase is not None else b""
    ikm = pw_key
    pending: list[_PendingSlot] = []
    dek = b""
    if fido2 is not None:
        dek, pending = _prepare_slots(fido2, pw_key, salt)
        ikm = dek
    elif recips:
        dek = os.urandom(KEY_LEN)
        ikm = dek
    encapsulated = [(*kem.encapsulate(r), os.urandom(WRAP_NONCE_LEN)) for r in recips]  # (ss, ct, wrap_nonce)
    with_pass_slot = bool(recips) and use_kdf and fido2 is None and not psk
    flags = ((FLAG_SIGNED if signer_pk is not None else 0) | (FLAG_FIDO2 if fido2 is not None else 0)
             | (FLAG_RECIPIENTS if recips else 0) | (FLAG_PSK if psk else 0))
    slots_len = (1 + sum(s.block_len() for s in pending)) if pending else 0
    ext_len = ((6 + slots_len if pending else 0) + (6 + SIGNER_PK_LEN if signer_pk is not None else 0)
               + (6 + 1 + len(recips) * RECIPIENT_ENTRY_LEN if recips else 0)
               + (6 + PASS_SLOT_LEN if with_pass_slot else 0) + 6 + KEY_COMMIT_LEN)
    p_hdr = params if use_kdf else KDFParams(0, 0, 0)
    header = _HEADER_STRUCT.pack(MAGIC_KRG4, KRG4_VERSION, flags, SUITE_KRG4_1,
                                 KDF_ID_ARGON2ID if use_kdf else KDF_ID_NONE, p_hdr.parallelism,
                                 p_hdr.m_cost_kib, p_hdr.t_cost, salt, chunk_size, ext_len)
    ext = b""
    if pending:
        ext += _tlv(TLV_FIDO2_SLOTS, _slots_block(pending, dek, header))
    if signer_pk is not None:
        ext += _tlv(TLV_SIGNER, signer_pk)
    if recips:
        entries = [bytes([len(recips)])]
        psk_key = pw_key if psk else b""
        for ss, ct, wrap_nonce in encapsulated:
            wrapped = encrypt_xchacha20(dek, _recipient_key(ss, psk_key, salt, ct), wrap_nonce, aad=header)
            entries.append(bytes([kem.KEM_SUITE_MLKEM1024_P384]) + ct + wrap_nonce + wrapped)
        ext += _tlv(TLV_RECIPIENTS, b"".join(entries))
    if with_pass_slot:
        pass_nonce = os.urandom(WRAP_NONCE_LEN)
        ext += _tlv(TLV_PASS_SLOT, pass_nonce + encrypt_xchacha20(dek, _pass_slot_key(pw_key, salt), pass_nonce,
                                                                  aad=header))
    ext += _tlv(TLV_KEY_COMMIT, _key_commitment(ikm, salt, header))
    if len(ext) != ext_len:  # pragma: no cover - difesa in profondita'
        raise RuntimeError("lunghezza estensioni incoerente")
    prefix0 = header + ext

    state = _nb.crypto_secretstream_xchacha20poly1305_state()
    ss_header = bytes(_nb.crypto_secretstream_xchacha20poly1305_init_push(state, _content_key(ikm, salt, prefix0)))
    # Chiavi ``bytes`` (richieste da PyNaCl/argon2-cffi): non azzerabili, ma non servono piu' durante lo streaming.
    pw_key = ikm = dek = psk_key = ss = b""
    pending.clear()
    encapsulated.clear()
    prefix = prefix0 + ss_header
    chunk_ad = hashlib.sha512(prefix).digest()

    written = dst.write(prefix) or len(prefix)
    stream_hash = hashlib.sha512()
    n_blocks = -(-total // chunk_size)
    for index, block in enumerate(_plain_blocks(src, size, head, total, chunk_size)):
        tag = _nb.crypto_secretstream_xchacha20poly1305_TAG_FINAL if index == n_blocks - 1 else (
            _nb.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE)
        ct = bytes(_nb.crypto_secretstream_xchacha20poly1305_push(state, block, chunk_ad, tag))
        stream_hash.update(ct)
        written += dst.write(ct) or len(ct)
    if signing_key is not None:
        sig = pq.sign(signing_key, prefix, stream_hash.digest())
        written += dst.write(sig) or len(sig)
    return written


# --------------------------------------------------------------------------------------
# Decifratura
# --------------------------------------------------------------------------------------
def _read_exact(src: BinaryIO, n: int, what: str = "busta") -> bytes:
    data = src.read(n) if n else b""
    if len(data) != n:
        # read() puo' restituire meno byte anche se non e' EOF su alcuni file object: completa
        parts = [data]
        got = len(data)
        while got < n:
            more = src.read(n - got)
            if not more:
                raise EnvelopeError(f"Busta KRG4 troncata ({what})")
            parts.append(more)
            got += len(more)
        data = b"".join(parts)
    return data


def _file_size(src: BinaryIO) -> int:
    try:
        src.seek(0, os.SEEK_END)
        size = src.tell()
        src.seek(0)
    except (OSError, ValueError, AttributeError) as exc:
        raise ValueError("la sorgente della decifratura KRG4 deve essere un file ricercabile (seekable)") from exc
    return int(size)


def _unwrap_dek(
    info: V4Info, pw_key: bytes, provider: PrfProvider
) -> tuple[bytes, bytes]:
    """Apre uno slot con la chiavetta: ``(dek, cred_id_usata)``. Ogni errore di unwrap e' un errore generico."""
    by_rp: dict[bytes, list[_Slot]] = {}
    for slot in info.slots:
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
            raise AuthenticationError(_GENERIC_AUTH)
        slot_key = _slot_key(pw_key, prf_out, info.salt, match.rp_id, match.cred_id)
        try:
            dek = decrypt_xchacha20(match.wrapped_dek, slot_key, match.wrap_nonce, aad=info.header)
        except AuthenticationError:
            raise AuthenticationError(_GENERIC_AUTH) from None
        return dek, match.cred_id
    raise no_device or Fido2NoDeviceError("nessuna chiavetta collegata contiene una credenziale di questa busta")


@dataclass(frozen=True)
class _Opened:
    ikm: bytes = field(repr=False)
    how: str  # "passphrase", "fido2", "identity", "pass-slot"
    cred_id: bytes | None = None
    identity_index: int | None = None
    recipient_slot: int | None = None
    legacy_passphrase: bool = False


def _try_identities(
    info: V4Info, identities: Sequence[kem.RecipientSecretKey], psk_key: bytes
) -> tuple[bytes, int, int] | None:
    """Prova ogni slot con ogni identita' (numero di tentativi costante: nessuna uscita anticipata dopo un successo).

    La decapsulation ML-KEM usa il rifiuto implicito: con l'identita' sbagliata ``ss`` e' un valore diverso e l'unwrap
    fallisce, senza alcuna eccezione che distingua i casi. Restituisce ``(dek, indice_identita, indice_slot)``.
    """
    found: tuple[bytes, int, int] | None = None
    for id_index, sk in enumerate(identities):
        for slot_index, slot in enumerate(info.recipients):
            try:
                ss = kem.decapsulate(sk, slot.ct)
            except kem.KemError:  # ct gia' validato in fase strutturale: difesa in profondita', stesso lavoro
                ss = bytes(kem.SS_LEN)
            key = _recipient_key(ss, psk_key, info.salt, slot.ct)
            try:
                dek = decrypt_xchacha20(slot.wrapped_dek, key, slot.wrap_nonce, aad=info.header)
            except AuthenticationError:
                continue
            if found is None:
                found = (dek, id_index, slot_index)
    return found


def _open_recipients_envelope(
    info: V4Info,
    passphrase: str | None,
    identities: Sequence[kem.RecipientSecretKey],
    provider: PrfProvider | None,
) -> _Opened:
    """Apre una busta con RECIPIENTS: identita' (o recupero), poi PASS_SLOT, poi FIDO2. Errore generico se nessuna."""
    if info.psk and passphrase is None:
        raise EnvelopeError("Questa busta richiede identità e passphrase (PSK)")
    if info.psk and not identities:
        raise EnvelopeError("Questa busta (PSK) richiede un'identità oltre alla passphrase")
    if not identities and passphrase is None:
        raise EnvelopeError("Questa busta si apre solo con un'identità o con il recupero (nessun segreto fornito)")
    if not identities and info.pass_slot is None and not info.slots:
        raise EnvelopeError("Questa busta si apre solo con un'identità o con il recupero (nessuno slot passphrase)")
    if identities and not info.psk:  # non dipendono dalla passphrase: prima della KDF e una volta sola
        found = _try_identities(info, identities, b"")
        if found is not None:
            return _Opened(found[0], "identity", None, found[1], found[2])
    if passphrase is None or info.kdf_id != KDF_ID_ARGON2ID:
        raise AuthenticationError(_GENERIC_AUTH_RECIPIENTS)
    once = OncePrfProvider(provider) if provider is not None else None

    def attempt(secret: bytes) -> _Opened:
        pw_key = _argon2id(secret, info.salt, info.params)
        if info.psk:
            found = _try_identities(info, identities, pw_key)
            if found is not None:
                return _Opened(found[0], "identity", None, found[1], found[2])
        if info.pass_slot is not None:
            try:
                dek = decrypt_xchacha20(info.pass_slot.wrapped_dek, _pass_slot_key(pw_key, info.salt),
                                        info.pass_slot.wrap_nonce, aad=info.header)
                return _Opened(dek, "pass-slot")
            except AuthenticationError:
                pass
        # AUD-4: una busta PSK si apre solo dagli slot dei destinatari (identita' E passphrase). Le buste legacy
        # PSK+FIDO2 (oggi rifiutate in cifratura) restano leggibili con l'identita', ma qui gli slot FIDO2 non sono
        # mai provati: altrimenti passphrase + YubiKey + un'identita' qualsiasi (sbagliata) aprirebbero la busta.
        if info.slots and once is not None and not info.psk:
            try:
                dek, cred = _unwrap_dek(info, pw_key, once)
            except AuthenticationError:
                raise AuthenticationError(_GENERIC_AUTH_RECIPIENTS) from None  # stesso messaggio di ogni altro modo
            return _Opened(dek, "fido2", cred)
        raise AuthenticationError(_GENERIC_AUTH_RECIPIENTS)

    opened, legacy = open_with_passphrase(passphrase, attempt, AuthenticationError)
    return replace(opened, legacy_passphrase=legacy)


def _open_passphrase_envelope(
    src: BinaryIO, info: V4Info, passphrase: str, provider: PrfProvider | None, prefix: bytes, layout: _Layout
) -> _Opened:
    """Apre una busta senza destinatari: passphrase, oppure passphrase + YubiKey (slot FIDO2)."""
    once = OncePrfProvider(provider) if info.slots and provider is not None else None
    # Senza slot e' l'impegno (KEY_COMMIT) a dire se la passphrase e' giusta. Le buste senza impegno (allow_uncommitted)
    # non hanno nulla che autentichi la chiave prima del primo blocco: si controlla quello, ma solo se esiste una forma
    # grezza diversa da provare.
    probe = once is None and raw_passphrase_bytes(passphrase) != passphrase_bytes(passphrase)

    def attempt(secret: bytes) -> _Opened:
        pw_key = _argon2id(secret, info.salt, info.params)
        if once is not None:
            dek, cred = _unwrap_dek(info, pw_key, once)
            return _Opened(dek, "fido2", cred)
        _check_commitment(info, pw_key)  # se non torna scatta il tentativo con la forma grezza
        if probe and info.key_commit is None:
            _check_first_block(src, info, pw_key, prefix, layout)
        return _Opened(pw_key, "passphrase")

    opened, legacy = open_with_passphrase(passphrase, attempt, AuthenticationError)
    return replace(opened, legacy_passphrase=legacy)


def _check_first_block(src: BinaryIO, info: V4Info, ikm: bytes, prefix: bytes, layout: _Layout) -> None:
    """``AuthenticationError`` se il primo blocco non si autentica con ``ikm``. Il chiaro e' scartato, mai scritto."""
    state = _nb.crypto_secretstream_xchacha20poly1305_state()
    src.seek(info.prefix_len)
    piece = _read_exact(src, min(info.chunk_size + SS_ABYTES, layout.cipher_len), "blocco")
    try:
        _nb.crypto_secretstream_xchacha20poly1305_init_pull(
            state, prefix[info.prefix0_len :], _content_key(ikm, info.salt, prefix[: info.prefix0_len]))
        _nb.crypto_secretstream_xchacha20poly1305_pull(state, piece, hashlib.sha512(prefix).digest())
    except (_nexc.RuntimeError, _nexc.CryptoError, _nexc.ValueError) as exc:
        raise AuthenticationError(_GENERIC_AUTH) from exc


def _hash_cipher_region(src: BinaryIO, info: V4Info, layout: _Layout) -> bytes:
    src.seek(info.prefix_len)
    h = hashlib.sha512()
    left = layout.cipher_len
    block = min(_READ_BLOCK, info.chunk_size + SS_ABYTES)
    while left:
        piece = src.read(min(block, left))
        if not piece:
            raise EnvelopeError("Busta KRG4 troncata durante la lettura")
        h.update(piece)
        left -= len(piece)
    return h.digest()


@dataclass(frozen=True)
class VerifiedSignature:
    """Esito della verifica anticipata della firma (prima passata sul file, prima di qualsiasi segreto o KDF).

    Fissa cio' che e' stato verificato: la decifratura (seconda passata) deve ritrovare lo stesso file.
    """

    file_size: int
    prefix: bytes
    signature: bytes
    stream_hash: bytes
    signer_pk: bytes


def _verify_signed_envelope(
    src: BinaryIO, info: V4Info, ss_header: bytes, layout: _Layout, file_size: int
) -> VerifiedSignature:
    """Prima passata: legge la firma, calcola SHA-512 della regione cifrata in streaming e verifica la firma ibrida."""
    assert info.signer_pk is not None  # noqa: S101  (chiamata solo per le buste firmate)
    prefix = info.header + info.ext + ss_header
    src.seek(file_size - SIGNATURE_LEN)
    signature = _read_exact(src, SIGNATURE_LEN, "firma")
    stream_hash = _hash_cipher_region(src, info, layout)
    try:
        pq.verify(pq.CompositePublicKey.from_bytes(info.signer_pk), prefix, stream_hash, signature)
    except pq.InvalidHybridSignatureError as exc:
        raise SignatureError("Firma ibrida ML-DSA-87 + ECDSA P-384 non valida") from exc
    return VerifiedSignature(file_size, prefix, signature, stream_hash, info.signer_pk)


def verify_envelope_signature(
    src: BinaryIO,
    *,
    expected_signer: pq.CompositePublicKey | bytes | None = None,
    require_signature: bool = False,
    allow_uncommitted: bool = False,
) -> VerifiedSignature | None:
    """Verifica firma e policy del firmatario di una busta KRG4 **senza alcun segreto** (nessuna KDF).

    Ordine come in :func:`decrypt_stream`: struttura e limiti, firma (hash in streaming dal file ``src``,
    ricercabile), poi policy (``expected_signer``/``require_signature``). Restituisce ``None`` per una busta non firmata
    (che soddisfa la policy) oppure il :class:`VerifiedSignature` da passare a ``decrypt_stream(verified=...)``,
    che salta la prima passata ma ricontrolla file, intestazione e hash durante la decifratura. ``allow_uncommitted``:
    come in :func:`decrypt_stream` (una busta senza impegno sulla chiave e' rifiutata prima di chiedere segreti).
    """
    _require_secretstream()
    file_size = _file_size(src)
    fixed = _read_exact(src, FIXED_HEADER_LEN, "intestazione")
    ext_len = _parse_fixed_header(fixed)[4]
    if FIXED_HEADER_LEN + ext_len + SS_HEADER_LEN > file_size:
        raise EnvelopeError("Busta KRG4 troppo corta")
    info = inspect_header(fixed + _read_exact(src, ext_len, "estensioni"))
    ss_header = _read_exact(src, SS_HEADER_LEN, "header dello stream")
    layout = stream_layout(info, file_size)
    _require_commitment(info, allow_uncommitted)
    verified: VerifiedSignature | None = None
    if info.signed and info.signer_pk is not None:
        verified = _verify_signed_envelope(src, info, ss_header, layout, file_size)
    _enforce_signer_policy(info.signed, info.signer_pk, _expected_pk_bytes(expected_signer), require_signature)
    src.seek(0)
    return verified


class _PlainParser:
    """Interpreta il flusso in chiaro ``u32 meta_len || meta || dati || padding`` blocco per blocco."""

    def __init__(self, total: int, dst: BinaryIO, on_meta: Callable[[dict[str, Any]], None] | None) -> None:
        self._total = total
        self._dst = dst
        self._on_meta = on_meta
        self._stage = 0  # 0 = u32 meta_len, 1 = meta, 2 = dati, 3 = padding
        self._buf = bytearray()
        self._meta_len = 0
        self._data_left = 0
        self.meta: dict[str, Any] | None = None

    def feed(self, block: bytes) -> None:
        pos = 0
        n = len(block)
        while pos < n:
            if self._stage == 0:
                take = min(4 - len(self._buf), n - pos)
                self._buf += block[pos : pos + take]
                pos += take
                if len(self._buf) == 4:
                    (self._meta_len,) = struct.unpack(">I", bytes(self._buf))
                    if self._meta_len > META_MAX or 4 + self._meta_len > self._total:
                        raise EnvelopeError("Plaintext interno corrotto: lunghezza dei metadata")
                    self._buf.clear()
                    self._stage = 1
            elif self._stage == 1:
                take = min(self._meta_len - len(self._buf), n - pos)
                self._buf += memoryview(block)[pos : pos + take]
                pos += take
                if len(self._buf) == self._meta_len:
                    self._finish_meta()
            elif self._stage == 2:
                take = min(self._data_left, n - pos)
                self._dst.write(block[pos : pos + take])
                pos += take
                self._data_left -= take
                if self._data_left == 0:
                    self._stage = 3
            else:
                if block.count(0, pos) != n - pos:
                    raise EnvelopeError("Padding non valido")
                pos = n

    def _finish_meta(self) -> None:
        try:
            meta = _parse_meta(self._buf)
        finally:
            wipe(self._buf)  # nome del file e testo originale (``orig``)
        self._buf.clear()
        if 4 + self._meta_len + meta["size"] > self._total:
            raise EnvelopeError("Plaintext interno corrotto: lunghezze incoerenti")
        self.meta = meta
        self._data_left = meta["size"]
        self._stage = 2 if self._data_left else 3
        if self._on_meta is not None:
            self._on_meta(meta)

    def close(self) -> None:
        """Azzera i metadati parziali se il flusso si interrompe prima della loro fine."""
        wipe(self._buf)

    def finish(self) -> dict[str, Any]:
        if self.meta is None or self._stage != 3:
            raise EnvelopeError("Plaintext interno corrotto: flusso incompleto")
        return self.meta


def _expected_pk_bytes(expected: pq.CompositePublicKey | bytes | None) -> bytes | None:
    if expected is None:
        return None
    return expected.to_bytes() if isinstance(expected, pq.CompositePublicKey) else bytes(expected)


def decrypt_stream(
    src: str | os.PathLike[str] | BinaryIO,
    dst: BinaryIO,
    passphrase: str | None = None,
    *,
    expected_signer: pq.CompositePublicKey | bytes | None = None,
    require_signature: bool = False,
    prf_provider: PrfProvider | None = None,
    on_meta: Callable[[dict[str, Any]], None] | None = None,
    identities: Sequence[kem.RecipientSecretKey] = (),
    verified: VerifiedSignature | None = None,
    allow_uncommitted: bool = False,
) -> V4Result:
    """Decifra una busta KRG4 da ``src`` (percorso o file ricercabile) scrivendo i dati su ``dst``.

    Ordine (spec): struttura e limiti, firma (prima passata sul file) e policy, KDF/PRF/unwrap, blocchi in
    streaming. ``on_meta(meta)`` viene chiamata appena i metadati sono autenticati e validati, prima di scrivere dati.
    I dati sono scritti **prima** di verificare ``FINAL``: usare l'uscita solo se la funzione ritorna.

    Buste con destinatari (RECIPIENTS): ``identities`` (:class:`~kryptogram.kem.RecipientSecretKey`, anche la chiave
    derivata dal segreto di recupero) si provano per prime su tutti gli slot; poi la ``passphrase`` (PASS_SLOT) e la
    YubiKey. Con il flag PSK servono identita' **e** passphrase. Se nessuna apre la busta: errore di autenticazione
    generico (identico per ogni causa).

    Passphrase (KI-26): prima la forma normalizzata NFC; solo se l'autenticazione fallisce e la forma grezza e' diversa
    si prova anche quella, una volta sola e prima di scrivere dati (``legacy_passphrase`` = True nel risultato).

    ``verified``: esito di :func:`verify_envelope_signature` sullo stesso file. La prima passata (hash + firma) non
    si ripete, ma intestazione, dimensione e firma devono coincidere con quelli verificati e l'hash calcolato durante
    la decifratura deve essere identico a quello verificato; altrimenti errore (il file e' cambiato).

    Impegno sulla chiave (AUD-10): la chiave ottenuta, da qualunque slot, deve corrispondere al TLV ``KEY_COMMIT``;
    il controllo precede la decifratura di qualsiasi blocco e fallisce con lo stesso errore generico. Una busta senza
    impegno (anteprima precedente) e' rifiutata con ``EnvelopeError``; ``allow_uncommitted=True`` la apre senza questa
    garanzia, solo per recuperarne il contenuto e ricifrarlo. Un impegno presente e' sempre verificato.
    """
    if isinstance(src, (str, os.PathLike)):
        if verified is not None:
            raise ValueError("verified richiede un file gia' aperto: la verifica anticipata e la decifratura "
                             "devono usare lo stesso descrittore")
        with open(src, "rb") as fh:
            return decrypt_stream(fh, dst, passphrase, expected_signer=expected_signer,
                                  require_signature=require_signature, prf_provider=prf_provider, on_meta=on_meta,
                                  identities=identities, allow_uncommitted=allow_uncommitted)
    _require_secretstream()
    _require_argon2()
    ids = list(identities)
    if not all(isinstance(i, kem.RecipientSecretKey) for i in ids):
        raise TypeError("identities deve contenere solo RecipientSecretKey")
    if passphrase is not None and not passphrase:
        raise ValueError("Passphrase vuota non ammessa")
    if passphrase is None and not ids:
        raise ValueError("Passphrase vuota non ammessa")
    file_size = _file_size(src)
    fixed = _read_exact(src, FIXED_HEADER_LEN, "intestazione")
    ext_len = _parse_fixed_header(fixed)[4]
    if FIXED_HEADER_LEN + ext_len + SS_HEADER_LEN > file_size:
        raise EnvelopeError("Busta KRG4 troppo corta")
    info = inspect_header(fixed + _read_exact(src, ext_len, "estensioni"))
    ss_header = _read_exact(src, SS_HEADER_LEN, "header dello stream")
    layout = stream_layout(info, file_size)
    _require_commitment(info, allow_uncommitted)
    prefix = info.header + info.ext + ss_header

    stream_hash: bytes | None = None
    if verified is not None:  # prima passata gia' fatta: stesso file, stessa intestazione, stessa firma
        if (not info.signed or info.signer_pk != verified.signer_pk or file_size != verified.file_size
                or prefix != verified.prefix):
            raise EnvelopeError("Il file e' cambiato durante la lettura")
        src.seek(file_size - SIGNATURE_LEN)
        if not hmac.compare_digest(_read_exact(src, SIGNATURE_LEN, "firma"), verified.signature):
            raise EnvelopeError("Il file e' cambiato durante la lettura")
        stream_hash = verified.stream_hash
    elif info.signed and info.signer_pk is not None:  # firma PRIMA della KDF (prima passata sul file)
        stream_hash = _verify_signed_envelope(src, info, ss_header, layout, file_size).stream_hash
    _enforce_signer_policy(info.signed, info.signer_pk, _expected_pk_bytes(expected_signer), require_signature)
    opened: _Opened
    if info.flags & FLAG_RECIPIENTS:
        opened = _open_recipients_envelope(info, passphrase, ids, prf_provider)
    else:
        if passphrase is None:
            raise EnvelopeError("Questa busta non ha destinatari: si apre con la passphrase, non con un'identità")
        if info.slots and prf_provider is None:
            raise EnvelopeError("Questa busta richiede la YubiKey (secondo fattore FIDO2)")
        opened = _open_passphrase_envelope(src, info, passphrase, prf_provider, prefix, layout)
    _check_commitment(info, opened.ikm)  # prima di derivare la chiave del contenuto e di toccare qualsiasi blocco
    key = _content_key(opened.ikm, info.salt, prefix[: info.prefix0_len])
    chunk_ad = hashlib.sha512(prefix).digest()

    state = _nb.crypto_secretstream_xchacha20poly1305_state()
    try:
        _nb.crypto_secretstream_xchacha20poly1305_init_pull(state, ss_header, key)
    except Exception as exc:  # noqa: BLE001 - qualunque errore di init e' un errore di autenticazione generico
        raise AuthenticationError(_generic_auth_message(info)) from exc
    # Chiavi ``bytes`` (richieste da PyNaCl): non azzerabili, ma non servono piu' durante lo streaming.
    key = b""
    opened = replace(opened, ikm=b"")

    parser = _PlainParser(layout.plain_len, dst, on_meta)
    check_hash = hashlib.sha512() if stream_hash is not None else None
    src.seek(info.prefix_len)
    full = info.chunk_size + SS_ABYTES
    left = layout.cipher_len
    with contextlib.closing(parser):
        for index in range(layout.n_chunks):
            piece = _read_exact(src, min(full, left), "blocco")
            left -= len(piece)
            if check_hash is not None:
                check_hash.update(piece)
            try:
                block, tag = _nb.crypto_secretstream_xchacha20poly1305_pull(state, piece, chunk_ad)
            except (_nexc.RuntimeError, _nexc.CryptoError, _nexc.ValueError) as exc:
                raise AuthenticationError(_generic_auth_message(info)) from exc
            is_last = index == layout.n_chunks - 1
            if tag == _nb.crypto_secretstream_xchacha20poly1305_TAG_FINAL:
                if not is_last:
                    raise EnvelopeError("Stream KRG4 terminato prima della fine del file (FINAL anticipato)")
            elif tag == _nb.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE:
                if is_last:
                    raise EnvelopeError("Stream KRG4 troncato: manca il blocco FINAL")
            else:
                raise EnvelopeError("Tag di blocco KRG4 non ammesso")
            parser.feed(bytes(block))
    meta = parser.finish()
    if check_hash is not None and not hmac.compare_digest(check_hash.digest(), stream_hash or b""):
        raise EnvelopeError("Il file e' cambiato durante la lettura")
    return V4Result(
        meta=meta,
        signed=info.signed,
        signer_pk=info.signer_pk,
        fido2_cred_id=opened.cred_id,
        signature_strength=pq.classify_signature(info.signed, pq.SUITE_MLDSA87_P384 if info.signed else None),
        opened_with=opened.how,
        identity_index=opened.identity_index,
        recipient_slot=opened.recipient_slot,
        legacy_passphrase=opened.legacy_passphrase,
    )


# --------------------------------------------------------------------------------------
# File: scrittura atomica (.partial)
# --------------------------------------------------------------------------------------
def _open_partial(path: Path) -> tuple[BinaryIO, Path]:
    partial = path.with_name(path.name + ".partial")
    # Un .partial rimasto (anche un symlink messo li' da altri) si elimina: il nuovo file si crea in esclusiva e senza
    # seguire link, cosi' la scrittura non puo' finire su un altro file.
    with contextlib.suppress(FileNotFoundError):
        if os.path.islink(partial) or partial.exists():
            partial.unlink()
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(partial, flags, 0o600)
    with contextlib.suppress(OSError):
        os.chmod(partial, 0o600)
    return os.fdopen(fd, "w+b"), partial


# Parziali con nome casuale (``decrypt_file`` con ``dst`` funzione, cioe' ``--restore-name``): ``.krg4-`` + 16 cifre
# esadecimali minuscole + ``.partial`` (suffisso di _open_partial). Contengono chiaro scritto PRIMA della verifica di
# FINAL: dopo un crash vanno rimossi (AUD-6).
ORPHAN_PARTIAL_PREFIX = ".krg4-"
ORPHAN_PARTIAL_MAX_AGE = 3600  # secondi dall'ultima modifica (una decifratura viva riscrive il file a ogni blocco)
_ORPHAN_HEX = frozenset("0123456789abcdef")
_ORPHAN_SUFFIX = ".partial"
_ORPHAN_NAME_LEN = len(ORPHAN_PARTIAL_PREFIX) + 16 + len(_ORPHAN_SUFFIX)


def _is_orphan_partial_name(name: str) -> bool:
    return (len(name) == _ORPHAN_NAME_LEN and name.startswith(ORPHAN_PARTIAL_PREFIX) and name.endswith(_ORPHAN_SUFFIX)
            and set(name[len(ORPHAN_PARTIAL_PREFIX):-len(_ORPHAN_SUFFIX)]) <= _ORPHAN_HEX)


def cleanup_orphan_partials(directory: str | os.PathLike[str], *, max_age: float = ORPHAN_PARTIAL_MAX_AGE,
                            now: float | None = None) -> int:
    """Rimuove da ``directory`` i parziali ``.krg4-<16 hex>.partial`` lasciati da una decifratura interrotta (AUD-6).

    Solo voci che sembrano create da KryptoGram: nome esatto (prefisso + 16 cifre esadecimali minuscole + suffisso),
    file regolare (``lstat``: un symlink non e' mai seguito ne' toccato), non modificato da almeno ``max_age`` secondi
    e, su POSIX, con proprietario = utente corrente e permessi esattamente 0600. Le sottodirectory non sono visitate.
    Ogni errore e' ignorato (best effort). Restituisce il numero di file rimossi.
    """
    base = Path(directory)
    current = time.time() if now is None else now
    uid = os.getuid() if hasattr(os, "getuid") else None
    removed = 0
    try:
        entries = list(os.scandir(base))
    except OSError:
        return 0
    for entry in entries:
        if not _is_orphan_partial_name(entry.name):
            continue
        try:
            st = os.lstat(entry.path)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or current - st.st_mtime < max_age:
            continue
        if uid is not None and (st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o600):
            continue
        try:
            os.unlink(entry.path)  # unlink non segue i link: al massimo rimuove la voce stessa
        except OSError:
            continue
        removed += 1
    return removed


def _commit(partial: Path, final: Path, overwrite: bool) -> None:
    """Rinomina ``partial`` in ``final``. Senza ``overwrite`` fallisce se ``final`` esiste (``FileExistsError``)."""
    if overwrite:
        os.replace(partial, final)
        return
    try:
        os.link(partial, final)  # atomico e fallisce se esiste
    except FileExistsError:
        raise
    except OSError:  # filesystem senza hard link
        if final.exists():
            raise FileExistsError(str(final)) from None
        os.replace(partial, final)
        return
    os.unlink(partial)


@contextlib.contextmanager
def atomic_write(path: str | os.PathLike[str], *, overwrite: bool = False) -> Iterator[BinaryIO]:
    """Apre ``<path>.partial`` (0600) e lo rinomina in ``path`` solo se il blocco termina senza eccezioni.

    Senza ``overwrite`` solleva ``FileExistsError`` se ``path`` esiste. A ogni errore il parziale e' cancellato.
    """
    final = Path(path)
    if final.exists() and not overwrite:
        raise FileExistsError(str(final))
    out, partial = _open_partial(final)
    try:
        with out:
            yield out
            out.flush()
            with contextlib.suppress(OSError):
                os.fsync(out.fileno())
        _commit(partial, final, overwrite)
    except BaseException:
        with contextlib.suppress(OSError):
            partial.unlink()
        raise


def encrypt_file(
    src_path: str | os.PathLike[str],
    dst_path: str | os.PathLike[str],
    passphrase: str | None = None,
    *,
    overwrite: bool = False,
    **kwargs: Any,
) -> int:
    """Cifra un file in ``dst_path`` passando da ``<dst>.partial`` (0600); a errore il parziale e' cancellato."""
    src_p = Path(src_path)
    size = src_p.stat().st_size
    with atomic_write(dst_path, overwrite=overwrite) as out, open(src_p, "rb") as fin:
        return encrypt_stream(fin, size, out, passphrase, **kwargs)


def decrypt_file(
    src: str | os.PathLike[str] | BinaryIO,
    dst: str | os.PathLike[str] | Callable[[dict[str, Any]], str | os.PathLike[str]],
    passphrase: str | None = None,
    *,
    overwrite: bool = False,
    partial_dir: str | os.PathLike[str] | None = None,
    finalize: Callable[[Path, V4Result], None] | None = None,
    expected_signer: pq.CompositePublicKey | bytes | None = None,
    require_signature: bool = False,
    prf_provider: PrfProvider | None = None,
    identities: Sequence[kem.RecipientSecretKey] = (),
    verified: VerifiedSignature | None = None,
    allow_uncommitted: bool = False,
) -> tuple[V4Result, Path]:
    """Decifra in ``<dst>.partial`` (0600) e rinomina in modo atomico solo dopo ``FINAL`` verificato.

    ``dst`` puo' essere una funzione ``f(meta) -> percorso`` (es. per ripristinare ``meta.name``): in tal caso il
    parziale vive in ``partial_dir`` (obbligatoria) con nome casuale e la funzione e' chiamata dopo l'autenticazione
    dei metadati, prima dei dati (puo' sollevare per rifiutare). ``finalize(partial, result)`` puo' riscrivere il
    parziale prima della rinomina. A ogni errore il parziale e' cancellato. Restituisce ``(risultato, percorso)``.
    Con ``partial_dir``, prima di iniziare rimuove i parziali orfani di decifrature interrotte
    (:func:`cleanup_orphan_partials`).
    """
    chosen: list[Path] = []
    on_meta: Callable[[dict[str, Any]], None] | None = None
    if callable(dst):
        if partial_dir is None:
            raise ValueError("partial_dir e' obbligatoria quando dst e' una funzione")
        cleanup_orphan_partials(partial_dir)  # AUD-6: parziali di decifrature interrotte (crash, kill)
        partial_target = Path(partial_dir) / f"{ORPHAN_PARTIAL_PREFIX}{secrets.token_hex(8)}"
        resolver = dst

        def on_meta(meta: dict[str, Any]) -> None:
            chosen.append(Path(resolver(meta)))
    else:
        partial_target = Path(dst)
        chosen.append(partial_target)
        if partial_target.exists() and not overwrite:
            raise FileExistsError(str(partial_target))
    out, partial = _open_partial(partial_target)
    try:
        with out:
            result = decrypt_stream(src, out, passphrase, expected_signer=expected_signer,
                                    require_signature=require_signature, prf_provider=prf_provider, on_meta=on_meta,
                                    identities=identities, verified=verified, allow_uncommitted=allow_uncommitted)
            out.flush()
            with contextlib.suppress(OSError):
                os.fsync(out.fileno())
        final = chosen[0]
        if finalize is not None:
            finalize(partial, result)
        _commit(partial, final, overwrite)
    except BaseException:
        with contextlib.suppress(OSError):
            partial.unlink()
        raise
    return result, final


# --------------------------------------------------------------------------------------
# Comodita' su bytes
# --------------------------------------------------------------------------------------
def pack_krg4(payload: bytes, passphrase: str | None = None, **kwargs: Any) -> bytes:
    """Busta KRG4 in memoria (stessi parametri di :func:`encrypt_stream`, tranne ``src``/``size``/``dst``)."""
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(payload), len(payload), out, passphrase, **kwargs)
    return out.getvalue()


def unpack_krg4(
    envelope: bytes,
    passphrase: str | None = None,
    *,
    expected_signer: pq.CompositePublicKey | bytes | None = None,
    require_signature: bool = False,
    prf_provider: PrfProvider | None = None,
    identities: Sequence[kem.RecipientSecretKey] = (),
    allow_uncommitted: bool = False,
) -> DecryptResult:
    """Decifra una busta KRG4 in memoria; restituisce un :class:`~kryptogram.crypto.DecryptResult` (format "KRG4")."""
    out = io.BytesIO()
    try:
        res = decrypt_stream(io.BytesIO(envelope), out, passphrase, expected_signer=expected_signer,
                             require_signature=require_signature, prf_provider=prf_provider, identities=identities,
                             allow_uncommitted=allow_uncommitted)
    except BaseException:
        wipe_bytesio(out)  # chiaro parziale, scritto prima della verifica di FINAL
        raise
    return DecryptResult(out.getvalue(), res.meta, "KRG4", res.signed, res.signer_pk, res.fido2_cred_id,
                         res.legacy_passphrase)

