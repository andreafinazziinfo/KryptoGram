#!/usr/bin/env python3
"""KryptoGram - strumenti di supporto alla CLI: scan, migrate, passgen, dice, calibrate.

Logica pura (nessuna lettura di segreti da terminale): la CLI (``kryptogram.cli``) gestisce prompt e file.

- :func:`scan_paths`: classifica i file SENZA passphrase leggendo al massimo 64 KiB per file.
- :func:`migrate_envelope`: decifra una busta legacy, la ricifra in NXS3 e verifica il risultato.
- :func:`generate_words` / :func:`dice_to_index`: passphrase dalla lista fissa ``kryptogram/data/wordlist.txt``
  (8192 parole = 13 bit per parola, generata da ``scripts/make_wordlist.py``).
- :func:`calibrate`: sceglie parametri Argon2id per un tempo-obiettivo e li salva come profilo con nome.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import functools
import hashlib
import importlib.resources
import io
import json
import math
import os
import re
import secrets
import struct
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

from . import alphabet, pq
from . import v4 as kryptogram_v4
from ._memory import MemoryReader as _MemoryReader
from ._memory import wipe as _wipe
from .crypto import (
    FLAG_FIDO2,
    FLAG_SIGNED,
    KDF_ID_ARGON2ID,
    KDF_PARAMS,
    M_COST_MAX,
    M_COST_MIN,
    MAGIC_LEGACY,
    MAGIC_NXS2,
    MAGIC_NXS3,
    P_MAX,
    P_MIN,
    T_COST_MAX,
    T_COST_MIN,
    KDFParams,
    KDFProfile,
    _argon2id,
    ed25519_public_key,
    pack_nxs3_envelope,
    unpack_envelope,
    validate_kdf_params,
)
from .fido2 import Fido2EncryptParams, PrfProvider, config_dir

SCAN_READ_LIMIT = 64 * 1024
RISK_OK, RISK_MIGRATE, RISK_EXPOSED = "ok", "migrare", "esposto"

KIND_KRG4 = "KRG4"
KIND_NXS3 = "NXS3"
KIND_NXS2 = "NXS2"
KIND_NXS2_WEB = "NXS2-WEB"
KIND_NEXA1 = "NEXA1"
KIND_GLYPH = "GLIFI"
KIND_UNKNOWN = "SCONOSCIUTO"
KIND_ERROR = "ILLEGGIBILE"
MIGRATABLE_KINDS = frozenset({KIND_NXS2, KIND_NEXA1})
MIGRATABLE_TO_V4 = MIGRATABLE_KINDS | {KIND_NXS3}  # con --to v4 anche NXS3 si converte in KRG4

WORDLIST_FILENAME = "wordlist.txt"
WORDLIST_SIZE = 8192
BITS_PER_WORD = 13
WORDLIST_SHA256 = "2e1b7295226c56d3f3b48ae933a4c7b8f2e8dd9a372f9b19b0b5569f6c8e5d7e"
DEFAULT_WORDS = 7

DICE_PER_WORD = 6
DICE_SPACE = 6**DICE_PER_WORD  # 46656
DICE_LIMIT = (DICE_SPACE // WORDLIST_SIZE) * WORDLIST_SIZE  # 40960: valori >= limite scartati

PROFILES_FILENAME = "profiles.json"
RESERVED_PROFILES = frozenset({"desktop", "mobile", "custom"})
_PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_NXS2_HEADER_LEN = 46
_NXS3_MIN_LEN = 56 + 16


class ToolError(ValueError):
    """Errore d'uso degli strumenti (messaggio gia' pronto per l'utente)."""


# --------------------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------------------
@dataclass
class ScanEntry:
    """Esito della classificazione di un file."""

    path: str
    size: int
    kind: str
    container: str  # raw | base64 | base64url | testo
    risk: str | None  # ok | migrare | esposto | None (non classificabile)
    note: str = ""
    signed: bool | None = None
    fido2: bool | None = None
    kdf: dict[str, int] | str | None = None  # parametri Argon2id; "none" per KRG4 senza KDF (solo destinatari)
    chunk_size: int | None = None  # solo KRG4
    recipients_count: int | None = None  # solo KRG4, se l'intestazione lo espone (Fase C)
    has_pass_slot: bool | None = None
    psk: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "path": self.path, "size": self.size, "kind": self.kind, "container": self.container,
            "risk": self.risk, "signed": self.signed, "fido2": self.fido2, "kdf": self.kdf, "note": self.note,
        }
        if self.chunk_size is not None:
            out["chunk_size"] = self.chunk_size
        for key in ("recipients_count", "has_pass_slot", "psk"):
            if getattr(self, key) is not None:
                out[key] = getattr(self, key)
        return out


@functools.lru_cache(maxsize=1)
def _glyph_chars() -> frozenset[str]:
    """Caratteri non ASCII usati dalla traslitterazione a glifi di ``kryptogram.alphabet``."""
    chars: set[str] = set("⟪⟫⟦⟧")
    for table in (alphabet.VOWEL_MAP, alphabet.CONSONANT_MAP, alphabet.DIGRAPH_MAP, alphabet.PUNCTUATION_MAP):
        for value in table.values():
            chars.update(value)
    chars.update(alphabet.REVERSE_GLYPH_MAP)
    chars.update("".join(alphabet.DYNAMIC_GLYPH_POOL))
    return frozenset(c for c in chars if ord(c) > 127 and not c.isalpha())


def _classify_binary(data: bytes, container: str, size: int) -> ScanEntry | None:
    """Classifica una busta (gia' decodificata) dai soli primi byte. ``None`` se il magic non e' noto."""
    if data.startswith(kryptogram_v4.MAGIC_KRG4):
        return _classify_krg4(data, container, size)
    if data.startswith(MAGIC_NXS3):
        return _classify_nxs3(data, container, size)
    if data.startswith(MAGIC_NXS2):
        return _classify_nxs2(data, container, size)
    if data.startswith(MAGIC_LEGACY):
        return ScanEntry("", size, KIND_NEXA1, container, RISK_MIGRATE,
                         "formato legacy NEXA1 (CLI 1.0): migrare a NXS3")
    return None


def _classify_nxs3(data: bytes, container: str, size: int) -> ScanEntry:
    if len(data) < 56 or (container == "raw" and size < _NXS3_MIN_LEN):
        return ScanEntry("", size, KIND_NXS3, container, None, "intestazione NXS3 troncata o busta troppo corta")
    _, version, flags, kdf_id, par, m_cost, t_cost = struct.unpack_from(">4sBBBBII", data)
    if version != 3 or flags & ~(FLAG_SIGNED | FLAG_FIDO2) or kdf_id != KDF_ID_ARGON2ID:
        return ScanEntry("", size, KIND_NXS3, container, None, "intestazione NXS3 non valida (versione/flag/kdf_id)")
    params = KDFParams(m_cost, t_cost, par)
    try:
        validate_kdf_params(params)
    except ValueError as exc:
        return ScanEntry("", size, KIND_NXS3, container, None, f"intestazione NXS3 non valida: {exc}")
    signed, fido2 = bool(flags & FLAG_SIGNED), bool(flags & FLAG_FIDO2)
    notes = [f"Argon2id m={m_cost // 1024} MiB t={t_cost} p={par}"]
    if signed:
        notes.append(f"firmata Ed25519 ({pq.SignatureStrength.LEGACY_ED25519.message})")
    if fido2:
        slot_off = 56 + (32 if signed else 0)
        notes.append(f"FIDO2 ({data[slot_off]} slot)" if len(data) > slot_off else "FIDO2")
    if m_cost < KDF_PARAMS[KDFProfile.MOBILE_TERMINAL].m_cost_kib:
        notes.append("ATTENZIONE: KDF sotto il profilo mobile (64 MiB)")
    return ScanEntry("", size, KIND_NXS3, container, RISK_OK, "; ".join(notes), signed, fido2,
                     {"m_cost_kib": m_cost, "t_cost": t_cost, "parallelism": par})


_NOTE_UNCOMMITTED = "senza impegno sulla chiave: ricifra (decrypt --allow-uncommitted, poi encrypt --v4)"
_KRGID_NAME_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]{0,63}?)\.krgid(?![A-Za-z0-9])", re.IGNORECASE)


def is_identity_file_name(name: str) -> bool:
    """True per ``NOME.krgid`` e le sue copie (``NOME.krgid.bak``): ``decrypt`` ne scriverebbe la chiave in chiaro."""
    return _KRGID_NAME_RE.search(name) is not None


def _identity_note(name: str) -> str:
    """Nota di ``scan`` per un ``.krgid`` senza impegno (AUD2-2): mai ``decrypt``, che scrive su disco la chiave."""
    match = _KRGID_NAME_RE.match(name)
    who = match.group(1) if match else "NOME"
    return (f"identita' senza impegno sulla chiave: 'kryptogram identity rewrap --name {who}' (NON usare 'decrypt': "
            "scriverebbe la chiave segreta in chiaro)")


def _classify_krg4(data: bytes, container: str, size: int) -> ScanEntry:
    """KRG4: valida intestazione, TLV e (per il binario) la coerenza della dimensione. Nessuna crittografia."""

    def bad(why: str) -> ScanEntry:
        return ScanEntry("", size, KIND_KRG4, container, None, f"intestazione KRG4 non valida: {why}")

    try:
        flags, params, _salt, chunk_size, ext_len = kryptogram_v4._parse_fixed_header(data)
    except ValueError as exc:
        return bad(str(exc))
    if container == "raw" and size < kryptogram_v4.FIXED_HEADER_LEN + ext_len + kryptogram_v4.SS_HEADER_LEN:
        # troncata dentro le estensioni: piu' sotto sarebbe scambiata per il limite di lettura di scan
        return bad("Busta KRG4 troncata")
    signed, fido2 = bool(flags & kryptogram_v4.FLAG_SIGNED), bool(flags & kryptogram_v4.FLAG_FIDO2)
    no_kdf = data[8] == kryptogram_v4.KDF_ID_NONE  # kdf_id 0: solo destinatari, nessuna passphrase (AI cieca)
    notes = ["nessuna KDF (solo destinatari)" if no_kdf else
             f"Argon2id m={params.m_cost_kib // 1024} MiB t={params.t_cost} p={params.parallelism}",
             f"blocchi da {chunk_size // 1024} KiB"]
    n_slots: int | None = None
    phase_c: dict[str, Any] = {}
    try:
        info = kryptogram_v4.inspect_header(data)
    except RuntimeError:  # backend PQ assente: la chiave del firmatario non e' validabile, il resto si'
        info = None
    except ValueError as exc:
        if kryptogram_v4.FIXED_HEADER_LEN + ext_len <= len(data):
            return bad(str(exc))
        info = None  # estensioni oltre i primi 64 KiB letti
    if info is not None:
        n_slots = len(info.slots)
        for attr in ("recipients_count", "has_pass_slot", "psk"):
            if hasattr(info, attr):
                phase_c[attr] = getattr(info, attr)
        if container == "raw":
            try:
                kryptogram_v4.stream_layout(info, size)
            except ValueError as exc:
                return bad(str(exc))
    if signed:
        notes.append(pq.SignatureStrength.HYBRID_PQ.message)
    if fido2:
        notes.append(f"FIDO2 ({n_slots} slot)" if n_slots is not None else "FIDO2")
    if phase_c.get("recipients_count"):
        notes.append(f"destinatari: {phase_c['recipients_count']}")
    if "has_pass_slot" in phase_c and (phase_c.get("recipients_count") or phase_c["has_pass_slot"]):
        notes.append("passphrase: sì" if phase_c["has_pass_slot"] else "passphrase: no")
    if phase_c.get("psk"):
        notes.append("PSK")
    if not no_kdf and params.m_cost_kib < KDF_PARAMS[KDFProfile.MOBILE_TERMINAL].m_cost_kib:
        notes.append("ATTENZIONE: KDF sotto il profilo mobile (64 MiB)")
    risk = RISK_OK
    if info is not None and info.key_commit is None:  # AUD-10: la decifratura la rifiuta senza --allow-uncommitted
        risk = RISK_MIGRATE
        notes.append(_NOTE_UNCOMMITTED)
    kdf_info: dict[str, int] | str = "none" if no_kdf else {
        "m_cost_kib": params.m_cost_kib, "t_cost": params.t_cost, "parallelism": params.parallelism}
    entry = ScanEntry("", size, KIND_KRG4, container, risk, "; ".join(notes), signed, fido2, kdf_info, chunk_size)
    if phase_c:
        entry.recipients_count = int(phase_c.get("recipients_count", 0))
        entry.has_pass_slot = bool(phase_c.get("has_pass_slot", False))
        entry.psk = bool(phase_c.get("psk", False))
    return entry


def _classify_nxs2(data: bytes, container: str, size: int) -> ScanEntry:
    if len(data) < 6 or data[4] != 0x02:
        return ScanEntry("", size, KIND_NXS2, container, None, "intestazione NXS2 non valida")
    flags = data[5]
    if flags & 1:  # bit 0 = vecchio flag PQ: la Web Terminal precedente scriveva AES-GCM/PBKDF2
        return ScanEntry(
            "", size, KIND_NXS2_WEB, container, RISK_MIGRATE,
            "NXS2 della vecchia Web Terminal (AES-GCM/PBKDF2): non migrabile qui, decifrare con la vecchia versione",
            bool(flags & 2),
        )
    return ScanEntry("", size, KIND_NXS2, container, RISK_MIGRATE,
                     "NXS2 legacy (Python, header non autenticato): migrare a NXS3", bool(flags & 2))


def _decode_text_envelope(head: bytes, complete: bool = False) -> tuple[bytes, str] | None:
    """Se ``head`` e' Base64/Base64url (testo), restituisce ``(byte_decodificati, "base64"|"base64url")``.

    ``complete=False`` (scan): ``head`` e' solo l'inizio del file, l'ultimo gruppo incompleto si scarta.
    ``complete=True``: ``head`` e' tutto il file, il gruppo finale si completa con il padding mancante.
    """
    text = b"".join(head.split()).rstrip(b"=")
    if len(text) < 8 or not re.fullmatch(rb"[A-Za-z0-9+/_-]+", text):
        return None
    std, url = (b"+" in text or b"/" in text), (b"-" in text or b"_" in text)
    if std and url:
        return None
    if complete:
        if len(text) % 4 == 1:
            return None
        text += b"=" * (-len(text) % 4)
    else:
        text = text[: len(text) - len(text) % 4]
    try:
        raw = base64.b64decode(text, validate=True) if std else base64.urlsafe_b64decode(text)
    except (binascii.Error, ValueError):
        return None
    return raw, "base64" if std else "base64url"


def _classify_glyphs(head: bytes, size: int, show_ratio: bool = True) -> ScanEntry | None:
    text = head.decode("utf-8", errors="ignore")
    visible = [c for c in text if not c.isspace()]
    if not visible:
        return None
    glyphs = _glyph_chars()
    count = sum(1 for c in visible if c in glyphs)
    ratio = count / len(visible)
    if count >= 4 and ratio >= 0.5:
        note = "LEGGIBILE: solo offuscamento, nessuna cifratura" + (f" ({ratio:.0%} glifi)" if show_ratio else "")
        return ScanEntry("", size, KIND_GLYPH, "testo", RISK_EXPOSED, note)
    return None


def classify_head(head: bytes, size: int, show_glyph_ratio: bool = True) -> ScanEntry:
    """Classifica un file dai suoi primi byte (``size`` = dimensione reale del file). ``show_glyph_ratio=False``
    omette la percentuale di glifi dalla nota (usato dal server MCP, AUD-13)."""
    entry = _classify_binary(head, "raw", size)
    if entry is None:
        decoded = _decode_text_envelope(head)
        if decoded is not None:
            entry = _classify_binary(decoded[0], decoded[1], size)
    if entry is None:
        entry = _classify_glyphs(head, size, show_glyph_ratio)
    if entry is None:
        entry = ScanEntry("", size, KIND_UNKNOWN, "raw", None, "formato non riconosciuto")
    return entry


def iter_files(paths: Sequence[str | Path]) -> Iterator[Path]:
    """File regolari sotto ``paths`` (ricorsivo, ordinato, senza seguire link simbolici, saltando ``.git``)."""
    for raw in paths:
        root = Path(raw)
        if not root.exists() and not root.is_symlink():
            raise ToolError(f"percorso inesistente: '{root}'")
        if root.is_dir() and not root.is_symlink():
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d != ".git" and not Path(dirpath, d).is_symlink())
                for name in sorted(filenames):
                    candidate = Path(dirpath, name)
                    if candidate.is_file() and not candidate.is_symlink():
                        yield candidate
        elif root.is_file() and not root.is_symlink():
            yield root


def scan_file(path: Path, show_glyph_ratio: bool = True) -> ScanEntry:
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            head = fh.read(SCAN_READ_LIMIT)
    except OSError as exc:
        return ScanEntry(str(path), 0, KIND_ERROR, "raw", None, exc.strerror or str(exc))
    entry = classify_head(head, size, show_glyph_ratio)
    if is_identity_file_name(path.name):
        entry.note = entry.note.replace(_NOTE_UNCOMMITTED, _identity_note(path.name))
    entry.path = str(path)
    return entry


def scan_paths(paths: Sequence[str | Path]) -> list[ScanEntry]:
    return [scan_file(p) for p in iter_files(paths)]


def format_scan_table(entries: Sequence[ScanEntry]) -> str:
    header = ("PERCORSO", "TIPO", "RISCHIO", "DETTAGLI")
    rows = [(e.path, e.kind, e.risk or "-", e.note) for e in entries]
    widths = [max(len(r[i]) for r in [header, *rows]) for i in range(3)]
    lines = ["  ".join(h.ljust(w) for h, w in zip(header[:3], widths, strict=True)) + "  " + header[3]]
    lines += ["  ".join(c.ljust(w) for c, w in zip(r[:3], widths, strict=True)) + "  " + r[3] for r in rows]
    return "\n".join(lines)


# --------------------------------------------------------------------------------------
# migrate
# --------------------------------------------------------------------------------------
class MigrationError(ValueError):
    """La migrazione di un file non e' riuscita (messaggio per l'utente)."""


def decode_text_or_raw(raw: bytes) -> tuple[bytes, str]:
    """Busta binaria o testo Base64/Base64url -> ``(byte busta, contenitore)``. ``ValueError`` se non riconoscibile."""
    if raw.startswith((MAGIC_NXS3, MAGIC_NXS2, MAGIC_LEGACY, kryptogram_v4.MAGIC_KRG4)):
        return raw, "raw"
    decoded = _decode_text_envelope(raw, complete=True)
    if decoded is None:
        raise ToolError("formato busta non riconosciuto")
    return decoded[0], decoded[1]


def migrate_envelope(
    envelope: bytes,
    passphrase: str,
    *,
    kdf_params: KDFParams | None = None,
    profile: KDFProfile = KDFProfile.DESKTOP_VAULT,
    min_pad: int = 4096,
    signing_key: bytes | None = None,
    fido2: Fido2EncryptParams | None = None,
    prf_provider: PrfProvider | None = None,
) -> bytes:
    """Decifra una busta legacy (NXS2/NEXA1), la ricifra in NXS3 e verifica che il payload coincida byte per byte."""
    if not envelope.startswith((MAGIC_NXS2, MAGIC_LEGACY)):
        raise MigrationError("non e' una busta legacy NXS2/NEXA1")
    old = unpack_envelope(envelope, passphrase)  # AuthenticationError/EnvelopeError: gestiti dal chiamante
    new = pack_nxs3_envelope(
        old.payload, passphrase, profile=profile, kdf_params=kdf_params, min_pad=min_pad,
        signing_key=signing_key, fido2=fido2,
    )
    expected = ed25519_public_key(signing_key) if signing_key is not None else None
    check = unpack_envelope(new, passphrase, expected_signer=expected, prf_provider=prf_provider)
    if check.payload != old.payload:
        raise MigrationError("verifica fallita: il contenuto ricifrato non coincide con l'originale")
    return new


def migrate_to_v4_stream(
    envelope: bytes,
    passphrase: str,
    dst: BinaryIO,
    *,
    kdf_params: KDFParams | None = None,
    profile: KDFProfile = KDFProfile.DESKTOP_VAULT,
    min_pad: int = 4096,
    chunk_size: int = kryptogram_v4.CHUNK_DEFAULT,
    signing_key: pq.CompositeSecretKey | None = None,
    fido2: Fido2EncryptParams | None = None,
    prf_provider: PrfProvider | None = None,
) -> int:
    """Converte una busta legacy o NXS3 in KRG4 scritta su ``dst`` e la verifica; restituisce i byte scritti.

    ``dst`` deve essere un file ricercabile in lettura/scrittura (``w+b``) vuoto e posizionato a 0: dopo la
    scrittura viene riletto da ``decrypt_stream`` in un sink che calcola SHA-512 (nessuna copia in memoria) e
    confrontato con l'hash del testo originale. Il chiaro intermedio resta solo in RAM (``bytearray``
    azzerato alla fine, anche in caso di errore): non viene mai scritto su disco. Il ``bytes`` restituito dalla
    libreria e' rilasciato subito ma non e' azzerabile (KI-5, ``SECURITY.md``).

    Limite residuo: NXS3/NXS2/NEXA1 sono AEAD a file intero, quindi la busta sorgente e il suo chiaro devono stare
    in memoria (RAM ~ 2x la dimensione del sorgente); l'uscita KRG4 invece e' in streaming O(``chunk_size``).
    ``prf_provider`` apre le sorgenti NXS3 con slot FIDO2 (e verifica le nuove buste con slot).
    """
    if envelope.startswith(kryptogram_v4.MAGIC_KRG4):
        raise MigrationError("la busta e' gia' KRG4")
    if not envelope.startswith((MAGIC_NXS3, MAGIC_NXS2, MAGIC_LEGACY)):
        raise MigrationError("non e' una busta NXS3 o legacy NXS2/NEXA1")
    old = unpack_envelope(envelope, passphrase, prf_provider=prf_provider)
    orig = old.metadata.get("orig")
    orig_text = orig if isinstance(orig, str) else None
    # Il chiaro resta solo in RAM, in un bytearray azzerabile (best effort): mai su disco.
    plain = bytearray(old.payload)
    del old
    try:
        size = len(plain)
        expected_hash = hashlib.sha512(plain).digest()
        with memoryview(plain) as view:
            src = _MemoryReader(view)
            written = kryptogram_v4.encrypt_stream(
                src, size, dst, passphrase, profile=profile, kdf_params=kdf_params, min_pad=min_pad,  # type: ignore[arg-type]
                chunk_size=chunk_size, lossless_orig_text=orig_text, fido2=fido2, signing_key=signing_key,
            )
            src.close()
        dst.flush()
        dst.seek(0)
        sink = _HashSink()
        seen: dict[str, Any] = {}
        expected = signing_key.public_key() if signing_key is not None else None
        kryptogram_v4.decrypt_stream(dst, sink, passphrase, expected_signer=expected,  # type: ignore[arg-type]
                                     prf_provider=prf_provider, on_meta=seen.update)
        if sink.digest() != expected_hash or sink.size != size or seen.get("orig") != orig_text:
            raise MigrationError("verifica fallita: il contenuto ricifrato non coincide con l'originale")
        dst.seek(0, os.SEEK_END)
        return written
    finally:
        _wipe(plain)


class _HashSink:
    """Sink per ``decrypt_stream``: calcola SHA-512 e lunghezza senza conservare i dati."""

    def __init__(self) -> None:
        self._h = hashlib.sha512()
        self.size = 0

    def write(self, data: bytes) -> int:
        self._h.update(data)
        self.size += len(data)
        return len(data)

    def digest(self) -> bytes:
        return self._h.digest()


def migrate_to_v4(envelope: bytes, passphrase: str, **kwargs: Any) -> bytes:
    """Come :func:`migrate_to_v4_stream` ma restituisce la busta KRG4 in memoria (stessi parametri, senza ``dst``)."""
    out = io.BytesIO()
    migrate_to_v4_stream(envelope, passphrase, out, **kwargs)
    return out.getvalue()


def migrated_name(src: Path, out_dir: Path | None, root: Path | None, suffix: str = ".nxs3") -> Path:
    """``<nome>.nxs3`` (o ``suffix``) accanto all'originale o in ``out_dir`` (struttura relativa a ``root``)."""
    name = src.with_suffix(suffix)
    if name == src:
        name = src.with_name(src.name + suffix)
    if out_dir is None:
        return name
    return out_dir / (name.relative_to(root) if root is not None else Path(name.name))


# --------------------------------------------------------------------------------------
# Lista di parole, passgen, dice
# --------------------------------------------------------------------------------------
def wordlist_path() -> Any:
    """Risorsa della lista fissa dentro il pacchetto (``kryptogram/data/wordlist.txt``), via importlib.resources."""
    return importlib.resources.files("kryptogram").joinpath("data").joinpath(WORDLIST_FILENAME)


@functools.lru_cache(maxsize=1)
def load_wordlist() -> tuple[str, ...]:
    """Carica la lista fissa verificandone SHA-256, dimensione e unicita' (nessuna lista alternativa)."""
    path = wordlist_path()
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ToolError(f"lista parole '{path}' non leggibile: {exc.strerror or exc}") from exc
    if hashlib.sha256(data).hexdigest() != WORDLIST_SHA256:
        raise ToolError(f"lista parole '{path}' alterata o di versione diversa (SHA-256 non corrispondente)")
    words = tuple(data.decode("ascii").split())
    if len(words) != WORDLIST_SIZE or len(set(words)) != WORDLIST_SIZE:
        raise ToolError("lista parole non valida: servono esattamente 8192 parole uniche")
    return words


def entropy_bits(n_words: int) -> int:
    """Entropia esatta in bit di ``n_words`` parole scelte uniformemente dalla lista (13 bit ciascuna)."""
    return n_words * BITS_PER_WORD


def words_for_bits(min_bits: int) -> int:
    return max(1, math.ceil(min_bits / BITS_PER_WORD))


def generate_indices(n_words: int, randbits: Callable[[int], int] = secrets.randbits) -> list[int]:
    """Indici uniformi in [0, 8192): 13 bit di CSPRNG per parola, nessun bias (8192 = 2**13)."""
    if n_words < 1:
        raise ToolError("il numero di parole deve essere almeno 1")
    return [randbits(BITS_PER_WORD) for _ in range(n_words)]


def generate_words(n_words: int, randbits: Callable[[int], int] = secrets.randbits) -> list[str]:
    words = load_wordlist()
    return [words[i] for i in generate_indices(n_words, randbits)]


def glyph_view(passphrase: str) -> str:
    """Traslitterazione a glifi (solo visiva: NON e' parte della passphrase ne' cifratura)."""
    return alphabet.italian_to_glyphs(passphrase, wrap_blocks=False)


def dice_to_index(rolls: str) -> int | None:
    """6 tiri di d6 (cifre 1-6) -> indice parola, oppure ``None`` se il valore va scartato (rifiuto esatto).

    I 6 tiri formano un numero in base 6 in [0, 46656); si accetta solo se < 40960 (= 5 * 8192), cosi' ogni
    indice ha esattamente la stessa probabilita' (nessun bias da modulo).
    """
    if len(rolls) != DICE_PER_WORD or any(c not in "123456" for c in rolls):
        raise ToolError(f"servono esattamente {DICE_PER_WORD} cifre da 1 a 6")
    value = 0
    for c in rolls:
        value = value * 6 + (ord(c) - ord("1"))
    return value % WORDLIST_SIZE if value < DICE_LIMIT else None


def dice_words(
    n_words: int,
    read_rolls: Callable[[int, int], str],
    on_reject: Callable[[str], None] | None = None,
) -> list[str]:
    """Costruisce ``n_words`` parole da tiri di dado. ``read_rolls(parola, tentativo)`` restituisce 6 cifre."""
    if n_words < 1:
        raise ToolError("il numero di parole deve essere almeno 1")
    words = load_wordlist()
    result: list[str] = []
    for k in range(1, n_words + 1):
        attempt = 1
        while True:
            rolls = "".join(read_rolls(k, attempt).split())
            index = dice_to_index(rolls)
            if index is not None:
                result.append(words[index])
                break
            if on_reject is not None:
                on_reject(rolls)
            attempt += 1
    return result


# --------------------------------------------------------------------------------------
# Profili KDF e calibrazione
# --------------------------------------------------------------------------------------
def profiles_path() -> Path:
    return config_dir() / PROFILES_FILENAME


def check_profile_name(name: str) -> None:
    if name in RESERVED_PROFILES:
        raise ToolError(f"nome profilo riservato: '{name}'")
    if not _PROFILE_NAME_RE.match(name):
        raise ToolError("nome profilo non valido (1-32 caratteri: a-z, 0-9, '-' e '_', iniziale alfanumerica)")


def load_profiles() -> dict[str, KDFParams]:
    """Profili salvati (``profiles.json``); file assente = nessun profilo."""
    path = profiles_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        items = data["profiles"]
        profiles = {
            str(name): KDFParams(int(v["m_cost_kib"]), int(v["t_cost"]), int(v["parallelism"]))
            for name, v in items.items()
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ToolError(f"file profili '{path}' illeggibile o non valido: {exc}") from exc
    for params in profiles.values():
        validate_kdf_params(params)
    return profiles


def save_profile(name: str, params: KDFParams, *, target_seconds: float, measured_seconds: float) -> Path:
    """Salva/aggiorna un profilo (scrittura atomica, file 0600, cartella 0700)."""
    check_profile_name(name)
    validate_kdf_params(params)
    path = profiles_path()
    try:
        existing = json.loads(path.read_text(encoding="utf-8")).get("profiles", {}) if path.exists() else {}
    except (OSError, ValueError, AttributeError) as exc:
        raise ToolError(f"file profili '{path}' illeggibile: {exc}") from exc
    existing[name] = {
        "m_cost_kib": params.m_cost_kib, "t_cost": params.t_cost, "parallelism": params.parallelism,
        "target_seconds": target_seconds, "measured_seconds": round(measured_seconds, 3),
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    text = json.dumps({"version": 1, "profiles": existing}, indent=2, sort_keys=True) + "\n"
    directory = path.parent
    try:
        if not directory.exists():
            directory.mkdir(parents=True, mode=0o700)
            with contextlib.suppress(OSError):
                os.chmod(directory, 0o700)
        tmp = directory / f".profiles-{secrets.token_hex(6)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    except OSError as exc:
        raise ToolError(f"impossibile scrivere '{path}': {exc.strerror or exc}") from exc
    return path


def resolve_profile(name: str) -> tuple[KDFProfile, KDFParams | None]:
    """``desktop``/``mobile`` -> profilo predefinito; altro -> profilo salvato (``kdf_params``, meta ``custom``)."""
    if name == "desktop":
        return KDFProfile.DESKTOP_VAULT, None
    if name == "mobile":
        return KDFProfile.MOBILE_TERMINAL, None
    saved = load_profiles()
    if name not in saved:
        known = ", ".join(["desktop", "mobile", *sorted(saved)])
        raise ToolError(f"profilo '{name}' sconosciuto (disponibili: {known}; crearne uno con 'kryptogram calibrate')")
    return KDFProfile.DESKTOP_VAULT, saved[name]


@dataclass(frozen=True)
class Calibration:
    params: KDFParams
    seconds: float  # tempo misurato per i parametri scelti
    note: str = ""


def bench_argon2(params: KDFParams) -> float:
    """Secondi per una derivazione Argon2id con ``params`` (misura reale)."""
    start = time.perf_counter()
    _argon2id(b"kryptogram-calibrazione", bytes(16), params)
    return time.perf_counter() - start


def calibrate(
    target_seconds: float = 2.0,
    max_kib: int = M_COST_MAX,
    *,
    cpus: int | None = None,
    bench: Callable[[KDFParams], float] | None = None,
) -> Calibration:
    """Sceglie ``(m, t, p)`` Argon2id che richiedono circa ``target_seconds`` senza superarli.

    ``p = min(4, cpu)``. Parte da t=3 e m=8192 KiB, raddoppia m finche' resta nel tempo (o fino a ``max_kib``),
    affina con stime lineari a passi di 1024 KiB; se m e' al massimo e avanza tempo, alza t (fino a 10).
    Se anche il minimo del formato supera il tempo-obiettivo si restituisce il minimo con una nota.
    """
    if target_seconds <= 0:
        raise ToolError("--target-seconds deve essere positivo")
    if max_kib < M_COST_MIN:
        raise ToolError(f"--max-mib troppo basso: il minimo del formato e' {M_COST_MIN // 1024} MiB")
    max_kib = min(max_kib, M_COST_MAX)
    measure = bench if bench is not None else bench_argon2
    parallelism = max(P_MIN, min(4, P_MAX, cpus if cpus is not None else (os.cpu_count() or 1)))

    def run(m: int, t: int) -> float:
        try:
            return float(measure(KDFParams(m, t, parallelism)))
        except Exception:  # memoria insufficiente o parametri rifiutati dalla libreria: troppo costoso
            return math.inf

    t, m = 3, M_COST_MIN
    elapsed = run(m, t)
    while elapsed > target_seconds and t > T_COST_MIN:
        t -= 1
        elapsed = run(m, t)
    if elapsed > target_seconds:
        return Calibration(KDFParams(m, t, parallelism), elapsed,
                           "obiettivo di tempo piu' basso del minimo del formato: usati i parametri minimi")
    hi = max_kib + 1024  # primo valore noto/ipotizzato troppo lento (escluso)
    while m * 2 <= max_kib:
        e2 = run(m * 2, t)
        if e2 > target_seconds:
            hi = m * 2
            break
        m, elapsed = m * 2, e2
    for _ in range(4):  # affinamento lineare tra m (ok) e hi (troppo lento)
        guess = int(m * target_seconds / elapsed) if elapsed > 0 else hi - 1024
        guess = min(guess, hi - 1024, max_kib) // 1024 * 1024
        if guess <= m:
            break
        e = run(guess, t)
        if e <= target_seconds:
            m, elapsed = guess, e
        else:
            hi = guess
    if m >= max_kib:
        while t < T_COST_MAX:
            e = run(m, t + 1)
            if e > target_seconds:
                break
            t, elapsed = t + 1, e
    return Calibration(KDFParams(m, t, parallelism), elapsed)
