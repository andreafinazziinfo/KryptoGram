#!/usr/bin/env python3
"""KryptoGram - interfaccia a riga di comando (v1.1, formato NXS3; anteprima del formato KRG4).

Comandi:
- ``encrypt`` / ``decrypt``: cifratura a passphrase (Argon2id + XChaCha20-Poly1305), firma Ed25519 opzionale;
  ``encrypt --v4`` (anteprima) scrive il formato KRG4 a blocchi (``docs/spec-krg4.md``): file di qualsiasi
  dimensione in streaming, padding Padme, nome cifrato, firma ibrida ML-DSA-87 + ECDSA P-384; ``decrypt``
  riconosce da solo NXS3, legacy e KRG4 (binario, Base64url o armatura kg32)
- ``identity new|list|export|rewrap|from-recovery``: identita' a chiave pubblica (KEM ibrido ML-KEM-1024 + P-384, file
  ``.krgid`` cifrato + ``.krgpub``); ``encrypt --v4 --to PUBFILE`` cifra verso uno o piu' destinatari senza segreti
  (``--no-passphrase``: modalita' "AI cieca"); ``decrypt --identity NOME`` / ``--recovery`` (quote codex32)
  aprono la busta (``docs/spec-krg4-recipients.md``)
- ``keygen``: coppia di chiavi Ed25519 (``PREFIX.sk`` / ``PREFIX.pk``, esadecimale) per NXS3; ``keygen --pq``:
  coppia composita ML-DSA-87 + ECDSA P-384 (``PREFIX.pqsk`` / ``PREFIX.pqpk``) per KRG4
- ``fido2 enroll|list|remove|import|export``: gestione delle YubiKey (FIDO2) registrate come secondo fattore
- ``encrypt --fido2`` / ``decrypt``: con ``--fido2`` servono passphrase **e** una YubiKey (PIN + tocco);
  ``decrypt`` usa la chiavetta in automatico se la busta lo richiede (``pip install kryptogram[yubikey]``)
- ``transliterate``: traslitterazione fonetica a glifi (notazione visiva/offuscamento, NON cifratura)
- ``scan``: classifica i file (NXS3, legacy, solo-glifi, ...) senza passphrase; ``migrate``: legacy -> NXS3
- ``passgen`` / ``dice``: passphrase a parole (lista fissa di 8192 parole, 13 bit ciascuna) da CSPRNG o dadi
- ``calibrate``: misura Argon2id sul computer e salva un profilo con nome (``encrypt --profile NOME``)

Segreti: la passphrase si legge SOLO dal terminale (getpass). Da stdin non interattivo solo con l'opzione esplicita
``--passphrase-stdin``; mai da argv ne' da variabili d'ambiente. In modo interattivo la cifratura chiede conferma.
Le buste legacy NXS2/NEXA1 si possono solo decifrare (o migrare con ``migrate``).

Hook di test (KI-4): ``KRYPTOGRAM_TEST_FAST_KDF`` e ``KRYPTOGRAM_TEST_FAKE_FIDO2`` funzionano SOLO se e' impostata
anche la variabile di consenso ``KRYPTOGRAM_ALLOW_TEST_HOOKS=1`` (la imposta la suite di test, ``conftest.py``).
Senza consenso, se un hook e' impostato a ``1`` la CLI si rifiuta di proseguire (errore, exit code != 0): niente
cifratura debole ne' YubiKey finta in silenzio.

Hook di test: se ``KRYPTOGRAM_TEST_FAST_KDF=1`` la cifratura usa Argon2id m=8192,t=1,p=1 (INSICURO,
solo per la suite di test; stampa un avviso). La decifratura legge sempre i parametri dall'header.

Hook di test FIDO2: se ``KRYPTOGRAM_TEST_FAKE_FIDO2=1`` al posto della YubiKey si usa un ``FakePrfProvider``
con seed pubblico e fisso (INSICURO, solo test; stampa un avviso). ``KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT``
(opzionale) elenca i nomi delle credenziali "possedute" dal dispositivo finto, separati da virgola
(vuoto = nessun dispositivo collegato).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import io
import json
import os
import re
import secrets
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, BinaryIO

from . import glyphs as kryptogram_glyphs
from . import identity as kryptogram_identity
from . import kem, pq
from . import recovery as kryptogram_recovery
from . import v4 as kryptogram_v4
from . import viewer as kryptogram_viewer
from ._memory import wipe
from .alphabet import glyphs_to_italian, italian_to_glyphs
from .crypto import (
    FLAG_FIDO2,
    MAGIC_LEGACY,
    MAGIC_NXS2,
    MAGIC_NXS3,
    AuthenticationError,
    EnvelopeError,
    KDFParams,
    KDFProfile,
    generate_ed25519_keypair,
    pack_nxs3_envelope,
    unpack_envelope,
)
from .fido2 import (
    DEFAULT_RP_ID,
    DESCRIPTOR_MAX_BYTES,
    Credential,
    CredentialStore,
    FakePrfProvider,
    Fido2EncryptParams,
    Fido2Error,
    PrfProvider,
    YubikeyPrfProvider,
    b64u_encode,
    credential_descriptor,
    origin_for_rp_id,
    parse_credential_descriptor,
)
from .passphrase import LEGACY_PASSPHRASE_NOTICE
from .tools import (
    BITS_PER_WORD,
    DEFAULT_WORDS,
    DICE_LIMIT,
    DICE_PER_WORD,
    DICE_SPACE,
    KIND_NXS2_WEB,
    MIGRATABLE_KINDS,
    MIGRATABLE_TO_V4,
    ScanEntry,
    ToolError,
    calibrate,
    check_profile_name,
    decode_text_or_raw,
    dice_words,
    entropy_bits,
    format_scan_table,
    generate_words,
    glyph_view,
    is_identity_file_name,
    iter_files,
    migrate_envelope,
    migrate_to_v4_stream,
    migrated_name,
    resolve_profile,
    save_profile,
    scan_file,
    scan_paths,
    words_for_bits,
)

ENV_ALPHABET_KEY = "KRYPTOGRAM_ALPHABET_KEY"
ENV_ALLOW_TEST_HOOKS = "KRYPTOGRAM_ALLOW_TEST_HOOKS"
ENV_FAST_KDF = "KRYPTOGRAM_TEST_FAST_KDF"
ENV_FAKE_FIDO2 = "KRYPTOGRAM_TEST_FAKE_FIDO2"
ENV_FAKE_FIDO2_PRESENT = "KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT"
_FAKE_FIDO2_SEED = hashlib.sha256(b"KRYPTOGRAM-TEST-FAKE-FIDO2-INSECURE").digest()
MAGIC_KRG4 = kryptogram_v4.MAGIC_KRG4
_RAW_MAGICS = (MAGIC_NXS3, MAGIC_NXS2, MAGIC_LEGACY, MAGIC_KRG4)
# 8 MiB: l'armatura kg32 lavora in memoria, oltre si usa il binario o Base64url
_KG32_ARMOR_LIMIT = kryptogram_glyphs.MAX_ARMOR_PAYLOAD
_ARMOR_SNIFF = 64  # byte iniziali per riconoscere un'armatura kg32 prima di leggere tutto il file
_B64_HEAD_RE = re.compile(rb"[A-Za-z0-9_+/-]{8}")


class CliError(Exception):
    """Errore utente: messaggio pulito su stderr, exit code 1."""


# --------------------------------------------------------------------------------------
# Input / output
# --------------------------------------------------------------------------------------
_PASSPHRASE_ENV_NAMES = ("KRYPTOGRAM_PASSPHRASE", "NEXA_PASSPHRASE", "KRYPTOGRAM_PASS")


def _stdin_is_tty() -> bool:
    isatty = getattr(sys.stdin, "isatty", None)
    return bool(isatty and isatty())


def _read_secret_line(prompt: str, allow_stdin: bool = False) -> str:
    """Legge un segreto: getpass dal terminale; da stdin non interattivo SOLO se ``allow_stdin`` (opzione esplicita)."""
    if _stdin_is_tty():
        return getpass.getpass(prompt)
    if not allow_stdin:
        raise CliError("stdin non interattivo: i segreti si leggono solo dal terminale; per fornirli da stdin "
                       "usare l'opzione esplicita --passphrase-stdin (mai via argomenti o variabili d'ambiente)")
    line = sys.stdin.readline()
    if line == "":
        raise CliError("fine dell'input: segreto mancante")
    return line.rstrip("\r\n")


def read_passphrase(args: argparse.Namespace, confirm: bool = False) -> str:
    """Legge la passphrase (getpass; stdin solo con ``--passphrase-stdin``). ``confirm``: la chiede due volte."""
    for var in _PASSPHRASE_ENV_NAMES:
        if os.environ.get(var):
            print(f"Avviso: la variabile d'ambiente {var} viene IGNORATA: la passphrase non si legge dall'ambiente.",
                  file=sys.stderr)
    allow = bool(getattr(args, "passphrase_stdin", False))
    p1 = _read_secret_line("Inserisci passphrase KryptoGram: ", allow)
    if confirm and p1 != _read_secret_line("Conferma passphrase: ", allow):
        raise CliError("Le due passphrase inserite non coincidono")
    if not p1:
        raise CliError("Passphrase vuota non ammessa")
    return p1


def _resolve_alphabet_key(args: argparse.Namespace) -> str | None:
    """Precedenza: --alphabet-key, --alphabet-key-file, --alphabet-key-prompt, variabile d'ambiente."""
    if args.alphabet_key:
        print("Avviso: --alphabet-key passata da riga di comando finisce nella history della shell e in 'ps'; "
              "preferire --alphabet-key-file, --alphabet-key-prompt o KRYPTOGRAM_ALPHABET_KEY.", file=sys.stderr)
        return str(args.alphabet_key)
    if args.alphabet_key_file:
        return _read_text_file(args.alphabet_key_file, "chiave alfabeto") or None
    if args.alphabet_key_prompt:
        return _read_secret_line("Chiave alfabeto: ", bool(getattr(args, "passphrase_stdin", False))) or None
    return os.environ.get(ENV_ALPHABET_KEY) or None


def _read_text_file(path: str, what: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise CliError(f"Impossibile leggere {what} '{path}': {exc.strerror or exc}") from exc


def _read_hex_key(path: str, what: str) -> bytes:
    try:
        key = bytes.fromhex(_read_text_file(path, what))
    except ValueError as exc:
        raise CliError(f"{what} '{path}' non e' esadecimale valido") from exc
    if len(key) != 32:
        raise CliError(f"{what} '{path}' deve contenere 32 byte (64 caratteri esadecimali)")
    return key


def _read_pq_key(path: str, what: str, expected_len: int) -> bytes:
    """Legge una chiave composita esadecimale (``keygen --pq``); spiega l'errore se e' una chiave Ed25519."""
    try:
        key = bytes.fromhex("".join(_read_text_file(path, what).split()))
    except ValueError as exc:
        raise CliError(f"{what} '{path}' non e' esadecimale valido") from exc
    if len(key) == 32:
        raise CliError(f"{what} '{path}' e' una chiave Ed25519 (NXS3): per KRG4 serve una chiave composita "
                       "ML-DSA-87 + ECDSA P-384 (kryptogram keygen --pq --out PREFIX)")
    if len(key) != expected_len:
        raise CliError(f"{what} '{path}' deve contenere {expected_len} byte (chiave composita), ne ha {len(key)}")
    return key


def _read_pq_secret(path: str) -> pq.CompositeSecretKey:
    try:
        return pq.CompositeSecretKey.from_bytes(_read_pq_key(path, "chiave di firma", pq.SECRET_KEY_LEN))
    except pq.PQFormatError as exc:
        raise CliError(f"chiave di firma '{path}' non valida: {exc}") from exc


def _read_pq_public(path: str) -> pq.CompositePublicKey:
    try:
        return pq.CompositePublicKey.from_bytes(_read_pq_key(path, "chiave pubblica", pq.PUBLIC_KEY_LEN))
    except pq.PQFormatError as exc:
        raise CliError(f"chiave pubblica '{path}' non valida: {exc}") from exc


def _parse_size(text: str) -> int:
    """Intero con suffisso opzionale k/m (potenze di 1024): ``4096``, ``64k``, ``1m``."""
    t = text.strip().lower().removesuffix("b").removesuffix("i")
    mult = {"k": 1 << 10, "m": 1 << 20}.get(t[-1:], 1)
    try:
        return int(t[:-1] if mult != 1 else t) * mult
    except ValueError as exc:
        raise CliError(f"dimensione non valida: '{text}' (usare un intero, es. 4096, 64k, 1m)") from exc


def _write_private(path: Path, data: bytes, force: bool) -> None:
    """Scrive ``data`` in modo atomico con permessi 0600; rifiuta di sovrascrivere senza ``force`` (AUD2-6).

    Passa da ``<path>.partial`` nella stessa cartella (creato in esclusiva, 0600) come KRG4: ``data`` non finisce mai in
    un file con i vecchi permessi, un'interruzione lascia intatto quello esistente e un collegamento simbolico viene
    sostituito, mai seguito. Dispositivi, pipe e cartelle sono rifiutati (la rinomina li sostituirebbe).
    """
    if path.exists() and not path.is_file():
        raise CliError(f"'{path}' non e' un file regolare: scegliere un'altra destinazione")
    try:
        with kryptogram_v4.atomic_write(path, overwrite=force) as out:
            out.write(data)
    except FileExistsError as exc:
        raise CliError(f"'{path}' esiste gia': usare --force per sovrascrivere") from exc
    except OSError as exc:
        raise CliError(f"Impossibile scrivere '{path}': {exc.strerror or exc}") from exc


def decode_envelope_bytes(raw: bytes) -> bytes:
    """Accetta binario grezzo, Base64url senza padding, o con padding (anche Base64 standard)."""
    if raw.startswith(_RAW_MAGICS):
        return raw
    if raw.lstrip().startswith(b"kgenv"):  # armatura kg32 (HRP in chiaro anche con i glifi)
        if len(raw) > kryptogram_glyphs.MAX_ARMOR_BYTES:
            raise CliError("Armatura kg32 troppo grande (oltre il limite di 8 MiB di busta)")
        try:
            kind, payload = kryptogram_glyphs.dearmor(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise CliError(f"Armatura kg32 non valida: {exc}") from exc
        if kind != "env":
            raise CliError(f"L'armatura kg32 e' di tipo '{kind}', non una busta (atteso 'env')")
        return payload
    text = b"".join(raw.split())
    text += b"=" * (-len(text) % 4)
    try:
        return base64.b64decode(text, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        pass
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CliError("Formato busta non riconosciuto (atteso Base64url, armatura kg32 o binario "
                       "KRG4/NXS3/NXS2/NEXA1)") from exc


def encode_envelope_text(envelope: bytes) -> bytes:
    """Base64url SENZA padding (RFC 4648 par. 5)."""
    return base64.urlsafe_b64encode(envelope).rstrip(b"=")


# --------------------------------------------------------------------------------------
# Comandi
# --------------------------------------------------------------------------------------
def _read_input(path_str: str) -> bytes:
    path = Path(path_str)
    if not path.is_file():
        raise CliError(f"il file di input '{path}' non esiste")
    try:
        with path.open("rb") as fh:
            head = fh.read(_ARMOR_SNIFF)
            if head.lstrip().startswith(b"kgenv"):  # armatura kg32: dimensione limitata (difesa DoS, AUD-2)
                rest = fh.read(kryptogram_glyphs.MAX_ARMOR_BYTES + 1 - len(head))
                if len(head) + len(rest) > kryptogram_glyphs.MAX_ARMOR_BYTES:
                    raise CliError(f"'{path}': armatura kg32 troppo grande (oltre il limite di 8 MiB di busta)")
                return head + rest
            return head + fh.read()
    except OSError as exc:
        raise CliError(f"Impossibile leggere '{path}': {exc.strerror or exc}") from exc


def _test_hook_enabled(name: str) -> bool:
    """True se l'hook di test ``name`` e' attivo (=1) E consentito da ``KRYPTOGRAM_ALLOW_TEST_HOOKS=1``.

    Hook impostato senza consenso -> :class:`CliError` (mai ignorato in silenzio, mai attivato di nascosto).
    """
    if os.environ.get(name) != "1":
        return False
    if os.environ.get(ENV_ALLOW_TEST_HOOKS) != "1":
        raise CliError(
            f"la variabile d'ambiente {name}=1 e' un gancio di test INSICURO e non e' consentita fuori dalla "
            f"suite di test. Rimuovila dall'ambiente (unset {name}) e riprova."
        )
    return True


def _kdf_for_encrypt() -> KDFParams | None:
    if _test_hook_enabled(ENV_FAST_KDF):
        print("ATTENZIONE: KRYPTOGRAM_TEST_FAST_KDF=1, KDF ridotta INSICURA (solo test).", file=sys.stderr)
        return KDFParams(8192, 1, 1)
    return None


def _kdf_selection(profile_name: str) -> tuple[KDFProfile, KDFParams | None]:
    """Profilo KDF effettivo: hook di test, profilo predefinito (desktop/mobile) o profilo salvato da ``calibrate``."""
    fast = _kdf_for_encrypt()
    if fast is not None:
        return KDFProfile.DESKTOP_VAULT, fast
    try:
        return resolve_profile(profile_name)
    except ToolError as exc:
        raise CliError(str(exc)) from exc


def _get_provider() -> PrfProvider:
    """Provider FIDO2: la YubiKey reale, oppure il finto provider se ``KRYPTOGRAM_TEST_FAKE_FIDO2=1``."""
    if _test_hook_enabled(ENV_FAKE_FIDO2):
        print("ATTENZIONE: KRYPTOGRAM_TEST_FAKE_FIDO2=1, YubiKey SIMULATA e INSICURA (solo test).", file=sys.stderr)
        present_env = os.environ.get(ENV_FAKE_FIDO2_PRESENT)
        present: set[bytes] | None = None
        if present_env is not None:
            names = {n for n in present_env.split(",") if n}
            present = {c.cred_id for c in CredentialStore().load() if c.name in names}
        return FakePrfProvider(_FAKE_FIDO2_SEED, present=present)
    return YubikeyPrfProvider()


def _envelope_needs_fido2(envelope: bytes) -> bool:
    """NXS3 e KRG4 hanno il flag FIDO2 nello stesso byte (offset 5)."""
    return envelope.startswith((MAGIC_NXS3, MAGIC_KRG4)) and len(envelope) > 5 and bool(envelope[5] & FLAG_FIDO2)


def _confirm_insert(cred: Credential) -> bool:
    """Prompt sequenziale per piu' chiavette su una sola porta (solo da terminale)."""
    if not sys.stdin.isatty():
        return True
    print(f"Inserisci la YubiKey '{cred.name}' e premi Invio (s = salta)", file=sys.stderr, flush=True)
    answer = sys.stdin.readline().strip().lower()
    return answer not in ("s", "salta")


def _select_credentials(args: argparse.Namespace) -> tuple[list[Credential], list[Credential]]:
    """Restituisce ``(selezionate, non_selezionate)`` dall'archivio credenziali."""
    enrolled = CredentialStore().load()
    if not enrolled:
        raise CliError("nessuna YubiKey registrata: usa prima 'kryptogram fido2 enroll --name NOME'")
    if args.fido2_name:
        wanted = list(dict.fromkeys(args.fido2_name))
        by_name = {c.name: c for c in enrolled}
        missing = [n for n in wanted if n not in by_name]
        if missing:
            raise CliError(f"credenziali non registrate: {', '.join(missing)} (vedi 'kryptogram fido2 list')")
        chosen = [by_name[n] for n in wanted]
    else:
        chosen = enrolled
    return chosen, [c for c in enrolled if c not in chosen]


def _fido2_encrypt_params(args: argparse.Namespace) -> tuple[Fido2EncryptParams | None, list[Credential]]:
    """Parametri FIDO2 per la cifratura (se richiesti) e credenziali registrate non selezionate."""
    if not (args.fido2 or args.fido2_name):
        return None, []
    chosen, unselected = _select_credentials(args)
    params = Fido2EncryptParams(_get_provider(), chosen, confirm=_confirm_insert if len(chosen) > 1 else None)
    return params, unselected


def _add_legacy_glyphs_alias(parser: argparse.ArgumentParser) -> None:
    """Alias nascosto e deprecato ``--nexa`` di ``--glyphs`` (compatibilita' fino alla 1.3)."""
    parser.add_argument("--nexa", dest="legacy_glyphs_flag", action="store_true", help=argparse.SUPPRESS)


def _reject_v4_only_options(args: argparse.Namespace) -> None:
    for flag, used in (("--chunk-size", args.chunk_size), ("--anonymize", args.anonymize),
                       ("--armor", args.armor), ("--no-name", args.no_name), ("--to", args.to),
                       ("--to-recovery", args.to_recovery), ("--no-passphrase", args.no_passphrase),
                       ("--psk", args.psk)):
        if used:
            raise CliError(f"{flag} richiede --v4 (formato KRG4, anteprima)")


def cmd_encrypt(args: argparse.Namespace) -> int:
    if args.pq:
        raise CliError("--pq non supportato in v1.1: KryptoGram non ha componenti post-quantum")
    if args.v4:
        return _cmd_encrypt_v4(args)
    _reject_v4_only_options(args)
    if not args.outp:
        raise CliError("--out e' obbligatorio")
    raw_data = _read_input(args.inp)
    out_path = Path(args.outp)
    if out_path.exists() and not args.force:
        raise CliError(f"'{out_path}' esiste gia': usare --force per sovrascrivere")
    signing_key = _read_hex_key(args.sign_key, "chiave di firma") if args.sign_key else None
    fido2_params, unselected = _fido2_encrypt_params(args)
    # Interattivo: la passphrase si chiede sempre due volte (un refuso renderebbe il file irrecuperabile)
    passphrase = read_passphrase(args, confirm=args.new_passphrase or _stdin_is_tty())
    alphabet_key = _resolve_alphabet_key(args) if args.glyphs else None

    payload, orig_text = raw_data, None
    if args.glyphs:
        try:
            text = raw_data.decode("utf-8")
        except UnicodeDecodeError:
            print("Avviso: il file e' binario, traslitterazione fonetica ignorata.", file=sys.stderr)
        else:
            payload = italian_to_glyphs(text, alphabet_key=alphabet_key).encode("utf-8")
            orig_text = text if args.lossless else None

    profile, kdf_params = _kdf_selection(args.profile)
    try:
        envelope = pack_nxs3_envelope(
            payload, passphrase, profile=profile, kdf_params=kdf_params, min_pad=args.pad,
            signing_key=signing_key, lossless_orig_text=orig_text, fido2=fido2_params,
        )
    except ValueError as exc:
        raise CliError(str(exc)) from exc
    n_slots = 0
    if fido2_params is not None:
        n_slots = len(fido2_params.credentials) - len(fido2_params.skipped)
        for cred in [*fido2_params.skipped, *unselected]:
            print(f"Avviso: la YubiKey '{cred.name}' NON ha ricevuto uno slot: non potra' aprire questa busta.",
                  file=sys.stderr)
    _write_private(out_path, envelope if args.raw_binary else encode_envelope_text(envelope), args.force)
    extra = (", firmata" if signing_key else "") + (f", {n_slots} slot YubiKey" if fido2_params else "")
    print(f"Busta NXS3 creata: {out_path} ({len(envelope)} byte{extra})")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    in_path = Path(args.inp)
    if not in_path.is_file():
        raise CliError(f"il file di input '{in_path}' non esiste")
    sniffed = _sniff_krg4(in_path)
    if sniffed is not None:
        return _cmd_decrypt_v4(args, in_path, sniffed)
    envelope = decode_envelope_bytes(_read_input(args.inp))
    if envelope.startswith(MAGIC_KRG4):  # KRG4 dentro armatura kg32
        return _cmd_decrypt_v4(args, in_path, "kg32", envelope)
    if args.restore_name or args.out_dir:
        raise CliError("--restore-name e --out-dir valgono solo per le buste KRG4")
    if not args.outp:
        raise CliError("--out e' obbligatorio")
    out_path = Path(args.outp)
    if out_path.exists() and not args.force:
        raise CliError(f"'{out_path}' esiste gia': usare --force per sovrascrivere")
    expected = _read_hex_key(args.verify_key, "chiave pubblica") if args.verify_key else None
    passphrase = read_passphrase(args)
    alphabet_key = _resolve_alphabet_key(args) if args.glyphs else None

    provider: PrfProvider | None = None
    if _envelope_needs_fido2(envelope):
        print("Questa busta richiede la YubiKey (PIN + tocco).", file=sys.stderr)
        provider = _get_provider()
    result = unpack_envelope(envelope, passphrase, expected_signer=expected,
                             require_signature=args.require_signature, prf_provider=provider)
    if result.legacy_passphrase:
        print(LEGACY_PASSPHRASE_NOTICE, file=sys.stderr)
    orig = result.metadata.get("orig")
    if isinstance(orig, str):
        final = orig.encode("utf-8")
    elif args.glyphs:
        try:
            final = glyphs_to_italian(result.payload.decode("utf-8"), alphabet_key=alphabet_key).encode("utf-8")
        except UnicodeDecodeError:
            final = result.payload
    else:
        final = result.payload

    _write_private(out_path, final, args.force)
    info = f"formato {result.format}"
    if result.signed and result.signer_pk is not None:
        info += f", firma Ed25519 valida (firmatario {result.signer_pk.hex()})"
        print(f"Avviso: {pq.SignatureStrength.LEGACY_ED25519.message}", file=sys.stderr)
    else:
        info += ", non firmata"
    if result.fido2_cred_id is not None:
        info += ", YubiKey verificata"
    print(f"File decifrato: {out_path} ({len(final)} byte, {info})")
    return 0


# --------------------------------------------------------------------------------------
# KRG4 (anteprima): cifratura e decifratura in streaming
# --------------------------------------------------------------------------------------
def _v4_output_path(args: argparse.Namespace, in_path: Path) -> Path:
    """``--out`` oppure, con ``--anonymize``, un nome casuale ``<hex>.krg`` (in ``--out`` se e' una cartella)."""
    if not args.anonymize:
        if not args.outp:
            raise CliError("--out e' obbligatorio")
        return Path(args.outp)
    folder = Path(args.outp) if args.outp else in_path.resolve().parent
    if not folder.is_dir():
        raise CliError(f"con --anonymize --out deve essere una cartella esistente (trovato '{folder}')")
    while True:
        candidate = folder / f"{secrets.token_hex(8)}.krg"
        if not candidate.exists():
            return candidate


def _read_full(src: BinaryIO, n: int) -> bytes:
    parts: list[bytes] = []
    got = 0
    while got < n:
        piece = src.read(n - got)
        if not piece:
            break
        parts.append(piece)
        got += len(piece)
    return b"".join(parts)


def _stream_base64url(src: BinaryIO, dst: BinaryIO) -> None:
    """Base64url senza padding in streaming (blocchi multipli di 3 byte: solo l'ultimo ha resto)."""
    block = 3 * 16384
    while True:
        piece = _read_full(src, block)
        if not piece:
            return
        dst.write(base64.urlsafe_b64encode(piece).rstrip(b"="))


def _armor_envelope(tmp: BinaryIO, out_path: Path, kind: str, force: bool) -> None:
    """Converte la busta binaria ``tmp`` in testo (Base64url o kg32) e la scrive in modo atomico."""
    tmp.seek(0)
    with kryptogram_v4.atomic_write(out_path, overwrite=force) as out:
        if kind == "kg32":
            tmp.seek(0, os.SEEK_END)
            if tmp.tell() > _KG32_ARMOR_LIMIT:
                raise CliError("busta troppo grande per l'armatura kg32 (massimo 8 MiB): usare il binario o --armor "
                               "base64url")
            tmp.seek(0)
            out.write(kryptogram_glyphs.armor(tmp.read(), "env").encode("utf-8"))
        else:
            _stream_base64url(tmp, out)


def _cmd_encrypt_v4(args: argparse.Namespace) -> int:
    in_path = Path(args.inp)
    if not in_path.is_file():
        raise CliError(f"il file di input '{in_path}' non esiste")
    chunk_size = _parse_size(args.chunk_size) if args.chunk_size else kryptogram_v4.CHUNK_DEFAULT
    out_path = _v4_output_path(args, in_path)
    if out_path.exists() and not args.force:
        raise CliError(f"'{out_path}' esiste gia': usare --force per sovrascrivere")
    signing_key = _read_pq_secret(args.sign_key) if args.sign_key else None
    recipients = _load_recipients(args)
    blind = bool(args.no_passphrase)
    if blind:
        if not recipients:
            raise CliError("--no-passphrase richiede almeno un destinatario (--to o --to-recovery)")
        if args.psk or args.fido2 or args.fido2_name:
            raise CliError("--no-passphrase non si combina con --psk o --fido2 (richiedono la passphrase)")
        if args.passphrase_stdin or args.new_passphrase:
            raise CliError("--no-passphrase: nessun segreto viene chiesto, --passphrase-stdin/--new-passphrase "
                           "non hanno senso")
    if args.psk and not recipients:
        raise CliError("--psk richiede almeno un destinatario (--to o --to-recovery)")
    if args.psk and (args.fido2 or args.fido2_name):
        raise CliError("--psk non si combina con --fido2: la YubiKey aprirebbe la busta con la sola passphrase, "
                       "senza identita'. Scegliere --psk (identita' E passphrase) oppure --fido2 "
                       "(passphrase E YubiKey)")
    fido2_params, unselected = _fido2_encrypt_params(args)
    passphrase = None if blind else read_passphrase(args, confirm=args.new_passphrase or _stdin_is_tty())
    alphabet_key = _resolve_alphabet_key(args) if args.glyphs else None
    profile, kdf_params = (KDFProfile.DESKTOP_VAULT, None) if blind else _kdf_selection(args.profile)

    size = in_path.stat().st_size
    orig_text: str | None = None
    memory: bytes | None = None
    if args.glyphs:
        try:
            text = in_path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            print("Avviso: il file e' binario, traslitterazione fonetica ignorata.", file=sys.stderr)
        else:
            memory = italian_to_glyphs(text, alphabet_key=alphabet_key).encode("utf-8")
            orig_text = text if args.lossless else None
            size = len(memory)
    options: dict[str, Any] = {
        "profile": profile, "kdf_params": kdf_params, "chunk_size": chunk_size, "min_pad": args.pad,
        "name": None if args.no_name else in_path.name,
        "lossless_orig_text": orig_text, "fido2": fido2_params, "signing_key": signing_key,
        "recipients": recipients, "psk": bool(args.psk),
    }

    def run(dst: BinaryIO) -> int:
        if memory is not None:
            return kryptogram_v4.encrypt_stream(io.BytesIO(memory), size, dst, passphrase, **options)
        with in_path.open("rb") as fin:
            return kryptogram_v4.encrypt_stream(fin, size, dst, passphrase, **options)

    try:
        if args.armor:
            with tempfile.TemporaryFile(dir=out_path.resolve().parent) as tmp:
                written = run(tmp)
                _armor_envelope(tmp, out_path, args.armor, args.force)
        else:
            with kryptogram_v4.atomic_write(out_path, overwrite=args.force) as out:
                written = run(out)
    except ValueError as exc:
        raise CliError(str(exc)) from exc
    n_slots = 0
    if fido2_params is not None:
        n_slots = len(fido2_params.credentials) - len(fido2_params.skipped)
        for cred in [*fido2_params.skipped, *unselected]:
            print(f"Avviso: la YubiKey '{cred.name}' NON ha ricevuto uno slot: non potra' aprire questa busta.",
                  file=sys.stderr)
    extra = (", firmata (ibrida ML-DSA-87 + ECDSA P-384)" if signing_key else "")
    extra += f", {n_slots} slot YubiKey" if fido2_params else ""
    if recipients:
        extra += f", {len(recipients)} destinatari"
        if blind:
            extra += ", nessun segreto usato (AI cieca: si apre solo con un'identita' o con il recupero)"
        elif args.psk:
            extra += ", PSK (servono identita' E passphrase)"
        elif fido2_params is None:
            extra += ", la passphrase apre la busta da sola"
    print(f"Busta KRG4 (anteprima) creata: {out_path} ({written} byte{extra})")
    return 0


def _load_recipients(args: argparse.Namespace) -> list[kem.RecipientPublicKey]:
    """Chiavi pubbliche da ``--to`` (ripetibile) e ``--to-recovery``: ``.krgpub`` binario o testo kg32."""
    paths = [*(args.to or []), *([args.to_recovery] if args.to_recovery else [])]
    keys = [kryptogram_identity.read_public_file(p) for p in paths]
    if len({k.rid for k in keys}) != len(keys):
        raise CliError("lo stesso destinatario e' indicato piu' volte")
    if len(keys) > kryptogram_v4.RECIPIENTS_MAX:
        raise CliError(f"troppi destinatari (massimo {kryptogram_v4.RECIPIENTS_MAX})")
    return keys


_URL_TO_STD = bytes.maketrans(b"-_", b"+/")


def _sniff_krg4(path: Path) -> str | None:
    """``"raw"`` (binario KRG4) o ``"base64"`` (KRG4 in Base64url/standard); ``None`` per ogni altro file."""
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
    except OSError as exc:
        raise CliError(f"Impossibile leggere '{path}': {exc.strerror or exc}") from exc
    if head.startswith(MAGIC_KRG4):
        return "raw"
    compact = b"".join(head.split())[:8]
    if _B64_HEAD_RE.fullmatch(compact):
        try:
            if base64.b64decode(compact.translate(_URL_TO_STD), validate=True).startswith(MAGIC_KRG4):
                return "base64"
        except (binascii.Error, ValueError):
            return None
    return None


def _b64_decode_piece(piece: bytes) -> bytes:
    try:
        return base64.b64decode(piece.translate(_URL_TO_STD), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CliError("Formato busta non riconosciuto (Base64 non valido)") from exc


def _stream_decode_base64(path: Path, dst: BinaryIO) -> None:
    """Decodifica Base64url/standard (anche con padding e a capo) di ``path`` su ``dst`` senza caricarlo tutto."""
    pending = b""
    with path.open("rb") as fh:
        while True:
            block = fh.read(1 << 16)
            if not block:
                break
            pending += b"".join(block.split())
            usable = len(pending) - len(pending) % 4
            piece, pending = pending[:usable], pending[usable:]
            if piece:
                dst.write(_b64_decode_piece(piece))
    pending = pending.rstrip(b"=")
    if pending:
        if len(pending) % 4 == 1:
            raise CliError("Base64 non valido: lunghezza incoerente")
        dst.write(_b64_decode_piece(pending + b"=" * (-len(pending) % 4)))


def _cmd_decrypt_v4(args: argparse.Namespace, in_path: Path, container: str, envelope: bytes | None = None) -> int:
    if args.restore_name:
        if args.outp:
            raise CliError("usare --out oppure --restore-name con --out-dir, non entrambi")
        if not args.out_dir:
            raise CliError("--restore-name richiede --out-dir DIRECTORY")
    else:
        if args.out_dir:
            raise CliError("--out-dir ha senso solo con --restore-name")
        if not args.outp:
            raise CliError("--out e' obbligatorio")
    out_path = Path(args.outp) if args.outp else None
    if out_path is not None and out_path.exists() and not args.force:
        raise CliError(f"'{out_path}' esiste gia': usare --force per sovrascrivere")
    expected = _read_pq_public(args.verify_key) if args.verify_key else None
    if is_identity_file_name(in_path.name):
        print("ATTENZIONE: questo e' il file di un'identita': decifrarlo scrive su disco la chiave segreta IN CHIARO. "
              "Per aggiornarlo usare 'kryptogram identity rewrap --name NOME'; per aprire un file cifrato verso "
              "l'identita' usare 'decrypt --identity NOME'.", file=sys.stderr)

    tmp_file: BinaryIO | None = None
    try:
        src: BinaryIO
        if envelope is not None:
            src = io.BytesIO(envelope)
        elif container == "base64":
            tmp_file = tempfile.TemporaryFile()  # noqa: SIM115 - chiuso nel finally
            _stream_decode_base64(in_path, tmp_file)
            tmp_file.seek(0)
            src = tmp_file
        else:
            src = in_path.open("rb")
        try:
            info = _peek_header(src)
            if info.psk and info.fido2:
                print("Avviso: busta PSK+FIDO2 creata da una versione precedente (combinazione oggi vietata, AUD-4). "
                      "KryptoGram la apre solo con identita' E passphrase, ma la garanzia non e' crittografica: "
                      "passphrase + YubiKey bastano a un decifratore diverso. Ricifrare senza --fido2.",
                      file=sys.stderr)
            if info.key_commit is None and args.allow_uncommitted:
                print("Avviso: busta KRG4 senza impegno sulla chiave (anteprima precedente, AUD-10): chi l'ha creata "
                      "potrebbe averla costruita per dare contenuti diversi a chiavi diverse. Ricifrare il contenuto "
                      "con 'encrypt --v4'.", file=sys.stderr)
            # firma e policy (--verify-key/--require-signature) PRIMA di chiedere qualsiasi segreto, sbloccare
            # un'identita' o derivare dal recupero: prima passata in streaming sullo stesso descrittore
            verified = kryptogram_v4.verify_envelope_signature(src, expected_signer=expected,
                                                               require_signature=args.require_signature,
                                                               allow_uncommitted=args.allow_uncommitted)
            passphrase, identities, labels = _collect_decrypt_secrets(args, info)
            try:
                alphabet_key = _resolve_alphabet_key(args) if args.glyphs else None
                return _run_decrypt_v4(args, src, out_path, expected, passphrase, alphabet_key, identities, labels,
                                       verified)
            finally:
                for secret_key in identities:  # le chiavi segrete non restano in memoria oltre l'uso (best effort)
                    secret_key.wipe()
        finally:
            src.close()
    finally:
        if tmp_file is not None:
            tmp_file.close()


def _run_decrypt_v4(
    args: argparse.Namespace,
    src: BinaryIO,
    out_path: Path | None,
    expected: pq.CompositePublicKey | None,
    passphrase: str | None,
    alphabet_key: str | None,
    identities: list[kem.RecipientSecretKey] | None = None,
    labels: list[str] | None = None,
    verified: kryptogram_v4.VerifiedSignature | None = None,
) -> int:
    src.seek(0)
    provider: PrfProvider | None = None
    head = src.read(6)
    if _envelope_needs_fido2(head) and not (identities and head[5] & kryptogram_v4.FLAG_RECIPIENTS):
        print("Questa busta richiede la YubiKey (PIN + tocco).", file=sys.stderr)
        provider = _get_provider()
    src.seek(0)

    def finalize(partial: Path, result: kryptogram_v4.V4Result) -> None:
        """Con ``orig`` (lossless) o ``--glyphs`` il file finale e' il testo originale, non i glifi."""
        orig = result.meta.get("orig")
        if isinstance(orig, str):
            partial.write_bytes(orig.encode("utf-8"))
        elif args.glyphs:
            if partial.stat().st_size > _KG32_ARMOR_LIMIT:
                raise CliError("file troppo grande per la ritraslitterazione (massimo 8 MiB)")
            try:
                text = partial.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                return
            partial.write_bytes(glyphs_to_italian(text, alphabet_key=alphabet_key).encode("utf-8"))

    target: Path | Callable[[dict[str, Any]], Path]
    partial_dir: Path | None = None
    if args.restore_name:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        partial_dir = out_dir
        base = out_dir.resolve()

        def restored_target(meta: dict[str, Any]) -> Path:
            """Risolve il nome dai metadati gia' autenticati (basename sanificato, niente sovrascrittura)."""
            name = meta.get("name")
            if not isinstance(name, str):
                raise CliError("la busta non contiene il nome originale (creata senza nome o con --no-name): "
                               "usare --out")
            try:
                safe = kryptogram_v4.sanitize_restored_name(name)
            except ValueError as exc:
                raise CliError(f"{exc}: usare --out per scegliere il nome") from exc
            dest = base / safe
            if dest.parent != base:  # difesa in profondita'
                raise CliError("nome file originale non utilizzabile: usare --out")
            if os.path.lexists(dest) and not args.force:
                raise CliError(f"'{dest}' esiste gia': usare --force per sovrascrivere")
            return dest

        target = restored_target
    else:
        assert out_path is not None  # noqa: S101  (garantito da _cmd_decrypt_v4)
        target = out_path
    result, final = kryptogram_v4.decrypt_file(
        src, target, passphrase, overwrite=args.force, partial_dir=partial_dir, finalize=finalize,
        expected_signer=expected, require_signature=args.require_signature, prf_provider=provider,
        identities=identities or (), verified=verified, allow_uncommitted=args.allow_uncommitted)
    if result.legacy_passphrase:
        print(LEGACY_PASSPHRASE_NOTICE, file=sys.stderr)
    info = "formato KRG4 (anteprima)"
    if result.signed and result.signer_pk is not None:
        fingerprint = pq.CompositePublicKey.from_bytes(result.signer_pk).fingerprint().hex()
        info += f", {result.signature_strength.message} valida (firmatario SHA3-256 {fingerprint})"
    else:
        info += ", non firmata"
    if result.fido2_cred_id is not None:
        info += ", YubiKey verificata"
    print(f"File decifrato: {final} ({final.stat().st_size} byte, {info})")
    if getattr(args, "verbose", False):
        print(f"Aperta con: {_describe_opening(result, labels or [])}", file=sys.stderr)
    return 0


def _describe_opening(result: kryptogram_v4.V4Result, labels: list[str]) -> str:
    if result.opened_with == "identity" and result.identity_index is not None:
        who = labels[result.identity_index] if result.identity_index < len(labels) else "identita'"
        return f"{who} (destinatario n. {(result.recipient_slot or 0) + 1})"
    return {"pass-slot": "passphrase (slot PASS_SLOT)", "fido2": "passphrase + YubiKey",
            "passphrase": "passphrase"}.get(result.opened_with or "", "sconosciuto")


def _peek_header(src: BinaryIO) -> kryptogram_v4.V4Info:
    """Legge e valida (senza crittografia) intestazione e TLV: serve a sapere quali segreti chiedere."""
    src.seek(0)
    fixed = _read_full(src, kryptogram_v4.FIXED_HEADER_LEN)
    if len(fixed) < kryptogram_v4.FIXED_HEADER_LEN:
        raise CliError("busta KRG4 troppo corta")
    ext_len = int.from_bytes(fixed[54:58], "big")
    if ext_len > kryptogram_v4.EXT_MAX:
        raise CliError("busta KRG4 non valida: blocco estensioni troppo grande")
    info = kryptogram_v4.inspect_header(fixed + _read_full(src, ext_len))
    src.seek(0, os.SEEK_END)
    file_size = src.tell()
    src.seek(0)
    if file_size < info.prefix_len:
        raise CliError("busta KRG4 troncata")
    try:  # dimensione coerente con chunk_size: prima di chiedere segreti o sbloccare identita' (Argon2id)
        kryptogram_v4.stream_layout(info, file_size)
    except ValueError as exc:
        raise CliError(str(exc)) from exc
    return info


def _collect_recovery_secret(args: argparse.Namespace) -> bytearray:
    """Chiede le quote codex32 (getpass; stdin solo con ``--passphrase-stdin``; oppure ``--shares-file``) e
    restituisce il segreto di recupero. Il segreto non viene mai stampato."""
    shares_file = getattr(args, "shares_file", None)
    try:
        if shares_file:
            texts = kryptogram_recovery.read_shares_file(Path(shares_file))
        else:
            allow = bool(getattr(args, "passphrase_stdin", False))
            interactive = _stdin_is_tty()
            texts = []
            needed = 1
            while len(texts) < needed:
                attempts = 0
                while True:
                    line = _read_secret_line(f"Quota di recupero {len(texts) + 1}: ", allow)
                    try:
                        share = kryptogram_recovery.parse_share(line)
                    except kryptogram_recovery.Codex32Error as exc:
                        attempts += 1
                        if interactive and attempts < 3:
                            print(f"Quota non valida: {exc}. Riprova.", file=sys.stderr)
                            continue
                        raise CliError(f"quota {len(texts) + 1}: {exc}") from exc
                    break
                texts.append(line)
                if len(texts) == 1:
                    needed = max(share.threshold, 1)
        return bytearray(kryptogram_recovery.combine_strings(texts).seed)
    except kryptogram_recovery.RecoveryError as exc:
        raise CliError(str(exc)) from exc


def _print_notice(text: str) -> None:
    print(text, file=sys.stderr)


def _collect_decrypt_secrets(
    args: argparse.Namespace, info: kryptogram_v4.V4Info
) -> tuple[str | None, list[kem.RecipientSecretKey], list[str]]:
    """Segreti da chiedere in base alla busta e alle opzioni. Ordine: identita' (nell'ordine di ``--identity``),
    quote di recupero, passphrase della busta. Restituisce ``(passphrase, identita', etichette)``."""
    names: list[str] = list(args.identity or [])
    use_recovery = bool(args.recovery)
    recipients_mode = bool(info.flags & kryptogram_v4.FLAG_RECIPIENTS)
    if (names or use_recovery) and not recipients_mode:
        raise CliError("--identity/--recovery valgono solo per le buste con destinatari: questa si apre con la "
                       "passphrase")
    if not recipients_mode:
        return read_passphrase(args), [], []
    if not names and not use_recovery:
        if not info.has_pass_slot and not info.slots:
            raise CliError("questa busta si apre solo con un'identita' (--identity NOME) o con il recupero "
                           "(--recovery): non ha slot passphrase")
        return read_passphrase(args), [], []
    identities: list[kem.RecipientSecretKey] = []
    labels: list[str] = []
    try:
        for name in dict.fromkeys(names):
            try:
                uses_fido2 = kryptogram_identity.identity_uses_fido2(name)
            except kryptogram_identity.IdentityError as exc:
                raise CliError(str(exc)) from exc
            id_pass = _read_secret_line(f"Passphrase dell'identita' '{name}': ", bool(args.passphrase_stdin))
            if not id_pass:
                raise CliError("Passphrase vuota non ammessa")
            provider = _get_provider() if uses_fido2 else None
            if uses_fido2:
                print("Questa identita' richiede la YubiKey (PIN + tocco).", file=sys.stderr)
            identities.append(kryptogram_identity.load_identity(name, id_pass, provider, notice=_print_notice))
            labels.append(f"identita' '{name}'")
        if use_recovery:
            secret = _collect_recovery_secret(args)
            try:
                identities.append(kem.recovery_keypair(secret)[0])
            finally:
                wipe(secret)
            labels.append("recupero (quote codex32)")
        passphrase = read_passphrase(args) if info.psk else None
    except BaseException:
        for secret_key in identities:
            secret_key.wipe()
        raise
    return passphrase, identities, labels


# --------------------------------------------------------------------------------------
# Identita' a chiave pubblica
# --------------------------------------------------------------------------------------
def _write_public(path: Path, data: bytes, force: bool) -> None:
    try:
        with kryptogram_v4.atomic_write(path, overwrite=force) as out:
            out.write(data)
    except FileExistsError as exc:
        raise CliError(f"'{path}' esiste gia': usare --force per sovrascrivere") from exc
    try:
        os.chmod(path, 0o644)  # chiave pubblica: leggibile da altri
    except OSError:
        pass


def _public_output(pk: kem.RecipientPublicKey, args: argparse.Namespace) -> None:
    """Scrive la chiave pubblica su ``--out`` (binaria, o testo con ``--armor``) oppure l'armatura su stdout."""
    armored = kryptogram_identity.armor_public(pk).encode("utf-8")
    if args.outp:
        _write_public(Path(args.outp), armored if args.armor else pk.to_bytes(), args.force)
        print(f"Chiave pubblica scritta: {args.outp}")
    elif args.armor:
        sys.stdout.write(armored.decode("utf-8"))
    else:
        raise CliError("--out e' obbligatorio per il binario (oppure usare --armor kg32 per stampare il testo)")


def _cmd_identity_rewrap(args: argparse.Namespace) -> int:
    """Ricifra un ``.krgid`` nel formato attuale, tutto in memoria (AUD2-2)."""
    name = kryptogram_identity.check_identity_name(args.name)
    current = kryptogram_identity.identity_credentials(name, CredentialStore().load())
    fido2_params, _ = _fido2_encrypt_params(args)
    provider = fido2_params.provider if fido2_params is not None else (_get_provider() if current else None)
    if fido2_params is None and current and provider is not None:  # stesse YubiKey di prima
        fido2_params = Fido2EncryptParams(provider, current, confirm=_confirm_insert if len(current) > 1 else None)
    if current:
        print("Questa identita' richiede la YubiKey (PIN + tocco): una volta per aprirla e una per ogni chiavetta da "
              "mantenere.", file=sys.stderr)
    profile, kdf_params = _kdf_selection(args.profile) if args.profile else (None, None)
    passphrase = _read_secret_line(f"Passphrase dell'identita' '{name}' (resta la stessa): ",
                                   bool(args.passphrase_stdin))
    if not passphrase:
        raise CliError("Passphrase vuota non ammessa")
    result = kryptogram_identity.rewrap_identity(name, passphrase, provider if current else None, fido2_params,
                                                 profile=profile, kdf_params=kdf_params, backup=args.backup)
    before = "gia' presente" if result.had_commitment else "aggiunto"
    form = ", passphrase ora in forma normalizzata NFC" if result.legacy_passphrase else ""
    print(f"Identita' '{name}' ricifrata e verificata (impegno sulla chiave: {before}{form}).")
    print(f"  chiave pubblica invariata, rid (SHA3-256): {result.public_key.rid.hex()}")
    if fido2_params is not None:
        kept = {(c.rp_id, c.cred_id) for c in fido2_params.credentials}
        for cred in current:
            if (cred.rp_id, cred.cred_id) not in kept:
                print(f"Avviso: la YubiKey '{cred.name}' NON apre piu' questa identita'.", file=sys.stderr)
    if result.backup is not None:
        print(f"  busta precedente (cifrata): {result.backup.name}")
    print("Avviso: le copie vecchie del file .krgid (altri dischi, backup) si aprono ancora: sostituiscile con quella "
          "nuova dopo aver provato 'decrypt --identity'.", file=sys.stderr)
    return 0


def cmd_identity(args: argparse.Namespace) -> int:
    sub = args.identity_cmd
    if sub == "new":
        name = kryptogram_identity.check_identity_name(args.name)
        base = kryptogram_identity.identities_dir()
        if (base / f"{name}{kryptogram_identity.KRGID_SUFFIX}").exists():
            raise CliError(f"l'identita' '{name}' esiste gia' (non si sovrascrive)")
        fido2_params, _ = _fido2_encrypt_params(args)
        passphrase = read_passphrase(args, confirm=args.new_passphrase or _stdin_is_tty())
        profile, kdf_params = _kdf_selection(args.profile)
        pk = kryptogram_identity.create_identity(name, passphrase, fido2_params, profile=profile, kdf_params=kdf_params)
        print(f"Identita' '{name}' creata in {base}")
        print(f"  segreta (cifrata, 0600): {name}{kryptogram_identity.KRGID_SUFFIX}\n"
              f"  pubblica (da condividere): {name}{kryptogram_identity.KRGPUB_SUFFIX}")
        print(kryptogram_identity.describe_public(pk))
        print("Avviso: senza la passphrase (e la YubiKey, se usata) la chiave segreta non si recupera. Conserva una "
              "copia di .krgid e valuta anche il destinatario di recupero ('identity from-recovery').", file=sys.stderr)
        return 0
    if sub == "list":
        items = kryptogram_identity.list_identities()
        if not items:
            print(f"Nessuna identita' in {kryptogram_identity.identities_dir()}")
            return 0
        print(f"Identita' in {kryptogram_identity.identities_dir()}:")
        for item in items:
            rid = ((item.rid.hex() if getattr(args, "full", False) else item.rid.hex()[:16] + "...")
                   if item.rid else "(chiave pubblica mancante)")
            print(f"  {item.name:<24} rid {rid}{'  YubiKey' if item.fido2 else ''}")
        return 0
    if sub == "export":
        pk = kryptogram_identity.load_public(args.name)
        _public_output(pk, args)
        return 0
    if sub == "rewrap":
        return _cmd_identity_rewrap(args)
    if sub == "from-recovery":
        secret = _collect_recovery_secret(args)
        try:
            pk = kryptogram_identity.public_from_recovery(secret)
        except kryptogram_identity.IdentityError as exc:
            raise CliError(str(exc)) from exc
        finally:
            wipe(secret)
        if args.outp:
            _public_output(pk, args)
        else:
            args.armor = "kg32"
            print(kryptogram_identity.describe_public(pk), file=sys.stderr)
            _public_output(pk, args)
        return 0
    raise CliError("sottocomando identity sconosciuto")  # pragma: no cover


def cmd_fido2(args: argparse.Namespace) -> int:
    store = CredentialStore()
    if args.fido2_cmd == "list":
        creds = store.load()
        if not creds:
            print("Nessuna YubiKey registrata.")
            return 0
        print("NOME\tRP_ID\tCREATA\tID CREDENZIALE")
        for c in creds:
            print(f"{c.name}\t{c.rp_id}\t{c.created}\t{b64u_encode(c.cred_id)[:16]}...")
        return 0
    if args.fido2_cmd == "import":
        return _fido2_import(store, args)
    if args.fido2_cmd == "export":
        return _fido2_export(store, args)
    if args.fido2_cmd == "remove":
        removed = store.remove(args.name)
        print(f"Credenziale '{removed.name}' rimossa dall'elenco locale. La credenziale resta sulla chiavetta; "
              "le buste create con essa continuano a richiederla.")
        return 0
    # enroll
    if any(c.name == args.name for c in store.load()):
        raise CliError(f"esiste gia' una credenziale di nome '{args.name}'")
    provider = _get_provider()
    print("Registrazione: collega la YubiKey; serviranno PIN e tocco.", file=sys.stderr)
    cred = provider.enroll(args.rp_id, args.name)
    store.add(cred)
    print(f"YubiKey '{cred.name}' registrata (rp_id {cred.rp_id}, credenziale {b64u_encode(cred.cred_id)[:16]}...).")
    if len(store.load()) < 2:
        print("Registra anche una chiave di riserva con un altro nome e cifra con entrambe collegate.")
    return 0


def _fido2_import(store: CredentialStore, args: argparse.Namespace) -> int:
    path = Path(args.file)
    try:
        with path.open("rb") as fh:
            raw = fh.read(DESCRIPTOR_MAX_BYTES + 1)
    except OSError as exc:
        raise CliError(f"Impossibile leggere '{path}': {exc.strerror or exc}") from exc
    try:
        cred = parse_credential_descriptor(raw.decode("utf-8"), args.name)
    except UnicodeDecodeError as exc:
        raise CliError(f"'{path}' non e' un descrittore valido (UTF-8 atteso)") from exc
    existing = store.load()
    if any(c.rp_id == cred.rp_id and c.cred_id == cred.cred_id for c in existing):
        raise CliError("credenziale gia' registrata (stesso rp_id e stesso ID credenziale)")
    if any(c.name == cred.name for c in existing):
        hint = "scegline un altro con --name" if args.name else "usa --name per importarla con un altro nome"
        raise CliError(f"esiste gia' una credenziale di nome '{cred.name}': {hint}")
    store.add(cred)
    print(f"Credenziale '{cred.name}' importata (rp_id {cred.rp_id}, credenziale {b64u_encode(cred.cred_id)[:16]}..., "
          f"creata {cred.created}).")
    print("Per cifrare con questa credenziale la chiavetta corrispondente deve essere collegata: se e' assente "
          "la busta non riceve il suo slot.")
    print(f"La CLI valutera' il PRF con origine {origin_for_rp_id(cred.rp_id)}; la chiavetta chiedera' PIN e tocco.")
    return 0


def _fido2_export(store: CredentialStore, args: argparse.Namespace) -> int:
    text = credential_descriptor(store.get(args.name))
    if args.out:
        _write_private(Path(args.out), text.encode("utf-8"), args.force)
        print(f"Descrittore della credenziale '{args.name}' scritto in {args.out} (dati non segreti).")
    else:
        sys.stdout.write(text)
    return 0


def _print_scan_summary(entries: list[ScanEntry]) -> None:
    counts: dict[str, int] = {}
    for e in entries:
        counts[e.risk or "n/d"] = counts.get(e.risk or "n/d", 0) + 1
    print("Riepilogo: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        entries = scan_paths(args.paths)
    except ToolError as exc:
        raise CliError(str(exc)) from exc
    if args.json:
        print(json.dumps([e.to_dict() for e in entries], ensure_ascii=False, indent=2))
        return 0
    if not entries:
        print("Nessun file trovato.")
        return 0
    print(format_scan_table(entries))
    _print_scan_summary(entries)
    return 0


def _ask_yes_no(question: str) -> bool:
    print(question, end=" ", file=sys.stderr, flush=True)
    return sys.stdin.readline().strip().lower() in ("s", "si", "y", "yes")


def cmd_migrate(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir) if args.out_dir else None
    to_v4 = args.to == "v4"
    if args.chunk_size and not to_v4:
        raise CliError("--chunk-size richiede --to v4")
    chunk_size = _parse_size(args.chunk_size) if args.chunk_size else kryptogram_v4.CHUNK_DEFAULT
    signing_key: bytes | None = None
    pq_key: pq.CompositeSecretKey | None = None
    if args.sign_key:
        if to_v4:
            pq_key = _read_pq_secret(args.sign_key)
        else:
            signing_key = _read_hex_key(args.sign_key, "chiave di firma")
    jobs: list[tuple[Path, Path | None]] = []
    for raw in args.paths:
        top = Path(raw)
        try:
            files = list(iter_files([top]))
        except ToolError as exc:
            raise CliError(str(exc)) from exc
        jobs += [(f, top if top.is_dir() else None) for f in files]
    candidates: list[tuple[Path, Path | None, str]] = []
    skipped = 0
    for path, root in jobs:
        entry = scan_file(path)
        if entry.kind in (MIGRATABLE_TO_V4 if to_v4 else MIGRATABLE_KINDS):
            candidates.append((path, root, entry.kind))
        else:
            skipped += 1
            if entry.kind == KIND_NXS2_WEB:
                print(f"SALTATO {path}: {entry.note}")
            elif root is None:
                print(f"SALTATO {path}: {entry.kind}, nessuna migrazione necessaria o possibile ({entry.note})")
    migrated = failed = 0
    if candidates:
        fido2_params, unselected = _fido2_encrypt_params(args)
        for cred in unselected:
            print(f"Avviso: la YubiKey '{cred.name}' NON riceve uno slot nelle nuove buste.", file=sys.stderr)
        profile, kdf_params = _kdf_selection(args.profile)
        provider = fido2_params.provider if fido2_params is not None else None
        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
        cached: str | None = None
        for index, (path, root, _kind) in enumerate(candidates):
            target = migrated_name(path, out_dir, root, ".krg" if to_v4 else ".nxs3")
            if target.exists() and not args.force:
                print(f"ERRORE  {path}: '{target}' esiste gia' (usare --force); originale intatto")
                failed += 1
                continue
            try:
                passphrase = cached if cached is not None else read_passphrase(args)
                if args.reuse_passphrase and cached is None:
                    cached = passphrase
                raw = path.read_bytes()
                envelope, container = decode_text_or_raw(raw)
                target.parent.mkdir(parents=True, exist_ok=True)
                if to_v4:
                    src_provider = provider
                    if src_provider is None and _envelope_needs_fido2(envelope):
                        print("Questa busta richiede la YubiKey (PIN + tocco).", file=sys.stderr)
                        src_provider = provider = _get_provider()
                    v4_kw: dict[str, Any] = {
                        "kdf_params": kdf_params, "profile": profile, "min_pad": args.pad, "chunk_size": chunk_size,
                        "signing_key": pq_key, "fido2": fido2_params, "prf_provider": src_provider,
                    }
                    if container == "raw":
                        # KRG4 direttamente su <target>.partial (0600), poi rinomina atomica; a errore nessun file.
                        try:
                            with kryptogram_v4.atomic_write(target, overwrite=args.force) as out:
                                migrate_to_v4_stream(envelope, passphrase, out, **v4_kw)
                        except FileExistsError as exc:
                            raise CliError(f"'{target}' esiste gia': usare --force per sovrascrivere") from exc
                    else:
                        buf = io.BytesIO()  # armatura testuale: la busta cifrata va codificata prima di scriverla
                        migrate_to_v4_stream(envelope, passphrase, buf, **v4_kw)
                        try:
                            with kryptogram_v4.atomic_write(target, overwrite=args.force) as out:
                                out.write(encode_envelope_text(buf.getvalue()))
                        except FileExistsError as exc:
                            raise CliError(f"'{target}' esiste gia': usare --force per sovrascrivere") from exc
                else:
                    new = migrate_envelope(envelope, passphrase, kdf_params=kdf_params, profile=profile,
                                           min_pad=args.pad, signing_key=signing_key, fido2=fido2_params,
                                           prf_provider=provider)
                    _write_private(target, new if container == "raw" else encode_envelope_text(new), args.force)
            except AuthenticationError:
                print(f"ERRORE  {path}: passphrase errata o file alterato; originale intatto")
                failed += 1
                continue
            except (EnvelopeError, ToolError, OSError, Fido2Error, ValueError, RuntimeError, CliError) as exc:
                print(f"ERRORE  {path}: {exc}; originale intatto")
                failed += 1
                continue
            migrated += 1
            print(f"OK      {path} -> {target} (verificato byte per byte)")
            if (index == 0 and len(candidates) > 1 and not args.reuse_passphrase and _stdin_is_tty()
                    and _ask_yes_no("Riutilizzare questa passphrase per i file successivi? [s/N]")):
                cached = passphrase
    print(f"Migrazione: {migrated} migrati, {failed} falliti, {skipped} saltati. "
          "Gli originali NON sono stati modificati ne' cancellati: eliminali tu dopo aver controllato.")
    return 1 if failed else 0


def cmd_passgen(args: argparse.Namespace) -> int:
    n = args.words
    if n is None:
        n = words_for_bits(args.min_bits) if args.min_bits else DEFAULT_WORDS
    elif n < 1:
        raise CliError("--words deve essere almeno 1")
    elif args.min_bits and entropy_bits(n) < args.min_bits:
        raise CliError(f"{n} parole danno {entropy_bits(n)} bit, meno di --min-bits {args.min_bits}: "
                       f"servono almeno {words_for_bits(args.min_bits)} parole")
    if n > 64:
        raise CliError("--words: massimo 64")
    passphrase = " ".join(generate_words(n))
    print(passphrase)
    _print_entropy(n, "CSPRNG del sistema operativo")
    if args.show_glyphs:
        print(f"Glifi (solo visivo, NON fanno parte della passphrase): {glyph_view(passphrase)}", file=sys.stderr)
    return 0


def _print_entropy(n: int, source: str) -> None:
    bits = entropy_bits(n)
    print(f"Entropia: {bits} bit ({n} parole x {BITS_PER_WORD} bit, lista fissa di 8192 parole, {source}).",
          file=sys.stderr)
    if bits < 80:
        print("Avviso: sotto 80 bit la passphrase e' debole contro attacchi offline; usare 7 parole o piu'.",
              file=sys.stderr)


def cmd_dice(args: argparse.Namespace) -> int:
    n = args.words
    if not 1 <= n <= 64:
        raise CliError("--words deve essere tra 1 e 64")
    reject_pct = 100 * (DICE_SPACE - DICE_LIMIT) / DICE_SPACE
    print(f"Per ogni parola servono {DICE_PER_WORD} tiri di un dado a 6 facce (digita le {DICE_PER_WORD} cifre, "
          f"poi Invio). I {DICE_PER_WORD} tiri formano un numero in base 6 (0..{DICE_SPACE - 1}); se e' >= "
          f"{DICE_LIMIT} viene scartato e si ritira (~{reject_pct:.1f}%), per non introdurre bias.", file=sys.stderr)

    def read_rolls(k: int, attempt: int) -> str:
        suffix = " (nuovi tiri)" if attempt > 1 else ""
        prompt = f"Parola {k}/{n}{suffix}, {DICE_PER_WORD} tiri (1-6): "
        while True:
            line = "".join(_read_secret_line(prompt, args.rolls_stdin).split())
            if len(line) == DICE_PER_WORD and set(line) <= set("123456"):
                return line
            print(f"Servono esattamente {DICE_PER_WORD} cifre da 1 a 6; riprova.", file=sys.stderr)

    def on_reject(_: str) -> None:
        print("Valore scartato (fuori dall'intervallo equo): tira di nuovo i dadi per questa parola.", file=sys.stderr)

    print(" ".join(dice_words(n, read_rolls, on_reject)))
    _print_entropy(n, "tiri di dado fisici")
    return 0


def cmd_calibrate(args: argparse.Namespace) -> int:
    try:
        check_profile_name(args.name)
        if args.max_mib < 8:
            raise CliError("--max-mib: minimo 8")
        print("Calibrazione Argon2id in corso (alcune derivazioni reali, puo' richiedere una o due minuti)...",
              file=sys.stderr, flush=True)
        cal = calibrate(args.target_seconds, args.max_mib * 1024)
        path = save_profile(args.name, cal.params, target_seconds=args.target_seconds, measured_seconds=cal.seconds)
    except ToolError as exc:
        raise CliError(str(exc)) from exc
    p = cal.params
    print(f"Profilo '{args.name}': m={p.m_cost_kib // 1024} MiB ({p.m_cost_kib} KiB), t={p.t_cost}, "
          f"p={p.parallelism}; ~{cal.seconds:.2f} s su questo computer (obiettivo {args.target_seconds} s).")
    if cal.note:
        print(f"Nota: {cal.note}")
    print(f"Salvato in {path}. Uso: kryptogram encrypt --profile {args.name} ...")
    print("Per decifrare altrove servono la stessa memoria e un tempo analogo: su telefoni scegliere un --max-mib "
          "prudente (es. 64) o il profilo 'mobile'.")
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    prefix = str(args.outp)
    if args.pq:
        sk_path, pk_path = Path(prefix + ".pqsk"), Path(prefix + ".pqpk")
        if not args.force and (sk_path.exists() or pk_path.exists()):
            raise CliError(f"'{sk_path}' o '{pk_path}' esistono gia': usare --force per sovrascrivere")
        pq_sk, pq_pk = pq.generate_keypair()
        _write_private(sk_path, pq_sk.to_bytes().hex().encode("ascii") + b"\n", args.force)
        _write_private(pk_path, pq_pk.to_bytes().hex().encode("ascii") + b"\n", args.force)
        print(f"Chiavi composite ML-DSA-87 + ECDSA P-384 create: {sk_path} (SEGRETA, 0600), {pk_path}")
        print(f"Impronta della chiave pubblica (SHA3-256): {pq_pk.fingerprint().hex()}")
        print("Uso: kryptogram encrypt --v4 --sign-key PREFIX.pqsk ...; "
              "kryptogram decrypt --verify-key PREFIX.pqpk ...")
        return 0
    pk, sk = generate_ed25519_keypair()
    sk_path, pk_path = Path(prefix + ".sk"), Path(prefix + ".pk")
    if not args.force and (sk_path.exists() or pk_path.exists()):
        raise CliError(f"'{sk_path}' o '{pk_path}' esistono gia': usare --force per sovrascrivere")
    _write_private(sk_path, sk.hex().encode("ascii") + b"\n", args.force)
    _write_private(pk_path, pk.hex().encode("ascii") + b"\n", args.force)
    print(f"Chiavi Ed25519 create: {sk_path} (SEGRETA, 0600), {pk_path}")
    print(f"Chiave pubblica: {pk.hex()}")
    print(f"Nota: {pq.SignatureStrength.LEGACY_ED25519.message}. Per le nuove firme usare "
          "'kryptogram keygen --pq' con 'encrypt --v4'.", file=sys.stderr)
    return 0


def cmd_transliterate(args: argparse.Namespace) -> int:
    if not args.text:
        raise CliError("specificare --text per la traslitterazione")
    key = _resolve_alphabet_key(args)
    convert = glyphs_to_italian if args.reverse else italian_to_glyphs
    print(convert(args.text, alphabet_key=key))
    return 0


# --------------------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------------------
def _add_stdin_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument("--passphrase-stdin", action="store_true",
                   help="Legge i segreti da stdin non interattivo (una riga ciascuno); senza questa opzione "
                        "si leggono solo dal terminale")


def _add_alphabet_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--alphabet-key", type=str, default=None,
                   help="Chiave alfabeto dinamico (SCONSIGLIATA: visibile in history/ps)")
    p.add_argument("--alphabet-key-file", default=None, help="File con la chiave alfabeto dinamico")
    p.add_argument("--alphabet-key-prompt", action="store_true", help="Chiede la chiave alfabeto in modo interattivo")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kryptogram",
        description="KryptoGram v1.1 - cifratura a passphrase NXS3 (Argon2id + XChaCha20-Poly1305, firme Ed25519)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    enc = sub.add_parser("encrypt", help="Cifra un file in busta NXS3 (con --v4: KRG4, anteprima)")
    enc.add_argument("--in", dest="inp", required=True, help="File sorgente")
    enc.add_argument("--out", dest="outp", default=None,
                     help="File busta generato (con --v4 --anonymize: cartella di destinazione, opzionale)")
    enc.add_argument("--v4", action="store_true",
                     help="ANTEPRIMA: scrive il formato KRG4 (streaming a blocchi, padding Padme, nome cifrato, "
                          "firma ibrida post-quantum); uscita binaria salvo --armor. Default resta NXS3")
    enc.add_argument("--chunk-size", default=None, metavar="N",
                     help="Solo --v4: dimensione dei blocchi, potenza di 2 tra 4096 e 16M (es. 64k, 1m; default 1m)")
    enc.add_argument("--anonymize", action="store_true",
                     help="Solo --v4: nome del file di uscita casuale (<hex>.krg); il nome vero resta cifrato nei "
                          "metadati (ripristino con 'decrypt --restore-name')")
    enc.add_argument("--no-name", action="store_true", help="Solo --v4: non salva il nome originale nei metadati")
    enc.add_argument("--armor", nargs="?", const="base64url", choices=["base64url", "kg32"], default=None,
                     help="Solo --v4: scrive testo (base64url, default se senza valore, oppure armatura kg32) "
                          "anziche' binario")
    enc.add_argument("--pad", type=int, default=4096, help="Padding minimo (potenza di 2 >= 256, default 4096)")
    enc.add_argument("--profile", default="desktop", metavar="NOME",
                     help="Profilo KDF Argon2id: desktop (default), mobile o un profilo salvato con 'calibrate'")
    enc.add_argument("--glyphs", action="store_true", help="Traslittera in glifi KryptoGram prima di cifrare")
    _add_legacy_glyphs_alias(enc)
    enc.add_argument("--lossless", action=argparse.BooleanOptionalAction, default=True,
                     help="Con --glyphs conserva il testo originale nella busta (default; --no-lossless per "
                          "disattivare)")
    _add_alphabet_args(enc)
    enc.add_argument("--sign-key", default=None,
                     help="File con il seed Ed25519 (esadecimale, NXS3) oppure, con --v4, la chiave segreta "
                          "composita PREFIX.pqsk (creata dal comando keygen) per firmare la busta")
    enc.add_argument("--fido2", action="store_true",
                     help="Secondo fattore YubiKey: tutte le chiavi registrate (vedi 'fido2 enroll')")
    enc.add_argument("--fido2-name", action="append", default=[], metavar="NAME",
                     help="Usa solo la YubiKey registrata con questo nome (ripetibile; implica --fido2)")
    enc.add_argument("--to", action="append", default=[], metavar="PUBFILE",
                     help="Solo --v4: cifra verso questa chiave pubblica (.krgpub o testo kg32; ripetibile, 1..16). "
                          "Con la passphrase questa apre la busta da sola; senza --no-passphrase la passphrase e' "
                          "chiesta")
    enc.add_argument("--to-recovery", default=None, metavar="PUBFILE",
                     help="Solo --v4: aggiunge il destinatario di recupero (da 'identity from-recovery')")
    enc.add_argument("--no-passphrase", action="store_true",
                     help="Solo --v4, con --to: nessun segreto richiesto (modalita' 'AI cieca': la busta si apre solo "
                          "con un'identita' o con il recupero)")
    enc.add_argument("--psk", action="store_true",
                     help="Solo --v4, con --to: la chiave dei destinatari e' legata alla passphrase (per aprire "
                          "servono identita' E passphrase). Non si combina con --fido2")
    enc.add_argument("--new-passphrase", action="store_true",
                     help="Chiede conferma anche da stdin (da terminale la conferma e' sempre chiesta)")
    _add_stdin_arg(enc)
    enc.add_argument("--raw-binary", action="store_true",
                     help="Scrive binario anziche' Base64url (con --v4 l'uscita e' gia' binaria)")
    enc.add_argument("--force", action="store_true", help="Sovrascrive il file di output se esiste")
    enc.add_argument("--pq", action="store_true", help=argparse.SUPPRESS)

    dec = sub.add_parser("decrypt", help="Decifra una busta NXS3, KRG4 (anteprima) o legacy NXS2/NEXA1")
    dec.add_argument("--in", dest="inp", required=True, help="File busta (binario, Base64url o armatura kg32)")
    dec.add_argument("--out", dest="outp", default=None, help="File decifrato")
    dec.add_argument("--restore-name", action="store_true",
                     help="Solo KRG4: scrive il file con il nome originale (da meta.name, sanificato) in --out-dir")
    dec.add_argument("--out-dir", default=None, metavar="DIR", help="Cartella di uscita per --restore-name")
    dec.add_argument("--glyphs", action="store_true", help="Ritraslittera da glifi KryptoGram a testo")
    _add_legacy_glyphs_alias(dec)
    _add_alphabet_args(dec)
    dec.add_argument("--verify-key", default=None,
                     help="File con la chiave pubblica attesa (esadecimale): Ed25519 per NXS3, PREFIX.pqpk per KRG4")
    dec.add_argument("--require-signature", action="store_true", help="Rifiuta buste non firmate")
    dec.add_argument("--allow-uncommitted", action="store_true",
                     help="Solo KRG4: apre anche le buste di un'anteprima precedente, senza impegno sulla chiave "
                          "(AUD-10), per recuperarne il contenuto e ricifrarlo")
    dec.add_argument("--identity", action="append", default=[], metavar="NOME",
                     help="Solo KRG4 con destinatari: apre con questa identita' (ripetibile; la passphrase di "
                          "ognuna e' chiesta in ordine)")
    dec.add_argument("--recovery", action="store_true",
                     help="Solo KRG4 con destinatari: apre con le quote di recupero codex32 (chieste dopo le "
                          "identita'; la chiave e' derivata solo in memoria)")
    dec.add_argument("--shares-file", default=None, metavar="FILE", help="Con --recovery: legge le quote da un file")
    dec.add_argument("-v", "--verbose", action="store_true", help="Indica con quale slot e' stata aperta la busta")
    _add_stdin_arg(dec)
    dec.add_argument("--force", action="store_true", help="Sovrascrive il file di output se esiste")

    idn = sub.add_parser("identity", help="Identita' a chiave pubblica (KEM ibrido ML-KEM-1024 + P-384)")
    isub = idn.add_subparsers(dest="identity_cmd", required=True)
    inew = isub.add_parser("new", help="Crea un'identita' (NOME.krgid cifrato + NOME.krgpub)")
    inew.add_argument("--name", required=True, help="Nome dell'identita' (lettere, cifre, . _ -)")
    inew.add_argument("--fido2", action="store_true", help="Proteggi la chiave segreta anche con la YubiKey")
    inew.add_argument("--fido2-name", action="append", default=[], metavar="NAME",
                      help="Solo questa YubiKey registrata (ripetibile; implica --fido2)")
    inew.add_argument("--profile", default="desktop", metavar="NOME", help="Profilo KDF Argon2id")
    inew.add_argument("--new-passphrase", action="store_true", help="Chiede conferma anche da stdin")
    _add_stdin_arg(inew)
    ilist = isub.add_parser("list", help="Elenca le identita' (nome, rid, YubiKey)")
    ilist.add_argument("--full", action="store_true",
                       help="Mostra il rid completo (64 esadecimali), da usare come 'recipient_rid' nel server MCP")
    iex = isub.add_parser("export", help="Esporta la chiave pubblica di un'identita'")
    iex.add_argument("--name", required=True, help="Nome dell'identita'")
    iex.add_argument("--armor", nargs="?", const="kg32", choices=["kg32"], default=None,
                     help="Testo kg32 (HRP kgpk) anziche' binario; senza --out va su stdout")
    iex.add_argument("--out", dest="outp", default=None, help="File di destinazione")
    iex.add_argument("--force", action="store_true", help="Sovrascrive il file se esiste")
    irw = isub.add_parser("rewrap", help="Ricifra NOME.krgid nel formato attuale (impegno sulla chiave, passphrase "
                                         "normalizzata) senza mai scrivere la chiave segreta in chiaro")
    irw.add_argument("--name", required=True, help="Nome dell'identita'")
    irw.add_argument("--backup", action="store_true",
                     help="Conserva la busta precedente, sempre cifrata, in NOME.krgid.bak")
    irw.add_argument("--profile", default=None, metavar="NOME",
                     help="Profilo KDF Argon2id (default: gli stessi parametri del file)")
    irw.add_argument("--fido2", action="store_true",
                     help="Slot per tutte le YubiKey registrate (default: le stesse che la aprono ora)")
    irw.add_argument("--fido2-name", action="append", default=[], metavar="NAME",
                     help="Solo questa YubiKey registrata (ripetibile; implica --fido2)")
    _add_stdin_arg(irw)
    ifr = isub.add_parser("from-recovery", help="Ricava dalle quote codex32 la chiave PUBBLICA di recupero "
                                                "(il segreto non viene mai stampato ne' salvato)")
    ifr.add_argument("--shares-file", default=None, metavar="FILE", help="Legge le quote da un file")
    ifr.add_argument("--armor", nargs="?", const="kg32", choices=["kg32"], default=None,
                     help="Con --out: scrive testo kg32 anziche' binario")
    ifr.add_argument("--out", dest="outp", default=None, help="File .krgpub (default: armatura kg32 su stdout)")
    ifr.add_argument("--force", action="store_true", help="Sovrascrive il file se esiste")
    _add_stdin_arg(ifr)

    fd = sub.add_parser("fido2", help="Gestione YubiKey / chiavi FIDO2 (secondo fattore)")
    fsub = fd.add_subparsers(dest="fido2_cmd", required=True)
    fe = fsub.add_parser("enroll", help="Registra una chiave FIDO2 (PIN + tocco)")
    fe.add_argument("--name", required=True, help="Nome della credenziale (es. principale, riserva)")
    fe.add_argument("--rp-id", default=DEFAULT_RP_ID, help=f"RP ID (default {DEFAULT_RP_ID})")
    fsub.add_parser("list", help="Elenca le chiavi registrate (nome, rp_id, data, ID)")
    fi = fsub.add_parser("import", help="Importa una credenziale registrata dal browser (descrittore JSON)")
    fi.add_argument("file", metavar="FILE", help="Descrittore JSON esportato dalla Web Terminal")
    fi.add_argument("--name", default=None, help="Nome da usare al posto di quello del descrittore")
    fx = fsub.add_parser("export", help="Esporta il descrittore JSON (non segreto) di una credenziale")
    fx.add_argument("--name", required=True, help="Nome della credenziale")
    fx.add_argument("--out", default=None, help="File di destinazione (default: stdout)")
    fx.add_argument("--force", action="store_true", help="Sovrascrive il file di output se esiste")
    fr = fsub.add_parser("remove", help="Rimuove una chiave dall'elenco locale")
    fr.add_argument("--name", required=True, help="Nome della credenziale")

    kg = sub.add_parser("keygen", help="Genera una coppia di chiavi: Ed25519 (PREFIX.sk / PREFIX.pk, NXS3) o con "
                                       "--pq composita ML-DSA-87 + ECDSA P-384 (PREFIX.pqsk / PREFIX.pqpk, KRG4)")
    kg.add_argument("--pq", action="store_true",
                    help="Chiavi composite post-quantum ML-DSA-87 + ECDSA P-384 per KRG4 (richiede cryptography>=48)")
    kg.add_argument("--out", dest="outp", required=True, help="Prefisso dei file di chiave")
    kg.add_argument("--force", action="store_true", help="Sovrascrive chiavi esistenti")

    tr = sub.add_parser("transliterate", help="Traslittera testo <-> glifi (notazione, NON cifratura)")
    tr.add_argument("--text", type=str, help="Testo o glifi da traslitterare")
    tr.add_argument("--reverse", action="store_true", help="Glifi -> italiano")
    _add_alphabet_args(tr)
    _add_stdin_arg(tr)

    sc = sub.add_parser("scan", help="Classifica i file (NXS3, legacy, solo glifi, ...) senza passphrase")
    sc.add_argument("paths", nargs="+", metavar="PATH", help="File o cartelle (ricorsivo)")
    sc.add_argument("--json", action="store_true", help="Output JSON")

    mg = sub.add_parser("migrate", help="Migra buste legacy NXS2/NEXA1 a NXS3, o con --to v4 anche NXS3 a KRG4 "
                                        "(originali mai toccati)")
    mg.add_argument("--to", choices=["nxs3", "v4"], default="nxs3",
                    help="Formato di destinazione: nxs3 (default) o v4 (KRG4, anteprima; converte anche NXS3)")
    mg.add_argument("--chunk-size", default=None, metavar="N", help="Solo --to v4: dimensione dei blocchi (es. 1m)")
    mg.add_argument("paths", nargs="+", metavar="PATH", help="File o cartelle (ricorsivo)")
    mg.add_argument("--out-dir", default=None, help="Cartella di destinazione (default: accanto all'originale)")
    mg.add_argument("--pad", type=int, default=4096, help="Padding minimo (potenza di 2 >= 256, default 4096)")
    mg.add_argument("--profile", default="desktop", metavar="NOME", help="Profilo KDF (come per encrypt)")
    mg.add_argument("--sign-key", default=None,
                    help="File con il seed Ed25519 (NXS3) o, con --to v4, la chiave composita .pqsk per firmare")
    mg.add_argument("--fido2", action="store_true", help="Secondo fattore YubiKey (usato anche in verifica)")
    mg.add_argument("--fido2-name", action="append", default=[], metavar="NAME",
                    help="Usa solo questa YubiKey registrata (ripetibile; implica --fido2)")
    mg.add_argument("--reuse-passphrase", action="store_true",
                    help="Chiede la passphrase una volta e la riusa per tutti i file")
    mg.add_argument("--force", action="store_true", help="Sovrascrive i file .nxs3/.krg di destinazione")
    _add_stdin_arg(mg)

    pg = sub.add_parser("passgen", help="Genera una passphrase a parole (CSPRNG, lista fissa di 8192 parole)")
    pg.add_argument("--words", type=int, default=None, help=f"Numero di parole (default {DEFAULT_WORDS} = "
                    f"{entropy_bits(DEFAULT_WORDS)} bit)")
    pg.add_argument("--min-bits", type=int, default=None, help="Entropia minima: sceglie le parole necessarie")
    pg.add_argument("--show-glyphs", action="store_true", help="Mostra anche la traslitterazione a glifi (solo visiva)")

    dc = sub.add_parser("dice", help="Passphrase a parole da tiri di dado fisici (rifiuto esatto, nessun bias)")
    dc.add_argument("--words", type=int, required=True, help="Numero di parole")
    dc.add_argument("--rolls-stdin", action="store_true",
                    help="Legge i tiri da stdin non interattivo (una riga per parola)")

    cb = sub.add_parser("calibrate", help="Misura Argon2id e salva un profilo KDF con nome")
    cb.add_argument("--target-seconds", type=float, default=2.0, help="Tempo-obiettivo per derivazione (default 2.0)")
    cb.add_argument("--max-mib", type=int, default=1024,
                    help="Memoria massima in MiB (default 1024, massimo del formato)")
    cb.add_argument("--name", default="calibrato", help="Nome del profilo (default calibrato)")
    kryptogram_glyphs.register_cli(sub)
    kryptogram_recovery.register_cli(sub)
    kryptogram_viewer.register_cli(sub)
    return parser


_COMMANDS = {
    "encrypt": cmd_encrypt,
    "decrypt": cmd_decrypt,
    "keygen": cmd_keygen,
    "fido2": cmd_fido2,
    "identity": cmd_identity,
    "transliterate": cmd_transliterate,
    "scan": cmd_scan,
    "migrate": cmd_migrate,
    "passgen": cmd_passgen,
    "dice": cmd_dice,
    "calibrate": cmd_calibrate,
    **kryptogram_glyphs.COMMANDS,
    **kryptogram_recovery.COMMANDS,
    **kryptogram_viewer.COMMANDS,
}


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    if getattr(args, "legacy_glyphs_flag", False):
        print("Avviso: l'opzione --nexa e' deprecata: usare --glyphs (alias rimosso nella 1.3).", file=sys.stderr)
        args.glyphs = True
    try:
        return _COMMANDS[args.cmd](args)
    except CliError as exc:
        print(f"Errore: {exc}", file=sys.stderr)
    except (ValueError, RuntimeError, OSError, Fido2Error) as exc:  # ToolError e' un ValueError
        print(f"Errore: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
