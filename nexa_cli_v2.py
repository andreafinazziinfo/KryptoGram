#!/usr/bin/env python3
"""KryptoGram - interfaccia a riga di comando (v1.1, formato NXS3).

Comandi:
- ``encrypt`` / ``decrypt``: cifratura a passphrase (Argon2id + XChaCha20-Poly1305), firma Ed25519 opzionale
- ``keygen``: genera una coppia di chiavi Ed25519 (``PREFIX.sk`` / ``PREFIX.pk``, esadecimale)
- ``fido2 enroll|list|remove``: gestione delle YubiKey (FIDO2) registrate come secondo fattore
- ``encrypt --fido2`` / ``decrypt``: con ``--fido2`` servono passphrase **e** una YubiKey (PIN + tocco);
  ``decrypt`` usa la chiavetta in automatico se la busta lo richiede (``pip install kryptogram[yubikey]``)
- ``transliterate``: traslitterazione fonetica a glifi (notazione visiva/offuscamento, NON cifratura)

La passphrase si legge dal terminale (getpass) oppure da stdin se non interattivo.
Le buste legacy NXS2/NEXA1 si possono solo decifrare.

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
import os
import sys
from pathlib import Path

from nexa_crypto_v2 import (
    FLAG_FIDO2,
    MAGIC_LEGACY,
    MAGIC_NXS2,
    MAGIC_NXS3,
    KDFParams,
    KDFProfile,
    generate_ed25519_keypair,
    pack_nxs3_envelope,
    unpack_envelope,
)
from nexa_fido2 import (
    DEFAULT_RP_ID,
    Credential,
    CredentialStore,
    FakePrfProvider,
    Fido2EncryptParams,
    Fido2Error,
    PrfProvider,
    YubikeyPrfProvider,
    b64u_encode,
)
from nexa_lib import italian_to_nexa, nexa_to_italian

ENV_ALPHABET_KEY = "KRYPTOGRAM_ALPHABET_KEY"
ENV_FAST_KDF = "KRYPTOGRAM_TEST_FAST_KDF"
ENV_FAKE_FIDO2 = "KRYPTOGRAM_TEST_FAKE_FIDO2"
ENV_FAKE_FIDO2_PRESENT = "KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT"
_FAKE_FIDO2_SEED = hashlib.sha256(b"KRYPTOGRAM-TEST-FAKE-FIDO2-INSECURE").digest()
_RAW_MAGICS = (MAGIC_NXS3, MAGIC_NXS2, MAGIC_LEGACY)


class CliError(Exception):
    """Errore utente: messaggio pulito su stderr, exit code 1."""


# --------------------------------------------------------------------------------------
# Input / output
# --------------------------------------------------------------------------------------
def _read_secret_line(prompt: str) -> str:
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    return sys.stdin.readline().rstrip("\r\n")


def read_passphrase(confirm: bool = False) -> str:
    """Legge la passphrase da terminale o stdin (una riga; due se ``confirm``)."""
    p1 = _read_secret_line("Inserisci passphrase KryptoGram: ")
    if confirm and p1 != _read_secret_line("Conferma passphrase: "):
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
        return _read_secret_line("Chiave alfabeto: ") or None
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


def _write_private(path: Path, data: bytes, force: bool) -> None:
    """Scrive ``data`` con permessi 0600; rifiuta di sovrascrivere senza ``force``."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError as exc:
        raise CliError(f"'{path}' esiste gia': usare --force per sovrascrivere") from exc
    except OSError as exc:
        raise CliError(f"Impossibile scrivere '{path}': {exc.strerror or exc}") from exc
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # es. Windows / filesystem senza permessi POSIX


def decode_envelope_bytes(raw: bytes) -> bytes:
    """Accetta binario grezzo, Base64url senza padding, o con padding (anche Base64 standard)."""
    if raw.startswith(_RAW_MAGICS):
        return raw
    text = b"".join(raw.split())
    text += b"=" * (-len(text) % 4)
    try:
        return base64.b64decode(text, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        pass
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CliError("Formato busta non riconosciuto (atteso Base64url o binario NXS3/NXS2/NEXA1)") from exc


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
        return path.read_bytes()
    except OSError as exc:
        raise CliError(f"Impossibile leggere '{path}': {exc.strerror or exc}") from exc


def _kdf_for_encrypt() -> KDFParams | None:
    if os.environ.get(ENV_FAST_KDF) == "1":
        print("ATTENZIONE: KRYPTOGRAM_TEST_FAST_KDF=1, KDF ridotta INSICURA (solo test).", file=sys.stderr)
        return KDFParams(8192, 1, 1)
    return None


def _get_provider() -> PrfProvider:
    """Provider FIDO2: la YubiKey reale, oppure il finto provider se ``KRYPTOGRAM_TEST_FAKE_FIDO2=1``."""
    if os.environ.get(ENV_FAKE_FIDO2) == "1":
        print("ATTENZIONE: KRYPTOGRAM_TEST_FAKE_FIDO2=1, YubiKey SIMULATA e INSICURA (solo test).", file=sys.stderr)
        present_env = os.environ.get(ENV_FAKE_FIDO2_PRESENT)
        present: set[bytes] | None = None
        if present_env is not None:
            names = {n for n in present_env.split(",") if n}
            present = {c.cred_id for c in CredentialStore().load() if c.name in names}
        return FakePrfProvider(_FAKE_FIDO2_SEED, present=present)
    return YubikeyPrfProvider()


def _envelope_needs_fido2(envelope: bytes) -> bool:
    return envelope.startswith(MAGIC_NXS3) and len(envelope) > 5 and bool(envelope[5] & FLAG_FIDO2)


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


def cmd_encrypt(args: argparse.Namespace) -> int:
    if args.pq:
        raise CliError("--pq non supportato in v1.1: KryptoGram non ha componenti post-quantum")
    raw_data = _read_input(args.inp)
    out_path = Path(args.outp)
    if out_path.exists() and not args.force:
        raise CliError(f"'{out_path}' esiste gia': usare --force per sovrascrivere")
    signing_key = _read_hex_key(args.sign_key, "chiave di firma") if args.sign_key else None
    use_fido2 = bool(args.fido2 or args.fido2_name)
    fido2_params: Fido2EncryptParams | None = None
    unselected: list[Credential] = []
    if use_fido2:
        chosen, unselected = _select_credentials(args)
        fido2_params = Fido2EncryptParams(
            _get_provider(), chosen, confirm=_confirm_insert if len(chosen) > 1 else None
        )
    passphrase = read_passphrase(confirm=args.new_passphrase)
    alphabet_key = _resolve_alphabet_key(args) if args.nexa else None

    payload, orig_text = raw_data, None
    if args.nexa:
        try:
            text = raw_data.decode("utf-8")
        except UnicodeDecodeError:
            print("Avviso: il file e' binario, traslitterazione fonetica ignorata.", file=sys.stderr)
        else:
            payload = italian_to_nexa(text, alphabet_key=alphabet_key).encode("utf-8")
            orig_text = text if args.lossless else None

    kdf_params = _kdf_for_encrypt()
    profile = KDFProfile.MOBILE_TERMINAL if args.profile == "mobile" else KDFProfile.DESKTOP_VAULT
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
    envelope = decode_envelope_bytes(_read_input(args.inp))
    out_path = Path(args.outp)
    if out_path.exists() and not args.force:
        raise CliError(f"'{out_path}' esiste gia': usare --force per sovrascrivere")
    expected = _read_hex_key(args.verify_key, "chiave pubblica") if args.verify_key else None
    passphrase = read_passphrase()
    alphabet_key = _resolve_alphabet_key(args) if args.nexa else None

    provider: PrfProvider | None = None
    if _envelope_needs_fido2(envelope):
        print("Questa busta richiede la YubiKey (PIN + tocco).", file=sys.stderr)
        provider = _get_provider()
    result = unpack_envelope(envelope, passphrase, expected_signer=expected,
                             require_signature=args.require_signature, prf_provider=provider)
    orig = result.metadata.get("orig")
    if isinstance(orig, str):
        final = orig.encode("utf-8")
    elif args.nexa:
        try:
            final = nexa_to_italian(result.payload.decode("utf-8"), alphabet_key=alphabet_key).encode("utf-8")
        except UnicodeDecodeError:
            final = result.payload
    else:
        final = result.payload

    _write_private(out_path, final, args.force)
    info = f"formato {result.format}"
    if result.signed and result.signer_pk is not None:
        info += f", firma Ed25519 valida (firmatario {result.signer_pk.hex()})"
    else:
        info += ", non firmata"
    if result.fido2_cred_id is not None:
        info += ", YubiKey verificata"
    print(f"File decifrato: {out_path} ({len(final)} byte, {info})")
    return 0


def cmd_fido2(args: argparse.Namespace) -> int:
    store = CredentialStore()
    if args.fido2_cmd == "list":
        creds = store.load()
        if not creds:
            print("Nessuna YubiKey registrata.")
            return 0
        for c in creds:
            print(f"{c.name}\t{c.rp_id}\t{c.created}\t{b64u_encode(c.cred_id)[:16]}...")
        return 0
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


def cmd_keygen(args: argparse.Namespace) -> int:
    pk, sk = generate_ed25519_keypair()
    prefix = str(args.outp)
    sk_path, pk_path = Path(prefix + ".sk"), Path(prefix + ".pk")
    if not args.force and (sk_path.exists() or pk_path.exists()):
        raise CliError(f"'{sk_path}' o '{pk_path}' esistono gia': usare --force per sovrascrivere")
    _write_private(sk_path, sk.hex().encode("ascii") + b"\n", args.force)
    _write_private(pk_path, pk.hex().encode("ascii") + b"\n", args.force)
    print(f"Chiavi Ed25519 create: {sk_path} (SEGRETA, 0600), {pk_path}")
    print(f"Chiave pubblica: {pk.hex()}")
    return 0


def cmd_transliterate(args: argparse.Namespace) -> int:
    if not args.text:
        raise CliError("specificare --text per la traslitterazione")
    key = _resolve_alphabet_key(args)
    convert = nexa_to_italian if args.reverse else italian_to_nexa
    print(convert(args.text, alphabet_key=key))
    return 0


# --------------------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------------------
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

    enc = sub.add_parser("encrypt", help="Cifra un file in busta NXS3")
    enc.add_argument("--in", dest="inp", required=True, help="File sorgente")
    enc.add_argument("--out", dest="outp", required=True, help="File busta generato")
    enc.add_argument("--pad", type=int, default=4096, help="Padding minimo (potenza di 2 >= 256, default 4096)")
    enc.add_argument("--profile", choices=["desktop", "mobile"], default="desktop", help="Profilo KDF Argon2id")
    enc.add_argument("--nexa", action="store_true", help="Traslittera in glifi fonetici prima di cifrare")
    enc.add_argument("--lossless", action=argparse.BooleanOptionalAction, default=True,
                     help="Con --nexa conserva il testo originale nella busta (default; --no-lossless per disattivare)")
    _add_alphabet_args(enc)
    enc.add_argument("--sign-key", default=None, help="File con il seed Ed25519 (esadecimale) per firmare la busta")
    enc.add_argument("--fido2", action="store_true",
                     help="Secondo fattore YubiKey: tutte le chiavi registrate (vedi 'fido2 enroll')")
    enc.add_argument("--fido2-name", action="append", default=[], metavar="NAME",
                     help="Usa solo la YubiKey registrata con questo nome (ripetibile; implica --fido2)")
    enc.add_argument("--new-passphrase", action="store_true", help="Chiede conferma della passphrase")
    enc.add_argument("--raw-binary", action="store_true", help="Scrive binario anziche' Base64url")
    enc.add_argument("--force", action="store_true", help="Sovrascrive il file di output se esiste")
    enc.add_argument("--pq", action="store_true", help=argparse.SUPPRESS)

    dec = sub.add_parser("decrypt", help="Decifra una busta NXS3 (o legacy NXS2/NEXA1)")
    dec.add_argument("--in", dest="inp", required=True, help="File busta")
    dec.add_argument("--out", dest="outp", required=True, help="File decifrato")
    dec.add_argument("--nexa", action="store_true", help="Ritraslittera da glifi fonetici a testo")
    _add_alphabet_args(dec)
    dec.add_argument("--verify-key", default=None, help="File con la chiave pubblica Ed25519 attesa (esadecimale)")
    dec.add_argument("--require-signature", action="store_true", help="Rifiuta buste non firmate")
    dec.add_argument("--force", action="store_true", help="Sovrascrive il file di output se esiste")

    fd = sub.add_parser("fido2", help="Gestione YubiKey / chiavi FIDO2 (secondo fattore)")
    fsub = fd.add_subparsers(dest="fido2_cmd", required=True)
    fe = fsub.add_parser("enroll", help="Registra una chiave FIDO2 (PIN + tocco)")
    fe.add_argument("--name", required=True, help="Nome della credenziale (es. principale, riserva)")
    fe.add_argument("--rp-id", default=DEFAULT_RP_ID, help=f"RP ID (default {DEFAULT_RP_ID})")
    fsub.add_parser("list", help="Elenca le chiavi registrate")
    fr = fsub.add_parser("remove", help="Rimuove una chiave dall'elenco locale")
    fr.add_argument("--name", required=True, help="Nome della credenziale")

    kg = sub.add_parser("keygen", help="Genera una coppia di chiavi Ed25519 (PREFIX.sk / PREFIX.pk)")
    kg.add_argument("--out", dest="outp", required=True, help="Prefisso dei file di chiave")
    kg.add_argument("--force", action="store_true", help="Sovrascrive chiavi esistenti")

    tr = sub.add_parser("transliterate", help="Traslittera testo <-> glifi (notazione, NON cifratura)")
    tr.add_argument("--text", type=str, help="Testo o glifi da traslitterare")
    tr.add_argument("--reverse", action="store_true", help="Glifi -> italiano")
    _add_alphabet_args(tr)
    return parser


_COMMANDS = {
    "encrypt": cmd_encrypt,
    "decrypt": cmd_decrypt,
    "keygen": cmd_keygen,
    "fido2": cmd_fido2,
    "transliterate": cmd_transliterate,
}


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        return _COMMANDS[args.cmd](args)
    except CliError as exc:
        print(f"Errore: {exc}", file=sys.stderr)
    except (ValueError, RuntimeError, OSError, Fido2Error) as exc:
        print(f"Errore: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
