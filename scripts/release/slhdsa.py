#!/usr/bin/env python3
"""KryptoGram - strumento OFFLINE di firma delle release con SLH-DSA-SHA2-256s (FIPS 205).

Va eseguito SOLO sulla macchina del proprietario, mai in CI. La CI produce ``SHA512SUMS``; il proprietario lo firma
qui, offline, e carica ``SHA512SUMS.slhdsa.sig`` sulla release GitHub.

Comandi::

    python scripts/release/slhdsa.py keygen --out chiavi/kg-release
    python scripts/release/slhdsa.py sign   --key chiavi/kg-release.sk SHA512SUMS
    python scripts/release/slhdsa.py verify --pub chiavi/kg-release.pk SHA512SUMS SHA512SUMS.slhdsa.sig

Formati (tutti binari, big-endian dove rilevante)::

    chiave   : "KGSLHK" | alg(1) | tipo(1: 1=pubblica, 2=segreta) | chiave grezza
    firma    : "KGSLH1" | alg(1) | SHA-256(chiave pubblica grezza)(32) | firma grezza (29792 byte)

alg 0x01 = SLH-DSA-SHA2-256s (FIPS 205): pk 64 B, sk 128 B, firma 29792 B.

Separazione di dominio: il messaggio firmato e' ``b"KRYPTOGRAM-RELEASE-v1\\x00" || SHA-512(contenuto di SHA512SUMS)``
e, in piu', si usa il *context string* FIPS 205 ``b"KRYPTOGRAM-RELEASE-v1"`` (sign/verify "pure" con contesto).
Entrambi i meccanismi sono applicati: un verificatore indipendente deve riprodurre entrambi.

Backend: liboqs-python (libreria nativa liboqs >= 0.15). Nessun fallback.
"""

from __future__ import annotations

import argparse
import ctypes.util
import hashlib
import hmac
import importlib
import importlib.util
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SIG_MAGIC = b"KGSLH1"
KEY_MAGIC = b"KGSLHK"
ALG_SLHDSA_SHA2_256S = 0x01
KIND_PUBLIC = 0x01
KIND_SECRET = 0x02
PK_LEN = 64
SK_LEN = 128
SIG_LEN = 29792
FP_LEN = 32
SIG_FILE_LEN = len(SIG_MAGIC) + 1 + FP_LEN + SIG_LEN
KEY_HEADER_LEN = len(KEY_MAGIC) + 2

DOMAIN_PREFIX = b"KRYPTOGRAM-RELEASE-v1\x00"
CONTEXT = b"KRYPTOGRAM-RELEASE-v1"
MECHANISM_CANDIDATES = ("SLH_DSA_PURE_SHA2_256S", "SLH-DSA-SHA2-256s")
SIG_SUFFIX = ".slhdsa.sig"
MAX_SUMS_BYTES = 1 << 20

INSTALL_HELP = """\
Libreria nativa liboqs non trovata (serve liboqs >= 0.15 con SLH-DSA, piu' il pacchetto Python liboqs-python).

Linux / macOS / WSL:
  1. pip install liboqs-python
  2. git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs
     cmake -S liboqs -B liboqs/build -GNinja -DCMAKE_INSTALL_PREFIX=$HOME/_oqs -DBUILD_SHARED_LIBS=ON \\
           -DOQS_MINIMAL_BUILD="SIG_slh_dsa_pure_sha2_256s" -DOQS_BUILD_ONLY_LIB=ON
     cmake --build liboqs/build && cmake --install liboqs/build
  3. export OQS_INSTALL_PATH=$HOME/_oqs   (oppure installa liboqs in una posizione di sistema)

Windows (consigliato: WSL con Ubuntu e i passi sopra). In alternativa nativo:
  - installa Visual Studio Build Tools (carico "Sviluppo desktop con C++"), CMake e Ninja
  - cmake -S liboqs -B build -G Ninja -DCMAKE_INSTALL_PREFIX=%USERPROFILE%\\_oqs -DBUILD_SHARED_LIBS=ON ...
  - cmake --build build && cmake --install build
  - set OQS_INSTALL_PATH=%USERPROFILE%\\_oqs  (la cartella deve contenere bin\\oqs.dll)

Nota: liboqs-python tenta di compilare liboqs da solo al primo import se non la trova (lento e fragile);
questo strumento lo evita e si ferma con questo messaggio.
"""


class ReleaseToolError(Exception):
    """Errore atteso (messaggio in italiano, mostrato all'utente senza traceback)."""


# --- backend -------------------------------------------------------------------------------------------------------


def _native_present() -> bool:
    if importlib.util.find_spec("oqs") is None:
        return False
    if os.environ.get("OQS_INSTALL_PATH") or (Path.home() / "_oqs").exists():
        return True
    return ctypes.util.find_library("oqs") is not None


def load_oqs() -> tuple[Any, str]:
    """Restituisce (modulo oqs, nome del meccanismo SLH-DSA-SHA2-256s). Non avvia mai l'auto-build di liboqs."""
    if importlib.util.find_spec("oqs") is None:
        raise ReleaseToolError("Pacchetto Python 'liboqs-python' non installato.\n\n" + INSTALL_HELP)
    if not _native_present():
        raise ReleaseToolError(INSTALL_HELP)
    try:
        oqs: Any = importlib.import_module("oqs")
        enabled = set(oqs.get_enabled_sig_mechanisms())
    except Exception as exc:
        raise ReleaseToolError(f"Impossibile caricare liboqs ({exc}).\n\n" + INSTALL_HELP) from exc
    for name in MECHANISM_CANDIDATES:
        if name in enabled:
            with oqs.Signature(name) as sig:
                if not sig.sig_with_ctx_support:
                    raise ReleaseToolError(f"{name}: liboqs senza supporto al context string FIPS 205.")
                if (sig.length_public_key, sig.length_secret_key, sig.length_signature) != (PK_LEN, SK_LEN, SIG_LEN):
                    raise ReleaseToolError(f"{name}: dimensioni inattese, liboqs incompatibile.")
            return oqs, name
    raise ReleaseToolError("liboqs non espone SLH-DSA-SHA2-256s (serve liboqs >= 0.15 con SLH-DSA abilitato).")


# --- formati -------------------------------------------------------------------------------------------------------


def fingerprint(public_key: bytes) -> bytes:
    return hashlib.sha256(public_key).digest()


def format_fingerprint(fp: bytes) -> str:
    h = fp.hex()
    return " ".join(h[i : i + 8] for i in range(0, len(h), 8))


def encode_key(kind: int, raw: bytes) -> bytes:
    return KEY_MAGIC + bytes([ALG_SLHDSA_SHA2_256S, kind]) + raw


def decode_key(data: bytes, kind: int) -> bytes:
    expected = PK_LEN if kind == KIND_PUBLIC else SK_LEN
    what = "pubblica" if kind == KIND_PUBLIC else "segreta"
    if len(data) != KEY_HEADER_LEN + expected or data[: len(KEY_MAGIC)] != KEY_MAGIC:
        raise ReleaseToolError(f"File di chiave {what} non valido (magic o lunghezza errati).")
    if data[len(KEY_MAGIC)] != ALG_SLHDSA_SHA2_256S:
        raise ReleaseToolError("Algoritmo della chiave non supportato.")
    if data[len(KEY_MAGIC) + 1] != kind:
        raise ReleaseToolError(f"Il file non contiene una chiave {what}.")
    return data[KEY_HEADER_LEN:]


def encode_signature(public_key: bytes, raw_sig: bytes) -> bytes:
    if len(raw_sig) != SIG_LEN:
        raise ReleaseToolError("Firma grezza di lunghezza inattesa.")
    return SIG_MAGIC + bytes([ALG_SLHDSA_SHA2_256S]) + fingerprint(public_key) + raw_sig


def decode_signature(data: bytes) -> tuple[bytes, bytes]:
    """Parsing rigoroso. Restituisce (fingerprint pk, firma grezza)."""
    if len(data) != SIG_FILE_LEN:
        raise ReleaseToolError(f"File di firma non valido: lunghezza {len(data)} invece di {SIG_FILE_LEN}.")
    if data[: len(SIG_MAGIC)] != SIG_MAGIC:
        raise ReleaseToolError("File di firma non valido: magic errato (atteso KGSLH1).")
    if data[len(SIG_MAGIC)] != ALG_SLHDSA_SHA2_256S:
        raise ReleaseToolError("File di firma non valido: algoritmo non supportato.")
    off = len(SIG_MAGIC) + 1
    return data[off : off + FP_LEN], data[off + FP_LEN :]


def signed_message(sums_bytes: bytes) -> bytes:
    return DOMAIN_PREFIX + hashlib.sha512(sums_bytes).digest()


_LINE_RE = re.compile(r"^([0-9a-fA-F]{128}) [ *](.+)$")


def parse_sums(sums_bytes: bytes) -> list[tuple[str, str]]:
    """Parsing rigoroso di SHA512SUMS (formato sha512sum). Solo nomi semplici, senza percorsi."""
    try:
        text = sums_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReleaseToolError("SHA512SUMS non e' UTF-8 valido.") from exc
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for lineno, line in enumerate(text.split("\n"), 1):
        if not line:
            continue
        m = _LINE_RE.match(line.rstrip("\r"))
        if not m:
            raise ReleaseToolError(f"SHA512SUMS riga {lineno}: formato non valido.")
        name = m.group(2)
        if name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
            raise ReleaseToolError(f"SHA512SUMS riga {lineno}: nome file non ammesso ({name!r}).")
        if name in seen:
            raise ReleaseToolError(f"SHA512SUMS riga {lineno}: nome duplicato ({name!r}).")
        seen.add(name)
        entries.append((m.group(1).lower(), name))
    if not entries:
        raise ReleaseToolError("SHA512SUMS vuoto.")
    return entries


def _read(path: Path, limit: int | None = None) -> bytes:
    try:
        with path.open("rb") as fh:
            data = fh.read() if limit is None else fh.read(limit + 1)
    except OSError as exc:
        raise ReleaseToolError(f"Impossibile leggere {path}: {exc.strerror or exc}") from exc
    if limit is not None and len(data) > limit:
        raise ReleaseToolError(f"{path}: file troppo grande.")
    return data


def _sha512_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_new(path: Path, data: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, mode)
    except FileExistsError as exc:
        raise ReleaseToolError(f"{path} esiste gia': non lo sovrascrivo.") from exc
    except OSError as exc:
        raise ReleaseToolError(f"Impossibile creare {path}: {exc.strerror or exc}") from exc
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


# --- comandi -------------------------------------------------------------------------------------------------------


def cmd_keygen(out: str) -> int:
    oqs, mech = load_oqs()
    sk_path, pk_path = Path(out + ".sk"), Path(out + ".pk")
    for p in (sk_path, pk_path):
        if p.exists():
            raise ReleaseToolError(f"{p} esiste gia': non lo sovrascrivo.")
    with oqs.Signature(mech) as sig:
        pk = bytes(sig.generate_keypair())
        sk = bytes(sig.export_secret_key())
    if len(pk) != PK_LEN or len(sk) != SK_LEN:
        raise ReleaseToolError("liboqs ha prodotto chiavi di lunghezza inattesa.")
    _write_new(sk_path, encode_key(KIND_SECRET, sk), stat.S_IRUSR | stat.S_IWUSR)  # 0600
    _write_new(pk_path, encode_key(KIND_PUBLIC, pk), 0o644)
    print(f"Meccanismo liboqs : {mech} (FIPS 205, SLH-DSA-SHA2-256s)")
    print(f"Chiave segreta    : {sk_path}  (0600, {SK_LEN} byte: custodiscila OFFLINE)")
    print(f"Chiave pubblica   : {pk_path}  ({PK_LEN} byte)")
    print(f"Impronta SHA-256  : {format_fingerprint(fingerprint(pk))}")
    print(f"Impronta (hex)    : {fingerprint(pk).hex()}")
    if os.name == "nt":
        print("Attenzione: su Windows i permessi 0600 non vengono applicati; proteggi la cartella o cifra il file.")
    return 0


def cmd_sign(key: str, sums: str, out: str | None) -> int:
    sums_path = Path(sums)
    sums_bytes = _read(sums_path, MAX_SUMS_BYTES)
    parse_sums(sums_bytes)  # rifiuta di firmare un file malformato
    sk = decode_key(_read(Path(key), 4096), KIND_SECRET)
    oqs, mech = load_oqs()
    out_path = Path(out) if out else sums_path.with_name(sums_path.name + SIG_SUFFIX)
    with oqs.Signature(mech, sk) as signer:
        raw = bytes(signer.sign_with_ctx_str(signed_message(sums_bytes), CONTEXT))
    # La chiave pubblica e' la parte finale della chiave segreta FIPS 205 (vedi _public_from_secret).
    pk = _public_from_secret(sk)
    blob = encode_signature(pk, raw)
    # Auto-verifica prima di scrivere: una firma che non verifica non deve mai uscire.
    with oqs.Signature(mech) as verifier:
        if not verifier.verify_with_ctx_str(signed_message(sums_bytes), raw, CONTEXT, pk):
            raise ReleaseToolError("Auto-verifica della firma fallita: file .sk corrotto?")
    out_path.write_bytes(blob)
    print(f"Firma scritta     : {out_path} ({len(blob)} byte)")
    print(f"Impronta chiave   : {format_fingerprint(fingerprint(pk))}")
    return 0


def _public_from_secret(sk: bytes) -> bytes:
    """Nelle chiavi SLH-DSA (FIPS 205) sk = SK.seed || SK.prf || PK.seed || PK.root e pk = PK.seed || PK.root."""
    return sk[SK_LEN - PK_LEN :]


def cmd_verify(pub: str, sums: str, sig_file: str, directory: str | None) -> int:
    pk = decode_key(_read(Path(pub), 4096), KIND_PUBLIC)
    sums_path = Path(sums)
    sums_bytes = _read(sums_path, MAX_SUMS_BYTES)
    fp_in_sig, raw = decode_signature(_read(Path(sig_file), SIG_FILE_LEN + 1))
    if not hmac.compare_digest(fp_in_sig, fingerprint(pk)):
        raise ReleaseToolError("La firma non e' stata prodotta dalla chiave pubblica indicata (impronta diversa).")
    oqs, mech = load_oqs()
    with oqs.Signature(mech) as verifier:
        try:
            ok = bool(verifier.verify_with_ctx_str(signed_message(sums_bytes), raw, CONTEXT, pk))
        except Exception:
            ok = False
    if not ok:
        raise ReleaseToolError("FIRMA NON VALIDA: SHA512SUMS non e' quello firmato dal proprietario.")
    print(f"Firma SLH-DSA-SHA2-256s valida. Impronta chiave: {format_fingerprint(fingerprint(pk))}")
    base = Path(directory) if directory else sums_path.resolve().parent
    entries = parse_sums(sums_bytes)
    bad = 0
    present = 0
    for expected, name in entries:
        target = base / name
        if not target.is_file():
            print(f"  [non presente] {name}")
            continue
        present += 1
        if hmac.compare_digest(_sha512_file(target), expected):
            print(f"  [OK]           {name}")
        else:
            print(f"  [DIVERSO]      {name}")
            bad += 1
    if bad:
        raise ReleaseToolError(f"{bad} file non corrispondono a SHA512SUMS.")
    print(f"Verifica completata: {present}/{len(entries)} file presenti e coerenti.")
    return 0


# --- CLI -----------------------------------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="slhdsa.py", description="Firma offline delle release KryptoGram con SLH-DSA-SHA2-256s (FIPS 205)."
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    kg = sub.add_parser("keygen", help="genera una coppia di chiavi (PREFIX.sk 0600, PREFIX.pk)")
    kg.add_argument("--out", required=True, metavar="PREFIX")
    sg = sub.add_parser("sign", help="firma SHA512SUMS (firma staccata)")
    sg.add_argument("--key", required=True, metavar="PREFIX.sk")
    sg.add_argument("--out", default=None, metavar="FILE", help="default: <SHA512SUMS>.slhdsa.sig")
    sg.add_argument("sums", metavar="SHA512SUMS")
    vf = sub.add_parser("verify", help="verifica la firma e ricalcola gli hash dei file elencati")
    vf.add_argument("--pub", required=True, metavar="PREFIX.pk")
    vf.add_argument("--dir", default=None, help="cartella dei file elencati (default: quella di SHA512SUMS)")
    vf.add_argument("sums", metavar="SHA512SUMS")
    vf.add_argument("sigfile", metavar="SHA512SUMS.slhdsa.sig")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "keygen":
            return cmd_keygen(args.out)
        if args.cmd == "sign":
            return cmd_sign(args.key, args.sums, args.out)
        return cmd_verify(args.pub, args.sums, args.sigfile, args.dir)
    except ReleaseToolError as exc:
        print(f"ERRORE: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
