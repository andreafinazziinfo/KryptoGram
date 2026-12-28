#!/usr/bin/env python3
"""KryptoGram: visione sicura dei file cifrati (``view`` e ``open``).

* ``kryptogram view FILE``: decifra una busta in MEMORIA e mostra il testo con un semplice paginatore interno
  (nessun paginatore esterno, nessun file temporaneo). Un contenuto binario viene rifiutato: si usa ``open``.
* ``kryptogram open FILE [--app CMD]``: decifra in una cartella temporanea privata (0700, file 0600), la apre con
  l'applicazione predefinita del sistema (o ``--app``), aspetta Invio, sovrascrive il file con zeri e rimuove la
  cartella; la pulizia avviene anche con Ctrl+C e su qualunque errore.

Limiti dichiarati: la sovrascrittura con zeri e' *best effort* e NON e' garantita su SSD (wear leveling), su
filesystem con journaling / copy-on-write / snapshot (ext4 con journal dei dati, btrfs, ZFS, APFS, NTFS con
shadow copy) ne' su dischi sincronizzati con il cloud. Le applicazioni possono inoltre lasciare cache, file
recenti, miniature o copie di ripristino fuori dalla cartella: ``open`` non puo' controllarlo. Per i documenti
che non devono lasciare tracce preferire ``view`` (solo memoria) oppure un disco RAM (``--tmpdir``).

Formati: NXS3 (con firma e/o YubiKey), NXS2 e NEXA1 in sola lettura; ``KRG4`` se il modulo ``kryptogram.v4`` e'
presente. La busta puo' essere binaria, base64url o armatura kg32 (``kgenv``). Segreti come in ``cli``: getpass,
stdin solo con ``--passphrase-stdin``, mai da argv o ambiente.
"""

from __future__ import annotations

import argparse
import importlib
import inspect
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

from . import glyphs as kg
from . import pq
from .crypto import MAGIC_LEGACY, MAGIC_NXS2, MAGIC_NXS3, DecryptResult, unpack_envelope
from .passphrase import LEGACY_PASSPHRASE_NOTICE

MAGIC_KRG4 = b"KRG4"
FLAG_FIDO2_V4 = 0x02  # byte 5 dell'intestazione KRG4, come NXS3 (docs/spec-krg4.md)
_ALL_MAGICS = (MAGIC_NXS3, MAGIC_NXS2, MAGIC_LEGACY, MAGIC_KRG4)
V4_UNSUPPORTED = "formato v4 non ancora supportato in questa versione"
DEFAULT_PAGE_LINES = 24
WIPE_CHUNK = 1 << 20
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)
_NAME_KEYS = ("name", "filename", "fn")
_SNIFF = (
    (b"%PDF-", ".pdf"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"\xff\xd8\xff", ".jpg"),
    (b"GIF8", ".gif"),
    (b"PK\x03\x04", ".zip"),
    (b"\x1f\x8b", ".gz"),
    (b"7z\xbc\xaf\x27\x1c", ".7z"),
)


class ViewerError(ValueError):
    """Errore d'uso o di contenuto (messaggio in italiano)."""


# --------------------------------------------------------------------------------------
# Lettura della busta e decifratura
# --------------------------------------------------------------------------------------
def _cli() -> ModuleType:
    """Import ritardato: ``cli`` importa questo modulo, quindi non si importa in cima."""
    return importlib.import_module("kryptogram.cli")


def load_envelope(raw: bytes) -> bytes:
    """Rileva il formato: binario (NXS3/NXS2/NEXA1/KRG4), armatura kg32 (``kgenv``) o base64url."""
    if raw.startswith(_ALL_MAGICS):
        return raw
    text = raw.decode("utf-8", "replace").strip()
    if text.lower().startswith("kgenv"):
        try:
            kind, payload = kg.dearmor(text)
        except kg.ArmorError as exc:
            raise ViewerError(f"armatura kg32 non valida: {exc}") from exc
        if kind != "env":
            raise ViewerError(f"l'armatura kg32 e' di tipo '{kind}', non una busta")
        return payload
    cli = _cli()
    try:
        data: bytes = cli.decode_envelope_bytes(raw)
    except cli.CliError as exc:
        raise ViewerError(
            "formato busta non riconosciuto (atteso binario NXS3/NXS2/NEXA1/KRG4, base64url o armatura kg32)"
        ) from exc
    return data


@dataclass
class Opened:
    """Esito della decifratura, indipendente dal formato."""

    payload: bytes = field(repr=False)  # chiaro: mai in repr (AUD2-10)
    format: str
    metadata: dict[str, Any] = field(default_factory=dict, repr=False)
    signed: bool = False
    signer_pk: bytes | None = None
    signature_label: str | None = None
    fido2: bool = False
    legacy_passphrase: bool = False  # aperta solo con la passphrase non normalizzata (KI-26)


def signature_label(fmt: str, signed: bool) -> str | None:
    """Etichetta di robustezza dalla fonte unica ``pq.classify_signature`` (NXS3 = Ed25519, KRG4 = ibrida PQ)."""
    if not signed:
        return None
    suite = pq.SUITE_MLDSA87_P384 if fmt == "KRG4" else None
    return pq.classify_signature(True, suite).message


def _signer_text(pk: bytes) -> str:
    if len(pk) == 32:
        return f"firmatario {pk.hex()}"
    try:
        return "firmatario SHA3-256 " + pq.CompositePublicKey.from_bytes(pk).fingerprint().hex()
    except ValueError:
        return f"firmatario {pk[:8].hex()}..."


def signature_summary(opened: Opened) -> str:
    """Riga di stato sulla firma, con l'etichetta di robustezza."""
    if not opened.signed:
        return "Firma: assente"
    who = f", {_signer_text(opened.signer_pk)}" if opened.signer_pk is not None else ""
    label = opened.signature_label or signature_label(opened.format, True)
    return f"Firma: valida{who} - {label}"


def _from_result(res: DecryptResult) -> Opened:
    return Opened(
        payload=res.payload,
        format=res.format,
        metadata=dict(res.metadata),
        signed=res.signed,
        signer_pk=res.signer_pk,
        signature_label=signature_label(res.format, res.signed),
        fido2=res.fido2_cred_id is not None,
        legacy_passphrase=res.legacy_passphrase,
    )


def _load_v4() -> ModuleType:
    try:
        return importlib.import_module("kryptogram.v4")
    except ModuleNotFoundError as exc:
        if exc.name == "kryptogram.v4":
            raise ViewerError(V4_UNSUPPORTED) from None
        raise ViewerError(f"{V4_UNSUPPORTED}: dipendenza mancante ({exc.name})") from exc


def _call_with_supported(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Passa solo i parametri nominali accettati da ``fn`` (il modulo v4 e' sviluppato a parte)."""
    params = inspect.signature(fn).parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return fn(*args, **kwargs)
    return fn(*args, **{k: v for k, v in kwargs.items() if k in params})


def _open_v4(envelope: bytes, passphrase: str, expected: Any, require_sig: bool, provider: Any) -> Opened:
    v4 = _load_v4()
    kwargs = {"expected_signer": expected, "require_signature": require_sig, "prf_provider": provider}
    unpack = getattr(v4, "unpack_krg4", None)
    if callable(unpack):
        res = _call_with_supported(unpack, envelope, passphrase, **kwargs)
        return _normalize_v4(res)
    stream = getattr(v4, "decrypt_stream", None)
    if callable(stream):
        out = io.BytesIO()
        res = _call_with_supported(stream, io.BytesIO(envelope), out, passphrase, **kwargs)
        opened = _normalize_v4(res)
        if not opened.payload:
            opened.payload = out.getvalue()
        return opened
    raise ViewerError(f"{V4_UNSUPPORTED}: il modulo v4 non espone unpack_krg4 ne' decrypt_stream")


def _normalize_v4(res: Any) -> Opened:
    if isinstance(res, bytes):
        return Opened(payload=res, format="KRG4")
    return Opened(
        payload=bytes(getattr(res, "payload", b"")),
        format=str(getattr(res, "format", "KRG4")),
        metadata=dict(getattr(res, "metadata", None) or {}),
        signed=bool(getattr(res, "signed", False)),
        signer_pk=getattr(res, "signer_pk", None),
        signature_label=getattr(res, "signature_label", None),
        fido2=getattr(res, "fido2_cred_id", None) is not None,
        legacy_passphrase=bool(getattr(res, "legacy_passphrase", False)),
    )


def decrypt_envelope(
    envelope: bytes,
    passphrase: str,
    *,
    expected_signer: Any = None,
    require_signature: bool = False,
    provider: Any = None,
) -> Opened:
    """Decifra in memoria. ``expected_signer``: 32 byte (NXS3) o ``CompositePublicKey`` (KRG4).

    KRG4 passa dal modulo ``kryptogram.v4`` (importato solo se serve).
    """
    if envelope.startswith(MAGIC_KRG4):
        return _open_v4(envelope, passphrase, expected_signer, require_signature, provider)
    res = unpack_envelope(
        envelope,
        passphrase,
        expected_signer=expected_signer,
        require_signature=require_signature,
        prf_provider=provider,
    )
    return _from_result(res)


def _needs_fido2(envelope: bytes) -> bool:
    if envelope.startswith(MAGIC_KRG4):
        return len(envelope) > 5 and bool(envelope[5] & FLAG_FIDO2_V4)
    out = _cli()._envelope_needs_fido2(envelope)
    return bool(out)


def _read_input(path_str: str) -> bytes:
    path = Path(path_str)
    if not path.is_file():
        raise ViewerError(f"il file '{path}' non esiste")
    try:
        with path.open("rb") as fh:
            head = fh.read(64)
            if head.lstrip().startswith(b"kgenv"):  # armatura kg32: dimensione limitata (difesa DoS, AUD-2)
                rest = fh.read(kg.MAX_ARMOR_BYTES + 1 - len(head))
                if len(head) + len(rest) > kg.MAX_ARMOR_BYTES:
                    raise ViewerError(f"'{path}': armatura kg32 troppo grande")
                return head + rest
            return head + fh.read()
    except OSError as exc:
        raise ViewerError(f"impossibile leggere '{path}': {exc.strerror or exc}") from exc


def _unlock(args: argparse.Namespace) -> Opened:
    """File -> busta -> passphrase (getpass) -> YubiKey se serve -> contenuto in memoria."""
    cli = _cli()
    envelope = load_envelope(_read_input(args.file))
    try:
        expected: Any = None
        if args.verify_key:
            if envelope.startswith(MAGIC_KRG4):  # KRG4: chiave composita ML-DSA-87 + ECDSA P-384
                expected = cli._read_pq_public(args.verify_key)
            else:
                expected = cli._read_hex_key(args.verify_key, "chiave pubblica")
        passphrase = cli.read_passphrase(args)
        provider = None
        if _needs_fido2(envelope):
            print("Questa busta richiede la YubiKey (PIN + tocco).", file=sys.stderr)
            provider = cli._get_provider()
    except cli.CliError as exc:
        raise ViewerError(str(exc)) from exc
    opened = decrypt_envelope(
        envelope,
        passphrase,
        expected_signer=expected,
        require_signature=bool(args.require_signature),
        provider=provider,
    )
    if opened.legacy_passphrase:
        print(LEGACY_PASSPHRASE_NOTICE, file=sys.stderr)
    info = f"Formato {opened.format}" + (", YubiKey verificata" if opened.fido2 else "")
    print(f"{info}. {signature_summary(opened)}", file=sys.stderr)
    return opened


# --------------------------------------------------------------------------------------
# Testo: sanificazione, paginatore
# --------------------------------------------------------------------------------------
def payload_as_text(opened: Opened) -> str | None:
    """Testo da mostrare, oppure None se il contenuto e' binario (NUL, UTF-8 non valido)."""
    orig = opened.metadata.get("orig")
    if isinstance(orig, str):
        return orig
    if b"\x00" in opened.payload:
        return None
    try:
        return opened.payload.decode("utf-8")
    except UnicodeDecodeError:
        return None


def sanitize_for_terminal(text: str) -> str:
    """Neutralizza sequenze di controllo (ESC, CSI, OSC...) che un file ostile userebbe contro il terminale.

    Restano ``\\n`` e ``\\t``; ``\\r`` diventa a capo; ogni altro carattere di controllo e' mostrato come ``^X``/U+XXXX.
    """
    out: list[str] = []
    for ch in text.replace("\r\n", "\n").replace("\r", "\n"):
        cat = unicodedata.category(ch)
        if ch in "\n\t":
            out.append(ch)
        elif ch == "\x7f":
            out.append("^?")
        elif ord(ch) < 32:
            out.append("^" + chr(ord(ch) + 64))
        elif cat in ("Cc", "Cf", "Zl", "Zp") and ch not in "‍‌":
            out.append(f"<U+{ord(ch):04X}>")
        else:
            out.append(ch)
    return "".join(out)


def _is_tty(stream: Any) -> bool:
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def page_text(
    text: str,
    out: Any = None,
    inp: Any = None,
    height: int | None = None,
    interactive: bool | None = None,
) -> None:
    """Paginatore minimo: ``height-1`` righe, poi Invio = avanti, ``q`` = esci. Senza terminale stampa tutto."""
    out = sys.stdout if out is None else out
    inp = sys.stdin if inp is None else inp
    if interactive is None:
        interactive = _is_tty(out) and _is_tty(inp)
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not interactive:
        for line in lines:
            out.write(line + "\n")
        return
    page = max(2, (height or shutil.get_terminal_size((80, DEFAULT_PAGE_LINES)).lines) - 1)
    pos = 0
    while pos < len(lines):
        for line in lines[pos : pos + page]:
            out.write(line + "\n")
        pos += page
        if pos >= len(lines):
            break
        out.write(f"-- {min(pos, len(lines))}/{len(lines)} righe: Invio = avanti, q = esci -- ")
        out.flush()
        answer = inp.readline()
        out.write("\n")
        if answer == "" or answer.strip().lower().startswith("q"):
            break


def cmd_view(args: argparse.Namespace) -> int:
    opened = _unlock(args)
    text = payload_as_text(opened)
    if text is None:
        raise ViewerError(
            f"il contenuto e' binario ({len(opened.payload)} byte): non si mostra sul terminale. "
            "Usare 'kryptogram open FILE' per aprirlo con un'applicazione, oppure 'kryptogram decrypt'"
        )
    page_text(sanitize_for_terminal(text))
    return 0


# --------------------------------------------------------------------------------------
# open: cartella temporanea privata, app, pulizia
# --------------------------------------------------------------------------------------
def sanitize_filename(name: str, default: str = "contenuto") -> str:
    """Nome di file sicuro: solo l'ultimo componente, niente controlli, niente caratteri vietati su Windows."""
    base = re.split(r"[\\/]", unicodedata.normalize("NFC", name))[-1]
    base = "".join(c for c in base if ord(c) >= 32 and c != "\x7f" and unicodedata.category(c) not in ("Cf", "Cc"))
    base = re.sub(r'[<>:"|?*]', "_", base).strip(" .")
    if not base:
        return default
    stem, dot, ext = base.partition(".")
    if stem.upper() in _WINDOWS_RESERVED:
        base = "_" + base
    if len(base) > 100:
        stem2, ext2 = os.path.splitext(base)
        base = stem2[: 100 - len(ext2)] + ext2
    return base or default


def suggested_name(opened: Opened) -> str:
    """Nome originale dai metadati (se presente e sanificato), altrimenti ``contenuto`` + estensione dedotta."""
    for key in _NAME_KEYS:
        value = opened.metadata.get(key)
        if isinstance(value, str) and value.strip():
            return sanitize_filename(value)
    payload = opened.payload
    for magic, ext in _SNIFF:
        if payload.startswith(magic):
            return "contenuto" + ext
    return "contenuto" + (".txt" if payload_as_text(opened) is not None else ".bin")


def _wipe_file(path: Path) -> None:
    """Sovrascrive con zeri (best effort) e cancella. Non segue i collegamenti simbolici."""
    try:
        st = path.lstat()
        if path.is_symlink() or not path.is_file():
            path.unlink()
            return
        os.chmod(path, 0o600)  # un'app potrebbe averlo reso di sola lettura
        fd = os.open(path, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "wb", buffering=0) as fh:
            left = st.st_size
            zeros = bytes(min(WIPE_CHUNK, max(left, 1)))
            while left > 0:
                n = min(len(zeros), left)
                fh.write(zeros[:n])
                left -= n
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass  # si prova comunque a rimuovere
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def wipe_directory(directory: Path) -> None:
    """Azzera e rimuove ogni file della cartella (anche quelli creati dall'applicazione), poi la cartella."""
    if not directory.exists() and not directory.is_symlink():
        return
    for root, dirs, files in os.walk(directory, topdown=False, followlinks=False):
        for f in files:
            _wipe_file(Path(root) / f)
        for d in dirs:
            p = Path(root) / d
            try:
                if p.is_symlink():
                    p.unlink()
                else:
                    p.rmdir()
            except OSError:
                shutil.rmtree(p, ignore_errors=True)
    try:
        directory.rmdir()
    except OSError:
        shutil.rmtree(directory, ignore_errors=True)


def _write_private_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # filesystem senza permessi POSIX


def launch_app(path: Path, app: str | None) -> None:
    """Apre ``path`` con l'app del sistema o con ``--app`` (senza shell). Con ``--app`` attende l'uscita del comando."""
    if app:
        argv = shlex.split(app, posix=os.name != "nt")
        if not argv:
            raise ViewerError("--app vuoto")
        try:
            subprocess.run([*argv, str(path)], check=False)  # noqa: S603
        except OSError as exc:
            raise ViewerError(f"impossibile avviare '{argv[0]}': {exc.strerror or exc}") from exc
        return
    if sys.platform == "win32":
        os.startfile(path)  # noqa: S606
        return
    opener = "open" if sys.platform == "darwin" else "xdg-open"
    exe = shutil.which(opener)
    if exe is None:
        raise ViewerError(f"'{opener}' non trovato: indicare l'applicazione con --app")
    try:
        subprocess.run([exe, str(path)], check=False)  # noqa: S603
    except OSError as exc:
        raise ViewerError(f"impossibile avviare '{opener}': {exc.strerror or exc}") from exc


def wait_for_enter() -> None:
    """Attende Invio (o fine input) prima di cancellare il file."""
    print("Premi Invio per chiudere e cancellare il file temporaneo...", file=sys.stderr, flush=True)
    sys.stdin.readline()


# tmpfs in RAM di Linux, scelto di proposito.
RAM_TMP = "/dev/shm"  # noqa: S108  # nosec B108


def default_tmp_base(explicit: str | None = None) -> tuple[str | None, str]:
    """Base per la cartella temporanea di ``open``: ``(cartella o None=sistema, messaggio per l'utente)``.

    ``--tmpdir`` ha sempre la precedenza. Su Linux si preferisce ``/dev/shm`` (RAM) se esiste ed e' scrivibile:
    il chiaro non tocca il disco (niente journal, snapshot o blocchi SSD da cui recuperarlo). Altrimenti il
    temporaneo di sistema, che di solito e' su disco.
    """
    if explicit:
        return explicit, f"Cartella temporanea indicata con --tmpdir: {explicit}."
    ram = RAM_TMP
    if sys.platform.startswith("linux") and os.path.isdir(ram) and os.access(ram, os.W_OK | os.X_OK):
        return ram, (f"Uso {ram} (memoria RAM): il file in chiaro non viene scritto su disco, quindi non resta "
                     "nei journal, negli snapshot o nei blocchi dell'SSD.")
    return None, ("Uso la cartella temporanea di sistema, di solito su disco: il file in chiaro puo' lasciare "
                  "tracce recuperabili (indicare un disco RAM con --tmpdir).")


OPEN_WARNING = (
    "Avviso: l'applicazione puo' lasciare cache, 'file recenti', miniature o copie di ripristino fuori da questa "
    "cartella; la sovrascrittura con zeri e' best effort e non e' garantita su SSD o filesystem con journaling."
)


def cmd_open(args: argparse.Namespace) -> int:
    tmp: Path | None = None
    try:
        opened = _unlock(args)
        name = suggested_name(opened)
        base, base_note = default_tmp_base(args.tmpdir)
        tmp = Path(tempfile.mkdtemp(prefix="kryptogram-", dir=base))
        os.chmod(tmp, 0o700)
        print(base_note, file=sys.stderr)
        target = tmp / name
        _write_private_file(target, opened.payload)
        print(f"File temporaneo: {target}", file=sys.stderr)
        print(OPEN_WARNING, file=sys.stderr)
        launch_app(target, args.app)
        wait_for_enter()
        return 0
    except KeyboardInterrupt:
        print("\nInterrotto: pulizia del file temporaneo.", file=sys.stderr)
        return 130
    finally:
        if tmp is not None:
            wipe_directory(tmp)
            if tmp.exists():
                print(f"Avviso: impossibile rimuovere '{tmp}': cancellarla a mano.", file=sys.stderr)
            else:
                print("File temporaneo azzerato e rimosso.", file=sys.stderr)


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------
def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("file", help="Busta cifrata (binaria, base64url o armatura kg32)")
    p.add_argument(
        "--verify-key",
        help="File con la chiave pubblica del firmatario atteso (esadecimale: Ed25519 per NXS3, composita per KRG4)",
    )
    p.add_argument("--require-signature", action="store_true", help="Rifiuta le buste non firmate")
    p.add_argument(
        "--passphrase-stdin",
        action="store_true",
        help="Legge la passphrase da stdin non interattivo (mai da argv o ambiente)",
    )


def register_cli(subparsers: Any) -> None:
    """Registra ``view`` e ``open`` su un oggetto subparsers di argparse."""
    vw = subparsers.add_parser("view", help="Mostra un file cifrato (testo) senza scrivere nulla su disco")
    _add_common(vw)
    op = subparsers.add_parser("open", help="Apre un file cifrato con un'app in una cartella temporanea privata")
    _add_common(op)
    op.add_argument("--app", help="Comando dell'applicazione (default: app predefinita del sistema)")
    op.add_argument("--tmpdir", help="Cartella dove creare quella temporanea (default: /dev/shm su Linux se "
                         "disponibile, altrimenti il temporaneo di sistema)")
    vw.set_defaults(func=cmd_view)
    op.set_defaults(func=cmd_open)


COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {"view": cmd_view, "open": cmd_open}
