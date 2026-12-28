#!/usr/bin/env python3
"""KryptoGram - server MCP «AI cieca» (trasporto stdio).

Un'AI collegata a questo server puo' **cifrare** file verso la chiave pubblica dell'utente, elencarli e verificarne la
struttura/firma, ma non puo' decifrare nulla: il server non possiede e non legge mai chiavi segrete, ``.krgid``,
quote di recupero o passphrase, e non espone alcuno strumento che restituisca contenuti (in chiaro o cifrati).

Strumenti (solo questi): ``encrypt_file``, ``list_files``, ``scan``, ``verify_file``, ``public_identity``.

Il file ha due strati:

* :class:`BlindPolicy` e :func:`load_config`: logica pura, senza dipendenze da ``mcp`` (testabile ovunque);
* :func:`build_server` e :func:`main`: wrapper MCP, che importa il pacchetto opzionale ``mcp`` solo quando serve.

Avvio: ``python -m kryptogram.mcp_server --config FILE`` (o variabile ``KRYPTOGRAM_MCP_CONFIG``).
I log vanno solo su stderr (stdout e' il canale del protocollo) e non contengono mai percorsi o contenuti.
"""

from __future__ import annotations

import argparse
import contextlib
import hmac
import importlib
import json
import logging
import os
import re
import secrets
import stat
import sys
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from . import identity, kem, pq, tools
from . import v4 as kv4

tomllib: Any
try:  # Python >= 3.11
    tomllib = importlib.import_module("tomllib")
except ImportError:  # pragma: no cover - Python 3.10: solo JSON
    tomllib = None

log = logging.getLogger("kryptogram.mcp")

ENV_CONFIG = "KRYPTOGRAM_MCP_CONFIG"
DEFAULT_MAX_MIB = 512
MAX_LIST_ENTRIES = 1000
TOOL_NAMES = ("encrypt_file", "list_files", "scan", "verify_file", "public_identity")
_CONFIG_KEYS = {"recipient", "recovery", "allowed_roots", "max_file_size_mib", "signer_public_key", "recipient_rid",
                "recovery_rid"}
# Nomi dei file sensibili (AUD-12). I nomi reali prodotti da KryptoGram: identita' ``NOME.krgid``; quote codex32
# ``quota-<id>-<NN>-<indice>.txt`` (``recovery split --print``), ``*.shares`` negli esempi, stringhe che iniziano con
# ``ms1``. Il confronto e' per PAROLE (spezzando su tutto cio' che non e' lettera/cifra), non per sottostringa:
# «aliquota.pdf» passa, «quota-ab12-01-a.txt», «le_quote.docx» e «io.krgid.bak» no.
_FORBIDDEN_WORDS = frozenset({"krgid", "quota", "quote", "shares", "ms1"})
_WORD_SPLIT = re.compile(r"[^0-9a-z]+")
_WORD_NUMBERED = re.compile(r"^(?:quota|quote|shares)[0-9]+$")  # es. «quota1.txt»
_WINDOWS_RESERVED = frozenset({"con", "prn", "aux", "nul", "conin$", "conout$",
                               *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10))})
_REPARSE_FLAG = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT (Windows)
_RID_HEX = re.compile(r"[0-9a-fA-F]{64}")
_SHORT_ALIAS = re.compile(r"~[0-9]")  # alias 8.3 di Windows (es. QUOTA-~1.TXT): non verificabili, si rifiutano
_PATH_LIMIT = 4096
_SECRET_PREFIXES = (b"ms1", b"MS1")  # codex32: quote/segreto di recupero


def _bucket(n: int) -> int:
    """Dimensione arrotondata per eccesso alla potenza di 2 (minimo 1 KiB). AUD-13: all'AI si danno solo ordini di
    grandezza, non la lunghezza esatta del file (che puo' rivelare contenuto o tipo). La potenza di 2 e' piu' grossolana
    del KiB (un file da 3 000 o da 4 000 byte danno lo stesso valore) e ha al piu' ~40 valori possibili."""
    return 1024 if n <= 1024 else 1 << (n - 1).bit_length()


class McpError(Exception):
    """Errore d'uso: il messaggio (in italiano) e' sicuro da mostrare all'AI, senza percorsi fuori allowlist."""


class ConfigError(McpError):
    """Configurazione mancante o non valida: il server rifiuta di avviarsi."""


# --------------------------------------------------------------------------------------
# Configurazione
# --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class McpConfig:
    recipient: kem.RecipientPublicKey
    recovery: kem.RecipientPublicKey | None
    roots: tuple[Path, ...]  # gia' risolte con realpath
    max_bytes: int
    signer_pk: pq.CompositePublicKey | None = None
    recovery_pinned: bool = False  # AUD2-1: 'recovery_rid' presente e verificato


def _normalize_name(name: str) -> str:
    """Forma di confronto di un nome: NFKC (include i due punti a larghezza piena), minuscole (casefold), senza
    spazi e punti finali (Windows li ignora: ``x.krgid.`` e ``x.krgid `` sono lo stesso file di ``x.krgid``)."""
    return unicodedata.normalize("NFKC", name).casefold().rstrip(" .")


def _is_forbidden_name(name: str) -> bool:
    """True se il nome di un file e' da rifiutare (fail closed nei casi dubbi): identita'/quote di recupero, flussi
    alternativi NTFS (``:``), nomi riservati e alias brevi 8.3 di Windows. Vale su ogni sistema operativo."""
    if not name:
        return False
    if ":" in name or "\0" in name:  # ADS «file.krgid::$DATA»: su Linux il nome e' valido ma lo si rifiuta comunque
        return True
    norm = _normalize_name(name)
    if not norm or _SHORT_ALIAS.search(norm):  # nome fatto solo di spazi/punti, o alias 8.3
        return True
    if norm.split(".", 1)[0].rstrip(" ") in _WINDOWS_RESERVED:
        return True
    if norm.startswith("ms1"):  # codex32: «ms1...» anche senza separatore
        return True
    words = [w for w in _WORD_SPLIT.split(norm) if w]
    return any(w in _FORBIDDEN_WORDS or _WORD_NUMBERED.match(w) for w in words)


def _read_config_file(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"configurazione non leggibile: {exc.strerror or exc}") from exc
    try:
        if path.suffix.lower() == ".json":
            data = json.loads(raw.decode("utf-8"))
        elif tomllib is not None:
            data = tomllib.loads(raw.decode("utf-8"))
        else:  # pragma: no cover
            raise ConfigError("su Python 3.10 la configurazione deve essere un file .json")
    except ConfigError:
        raise
    except (ValueError, UnicodeDecodeError) as exc:
        raise ConfigError(f"configurazione non valida (sintassi): {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("configurazione non valida: serve un oggetto/tabella al livello principale")
    return data


def _config_path(value: Any, what: str, base: Path) -> Path:
    if not isinstance(value, str) or not value or "\0" in value:
        raise ConfigError(f"configurazione: '{what}' deve essere un percorso (testo non vuoto)")
    p = Path(value).expanduser()
    return p if p.is_absolute() else base / p


def _load_public(path: Path, what: str) -> kem.RecipientPublicKey:
    if _is_forbidden_name(path.name):
        raise ConfigError(f"configurazione: '{what}' punta a un file non ammesso (.krgid/quote): servono solo "
                          "chiavi PUBBLICHE (.krgpub)")
    try:
        return identity.read_public_file(path)
    except identity.IdentityError as exc:
        raise ConfigError(f"configurazione: chiave pubblica '{what}' non valida: {exc}") from exc


def _check_rid(field: str, what: str, expected: Any, key: kem.RecipientPublicKey) -> None:
    """AUD-14 / AUD2-1: se la configurazione fissa l'impronta attesa di una chiave (``recipient_rid``/``recovery_rid``),
    il ``.krgpub`` caricato deve coincidere (chi sostituisce il file non puo' piu' redirigere la cifratura senza che il
    server rifiuti di partire). Servono tutti i 64 caratteri esadecimali del ``rid`` (SHA3-256): niente prefissi."""
    if expected is None:
        return
    if not isinstance(expected, str) or not _RID_HEX.fullmatch(expected.strip()):
        raise ConfigError(f"configurazione: '{field}' deve essere il rid completo (64 caratteri esadecimali, "
                          "da 'kryptogram identity list --full' o 'identity from-recovery')")
    if not hmac.compare_digest(bytes.fromhex(expected.strip()), key.rid):
        raise ConfigError(f"configurazione: la chiave pubblica '{what}' NON ha il rid atteso ('{field}'): "
                          "il file e' stato sostituito o la configurazione e' sbagliata. Il server non parte")


def _check_recipient_rid(expected: Any, recipient: kem.RecipientPublicKey) -> None:
    _check_rid("recipient_rid", "recipient", expected, recipient)


def load_config(path: str | os.PathLike[str]) -> McpConfig:
    """Legge e valida la configurazione (TOML o JSON). Solleva :class:`ConfigError` a ogni anomalia."""
    cfg_path = Path(path)
    data = _read_config_file(cfg_path)
    base = cfg_path.resolve().parent
    unknown = sorted(set(data) - _CONFIG_KEYS)
    if unknown:
        raise ConfigError(f"configurazione: chiavi sconosciute: {', '.join(unknown)}")
    if "recipient" not in data:
        raise ConfigError("configurazione: manca 'recipient' (percorso del .krgpub del destinatario principale)")
    recipient = _load_public(_config_path(data["recipient"], "recipient", base), "recipient")
    _check_recipient_rid(data.get("recipient_rid"), recipient)
    recovery: kem.RecipientPublicKey | None = None
    if data.get("recovery") is None:
        if data.get("recovery_rid") is not None:
            raise ConfigError("configurazione: 'recovery_rid' presente ma manca 'recovery'")
    else:
        recovery = _load_public(_config_path(data["recovery"], "recovery", base), "recovery")
        _check_rid("recovery_rid", "recovery", data.get("recovery_rid"), recovery)
        if recovery.rid == recipient.rid:
            raise ConfigError("configurazione: 'recovery' coincide con 'recipient'")
    roots_raw = data.get("allowed_roots")
    if not isinstance(roots_raw, list) or not roots_raw:
        raise ConfigError("configurazione: 'allowed_roots' deve essere una lista non vuota di cartelle")
    roots: list[Path] = []
    for item in roots_raw:
        real = Path(os.path.realpath(_config_path(item, "allowed_roots", base)))
        if not real.is_dir():
            raise ConfigError("configurazione: una cartella di 'allowed_roots' non esiste o non e' una cartella")
        if real == Path(real.anchor):
            raise ConfigError("configurazione: la radice del filesystem non e' ammessa in 'allowed_roots'")
        if real not in roots:
            roots.append(real)
    max_mib = data.get("max_file_size_mib", DEFAULT_MAX_MIB)
    if isinstance(max_mib, bool) or not isinstance(max_mib, int) or not 1 <= max_mib <= 1_048_576:
        raise ConfigError("configurazione: 'max_file_size_mib' deve essere un intero tra 1 e 1048576")
    signer: pq.CompositePublicKey | None = None
    if data.get("signer_public_key") is not None:
        signer = _load_signer(_config_path(data["signer_public_key"], "signer_public_key", base))
    return McpConfig(recipient, recovery, tuple(roots), max_mib * 1024 * 1024, signer,
                     recovery_pinned=data.get("recovery_rid") is not None)


def _load_signer(path: Path) -> pq.CompositePublicKey:
    if _is_forbidden_name(path.name):
        raise ConfigError("configurazione: 'signer_public_key' punta a un file non ammesso")
    try:
        raw = path.read_bytes()
        if len(raw) > 16 * 1024:
            raise ConfigError("configurazione: 'signer_public_key' non sembra una chiave pubblica")
        key = bytes.fromhex("".join(raw.decode("ascii").split()))
        return pq.CompositePublicKey.from_bytes(key)
    except ConfigError:
        raise
    except (OSError, ValueError, UnicodeDecodeError, pq.PQFormatError) as exc:
        raise ConfigError(f"configurazione: chiave pubblica di firma non valida ({type(exc).__name__})") from exc


# --------------------------------------------------------------------------------------
# Logica degli strumenti
# --------------------------------------------------------------------------------------
_DENIED = "percorso non consentito: deve stare dentro le cartelle autorizzate ed essere un file normale"


class BlindPolicy:
    """Strumenti «AI cieca»: cifrano verso le chiavi pubbliche configurate, non decifrano mai."""

    def __init__(self, config: McpConfig) -> None:
        self.config = config
        self.recipients: list[kem.RecipientPublicKey] = [config.recipient]
        if config.recovery is not None:
            self.recipients.append(config.recovery)

    # -- percorsi ---------------------------------------------------------------------
    def _inside(self, real: Path) -> bool:
        return any(real == r or r in real.parents for r in self.config.roots)

    def _resolve(self, raw: Any) -> Path:
        """Percorso risolto (realpath, symlink seguiti), dentro l'allowlist. Altrimenti ``McpError`` generico."""
        if not isinstance(raw, str) or not raw or "\0" in raw or len(raw) > _PATH_LIMIT:
            raise McpError("percorso non valido")
        p = Path(raw)
        if ".." in p.parts:
            raise McpError("percorso non consentito: '..' non e' ammesso")
        if not p.is_absolute():
            p = self.config.roots[0] / p
        real = Path(os.path.realpath(p))
        if not self._inside(real):
            raise McpError(_DENIED)
        if _is_forbidden_name(real.name) or _is_forbidden_name(p.name):
            raise McpError("file non ammesso: identita' (.krgid) e quote di recupero non sono accessibili")
        return real

    def _open_source(self, raw: Any) -> tuple[Path, int, int]:
        """Apre in sola lettura un file regolare ammesso. Restituisce (percorso reale, fd, dimensione)."""
        real = self._resolve(raw)
        try:
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
            # O_NOFOLLOW/O_NONBLOCK esistono solo su POSIX; su Windows resta il controllo su realpath e fstat.
            flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(real, flags)
        except OSError:
            raise McpError("file non trovato o non leggibile") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise McpError(_DENIED)
            if st.st_size > self.config.max_bytes:
                raise McpError(f"file troppo grande (limite {self.config.max_bytes // (1024 * 1024)} MiB)")
            head = os.read(fd, 4)  # os.pread non esiste su Windows
            os.lseek(fd, 0, os.SEEK_SET)
            if head[:3] in _SECRET_PREFIXES:
                raise McpError("file non ammesso: sembra una quota di recupero")
        except BaseException:
            os.close(fd)
            raise
        return real, fd, st.st_size

    def _output_path(self, src: Path, out_path: str | None, anonymize: bool) -> Path:
        if out_path is None:
            folder, fixed = src.parent, None
        else:
            target = self._resolve_loose(out_path)
            if target.is_dir():
                folder, fixed = target, None
            else:
                folder, fixed = target.parent, target.name
        if not folder.is_dir() or not self._inside(folder):
            raise McpError("cartella di destinazione non consentita o inesistente")
        if anonymize and fixed is not None:
            raise McpError("con anonymize=true 'out_path' puo' essere solo una cartella esistente")
        if anonymize:
            while True:
                cand = folder / f"{secrets.token_hex(8)}.krg"
                if not os.path.lexists(cand):
                    break
        else:
            cand = folder / (fixed if fixed is not None else src.name + ".krg")
        if not cand.name.endswith(".krg"):
            # Solo nomi .krg: l'AI non puo' creare file di altro tipo (e l'MCP non sovrascrive mai nulla).
            raise McpError("il file di destinazione deve avere estensione .krg")
        if _is_forbidden_name(cand.name) or cand.name.endswith(".partial"):
            raise McpError("nome di destinazione non ammesso")
        if os.path.islink(cand):
            raise McpError(_DENIED)
        if cand == src:
            raise McpError("la destinazione coincide con il file di origine")
        return cand

    def _resolve_loose(self, raw: Any) -> Path:
        """Come ``_resolve`` ma per un percorso che puo' non esistere (output): risolve il genitore."""
        if not isinstance(raw, str) or not raw or "\0" in raw or len(raw) > _PATH_LIMIT:
            raise McpError("percorso non valido")
        p = Path(raw)
        if ".." in p.parts:
            raise McpError("percorso non consentito: '..' non e' ammesso")
        if not p.is_absolute():
            p = self.config.roots[0] / p
        if os.path.lexists(p) or not p.name:
            real = Path(os.path.realpath(p))  # esiste (anche symlink): si segue fino in fondo
        else:
            real = Path(os.path.realpath(p.parent)) / p.name
        if not self._inside(real):
            raise McpError(_DENIED)
        return real

    # -- strumenti --------------------------------------------------------------------
    def encrypt_file(self, path: str, out_path: str | None = None, anonymize: bool = False) -> dict[str, Any]:
        """Cifra ``path`` in KRG4 verso le chiavi pubbliche configurate (nessun segreto). Non cancella l'originale
        e non sovrascrive mai una destinazione esistente (AUD-1/KI-11: nessun parametro ``overwrite``)."""
        src, fd, size = self._open_source(path)
        try:
            out = self._output_path(src, out_path, bool(anonymize))
            if os.path.lexists(out):
                raise McpError("il file esiste: scegli un altro nome (l'MCP non sovrascrive mai)")
            try:
                with os.fdopen(fd, "rb") as fin:
                    fd = -1
                    with kv4.atomic_write(out, overwrite=False) as dst:
                        written = kv4.encrypt_stream(fin, size, dst, None, recipients=self.recipients,
                                                     name=None if anonymize else src.name)
            except FileExistsError:
                raise McpError("il file esiste: scegli un altro nome (l'MCP non sovrascrive mai)") from None
            except ValueError as exc:
                raise McpError(f"cifratura non riuscita (il file e' cambiato durante la lettura?): {exc}") from None
            except OSError as exc:
                raise McpError(f"scrittura non riuscita: {exc.strerror or 'errore di I/O'}") from None
        finally:
            if fd >= 0:
                os.close(fd)
        log.info("encrypt_file: ok (%d byte in, %d byte out)", size, written)
        return {"out_path": str(out), "bytes_in": _bucket(size), "bytes_out": _bucket(written),
                "sizes_rounded": "potenza di 2 per eccesso (minimo 1 KiB)", "format": "KRG4",
                "recipients": len(self.recipients), "original_kept": True, "anonymized": bool(anonymize)}

    def _is_reparse(self, st: os.stat_result) -> bool:
        """Windows: giunzioni e altri reparse point (``is_symlink()`` non vede le giunzioni NTFS)."""
        return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG)

    def _safe_entry(self, e: os.DirEntry[str]) -> str | None:
        """``'file'``/``'dir'`` se la voce e' ammessa, altrimenti ``None`` (AUD2-7: controllo su OGNI voce, non solo
        sulla radice): niente symlink, giunzioni o reparse point, e il ``realpath`` deve restare nelle radici."""
        try:
            if e.is_symlink() or getattr(e, "is_junction", lambda: False)():
                return None
            st = e.stat(follow_symlinks=False)
            if self._is_reparse(st):
                return None
            real = Path(os.path.realpath(e.path))
        except OSError:
            return None
        if not self._inside(real):
            return None
        if stat.S_ISDIR(st.st_mode):
            return "dir"
        return "file" if stat.S_ISREG(st.st_mode) else None

    def _scan_entry(self, path: Path) -> tools.ScanEntry:
        """Metadati di un file gia' verificato, letti tramite descrittore (riduce il TOCTOU: dopo l'apertura si
        ricontrolla che sia un file regolare e che sia lo stesso della verifica)."""
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            before = os.lstat(path)
            fd = os.open(path, flags)
        except OSError as exc:
            return tools.ScanEntry(str(path), 0, tools.KIND_ERROR, "raw", None, exc.strerror or "errore")
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or self._is_reparse(st)
                    or (before.st_ino and (st.st_ino, st.st_dev) != (before.st_ino, before.st_dev))
                    or not self._inside(Path(os.path.realpath(path)))):
                return tools.ScanEntry(str(path), 0, tools.KIND_ERROR, "raw", None, "non ammesso")
            with os.fdopen(fd, "rb", closefd=False) as fh:
                head = fh.read(tools.SCAN_READ_LIMIT)
            entry = tools.classify_head(head, st.st_size, False)
            entry.path = str(path)
            return entry
        finally:
            os.close(fd)

    def _entries(self, directory: str, recursive: bool) -> tuple[list[tools.ScanEntry], bool]:
        root = self._resolve(directory)
        if not root.is_dir():
            raise McpError("non e' una cartella")
        files: list[Path] = []
        stack = [root]
        while stack and len(files) <= MAX_LIST_ENTRIES:
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    items = sorted(it, key=lambda x: x.name)
            except OSError:
                continue
            subdirs: list[Path] = []
            for e in items:
                kind = self._safe_entry(e)
                if kind == "file" and not _is_forbidden_name(e.name):
                    files.append(Path(e.path))
                elif kind == "dir" and recursive and e.name != ".git":
                    subdirs.append(Path(e.path))
                if len(files) > MAX_LIST_ENTRIES:
                    break
            stack.extend(reversed(subdirs))
        truncated = len(files) > MAX_LIST_ENTRIES
        entries = []
        for f in files[:MAX_LIST_ENTRIES]:
            entry = self._scan_entry(f)
            entry.path = str(f.relative_to(root))
            entries.append(entry)
        return entries, truncated

    def list_files(self, dir: str, recursive: bool = False) -> dict[str, Any]:
        """Elenco dei file (nome, dimensione, tipo di busta, rischio): solo metadati in chiaro dell'header."""
        entries, truncated = self._entries(dir, recursive)
        return {"files": [{"path": e.path, "size": _bucket(e.size), "kind": e.kind, "risk": e.risk} for e in entries],
                "truncated": truncated}

    def scan(self, dir: str, recursive: bool = True) -> dict[str, Any]:
        """Stato delle buste in ``dir`` (come ``kryptogram scan``): solo metadati dell'header, nessuna decifratura."""
        entries, truncated = self._entries(dir, recursive)
        return {"entries": [{**e.to_dict(), "size": _bucket(e.size)} for e in entries], "truncated": truncated}

    def verify_file(self, path: str) -> dict[str, Any]:
        """Controllo di struttura e, se la busta KRG4 e' firmata, verifica della firma. Nessuna decifratura."""
        real, fd, size = self._open_source(path)
        with os.fdopen(fd, "rb") as fh:
            entry = tools.scan_file(real, show_glyph_ratio=False)
            out: dict[str, Any] = {"kind": entry.kind, "size": _bucket(size), "structure_ok": entry.risk is not None,
                                   "note": entry.note, "signed": entry.signed}
            if entry.kind != tools.KIND_KRG4 or entry.container != "raw" or entry.risk is None:
                out["signature"] = "non applicabile"
                return out
            out.update(self._verify_signature(fh, size))
        return out

    def _verify_signature(self, fh: Any, size: int) -> dict[str, Any]:
        try:
            fixed = fh.read(kv4.FIXED_HEADER_LEN)
            ext_len = kv4._parse_fixed_header(fixed)[4]
            info = kv4.inspect_header(fixed + fh.read(ext_len))
            ss_header = fh.read(kv4.SS_HEADER_LEN)
            layout = kv4.stream_layout(info, size)
        except (ValueError, RuntimeError) as exc:
            return {"structure_ok": False, "signature": "non verificabile", "note": f"struttura non valida: {exc}"}
        if not info.signed or info.signer_pk is None:
            return {"signature": "assente"}
        signer = pq.CompositePublicKey.from_bytes(info.signer_pk)
        res: dict[str, Any] = {"signer_fingerprint": signer.fingerprint().hex()}
        try:
            fh.seek(size - kv4.SIGNATURE_LEN)
            signature = fh.read(kv4.SIGNATURE_LEN)
            stream_hash = kv4._hash_cipher_region(fh, info, layout)
            pq.verify(signer, info.header + info.ext + ss_header, stream_hash, signature)
        except pq.InvalidHybridSignatureError:
            res["signature"] = "NON VALIDA"
            return res
        except (ValueError, RuntimeError) as exc:
            res["signature"] = "non verificabile"
            res["note"] = str(exc)
            return res
        expected = self.config.signer_pk
        if expected is None:
            res["signature"] = "valida (firmatario non verificato: nessuna chiave di firma configurata)"
            res["signer_matches_configured"] = None
        elif expected.fingerprint() == signer.fingerprint():
            res["signature"] = "valida"
            res["signer_matches_configured"] = True
        else:
            res["signature"] = "valida ma il firmatario NON e' quello configurato"
            res["signer_matches_configured"] = False
        return res

    def public_identity(self) -> dict[str, Any]:
        """Impronta (rid SHA3-256) e Sigillo delle chiavi pubbliche configurate."""
        def one(pk: kem.RecipientPublicKey) -> dict[str, str]:
            return {"rid": pk.rid.hex(), "sigil": identity.describe_public(pk, ascii_mode=True).split("\n", 1)[1]}

        out: dict[str, Any] = {"recipient": one(self.config.recipient), "recovery": None, "signer_fingerprint": None}
        if self.config.recovery is not None:
            out["recovery"] = one(self.config.recovery)
        if self.config.signer_pk is not None:
            out["signer_fingerprint"] = self.config.signer_pk.fingerprint().hex()
        return out


# --------------------------------------------------------------------------------------
# Wrapper MCP
# --------------------------------------------------------------------------------------
_F = TypeVar("_F", bound=Callable[..., Any])


def _guarded(name: str, fn: _F, error_cls: type[Exception] = ValueError) -> _F:
    """Converte gli errori in messaggi in italiano; gli errori imprevisti non rivelano dettagli."""
    import functools

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except McpError as exc:
            log.warning("%s: rifiutato", name)
            raise error_cls(str(exc)) from None
        except Exception as exc:
            log.error("%s: errore interno (%s)", name, type(exc).__name__)
            raise error_cls("errore interno del server (dettagli solo nel log su stderr)") from None

    return wrapper  # type: ignore[return-value]


def build_server(policy: BlindPolicy) -> Any:
    """Crea il server MCP (richiede il pacchetto opzionale ``mcp``: ``pip install kryptogram[mcp]``)."""
    try:
        try:
            server_cls = importlib.import_module("mcp.server.mcpserver").MCPServer  # mcp >= 2
            error_cls = importlib.import_module("mcp.server.mcpserver.exceptions").ToolError
        except (ImportError, AttributeError):
            server_cls = importlib.import_module("mcp.server.fastmcp").FastMCP  # mcp 1.x
            error_cls = importlib.import_module("mcp.server.fastmcp.exceptions").ToolError
    except ImportError:
        raise ConfigError("il pacchetto 'mcp' non e' installato: pip install 'kryptogram[mcp]'") from None
    server = server_cls(
        "kryptogram-ai-cieca",
        instructions=("Cifra file verso la chiave pubblica dell'utente (KRG4). Non puo' decifrare ne' leggere "
                      "contenuti: solo cifratura, elenco/scan, verifica della struttura/firma e impronta pubblica."),
    )

    def encrypt_file(path: str, out_path: str | None = None, anonymize: bool = False) -> dict[str, Any]:
        """Cifra un file (KRG4) verso le chiavi pubbliche configurate, senza segreti. Non cancella l'originale e
        non sovrascrive mai: se la destinazione esiste, errore (scegli un altro nome). anonymize: nome casuale .krg
        e nome originale omesso."""
        return policy.encrypt_file(path, out_path, anonymize)

    def list_files(dir: str, recursive: bool = False) -> dict[str, Any]:
        """Elenca i file di una cartella autorizzata con tipo di busta e rischio (solo metadati dell'header)."""
        return policy.list_files(dir, recursive)

    def scan(dir: str, recursive: bool = True) -> dict[str, Any]:
        """Stato delle buste in una cartella autorizzata (metadati dell'header, nessuna decifratura)."""
        return policy.scan(dir, recursive)

    def verify_file(path: str) -> dict[str, Any]:
        """Verifica la struttura di una busta e, se firmata, la firma con la chiave pubblica configurata."""
        return policy.verify_file(path)

    def public_identity() -> dict[str, Any]:
        """Impronta e Sigillo delle chiavi pubbliche (destinatario, recupero) usate per cifrare."""
        return policy.public_identity()

    for fn in (encrypt_file, list_files, scan, verify_file, public_identity):
        server.tool(name=fn.__name__)(_guarded(fn.__name__, fn, error_cls))
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m kryptogram.mcp_server",
                                     description="Server MCP «AI cieca» di KryptoGram (stdio): cifra, non decifra.")
    parser.add_argument("--config", default=os.environ.get(ENV_CONFIG), metavar="FILE",
                        help=f"configurazione TOML/JSON (oppure variabile {ENV_CONFIG})")
    parser.add_argument("--check", action="store_true", help="controlla la configurazione, stampa l'identita' e esce")
    args = parser.parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s kryptogram-mcp %(message)s")
    try:
        if not args.config:
            raise ConfigError(f"configurazione mancante: usare --config FILE o la variabile {ENV_CONFIG}")
        policy = BlindPolicy(load_config(args.config))
        if args.check:
            print(json.dumps(policy.public_identity(), ensure_ascii=False, indent=2))
            return 0
        server = build_server(policy)
    except ConfigError as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 2
    if policy.config.recovery is not None and not policy.config.recovery_pinned:
        log.warning("'recovery' non e' fissata da 'recovery_rid': chi sostituisce quel file legge i nuovi file senza "
                    "che tu te ne accorga. Aggiungi 'recovery_rid' (AUD2-1)")
    log.info("avvio: %d destinatari, %d cartelle autorizzate", len(policy.recipients), len(policy.config.roots))
    with contextlib.suppress(KeyboardInterrupt):
        server.run("stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
