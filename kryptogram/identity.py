"""KryptoGram - identita' a chiave pubblica (``docs/spec-krg4-recipients.md``, "Chiavi").

Un'identita' ``NOME`` vive nella cartella di configurazione (``<config>/identities/``):

- ``NOME.krgid``: la chiave segreta (``0x01 || seed_PQ || scalare P-384``, 113 byte) cifrata come busta KRG4 ordinaria
  con passphrase ed eventuale YubiKey (``meta.name`` = nome dell'identita'), permessi 0600. La chiave segreta non
  esiste mai in chiaro su disco;
- ``NOME.krgpub``: la chiave pubblica (1666 byte, binaria; condivisibile anche come armatura kg32 con HRP ``kgpk``).

Il destinatario di recupero non ha file: si deriva in memoria dal segreto codex32 (:func:`public_from_recovery`,
:func:`kryptogram.kem.recovery_keypair`). La derivazione non ha KDF lenta: per questo si accettano solo segreti ad alta
entropia (master secret casuale di ``recovery new``) e si rifiuta la cornice di passphrase di ``recovery split
--passphrase`` (KI-2/KI-19 in ``docs/review/KNOWN_ISSUES.md``).
"""

from __future__ import annotations

import contextlib
import io
import os
import re
from dataclasses import dataclass
from pathlib import Path

from . import glyphs, kem
from . import recovery as krecovery
from . import v4 as kv4
from ._memory import MemoryReader, wipe, wipe_bytesio
from .crypto import KDFParams, KDFProfile
from .fido2 import Fido2EncryptParams, PrfProvider, config_dir

__all__ = [
    "IdentityError",
    "IdentityInfo",
    "KRGID_SUFFIX",
    "KRGPUB_SUFFIX",
    "identities_dir",
    "check_identity_name",
    "create_identity",
    "load_identity",
    "load_public",
    "list_identities",
    "export_public",
    "identity_uses_fido2",
    "armor_public",
    "parse_public",
    "read_public_file",
    "is_passphrase_recovery_secret",
    "public_from_recovery",
    "describe_public",
]

KRGID_SUFFIX = ".krgid"
KRGPUB_SUFFIX = ".krgpub"
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_PUBLIC_TEXT_LIMIT = 16 * 1024  # una chiave pubblica armata: ~3,4 KiB in ASCII, ~9 KiB con i glifi (43 righe)
_PUBLIC_MAX_LINES = 64  # righe dell'armatura kgpk: 43 reali (1666 byte / 40 + riga di integrita')


class IdentityError(ValueError):
    """Errore di gestione delle identita' (nome, file mancanti o incoerenti, sovrascrittura)."""


@dataclass(frozen=True)
class IdentityInfo:
    """Riga di ``identity list``: solo dati non segreti."""

    name: str
    rid: bytes | None  # None se manca il file .krgpub
    fido2: bool  # il file .krgid richiede anche la YubiKey


# --------------------------------------------------------------------------------------
# Percorsi
# --------------------------------------------------------------------------------------
def identities_dir(directory: str | os.PathLike[str] | None = None) -> Path:
    """Cartella delle identita' (``<config>/identities``), senza crearla."""
    return Path(directory) if directory is not None else config_dir() / "identities"


def check_identity_name(name: str) -> str:
    """Nome ammesso: 1..64 caratteri ``[A-Za-z0-9._-]``, il primo alfanumerico (niente percorsi)."""
    if not isinstance(name, str) or _NAME_RE.fullmatch(name) is None:
        raise IdentityError("nome identita' non valido: 1..64 caratteri tra lettere, cifre, '.', '_' e '-' "
                            "(il primo alfanumerico)")
    return name


def _paths(name: str, directory: str | os.PathLike[str] | None) -> tuple[Path, Path]:
    base = identities_dir(directory)
    check_identity_name(name)
    return base / f"{name}{KRGID_SUFFIX}", base / f"{name}{KRGPUB_SUFFIX}"


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):  # best effort (Windows: ACL ereditate)
        if path.stat().st_mode & 0o077:
            path.chmod(0o700)


# --------------------------------------------------------------------------------------
# Codifiche pubbliche
# --------------------------------------------------------------------------------------
def armor_public(pk: kem.RecipientPublicKey) -> str:
    """Armatura kg32 (HRP ``kgpk``, glifi) della chiave pubblica."""
    return glyphs.armor(pk.to_bytes(), "pk")


def parse_public(data: bytes | str) -> kem.RecipientPublicKey:
    """Chiave pubblica da bytes grezzi (1666 byte) o da testo: armatura kg32 (glifi o ASCII). ``IdentityError``."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if len(raw) == kem.PUBLIC_KEY_LEN and raw[0] == kem.KEM_SUITE_MLKEM1024_P384:
        try:
            return kem.RecipientPublicKey.from_bytes(raw)
        except kem.KemError as exc:
            raise IdentityError(f"chiave pubblica non valida: {exc}") from exc
    if len(raw) > _PUBLIC_TEXT_LIMIT:
        raise IdentityError("chiave pubblica non riconosciuta (testo troppo grande per essere una chiave pubblica)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise IdentityError("chiave pubblica non riconosciuta (ne' binaria di 1666 byte, ne' armatura kg32)") from None
    try:
        kind, payload = glyphs.dearmor(text, max_lines=_PUBLIC_MAX_LINES)
    except glyphs.ArmorError as exc:
        raise IdentityError(f"chiave pubblica non riconosciuta (ne' binaria, ne' armatura kg32 valida): "
                            f"{'; '.join(p.describe() for p in exc.problems[:3])}") from exc
    if kind != "pk":
        raise IdentityError(f"l'armatura contiene '{kind}', non una chiave pubblica (kgpk)")
    try:
        return kem.RecipientPublicKey.from_bytes(payload)
    except kem.KemError as exc:
        raise IdentityError(f"chiave pubblica non valida: {exc}") from exc


def read_public_file(path: str | os.PathLike[str]) -> kem.RecipientPublicKey:
    """Legge un ``.krgpub`` (binario) o un file di testo con l'armatura kg32."""
    p = Path(path)
    try:
        with p.open("rb") as fh:
            data = fh.read(_PUBLIC_TEXT_LIMIT + 1)
    except OSError as exc:
        raise IdentityError(f"impossibile leggere '{p}': {exc.strerror or exc}") from exc
    if len(data) > _PUBLIC_TEXT_LIMIT:
        raise IdentityError(f"'{p}' non sembra una chiave pubblica (file troppo grande)")
    return parse_public(data)


def is_passphrase_recovery_secret(secret: bytes | bytearray) -> bool:
    """True se ``secret`` e' la cornice di passphrase di ``recovery split --passphrase`` (segreto a bassa entropia)."""
    return krecovery.decode_passphrase_secret(secret) is not None


def public_from_recovery(secret: bytes | bytearray) -> kem.RecipientPublicKey:
    """Chiave pubblica del destinatario di recupero (derivata dal segreto codex32; il segreto non e' conservato).

    Rifiuta un segreto-passphrase: la derivazione (HKDF, nessuna KDF lenta) renderebbe la chiave pubblica, che finisce
    sul server dell'AI, un bersaglio per un attacco a dizionario offline sulla passphrase. Servono quote di un segreto
    casuale (``recovery new``). Il messaggio d'errore non contiene il segreto.
    """
    if is_passphrase_recovery_secret(secret):
        raise IdentityError(
            "le quote contengono una passphrase (create con 'recovery split --passphrase'): non si puo' usare come "
            "destinatario di recupero, perche' dalla chiave pubblica si potrebbe indovinare la passphrase offline. "
            "Crea un segreto casuale con 'kryptogram recovery new' e ricava da quelle quote la chiave di recupero"
        )
    sk, pk = kem.recovery_keypair(secret)
    sk.wipe()  # serve solo la chiave pubblica
    return pk


def describe_public(pk: kem.RecipientPublicKey, ascii_mode: bool = False) -> str:
    """Testo per l'utente: identificativo ``rid`` (SHA3-256) e Sigillo KryptoGram della chiave pubblica."""
    return f"rid (SHA3-256): {pk.rid.hex()}\n{glyphs.render_sigil(pk.to_bytes(), ascii_mode)}"


# --------------------------------------------------------------------------------------
# Identita' su disco
# --------------------------------------------------------------------------------------
def _write_new(path: Path, data: bytes, mode: int) -> None:
    """Scrive ``data`` in un file nuovo (mai sovrascrive), con i permessi ``mode``, passando da ``.partial``."""
    with kv4.atomic_write(path, overwrite=False) as out:
        out.write(data)
    with contextlib.suppress(OSError):
        os.chmod(path, mode)


def create_identity(
    name: str,
    passphrase: str,
    fido2_params: Fido2EncryptParams | None = None,
    *,
    profile: KDFProfile = KDFProfile.DESKTOP_VAULT,
    kdf_params: KDFParams | None = None,
    directory: str | os.PathLike[str] | None = None,
) -> kem.RecipientPublicKey:
    """Crea l'identita' ``name``: genera la coppia, cifra la chiave segreta in ``NOME.krgid`` (0600) e scrive
    ``NOME.krgpub``. Non sovrascrive mai un'identita' esistente. Restituisce la chiave pubblica."""
    krgid, krgpub = _paths(name, directory)
    if not passphrase:
        raise IdentityError("passphrase vuota non ammessa")
    if krgid.exists() or krgpub.exists():
        raise IdentityError(f"l'identita' '{name}' esiste gia' (non si sovrascrive)")
    sk, pk = kem.generate()
    secret = sk._to_bytearray()
    sk.wipe()
    envelope = io.BytesIO()
    try:
        kv4.encrypt_stream(MemoryReader(memoryview(secret)), len(secret), envelope, passphrase,  # type: ignore[arg-type]
                           profile=profile, kdf_params=kdf_params, min_pad=256, name=name, fido2=fido2_params)
    finally:
        wipe(secret)
    _ensure_private_dir(krgid.parent)
    _write_new(krgid, envelope.getvalue(), 0o600)
    try:
        _write_new(krgpub, pk.to_bytes(), 0o644)
    except BaseException:
        with contextlib.suppress(OSError):
            krgid.unlink()
        raise
    return pk


def load_public(name: str, *, directory: str | os.PathLike[str] | None = None) -> kem.RecipientPublicKey:
    """Chiave pubblica dell'identita' ``name`` (dal file ``.krgpub``)."""
    _, krgpub = _paths(name, directory)
    if not krgpub.is_file():
        raise IdentityError(f"identita' '{name}' non trovata (manca {krgpub.name}): vedi 'kryptogram identity list'")
    return read_public_file(krgpub)


def load_identity(
    name: str,
    passphrase: str,
    prf_provider: PrfProvider | None = None,
    *,
    directory: str | os.PathLike[str] | None = None,
) -> kem.RecipientSecretKey:
    """Decifra ``NOME.krgid`` e restituisce la chiave segreta (solo in memoria).

    Passphrase errata o file alterato: ``AuthenticationError`` generico. Un file con ``meta.name`` diverso dal nome
    richiesto, o con chiave pubblica incoerente con il ``.krgpub``, e' rifiutato.
    """
    krgid, krgpub = _paths(name, directory)
    if not krgid.is_file():
        raise IdentityError(f"identita' '{name}' non trovata: vedi 'kryptogram identity list'")
    out = io.BytesIO()
    try:
        # I .krgid creati prima di AUD-10 non hanno KEY_COMMIT: rifiutarli renderebbe illeggibile ogni file cifrato
        # verso l'identita'. Il file e' locale e la chiave e' confrontata con il .krgpub, se presente. Un impegno
        # presente e' comunque verificato.
        result = kv4.decrypt_stream(krgid, out, passphrase, prf_provider=prf_provider, allow_uncommitted=True)
        if result.meta.get("name") != name:
            raise IdentityError(f"il file {krgid.name} contiene l'identita' '{result.meta.get('name')}', non "
                                f"'{name}' (file rinominato o scambiato)")
        try:
            with out.getbuffer() as view:  # vista sul buffer, non la copia ``bytes`` di getvalue()
                sk = kem.RecipientSecretKey.from_bytes(view)
        except kem.KemError as exc:
            raise IdentityError(f"il file {krgid.name} non contiene una chiave segreta valida: {exc}") from exc
    finally:
        wipe_bytesio(out)  # il testo in chiaro della chiave segreta non resta nel buffer
    if krgpub.is_file():
        try:
            mismatch = sk.public_key() != read_public_file(krgpub)
        except BaseException:
            sk.wipe()
            raise
        if mismatch:
            sk.wipe()
            raise IdentityError(f"la chiave pubblica {krgpub.name} non corrisponde alla chiave segreta di "
                                f"{krgid.name}")
    return sk


def list_identities(directory: str | os.PathLike[str] | None = None) -> list[IdentityInfo]:
    """Identita' presenti (ordinate per nome): nome, ``rid`` e se richiedono la YubiKey. Nessuna passphrase."""
    base = identities_dir(directory)
    if not base.is_dir():
        return []
    out: list[IdentityInfo] = []
    for path in sorted(base.glob(f"*{KRGID_SUFFIX}")):
        stem = path.name[: -len(KRGID_SUFFIX)]
        if _NAME_RE.fullmatch(stem) is None:
            continue
        rid: bytes | None = None
        pub = base / f"{stem}{KRGPUB_SUFFIX}"
        if pub.is_file():
            with contextlib.suppress(IdentityError):
                rid = read_public_file(pub).rid
        fido2 = _header_has_fido2(path)
        out.append(IdentityInfo(stem, rid, fido2))
    return out


def identity_uses_fido2(name: str, *, directory: str | os.PathLike[str] | None = None) -> bool:
    """True se il file ``.krgid`` richiede anche la YubiKey (lettura dell'intestazione, nessuna passphrase)."""
    krgid, _ = _paths(name, directory)
    if not krgid.is_file():
        raise IdentityError(f"identita' '{name}' non trovata: vedi 'kryptogram identity list'")
    return _header_has_fido2(krgid)


def _header_has_fido2(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            fixed = fh.read(kv4.FIXED_HEADER_LEN)
            if len(fixed) != kv4.FIXED_HEADER_LEN:
                return False
            ext_len = int.from_bytes(fixed[54:58], "big")
            return kv4.inspect_header(fixed + fh.read(min(ext_len, kv4.EXT_MAX))).fido2
    except (OSError, ValueError):
        return False


def export_public(name: str, armor: bool = False, *, directory: str | os.PathLike[str] | None = None) -> bytes:
    """Chiave pubblica da condividere: binaria (1666 byte) oppure, con ``armor``, testo kg32 (kgpk) in UTF-8."""
    pk = load_public(name, directory=directory)
    return armor_public(pk).encode("utf-8") if armor else pk.to_bytes()
