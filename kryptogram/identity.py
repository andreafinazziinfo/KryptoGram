"""KryptoGram - identita' a chiave pubblica (``docs/spec-krg4-recipients.md``, "Chiavi").

Un'identita' ``NOME`` vive nella cartella di configurazione (``<config>/identities/``):

- ``NOME.krgid``: la chiave segreta (``0x01 || seed_PQ || scalare P-384``, 113 byte) cifrata come busta KRG4 ordinaria
  con passphrase ed eventuale YubiKey (``meta.name`` = nome dell'identita'), permessi 0600. La chiave segreta non
  esiste mai in chiaro su disco (:func:`rewrap_identity` la ricifra passando solo dalla memoria);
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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from . import glyphs, kem
from . import recovery as krecovery
from . import v4 as kv4
from ._memory import MemoryReader, wipe, wipe_bytesio
from .crypto import KDF_PARAMS, KDFParams, KDFProfile
from .fido2 import Credential, Fido2EncryptParams, Fido2NoDeviceError, PrfProvider, config_dir

__all__ = [
    "IdentityError",
    "IdentityInfo",
    "KRGID_SUFFIX",
    "KRGPUB_SUFFIX",
    "RewrapResult",
    "identities_dir",
    "check_identity_name",
    "create_identity",
    "load_identity",
    "rewrap_identity",
    "identity_credentials",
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


def _open_identity(
    raw: bytes, name: str, krgpub: Path, passphrase: str, prf_provider: PrfProvider | None
) -> tuple[kem.RecipientSecretKey, bool, bool]:
    """Apre in memoria la busta ``raw`` di un ``.krgid``: ``(chiave segreta, ha l'impegno, passphrase grezza)``."""
    krgid_name = f"{name}{KRGID_SUFFIX}"
    out = io.BytesIO()
    try:
        # I .krgid creati prima di AUD-10 non hanno KEY_COMMIT: rifiutarli renderebbe illeggibile ogni file cifrato
        # verso l'identita'. Il file e' locale e la chiave e' confrontata con il .krgpub, se presente. Un impegno
        # presente e' comunque verificato.
        result = kv4.decrypt_stream(io.BytesIO(raw), out, passphrase, prf_provider=prf_provider,
                                    allow_uncommitted=True)
        if result.meta.get("name") != name:
            raise IdentityError(f"il file {krgid_name} contiene l'identita' '{result.meta.get('name')}', non "
                                f"'{name}' (file rinominato o scambiato)")
        try:
            with out.getbuffer() as view:  # vista sul buffer, non la copia ``bytes`` di getvalue()
                sk = kem.RecipientSecretKey.from_bytes(view)
        except kem.KemError as exc:
            raise IdentityError(f"il file {krgid_name} non contiene una chiave segreta valida: {exc}") from exc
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
                                f"{krgid_name}")
    return sk, _header_info(raw).key_commit is not None, result.legacy_passphrase


def _rewrap_notice(name: str, committed: bool, legacy_passphrase: bool) -> str | None:
    reasons = ([] if committed else ["e' senza impegno sulla chiave (AUD-10)"]) + (
        ["usa la passphrase non normalizzata (KI-26)"] if legacy_passphrase else [])
    if not reasons:
        return None
    return (f"Avviso: l'identita' '{name}' e' stata creata da una versione precedente: {' e '.join(reasons)}. Si apre "
            f"ancora; aggiornala con 'kryptogram identity rewrap --name {name}' (la chiave pubblica non cambia).")


def load_identity(
    name: str,
    passphrase: str,
    prf_provider: PrfProvider | None = None,
    *,
    directory: str | os.PathLike[str] | None = None,
    notice: Callable[[str], None] | None = None,
) -> kem.RecipientSecretKey:
    """Decifra ``NOME.krgid`` e restituisce la chiave segreta (solo in memoria).

    Passphrase errata o file alterato: ``AuthenticationError`` generico. Un file con ``meta.name`` diverso dal nome
    richiesto, o con chiave pubblica incoerente con il ``.krgpub``, e' rifiutato. ``notice`` riceve un avviso per
    l'utente se il file e' di una versione precedente e conviene :func:`rewrap_identity` (AUD2-2).
    """
    krgid, krgpub = _paths(name, directory)
    if not krgid.is_file():
        raise IdentityError(f"identita' '{name}' non trovata: vedi 'kryptogram identity list'")
    sk, committed, legacy = _open_identity(krgid.read_bytes(), name, krgpub, passphrase, prf_provider)
    text = _rewrap_notice(name, committed, legacy)
    if notice is not None and text is not None:
        notice(text)
    return sk


@dataclass(frozen=True)
class RewrapResult:
    """Esito di :func:`rewrap_identity`: solo dati non segreti."""

    public_key: kem.RecipientPublicKey  # identica a prima
    had_commitment: bool  # il file vecchio aveva gia' l'impegno sulla chiave (AUD-10)
    legacy_passphrase: bool  # il file vecchio si apriva solo con la passphrase non normalizzata (KI-26)
    backup: Path | None  # copia della busta cifrata precedente


class _RecordingProvider(PrfProvider):
    """Ricorda gli output PRF della cifratura, per verificare la busta nuova senza chiedere altri PIN e tocchi."""

    def __init__(self, inner: PrfProvider) -> None:
        self._inner: PrfProvider | None = inner
        self._seen: dict[tuple[str, bytes, bytes], bytes] = {}

    def replay_only(self) -> None:
        self._inner = None

    def enroll(self, rp_id: str, name: str) -> Credential:
        raise NotImplementedError

    def evaluate(
        self, rp_id: str, cred_ids: Sequence[bytes], prf_inputs: Mapping[bytes, bytes]
    ) -> tuple[bytes, bytes]:
        if self._inner is not None:
            used, out = self._inner.evaluate(rp_id, cred_ids, prf_inputs)
            if used in prf_inputs:
                self._seen[(rp_id, used, prf_inputs[used])] = out
            return used, out
        for cid in cred_ids:
            known = self._seen.get((rp_id, cid, prf_inputs[cid]))
            if known is not None:
                return cid, known
        raise Fido2NoDeviceError("nessuno slot della busta nuova corrisponde alle YubiKey usate")


def identity_credentials(
    name: str, known: Sequence[Credential] = (), *, directory: str | os.PathLike[str] | None = None
) -> list[Credential]:
    """Credenziali FIDO2 che aprono ``NOME.krgid``, dall'intestazione (nessuna passphrase; vuota = nessuna YubiKey).

    ``known``: credenziali registrate, per dare un nome alle chiavette (altrimenti un nome generico).
    """
    krgid, _ = _paths(name, directory)
    if not krgid.is_file():
        raise IdentityError(f"identita' '{name}' non trovata: vedi 'kryptogram identity list'")
    return _slot_credentials(_header_info(krgid.read_bytes()), known)


def _slot_credentials(info: kv4.V4Info, known: Sequence[Credential] = ()) -> list[Credential]:
    by_id = {(c.rp_id, c.cred_id): c for c in known}
    out: list[Credential] = []
    for n, slot in enumerate(info.slots, start=1):
        rp_id = slot.rp_id.decode("ascii")
        out.append(by_id.get((rp_id, slot.cred_id)) or Credential(rp_id, slot.cred_id, f"slot {n}", ""))
    return out


def rewrap_identity(
    name: str,
    passphrase: str,
    prf_provider: PrfProvider | None = None,
    fido2_params: Fido2EncryptParams | None = None,
    *,
    profile: KDFProfile | None = None,
    kdf_params: KDFParams | None = None,
    backup: bool = False,
    directory: str | os.PathLike[str] | None = None,
) -> RewrapResult:
    """Ricifra ``NOME.krgid`` nel formato attuale con la **stessa** passphrase e la stessa coppia di chiavi (AUD2-2).

    La busta nuova ha l'impegno sulla chiave (AUD-10) e la passphrase normalizzata NFC (KI-26). La chiave segreta passa
    solo dalla memoria (buffer azzerati), mai dal disco. La busta nuova e' riaperta e confrontata **prima** di
    sostituire il file, con una rinomina atomica: a ogni errore il file precedente resta intatto.

    Senza ``profile``/``kdf_params`` restano i parametri Argon2id del file. Un'identita' con YubiKey la mantiene: senza
    ``fido2_params`` si ricreano gli slot delle stesse credenziali; se una credenziale richiesta resta senza slot
    (chiavetta assente) si rinuncia, per non perdere in silenzio la chiave di riserva. ``backup``: conserva la busta
    precedente, cifrata, in ``NOME.krgid.bak`` (0600, mai sovrascritto).
    """
    krgid, krgpub = _paths(name, directory)
    if krgid.is_symlink():
        raise IdentityError(f"{krgid.name} e' un collegamento simbolico: la sostituzione atomica toccherebbe solo il "
                            "collegamento. Esegui il comando sulla cartella che contiene il file vero")
    if not krgid.is_file():
        raise IdentityError(f"identita' '{name}' non trovata: vedi 'kryptogram identity list'")
    backup_path = krgid.with_name(krgid.name + ".bak") if backup else None
    if backup_path is not None and os.path.lexists(backup_path):
        raise IdentityError(f"{backup_path.name} esiste gia' (non si sovrascrive): spostalo e riprova")
    raw = krgid.read_bytes()
    info = _header_info(raw)
    if info.slots and prf_provider is None:
        raise IdentityError(f"l'identita' '{name}' richiede la YubiKey")
    if fido2_params is None and info.slots and prf_provider is not None:
        fido2_params = Fido2EncryptParams(prf_provider, _slot_credentials(info))
    if profile is None and kdf_params is None:
        profile = next((p for p, params in KDF_PARAMS.items() if params == info.params), None)
        kdf_params = info.params if profile is None else None

    recorder: _RecordingProvider | None = None
    envelope = io.BytesIO()
    sk, had_commitment, legacy = _open_identity(raw, name, krgpub, passphrase, prf_provider)
    try:
        pk = sk.public_key()
        new_params: Fido2EncryptParams | None = None
        if fido2_params is not None:
            recorder = _RecordingProvider(fido2_params.provider)
            new_params = Fido2EncryptParams(recorder, fido2_params.credentials, confirm=fido2_params.confirm)
        secret = sk._to_bytearray()
        try:
            kv4.encrypt_stream(MemoryReader(memoryview(secret)), len(secret), envelope,  # type: ignore[arg-type]
                               passphrase, profile=profile or KDFProfile.DESKTOP_VAULT, kdf_params=kdf_params,
                               min_pad=256, name=name, fido2=new_params)
        finally:
            wipe(secret)
    finally:
        sk.wipe()
    if new_params is not None and new_params.skipped:
        missing = ", ".join(f"'{c.name}'" for c in new_params.skipped)
        raise IdentityError(f"YubiKey senza slot: {missing}. L'identita' NON e' stata modificata: collega tutte le "
                            "chiavette, oppure scegli quelle da tenere con --fido2-name")
    new_raw = envelope.getvalue()
    if recorder is not None:
        recorder.replay_only()
    check, committed, check_legacy = _open_identity(new_raw, name, krgpub, passphrase, recorder)
    try:
        if check.public_key() != pk or not committed or check_legacy:  # pragma: no cover - difesa in profondita'
            raise IdentityError("verifica della busta nuova fallita: l'identita' NON e' stata modificata")
    finally:
        check.wipe()
    if krgid.is_symlink() or krgid.read_bytes() != raw:
        raise IdentityError(f"{krgid.name} e' cambiato durante l'operazione: non e' stato sostituito, riprova")
    if backup_path is not None:
        try:
            _write_new(backup_path, raw, 0o600)
        except FileExistsError:
            raise IdentityError(f"{backup_path.name} esiste gia' (non si sovrascrive)") from None
    try:
        with kv4.atomic_write(krgid, overwrite=True) as out:
            out.write(new_raw)
    except BaseException:
        if backup_path is not None:  # il file originale e' intatto: la copia non serve
            with contextlib.suppress(OSError):
                backup_path.unlink()
        raise
    return RewrapResult(pk, had_commitment, legacy, backup_path)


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


def _header_info(raw: bytes) -> kv4.V4Info:
    """Intestazione di una busta gia' in memoria (struttura, nessuna crittografia). ``EnvelopeError`` se non valida."""
    end = kv4.FIXED_HEADER_LEN + min(int.from_bytes(raw[54:58], "big"), kv4.EXT_MAX)
    return kv4.inspect_header(raw[:end])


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
