"""KryptoGram - firma ibrida post-quantum (ML-DSA-87 + ECDSA P-384) per il formato KRG4.

Ruolo: ``pq.py`` e' il modulo di firma usato dalla busta KRG4 (``kryptogram/v4.py``, TLV SIGNER e firma di 4723 byte;
vedi ``docs/spec-krg4.md``, suite firma 0x02) e dalla CLI/MCP per generare, leggere e verificare le chiavi composite.
Fornisce chiavi composite, ``sign``/``verify``, la costruzione del messaggio ``M'`` e ``classify_signature``. Sta dietro
l'extra opzionale ``pq``. La lettura NXS3 resta indipendente da questo modulo (le firme NXS3 solo Ed25519 sono solo
classificate, non prodotte). Vedi ``docs/pq-design.md`` per il disegno, le codifiche e il modello di minaccia.

Regola fondamentale: la firma ibrida e' valida solo se ENTRAMBE le componenti (ML-DSA-87 ed ECDSA P-384) verificano,
sullo stesso messaggio composito ``M'`` che lega tag di dominio, hash della chiave pubblica composita, prefisso e
ciphertext. Nessun fallback: senza backend PQ si solleva ``PQBackendUnavailableError``.

Backend ML-DSA, in ordine di preferenza:
  1. ``cryptography`` >= 47 (wheel PyPI, anche Windows): ``pip install "cryptography>=47"``
  2. ``liboqs-python`` (richiede la libreria nativa liboqs): ``pip install liboqs-python``
ECDSA P-384 (SHA-384, nonce deterministico RFC 6979) usa sempre ``cryptography``. La suite 0x01 (ML-DSA-87 + Ed25519)
e' ritirata (decisione 2026-12-03): nessun percorso Ed25519 in questo modulo. Le vecchie firme NXS3 (solo Ed25519)
restano accettate dal formato NXS3 ma vanno segnalate con ``classify_signature``.
"""

from __future__ import annotations

import ctypes.util
import hashlib
import hmac
import importlib
import importlib.util
import os
import struct
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

__all__ = [
    "SUITE_MLDSA87_P384",
    "SIGNATURE_TAG",
    "SignatureStrength",
    "classify_signature",
    "CompositePublicKey",
    "CompositeSecretKey",
    "InvalidHybridSignatureError",
    "PQBackendUnavailableError",
    "PQFormatError",
    "available_backends",
    "backend_name",
    "generate_keypair",
    "sign",
    "verify",
]

# --- Costanti di formato -------------------------------------------------------------------------------------------

SUITE_MLDSA87_P384 = 0x02  # 0x01 (ML-DSA-87 + Ed25519) RITIRATA il 2026-12-03: mai riusare il valore
_RETIRED_SUITES = (0x01,)
SIGNATURE_TAG = b"KRYPTOGRAM-KRG4-HSIG-P384\x00"  # tag di dominio (diverso da NXS3: nessun riuso cross-protocollo)
MLDSA_CONTEXT = b"KRYPTOGRAM-KRG4-MLDSA87-P384-v1"  # contesto FIPS 204 (<= 255 byte)

MLDSA87_SEED_LEN = 32
MLDSA87_PK_LEN = 2592
MLDSA87_SIG_LEN = 4627
P384_SCALAR_LEN = 48
P384_PK_LEN = 97  # punto SEC1 non compresso: 0x04 || X(48) || Y(48)
P384_SIG_LEN = 96  # r(48) || s(48), big-endian a lunghezza fissa
P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

PUBLIC_KEY_LEN = 1 + MLDSA87_PK_LEN + P384_PK_LEN  # 2690
SECRET_KEY_LEN = 1 + MLDSA87_SEED_LEN + P384_SCALAR_LEN  # 81
SIGNATURE_LEN = MLDSA87_SIG_LEN + P384_SIG_LEN  # 4723
_PK_HASH_LEN = 32
_MAX_PREFIX_LEN = 0xFFFFFFFF


# --- Errori --------------------------------------------------------------------------------------------------------


class PQBackendUnavailableError(RuntimeError):
    """Nessun backend ML-DSA-87 disponibile."""


class PQFormatError(ValueError):
    """Codifica di chiave o firma non valida (lunghezza, suite, tipo)."""


class InvalidHybridSignatureError(Exception):
    """La firma ibrida non e' valida (almeno una componente non verifica)."""


# --- Backend ML-DSA-87 ---------------------------------------------------------------------------------------------


class _MLDSA87Backend(Protocol):
    name: str
    can_sign: bool

    def public_from_seed(self, seed: bytes) -> bytes: ...

    def sign(self, seed: bytes, message: bytes, context: bytes) -> bytes: ...

    def verify(self, public_key: bytes, signature: bytes, message: bytes, context: bytes) -> bool: ...


class _CryptographyBackend:
    """pyca/cryptography >= 47 (OpenSSL 3.5+/4.x incluso nelle wheel PyPI). Tempo costante a cura di OpenSSL."""

    name = "cryptography"
    can_sign = True

    def __init__(self) -> None:
        mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
        self._priv = mod.MLDSA87PrivateKey
        self._pub = mod.MLDSA87PublicKey
        # Smoke test: fallisce con UnsupportedAlgorithm se il backend OpenSSL non espone ML-DSA.
        self._priv.from_seed_bytes(bytes(MLDSA87_SEED_LEN))

    def public_from_seed(self, seed: bytes) -> bytes:
        key = self._priv.from_seed_bytes(seed)
        return bytes(key.public_key().public_bytes_raw())

    def sign(self, seed: bytes, message: bytes, context: bytes) -> bytes:
        return bytes(self._priv.from_seed_bytes(seed).sign(message, context))

    def verify(self, public_key: bytes, signature: bytes, message: bytes, context: bytes) -> bool:
        try:
            self._pub.from_public_bytes(public_key).verify(signature, message, context)
        except Exception:  # InvalidSignature, ValueError su input malformati: in ogni caso rifiuto
            return False
        return True


def _liboqs_native_present() -> bool:
    """True se la libreria nativa liboqs e' gia' installata (evita l'auto-build di liboqs-python all'import)."""
    if importlib.util.find_spec("oqs") is None:
        return False
    if os.environ.get("OQS_INSTALL_PATH") or (Path.home() / "_oqs").exists():
        return True
    return ctypes.util.find_library("oqs") is not None


class _LiboqsBackend:
    """liboqs-python (solo verifica).

    liboqs-python 0.16 non espone la derivazione di chiavi ML-DSA da seed: la chiave segreta sarebbe la forma espansa
    (4896 byte), incompatibile con il formato a seed di KryptoGram. Il backend serve quindi solo a VERIFICARE.
    """

    name = "liboqs"
    can_sign = False
    _ALG = "ML-DSA-87"

    def __init__(self) -> None:
        if not _liboqs_native_present():
            # liboqs-python compila liboqs da GitHub al primo import se manca: qui lo si evita volutamente.
            raise RuntimeError("libreria nativa liboqs non trovata (imposta OQS_INSTALL_PATH)")
        self._oqs: Any = importlib.import_module("oqs")
        if self._ALG not in self._oqs.get_enabled_sig_mechanisms():
            raise RuntimeError("liboqs senza ML-DSA-87")
        with self._oqs.Signature(self._ALG) as sig:
            if not sig.sig_with_ctx_support:
                raise RuntimeError("liboqs senza supporto al contesto FIPS 204")

    def public_from_seed(self, seed: bytes) -> bytes:
        raise PQBackendUnavailableError("Il backend liboqs e' solo di verifica: per firmare serve cryptography>=47.")

    def sign(self, seed: bytes, message: bytes, context: bytes) -> bytes:
        raise PQBackendUnavailableError("Il backend liboqs e' solo di verifica: per firmare serve cryptography>=47.")

    def verify(self, public_key: bytes, signature: bytes, message: bytes, context: bytes) -> bool:
        with self._oqs.Signature(self._ALG) as sig:
            try:
                return bool(sig.verify_with_ctx_str(message, signature, context, public_key))
            except Exception:
                return False


_BACKEND_FACTORIES = (_CryptographyBackend, _LiboqsBackend)
_backend_cache: list[_MLDSA87Backend] | None = None


def _probe_backends() -> list[_MLDSA87Backend]:
    found: list[_MLDSA87Backend] = []
    for factory in _BACKEND_FACTORIES:
        try:
            found.append(factory())
        except Exception:  # noqa: S112 - backend assente o inutilizzabile: si prova il successivo
            continue
    return found


def available_backends() -> list[str]:
    """Nomi dei backend ML-DSA-87 utilizzabili, in ordine di preferenza."""
    return [b.name for b in _probe_backends()]


def _get_backend(*, need_sign: bool = False) -> _MLDSA87Backend:
    global _backend_cache
    if _backend_cache is None:
        _backend_cache = _probe_backends()
    for backend in _backend_cache:
        if backend.can_sign or not need_sign:
            return backend
    if _backend_cache:
        raise PQBackendUnavailableError(
            "Il backend post-quantum disponibile e' solo di verifica. "
            'Per firmare installa: pip install "cryptography>=47".'
        )
    raise PQBackendUnavailableError(
        "Nessun backend post-quantum disponibile (ML-DSA-87). Installa l'extra opzionale: "
        'pip install "cryptography>=47" (consigliato) oppure pip install liboqs-python (solo verifica). '
        "La firma ibrida non ha fallback."
    )


def backend_name() -> str:
    """Nome del backend ML-DSA-87 in uso (solleva PQBackendUnavailableError se assente)."""
    return _get_backend().name


# --- ECDSA P-384 (cryptography) ------------------------------------------------------------------------------------


def _p384_modules() -> Any:
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
    except ImportError as exc:  # pragma: no cover - dipende dall'ambiente
        raise PQBackendUnavailableError('ECDSA P-384 richiede cryptography: pip install "cryptography>=47".') from exc
    return hashes, ec, utils


def _p384_scalar_valid(scalar: bytes) -> bool:
    return 1 <= int.from_bytes(scalar, "big") < P384_ORDER


def _p384_private(scalar: bytes) -> Any:
    _, ec, _ = _p384_modules()
    return ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP384R1())


def _p384_public(scalar: bytes) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return bytes(_p384_private(scalar).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))


def _p384_point_valid(point: bytes) -> bool:
    """True se ``point`` e' un punto SEC1 non compresso valido sulla curva P-384."""
    _, ec, _ = _p384_modules()
    if len(point) != P384_PK_LEN or point[0] != 0x04:
        return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)
    except ValueError:
        return False
    return True


def _p384_sign(scalar: bytes, message: bytes) -> bytes:
    """ECDSA P-384 / SHA-384 con nonce deterministico (RFC 6979); uscita ``r(48) || s(48)``."""
    hashes, ec, utils = _p384_modules()
    der = _p384_private(scalar).sign(message, ec.ECDSA(hashes.SHA384(), deterministic_signing=True))
    r, s = utils.decode_dss_signature(der)
    return int(r).to_bytes(48, "big") + int(s).to_bytes(48, "big")


def _p384_verify(point: bytes, signature: bytes, message: bytes) -> bool:
    hashes, ec, utils = _p384_modules()
    if len(signature) != P384_SIG_LEN:
        return False
    r = int.from_bytes(signature[:48], "big")
    s = int.from_bytes(signature[48:], "big")
    if not (1 <= r < P384_ORDER and 1 <= s < P384_ORDER):  # ECDSA: nessuna regola high-S, solo l'intervallo 1..n-1
        return False
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)
        pub.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA384()))
    except Exception:  # InvalidSignature o punto non valido: in ogni caso rifiuto
        return False
    return True


# --- Classificazione della forza di una firma ----------------------------------------------------------------------


class SignatureStrength(Enum):
    """Forza di una firma rilevata su un file, per la segnalazione all'utente (mai un rifiuto automatico)."""

    NONE = "none"
    LEGACY_ED25519 = "legacy_ed25519"
    HYBRID_PQ = "hybrid_pq"

    @property
    def message(self) -> str:
        return _STRENGTH_MESSAGES[self]


_STRENGTH_MESSAGES = {
    SignatureStrength.NONE: "nessuna firma",
    SignatureStrength.LEGACY_ED25519: "firma Ed25519: non più sufficiente da sola (avviso NSA dic. 2026)",
    SignatureStrength.HYBRID_PQ: "firma ibrida ML-DSA-87 + ECDSA P-384",
}


def classify_signature(signed: bool, suite: int | None) -> SignatureStrength:
    """Classifica la firma di un file.

    ``signed``: il file porta una firma. ``suite``: id di suite KRG4 della firma, oppure ``None`` per una firma NXS3
    (solo Ed25519, senza suite). I file NXS3 solo-Ed25519 restano accettati per sempre: la funzione li segnala
    (``LEGACY_ED25519``) e non li rifiuta; il rifiuto e' solo la scelta opt-in ``require_pq`` dell'utente (default off).
    """
    if not signed:
        if suite is not None:
            raise PQFormatError("suite indicata su un file non firmato")
        return SignatureStrength.NONE
    if suite is None:
        return SignatureStrength.LEGACY_ED25519
    if suite == SUITE_MLDSA87_P384:
        return SignatureStrength.HYBRID_PQ
    if suite in _RETIRED_SUITES:
        raise PQFormatError(f"suite ritirata: 0x{suite:02x}")
    raise PQFormatError(f"suite sconosciuta: 0x{suite:02x}")


# --- Chiavi --------------------------------------------------------------------------------------------------------


def _need_bytes(name: str, value: object, length: int) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != length:
        raise PQFormatError(f"{name}: attesi {length} byte")
    return bytes(value)


@dataclass(frozen=True)
class CompositePublicKey:
    """Chiave pubblica composita: ``suite(1)=0x02 || mldsa87_pk(2592) || p384_pk(97)`` = 2690 byte."""

    mldsa: bytes
    p384: bytes

    def __post_init__(self) -> None:
        object.__setattr__(self, "mldsa", _need_bytes("ML-DSA-87 pk", self.mldsa, MLDSA87_PK_LEN))
        object.__setattr__(self, "p384", _need_bytes("P-384 pk", self.p384, P384_PK_LEN))
        if not _p384_point_valid(self.p384):
            raise PQFormatError("P-384 pk: punto SEC1 non compresso non valido")

    def to_bytes(self) -> bytes:
        return bytes([SUITE_MLDSA87_P384]) + self.mldsa + self.p384

    @classmethod
    def from_bytes(cls, data: bytes) -> CompositePublicKey:
        raw = _need_bytes("chiave pubblica composita", data, PUBLIC_KEY_LEN)
        _check_suite(raw[0])
        return cls(raw[1 : 1 + MLDSA87_PK_LEN], raw[1 + MLDSA87_PK_LEN :])

    def fingerprint(self) -> bytes:
        """SHA3-256 della codifica completa (suite inclusa). Entra nel messaggio firmato."""
        return hashlib.sha3_256(self.to_bytes()).digest()


@dataclass(frozen=True)
class CompositeSecretKey:
    """Chiave segreta composita: ``suite(1)=0x02 || mldsa87_seed(32) || p384_scalare(48)`` = 81 byte."""

    mldsa_seed: bytes = field(repr=False)  # mai in repr: finirebbe in log e traceback
    p384_scalar: bytes = field(repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "mldsa_seed", _need_bytes("seed ML-DSA-87", self.mldsa_seed, MLDSA87_SEED_LEN))
        object.__setattr__(self, "p384_scalar", _need_bytes("scalare P-384", self.p384_scalar, P384_SCALAR_LEN))
        if not _p384_scalar_valid(self.p384_scalar):
            raise PQFormatError("scalare P-384 fuori dall'intervallo 1..n-1")

    def to_bytes(self) -> bytes:
        return bytes([SUITE_MLDSA87_P384]) + self.mldsa_seed + self.p384_scalar

    @classmethod
    def from_bytes(cls, data: bytes) -> CompositeSecretKey:
        raw = _need_bytes("chiave segreta composita", data, SECRET_KEY_LEN)
        _check_suite(raw[0])
        return cls(raw[1 : 1 + MLDSA87_SEED_LEN], raw[1 + MLDSA87_SEED_LEN :])

    def public_key(self) -> CompositePublicKey:
        return CompositePublicKey(
            _get_backend(need_sign=True).public_from_seed(self.mldsa_seed), _p384_public(self.p384_scalar)
        )


def _check_suite(suite: int) -> None:
    if suite in _RETIRED_SUITES:
        raise PQFormatError(f"suite ritirata (ML-DSA-87 + Ed25519): 0x{suite:02x}")
    if suite != SUITE_MLDSA87_P384:
        raise PQFormatError(f"suite sconosciuta: 0x{suite:02x}")


def generate_keypair() -> tuple[CompositeSecretKey, CompositePublicKey]:
    """Genera una coppia di chiavi composite con il CSPRNG di sistema (scalare P-384 per rejection sampling)."""
    while True:
        scalar = os.urandom(P384_SCALAR_LEN)
        if _p384_scalar_valid(scalar):
            break
    sk = CompositeSecretKey(os.urandom(MLDSA87_SEED_LEN), scalar)
    return sk, sk.public_key()


# --- Firma / verifica ----------------------------------------------------------------------------------------------


def signed_message(public_key: CompositePublicKey, prefix: bytes, ciphertext: bytes) -> bytes:
    """Messaggio composito ``M'`` firmato da entrambe le componenti.

    ``M' = TAG || SHA3-256(pk_composita) || u32_be(len(prefix)) || prefix || ciphertext``

    La lunghezza del prefisso rende la concatenazione non ambigua (prefisso e ciphertext non possono "scorrere").
    """
    if len(prefix) > _MAX_PREFIX_LEN:
        raise PQFormatError("prefisso troppo lungo")
    return SIGNATURE_TAG + public_key.fingerprint() + struct.pack(">I", len(prefix)) + prefix + ciphertext


def sign(secret_key: CompositeSecretKey, prefix: bytes, ciphertext: bytes) -> bytes:
    """Firma ibrida: ``mldsa87_sig(4627) || p384_r(48) || p384_s(48)`` = 4723 byte, entrambe su ``M'``."""
    backend = _get_backend(need_sign=True)
    public = CompositePublicKey(backend.public_from_seed(secret_key.mldsa_seed), _p384_public(secret_key.p384_scalar))
    message = signed_message(public, prefix, ciphertext)
    sig_pq = backend.sign(secret_key.mldsa_seed, message, MLDSA_CONTEXT)
    sig_ec = _p384_sign(secret_key.p384_scalar, message)
    if len(sig_pq) != MLDSA87_SIG_LEN or len(sig_ec) != P384_SIG_LEN:  # difesa in profondita' sul backend
        raise PQFormatError("lunghezza firma inattesa dal backend")
    return sig_pq + sig_ec


def verify(
    public_key: CompositePublicKey,
    prefix: bytes,
    ciphertext: bytes,
    signature: bytes,
    *,
    expected_public_key: CompositePublicKey | bytes | None = None,
) -> None:
    """Verifica la firma ibrida; solleva ``InvalidHybridSignatureError`` se NON valida.

    Entrambe le componenti sono sempre verificate (nessun corto-circuito): il risultato e' l'AND logico.
    ``expected_public_key`` (opzionale) impone l'identita' del firmatario con confronto a tempo costante.
    """
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_LEN:
        raise InvalidHybridSignatureError("firma ibrida: lunghezza errata (componente mancante o aggiunta)")
    if expected_public_key is not None:
        exp = (
            expected_public_key.to_bytes()
            if isinstance(expected_public_key, CompositePublicKey)
            else expected_public_key
        )
        if not hmac.compare_digest(exp, public_key.to_bytes()):
            raise InvalidHybridSignatureError("firma ibrida: chiave del firmatario diversa da quella attesa")
    backend = _get_backend()
    message = signed_message(public_key, prefix, ciphertext)
    sig = bytes(signature)
    ok_pq = backend.verify(public_key.mldsa, sig[:MLDSA87_SIG_LEN], message, MLDSA_CONTEXT)
    ok_ec = _p384_verify(public_key.p384, sig[MLDSA87_SIG_LEN:], message)
    if not (ok_pq and ok_ec):
        raise InvalidHybridSignatureError("firma ibrida non valida (servono ML-DSA-87 ed ECDSA P-384)")
