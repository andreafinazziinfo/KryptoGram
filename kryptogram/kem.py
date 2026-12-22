"""KryptoGram - KEM ibrido ML-KEM-1024 + ECDH P-384 (kem_suite 0x01, istanza MLKEM1024-P384).

Specifica normativa: ``docs/spec-krg4-recipients.md``. Serve alla modalita' a chiave pubblica di KRG4: si cifra verso
una chiave pubblica senza conoscere alcun segreto.

```
ek = ek_PQ (1568) || ek_T (97, punto P-384 SEC1 non compresso)          # 1665 byte
ss_PQ, ct_PQ = ML-KEM-1024.Encaps(ek_PQ)
esk P-384 effimero; ct_T = punto pubblico di esk; ss_T = coordinata x di ECDH(esk, ek_T) (48 byte)
ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")       # 32 byte
ct = ct_PQ || ct_T                                                     # 1665 byte
```

Il combinatore coincide byte per byte con ``ml_kem1024_p384`` di ``@noble/post-quantum`` (0.7.1 e 0.8.0) e con il
combinatore C2PRI di ``draft-irtf-cfrg-hybrid-kems-12`` (verificato: ``tests/vectors/kem_noble_check.mjs``).

Backend: ``cryptography`` >= 47 (extra ``pq``): ML-KEM-1024 di OpenSSL (rifiuto implicito, FIPS 203) ed ECDH P-384.
Senza backend ``generate``/``encapsulate``/``decapsulate``/``recovery_keypair`` sollevano
:class:`~kryptogram.pq.PQBackendUnavailableError` con un messaggio chiaro; la lettura e la validazione delle chiavi
pubbliche (punto P-384 sulla curva) sono Python puro.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field
from typing import Any

from ._memory import join_secret, wipe
from .pq import PQBackendUnavailableError

__all__ = [
    "KEM_SUITE_MLKEM1024_P384",
    "LABEL",
    "EK_PQ_LEN",
    "EK_T_LEN",
    "EK_LEN",
    "CT_PQ_LEN",
    "CT_LEN",
    "SS_LEN",
    "SEED_PQ_LEN",
    "SCALAR_LEN",
    "PUBLIC_KEY_LEN",
    "SECRET_KEY_LEN",
    "KemError",
    "PQBackendUnavailableError",
    "RecipientPublicKey",
    "RecipientSecretKey",
    "generate",
    "encapsulate",
    "decapsulate",
    "recovery_keypair",
    "point_on_curve",
    "validate_ciphertext",
]

KEM_SUITE_MLKEM1024_P384 = 0x01
LABEL = b"MLKEM1024-P384"
EK_PQ_LEN = 1568
EK_T_LEN = 97
EK_LEN = EK_PQ_LEN + EK_T_LEN  # 1665
CT_PQ_LEN = 1568
CT_LEN = CT_PQ_LEN + EK_T_LEN  # 1665
SS_LEN = 32
SEED_PQ_LEN = 64  # d || z di FIPS 203
SCALAR_LEN = 48
PUBLIC_KEY_LEN = 1 + EK_LEN  # 1666
SECRET_KEY_LEN = 1 + SEED_PQ_LEN + SCALAR_LEN  # 113
RECOVERY_SECRET_MIN, RECOVERY_SECRET_MAX = 16, 64
RECOVERY_SALT = b"KRYPTOGRAM-RECOVERY-v1"
_RECOVERY_MAX_TRIES = 256  # i e' un u8; la probabilita' di un solo rifiuto e' ~2^-190

# Parametri della curva NIST P-384 (FIPS 186-5)
_P = 2**384 - 2**128 - 2**96 + 2**32 - 1
_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

_MISSING = (
    "Il KEM ibrido ML-KEM-1024 + P-384 richiede il backend post-quantum (extra opzionale 'pq'): "
    'pip install "cryptography>=47" (oppure pip install kryptogram[pq]). Non esiste un fallback.'
)


class KemError(ValueError):
    """Chiave, ciphertext o parametro del KEM non valido (mai usato per segnalare un'autenticazione fallita)."""


# --------------------------------------------------------------------------------------
# Backend (cryptography >= 47)
# --------------------------------------------------------------------------------------
def _backend() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, mlkem
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        mlkem.MLKEM1024PrivateKey.from_seed_bytes(bytes(SEED_PQ_LEN))  # smoke test: OpenSSL con ML-KEM?
    except Exception as exc:  # ImportError, UnsupportedAlgorithm, AttributeError
        raise PQBackendUnavailableError(_MISSING) from exc
    return ec, mlkem, Encoding, PublicFormat


# --------------------------------------------------------------------------------------
# P-384 (validazione in Python puro: nessun backend necessario)
# --------------------------------------------------------------------------------------
def point_on_curve(point: bytes) -> bool:
    """True se ``point`` e' un punto SEC1 non compresso (97 byte, 0x04) sulla curva P-384, non all'infinito."""
    if len(point) != EK_T_LEN or point[0] != 0x04:
        return False
    x = int.from_bytes(point[1:49], "big")
    y = int.from_bytes(point[49:], "big")
    if x >= _P or y >= _P:
        return False
    return (y * y - (x * x * x - 3 * x + _B)) % _P == 0


def validate_ciphertext(ct: bytes) -> None:
    """Controllo strutturale del ciphertext (lunghezza e punto ``ct_T`` sulla curva); ``KemError`` altrimenti."""
    if len(ct) != CT_LEN:
        raise KemError(f"ciphertext KEM: attesi {CT_LEN} byte")
    if not point_on_curve(ct[CT_PQ_LEN:]):
        raise KemError("ciphertext KEM: punto P-384 non valido")


def _scalar_valid(scalar: bytes | bytearray) -> bool:
    return len(scalar) == SCALAR_LEN and 1 <= int.from_bytes(scalar, "big") < _N


def _p384_public(scalar: bytes | bytearray) -> bytes:
    ec, _, Encoding, PublicFormat = _backend()
    key = ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP384R1())
    return bytes(key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))


def _hkdf_sha512(ikm: bytes | bytearray, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha512).digest()
        okm += block
        counter += 1
    return okm[:length]


def _combine(ss_pq: bytes, ss_t: bytes, ct_t: bytes, ek_t: bytes) -> bytes:
    h = hashlib.sha3_256()
    for part in (ss_pq, ss_t, ct_t, ek_t, LABEL):  # a pezzi: nessuna copia concatenata dei segreti condivisi
        h.update(part)
    return h.digest()


# --------------------------------------------------------------------------------------
# Chiavi
# --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class RecipientPublicKey:
    """Chiave pubblica di destinatario: ``0x01 (kem_suite) || ek_PQ (1568) || ek_T (97)`` = 1666 byte."""

    ek: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.ek, (bytes, bytearray)) or len(self.ek) != EK_LEN:
            raise KemError(f"chiave pubblica di destinatario: attesi {EK_LEN} byte di ek")
        object.__setattr__(self, "ek", bytes(self.ek))
        if not point_on_curve(self.ek[EK_PQ_LEN:]):
            raise KemError("chiave pubblica di destinatario: punto P-384 non valido")

    @property
    def ek_pq(self) -> bytes:
        return self.ek[:EK_PQ_LEN]

    @property
    def ek_t(self) -> bytes:
        return self.ek[EK_PQ_LEN:]

    def to_bytes(self) -> bytes:
        return bytes([KEM_SUITE_MLKEM1024_P384]) + self.ek

    encode = to_bytes

    @classmethod
    def from_bytes(cls, data: bytes) -> RecipientPublicKey:
        raw = bytes(data)
        if len(raw) != PUBLIC_KEY_LEN:
            raise KemError(f"chiave pubblica di destinatario: attesi {PUBLIC_KEY_LEN} byte, trovati {len(raw)}")
        if raw[0] != KEM_SUITE_MLKEM1024_P384:
            raise KemError(f"kem_suite sconosciuta: 0x{raw[0]:02x}")
        return cls(raw[1:])

    decode = from_bytes

    @property
    def rid(self) -> bytes:
        """Identificativo del destinatario: SHA3-256 della chiave pubblica codificata (mostrato come Sigillo)."""
        return hashlib.sha3_256(self.to_bytes()).digest()


@dataclass(frozen=True)
class RecipientSecretKey:
    """Chiave segreta: ``0x01 || seed_PQ (64, d||z) || scalare P-384 (48)`` = 113 byte.

    I segreti sono tenuti in ``bytearray`` e si azzerano con :meth:`wipe` (o uscendo da un blocco ``with``): dopo
    l'azzeramento ogni uso solleva ``KemError``. L'azzeramento e' "best effort": le copie temporanee create da
    Python/OpenSSL durante le operazioni non sono controllabili.
    """

    seed_pq: bytes | bytearray = field(repr=False)
    scalar: bytes | bytearray = field(repr=False)
    _wiped: list[bool] = field(default_factory=lambda: [False], init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.seed_pq, (bytes, bytearray)) or len(self.seed_pq) != SEED_PQ_LEN:
            raise KemError(f"seed ML-KEM-1024: attesi {SEED_PQ_LEN} byte")
        if not isinstance(self.scalar, (bytes, bytearray)) or not _scalar_valid(self.scalar):
            raise KemError("scalare P-384 non valido (48 byte, 1..n-1)")
        object.__setattr__(self, "seed_pq", bytearray(self.seed_pq))
        object.__setattr__(self, "scalar", bytearray(self.scalar))

    __hash__ = None  # type: ignore[assignment]  # contiene bytearray modificabili: non utilizzabile come chiave

    def __repr__(self) -> str:
        return "RecipientSecretKey(<segreto>)"

    def __enter__(self) -> RecipientSecretKey:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.wipe()

    def wipe(self) -> None:
        """Azzera in place seed e scalare (idempotente). Dopo ``wipe`` la chiave non e' piu' utilizzabile."""
        for buf in (self.seed_pq, self.scalar):
            if isinstance(buf, bytearray):
                buf[:] = bytes(len(buf))
        self._wiped[0] = True

    @property
    def wiped(self) -> bool:
        return self._wiped[0]

    def _live(self) -> None:
        if self._wiped[0]:
            raise KemError("chiave segreta gia' azzerata")

    def to_bytes(self) -> bytes:
        self._live()
        return b"".join((bytes([KEM_SUITE_MLKEM1024_P384]), self.seed_pq, self.scalar))

    def _to_bytearray(self) -> bytearray:
        """Come :meth:`to_bytes` ma in un ``bytearray``, che il chiamante deve azzerare."""
        self._live()
        return join_secret(bytes([KEM_SUITE_MLKEM1024_P384]), self.seed_pq, self.scalar)

    encode = to_bytes

    @classmethod
    def from_bytes(cls, data: bytes | bytearray | memoryview) -> RecipientSecretKey:
        with memoryview(data) as raw:
            if len(raw) != SECRET_KEY_LEN:
                raise KemError(f"chiave segreta di destinatario: attesi {SECRET_KEY_LEN} byte")
            if raw[0] != KEM_SUITE_MLKEM1024_P384:
                raise KemError(f"kem_suite sconosciuta: 0x{raw[0]:02x}")
            seed, scalar = bytearray(raw[1 : 1 + SEED_PQ_LEN]), bytearray(raw[1 + SEED_PQ_LEN :])
        try:
            return cls(seed, scalar)  # il costruttore ne fa copie proprie
        finally:
            wipe(seed)
            wipe(scalar)

    decode = from_bytes

    def public_key(self) -> RecipientPublicKey:
        self._live()
        _, mlkem, _, _ = _backend()
        ek_pq = mlkem.MLKEM1024PrivateKey.from_seed_bytes(self.seed_pq).public_key().public_bytes_raw()
        return RecipientPublicKey(bytes(ek_pq) + _p384_public(self.scalar))


# --------------------------------------------------------------------------------------
# Operazioni
# --------------------------------------------------------------------------------------
def generate() -> tuple[RecipientSecretKey, RecipientPublicKey]:
    """Coppia di chiavi casuale (CSPRNG di sistema; scalare P-384 per rejection sampling)."""
    _backend()
    while True:
        scalar = os.urandom(SCALAR_LEN)
        if _scalar_valid(scalar):
            break
    return _with_public(RecipientSecretKey(os.urandom(SEED_PQ_LEN), scalar))


def _with_public(sk: RecipientSecretKey) -> tuple[RecipientSecretKey, RecipientPublicKey]:
    """``(sk, pk)``; se il calcolo della chiave pubblica fallisce la chiave segreta e' azzerata."""
    try:
        return sk, sk.public_key()
    except BaseException:
        sk.wipe()
        raise


def encapsulate(pk: RecipientPublicKey) -> tuple[bytes, bytes]:
    """Encapsulation: restituisce ``(ss, ct)`` (32 e 1665 byte). Chiave non valida: ``KemError``."""
    ec, mlkem, Encoding, PublicFormat = _backend()
    try:
        pq_pub = mlkem.MLKEM1024PublicKey.from_public_bytes(pk.ek_pq)
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pk.ek_t)
    except ValueError as exc:
        raise KemError("chiave pubblica di destinatario non valida") from exc
    ss_pq, ct_pq = pq_pub.encapsulate()
    esk = ec.generate_private_key(ec.SECP384R1())
    ct_t = bytes(esk.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    ss_t = bytes(esk.exchange(ec.ECDH(), peer))
    return _combine(bytes(ss_pq), ss_t, ct_t, pk.ek_t), bytes(ct_pq) + ct_t


def decapsulate(sk: RecipientSecretKey, ct: bytes) -> bytes:
    """Decapsulation. Lunghezza o punto ``ct_T`` non validi: ``KemError``. ML-KEM usa il rifiuto implicito: con la
    chiave sbagliata (o ``ct_PQ`` alterato) si ottiene un segreto diverso, mai un'eccezione che distingua i casi."""
    ec, mlkem, _, _ = _backend()
    sk._live()
    ct = bytes(ct)
    validate_ciphertext(ct)
    ct_pq, ct_t = ct[:CT_PQ_LEN], ct[CT_PQ_LEN:]
    try:
        pq_priv = mlkem.MLKEM1024PrivateKey.from_seed_bytes(sk.seed_pq)
        ss_pq = bytes(pq_priv.decapsulate(ct_pq))
        t_priv = ec.derive_private_key(int.from_bytes(sk.scalar, "big"), ec.SECP384R1())
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ct_t)
        ss_t = bytes(t_priv.exchange(ec.ECDH(), peer))
    except ValueError as exc:  # input gia' validati: difesa in profondita'
        raise KemError("decapsulation non riuscita: ciphertext non valido") from exc
    return _combine(ss_pq, ss_t, ct_t, _p384_public(sk.scalar))


def recovery_keypair(secret: bytes | bytearray) -> tuple[RecipientSecretKey, RecipientPublicKey]:
    """Chiave di destinatario derivata in modo deterministico dal segreto di recupero codex32 (16..64 byte).

    ``seed_PQ = HKDF-SHA512(secret, salt="KRYPTOGRAM-RECOVERY-v1", info="mlkem1024", 64)``; scalare P-384 = primo
    candidato valido di ``HKDF-SHA512(secret, salt, info="p384" || u8(i), 48)`` per i = 0, 1, ... (rifiuto se 0 o >= n).
    """
    if not RECOVERY_SECRET_MIN <= len(secret) <= RECOVERY_SECRET_MAX:
        raise KemError(f"segreto di recupero: servono da {RECOVERY_SECRET_MIN} a {RECOVERY_SECRET_MAX} byte")
    seed_pq = _hkdf_sha512(secret, RECOVERY_SALT, b"mlkem1024", SEED_PQ_LEN)
    for i in range(_RECOVERY_MAX_TRIES):
        candidate = _hkdf_sha512(secret, RECOVERY_SALT, b"p384" + bytes([i]), SCALAR_LEN)
        if _scalar_valid(candidate):
            return _with_public(RecipientSecretKey(seed_pq, candidate))
    raise KemError("derivazione dello scalare P-384 non riuscita")  # pragma: no cover - probabilita' ~2^-190*256
