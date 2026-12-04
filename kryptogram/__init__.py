"""KryptoGram - cifratura a passphrase NXS3 (e KRG4, anteprima) e conlang fonetico a glifi.
(dal greco: Kryptos = Nascosto, Gramma = Scrittura)

Entrypoint del pacchetto:
- API crittografiche NXS3 (Argon2id + XChaCha20-Poly1305, firme Ed25519 opzionali)
- Formato KRG4 (anteprima, ``docs/spec-krg4.md``): streaming a blocchi, padding Padme, firma ibrida post-quantum
- Motore di traslitterazione fonetica (notazione visiva/offuscamento, NON cifratura)
- Secondo fattore FIDO2 / YubiKey opzionale (`kryptogram fido2 ...`, `pip install kryptogram[yubikey]`)
- CLI unificata (`kryptogram encrypt|decrypt|keygen|fido2|transliterate`)
"""

from __future__ import annotations

from .alphabet import (
    DYNAMIC_GLYPH_POOL,
    derive_dynamic_alphabet,
    glyphs_to_italian,
    italian_to_glyphs,
    validate_glyphs,
)
from .cli import main
from .crypto import (
    ARGON2_AVAILABLE,
    BLAKE3_AVAILABLE,
    MAGIC_NXS2,
    MAGIC_NXS3,
    NACL_AVAILABLE,
    PQ_AVAILABLE,
    AuthenticationError,
    DecryptResult,
    EnvelopeError,
    KDFParams,
    KDFProfile,
    SignatureError,
    decrypt_xchacha20,
    derive_key_argon2id,
    ed25519_keypair_from_seed,
    encrypt_xchacha20,
    generate_ed25519_keypair,
    hash_blake2b,
    hash_blake3,
    hkdf_sha256,
    pack_nxs2_envelope,
    pack_nxs3_envelope,
    secure_zero,
    sign_data,
    unpack_envelope,
    unpack_nxs2_envelope,
    verify_signature,
)
from .fido2 import (
    DEFAULT_RP_ID,
    Credential,
    CredentialStore,
    FakePrfProvider,
    Fido2CancelledError,
    Fido2EncryptParams,
    Fido2Error,
    Fido2NoDeviceError,
    Fido2UnavailableError,
    PrfProvider,
    YubikeyPrfProvider,
)
from .v4 import (
    MAGIC_KRG4,
    V4Result,
    decrypt_file,
    decrypt_stream,
    encrypt_file,
    encrypt_stream,
    pack_krg4,
    unpack_krg4,
)

__all__ = [
    "italian_to_glyphs",
    "glyphs_to_italian",
    "validate_glyphs",
    "derive_dynamic_alphabet",
    "DYNAMIC_GLYPH_POOL",
    "KDFProfile",
    "KDFParams",
    "DecryptResult",
    "EnvelopeError",
    "AuthenticationError",
    "SignatureError",
    "derive_key_argon2id",
    "encrypt_xchacha20",
    "decrypt_xchacha20",
    "pack_nxs3_envelope",
    "unpack_envelope",
    "hkdf_sha256",
    "PrfProvider",
    "YubikeyPrfProvider",
    "FakePrfProvider",
    "Fido2EncryptParams",
    "Credential",
    "CredentialStore",
    "DEFAULT_RP_ID",
    "Fido2Error",
    "Fido2NoDeviceError",
    "Fido2CancelledError",
    "Fido2UnavailableError",
    "pack_nxs2_envelope",  # deprecato (produce NXS3)
    "unpack_nxs2_envelope",  # deprecato
    "generate_ed25519_keypair",
    "ed25519_keypair_from_seed",
    "sign_data",
    "verify_signature",
    "hash_blake2b",
    "hash_blake3",
    "secure_zero",
    "PQ_AVAILABLE",  # sempre False: nessun post-quantum
    "ARGON2_AVAILABLE",
    "NACL_AVAILABLE",
    "BLAKE3_AVAILABLE",
    "MAGIC_NXS3",
    "MAGIC_NXS2",
    "MAGIC_KRG4",  # KRG4: anteprima (docs/spec-krg4.md)
    "V4Result",
    "pack_krg4",
    "unpack_krg4",
    "encrypt_stream",
    "decrypt_stream",
    "encrypt_file",
    "decrypt_file",
    "main",
]


def __getattr__(name: str) -> object:
    """Nomi pubblici rinominati (vecchi alias deprecati, rimossi nella 1.3)."""
    from ._deprecated import resolve_deprecated

    return resolve_deprecated(name)
