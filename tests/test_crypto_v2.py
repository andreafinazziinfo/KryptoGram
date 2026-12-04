"""Unit test suite per il modulo crittografico KryptoGram."""

import os

import pytest

from kryptogram.crypto import (
    AuthenticationError,
    KDFProfile,
    decrypt_xchacha20,
    derive_dual_part_credential,
    derive_key_argon2id,
    encrypt_xchacha20,
    generate_ed25519_keypair,
    generate_system_enclave_code,
    hash_blake2b,
    secure_zero,
    sign_data,
    verify_signature,
)


def test_kdf_dual_profiles() -> None:
    """Verifica che sia il profilo Desktop che quello Mobile derivino chiavi a 32 byte."""
    salt = os.urandom(16)
    passphrase = "UltraSecureKey123!"

    key_desktop = derive_key_argon2id(passphrase, salt, profile=KDFProfile.DESKTOP_VAULT)
    key_mobile = derive_key_argon2id(passphrase, salt, profile=KDFProfile.MOBILE_TERMINAL)

    assert len(key_desktop) == 32
    assert len(key_mobile) == 32


def test_aead_roundtrip() -> None:
    """Verifica cifratura e decifratura autenticata AEAD."""
    key = os.urandom(32)
    nonce = os.urandom(24)
    plaintext = b"Messaggio riservato per il nodo quantitativo CycleLab"
    aad = b"CYCLELAB-AUTH"

    ciphertext = encrypt_xchacha20(plaintext, key, nonce, aad=aad)
    decrypted = decrypt_xchacha20(ciphertext, key, nonce, aad=aad)

    assert decrypted == plaintext


def test_aead_chaos_bit_flip_tampering() -> None:
    """Test Chaos & Resilience (Pilastro 6 1_DESIGN): manomissione di 1 bit causa rifiuto immediato."""
    key = os.urandom(32)
    nonce = os.urandom(24)
    plaintext = b"Payload da verificare contro manomissioni"
    aad = b"TEST"

    ciphertext = bytearray(encrypt_xchacha20(plaintext, key, nonce, aad=aad))
    # Manometti un bit a caso
    ciphertext[len(ciphertext) // 2] ^= 0x01

    with pytest.raises(AuthenticationError):
        decrypt_xchacha20(bytes(ciphertext), key, nonce, aad=aad)


def test_ed25519_signatures() -> None:
    """Verifica generazione, firma e verifica con Ed25519."""
    verify_key, signing_key = generate_ed25519_keypair()
    payload = b"Trade Signal: BUY BTC 65000 @ Pivot S1"

    signed_msg = sign_data(signing_key, payload)
    verified = verify_signature(verify_key, signed_msg)

    assert verified == payload


def test_secure_zero() -> None:
    """secure_zero azzera il bytearray originale (non una copia) e lo lascia ridimensionabile."""
    buf = bytearray(b"ChiaveSegretissimaInMemoriaRAM")
    alias = buf
    secure_zero(buf)
    assert alias == bytearray(30) and all(b == 0 for b in buf)
    buf.extend(b"ok")  # nessun buffer esportato rimasto


def test_secure_zero_rejects_immutable() -> None:
    with pytest.raises(TypeError):
        secure_zero(b"immutabile")  # type: ignore[arg-type]


def test_hash_blake2b_is_deterministic_256bit() -> None:
    assert hash_blake2b(b"abc") == hash_blake2b(b"abc") and len(hash_blake2b(b"abc")) == 32


def test_ed25519_from_seed_is_deterministic() -> None:
    from kryptogram.crypto import ed25519_keypair_from_seed, sign_detached, verify_detached

    seed = bytes(range(32))
    pk, sk = ed25519_keypair_from_seed(seed)
    assert (pk, sk) == ed25519_keypair_from_seed(seed) and sk == seed
    sig = sign_detached(sk, b"msg")
    assert verify_detached(pk, b"msg", sig) and not verify_detached(pk, b"msG", sig)
    with pytest.raises(ValueError):
        verify_signature(pk, b"troppo corto")


def test_no_argon2_means_error_not_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from kryptogram import crypto as nc

    monkeypatch.setattr(nc, "ARGON2_AVAILABLE", False)
    with pytest.raises(RuntimeError, match="argon2"):
        derive_key_argon2id("pw", os.urandom(16))
    with pytest.raises(RuntimeError, match="argon2"):
        nc.pack_nxs3_envelope(b"x", "pw")


def test_no_nacl_means_error_not_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from kryptogram import crypto as nc

    monkeypatch.setattr(nc, "NACL_AVAILABLE", False)
    with pytest.raises(RuntimeError, match="PyNaCl"):
        encrypt_xchacha20(b"x", os.urandom(32), os.urandom(24))
    with pytest.raises(RuntimeError, match="PyNaCl"):
        generate_ed25519_keypair()


def test_kdf_pepper_defense() -> None:
    """Verifica che l'aggiunta del Pepper alteri crittograficamente la chiave derivata."""
    salt = os.urandom(16)
    passphrase = "UserMasterPassword2026!"
    pepper1 = b"HSM_PEPPER_KEY_A_32_BYTES_SECRET"
    pepper2 = b"HSM_PEPPER_KEY_B_32_BYTES_SECRET"

    key_no_pep = derive_key_argon2id(passphrase, salt, pepper=None)
    key_pep1 = derive_key_argon2id(passphrase, salt, pepper=pepper1)
    key_pep2 = derive_key_argon2id(passphrase, salt, pepper=pepper2)

    # Il Pepper altera completamente l'output
    assert key_no_pep != key_pep1
    assert key_pep1 != key_pep2

    # Ripetibilità deterministica con lo stesso Pepper
    assert key_pep1 == derive_key_argon2id(passphrase, salt, pepper=pepper1)


def test_system_enclave_code_format_and_entropy() -> None:
    """Verifica il generatore di token di sistema ad alta entropia (stile 1Password Secret Key)."""
    code1 = generate_system_enclave_code()
    code2 = generate_system_enclave_code()

    assert code1.startswith("NXS-")
    assert len(code1.split("-")) == 9  # NXS + 8 blocchi esadecimali da 4 caratteri
    assert code1 != code2


def test_dual_part_credential_derivation() -> None:
    """Verifica la derivazione ibrida (User Passphrase + Algorithmic System Code + Salt + Pepper)."""
    user_pass = "MySecretPassphrase"
    system_code = generate_system_enclave_code()
    salt = os.urandom(16)
    pepper = b"SERVER_ENCLAVE_PEPPER_32B_HSM!!"

    derived_key = derive_dual_part_credential(user_pass, system_code, salt, pepper=pepper)
    assert len(derived_key) == 32

    # Stessi parametri -> stessa chiave
    rederived = derive_dual_part_credential(user_pass, system_code, salt, pepper=pepper)
    assert rederived == derived_key

    # Se un attaccante conosce solo la password utente ma NON il system_code, fallisce
    attacker_key = derive_dual_part_credential(user_pass, "NXS-0000-0000-0000-0000", salt, pepper=pepper)
    assert attacker_key != derived_key
