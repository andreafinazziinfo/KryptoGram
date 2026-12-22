"""Test del contenitore NXS3: roundtrip, lossless, wrapper deprecati e lettura legacy NEXA1."""

import os

import pytest
from nacl.bindings import crypto_aead_chacha20poly1305_ietf_encrypt

from kryptogram import crypto as nc
from kryptogram.crypto import (
    AuthenticationError,
    KDFParams,
    KDFProfile,
    pack_nxs2_envelope,
    pack_nxs3_envelope,
    unpack_envelope,
    unpack_nxs2_envelope,
)

FAST = KDFParams(8192, 1, 1)


def test_nxs3_roundtrip_lossless() -> None:
    orig_text = "Andrea conferma l'appuntamento per domani alle 18:30. Portare i documenti cifrati."
    envelope = pack_nxs3_envelope(
        orig_text.encode(), "PasswordDifficile2026!", kdf_params=FAST, lossless_orig_text=orig_text
    )
    res = unpack_envelope(envelope, "PasswordDifficile2026!")
    assert res.payload == orig_text.encode()
    assert res.format == "NXS3"
    assert res.signed is False and res.signer_pk is None
    assert res.metadata["orig"] == orig_text
    assert res.metadata["p"] == "custom"
    assert res.metadata["v"] == 3


def test_profile_recorded_in_meta() -> None:
    envelope = pack_nxs3_envelope(b"x", "pw-profilo", profile=KDFProfile.MOBILE_TERMINAL)
    assert unpack_envelope(envelope, "pw-profilo").metadata["p"] == "mobile"


def test_wrong_passphrase_rejected() -> None:
    envelope = pack_nxs3_envelope(b"Dati protetti", "PassphraseCorretta", kdf_params=FAST)
    with pytest.raises(AuthenticationError):
        unpack_envelope(envelope, "PassphraseSbagliata")


def test_empty_passphrase_rejected() -> None:
    with pytest.raises(ValueError):
        pack_nxs3_envelope(b"x", "", kdf_params=FAST)


def test_timestamp_options() -> None:
    fixed = unpack_envelope(pack_nxs3_envelope(b"x", "pw1", kdf_params=FAST, timestamp=42), "pw1")
    assert fixed.metadata["ts"] == 42
    none = unpack_envelope(pack_nxs3_envelope(b"x", "pw1", kdf_params=FAST, timestamp=None), "pw1")
    assert "ts" not in none.metadata
    now = unpack_envelope(pack_nxs3_envelope(b"x", "pw1", kdf_params=FAST), "pw1")
    assert now.metadata["ts"] != 1780000000 and now.metadata["ts"] > 1_700_000_000


def test_fresh_salt_and_nonce() -> None:
    a = pack_nxs3_envelope(b"x", "pw1", kdf_params=FAST)
    b = pack_nxs3_envelope(b"x", "pw1", kdf_params=FAST)
    assert a[16:56] != b[16:56]


def test_deprecated_wrappers() -> None:
    with pytest.warns(DeprecationWarning):
        envelope = pack_nxs2_envelope(b"vecchio chiamante", "pw-dep", target_pad=1024, use_pq=True,
                                      profile=KDFProfile.MOBILE_TERMINAL)
    assert envelope.startswith(b"NXS3")
    with pytest.warns(DeprecationWarning):
        payload, meta = unpack_nxs2_envelope(envelope, "pw-dep")
    assert payload == b"vecchio chiamante" and meta["v"] == 3


def test_deprecated_unpack_passes_verify_key_as_expected_signer() -> None:
    vk, sk = nc.generate_ed25519_keypair()
    other_vk, _ = nc.generate_ed25519_keypair()
    envelope = pack_nxs3_envelope(b"x", "pw-dep", kdf_params=FAST, signing_key=sk)
    with pytest.warns(DeprecationWarning):
        assert unpack_nxs2_envelope(envelope, "pw-dep", verify_key=vk)[0] == b"x"
    with pytest.warns(DeprecationWarning), pytest.raises(nc.SignatureError):
        unpack_nxs2_envelope(envelope, "pw-dep", verify_key=other_vk)


def test_legacy_nexa1_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """Una busta NEXA1 (CLI v1.0: Argon2id + ChaCha20-Poly1305 IETF) resta decifrabile."""
    monkeypatch.setattr(nc, "_LEGACY_NEXA1_KDF", FAST)
    payload, passphrase = b"Messaggio creato con formato legacy NEXA1", "LegacyKey2026"
    salt, nonce = os.urandom(16), os.urandom(12)
    key = nc._argon2id(passphrase.encode(), salt, FAST)
    padded = len(payload).to_bytes(4, "big") + payload + b"\x00" * 100
    ct = crypto_aead_chacha20poly1305_ietf_encrypt(padded, b"NEXA1", nonce, key)
    legacy = b"NEXA1" + salt + nonce + ct

    res = unpack_envelope(legacy, passphrase)
    assert res.payload == payload and res.format == "NEXA1"
    assert res.metadata.get("legacy") is True
    with pytest.raises(AuthenticationError):
        unpack_envelope(legacy, "sbagliata")
    with pytest.raises(nc.SignatureError):
        unpack_envelope(legacy, passphrase, require_signature=True)


def test_nxs3_meta_ts_limit_is_js_safe_integer() -> None:
    """KI-16 / AUD-11: |ts| <= 2^53-1 (come il Web Terminal) sia in cifratura sia nella validazione dei metadati."""
    top = 2**53 - 1
    env = pack_nxs3_envelope(b"x", "PasswordDifficile2026!", kdf_params=FAST, timestamp=top)
    assert unpack_envelope(env, "PasswordDifficile2026!").metadata["ts"] == top
    for bad in (top + 1, 2**64):
        with pytest.raises(ValueError, match="timestamp fuori intervallo"):
            pack_nxs3_envelope(b"x", "PasswordDifficile2026!", kdf_params=FAST, timestamp=bad)
        with pytest.raises(nc.EnvelopeError, match="ts"):
            nc._validate_meta({"v": nc.NXS3_VERSION, "ts": bad})
    nc._validate_meta({"v": nc.NXS3_VERSION, "ts": top})
