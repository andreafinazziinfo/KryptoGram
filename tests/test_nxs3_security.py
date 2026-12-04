"""Regressioni di sicurezza NXS3 (audit v1.1): firma, header, KDF DoS, padding, vettori, legacy."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import struct
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from nacl.bindings import crypto_aead_chacha20poly1305_ietf_encrypt  # noqa: F401  (usato da test legacy)

from kryptogram import crypto as nc
from kryptogram.crypto import (
    AuthenticationError,
    EnvelopeError,
    KDFParams,
    KDFProfile,
    SignatureError,
    ed25519_keypair_from_seed,
    encrypt_xchacha20,
    pack_nxs3_envelope,
    sign_detached,
    unpack_envelope,
)

ROOT = Path(__file__).resolve().parent.parent
VECTORS_DIR = Path(__file__).resolve().parent / "vectors"
FAST = KDFParams(8192, 1, 1)
PW = "passphrase-di-test"
SEED = bytes(range(32))
PK, SK = ed25519_keypair_from_seed(SEED)


def make(payload: bytes = b"ciao", **kw: Any) -> bytes:
    kw.setdefault("kdf_params", FAST)
    return pack_nxs3_envelope(payload, PW, **kw)


@pytest.fixture
def no_kdf(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    """Restituisce ``arm()``: dopo averla chiamata ogni uso della KDF fa fallire il test.

    Prova che il rifiuto avviene PRIMA della KDF (costruire la busta prima di armare).
    """

    def boom(*_a: Any, **_k: Any) -> bytes:
        raise AssertionError("KDF invocata prima del rifiuto")

    return lambda: monkeypatch.setattr(nc, "_argon2id", boom)


# --------------------------------------------------------------------------------------
# H1: firma
# --------------------------------------------------------------------------------------
def test_signed_roundtrip_reports_signer() -> None:
    res = unpack_envelope(make(signing_key=SK), PW)
    assert res.signed and res.signer_pk == PK and res.format == "NXS3"


def test_stripped_signature_fails() -> None:
    env = bytearray(make(signing_key=SK))
    stripped = bytearray(env[:5]) + bytes([env[5] & ~1]) + env[6:56] + env[88:-64]
    with pytest.raises(EnvelopeError):  # header/AAD non coincide piu'
        unpack_envelope(bytes(stripped), PW)
    with pytest.raises(SignatureError):  # e con policy il rifiuto e' esplicito
        unpack_envelope(bytes(stripped), PW, require_signature=True)
    with pytest.raises(SignatureError):
        unpack_envelope(bytes(stripped), PW, expected_signer=PK)


def test_random_signature_fails_before_kdf(no_kdf: Callable[[], None]) -> None:
    env = make(signing_key=SK)
    no_kdf()
    with pytest.raises(SignatureError):
        unpack_envelope(env[:-64] + os.urandom(64), PW)


def test_signature_by_other_key_over_same_message_fails(no_kdf: Callable[[], None]) -> None:
    env = make(signing_key=SK)
    _, other_sk = ed25519_keypair_from_seed(bytes(32))
    forged = env[:-64] + sign_detached(other_sk, nc._signed_message(env[:88], env[88:-64]))
    no_kdf()
    with pytest.raises(SignatureError):
        unpack_envelope(forged, PW)


def test_wrong_expected_signer_fails_before_kdf(no_kdf: Callable[[], None]) -> None:
    env = make(signing_key=SK)
    other_pk, _ = ed25519_keypair_from_seed(bytes(32))
    no_kdf()
    with pytest.raises(SignatureError):
        unpack_envelope(env, PW, expected_signer=other_pk)


def test_expected_signer_ok_and_require_signature_ok() -> None:
    env = make(signing_key=SK)
    assert unpack_envelope(env, PW, expected_signer=PK).signer_pk == PK
    assert unpack_envelope(env, PW, require_signature=True).signed


def test_require_signature_on_unsigned_fails_before_kdf(no_kdf: Callable[[], None]) -> None:
    env = make()
    no_kdf()
    with pytest.raises(SignatureError):
        unpack_envelope(env, PW, require_signature=True)
    with pytest.raises(SignatureError):
        unpack_envelope(env, PW, expected_signer=PK)


def test_unsigned_without_policy_is_accepted() -> None:
    res = unpack_envelope(make(), PW)
    assert res.signed is False and res.signer_pk is None


# --------------------------------------------------------------------------------------
# M1: header autenticato; manomissioni
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("signed", [False, True])
@pytest.mark.parametrize("mask", [0x01, 0x80])
def test_every_prefix_byte_flip_is_rejected(signed: bool, mask: int) -> None:
    env = make(signing_key=SK if signed else None)
    prefix_len = 88 if signed else 56
    for i in range(prefix_len):
        tampered = bytearray(env)
        tampered[i] ^= mask
        with pytest.raises(EnvelopeError):
            unpack_envelope(bytes(tampered), PW)


@pytest.mark.parametrize("signed", [False, True])
def test_ciphertext_bit_flip_rejected(signed: bool) -> None:
    env = make(b"x" * 300, signing_key=SK if signed else None)
    start = 88 if signed else 56
    end = len(env) - (64 if signed else 0)
    for pos in (start, (start + end) // 2, end - 1):
        tampered = bytearray(env)
        tampered[pos] ^= 0x01
        with pytest.raises(EnvelopeError):
            unpack_envelope(bytes(tampered), PW)


@pytest.mark.parametrize("signed", [False, True])
def test_truncated_envelope_rejected(signed: bool) -> None:
    env = make(signing_key=SK if signed else None)
    for n in (0, 4, 10, 55, 56, 71, 72, 87, 88, 150, len(env) // 2, len(env) - 1):
        with pytest.raises(EnvelopeError):
            unpack_envelope(env[:n], PW)


def test_appended_bytes_rejected() -> None:
    with pytest.raises(EnvelopeError):
        unpack_envelope(make() + b"\x00", PW)


def test_wrong_passphrase_is_authentication_error() -> None:
    with pytest.raises(AuthenticationError):
        unpack_envelope(make(), "altra")


def test_unknown_format_rejected() -> None:
    with pytest.raises(EnvelopeError):
        unpack_envelope(b"QQQQ" + bytes(100), PW)


# --------------------------------------------------------------------------------------
# DoS: parametri KDF, flag riservati
# --------------------------------------------------------------------------------------
def _with_header(env: bytes, **fields: int) -> bytes:
    magic, ver, flags, kdf_id, par, m, t, salt, nonce = nc._HEADER_STRUCT.unpack_from(env)
    vals = {"flags": flags, "kdf_id": kdf_id, "par": par, "m": m, "t": t, "ver": ver}
    vals.update(fields)
    head = nc._HEADER_STRUCT.pack(magic, vals["ver"], vals["flags"], vals["kdf_id"], vals["par"], vals["m"],
                                  vals["t"], salt, nonce)
    return head + env[56:]


@pytest.mark.parametrize(
    "fields",
    [
        {"m": 2**31}, {"m": 8191}, {"m": 1_048_577}, {"m": 0},
        {"t": 0}, {"t": 11}, {"t": 4_000_000_000},
        {"par": 0}, {"par": 17}, {"par": 255},
    ],
)
def test_out_of_range_kdf_params_rejected_before_kdf(no_kdf: Callable[[], None], fields: dict[str, int]) -> None:
    env = _with_header(make(), **fields)
    no_kdf()
    with pytest.raises(EnvelopeError):
        unpack_envelope(env, PW)


def test_pack_rejects_out_of_range_kdf_params() -> None:
    for params in (KDFParams(1024, 1, 1), KDFParams(8192, 0, 1), KDFParams(8192, 1, 99), KDFParams(2**30, 1, 1)):
        with pytest.raises(EnvelopeError):
            pack_nxs3_envelope(b"x", PW, kdf_params=params)


@pytest.mark.parametrize("bit", range(1, 8))
def test_reserved_flag_bits_rejected_before_kdf(no_kdf: Callable[[], None], bit: int) -> None:
    env = _with_header(make(), flags=1 << bit)
    no_kdf()
    with pytest.raises(EnvelopeError):
        unpack_envelope(env, PW)


def test_bad_magic_version_kdf_id_rejected_before_kdf(no_kdf: Callable[[], None]) -> None:
    env = make()
    no_kdf()
    for bad in (_with_header(env, ver=2), _with_header(env, ver=4), _with_header(env, kdf_id=2),
                _with_header(env, kdf_id=0)):
        with pytest.raises(EnvelopeError):
            unpack_envelope(bad, PW)


def test_corrupt_inner_plaintext_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """Metadata inattesi / padding non nullo: rifiutati anche se l'AEAD e' valido (busta di un altro scrittore)."""
    key = nc._argon2id(PW.encode(), bytes(16), FAST)

    def forge(plaintext: bytes) -> bytes:
        header = nc._HEADER_STRUCT.pack(b"NXS3", 3, 0, 1, 1, 8192, 1, bytes(16), bytes(24))
        return header + encrypt_xchacha20(plaintext, key, bytes(24), aad=header)

    def inner(meta: bytes, payload: bytes, pad: bytes) -> bytes:
        return struct.pack(">II", len(meta), len(payload)) + meta + payload + pad

    good = inner(b'{"v":3}', b"ok", b"\x00" * 300)
    assert unpack_envelope(forge(good), PW).payload == b"ok"
    for bad in (
        inner(b'{"v":3}', b"ok", b"\x00" * 10 + b"\x01"),          # padding non nullo
        inner(b'{"v":3,"extra":1}', b"ok", b"\x00" * 300),         # chiave non ammessa
        inner(b'{"v":2}', b"ok", b"\x00" * 300),                   # versione meta errata
        inner(b'{"v":3,"p":"quantum"}', b"ok", b"\x00" * 300),     # profilo non ammesso
        inner(b'{"v":3,"orig":5}', b"ok", b"\x00" * 300),          # tipo errato
        inner(b"non-json", b"ok", b"\x00" * 300),
        struct.pack(">II", 10, 10**6) + b"\x00" * 100,             # lunghezze oltre il plaintext
        b"\x00\x01",
    ):
        with pytest.raises(EnvelopeError):
            unpack_envelope(forge(bad), PW)


# --------------------------------------------------------------------------------------
# M2: padding a bucket
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("size,bucket", [(0, 4096), (100, 4096), (4000, 4096), (5000, 8192), (9000, 16384)])
def test_padding_is_power_of_two_bucket(size: int, bucket: int) -> None:
    env = make(b"a" * size)
    assert len(env) - 56 - 16 == bucket


def test_padding_hides_exact_length_above_min_pad() -> None:
    assert len(make(b"a" * 5000)) == len(make(b"a" * 8000))
    assert len(make(b"a" * 5000)) != len(make(b"a" * 9000))


def test_min_pad_custom_and_validation() -> None:
    assert len(make(b"x", min_pad=256)) == 56 + 256 + 16
    for bad in (0, 255, 300, 4095, 1000):
        with pytest.raises(ValueError):
            make(b"x", min_pad=bad)


# --------------------------------------------------------------------------------------
# Dipendenze mancanti: nessun fallback
# --------------------------------------------------------------------------------------
def test_missing_backends_raise_instead_of_falling_back(monkeypatch: pytest.MonkeyPatch) -> None:
    env = make()
    monkeypatch.setattr(nc, "ARGON2_AVAILABLE", False)
    with pytest.raises(RuntimeError):
        unpack_envelope(env, PW)
    monkeypatch.setattr(nc, "ARGON2_AVAILABLE", True)
    monkeypatch.setattr(nc, "NACL_AVAILABLE", False)
    with pytest.raises(RuntimeError):
        unpack_envelope(env, PW)


# --------------------------------------------------------------------------------------
# Vettori di test (interoperabilita' con la Web Terminal)
# --------------------------------------------------------------------------------------
def _b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _load_vectors() -> list[dict[str, Any]]:
    data = json.loads((VECTORS_DIR / "nxs3_vectors.json").read_text(encoding="utf-8"))
    assert isinstance(data, list)
    return data


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location("generate_vectors", VECTORS_DIR / "generate_vectors.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_vectors_file_has_expected_cases() -> None:
    names = {v["name"] for v in _load_vectors()}
    assert {"empty-payload", "short-text", "unicode-lossless", "payload-above-min-pad", "signed",
            "min-pad-256"} <= names


@pytest.mark.parametrize("vec", _load_vectors(), ids=lambda v: v["name"])
def test_vectors_decrypt(vec: dict[str, Any]) -> None:
    env = _b64u_decode(vec["envelope_b64url"])
    assert "=" not in vec["envelope_b64url"]
    res = unpack_envelope(env, vec["passphrase"])
    assert res.payload == bytes.fromhex(vec["payload_hex"])
    assert res.metadata == vec["meta"]
    assert res.signed == (vec["signing_seed_hex"] is not None)
    if vec["signing_seed_hex"]:
        assert res.signer_pk == ed25519_keypair_from_seed(bytes.fromhex(vec["signing_seed_hex"]))[0]
    assert env[16:32].hex() == vec["salt_hex"] and env[32:56].hex() == vec["nonce_hex"]


@pytest.mark.parametrize("vec", _load_vectors(), ids=lambda v: v["name"])
def test_vectors_reencrypt_byte_identical(vec: dict[str, Any]) -> None:
    seed: bytes | None = bytes.fromhex(vec["signing_seed_hex"]) if vec["signing_seed_hex"] else None
    env = pack_nxs3_envelope(
        bytes.fromhex(vec["payload_hex"]),
        vec["passphrase"],
        kdf_params=KDFParams(vec["kdf"]["m"], vec["kdf"]["t"], vec["kdf"]["p"]),
        min_pad=vec["min_pad"],
        signing_key=seed,
        lossless_orig_text=vec["meta"].get("orig"),
        timestamp=vec["meta"].get("ts"),
        _salt=bytes.fromhex(vec["salt_hex"]),
        _nonce=bytes.fromhex(vec["nonce_hex"]),
    )
    assert env == _b64u_decode(vec["envelope_b64url"])


def test_vectors_file_is_up_to_date_with_generator() -> None:
    gen = _generator()
    assert (VECTORS_DIR / "nxs3_vectors.json").read_text(encoding="utf-8") == gen.render(gen.build_vectors())


def test_vectors_meta_uses_unescaped_utf8() -> None:
    """Interop con JSON.stringify del web: i caratteri non ASCII NON sono escapati."""
    vec = next(v for v in _load_vectors() if v["name"] == "unicode-lossless")
    key = nc._argon2id(vec["passphrase"].encode(), bytes.fromhex(vec["salt_hex"]), FAST)
    env = _b64u_decode(vec["envelope_b64url"])
    plain = nc.decrypt_xchacha20(env[56:], key, env[32:56], aad=env[:56])
    assert "日本語".encode() in plain[8:8 + struct.unpack(">I", plain[:4])[0] + 8]


# --------------------------------------------------------------------------------------
# Legacy NXS2 (formato scritto dalla v1.0)
# --------------------------------------------------------------------------------------
AAD_V2 = b"NEXA-S|v2|AEAD|ARGON2ID|KYBER768"


def make_nxs2(
    payload: bytes,
    passphrase: str,
    *,
    sign_seed: bytes | None = None,
    profile: KDFProfile = KDFProfile.MOBILE_TERMINAL,
    inner_hash: str | None = None,
) -> bytes:
    """Replica l'algoritmo della v1.0 (hash BLAKE2b come nel ripiego senza blake3)."""
    import hashlib

    salt, nonce = os.urandom(16), os.urandom(24)
    flags = (2 if sign_seed else 0) | (8 if profile == KDFProfile.MOBILE_TERMINAL else 0)
    header = b"NXS2" + bytes([2, flags]) + salt + nonce
    key = nc._argon2id(passphrase.encode(), salt, nc._LEGACY_NXS2_KDF[profile])
    h = inner_hash or hashlib.blake2b(payload, digest_size=32).hexdigest()
    meta = json.dumps({"v": 2, "ts": 1780000000, "h": h, "p": profile.value}, separators=(",", ":")).encode()
    inner = struct.pack(">H", len(meta)) + meta + payload
    padded = struct.pack(">I", len(inner)) + inner + b"\x00" * (4096 - len(inner) - 4)
    ct = encrypt_xchacha20(padded, key, nonce, aad=AAD_V2)
    extra = b""
    if sign_seed:
        pk, sk = ed25519_keypair_from_seed(sign_seed)
        extra = pk + sign_detached(sk, header + ct)
    return header + extra + ct


@pytest.fixture
def fast_legacy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nc, "_LEGACY_NXS2_KDF", {p: FAST for p in KDFProfile})


def test_legacy_nxs2_unsigned_readable(fast_legacy: None) -> None:
    res = unpack_envelope(make_nxs2(b"vecchio messaggio", PW), PW)
    assert res.payload == b"vecchio messaggio" and res.format == "NXS2" and not res.signed
    assert res.metadata["v"] == 2
    with pytest.raises(AuthenticationError):
        unpack_envelope(make_nxs2(b"x", PW), "sbagliata")


def test_legacy_nxs2_desktop_profile_flag(fast_legacy: None) -> None:
    env = make_nxs2(b"desk", PW, profile=KDFProfile.DESKTOP_VAULT)
    assert unpack_envelope(env, PW).payload == b"desk"


def test_legacy_nxs2_signed_verified_and_policy(fast_legacy: None) -> None:
    env = make_nxs2(b"firmato", PW, sign_seed=SEED)
    res = unpack_envelope(env, PW, expected_signer=PK)
    assert res.signed and res.signer_pk == PK and res.payload == b"firmato"
    other_pk, _ = ed25519_keypair_from_seed(bytes(32))
    with pytest.raises(SignatureError):
        unpack_envelope(env, PW, expected_signer=other_pk)


def test_legacy_nxs2_tampered_signature_rejected(fast_legacy: None) -> None:
    env = bytearray(make_nxs2(b"firmato", PW, sign_seed=SEED))
    env[46 + 32] ^= 0x01  # primo byte della firma
    with pytest.raises(SignatureError):
        unpack_envelope(bytes(env), PW)
    random_sig = bytes(env[:78]) + os.urandom(64) + bytes(env[142:])
    with pytest.raises(SignatureError):
        unpack_envelope(random_sig, PW)


def test_legacy_nxs2_tampered_header_or_ciphertext_signature_rejected(fast_legacy: None) -> None:
    env = make_nxs2(b"firmato", PW, sign_seed=SEED)
    for pos in (10, 30, 200):  # salt, nonce, ciphertext: tutti coperti dalla firma
        tampered = bytearray(env)
        tampered[pos] ^= 0x01
        with pytest.raises(SignatureError):
            unpack_envelope(bytes(tampered), PW)


def test_legacy_nxs2_stripped_signature_obeys_policy(fast_legacy: None) -> None:
    """L'header NXS2 non e' autenticato: togliere la firma produce una busta 'non firmata' valida,
    quindi chi richiede la firma DEVE usare require_signature / expected_signer."""
    env = make_nxs2(b"firmato", PW, sign_seed=SEED)
    stripped = env[:5] + bytes([env[5] & ~2]) + env[6:46] + env[46 + 96:]
    assert unpack_envelope(stripped, PW).signed is False
    with pytest.raises(SignatureError):
        unpack_envelope(stripped, PW, require_signature=True)
    with pytest.raises(SignatureError):
        unpack_envelope(stripped, PW, expected_signer=PK)


def test_legacy_nxs2_wrong_inner_hash_and_pq_flag_rejected(fast_legacy: None) -> None:
    with pytest.raises(EnvelopeError):
        unpack_envelope(make_nxs2(b"x", PW, inner_hash="00" * 32), PW)
    env = bytearray(make_nxs2(b"x", PW))
    env[5] |= 1
    with pytest.raises(EnvelopeError):
        unpack_envelope(bytes(env), PW)


def test_legacy_nxs2_blake3_hash_accepted_when_available(fast_legacy: None) -> None:
    if not nc.BLAKE3_AVAILABLE:
        pytest.skip("pacchetto blake3 non installato")
    env = make_nxs2(b"b3", PW, inner_hash=nc.hash_blake3(b"b3").hex())
    assert unpack_envelope(env, PW).payload == b"b3"


# --------------------------------------------------------------------------------------
# C1: kryptogram.legacy_encrypt non contiene piu' crittografia fatta in casa
# --------------------------------------------------------------------------------------
def test_legacy_encrypt_has_no_homemade_crypto() -> None:
    source = (ROOT / "kryptogram/legacy_encrypt.py").read_text(encoding="utf-8").lower()
    for forbidden in ("keystream", "xor", "^ ", "sha256", "pbkdf2", "hashlib", "chacha20poly1305("):
        assert forbidden not in source
    from kryptogram import legacy_encrypt

    assert not hasattr(legacy_encrypt, "HAS_CRYPTOGRAPHY") and not hasattr(legacy_encrypt, "derive_key")


def test_legacy_encrypt_writes_nxs3_even_without_cryptography_package() -> None:
    code = (
        "import sys; sys.modules['cryptography'] = None\n"
        "import kryptogram.legacy_encrypt as ne\n"
        "from kryptogram.crypto import KDFParams, pack_nxs3_envelope\n"
        "env = ne.encrypt_bytes(b'dati', 'pw-shim')\n"
        "assert env[:4] == b'NXS3', env[:8]\n"
        "assert ne.decrypt_bytes(env, 'pw-shim') == b'dati'\n"
        "print('ok')\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=False)
    assert proc.returncode == 0 and proc.stdout.strip() == "ok", proc.stderr


# --------------------------------------------------------------------------------------
# M3: nessun fallback silenzioso negli hash
# --------------------------------------------------------------------------------------
def test_hash_blake3_never_silently_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nc, "BLAKE3_AVAILABLE", False)
    with pytest.raises(RuntimeError):
        nc.hash_blake3(b"x")


def test_source_has_no_pbkdf2_or_kyber_claims() -> None:
    source: Callable[[str], str] = lambda name: (ROOT / name).read_text(encoding="utf-8").lower()  # noqa: E731
    crypto = source("kryptogram/crypto.py")
    assert "pbkdf2_hmac(" in crypto  # solo per lettura NEXA1 legacy
    assert crypto.count("pbkdf2") <= 3
    assert "pqcrypto" not in crypto and "kyber_" not in crypto and nc.PQ_AVAILABLE is False
