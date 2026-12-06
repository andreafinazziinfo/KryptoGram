"""Test dell'estensione FIDO2 / YubiKey (docs/spec-nxs3-fido2.md): slot, provider finto, archivio, CLI."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib
import json
import os
import stat
import struct
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from kryptogram import crypto as nc
from kryptogram import fido2 as nf
from kryptogram.crypto import (
    AuthenticationError,
    EnvelopeError,
    KDFParams,
    SignatureError,
    ed25519_keypair_from_seed,
    hkdf_sha256,
    pack_nxs3_envelope,
    unpack_envelope,
)
from kryptogram.fido2 import (
    Credential,
    CredentialStore,
    FakePrfProvider,
    Fido2CancelledError,
    Fido2EncryptParams,
    Fido2Error,
    Fido2NoDeviceError,
    Fido2UnavailableError,
    YubikeyPrfProvider,
    webauthn_prf_salt,
)

ROOT = Path(__file__).resolve().parent.parent
VECTORS_DIR = Path(__file__).resolve().parent / "vectors"
CLI = str(ROOT / "kg_cli.py")
FAST = KDFParams(8192, 1, 1)
PW = "passphrase-fido2-test"
SEED = bytes(range(32))
SIGN_SEED = bytes(range(32, 64))
RP = "kryptogram.local"


def _provider(seed: bytes = SEED, **kw: Any) -> FakePrfProvider:
    return FakePrfProvider(seed, **kw)


@pytest.fixture
def prov() -> FakePrfProvider:
    return _provider()


@pytest.fixture
def creds(prov: FakePrfProvider) -> list[Credential]:
    return [prov.enroll(RP, "principale"), prov.enroll(RP, "riserva")]


def make(prov: FakePrfProvider, cs: list[Credential], payload: bytes = b"segreto", **kw: Any) -> bytes:
    kw.setdefault("kdf_params", FAST)
    return pack_nxs3_envelope(payload, PW, fido2=Fido2EncryptParams(prov, cs), **kw)


@pytest.fixture
def no_kdf(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    def boom(*_a: Any, **_k: Any) -> bytes:
        raise AssertionError("KDF invocata prima del rifiuto")

    return lambda: monkeypatch.setattr(nc, "_argon2id", boom)


# --------------------------------------------------------------------------------------
# HKDF (RFC 5869)
# --------------------------------------------------------------------------------------
def test_hkdf_rfc5869_a1() -> None:
    okm = hkdf_sha256(bytes([0x0B] * 22), bytes(range(13)), bytes(range(0xF0, 0xFA)), 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_hkdf_rfc5869_a3_empty_salt_and_info() -> None:
    okm = hkdf_sha256(bytes([0x0B] * 22), b"", b"", 42)
    assert okm.hex() == (
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    )


def test_hkdf_length_bounds() -> None:
    with pytest.raises(ValueError):
        hkdf_sha256(b"k", b"s", b"i", 0)
    with pytest.raises(ValueError):
        hkdf_sha256(b"k", b"s", b"i", 255 * 32 + 1)


# --------------------------------------------------------------------------------------
# Provider finto
# --------------------------------------------------------------------------------------
def test_prf_salt_transform() -> None:
    assert webauthn_prf_salt(b"abc") == hashlib.sha256(b"WebAuthn PRF\x00abc").digest()


def test_fake_provider_semantics(prov: FakePrfProvider, creds: list[Credential]) -> None:
    c = creds[0]
    inp = bytes(range(32))
    used, out = prov.evaluate(RP, [c.cred_id], {c.cred_id: inp})
    secret = hmac.new(SEED, b"secret" + c.cred_id, hashlib.sha256).digest()
    assert used == c.cred_id and out == hmac.new(secret, webauthn_prf_salt(inp), hashlib.sha256).digest()
    # deterministico, dipendente da credenziale e input
    assert prov.evaluate(RP, [c.cred_id], {c.cred_id: inp})[1] == out
    assert prov.evaluate(RP, [c.cred_id], {c.cred_id: bytes(32)})[1] != out
    other = creds[1]
    assert prov.evaluate(RP, [other.cred_id], {other.cred_id: inp})[1] != out
    assert _provider(b"altro-seed").evaluate(RP, [c.cred_id], {c.cred_id: inp})[1] != out


def test_fake_provider_states(creds: list[Credential]) -> None:
    a, b = creds
    inputs = {a.cred_id: bytes(32), b.cred_id: bytes(32)}
    only_b = _provider(present=[b.cred_id])
    assert only_b.evaluate(RP, [a.cred_id, b.cred_id], inputs)[0] == b.cred_id
    with pytest.raises(Fido2NoDeviceError):
        only_b.evaluate(RP, [a.cred_id], inputs)
    with pytest.raises(Fido2NoDeviceError):
        _provider(connected=False).evaluate(RP, [a.cred_id], inputs)
    with pytest.raises(Fido2CancelledError):
        _provider(cancel=True).evaluate(RP, [a.cred_id], inputs)
    with pytest.raises(Fido2Error):
        _provider().evaluate(RP, [a.cred_id], {a.cred_id: b"corto"})


# --------------------------------------------------------------------------------------
# Roundtrip e fattori
# --------------------------------------------------------------------------------------
def test_roundtrip_one_slot(prov: FakePrfProvider, creds: list[Credential]) -> None:
    env = make(prov, creds[:1], b"ciao YubiKey")
    assert env[5] == nc.FLAG_FIDO2
    res = unpack_envelope(env, PW, prf_provider=prov)
    assert res.payload == b"ciao YubiKey" and res.format == "NXS3" and res.fido2_cred_id == creds[0].cred_id
    assert not res.signed


def test_roundtrip_two_slots_and_only_second_key(prov: FakePrfProvider, creds: list[Credential]) -> None:
    env = make(prov, creds, b"due slot")
    assert env[HEADER_END] == 2  # n_slots subito dopo l'header (busta non firmata)
    assert unpack_envelope(env, PW, prf_provider=prov).payload == b"due slot"
    only_second = _provider(present=[creds[1].cred_id])
    res = unpack_envelope(env, PW, prf_provider=only_second)
    assert res.payload == b"due slot" and res.fido2_cred_id == creds[1].cred_id
    only_first = _provider(present=[creds[0].cred_id])
    assert unpack_envelope(env, PW, prf_provider=only_first).fido2_cred_id == creds[0].cred_id


HEADER_END = nc.HEADER_LEN


def test_wrong_passphrase_right_key_fails_generic(prov: FakePrfProvider, creds: list[Credential]) -> None:
    env = make(prov, creds)
    with pytest.raises(AuthenticationError) as ei:
        unpack_envelope(env, "passphrase-errata", prf_provider=prov)
    assert "Autenticazione fallita" in str(ei.value)


def test_right_passphrase_unknown_key_fails(prov: FakePrfProvider, creds: list[Credential]) -> None:
    env = make(prov, creds)
    with pytest.raises(Fido2NoDeviceError):
        unpack_envelope(env, PW, prf_provider=_provider(present=[]))
    with pytest.raises(Fido2NoDeviceError):
        unpack_envelope(env, PW, prf_provider=_provider(connected=False))
    with pytest.raises(Fido2CancelledError):
        unpack_envelope(env, PW, prf_provider=_provider(cancel=True))
    # chiavetta con credenziale uguale ma segreto diverso (altro dispositivo): errore generico
    with pytest.raises(AuthenticationError):
        unpack_envelope(env, PW, prf_provider=_provider(b"un-altro-dispositivo"))


def test_no_provider_gives_clear_error(
    prov: FakePrfProvider, creds: list[Credential], no_kdf: Callable[[], None]
) -> None:
    env = make(prov, creds)
    no_kdf()
    with pytest.raises(EnvelopeError, match="richiede la YubiKey"):
        unpack_envelope(env, PW)


def test_non_fido2_envelope_ignores_provider(prov: FakePrfProvider) -> None:
    env = pack_nxs3_envelope(b"x", PW, kdf_params=FAST)
    assert env[5] == 0
    assert unpack_envelope(env, PW, prf_provider=prov).fido2_cred_id is None
    assert prov.evaluations == 0


def test_dek_is_random_and_content_not_under_password_key(prov: FakePrfProvider, creds: list[Credential]) -> None:
    e1, e2 = make(prov, creds[:1], b"stesso"), make(prov, creds[:1], b"stesso")
    assert e1 != e2
    assert unpack_envelope(e1, PW, prf_provider=prov).payload == unpack_envelope(e2, PW, prf_provider=prov).payload


def test_reserved_flags_still_rejected(prov: FakePrfProvider, creds: list[Credential]) -> None:
    env = bytearray(make(prov, creds))
    env[5] |= 0x04
    with pytest.raises(EnvelopeError, match="Flag riservati"):
        unpack_envelope(bytes(env), PW, prf_provider=prov)


def test_flip_any_byte_in_slots_block_fails(prov: FakePrfProvider, creds: list[Credential]) -> None:
    env = make(prov, creds[:1])
    prefix_end = len(env) - (len(env) - nc.HEADER_LEN)  # == HEADER_LEN
    slots_len = 1 + 1 + len(RP) + 2 + len(creds[0].cred_id) + 32 + 24 + 48
    assert prefix_end == nc.HEADER_LEN
    for i in range(nc.HEADER_LEN, nc.HEADER_LEN + slots_len):
        bad = bytearray(env)
        bad[i] ^= 0x01
        with pytest.raises((EnvelopeError, Fido2Error)):
            unpack_envelope(bytes(bad), PW, prf_provider=prov)


def test_flip_header_byte_fails(prov: FakePrfProvider, creds: list[Credential]) -> None:
    env = make(prov, creds[:1])
    for i in (16, 31, 40, 55):  # salt e nonce (parametri KDF e flag sono gia' coperti altrove)
        bad = bytearray(env)
        bad[i] ^= 0x01
        with pytest.raises((EnvelopeError, Fido2Error)):
            unpack_envelope(bytes(bad), PW, prf_provider=prov)


# --------------------------------------------------------------------------------------
# Parsing con limiti rigidi (prima della KDF)
# --------------------------------------------------------------------------------------
def _crafted(env: bytes, block: bytes, tail: int = 64) -> bytes:
    return env[: nc.HEADER_LEN] + block + b"\x00" * tail


def _slot(
    rp: bytes = b"a.b", cred: bytes = b"\x01" * 8, cred_len: int | None = None, rp_len: int | None = None
) -> bytes:
    return (
        bytes([len(rp) if rp_len is None else rp_len]) + rp
        + struct.pack(">H", len(cred) if cred_len is None else cred_len) + cred
        + bytes(32) + bytes(24) + bytes(48)
    )


@pytest.mark.parametrize(
    "name,block",
    [
        ("n_slots=0", bytes([0])),
        ("n_slots=9", bytes([9]) + _slot() * 9),
        ("n_slots=255", bytes([255])),
        ("rp_len=0", bytes([1]) + _slot(rp=b"", rp_len=0)),
        ("rp_len=254", bytes([1]) + _slot(rp=b"a" * 254, rp_len=254)),
        ("rp non ASCII", bytes([1]) + _slot(rp=b"a\xc3\xa8b")),
        ("cred_len=0", bytes([1]) + _slot(cred=b"", cred_len=0)),
        ("cred_len=1024", bytes([1]) + _slot(cred=b"c" * 1024, cred_len=1024)),
        ("cred_len oversize 65535", bytes([1]) + _slot(cred_len=65535)),
        ("troncato dopo n_slots", bytes([1])),
        ("troncato nel cred_id", bytes([1, 3]) + b"a.b" + struct.pack(">H", 600) + b"x" * 40),
        ("n_slots=2 ma uno solo", bytes([2]) + _slot()),
        ("slot duplicato", bytes([2]) + _slot() + _slot()),
    ],
)
def test_slot_bounds_rejected_before_kdf(
    name: str, block: bytes, prov: FakePrfProvider, creds: list[Credential], no_kdf: Callable[[], None]
) -> None:
    env = make(prov, creds[:1])
    before = prov.evaluations
    bad = _crafted(env, block, tail=16 if name.startswith("troncato") or name.endswith("solo") else 80)
    no_kdf()
    with pytest.raises(EnvelopeError):
        unpack_envelope(bad, PW, prf_provider=prov)
    assert prov.evaluations == before


def test_truncated_envelopes_rejected(
    prov: FakePrfProvider, creds: list[Credential], no_kdf: Callable[[], None]
) -> None:
    env = make(prov, creds)
    slots_len = 1 + 2 * (1 + len(RP) + 2 + len(creds[0].cred_id) + 32 + 24 + 48)
    no_kdf()
    for cut in (nc.HEADER_LEN + slots_len + 15, nc.HEADER_LEN + slots_len - 1, nc.HEADER_LEN + 20,
                nc.HEADER_LEN + 1, nc.HEADER_LEN, 20, 0):
        with pytest.raises(EnvelopeError):
            unpack_envelope(env[:cut], PW, prf_provider=prov)


def test_max_slots_accepted_and_nine_refused(prov: FakePrfProvider) -> None:
    cs = [prov.enroll(RP, f"k{i}") for i in range(9)]
    env = make(prov, cs[:8])
    assert env[nc.HEADER_LEN] == 8
    assert unpack_envelope(env, PW, prf_provider=_provider(present=[cs[7].cred_id])).payload == b"segreto"
    with pytest.raises(ValueError, match="da 1 a 8"):
        make(prov, cs)


def test_pack_validates_credentials(prov: FakePrfProvider, creds: list[Credential]) -> None:
    with pytest.raises(ValueError):
        make(prov, [])
    with pytest.raises(ValueError, match="duplicata"):
        make(prov, [creds[0], creds[0]])
    with pytest.raises(ValueError, match="cred_id"):
        make(prov, [Credential(RP, b"", "x", "t")])
    with pytest.raises(ValueError, match="cred_id"):
        make(prov, [Credential(RP, b"x" * 1024, "x", "t")])
    with pytest.raises(ValueError, match="rp_id"):
        make(prov, [Credential("a" * 254, b"x", "x", "t")])


def test_skipped_credentials_are_reported(prov: FakePrfProvider, creds: list[Credential]) -> None:
    only_a = _provider(present=[creds[0].cred_id])
    params = Fido2EncryptParams(only_a, creds)
    env = pack_nxs3_envelope(b"x", PW, kdf_params=FAST, fido2=params)
    assert [c.name for c in params.skipped] == ["riserva"]
    assert env[nc.HEADER_LEN] == 1
    # utente salta la prima
    asked: list[str] = []

    def confirm(c: Credential) -> bool:
        asked.append(c.name)
        return c.name != "principale"

    params2 = Fido2EncryptParams(prov, creds, confirm=confirm)
    pack_nxs3_envelope(b"x", PW, kdf_params=FAST, fido2=params2)
    assert asked == ["principale", "riserva"] and [c.name for c in params2.skipped] == ["principale"]


def test_no_device_at_encrypt_fails(creds: list[Credential]) -> None:
    with pytest.raises(Fido2NoDeviceError):
        make(_provider(connected=False), creds)
    with pytest.raises(Fido2CancelledError):
        make(_provider(cancel=True), creds)


# --------------------------------------------------------------------------------------
# Firma + FIDO2
# --------------------------------------------------------------------------------------
def test_signed_fido2_roundtrip_and_tamper(prov: FakePrfProvider, creds: list[Credential]) -> None:
    pk, _ = ed25519_keypair_from_seed(SIGN_SEED)
    env = make(prov, creds, b"firmato", signing_key=SIGN_SEED)
    assert env[5] == nc.FLAG_SIGNED | nc.FLAG_FIDO2
    res = unpack_envelope(env, PW, prf_provider=prov, expected_signer=pk, require_signature=True)
    assert res.payload == b"firmato" and res.signed and res.signer_pk == pk

    slots_start = nc.HEADER_LEN + nc.PK_LEN
    bad = bytearray(env)
    bad[slots_start + 40] ^= 0x01
    with pytest.raises(SignatureError):
        unpack_envelope(bytes(bad), PW, prf_provider=prov)

    # rimozione del blocco slot e del flag: la firma non torna
    n = 1 + 2 * (1 + len(RP) + 2 + len(creds[0].cred_id) + 32 + 24 + 48)
    stripped = bytearray(env[:slots_start] + env[slots_start + n :])
    stripped[5] &= ~nc.FLAG_FIDO2
    with pytest.raises(SignatureError):
        unpack_envelope(bytes(stripped), PW)


def test_signature_checked_before_provider(prov: FakePrfProvider, creds: list[Credential]) -> None:
    env = bytearray(make(prov, creds, signing_key=SIGN_SEED))
    env[-1] ^= 0x01
    p = _provider()
    with pytest.raises(SignatureError):
        unpack_envelope(bytes(env), PW, prf_provider=p)
    assert p.evaluations == 0


# --------------------------------------------------------------------------------------
# Vettori
# --------------------------------------------------------------------------------------
def _fido2_vectors() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((VECTORS_DIR / "nxs3_fido2_vectors.json").read_text(encoding="utf-8"))
    return data


def _pad4(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@pytest.mark.parametrize("vec", _fido2_vectors(), ids=lambda v: v["name"])
def test_fido2_vectors_decrypt(vec: dict[str, Any]) -> None:
    provider = FakePrfProvider(bytes.fromhex(vec["fake_seed_hex"]))
    res = unpack_envelope(_pad4(vec["envelope_b64url"]), vec["passphrase"], prf_provider=provider)
    assert res.payload.hex() == vec["payload_hex"]
    for slot in vec["slots"]:
        cid = bytes.fromhex(slot["cred_id_hex"])
        out = provider.evaluate(slot["rp_id"], [cid], {cid: bytes.fromhex(slot["prf_input_hex"])})[1]
        assert out.hex() == slot["fake_prf_out_hex"]
        assert slot["prf_salt_hex"] == webauthn_prf_salt(bytes.fromhex(slot["prf_input_hex"])).hex()


@pytest.mark.parametrize("vec", _fido2_vectors(), ids=lambda v: v["name"])
def test_fido2_vectors_reencrypt_byte_identical(vec: dict[str, Any]) -> None:
    gen = importlib.util.spec_from_file_location("generate_vectors", VECTORS_DIR / "generate_vectors.py")
    assert gen is not None and gen.loader is not None
    mod = importlib.util.module_from_spec(gen)
    gen.loader.exec_module(mod)
    rebuilt = {c["name"]: mod.build_fido2_one(c) for c in mod._fido2_cases()}[vec["name"]]
    assert rebuilt == vec


# --------------------------------------------------------------------------------------
# Archivio credenziali
# --------------------------------------------------------------------------------------
def test_store_roundtrip_and_duplicates(tmp_path: Path) -> None:
    store = CredentialStore(tmp_path / "cfg" / "fido2.json")
    assert store.load() == []
    a = Credential(RP, b"\x01\x02\x03", "principale", "2026-01-01T00:00:00Z")
    b = Credential(RP, b"\xff" * 70, "riserva", "2026-01-02T00:00:00Z")
    store.add(a)
    store.add(b)
    assert store.load() == [a, b] and store.get("riserva") == b
    with pytest.raises(Fido2Error, match="esiste gia"):
        store.add(Credential(RP, b"zz", "principale", "t"))
    with pytest.raises(Fido2Error, match="gia' registrata"):
        store.add(Credential(RP, b"\x01\x02\x03", "altro", "t"))
    assert store.remove("principale") == a
    assert store.load() == [b]
    with pytest.raises(Fido2Error, match="nessuna credenziale"):
        store.remove("principale")
    raw = json.loads(store.path.read_text(encoding="utf-8"))
    assert set(raw["credentials"][0]) == {"name", "rp_id", "cred_id", "created"}  # solo dati non segreti


def test_store_add_validates_new_names_but_loads_old_long_ones(tmp_path: Path) -> None:
    path = tmp_path / "fido2.json"
    long_name = "x" * 100
    path.write_text(json.dumps({"version": 1, "credentials": [
        {"name": long_name, "rp_id": RP, "cred_id": nf.b64u_encode(b"\x09\x09"), "created": "2026-01-01T00:00:00Z"},
    ]}), encoding="utf-8")
    store = CredentialStore(path)
    assert store.load()[0].name == long_name and store.get(long_name).name == long_name
    store.add(Credential(RP, b"\x01", "n" * 64, "t"))  # 64 ok, e la voce vecchia resta
    assert [c.name for c in store.load()] == [long_name, "n" * 64]
    for bad, msg in (("n" * 65, "troppo lungo.*65.*64"), ("", "non valido"), ("a\nb", "non stampabili")):
        with pytest.raises(Fido2Error, match=msg):
            store.add(Credential(RP, b"\x02", bad, "t"))
    assert len(store.load()) == 2


def test_fake_provider_enroll_rejects_bad_names() -> None:
    provider = FakePrfProvider(b"nome")
    assert provider.enroll(RP, "n" * 64).name == "n" * 64
    for bad in ("n" * 65, "", "tab\tnome"):
        with pytest.raises(Fido2Error, match="nome credenziale"):
            provider.enroll(RP, bad)


@pytest.mark.skipif(sys.platform == "win32", reason="permessi POSIX")
def test_store_permissions(tmp_path: Path) -> None:
    store = CredentialStore(tmp_path / "newdir" / "fido2.json")
    store.add(Credential(RP, b"\x01", "k", "t"))
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.path.parent.stat().st_mode) == 0o700
    store.add(Credential(RP, b"\x02", "k2", "t"))
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert [p.name for p in store.path.parent.iterdir()] == ["fido2.json"]  # nessun temporaneo residuo


@pytest.mark.parametrize("content", ["non json", "[]", '{"version": 2, "credentials": []}',
                                     '{"version": 1, "credentials": [{"name": "x"}]}',
                                     '{"version": 1, "credentials": [{"name": "x", "rp_id": "a", '
                                     '"created": "t", "cred_id": "!!"}]}'])
def test_store_rejects_corrupt_file(tmp_path: Path, content: str) -> None:
    path = tmp_path / "fido2.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(Fido2Error, match="non valido"):
        CredentialStore(path).load()


def test_config_dir_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(nf.ENV_CONFIG_DIR, str(tmp_path / "x"))
    assert nf.config_dir() == tmp_path / "x"
    assert CredentialStore().path == tmp_path / "x" / "fido2.json"
    monkeypatch.delenv(nf.ENV_CONFIG_DIR)
    assert nf.config_dir().name == "kryptogram"


# --------------------------------------------------------------------------------------
# YubikeyPrfProvider: selezione del client e API python-fido2 (senza dispositivo)
# --------------------------------------------------------------------------------------
def _patch_platform(mp: pytest.MonkeyPatch, *, windows: bool, available: bool, admin: bool) -> None:
    mp.setattr(YubikeyPrfProvider, "_is_windows", staticmethod(lambda: windows))
    mp.setattr(YubikeyPrfProvider, "_windows_client_available", staticmethod(lambda: available))
    mp.setattr(YubikeyPrfProvider, "_is_admin", staticmethod(lambda: admin))


class _Boom(Exception):
    pass


def _forbid_hid(mp: pytest.MonkeyPatch) -> None:
    def boom(self: Any) -> Iterator[Any]:
        raise _Boom("HID non deve essere usato")

    mp.setattr(YubikeyPrfProvider, "_hid_devices", boom)


def test_client_selection_windows_non_admin_uses_windows_client(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_platform(monkeypatch, windows=True, available=True, admin=False)
    _forbid_hid(monkeypatch)
    sentinel = object()
    monkeypatch.setattr(YubikeyPrfProvider, "_make_windows_client", lambda self, rp: sentinel)
    clients = [c for c, _close in YubikeyPrfProvider()._clients(RP)]
    assert clients == [sentinel]


@pytest.mark.parametrize(
    "windows,available,admin",
    [(True, True, True), (True, False, False), (False, True, False), (False, False, False)],
)
def test_client_selection_falls_back_to_hid(
    monkeypatch: pytest.MonkeyPatch, windows: bool, available: bool, admin: bool
) -> None:
    _patch_platform(monkeypatch, windows=windows, available=available, admin=admin)
    closed: list[str] = []

    class Dev:
        def __init__(self, name: str) -> None:
            self.name = name

        def close(self) -> None:
            closed.append(self.name)

    monkeypatch.setattr(YubikeyPrfProvider, "_hid_devices", lambda self: iter([Dev("bad"), Dev("ok")]))

    def make_client(self: Any, dev: Dev, rp: str) -> Any:
        if dev.name == "bad":
            raise ValueError("non CTAP")
        return SimpleNamespace(dev=dev)

    monkeypatch.setattr(YubikeyPrfProvider, "_make_hid_client", make_client)
    monkeypatch.setattr(YubikeyPrfProvider, "_make_windows_client", lambda self, rp: pytest.fail("Windows client"))
    got = list(YubikeyPrfProvider()._clients(RP))
    assert [c.dev.name for c, _ in got] == ["ok"] and closed == ["bad"]
    got[0][1]()
    assert closed == ["bad", "ok"]


def test_no_hid_devices_gives_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_platform(monkeypatch, windows=False, available=False, admin=False)
    monkeypatch.setattr(YubikeyPrfProvider, "_hid_devices", lambda self: iter([]))
    with pytest.raises(Fido2NoDeviceError, match="nessuna chiavetta"):
        YubikeyPrfProvider().evaluate(RP, [b"\x01"], {b"\x01": bytes(32)})


def test_missing_fido2_package_message(monkeypatch: pytest.MonkeyPatch) -> None:
    real = importlib.import_module

    def fake_import(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("fido2"):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(nf.importlib, "import_module", fake_import)
    with pytest.raises(Fido2UnavailableError, match=r"pip install kryptogram\[yubikey\]"):
        YubikeyPrfProvider()


def _prf_response(cred_id: bytes, out: bytes | None) -> Any:
    from fido2.ctap2.extensions import AuthenticatorExtensionsPRFOutputs, AuthenticatorExtensionsPRFValues
    from fido2.webauthn import AuthenticationExtensionsClientOutputs

    prf = AuthenticatorExtensionsPRFOutputs(results=AuthenticatorExtensionsPRFValues(first=out) if out else None)
    return SimpleNamespace(raw_id=cred_id, client_extension_results=AuthenticationExtensionsClientOutputs({"prf": prf}))


class _AssertionClient:
    def __init__(self, behaviour: Callable[[Any], Any]) -> None:
        self.behaviour = behaviour
        self.options: list[Any] = []

    def get_assertion(self, options: Any) -> Any:
        self.options.append(options)
        result = self.behaviour(options)
        return SimpleNamespace(get_response=lambda i: result)


def _use_clients(mp: pytest.MonkeyPatch, clients: list[Any]) -> None:
    mp.setattr(YubikeyPrfProvider, "_clients", lambda self, rp: iter([(c, lambda: None) for c in clients]))


def test_evaluate_builds_valid_prf_request_and_extracts_output(monkeypatch: pytest.MonkeyPatch) -> None:
    from fido2.ctap2.extensions import AuthenticatorExtensionsPRFInputs
    from fido2.webauthn import PublicKeyCredentialRequestOptions

    a, b = b"\xaa" * 40, b"\xbb" * 70
    inputs = {a: b"\x01" * 32, b: b"\x02" * 32}
    out = b"\x07" * 32
    client = _AssertionClient(lambda _o: _prf_response(b, out))
    _use_clients(monkeypatch, [client])
    used, got = YubikeyPrfProvider().evaluate(RP, [a, b], inputs)
    assert (used, got) == (b, out)
    # le opzioni devono essere accettate da python-fido2 e contenere evalByCredential per entrambe
    parsed = PublicKeyCredentialRequestOptions.from_dict(client.options[0])
    assert parsed.rp_id == RP and str(parsed.user_verification) == "required"
    assert [d.id for d in parsed.allow_credentials or []] == [a, b]
    prf = AuthenticatorExtensionsPRFInputs.from_dict(parsed.extensions["prf"])  # type: ignore[index]
    by_cred = prf.eval_by_credential or {}
    assert {k: v.first for k, v in by_cred.items()} == {
        nf.b64u_encode(a): inputs[a], nf.b64u_encode(b): inputs[b]
    }


def test_evaluate_skips_ineligible_device_and_translates_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    from fido2.client import ClientError
    from fido2.ctap import CtapError

    cid, out = b"\xcc" * 32, b"\x09" * 32
    ineligible = _AssertionClient(lambda _o: (_ for _ in ()).throw(ClientError.ERR.DEVICE_INELIGIBLE()))
    good = _AssertionClient(lambda _o: _prf_response(cid, out))
    _use_clients(monkeypatch, [ineligible, good])
    assert YubikeyPrfProvider().evaluate(RP, [cid], {cid: bytes(32)}) == (cid, out)

    only_ineligible = _AssertionClient(lambda _o: (_ for _ in ()).throw(ClientError.ERR.DEVICE_INELIGIBLE()))
    _use_clients(monkeypatch, [only_ineligible])
    with pytest.raises(Fido2NoDeviceError):
        YubikeyPrfProvider().evaluate(RP, [cid], {cid: bytes(32)})

    def pin_invalid(_o: Any) -> Any:
        raise ClientError.ERR.BAD_REQUEST(CtapError(CtapError.ERR.PIN_INVALID))

    _use_clients(monkeypatch, [_AssertionClient(pin_invalid)])
    with pytest.raises(Fido2Error, match="PIN errato"):
        YubikeyPrfProvider().evaluate(RP, [cid], {cid: bytes(32)})

    def timeout(_o: Any) -> Any:
        raise ClientError.ERR.TIMEOUT()

    _use_clients(monkeypatch, [_AssertionClient(timeout)])
    with pytest.raises(Fido2CancelledError):
        YubikeyPrfProvider().evaluate(RP, [cid], {cid: bytes(32)})

    _use_clients(monkeypatch, [_AssertionClient(lambda _o: _prf_response(cid, None))])
    with pytest.raises(Fido2Error, match="output PRF"):
        YubikeyPrfProvider().evaluate(RP, [cid], {cid: bytes(32)})


def test_enroll_builds_valid_options_and_requires_prf(monkeypatch: pytest.MonkeyPatch) -> None:
    from fido2.client import ClientError
    from fido2.ctap2.extensions import AuthenticatorExtensionsPRFOutputs
    from fido2.webauthn import AuthenticationExtensionsClientOutputs, PublicKeyCredentialCreationOptions

    seen: list[Any] = []

    class MakeClient:
        def __init__(self, enabled: bool | None) -> None:
            self.enabled = enabled

        def make_credential(self, options: Any) -> Any:
            seen.append(options)
            ext = AuthenticationExtensionsClientOutputs(
                {"prf": AuthenticatorExtensionsPRFOutputs(enabled=self.enabled)}
            )
            return SimpleNamespace(raw_id=b"\x42" * 64, client_extension_results=ext)

    class Ineligible:
        def make_credential(self, options: Any) -> Any:
            raise ClientError.ERR.DEVICE_INELIGIBLE()

    _patch_platform(monkeypatch, windows=False, available=False, admin=False)
    _use_clients(monkeypatch, [Ineligible(), MakeClient(True)])
    cred = YubikeyPrfProvider().enroll(RP, "principale")
    assert cred.cred_id == b"\x42" * 64 and cred.rp_id == RP and cred.name == "principale"
    opts = PublicKeyCredentialCreationOptions.from_dict(seen[0])
    assert opts.rp.id == RP
    assert [p.alg for p in opts.pub_key_cred_params] == [-7, -8]  # ES256, EdDSA
    sel = opts.authenticator_selection
    assert sel is not None and str(sel.resident_key) == "discouraged" and str(sel.user_verification) == "required"
    assert "prf" in (opts.extensions or {})

    _use_clients(monkeypatch, [MakeClient(False)])
    with pytest.raises(Fido2Error, match="non supporta PRF"):
        YubikeyPrfProvider().enroll(RP, "x")


def test_enroll_on_windows_client_sends_prf_eval(monkeypatch: pytest.MonkeyPatch) -> None:
    from fido2.ctap2.extensions import AuthenticatorExtensionsPRFInputs
    from fido2.webauthn import PublicKeyCredentialCreationOptions

    _patch_platform(monkeypatch, windows=True, available=True, admin=False)
    seen: list[Any] = []

    class WinClient:
        def make_credential(self, options: Any) -> Any:
            seen.append(options)
            from fido2.ctap2.extensions import AuthenticatorExtensionsPRFOutputs
            from fido2.webauthn import AuthenticationExtensionsClientOutputs

            ext = AuthenticationExtensionsClientOutputs({"prf": AuthenticatorExtensionsPRFOutputs(enabled=True)})
            return SimpleNamespace(raw_id=b"\x01" * 32, client_extension_results=ext)

    _use_clients(monkeypatch, [WinClient()])
    YubikeyPrfProvider().enroll(RP, "k")
    opts = PublicKeyCredentialCreationOptions.from_dict(seen[0])
    prf = AuthenticatorExtensionsPRFInputs.from_dict((opts.extensions or {})["prf"])
    assert prf and prf.eval is not None and len(prf.eval.first) == 32  # senza eval il client Windows non abilita PRF


def test_terminal_interaction_prompts_without_leaking(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(nf.getpass, "getpass", lambda prompt="": "123456")
    ui = nf._make_interaction()
    ui.prompt_up()
    assert ui.request_pin(None, RP) == "123456"
    err = capsys.readouterr().err
    assert "Tocca la YubiKey" in err and "123456" not in err
    monkeypatch.setattr(nf.getpass, "getpass", lambda prompt="": "")
    assert ui.request_pin(None, RP) is None


# --------------------------------------------------------------------------------------
# CLI (subprocess, provider finto)
# --------------------------------------------------------------------------------------
TEXT = "Messaggio protetto da passphrase e YubiKey."


def run(
    tmp_path: Path, *args: str, stdin: str | None = f"{PW}\n", env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    full_env = {
        **os.environ,
        "KRYPTOGRAM_TEST_FAST_KDF": "1",
        "KRYPTOGRAM_TEST_FAKE_FIDO2": "1",
        "KRYPTOGRAM_CONFIG_DIR": str(tmp_path / "cfg"),
        "PYTHONIOENCODING": "utf-8",
    }
    full_env.pop("KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT", None)
    full_env.update(env or {})
    if stdin is not None and args and args[0] in ("encrypt", "decrypt", "migrate"):
        args = (*args, "--passphrase-stdin")
    return subprocess.run([sys.executable, "-m", "kryptogram", *args], input=stdin, capture_output=True, text=True,
                          encoding="utf-8", env=full_env, cwd=ROOT, check=False)


@pytest.fixture
def plain(tmp_path: Path) -> Path:
    p = tmp_path / "in.txt"
    p.write_text(TEXT, encoding="utf-8")
    return p


def _enroll_both(tmp_path: Path) -> None:
    for name in ("principale", "riserva"):
        r = run(tmp_path, "fido2", "enroll", "--name", name, stdin=None)
        assert r.returncode == 0, r.stderr
        assert "INSICURA" in r.stderr and "Traceback" not in r.stderr


def test_cli_enroll_list_remove(tmp_path: Path) -> None:
    r = run(tmp_path, "fido2", "list", stdin=None)
    assert r.returncode == 0 and "Nessuna YubiKey" in r.stdout
    _enroll_both(tmp_path)
    r = run(tmp_path, "fido2", "list", stdin=None)
    assert r.returncode == 0 and "principale" in r.stdout and "riserva" in r.stdout and RP in r.stdout
    dup = run(tmp_path, "fido2", "enroll", "--name", "principale", stdin=None)
    assert dup.returncode == 1 and "esiste gia" in dup.stderr and "Traceback" not in dup.stderr
    r = run(tmp_path, "fido2", "remove", "--name", "riserva", stdin=None)
    assert r.returncode == 0 and "rimossa" in r.stdout
    r = run(tmp_path, "fido2", "list", stdin=None)
    assert "riserva" not in r.stdout and "principale" in r.stdout
    r = run(tmp_path, "fido2", "remove", "--name", "riserva", stdin=None)
    assert r.returncode == 1 and "Errore" in r.stderr and "Traceback" not in r.stderr
    store = json.loads((tmp_path / "cfg" / "fido2.json").read_text(encoding="utf-8"))
    assert [c["name"] for c in store["credentials"]] == ["principale"]


def test_cli_encrypt_decrypt_roundtrip(tmp_path: Path, plain: Path) -> None:
    _enroll_both(tmp_path)
    env_file, out = tmp_path / "e.kg", tmp_path / "o.txt"
    r = run(tmp_path, "encrypt", "--in", str(plain), "--out", str(env_file), "--fido2")
    assert r.returncode == 0, r.stderr
    assert "2 slot YubiKey" in r.stdout and "NON ha ricevuto" not in r.stderr
    raw = base64.urlsafe_b64decode(env_file.read_text(encoding="ascii") + "==")
    assert raw[:4] == b"NXS3" and raw[5] & 0x02
    r = run(tmp_path, "decrypt", "--in", str(env_file), "--out", str(out))
    assert r.returncode == 0, r.stderr
    assert out.read_text(encoding="utf-8") == TEXT and "YubiKey verificata" in r.stdout
    assert "richiede la YubiKey" in r.stderr
    # wrong passphrase
    r = run(tmp_path, "decrypt", "--in", str(env_file), "--out", str(tmp_path / "x.txt"), stdin="sbagliata\n")
    assert r.returncode == 1 and "Autenticazione fallita" in r.stderr and "Traceback" not in r.stderr
    assert not (tmp_path / "x.txt").exists()


def test_cli_decrypt_works_after_remove_and_with_only_backup(tmp_path: Path, plain: Path) -> None:
    _enroll_both(tmp_path)
    e = tmp_path / "e.kg"
    assert run(tmp_path, "encrypt", "--in", str(plain), "--out", str(e), "--fido2").returncode == 0
    run(tmp_path, "fido2", "remove", "--name", "principale", stdin=None)
    o = tmp_path / "o.txt"
    r = run(tmp_path, "decrypt", "--in", str(e), "--out", str(o), env={"KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT": "riserva"})
    assert r.returncode == 0, r.stderr
    assert o.read_text(encoding="utf-8") == TEXT


def test_cli_missing_device_and_warning_for_unselected(tmp_path: Path, plain: Path) -> None:
    _enroll_both(tmp_path)
    e = tmp_path / "e.kg"
    # una sola chiave scelta: la riserva non riceve uno slot e la CLI avvisa
    r = run(tmp_path, "encrypt", "--in", str(plain), "--out", str(e), "--fido2-name", "principale")
    assert r.returncode == 0, r.stderr
    assert "'riserva' NON ha ricevuto uno slot" in r.stderr and "1 slot YubiKey" in r.stdout
    # riserva non collegata durante la cifratura: avviso
    e2 = tmp_path / "e2.kg"
    r = run(tmp_path, "encrypt", "--in", str(plain), "--out", str(e2), "--fido2",
            env={"KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT": "principale"})
    assert r.returncode == 0 and "'riserva' NON ha ricevuto uno slot" in r.stderr
    # la riserva da sola non apre la busta e1 (nessuno slot): errore pulito
    r = run(tmp_path, "decrypt", "--in", str(e), "--out", str(tmp_path / "o.txt"),
            env={"KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT": "riserva"})
    assert r.returncode == 1 and "Errore" in r.stderr and "Traceback" not in r.stderr
    # nessun dispositivo
    r = run(tmp_path, "decrypt", "--in", str(e), "--out", str(tmp_path / "o.txt"),
            env={"KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT": ""})
    assert r.returncode == 1 and "nessuna chiavetta" in r.stderr and "Traceback" not in r.stderr
    # nessun dispositivo anche in cifratura
    r = run(tmp_path, "encrypt", "--in", str(plain), "--out", str(tmp_path / "e3.kg"), "--fido2",
            env={"KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT": ""})
    assert r.returncode == 1 and "Errore" in r.stderr and not (tmp_path / "e3.kg").exists()


def test_cli_encrypt_errors(tmp_path: Path, plain: Path) -> None:
    r = run(tmp_path, "encrypt", "--in", str(plain), "--out", str(tmp_path / "e.kg"), "--fido2")
    assert r.returncode == 1 and "fido2 enroll" in r.stderr and "Traceback" not in r.stderr
    _enroll_both(tmp_path)
    r = run(tmp_path, "encrypt", "--in", str(plain), "--out", str(tmp_path / "e.kg"), "--fido2-name", "inesistente")
    assert r.returncode == 1 and "inesistente" in r.stderr and "Traceback" not in r.stderr


def test_cli_signed_fido2_roundtrip(tmp_path: Path, plain: Path) -> None:
    _enroll_both(tmp_path)
    kg = run(tmp_path, "keygen", "--out", str(tmp_path / "k"), stdin=None)
    assert kg.returncode == 0
    e, o = tmp_path / "e.kg", tmp_path / "o.txt"
    r = run(tmp_path, "encrypt", "--in", str(plain), "--out", str(e), "--fido2-name", "riserva",
            "--sign-key", str(tmp_path / "k.sk"))
    assert r.returncode == 0, r.stderr
    r = run(tmp_path, "decrypt", "--in", str(e), "--out", str(o), "--verify-key", str(tmp_path / "k.pk"))
    assert r.returncode == 0 and o.read_text(encoding="utf-8") == TEXT and "firma Ed25519 valida" in r.stdout


def test_cli_non_fido2_envelope_does_not_need_yubikey(tmp_path: Path, plain: Path) -> None:
    e, o = tmp_path / "e.kg", tmp_path / "o.txt"
    env = {"KRYPTOGRAM_TEST_FAKE_FIDO2": "0"}
    assert run(tmp_path, "encrypt", "--in", str(plain), "--out", str(e), env=env).returncode == 0
    r = run(tmp_path, "decrypt", "--in", str(e), "--out", str(o), env=env)
    assert r.returncode == 0 and "YubiKey" not in r.stdout + r.stderr


# --------------------------------------------------------------------------------------
# Credenziali registrate dal browser: import / export / origine
# --------------------------------------------------------------------------------------
WEB_RP = "esempio.github.io"
WEB_CID = bytes(range(1, 65))


def _descriptor(**over: Any) -> dict[str, Any]:
    d: dict[str, Any] = {"version": 1, "name": "yubikey-web", "rp_id": WEB_RP,
                         "cred_id": nf.b64u_encode(WEB_CID), "created": "2026-12-04T10:15:30Z"}
    d.update(over)
    return {k: v for k, v in d.items() if v is not ...}


def _write_desc(tmp_path: Path, data: Any, name: str = "d.json") -> Path:
    p = tmp_path / name
    p.write_text(data if isinstance(data, str) else json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return p


def test_parse_valid_descriptor() -> None:
    cred = nf.parse_credential_descriptor(json.dumps(_descriptor()))
    assert cred == Credential(WEB_RP, WEB_CID, "yubikey-web", "2026-12-04T10:15:30Z")
    assert nf.parse_credential_descriptor(json.dumps(_descriptor(rp_id="localhost"))).rp_id == "localhost"
    assert nf.parse_credential_descriptor(json.dumps(_descriptor()), "altro").name == "altro"


@pytest.mark.parametrize(
    "over",
    [
        {"version": 2}, {"version": "1"}, {"version": True}, {"version": ...},
        {"rp_id": "192.168.1.10"}, {"rp_id": "10.0.0.1"}, {"rp_id": "[::1]"}, {"rp_id": "::1"},
        {"rp_id": "https://esempio.github.io"}, {"rp_id": "esempio.github.io:8000"},
        {"rp_id": "esempio.github.io/app"}, {"rp_id": "Esempio.github.io"}, {"rp_id": "esempio.github.io."},
        {"rp_id": "-a.example"}, {"rp_id": "a..b"}, {"rp_id": "esempio_x.io"}, {"rp_id": ""},
        {"rp_id": "a" * 254}, {"rp_id": "esàmpio.io"}, {"rp_id": 5}, {"rp_id": ...},
        {"cred_id": "AB+/"}, {"cred_id": "AB=="}, {"cred_id": "a"}, {"cred_id": ""}, {"cred_id": "AB CD"},
        {"cred_id": "AAB"}, {"cred_id": 12}, {"cred_id": ...},
        {"cred_id": nf.b64u_encode(bytes(1024))},
        {"name": ""}, {"name": "x" * 65}, {"name": "a\nb"}, {"name": 3},
        {"created": "2026-12-04"}, {"created": "2026-12-04T10:15:30+01:00"}, {"created": "2026-13-40T10:15:30Z"},
        {"created": "2026-12-04T10:15:30Z\n"}, {"created": 5},
        {"extra": 1},
    ],
)
def test_parse_descriptor_rejects(over: dict[str, Any]) -> None:
    with pytest.raises(Fido2Error):
        nf.parse_credential_descriptor(json.dumps(_descriptor(**over)))


@pytest.mark.parametrize("text", ["", "{", "[]", "null", '"x"', "x" * 9000])
def test_parse_descriptor_rejects_non_objects(text: str) -> None:
    with pytest.raises(Fido2Error):
        nf.parse_credential_descriptor(text)


def test_parse_descriptor_accepts_max_cred_id() -> None:
    cred = nf.parse_credential_descriptor(json.dumps(_descriptor(cred_id=nf.b64u_encode(bytes(1023)))))
    assert len(cred.cred_id) == 1023


def test_descriptor_format_and_key_order() -> None:
    text = nf.credential_descriptor(Credential(WEB_RP, WEB_CID, "yubikey-web", "2026-12-04T10:15:30Z"))
    assert text.endswith("}\n") and text.startswith('{\n  "version": 1,\n  "name"')
    assert list(json.loads(text)) == ["version", "name", "rp_id", "cred_id", "created"]
    assert text == json.dumps(_descriptor(), indent=2) + "\n"


@pytest.mark.parametrize(
    "rp,origin",
    [(WEB_RP, "https://esempio.github.io"), (RP, "https://kryptogram.local"), ("localhost", "http://localhost"),
     ("app.localhost", "http://app.localhost")],
)
def test_origin_for_rp_id(rp: str, origin: str) -> None:
    assert nf.origin_for_rp_id(rp) == origin


@pytest.mark.parametrize("rp", [WEB_RP, "localhost"])
def test_provider_collector_origin_is_valid_for_rp_id(rp: str) -> None:
    from fido2.client import DefaultClientDataCollector
    from fido2.webauthn import PublicKeyCredentialRequestOptions

    coll = YubikeyPrfProvider._collector(rp)
    assert isinstance(coll, DefaultClientDataCollector)
    opts = PublicKeyCredentialRequestOptions.from_dict(
        {"challenge": b"\x00" * 32, "rpId": rp, "allowCredentials": [{"type": "public-key", "id": b"\x01"}]})
    client_data, got_rp = coll.collect_client_data(opts)  # solleva ClientError se l'origine non e' valida per l'rp_id
    assert got_rp == rp and client_data.origin == nf.origin_for_rp_id(rp)


def test_evaluate_uses_origin_of_rp_id(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    real = YubikeyPrfProvider._collector

    def spy(rp_id: str) -> Any:
        coll = real(rp_id)
        seen.append(coll._origin)
        return coll

    monkeypatch.setattr(YubikeyPrfProvider, "_collector", staticmethod(spy))
    monkeypatch.setattr(YubikeyPrfProvider, "_use_windows_client", lambda self: False)
    monkeypatch.setattr(YubikeyPrfProvider, "_hid_devices", lambda self: iter([SimpleNamespace(close=lambda: None)]))
    for rp, origin in [(WEB_RP, f"https://{WEB_RP}"), ("localhost", "http://localhost")]:
        seen.clear()
        # un solo dispositivo HID: il client reale viene costruito con il collector, poi fallisce senza hardware
        with pytest.raises(Fido2Error):
            YubikeyPrfProvider().evaluate(rp, [b"\x01"], {b"\x01": bytes(32)})
        assert seen == [origin]


def test_enroll_uses_origin_of_rp_id(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    real = YubikeyPrfProvider._collector

    def spy(rp_id: str) -> Any:
        seen.append(real(rp_id)._origin)
        return real(rp_id)

    monkeypatch.setattr(YubikeyPrfProvider, "_collector", staticmethod(spy))
    monkeypatch.setattr(YubikeyPrfProvider, "_use_windows_client", lambda self: False)
    monkeypatch.setattr(YubikeyPrfProvider, "_hid_devices", lambda self: iter([SimpleNamespace(close=lambda: None)]))
    with pytest.raises(Fido2Error):
        YubikeyPrfProvider().enroll("localhost", "x")
    assert seen == ["http://localhost"]


def _import_run(tmp_path: Path, path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return run(tmp_path, "fido2", "import", str(path), *extra, stdin=None)


def test_cli_import_valid_and_list(tmp_path: Path) -> None:
    d = _write_desc(tmp_path, _descriptor())
    r = _import_run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    assert "yubikey-web" in r.stdout and WEB_RP in r.stdout and "https://esempio.github.io" in r.stdout
    assert "collegata" in r.stdout and "Traceback" not in r.stderr
    store_file = tmp_path / "cfg" / "fido2.json"
    assert stat.S_IMODE(store_file.stat().st_mode) == 0o600 or sys.platform == "win32"
    lst = run(tmp_path, "fido2", "list", stdin=None)
    assert "yubikey-web" in lst.stdout and WEB_RP in lst.stdout and "RP_ID" in lst.stdout
    loc = _import_run(tmp_path, _write_desc(tmp_path, _descriptor(rp_id="localhost", cred_id="QUJD"), "l.json"),
                      "--name", "locale")
    assert loc.returncode == 0 and "http://localhost" in loc.stdout and "http://localhost:" not in loc.stdout


def test_cli_import_duplicates_and_name_clash(tmp_path: Path) -> None:
    d = _write_desc(tmp_path, _descriptor())
    assert _import_run(tmp_path, d).returncode == 0
    dup = _import_run(tmp_path, d, "--name", "altro-nome")
    assert dup.returncode == 1 and "gia' registrata" in dup.stderr and "Traceback" not in dup.stderr
    clash = _import_run(tmp_path, _write_desc(tmp_path, _descriptor(cred_id="QUJD"), "c.json"))
    assert clash.returncode == 1 and "--name" in clash.stderr and "Traceback" not in clash.stderr
    ok = _import_run(tmp_path, _write_desc(tmp_path, _descriptor(cred_id="QUJD"), "c.json"), "--name", "seconda")
    assert ok.returncode == 0, ok.stderr
    store = json.loads((tmp_path / "cfg" / "fido2.json").read_text(encoding="utf-8"))
    assert [c["name"] for c in store["credentials"]] == ["yubikey-web", "seconda"]


@pytest.mark.parametrize(
    "over", [{"version": 2}, {"rp_id": "192.168.0.1"}, {"rp_id": "https://x.io"}, {"cred_id": "!!"},
             {"cred_id": nf.b64u_encode(bytes(1024))}, {"created": "ieri"}],
)
def test_cli_import_rejects_invalid(tmp_path: Path, over: dict[str, Any]) -> None:
    r = _import_run(tmp_path, _write_desc(tmp_path, _descriptor(**over)))
    assert r.returncode == 1 and "Errore" in r.stderr and "Traceback" not in r.stderr
    assert not (tmp_path / "cfg" / "fido2.json").exists()


def test_cli_import_bad_files(tmp_path: Path) -> None:
    r = _import_run(tmp_path, tmp_path / "manca.json")
    assert r.returncode == 1 and "Impossibile leggere" in r.stderr and "Traceback" not in r.stderr
    bad = tmp_path / "bin.json"
    bad.write_bytes(b"\xff\xfe\x00")
    r = _import_run(tmp_path, bad)
    assert r.returncode == 1 and "Traceback" not in r.stderr
    r = _import_run(tmp_path, _write_desc(tmp_path, "non json", "t.json"))
    assert r.returncode == 1 and "Traceback" not in r.stderr


def test_cli_export_import_roundtrip(tmp_path: Path) -> None:
    assert run(tmp_path, "fido2", "enroll", "--name", "principale", stdin=None).returncode == 0
    r = run(tmp_path, "fido2", "export", "--name", "principale", stdin=None)
    assert r.returncode == 0 and list(json.loads(r.stdout)) == ["version", "name", "rp_id", "cred_id", "created"]
    out = tmp_path / "p.json"
    r2 = run(tmp_path, "fido2", "export", "--name", "principale", "--out", str(out), stdin=None)
    assert r2.returncode == 0 and out.read_text(encoding="utf-8") == r.stdout
    again = run(tmp_path, "fido2", "export", "--name", "principale", "--out", str(out), stdin=None)
    assert again.returncode == 1 and "--force" in again.stderr
    assert run(tmp_path, "fido2", "export", "--name", "principale", "--out", str(out), "--force",
               stdin=None).returncode == 0
    assert run(tmp_path, "fido2", "export", "--name", "nessuna", stdin=None).returncode == 1
    # importazione in una configurazione pulita: stessa credenziale
    other = tmp_path / "altro"
    other.mkdir()
    imp = run(other, "fido2", "import", str(out), stdin=None)
    assert imp.returncode == 0, imp.stderr
    a = json.loads((tmp_path / "cfg" / "fido2.json").read_text(encoding="utf-8"))["credentials"]
    b = json.loads((other / "cfg" / "fido2.json").read_text(encoding="utf-8"))["credentials"]
    assert a == b
    # re-import nello stesso archivio = duplicato
    assert run(tmp_path, "fido2", "import", str(out), stdin=None).returncode == 1


def test_cli_end_to_end_with_imported_web_credential(tmp_path: Path, plain: Path) -> None:
    # il provider finto "possiede" qualunque cred_id: segreto = HMAC(seed pubblico, cred_id), deterministico
    assert _import_run(tmp_path, _write_desc(tmp_path, _descriptor())).returncode == 0
    assert run(tmp_path, "fido2", "enroll", "--name", "principale", stdin=None).returncode == 0
    e, o = tmp_path / "e.kg", tmp_path / "o.txt"
    r = run(tmp_path, "encrypt", "--in", str(plain), "--out", str(e), "--fido2")
    assert r.returncode == 0, r.stderr
    assert "2 slot YubiKey" in r.stdout and "NON ha ricevuto" not in r.stderr
    # solo la credenziale web e' presente al decifrare
    r = run(tmp_path, "decrypt", "--in", str(e), "--out", str(o),
            env={"KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT": "yubikey-web"})
    assert r.returncode == 0, r.stderr
    assert o.read_text(encoding="utf-8") == TEXT
    # busta con la sola credenziale web
    e2, o2 = tmp_path / "e2.kg", tmp_path / "o2.txt"
    assert run(tmp_path, "encrypt", "--in", str(plain), "--out", str(e2), "--fido2-name", "yubikey-web").returncode == 0
    assert run(tmp_path, "decrypt", "--in", str(e2), "--out", str(o2),
               env={"KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT": "principale"}).returncode == 1
    assert run(tmp_path, "decrypt", "--in", str(e2), "--out", str(o2)).returncode == 0
