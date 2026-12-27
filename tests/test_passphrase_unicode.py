"""KI-26: normalizzazione NFC della passphrase e secondo tentativo con la forma grezza."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
import subprocess
import sys
import unicodedata
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from kryptogram import crypto as nc
from kryptogram import cyclelab, identity, kem, pq, recovery, tools, viewer
from kryptogram import v4 as kv4
from kryptogram.crypto import AuthenticationError, KDFParams, KDFProfile, SignatureError
from kryptogram.fido2 import FakePrfProvider, Fido2EncryptParams, Fido2NoDeviceError
from kryptogram.passphrase import (
    LEGACY_PASSPHRASE_NOTICE,
    open_with_passphrase,
    passphrase_bytes,
    raw_passphrase_bytes,
)

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "vectors"
FAST = KDFParams(8192, 1, 1)
NFC = "perch\u00e9 cos\u00ec"
NFD = "perche\u0301 cosi\u0300"
LIGATURE = "\ufb01losofia segreta"
OTHER_NFD = "caffe\u0300 lungo"  # non normalizzata, diversa da NFC/NFD
OHM = "\u2126 resistenza"  # singoletto canonico: NFC -> U+03A9
ASCII = "solo ascii ~!@#$ 0123"
DATA = b"dati " * 3000
Pack = Callable[[str], bytes]


@contextmanager
def before_normalization() -> Iterator[None]:
    """Cifra come le versioni precedenti: UTF-8 senza normalizzazione."""
    with mock.patch.object(nc, "passphrase_bytes", raw_passphrase_bytes), \
            mock.patch.object(kv4, "passphrase_bytes", raw_passphrase_bytes):
        yield


@pytest.fixture
def kdf_calls(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    """Registra i byte passati ad Argon2id (moduli crypto e v4)."""
    calls: list[bytes] = []
    real = nc._argon2id

    def spy(secret: bytes, salt: bytes, params: KDFParams) -> bytes:
        calls.append(secret)
        return real(secret, salt, params)

    monkeypatch.setattr(nc, "_argon2id", spy)
    monkeypatch.setattr(kv4, "_argon2id", spy)
    return calls


def nxs3(pw: str, **kw: Any) -> bytes:
    return nc.pack_nxs3_envelope(DATA, pw, kdf_params=FAST, **kw)


def krg4(pw: str | None, **kw: Any) -> bytes:
    return kv4.pack_krg4(DATA, pw, kdf_params=FAST, chunk_size=4096, **kw)


def open_any(env: bytes, pw: str | None, **kw: Any) -> nc.DecryptResult:
    if env.startswith(b"KRG4"):
        return kv4.unpack_krg4(env, pw, **kw)
    assert pw is not None
    return nc.unpack_envelope(env, pw, **kw)


both = pytest.mark.parametrize("pack", [nxs3, krg4], ids=["nxs3", "krg4"])


# --------------------------------------------------------------------------------------
# Funzioni di base
# --------------------------------------------------------------------------------------
def test_ascii_is_byte_for_byte_unchanged() -> None:
    every = "".join(map(chr, range(128)))
    assert passphrase_bytes(every) == every.encode("ascii") == raw_passphrase_bytes(every)


def test_normalization_forms() -> None:
    assert passphrase_bytes(NFC) == passphrase_bytes(NFD) == NFC.encode()
    assert raw_passphrase_bytes(NFD) == NFD.encode() != raw_passphrase_bytes(NFC)
    assert passphrase_bytes(OHM) == "\u03a9 resistenza".encode()


@pytest.mark.parametrize("pw", [LIGATURE, "\uff30\uff11", "due\u00a0parole", "x\u00b2"])
def test_compatibility_characters_are_not_flattened(pw: str) -> None:
    assert unicodedata.normalize("NFKC", pw) != pw
    assert passphrase_bytes(pw) == pw.encode()
    env = nxs3(pw)
    assert nc.unpack_envelope(env, pw).legacy_passphrase is False
    with pytest.raises(AuthenticationError):
        nc.unpack_envelope(env, unicodedata.normalize("NFKC", pw))


@pytest.mark.parametrize("fn", [passphrase_bytes, raw_passphrase_bytes, recovery.encode_passphrase_secret])
def test_unencodable_passphrase_error_does_not_leak(fn: Callable[[str], bytes]) -> None:
    with pytest.raises(ValueError, match="caratteri non validi") as info:
        fn("segretissima\udce9")
    assert "segret" not in str(info.value) and "dce9" not in str(info.value)
    assert not isinstance(info.value, UnicodeError)
    assert info.value.__context__ is None and info.value.__cause__ is None


def test_open_with_passphrase_at_most_two_attempts_and_only_on_auth_error() -> None:
    seen: list[bytes] = []

    def fail(secret: bytes) -> None:
        seen.append(secret)
        raise AuthenticationError("no")

    with pytest.raises(AuthenticationError):
        open_with_passphrase(NFD, fail, AuthenticationError)
    assert seen == [NFC.encode(), NFD.encode()]
    for pw in (ASCII, NFC):
        seen.clear()
        with pytest.raises(AuthenticationError):
            open_with_passphrase(pw, fail, AuthenticationError)
        assert len(seen) == 1

    seen.clear()

    def other(secret: bytes) -> None:
        seen.append(secret)
        raise RuntimeError("memoria")

    with pytest.raises(RuntimeError):
        open_with_passphrase(NFD, other, AuthenticationError)
    assert len(seen) == 1


# --------------------------------------------------------------------------------------
# NXS3 e KRG4
# --------------------------------------------------------------------------------------
@both
@pytest.mark.parametrize("typed", [NFC, NFD])
def test_new_files_open_with_both_forms(pack: Pack, typed: str, kdf_calls: list[bytes]) -> None:
    env = pack(typed)
    assert kdf_calls == [NFC.encode()]
    for pw in (NFC, NFD):
        kdf_calls.clear()
        res = open_any(env, pw)
        assert res.payload == DATA and res.legacy_passphrase is False
        assert kdf_calls == [NFC.encode()]  # nessun secondo tentativo


@both
@pytest.mark.parametrize("pw", [NFD, OHM])
def test_old_files_open_with_second_attempt(pack: Pack, pw: str, kdf_calls: list[bytes]) -> None:
    with before_normalization():
        env = pack(pw)
    kdf_calls.clear()
    res = open_any(env, pw)
    assert res.payload == DATA and res.legacy_passphrase is True
    assert kdf_calls == [passphrase_bytes(pw), pw.encode()]


@both
def test_old_file_known_limit_needs_the_original_form(pack: Pack) -> None:
    """Limite documentato: la forma composta non ricostruisce la grezza (come prima della correzione)."""
    with before_normalization():
        env = pack(NFD)
    with pytest.raises(AuthenticationError):
        open_any(env, NFC)


@both
def test_old_files_with_normalized_passphrase_need_one_attempt(pack: Pack, kdf_calls: list[bytes]) -> None:
    """Una passphrase accentata gia' in forma composta (Windows, Android) da' gli stessi byte di prima."""
    for old, typed in ((NFC, NFC), (NFC, NFD), (ASCII, ASCII)):
        with before_normalization():
            env = pack(old)
        kdf_calls.clear()
        res = open_any(env, typed)
        assert res.payload == DATA and not res.legacy_passphrase
        assert len(kdf_calls) == 1


@both
def test_wrong_passphrase_uniform_error(pack: Pack, kdf_calls: list[bytes]) -> None:
    env = pack(ASCII)
    errors = []
    for wrong, attempts in (("sbagliata", 1), (NFC, 1), (NFD, 2), (LIGATURE, 1), (OTHER_NFD, 2)):
        kdf_calls.clear()
        with pytest.raises(AuthenticationError) as info:
            open_any(env, wrong)
        assert len(kdf_calls) == attempts
        errors.append((type(info.value), str(info.value)))
        assert wrong not in str(info.value)
    assert len(set(errors)) == 1


def test_old_and_new_envelopes_are_identical_for_ascii() -> None:
    fixed: dict[str, Any] = {"timestamp": 1, "_salt": bytes(16), "_nonce": bytes(24)}
    with before_normalization():
        old = nxs3(ASCII, **fixed)
    assert old == nxs3(ASCII, **fixed)


def test_krg4_tampered_later_block_has_no_second_attempt(kdf_calls: list[bytes]) -> None:
    env = bytearray(krg4(NFC))
    env[-1] ^= 1  # ultimo blocco: la chiave e' gia' confermata dal primo
    kdf_calls.clear()
    with pytest.raises(AuthenticationError):
        open_any(bytes(env), NFD)
    assert len(kdf_calls) == 1


def test_krg4_nothing_is_written_before_the_key_is_confirmed() -> None:
    env = krg4(ASCII)
    out, metas = io.BytesIO(), []
    with pytest.raises(AuthenticationError):
        kv4.decrypt_stream(io.BytesIO(env), out, NFD, on_meta=metas.append)
    assert out.getvalue() == b"" and metas == []


def test_krg4_old_file_on_disk(tmp_path: Path) -> None:
    src, dst = tmp_path / "a.krg", tmp_path / "a.out"
    with before_normalization():
        src.write_bytes(krg4(NFD))
    res, _ = kv4.decrypt_file(src, dst, NFD)
    assert res.legacy_passphrase and dst.read_bytes() == DATA


@pytest.mark.parametrize("fmt", ["nxs3", "krg4"])
def test_signature_and_policy_still_precede_every_kdf(fmt: str, kdf_calls: list[bytes]) -> None:
    if fmt == "nxs3":
        env = nxs3(NFC, signing_key=bytes(range(32)))
        other: Any = bytes(32)
    else:
        env = krg4(NFC, signing_key=pq.generate_keypair()[0])
        other = pq.generate_keypair()[1]
    kdf_calls.clear()
    bad = bytearray(env)
    bad[-1] ^= 1
    with pytest.raises(SignatureError):
        open_any(bytes(bad), NFD)
    with pytest.raises(SignatureError):
        open_any(env, NFD, expected_signer=other)
    assert kdf_calls == []


# --------------------------------------------------------------------------------------
# YubiKey: PIN e tocco una volta sola
# --------------------------------------------------------------------------------------
@both
def test_fido2_second_attempt_does_not_touch_the_key_again(pack: Any, kdf_calls: list[bytes]) -> None:
    prf = FakePrfProvider(b"seed")
    creds = [prf.enroll("kryptogram.local", "a")]
    with before_normalization():
        old = pack(NFD, fido2=Fido2EncryptParams(prf, creds))
    new = pack(NFC, fido2=Fido2EncryptParams(prf, creds))
    for env, typed, legacy in ((old, NFD, True), (new, NFD, False), (new, NFC, False)):
        prf.evaluations = 0
        res = open_any(env, typed, prf_provider=prf)
        assert res.payload == DATA and res.legacy_passphrase is legacy and res.fido2_cred_id == creds[0].cred_id
        assert prf.evaluations == 1
    prf.evaluations = 0
    kdf_calls.clear()
    with pytest.raises(AuthenticationError):
        open_any(new, OTHER_NFD, prf_provider=prf)
    assert prf.evaluations == 1 and len(kdf_calls) == 2
    prf.connected = False
    kdf_calls.clear()
    with pytest.raises(Fido2NoDeviceError):  # non e' un errore di passphrase: nessun secondo tentativo
        open_any(new, NFD, prf_provider=prf)
    assert len(kdf_calls) == 1


# --------------------------------------------------------------------------------------
# Destinatari: PASS_SLOT, PSK, identita'
# --------------------------------------------------------------------------------------
def test_recipients_pass_slot_psk_and_fido2(kdf_calls: list[bytes]) -> None:
    sk, pk = kem.generate()
    wrong, _ = kem.generate()
    prf = FakePrfProvider(b"seed")
    creds = [prf.enroll("kryptogram.local", "a")]
    for kw, open_kw in (({}, {}), ({"psk": True}, {"identities": [sk]}),
                        ({"fido2": Fido2EncryptParams(prf, creds)}, {"prf_provider": prf})):
        with before_normalization():
            old = krg4(NFD, recipients=[pk], **kw)
        res = open_any(old, NFD, **open_kw)
        assert res.payload == DATA and res.legacy_passphrase
        new = krg4(NFD, recipients=[pk], **kw)
        for typed in (NFC, NFD):
            kdf_calls.clear()
            res = open_any(new, typed, **open_kw)
            assert res.payload == DATA and not res.legacy_passphrase and len(kdf_calls) == 1
        kdf_calls.clear()
        with pytest.raises(AuthenticationError, match="identità o passphrase errata"):
            open_any(new, OTHER_NFD, **open_kw)
        assert len(kdf_calls) == 2
    psk = krg4(NFC, recipients=[pk], psk=True)
    with pytest.raises(AuthenticationError, match="identità o passphrase errata"):
        open_any(psk, NFD, identities=[wrong])


def test_identity_opens_without_kdf_and_is_tried_once(monkeypatch: pytest.MonkeyPatch, kdf_calls: list[bytes]) -> None:
    sk, pk = kem.generate()
    wrong, _ = kem.generate()
    env = krg4(NFC, recipients=[pk])
    kdf_calls.clear()
    assert open_any(env, NFD, identities=[sk]).payload == DATA
    assert kdf_calls == []
    tries: list[int] = []
    real = kem.decapsulate
    monkeypatch.setattr(kem, "decapsulate", lambda s, c: tries.append(1) or real(s, c))
    with pytest.raises(AuthenticationError):
        open_any(env, OTHER_NFD, identities=[wrong])
    assert len(tries) == 1 and len(kdf_calls) == 2


def test_identity_file(tmp_path: Path) -> None:
    pk = identity.create_identity("nuova", NFD, kdf_params=FAST, directory=tmp_path)
    for typed in (NFC, NFD):
        assert identity.load_identity("nuova", typed, directory=tmp_path).public_key() == pk
    with before_normalization():
        old = identity.create_identity("vecchia", NFD, kdf_params=FAST, directory=tmp_path)
    assert identity.load_identity("vecchia", NFD, directory=tmp_path).public_key() == old
    with pytest.raises(AuthenticationError):
        identity.load_identity("vecchia", OTHER_NFD, directory=tmp_path)


# --------------------------------------------------------------------------------------
# Formati vecchi e migrazione
# --------------------------------------------------------------------------------------
def _legacy_envelopes(pw: str) -> list[bytes]:
    from tests.test_tools import make_nexa1, make_nxs2

    return [make_nxs2(b"vecchio", pw), make_nexa1(b"vecchio", pw)]


def test_nxs2_nexa1_and_migration(monkeypatch: pytest.MonkeyPatch, kdf_calls: list[bytes]) -> None:
    monkeypatch.setattr(nc, "_LEGACY_NXS2_KDF", dict.fromkeys(KDFProfile, FAST))
    monkeypatch.setattr(nc, "_LEGACY_NEXA1_KDF", FAST)
    for env in _legacy_envelopes(NFD):
        assert nc.unpack_envelope(env, NFD).legacy_passphrase
        new = tools.migrate_envelope(env, NFD, kdf_params=FAST)
        out = io.BytesIO()
        tools.migrate_to_v4_stream(env, NFD, out, kdf_params=FAST)
        for migrated in (new, out.getvalue()):  # dopo la migrazione la forma e' quella normalizzata
            for typed in (NFC, NFD):
                res = open_any(migrated, typed)
                assert res.payload == b"vecchio" and not res.legacy_passphrase
        kdf_calls.clear()
        with pytest.raises(AuthenticationError):
            nc.unpack_envelope(env, OTHER_NFD)
        assert len(kdf_calls) == 2
    for env in _legacy_envelopes(ASCII):
        kdf_calls.clear()
        assert not nc.unpack_envelope(env, ASCII).legacy_passphrase
        assert len(kdf_calls) == 1


# --------------------------------------------------------------------------------------
# Altri percorsi
# --------------------------------------------------------------------------------------
def test_derive_key_argon2id_normalize_flag() -> None:
    salt = bytes(16)
    assert nc.derive_key_argon2id(NFD, salt, params=FAST) == nc.derive_key_argon2id(NFC, salt, params=FAST)
    raw = nc.derive_key_argon2id(NFD, salt, params=FAST, normalize=False)
    assert raw == nc._argon2id(NFD.encode(), salt, FAST) != nc.derive_key_argon2id(NFD, salt, params=FAST)


def test_recovery_split_keeps_the_raw_passphrase_so_old_files_reopen() -> None:
    with before_normalization():
        env = nxs3(NFD)
    shares = recovery.split_secret(recovery.encode_passphrase_secret(NFD), 2, 3)
    texts = [s.encode() for s in shares[:2]]
    recovered = recovery.decode_passphrase_secret(recovery.combine_strings(texts).seed)
    assert recovered == NFD
    assert nc.unpack_envelope(env, recovered).payload == DATA


def test_duress_vault_rejects_equivalent_passphrases() -> None:
    vault = next(v for v in vars(cyclelab).values()
                 if isinstance(v, type) and hasattr(v, "unlock") and hasattr(v, "_try_open"))
    with pytest.raises(ValueError, match="diverse"):
        vault({"a": 1}, {"b": 2}, real_passphrase=NFC, duress_passphrase=NFD, kdf_params=FAST)


def test_viewer_reports_legacy_passphrase() -> None:
    for pack in (nxs3, krg4):
        with before_normalization():
            old = pack(NFD)
        assert viewer.decrypt_envelope(old, NFD).legacy_passphrase
        assert not viewer.decrypt_envelope(pack(NFD), NFD).legacy_passphrase


def _cli(*args: str, pw: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "KRYPTOGRAM_TEST_FAST_KDF": "1", "KRYPTOGRAM_ALLOW_TEST_HOOKS": "1",
           "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([sys.executable, "-m", "kryptogram", *args, "--passphrase-stdin"], input=f"{pw}\n",
                          capture_output=True, text=True, encoding="utf-8", env=env, cwd=ROOT, check=False)


@both
def test_cli_notice_only_when_needed(pack: Pack, tmp_path: Path) -> None:
    with before_normalization():
        (tmp_path / "old").write_bytes(pack(NFD))
    (tmp_path / "new").write_bytes(pack(NFD))
    for name, notice in (("old", True), ("new", False)):
        r = _cli("decrypt", "--in", str(tmp_path / name), "--out", str(tmp_path / f"{name}.out"), pw=NFD)
        assert r.returncode == 0, r.stderr
        assert (tmp_path / f"{name}.out").read_bytes() == DATA
        assert (LEGACY_PASSPHRASE_NOTICE in r.stderr) is notice
        assert NFD not in r.stderr + r.stdout and NFC not in r.stderr + r.stdout


# --------------------------------------------------------------------------------------
# Vettori condivisi con il web (web/test/passphrase.test.js)
# --------------------------------------------------------------------------------------
def _doc() -> dict[str, Any]:
    doc: dict[str, Any] = json.loads((VECTORS / "passphrase_unicode_vectors.json").read_text(encoding="utf-8"))
    return doc


def test_passphrase_vectors_are_reproducible() -> None:
    path = VECTORS / "make_passphrase_unicode_vectors.py"
    spec = importlib.util.spec_from_file_location("make_passphrase_unicode_vectors", path)
    assert spec is not None and spec.loader is not None
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert gen.VECTORS_PATH.read_text(encoding="utf-8") == gen.render()


@pytest.mark.parametrize("case", _doc()["cases"], ids=lambda c: c["name"])
def test_passphrase_vectors(case: dict[str, Any]) -> None:
    pw = case["passphrase"]
    assert passphrase_bytes(pw).hex() == case["nfc_utf8_hex"]
    assert raw_passphrase_bytes(pw).hex() == case["raw_utf8_hex"]
    for n in (16, 32):
        key = nc._argon2id(passphrase_bytes(pw), bytes.fromhex(case[f"salt{n}_hex"]), FAST)
        assert key.hex() == case[f"argon2id_nfc_salt{n}_hex"]
    env = base64.urlsafe_b64decode(case["envelope_b64url"] + "=" * (-len(case["envelope_b64url"]) % 4))
    res = nc.unpack_envelope(env, pw)
    assert res.payload.hex() == case["payload_hex"] and res.legacy_passphrase is case["legacy"]
    for wrong in case["rejected"]:
        with pytest.raises(AuthenticationError):
            nc.unpack_envelope(env, wrong)


def test_passphrase_vectors_cover_the_required_cases() -> None:
    cases = {c["name"]: c for c in _doc()["cases"]}
    assert cases["ascii"]["nfc_utf8_hex"] == cases["ascii"]["raw_utf8_hex"]
    a, b = cases["accents-precomposed"], cases["accents-combining"]
    assert a["passphrase"] != b["passphrase"] and a["envelope_b64url"] == b["envelope_b64url"]
    assert any(c["legacy"] for c in cases.values())
    for name in ("ligature-fi", "fullwidth", "no-break-space"):  # NFC non li tocca, NFKC si'
        case = cases[name]
        assert case["nfc_utf8_hex"] == case["raw_utf8_hex"] and not case["legacy"]
        assert case["rejected"] == [unicodedata.normalize("NFKC", case["passphrase"])]


def test_existing_krg4_vectors_open_with_decomposed_passphrase() -> None:
    """Il vettore KRG4 con passphrase accentata si apre anche con la stessa passphrase in NFD (tastiera macOS)."""
    cases = json.loads((VECTORS / "krg4_vectors.json").read_text(encoding="utf-8"))["cases"]
    case = next(c for c in cases if not c["passphrase"].isascii())
    typed = unicodedata.normalize("NFD", case["passphrase"])
    assert typed != case["passphrase"]
    env = base64.urlsafe_b64decode(case["envelope_b64url"] + "=" * (-len(case["envelope_b64url"]) % 4))
    res = kv4.unpack_krg4(env, typed)
    assert base64.urlsafe_b64encode(res.payload).decode().rstrip("=") == case["data_b64url"]
    assert not res.legacy_passphrase
