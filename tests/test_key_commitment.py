"""AUD-10: impegno sulla chiave (TLV ``KEY_COMMIT``) nelle buste KRG4."""

from __future__ import annotations

import io
import json
import struct
import sys
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from kryptogram import cli, identity, kem, tools
from kryptogram import v4 as kv4
from kryptogram.crypto import AuthenticationError, EnvelopeError, KDFParams, pack_nxs3_envelope
from kryptogram.fido2 import FakePrfProvider, Fido2EncryptParams
from kryptogram.passphrase import LEGACY_PASSPHRASE_NOTICE, raw_passphrase_bytes

VECTORS = Path(__file__).resolve().parent / "vectors"
sys.path.insert(0, str(VECTORS))
import krg4_forge as forge  # noqa: E402
import make_krg4_recipients_vectors as rv  # noqa: E402
import make_krg4_vectors as mv  # noqa: E402

FAST = KDFParams(8192, 1, 1)
PW = "passphrase di prova"
DEK1, DEK2 = bytes([1]) * 32, bytes([2]) * 32
LEGACY = {c["name"]: c for c in json.loads((VECTORS / "krg4_uncommitted_vectors.json").read_text("utf-8"))["cases"]}
Keys = list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]


@pytest.fixture(scope="module")
def keys() -> Keys:
    """0 = identita' principale, 1 = recupero, 2 = estranea."""
    return [kem.generate(), kem.recovery_keypair(bytes(range(32))), kem.generate()]


@pytest.fixture
def no_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fallisce se la decifratura arriva a secretstream: l'impegno si controlla prima di qualsiasi blocco."""

    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("secretstream avviato prima del controllo dell'impegno")

    monkeypatch.setattr(kv4._nb, "crypto_secretstream_xchacha20poly1305_init_pull", boom)


def failure(env: bytes, passphrase: str | None = None, **kw: Any) -> tuple[type[BaseException], str]:
    """(tipo, messaggio) dell'errore; verifica che nessun byte di chiaro sia stato scritto."""
    out = io.BytesIO()
    metas: list[Any] = []
    with pytest.raises(Exception) as err:  # noqa: PT011 - il tipo e' confrontato dal chiamante
        kv4.decrypt_stream(io.BytesIO(env), out, passphrase, on_meta=metas.append, **kw)
    assert out.getvalue() == b"" and metas == []
    return err.type, str(err.value)


def test_every_new_envelope_carries_the_commitment(keys: Keys) -> None:
    prf = FakePrfProvider(b"seed")
    fido = Fido2EncryptParams(prf, [prf.enroll("kryptogram.local", "a")])
    to = [keys[0][1]]
    for kw in ({"passphrase": PW}, {"passphrase": PW, "fido2": fido}, {"recipients": to},
               {"recipients": to, "passphrase": PW}, {"recipients": to, "passphrase": PW, "psk": True}):
        env = kv4.pack_krg4(b"x", kdf_params=FAST, **kw)  # type: ignore[arg-type]
        info = kv4.inspect_header(env)
        assert info.key_commit is not None and len(info.key_commit) == 32
        assert info.ext[-38:-32] == struct.pack(">HI", 5, 32)  # ultimo TLV
    # solo passphrase: l'impegno e' sulla chiave Argon2id, ricalcolato dal costruttore indipendente
    env = kv4.pack_krg4(b"x", PW, kdf_params=FAST)
    pw_key = kv4._argon2id(PW.encode(), env[18:50], FAST)
    assert kv4.inspect_header(env).key_commit == forge.commitment(pw_key, env)


def test_valid_forged_envelope_opens_with_every_slot(keys: Keys) -> None:
    slots = [forge.Slot(DEK1, keys[0][1]), forge.Slot(DEK1, keys[1][1]), forge.Slot(DEK1)]
    env = forge.forge(slots, content_dek=DEK1, commit_to=DEK1, passphrase=PW)
    for kw in ({"identities": [keys[0][0]]}, {"identities": [keys[1][0]]}, {"passphrase": PW}):
        assert kv4.unpack_krg4(env, **kw).payload == b"contenuto forgiato"  # type: ignore[arg-type]


@pytest.mark.parametrize("content", [DEK1, DEK2])
def test_split_dek_between_identity_and_recovery(keys: Keys, content: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    slots = [forge.Slot(DEK1, keys[0][1]), forge.Slot(DEK2, keys[1][1])]
    env = forge.forge(slots, content_dek=content, commit_to=DEK1)
    kind, text = failure(env, identities=[keys[1][0]])
    assert kind is AuthenticationError
    assert (kind, text) == failure(env, identities=[keys[2][0]])  # come un'identita' estranea
    if content == DEK1:
        assert kv4.unpack_krg4(env, identities=[keys[0][0]]).payload == b"contenuto forgiato"
    else:  # senza il controllo il recupero la aprirebbe: e' davvero l'impegno a fermarla
        monkeypatch.setattr(kv4, "_check_commitment", lambda *_a: None)
        assert kv4.unpack_krg4(env, identities=[keys[1][0]]).payload == b"contenuto forgiato"


def test_split_dek_never_reaches_the_stream(keys: Keys, no_stream: None) -> None:
    slots = [forge.Slot(DEK1, keys[0][1]), forge.Slot(DEK2, keys[1][1]), forge.Slot(DEK2)]
    env = forge.forge(slots, content_dek=DEK2, commit_to=DEK1, passphrase=PW)
    assert failure(env, identities=[keys[1][0]])[0] is AuthenticationError
    assert failure(env, PW)[0] is AuthenticationError
    altered = forge.forge([forge.Slot(DEK1, keys[0][1])], content_dek=DEK1, raw_commit=bytes(32))
    assert failure(altered, identities=[keys[0][0]])[0] is AuthenticationError


def test_errors_are_uniform(keys: Keys) -> None:
    """Slot che non si apre, DEK diversa, impegno alterato, impegno e contenuto alterati a posteriori: stesso errore."""
    me = [keys[0][0]]
    slot = [forge.Slot(DEK1, keys[0][1])]
    good = bytearray(forge.forge(slot, content_dek=DEK1, commit_to=DEK1))
    commit_at = 58 + struct.unpack_from(">I", good, 54)[0] - 1
    tampered_commit, tampered_block = bytearray(good), bytearray(good)
    tampered_commit[commit_at] ^= 1
    tampered_block[-1] ^= 1
    outcomes = {
        failure(bytes(good), identities=[keys[2][0]]),
        failure(forge.forge(slot, content_dek=DEK1, commit_to=DEK2), identities=me),
        failure(forge.forge(slot, content_dek=DEK2, commit_to=DEK2), identities=me),
        failure(forge.forge(slot, content_dek=DEK1, raw_commit=bytes(32)), identities=me),
        failure(bytes(tampered_commit), identities=me),
        failure(bytes(tampered_block), identities=me),
    }
    assert outcomes == {(AuthenticationError, kv4._GENERIC_AUTH_RECIPIENTS)}
    env = bytearray(kv4.pack_krg4(b"x", PW, kdf_params=FAST))
    wrong = failure(bytes(env), "errata")
    env[58 + 38 - 1] ^= 1
    assert failure(bytes(env), PW) == wrong == (AuthenticationError, kv4._GENERIC_AUTH)


def test_fido2_slots_with_different_deks() -> None:
    seed = b"seed"
    prf = FakePrfProvider(seed)
    a, b = prf.enroll("kryptogram.local", "a"), prf.enroll("kryptogram.local", "b")
    env = forge.forge([forge.Slot(DEK1, cred=a), forge.Slot(DEK2, cred=b)], content_dek=DEK2, commit_to=DEK1,
                      passphrase=PW, provider=prf)
    only_b = FakePrfProvider(seed, present={b.cred_id})
    assert failure(env, PW, prf_provider=only_b) == (AuthenticationError, kv4._GENERIC_AUTH)


def test_missing_commitment_is_refused_before_any_secret(keys: Keys, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("KDF, KEM o firma prima del controllo")

    env = forge.forge([forge.Slot(DEK1, keys[0][1])], content_dek=DEK1)
    with monkeypatch.context() as m:
        for target, name in ((kv4, "_argon2id"), (kem, "decapsulate"), (kv4.pq, "verify")):
            m.setattr(target, name, boom)
        expected = (EnvelopeError, kv4.UNCOMMITTED_MESSAGE)
        assert failure(env, identities=[keys[0][0]]) == expected
        for case in LEGACY.values():
            assert failure(mv._unb64u(case["envelope_b64url"]), "x") == expected
            with pytest.raises(EnvelopeError, match="senza impegno sulla chiave: ricifra"):
                kv4.verify_envelope_signature(io.BytesIO(mv._unb64u(case["envelope_b64url"])))
    # richiesta esplicita: si recupera; ma un impegno presente e sbagliato resta un errore
    assert kv4.unpack_krg4(env, identities=[keys[0][0]], allow_uncommitted=True).payload == b"contenuto forgiato"
    bad = forge.forge([forge.Slot(DEK1, keys[0][1])], content_dek=DEK1, raw_commit=bytes(32))
    assert failure(bad, identities=[keys[0][0]], allow_uncommitted=True)[0] is AuthenticationError


@pytest.mark.parametrize("length", [0, 31, 33])
def test_commitment_length_is_structural(length: int) -> None:
    head = struct.pack(">4sBBHBBII32sII", b"KRG4", 4, 0, 1, 1, 1, 8192, 1, bytes(32), 4096, 6 + length)
    with pytest.raises(EnvelopeError, match="KEY_COMMIT di lunghezza errata"):
        kv4.inspect_header(head + struct.pack(">HI", 5, length) + bytes(length))


def test_removing_the_commitment_from_a_new_envelope_fails_even_in_recovery_mode() -> None:
    """Nessun declassamento: il TLV e' in PREFIX0, a cui e' legata la chiave del contenuto."""
    env = bytearray(kv4.pack_krg4(b"x", PW, kdf_params=FAST))
    struct.pack_into(">I", env, 54, 0)
    del env[58 : 58 + 38]
    assert failure(bytes(env), PW) == (EnvelopeError, kv4.UNCOMMITTED_MESSAGE)
    assert failure(bytes(env), PW, allow_uncommitted=True)[0] is AuthenticationError


def test_frozen_vectors() -> None:
    assert mv.check(mv.VECTORS_PATH) == [] and mv.check_uncommitted(mv.UNCOMMITTED_PATH) == []
    assert rv.check(rv.VECTORS_PATH) == []


def run_cli(monkeypatch: pytest.MonkeyPatch, *argv: str, stdin: str = PW + "\n") -> int:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    return cli.main(list(argv))


def test_cli_recovers_and_reencrypts_old_envelope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    case = LEGACY["short-text"]
    old, plain = tmp_path / "old.krg", tmp_path / "plain"
    old.write_bytes(mv._unb64u(case["envelope_b64url"]))
    entry = tools.scan_file(old)
    assert entry.risk == tools.RISK_MIGRATE and "senza impegno sulla chiave" in entry.note
    args = ("decrypt", "--in", str(old), "--out", str(plain), "--passphrase-stdin")
    secret = case["passphrase"] + "\n"
    assert run_cli(monkeypatch, *args, stdin=secret) != 0
    assert "senza impegno sulla chiave: ricifra" in capsys.readouterr().err and not plain.exists()
    assert run_cli(monkeypatch, *args, "--allow-uncommitted", stdin=secret) == 0
    assert "AUD-10" in capsys.readouterr().err
    assert plain.read_bytes() == mv._unb64u(case["data_b64url"])
    new = tmp_path / "new.krg"
    new.write_bytes(kv4.pack_krg4(plain.read_bytes(), PW, kdf_params=FAST))
    assert tools.scan_file(new).risk == tools.RISK_OK


def test_migration_from_nxs3_writes_a_committed_envelope() -> None:
    nxs3 = pack_nxs3_envelope(b"dati vecchi", PW, kdf_params=FAST)
    env = tools.migrate_to_v4(nxs3, PW, kdf_params=FAST)
    assert kv4.inspect_header(env).key_commit is not None
    assert kv4.unpack_krg4(env, PW).payload == b"dati vecchi"


def test_identity_created_before_the_commitment_still_loads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Un ``.krgid`` vecchio deve restare apribile: altrimenti si perde ogni file cifrato verso l'identita'."""
    pk = identity.create_identity("pc", PW, kdf_params=FAST, directory=tmp_path)
    path = tmp_path / "pc.krgid"
    sk = identity.load_identity("pc", PW, directory=tmp_path)
    old = _uncommitted_passphrase_envelope(sk.to_bytes(), "pc", monkeypatch)
    path.write_bytes(old)
    assert kv4.inspect_header(old).key_commit is None
    assert identity.load_identity("pc", PW, directory=tmp_path).public_key() == pk


def _uncommitted_passphrase_envelope(
    secret: bytes, name: str, monkeypatch: pytest.MonkeyPatch, passphrase: str = PW
) -> bytes:
    """Busta a passphrase come la scriveva l'anteprima precedente (``ext_len`` 0)."""
    real_tlv, real_len = kv4._tlv, kv4.KEY_COMMIT_LEN
    with monkeypatch.context() as m:
        m.setattr(kv4, "_tlv", lambda t, v: b"" if t == kv4.TLV_KEY_COMMIT else real_tlv(t, v))
        m.setattr(kv4, "_key_commitment", lambda *_a: b"")
        m.setattr(kv4, "KEY_COMMIT_LEN", -6)  # 6 + (-6) = 0 byte di estensioni
        env = kv4.pack_krg4(secret, passphrase, kdf_params=FAST, name=name, min_pad=256)
    assert real_len == 32 and struct.unpack_from(">I", env, 54)[0] == 0
    return env


# --------------------------------------------------------------------------------------
# Interazione con la normalizzazione della passphrase (KI-26)
# --------------------------------------------------------------------------------------
NFC, NFD, OTHER_NFD = "perch\u00e9", "perche\u0301", "caffe\u0300"


@pytest.fixture
def kdf_calls(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    calls: list[bytes] = []
    real = kv4._argon2id

    def spy(secret: bytes, salt: bytes, params: KDFParams) -> bytes:
        calls.append(secret)
        return real(secret, salt, params)

    monkeypatch.setattr(kv4, "_argon2id", spy)
    return calls


def raw_form() -> Any:
    """Cifra con la passphrase grezza, come prima di KI-26."""
    return mock.patch.object(kv4, "passphrase_bytes", raw_passphrase_bytes)


def test_committed_envelope_opens_with_both_unicode_forms(kdf_calls: list[bytes]) -> None:
    for typed in (NFC, NFD):
        env = kv4.pack_krg4(b"dati", typed, kdf_params=FAST)
        for pw in (NFC, NFD):
            kdf_calls.clear()
            res = kv4.unpack_krg4(env, pw)
            assert res.payload == b"dati" and not res.legacy_passphrase and kdf_calls == [NFC.encode()]


def test_commitment_triggers_the_raw_passphrase_attempt(
    kdf_calls: list[bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    with raw_form():
        env = kv4.pack_krg4(b"dati", NFD, kdf_params=FAST)
    kdf_calls.clear()

    def boom(*_a: Any) -> None:
        raise AssertionError("con l'impegno il primo blocco non serve a scegliere la passphrase")

    monkeypatch.setattr(kv4, "_check_first_block", boom)
    res = kv4.unpack_krg4(env, NFD)
    assert res.payload == b"dati" and res.legacy_passphrase and kdf_calls == [NFC.encode(), NFD.encode()]


def test_wrong_commitment_is_uniform_after_the_second_attempt(kdf_calls: list[bytes], no_stream: None) -> None:
    good = kv4.pack_krg4(b"dati", NFC, kdf_params=FAST)
    bad = bytearray(good)
    bad[58 + 38 - 1] ^= 1
    outcomes = set()
    for env, pw, attempts in ((bytes(bad), NFC, 1), (bytes(bad), NFD, 2), (good, "errata", 1), (good, OTHER_NFD, 2)):
        kdf_calls.clear()
        outcomes.add(failure(env, pw))
        assert len(kdf_calls) == attempts
    assert outcomes == {(AuthenticationError, kv4._GENERIC_AUTH)}


def test_split_dek_with_yubikey_does_not_retry_the_passphrase(kdf_calls: list[bytes]) -> None:
    """La passphrase e' gia' confermata dall'unwrap: l'impegno sbagliato non e' un errore di passphrase."""
    prf = FakePrfProvider(b"seed")
    cred = prf.enroll("kryptogram.local", "a")
    env = forge.forge([forge.Slot(DEK2, cred=cred)], content_dek=DEK2, commit_to=DEK1, passphrase=NFC, provider=prf)
    prf.evaluations = 0
    kdf_calls.clear()
    assert failure(env, NFD, prf_provider=prf) == (AuthenticationError, kv4._GENERIC_AUTH)
    assert len(kdf_calls) == 1 and prf.evaluations == 1


def test_uncommitted_envelope_with_raw_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with raw_form():
        env = _uncommitted_passphrase_envelope(b"dati", "a", monkeypatch, NFD)
    assert failure(env, NFD) == (EnvelopeError, kv4.UNCOMMITTED_MESSAGE)
    res = kv4.unpack_krg4(env, NFD, allow_uncommitted=True)
    assert res.payload == b"dati" and res.legacy_passphrase
    assert failure(env, OTHER_NFD, allow_uncommitted=True) == (AuthenticationError, kv4._GENERIC_AUTH)
    src, dst = tmp_path / "old.krg", tmp_path / "out"
    src.write_bytes(env)
    assert run_cli(monkeypatch, "decrypt", "--in", str(src), "--out", str(dst), "--passphrase-stdin",
                   "--allow-uncommitted", stdin=NFD + "\n") == 0
    err = capsys.readouterr().err
    assert dst.read_bytes() == b"dati" and "AUD-10" in err and LEGACY_PASSPHRASE_NOTICE in err


def test_old_identity_with_raw_passphrase_still_loads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pk = identity.create_identity("pc", PW, kdf_params=FAST, directory=tmp_path)
    secret = identity.load_identity("pc", PW, directory=tmp_path).to_bytes()
    with raw_form():
        (tmp_path / "pc.krgid").write_bytes(_uncommitted_passphrase_envelope(secret, "pc", monkeypatch, NFD))
    assert identity.load_identity("pc", NFD, directory=tmp_path).public_key() == pk
