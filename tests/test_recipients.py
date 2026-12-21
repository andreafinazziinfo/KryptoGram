"""Test dei destinatari a chiave pubblica di KRG4 (docs/spec-krg4-recipients.md) e delle identita'."""

from __future__ import annotations

import io
import json
import os
import stat
import struct
from pathlib import Path
from typing import Any

import pytest

from kryptogram import identity, kem, pq
from kryptogram import v4 as kv4
from kryptogram.crypto import AuthenticationError, EnvelopeError, KDFParams
from kryptogram.fido2 import FakePrfProvider, Fido2EncryptParams, Fido2NoDeviceError

FAST = KDFParams(8192, 1, 1)
PW = "passphrase-recipients"
HEADER = kv4.FIXED_HEADER_LEN
CHUNK = 4096
ENTRY = kv4.RECIPIENT_ENTRY_LEN
GENERIC_ID = "identità o passphrase errata"


def new_keys(n: int) -> list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]:
    return [kem.generate() for _ in range(n)]


@pytest.fixture(scope="module")
def keys() -> list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]:
    return new_keys(3)


def pack(payload: bytes = b"ciao destinatari", passphrase: str | None = None, **kw: Any) -> bytes:
    kw.setdefault("kdf_params", FAST)
    kw.setdefault("chunk_size", CHUNK)
    return kv4.pack_krg4(payload, passphrase, **kw)


def unpack(env: bytes, passphrase: str | None = None, **kw: Any) -> Any:
    return kv4.unpack_krg4(env, passphrase, **kw)


def run(env: bytes, passphrase: str | None = None, **kw: Any) -> kv4.V4Result:
    return kv4.decrypt_stream(io.BytesIO(env), io.BytesIO(), passphrase, **kw)


def ext_len(env: bytes) -> int:
    return int(struct.unpack_from(">I", env, 54)[0])


def tlv_span(env: bytes, tlv_type: int) -> tuple[int, int]:
    """(offset, lunghezza) dell'intero TLV (6 byte di intestazione inclusi)."""
    pos, end = HEADER, HEADER + ext_len(env)
    while pos < end:
        t, ln = struct.unpack_from(">HI", env, pos)
        if t == tlv_type:
            return pos, 6 + ln
        pos += 6 + ln
    raise AssertionError("TLV non trovato")


def tlv(t: int, value: bytes) -> bytes:
    return struct.pack(">HI", t, len(value)) + value


def craft(flags: int = kv4.FLAG_RECIPIENTS, kdf: tuple[int, int, int, int] = (0, 0, 0, 0), ext: bytes = b"") -> bytes:
    """Busta sintetica (corpo fittizio): serve solo ai controlli strutturali, che precedono ogni KDF."""
    kdf_id, par, m, t = kdf
    head = kv4._HEADER_STRUCT.pack(b"KRG4", 4, flags, 1, kdf_id, par, m, t, bytes(32), CHUNK, len(ext))
    return head + ext + bytes(24) + bytes(CHUNK + 17)


@pytest.fixture
def no_work(monkeypatch: pytest.MonkeyPatch) -> None:
    """Qualsiasi KDF o decapsulation fa fallire il test: i rifiuti strutturali devono precedere entrambe."""

    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("KDF o decapsulation eseguita prima dei controlli strutturali")

    monkeypatch.setattr(kv4, "_argon2id", boom)
    monkeypatch.setattr(kem, "decapsulate", boom)


# --------------------------------------------------------------------------------------
# Destinatari: roundtrip
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("n", [1, 2, 3, 8, 16])
def test_open_with_each_identity(n: int) -> None:
    pairs = new_keys(n)
    env = pack(recipients=[pk for _, pk in pairs])
    info = kv4.inspect_header(env[: HEADER + ext_len(env)])
    assert (info.recipients_count, info.has_pass_slot, info.psk, info.kdf_id) == (n, False, False, 0)
    for index, (sk, _) in enumerate(pairs):
        res = run(env, identities=[sk])
        assert res.opened_with == "identity" and res.identity_index == 0 and res.recipient_slot == index
    assert unpack(env, identities=[pairs[-1][0]]).payload == b"ciao destinatari"


def test_blind_mode_uses_no_kdf(monkeypatch: pytest.MonkeyPatch,
                                keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("nessuna KDF in modalita' AI cieca")

    monkeypatch.setattr(kv4, "_argon2id", boom)
    env = pack(recipients=[keys[0][1]])
    assert env[8] == 0 and env[5] == kv4.FLAG_RECIPIENTS  # kdf_id 0, solo flag RECIPIENTS
    assert env[9] == 0 and struct.unpack_from(">II", env, 10) == (0, 0)
    assert unpack(env, identities=[keys[0][0]]).payload == b"ciao destinatari"


def test_wrong_or_missing_identity_is_generic_error(
    keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]],
) -> None:
    env = pack(recipients=[keys[0][1], keys[1][1]])
    with pytest.raises(AuthenticationError, match=GENERIC_ID) as wrong:
        unpack(env, identities=[keys[2][0]])
    with pytest.raises(AuthenticationError) as wrong2:
        unpack(env, identities=[new_keys(1)[0][0]])
    assert str(wrong.value) == str(wrong2.value)
    with pytest.raises(EnvelopeError, match="identità o con il recupero"):
        unpack(env, "qualsiasi")  # nessuna identita' e nessuno slot passphrase: errore strutturale chiaro
    with pytest.raises(ValueError, match="Passphrase vuota"):
        unpack(env)


def test_constant_number_of_attempts(monkeypatch: pytest.MonkeyPatch,
                                     keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    env = pack(recipients=[pk for _, pk in keys])
    calls: list[int] = []
    real = kem.decapsulate
    monkeypatch.setattr(kem, "decapsulate", lambda sk, ct: (calls.append(1), real(sk, ct))[1])
    run(env, identities=[keys[0][0]])  # apre al primo slot
    assert len(calls) == 3
    calls.clear()
    run(env, identities=[keys[2][0], keys[0][0]])  # due identita': 2 x 3, nessuna uscita anticipata
    assert len(calls) == 6
    calls.clear()
    with pytest.raises(AuthenticationError):
        run(env, identities=[new_keys(1)[0][0]])
    assert len(calls) == 3


def test_duplicate_and_limits(keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    with pytest.raises(ValueError, match="duplicato"):
        pack(recipients=[keys[0][1], keys[0][1]])
    with pytest.raises(ValueError, match="massimo 16"):
        pack(recipients=[pk for _, pk in new_keys(17)])
    with pytest.raises(ValueError, match="Passphrase vuota"):
        pack()  # nessun destinatario e nessuna passphrase
    with pytest.raises(ValueError, match="Passphrase vuota"):
        pack(passphrase="", recipients=[keys[0][1]])
    with pytest.raises(TypeError):
        pack(recipients=[b"x"])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        unpack(pack(recipients=[keys[0][1]]), identities=[b"x"])  # type: ignore[list-item]


def test_files_and_streams(tmp_path: Path, keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    src = tmp_path / "in.bin"
    data = bytes(range(256)) * 50
    src.write_bytes(data)
    kv4.encrypt_file(src, tmp_path / "out.krg", recipients=[keys[1][1]], kdf_params=FAST, chunk_size=CHUNK,
                     name="in.bin")
    res, final = kv4.decrypt_file(tmp_path / "out.krg", tmp_path / "back.bin", identities=[keys[1][0]])
    assert final.read_bytes() == data and res.meta["name"] == "in.bin"
    with pytest.raises(AuthenticationError):
        kv4.decrypt_file(tmp_path / "out.krg", tmp_path / "bad.bin", identities=[keys[0][0]])
    assert not (tmp_path / "bad.bin").exists() and not list(tmp_path.glob("*.partial"))


# --------------------------------------------------------------------------------------
# PASS_SLOT e PSK
# --------------------------------------------------------------------------------------
def test_pass_slot(keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    env = pack(passphrase=PW, recipients=[keys[0][1]])
    info = kv4.inspect_header(env[: HEADER + ext_len(env)])
    assert (info.recipients_count, info.has_pass_slot, info.psk, info.kdf_id) == (1, True, False, 1)
    assert [t for t in (3, 4) if tlv_span(env, t)] == [3, 4]
    res = run(env, PW)
    assert res.opened_with == "pass-slot"
    assert run(env, identities=[keys[0][0]]).opened_with == "identity"  # senza KDF
    with pytest.raises(AuthenticationError, match=GENERIC_ID):
        run(env, "sbagliata")
    with pytest.raises(AuthenticationError):
        run(env, "sbagliata", identities=[keys[1][0]])
    assert run(env, "sbagliata", identities=[keys[0][0]]).opened_with == "identity"


def test_psk_requires_identity_and_passphrase(
    keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]],
) -> None:
    env = pack(passphrase=PW, recipients=[keys[0][1], keys[1][1]], psk=True)
    info = kv4.inspect_header(env[: HEADER + ext_len(env)])
    assert (info.psk, info.has_pass_slot, info.kdf_id) == (True, False, 1)
    assert run(env, PW, identities=[keys[1][0]]).opened_with == "identity"
    with pytest.raises(EnvelopeError, match="PSK"):
        run(env, identities=[keys[0][0]])  # manca la passphrase
    with pytest.raises(EnvelopeError, match="PSK"):
        run(env, PW)  # manca l'identita'
    with pytest.raises(AuthenticationError):
        run(env, "sbagliata", identities=[keys[0][0]])
    with pytest.raises(AuthenticationError):
        run(env, PW, identities=[keys[2][0]])


def test_psk_argument_checks(keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    with pytest.raises(ValueError, match="PSK richiede la passphrase"):
        pack(recipients=[keys[0][1]], psk=True)
    with pytest.raises(ValueError, match="almeno un destinatario"):
        pack(passphrase=PW, psk=True)


# --------------------------------------------------------------------------------------
# kdf_id 0
# --------------------------------------------------------------------------------------
def blind_env(keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> bytearray:
    return bytearray(pack(recipients=[keys[0][1]]))


def test_kdf0_header_rules(no_work: None, keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    base = blind_env(keys)
    for offset, value in ((9, 1), (13, 1), (17, 1)):  # p, m (u32 offset 10..13), t (14..17) diversi da 0
        env = bytearray(base)
        env[offset] = value
        with pytest.raises(EnvelopeError, match="kdf_id 0 richiede"):
            unpack(bytes(env), identities=[keys[0][0]])
    for flags, match in ((kv4.FLAG_RECIPIENTS | kv4.FLAG_PSK, "kdf_id 0 non"), (kv4.FLAG_RECIPIENTS | kv4.FLAG_FIDO2,
                                                                                   "kdf_id 0 non"),
                         (0, "solo con destinatari"), (kv4.FLAG_SIGNED, "solo con destinatari")):
        env = bytearray(base)
        env[5] = flags
        with pytest.raises(EnvelopeError, match=match):
            unpack(bytes(env), identities=[keys[0][0]])
    env = bytearray(base)
    env[8] = 2
    with pytest.raises(EnvelopeError, match="kdf_id non supportato"):
        unpack(bytes(env), identities=[keys[0][0]])


def test_kdf0_with_pass_slot_rejected(no_work: None) -> None:
    ext = tlv(kv4.TLV_PASS_SLOT, bytes(72))
    with pytest.raises(EnvelopeError):
        kv4.inspect_header(craft(kv4.FLAG_RECIPIENTS, ext=ext)[: HEADER + len(ext)])


def test_kdf1_header_still_checked(no_work: None) -> None:
    with pytest.raises(EnvelopeError, match="m_cost"):
        unpack(craft(0, kdf=(1, 1, 100, 1)), PW)


# --------------------------------------------------------------------------------------
# Controlli strutturali (prima di KDF e decapsulation)
# --------------------------------------------------------------------------------------
def recipient_value(n: int = 1, suite: int = 1, ct: bytes | None = None) -> bytes:
    sk_pk = kem.generate()[1]
    _, real_ct = kem.encapsulate(sk_pk)
    entry = bytes([suite]) + (ct if ct is not None else real_ct) + bytes(24) + bytes(48)
    return bytes([n]) + entry * n


@pytest.mark.parametrize("n", [0, 17, 255])
def test_recipient_count_bounds(no_work: None, n: int) -> None:
    value = recipient_value(1)[:1] if n == 0 else recipient_value(n)
    value = bytes([n]) + value[1:]
    with pytest.raises(EnvelopeError, match="Numero di destinatari"):
        unpack(craft(ext=tlv(3, value)), identities=[kem.generate()[0]])


def test_recipients_structure_errors(no_work: None) -> None:
    good = recipient_value(2)
    cases = [
        (good[:-1], "lunghezza errata"),  # voce troncata
        (good + b"\x00", "lunghezza errata"),  # byte in eccesso
        (b"", "vuoto"),
        (recipient_value(1, suite=2), "kem_suite sconosciuta"),
        (recipient_value(1, suite=0), "kem_suite sconosciuta"),
        (recipient_value(1, ct=bytes(1665)), "non valido"),  # punto all'infinito/zero
    ]
    ct_bad = bytearray(kem.encapsulate(kem.generate()[1])[1])
    ct_bad[-1] ^= 1  # punto non sulla curva
    cases.append((recipient_value(1, ct=bytes(ct_bad)), "punto P-384"))
    for value, match in cases:
        with pytest.raises(EnvelopeError, match=match):
            kv4.inspect_header(craft(ext=tlv(3, value))[: HEADER + 6 + len(value)])


def test_truncated_tlv_and_flag_coherence(no_work: None) -> None:
    value = recipient_value(1)
    ext = tlv(3, value)
    for cut in (3, 5, 6, 100, len(ext) - 1):
        truncated = craft(ext=ext[:cut])
        with pytest.raises(EnvelopeError, match="TLV|incoerenti|troncat"):
            unpack(truncated, identities=[kem.generate()[0]])
    with pytest.raises(EnvelopeError, match="incoerenti"):  # flag senza TLV
        unpack(craft(kv4.FLAG_RECIPIENTS, ext=b""), identities=[kem.generate()[0]])
    with pytest.raises(EnvelopeError, match="incoerenti"):  # TLV senza flag
        unpack(craft(0, kdf=(1, 1, 8192, 1), ext=ext), PW)
    with pytest.raises(EnvelopeError, match="PASS_SLOT senza destinatari"):
        unpack(craft(0, kdf=(1, 1, 8192, 1), ext=tlv(4, bytes(72))), PW)
    with pytest.raises(EnvelopeError, match="PASS_SLOT di lunghezza"):
        unpack(craft(kv4.FLAG_RECIPIENTS, kdf=(1, 1, 8192, 1), ext=tlv(3, value) + tlv(4, bytes(71))), PW)
    with pytest.raises(EnvelopeError, match="ordine"):
        unpack(craft(kv4.FLAG_RECIPIENTS, kdf=(1, 1, 8192, 1), ext=tlv(4, bytes(72)) + tlv(3, value)), PW)
    with pytest.raises(EnvelopeError, match="duplicato"):
        unpack(craft(kv4.FLAG_RECIPIENTS, kdf=(1, 1, 8192, 1), ext=tlv(3, value) + tlv(3, value)), PW)


def test_flag_psk_without_recipients_rejected(no_work: None) -> None:
    with pytest.raises(EnvelopeError, match="PSK senza destinatari"):
        unpack(craft(kv4.FLAG_PSK, kdf=(1, 1, 8192, 1)), PW)


def test_structural_rejection_precedes_signature_policy_and_kdf(
    monkeypatch: pytest.MonkeyPatch, keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]
) -> None:
    env = bytearray(pack(passphrase=PW, recipients=[keys[0][1]]))
    off, _ = tlv_span(bytes(env), 3)
    env[off + 6] = 0  # n = 0
    boom = pytest.fail
    monkeypatch.setattr(kv4, "_argon2id", boom)
    monkeypatch.setattr(kem, "decapsulate", boom)
    with pytest.raises(EnvelopeError, match="Numero di destinatari"):
        unpack(bytes(env), PW, identities=[keys[0][0]])


# --------------------------------------------------------------------------------------
# Ogni byte dei TLV autenticato
# --------------------------------------------------------------------------------------
def test_every_byte_flip_in_recipients_tlv_fails(
    keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]],
) -> None:
    env = pack(passphrase=PW, recipients=[keys[0][1]], kdf_params=FAST)
    off, length = tlv_span(env, 3)
    fails = 0
    for i in range(off, off + length):
        flipped = env[:i] + bytes([env[i] ^ 0x01]) + env[i + 1 :]
        try:
            run(flipped, identities=[keys[0][0]])
        except EnvelopeError:  # include AuthenticationError
            fails += 1
        else:
            pytest.fail(f"byte {i - off} del TLV RECIPIENTS alterato ma busta accettata")
    assert fails == length


def test_every_byte_flip_in_pass_slot_tlv_fails(
    keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]],
) -> None:
    env = pack(passphrase=PW, recipients=[keys[0][1]])
    off, length = tlv_span(env, 4)
    assert length == 6 + 72
    for i in range(off, off + length):
        flipped = env[:i] + bytes([env[i] ^ 0x80]) + env[i + 1 :]
        with pytest.raises(EnvelopeError):
            run(flipped, PW)


def test_header_flag_and_kdf_byte_flips_fail(
    keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]],
) -> None:
    env = pack(passphrase=PW, recipients=[keys[0][1]])
    for i in range(HEADER):
        flipped = env[:i] + bytes([env[i] ^ 0x01]) + env[i + 1 :]
        with pytest.raises(EnvelopeError):
            run(flipped, PW, identities=[keys[0][0]])


# --------------------------------------------------------------------------------------
# FIDO2 e firma insieme ai destinatari
# --------------------------------------------------------------------------------------
def fido_setup() -> tuple[FakePrfProvider, Fido2EncryptParams]:
    provider = FakePrfProvider(b"\x07" * 32)
    cred = provider.enroll("kryptogram.local", "chiave")
    return provider, Fido2EncryptParams(provider, [cred])


def test_fido2_with_recipients(keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    provider, params = fido_setup()
    env = pack(passphrase=PW, recipients=[keys[0][1]], fido2=params)
    info = kv4.inspect_header(env[: HEADER + ext_len(env)])
    assert info.fido2 and info.recipients_count == 1 and not info.has_pass_slot  # FIDO2: niente PASS_SLOT
    assert run(env, identities=[keys[0][0]]).opened_with == "identity"  # senza passphrase ne' chiavetta
    res = run(env, PW, prf_provider=provider)
    assert res.opened_with == "fido2" and res.fido2_cred_id is not None
    with pytest.raises(AuthenticationError):
        run(env, "sbagliata", prf_provider=provider)
    with pytest.raises(EnvelopeError):
        run(env, PW)  # nessuna chiavetta ne' identita'? passphrase presente ma nessun provider
    with pytest.raises(Fido2NoDeviceError):
        run(env, PW, prf_provider=FakePrfProvider(b"\x07" * 32, present=set()))


def test_psk_with_fido2_rejected_on_encrypt(keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    """AUD-4: PSK + FIDO2 non si crea piu' (gli slot YubiKey aprirebbero la busta senza identita')."""
    _, params = fido_setup()
    with pytest.raises(ValueError, match="PSK non si combina con FIDO2"):
        pack(passphrase=PW, recipients=[keys[0][1]], psk=True, fido2=params)


def test_legacy_psk_fido2_envelope_needs_the_identity(
    monkeypatch: pytest.MonkeyPatch, keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]],
) -> None:
    """AUD-4: le buste PSK+FIDO2 di versioni precedenti restano leggibili con identita' E passphrase, ma il
    decifratore non prova mai gli slot FIDO2: passphrase + YubiKey + identita' sbagliata non aprono."""
    provider, params = fido_setup()
    with monkeypatch.context() as m:  # simula la versione precedente, che permetteva la combinazione
        m.setattr(kv4, "_reject_psk_with_fido2", lambda *_a: None)
        env = pack(passphrase=PW, recipients=[keys[0][1]], psk=True, fido2=params)
    info = kv4.inspect_header(env[: HEADER + ext_len(env)])
    assert info.psk and info.fido2 and info.slots
    assert run(env, PW, identities=[keys[0][0]], prf_provider=provider).opened_with == "identity"
    with pytest.raises(EnvelopeError, match="PSK"):
        run(env, PW, prf_provider=provider)  # passphrase + YubiKey, senza identita'
    with pytest.raises(AuthenticationError):
        run(env, PW, identities=[keys[1][0]], prf_provider=provider)  # identita' sbagliata: FIDO2 non e' provato


def test_fido2_requires_passphrase(keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    _, params = fido_setup()
    with pytest.raises(ValueError, match="FIDO2 richiede la passphrase"):
        pack(recipients=[keys[0][1]], fido2=params)


def test_signed_with_recipients(keys: list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]) -> None:
    sk, pk = pq.generate_keypair()
    env = pack(recipients=[keys[0][1]], signing_key=sk)
    res = run(env, identities=[keys[0][0]], expected_signer=pk, require_signature=True)
    assert res.signed and res.signer_pk == pk.to_bytes()
    bad = bytearray(env)
    bad[-5] ^= 1
    with pytest.raises(Exception, match="ibrida"):
        run(bytes(bad), identities=[keys[0][0]])
    other = pq.generate_keypair()[1]
    with pytest.raises(Exception, match="[Ff]irmatario"):
        run(env, identities=[keys[0][0]], expected_signer=other)


def test_plain_envelope_unchanged_and_identities_rejected() -> None:
    env = pack(passphrase=PW)
    info = kv4.inspect_header(env[: HEADER + ext_len(env)])
    assert (info.recipients_count, info.has_pass_slot, info.psk, info.kdf_id) == (0, False, False, 1)
    assert run(env, PW).opened_with == "passphrase"
    with pytest.raises(EnvelopeError, match="non ha destinatari"):
        run(env, identities=[kem.generate()[0]])


# --------------------------------------------------------------------------------------
# Identita' su disco
# --------------------------------------------------------------------------------------
def test_identity_files_and_secret_never_in_clear(tmp_path: Path) -> None:
    pk = identity.create_identity("pc", PW, kdf_params=FAST, directory=tmp_path / "ids")
    krgid, krgpub = tmp_path / "ids" / "pc.krgid", tmp_path / "ids" / "pc.krgpub"
    assert krgid.is_file() and krgpub.is_file() and krgpub.read_bytes() == pk.to_bytes()
    if os.name == "posix":
        assert stat.S_IMODE(krgid.stat().st_mode) == 0o600
        assert stat.S_IMODE((tmp_path / "ids").stat().st_mode) == 0o700
    assert not list((tmp_path / "ids").glob("*.partial"))
    sk = identity.load_identity("pc", PW, directory=tmp_path / "ids")
    assert sk.public_key() == pk
    # il segreto non e' mai in chiaro: ne' il seed, ne' lo scalare, ne' la codifica completa, ne' la passphrase
    needles = [sk.seed_pq, sk.scalar, sk.to_bytes(), sk.seed_pq[:16], sk.scalar[:16], PW.encode()]
    for path in tmp_path.rglob("*"):
        if path.is_file():
            blob = path.read_bytes()
            assert not any(n in blob for n in needles), path
    env = kv4.inspect_header(krgid.read_bytes()[:HEADER])
    assert env.recipients_count == 0 and not env.fido2  # busta KRG4 ordinaria a passphrase


def test_identity_load_errors(tmp_path: Path) -> None:
    d = tmp_path / "ids"
    identity.create_identity("pc", PW, kdf_params=FAST, directory=d)
    with pytest.raises(AuthenticationError):
        identity.load_identity("pc", "sbagliata", directory=d)
    with pytest.raises(identity.IdentityError, match="non trovata"):
        identity.load_identity("altra", PW, directory=d)
    with pytest.raises(identity.IdentityError, match="esiste gia'"):
        identity.create_identity("pc", PW, kdf_params=FAST, directory=d)
    with pytest.raises(identity.IdentityError, match="passphrase vuota"):
        identity.create_identity("nuova", "", kdf_params=FAST, directory=d)
    (d / "scambiata.krgid").write_bytes((d / "pc.krgid").read_bytes())  # file copiato sotto un altro nome
    with pytest.raises(identity.IdentityError, match="contiene l'identita' 'pc'"):
        identity.load_identity("scambiata", PW, directory=d)
    other = identity.create_identity("b", PW, kdf_params=FAST, directory=d)
    (d / "pc.krgpub").write_bytes(other.to_bytes())  # pubblica incoerente
    with pytest.raises(identity.IdentityError, match="non corrisponde"):
        identity.load_identity("pc", PW, directory=d)


@pytest.mark.parametrize("name", ["", "../x", "a/b", "a\\b", ".nascosto", "-x", "a b", "x" * 65, "à", "a\x00b"])
def test_identity_name_validation(tmp_path: Path, name: str) -> None:
    with pytest.raises(identity.IdentityError, match="nome identita'"):
        identity.create_identity(name, PW, kdf_params=FAST, directory=tmp_path)
    assert not list(tmp_path.iterdir())


def test_identity_list_export_and_armor(tmp_path: Path) -> None:
    d = tmp_path / "ids"
    assert identity.list_identities(d) == []
    pk_a = identity.create_identity("alice", PW, kdf_params=FAST, directory=d)
    identity.create_identity("bob", PW, kdf_params=FAST, directory=d)
    items = identity.list_identities(d)
    assert [i.name for i in items] == ["alice", "bob"] and items[0].rid == pk_a.rid and not items[0].fido2
    assert identity.export_public("alice", directory=d) == pk_a.to_bytes()
    text = identity.export_public("alice", armor=True, directory=d).decode("utf-8")
    assert text.count("\n") == 43  # 42 righe di dati + riga di integrita'
    assert identity.parse_public(text) == pk_a  # glifi
    from kryptogram import glyphs

    ascii_text = glyphs.armor(pk_a.to_bytes(), "pk", ascii_mode=True)
    assert ascii_text.startswith("kgpk1of") and identity.parse_public(ascii_text) == pk_a
    (tmp_path / "k.txt").write_text(ascii_text, encoding="utf-8")
    assert identity.read_public_file(tmp_path / "k.txt") == pk_a
    (tmp_path / "k.krgpub").write_bytes(pk_a.to_bytes())
    assert identity.read_public_file(tmp_path / "k.krgpub") == pk_a
    with pytest.raises(identity.IdentityError):
        identity.parse_public(b"non una chiave")
    with pytest.raises(identity.IdentityError, match="non una chiave pubblica"):
        identity.parse_public(glyphs.armor(b"x" * 40, "share"))
    with pytest.raises(identity.IdentityError):
        identity.parse_public(pk_a.to_bytes()[:-1])
    assert "rid (SHA3-256)" in identity.describe_public(pk_a, ascii_mode=True)


def test_identity_with_fido2(tmp_path: Path) -> None:
    provider, params = fido_setup()
    d = tmp_path / "ids"
    pk = identity.create_identity("yk", PW, params, kdf_params=FAST, directory=d)
    assert identity.identity_uses_fido2("yk", directory=d)
    assert identity.list_identities(d)[0].fido2
    assert identity.load_identity("yk", PW, provider, directory=d).public_key() == pk
    with pytest.raises(EnvelopeError):
        identity.load_identity("yk", PW, directory=d)


def test_public_from_recovery_matches_recovery_keypair() -> None:
    secret = bytes(range(32))
    assert identity.public_from_recovery(secret) == kem.recovery_keypair(secret)[1]
    env = pack(recipients=[identity.public_from_recovery(secret)])
    assert unpack(env, identities=[kem.recovery_keypair(secret)[0]]).payload == b"ciao destinatari"


def test_public_from_recovery_rejects_passphrase_secret() -> None:
    """KI-2/KI-19: la cornice di 'recovery split --passphrase' non diventa mai una chiave pubblica di recupero."""
    from kryptogram import recovery

    frames = [recovery.encode_passphrase_secret(t) for t in ("ciao", "x" * 20, "parola segreta lunga " * 2, "é" * 30)]
    assert sorted({len(f) for f in frames}) == [16, 32, 64]  # tutte le misure della cornice
    for frame in frames:
        assert identity.is_passphrase_recovery_secret(frame)
        with pytest.raises(identity.IdentityError, match="passphrase") as info:
            identity.public_from_recovery(frame)
        assert frame.hex() not in str(info.value) and "ciao" not in str(info.value)  # nessun segreto nel messaggio
    # il percorso di decifratura resta invariato (compatibilita' con buste gia' create): kem non cambia
    sk, pk = kem.recovery_keypair(frames[0])
    assert sk.public_key() == pk


def test_public_from_recovery_accepts_high_entropy_secrets() -> None:
    import hashlib
    import secrets as pysecrets

    vector_secret = hashlib.sha256(b"KRYPTOGRAM-KRG4-RECIPIENTS-VECTORS-RECOVERY-SECRET").digest()  # come i vettori
    for secret in (vector_secret, bytes(range(16)), bytes(range(64)), pysecrets.token_bytes(32)):
        assert not identity.is_passphrase_recovery_secret(secret)
        assert identity.public_from_recovery(secret) == kem.recovery_keypair(secret)[1]
    # una cornice "rotta" (zeri finali sporchi) non e' una passphrase: resta un segreto binario
    from kryptogram import recovery

    dirty = bytearray(recovery.encode_passphrase_secret("ciao"))
    dirty[-1] = 1
    assert identity.public_from_recovery(bytes(dirty)) == kem.recovery_keypair(bytes(dirty))[1]


# --------------------------------------------------------------------------------------
# Vettori congelati
# --------------------------------------------------------------------------------------
def test_recipients_vectors_file() -> None:
    import importlib.util

    path = Path(__file__).resolve().parent / "vectors" / "make_krg4_recipients_vectors.py"
    spec = importlib.util.spec_from_file_location("make_krg4_recipients_vectors", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.check(mod.VECTORS_PATH) == []
    doc = json.loads(mod.VECTORS_PATH.read_text(encoding="utf-8"))
    assert {c["name"] for c in doc["cases"]} >= {"recipients-only-kdf0", "recipients-psk", "recipients-fido2"}
