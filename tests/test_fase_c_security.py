"""Fase C: revisione di sicurezza di KRG4 con destinatari (ordine dei controlli, anonimato, errori, segreti)."""

from __future__ import annotations

import io
import struct
from pathlib import Path
from typing import Any

import pytest

from kryptogram import identity, kem, pq
from kryptogram import v4 as kv4
from kryptogram.crypto import AuthenticationError, EnvelopeError, KDFParams, SignatureError
from kryptogram.fido2 import FakePrfProvider, Fido2EncryptParams

pytest.importorskip("cryptography")
FAST = KDFParams(8192, 1, 1)
PW = "passphrase-sicurezza-fase-c"
CHUNK = 4096


def _pack(payload: bytes = b"dati riservati", passphrase: str | None = None, **kw: Any) -> bytes:
    kw.setdefault("kdf_params", FAST)
    kw.setdefault("chunk_size", CHUNK)
    return kv4.pack_krg4(payload, passphrase, **kw)


def _run(env: bytes, passphrase: str | None = None, **kw: Any) -> kv4.V4Result:
    return kv4.decrypt_stream(io.BytesIO(env), io.BytesIO(), passphrase, **kw)


@pytest.fixture(scope="module")
def pair() -> tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]:
    return kem.generate()


@pytest.fixture
def no_work(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("KDF o decapsulation eseguita prima dei controlli strutturali/della firma")

    monkeypatch.setattr(kv4, "_argon2id", boom)
    monkeypatch.setattr(kem, "decapsulate", boom)


# --------------------------------------------------------------------------------------
# Ordine dei controlli
# --------------------------------------------------------------------------------------
def test_bad_signature_is_rejected_before_kdf_and_decapsulation(
    monkeypatch: pytest.MonkeyPatch, pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]
) -> None:
    sk, _ = pq.generate_keypair()
    env = bytearray(_pack(passphrase=PW, recipients=[pair[1]], signing_key=sk))  # destinatari + PASS_SLOT + firma
    boom = pytest.fail
    monkeypatch.setattr(kv4, "_argon2id", boom)
    monkeypatch.setattr(kem, "decapsulate", boom)
    env[-7] ^= 0x01  # firma alterata
    with pytest.raises(SignatureError):
        _run(bytes(env), PW, identities=[pair[0]])
    with pytest.raises(SignatureError):
        _run(bytes(env), PW)


def test_signer_policy_precedes_kdf_and_decapsulation(
    monkeypatch: pytest.MonkeyPatch, pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]
) -> None:
    sk, _ = pq.generate_keypair()
    signed = _pack(passphrase=PW, recipients=[pair[1]], signing_key=sk)
    unsigned = _pack(passphrase=PW, recipients=[pair[1]])
    other = pq.generate_keypair()[1]
    boom = pytest.fail
    monkeypatch.setattr(kv4, "_argon2id", boom)
    monkeypatch.setattr(kem, "decapsulate", boom)
    with pytest.raises(Exception, match="[Ff]irmatario"):
        _run(signed, PW, identities=[pair[0]], expected_signer=other)
    with pytest.raises(Exception, match="[Ff]irma"):
        _run(unsigned, PW, identities=[pair[0]], require_signature=True)


def _layout_breaking_cuts(env: bytes) -> list[bytes]:
    info = kv4.inspect_header(env[: kv4.FIXED_HEADER_LEN + struct.unpack_from(">I", env, 54)[0]])
    full = info.chunk_size + kv4.SS_ABYTES
    return [env[: info.prefix_len + 5],  # nessun blocco intero
            env[: info.prefix_len + full + 10],  # ultimo blocco piu' corto del tag
            env[: info.prefix_len - 3]]  # troncata dentro l'intestazione dello stream


def test_incoherent_size_rejected_before_kdf_and_decapsulation(
    monkeypatch: pytest.MonkeyPatch, pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]
) -> None:
    env = _pack(b"x" * 3 * CHUNK, passphrase=PW, recipients=[pair[1]])
    boom = pytest.fail
    monkeypatch.setattr(kv4, "_argon2id", boom)
    monkeypatch.setattr(kem, "decapsulate", boom)
    cuts = _layout_breaking_cuts(env)
    assert len(cuts) == 3
    for cut in cuts:
        with pytest.raises(EnvelopeError):
            _run(cut, PW, identities=[pair[0]])


def test_cli_rejects_incoherent_envelope_before_asking_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]
) -> None:
    import kryptogram.cli as kg_cli

    env = _pack(b"x" * 3 * CHUNK, recipients=[pair[1]])
    f = tmp_path / "t.krg"
    out = tmp_path / "o.txt"
    monkeypatch.setenv("KRYPTOGRAM_CONFIG_DIR", str(tmp_path / "cfg"))
    identity.create_identity("pc", PW, kdf_params=FAST)
    monkeypatch.setattr(kg_cli, "_read_secret_line", lambda *a, **k: pytest.fail("segreto richiesto"))
    monkeypatch.setattr(kg_cli, "_collect_recovery_secret", lambda *a, **k: pytest.fail("quote richieste"))
    monkeypatch.setattr(identity, "load_identity", lambda *a, **k: pytest.fail("identita' sbloccata"))
    for cut in _layout_breaking_cuts(env):
        f.write_bytes(cut)
        assert kg_cli.main(["decrypt", "--in", str(f), "--out", str(out), "--identity", "pc"]) == 1
        assert kg_cli.main(["decrypt", "--in", str(f), "--out", str(out), "--recovery"]) == 1
        assert not out.exists() and not Path(f"{out}.partial").exists()


# --------------------------------------------------------------------------------------
# Anonimato: nessun identificativo del destinatario nella busta
# --------------------------------------------------------------------------------------
def test_envelope_contains_no_recipient_identifier(pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]) -> None:
    pk = pair[1]
    env = _pack(recipients=[pk, kem.generate()[1]])
    for needle in (pk.rid, pk.to_bytes(), pk.ek_pq[:64], pk.ek_t, pk.ek_pq[-64:], pk.ek_t[:49]):
        assert needle not in env
    from hashlib import sha3_256

    assert sha3_256(pk.to_bytes()).digest() not in env
    # nessun campo "kem_suite||ek" ne' hash di chiave pubblica: la parte pubblica non e' stabile tra due buste
    env2 = _pack(recipients=[pk])
    a = kv4.inspect_header(env[: kv4.FIXED_HEADER_LEN + struct.unpack_from(">I", env, 54)[0]])
    b = kv4.inspect_header(env2[: kv4.FIXED_HEADER_LEN + struct.unpack_from(">I", env2, 54)[0]])
    assert a.recipients[0].ct != b.recipients[0].ct and a.recipients[0].wrapped_dek != b.recipients[0].wrapped_dek


# --------------------------------------------------------------------------------------
# Errori uniformi
# --------------------------------------------------------------------------------------
def test_fido2_failure_in_recipient_envelope_has_uniform_message(
    pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey],
) -> None:
    provider = FakePrfProvider(b"\x07" * 32)
    params = Fido2EncryptParams(provider, [provider.enroll("kryptogram.local", "chiave")])
    env = _pack(passphrase=PW, recipients=[pair[1]], fido2=params)
    messages = set()
    with pytest.raises(AuthenticationError) as e1:
        _run(env, "passphrase-errata", prf_provider=provider)
    messages.add(str(e1.value))
    with pytest.raises(AuthenticationError) as e2:
        _run(env, identities=[kem.generate()[0]])
    messages.add(str(e2.value))
    other = _pack(recipients=[pair[1]])
    with pytest.raises(AuthenticationError) as e3:
        _run(other, identities=[kem.generate()[0]])
    messages.add(str(e3.value))
    assert len(messages) == 1 and "slot" not in messages.pop().lower()


# --------------------------------------------------------------------------------------
# Segreti in memoria e su disco
# --------------------------------------------------------------------------------------
def test_secret_key_is_bytearray_and_wipes() -> None:
    sk, pk = kem.generate()
    assert isinstance(sk.seed_pq, bytearray) and isinstance(sk.scalar, bytearray)
    seed_ref, scalar_ref = sk.seed_pq, sk.scalar  # lo stesso buffer che l'oggetto usa
    env = _pack(recipients=[pk])
    assert kv4.unpack_krg4(env, identities=[sk]).payload == b"dati riservati"
    sk.wipe()
    assert sk.wiped and not any(seed_ref) and not any(scalar_ref)
    sk.wipe()  # idempotente
    for op in (sk.to_bytes, sk.public_key, lambda: kem.decapsulate(sk, bytes(kem.CT_LEN))):
        with pytest.raises(kem.KemError, match="azzerata"):
            op()
    assert "azzerata" not in repr(sk) and seed_ref.hex() not in repr(sk)


def test_secret_key_context_manager_and_equality() -> None:
    sk, pk = kem.generate()
    twin = kem.RecipientSecretKey.from_bytes(sk.to_bytes())
    assert sk == twin
    with twin as inner:
        assert inner.public_key() == pk
    assert twin.wiped and not sk.wiped
    with pytest.raises(TypeError):
        hash(sk)


def test_load_identity_returns_usable_key_and_wipes_on_mismatch(tmp_path: Path) -> None:
    d = tmp_path / "ids"
    pk = identity.create_identity("a", PW, kdf_params=FAST, directory=d)
    sk = identity.load_identity("a", PW, directory=d)
    assert sk.public_key() == pk and isinstance(sk.seed_pq, bytearray)
    sk.wipe()
    # .krgpub incoerente: rifiutata
    (d / "a.krgpub").write_bytes(kem.generate()[1].to_bytes())
    with pytest.raises(identity.IdentityError, match="non corrisponde"):
        identity.load_identity("a", PW, directory=d)


def test_create_identity_failure_leaves_no_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    d = tmp_path / "ids"

    def fail(*_a: Any, **_k: Any) -> Any:
        raise OSError("disco pieno")

    monkeypatch.setattr(kv4, "encrypt_stream", fail)
    with pytest.raises(OSError):
        identity.create_identity("b", PW, kdf_params=FAST, directory=d)
    assert not d.exists() or list(d.iterdir()) == []
    monkeypatch.undo()
    # fallisce la scrittura della chiave pubblica: la chiave segreta gia' scritta viene rimossa
    real = identity._write_new

    def write_new(path: Path, data: bytes, mode: int) -> None:
        if path.suffix == identity.KRGPUB_SUFFIX:
            raise OSError("non scrivibile")
        real(path, data, mode)

    monkeypatch.setattr(identity, "_write_new", write_new)
    with pytest.raises(OSError):
        identity.create_identity("c", PW, kdf_params=FAST, directory=d)
    assert [p.name for p in d.iterdir()] == []


def test_partial_symlink_is_not_followed(tmp_path):
    """Un .partial che e' un symlink verso un altro file non deve far scrivere su quel file."""
    import os
    import sys

    import pytest

    from kryptogram import v4

    if sys.platform.startswith("win"):
        pytest.skip("symlink non garantiti su Windows")
    victim = tmp_path / "vittima.txt"
    victim.write_bytes(b"intatto")
    final = tmp_path / "out.krg"
    os.symlink(victim, tmp_path / "out.krg.partial")
    with v4.atomic_write(final) as dst:
        dst.write(b"nuovo")
    assert victim.read_bytes() == b"intatto"
    assert final.read_bytes() == b"nuovo"
