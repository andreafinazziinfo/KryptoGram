"""KI-5: i buffer modificabili che ospitano segreti sono azzerati dopo l'uso, anche in caso di errore.

Si controllano solo i ``bytearray`` posseduti da KryptoGram, mai la memoria del processo: le copie ``bytes`` create da
PyNaCl, argon2-cffi e hashlib non sono azzerabili (limite dichiarato in ``SECURITY.md``).
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest

from kryptogram import _memory, identity, kem, pq
from kryptogram import cli as kg_cli
from kryptogram import crypto as nc
from kryptogram import v4 as kv4
from kryptogram.crypto import KDFParams

FAST = KDFParams(8192, 1, 1)
PW = "passphrase-memoria"


class _JoinSpy:
    """Registra i buffer restituiti da ``join_secret`` e il loro contenuto al momento della creazione."""

    def __init__(self) -> None:
        self.seen: list[tuple[bytearray, bytes]] = []

    def __call__(self, *parts: bytes | bytearray) -> bytearray:
        buf = _memory.join_secret(*parts)
        self.seen.append((buf, bytes(buf)))
        return buf

    def assert_wiped(self) -> None:
        assert self.seen
        for buf, before in self.seen:
            assert any(before) and buf == bytes(len(before))


# --- Funzioni di supporto ---------------------------------------------------------------------------------------------
def test_wipe_in_place_even_with_open_views() -> None:
    buf = bytearray(b"segreto")
    with memoryview(buf)[2:4] as view:
        _memory.wipe(buf)
        assert bytes(view) == b"\x00\x00"
    assert buf == bytes(7)
    empty = bytearray()
    _memory.wipe(empty)
    assert empty == b""


@pytest.mark.parametrize("value", [b"segreto", "segreto", memoryview(b"segreto")])
def test_wipe_refuses_what_it_cannot_zero(value: Any) -> None:
    with pytest.raises(TypeError):
        _memory.wipe(value)


def test_wipe_bytesio() -> None:
    buf = io.BytesIO()
    buf.write(b"segreto")
    _memory.wipe_bytesio(buf)
    assert buf.getvalue() == bytes(7)
    buf.close()
    _memory.wipe_bytesio(buf)  # gia' chiuso: nessun errore


def test_join_secret() -> None:
    out = _memory.join_secret(b"ab", bytearray(b"cd"), b"", b"e")
    assert isinstance(out, bytearray) and out == b"abcde"
    assert _memory.join_secret() == b""


def test_memory_reader_returns_views_of_the_same_buffer() -> None:
    buf = bytearray(b"0123456789")
    reader = _memory.MemoryReader(memoryview(buf))
    first = reader.read(4)
    assert first == b"0123" and first.obj is buf
    assert reader.tell() == 4 and reader.read() == b"456789" and not reader.read(1)
    assert reader.seek(-2, io.SEEK_END) == 8 and reader.read(100) == b"89"
    _memory.wipe(buf)
    assert first == bytes(4)
    reader.close()
    for op in (reader.read, lambda: reader.seek(0)):
        with pytest.raises(ValueError, match="chiuso"):
            op()


# --- Derivazioni ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("fail", [False, True])
@pytest.mark.parametrize("which", ["nxs3-slot", "krg4-slot", "krg4-recipient"])
def test_concatenated_key_material_is_wiped(which: str, fail: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    a, b, salt = b"\x11" * 32, b"\x22" * 32, b"\x33" * 32
    module: Any = nc if which == "nxs3-slot" else kv4
    hkdf_name = "hkdf_sha256" if which == "nxs3-slot" else "hkdf_sha512"
    hkdf = getattr(module, hkdf_name)
    if which == "krg4-recipient":
        expected = hkdf(a + b, salt, kv4.KEY_INFO_RECIPIENT + b"ct", 32)

        def derive() -> bytes:
            return kv4._recipient_key(a, b, salt, b"ct")
    else:
        info = nc.FIDO2_SLOT_INFO if which == "nxs3-slot" else kv4.KEY_INFO_SLOT
        expected = hkdf(a + b, salt, info + b"rp" + b"cred", 32)

        def derive() -> bytes:
            return bytes(module._slot_key(a, b, salt, b"rp", b"cred"))

    spy = _JoinSpy()
    monkeypatch.setattr(module, "join_secret", spy)
    if fail:
        def boom(*_a: Any, **_k: Any) -> bytes:
            raise RuntimeError("guasto")

        monkeypatch.setattr(module, hkdf_name, boom)
        with pytest.raises(RuntimeError):
            derive()
    else:
        assert derive() == expected
    assert spy.seen[0][1] == a + b
    spy.assert_wiped()


# --- Flusso in chiaro -------------------------------------------------------------------------------------------------
def test_plain_blocks_do_not_leave_plaintext_in_the_work_buffer() -> None:
    data = bytes(range(1, 251)) * 40
    gen = kv4._plain_blocks(io.BytesIO(data), len(data), b"HEAD", 12288, 4096)
    blocks = []
    for block in gen:
        assert isinstance(block, bytes)
        buf = gen.gi_frame.f_locals["buf"]  # type: ignore[attr-defined]
        assert isinstance(buf, bytearray) and not any(buf)
        blocks.append(block)
    assert b"".join(blocks) == (b"HEAD" + data).ljust(12288, b"\x00")


def test_meta_buffer_is_wiped_even_if_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bytearray] = []
    real = kv4._parse_meta

    def spy(raw: Any) -> dict[str, Any]:
        seen.append(raw)
        return real(raw)

    wiped: list[bytes] = []

    def wipe(buf: bytearray) -> None:
        _memory.wipe(buf)
        wiped.append(bytes(buf))

    monkeypatch.setattr(kv4, "_parse_meta", spy)
    monkeypatch.setattr(kv4, "wipe", wipe)
    raw = b'{"v":4,"size":0,"orig":"testo segreto"}'
    parser = kv4._PlainParser(4096, io.BytesIO(), None)
    parser.feed(len(raw).to_bytes(4, "big") + raw)
    assert parser.meta is not None and parser.meta["orig"] == "testo segreto"
    assert isinstance(seen[0], bytearray) and wiped == [bytes(len(raw))]
    bad = kv4._PlainParser(4096, io.BytesIO(), None)
    with pytest.raises(nc.EnvelopeError):
        bad.feed((7).to_bytes(4, "big") + b"segreto")
    assert wiped[-1] == bytes(7) and seen[-1] == bytes(7)


def test_partial_meta_buffer_is_wiped_if_the_stream_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    env = bytearray(kv4.pack_krg4(b"x", PW, kdf_params=FAST, chunk_size=4096, lossless_orig_text="segreto" * 2000))
    parsers: list[Any] = []
    before: list[bytes] = []

    class Spy(kv4._PlainParser):
        def __init__(self, *a: Any) -> None:
            super().__init__(*a)
            parsers.append(self)

        def close(self) -> None:
            before.append(bytes(self._buf))
            super().close()

    monkeypatch.setattr(kv4, "_PlainParser", Spy)
    env[kv4.FIXED_HEADER_LEN + kv4.SS_HEADER_LEN + 2 * (4096 + kv4.SS_ABYTES)] ^= 1  # terzo blocco alterato
    with pytest.raises(nc.AuthenticationError):
        kv4.unpack_krg4(bytes(env), PW)
    assert b"segreto" in before[0] and parsers[0]._buf == bytes(len(before[0]))


def test_unpack_krg4_wipes_partial_plaintext_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b"\xab" * 20000
    env = bytearray(kv4.pack_krg4(payload, PW, kdf_params=FAST, chunk_size=4096))
    env[-1] ^= 1  # solo l'ultimo blocco e' alterato: i precedenti sono gia' stati scritti
    outs: list[io.BytesIO] = []
    before: list[bytes] = []
    real = kv4.decrypt_stream

    def spy(src: Any, dst: Any, *a: Any, **k: Any) -> Any:
        outs.append(dst)
        try:
            return real(src, dst, *a, **k)
        finally:
            before.append(dst.getvalue())

    monkeypatch.setattr(kv4, "decrypt_stream", spy)
    with pytest.raises(nc.AuthenticationError):
        kv4.unpack_krg4(bytes(env), PW)
    assert any(before[0]) and outs[0].getvalue() == bytes(len(before[0]))


# --- Chiavi di identita' e di recupero --------------------------------------------------------------------------------
@pytest.mark.parametrize("fail", [False, True])
def test_create_identity_wipes_encoded_secret_key(
    fail: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("cryptography")
    seen: list[tuple[bytearray, bytes]] = []
    keys: list[kem.RecipientSecretKey] = []
    real_encrypt, real_generate = kv4.encrypt_stream, kem.generate

    def generate() -> Any:
        pair = real_generate()
        keys.append(pair[0])
        return pair

    def encrypt(src: Any, *a: Any, **k: Any) -> int:
        seen.append((src._view.obj, bytes(src._view)))
        if fail:
            raise RuntimeError("guasto")
        return real_encrypt(src, *a, **k)

    monkeypatch.setattr(kem, "generate", generate)
    monkeypatch.setattr(kv4, "encrypt_stream", encrypt)
    if fail:
        with pytest.raises(RuntimeError):
            identity.create_identity("a", PW, kdf_params=FAST, directory=tmp_path)
    else:
        pk = identity.create_identity("a", PW, kdf_params=FAST, directory=tmp_path)
        with identity.load_identity("a", PW, directory=tmp_path) as sk:
            assert sk.public_key() == pk and sk.to_bytes() == seen[0][1]
    buf, before = seen[0]
    assert isinstance(buf, bytearray) and len(before) == kem.SECRET_KEY_LEN and any(before[1:])
    assert buf == bytes(len(before)) and keys[0].wiped


def test_load_identity_wipes_decrypted_buffer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    identity.create_identity("a", PW, kdf_params=FAST, directory=tmp_path)
    outs: list[io.BytesIO] = []
    real = kv4.decrypt_stream

    def spy(src: Any, dst: Any, *a: Any, **k: Any) -> Any:
        outs.append(dst)
        return real(src, dst, *a, **k)

    monkeypatch.setattr(kv4, "decrypt_stream", spy)
    with identity.load_identity("a", PW, directory=tmp_path) as sk:
        assert any(sk.seed_pq)
    assert outs[0].getvalue() == bytes(kem.SECRET_KEY_LEN)


def test_secret_key_from_bytes_wipes_temporaries_and_copies_input(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = bytearray(b"\x01" + b"\x07" * 64 + b"\x01" * 48)
    wiped: list[bytearray] = []

    def spy(buf: bytearray) -> None:
        _memory.wipe(buf)
        wiped.append(buf)

    monkeypatch.setattr(kem, "wipe", spy)
    sk = kem.RecipientSecretKey.from_bytes(raw)
    assert [len(b) for b in wiped] == [64, 48] and not any(any(b) for b in wiped)
    assert sk.to_bytes() == raw == sk._to_bytearray()  # la chiave ha copie proprie, l'input non e' toccato
    with pytest.raises(kem.KemError):  # scalare 0: le copie temporanee sono azzerate anche su errore
        kem.RecipientSecretKey.from_bytes(b"\x01" + b"\x07" * 64 + bytes(48))
    assert len(wiped) == 4 and not any(wiped[2])
    sk.wipe()
    with pytest.raises(kem.KemError, match="azzerata"):
        sk._to_bytearray()


def test_public_from_recovery_wipes_derived_secret_key(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    keys: list[kem.RecipientSecretKey] = []
    real = kem.recovery_keypair

    def spy(secret: Any) -> Any:
        assert isinstance(secret, bytearray)  # nessuna conversione in bytes lungo il percorso
        pair = real(secret)
        keys.append(pair[0])
        return pair

    monkeypatch.setattr(kem, "recovery_keypair", spy)
    secret = bytearray(range(32))
    assert identity.public_from_recovery(secret) == real(bytes(range(32)))[1]
    assert keys[0].wiped and secret == bytes(range(32))  # il segreto resta del chiamante, che lo azzera


def test_secret_key_is_wiped_if_public_key_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    keys: list[kem.RecipientSecretKey] = []

    def boom(self: kem.RecipientSecretKey) -> Any:
        keys.append(self)
        raise RuntimeError("guasto")

    monkeypatch.setattr(kem.RecipientSecretKey, "public_key", boom)
    with pytest.raises(RuntimeError):
        kem.generate()
    with pytest.raises(RuntimeError):
        kem.recovery_keypair(bytes(range(32)))
    assert len(keys) == 2 and all(k.wiped for k in keys)


@pytest.mark.parametrize("fail", [False, True])
def test_cli_from_recovery_wipes_combined_secret(
    fail: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip("cryptography")
    secret = bytearray(range(32))
    monkeypatch.setattr(kg_cli, "_collect_recovery_secret", lambda _args: secret)
    if fail:
        def refuse(_secret: Any) -> Any:
            raise identity.IdentityError("rifiutato")

        monkeypatch.setattr(identity, "public_from_recovery", refuse)
    code = kg_cli.main(["identity", "from-recovery", "--out", str(tmp_path / "r.krgpub")])
    assert code == (1 if fail else 0), capsys.readouterr()
    assert secret == bytes(32)


# --- Niente segreti nelle rappresentazioni ----------------------------------------------------------------------------
def test_secret_values_are_not_in_repr() -> None:
    seed, scalar = b"\x41" * 32, b"\x42" * 48
    text = repr(pq.CompositeSecretKey(seed, scalar))
    assert "AAAA" not in text and "BBBB" not in text and "CompositeSecretKey" in text
    assert "AAAA" not in repr(kv4._PendingSlot(b"rp", b"c", b"p", b"n", seed))
    assert "AAAA" not in repr(kv4._Opened(seed, "passphrase"))
