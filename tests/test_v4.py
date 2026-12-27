"""Test del formato KRG4 (docs/spec-krg4.md): primitive, streaming, TLV, manomissioni, FIDO2, firma, CLI."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import random
import stat
import struct
import subprocess
import sys
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from kryptogram import pq
from kryptogram import v4 as kv4
from kryptogram.crypto import (
    AuthenticationError,
    DecryptResult,
    EnvelopeError,
    KDFParams,
    SignatureError,
    pack_nxs3_envelope,
)
from kryptogram.fido2 import FakePrfProvider, Fido2EncryptParams, Fido2NoDeviceError
from kryptogram.v4 import decrypt_file, decrypt_stream, encrypt_file, encrypt_stream, pack_krg4, padme, unpack_krg4

ROOT = Path(__file__).resolve().parent.parent
FAST = KDFParams(8192, 1, 1)
PW = "passphrase-krg4-test"
HEADER = kv4.FIXED_HEADER_LEN
SS = kv4.SS_HEADER_LEN
CHUNK = 4096
GENERIC = "Autenticazione fallita: passphrase errata o busta alterata"


_REAL_ARGON2 = kv4._argon2id


def pack(payload: bytes = b"ciao", **kw: Any) -> bytes:
    kw.setdefault("kdf_params", FAST)
    kw.setdefault("chunk_size", CHUNK)
    current = kv4._argon2id
    if getattr(current, "blocked", False):  # fixture no_kdf: la cifratura di prova usa comunque Argon2 vera
        kv4._argon2id = _REAL_ARGON2  # type: ignore[assignment]
    try:
        return pack_krg4(payload, kw.pop("passphrase", PW), **kw)
    finally:
        kv4._argon2id = current  # type: ignore[assignment]


def unpack(env: bytes, passphrase: str = PW, **kw: Any) -> DecryptResult:
    return unpack_krg4(env, passphrase, **kw)


def rejects(env: bytes, exc: type[Exception] = EnvelopeError, match: str | None = None, **kw: Any) -> Exception:
    with pytest.raises(exc, match=match) as info:
        unpack(env, **kw)
    return info.value


COMMIT_TLV = 6 + kv4.KEY_COMMIT_LEN  # TLV KEY_COMMIT: sempre presente, sempre ultimo (AUD-10)


def ext_len(env: bytes) -> int:
    return int(struct.unpack_from(">I", env, 54)[0])


def prefix_len(env: bytes) -> int:
    return HEADER + ext_len(env) + SS


@pytest.fixture(scope="module")
def keypair() -> tuple[pq.CompositeSecretKey, pq.CompositePublicKey]:
    return pq.generate_keypair()


@pytest.fixture(scope="module")
def other_keypair() -> tuple[pq.CompositeSecretKey, pq.CompositePublicKey]:
    return pq.generate_keypair()


@pytest.fixture
def no_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fa fallire la KDF: dimostra che un rifiuto avviene PRIMA di Argon2."""

    def boom(*_a: Any, **_k: Any) -> bytes:
        raise AssertionError("la KDF non doveva essere eseguita")

    boom.blocked = True  # type: ignore[attr-defined]
    monkeypatch.setattr(kv4, "_argon2id", boom)


# --------------------------------------------------------------------------------------
# Primitive
# --------------------------------------------------------------------------------------
def test_hkdf_sha512_matches_cryptography() -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    rng = random.Random(5869)
    for length in (1, 32, 63, 64, 65, 100, 255 * 64):
        ikm, salt, info = (rng.randbytes(rng.randrange(1, 90)) for _ in range(3))
        ref = HKDF(algorithm=hashes.SHA512(), length=length, salt=salt, info=info).derive(ikm)
        assert kv4.hkdf_sha512(ikm, salt, info, length) == ref
    ref = HKDF(algorithm=hashes.SHA512(), length=48, salt=None, info=b"").derive(b"k")
    assert kv4.hkdf_sha512(b"k", b"", b"", 48) == ref  # salt vuoto = 64 zeri (RFC 5869, 2.2)
    for bad in (0, 255 * 64 + 1):
        with pytest.raises(ValueError):
            kv4.hkdf_sha512(b"k", b"s", b"i", bad)


def _padme_reference(length: int) -> int:
    """Implementazione indipendente (log2 in virgola mobile) dell'algoritmo di Padme del paper PURBs."""
    if length < 2:
        return length
    e = math.floor(math.log2(length))
    s = math.floor(math.log2(e)) + 1
    last_bits = e - s
    bit_mask = (1 << last_bits) - 1
    return (length + bit_mask) & ~bit_mask


def test_padme_known_values() -> None:
    known = {0: 0, 1: 1, 2: 2, 3: 3, 8: 8, 9: 10, 10: 10, 11: 12, 17: 18, 100: 104, 255: 256, 1000: 1024,
             1024: 1024, 1025: 1088, 5000: 5120, 8192: 8192, 8193: 8704, 1_000_000: 1_015_808}
    for length, expected in known.items():
        assert padme(length) == expected, length
    with pytest.raises(ValueError):
        padme(-1)


def test_padme_matches_reference_and_overhead_bound() -> None:
    for length in range(0, 20000):
        assert padme(length) == _padme_reference(length)
    rng = random.Random(1)
    sample = [rng.randrange(1, 2**44) for _ in range(5000)]
    for length in sample:
        padded = padme(length)
        assert padded == _padme_reference(length) and padded >= length
    # costo massimo: <= 12% per L >= 2^10 (paper PURBs); decresce con L
    for length in [*range(1024, 70000, 7), *sample]:
        if length >= 1024:
            assert (padme(length) - length) / length <= 0.12 + 1e-12, length
    assert all((padme(n) - n) / n <= 0.04 for n in sample if n >= 2**20)
    assert all(padme(a) <= padme(b) for a, b in zip(range(5000), range(1, 5001), strict=True))


# --------------------------------------------------------------------------------------
# Roundtrip e struttura
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("size", [0, 1, 17, 4000, 4096, 4097, 9000, 20000, 33333])
def test_roundtrip_sizes_chunked(size: int) -> None:
    payload = random.Random(size).randbytes(size)
    env = pack(payload, timestamp=1780000000)
    res = unpack(env)
    assert res.payload == payload and res.format == "KRG4" and not res.signed
    assert res.metadata["size"] == size and res.metadata["v"] == 4 and res.metadata["ts"] == 1780000000
    assert res.metadata["p"] == "custom" and "name" not in res.metadata
    # layout: tutti i blocchi pieni tranne l'ultimo; P = max(min_pad, padme(L))
    meta_len = len(json.dumps(res.metadata, separators=(",", ":"), ensure_ascii=False).encode())
    total = max(4096, padme(4 + meta_len + size))
    n_chunks = -(-total // CHUNK)
    assert len(env) == prefix_len(env) + total + 17 * n_chunks


def test_exact_chunk_boundary_paddings() -> None:
    """P multiplo esatto di chunk_size (ultimo blocco pieno) e P = multiplo + resto minimo."""
    found: set[str] = set()
    for chunk, min_pad in ((4096, 4096), (4096, 8192)):
        for size in range(0, 9000):
            env = pack(bytes(size), timestamp=None, chunk_size=chunk, min_pad=min_pad)
            total = len(env) - prefix_len(env) - 17 * (-(-(len(env) - prefix_len(env)) // (chunk + 17)))
            if total % chunk == 0:
                found.add("full")
            elif total % chunk < 600:
                found.add("short-last")
            if size in (0, 4096 - 4 - 26, 8192 - 4 - 28, 8193, 8190):
                assert unpack(env).payload == bytes(size)
            if len(found) == 2 and size > 8200:
                break
    assert found == {"full", "short-last"}


def test_empty_payload_with_name_and_orig_unicode() -> None:
    text = "Perché l'È così? 日本語 🔐"
    env = pack(text.encode(), name="relazione à.txt", lossless_orig_text=text)
    res = unpack(env)
    assert res.metadata["name"] == "relazione à.txt" and res.metadata["orig"] == text and res.payload == text.encode()
    assert list(res.metadata) == ["v", "size", "name", "ts", "p", "orig"]


def test_profile_tag_and_min_pad() -> None:
    assert unpack(pack(kdf_params=FAST)).metadata["p"] == "custom"
    with pytest.raises(ValueError):
        pack(min_pad=100)
    with pytest.raises(ValueError):
        pack(min_pad=3000)
    big = pack(b"x", min_pad=65536, chunk_size=65536)
    assert len(big) - prefix_len(big) - 17 == 65536


def test_envelopes_are_unique_and_header_fields() -> None:
    a, b = pack(), pack()
    assert a != b and a[HEADER - 40 : HEADER - 8] != b[HEADER - 40 : HEADER - 8]  # salt casuale
    assert a[:4] == b"KRG4" and a[4] == 4 and a[5] == 0 and struct.unpack_from(">H", a, 6)[0] == 1 and a[8] == 1
    assert struct.unpack_from(">I", a, 50)[0] == CHUNK and ext_len(a) == COMMIT_TLV


def test_invalid_arguments() -> None:
    with pytest.raises(ValueError, match="Passphrase vuota"):
        pack_krg4(b"x", "", kdf_params=FAST)
    for chunk in (1024, 5000, 2**25, 0):
        with pytest.raises(ValueError, match="chunk_size"):
            pack(chunk_size=chunk)
    with pytest.raises(ValueError):
        pack(kdf_params=KDFParams(1, 1, 1))
    with pytest.raises(ValueError, match="name"):
        pack(name="")
    with pytest.raises(ValueError, match="metadati troppo grandi"):
        pack(name="x" * 70000)
    with pytest.raises(ValueError, match="Passphrase vuota"):
        unpack(pack(), "")


def test_source_length_mismatch_detected() -> None:
    for declared in (10, 6):
        out = io.BytesIO()
        with pytest.raises(ValueError, match="sorgente"):
            encrypt_stream(io.BytesIO(b"x" * 8), declared, out, PW, kdf_params=FAST)


# --------------------------------------------------------------------------------------
# Streaming e memoria
# --------------------------------------------------------------------------------------
class GuardedReader:
    """File object che rifiuta letture piu' grandi di ``limit`` e traccia il massimo."""

    def __init__(self, fh: Any, limit: int) -> None:
        self._fh, self.limit, self.max_read, self.total = fh, limit, 0, 0

    def read(self, n: int = -1) -> bytes:
        assert 0 <= n <= self.limit, f"lettura di {n} byte oltre il limite {self.limit}"
        self.max_read = max(self.max_read, n)
        data = self._fh.read(n)
        self.total += len(data)
        return bytes(data)

    def seek(self, *a: Any) -> int:
        return int(self._fh.seek(*a))

    def tell(self) -> int:
        return int(self._fh.tell())

    def close(self) -> None:
        self._fh.close()


class GuardedWriter:
    def __init__(self, fh: Any, limit: int) -> None:
        self._fh, self.limit, self.max_write = fh, limit, 0

    def write(self, data: bytes) -> int:
        assert len(data) <= self.limit, f"scrittura di {len(data)} byte oltre il limite {self.limit}"
        self.max_write = max(self.max_write, len(data))
        return int(self._fh.write(data))


def _make_file(path: Path, size: int) -> bytes:
    """File pseudo-casuale; restituisce lo sha256 (non il contenuto)."""
    rng = random.Random(size)
    h = hashlib.sha256()
    with path.open("wb") as fh:
        left = size
        while left:
            block = rng.randbytes(min(left, 1 << 18))
            fh.write(block)
            h.update(block)
            left -= len(block)
    return h.digest()


@pytest.mark.parametrize("signed", [False, True])
def test_five_megabytes_streamed_never_whole_in_memory(
    tmp_path: Path, keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], signed: bool
) -> None:
    chunk = 65536
    src, enc, dec = tmp_path / "in.bin", tmp_path / "e.krg", tmp_path / "o.bin"
    size = 5 * 1024 * 1024 + 123
    digest = _make_file(src, size)
    sk, pk = keypair
    limit = 2 * chunk
    tracemalloc.start()
    try:
        with src.open("rb") as fin, enc.open("wb") as fout:
            reader, writer = GuardedReader(fin, limit), GuardedWriter(fout, limit)
            encrypt_stream(reader, size, writer, PW, kdf_params=FAST, chunk_size=chunk,  # type: ignore[arg-type]
                           signing_key=sk if signed else None)
        assert reader.total == size + 1 or reader.total == size  # +0: il controllo di fine legge 1 byte (EOF)
        _, peak_enc = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        with enc.open("rb") as fin, dec.open("wb") as fout:
            reader, writer = GuardedReader(fin, limit), GuardedWriter(fout, limit)
            res = decrypt_stream(reader, writer, PW, expected_signer=pk if signed else None)  # type: ignore[arg-type]
        _, peak_dec = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert res.meta["size"] == size and res.signed is signed
    assert hashlib.sha256(dec.read_bytes()).digest() == digest
    assert peak_enc < 1.5 * 1024 * 1024 and peak_dec < 1.5 * 1024 * 1024, (peak_enc, peak_dec)
    assert reader.max_read <= chunk + 17
    # il file e' piu' grande della soglia di memoria: la prova ha senso
    assert enc.stat().st_size > 5 * 1024 * 1024


def test_decrypt_requires_seekable_source() -> None:
    class Pipe:
        def read(self, n: int = -1) -> bytes:
            return b""

        def seek(self, *_a: Any) -> int:
            raise OSError("non ricercabile")

    with pytest.raises(ValueError, match="seekable"):
        decrypt_stream(Pipe(), io.BytesIO(), PW)  # type: ignore[arg-type]


def test_streaming_matches_bytes_api(tmp_path: Path) -> None:
    payload = random.Random(3).randbytes(50000)
    p = tmp_path / "e.krg"
    p.write_bytes(pack(payload))
    out = io.BytesIO()
    res = decrypt_stream(p, out, PW)
    assert out.getvalue() == payload and res.meta["size"] == 50000
    assert res.signature_strength is pq.SignatureStrength.NONE and res.fido2_cred_id is None


# --------------------------------------------------------------------------------------
# Intestazione, limiti, TLV (tutto prima della KDF)
# --------------------------------------------------------------------------------------
def craft(
    *, magic: bytes = b"KRG4", version: int = 4, flags: int = 0, suite: int = 1, kdf_id: int = 1, par: int = 1,
    m: int = 8192, t: int = 1, chunk: int = 4096, ext: bytes = b"", declared_ext: int | None = None,
    body: int = 18, salt: bytes = bytes(32),
) -> bytes:
    header = struct.pack(">4sBBHBBII32sII", magic, version, flags, suite, kdf_id, par, m, t, salt, chunk,
                         len(ext) if declared_ext is None else declared_ext)
    return header + ext + bytes(SS) + bytes(body)


def tlv(tlv_type: int, value: bytes) -> bytes:
    return struct.pack(">HI", tlv_type, len(value)) + value


@pytest.mark.parametrize(
    ("kw", "match"),
    [
        ({"magic": b"KRG3"}, "Magic"),
        ({"version": 3}, "Magic o versione"),
        ({"version": 5}, "Magic o versione"),
        ({"flags": 0x10}, "Flag riservati"),
        ({"flags": 0x04}, "RECIPIENTS"),  # flag RECIPIENTS senza TLV (Fase C): incoerente
        ({"flags": 0x08}, "PSK"),  # PSK senza destinatari
        ({"flags": 0x80}, "Flag riservati"),
        ({"suite": 2}, "Suite"),
        ({"suite": 0}, "Suite"),
        ({"kdf_id": 2}, "kdf_id"),
        ({"par": 0}, "parallelism"),
        ({"par": 17}, "parallelism"),
        ({"m": 8191}, "m_cost"),
        ({"m": 1_048_577}, "m_cost"),
        ({"t": 0}, "t_cost"),
        ({"t": 11}, "t_cost"),
        ({"chunk": 2048}, "chunk_size"),
        ({"chunk": 5000}, "chunk_size"),
        ({"chunk": 0}, "chunk_size"),
        ({"chunk": 2**25}, "chunk_size"),
        ({"chunk": 2**31 + 4096}, "chunk_size"),
        ({"declared_ext": kv4.EXT_MAX + 1}, "troppo grande"),
        ({"declared_ext": 2**32 - 1}, "troppo grande"),
        ({"declared_ext": 1000}, "troppo corta"),
    ],
)
def test_header_limits_rejected_before_kdf(no_kdf: None, kw: dict[str, Any], match: str) -> None:
    rejects(craft(**kw), match=match)


def test_expensive_kdf_params_are_refused_without_running_argon2(no_kdf: None) -> None:
    rejects(craft(m=2**31, t=10, par=16), match="m_cost")
    rejects(craft(m=1_048_576, t=11), match="t_cost")


def test_structure_checks_before_kdf(no_kdf: None) -> None:
    rejects(b"", match="troncata")
    rejects(b"KRG4" + bytes(10), match="troncata")
    rejects(craft(body=0), match="troncata")
    rejects(craft(body=17), match="troncata")
    rejects(craft(chunk=4096, body=4096 + 17 + 17), match="ultimo blocco")  # resto 17 byte
    rejects(craft(chunk=4096, body=4096 + 17 + 3), match="ultimo blocco")


def test_tlv_unknown_type_recipients_flag_and_order(no_kdf: None) -> None:
    rejects(craft(ext=tlv(0x0009, b"xx")), match="sconosciuta")
    rejects(craft(ext=tlv(0x0000, b"")), match="sconosciuta")
    rejects(craft(ext=tlv(0xFFFF, b"")), match="sconosciuta")
    rejects(craft(ext=tlv(0x0003, b"\x00" * 8)), match="RECIPIENTS")
    rejects(craft(ext=tlv(1, b"a") + tlv(1, b"b")), match="duplicato")
    rejects(craft(ext=tlv(2, b"a") + tlv(1, b"b")), match="ordine")
    rejects(craft(flags=3, ext=tlv(2, b"a") + tlv(1, b"b")), match="ordine")
    rejects(craft(ext=tlv(0x10, b"") + tlv(0x11, b"")), match="sconosciuta")


def test_tlv_too_many_and_truncated(no_kdf: None) -> None:
    rejects(craft(ext=b"".join(tlv(0x20 + i, b"") for i in range(17))), match="Troppe")
    rejects(craft(ext=b"".join(tlv(0x20 + i, b"") for i in range(16))), match="sconosciuta")  # 16 e' il massimo
    rejects(craft(ext=struct.pack(">HI", 1, 1000) + b"x"), match="fuori dal blocco")
    rejects(craft(ext=tlv(1, b"") + b"\x00\x02"), match="troncato")
    rejects(craft(ext=b"\x00"), match="troncato")


def test_tlv_oversize_ext_len_header_vs_actual(no_kdf: None) -> None:
    env = craft(ext=tlv(0x20, b"y" * 100), declared_ext=50)  # dichiara meno: i TLV non si chiudono
    rejects(env)
    rejects(craft(ext=b"", declared_ext=10, body=0))


def test_flags_must_match_tlvs(no_kdf: None, keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey]) -> None:
    _, pk = keypair
    rejects(craft(flags=2), match="incoerenti")
    rejects(craft(flags=1), match="incoerenti")
    rejects(craft(flags=0, ext=tlv(2, pk.to_bytes())), match="incoerenti")
    rejects(craft(flags=0, ext=tlv(1, bytes([1]))), match="incoerenti")
    rejects(craft(flags=1, ext=tlv(2, pk.to_bytes()[:-1])), match="lunghezza")
    rejects(craft(flags=1, ext=tlv(2, pk.to_bytes() + b"\x00")), match="lunghezza")
    bad_suite = bytes([1]) + pk.to_bytes()[1:]
    rejects(craft(flags=1, ext=tlv(2, bad_suite)), match="non valida")
    bad_point = pk.to_bytes()[:-1] + bytes([pk.to_bytes()[-1] ^ 1])
    rejects(craft(flags=1, ext=tlv(2, bad_point)), match="non valida")


def test_fido2_slot_block_strictness(no_kdf: None) -> None:
    prf = FakePrfProvider(b"seed")
    cred = prf.enroll("kryptogram.local", "a")
    env = pack(fido2=Fido2EncryptParams(prf, [cred]))
    block = env[HEADER + 6 : HEADER + ext_len(env) - COMMIT_TLV]
    assert block[0] == 1
    rejects(craft(flags=2, ext=tlv(1, block + b"\x00")), match="eccesso")
    rejects(craft(flags=2, ext=tlv(1, block[:-1])))
    rejects(craft(flags=2, ext=tlv(1, b"\x00" + block[1:])), match="slot")
    rejects(craft(flags=2, ext=tlv(1, bytes([9]) + block[1:])), match="slot")
    rejects(craft(flags=2, ext=tlv(1, bytes([2]) + block[1:] + block[1:])), match="duplicato")


# --------------------------------------------------------------------------------------
# Manomissioni
# --------------------------------------------------------------------------------------
@pytest.fixture
def fast_kdf_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    """Argon2 sostituita da un hash che include i parametri: i test di bit-flip restano veloci anche con m/t alti."""

    def stub(secret: bytes, salt: bytes, params: KDFParams) -> bytes:
        return hashlib.sha256(secret + salt + repr(params).encode()).digest()

    monkeypatch.setattr(kv4, "_argon2id", stub)


@pytest.mark.parametrize("mask", [0x01, 0x80])
def test_every_prefix_byte_flip_fails_unsigned_fido2(fast_kdf_stub: None, mask: int) -> None:
    """Ogni byte di intestazione, estensioni (slot FIDO2 compresi) e ss_header e' autenticato."""
    prf = FakePrfProvider(b"seed")
    creds = [prf.enroll("kryptogram.local", "a"), prf.enroll("kryptogram.local", "b")]
    env = pack(b"payload " * 700, timestamp=1, fido2=Fido2EncryptParams(prf, creds))
    assert unpack(env, prf_provider=prf).payload == b"payload " * 700
    for i in range(prefix_len(env)):
        bad = bytearray(env)
        bad[i] ^= mask
        with pytest.raises(EnvelopeError):
            unpack(bytes(bad), prf_provider=prf)


@pytest.mark.parametrize("mask", [0x01, 0x80])
def test_every_prefix_byte_flip_fails_plain(fast_kdf_stub: None, mask: int) -> None:
    env = pack(b"abc" * 3000, timestamp=1)
    for i in range(prefix_len(env)):
        bad = bytearray(env)
        bad[i] ^= mask
        with pytest.raises(EnvelopeError):
            unpack(bytes(bad))


def test_prefix_byte_flip_signed_fails(
    fast_kdf_stub: None, keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey]
) -> None:
    sk, pk = keypair
    env = pack(b"firmato" * 100, signing_key=sk)
    rng = random.Random(7)
    positions = [*range(HEADER + 8), *rng.sample(range(HEADER, prefix_len(env)), 120), prefix_len(env) - 1]
    for i in positions:
        bad = bytearray(env)
        bad[i] ^= 0x01
        with pytest.raises(EnvelopeError):
            unpack(bytes(bad), expected_signer=pk)


def test_ciphertext_flips_and_signature_flips(
    keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey],
) -> None:
    payload = random.Random(1).randbytes(10000)
    env = pack(payload)
    start = prefix_len(env)
    for i in list(range(start, len(env), 311)) + [len(env) - 1]:
        bad = bytearray(env)
        bad[i] ^= 0x04
        err = rejects(bytes(bad))
        assert isinstance(err, AuthenticationError)
    sk, _ = keypair
    senv = pack(payload, signing_key=sk)
    sig_start = len(senv) - pq.SIGNATURE_LEN
    for i in (sig_start, sig_start + 100, sig_start + 4626, sig_start + 4627, len(senv) - 1, start + 5):
        bad = bytearray(senv)
        bad[i] ^= 0x01
        assert isinstance(rejects(bytes(bad)), SignatureError)


def test_chunk_reordering_truncation_append(fast_kdf_stub: None) -> None:
    payload = random.Random(2).randbytes(14000)
    env = pack(payload, timestamp=None)
    start, full = prefix_len(env), CHUNK + 17
    n = -(-(len(env) - start) // full)
    assert n >= 4
    chunks = [env[start + i * full : start + (i + 1) * full] for i in range(n)]
    head = env[:start]
    assert unpack(head + b"".join(chunks)).payload == payload
    # scambio di blocchi
    swapped = [chunks[1], chunks[0], *chunks[2:]]
    assert isinstance(rejects(head + b"".join(swapped)), AuthenticationError)
    swapped = [chunks[0], chunks[2], chunks[1], *chunks[3:]]
    assert isinstance(rejects(head + b"".join(swapped)), AuthenticationError)
    # blocco rimosso (in mezzo) e duplicato
    rejects(head + b"".join([chunks[0], *chunks[2:]]))
    rejects(head + b"".join([chunks[0], chunks[1], *chunks[3:]]))
    assert isinstance(rejects(head + b"".join([chunks[0], chunks[0], *chunks[1:]])), EnvelopeError)
    # troncamento: ultimo blocco (FINAL) tolto -> la struttura torna valida ma manca FINAL
    rejects(head + b"".join(chunks[:-1]))
    for k in range(1, 18):  # troncamento di pochi byte: ultimo blocco alterato / troppo corto
        rejects(env[:-k])
    # byte aggiunti dopo FINAL
    rejects(env + b"\x00")
    rejects(env + b"\x00" * 17)
    rejects(env + b"\x00" * 18)
    rejects(env + b"\x00" * (full - 1))
    rejects(env + b"\x00" * full)
    rejects(env + chunks[0])  # un blocco valido (ma non nella posizione giusta)
    # FINAL anticipato: il blocco FINAL copiato al posto del primo, dopo un vero flusso di soli MESSAGE
    rejects(head + chunks[-1] + b"".join(chunks[1:]))


def test_dropping_final_chunk_of_padded_stream_is_refused() -> None:
    """Il padding rende valida la lunghezza dopo il troncamento: solo l'assenza di FINAL lo tradisce."""
    env = pack(b"breve", min_pad=16384, timestamp=None)
    start, full = prefix_len(env), CHUNK + 17
    assert (len(env) - start) == 4 * full
    err = rejects(env[: len(env) - full])
    assert "manca il blocco FINAL" in str(err) and not isinstance(err, AuthenticationError)
    assert unpack(env).payload == b"breve"
    rejects(env[: len(env) - 2 * full])


def test_final_in_the_middle_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """Un flusso con FINAL prima dell'ultimo blocco (encoder malevolo con la chiave giusta) e' rifiutato."""
    real = kv4._nb.crypto_secretstream_xchacha20poly1305_push

    def push(state: Any, m: bytes, ad: bytes, tag: int) -> bytes:
        return bytes(real(state, m, ad, kv4._nb.crypto_secretstream_xchacha20poly1305_TAG_FINAL))

    monkeypatch.setattr(kv4._nb, "crypto_secretstream_xchacha20poly1305_push", push)
    env = pack(b"z" * 9000)  # 3+ blocchi, tutti FINAL
    monkeypatch.undo()
    err = rejects(env)
    assert "FINAL anticipato" in str(err)


def test_message_tag_only_stream_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    real = kv4._nb.crypto_secretstream_xchacha20poly1305_push

    def push(state: Any, m: bytes, ad: bytes, tag: int) -> bytes:
        return bytes(real(state, m, ad, kv4._nb.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE))

    monkeypatch.setattr(kv4._nb, "crypto_secretstream_xchacha20poly1305_push", push)
    env = pack(b"z" * 100)
    monkeypatch.undo()
    assert "manca il blocco FINAL" in str(rejects(env))


def test_push_tag_and_rekey_tags_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    for tag_name in ("TAG_PUSH", "TAG_REKEY"):
        real = kv4._nb.crypto_secretstream_xchacha20poly1305_push
        forced = getattr(kv4._nb, f"crypto_secretstream_xchacha20poly1305_{tag_name}")

        def push(state: Any, m: bytes, ad: bytes, tag: int, _real: Any = real, _forced: int = forced) -> bytes:
            return bytes(_real(state, m, ad, _forced))

        with monkeypatch.context() as mp:
            mp.setattr(kv4._nb, "crypto_secretstream_xchacha20poly1305_push", push)
            env = pack(b"z" * 100)
        assert "Tag di blocco" in str(rejects(env))


def test_wrong_passphrase_is_generic() -> None:
    env = pack(b"segreto")
    err = rejects(env, AuthenticationError, passphrase="sbagliata")
    assert str(err) == GENERIC
    # stesso errore generico per busta alterata (non rivela quale fattore sia sbagliato)
    bad = bytearray(env)
    bad[-3] ^= 1
    assert str(rejects(bytes(bad), AuthenticationError)) == GENERIC
    prf = FakePrfProvider(b"s")
    cred = prf.enroll("kryptogram.local", "a")
    fenv = pack(b"x", fido2=Fido2EncryptParams(prf, [cred]))
    assert str(rejects(fenv, AuthenticationError, passphrase="sbagliata", prf_provider=prf)) == GENERIC
    assert str(rejects(fenv, AuthenticationError, prf_provider=FakePrfProvider(b"altro-seed"))) == GENERIC


# --------------------------------------------------------------------------------------
# FIDO2
# --------------------------------------------------------------------------------------
def _two_creds() -> tuple[FakePrfProvider, Any, Any]:
    prov = FakePrfProvider(b"fido-seed-v4")
    return prov, prov.enroll("kryptogram.local", "principale"), prov.enroll("kryptogram.local", "riserva")


def test_fido2_two_slots_decrypt_with_second_key_only() -> None:
    prov, c1, c2 = _two_creds()
    params = Fido2EncryptParams(prov, [c1, c2])
    env = pack(b"doppio fattore", fido2=params, name="n.txt")
    assert env[5] == 2 and struct.unpack_from(">HI", env, HEADER)[0] == 1 and env[HEADER + 6] == 2  # TLV 1, 2 slot
    assert params.skipped == []
    only_second = FakePrfProvider(b"fido-seed-v4", present={c2.cred_id})
    res = unpack(env, prf_provider=only_second)
    assert res.payload == b"doppio fattore" and res.fido2_cred_id == c2.cred_id
    only_first = FakePrfProvider(b"fido-seed-v4", present={c1.cred_id})
    assert unpack(env, prf_provider=only_first).fido2_cred_id == c1.cred_id
    # senza chiavetta
    with pytest.raises(EnvelopeError, match="YubiKey"):
        unpack(env)
    with pytest.raises(Fido2NoDeviceError):
        unpack(env, prf_provider=FakePrfProvider(b"fido-seed-v4", present=set()))
    with pytest.raises(Fido2NoDeviceError):
        unpack(env, prf_provider=FakePrfProvider(b"fido-seed-v4", connected=False))
    # passphrase giusta ma chiavetta con altro segreto, e viceversa
    with pytest.raises(AuthenticationError):
        unpack(env, prf_provider=FakePrfProvider(b"altro", present=None))
    with pytest.raises(AuthenticationError):
        unpack(env, "sbagliata", prf_provider=only_second)


def test_fido2_key_derivation_is_domain_separated_from_nxs3() -> None:
    """Gli slot KRG4 non si aprono con la derivazione NXS3 (HKDF-SHA256, altro contesto) e viceversa."""
    prov, c1, _ = _two_creds()
    env = pack(b"x", fido2=Fido2EncryptParams(prov, [c1]))
    assert kv4.KEY_INFO_SLOT != b"KRYPTOGRAM-NXS3-FIDO2-SLOT\x00"
    nxs3 = pack_nxs3_envelope(b"x", PW, kdf_params=FAST, fido2=Fido2EncryptParams(prov, [c1]))
    assert nxs3[:4] == b"NXS3" and env[:4] == b"KRG4"


def test_fido2_skipped_and_no_device() -> None:
    prov, c1, c2 = _two_creds()
    prov.present = {c1.cred_id}
    params = Fido2EncryptParams(prov, [c1, c2])
    env = pack(b"x", fido2=params)
    assert [c.name for c in params.skipped] == ["riserva"] and env[HEADER + 6] == 1
    prov.present = set()
    with pytest.raises(Fido2NoDeviceError):
        pack(b"x", fido2=Fido2EncryptParams(prov, [c1, c2]))
    prov.present = None
    declined = Fido2EncryptParams(prov, [c1, c2], confirm=lambda c: c.name == "principale")
    pack(b"x", fido2=declined)
    assert [c.name for c in declined.skipped] == ["riserva"]
    with pytest.raises(ValueError, match="duplicata"):
        pack(b"x", fido2=Fido2EncryptParams(prov, [c1, c1]))
    with pytest.raises(ValueError, match="FIDO2"):
        pack(b"x", fido2=Fido2EncryptParams(prov, []))


def test_fido2_and_signature_together(keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey]) -> None:
    sk, pk = keypair
    prov, c1, c2 = _two_creds()
    env = pack(b"entrambi" * 800, fido2=Fido2EncryptParams(prov, [c1, c2]), signing_key=sk)
    assert env[5] == 3
    res = unpack(env, prf_provider=prov, expected_signer=pk)
    assert res.signed and res.fido2_cred_id is not None and res.signer_pk == pk.to_bytes()


# --------------------------------------------------------------------------------------
# Firma ibrida
# --------------------------------------------------------------------------------------
def test_signed_roundtrip_and_strength(keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey]) -> None:
    sk, pk = keypair
    env = pack(b"firmato" * 2000, signing_key=sk, name="a.bin")
    assert env[5] == 1 and ext_len(env) == 6 + pq.PUBLIC_KEY_LEN + COMMIT_TLV
    out = io.BytesIO()
    res = decrypt_stream(io.BytesIO(env), out, PW, expected_signer=pk, require_signature=True)
    assert out.getvalue() == b"firmato" * 2000
    assert res.signed and res.signer_pk == pk.to_bytes() and res.fido2_cred_id is None
    assert res.signature_strength is pq.SignatureStrength.HYBRID_PQ
    assert unpack(env, expected_signer=pk.to_bytes()).signed  # bytes o CompositePublicKey
    plain = decrypt_stream(io.BytesIO(pack()), io.BytesIO(), PW)
    assert plain.signature_strength is pq.SignatureStrength.NONE and not plain.signed and plain.signer_pk is None
    # la firma e' sullo stream_hash con prefisso = PREFIX
    stream = env[prefix_len(env) : -pq.SIGNATURE_LEN]
    pq.verify(pk, env[: prefix_len(env)], hashlib.sha512(stream).digest(), env[-pq.SIGNATURE_LEN :])


def test_signature_checked_before_kdf_and_policy(
    no_kdf: None, keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey],
    other_keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey],
) -> None:
    sk, pk = keypair
    _, other_pk = other_keypair
    env = pack(b"dati" * 100, signing_key=sk)
    bad = bytearray(env)
    bad[-10] ^= 1
    assert isinstance(rejects(bytes(bad)), SignatureError)  # KDF mai chiamata
    assert isinstance(rejects(env, expected_signer=other_pk), SignatureError)  # firma valida, firmatario inatteso
    unsigned = pack(b"non firmato")
    rejects(unsigned, SignatureError, require_signature=True)  # politica: prima della KDF
    rejects(unsigned, SignatureError, expected_signer=pk)


def test_expected_signer_mismatch_and_require_signature(
    keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey],
    other_keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey],
) -> None:
    sk, pk = keypair
    _, other_pk = other_keypair
    env = pack(b"x" * 100, signing_key=sk)
    assert isinstance(rejects(env, expected_signer=other_pk), SignatureError)
    assert isinstance(rejects(env, expected_signer=other_pk.to_bytes()), SignatureError)
    raw = pk.to_bytes()
    # Si inverte un bit dell'ultimo byte: sostituirlo con 0x00 lasciava la chiave identica quando era gia' 0x00 (1/256).
    assert isinstance(rejects(env, expected_signer=raw[:-1] + bytes([raw[-1] ^ 0x01])), SignatureError)
    plain = pack(b"x")
    assert isinstance(rejects(plain, SignatureError, require_signature=True), SignatureError)
    assert isinstance(rejects(plain, SignatureError, expected_signer=pk), SignatureError)
    assert unpack(plain).signed is False


def test_signer_tlv_swapped_fails(
    keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey],
    other_keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey],
) -> None:
    sk, pk = keypair
    _, other_pk = other_keypair
    env = pack(b"y" * 5000, signing_key=sk)
    off = HEADER + 6
    assert env[off : off + pq.PUBLIC_KEY_LEN] == pk.to_bytes()
    swapped = env[:off] + other_pk.to_bytes() + env[off + pq.PUBLIC_KEY_LEN :]
    assert isinstance(rejects(swapped), SignatureError)
    # componente P-384 o ML-DSA sostituita da quella di un'altra chiave
    mixed = pk.to_bytes()[: 1 + pq.MLDSA87_PK_LEN] + other_pk.to_bytes()[1 + pq.MLDSA87_PK_LEN :]
    assert isinstance(rejects(env[:off] + mixed + env[off + pq.PUBLIC_KEY_LEN :]), SignatureError)


def test_stripped_signature_fails(keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey]) -> None:
    sk, _ = keypair
    env = pack(b"importante" * 50, signing_key=sk)
    # 1) solo i byte della firma tolti, flag rimasto
    rejects(env[: -pq.SIGNATURE_LEN])
    # 2) flag SIGNED tolto, TLV e firma rimasti
    flagged = bytearray(env)
    flagged[5] = 0
    rejects(bytes(flagged))
    # 3) flag tolto + firma tolta (TLV rimasto)
    rejects(bytes(flagged[: -pq.SIGNATURE_LEN]))
    # 4) attacco completo: flag azzerato, TLV del firmatario e firma rimossi (resta KEY_COMMIT), ext_len corretto
    ext_end = HEADER + ext_len(env)
    stripped = bytearray(env[:HEADER]) + env[ext_end - COMMIT_TLV : -pq.SIGNATURE_LEN]
    stripped[5] = 0
    struct.pack_into(">I", stripped, 54, COMMIT_TLV)
    assert isinstance(rejects(bytes(stripped)), AuthenticationError)  # impegno e chiave dipendono da header e PREFIX0
    # 5) sostituire una firma con quella di un altro file
    other = pack(b"altro" * 50, signing_key=sk)
    assert isinstance(rejects(env[: -pq.SIGNATURE_LEN] + other[-pq.SIGNATURE_LEN :]), SignatureError)


def test_signing_key_without_backend_is_clean_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pq, "_backend_cache", [])
    sk = pq.CompositeSecretKey(bytes(32), (1).to_bytes(48, "big"))
    with pytest.raises(pq.PQBackendUnavailableError):
        pack(b"x", signing_key=sk)


# --------------------------------------------------------------------------------------
# Metadati
# --------------------------------------------------------------------------------------
def _with_meta(monkeypatch: pytest.MonkeyPatch, raw: bytes, payload: bytes = b"abc") -> bytes:
    with monkeypatch.context() as mp:
        mp.setattr(kv4, "_build_meta", lambda *_a, **_k: raw)
        return pack(payload)


@pytest.mark.parametrize(
    "meta",
    [
        b'{"v":4,"size":3,"extra":1}',
        b'{"size":3,"v":4}',
        b'{"v":4,"size":3,"ts":1,"name":"a"}',
        b'{"v":4,"size":3,"size":3}',
        b'{"v":4,"v":4,"size":3}',
        b'{"size":3}',
        b'{"v":4}',
        b'{"v":5,"size":3}',
        b'{"v":"4","size":3}',
        b'{"v":true,"size":3}',
        b'{"v":4.0,"size":3}',
        b'{"v":4,"size":true}',
        b'{"v":4,"size":-1}',
        b'{"v":4,"size":3.0}',
        b'{"v":4,"size":"3"}',
        b'{"v":4,"size":3,"name":5}',
        b'{"v":4,"size":3,"name":null}',
        b'{"v":4,"size":3,"ts":1.5}',
        b'{"v":4,"size":3,"ts":"1"}',
        b'{"v":4,"size":3,"ts":true}',
        b'{"v":4,"size":3,"p":"x"}',
        b'{"v":4,"size":3,"p":1}',
        b'{"v":4,"size":3,"orig":5}',
        b'{"v":4,"size":3,"orig":"\\ud800"}',
        b'{"v":4,"size":3,"name":"\\ud800"}',
        b'{"v":4,"size":NaN}',
        b'{"v":4,"size":3,"ts":Infinity}',
        b'[4,3]',
        b'"x"',
        b'4',
        b'null',
        b'{"v":4,"size":3',
        b'',
        b'\xff\xfe',
        b'{"v":4,"size":3,"p":{"a":1}}',
        b'{"v":4,"size":99999}',  # piu' grande del flusso
    ],
)
def test_meta_strictness(monkeypatch: pytest.MonkeyPatch, meta: bytes) -> None:
    env = _with_meta(monkeypatch, meta)
    err = rejects(env)
    assert not isinstance(err, AuthenticationError)  # i metadati sono autenticati: l'errore e' di struttura


def test_meta_len_limit_and_valid_extras(monkeypatch: pytest.MonkeyPatch) -> None:
    big = b'{"v":4,"size":3,"name":"' + b"a" * 70000 + b'"}'
    env = _with_meta(monkeypatch, big)
    assert "metadata" in str(rejects(env))
    exact_name = "a" * (65536 - len(b'{"v":4,"size":3,"name":""}'))
    ok = b'{"v":4,"size":3,"name":"' + exact_name.encode() + b'"}'
    assert len(ok) == 65536
    assert unpack(_with_meta(monkeypatch, ok)).metadata["name"] == exact_name  # meta a cavallo di piu' blocchi
    good = b'{"v":4,"size":3,"name":"x","ts":-5,"p":"mobile","orig":"o"}'
    assert unpack(_with_meta(monkeypatch, good)).metadata["p"] == "mobile"


def test_padding_must_be_zero_and_data_must_fit(monkeypatch: pytest.MonkeyPatch) -> None:
    real = kv4._plain_blocks

    def evil(src: Any, size: int, head: bytes, total: int, chunk: int) -> Any:
        for i, block in enumerate(real(src, size, head, total, chunk)):
            yield block[:-1] + b"\x01" if i == 0 else block

    with monkeypatch.context() as mp:
        mp.setattr(kv4, "_plain_blocks", evil)
        env = pack(b"abc")
    assert "Padding" in str(rejects(env))
    # padding all'inizio del secondo blocco
    def evil2(src: Any, size: int, head: bytes, total: int, chunk: int) -> Any:
        for i, block in enumerate(real(src, size, head, total, chunk)):
            yield b"\x01" + block[1:] if i == 1 else block

    with monkeypatch.context() as mp:
        mp.setattr(kv4, "_plain_blocks", evil2)
        env = pack(b"abc", min_pad=8192)
    assert "Padding" in str(rejects(env))


def test_meta_len_prefix_larger_than_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    real = kv4._plain_blocks

    def evil(src: Any, size: int, head: bytes, total: int, chunk: int) -> Any:
        for i, block in enumerate(real(src, size, head, total, chunk)):
            yield struct.pack(">I", 2**31) + block[4:] if i == 0 else block

    with monkeypatch.context() as mp:
        mp.setattr(kv4, "_plain_blocks", evil)
        env = pack(b"abc")
    assert "metadata" in str(rejects(env))


# --------------------------------------------------------------------------------------
# File: .partial atomico
# --------------------------------------------------------------------------------------
def test_decrypt_file_atomic_success_and_permissions(tmp_path: Path) -> None:
    payload = random.Random(9).randbytes(30000)
    enc, dst = tmp_path / "e.krg", tmp_path / "o.bin"
    enc.write_bytes(pack(payload, name="n"))
    res, final = decrypt_file(enc, dst, PW)
    assert final == dst and dst.read_bytes() == payload and res.meta["name"] == "n"
    assert not (tmp_path / "o.bin.partial").exists()
    if os.name == "posix":
        assert stat.S_IMODE(dst.stat().st_mode) == 0o600


def test_decrypt_file_failure_removes_partial_and_keeps_existing(tmp_path: Path) -> None:
    payload = random.Random(10).randbytes(30000)
    enc = tmp_path / "e.krg"
    good = pack(payload)
    enc.write_bytes(good)
    dst = tmp_path / "o.bin"
    with pytest.raises(AuthenticationError):
        decrypt_file(enc, dst, "sbagliata")
    assert not dst.exists() and not (tmp_path / "o.bin.partial").exists()
    # errore a meta' flusso (dopo aver gia' scritto dati sul parziale)
    bad = bytearray(good)
    bad[-100] ^= 1
    enc.write_bytes(bytes(bad))
    with pytest.raises(AuthenticationError):
        decrypt_file(enc, dst, PW)
    assert not dst.exists() and not (tmp_path / "o.bin.partial").exists()
    # un file esistente non viene toccato ne' senza ne' con overwrite se l'errore avviene
    dst.write_bytes(b"originale")
    with pytest.raises(FileExistsError):
        decrypt_file(enc, dst, PW)
    assert dst.read_bytes() == b"originale"
    with pytest.raises(AuthenticationError):
        decrypt_file(enc, dst, PW, overwrite=True)
    assert dst.read_bytes() == b"originale" and not (tmp_path / "o.bin.partial").exists()
    enc.write_bytes(good)
    decrypt_file(enc, dst, PW, overwrite=True)
    assert dst.read_bytes() == payload


def test_partial_receives_data_before_final_but_is_never_the_destination(tmp_path: Path) -> None:
    payload = random.Random(11).randbytes(40000)
    good = pack(payload)
    start = prefix_len(good)
    bad = bytearray(good)
    bad[len(good) - 20] ^= 1  # ultimo blocco alterato: i precedenti sono gia' stati scritti
    enc, dst = tmp_path / "e.krg", tmp_path / "o.bin"
    enc.write_bytes(bytes(bad))
    partial = tmp_path / "o.bin.partial"
    sizes: list[int] = []
    real_commit = kv4._commit

    def spy(p: Path, f: Path, ow: bool) -> None:  # pragma: no cover - non deve essere chiamata
        sizes.append(-1)
        real_commit(p, f, ow)

    import unittest.mock as mock

    with mock.patch.object(kv4, "_commit", spy), pytest.raises(AuthenticationError):
        decrypt_file(enc, dst, PW)
    assert sizes == [] and not partial.exists() and not dst.exists() and start > 0


def test_decrypt_file_with_name_resolver_and_finalize(tmp_path: Path) -> None:
    enc = tmp_path / "e.krg"
    enc.write_bytes(pack(b"contenuto", name="originale.txt"))
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    calls: list[str] = []

    def resolver(meta: dict[str, Any]) -> Path:
        calls.append(meta["name"])
        return out_dir / kv4.sanitize_restored_name(meta["name"])

    def finalize(partial: Path, result: kv4.V4Result) -> None:
        assert partial.exists() and partial.parent == out_dir and partial.name.endswith(".partial")
        partial.write_bytes(partial.read_bytes().upper())

    res, final = decrypt_file(enc, resolver, PW, partial_dir=out_dir, finalize=finalize)
    assert calls == ["originale.txt"] and final.read_bytes() == b"CONTENUTO" and res.meta["size"] == 9
    assert [p.name for p in out_dir.iterdir()] == ["originale.txt"]
    with pytest.raises(ValueError, match="partial_dir"):
        decrypt_file(enc, resolver, PW)
    # il resolver puo' rifiutare: nessun residuo
    def refuse(_meta: dict[str, Any]) -> Path:
        raise RuntimeError("no")

    with pytest.raises(RuntimeError):
        decrypt_file(enc, refuse, PW, partial_dir=out_dir)
    assert [p.name for p in out_dir.iterdir()] == ["originale.txt"]


def test_encrypt_file_atomic(tmp_path: Path) -> None:
    src, dst = tmp_path / "in.bin", tmp_path / "o.krg"
    data = random.Random(12).randbytes(20000)
    src.write_bytes(data)
    written = encrypt_file(src, dst, PW, kdf_params=FAST, chunk_size=CHUNK, name="in.bin")
    assert written == dst.stat().st_size and unpack(dst.read_bytes()).payload == data
    assert not (tmp_path / "o.krg.partial").exists()
    if os.name == "posix":
        assert stat.S_IMODE(dst.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        encrypt_file(src, dst, PW, kdf_params=FAST)
    encrypt_file(src, dst, PW, kdf_params=FAST, overwrite=True)
    # errore: nessun residuo e destinazione intatta
    before = dst.read_bytes()
    prov = FakePrfProvider(b"s", connected=False)
    cred = FakePrfProvider(b"s").enroll("kryptogram.local", "a")
    with pytest.raises(Fido2NoDeviceError):
        encrypt_file(src, dst, PW, kdf_params=FAST, overwrite=True, fido2=Fido2EncryptParams(prov, [cred]))
    assert dst.read_bytes() == before and not (tmp_path / "o.krg.partial").exists()
    with pytest.raises(FileNotFoundError):
        encrypt_file(tmp_path / "manca", tmp_path / "x.krg", PW, kdf_params=FAST)


# --------------------------------------------------------------------------------------
# Nome del file
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("relazione.txt", "relazione.txt"),
        ("dir/sub/file.txt", "file.txt"),
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\a\\doc.txt", "doc.txt"),
        ("/assoluto/nome.bin", "nome.bin"),
        ("cartella/", "cartella"),
        ("à é 日本語 🔐.txt", "à é 日本語 🔐.txt"),
        (".nascosto", ".nascosto"),
        ("a" * 255, "a" * 255),
    ],
)
def test_sanitize_restored_name_accepts(raw: str, expected: str) -> None:
    assert kv4.sanitize_restored_name(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", ".", "..", "a/..", "/", "///", "\\", "a\x00b", "a\nb", "a\tb", "\x7f", "x\u202ey.txt", "a\u200bb",
     "nome<.txt", 'a"b', "a|b", "a?b", "a*b", "a:b", "CON", "nul.txt", "COM1", "lpt9.log", "fine.", "fine ",
     "a" * 256, "è" * 128],
)
def test_sanitize_restored_name_rejects(raw: str) -> None:
    with pytest.raises(ValueError):
        kv4.sanitize_restored_name(raw)
    with pytest.raises(ValueError):
        kv4.sanitize_restored_name(5)  # type: ignore[arg-type]


# --------------------------------------------------------------------------------------
# Compatibilita': inspect_header / vettori
# --------------------------------------------------------------------------------------
def test_inspect_header_reports_structure(keypair: tuple[pq.CompositeSecretKey, pq.CompositePublicKey]) -> None:
    sk, pk = keypair
    prov, c1, c2 = _two_creds()
    env = pack(b"x" * 100, signing_key=sk, fido2=Fido2EncryptParams(prov, [c1, c2]), chunk_size=8192)
    info = kv4.inspect_header(env[:4096 + 6000])
    assert info.signed and info.fido2 and len(info.slots) == 2 and info.chunk_size == 8192
    assert info.signer_pk == pk.to_bytes() and info.params == FAST
    layout = kv4.stream_layout(info, len(env))
    assert layout.n_chunks == 1 and layout.plain_len >= 4096
    with pytest.raises(EnvelopeError):
        kv4.inspect_header(env[: HEADER + 10])


def test_vectors_file_decrypts() -> None:
    sys.path.insert(0, str(ROOT / "tests" / "vectors"))
    try:
        import make_krg4_vectors as mv
    finally:
        sys.path.pop(0)
    failures = mv.check(mv.VECTORS_PATH)
    assert failures == [], failures


def test_vectors_check_script_runs() -> None:
    r = subprocess.run([sys.executable, str(ROOT / "tests" / "vectors" / "make_krg4_vectors.py"), "--check"],
                       capture_output=True, text=True, encoding="utf-8", cwd=ROOT, check=False)
    assert r.returncode == 0, r.stdout + r.stderr


# --------------------------------------------------------------------------------------
# CLI (subprocess)
# --------------------------------------------------------------------------------------
TEXT = "Andrea conferma l'appuntamento per domani alle 18:30."


def cli(*args: str, stdin: str | None = f"{PW}\n", env: dict[str, str] | None = None, cwd: Path = ROOT,
        flag: bool = True) -> subprocess.CompletedProcess[str]:
    if flag and stdin is not None and args and args[0] in ("encrypt", "decrypt", "migrate"):
        args = (*args, "--passphrase-stdin")
    full_env = {**os.environ, "KRYPTOGRAM_TEST_FAST_KDF": "1", "PYTHONIOENCODING": "utf-8",
                "PYTHONPATH": str(ROOT)}
    full_env.pop("KRYPTOGRAM_ALPHABET_KEY", None)
    full_env.update(env or {})
    return subprocess.run([sys.executable, "-m", "kryptogram", *args], input=stdin, capture_output=True, text=True,
                          encoding="utf-8", env=full_env, cwd=cwd, check=False)


@pytest.fixture
def plain(tmp_path: Path) -> Path:
    p = tmp_path / "relazione.txt"
    p.write_text(TEXT, encoding="utf-8")
    return p


def test_cli_nxs3_remains_default(tmp_path: Path, plain: Path) -> None:
    e = tmp_path / "e.kg"
    r = cli("encrypt", "--in", str(plain), "--out", str(e))
    assert r.returncode == 0 and "NXS3" in r.stdout and "KRG4" not in r.stdout
    import base64

    text = e.read_text("ascii")
    assert base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).startswith(b"NXS3")
    for flag in (("--chunk-size", "4096"), ("--anonymize",), ("--armor",), ("--no-name",)):
        r = cli("encrypt", "--in", str(plain), "--out", str(tmp_path / "x.kg"), *flag)
        assert r.returncode != 0 and "--v4" in r.stderr and "Traceback" not in r.stderr
    assert "anteprima" in cli("encrypt", "--help", stdin=None).stdout.lower()


def test_cli_v4_roundtrip_binary_default_and_chunk_size(tmp_path: Path, plain: Path) -> None:
    e, o = tmp_path / "e.krg", tmp_path / "o.txt"
    r = cli("encrypt", "--v4", "--in", str(plain), "--out", str(e), "--chunk-size", "4096")
    assert r.returncode == 0 and "KRG4" in r.stdout and "anteprima" in r.stdout, r.stderr
    raw = e.read_bytes()
    assert raw.startswith(b"KRG4") and struct.unpack_from(">I", raw, 50)[0] == 4096
    r = cli("decrypt", "--in", str(e), "--out", str(o))
    assert r.returncode == 0 and "KRG4" in r.stdout and "non firmata" in r.stdout, r.stderr
    assert o.read_text("utf-8") == TEXT
    if os.name == "posix":
        assert stat.S_IMODE(o.stat().st_mode) == 0o600 and stat.S_IMODE(e.stat().st_mode) == 0o600
    assert not list(tmp_path.glob("*.partial"))
    r = cli("scan", str(e))
    assert "KRG4" in r.stdout and "4 KiB" in r.stdout and "ok" in r.stdout
    # --raw-binary e' accettato (uscita gia' binaria)
    e2 = tmp_path / "e2.krg"
    assert cli("encrypt", "--v4", "--raw-binary", "--in", str(plain), "--out", str(e2)).returncode == 0
    assert e2.read_bytes().startswith(b"KRG4")


@pytest.mark.parametrize("kind", ["base64url", "kg32"])
def test_cli_v4_armored_text_autodetected(tmp_path: Path, plain: Path, kind: str) -> None:
    e, o = tmp_path / "e.txt", tmp_path / "o.txt"
    r = cli("encrypt", "--v4", "--armor", kind, "--in", str(plain), "--out", str(e))
    assert r.returncode == 0, r.stderr
    text = e.read_text("utf-8")
    if kind == "base64url":
        assert "=" not in text and text.startswith("S1JHN") and set(text) <= set(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        e.write_text("\n".join(text[i : i + 64] for i in range(0, len(text), 64)) + "\n")  # a capo
    else:
        assert text.startswith("kgenv")
    r = cli("decrypt", "--in", str(e), "--out", str(o))
    assert r.returncode == 0 and "KRG4" in r.stdout, r.stderr
    assert o.read_text("utf-8") == TEXT
    assert cli("scan", str(e)).returncode == 0
    # --armor senza valore = base64url
    e3 = tmp_path / "e3.txt"
    assert cli("encrypt", "--v4", "--in", str(plain), "--out", str(e3), "--armor").returncode == 0
    assert e3.read_text("utf-8").startswith("S1JHN")


def test_cli_v4_base64_with_padding_and_standard_alphabet(tmp_path: Path, plain: Path) -> None:
    import base64

    e = tmp_path / "e.krg"
    assert cli("encrypt", "--v4", "--in", str(plain), "--out", str(e), "--chunk-size", "4k").returncode == 0
    raw = e.read_bytes()
    for name, text in (("std.txt", base64.b64encode(raw)), ("url.txt", base64.urlsafe_b64encode(raw))):
        p = tmp_path / name
        p.write_bytes(text + b"\n")
        o = tmp_path / (name + ".out")
        r = cli("decrypt", "--in", str(p), "--out", str(o))
        assert r.returncode == 0 and o.read_text("utf-8") == TEXT, r.stderr


def test_cli_v4_existing_output_force_and_missing_out(tmp_path: Path, plain: Path) -> None:
    e = tmp_path / "e.krg"
    assert cli("encrypt", "--v4", "--in", str(plain), "--out", str(e)).returncode == 0
    r = cli("encrypt", "--v4", "--in", str(plain), "--out", str(e))
    assert r.returncode != 0 and "--force" in r.stderr
    assert cli("encrypt", "--v4", "--in", str(plain), "--out", str(e), "--force").returncode == 0
    o = tmp_path / "o.txt"
    o.write_text("x")
    r = cli("decrypt", "--in", str(e), "--out", str(o))
    assert r.returncode != 0 and "--force" in r.stderr and o.read_text() == "x"
    assert cli("decrypt", "--in", str(e), "--out", str(o), "--force").returncode == 0 and o.read_text("utf-8") == TEXT
    assert cli("encrypt", "--v4", "--in", str(plain)).returncode != 0
    r = cli("decrypt", "--in", str(e))
    assert r.returncode != 0 and "--out" in r.stderr and "Traceback" not in r.stderr
    assert cli("encrypt", "--in", str(plain)).returncode != 0
    assert cli("encrypt", "--v4", "--in", str(tmp_path / "manca"), "--out", str(tmp_path / "z")).returncode != 0


def test_cli_v4_wrong_passphrase_leaves_nothing(tmp_path: Path, plain: Path) -> None:
    e, o = tmp_path / "e.krg", tmp_path / "o.txt"
    assert cli("encrypt", "--v4", "--in", str(plain), "--out", str(e)).returncode == 0
    r = cli("decrypt", "--in", str(e), "--out", str(o), stdin="sbagliata\n")
    assert r.returncode != 0 and "Traceback" not in r.stderr and "Autenticazione fallita" in r.stderr
    assert sorted(p.name for p in tmp_path.iterdir()) == ["e.krg", "relazione.txt"]
    # file alterato a meta': nessun .partial e nessun output
    big = tmp_path / "big.bin"
    big.write_bytes(random.Random(1).randbytes(60000))
    b = tmp_path / "b.krg"
    assert cli("encrypt", "--v4", "--in", str(big), "--out", str(b), "--chunk-size", "4096").returncode == 0
    data = bytearray(b.read_bytes())
    data[-50] ^= 1
    b.write_bytes(bytes(data))
    r = cli("decrypt", "--in", str(b), "--out", str(tmp_path / "bo"))
    assert r.returncode != 0 and not (tmp_path / "bo").exists() and not (tmp_path / "bo.partial").exists()


def test_cli_keygen_pq_files_and_ed25519_note(tmp_path: Path) -> None:
    r = cli("keygen", "--pq", "--out", str(tmp_path / "k"), stdin=None)
    assert r.returncode == 0 and "ML-DSA-87" in r.stdout and "Traceback" not in r.stderr
    sk, pk = tmp_path / "k.pqsk", tmp_path / "k.pqpk"
    assert len(bytes.fromhex(sk.read_text().strip())) == pq.SECRET_KEY_LEN
    assert len(bytes.fromhex(pk.read_text().strip())) == pq.PUBLIC_KEY_LEN
    pq.CompositeSecretKey.from_bytes(bytes.fromhex(sk.read_text()))
    assert pq.CompositePublicKey.from_bytes(bytes.fromhex(pk.read_text())).fingerprint().hex() in r.stdout
    if os.name == "posix":
        assert stat.S_IMODE(sk.stat().st_mode) == 0o600
    r = cli("keygen", "--pq", "--out", str(tmp_path / "k"), stdin=None)
    assert r.returncode != 0 and "--force" in r.stderr
    assert cli("keygen", "--pq", "--out", str(tmp_path / "k"), "--force", stdin=None).returncode == 0
    # keygen semplice: Ed25519 con avviso
    r = cli("keygen", "--out", str(tmp_path / "ed"), stdin=None)
    assert r.returncode == 0 and (tmp_path / "ed.sk").exists() and not (tmp_path / "ed.pqsk").exists()
    assert "non più sufficiente da sola" in r.stderr and "--pq" in r.stderr


def test_cli_v4_signed_verify_and_policy(tmp_path: Path, plain: Path) -> None:
    for name in ("a", "b"):
        assert cli("keygen", "--pq", "--out", str(tmp_path / name), stdin=None).returncode == 0
    e, o = tmp_path / "e.krg", tmp_path / "o.txt"
    r = cli("encrypt", "--v4", "--in", str(plain), "--out", str(e), "--sign-key", str(tmp_path / "a.pqsk"))
    assert r.returncode == 0 and "firmata" in r.stdout, r.stderr
    assert "firma ibrida" in cli("scan", str(e)).stdout
    r = cli("decrypt", "--in", str(e), "--out", str(o), "--verify-key", str(tmp_path / "a.pqpk"),
            "--require-signature")
    assert r.returncode == 0 and "ML-DSA-87 + ECDSA P-384 valida" in r.stdout, r.stderr
    assert o.read_text("utf-8") == TEXT
    r = cli("decrypt", "--in", str(e), "--out", str(tmp_path / "o2.txt"), "--verify-key", str(tmp_path / "b.pqpk"))
    assert r.returncode != 0 and "Firmatario inatteso" in r.stderr and not (tmp_path / "o2.txt").exists()
    # busta non firmata con --require-signature
    u = tmp_path / "u.krg"
    assert cli("encrypt", "--v4", "--in", str(plain), "--out", str(u)).returncode == 0
    r = cli("decrypt", "--in", str(u), "--out", str(tmp_path / "o3.txt"), "--require-signature")
    assert r.returncode != 0 and "non e' firmata" in r.stderr and not (tmp_path / "o3.txt").exists()
    # chiave Ed25519 (NXS3) al posto della composita: errore guidato
    assert cli("keygen", "--out", str(tmp_path / "ed"), stdin=None).returncode == 0
    r = cli("encrypt", "--v4", "--in", str(plain), "--out", str(tmp_path / "z.krg"), "--sign-key",
            str(tmp_path / "ed.sk"))
    assert r.returncode != 0 and "composita" in r.stderr and "Traceback" not in r.stderr
    r = cli("decrypt", "--in", str(e), "--out", str(tmp_path / "o4.txt"), "--verify-key", str(tmp_path / "ed.pk"))
    assert r.returncode != 0 and "composita" in r.stderr
    # chiave composita con NXS3: nessuna firma Ed25519 possibile
    r = cli("encrypt", "--in", str(plain), "--out", str(tmp_path / "n.kg"), "--sign-key", str(tmp_path / "a.pqsk"))
    assert r.returncode != 0 and "Traceback" not in r.stderr


def test_cli_nxs3_signed_prints_legacy_warning(tmp_path: Path, plain: Path) -> None:
    assert cli("keygen", "--out", str(tmp_path / "ed"), stdin=None).returncode == 0
    e, o = tmp_path / "e.kg", tmp_path / "o.txt"
    assert cli("encrypt", "--in", str(plain), "--out", str(e), "--sign-key", str(tmp_path / "ed.sk")).returncode == 0
    r = cli("decrypt", "--in", str(e), "--out", str(o), "--verify-key", str(tmp_path / "ed.pk"))
    assert r.returncode == 0 and "firma Ed25519 valida" in r.stdout
    assert "firma Ed25519: non più sufficiente da sola" in r.stderr
    assert "non più sufficiente" in cli("scan", str(e)).stdout


def test_cli_anonymize_and_restore_name(tmp_path: Path, plain: Path) -> None:
    out_dir = tmp_path / "enc"
    out_dir.mkdir()
    r = cli("encrypt", "--v4", "--anonymize", "--in", str(plain), "--out", str(out_dir))
    assert r.returncode == 0, r.stderr
    files = list(out_dir.iterdir())
    assert len(files) == 1 and files[0].suffix == ".krg" and len(files[0].stem) == 16
    assert "relazione" not in files[0].name and b"relazione" not in files[0].read_bytes()
    restored = tmp_path / "restored"
    r = cli("decrypt", "--in", str(files[0]), "--restore-name", "--out-dir", str(restored))
    assert r.returncode == 0, r.stderr
    assert (restored / "relazione.txt").read_text("utf-8") == TEXT and [p.name for p in restored.iterdir()] == [
        "relazione.txt"]
    r = cli("decrypt", "--in", str(files[0]), "--restore-name", "--out-dir", str(restored))
    assert r.returncode != 0 and "--force" in r.stderr and [p.name for p in restored.iterdir()] == ["relazione.txt"]
    (restored / "relazione.txt").write_text("vecchio")
    assert cli("decrypt", "--in", str(files[0]), "--restore-name", "--out-dir", str(restored), "--force"
               ).returncode == 0
    assert (restored / "relazione.txt").read_text("utf-8") == TEXT
    # anonymize senza --out: accanto all'input
    r = cli("encrypt", "--v4", "--anonymize", "--in", str(plain))
    assert r.returncode == 0 and len(list(tmp_path.glob("*.krg"))) == 1
    # --out non cartella con --anonymize
    r = cli("encrypt", "--v4", "--anonymize", "--in", str(plain), "--out", str(tmp_path / "nonesiste"))
    assert r.returncode != 0 and "cartella" in r.stderr


def test_cli_restore_name_option_errors_and_no_name(tmp_path: Path, plain: Path) -> None:
    e = tmp_path / "e.krg"
    assert cli("encrypt", "--v4", "--no-name", "--in", str(plain), "--out", str(e)).returncode == 0
    r = cli("decrypt", "--in", str(e), "--restore-name", "--out-dir", str(tmp_path / "d"))
    assert r.returncode != 0 and "nome originale" in r.stderr and not list((tmp_path / "d").iterdir())
    assert cli("decrypt", "--in", str(e), "--restore-name").returncode != 0
    assert cli("decrypt", "--in", str(e), "--out-dir", str(tmp_path)).returncode != 0
    assert cli("decrypt", "--in", str(e), "--out", str(tmp_path / "x"), "--restore-name", "--out-dir",
               str(tmp_path)).returncode != 0
    # NXS3: --restore-name non vale
    n = tmp_path / "n.kg"
    assert cli("encrypt", "--in", str(plain), "--out", str(n)).returncode == 0
    r = cli("decrypt", "--in", str(n), "--restore-name", "--out-dir", str(tmp_path / "d2"))
    assert r.returncode != 0 and "KRG4" in r.stderr


@pytest.mark.parametrize(
    ("name", "expected"),
    [("../../evil.txt", "evil.txt"), ("a/b/c.txt", "c.txt"), ("C:\\x\\y.txt", "y.txt")],
)
def test_cli_restore_name_neutralizes_paths(tmp_path: Path, name: str, expected: str) -> None:
    e = tmp_path / "e.krg"
    e.write_bytes(pack(b"dati", name=name))
    out_dir = tmp_path / "deep" / "out"
    r = cli("decrypt", "--in", str(e), "--restore-name", "--out-dir", str(out_dir))
    assert r.returncode == 0, r.stderr
    assert [p.name for p in out_dir.iterdir()] == [expected]
    assert not (tmp_path / "evil.txt").exists() and not (tmp_path / "deep" / "evil.txt").exists()


@pytest.mark.parametrize("name", ["..", ".", "a\nb", "x\x00y", "con", "a\u202eb"])
def test_cli_restore_name_refuses_dangerous_names(tmp_path: Path, name: str) -> None:
    e = tmp_path / "e.krg"
    e.write_bytes(pack(b"dati", name=name))
    out_dir = tmp_path / "out"
    r = cli("decrypt", "--in", str(e), "--restore-name", "--out-dir", str(out_dir))
    assert r.returncode != 0 and "Traceback" not in r.stderr and "--out" in r.stderr
    assert not any(out_dir.iterdir())
    assert cli("decrypt", "--in", str(e), "--out", str(tmp_path / "ok.bin")).returncode == 0  # con --out si apre


def test_cli_restore_name_symlink_not_followed(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("symlink POSIX")
    e = tmp_path / "e.krg"
    e.write_bytes(pack(b"dati", name="target.txt"))
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("intatto")
    (out_dir / "target.txt").symlink_to(victim)
    r = cli("decrypt", "--in", str(e), "--restore-name", "--out-dir", str(out_dir))
    assert r.returncode != 0 and "--force" in r.stderr and victim.read_text() == "intatto"
    r = cli("decrypt", "--in", str(e), "--restore-name", "--out-dir", str(out_dir), "--force")
    assert r.returncode == 0 and victim.read_text() == "intatto"  # --force sostituisce il link, non il bersaglio
    assert (out_dir / "target.txt").read_bytes() == b"dati" and not (out_dir / "target.txt").is_symlink()


def test_cli_v4_glyphs_lossless(tmp_path: Path, plain: Path) -> None:
    e, o = tmp_path / "e.krg", tmp_path / "o.txt"
    assert cli("encrypt", "--v4", "--glyphs", "--in", str(plain), "--out", str(e)).returncode == 0
    r = cli("decrypt", "--in", str(e), "--out", str(o))
    assert r.returncode == 0 and o.read_text("utf-8") == TEXT  # orig nei metadati
    e2, o2 = tmp_path / "e2.krg", tmp_path / "o2.txt"
    assert cli("encrypt", "--v4", "--glyphs", "--no-lossless", "--in", str(plain), "--out", str(e2)).returncode == 0
    r = cli("decrypt", "--in", str(e2), "--out", str(o2))
    assert r.returncode == 0 and o2.read_text("utf-8") != TEXT  # solo glifi
    o3 = tmp_path / "o3.txt"
    r = cli("decrypt", "--in", str(e2), "--out", str(o3), "--glyphs")
    assert r.returncode == 0 and o3.read_text("utf-8").lower().startswith("andrea")


def test_cli_v4_fido2_fake_two_keys(tmp_path: Path, plain: Path) -> None:
    env = {"KRYPTOGRAM_TEST_FAKE_FIDO2": "1", "KRYPTOGRAM_CONFIG_DIR": str(tmp_path / "cfg")}
    for name in ("principale", "riserva"):
        assert cli("fido2", "enroll", "--name", name, stdin=None, env=env).returncode == 0
    e, o = tmp_path / "e.krg", tmp_path / "o.txt"
    r = cli("encrypt", "--v4", "--fido2", "--in", str(plain), "--out", str(e), env=env)
    assert r.returncode == 0 and "2 slot YubiKey" in r.stdout, r.stderr
    assert "FIDO2 (2 slot)" in cli("scan", str(e)).stdout
    r = cli("decrypt", "--in", str(e), "--out", str(o), env={**env, "KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT": "riserva"})
    assert r.returncode == 0 and "YubiKey verificata" in r.stdout and o.read_text("utf-8") == TEXT, r.stderr
    r = cli("decrypt", "--in", str(e), "--out", str(tmp_path / "o2.txt"),
            env={**env, "KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT": ""})
    assert r.returncode != 0 and "Traceback" not in r.stderr and not (tmp_path / "o2.txt").exists()
    r = cli("decrypt", "--in", str(e), "--out", str(tmp_path / "o3.txt"), stdin="sbagliata\n", env=env)
    assert r.returncode != 0 and "Autenticazione fallita" in r.stderr


def test_cli_scan_krg4_variants(tmp_path: Path, plain: Path) -> None:
    e = tmp_path / "e.krg"
    assert cli("encrypt", "--v4", "--in", str(plain), "--out", str(e)).returncode == 0
    data = e.read_bytes()
    (tmp_path / "trunc.krg").write_bytes(data[:85])
    (tmp_path / "badflags.krg").write_bytes(data[:5] + b"\x80" + data[6:])
    r = cli("scan", str(tmp_path), "--json", stdin=None)
    entries = {Path(x["path"]).name: x for x in json.loads(r.stdout)}
    assert entries["e.krg"]["kind"] == "KRG4" and entries["e.krg"]["risk"] == "ok"
    assert entries["e.krg"]["chunk_size"] == 1_048_576 and entries["e.krg"]["signed"] is False
    assert entries["trunc.krg"]["risk"] is None and entries["badflags.krg"]["risk"] is None
    assert "relazione.txt" in entries and "chunk_size" not in entries["relazione.txt"]


# --------------------------------------------------------------------------------------
# AUD-6: parziali orfani di --restore-name (.krg4-<16 hex>.partial)
# --------------------------------------------------------------------------------------
def _orphan(directory: Path, name: str, *, age: float = 2 * kv4.ORPHAN_PARTIAL_MAX_AGE, mode: int = 0o600) -> Path:
    path = directory / name
    path.write_bytes(b"chiaro non autenticato")
    os.chmod(path, mode)
    old = path.stat().st_mtime - age
    os.utime(path, (old, old))
    return path


def test_cleanup_orphan_partials_only_touches_krg4_leftovers(tmp_path: Path) -> None:
    orphan = _orphan(tmp_path, ".krg4-0123456789abcdef.partial")
    fresh = _orphan(tmp_path, ".krg4-fedcba9876543210.partial", age=0)  # decifratura forse ancora in corso
    # (cifre diverse dall'orfano: su Windows maiuscole e minuscole sono lo stesso nome)
    keep = [
        _orphan(tmp_path, ".krg4-ABCDEF9876543210.partial"),  # maiuscole: non e' un nome di KryptoGram
        _orphan(tmp_path, ".krg4-0123456789abcde.partial"),  # 15 cifre
        _orphan(tmp_path, ".krg4-0123456789abcdef"),  # senza suffisso
        _orphan(tmp_path, "documento.krg4-0123456789abcdef.partial"),
    ]
    (tmp_path / ".krg4-1111111111111111.partial").mkdir()  # directory: mai toccata
    target = _orphan(tmp_path, "bersaglio.txt")
    link = tmp_path / ".krg4-2222222222222222.partial"
    try:
        link.symlink_to(target)  # symlink: mai seguito ne' rimosso
    except OSError:  # Windows senza privilegio per i symlink
        has_link = False
    else:
        has_link = True
        if os.utime in os.supports_follow_symlinks:
            old = target.stat().st_mtime
            os.utime(link, (old, old), follow_symlinks=False)
    assert kv4.cleanup_orphan_partials(tmp_path) == 1
    assert not orphan.exists() and fresh.exists() and all(p.exists() for p in keep)
    assert target.read_bytes() == b"chiaro non autenticato"
    if has_link:
        assert link.is_symlink()
    assert (tmp_path / ".krg4-1111111111111111.partial").is_dir()
    assert kv4.cleanup_orphan_partials(tmp_path / "manca") == 0


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="permessi e proprietario solo su POSIX")
def test_cleanup_orphan_partials_requires_0600_and_owner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    wide = _orphan(tmp_path, ".krg4-3333333333333333.partial", mode=0o644)
    assert kv4.cleanup_orphan_partials(tmp_path) == 0 and wide.exists()
    other = _orphan(tmp_path, ".krg4-4444444444444444.partial")
    monkeypatch.setattr(os, "getuid", lambda: other.stat().st_uid + 1)  # come se il file fosse di un altro utente
    assert kv4.cleanup_orphan_partials(tmp_path) == 0 and other.exists()


def test_restore_name_decrypt_removes_crash_leftovers(tmp_path: Path) -> None:
    enc = tmp_path / "e.krg"
    enc.write_bytes(pack(b"contenuto", name="originale.txt"))
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    leftover = _orphan(out_dir, ".krg4-89abcdef01234567.partial")  # lasciato da un processo terminato (kill/crash)
    res, final = decrypt_file(enc, lambda meta: out_dir / kv4.sanitize_restored_name(meta["name"]), PW,
                              partial_dir=out_dir)
    assert final.read_bytes() == b"contenuto" and not leftover.exists()
    assert [p.name for p in out_dir.iterdir()] == ["originale.txt"]


def test_meta_ts_limit_is_js_safe_integer(monkeypatch: pytest.MonkeyPatch) -> None:
    """KI-16 / AUD-11: |ts| <= 2^53-1 (come il Web Terminal) sia in cifratura sia in lettura."""
    top = 2**53 - 1
    assert kv4.META_TS_MAX == top
    assert unpack(pack(b"abc", timestamp=top)).metadata["ts"] == top
    assert unpack(pack(b"abc", timestamp=-top)).metadata["ts"] == -top
    for bad in (top + 1, 2**64, -(top + 1)):
        with pytest.raises(ValueError, match="timestamp fuori intervallo"):
            pack(b"abc", timestamp=bad)
        raw = b'{"v":4,"size":3,"ts":%d,"p":"custom"}' % bad
        rejects(_with_meta(monkeypatch, raw), match="ts")
    ok = b'{"v":4,"size":3,"ts":%d,"p":"custom"}' % top
    assert unpack(_with_meta(monkeypatch, ok)).metadata["ts"] == top
