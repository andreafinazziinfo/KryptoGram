"""Test del KEM ibrido ML-KEM-1024 + P-384 (docs/spec-krg4-recipients.md) e cross-check con @noble/post-quantum."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from kryptogram import kem
from kryptogram.v4 import hkdf_sha512

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "vectors"
NOBLE_SCRIPT = VECTORS / "kem_noble_check.mjs"
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973


@pytest.fixture(scope="module")
def pair() -> tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]:
    return kem.generate()


def noble_secret(seed: bytes) -> kem.RecipientSecretKey:
    expanded = hashlib.shake_256(seed).digest(112)
    return kem.RecipientSecretKey(expanded[:64], expanded[64:])


# --- Dimensioni e codifica --------------------
def test_sizes_and_roundtrip(pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]) -> None:
    sk, pk = pair
    ss, ct = kem.encapsulate(pk)
    assert (len(ss), len(ct), len(pk.to_bytes()), len(sk.to_bytes())) == (32, 1665, 1666, 113)
    assert pk.to_bytes()[0] == 1 and sk.to_bytes()[0] == 1
    assert kem.decapsulate(sk, ct) == ss
    assert kem.RecipientPublicKey.from_bytes(pk.to_bytes()) == pk
    assert kem.RecipientSecretKey.from_bytes(sk.to_bytes()) == sk
    assert pk.rid == hashlib.sha3_256(pk.to_bytes()).digest()
    assert sk.public_key() == pk


def test_encapsulations_are_fresh(pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]) -> None:
    _, pk = pair
    (ss1, ct1), (ss2, ct2) = kem.encapsulate(pk), kem.encapsulate(pk)
    assert ss1 != ss2 and ct1 != ct2


def test_secret_key_repr_hides_material(pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]) -> None:
    sk, _ = pair
    assert sk.seed_pq.hex() not in repr(sk) and sk.scalar.hex() not in repr(sk)


def test_combiner_matches_spec(pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]) -> None:
    """ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label), ricalcolato a mano."""
    from cryptography.hazmat.primitives.asymmetric import ec, mlkem

    sk, pk = pair
    ss, ct = kem.encapsulate(pk)
    ss_pq = mlkem.MLKEM1024PrivateKey.from_seed_bytes(sk.seed_pq).decapsulate(ct[:1568])
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ct[1568:])
    ss_t = ec.derive_private_key(int.from_bytes(sk.scalar, "big"), ec.SECP384R1()).exchange(ec.ECDH(), peer)
    assert len(ss_t) == 48
    assert hashlib.sha3_256(ss_pq + ss_t + ct[1568:] + pk.ek_t + b"MLKEM1024-P384").digest() == ss


# --- Chiavi e ciphertext non validi --------------------
def test_invalid_public_keys(pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]) -> None:
    _, pk = pair
    raw = pk.to_bytes()
    with pytest.raises(kem.KemError, match="attesi"):
        kem.RecipientPublicKey.from_bytes(raw[:-1])
    with pytest.raises(kem.KemError, match="kem_suite"):
        kem.RecipientPublicKey.from_bytes(b"\x02" + raw[1:])
    with pytest.raises(kem.KemError, match="punto"):  # punto non sulla curva
        kem.RecipientPublicKey.from_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(kem.KemError, match="punto"):  # prefisso non 0x04 (compresso)
        kem.RecipientPublicKey.from_bytes(raw[:1 + 1568] + b"\x02" + raw[1 + 1568 + 1 :])
    with pytest.raises(kem.KemError, match="punto"):  # infinito / tutto zero
        kem.RecipientPublicKey.from_bytes(raw[:1 + 1568] + bytes(97))


def test_noncanonical_mlkem_ek_rejected_at_encapsulation(
    pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey],
) -> None:
    _, pk = pair
    bad = kem.RecipientPublicKey(b"\xff" * 1568 + pk.ek_t)  # coefficienti >= q
    with pytest.raises(kem.KemError):
        kem.encapsulate(bad)


@pytest.mark.parametrize("length", [0, 1, 1568, 1664, 1666, 3333])
def test_decapsulate_rejects_bad_ct_length(
    pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey], length: int
) -> None:
    with pytest.raises(kem.KemError, match="attesi"):
        kem.decapsulate(pair[0], bytes(length))


def test_decapsulate_rejects_invalid_point(pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]) -> None:
    sk, pk = pair
    _, ct = kem.encapsulate(pk)
    for bad_t in (bytes(97), b"\x04" + bytes(96), ct[1568:-1] + bytes([ct[-1] ^ 1]), b"\x03" + ct[1569:]):
        with pytest.raises(kem.KemError, match="punto"):
            kem.decapsulate(sk, ct[:1568] + bad_t)
    # coordinata >= p
    with pytest.raises(kem.KemError, match="punto"):
        kem.decapsulate(sk, ct[:1568] + b"\x04" + b"\xff" * 96)


def test_point_on_curve_helper(pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]) -> None:
    _, pk = pair
    assert kem.point_on_curve(pk.ek_t)
    assert not kem.point_on_curve(pk.ek_t[:-1])
    assert not kem.point_on_curve(b"\x04" + bytes(96))


def test_secret_key_validation() -> None:
    with pytest.raises(kem.KemError):
        kem.RecipientSecretKey(bytes(63), bytes(47) + b"\x01")
    with pytest.raises(kem.KemError):
        kem.RecipientSecretKey(bytes(64), bytes(48))  # scalare 0
    with pytest.raises(kem.KemError):
        kem.RecipientSecretKey(bytes(64), P384_N.to_bytes(48, "big"))  # scalare = n
    with pytest.raises(kem.KemError, match="attesi"):
        kem.RecipientSecretKey.from_bytes(bytes(10))
    with pytest.raises(kem.KemError, match="kem_suite"):
        kem.RecipientSecretKey.from_bytes(b"\x07" + bytes(112))


# --- Rifiuto implicito --------------------
def test_implicit_rejection_wrong_key_gives_different_secret(
    pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey],
) -> None:
    sk, pk = pair
    other, _ = kem.generate()
    ss, ct = kem.encapsulate(pk)
    wrong = kem.decapsulate(other, ct)  # nessuna eccezione
    assert len(wrong) == 32 and wrong != ss
    assert kem.decapsulate(other, ct) == wrong  # deterministico


def test_implicit_rejection_tampered_pq_part(pair: tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]) -> None:
    sk, pk = pair
    ss, ct = kem.encapsulate(pk)
    for i in (0, 100, 1567):
        tampered = ct[:i] + bytes([ct[i] ^ 1]) + ct[i + 1 :]
        out = kem.decapsulate(sk, tampered)
        assert out != ss and len(out) == 32
    tampered_t = ct[:1568] + kem.encapsulate(pk)[1][1568:]  # altro punto ECDH valido
    assert kem.decapsulate(sk, tampered_t) != ss


# --- Segreto di recupero --------------------
def test_recovery_keypair_is_deterministic_and_spec_conformant() -> None:
    secret = hashlib.sha256(b"recupero").digest()
    sk1, pk1 = kem.recovery_keypair(secret)
    sk2, pk2 = kem.recovery_keypair(secret)
    assert sk1 == sk2 and pk1 == pk2 and sk1.public_key() == pk1
    salt = b"KRYPTOGRAM-RECOVERY-v1"
    assert sk1.seed_pq == hkdf_sha512(secret, salt, b"mlkem1024", 64)
    assert sk1.scalar == hkdf_sha512(secret, salt, b"p384\x00", 48)  # primo candidato valido (i = 0)
    assert kem.recovery_keypair(secret + b"x")[1] != pk1
    ss, ct = kem.encapsulate(pk1)
    assert kem.decapsulate(sk1, ct) == ss


@pytest.mark.parametrize("length", [0, 15, 65])
def test_recovery_secret_length_checked(length: int) -> None:
    with pytest.raises(kem.KemError, match="16"):
        kem.recovery_keypair(bytes(length))


@pytest.mark.parametrize("length", [16, 20, 24, 28, 32, 64])
def test_recovery_secret_lengths_accepted(length: int) -> None:
    sk, pk = kem.recovery_keypair(bytes(range(length)))
    assert sk.public_key() == pk


def test_recovery_rejection_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    """Se il candidato i e' 0 o >= n si passa al successivo (i + 1)."""
    secret = bytes(range(32))
    salt = b"KRYPTOGRAM-RECOVERY-v1"
    good = hkdf_sha512(secret, salt, b"p384\x00", 48)
    real = kem._hkdf_sha512
    calls: list[bytes] = []

    def fake(ikm: bytes, salt_: bytes, info: bytes, length: int) -> bytes:
        if info.startswith(b"p384"):
            calls.append(info)
            if info == b"p384\x00":
                return bytes(48)  # scalare 0: da scartare
            if info == b"p384\x01":
                return b"\xff" * 48  # >= n: da scartare
        return real(ikm, salt_, info, length)

    monkeypatch.setattr(kem, "_hkdf_sha512", fake)
    sk, _ = kem.recovery_keypair(secret)
    assert calls == [b"p384\x00", b"p384\x01", b"p384\x02"]
    assert sk.scalar == real(secret, salt, b"p384\x02", 48) and sk.scalar != good


def test_recovery_rejection_loop_gives_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kem, "_hkdf_sha512", lambda ikm, salt, info, length: bytes(length))
    with pytest.raises(kem.KemError):
        kem.recovery_keypair(bytes(32))


# --- Backend assente --------------------
def test_missing_backend_gives_clear_italian_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import cryptography.hazmat.primitives.asymmetric as asym

    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.mlkem", None)
    monkeypatch.delattr(asym, "mlkem")
    with pytest.raises(kem.PQBackendUnavailableError, match="pq"):
        kem.generate()
    # la lettura delle chiavi pubbliche non richiede il backend
    assert kem.point_on_curve(bytes([4]) + bytes(96)) is False


# --- Vettori congelati e cross-check noble ---------------------------------------------------------------------------
def _vectors() -> dict[str, Any]:
    return dict(json.loads((VECTORS / "krg4_recipients_vectors.json").read_text(encoding="utf-8")))


def test_frozen_noble_kem_vector() -> None:
    """Il vettore KEM prodotto da @noble/post-quantum (congelato nel JSON) si decapsula a ss, senza Node."""
    vec = _vectors()["kem"]
    sk = noble_secret(bytes.fromhex(vec["seed"]))
    assert sk.public_key().to_bytes() == b"\x01" + bytes.fromhex(vec["ek"])
    assert kem.decapsulate(sk, bytes.fromhex(vec["ct"])) == bytes.fromhex(vec["ss"])


def _noble_env() -> dict[str, str] | None:
    node = shutil.which("node")
    for cand in (os.environ.get("NOBLE_DIR"), str(ROOT / "web")):
        if node and cand and (Path(cand) / "node_modules" / "@noble" / "post-quantum" / "hybrid.js").exists():
            return {**os.environ, "NOBLE_DIR": cand}
    return None


def _node(env: dict[str, str], *args: Path | str) -> None:
    node = shutil.which("node")
    assert node is not None
    proc = subprocess.run([node, str(NOBLE_SCRIPT), *map(str, args)],  # noqa: S603
                          env=env, capture_output=True, text=True, timeout=120, check=False)
    assert proc.returncode == 0, proc.stderr


def test_noble_cross_check(tmp_path: Path) -> None:
    """Node + @noble/post-quantum (NOBLE_DIR o web/node_modules) producono/consumano gli stessi segreti del Python."""
    env = _noble_env()
    if env is None and os.environ.get("CI_REQUIRE_NOBLE"):
        pytest.fail("CI_REQUIRE_NOBLE impostata ma Node o @noble/post-quantum (web/node_modules) mancano")
    if env is None:
        pytest.skip("Node o @noble/post-quantum (NOBLE_DIR) non disponibili")
    # (a) noble genera chiave + encapsulation deterministiche; il Python decapsula e ottiene lo stesso ss;
    #     e coincide col vettore congelato (nessuna deriva)
    gen = tmp_path / "gen.json"
    _node(env, "gen", gen)
    vec = json.loads(gen.read_text(encoding="utf-8"))
    keys = ("seed", "ek", "ct", "ss")
    assert {k: vec[k] for k in keys} == {k: _vectors()["kem"][k] for k in keys}
    sk = noble_secret(bytes.fromhex(vec["seed"]))
    assert kem.decapsulate(sk, bytes.fromhex(vec["ct"])) == bytes.fromhex(vec["ss"])
    # (b) chiave pubblica generata dal Python -> noble encapsula -> il Python decapsula
    py_sk, py_pk = kem.generate()
    (tmp_path / "in.json").write_text(json.dumps({"ek": py_pk.ek.hex()}), encoding="utf-8")
    _node(env, "encaps", tmp_path / "in.json", tmp_path / "out.json")
    out = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert kem.decapsulate(py_sk, bytes.fromhex(out["ct"])) == bytes.fromhex(out["ss"])
    # (c) il Python encapsula verso la chiave noble -> noble decapsula
    ss, ct = kem.encapsulate(kem.RecipientPublicKey(bytes.fromhex(vec["ek"])))
    (tmp_path / "dec_in.json").write_text(json.dumps({"seed": vec["seed"], "ct": ct.hex()}), encoding="utf-8")
    _node(env, "decaps", tmp_path / "dec_in.json", tmp_path / "dec_out.json")
    assert bytes.fromhex(json.loads((tmp_path / "dec_out.json").read_text(encoding="utf-8"))["ss"]) == ss
