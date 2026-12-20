"""Firma e policy del firmatario verificate PRIMA di chiedere segreti o sbloccare identita' / recupero (CLI KRG4).

Prova: con firma alterata, firmatario sbagliato o ``--require-signature`` su busta non firmata la CLI fallisce senza
leggere la passphrase dell'identita' ne' le quote (spy su ``load_identity`` e sulla lettura dei segreti) e senza
file in uscita; con firma valida tutto funziona come prima; il cambio del file tra le due passate e' rilevato.
"""

from __future__ import annotations

import dataclasses
import io
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography")
from kryptogram import cli  # noqa: E402
from kryptogram import v4 as kv4  # noqa: E402
from kryptogram.crypto import EnvelopeError, SignatureError  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PASS = "passphrase-identita-verify"
TEXT = "Contenuto firmato per la prova di verifica anticipata.\n" * 50


class Env:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        (tmp / "home").mkdir()
        self.vars = {"HOME": str(tmp / "home"), "USERPROFILE": str(tmp / "home"),
                     "KRYPTOGRAM_CONFIG_DIR": str(tmp / "cfg"), "KRYPTOGRAM_TEST_FAST_KDF": "1",
                     "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(ROOT)}
        self.env = {**os.environ, **self.vars}
        for var in ("KRYPTOGRAM_ALPHABET_KEY", "KRYPTOGRAM_PASSPHRASE", "KG_PASSPHRASE"):
            self.env.pop(var, None)

    def run(self, *args: str | Path, stdin: str | None = "") -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, "-m", "kryptogram", *map(str, args)], input=stdin, capture_output=True,
                              text=True, encoding="utf-8", env=self.env, cwd=self.tmp, check=False, timeout=300)

    def leftovers(self, *names: str) -> list[str]:
        return sorted(p.name for p in self.tmp.iterdir() if p.is_file() and p.name not in names)


@pytest.fixture
def world(tmp_path: Path) -> Env:
    env = Env(tmp_path)
    (tmp_path / "doc.txt").write_text(TEXT, encoding="utf-8")
    r = env.run("identity", "new", "--name", "pc", "--passphrase-stdin", stdin=f"{PASS}\n")
    assert r.returncode == 0, r.stderr
    assert env.run("identity", "export", "--name", "pc", "--out", "pc.krgpub").returncode == 0
    for prefix in ("alice", "mallory"):
        r = env.run("keygen", "--pq", "--out", prefix)
        assert r.returncode == 0, r.stderr
    r = env.run("encrypt", "--v4", "--in", "doc.txt", "--out", "signed.krg", "--to", "pc.krgpub", "--no-passphrase",
                "--sign-key", "alice.pqsk", stdin=None)
    assert r.returncode == 0, r.stderr
    r = env.run("encrypt", "--v4", "--in", "doc.txt", "--out", "unsigned.krg", "--to", "pc.krgpub",
                "--no-passphrase", stdin=None)
    assert r.returncode == 0, r.stderr
    return env


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch, world: Env) -> list[str]:
    """Esecuzione in-process della CLI: ogni lettura di segreti o sblocco di identita' e' registrato e vietato."""
    for key, value in world.vars.items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(world.tmp)
    calls: list[str] = []

    def forbid(name: str) -> Any:
        def _f(*_a: Any, **_k: Any) -> Any:
            calls.append(name)
            raise AssertionError(f"{name} non doveva essere chiamata")
        return _f

    monkeypatch.setattr(cli.kryptogram_identity, "load_identity", forbid("load_identity"))
    monkeypatch.setattr(cli, "_read_secret_line", forbid("_read_secret_line"))
    monkeypatch.setattr(cli, "read_passphrase", forbid("read_passphrase"))
    monkeypatch.setattr(cli.kryptogram_recovery, "read_shares_file", forbid("read_shares_file"))
    monkeypatch.setattr(cli.kem, "recovery_keypair", forbid("recovery_keypair"))
    return calls


def _run_cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    rc = cli.main(argv)
    return rc, capsys.readouterr().err


def _flip_signature(world: Env, name: str = "bad_sig.krg") -> None:
    raw = bytearray((world.tmp / "signed.krg").read_bytes())
    raw[-10] ^= 0x01  # dentro la firma finale
    (world.tmp / name).write_bytes(bytes(raw))


def _flip_body(world: Env, name: str = "bad_body.krg") -> None:
    raw = bytearray((world.tmp / "signed.krg").read_bytes())
    raw[len(raw) - kv4.SIGNATURE_LEN - 30] ^= 0x01  # regione cifrata
    (world.tmp / name).write_bytes(bytes(raw))


@pytest.mark.parametrize("mode", ["sig", "body"])
def test_altered_envelope_fails_before_identity_unlock(
    world: Env, spy: list[str], capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    (_flip_signature if mode == "sig" else _flip_body)(world, "bad.krg")
    rc, err = _run_cli(["decrypt", "--in", "bad.krg", "--out", "o.txt", "--identity", "pc", "--passphrase-stdin"],
                       capsys)
    assert rc == 1 and "Firma ibrida ML-DSA-87 + ECDSA P-384 non valida" in err
    assert spy == [] and not (world.tmp / "o.txt").exists()
    assert not world.leftovers("doc.txt", "signed.krg", "unsigned.krg", "bad.krg", "pc.krgpub", "alice.pqsk",
                               "alice.pqpk", "mallory.pqsk", "mallory.pqpk")


def test_altered_envelope_fails_before_recovery_shares(
    world: Env, spy: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    _flip_signature(world, "bad.krg")
    (world.tmp / "never.shares").write_text("ms10fakefakefake\n", encoding="utf-8")
    rc, err = _run_cli(["decrypt", "--in", "bad.krg", "--out", "o.txt", "--recovery", "--shares-file",
                        "never.shares"], capsys)
    assert rc == 1 and "non valida" in err
    assert spy == [] and not (world.tmp / "o.txt").exists()


def test_wrong_signer_fails_before_unlock(world: Env, spy: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    rc, err = _run_cli(["decrypt", "--in", "signed.krg", "--out", "o.txt", "--identity", "pc", "--passphrase-stdin",
                        "--verify-key", "mallory.pqpk"], capsys)
    assert rc == 1 and "Firmatario inatteso" in err
    assert spy == [] and not (world.tmp / "o.txt").exists()


def test_verify_key_on_unsigned_fails_before_unlock(
    world: Env, spy: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    rc, err = _run_cli(["decrypt", "--in", "unsigned.krg", "--out", "o.txt", "--identity", "pc",
                        "--passphrase-stdin", "--verify-key", "alice.pqpk"], capsys)
    assert rc == 1 and "non e' firmata" in err
    assert spy == [] and not (world.tmp / "o.txt").exists()


def test_require_signature_on_unsigned_fails_before_unlock(
    world: Env, spy: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    rc, err = _run_cli(["decrypt", "--in", "unsigned.krg", "--out", "o.txt", "--identity", "pc",
                        "--passphrase-stdin", "--require-signature"], capsys)
    assert rc == 1 and "non e' firmata" in err
    assert spy == [] and not (world.tmp / "o.txt").exists()


def test_subprocess_no_secret_needed_to_reject(world: Env) -> None:
    """Senza --passphrase-stdin e senza TTY leggere il segreto darebbe un altro errore: deve vincere la firma."""
    _flip_signature(world, "bad.krg")
    r = world.run("decrypt", "--in", "bad.krg", "--out", "o.txt", "--identity", "pc", stdin="")
    assert r.returncode == 1 and "Firma ibrida" in r.stderr and "stdin" not in r.stderr
    r = world.run("decrypt", "--in", "signed.krg", "--out", "o.txt", "--identity", "pc", "--verify-key",
                  "mallory.pqpk", stdin="")
    assert r.returncode == 1 and "Firmatario inatteso" in r.stderr and "stdin" not in r.stderr
    assert not (world.tmp / "o.txt").exists() and not (world.tmp / "o.txt.partial").exists()


def test_valid_signature_works_as_before(world: Env) -> None:
    r = world.run("decrypt", "--in", "signed.krg", "--out", "o.txt", "--identity", "pc", "--passphrase-stdin",
                  "--verify-key", "alice.pqpk", "--require-signature", stdin=f"{PASS}\n")
    assert r.returncode == 0, r.stderr
    assert (world.tmp / "o.txt").read_text(encoding="utf-8") == TEXT
    assert "valida" in r.stdout and re.search(r"firmatario SHA3-256 [0-9a-f]{64}", r.stdout)
    # busta non firmata senza policy: come prima
    r = world.run("decrypt", "--in", "unsigned.krg", "--out", "u.txt", "--identity", "pc", "--passphrase-stdin",
                  stdin=f"{PASS}\n")
    assert r.returncode == 0 and "non firmata" in r.stdout


def test_wrong_identity_passphrase_still_uniform_after_valid_signature(world: Env) -> None:
    r = world.run("decrypt", "--in", "signed.krg", "--out", "o.txt", "--identity", "pc", "--passphrase-stdin",
                  stdin="passphrase-sbagliata\n")
    assert r.returncode == 1 and not (world.tmp / "o.txt").exists()


def test_valid_signature_unlocks_after_verification(
    world: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Ordine: la verifica precede la lettura del segreto."""
    for key, value in world.vars.items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(world.tmp)
    order: list[str] = []
    real_verify = kv4.verify_envelope_signature
    real_read = cli._read_secret_line

    def verify(*a: Any, **k: Any) -> Any:
        order.append("verify")
        return real_verify(*a, **k)

    def read(prompt: str, allow: bool = False) -> str:
        order.append("secret")
        return PASS if "identita" in prompt else real_read(prompt, allow)

    monkeypatch.setattr(kv4, "verify_envelope_signature", verify)
    monkeypatch.setattr(cli, "_read_secret_line", read)
    assert cli.main(["decrypt", "--in", "signed.krg", "--out", "o.txt", "--identity", "pc"]) == 0
    assert order[:2] == ["verify", "secret"]
    assert (world.tmp / "o.txt").read_text(encoding="utf-8") == TEXT
    capsys.readouterr()


# ---------------------------------------------------------------- cambio del file tra le due passate
def test_file_changed_between_passes_is_detected_cli(
    world: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for key, value in world.vars.items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(world.tmp)
    monkeypatch.setattr(cli, "_read_secret_line", lambda *_a, **_k: PASS)
    target = world.tmp / "signed.krg"
    real_verify = kv4.verify_envelope_signature

    def verify_then_tamper(*a: Any, **k: Any) -> Any:
        verified = real_verify(*a, **k)
        raw = bytearray(target.read_bytes())
        raw[len(raw) - kv4.SIGNATURE_LEN - 30] ^= 0x01  # modifica in place dopo la verifica
        target.write_bytes(bytes(raw))
        return verified

    monkeypatch.setattr(kv4, "verify_envelope_signature", verify_then_tamper)
    rc = cli.main(["decrypt", "--in", "signed.krg", "--out", "o.txt", "--identity", "pc"])
    assert rc == 1 and capsys.readouterr().err.startswith("Errore:")
    assert not (world.tmp / "o.txt").exists() and not (world.tmp / "o.txt.partial").exists()


def _signed_bytes(world: Env) -> bytes:
    return (world.tmp / "signed.krg").read_bytes()


def test_pinned_hash_mismatch_detected_and_no_output(world: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in world.vars.items():
        monkeypatch.setenv(key, value)
    raw = _signed_bytes(world)
    ident = pytest.importorskip("kryptogram.identity")
    sk = ident.load_identity("pc", PASS)
    try:
        with io.BytesIO(raw) as src:
            verified = kv4.verify_envelope_signature(src)
            assert verified is not None
            out = io.BytesIO()
            res = kv4.decrypt_stream(src, out, identities=[sk], verified=verified)
            assert res.signed and out.getvalue()
            bad = dataclasses.replace(verified, stream_hash=bytes(64))
            src.seek(0)
            with pytest.raises(EnvelopeError, match="cambiato"):
                kv4.decrypt_stream(src, io.BytesIO(), identities=[sk], verified=bad)
            for field, value in (("prefix", verified.prefix[:-1] + bytes([verified.prefix[-1] ^ 0x01])),
                                 ("signature", bytes(len(verified.signature))),
                                 ("file_size", verified.file_size + 1)):
                src.seek(0)
                with pytest.raises(EnvelopeError, match="cambiato"):
                    kv4.decrypt_stream(src, io.BytesIO(), identities=[sk],
                                       verified=dataclasses.replace(verified, **{field: value}))
    finally:
        sk.wipe()


def test_verified_with_unsigned_or_path_is_rejected(world: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in world.vars.items():
        monkeypatch.setenv(key, value)
    signed = _signed_bytes(world)
    unsigned = (world.tmp / "unsigned.krg").read_bytes()
    ident = pytest.importorskip("kryptogram.identity")
    sk = ident.load_identity("pc", PASS)
    try:
        verified = kv4.verify_envelope_signature(io.BytesIO(signed))
        assert verified is not None
        with pytest.raises(EnvelopeError, match="cambiato"):
            kv4.decrypt_stream(io.BytesIO(unsigned), io.BytesIO(), identities=[sk], verified=verified)
        with pytest.raises(ValueError, match="stesso descrittore"):
            kv4.decrypt_stream(world.tmp / "signed.krg", io.BytesIO(), identities=[sk], verified=verified)
    finally:
        sk.wipe()


def test_verify_envelope_signature_policy_and_unsigned(world: Env) -> None:
    signed, unsigned = _signed_bytes(world), (world.tmp / "unsigned.krg").read_bytes()
    assert kv4.verify_envelope_signature(io.BytesIO(unsigned)) is None
    with pytest.raises(SignatureError):
        kv4.verify_envelope_signature(io.BytesIO(unsigned), require_signature=True)
    other = bytes.fromhex((world.tmp / "mallory.pqpk").read_text().strip())
    with pytest.raises(SignatureError, match="inatteso"):
        kv4.verify_envelope_signature(io.BytesIO(signed), expected_signer=other)
    good = bytes.fromhex((world.tmp / "alice.pqpk").read_text().strip())
    v = kv4.verify_envelope_signature(io.BytesIO(signed), expected_signer=good)
    assert v is not None and v.signer_pk == good
    bad = bytearray(signed)
    bad[-5] ^= 1
    with pytest.raises(SignatureError):
        kv4.verify_envelope_signature(io.BytesIO(bytes(bad)))
