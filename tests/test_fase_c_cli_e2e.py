"""Fase C: prova end-to-end della CLI (sottoprocessi, HOME e configurazione temporanee, KDF veloce solo per i test).

Percorso: ``recovery new`` -> ``identity from-recovery`` -> ``identity new`` + ``export`` -> ``encrypt --v4 --to
--to-recovery --no-passphrase`` -> ``decrypt --identity`` e ``decrypt --recovery --shares-file``; poi i casi di errore
(quote sbagliate, busta alterata, identita' estranea) che non devono lasciare alcun file in uscita.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
ROOT = Path(__file__).resolve().parent.parent
PASS = "passphrase-identita-e2e"
TEXT = "Relazione riservata della fase C.\nSeconda riga con accenti: perche', cosi'.\n" * 40


class Env:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        (tmp / "home").mkdir()
        self.env = {**os.environ, "HOME": str(tmp / "home"), "USERPROFILE": str(tmp / "home"),
                    "KRYPTOGRAM_CONFIG_DIR": str(tmp / "cfg"), "KRYPTOGRAM_TEST_FAST_KDF": "1",
                    "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(ROOT)}
        for var in ("KRYPTOGRAM_ALPHABET_KEY", "KRYPTOGRAM_PASSPHRASE", "KG_PASSPHRASE"):
            self.env.pop(var, None)

    def run(self, *args: str | Path, stdin: str | None = "") -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, "-m", "kryptogram", *map(str, args)], input=stdin, capture_output=True,
                              text=True, encoding="utf-8", env=self.env, cwd=self.tmp, check=False, timeout=300)

    def leftovers(self, *names: str) -> list[str]:
        """File presenti in tmp (esclusi quelli attesi): cerca anche i ``.partial`` e i ``.krg4-*`` residui."""
        return sorted(p.name for p in self.tmp.iterdir() if p.is_file() and p.name not in names)


def _shares(env: Env, label: str) -> tuple[Path, list[str]]:
    r = env.run("recovery", "new", "-k", "2", "-n", "3")
    assert r.returncode == 0, r.stderr
    texts = re.findall(r"Quota \d+/3 \(indice \S+\): (\S+)", r.stdout)
    assert len(texts) == 3
    path = env.tmp / f"{label}.shares"
    path.write_text("\n".join(texts[:2]) + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path, texts


@pytest.fixture
def world(tmp_path: Path) -> dict[str, Path]:
    env = Env(tmp_path)
    shares, texts = _shares(env, "rec")
    r = env.run("identity", "from-recovery", "--shares-file", shares, "--out", "rec.krgpub")
    assert r.returncode == 0, r.stderr
    r = env.run("identity", "new", "--name", "pc", "--passphrase-stdin", stdin=f"{PASS}\n")
    assert r.returncode == 0, r.stderr
    assert "rid (SHA3-256):" in r.stdout
    r = env.run("identity", "export", "--name", "pc", "--out", "pc.krgpub")
    assert r.returncode == 0, r.stderr
    plain = tmp_path / "doc.txt"
    plain.write_text(TEXT, encoding="utf-8")
    r = env.run("encrypt", "--v4", "--in", plain, "--out", "doc.krg", "--to", "pc.krgpub", "--to-recovery",
                "rec.krgpub", "--no-passphrase", stdin=None)
    assert r.returncode == 0, r.stderr
    assert "2 destinatari" in r.stdout and "nessun segreto usato" in r.stdout
    return {"env": env, "shares": shares, "plain": plain, "tmp": tmp_path}  # type: ignore[dict-item]


def test_identity_list_and_scan(world: dict[str, Path]) -> None:
    env: Env = world["env"]  # type: ignore[assignment]
    r = env.run("identity", "list")
    assert r.returncode == 0 and "pc" in r.stdout and "rid " in r.stdout
    r = env.run("scan", "doc.krg")
    assert r.returncode == 0
    assert "nessuna KDF (solo destinatari)" in r.stdout and "destinatari: 2" in r.stdout
    assert "ATTENZIONE" not in r.stdout and "Argon2id" not in r.stdout


def test_decrypt_with_identity_and_with_recovery_are_identical(world: dict[str, Path]) -> None:
    env: Env = world["env"]  # type: ignore[assignment]
    r = env.run("decrypt", "--in", "doc.krg", "--out", "by_id.txt", "--identity", "pc", "--passphrase-stdin", "-v",
                stdin=f"{PASS}\n")
    assert r.returncode == 0, r.stderr
    assert "identita' 'pc'" in r.stderr
    r = env.run("decrypt", "--in", "doc.krg", "--out", "by_rec.txt", "--recovery", "--shares-file", world["shares"],
                "-v")
    assert r.returncode == 0, r.stderr
    assert "recupero" in r.stderr
    a, b = (world["tmp"] / "by_id.txt").read_bytes(), (world["tmp"] / "by_rec.txt").read_bytes()
    assert a == b == world["plain"].read_bytes()
    assert not [n for n in env.leftovers() if n.endswith(".partial") or n.startswith(".krg4-")]


def test_decrypt_wrong_shares_leaves_no_output(world: dict[str, Path]) -> None:
    env: Env = world["env"]  # type: ignore[assignment]
    other, _ = _shares(env, "altro")  # set di recupero valido ma diverso
    before = env.leftovers()
    r = env.run("decrypt", "--in", "doc.krg", "--out", "x.txt", "--recovery", "--shares-file", other)
    assert r.returncode == 1 and "Autenticazione fallita" in r.stderr
    assert env.leftovers() == before
    # quota non valida (checksum): errore di formato, nessuna uscita
    bad = env.tmp / "bad.shares"
    bad.write_text("ms12abcdsxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n", encoding="utf-8")
    bad.chmod(0o600)
    r = env.run("decrypt", "--in", "doc.krg", "--out", "y.txt", "--recovery", "--shares-file", bad)
    assert r.returncode == 1 and "Errore" in r.stderr
    assert not (env.tmp / "y.txt").exists() and not (env.tmp / "y.txt.partial").exists()
    # una sola quota su due: ricostruzione impossibile
    one = env.tmp / "one.shares"
    one.write_text(world["shares"].read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")
    one.chmod(0o600)
    r = env.run("decrypt", "--in", "doc.krg", "--out", "z.txt", "--recovery", "--shares-file", one)
    assert r.returncode == 1 and not (env.tmp / "z.txt").exists()
    # file di quote leggibile da altri: rifiutato
    if os.name == "posix":
        world["shares"].chmod(0o644)
        r = env.run("decrypt", "--in", "doc.krg", "--out", "w.txt", "--recovery", "--shares-file", world["shares"])
        assert r.returncode == 1 and "accessibile ad altri" in r.stderr and not (env.tmp / "w.txt").exists()
        world["shares"].chmod(0o600)


def test_decrypt_wrong_identity_passphrase_and_foreign_identity(world: dict[str, Path]) -> None:
    env: Env = world["env"]  # type: ignore[assignment]
    r = env.run("decrypt", "--in", "doc.krg", "--out", "a.txt", "--identity", "pc", "--passphrase-stdin",
                stdin="passphrase-sbagliata\n")
    assert r.returncode == 1 and "Autenticazione fallita" in r.stderr and not (env.tmp / "a.txt").exists()
    # identita' valida ma non destinataria: stesso errore di una quota sbagliata, nessun file
    r = env.run("identity", "new", "--name", "estranea", "--passphrase-stdin", stdin=f"{PASS}\n")
    assert r.returncode == 0, r.stderr
    r = env.run("decrypt", "--in", "doc.krg", "--out", "b.txt", "--identity", "estranea", "--passphrase-stdin",
                stdin=f"{PASS}\n")
    assert r.returncode == 1 and "Autenticazione fallita" in r.stderr and not (env.tmp / "b.txt").exists()
    # --identity su una busta senza destinatari: rifiutato prima di chiedere segreti
    plain = world["plain"]
    r = env.run("encrypt", "--v4", "--in", plain, "--out", "pw.krg", "--passphrase-stdin", stdin="pw-di-prova-1\n")
    assert r.returncode == 0, r.stderr
    r = env.run("decrypt", "--in", "pw.krg", "--out", "c.txt", "--identity", "pc", stdin=f"{PASS}\n")
    assert r.returncode == 1 and not (env.tmp / "c.txt").exists()
    # una busta solo-destinatari senza --identity/--recovery non chiede nulla e non scrive nulla
    r = env.run("decrypt", "--in", "doc.krg", "--out", "d.txt", "--passphrase-stdin", stdin=f"{PASS}\n")
    assert r.returncode == 1 and not (env.tmp / "d.txt").exists()
    assert not [n for n in env.leftovers() if n.endswith(".partial") or n.startswith(".krg4-")]


def test_tampered_envelope_leaves_no_output_and_error_is_uniform(world: dict[str, Path]) -> None:
    env: Env = world["env"]  # type: ignore[assignment]
    raw = (world["tmp"] / "doc.krg").read_bytes()
    # offset: intestazione 58, TLV RECIPIENTS: 6 + 1 + n*1738; slot 0 = ct|nonce|wrapped_dek
    slot0 = 58 + 6 + 1 + 1  # dopo kem_suite
    spots = {
        "ct_pq": slot0 + 10,
        "wrap_nonce": slot0 + 1665 + 3,
        "wrapped_dek": slot0 + 1665 + 24 + 5,
        "corpo": len(raw) - 40,
    }
    messages: dict[str, str] = {}
    for label, pos in spots.items():
        bad = bytearray(raw)
        bad[pos] ^= 0x01
        (world["tmp"] / f"t_{label}.krg").write_bytes(bytes(bad))
        out = f"t_{label}.out"
        r = env.run("decrypt", "--in", f"t_{label}.krg", "--out", out, "--recovery", "--shares-file", world["shares"])
        assert r.returncode == 1, label
        assert not (env.tmp / out).exists() and not (env.tmp / f"{out}.partial").exists(), label
        messages[label] = r.stderr.strip()
    # uno slot manomesso (ct, nonce, dek) e' indistinguibile da una chiave sbagliata: stesso messaggio
    assert len({messages["ct_pq"], messages["wrap_nonce"], messages["wrapped_dek"]}) == 1
    assert "Autenticazione fallita" in messages["ct_pq"]
    assert "slot" not in messages["ct_pq"].lower() and "destinatario" not in messages["ct_pq"].lower()
    # intestazione o struttura alterate: errore di formato, sempre senza uscita
    for label, mutate in {
        "magic": lambda b: b.__setitem__(0, 0x00),
        "flag": lambda b: b.__setitem__(5, b[5] | 0x80),
        "kdf": lambda b: b.__setitem__(8, 0x01),
        "troncata": lambda b: b.__delitem__(slice(len(b) - 100, len(b))),
    }.items():
        bad = bytearray(raw)
        mutate(bad)
        (world["tmp"] / f"s_{label}.krg").write_bytes(bytes(bad))
        out = f"s_{label}.out"
        r = env.run("decrypt", "--in", f"s_{label}.krg", "--out", out, "--recovery", "--shares-file", world["shares"])
        assert r.returncode == 1, label
        assert not (env.tmp / out).exists() and not (env.tmp / f"{out}.partial").exists(), label
    assert not [n for n in env.leftovers() if n.endswith(".partial") or n.startswith(".krg4-")]


def test_restore_name_failure_leaves_no_file(world: dict[str, Path]) -> None:
    env: Env = world["env"]  # type: ignore[assignment]
    raw = bytearray((world["tmp"] / "doc.krg").read_bytes())
    raw[len(raw) - 40] ^= 0x01
    (world["tmp"] / "bad.krg").write_bytes(bytes(raw))
    r = env.run("decrypt", "--in", "bad.krg", "--restore-name", "--out-dir", "ripristino", "--recovery",
                "--shares-file", world["shares"])
    assert r.returncode == 1
    out_dir = env.tmp / "ripristino"
    assert not out_dir.exists() or list(out_dir.iterdir()) == []


def test_blind_encrypt_option_errors(world: dict[str, Path]) -> None:
    env: Env = world["env"]  # type: ignore[assignment]
    plain = world["plain"]
    for extra in (["--no-passphrase"], ["--to", "pc.krgpub", "--no-passphrase", "--psk"]):
        r = env.run("encrypt", "--v4", "--in", plain, "--out", "e.krg", *extra, stdin=None)
        assert r.returncode == 1 and not (env.tmp / "e.krg").exists() and not (env.tmp / "e.krg.partial").exists()
    r = env.run("encrypt", "--v4", "--in", plain, "--out", "e.krg", "--to", "doc.krg", "--no-passphrase", stdin=None)
    assert r.returncode == 1 and not (env.tmp / "e.krg").exists() and not (env.tmp / "e.krg.partial").exists()
