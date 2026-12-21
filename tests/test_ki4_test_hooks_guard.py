"""KI-4: i ganci di test insicuri funzionano solo con il consenso esplicito KRYPTOGRAM_ALLOW_TEST_HOOKS=1."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from kryptogram import cli as kg_cli
from kryptogram.fido2 import FakePrfProvider

ROOT = Path(__file__).resolve().parent.parent
PW = "correct horse battery staple"


def _run(tmp_path: Path, *args: str, env: dict[str, str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    full = {k: v for k, v in os.environ.items() if not k.startswith("KRYPTOGRAM_")}
    full.update({"KRYPTOGRAM_CONFIG_DIR": str(tmp_path / "cfg"), "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(ROOT)})
    full.update(env)
    return subprocess.run([sys.executable, "-m", "kryptogram", *args], input=stdin, capture_output=True, text=True,
                          encoding="utf-8", env=full, cwd=ROOT, check=False, timeout=300)


def test_fast_kdf_senza_consenso_rifiutato(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAST_KDF", "1")
    monkeypatch.delenv("KRYPTOGRAM_ALLOW_TEST_HOOKS")
    with pytest.raises(kg_cli.CliError, match="KRYPTOGRAM_TEST_FAST_KDF"):
        kg_cli._kdf_for_encrypt()


def test_fast_kdf_con_consenso_funziona(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAST_KDF", "1")
    monkeypatch.setenv("KRYPTOGRAM_ALLOW_TEST_HOOKS", "1")
    params = kg_cli._kdf_for_encrypt()
    assert params is not None and params == kg_cli.KDFParams(8192, 1, 1)


def test_fast_kdf_non_impostato_non_serve_consenso(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KRYPTOGRAM_TEST_FAST_KDF", raising=False)
    monkeypatch.delenv("KRYPTOGRAM_ALLOW_TEST_HOOKS")
    assert kg_cli._kdf_for_encrypt() is None


def test_fake_fido2_senza_consenso_rifiutato(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAKE_FIDO2", "1")
    monkeypatch.delenv("KRYPTOGRAM_ALLOW_TEST_HOOKS")
    with pytest.raises(kg_cli.CliError, match="KRYPTOGRAM_TEST_FAKE_FIDO2"):
        kg_cli._get_provider()


def test_fake_fido2_con_consenso_funziona(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAKE_FIDO2", "1")
    monkeypatch.setenv("KRYPTOGRAM_ALLOW_TEST_HOOKS", "1")
    assert isinstance(kg_cli._get_provider(), FakePrfProvider)


def test_consenso_diverso_da_1_non_basta(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAST_KDF", "1")
    monkeypatch.setenv("KRYPTOGRAM_ALLOW_TEST_HOOKS", "true")
    with pytest.raises(kg_cli.CliError):
        kg_cli._kdf_for_encrypt()


def test_cli_cifratura_con_hook_senza_consenso_exit_non_zero(tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_text("segreto", encoding="utf-8")
    out = tmp_path / "out.kg"
    r = _run(tmp_path, "encrypt", "--in", str(src), "--out", str(out), "--passphrase-stdin",
             env={"KRYPTOGRAM_TEST_FAST_KDF": "1"}, stdin=f"{PW}\n")
    assert r.returncode != 0
    assert "KRYPTOGRAM_TEST_FAST_KDF" in r.stderr
    assert not out.exists()


def test_cli_fido2_finto_senza_consenso_exit_non_zero(tmp_path: Path) -> None:
    r = _run(tmp_path, "fido2", "enroll", "--name", "x", env={"KRYPTOGRAM_TEST_FAKE_FIDO2": "1"})
    assert r.returncode != 0
    assert "KRYPTOGRAM_TEST_FAKE_FIDO2" in r.stderr


def test_cli_con_consenso_funziona(tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_text("segreto", encoding="utf-8")
    out = tmp_path / "out.kg"
    r = _run(tmp_path, "encrypt", "--in", str(src), "--out", str(out), "--passphrase-stdin",
             env={"KRYPTOGRAM_TEST_FAST_KDF": "1", "KRYPTOGRAM_ALLOW_TEST_HOOKS": "1"}, stdin=f"{PW}\n")
    assert r.returncode == 0, r.stdout + r.stderr
    assert out.exists()
