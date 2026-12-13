"""Test della CLI (subprocess): roundtrip, errori puliti, --force, firma, --no-lossless, chiave alfabeto."""

from __future__ import annotations

import base64
import getpass
import io
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import kryptogram.cli as kg_cli
from kryptogram.alphabet import glyphs_to_italian, italian_to_glyphs

ROOT = Path(__file__).resolve().parent.parent
CLI = str(ROOT / "kg_cli.py")
PW = "passphrase-cli-test"
TEXT = "Andrea conferma l'appuntamento per domani alle 18:30."


_SECRET_COMMANDS = ("encrypt", "decrypt", "migrate", "transliterate")


def run(
    *args: str, stdin: str | None = f"{PW}\n", env: dict[str, str] | None = None, flag: bool = True
) -> subprocess.CompletedProcess[str]:
    """Esegue la CLI. Se si passa stdin, i comandi che leggono segreti ricevono --passphrase-stdin (``flag``)."""
    if flag and stdin is not None and args and args[0] in _SECRET_COMMANDS:
        args = (*args, "--passphrase-stdin")
    full_env = {**os.environ, "KRYPTOGRAM_TEST_FAST_KDF": "1", "PYTHONIOENCODING": "utf-8"}
    full_env.pop("KRYPTOGRAM_ALPHABET_KEY", None)
    full_env.update(env or {})
    return subprocess.run([sys.executable, "-m", "kryptogram", *args], input=stdin, capture_output=True, text=True,
                          encoding="utf-8", env=full_env, cwd=ROOT, check=False)


@pytest.fixture
def plain(tmp_path: Path) -> Path:
    p = tmp_path / "in.txt"
    p.write_text(TEXT, encoding="utf-8")
    return p


def enc(plain: Path, out: Path, *extra: str, **kw: Any) -> subprocess.CompletedProcess[str]:
    return run("encrypt", "--in", str(plain), "--out", str(out), *extra, **kw)


def dec(env_file: Path, out: Path, *extra: str, **kw: Any) -> subprocess.CompletedProcess[str]:
    return run("decrypt", "--in", str(env_file), "--out", str(out), *extra, **kw)


def test_roundtrip_base64url_without_padding(tmp_path: Path, plain: Path) -> None:
    e, o = tmp_path / "e.kg", tmp_path / "o.txt"
    assert enc(plain, e).returncode == 0
    text = e.read_text(encoding="ascii")
    assert "=" not in text and "+" not in text and "/" not in text
    assert base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).startswith(b"NXS3")
    r = dec(e, o)
    assert r.returncode == 0, r.stderr
    assert o.read_text(encoding="utf-8") == TEXT


def test_roundtrip_raw_binary_and_padded_b64(tmp_path: Path, plain: Path) -> None:
    raw, o = tmp_path / "raw.bin", tmp_path / "o.txt"
    assert enc(plain, raw, "--raw-binary").returncode == 0
    assert raw.read_bytes().startswith(b"NXS3")
    assert dec(raw, o).returncode == 0 and o.read_text(encoding="utf-8") == TEXT

    padded = tmp_path / "padded.kg"
    padded.write_bytes(base64.urlsafe_b64encode(raw.read_bytes()) + b"\n")  # con '=' e newline
    o2 = tmp_path / "o2.txt"
    assert dec(padded, o2).returncode == 0 and o2.read_text(encoding="utf-8") == TEXT


def test_wrong_passphrase_exits_nonzero_without_traceback(tmp_path: Path, plain: Path) -> None:
    e = tmp_path / "e.kg"
    assert enc(plain, e).returncode == 0
    r = dec(e, tmp_path / "o.txt", stdin="sbagliata\n")
    assert r.returncode != 0 and "Traceback" not in r.stderr and "Errore" in r.stderr
    assert not (tmp_path / "o.txt").exists()


def test_tampered_file_exits_nonzero_without_traceback(tmp_path: Path, plain: Path) -> None:
    e = tmp_path / "e.kg"
    assert enc(plain, e, "--raw-binary").returncode == 0
    data = bytearray(e.read_bytes())
    data[len(data) // 2] ^= 1
    e.write_bytes(bytes(data))
    r = dec(e, tmp_path / "o.txt")
    assert r.returncode != 0 and "Traceback" not in r.stderr


def test_garbage_input_and_missing_file_clean_errors(tmp_path: Path) -> None:
    junk = tmp_path / "junk"
    junk.write_text("questo non e' base64 valido!!", encoding="utf-8")
    for target in (junk, tmp_path / "manca"):
        r = dec(target, tmp_path / "o.txt")
        assert r.returncode != 0 and "Traceback" not in r.stderr


def test_empty_passphrase_rejected(tmp_path: Path, plain: Path) -> None:
    r = enc(plain, tmp_path / "e.kg", stdin="\n")
    assert r.returncode != 0 and "Traceback" not in r.stderr


def test_refuses_overwrite_without_force(tmp_path: Path, plain: Path) -> None:
    e = tmp_path / "e.kg"
    e.write_text("PRECEDENTE", encoding="utf-8")
    r = enc(plain, e)
    assert r.returncode != 0 and "--force" in r.stderr
    assert e.read_text(encoding="utf-8") == "PRECEDENTE"
    assert enc(plain, e, "--force").returncode == 0
    assert e.read_text(encoding="ascii") != "PRECEDENTE"

    o = tmp_path / "o.txt"
    o.write_text("vecchio", encoding="utf-8")
    r = dec(e, o)
    assert r.returncode != 0 and o.read_text(encoding="utf-8") == "vecchio"
    assert dec(e, o, "--force").returncode == 0 and o.read_text(encoding="utf-8") == TEXT


@pytest.mark.skipif(sys.platform == "win32", reason="permessi POSIX")
def test_outputs_have_0600_permissions(tmp_path: Path, plain: Path) -> None:
    e, o = tmp_path / "e.kg", tmp_path / "o.txt"
    enc(plain, e)
    dec(e, o)
    for p in (e, o):
        assert stat.S_IMODE(p.stat().st_mode) == 0o600


@pytest.mark.skipif(sys.platform == "win32", reason="permessi POSIX")
def test_force_tightens_permissions_of_existing_file(tmp_path: Path, plain: Path) -> None:
    e = tmp_path / "e.kg"
    e.write_text("x", encoding="utf-8")
    e.chmod(0o644)
    assert enc(plain, e, "--force").returncode == 0
    assert stat.S_IMODE(e.stat().st_mode) == 0o600


def test_keygen_sign_verify(tmp_path: Path, plain: Path) -> None:
    for name in ("alice", "mallory"):
        r = run("keygen", "--out", str(tmp_path / name), stdin=None)
        assert r.returncode == 0, r.stderr
    sk, pk = tmp_path / "alice.sk", tmp_path / "alice.pk"
    assert len(bytes.fromhex(sk.read_text().strip())) == 32 and len(bytes.fromhex(pk.read_text().strip())) == 32
    if sys.platform != "win32":
        assert stat.S_IMODE(sk.stat().st_mode) == 0o600
    assert run("keygen", "--out", str(tmp_path / "alice"), stdin=None).returncode != 0  # no overwrite
    assert run("keygen", "--out", str(tmp_path / "alice"), "--force", stdin=None).returncode == 0
    pk = tmp_path / "alice.pk"  # rigenerata

    e = tmp_path / "e.kg"
    assert enc(plain, e, "--sign-key", str(tmp_path / "alice.sk")).returncode == 0

    r = dec(e, tmp_path / "o1.txt", "--verify-key", str(pk))
    assert r.returncode == 0 and "firma Ed25519 valida" in r.stdout and pk.read_text().strip() in r.stdout
    assert dec(e, tmp_path / "o2.txt", "--require-signature").returncode == 0
    assert dec(e, tmp_path / "o3.txt").returncode == 0  # senza policy la firma valida e' comunque accettata

    r = dec(e, tmp_path / "o4.txt", "--verify-key", str(tmp_path / "mallory.pk"))
    assert r.returncode != 0 and "Traceback" not in r.stderr and not (tmp_path / "o4.txt").exists()


def test_require_signature_and_verify_key_on_unsigned_fail(tmp_path: Path, plain: Path) -> None:
    run("keygen", "--out", str(tmp_path / "k"), stdin=None)
    e = tmp_path / "e.kg"
    assert enc(plain, e).returncode == 0
    for flag in (["--require-signature"], ["--verify-key", str(tmp_path / "k.pk")]):
        r = dec(e, tmp_path / "o.txt", *flag)
        assert r.returncode != 0 and "Traceback" not in r.stderr


def test_bad_key_files_clean_errors(tmp_path: Path, plain: Path) -> None:
    bad = tmp_path / "bad.sk"
    bad.write_text("zz-non-hex", encoding="utf-8")
    for key in (bad, tmp_path / "nonexistent.sk"):
        r = enc(plain, tmp_path / "e.kg", "--sign-key", str(key))
        assert r.returncode != 0 and "Traceback" not in r.stderr


def test_legacy_flag_is_deprecated_alias_of_glyphs(tmp_path: Path, plain: Path) -> None:
    """``--nexa`` (nascosto) funziona come ``--glyphs`` ma avvisa su stderr; ``--glyphs`` non avvisa."""
    e_old, e_new, o_old, o_new = (tmp_path / n for n in ("old.kg", "new.kg", "o_old.txt", "o_new.txt"))
    r_old = enc(plain, e_old, "--nexa", "--no-lossless")
    r_new = enc(plain, e_new, "--glyphs", "--no-lossless")
    assert r_old.returncode == 0 and r_new.returncode == 0
    assert "--nexa" in r_old.stderr and "--glyphs" in r_old.stderr and "deprecata" in r_old.stderr
    assert "deprecata" not in r_new.stderr
    assert dec(e_old, o_old).returncode == 0 and dec(e_new, o_new).returncode == 0
    assert o_old.read_text(encoding="utf-8") == o_new.read_text(encoding="utf-8") == italian_to_glyphs(TEXT)
    r = dec(e_old, tmp_path / "o3.txt", "--nexa")
    assert r.returncode == 0 and "deprecata" in r.stderr
    assert "--nexa" not in run("encrypt", "--help", stdin=None).stdout


def test_lossless_default_and_no_lossless(tmp_path: Path, plain: Path) -> None:
    glyphs = italian_to_glyphs(TEXT)
    e1, o1 = tmp_path / "e1.kg", tmp_path / "o1.txt"
    assert enc(plain, e1, "--glyphs").returncode == 0
    assert dec(e1, o1).returncode == 0
    assert o1.read_text(encoding="utf-8") == TEXT  # lossless: testo originale esatto

    e2, o2, o3 = tmp_path / "e2.kg", tmp_path / "o2.txt", tmp_path / "o3.txt"
    assert enc(plain, e2, "--glyphs", "--no-lossless").returncode == 0
    assert dec(e2, o2).returncode == 0
    assert o2.read_text(encoding="utf-8") == glyphs  # nessun testo originale nella busta
    assert dec(e2, o3, "--glyphs").returncode == 0
    assert o3.read_text(encoding="utf-8") == glyphs_to_italian(glyphs)
    assert o3.read_text(encoding="utf-8") != TEXT  # la traslitterazione e' lossy: per questo esiste --lossless


def test_alphabet_key_sources_and_warning(tmp_path: Path, plain: Path) -> None:
    key = "chiave-alfabeto"
    expected = glyphs_to_italian(italian_to_glyphs(TEXT, alphabet_key=key), alphabet_key=key)
    keyfile = tmp_path / "ak.txt"
    keyfile.write_text(key + "\n", encoding="utf-8")

    # file
    e = tmp_path / "e.kg"
    assert enc(plain, e, "--glyphs", "--no-lossless", "--alphabet-key-file", str(keyfile)).returncode == 0
    o = tmp_path / "o.txt"
    r = dec(e, o, "--glyphs", "--alphabet-key-file", str(keyfile))
    assert r.returncode == 0 and o.read_text(encoding="utf-8") == expected and "Avviso" not in r.stderr

    # variabile d'ambiente
    o2 = tmp_path / "o2.txt"
    assert dec(e, o2, "--glyphs", "--force", env={"KRYPTOGRAM_ALPHABET_KEY": key}).returncode == 0
    assert o2.read_text(encoding="utf-8") == expected

    # prompt (da stdin non interattivo: seconda riga)
    o3 = tmp_path / "o3.txt"
    r = dec(e, o3, "--glyphs", "--alphabet-key-prompt", stdin=f"{PW}\n{key}\n")
    assert r.returncode == 0 and o3.read_text(encoding="utf-8") == expected

    # flag diretto: funziona ma avvisa su stderr
    o4 = tmp_path / "o4.txt"
    r = dec(e, o4, "--glyphs", "--alphabet-key", key)
    assert r.returncode == 0 and o4.read_text(encoding="utf-8") == expected
    assert "history" in r.stderr

    # chiave sbagliata -> testo diverso (offuscamento, non cifratura)
    o5 = tmp_path / "o5.txt"
    assert dec(e, o5, "--glyphs", "--alphabet-key", "altra").returncode == 0
    assert o5.read_text(encoding="utf-8") != expected


def test_transliterate_command_and_key_warning() -> None:
    r = run("transliterate", "--text", "ciao", stdin=None)
    assert r.returncode == 0 and r.stdout.strip() == italian_to_glyphs("ciao")
    r = run("transliterate", "--text", "ciao", "--alphabet-key", "k", stdin=None)
    assert r.returncode == 0 and "history" in r.stderr


def test_pq_flag_is_unsupported(tmp_path: Path, plain: Path) -> None:
    r = enc(plain, tmp_path / "e.kg", "--pq")
    assert r.returncode != 0 and "non supportato" in r.stderr and not (tmp_path / "e.kg").exists()
    assert "--pq" not in run("encrypt", "--help", stdin=None).stdout


def test_pad_validation_and_help_has_no_false_claims(tmp_path: Path, plain: Path) -> None:
    r = enc(plain, tmp_path / "e.kg", "--pad", "1000")
    assert r.returncode != 0 and "Traceback" not in r.stderr
    helptext = run("--help", stdin=None).stdout.lower()
    assert "26!" not in helptext
    # il post-quantum esiste solo in KRG4 (anteprima): NXS3 non lo dichiara mai
    enc_help = run("encrypt", "--help", stdin=None).stdout.lower()
    assert "anteprima" in enc_help and "post-quantum" in " ".join(enc_help.split())


def test_fast_kdf_hook_warns(tmp_path: Path, plain: Path) -> None:
    r = enc(plain, tmp_path / "e.kg")
    assert "INSICURA" in r.stderr
    # senza hook: nessun avviso (si usa il profilo reale; profilo mobile per rapidita')
    r = enc(plain, tmp_path / "e2.kg", "--profile", "mobile", env={"KRYPTOGRAM_TEST_FAST_KDF": "0"})
    assert r.returncode == 0 and "INSICURA" not in r.stderr


# --------------------------------------------------------------------------------------
# Input dei segreti: solo terminale, stdin solo con --passphrase-stdin, mai argv/ambiente
# --------------------------------------------------------------------------------------
def test_stdin_passphrase_refused_without_explicit_flag(tmp_path: Path, plain: Path) -> None:
    e = tmp_path / "e.kg"
    r = enc(plain, e, flag=False)
    assert r.returncode != 0 and "--passphrase-stdin" in r.stderr and "Traceback" not in r.stderr
    assert not e.exists()
    assert enc(plain, e).returncode == 0
    r = dec(e, tmp_path / "o.txt", flag=False)
    assert r.returncode != 0 and "--passphrase-stdin" in r.stderr and not (tmp_path / "o.txt").exists()


def test_passphrase_never_from_argv(tmp_path: Path, plain: Path) -> None:
    for opt in ("--passphrase", "--password", "--pass"):
        r = enc(plain, tmp_path / "e.kg", opt, "segreto", flag=False)
        assert r.returncode != 0 and not (tmp_path / "e.kg").exists()
    helptext = run("encrypt", "--help", stdin=None).stdout
    assert "--passphrase-stdin" in helptext and "--passphrase " not in helptext


def test_passphrase_never_from_environment(tmp_path: Path, plain: Path) -> None:
    env = {"KRYPTOGRAM_PASSPHRASE": "dall-ambiente", "NEXA_PASSPHRASE": "dall-ambiente"}
    r = enc(plain, tmp_path / "e.kg", stdin="", env=env, flag=False)
    assert r.returncode != 0 and "IGNORATA" in r.stderr and not (tmp_path / "e.kg").exists()
    # con il flag si usa SOLO stdin, non l'ambiente
    assert enc(plain, tmp_path / "e.kg", env=env).returncode == 0
    r = dec(tmp_path / "e.kg", tmp_path / "o.txt", stdin="dall-ambiente\n", env=env)
    assert r.returncode != 0 and not (tmp_path / "o.txt").exists()


def test_stdin_eof_is_clean_error(tmp_path: Path, plain: Path) -> None:
    r = enc(plain, tmp_path / "e.kg", stdin="")
    assert r.returncode != 0 and "Traceback" not in r.stderr


class _FakeTty(io.StringIO):
    def isatty(self) -> bool:
        return True


class _Terminal:
    """Terminale simulato: ``answers`` = segreti restituiti da getpass in ordine; ``prompts`` = prompt visti."""

    def __init__(self) -> None:
        self.answers: list[str] = []
        self.prompts: list[str] = []

    def getpass(self, prompt: str = "") -> str:
        self.prompts.append(prompt)
        return self.answers.pop(0)


@pytest.fixture
def interactive(monkeypatch: pytest.MonkeyPatch) -> _Terminal:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAST_KDF", "1")
    monkeypatch.setattr("sys.stdin", _FakeTty())
    term = _Terminal()
    monkeypatch.setattr(getpass, "getpass", term.getpass)
    return term


def test_interactive_encrypt_asks_confirmation_twice(
    tmp_path: Path, plain: Path, interactive: _Terminal, capsys: pytest.CaptureFixture[str]
) -> None:
    interactive.answers += [PW, PW]
    out = tmp_path / "e.kg"
    assert kg_cli.main(["encrypt", "--in", str(plain), "--out", str(out)]) == 0
    assert len(interactive.prompts) == 2 and "Conferma" in interactive.prompts[1]
    assert out.exists()
    interactive.prompts.clear()  # decifratura: una sola richiesta
    interactive.answers.append(PW)
    assert kg_cli.main(["decrypt", "--in", str(out), "--out", str(tmp_path / "o.txt")]) == 0
    assert len(interactive.prompts) == 1
    assert (tmp_path / "o.txt").read_text(encoding="utf-8") == TEXT
    capsys.readouterr()


def test_interactive_encrypt_mismatch_refused(
    tmp_path: Path, plain: Path, interactive: _Terminal, capsys: pytest.CaptureFixture[str]
) -> None:
    interactive.answers += [PW, PW + "x"]
    out = tmp_path / "e.kg"
    assert kg_cli.main(["encrypt", "--in", str(plain), "--out", str(out)]) == 1
    assert "non coincidono" in capsys.readouterr().err and not out.exists()


def test_profile_unknown_is_clean_error(tmp_path: Path, plain: Path) -> None:
    r = enc(plain, tmp_path / "e.kg", "--profile", "inesistente", env={"KRYPTOGRAM_TEST_FAST_KDF": "0",
                                                                      "KRYPTOGRAM_CONFIG_DIR": str(tmp_path / "cfg")})
    assert r.returncode != 0 and "sconosciuto" in r.stderr and "Traceback" not in r.stderr
