"""Test di ``view`` e ``open``: decifratura in memoria, cartella temporanea privata, pulizia, firma, FIDO2, KRG4."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import io
import os
import shlex
import sys
import tempfile
import types
from pathlib import Path
from typing import Any

import pytest

from kryptogram import cli as kg_cli
from kryptogram import glyphs as kg
from kryptogram import pq, v4, viewer
from kryptogram.crypto import (
    AuthenticationError,
    KDFParams,
    SignatureError,
    generate_ed25519_keypair,
    pack_nxs3_envelope,
)
from kryptogram.fido2 import FakePrfProvider, Fido2EncryptParams

PW = "passphrase-del-visualizzatore"
FAST = KDFParams(8192, 1, 1)
TEXT = "Riga uno\nSeconda riga con accenti: è ù à €\nTerza riga 🙂\n"
posix_only = pytest.mark.skipif(os.name != "posix", reason="permessi POSIX")


def make(payload: bytes, **kw: Any) -> bytes:
    return pack_nxs3_envelope(payload, PW, kdf_params=FAST, **kw)


class FakeTty(io.StringIO):
    def isatty(self) -> bool:
        return True


def run(*argv: str) -> int:
    parser = argparse.ArgumentParser(prog="kryptogram")
    sub = parser.add_subparsers(dest="cmd", required=True)
    viewer.register_cli(sub)
    args = parser.parse_args(list(argv))
    return viewer.COMMANDS[args.cmd](args)


@pytest.fixture
def stdin_pw(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))


@pytest.fixture
def sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """cwd e directory temporanea di sistema puntano a cartelle vuote osservabili; la busta sta altrove."""
    work, tmpd = tmp_path / "work", tmp_path / "systmp"
    work.mkdir()
    tmpd.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setattr(tempfile, "tempdir", str(tmpd))
    monkeypatch.setattr(viewer, "RAM_TMP", str(tmp_path / "nessun-shm"))  # i test non usano il vero /dev/shm
    return tmp_path


def snapshot(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def write_env(tmp_path: Path, envelope: bytes, name: str = "busta.kg") -> str:
    d = tmp_path / "in"
    d.mkdir(exist_ok=True)
    path = d / name
    path.write_bytes(envelope)
    return str(path)


# --------------------------------------------------------------------------------------
# view
# --------------------------------------------------------------------------------------
def test_view_text_roundtrip_leaves_no_files(
    sandbox: Path, stdin_pw: None, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write_env(sandbox, make(TEXT.encode()))
    before = snapshot(sandbox / "work"), snapshot(sandbox / "systmp")
    assert run("view", f, "--passphrase-stdin") == 0
    cap = capsys.readouterr()
    assert cap.out == TEXT
    assert "Formato NXS3" in cap.err and "Firma: assente" in cap.err
    assert (snapshot(sandbox / "work"), snapshot(sandbox / "systmp")) == before


@pytest.mark.parametrize("fmt", ["raw", "b64", "kg32-glyphs", "kg32-ascii"])
def test_view_detects_envelope_encodings(
    sandbox: Path, stdin_pw: None, capsys: pytest.CaptureFixture[str], fmt: str
) -> None:
    env = make(TEXT.encode())
    data = {
        "raw": env,
        "b64": kg_cli.encode_envelope_text(env),
        "kg32-glyphs": kg.armor(env, "env").encode(),
        "kg32-ascii": kg.armor(env, "env", ascii_mode=True).encode(),
    }[fmt]
    assert run("view", write_env(sandbox, data), "--passphrase-stdin") == 0
    assert capsys.readouterr().out == TEXT


def test_view_binary_is_refused(sandbox: Path, stdin_pw: None, capsys: pytest.CaptureFixture[str]) -> None:
    f = write_env(sandbox, make(b"%PDF-1.4\x00\x01\x02binario"))
    with pytest.raises(viewer.ViewerError, match=r"binario.*kryptogram open"):
        run("view", f, "--passphrase-stdin")
    assert capsys.readouterr().out == ""
    assert snapshot(sandbox / "systmp") == []


def test_view_invalid_utf8_is_binary(sandbox: Path, stdin_pw: None) -> None:
    f = write_env(sandbox, make(b"abc\xff\xfe"))
    with pytest.raises(viewer.ViewerError, match="binario"):
        run("view", f, "--passphrase-stdin")


def test_view_wrong_passphrase_and_garbage(sandbox: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = write_env(sandbox, make(b"x"))
    monkeypatch.setattr("sys.stdin", io.StringIO("sbagliata\n"))
    with pytest.raises(AuthenticationError):
        run("view", f, "--passphrase-stdin")
    g = write_env(sandbox, b"\x00\x01 non e' una busta \xff", "x.bin")
    with pytest.raises(viewer.ViewerError, match="non riconosciuto"):
        run("view", g, "--passphrase-stdin")
    with pytest.raises(viewer.ViewerError, match="non esiste"):
        run("view", str(sandbox / "manca"), "--passphrase-stdin")


def test_view_passphrase_never_from_stdin_or_env_without_flag(
    sandbox: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write_env(sandbox, make(b"x"))
    monkeypatch.setenv("KRYPTOGRAM_PASSPHRASE", PW)
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
    with pytest.raises(viewer.ViewerError, match="stdin non interattivo"):
        run("view", f)
    assert "IGNORATA" in capsys.readouterr().err


def test_view_interactive_uses_getpass(sandbox: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    f = write_env(sandbox, make(TEXT.encode()))
    prompts: list[str] = []
    monkeypatch.setattr("sys.stdin", FakeTty())
    monkeypatch.setattr(getpass, "getpass", lambda p="": (prompts.append(p), PW)[1])
    assert run("view", f) == 0
    assert capsys.readouterr().out == TEXT and len(prompts) == 1


def test_view_orig_text_metadata_is_shown(sandbox: Path, stdin_pw: None, capsys: pytest.CaptureFixture[str]) -> None:
    f = write_env(sandbox, make(b"\xe2\x8a\x95 glifi", lossless_orig_text="testo originale"))
    assert run("view", f, "--passphrase-stdin") == 0
    assert capsys.readouterr().out == "testo originale\n"


def test_view_sanitizes_terminal_escapes(sandbox: Path, stdin_pw: None, capsys: pytest.CaptureFixture[str]) -> None:
    evil = "ok\x1b[2J\x1b]0;titolo\x07 fine\r\nx\x7f\u202e"
    f = write_env(sandbox, make(evil.encode()))
    assert run("view", f, "--passphrase-stdin") == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "\u202e" not in out and "\r" not in out
    assert "^[[2J" in out and "<U+202E>" in out and "^?" in out


# --------------------------------------------------------------------------------------
# firma
# --------------------------------------------------------------------------------------
def test_signature_label_in_output(sandbox: Path, stdin_pw: None, capsys: pytest.CaptureFixture[str]) -> None:
    pk, sk = generate_ed25519_keypair()
    f = write_env(sandbox, make(TEXT.encode(), signing_key=sk))
    assert run("view", f, "--passphrase-stdin", "--require-signature") == 0
    err = capsys.readouterr().err
    assert "Firma: valida" in err and pk.hex() in err
    assert "Ed25519" in err and "non più sufficiente da sola (avviso NSA dic. 2026)" in err


def test_signature_policy_flags(sandbox: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pk, sk = generate_ed25519_keypair()
    other, _ = generate_ed25519_keypair()
    signed = write_env(sandbox, make(b"ciao", signing_key=sk), "s.kg")
    unsigned = write_env(sandbox, make(b"ciao"), "u.kg")
    keyfile = sandbox / "pk.hex"
    keyfile.write_text(pk.hex(), encoding="ascii")
    badkey = sandbox / "bad.hex"
    badkey.write_text(other.hex(), encoding="ascii")

    def go(*a: str) -> int:
        monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
        return run("view", *a, "--passphrase-stdin")

    assert go(signed, "--verify-key", str(keyfile)) == 0
    with pytest.raises(SignatureError, match="Firmatario inatteso"):
        go(signed, "--verify-key", str(badkey))
    with pytest.raises(SignatureError, match="non e' firmata"):
        go(unsigned, "--require-signature")
    with pytest.raises(SignatureError):
        go(unsigned, "--verify-key", str(keyfile))
    with pytest.raises(viewer.ViewerError, match="esadecimale|esiste|leggere"):
        go(signed, "--verify-key", str(sandbox / "nokey"))


# --------------------------------------------------------------------------------------
# FIDO2 (provider finto)
# --------------------------------------------------------------------------------------
def _fido2_envelope() -> bytes:
    prov = FakePrfProvider(kg_cli._FAKE_FIDO2_SEED)
    cred = prov.enroll("kryptogram.local", "principale")
    return make(TEXT.encode(), fido2=Fido2EncryptParams(prov, [cred]))


def test_view_fido2_envelope_with_fake_provider(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAKE_FIDO2", "1")
    monkeypatch.delenv("KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT", raising=False)
    f = write_env(sandbox, _fido2_envelope())
    assert run("view", f, "--passphrase-stdin") == 0
    cap = capsys.readouterr()
    assert cap.out == TEXT
    assert "richiede la YubiKey" in cap.err and "YubiKey verificata" in cap.err


def test_view_fido2_without_device_fails(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAKE_FIDO2", "1")
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT", "")  # nessuna chiavetta collegata
    f = write_env(sandbox, _fido2_envelope())
    with pytest.raises(Exception, match="YubiKey|chiavett|dispositiv"):
        run("view", f, "--passphrase-stdin")


# --------------------------------------------------------------------------------------
# Paginatore e sanificazione
# --------------------------------------------------------------------------------------
def test_pager_pages_and_quits() -> None:
    text = "\n".join(f"riga {i}" for i in range(1, 11)) + "\n"
    out = io.StringIO()
    viewer.page_text(text, out=out, inp=io.StringIO("\n\n"), height=5, interactive=True)
    shown = out.getvalue()
    assert "riga 10" in shown and shown.count("Invio = avanti") == 2
    out = io.StringIO()
    viewer.page_text(text, out=out, inp=io.StringIO("q\n"), height=5, interactive=True)
    assert "riga 4" in out.getvalue() and "riga 5" not in out.getvalue()
    out = io.StringIO()
    viewer.page_text(text, out=out, inp=io.StringIO(""), height=5, interactive=True)  # EOF = esci
    assert "riga 5" not in out.getvalue()


def test_pager_non_interactive_prints_everything() -> None:
    out = io.StringIO()
    viewer.page_text("a\nb\nc\n", out=out, inp=io.StringIO(""), height=2)
    assert out.getvalue() == "a\nb\nc\n"


def test_pager_auto_detects_tty() -> None:
    class TtyOut(io.StringIO):
        def isatty(self) -> bool:
            return True

    out = TtyOut()
    viewer.page_text("\n".join(map(str, range(100))), out=out, inp=FakeTty("q\n"), height=10)
    assert "99" not in out.getvalue() and "Invio = avanti" in out.getvalue()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\x\\y.txt", "y.txt"),
        ("a/b/c.pdf", "c.pdf"),
        ("CON.txt", "_CON.txt"),
        ("nul", "_nul"),
        ('re<l>a:"z"|?*.txt', "re_l_a__z____.txt"),
        ("..", "contenuto"),
        ("   ", "contenuto"),
        ("bell\x07\x1bname.txt", "bellname.txt"),
        (".nascosto", "nascosto"),
        ("fine.txt. .", "fine.txt"),
    ],
)
def test_sanitize_filename(raw: str, expected: str) -> None:
    assert viewer.sanitize_filename(raw) == expected


def test_sanitize_filename_long_keeps_extension() -> None:
    out = viewer.sanitize_filename("x" * 300 + ".pdf")
    assert len(out) == 100 and out.endswith(".pdf")


def test_suggested_name_from_metadata_and_sniffing() -> None:
    def op(payload: bytes, **meta: Any) -> viewer.Opened:
        return viewer.Opened(payload=payload, format="NXS3", metadata=dict(meta))

    assert viewer.suggested_name(op(b"x", name="../../relazione finale.docx")) == "relazione finale.docx"
    assert viewer.suggested_name(op(b"x", filename="a\\b.txt")) == "b.txt"
    assert viewer.suggested_name(op(b"%PDF-1.7 ...")) == "contenuto.pdf"
    assert viewer.suggested_name(op(b"\x89PNG\r\n\x1a\n....")) == "contenuto.png"
    assert viewer.suggested_name(op(b"testo")) == "contenuto.txt"
    assert viewer.suggested_name(op(b"\x00\x01\x02")) == "contenuto.bin"
    assert viewer.suggested_name(op(b"x", name=12)) == "contenuto.txt"  # nome non stringa: ignorato


# --------------------------------------------------------------------------------------
# open
# --------------------------------------------------------------------------------------
@pytest.fixture
def fake_app(tmp_path: Path) -> tuple[str, Path]:
    """App finta: legge il file, scrive su un percorso noto hash, nome, permessi e contenuto della cartella."""
    report = tmp_path / "report.txt"
    script = tmp_path / "fakeapp.py"
    script.write_text(
        "import hashlib, os, stat, sys\n"
        "p = sys.argv[2]\n"
        "data = open(p, 'rb').read()\n"
        "d = os.path.dirname(p)\n"
        "open(os.path.join(d, '.lock-' + os.path.basename(p)), 'wb').write(b'lock')\n"  # file extra dell'app
        "with open(sys.argv[1], 'w') as fh:\n"
        "    fh.write('\\n'.join([hashlib.sha256(data).hexdigest(), os.path.basename(p), "
        "oct(stat.S_IMODE(os.stat(p).st_mode)), oct(stat.S_IMODE(os.stat(d).st_mode)), p]))\n",
        encoding="utf-8",
    )
    return shlex.join([sys.executable, str(script), str(report)]), report


def no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(viewer, "wait_for_enter", lambda: None)


@posix_only
def test_open_with_fake_app_and_cleanup(
    sandbox: Path,
    stdin_pw: None,
    fake_app: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    app, report = fake_app
    payload = b"%PDF-1.7 contenuto riservato \x00\x01 " * 50
    f = write_env(sandbox, make(payload))
    waited: list[bool] = []
    monkeypatch.setattr(viewer, "wait_for_enter", lambda: waited.append(True))
    tmpdir = sandbox / "systmp"
    assert run("open", f, "--passphrase-stdin", "--app", app) == 0
    sha, name, fmode, dmode, path = report.read_text(encoding="utf-8").split("\n")
    assert sha == hashlib.sha256(payload).hexdigest()
    assert name == "contenuto.pdf" and fmode == "0o600" and dmode == "0o700"
    assert Path(path).parent.parent == tmpdir and Path(path).parent.name.startswith("kryptogram-")
    assert waited == [True]
    assert not Path(path).parent.exists() and snapshot(tmpdir) == []  # cartella (e file extra dell'app) spariti
    err = capsys.readouterr().err
    assert "cache" in err and "azzerato e rimosso" in err and "best effort" in err


@posix_only
def test_open_tmpdir_option_and_metadata_name(
    sandbox: Path, stdin_pw: None, fake_app: tuple[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    app, report = fake_app
    no_wait(monkeypatch)
    f = write_env(sandbox, make(b"ciao"))
    ram = sandbox / "ram"
    ram.mkdir()
    real_unlock = viewer._unlock

    def unlock_with_name(args: argparse.Namespace) -> viewer.Opened:
        o = real_unlock(args)
        o.metadata["name"] = "../../Contratto 2026.txt"
        return o

    monkeypatch.setattr(viewer, "_unlock", unlock_with_name)
    assert run("open", f, "--passphrase-stdin", "--app", app, "--tmpdir", str(ram)) == 0
    lines = report.read_text(encoding="utf-8").split("\n")
    assert lines[1] == "Contratto 2026.txt" and Path(lines[4]).parent.parent == ram
    assert snapshot(ram) == [] and snapshot(sandbox / "systmp") == []


@posix_only
def test_open_cleanup_on_exception_in_wait(
    sandbox: Path, stdin_pw: None, fake_app: tuple[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    app, report = fake_app

    def boom() -> None:
        raise RuntimeError("guasto simulato")

    monkeypatch.setattr(viewer, "wait_for_enter", boom)
    f = write_env(sandbox, make(b"dati"))
    with pytest.raises(RuntimeError, match="guasto simulato"):
        run("open", f, "--passphrase-stdin", "--app", app)
    assert report.exists() and snapshot(sandbox / "systmp") == []


@posix_only
def test_open_cleanup_on_keyboard_interrupt(
    sandbox: Path,
    stdin_pw: None,
    fake_app: tuple[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    app, _ = fake_app

    def ctrl_c() -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(viewer, "wait_for_enter", ctrl_c)
    f = write_env(sandbox, make(b"dati"))
    assert run("open", f, "--passphrase-stdin", "--app", app) == 130
    assert snapshot(sandbox / "systmp") == []
    assert "Interrotto" in capsys.readouterr().err


def test_open_cleanup_when_app_fails_to_start(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    no_wait(monkeypatch)
    f = write_env(sandbox, make(b"dati"))
    with pytest.raises(viewer.ViewerError, match="impossibile avviare"):
        run("open", f, "--passphrase-stdin", "--app", "/nonexistent/app-che-non-c-e")
    assert snapshot(sandbox / "systmp") == []


def test_open_cleanup_on_interrupt_during_launch(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    def launch(path: Path, app: str | None) -> None:
        assert path.exists()
        raise KeyboardInterrupt

    monkeypatch.setattr(viewer, "launch_app", launch)
    f = write_env(sandbox, make(b"dati"))
    assert run("open", f, "--passphrase-stdin") == 130
    assert snapshot(sandbox / "systmp") == []


def test_open_wrong_passphrase_creates_nothing(sandbox: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("sbagliata\n"))
    f = write_env(sandbox, make(b"dati"))
    with pytest.raises(AuthenticationError):
        run("open", f, "--passphrase-stdin", "--app", "true")
    assert snapshot(sandbox / "systmp") == []


def test_open_default_app_uses_platform_opener(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    no_wait(monkeypatch)
    calls: list[list[str]] = []
    monkeypatch.setattr(viewer.subprocess, "run", lambda argv, **kw: calls.append(list(argv)))
    monkeypatch.setattr(viewer.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(viewer.sys, "platform", "linux")
    assert run("open", write_env(sandbox, make(b"ciao")), "--passphrase-stdin") == 0
    assert calls and calls[0][0] == "/usr/bin/xdg-open" and calls[0][1].endswith("contenuto.txt")
    monkeypatch.setattr(viewer.sys, "platform", "darwin")
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
    calls.clear()
    assert run("open", write_env(sandbox, make(b"ciao"), "b.kg"), "--passphrase-stdin") == 0
    assert calls[0][0] == "/usr/bin/open"


def test_launch_app_windows_uses_startfile(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    started: list[Path] = []
    monkeypatch.setattr(viewer.sys, "platform", "win32")
    monkeypatch.setattr(os, "startfile", started.append, raising=False)
    viewer.launch_app(tmp_path / "f.txt", None)
    assert started == [tmp_path / "f.txt"]


def test_launch_app_missing_opener(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(viewer.sys, "platform", "linux")
    monkeypatch.setattr(viewer.shutil, "which", lambda _n: None)
    with pytest.raises(viewer.ViewerError, match="--app"):
        viewer.launch_app(tmp_path / "f", None)
    with pytest.raises(viewer.ViewerError, match="vuoto"):
        viewer.launch_app(tmp_path / "f", "  ")


@posix_only
def test_wipe_overwrites_with_zeros_before_unlink(tmp_path: Path) -> None:
    d = tmp_path / "w"
    d.mkdir()
    secret = d / "segreto.bin"
    secret.write_bytes(b"\xaa" * 3_000_000)
    alias = tmp_path / "alias"  # secondo nome sullo stesso inode: mostra cosa e' rimasto nel file
    os.link(secret, alias)
    secret.chmod(0o400)  # un'app potrebbe averlo reso di sola lettura
    sub = d / "sotto"
    sub.mkdir()
    (sub / "x").write_bytes(b"x")
    viewer.wipe_directory(d)
    assert not d.exists()
    assert alias.read_bytes() == bytes(3_000_000)


@posix_only
def test_wipe_does_not_follow_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "fuori.txt"
    outside.write_bytes(b"da non toccare")
    d = tmp_path / "w"
    d.mkdir()
    (d / "link").symlink_to(outside)
    outdir = tmp_path / "fuoridir"
    outdir.mkdir()
    (outdir / "k").write_bytes(b"k")
    (d / "dirlink").symlink_to(outdir, target_is_directory=True)
    viewer.wipe_directory(d)
    assert not d.exists() and outside.read_bytes() == b"da non toccare" and (outdir / "k").read_bytes() == b"k"


def test_wipe_missing_directory_is_noop(tmp_path: Path) -> None:
    viewer.wipe_directory(tmp_path / "non-esiste")


# --------------------------------------------------------------------------------------
# KRG4
# --------------------------------------------------------------------------------------
def test_krg4_unsupported_when_module_missing(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "kryptogram.v4", None)  # simula l'assenza del modulo
    f = write_env(sandbox, b"KRG4" + bytes(80))
    with pytest.raises(viewer.ViewerError, match="formato v4 non ancora supportato in questa versione"):
        run("view", f, "--passphrase-stdin")
    assert snapshot(sandbox / "systmp") == []


def test_krg4_unsupported_for_open_leaves_nothing(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "kryptogram.v4", None)
    f = write_env(sandbox, b"KRG4" + bytes(80))
    with pytest.raises(viewer.ViewerError, match="v4 non ancora supportato"):
        run("open", f, "--passphrase-stdin", "--app", "true")
    assert snapshot(sandbox / "systmp") == []


def test_krg4_via_unpack_krg4_with_fake_module(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: dict[str, Any] = {}

    def unpack_krg4(envelope: bytes, passphrase: str, *, require_signature: bool = False) -> Any:
        seen.update(env=envelope, pw=passphrase, req=require_signature)
        return types.SimpleNamespace(
            payload=b"da v4\n", metadata={"name": "n.txt"}, format="KRG4", signed=False, fido2_cred_id=None
        )

    fake = types.ModuleType("kryptogram.v4")
    fake.unpack_krg4 = unpack_krg4  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "kryptogram.v4", fake)
    f = write_env(sandbox, b"KRG4" + b"\x01" * 40)
    assert run("view", f, "--passphrase-stdin", "--require-signature") == 0
    cap = capsys.readouterr()
    assert cap.out == "da v4\n" and "Formato KRG4" in cap.err
    assert seen == {"env": b"KRG4" + b"\x01" * 40, "pw": PW, "req": True}  # parametri non supportati non passati


def test_krg4_via_decrypt_stream_with_fake_module(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def decrypt_stream(src: Any, dst: Any, passphrase: str, **_kw: Any) -> None:
        assert src.read(4) == b"KRG4" and passphrase == PW
        dst.write(b"stream ok\n")

    fake = types.ModuleType("kryptogram.v4")
    fake.decrypt_stream = decrypt_stream  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "kryptogram.v4", fake)
    f = write_env(sandbox, b"KRG4" + b"\x01" * 40)
    assert run("view", f, "--passphrase-stdin") == 0
    assert capsys.readouterr().out == "stream ok\n"


def test_krg4_module_without_api(sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "kryptogram.v4", types.ModuleType("kryptogram.v4"))
    with pytest.raises(viewer.ViewerError, match="non espone"):
        run("view", write_env(sandbox, b"KRG4" + bytes(40)), "--passphrase-stdin")


# --------------------------------------------------------------------------------------
# Registrazione
# --------------------------------------------------------------------------------------
def test_register_cli_contract() -> None:
    assert set(viewer.COMMANDS) == {"view", "open"}
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    viewer.register_cli(sub)
    ns = parser.parse_args(["open", "f.kg", "--app", "gedit", "--tmpdir", "/dev/shm", "--require-signature"])
    assert (ns.cmd, ns.file, ns.app, ns.tmpdir, ns.require_signature) == ("open", "f.kg", "gedit", "/dev/shm", True)
    ns = parser.parse_args(["view", "f.kg", "--verify-key", "k.hex", "--passphrase-stdin"])
    assert ns.verify_key == "k.hex" and ns.passphrase_stdin is True


# --------------------------------------------------------------------------------------
# KRG4 reale (kryptogram.v4)
# --------------------------------------------------------------------------------------
HAVE_PQ_SIGN = bool(pq.available_backends())
needs_pq = pytest.mark.skipif(not HAVE_PQ_SIGN, reason="nessun backend ML-DSA-87")


def make4(payload: bytes, **kw: Any) -> bytes:
    return v4.pack_krg4(payload, PW, kdf_params=FAST, **kw)


@pytest.mark.parametrize("fmt", ["raw", "b64", "kg32"])
def test_view_real_krg4_roundtrip(
    sandbox: Path, stdin_pw: None, capsys: pytest.CaptureFixture[str], fmt: str
) -> None:
    env = make4(TEXT.encode(), name="nota.txt")
    data = {"raw": env, "b64": kg_cli.encode_envelope_text(env), "kg32": kg.armor(env, "env").encode()}[fmt]
    before = snapshot(sandbox / "work"), snapshot(sandbox / "systmp")
    assert run("view", write_env(sandbox, data), "--passphrase-stdin") == 0
    cap = capsys.readouterr()
    assert cap.out == TEXT and "Formato KRG4" in cap.err and "Firma: assente" in cap.err
    assert (snapshot(sandbox / "work"), snapshot(sandbox / "systmp")) == before


def test_view_real_krg4_binary_refused_and_wrong_pw(sandbox: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = write_env(sandbox, make4(b"\x00\x01\x02 binario"))
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
    with pytest.raises(viewer.ViewerError, match="binario"):
        run("view", f, "--passphrase-stdin")
    monkeypatch.setattr("sys.stdin", io.StringIO("no\n"))
    with pytest.raises(AuthenticationError):
        run("view", f, "--passphrase-stdin")


@needs_pq
def test_view_real_krg4_signature_label_and_policy(
    sandbox: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sk, pk = pq.generate_keypair()
    _, other_pk = pq.generate_keypair()
    signed = write_env(sandbox, make4(TEXT.encode(), signing_key=sk), "s4.kg")
    unsigned = write_env(sandbox, make4(TEXT.encode()), "u4.kg")
    good, bad = sandbox / "pk.hex", sandbox / "bad.hex"
    good.write_text(pk.to_bytes().hex(), encoding="ascii")
    bad.write_text(other_pk.to_bytes().hex(), encoding="ascii")

    def go(*a: str) -> int:
        monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
        return run("view", *a, "--passphrase-stdin")

    assert go(signed, "--require-signature", "--verify-key", str(good)) == 0
    err = capsys.readouterr().err
    assert "Firma: valida" in err and "ML-DSA-87 + ECDSA P-384" in err and "non più sufficiente" not in err
    with pytest.raises(SignatureError):
        go(signed, "--verify-key", str(bad))
    with pytest.raises(SignatureError):
        go(unsigned, "--require-signature")
    ed_key = sandbox / "ed.hex"
    ed_key.write_text("ab" * 32, encoding="ascii")
    with pytest.raises(viewer.ViewerError, match="Ed25519"):  # chiave NXS3 su busta KRG4: spiegazione chiara
        go(signed, "--verify-key", str(ed_key))


def test_view_real_krg4_with_fido2(
    sandbox: Path, stdin_pw: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAKE_FIDO2", "1")
    monkeypatch.delenv("KRYPTOGRAM_TEST_FAKE_FIDO2_PRESENT", raising=False)
    prov = FakePrfProvider(kg_cli._FAKE_FIDO2_SEED)
    cred = prov.enroll("kryptogram.local", "principale")
    f = write_env(sandbox, make4(TEXT.encode(), fido2=Fido2EncryptParams(prov, [cred])))
    assert run("view", f, "--passphrase-stdin") == 0
    cap = capsys.readouterr()
    assert cap.out == TEXT and "richiede la YubiKey" in cap.err and "YubiKey verificata" in cap.err


@posix_only
def test_open_real_krg4_uses_name_from_metadata(
    sandbox: Path, stdin_pw: None, fake_app: tuple[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    app, report = fake_app
    no_wait(monkeypatch)
    payload = b"PK\x03\x04 finto zip " * 100
    f = write_env(sandbox, make4(payload, name="Bilancio 2026.xlsx"))
    assert run("open", f, "--passphrase-stdin", "--app", app) == 0
    sha, name, fmode, dmode, _ = report.read_text(encoding="utf-8").split("\n")
    assert sha == hashlib.sha256(payload).hexdigest() and name == "Bilancio 2026.xlsx"
    assert (fmode, dmode) == ("0o600", "0o700") and snapshot(sandbox / "systmp") == []


# --------------------------------------------------------------------------------------
# Base temporanea di ``open``: /dev/shm (RAM) su Linux se disponibile
# --------------------------------------------------------------------------------------
def test_default_tmp_base_prefers_ram_dir_on_linux(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ram = tmp_path / "shm"
    ram.mkdir()
    monkeypatch.setattr(viewer, "RAM_TMP", str(ram))
    monkeypatch.setattr(sys, "platform", "linux")
    base, note = viewer.default_tmp_base(None)
    assert base == str(ram) and "RAM" in note and "disco" in note
    assert viewer.default_tmp_base("/altro")[0] == "/altro"  # --tmpdir vince


def test_default_tmp_base_falls_back_to_system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(viewer, "RAM_TMP", str(tmp_path / "manca"))
    base, note = viewer.default_tmp_base(None)
    assert base is None and "sistema" in note and "--tmpdir" in note
    ram = tmp_path / "shm"
    ram.mkdir()
    monkeypatch.setattr(viewer, "RAM_TMP", str(ram))
    monkeypatch.setattr(os, "access", lambda *a, **k: False)  # non scrivibile
    assert viewer.default_tmp_base(None)[0] is None
    monkeypatch.setattr(sys, "platform", "win32")
    assert viewer.default_tmp_base(None)[0] is None


@posix_only
def test_open_uses_ram_dir_and_says_so(
    sandbox: Path, stdin_pw: None, fake_app: tuple[str, Path], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    app, report = fake_app
    ram = sandbox / "shm"
    ram.mkdir()
    monkeypatch.setattr(viewer, "RAM_TMP", str(ram))
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(viewer, "wait_for_enter", lambda: None)
    f = write_env(sandbox, make(b"%PDF-1.7 ram " * 20))
    assert run("open", f, "--passphrase-stdin", "--app", app) == 0
    assert Path(report.read_text(encoding="utf-8").split("\n")[4]).parent.parent == ram
    assert snapshot(ram) == [] and snapshot(sandbox / "systmp") == []
    assert "RAM" in capsys.readouterr().err
