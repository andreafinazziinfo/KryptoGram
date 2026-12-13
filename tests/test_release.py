"""Test degli strumenti di release: firma SLH-DSA offline (scripts/release/slhdsa.py) e workflow release.yml.

I test crittografici richiedono la libreria nativa liboqs (con SLH-DSA) e vengono saltati in sua assenza.
Non si importa mai ``oqs`` senza prima controllare la libreria nativa: liboqs-python altrimenti avvia un auto-build.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "release" / "slhdsa.py"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"


def _load_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("kg_slhdsa_tool", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


tool = _load_tool()


def _backend_ok() -> bool:
    try:
        tool.load_oqs()
    except tool.ReleaseToolError:
        return False
    return True


needs_oqs = pytest.mark.skipif(not _backend_ok(), reason="liboqs nativa (con SLH-DSA) non disponibile")


# --- test senza backend --------------------------------------------------------------------------------------------


def test_signature_header_strictness() -> None:
    pk = bytes(range(64))
    blob = tool.encode_signature(pk, b"\x07" * tool.SIG_LEN)
    assert len(blob) == tool.SIG_FILE_LEN == 29831
    fp, raw = tool.decode_signature(blob)
    assert fp == hashlib.sha256(pk).digest() and raw == b"\x07" * tool.SIG_LEN
    bad = [
        blob[:-1],
        blob + b"\x00",
        b"KGSLH2" + blob[6:],
        blob[:6] + b"\x02" + blob[7:],
        b"",
    ]
    for item in bad:
        with pytest.raises(tool.ReleaseToolError):
            tool.decode_signature(item)


def test_key_file_strictness() -> None:
    pk = b"\x01" * tool.PK_LEN
    enc = tool.encode_key(tool.KIND_PUBLIC, pk)
    assert tool.decode_key(enc, tool.KIND_PUBLIC) == pk
    with pytest.raises(tool.ReleaseToolError):
        tool.decode_key(enc, tool.KIND_SECRET)  # tipo/lunghezza sbagliati
    with pytest.raises(tool.ReleaseToolError):
        tool.decode_key(enc[:-1], tool.KIND_PUBLIC)
    with pytest.raises(tool.ReleaseToolError):
        tool.decode_key(b"XXXXXX" + enc[6:], tool.KIND_PUBLIC)
    with pytest.raises(tool.ReleaseToolError):
        tool.decode_key(enc[:6] + b"\x09" + enc[7:], tool.KIND_PUBLIC)


def test_parse_sums_strict() -> None:
    h = "a" * 128
    assert tool.parse_sums(f"{h}  x.whl\n{h.upper()} *y.tar.gz\n".encode()) == [(h, "x.whl"), (h, "y.tar.gz")]
    for bad in (
        f"{h}  ../evil\n",
        f"{h}  sub/f\n",
        f"{h}  a\n{h}  a\n",
        f"{h[:-1]}  a\n",
        f"{h} a\n",
        "",
        "\n",
    ):
        with pytest.raises(tool.ReleaseToolError):
            tool.parse_sums(bad.encode())
    with pytest.raises(tool.ReleaseToolError):
        tool.parse_sums(b"\xff\xfe")


def test_signed_message_domain_separation() -> None:
    msg = tool.signed_message(b"abc")
    assert msg == b"KRYPTOGRAM-RELEASE-v1\x00" + hashlib.sha512(b"abc").digest()
    assert tool.CONTEXT == b"KRYPTOGRAM-RELEASE-v1"


def test_missing_backend_message_is_italian(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tool, "_native_present", lambda: False)
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a, **k: object())
    with pytest.raises(tool.ReleaseToolError) as exc:
        tool.load_oqs()
    assert "liboqs" in str(exc.value) and "cmake" in str(exc.value) and "Windows" in str(exc.value)


# --- test con backend ----------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def signed(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("rel")
    (d / "a.whl").write_bytes(b"wheel-bytes")
    (d / "b.tar.gz").write_bytes(b"sdist-bytes")
    lines = [f"{hashlib.sha512((d / n).read_bytes()).hexdigest()}  {n}\n" for n in ("a.whl", "b.tar.gz")]
    (d / "SHA512SUMS").write_text("".join(lines), encoding="utf-8")
    assert tool.main(["keygen", "--out", str(d / "kg")]) == 0
    assert tool.main(["keygen", "--out", str(d / "other")]) == 0
    assert tool.main(["sign", "--key", str(d / "kg.sk"), str(d / "SHA512SUMS")]) == 0
    return d


def _verify(d: Path, pub: str = "kg.pk", sums: str = "SHA512SUMS", sig: str = "SHA512SUMS.slhdsa.sig") -> int:
    return int(tool.main(["verify", "--pub", str(d / pub), "--dir", str(d), str(d / sums), str(d / sig)]))


@needs_oqs
def test_roundtrip_and_sizes(signed: Path) -> None:
    assert (signed / "kg.pk").stat().st_size == 8 + 64
    assert (signed / "kg.sk").stat().st_size == 8 + 128
    assert (signed / "SHA512SUMS.slhdsa.sig").stat().st_size == 29831
    assert (signed / "kg.sk").stat().st_mode & 0o077 == 0 or sys.platform == "win32"
    assert _verify(signed) == 0


@needs_oqs
def test_keygen_refuses_overwrite(signed: Path) -> None:
    assert tool.main(["keygen", "--out", str(signed / "kg")]) == 1


@needs_oqs
def test_tamper_sums(signed: Path, tmp_path: Path) -> None:
    for f in signed.iterdir():
        shutil.copy(f, tmp_path / f.name)
    sums = tmp_path / "SHA512SUMS"
    sums.write_text(sums.read_text(encoding="utf-8").replace("a.whl", "z.whl"), encoding="utf-8")
    assert _verify(tmp_path) == 1


@needs_oqs
def test_tamper_listed_file(signed: Path, tmp_path: Path) -> None:
    for f in signed.iterdir():
        shutil.copy(f, tmp_path / f.name)
    assert _verify(tmp_path) == 0
    (tmp_path / "a.whl").write_bytes(b"wheel-bytes!")
    assert _verify(tmp_path) == 1


@needs_oqs
def test_missing_listed_file_is_skipped(signed: Path, tmp_path: Path) -> None:
    for name in ("SHA512SUMS", "SHA512SUMS.slhdsa.sig", "kg.pk", "a.whl"):
        shutil.copy(signed / name, tmp_path / name)
    assert _verify(tmp_path) == 0


@needs_oqs
def test_tamper_signature(signed: Path, tmp_path: Path) -> None:
    for f in signed.iterdir():
        shutil.copy(f, tmp_path / f.name)
    sig = tmp_path / "SHA512SUMS.slhdsa.sig"
    data = bytearray(sig.read_bytes())
    data[-5] ^= 0x01  # nel corpo della firma
    sig.write_bytes(bytes(data))
    assert _verify(tmp_path) == 1
    data[-5] ^= 0x01
    data[10] ^= 0x01  # nell'impronta
    sig.write_bytes(bytes(data))
    assert _verify(tmp_path) == 1
    sig.write_bytes(bytes(data[:-1]))  # troncata
    assert _verify(tmp_path) == 1


@needs_oqs
def test_wrong_public_key(signed: Path) -> None:
    assert _verify(signed, pub="other.pk") == 1


@needs_oqs
def test_sign_refuses_malformed_sums(signed: Path, tmp_path: Path) -> None:
    bad = tmp_path / "SHA512SUMS"
    bad.write_text("non un file di checksum\n", encoding="utf-8")
    assert tool.main(["sign", "--key", str(signed / "kg.sk"), str(bad)]) == 1
    assert not (tmp_path / "SHA512SUMS.slhdsa.sig").exists()


@needs_oqs
def test_noble_cross_check(signed: Path) -> None:
    """Se Node e @noble/post-quantum (NOBLE_DIR) sono disponibili, il verificatore indipendente deve concordare."""
    import os

    node = shutil.which("node")
    noble_dir = os.environ.get("NOBLE_DIR")
    if not node or not noble_dir or not (Path(noble_dir) / "node_modules" / "@noble" / "post-quantum").exists():
        pytest.skip("Node o @noble/post-quantum (NOBLE_DIR) non disponibili")
    cmd = [node, str(ROOT / "scripts" / "release" / "verify_noble.mjs")]
    args = [str(signed / "kg.pk"), str(signed / "SHA512SUMS"), str(signed / "SHA512SUMS.slhdsa.sig")]
    env = {**os.environ, "NOBLE_DIR": noble_dir}
    ok = subprocess.run(cmd + args, env=env, capture_output=True, text=True, timeout=120, check=False)  # noqa: S603
    assert ok.returncode == 0, ok.stderr
    args[1] = str(signed / "SHA512SUMS.slhdsa.sig")  # messaggio sbagliato
    bad = subprocess.run(cmd + args, env=env, capture_output=True, text=True, timeout=120, check=False)  # noqa: S603
    assert bad.returncode != 0


# --- workflow release.yml ------------------------------------------------------------------------------------------


def _workflow() -> dict[str, object]:
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data  # type: ignore[no-any-return]


def test_workflow_triggers_and_jobs() -> None:
    wf = _workflow()
    on = wf.get("on", wf.get(True))  # PyYAML legge "on" come True
    assert isinstance(on, dict)
    assert on["push"]["tags"] == ["v*"] and "workflow_dispatch" in on
    assert set(wf["jobs"]) == {"build", "attest", "release", "pypi"}  # type: ignore[call-overload]


def test_workflow_minimal_permissions() -> None:
    wf = _workflow()
    assert wf["permissions"] == {}
    jobs = wf["jobs"]
    expected = {
        "build": {"contents": "read"},
        "attest": {"contents": "read", "id-token": "write", "attestations": "write"},
        "release": {"contents": "write"},
        "pypi": {"id-token": "write"},
    }
    for name, perms in expected.items():
        assert jobs[name]["permissions"] == perms, name  # type: ignore[index]


def test_workflow_pypi_gated() -> None:
    job = _workflow()["jobs"]["pypi"]  # type: ignore[index]
    assert "vars.KRYPTOGRAM_PUBLISH_PYPI == 'true'" in job["if"]
    assert job["environment"]["name"] == "pypi"
    uses = [s.get("uses", "") for s in job["steps"]]
    assert any(u.startswith("pypa/gh-action-pypi-publish@") for u in uses)


def test_workflow_release_is_draft_without_slhdsa_signature() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    job = _workflow()["jobs"]["release"]  # type: ignore[index]
    assert "--draft" in text
    run = " ".join(s.get("run", "") for s in job["steps"])
    assert "gh release create" in run
    uploaded = run.split("gh release create", 1)[1]
    assert ".slhdsa.sig" not in uploaded and "*.sig" not in uploaded


def test_workflow_attestations_and_sbom() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "actions/attest-build-provenance@" in text and "actions/attest-sbom@" in text
    assert "SOURCE_DATE_EPOCH" in text and "SHA256SUMS" in text and "SHA512SUMS" in text
    assert "cyclonedx-py" in text


def test_workflow_no_secrets_except_default_token() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    refs = set(re.findall(r"secrets\.([A-Za-z0-9_]+)", text))
    assert refs <= {"GITHUB_TOKEN"}, refs
    assert "pypi-token" not in text.lower() and "password:" not in text.lower()


def test_workflow_actions_pinned() -> None:
    """Ogni azione di terze parti e' fissata a uno SHA completo oppure a una versione maggiore (mai ramo mobile)."""
    for uses in re.findall(r"uses:\s*(\S+)", WORKFLOW.read_text(encoding="utf-8")):
        ref = uses.split("@", 1)[1]
        assert re.fullmatch(r"[0-9a-f]{40}|v\d+|release/v\d+", ref), uses
