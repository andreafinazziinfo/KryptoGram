"""Test di ``scripts/make_review_bundle.py``: archivio riproducibile e MANIFEST coerente.

Si usa un repository git temporaneo (nessuna dipendenza dalla storia del repository vero); il test sul repository
vero e' saltato se non siamo in un clone git o se ``docs/review/REVIEW.md`` non e' ancora nel commit HEAD.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "make_review_bundle.py"
GIT = shutil.which("git")

pytestmark = pytest.mark.skipif(GIT is None, reason="git non disponibile")


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("make_review_bundle", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


bundle = _load()


def _git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_DATE": "2026-01-02T03:04:05Z", "GIT_COMMITTER_DATE": "2026-01-02T03:04:05Z"}
    ident = ["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
             "-c", "core.autocrlf=false", "-c", "core.eol=lf"]
    proc = subprocess.run(["git", "-C", str(repo), *ident, *args], capture_output=True, text=True, check=True,
                          env=env)
    return proc.stdout.strip()


@pytest.fixture()
def temp_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "docs" / "review").mkdir(parents=True)
    (repo / "kryptogram").mkdir()
    (repo / "docs" / "review" / "REVIEW.md").write_text("# Revisione\n", encoding="utf-8")
    (repo / "docs" / "review" / "QUESTIONS.md").write_text("1. domanda\n", encoding="utf-8")
    (repo / "kryptogram" / "a.py").write_text("print('a')\n", encoding="utf-8")
    (repo / "run.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (repo / "run.sh").chmod(0o755)
    (repo / "dati.bin").write_bytes(bytes(range(256)) * 4)
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    # su Windows chmod non imposta il bit eseguibile: lo si registra esplicitamente nell'indice
    _git(repo, "update-index", "--chmod=+x", "run.sh")
    _git(repo, "commit", "-q", "-m", "iniziale")
    return repo


def _read(path: Path) -> dict[str, tuple[tarfile.TarInfo, bytes]]:
    out: dict[str, tuple[tarfile.TarInfo, bytes]] = {}
    with tarfile.open(path, "r:gz") as tar:
        for member in tar.getmembers():
            fh = tar.extractfile(member)
            out[member.name] = (member, fh.read() if fh is not None else b"")
    return out


def test_two_runs_give_identical_archive(temp_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    first, digest1, commit = bundle.make_bundle(temp_repo, "HEAD", tmp_path / "out1")
    second, digest2, _ = bundle.make_bundle(temp_repo, "HEAD", tmp_path / "out2")
    assert digest1 == digest2
    assert first.name == second.name == f"krg-review-{commit[:12]}.tar.gz"
    assert first.read_bytes() == second.read_bytes()
    assert hashlib.sha256(first.read_bytes()).hexdigest() == digest1


def test_manifest_is_consistent(temp_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    archive, _, commit = bundle.make_bundle(temp_repo, "HEAD", tmp_path / "out")
    files = _read(archive)
    root = f"krg-review-{commit[:12]}"
    manifest = files[f"{root}/MANIFEST.sha256"][1].decode("utf-8")
    listed: dict[str, str] = {}
    for line in manifest.splitlines():
        digest, _, name = line.partition("  ")
        listed[name] = digest
    expected = {n[len(root) + 1:] for n in files if n != f"{root}/MANIFEST.sha256"}
    assert set(listed) == expected  # tutti i file, e solo quelli, tranne il manifest stesso
    for name, digest in listed.items():
        assert hashlib.sha256(files[f"{root}/{name}"][1]).hexdigest() == digest
    assert list(listed) == sorted(listed)  # ordine deterministico
    assert "source/kryptogram/a.py" in listed and "source/docs/review/REVIEW.md" in listed
    assert "review/REVIEW.md" in listed and "review/QUESTIONS.md" in listed
    assert commit in files[f"{root}/COMMIT.txt"][1].decode("utf-8")


def test_normalized_metadata_and_epoch(temp_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    archive, digest_default, commit = bundle.make_bundle(temp_repo, "HEAD", tmp_path / "a")
    commit_time = int(_git(temp_repo, "show", "-s", "--format=%ct", commit))
    files = _read(archive)
    root = f"krg-review-{commit[:12]}"
    for info, _ in files.values():
        assert info.mtime == commit_time
        assert (info.uid, info.gid, info.uname, info.gname) == (0, 0, "", "")
    assert files[f"{root}/source/run.sh"][0].mode == 0o755
    assert files[f"{root}/source/kryptogram/a.py"][0].mode == 0o644
    with open(archive, "rb") as fh:  # intestazione gzip: nessun nome, tempo = epoch
        header = fh.read(10)
    assert int.from_bytes(header[4:8], "little") == commit_time
    assert header[3] == 0  # nessun flag FNAME

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767225600")
    other, digest_other, _ = bundle.make_bundle(temp_repo, "HEAD", tmp_path / "b")
    assert digest_other != digest_default
    assert all(info.mtime == 1767225600 for info, _ in _read(other).values())
    again, digest_again, _ = bundle.make_bundle(temp_repo, "HEAD", tmp_path / "c")
    assert digest_again == digest_other
    assert again.read_bytes() == other.read_bytes()


def test_uncommitted_changes_are_not_included(temp_repo: Path, tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    (temp_repo / "kryptogram" / "a.py").write_text("print('modificato')\n", encoding="utf-8")
    (temp_repo / "nuovo.txt").write_text("non tracciato\n", encoding="utf-8")
    archive, _, commit = bundle.make_bundle(temp_repo, "HEAD", tmp_path / "out")
    files = _read(archive)
    root = f"krg-review-{commit[:12]}"
    assert files[f"{root}/source/kryptogram/a.py"][1] == b"print('a')\n"
    assert f"{root}/source/nuovo.txt" not in files


def test_refuses_commit_without_review_folder(tmp_path: Path) -> None:
    repo = tmp_path / "vuoto"
    repo.mkdir()
    (repo / "x.txt").write_text("x\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "x")
    with pytest.raises(bundle.BundleError):
        bundle.make_bundle(repo, "HEAD", tmp_path / "out")
    with pytest.raises(bundle.BundleError):
        bundle.make_bundle(repo, "commit-inesistente", tmp_path / "out")
    with pytest.raises(bundle.BundleError):
        bundle.make_bundle(repo, "--output=/tmp/x", tmp_path / "out")


def test_rejects_bad_source_date_epoch(temp_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "ieri")
    with pytest.raises(bundle.BundleError):
        bundle.make_bundle(temp_repo, "HEAD", tmp_path / "out")


def test_cli_prints_hash(temp_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    out = tmp_path / "cli"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(temp_repo), "--out-dir", str(out)],
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    archives = list(out.glob("krg-review-*.tar.gz"))
    assert len(archives) == 1
    digest = hashlib.sha256(archives[0].read_bytes()).hexdigest()
    assert digest in proc.stdout
    assert (out / (archives[0].name + ".sha256")).read_text(encoding="utf-8").startswith(digest)


def _head_has_review() -> bool:
    if GIT is None or not (ROOT / ".git").exists():
        return False
    probe = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", "HEAD:docs/review/REVIEW.md"],
                           capture_output=True, check=False)
    return probe.returncode == 0


@pytest.mark.skipif(not _head_has_review(), reason="non siamo in un clone git con docs/review/ nel commit HEAD")
def test_real_repository_bundle_is_reproducible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    _, digest1, _ = bundle.make_bundle(ROOT, "HEAD", tmp_path / "one")
    _, digest2, _ = bundle.make_bundle(ROOT, "HEAD", tmp_path / "two")
    assert digest1 == digest2
