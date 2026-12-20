#!/usr/bin/env python3
"""Crea il «pacchetto per il revisore»: un archivio riproducibile ``krg-review-<commit>.tar.gz``.

Contenuto (tutto ricavato da un commit git, non dalla cartella di lavoro):

- ``krg-review-<commit>/source/``: il sorgente del commit (``git archive``);
- ``krg-review-<commit>/review/``: copia di ``docs/review/`` dello stesso commit (punto d'ingresso: ``REVIEW.md``);
- ``krg-review-<commit>/COMMIT.txt``: hash completo del commit, ``SOURCE_DATE_EPOCH`` usato e data UTC;
- ``krg-review-<commit>/MANIFEST.sha256``: SHA-256 di tutti gli altri file (formato ``sha256sum``, verificabile con
  ``sha256sum -c MANIFEST.sha256`` dalla cartella ``krg-review-<commit>/``).

Riproducibilita': voci in ordine alfabetico, proprietario/gruppo azzerati, modo 0644/0755, tempo di modifica uguale
a ``SOURCE_DATE_EPOCH`` (se non e' impostata, la data del commit) e intestazione gzip con lo stesso tempo e senza nome:
due esecuzioni sullo stesso commit producono archivi identici byte per byte. Solo libreria standard e ``git``.

Uso::

    python scripts/make_review_bundle.py                    # commit HEAD, archivio in dist/
    python scripts/make_review_bundle.py --commit v1.2.0 --out-dir /percorso
    SOURCE_DATE_EPOCH=1767225600 python scripts/make_review_bundle.py

Stampa il percorso e lo SHA-256 dell'archivio (e scrive ``<archivio>.sha256`` accanto): comunicare l'hash al revisore
su un canale diverso da quello usato per inviare l'archivio.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

REVIEW_DIR = "docs/review"
MANIFEST_NAME = "MANIFEST.sha256"
COMMIT_FILE = "COMMIT.txt"
DEFAULT_OUT_DIR = "dist"  # ignorata da git (.gitignore)


class BundleError(Exception):
    """Errore atteso (git assente, commit sconosciuto, docs/review mancante, ...)."""


def _git(repo: Path, *args: str, text: bool = True) -> str | bytes:
    try:
        proc = subprocess.run(  # noqa: S603 - argomenti fissi o validati da git stesso, nessuna shell
            ["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "-C", str(repo), *args],  # noqa: S607 - git dal PATH
            # autocrlf/eol fissati: il contenuto del bundle non deve dipendere dalla configurazione locale di git
            capture_output=True, check=False, text=False)
    except FileNotFoundError as exc:
        raise BundleError("git non trovato nel PATH") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip() or f"codice {proc.returncode}"
        raise BundleError(f"git {' '.join(args[:2])}: {detail}")
    return proc.stdout.decode("utf-8", "replace") if text else proc.stdout


def repo_root(start: Path) -> Path:
    """Radice del repository git che contiene ``start``."""
    return Path(str(_git(start, "rev-parse", "--show-toplevel")).strip())


def resolve_commit(repo: Path, rev: str) -> str:
    """Hash completo (40 esadecimali) del commit ``rev``."""
    if rev.startswith("-"):
        raise BundleError("riferimento al commit non valido")
    out = str(_git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")).strip()
    if len(out) != 40:
        raise BundleError(f"commit sconosciuto: {rev}")
    return out


def source_date_epoch(repo: Path, commit: str) -> int:
    """``SOURCE_DATE_EPOCH`` dall'ambiente, altrimenti la data (committer) del commit."""
    env = os.environ.get("SOURCE_DATE_EPOCH")
    if env is not None and env != "":
        if not env.isdigit():
            raise BundleError("SOURCE_DATE_EPOCH deve essere un intero non negativo (secondi Unix)")
        return int(env)
    return int(str(_git(repo, "show", "-s", "--format=%ct", commit)).strip())


def _git_archive(repo: Path, commit: str, *paths: str) -> list[tuple[tarfile.TarInfo, bytes]]:
    """Voci (info, contenuto) di ``git archive`` ordinate per nome; solo file regolari e link simbolici."""
    raw = _git(repo, "archive", "--format=tar", commit, *paths, text=False)
    assert isinstance(raw, bytes)  # noqa: S101 - per mypy
    out: list[tuple[tarfile.TarInfo, bytes]] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for member in tar.getmembers():
            if member.isdir():
                continue
            if member.issym():
                out.append((member, b""))
            elif member.isreg():
                fh = tar.extractfile(member)
                assert fh is not None  # noqa: S101 - per mypy
                out.append((member, fh.read()))
            else:
                raise BundleError(f"tipo di voce non supportato nel sorgente: {member.name}")
    out.sort(key=lambda item: item[0].name)
    return out


def _entry(name: str, data: bytes, mtime: int, executable: bool = False,
           linkname: str | None = None) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.mtime = mtime
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    if linkname is not None:
        info.type = tarfile.SYMTYPE
        info.linkname = linkname
        info.mode = 0o777
        info.size = 0
        return info, b""
    info.mode = 0o755 if executable else 0o644
    info.size = len(data)
    return info, data


def _digest(info: tarfile.TarInfo, data: bytes) -> str:
    """SHA-256 del contenuto; per un link simbolico, del testo della destinazione."""
    return hashlib.sha256(info.linkname.encode("utf-8") if info.issym() else data).hexdigest()


def build_entries(repo: Path, commit: str, epoch: int) -> tuple[str, list[tuple[tarfile.TarInfo, bytes]]]:
    """Tutte le voci dell'archivio (compreso il manifest, ultimo). Restituisce ``(nome_cartella, voci)``."""
    root = f"krg-review-{commit[:12]}"
    review = _git_archive(repo, commit, REVIEW_DIR)
    if not any(info.name == f"{REVIEW_DIR}/REVIEW.md" for info, _ in review):
        raise BundleError(f"{REVIEW_DIR}/REVIEW.md non esiste nel commit {commit[:12]}: nulla da consegnare")
    entries: list[tuple[tarfile.TarInfo, bytes]] = []
    for info, data in _git_archive(repo, commit):
        exe = bool(info.mode & 0o111)
        link = info.linkname if info.issym() else None
        entries.append(_entry(f"{root}/source/{info.name}", data, epoch, exe, link))
    for info, data in review:
        rel = info.name[len(REVIEW_DIR) + 1:]
        entries.append(_entry(f"{root}/review/{rel}", data, epoch, False, info.linkname if info.issym() else None))
    stamp = dt.datetime.fromtimestamp(epoch, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    note = f"commit: {commit}\nSOURCE_DATE_EPOCH: {epoch}\ndata: {stamp}\n".encode()
    entries.append(_entry(f"{root}/{COMMIT_FILE}", note, epoch))
    entries.sort(key=lambda item: item[0].name)
    prefix = root + "/"
    lines = [f"{_digest(info, data)}  {info.name[len(prefix):]}\n" for info, data in entries]
    entries.append(_entry(f"{root}/{MANIFEST_NAME}", "".join(lines).encode("utf-8"), epoch))
    entries.sort(key=lambda item: item[0].name)
    return root, entries


def write_archive(entries: list[tuple[tarfile.TarInfo, bytes]], target: Path, epoch: int) -> str:
    """Scrive il ``.tar.gz`` (deterministico) in modo atomico; restituisce lo SHA-256 dell'archivio."""
    tmp = target.with_name(target.name + ".partial")
    try:
        with open(tmp, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=epoch) as gz:
                with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
                    for info, data in entries:
                        tar.addfile(info, io.BytesIO(data) if info.isreg() else None)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            tmp.unlink()
    digest = hashlib.sha256()
    with open(target, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def make_bundle(repo: Path, commit_rev: str = "HEAD", out_dir: Path | None = None) -> tuple[Path, str, str]:
    """Crea il pacchetto. Restituisce ``(percorso archivio, sha256 archivio, hash completo del commit)``."""
    commit = resolve_commit(repo, commit_rev)
    epoch = source_date_epoch(repo, commit)
    _, entries = build_entries(repo, commit, epoch)
    destination = out_dir if out_dir is not None else repo / DEFAULT_OUT_DIR
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / f"krg-review-{commit[:12]}.tar.gz"
    return target, write_archive(entries, target, epoch), commit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Crea il pacchetto riproducibile per il revisore esterno.")
    parser.add_argument("--commit", default="HEAD", help="commit da impacchettare (default: HEAD)")
    parser.add_argument("--out-dir", type=Path, default=None,
                        help=f"cartella di uscita (default: {DEFAULT_OUT_DIR}/ nella radice del repository)")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent,
                        help="repository git (default: quello che contiene questo script)")
    args = parser.parse_args(argv)
    try:
        repo = repo_root(args.repo)
        if str(_git(repo, "status", "--porcelain", "--untracked-files=no")).strip():
            print("ATTENZIONE: ci sono modifiche non committate: il pacchetto contiene SOLO il commit indicato.",
                  file=sys.stderr)
        target, digest, commit = make_bundle(repo, args.commit, args.out_dir)
    except BundleError as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 1
    sidecar = target.with_name(target.name + ".sha256")
    sidecar.write_text(f"{digest}  {target.name}\n", encoding="utf-8")
    print(f"Commit:   {commit}")
    print(f"Archivio: {target}")
    print(f"SHA-256:  {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
