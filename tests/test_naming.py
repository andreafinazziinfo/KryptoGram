"""Guardia di naming: il progetto si chiama solo KryptoGram.

I vecchi nomi (NEXA-S, Nexa, ``nexa_*``) sono ritirati. Il test scansiona il repository e fallisce se "nexa"
(senza distinzione di maiuscole) compare fuori dagli identificatori di formato su disco, dagli shim di compatibilita'
e dalle poche eccezioni esplicite qui sotto. I nomi di formato ``NXS2`` / ``NXS3`` non sono vietati.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# --- Cartelle ignorate (cache, dipendenze, storia e documenti d'archivio) ---
EXCLUDED_DIRS = {
    ".git", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".hypothesis",
    "build", "dist", "htmlcov", "kryptogram.egg-info", ".venv", "venv",
}
EXCLUDED_PATH_PREFIXES = (
    "web/vendor/",
    "docs/archive/",
    "docs/plans/",
    "tests/vectors/",  # vettori congelati: devono restare identici byte per byte
)

# --- File esclusi per intero ---
EXCLUDED_FILES = {
    "CHANGELOG.md",  # storia: le voci passate non si riscrivono
    ".gitignore",  # pattern del vecchio suffisso di file
    "tests/test_naming.py",  # questo file
    "web/test/naming.test.js",  # controllo equivalente lato web: deve contenere i nomi che cerca
    "tests/test_package_layout.py",  # collaudo degli shim: nomina per forza i vecchi moduli
    "kryptogram/_deprecated.py",  # tabella degli alias deprecati dei nomi pubblici
    # Shim di compatibilita' dei vecchi moduli (rimossi nella 1.3)
    "nexa_crypto_v2.py", "nexa_cli_v2.py", "nexa_fido2.py", "nexa_lib.py", "nexa_encrypt.py",
    "cyclelab_bridge.py", "gui_nexa.py", "kryptogram_glyphs.py", "kryptogram_tools.py", "kryptogram_pq.py",
}

# TODO(Fase R, web): file del Web Terminal ancora ESCLUSI dalla guardia perche' li rinomina un altro lavoro.
# Quando saranno ripuliti, svuotare questa lista (e il prefisso) per attivare il controllo.
TODO_EXCLUDED_WEB_FILES: set[str] = set()  # Web Terminal inclusa nel controllo dalla PR #5
TODO_EXCLUDED_WEB_PREFIXES: tuple[str, ...] = ()

# --- Identificatori di formato / sicurezza ammessi ovunque (rimossi dalla riga prima del controllo) ---
ALLOWED_TOKENS = (
    re.compile(r"NEXA1", re.IGNORECASE),  # magic legacy in sola lettura (anche _LEGACY_NEXA1_KDF, _unpack_nexa1)
    re.compile(r"NEXA-S\|v2\|AEAD"),  # AAD del formato NXS2/NXS3 (parte del formato su disco)
    re.compile(r"NEXA_PASSPHRASE"),  # variabile d'ambiente ignorata con avviso (controllo di sicurezza)
    re.compile(r"--nexa\b"),  # alias deprecato di --glyphs
)

# --- Eccezioni mirate per file: (percorso) -> pattern ammessi su quel file soltanto ---
_SHIM_NAMES = re.compile(
    r"\b(?:nexa_(?:crypto_v2|cli_v2|fido2|lib|encrypt)|gui_nexa)\b|\"nexa_\*\.py\"|nexa_\*\.py"
)
PER_FILE_ALLOWED: dict[str, tuple[re.Pattern[str], ...]] = {
    "pyproject.toml": (_SHIM_NAMES,),  # elenco py-modules degli shim
    "ruff.toml": (_SHIM_NAMES,),
    "README.md": (_SHIM_NAMES,),  # riga degli shim di compatibilita'
    # Estensione VS Code: vecchie chiavi di impostazione nexaS.* (ripiego deprecato) ed estensione file .nexa
    "vscode-kryptogram/package.json": (re.compile(r"nexaS\.(?:\w+|\*)|\"\.nexa\""),),
    "vscode-kryptogram/extension.js": (re.compile(r"nexaS\b\.?\*?|`nexaS\.<key>`|'nexaS'"),),
    "vscode-kryptogram/README.md": (re.compile(r"`nexaS\.[^`]*`|`\.nexa`|\.nexa\b"),),
    # Plugin Obsidian: i vecchi linguaggi dei blocchi di codice restano alias
    "obsidian-kryptogram/main.js": (re.compile(r"```nexa(?:-encrypted)?|'nexa(?:-encrypted)?'"),),
    "LOCAL_TODO.md": (re.compile(r"```nexa\b"),),
}

TEXT_SUFFIXES = {
    ".py", ".md", ".toml", ".ini", ".cfg", ".txt", ".yml", ".yaml", ".json", ".js", ".css", ".html", ".svg",
    ".example", ".gitattributes", "",
}
_NEEDLE = re.compile(r"nexa", re.IGNORECASE)


def _iter_files() -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for name in filenames:
            path = Path(dirpath, name)
            rel = path.relative_to(ROOT).as_posix()
            if rel in EXCLUDED_FILES or rel in TODO_EXCLUDED_WEB_FILES:
                continue
            if rel.startswith(EXCLUDED_PATH_PREFIXES) or rel.startswith(TODO_EXCLUDED_WEB_PREFIXES):
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            files.append(path)
    return files


def _scan_text(rel: str, text: str) -> list[str]:
    extra = PER_FILE_ALLOWED.get(rel, ())
    found: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        cleaned = line
        for pattern in (*ALLOWED_TOKENS, *extra):
            cleaned = pattern.sub("", cleaned)
        if _NEEDLE.search(cleaned):
            found.append(f"{rel}:{number}: {line.strip()[:140]}")
    return found


def _offending(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return []
    return _scan_text(path.relative_to(ROOT).as_posix(), text)


def test_old_project_names_are_gone() -> None:
    offenders = [hit for path in _iter_files() for hit in _offending(path)]
    assert not offenders, "vecchi nomi del progetto ('nexa') ancora presenti:\n" + "\n".join(offenders)


def test_guard_scans_the_expected_tree() -> None:
    rels = {p.relative_to(ROOT).as_posix() for p in _iter_files()}
    assert {"README.md", "kryptogram/crypto.py", "kryptogram/cli.py", "pyproject.toml"} <= rels
    # Dalla PR #5 la Web Terminal e' controllata; restano escluse solo le librerie vendorizzate.
    assert {"app.js", "index.html", "style.css", "web/nxs3.js"} <= rels
    assert not any(r.startswith(("web/vendor/", "docs/archive/", "tests/vectors/")) for r in rels)


def test_guard_detects_forbidden_names_and_accepts_format_identifiers() -> None:
    assert _scan_text("x.py", "import nexa_lib\n") and _scan_text("x.md", "# NEXA-S\n")
    assert _scan_text("x.py", "NexaBridge")
    assert not _scan_text("x.py", 'MAGIC_LEGACY = b"NEXA1"\nAAD = b"NEXA-S|v2|AEAD|ARGON2ID"\nflag = "--nexa"\n')
    assert not _scan_text("x.py", '"NEXA_PASSPHRASE"')
