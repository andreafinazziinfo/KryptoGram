"""Layout del pacchetto ``kryptogram``, shim di compatibilita' dei vecchi moduli e alias deprecati."""

from __future__ import annotations

import subprocess
import sys
import warnings
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# vecchio modulo di primo livello -> modulo del pacchetto
SHIMS = {
    "nexa_crypto_v2": "kryptogram.crypto",
    "nexa_cli_v2": "kryptogram.cli",
    "nexa_fido2": "kryptogram.fido2",
    "nexa_lib": "kryptogram.alphabet",
    "nexa_encrypt": "kryptogram.legacy_encrypt",
    "cyclelab_bridge": "kryptogram.cyclelab",
    "gui_nexa": "kryptogram.gui",
    "kryptogram_glyphs": "kryptogram.glyphs",
    "kryptogram_tools": "kryptogram.tools",
    "kryptogram_pq": "kryptogram.pq",
}


def _run(code: str, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, *flags, "-c", code], cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", check=False)


def test_package_fido2_does_not_shadow_third_party_fido2() -> None:
    """``kryptogram.fido2`` (nostro) e ``fido2`` (python-fido2) convivono senza ombreggiarsi."""
    pytest.importorskip("fido2.client")
    r = _run(
        "import fido2, fido2.client, kryptogram.fido2 as ours\n"
        "assert fido2.__name__ == 'fido2' and ours.__name__ == 'kryptogram.fido2'\n"
        "assert fido2 is not ours and hasattr(fido2.client, 'Fido2Client')\n"
        "assert ours.FakePrfProvider and ours._load_fido2() is fido2\n"
        "print('ok')\n"
    )
    assert r.returncode == 0 and r.stdout.strip() == "ok", r.stderr


def test_public_api_and_main_entry() -> None:
    import kryptogram

    for name in kryptogram.__all__:
        assert hasattr(kryptogram, name), name
    r = subprocess.run([sys.executable, "-m", "kryptogram", "passgen", "--words", "3"], cwd=ROOT,
                       capture_output=True, text=True, encoding="utf-8", check=False)
    assert r.returncode == 0 and len(r.stdout.split()) == 3, r.stderr


def test_wordlist_is_packaged_resource() -> None:
    from kryptogram import tools

    assert (ROOT / "kryptogram" / "data" / "wordlist.txt").is_file()
    assert len(tools.load_wordlist()) == tools.WORDLIST_SIZE


@pytest.mark.parametrize(("old", "new"), sorted(SHIMS.items()))
def test_shim_warns_and_reexports(old: str, new: str) -> None:
    code = (
        "import importlib, sys, warnings\n"
        "with warnings.catch_warnings(record=True) as w:\n"
        "    warnings.simplefilter('always')\n"
        f"    old = importlib.import_module({old!r})\n"
        "msgs = [str(x.message) for x in w if issubclass(x.category, DeprecationWarning)]\n"
        f"assert any('modulo rinominato: usa {new}' in m and 'rimosso nella 1.3' in m for m in msgs), msgs\n"
        f"new = importlib.import_module({new!r})\n"
        "public = [n for n in dir(new) if not n.startswith('_')]\n"
        "missing = [n for n in public if not hasattr(old, n)]\n"
        "assert not missing, missing\n"
        "print('ok')\n"
    )
    if old == "gui_nexa":
        pytest.importorskip("tkinter")
    r = _run(code)
    assert r.returncode == 0 and r.stdout.strip() == "ok", r.stderr


def test_shim_old_function_names_are_aliased() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        import cyclelab_bridge
        import nexa_lib

    from kryptogram.alphabet import glyphs_to_italian, italian_to_glyphs, validate_glyphs
    from kryptogram.cyclelab import CycleLabBridge

    assert nexa_lib.italian_to_nexa is italian_to_glyphs
    assert nexa_lib.nexa_to_italian is glyphs_to_italian
    assert nexa_lib.validate_nexa is validate_glyphs
    assert cyclelab_bridge.CycleLabNexaBridge is CycleLabBridge


def test_shim_crypto_is_the_same_module_object() -> None:
    r = _run("import nexa_crypto_v2, kryptogram.crypto as c\nassert nexa_crypto_v2 is c\nprint('ok')\n",
             "-W", "ignore::DeprecationWarning")
    assert r.returncode == 0 and r.stdout.strip() == "ok", r.stderr


def test_package_deprecated_function_aliases() -> None:
    import kryptogram

    with pytest.warns(DeprecationWarning, match="italian_to_glyphs"):
        fn = kryptogram.italian_to_nexa  # type: ignore[attr-defined]
    assert fn is kryptogram.italian_to_glyphs
    with pytest.raises(AttributeError):
        _ = kryptogram.non_esiste  # type: ignore[attr-defined]


def test_old_cli_script_still_runs_and_warns() -> None:
    r = subprocess.run([sys.executable, str(ROOT / "nexa_cli_v2.py"), "passgen", "--words", "3"], cwd=ROOT,
                       capture_output=True, text=True, encoding="utf-8", check=False)
    assert r.returncode == 0 and len(r.stdout.split()) == 3, r.stderr
    assert "modulo rinominato: usa kryptogram.cli" in r.stderr


def test_old_crypto_script_selftest_runs() -> None:
    r = subprocess.run([sys.executable, str(ROOT / "nexa_crypto_v2.py")], cwd=ROOT, capture_output=True, text=True,
                       encoding="utf-8", check=False)
    assert r.returncode == 0, r.stderr


def test_editor_extensions_are_renamed_and_valid() -> None:
    import json

    pkg = json.loads((ROOT / "vscode-kryptogram" / "package.json").read_text(encoding="utf-8"))
    assert pkg["name"] == "kryptogram" and pkg["displayName"] == "KryptoGram"
    commands = {c["command"] for c in pkg["contributes"]["commands"]}
    assert commands and all(c.startswith("kryptogram.") for c in commands)
    props = pkg["contributes"]["configuration"]["properties"]
    assert {"kryptogram.cliPath", "kryptogram.pythonPath", "kryptogram.profile"} <= set(props)
    manifest = json.loads((ROOT / "obsidian-kryptogram" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["id"] == "kryptogram" and manifest["name"] == "KryptoGram"
    assert not (ROOT / "vscode_nexa_s").exists() and not (ROOT / "obsidian_nexa_s").exists()
