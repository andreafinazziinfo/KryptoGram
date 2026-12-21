#!/usr/bin/env python3
"""KryptoGram v1.2 - runner CI locale.

Stage: (1) pytest, (2) self-test crittografico, (3) self-test fonetico, (4) roundtrip CLI NXS3,
(5) firma Ed25519 (verifica corretta, chiave errata, busta alterata), (6) scan/passgen e rifiuto di stdin senza flag,
(7) KRG4 (keygen --pq, firma ibrida, --anonymize/--restore-name).
Non sostituisce la CI su GitHub: e' una comodita' per eseguire i controlli in locale.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PASSPHRASE = "CIPassphrase2026!"  # noqa: S105 - passphrase di test CI


def print_header(title: str) -> None:
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def run(cmd: list[str], stdin: str | None = None,
        env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, input=stdin, text=True, capture_output=True, encoding="utf-8",
                          errors="replace", cwd=ROOT, env=env, check=False)


def cli(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    """Esegue la CLI; se si passa stdin il segreto va dichiarato con l'opzione esplicita --passphrase-stdin."""
    extra = ["--passphrase-stdin"] if stdin is not None else []
    return run([sys.executable, "-m", "kryptogram", *args, *extra], stdin=stdin)


def cli_fast(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    """Come :func:`cli` ma con KDF veloce di test (KRYPTOGRAM_TEST_FAST_KDF=1: SOLO per la CI, insicuro)."""
    extra = ["--passphrase-stdin"] if stdin is not None else []
    env = {**os.environ, "KRYPTOGRAM_TEST_FAST_KDF": "1", "KRYPTOGRAM_ALLOW_TEST_HOOKS": "1"}
    return run([sys.executable, "-m", "kryptogram", *args, *extra], stdin=stdin, env=env)


def pq_signing_available() -> bool:
    """True se il backend ML-DSA-87 (cryptography>=47) puo' firmare in questo ambiente."""
    probe = run([sys.executable, "-c",
                 "from kryptogram import pq; pq.generate_keypair()"])
    return probe.returncode == 0


def stage_cli_roundtrip() -> str | None:
    """Cifra/decifra con NXS3 e verifica l'identita' byte per byte. Restituisce un errore o None."""
    src = ROOT / "docs" / "showcase.md"
    if not src.exists():
        src = Path(__file__)
    with tempfile.TemporaryDirectory() as tmp:
        enc, dec = Path(tmp, "ci.nxs3"), Path(tmp, "ci.txt")
        p = cli("encrypt", "--in", str(src), "--out", str(enc), "--profile", "mobile", "--glyphs",
                stdin=f"{PASSPHRASE}\n")
        if p.returncode != 0:
            return f"encrypt: {p.stderr}"
        p = cli("decrypt", "--in", str(enc), "--out", str(dec), stdin=f"{PASSPHRASE}\n")
        if p.returncode != 0:
            return f"decrypt: {p.stderr}"
        if dec.read_bytes() != src.read_bytes():
            return "il file decifrato differisce dall'originale"
        p = cli("decrypt", "--in", str(enc), "--out", str(Path(tmp, "bad.txt")), stdin="passphrase-errata\n")
        if p.returncode == 0 or "Traceback" in p.stderr:
            return "passphrase errata non rifiutata in modo pulito"
    return None


def stage_signature() -> str | None:
    """keygen + firma + verifica; chiave errata e firma richiesta su busta non firmata devono fallire."""
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "m.txt").write_text("messaggio firmato", encoding="utf-8")
        for name in ("a", "b"):
            if cli("keygen", "--out", str(t / name)).returncode != 0:
                return "keygen fallito"
        enc = ["encrypt", "--in", str(t / "m.txt"), "--out", str(t / "m.nxs3"), "--profile", "mobile",
               "--sign-key", str(t / "a.sk")]
        if cli(*enc, stdin=f"{PASSPHRASE}\n").returncode != 0:
            return "encrypt firmato fallito"

        def dec(*extra: str) -> int:
            return cli("decrypt", "--in", str(t / "m.nxs3"), "--out", str(t / "o.txt"), "--force", *extra,
                       stdin=f"{PASSPHRASE}\n").returncode

        if dec("--verify-key", str(t / "a.pk")) != 0:
            return "verifica con la chiave corretta fallita"
        if dec("--verify-key", str(t / "b.pk")) == 0:
            return "firmatario errato accettato"
        if cli("encrypt", "--in", str(t / "m.txt"), "--out", str(t / "u.nxs3"), "--profile", "mobile",
               stdin=f"{PASSPHRASE}\n").returncode != 0:
            return "encrypt non firmato fallito"
        p = cli("decrypt", "--in", str(t / "u.nxs3"), "--out", str(t / "o2.txt"), "--require-signature",
                stdin=f"{PASSPHRASE}\n")
        if p.returncode == 0:
            return "busta non firmata accettata con --require-signature"
    return None


def stage_tools() -> str | None:
    """scan classifica una busta NXS3 e passgen produce 7 parole dalla lista fissa; senza flag stdin e' rifiutato."""
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "m.txt").write_text("scan", encoding="utf-8")
        if cli("encrypt", "--in", str(t / "m.txt"), "--out", str(t / "m.nxs3"), "--profile", "mobile",
               stdin=f"{PASSPHRASE}\n").returncode != 0:
            return "encrypt fallito"
        p = cli("scan", str(t), "--json")
        if p.returncode != 0 or '"kind": "NXS3"' not in p.stdout or '"risk": "ok"' not in p.stdout:
            return f"scan inatteso: {p.stdout} {p.stderr}"
        bare = run([sys.executable, "-m", "kryptogram", "decrypt", "--in", str(t / "m.nxs3"),
                    "--out", str(t / "o.txt")], stdin=f"{PASSPHRASE}\n")
        if bare.returncode == 0 or "--passphrase-stdin" not in bare.stderr:
            return "stdin non interattivo senza --passphrase-stdin non rifiutato"
    p = cli("passgen")
    if p.returncode != 0 or len(p.stdout.split()) != 7 or "91 bit" not in p.stderr:
        return f"passgen inatteso: {p.stdout} {p.stderr}"
    return None


def stage_krg4() -> str | None:
    """KRG4: firma ibrida (keygen --pq), verifica, chiave errata rifiutata, --anonymize + --restore-name."""
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        src = t / "documento riservato.txt"
        src.write_text("contenuto KRG4 della CI\n" * 50, encoding="utf-8")
        pw = f"{PASSPHRASE}\n"

        # Parte senza firma: anonimizzazione e ripristino del nome (sempre eseguita).
        out_dir, restored = t / "anon", t / "ripristino"
        out_dir.mkdir()
        restored.mkdir()
        p = cli_fast("encrypt", "--v4", "--anonymize", "--in", str(src), "--out", str(out_dir), stdin=pw)
        if p.returncode != 0:
            return f"encrypt --v4 --anonymize: {p.stderr}"
        files = list(out_dir.glob("*.krg"))
        if len(files) != 1 or src.stem in files[0].name:
            return f"nome anonimo inatteso: {[f.name for f in out_dir.iterdir()]}"
        p = cli_fast("decrypt", "--in", str(files[0]), "--restore-name", "--out-dir", str(restored), stdin=pw)
        if p.returncode != 0:
            return f"decrypt --restore-name: {p.stderr}"
        back = restored / src.name
        if not back.exists() or back.read_bytes() != src.read_bytes():
            return f"nome originale non ripristinato o contenuto diverso: {[f.name for f in restored.iterdir()]}"

        if not pq_signing_available():
            print("   | NOTA: backend post-quantum ML-DSA-87 non disponibile (serve cryptography>=47): "
                  "parte firmata di KRG4 SALTATA")
            return None
        for name in ("a", "b"):
            if cli("keygen", "--pq", "--out", str(t / name)).returncode != 0:
                return "keygen --pq fallito"
        enc = t / "m.krg"
        p = cli_fast("encrypt", "--v4", "--in", str(src), "--out", str(enc), "--sign-key", str(t / "a.pqsk"),
                     stdin=pw)
        if p.returncode != 0:
            return f"encrypt --v4 --sign-key: {p.stderr}"
        ok = t / "ok.txt"
        p = cli_fast("decrypt", "--in", str(enc), "--out", str(ok), "--verify-key", str(t / "a.pqpk"),
                     "--require-signature", stdin=pw)
        if p.returncode != 0 or ok.read_bytes() != src.read_bytes():
            return f"decrypt con firma corretta fallito: {p.stderr}"
        bad = t / "bad.txt"
        p = cli_fast("decrypt", "--in", str(enc), "--out", str(bad), "--verify-key", str(t / "b.pqpk"), stdin=pw)
        if p.returncode == 0 or bad.exists() or "Traceback" in p.stderr:
            return "firmatario errato (pqpk sbagliata) accettato o errore non pulito"
    return None


def run_stage(name: str, action: Callable[[], str | None]) -> bool:
    print(f"\n[CI STAGE] {name} ...")
    start = time.perf_counter()
    error = action()
    elapsed = time.perf_counter() - start
    if error is None:
        print(f"OK   {name} ({elapsed:.2f}s)")
        return True
    print(f"FAIL {name} ({elapsed:.2f}s)\n{error}")
    return False


def command_stage(cmd: list[str]) -> Callable[[], str | None]:
    def action() -> str | None:
        p = run(cmd)
        if p.returncode == 0:
            for line in p.stdout.strip().splitlines()[-4:]:
                print(f"   | {line}")
            return None
        return p.stderr + p.stdout

    return action


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print_header("KryptoGram v1.2 - runner CI locale")
    print("Python:", sys.version.split()[0])

    stages: list[tuple[str, Callable[[], str | None]]] = [
        ("1. pytest", command_stage([sys.executable, "-m", "pytest", "-q"])),
        ("2. Self-test modulo crittografico (NXS3)", command_stage([sys.executable, "-m", "kryptogram.crypto"])),
        ("3. Self-test motore fonetico", command_stage([sys.executable, "-m", "kryptogram.alphabet"])),
        ("4. Roundtrip CLI NXS3 + passphrase errata", stage_cli_roundtrip),
        ("5. Firma Ed25519 (keygen/sign/verify)", stage_signature),
        ("6. scan / passgen / segreti solo con --passphrase-stdin", stage_tools),
        ("7. KRG4: firma post-quantum, --anonymize / --restore-name", stage_krg4),
    ]
    results = [run_stage(name, action) for name, action in stages]

    print_header("ESITO")
    if all(results):
        print("  Tutti gli stage superati.")
        sys.exit(0)
    print("  Errori rilevati.")
    sys.exit(1)


if __name__ == "__main__":
    main()
