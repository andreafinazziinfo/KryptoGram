"""Test di kryptogram.tools e dei comandi scan, migrate, passgen, dice, calibrate."""

from __future__ import annotations

import base64
import collections
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import secrets
import stat
import struct
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from nacl.bindings import crypto_aead_chacha20poly1305_ietf_encrypt

import kryptogram.cli as kg_cli
from kryptogram import crypto as nc
from kryptogram import tools as kt
from kryptogram.alphabet import CONSONANT_MAP, VOWEL_MAP, italian_to_glyphs
from kryptogram.crypto import (
    KDFParams,
    KDFProfile,
    ed25519_keypair_from_seed,
    encrypt_xchacha20,
    pack_nxs3_envelope,
    sign_detached,
    unpack_envelope,
)
from kryptogram.fido2 import Credential, CredentialStore, FakePrfProvider, Fido2EncryptParams

ROOT = Path(__file__).resolve().parent.parent
WORDLIST = ROOT / "kryptogram" / "data" / "wordlist.txt"
FAST = KDFParams(8192, 1, 1)
PW = "passphrase-tools-test"
CLI = str(ROOT / "kg_cli.py")


# --------------------------------------------------------------------------------------
# Utilita'
# --------------------------------------------------------------------------------------
def make_nxs2(payload: bytes, passphrase: str, *, sign_seed: bytes | None = None, web_flag: bool = False) -> bytes:
    """Busta NXS2 della v1.0 (profilo mobile). ``web_flag``: bit 0 impostato come la vecchia Web Terminal."""
    salt, nonce = os.urandom(16), os.urandom(24)
    flags = (2 if sign_seed else 0) | 8 | (1 if web_flag else 0)
    header = b"NXS2" + bytes([2, flags]) + salt + nonce
    key = nc._argon2id(passphrase.encode(), salt, nc._LEGACY_NXS2_KDF[KDFProfile.MOBILE_TERMINAL])
    meta = json.dumps({"v": 2, "ts": 1780000000, "h": hashlib.blake2b(payload, digest_size=32).hexdigest(),
                       "p": "mobile"}, separators=(",", ":")).encode()
    inner = struct.pack(">H", len(meta)) + meta + payload
    padded = struct.pack(">I", len(inner)) + inner + b"\x00" * (4096 - len(inner) - 4)
    ct = encrypt_xchacha20(padded, key, nonce, aad=b"NEXA-S|v2|AEAD|ARGON2ID|KYBER768")
    extra = b""
    if sign_seed:
        pk, sk = ed25519_keypair_from_seed(sign_seed)
        extra = pk + sign_detached(sk, header + ct)
    return header + extra + ct


def make_nexa1(payload: bytes, passphrase: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    key = nc._argon2id(passphrase.encode(), salt, nc._LEGACY_NEXA1_KDF)
    padded = len(payload).to_bytes(4, "big") + payload + b"\x00" * 100
    return b"NEXA1" + salt + nonce + crypto_aead_chacha20poly1305_ietf_encrypt(padded, b"NEXA1", nonce, key)


def b64u(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


@pytest.fixture
def fast_legacy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nc, "_LEGACY_NXS2_KDF", {p: FAST for p in KDFProfile})
    monkeypatch.setattr(nc, "_LEGACY_NEXA1_KDF", FAST)


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    d = tmp_path / "cfg"
    monkeypatch.setenv("KRYPTOGRAM_CONFIG_DIR", str(d))
    return d


class _Cli:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
        self.mp, self.capsys = monkeypatch, capsys

    def __call__(self, *argv: str, stdin: str = "") -> tuple[int, str, str]:
        self.mp.setattr("sys.stdin", io.StringIO(stdin))
        code = kg_cli.main(list(argv))
        out = self.capsys.readouterr()
        return code, out.out, out.err


@pytest.fixture
def cli(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> _Cli:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAST_KDF", "1")
    monkeypatch.delenv("KRYPTOGRAM_TEST_FAKE_FIDO2", raising=False)
    return _Cli(monkeypatch, capsys)


def chi2_sf(x: float, k: int) -> float:
    """Coda destra del chi-quadro (Wilson-Hilferty, accurata per k grandi come 8191)."""
    z = ((x / k) ** (1 / 3) - (1 - 2 / (9 * k))) / math.sqrt(2 / (9 * k))
    return 0.5 * math.erfc(z / math.sqrt(2))


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("make_wordlist", ROOT / "scripts" / "make_wordlist.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["make_wordlist"] = module
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------------------
# Lista di parole
# --------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def words() -> list[str]:
    return WORDLIST.read_text(encoding="ascii").split("\n")[:-1]


def test_wordlist_size_format_and_uniqueness(words: list[str]) -> None:
    raw = WORDLIST.read_bytes()
    assert raw.endswith(b"\n") and b"\r" not in raw
    assert len(words) == 8192 == len(set(words)) == 1 << kt.BITS_PER_WORD
    assert all(re.fullmatch(r"[a-z]{4,8}", w) for w in words)
    assert words == sorted(words)
    assert hashlib.sha256(raw).hexdigest() == kt.WORDLIST_SHA256
    assert kt.load_wordlist() == tuple(words)


def test_wordlist_is_pronounceable_cv_and_consistent_with_phonetics(words: list[str]) -> None:
    vowels = {k for k in VOWEL_MAP if k.isascii()}
    consonants = {k for k in CONSONANT_MAP if k.isascii()}
    used_cons = set()
    for w in words:
        assert len(w) % 2 == 0
        for i, ch in enumerate(w):
            if i % 2 == 0:
                assert ch in consonants and ch not in vowels
                used_cons.add(ch)
            else:
                assert ch in vowels
    # ogni consonante usata ha un glifo distinto: due parole non possono apparire uguali nella vista a glifi
    assert len({CONSONANT_MAP[c] for c in used_cons}) == len(used_cons)
    glyph_views = {italian_to_glyphs(w, wrap_blocks=False) for w in words}
    assert len(glyph_views) == len(words)


def test_wordlist_min_edit_distance_two(words: list[str]) -> None:
    """Nessuna coppia a distanza di Levenshtein <= 1 (controllo indipendente dal generatore)."""
    index = set(words)
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    for w in words:
        neighbours: set[str] = set()
        for i in range(len(w)):
            neighbours.add(w[:i] + w[i + 1 :])  # cancellazione
            neighbours.update(w[:i] + c + w[i + 1 :] for c in alphabet)  # sostituzione
        for i in range(len(w) + 1):
            neighbours.update(w[:i] + c + w[i:] for c in alphabet)  # inserimento
        neighbours.discard(w)
        assert not neighbours & index, w


def test_wordlist_reproducible_from_script(tmp_path: Path) -> None:
    script = _load_script()
    assert script.render(script.generate_wordlist()) == WORDLIST.read_bytes()
    out = tmp_path / "w.txt"
    assert script.main(["--out", str(out)]) == 0
    assert out.read_bytes() == WORDLIST.read_bytes()
    assert script.main(["--out", str(out), "--check"]) == 0
    out.write_bytes(out.read_bytes().replace(b"\n", b"x", 1))
    assert script.main(["--out", str(out), "--check"]) == 1
    # un seed diverso da' un'altra lista (il seed e' parte del contratto)
    assert script.generate_wordlist(b"altro-seed", 64) != script.generate_wordlist(script.SEED, 64)


def test_wordlist_tamper_detected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad = tmp_path / "w.txt"
    bad.write_bytes(WORDLIST.read_bytes().replace(b"babalefo", b"babalefa", 1))
    kt.load_wordlist.cache_clear()
    try:
        with monkeypatch.context() as m:
            m.setattr(kt, "wordlist_path", lambda: bad)
            with pytest.raises(kt.ToolError, match="alterata"):
                kt.load_wordlist()
    finally:
        kt.load_wordlist.cache_clear()
    assert len(kt.load_wordlist()) == 8192


# --------------------------------------------------------------------------------------
# passgen
# --------------------------------------------------------------------------------------
def test_passgen_indices_uniform_chi_square() -> None:
    """200k estrazioni reali su 8192 classi: p-value > 1e-6 (falso allarme ~1 su un milione)."""
    n = 200_000
    counts = collections.Counter(kt.generate_indices(n))
    assert set(counts) <= set(range(8192))
    expected = n / 8192
    stat_ = sum((counts.get(i, 0) - expected) ** 2 / expected for i in range(8192))
    assert chi2_sf(stat_, 8191) > 1e-6


def test_chi_square_detects_biased_generator() -> None:
    """Il test ha potenza: un generatore con bias da modulo viene scoperto."""
    n = 200_000
    biased = [secrets.randbits(14) % 8192 for _ in range(n)]  # uniforme: controllo
    counts = collections.Counter(biased)
    expected = n / 8192
    assert chi2_sf(sum((counts.get(i, 0) - expected) ** 2 / expected for i in range(8192)), 8191) > 1e-6
    skewed = collections.Counter(secrets.randbelow(6000) % 8192 for _ in range(n))
    assert chi2_sf(sum((skewed.get(i, 0) - expected) ** 2 / expected for i in range(8192)), 8191) < 1e-6


def test_generate_words_mapping_and_entropy() -> None:
    seq = iter([0, 1, 8191])
    w = kt.load_wordlist()
    assert kt.generate_words(3, randbits=lambda bits: (bits == 13 and next(seq)) or 0) == [w[0], w[1], w[8191]]
    assert kt.entropy_bits(7) == 91 and kt.entropy_bits(1) == 13 and kt.DEFAULT_WORDS == 7
    assert kt.words_for_bits(91) == 7 and kt.words_for_bits(92) == 8 and kt.words_for_bits(1) == 1
    with pytest.raises(kt.ToolError):
        kt.generate_words(0)


def test_passgen_cli(cli: _Cli) -> None:
    code, out, err = cli("passgen")
    assert code == 0 and len(out.split()) == 7 and set(out.split()) <= set(kt.load_wordlist())
    assert "91 bit" in err and "7 parole x 13 bit" in err
    code, out, err = cli("passgen", "--words", "3", "--show-glyphs")
    assert code == 0 and len(out.split()) == 3 and "39 bit" in err and "debole" in err
    assert italian_to_glyphs(out.strip(), wrap_blocks=False) in err and "NON fanno parte" in err
    code, out, err = cli("passgen", "--min-bits", "100")
    assert code == 0 and len(out.split()) == 8 and "104 bit" in err
    code, out, err = cli("passgen", "--words", "5", "--min-bits", "100")
    assert code == 1 and "65 bit" in err and out == ""
    assert cli("passgen", "--words", "0")[0] == 1
    assert cli("passgen", "--words", "65")[0] == 1
    a, b = cli("passgen")[1], cli("passgen")[1]
    assert a != b  # CSPRNG: due estrazioni da 91 bit non coincidono


# --------------------------------------------------------------------------------------
# dice
# --------------------------------------------------------------------------------------
def _rolls(value: int) -> str:
    digits = ""
    for _ in range(6):
        digits = str(value % 6 + 1) + digits
        value //= 6
    return digits


def test_dice_rejection_sampling_is_exact() -> None:
    assert kt.DICE_SPACE == 46656 and kt.DICE_LIMIT == 40960
    assert kt.dice_to_index("111111") == 0 and kt.dice_to_index("111112") == 1
    assert kt.dice_to_index(_rolls(40959)) == 8191
    assert kt.dice_to_index(_rolls(40960)) is None and kt.dice_to_index("666666") is None
    counts = collections.Counter(kt.dice_to_index(_rolls(v)) for v in range(46656))
    rejected = counts.pop(None)
    assert rejected == 46656 - 40960
    assert len(counts) == 8192 and set(counts.values()) == {5}  # ogni indice esattamente 5 volte: nessun bias


@pytest.mark.parametrize("bad", ["", "11111", "1111111", "111117", "11111a", "111110"])
def test_dice_rejects_malformed_rolls(bad: str) -> None:
    with pytest.raises(kt.ToolError):
        kt.dice_to_index(bad)


def test_dice_words_reroll_on_rejection_with_crafted_sequences() -> None:
    w = kt.load_wordlist()
    script = iter(["666666", _rolls(40960), "111111", "11 11 12", _rolls(40959)])
    seen: list[tuple[int, int]] = []
    rejected: list[str] = []

    def read(k: int, attempt: int) -> str:
        seen.append((k, attempt))
        return next(script)

    out = kt.dice_words(3, read, rejected.append)
    assert out == [w[0], w[1], w[8191]]
    assert seen == [(1, 1), (1, 2), (1, 3), (2, 1), (3, 1)]
    assert rejected == ["666666", _rolls(40960)]


def test_dice_cli(cli: _Cli) -> None:
    w = kt.load_wordlist()
    code, out, err = cli("dice", "--words", "2", "--rolls-stdin", stdin="123456\n12345\nabcdef\n111111\n")
    # 123456 = valore 0*6^5+1*6^4+2*6^3+3*6^2+4*6+5 = 1296+432+108+24+5 = 1865
    assert code == 0 and out.split() == [w[1865], w[0]]
    assert "6 tiri" in err and "26 bit" in err and "12.2%" in err and "riprova" in err
    code, out, err = cli("dice", "--words", "1", "--rolls-stdin", stdin="666666\n111111\n")
    assert code == 0 and out.split() == [w[0]] and "scartato" in err
    code, out, err = cli("dice", "--words", "2", "--rolls-stdin", stdin="111111\n")
    assert code == 1 and "fine dell'input" in err
    code, out, err = cli("dice", "--words", "1", stdin="111111\n")  # stdin non interattivo senza flag
    assert code == 1 and "--passphrase-stdin" in err and out == ""
    assert cli("dice", "--words", "0", "--rolls-stdin")[0] == 1


# --------------------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------------------
def _fido2_envelope() -> bytes:
    provider = FakePrfProvider(b"seed-di-test")
    cred = provider.enroll("kryptogram.local", "principale")
    assert isinstance(cred, Credential)
    return pack_nxs3_envelope(b"x", PW, kdf_params=FAST, fido2=Fido2EncryptParams(provider, [cred]))


@pytest.fixture
def corpus(tmp_path: Path, fast_legacy: None) -> Path:
    d = tmp_path / "corpus"
    (d / "sub" / "deep").mkdir(parents=True)
    _, sk = ed25519_keypair_from_seed(b"\x07" * 32)
    nxs3 = pack_nxs3_envelope(b"dati", PW, kdf_params=FAST)
    (d / "plain.nxs3").write_bytes(nxs3)
    (d / "text.kg").write_bytes(b64u(nxs3) + b"\n")
    (d / "signed.kg").write_bytes(b64u(pack_nxs3_envelope(b"dati", PW, kdf_params=FAST, signing_key=sk)))
    (d / "fido2.nxs3").write_bytes(_fido2_envelope())
    (d / "strong.nxs3").write_bytes(pack_nxs3_envelope(b"d", PW, kdf_params=KDFParams(65536, 3, 2)))
    (d / "sub" / "old.kg").write_bytes(b64u(make_nxs2(b"vecchio", PW)))
    (d / "sub" / "old_signed.bin").write_bytes(make_nxs2(b"vecchio", PW, sign_seed=b"\x09" * 32))
    (d / "sub" / "webterminal.kg").write_bytes(b64u(make_nxs2(b"web", PW, web_flag=True)))
    (d / "sub" / "deep" / "v1.bin").write_bytes(make_nexa1(b"v1", PW))
    (d / "sub" / "deep" / "v1.txt").write_bytes(b64u(make_nexa1(b"v1", PW)))
    (d / "glyphs.txt").write_text(italian_to_glyphs("Andrea conferma l'appuntamento per domani alle 18:30."),
                                  encoding="utf-8")
    (d / "glyphs_key.txt").write_text(
        italian_to_glyphs("Il gatto dorme sul divano tutto il giorno", alphabet_key="chiave"), encoding="utf-8")
    (d / "note.txt").write_text("Appunti qualunque: la riunione e' alle 18, portare i documenti.", encoding="utf-8")
    (d / "random.bin").write_bytes(os.urandom(300))
    (d / "empty").write_bytes(b"")
    return d


def _by_name(entries: list[kt.ScanEntry]) -> dict[str, kt.ScanEntry]:
    return {Path(e.path).name: e for e in entries}


def test_scan_classifies_every_type(corpus: Path) -> None:
    e = _by_name(kt.scan_paths([corpus]))
    assert len(e) == 15

    p = e["plain.nxs3"]
    assert (p.kind, p.container, p.risk, p.signed, p.fido2) == ("NXS3", "raw", "ok", False, False)
    assert p.kdf == {"m_cost_kib": 8192, "t_cost": 1, "parallelism": 1} and "KDF sotto" in p.note
    assert (e["text.kg"].kind, e["text.kg"].container, e["text.kg"].risk) == ("NXS3", "base64url", "ok")
    assert e["signed.kg"].signed is True and "firmata" in e["signed.kg"].note
    assert e["fido2.nxs3"].fido2 is True and "1 slot" in e["fido2.nxs3"].note
    assert e["strong.nxs3"].kdf == {"m_cost_kib": 65536, "t_cost": 3, "parallelism": 2}
    assert "KDF sotto" not in e["strong.nxs3"].note and "64 MiB" in e["strong.nxs3"].note

    old = e["old.kg"]
    assert (old.kind, old.container, old.risk) == ("NXS2", "base64url", "migrare") and old.signed is False
    assert e["old_signed.bin"].kind == "NXS2" and e["old_signed.bin"].signed is True
    web = e["webterminal.kg"]
    assert (web.kind, web.risk) == ("NXS2-WEB", "migrare") and "Web Terminal" in web.note
    assert (e["v1.bin"].kind, e["v1.bin"].container, e["v1.bin"].risk) == ("NEXA1", "raw", "migrare")
    assert (e["v1.txt"].kind, e["v1.txt"].container) == ("NEXA1", "base64url")

    for name in ("glyphs.txt", "glyphs_key.txt"):
        g = e[name]
        assert (g.kind, g.risk) == ("GLIFI", "esposto") and "LEGGIBILE: solo offuscamento" in g.note

    for name in ("note.txt", "random.bin", "empty"):
        assert (e[name].kind, e[name].risk) == ("SCONOSCIUTO", None)


def test_scan_standard_base64_with_plus_and_slash() -> None:
    for _ in range(200):
        env = pack_nxs3_envelope(b"d", PW, kdf_params=FAST)
        text = base64.b64encode(env)
        if b"+" in text or b"/" in text:
            entry = kt.classify_head(text, len(text))
            assert (entry.kind, entry.container, entry.risk) == ("NXS3", "base64", "ok")
            return
    pytest.fail("nessuna busta con '+' o '/' in 200 tentativi")


def test_scan_corrupt_nxs3_headers_have_no_risk_verdict() -> None:
    good = pack_nxs3_envelope(b"d", PW, kdf_params=FAST)
    cases = {
        "flag riservato": good[:5] + bytes([good[5] | 0x04]) + good[6:],
        "kdf_id": good[:6] + b"\x07" + good[7:],
        "m fuori limite": good[:8] + struct.pack(">I", 1) + good[12:],
        "versione": good[:4] + b"\x09" + good[5:],
        "troncata": good[:30],
    }
    for label, data in cases.items():
        entry = kt.classify_head(data, len(data))
        assert entry.kind in ("NXS3", "SCONOSCIUTO") and entry.risk is None, label
        assert entry.kind != "NXS3" or "non valida" in entry.note or "troncata" in entry.note


def test_scan_glyph_detection_thresholds() -> None:
    assert kt.classify_head(b"Ciao, come stai? Tutto bene.", 30).kind == "SCONOSCIUTO"
    mixed = ("testo normale " * 20 + "⊕≋∿").encode()
    assert kt.classify_head(mixed, len(mixed)).kind == "SCONOSCIUTO"
    assert kt.classify_head("⊕≋∿⊙∪".encode(), 15).kind == "GLIFI"


def test_scan_reads_at_most_64kib(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big = tmp_path / "big.kg"
    big.write_bytes(b64u(pack_nxs3_envelope(b"\x00" * 300_000, PW, kdf_params=FAST)))
    assert big.stat().st_size > 300_000
    raw_big = tmp_path / "big.nxs3"
    raw_big.write_bytes(pack_nxs3_envelope(b"\x00" * 300_000, PW, kdf_params=FAST))
    reads: list[int] = []
    orig_open = Path.open

    class Spy:
        def __init__(self, fh: Any) -> None:
            self.fh = fh

        def __enter__(self) -> Spy:
            return self

        def __exit__(self, *exc: object) -> None:
            self.fh.close()

        def read(self, n: int = -1) -> bytes:
            reads.append(n)
            data: bytes = self.fh.read(n)
            assert len(data) <= 64 * 1024
            return data

    monkeypatch.setattr(Path, "open", lambda self, *a, **k: Spy(orig_open(self, *a, **k)))
    entries = _by_name(kt.scan_paths([tmp_path]))
    assert entries["big.kg"].kind == "NXS3" and entries["big.nxs3"].kind == "NXS3"
    assert entries["big.kg"].size == big.stat().st_size
    assert reads and all(0 < n <= 64 * 1024 for n in reads)


def test_scan_walk_rules(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x", encoding="utf-8")
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "f.txt").write_text("ciao", encoding="utf-8")
    if sys.platform != "win32":
        (tmp_path / "link.txt").symlink_to(tmp_path / "a" / "f.txt")
        (tmp_path / "linkdir").symlink_to(tmp_path / "a", target_is_directory=True)
    assert [Path(e.path).name for e in kt.scan_paths([tmp_path])] == ["f.txt"]
    assert [Path(e.path).name for e in kt.scan_paths([tmp_path / "a" / "f.txt"])] == ["f.txt"]
    with pytest.raises(kt.ToolError, match="inesistente"):
        kt.scan_paths([tmp_path / "manca"])


@pytest.mark.skipif(sys.platform == "win32", reason="permessi POSIX")
def test_scan_unreadable_file_reported(tmp_path: Path) -> None:
    f = tmp_path / "x.bin"
    f.write_bytes(b"abc")
    f.chmod(0)
    if os.access(f, os.R_OK):
        pytest.skip("eseguito come root: i permessi non limitano la lettura")
    entry = kt.scan_paths([tmp_path])[0]
    assert entry.kind == "ILLEGGIBILE" and entry.risk is None


def test_scan_cli_table_and_json(cli: _Cli, corpus: Path) -> None:
    code, out, _ = cli("scan", str(corpus))
    assert code == 0
    lines = out.splitlines()
    assert lines[0].split()[:4] == ["PERCORSO", "TIPO", "RISCHIO", "DETTAGLI"]
    assert "LEGGIBILE: solo offuscamento" in out and "NXS2-WEB" in out and "Riepilogo:" in out
    assert "ok=5" in out and "migrare=5" in out and "esposto=2" in out and "n/d=3" in out
    code, out, _ = cli("scan", str(corpus), "--json")
    data = json.loads(out)
    assert code == 0 and len(data) == 15
    assert {"path", "size", "kind", "container", "risk", "signed", "fido2", "kdf", "note"} <= set(data[0])
    assert {d["risk"] for d in data} == {"ok", "migrare", "esposto", None}
    code, out, err = cli("scan", str(corpus / "manca"))
    assert code == 1 and "inesistente" in err
    empty = corpus / "vuota"
    empty.mkdir()
    assert cli("scan", str(empty))[1].strip() == "Nessun file trovato."
    assert json.loads(cli("scan", str(empty), "--json")[1]) == []


# --------------------------------------------------------------------------------------
# migrate
# --------------------------------------------------------------------------------------
def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def legacy_dir(tmp_path: Path, fast_legacy: None) -> Path:
    d = tmp_path / "legacy"
    (d / "sub").mkdir(parents=True)
    (d / "a.kg").write_bytes(b64u(make_nxs2(b"contenuto A", PW)) + b"\n")
    (d / "sub" / "b.bin").write_bytes(make_nexa1(b"contenuto B", PW))
    (d / "c.nxs3").write_bytes(pack_nxs3_envelope(b"gia' nuovo", PW, kdf_params=FAST))
    (d / "web.kg").write_bytes(b64u(make_nxs2(b"web", PW, web_flag=True)))
    (d / "note.txt").write_text("niente da migrare", encoding="utf-8")
    return d


def test_migrate_end_to_end_with_per_file_passphrase(cli: _Cli, legacy_dir: Path) -> None:
    before = {p: _digest(p) for p in legacy_dir.rglob("*") if p.is_file()}
    code, out, err = cli("migrate", str(legacy_dir), "--passphrase-stdin", stdin=f"{PW}\n{PW}\n")
    assert code == 0, out + err
    assert "2 migrati, 0 falliti, 3 saltati" in out and "vecchia Web Terminal" in out
    assert "NON sono stati modificati" in out
    a_new, b_new = legacy_dir / "a.nxs3", legacy_dir / "sub" / "b.nxs3"
    assert a_new.read_bytes().startswith(b"NXS3") is False  # contenitore mirror: testo Base64url
    assert unpack_envelope(base64.urlsafe_b64decode(a_new.read_bytes() + b"=="), PW).payload == b"contenuto A"
    assert b_new.read_bytes().startswith(b"NXS3")  # originale binario -> binario
    res = unpack_envelope(b_new.read_bytes(), PW)
    assert res.payload == b"contenuto B" and res.format == "NXS3"
    assert {p: _digest(p) for p in before} == before  # originali intatti, mai cancellati
    if sys.platform != "win32":
        assert stat.S_IMODE(a_new.stat().st_mode) == 0o600


def test_migrate_reuse_passphrase_reads_once_and_second_run_needs_force(cli: _Cli, legacy_dir: Path) -> None:
    code, out, _ = cli("migrate", str(legacy_dir), "--reuse-passphrase", "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 0 and "2 migrati" in out
    code, out, _ = cli("migrate", str(legacy_dir), "--reuse-passphrase", "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 1 and "esiste gia'" in out and "0 migrati, 2 falliti" in out
    code, out, _ = cli("migrate", str(legacy_dir), "--reuse-passphrase", "--passphrase-stdin", "--force",
                       stdin=f"{PW}\n")
    assert code == 0 and "2 migrati" in out


def test_migrate_out_dir_keeps_relative_structure(cli: _Cli, legacy_dir: Path, tmp_path: Path) -> None:
    out_dir = tmp_path / "nuovi"
    code, out, _ = cli("migrate", str(legacy_dir), "--out-dir", str(out_dir), "--reuse-passphrase",
                       "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 0, out
    assert (out_dir / "a.nxs3").is_file() and (out_dir / "sub" / "b.nxs3").is_file()
    assert not (legacy_dir / "a.nxs3").exists()
    # file singolo (senza cartella radice): finisce direttamente in out-dir
    out2 = tmp_path / "nuovi2"
    code, _, _ = cli("migrate", str(legacy_dir / "sub" / "b.bin"), "--out-dir", str(out2), "--passphrase-stdin",
                     stdin=f"{PW}\n")
    assert code == 0 and (out2 / "b.nxs3").is_file()


def test_migrate_wrong_passphrase_fails_cleanly(cli: _Cli, legacy_dir: Path) -> None:
    before = _digest(legacy_dir / "a.kg")
    code, out, err = cli("migrate", str(legacy_dir / "a.kg"), "--passphrase-stdin", stdin="sbagliata\n")
    assert code == 1 and "passphrase errata" in out and "0 migrati, 1 falliti" in out and "Traceback" not in err
    assert not (legacy_dir / "a.nxs3").exists() and _digest(legacy_dir / "a.kg") == before


def test_migrate_never_names_target_like_source(cli: _Cli, tmp_path: Path, fast_legacy: None) -> None:
    src = tmp_path / "doc.nxs3"  # busta NXS2 con estensione .nxs3
    src.write_bytes(make_nxs2(b"x", PW))
    code, out, _ = cli("migrate", str(src), "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 0 and (tmp_path / "doc.nxs3.nxs3").is_file()
    assert unpack_envelope(src.read_bytes(), PW).format == "NXS2"  # originale intatto


def test_migrate_reads_stdin_only_with_flag(cli: _Cli, legacy_dir: Path) -> None:
    code, out, err = cli("migrate", str(legacy_dir / "a.kg"), stdin=f"{PW}\n")
    assert code == 1 and "0 migrati, 1 falliti" in out and "--passphrase-stdin" in out
    assert not (legacy_dir / "a.nxs3").exists()


def test_migrate_with_signature_and_profile(cli: _Cli, legacy_dir: Path, tmp_path: Path) -> None:
    pk, sk = ed25519_keypair_from_seed(b"\x21" * 32)
    keyfile = tmp_path / "k.sk"
    keyfile.write_text(sk.hex(), encoding="utf-8")
    code, out, _ = cli("migrate", str(legacy_dir / "a.kg"), "--sign-key", str(keyfile), "--pad", "1024",
                       "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 0, out
    env = base64.urlsafe_b64decode((legacy_dir / "a.nxs3").read_bytes() + b"==")
    res = unpack_envelope(env, PW, expected_signer=pk)
    assert res.signed and res.signer_pk == pk and res.payload == b"contenuto A"


def test_migrate_with_fido2(cli: _Cli, legacy_dir: Path, cfg: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAKE_FIDO2", "1")
    provider = FakePrfProvider(kg_cli._FAKE_FIDO2_SEED)
    cred = provider.enroll("kryptogram.local", "principale")
    CredentialStore().add(cred)
    code, out, err = cli("migrate", str(legacy_dir / "sub" / "b.bin"), "--fido2", "--passphrase-stdin",
                         stdin=f"{PW}\n")
    assert code == 0, out + err
    env = (legacy_dir / "sub" / "b.nxs3").read_bytes()
    assert env[5] & 0x02
    assert unpack_envelope(env, PW, prf_provider=provider).payload == b"contenuto B"


def test_migrate_envelope_unit_checks(fast_legacy: None, monkeypatch: pytest.MonkeyPatch) -> None:
    legacy = make_nxs2(b"unit", PW)
    new = kt.migrate_envelope(legacy, PW, kdf_params=FAST)
    assert new.startswith(b"NXS3") and unpack_envelope(new, PW).payload == b"unit"
    with pytest.raises(nc.AuthenticationError):
        kt.migrate_envelope(legacy, "sbagliata", kdf_params=FAST)
    with pytest.raises(kt.MigrationError):
        kt.migrate_envelope(new, PW, kdf_params=FAST)  # NXS3: non e' legacy
    real_unpack = kt.unpack_envelope
    calls = {"n": 0}

    def lying(envelope: bytes, passphrase: str, **kw: Any) -> nc.DecryptResult:
        calls["n"] += 1
        res = real_unpack(envelope, passphrase, **kw)
        if calls["n"] == 2:  # la verifica sul file nuovo "legge" un contenuto diverso
            return nc.DecryptResult(res.payload + b"!", res.metadata, res.format, res.signed, res.signer_pk)
        return res

    monkeypatch.setattr(kt, "unpack_envelope", lying)
    with pytest.raises(kt.MigrationError, match="verifica fallita"):
        kt.migrate_envelope(legacy, PW, kdf_params=FAST)


def test_migrate_real_legacy_kdf_via_subprocess(tmp_path: Path) -> None:
    """Parametri legacy reali (64 MiB), nessun monkeypatch: percorso completo come lo usa l'utente."""
    src = tmp_path / "vecchia.kg"
    src.write_bytes(b64u(make_nxs2(b"reale", PW)))
    r = subprocess.run([sys.executable, "-m", "kryptogram", "migrate", str(src), "--passphrase-stdin"], input=f"{PW}\n",
                       capture_output=True, text=True, encoding="utf-8", cwd=ROOT, check=False,
                       env={**os.environ, "KRYPTOGRAM_TEST_FAST_KDF": "1", "PYTHONIOENCODING": "utf-8"})
    assert r.returncode == 0, r.stdout + r.stderr
    new = base64.urlsafe_b64decode((tmp_path / "vecchia.nxs3").read_bytes() + b"==")
    assert unpack_envelope(new, PW).payload == b"reale"


# --------------------------------------------------------------------------------------
# calibrate e profili
# --------------------------------------------------------------------------------------
def linear_bench(per_unit: float = 1e-6) -> Callable[[KDFParams], float]:
    return lambda p: p.m_cost_kib * p.t_cost * per_unit


def test_calibrate_hits_target_without_exceeding() -> None:
    bench = linear_bench()
    for target in (0.05, 0.5, 2.0):
        cal = kt.calibrate(target, kt.M_COST_MAX, cpus=8, bench=bench)
        p = cal.params
        assert bench(p) <= target and cal.seconds == bench(p)
        assert bench(KDFParams(p.m_cost_kib + 1024, p.t_cost, p.parallelism)) > target  # non si puo' crescere ancora
        assert p.m_cost_kib % 1024 == 0 and p.t_cost == 3
        kt.validate_kdf_params(p)


def test_calibrate_bounds_cap_and_parallelism() -> None:
    bench = linear_bench()
    assert kt.calibrate(1000.0, 65536, cpus=8, bench=bench).params == KDFParams(65536, 10, 4)  # memoria al tetto, t su
    assert kt.calibrate(2.0, 2**40, cpus=1, bench=bench).params.parallelism == 1  # tetto formato rispettato
    assert kt.calibrate(2.0, 2**40, cpus=1, bench=bench).params.m_cost_kib <= kt.M_COST_MAX
    assert kt.calibrate(1.0, kt.M_COST_MAX, cpus=2, bench=bench).params.parallelism == 2
    assert kt.calibrate(1.0, kt.M_COST_MAX, cpus=64, bench=bench).params.parallelism == 4
    assert kt.calibrate(1.0, kt.M_COST_MAX, cpus=0, bench=bench).params.parallelism == 1


def test_calibrate_minimum_and_lower_t() -> None:
    bench = linear_bench()
    cal = kt.calibrate(1e-9, kt.M_COST_MAX, cpus=4, bench=bench)
    assert cal.params == KDFParams(8192, 1, 4) and "minimi" in cal.note
    only_t1 = kt.calibrate(8192 * 1e-6 * 1.5, kt.M_COST_MAX, cpus=4, bench=bench)  # t=3 e t=2 troppo lenti
    assert only_t1.params.t_cost == 1 and only_t1.params.m_cost_kib >= 8192 and not only_t1.note


def test_calibrate_handles_memory_errors_and_bad_input() -> None:
    def bench(p: KDFParams) -> float:
        if p.m_cost_kib > 100_000:
            raise MemoryError
        return p.m_cost_kib * p.t_cost * 1e-7

    cal = kt.calibrate(100.0, kt.M_COST_MAX, cpus=4, bench=bench)
    assert cal.params.m_cost_kib <= 100_000
    with pytest.raises(kt.ToolError):
        kt.calibrate(0, bench=bench)
    with pytest.raises(kt.ToolError):
        kt.calibrate(1.0, 1024, bench=bench)


def test_bench_argon2_uses_timer(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter([10.0, 12.5])
    seen: list[KDFParams] = []
    monkeypatch.setattr(kt.time, "perf_counter", lambda: next(ticks))
    monkeypatch.setattr(kt, "_argon2id", lambda secret, salt, params: seen.append(params) or b"")
    assert kt.bench_argon2(KDFParams(8192, 1, 1)) == 2.5 and seen == [KDFParams(8192, 1, 1)]


def test_calibrate_cli_saves_profile_and_encrypt_uses_it(
    cli: _Cli, cfg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(kt, "bench_argon2", linear_bench(1e-5))
    code, out, err = cli("calibrate", "--target-seconds", "0.5", "--max-mib", "64", "--name", "veloce")
    assert code == 0, err
    # t=3, m = floor(0.5 / (3e-5) / 1024) * 1024 = 16384 -> raddoppia fino al massimo consentito dal tempo
    expected_m = int(0.5 / (3 * 1e-5)) // 1024 * 1024
    assert f"m={expected_m // 1024} MiB" in out and "encrypt --profile veloce" in out
    path = cfg / "profiles.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    entry = data["profiles"]["veloce"]
    assert (entry["m_cost_kib"], entry["t_cost"]) == (expected_m, 3) and 1 <= entry["parallelism"] <= 4
    assert entry["target_seconds"] == 0.5 and "created" in entry
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    # un secondo profilo non cancella il primo; lo stesso nome viene aggiornato
    assert cli("calibrate", "--target-seconds", "0.2", "--max-mib", "64", "--name", "altro")[0] == 0
    assert cli("calibrate", "--target-seconds", "0.1", "--max-mib", "64", "--name", "veloce")[0] == 0
    saved = kt.load_profiles()
    assert set(saved) == {"veloce", "altro"} and saved["veloce"].m_cost_kib < expected_m

    # encrypt --profile NOME (senza hook di test): la busta porta i parametri salvati e meta p = custom
    kt.save_profile("tiny", KDFParams(8192, 2, 1), target_seconds=0.1, measured_seconds=0.1)
    monkeypatch.setenv("KRYPTOGRAM_TEST_FAST_KDF", "0")
    src = tmp_path / "in.txt"
    src.write_text("ciao", encoding="utf-8")
    out_file = tmp_path / "e.kg"
    code, _, err = cli("encrypt", "--in", str(src), "--out", str(out_file), "--profile", "tiny",
                       "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 0, err
    env = base64.urlsafe_b64decode(out_file.read_bytes() + b"==")
    assert struct.unpack_from(">BII", env, 7) == (1, 8192, 2)
    assert unpack_envelope(env, PW).metadata["p"] == "custom"
    code, out, _ = cli("scan", str(out_file), "--json")
    assert json.loads(out)[0]["kdf"] == {"m_cost_kib": 8192, "t_cost": 2, "parallelism": 1}
    # i profili predefiniti restano disponibili
    for name in ("desktop", "mobile"):
        assert kt.resolve_profile(name)[1] is None


def test_calibrate_cli_rejects_bad_names_and_options(cli: _Cli, cfg: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kt, "bench_argon2", linear_bench())
    for bad in ("desktop", "mobile", "custom", "Maiuscole", "../x", "", "a" * 40, "-x"):
        code, _, err = cli("calibrate", f"--name={bad}")
        assert code == 1 and "Errore" in err, bad
    assert cli("calibrate", "--max-mib", "4")[0] == 1
    assert cli("calibrate", "--target-seconds", "0")[0] == 1
    assert not (cfg / "profiles.json").exists()


def test_profiles_file_errors_are_clean(cli: _Cli, cfg: Path, tmp_path: Path) -> None:
    cfg.mkdir()
    (cfg / "profiles.json").write_text("{non json", encoding="utf-8")
    with pytest.raises(kt.ToolError, match="illeggibile"):
        kt.load_profiles()
    (cfg / "profiles.json").write_text(
        json.dumps({"version": 1, "profiles": {"x": {"m_cost_kib": 1, "t_cost": 1, "parallelism": 1}}}),
        encoding="utf-8")
    with pytest.raises(nc.EnvelopeError):  # parametri fuori dai limiti della specifica
        kt.load_profiles()
    src = tmp_path / "in.txt"
    src.write_text("x", encoding="utf-8")
    code, _, err = cli("encrypt", "--in", str(src), "--out", str(tmp_path / "e.kg"), "--profile", "nope",
                       "--passphrase-stdin", stdin=f"{PW}\n")
    # con KRYPTOGRAM_TEST_FAST_KDF=1 il profilo non viene nemmeno cercato: nessun errore, nessun accesso al file
    assert code == 0 and "INSICURA" in err


def test_fast_kdf_hook_still_wins_over_profile(cli: _Cli, cfg: Path, tmp_path: Path) -> None:
    src = tmp_path / "in.txt"
    src.write_text("x", encoding="utf-8")
    out = tmp_path / "e.kg"
    assert cli("encrypt", "--in", str(src), "--out", str(out), "--profile", "mobile", "--passphrase-stdin",
               stdin=f"{PW}\n")[0] == 0
    env = base64.urlsafe_b64decode(out.read_bytes() + b"==")
    assert struct.unpack_from(">BII", env, 7) == (1, 8192, 1)


# --------------------------------------------------------------------------------------
# Segreti e integrazioni
# --------------------------------------------------------------------------------------
def test_vscode_extension_passes_stdin_flag() -> None:
    js = (ROOT / "vscode-kryptogram" / "extension.js").read_text(encoding="utf-8")
    assert "'--passphrase-stdin'" in js and "stdio: ['pipe', 'pipe', 'pipe']" in js


def test_no_secret_options_in_any_command_help() -> None:
    parser = kg_cli.build_parser()
    helptext = parser.format_help()
    sub = next(a for a in parser._actions if a.dest == "cmd")
    texts = [helptext] + [p.format_help() for p in sub.choices.values()]  # type: ignore[attr-defined]
    joined = "\n".join(texts)
    assert not re.search(r"--(passphrase|password|pass|secret)(\s|=|,|$)", joined, re.MULTILINE)
    assert "--passphrase-stdin" in joined


def _iter_commands() -> Iterator[str]:
    yield from ("scan", "migrate", "passgen", "dice", "calibrate")


@pytest.mark.parametrize("name", list(_iter_commands()))
def test_new_commands_are_registered(name: str) -> None:
    assert name in kg_cli._COMMANDS
    assert kg_cli.build_parser().parse_args([name, *(["x"] if name in ("scan", "migrate") else []),
                                                   *(["--words", "1"] if name == "dice" else [])]).cmd == name


# --------------------------------------------------------------------------------------
# KRG4: scan e migrate --to v4
# --------------------------------------------------------------------------------------
def _krg4(payload: bytes = b"dati", **kw: Any) -> bytes:
    from kryptogram import v4

    kw.setdefault("kdf_params", FAST)
    return v4.pack_krg4(payload, PW, **kw)


def test_scan_recognizes_krg4_variants(tmp_path: Path) -> None:
    from kryptogram import pq

    sk, _ = pq.generate_keypair()
    provider = FakePrfProvider(b"scan-seed")
    creds = [provider.enroll("kryptogram.local", n) for n in ("a", "b")]
    plain = _krg4(chunk_size=65536)
    signed = _krg4(signing_key=sk, chunk_size=4096)
    fido = _krg4(fido2=Fido2EncryptParams(provider, creds))
    d = tmp_path / "krg"
    d.mkdir()
    (d / "plain.krg").write_bytes(plain)
    (d / "text.krg").write_bytes(b64u(plain) + b"\n")
    (d / "signed.krg").write_bytes(signed)
    (d / "fido.krg").write_bytes(fido)
    e = _by_name(kt.scan_paths([d]))

    p = e["plain.krg"]
    assert (p.kind, p.container, p.risk, p.signed, p.fido2, p.chunk_size) == ("KRG4", "raw", "ok", False, False, 65536)
    assert p.kdf == {"m_cost_kib": 8192, "t_cost": 1, "parallelism": 1} and "64 KiB" in p.note
    assert p.to_dict()["chunk_size"] == 65536
    assert (e["text.krg"].kind, e["text.krg"].container, e["text.krg"].risk) == ("KRG4", "base64url", "ok")
    s = e["signed.krg"]
    assert (s.risk, s.signed, s.chunk_size) == ("ok", True, 4096) and "ML-DSA-87 + ECDSA P-384" in s.note
    f = e["fido.krg"]
    assert (f.risk, f.fido2) == ("ok", True) and "FIDO2 (2 slot)" in f.note
    assert e["text.krg"].chunk_size == 65536


def test_scan_krg4_invalid_headers_have_no_verdict() -> None:
    good = _krg4(chunk_size=4096)
    cases = {
        "flag riservato": good[:5] + b"\x04" + good[6:],
        "suite": good[:6] + b"\x00\x09" + good[8:],
        "kdf_id": good[:8] + b"\x02" + good[9:],
        "m fuori limite": good[:10] + struct.pack(">I", 1) + good[14:],
        "chunk non potenza di 2": good[:50] + struct.pack(">I", 5000) + good[54:],
        "ext_len enorme": good[:54] + struct.pack(">I", 2**31) + good[58:],
        "tlv sconosciuto": good[:5] + b"\x00" + good[6:54] + struct.pack(">I", 6)
        + struct.pack(">HI", 9, 0) + good[58:],
        "troncata": good[:30],
        "dimensione incoerente": good[:82 + 10],
    }
    for label, data in cases.items():
        entry = kt.classify_head(data, len(data))
        assert entry.kind in ("KRG4", "SCONOSCIUTO") and entry.risk is None, label
        assert entry.kind != "KRG4" or "non valida" in entry.note, label


def test_scan_krg4_head_limit_and_large_extension(tmp_path: Path) -> None:
    big = tmp_path / "big.krg"
    data = _krg4(b"x" * 200_000, chunk_size=65536)
    big.write_bytes(data)
    assert kt.scan_file(big).risk == "ok"
    assert kt.scan_file(big).size == len(data)


def _legacy_inputs(fast: None) -> dict[str, bytes]:
    _, sk = ed25519_keypair_from_seed(b"\x31" * 32)
    return {
        "nxs2": make_nxs2(b"contenuto A", PW),
        "nexa1": make_nexa1(b"contenuto B", PW),
        "nxs3": pack_nxs3_envelope(b"contenuto C", PW, kdf_params=FAST),
        "nxs3-signed": pack_nxs3_envelope(b"contenuto D", PW, kdf_params=FAST, signing_key=sk),
        "nxs3-orig": pack_nxs3_envelope(b"glifi", PW, kdf_params=FAST, lossless_orig_text="testo originale"),
    }


def test_migrate_to_v4_unit_all_sources(fast_legacy: None) -> None:
    from kryptogram import pq
    from kryptogram import v4 as kv4

    sk, pk = pq.generate_keypair()
    expected = {"nxs2": b"contenuto A", "nexa1": b"contenuto B", "nxs3": b"contenuto C",
                "nxs3-signed": b"contenuto D", "nxs3-orig": b"glifi"}
    for label, env in _legacy_inputs(fast_legacy).items():
        new = kt.migrate_to_v4(env, PW, kdf_params=FAST, signing_key=sk, chunk_size=4096)
        res = kv4.unpack_krg4(new, PW, expected_signer=pk)
        assert new.startswith(b"KRG4") and res.payload == expected[label] and res.signed, label
    orig = kv4.unpack_krg4(kt.migrate_to_v4(_legacy_inputs(fast_legacy)["nxs3-orig"], PW, kdf_params=FAST), PW)
    assert orig.metadata["orig"] == "testo originale"
    with pytest.raises(nc.AuthenticationError):
        kt.migrate_to_v4(make_nxs2(b"x", PW), "sbagliata", kdf_params=FAST)
    with pytest.raises(kt.MigrationError, match="gia' KRG4"):
        kt.migrate_to_v4(_krg4(), PW, kdf_params=FAST)
    with pytest.raises(kt.MigrationError):
        kt.migrate_to_v4(b"altro", PW, kdf_params=FAST)


def test_migrate_to_v4_byte_verification_fails_loudly(fast_legacy: None, monkeypatch: pytest.MonkeyPatch) -> None:
    from kryptogram import v4 as kv4

    real = kv4.decrypt_stream

    def lying(src: Any, dst: Any, passphrase: str, **kw: Any) -> Any:
        res = real(src, dst, passphrase, **kw)
        dst.write(b"!")
        return res

    monkeypatch.setattr(kv4, "decrypt_stream", lying)
    with pytest.raises(kt.MigrationError, match="verifica fallita"):
        kt.migrate_to_v4(make_nxs2(b"x", PW), PW, kdf_params=FAST)


def _forbid_temp_files(monkeypatch: pytest.MonkeyPatch) -> None:
    import tempfile as _tf

    def nope(*a: Any, **k: Any) -> Any:
        raise AssertionError("la migrazione non deve creare file temporanei")

    for name in ("mkdtemp", "mkstemp", "NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile",
                 "TemporaryDirectory"):
        monkeypatch.setattr(_tf, name, nope)


def test_migrate_to_v4_creates_no_temp_files_and_wipes_plaintext(
    fast_legacy: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from kryptogram import v4 as kv4

    _forbid_temp_files(monkeypatch)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    real = kv4.encrypt_stream
    bufs: list[bytearray] = []
    during: list[bytes] = []

    def spy(src: Any, size: int, dst: Any, passphrase: str, **kw: Any) -> int:
        bufs.append(src._view.obj)  # il chiaro e' un bytearray in RAM
        during.append(bytes(src._view.obj))
        return real(src, size, dst, passphrase, **kw)

    monkeypatch.setattr(kv4, "encrypt_stream", spy)
    new = kt.migrate_to_v4(make_nxs2(b"abc segreto", PW), PW, kdf_params=FAST)
    assert kv4.unpack_krg4(new, PW).payload == b"abc segreto"
    assert isinstance(bufs[0], bytearray) and during[0] == b"abc segreto"
    assert bytes(bufs[0]) == bytes(len(during[0]))  # azzerato a fine lavoro
    assert list(tmp_path.iterdir()) == []

    def boom(src: Any, *a: Any, **k: Any) -> int:
        bufs.append(src._view.obj)
        raise RuntimeError("guasto")

    monkeypatch.setattr(kv4, "encrypt_stream", boom)
    with pytest.raises(RuntimeError):
        kt.migrate_to_v4(make_nxs2(b"abc", PW), PW, kdf_params=FAST)
    assert bytes(bufs[-1]) == b"\x00" * 3  # azzerato anche su errore
    assert list(tmp_path.iterdir()) == []


def test_migrate_to_v4_wipes_plaintext_on_verification_failure(
    fast_legacy: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kryptogram import v4 as kv4

    real_enc = kv4.encrypt_stream
    bufs: list[bytearray] = []

    def spy(src: Any, size: int, dst: Any, passphrase: str, **kw: Any) -> int:
        bufs.append(src._view.obj)
        return real_enc(src, size, dst, passphrase, **kw)

    def lying(src: Any, dst: Any, passphrase: str, **kw: Any) -> Any:
        dst.write(b"!")
        return None

    monkeypatch.setattr(kv4, "encrypt_stream", spy)
    monkeypatch.setattr(kv4, "decrypt_stream", lying)
    with pytest.raises(kt.MigrationError, match="verifica fallita"):
        kt.migrate_to_v4(make_nxs2(b"xyz", PW), PW, kdf_params=FAST)
    assert bytes(bufs[0]) == b"\x00\x00\x00"


def test_cli_migrate_to_v4_writes_atomically_without_temp_files(
    cli: _Cli, legacy_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kryptogram import v4 as kv4

    _forbid_temp_files(monkeypatch)
    opened: list[str] = []
    real = kv4.atomic_write

    def spy(path: Any, **kw: Any) -> Any:
        opened.append(str(path))
        return real(path, **kw)

    monkeypatch.setattr(kv4, "atomic_write", spy)
    code, out, err = cli("migrate", str(legacy_dir / "sub" / "b.bin"), "--to", "v4", "--passphrase-stdin",
                         stdin=f"{PW}\n")
    assert code == 0, out + err
    target = legacy_dir / "sub" / "b.krg"
    assert opened == [str(target)] and target.read_bytes().startswith(b"KRG4")
    assert kv4.unpack_krg4(target.read_bytes(), PW).payload == b"contenuto B"
    assert not list(legacy_dir.rglob("*.partial"))
    if sys.platform != "win32":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_cli_migrate_to_v4_armored_output_and_force(cli: _Cli, legacy_dir: Path) -> None:
    from kryptogram import v4 as kv4

    code, out, _ = cli("migrate", str(legacy_dir / "a.kg"), "--to", "v4", "--passphrase-stdin", stdin=f"{PW}\n")
    target = legacy_dir / "a.krg"
    assert code == 0 and not target.read_bytes().startswith(b"KRG4")
    assert kv4.unpack_krg4(base64.urlsafe_b64decode(target.read_bytes() + b"=="), PW).payload == b"contenuto A"
    code, out, _ = cli("migrate", str(legacy_dir / "a.kg"), "--to", "v4", "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 1 and "esiste gia'" in out
    code, out, _ = cli("migrate", str(legacy_dir / "a.kg"), "--to", "v4", "--passphrase-stdin", "--force",
                       stdin=f"{PW}\n")
    assert code == 0 and not list(legacy_dir.rglob("*.partial"))


def test_cli_migrate_to_v4_failures_leave_no_files(cli: _Cli, legacy_dir: Path) -> None:
    src = legacy_dir / "sub" / "b.bin"
    code, out, err = cli("migrate", str(src), "--to", "v4", "--passphrase-stdin", stdin="sbagliata\n")
    assert code == 1 and "passphrase errata" in out and "Traceback" not in err
    tampered = legacy_dir / "sub" / "t.bin"
    raw = bytearray(src.read_bytes())
    raw[-5] ^= 0xFF
    tampered.write_bytes(bytes(raw))
    code, out, _ = cli("migrate", str(tampered), "--to", "v4", "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 1 and "0 migrati, 1 falliti" in out
    assert not list(legacy_dir.rglob("*.krg")) and not list(legacy_dir.rglob("*.partial"))


def test_migrate_to_v4_stream_memory_bound_20mb(fast_legacy: None, tmp_path: Path) -> None:
    import tracemalloc

    from kryptogram import v4 as kv4

    size = 20 * 1024 * 1024
    payload = os.urandom(size)
    env = pack_nxs3_envelope(payload, PW, kdf_params=FAST, min_pad=4096)
    out = tmp_path / "grande.krg"
    tracemalloc.start()
    try:
        unpack_envelope(env, PW)  # parte legacy a file intero: il suo picco e' il limite inevitabile
        _, legacy_peak = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        with out.open("w+b") as fh:
            kt.migrate_to_v4_stream(env, PW, fh, kdf_params=FAST, chunk_size=65536)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # Il picco di migrate = quello della sola apertura legacy (+ margine): niente busta KRG4 ne' seconda copia del
    # chiaro in memoria per scrittura e verifica.
    assert legacy_peak > size and peak < legacy_peak + size + 4 * 1024 * 1024, (peak, legacy_peak)
    sink = kt._HashSink()
    kv4.decrypt_stream(out, sink, PW)  # type: ignore[arg-type]
    assert sink.size == size and sink.digest() == hashlib.sha512(payload).digest()


def test_migrate_to_v4_nxs3_with_fido2_source_and_target(fast_legacy: None) -> None:
    from kryptogram import v4 as kv4

    provider = FakePrfProvider(b"mig-seed")
    cred = provider.enroll("kryptogram.local", "principale")
    src = pack_nxs3_envelope(b"x segreto", PW, kdf_params=FAST, fido2=Fido2EncryptParams(provider, [cred]))
    with pytest.raises(nc.EnvelopeError, match="YubiKey"):
        kt.migrate_to_v4(src, PW, kdf_params=FAST)
    new = kt.migrate_to_v4(src, PW, kdf_params=FAST, prf_provider=provider)  # solo sorgente con FIDO2
    assert new[5] == 0 and kv4.unpack_krg4(new, PW).payload == b"x segreto"
    new2 = kt.migrate_to_v4(src, PW, kdf_params=FAST, fido2=Fido2EncryptParams(provider, [cred]),
                            prf_provider=provider)
    assert new2[5] == 2 and kv4.unpack_krg4(new2, PW, prf_provider=provider).payload == b"x segreto"


def test_migrate_cli_to_v4_files_and_default_unchanged(cli: _Cli, legacy_dir: Path, tmp_path: Path) -> None:
    from kryptogram import v4 as kv4

    before = {p: _digest(p) for p in legacy_dir.rglob("*") if p.is_file()}
    # senza --to v4: NXS3 resta saltato (comportamento invariato)
    code, out, _ = cli("migrate", str(legacy_dir / "c.nxs3"), "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 0 and "0 migrati" in out and "1 saltati" in out
    code, out, err = cli("migrate", str(legacy_dir), "--to", "v4", "--reuse-passphrase", "--passphrase-stdin",
                         "--chunk-size", "4k", stdin=f"{PW}\n")
    assert code == 0, out + err
    assert "3 migrati, 0 falliti, 2 saltati" in out and "verificato byte per byte" in out
    a, b, c = legacy_dir / "a.krg", legacy_dir / "sub" / "b.krg", legacy_dir / "c.krg"
    assert b.read_bytes().startswith(b"KRG4") and c.read_bytes().startswith(b"KRG4")  # originale binario -> binario
    assert not a.read_bytes().startswith(b"KRG4")  # NXS2 in Base64url -> testo
    assert kv4.unpack_krg4(base64.urlsafe_b64decode(a.read_bytes() + b"=="), PW).payload == b"contenuto A"
    assert kv4.unpack_krg4(b.read_bytes(), PW).payload == b"contenuto B"
    res = kv4.unpack_krg4(c.read_bytes(), PW)
    assert res.payload == b"gia' nuovo" and struct.unpack_from(">I", c.read_bytes(), 50)[0] == 4096
    assert {p: _digest(p) for p in before} == before  # originali intatti
    assert kt.scan_file(b).kind == "KRG4"
    # seconda esecuzione: niente sovrascrittura senza --force
    code, out, _ = cli("migrate", str(legacy_dir / "c.nxs3"), "--to", "v4", "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 1 and "--force" in out
    code, out, _ = cli("migrate", str(legacy_dir / "c.nxs3"), "--to", "v4", "--force", "--passphrase-stdin",
                       stdin=f"{PW}\n")
    assert code == 0


def test_migrate_cli_to_v4_signed_and_option_errors(cli: _Cli, legacy_dir: Path, tmp_path: Path) -> None:
    from kryptogram import pq
    from kryptogram import v4 as kv4

    sk, pk = pq.generate_keypair()
    keyfile = tmp_path / "k.pqsk"
    keyfile.write_text(sk.to_bytes().hex(), encoding="utf-8")
    code, out, err = cli("migrate", str(legacy_dir / "sub" / "b.bin"), "--to", "v4", "--sign-key", str(keyfile),
                         "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 0, out + err
    res = kv4.unpack_krg4((legacy_dir / "sub" / "b.krg").read_bytes(), PW, expected_signer=pk)
    assert res.signed and res.payload == b"contenuto B"
    ed = tmp_path / "ed.sk"
    ed.write_text(("11" * 32), encoding="utf-8")
    code, out, err = cli("migrate", str(legacy_dir / "a.kg"), "--to", "v4", "--sign-key", str(ed),
                         "--passphrase-stdin", stdin=f"{PW}\n")
    assert code == 1 and "composita" in err
    code, out, err = cli("migrate", str(legacy_dir / "a.kg"), "--chunk-size", "4k", "--passphrase-stdin",
                         stdin=f"{PW}\n")
    assert code == 1 and "--to v4" in err


# --------------------------------------------------------------------------------------
# scan: informazioni Fase C (destinatari / passphrase / PSK)
# --------------------------------------------------------------------------------------
class _InfoWithExtras:
    def __init__(self, real: Any, **extra: Any) -> None:
        self._real, self._extra = real, extra

    def __getattr__(self, name: str) -> Any:
        if name in self._extra:
            return self._extra[name]
        return getattr(self._real, name)


def test_scan_krg4_without_phase_c_attributes_has_no_extra_keys(tmp_path: Path) -> None:
    from kryptogram import v4 as kv4

    f = tmp_path / "a.krg"
    f.write_bytes(_krg4())
    if hasattr(kv4.inspect_header(f.read_bytes()), "recipients_count"):
        pytest.skip("v4.inspect_header espone gia' gli attributi Fase C")
    (e,) = kt.scan_paths([f])
    d = e.to_dict()
    assert "recipients_count" not in d and "has_pass_slot" not in d and "psk" not in d
    assert "destinatari" not in e.note and "PSK" not in e.note


def test_scan_krg4_shows_phase_c_info(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from kryptogram import v4 as kv4

    f = tmp_path / "a.krg"
    f.write_bytes(_krg4())
    real = kv4.inspect_header
    monkeypatch.setattr(kv4, "inspect_header",
                        lambda head: _InfoWithExtras(real(head), recipients_count=3, has_pass_slot=True, psk=True))
    (e,) = kt.scan_paths([f])
    assert (e.recipients_count, e.has_pass_slot, e.psk) == (3, True, True)
    assert "destinatari: 3" in e.note and "passphrase: sì" in e.note and "PSK" in e.note
    d = e.to_dict()
    assert d["recipients_count"] == 3 and d["has_pass_slot"] is True and d["psk"] is True
    assert "destinatari: 3" in kt.format_scan_table([e])
    monkeypatch.setattr(kv4, "inspect_header",
                        lambda head: _InfoWithExtras(real(head), recipients_count=0, has_pass_slot=False, psk=False))
    (e2,) = kt.scan_paths([f])
    assert "destinatari" not in e2.note and "PSK" not in e2.note and "passphrase: no" not in e2.note
    assert e2.to_dict()["has_pass_slot"] is False
    monkeypatch.setattr(kv4, "inspect_header",
                        lambda head: _InfoWithExtras(real(head), recipients_count=2, has_pass_slot=False))
    (e3,) = kt.scan_paths([f])
    assert "destinatari: 2" in e3.note and "passphrase: no" in e3.note and e3.psk is False
