"""Test di kryptogram.glyphs: bech32m (vettori BIP-350), armatura kg32, Sigillo KryptoGram, handler CLI."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import struct
import unicodedata
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from kryptogram import glyphs as kg

VECTORS = Path(__file__).resolve().parent / "vectors" / "sigil_vectors.json"

# --------------------------------------------------------------------------------------
# Vettori ufficiali BIP-350 (https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)
# --------------------------------------------------------------------------------------
BIP350_VALID_BECH32M = [
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
]
BIP350_INVALID_BECH32M = [
    (" 1xj0phk", "HRP character out of range"),
    ("\x7f1g6xzxy", "HRP character out of range"),
    ("\x801vctc34", "HRP character out of range"),
    ("an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4", "max length"),
    ("qyrz8wqd2c9m", "no separator"),
    ("1qyrz8wqd2c9m", "empty HRP"),
    ("y1b0jsk6g", "invalid data character"),
    ("lt1igcx5c0", "invalid data character"),
    ("in1muywd", "too short checksum"),
    ("mm1crxm3i", "invalid checksum character"),
    ("au1s5cgom", "invalid checksum character"),
    ("M1VUXWEZ", "checksum computed with uppercase HRP"),
    ("16plkw9", "empty HRP"),
    ("1p2gdwpf", "empty HRP"),
]
BIP350_VALID_SEGWIT = [
    ("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
    ("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
     "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
    ("bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
     "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"),
    ("BC1SW50QGDZ25J", "6002751e"),
    ("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"),
    ("tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
     "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
    ("tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
     "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
    ("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
     "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
]
BIP350_INVALID_SEGWIT = [
    "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
    "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",
    "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
    "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",
    "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
    "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
    "bc1pw5dgrnzv",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
    "bc1gmk9yu",
]


def segwit_script(addr: str) -> str | None:
    """Decodifica indirizzo segwit (BIP-350) con le primitive del modulo; None se non valido."""
    for const in (kg.BECH32M_CONST, kg.BECH32_CONST):
        try:
            hrp, data = kg.bech_decode(addr, const)
        except kg.Bech32Error:
            continue
        if hrp not in ("bc", "tb") or not data:
            return None
        ver = data[0]
        try:
            prog = bytes(kg.convertbits(data[1:], 5, 8, False))
        except kg.Bech32Error:
            return None
        if ver > 16 or not 2 <= len(prog) <= 40:
            return None
        if ver == 0 and len(prog) not in (20, 32):
            return None
        if (ver == 0) != (const == kg.BECH32_CONST):
            return None
        return bytes([0 if ver == 0 else 0x50 + ver, len(prog)]).hex() + prog.hex()
    return None


@pytest.mark.parametrize("text", BIP350_VALID_BECH32M)
def test_bip350_valid_bech32m(text: str) -> None:
    hrp, data = kg.bech_decode(text)
    assert kg.bech_encode(hrp, data) == text.lower()
    with pytest.raises(kg.Bech32Error):  # nessuna stringa e' valida sia bech32 sia bech32m
        kg.bech_decode(text, kg.BECH32_CONST)


@pytest.mark.parametrize(("text", "reason"), BIP350_INVALID_BECH32M)
def test_bip350_invalid_bech32m(text: str, reason: str) -> None:
    with pytest.raises(kg.Bech32Error):
        kg.bech_decode(text)


@pytest.mark.parametrize(("addr", "script"), BIP350_VALID_SEGWIT)
def test_bip350_valid_segwit(addr: str, script: str) -> None:
    assert segwit_script(addr) == script


@pytest.mark.parametrize("addr", BIP350_INVALID_SEGWIT)
def test_bip350_invalid_segwit(addr: str) -> None:
    assert segwit_script(addr) is None


def test_bech32m_constant_and_polymod() -> None:
    assert kg.BECH32M_CONST == 0x2BC830A3
    assert kg.polymod([]) == 1


# --------------------------------------------------------------------------------------
# Tavola glifi
# --------------------------------------------------------------------------------------
def test_glyph_table() -> None:
    assert len(kg.GLYPHS) == 32
    assert len({ord(g) for g in kg.GLYPHS}) == 32
    for g in kg.GLYPHS:
        assert len(g) == 1
        assert not g.isspace()
        assert unicodedata.combining(g) == 0
        assert unicodedata.category(g)[0] != "M"
        assert unicodedata.category(g) not in {"Zs", "Zl", "Zp", "Cc", "Cf", "Cs", "Co", "Cn"}
        assert unicodedata.normalize("NFC", g) == g
        assert unicodedata.normalize("NFKC", g) == g  # copia/incolla non altera i simboli
        assert not g.isascii()
    marks = set(kg.GLYPH_MARKS) | set(kg.GLYPH_RAMP)
    assert not marks & set(kg.GLYPHS) - {" "}  # il randomart non riusa i glifi dell'armatura
    assert set(kg.GLYPHS).isdisjoint("[]|+-1")


def test_glyph_ascii_one_to_one() -> None:
    text = kg.armor_lines(bytes(range(60)), "env", ascii_mode=True)
    for a, g in zip(text, [kg.to_glyphs(x) for x in text], strict=True):
        assert kg.to_ascii(g) == a
        assert kg.bech_decode(kg.to_ascii(g))[0] == kg.bech_decode(a)[0]
    assert len({kg.to_glyphs("x1" + c)[-1] for c in kg.CHARSET}) == 32


# --------------------------------------------------------------------------------------
# Armatura: round trip e struttura
# --------------------------------------------------------------------------------------
@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(payload=st.binary(min_size=0, max_size=5000), kind=st.sampled_from(sorted(kg.KINDS)), ascii_mode=st.booleans())
def test_roundtrip_hypothesis(payload: bytes, kind: str, ascii_mode: bool) -> None:
    text = kg.armor(payload, kind, ascii_mode)
    assert kg.dearmor(text) == (kind, payload)
    for line in text.splitlines():
        assert len(line) <= kg.MAX_LEN
        assert kg.to_ascii(line).isascii()
        if ascii_mode:
            assert line.isascii()


def test_ascii_and_glyph_decode_identically() -> None:
    payload = bytes(range(256)) * 3
    a = kg.armor(payload, "env", True)
    g = kg.armor(payload, "env", False)
    assert a != g
    assert kg.dearmor(a) == kg.dearmor(g)
    assert kg.dearmor(a.upper()) == ("env", payload)  # maiuscolo ASCII ammesso


def test_hrp_and_line_layout() -> None:
    lines = kg.armor_lines(bytes(100), "env", True)
    assert [x.rsplit("1", 1)[0] for x in lines[:-1]] == ["kgenv1of3", "kgenv2of3", "kgenv3of3"]
    assert lines[-1].startswith("kgenvsum1")
    assert kg.armor_lines(b"", "pk", True)[0].startswith("kgpk1of11")
    assert kg.armor_lines(b"x", "share", True)[0].startswith("kgsh1of11")
    with pytest.raises(ValueError, match="tipo"):
        kg.armor(b"x", "nope")


def test_integrity_line_is_truncated_blake2b() -> None:
    payload = b"integrita' del payload"
    last = kg.armor_lines(payload, "env", True)[-1]
    _, data = kg.bech_decode(last)
    assert bytes(kg.convertbits(data, 5, 8, False)) == hashlib.blake2b(payload, digest_size=32).digest()[:16]


def test_100kb_chunked() -> None:
    rng = random.Random(7)
    payload = rng.randbytes(100_000)
    for ascii_mode in (True, False):
        text = kg.armor(payload, "env", ascii_mode)
        lines = text.splitlines()
        assert len(lines) == 2500 + 1
        assert all(len(x) <= kg.MAX_LEN for x in lines)
        assert kg.dearmor(text) == ("env", payload)


# --------------------------------------------------------------------------------------
# Errori: rilevamento, localizzazione, correzione
# --------------------------------------------------------------------------------------
def _corrupt(line: str, pos_in_tail: int, new: str) -> str:
    sep = line.rfind("1")
    i = sep + 1 + pos_in_tail
    return line[:i] + new + line[i + 1 :]


@pytest.mark.parametrize("ascii_mode", [True, False])
def test_single_symbol_error_detected_located_and_corrected(ascii_mode: bool) -> None:
    rng = random.Random(11)
    payload = rng.randbytes(130)
    lines = kg.armor(payload, "env", ascii_mode).splitlines()
    alphabet = kg.CHARSET if ascii_mode else kg.GLYPHS
    for _ in range(60):
        li = rng.randrange(len(lines))
        tail_len = len(lines[li]) - lines[li].rfind("1") - 1
        pos = rng.randrange(tail_len)
        orig = lines[li][lines[li].rfind("1") + 1 + pos]
        new = rng.choice([c for c in alphabet if c != orig])
        bad = [*lines]
        bad[li] = _corrupt(lines[li], pos, new)
        with pytest.raises(kg.ArmorError) as ei:
            kg.dearmor("\n".join(bad))
        probs = ei.value.problems
        assert [p.line_no for p in probs] == [li + 1]
        assert any(f"{pos + 1}" in s and repr(orig) in s for s in probs[0].suggestions), probs[0].suggestions
        assert "riga" in str(ei.value)


def test_unknown_symbol_is_located() -> None:
    lines = kg.armor(b"abc", "pk", True).splitlines()
    bad = _corrupt(lines[0], 3, "b")  # 'b' non esiste nell'alfabeto bech32
    with pytest.raises(kg.ArmorError) as ei:
        kg.dearmor("\n".join([bad, *lines[1:]]))
    assert ei.value.problems[0].line_no == 1
    assert ei.value.problems[0].suggestions


def test_adjacent_transposition_detected() -> None:
    rng = random.Random(5)
    lines = kg.armor(rng.randbytes(80), "env", True).splitlines()
    for li in range(len(lines) - 1):
        line = lines[li]
        sep = line.rfind("1")
        for i in rng.sample(range(sep + 1, len(line) - 1), 12):
            if line[i] == line[i + 1]:
                continue
            bad = [*lines]
            bad[li] = line[:i] + line[i + 1] + line[i] + line[i + 2 :]
            with pytest.raises(kg.ArmorError) as ei:
                kg.dearmor("\n".join(bad))
            assert ei.value.problems[0].line_no == li + 1
    # lo scambio e' anche proposto come correzione
    li, i = 0, lines[0].rfind("1") + 5
    if lines[0][i] != lines[0][i + 1]:
        bad = [lines[0][:i] + lines[0][i + 1] + lines[0][i] + lines[0][i + 2 :], *lines[1:]]
        with pytest.raises(kg.ArmorError) as ei:
            kg.dearmor("\n".join(bad))
        assert any("scambiati" in s for s in ei.value.problems[0].suggestions)


def test_structure_errors() -> None:
    payload = bytes(range(100))
    lines = kg.armor(payload, "env", True).splitlines()
    with pytest.raises(kg.ArmorError, match="mancanti: 2"):
        kg.dearmor("\n".join([lines[0], *lines[2:]]))
    with pytest.raises(kg.ArmorError, match="integrita"):
        kg.dearmor("\n".join(lines[:-1]))
    with pytest.raises(kg.ArmorError, match="duplicata"):
        kg.dearmor("\n".join([*lines, lines[0]]))
    other = kg.armor(payload, "pk", True).splitlines()
    with pytest.raises(kg.ArmorError, match="tipi misti"):
        kg.dearmor("\n".join([lines[0], other[1], *lines[2:]]))
    with pytest.raises(kg.ArmorError, match="vuota"):
        kg.dearmor("  \n")
    # riga di integrita' di un altro payload: ogni riga e' valida ma l'insieme no
    forged = kg.armor(b"altro", "env", True).splitlines()[-1]
    with pytest.raises(kg.ArmorError, match="integrita"):
        kg.dearmor("\n".join([*lines[:-1], forged]))
    # miscela glifi/ASCII
    g = kg.armor_lines(b"abc", "env", False)
    mixed = g[0][:-1] + "q"
    with pytest.raises(kg.ArmorError):
        kg.dearmor("\n".join([mixed, *g[1:]]))


def test_two_wrong_lines_both_reported() -> None:
    lines = kg.armor(bytes(range(120)), "env", True).splitlines()
    lines[0] = _corrupt(lines[0], 2, "q" if lines[0][lines[0].rfind("1") + 3] != "q" else "p")
    lines[2] = _corrupt(lines[2], 4, "q" if lines[2][lines[2].rfind("1") + 5] != "q" else "p")
    with pytest.raises(kg.ArmorError) as ei:
        kg.dearmor("\n".join(lines))
    assert [p.line_no for p in ei.value.problems] == [1, 3]


# --------------------------------------------------------------------------------------
# Sigillo
# --------------------------------------------------------------------------------------
def test_openssh_randomart_reference() -> None:
    """Riferimento: ciclo di OpenSSH sshkey.c (fingerprint_randomart) compilato in C su SHA-256(b"test")."""
    expected = [
        "|E ..+ .o=.       |",
        "|.+ o.B.B         |",
        "|. = o.X .        |",
        "| o = + o .       |",
        "|o o + o S        |",
        "|o+   o o o .     |",
        "|+.* o o . +      |",
        "|.* +.o + .       |",
        "|o   oo+          |",
    ]
    art = kg.render_randomart(hashlib.sha256(b"test").digest(), ascii_mode=True).splitlines()
    assert art[1:-1] == expected
    assert art[0] == "+--[KRYPTOGRAM]---+"
    assert art[-1] == "+--[BLAKE2b-256]--+"


def test_randomart_shape_and_glyph_ascii_equivalence() -> None:
    d = kg.sigil_digest(bytes(range(32)))
    grid = kg.drunken_bishop(d)
    assert len(grid) == 9 and all(len(r) == 17 for r in grid)
    assert sum(v == 15 for r in grid for v in r) == 1 or grid[4][8] == 16
    assert any(v == 16 for r in grid for v in r)
    a = kg.render_randomart(d, True).splitlines()
    g = kg.render_randomart(d, False).splitlines()
    assert len(a) == len(g) == 11
    ramp_a = [*kg.ASCII_RAMP, *kg.ASCII_MARKS]
    ramp_g = [*kg.GLYPH_RAMP, *kg.GLYPH_MARKS]
    assert len(set(ramp_g)) == 17
    for ra, rg in zip(a[1:-1], g[1:-1], strict=True):
        assert [ramp_a.index(c) for c in ra[1:-1]] == [ramp_g.index(c) for c in rg[1:-1]]


def test_sigil_determinism_and_context() -> None:
    key = bytes(range(32))
    assert kg.sigil_digest(key) == hashlib.blake2b(b"KRYPTOGRAM-SIGIL-v1\x00" + key, digest_size=32).digest()
    assert kg.render_sigil(key) == kg.render_sigil(key)
    assert kg.sigil_name(kg.sigil_digest(key)) == kg.sigil_name(kg.sigil_digest(key))
    with pytest.raises(ValueError, match="vuota"):
        kg.sigil_digest(b"")


def test_pronounceable_name_table() -> None:
    assert len(kg.SYLLABLES) == len(set(kg.SYLLABLES)) == 64
    assert kg.sigil_name(b"\x00\x00\x00" + bytes(29)) == "-".join([kg.SYLLABLES[0]] * 4)
    assert kg.sigil_name(b"\xff\xff\xff" + bytes(29)) == "-".join([kg.SYLLABLES[63]] * 4)
    name = kg.sigil_name(kg.sigil_digest(b"k"))
    assert len(name.split("-")) == 4


def test_fingerprint_groups() -> None:
    d = kg.sigil_digest(b"k" * 32)
    groups = kg.fingerprint_groups(d)
    parts = groups.split(" ")
    assert len(parts) == 13 and all(len(p) == 4 for p in parts) and groups.isascii()
    assert bytes(kg.convertbits([kg.CHARSET.index(c) for c in groups.replace(" ", "")], 5, 8, False)) == d
    assert kg.bech_decode(kg.fingerprint_string(d))[0] == "kgfp"
    assert kg.fingerprint_groups(d, glyphs=True).replace(" ", "") == kg.to_glyphs("x1" + groups.replace(" ", ""))[2:]


def test_name_collisions_match_birthday_expectation() -> None:
    rng = random.Random(2024)
    n = 10_000
    names = [kg.sigil_name(kg.sigil_digest(rng.randbytes(32))) for _ in range(n)]
    expected_pairs = n * (n - 1) / 2 / 2**24  # ~2.98
    colliding = n - len(set(names))
    assert colliding <= expected_pairs + 6 * expected_pairs**0.5 + 3  # Poisson, ~6 sigma
    assert len(set(names)) > n - 20  # pochi, ma NON zero: il nome non e' una garanzia


def test_one_bit_flip_changes_grid() -> None:
    rng = random.Random(99)
    total = 1000
    changed = 0
    for _ in range(total):
        key = bytearray(rng.randbytes(32))
        before = kg.drunken_bishop(kg.sigil_digest(bytes(key)))
        bit = rng.randrange(256)
        key[bit // 8] ^= 1 << (bit % 8)
        after = kg.drunken_bishop(kg.sigil_digest(bytes(key)))
        changed += before != after
    assert changed / total >= 0.99


# --------------------------------------------------------------------------------------
# Corpus congelato
# --------------------------------------------------------------------------------------
def test_frozen_vectors() -> None:
    doc = json.loads(VECTORS.read_text(encoding="utf-8"))
    assert doc["glyph_table"] == kg.GLYPHS
    assert doc["charset"] == kg.CHARSET
    assert len(doc["sigil"]) >= 8 and len(doc["armor"]) >= 12
    for v in doc["sigil"]:
        key = bytes.fromhex(v["key_hex"])
        d = kg.sigil_digest(key)
        assert d.hex() == v["digest_hex"]
        assert kg.sigil_name(d) == v["pronounceable"]
        assert kg.render_randomart(d, True).split("\n") == v["randomart_ascii"]
        assert kg.render_randomart(d, False).split("\n") == v["randomart_glyph"]
        assert kg.fingerprint_groups(d) == v["fingerprint_groups"]
        assert kg.fingerprint_string(d) == v["fingerprint_string"]
    for v in doc["armor"]:
        payload = bytes.fromhex(v["payload_hex"])
        assert kg.armor_lines(payload, v["kind"], True) == v["ascii"]
        assert kg.armor_lines(payload, v["kind"], False) == v["glyph"]
        assert kg.dearmor("\n".join(v["glyph"])) == (v["kind"], payload)
        assert kg.dearmor("\n".join(v["ascii"])) == (v["kind"], payload)


# --------------------------------------------------------------------------------------
# Handler CLI
# --------------------------------------------------------------------------------------
def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser()
    kg.register_cli(p.add_subparsers(dest="cmd", required=True))
    return p


def _nxs3_like(signed: bool, pk: bytes = bytes(range(32))) -> bytes:
    header = struct.pack(">4sBBBBII16s24s", b"NXS3", 3, 1 if signed else 0, 1, 1, 8192, 1, bytes(16), bytes(24))
    body = (pk if signed else b"") + bytes(40) + (bytes(64) if signed else b"")
    return header + body


def test_cli_armor_dearmor_roundtrip(tmp_path: Path) -> None:
    src = tmp_path / "in.bin"
    src.write_bytes(bytes(range(200)))
    for kind in ("env", "pk", "share"):
        for flag in ([], ["--ascii"]):
            txt, back = tmp_path / "a.txt", tmp_path / "b.bin"
            args = _parser().parse_args(["armor", "--in", str(src), "--out", str(txt), "--kind", kind, *flag])
            assert args.func(args) == 0
            assert txt.read_text(encoding="utf-8").isascii() == bool(flag)
            args = _parser().parse_args(["dearmor", "--in", str(txt), "--out", str(back)])
            assert args.func(args) == 0
            assert back.read_bytes() == src.read_bytes()
    share = tmp_path / "share.txt"
    args = _parser().parse_args(["armor", "--in", str(src), "--out", str(share), "--kind", "share"])
    args.func(args)
    if os.name == "posix":
        assert share.stat().st_mode & 0o077 == 0  # le quote di recupero sono segrete: 0600


def test_cli_dearmor_error(tmp_path: Path) -> None:
    txt = tmp_path / "a.txt"
    txt.write_text("kgenv1of11qqqqqqqq\n", encoding="utf-8")
    args = _parser().parse_args(["dearmor", "--in", str(txt), "--out", str(tmp_path / "o")])
    with pytest.raises(kg.ArmorError):
        args.func(args)


def test_cli_sigil_pubkey_and_envelope(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pk = bytes(range(32))
    hexfile = tmp_path / "k.pk"
    hexfile.write_text(pk.hex() + "\n", encoding="ascii")
    args = _parser().parse_args(["sigil", "--pubkey", str(hexfile), "--ascii"])
    assert args.func(args) == 0
    out1 = capsys.readouterr().out
    assert kg.sigil_name(kg.sigil_digest(pk)) in out1 and "+--[KRYPTOGRAM]---+" in out1

    env = _nxs3_like(True, pk)
    for name, blob in (
        ("bin", env),
        ("b64", base64.urlsafe_b64encode(env).rstrip(b"=")),
        ("kg", kg.armor(env, "env").encode()),
    ):
        f = tmp_path / name
        f.write_bytes(blob)
        args = _parser().parse_args(["sigil", "--in", str(f), "--ascii"])
        assert args.func(args) == 0
        assert capsys.readouterr().out == out1, name


def test_cli_sigil_rejects(tmp_path: Path) -> None:
    f = tmp_path / "e"
    f.write_bytes(_nxs3_like(False))
    args = _parser().parse_args(["sigil", "--in", str(f)])
    with pytest.raises(ValueError, match="non e' firmata"):
        args.func(args)
    f.write_bytes(b"garbage")
    with pytest.raises(ValueError, match="NXS3"):
        args.func(args)
    bad = tmp_path / "k"
    bad.write_text("abcd", encoding="ascii")
    args = _parser().parse_args(["sigil", "--pubkey", str(bad)])
    with pytest.raises(ValueError, match="32"):
        args.func(args)
    with pytest.raises(SystemExit):
        _parser().parse_args(["sigil"])


# --------------------------------------------------------------------------------------
# AUD-2: DoS della correzione automatica (costo limitato)
# --------------------------------------------------------------------------------------
def _hostile_lines(n: int) -> str:
    """``n`` righe kgenv valide per forma ma con checksum errata (caso peggiore per la ricerca di correzioni)."""
    good = kg.armor(b"\x00" * kg.LINE_BYTES, "env", True).splitlines()[0]
    sep = good.rfind("1")
    bad = good[: sep + 3] + ("q" if good[sep + 3] != "q" else "p") + good[sep + 4 :]
    bad = bad[: sep + 9] + ("p" if bad[sep + 9] != "p" else "q") + bad[sep + 10 :]  # due errori: nessuna correzione
    return "\n".join([bad] * n)


def test_aud2_hostile_armor_fails_fast() -> None:
    """Prima: ~60 ms per riga errata (100 righe = 6 s). Ora le correzioni sono calcolate solo per le prime righe."""
    import time

    text = _hostile_lines(2000)
    t0 = time.perf_counter()
    with pytest.raises(kg.ArmorError) as ei:
        kg.dearmor(text)
    elapsed = time.perf_counter() - t0
    assert elapsed < 5.0, f"dearmor ostile troppo lento: {elapsed:.2f} s"  # limite largo per la CI Windows
    assert len(ei.value.problems) >= 2000
    with_suggestions = [p for p in ei.value.problems if p.suggestions]
    assert len(with_suggestions) <= kg.MAX_SUGGESTED_LINES
    assert len(str(ei.value)) < 4000  # il messaggio non cresce con il numero di righe


def test_aud2_correction_count_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    real = kg._correct_line
    monkeypatch.setattr(kg, "_correct_line", lambda ln: calls.append(ln) or real(ln))
    with pytest.raises(kg.ArmorError):
        kg.dearmor(_hostile_lines(300))
    assert len(calls) == kg.MAX_SUGGESTED_LINES


def test_aud2_first_wrong_lines_still_get_suggestions() -> None:
    lines = kg.armor(random.Random(1).randbytes(200), "env", True).splitlines()
    bad = [*lines]
    for li in (0, 1):
        sep = lines[li].rfind("1")
        bad[li] = _corrupt(lines[li], sep + 5, "q" if lines[li][sep + 5] != "q" else "p")
    with pytest.raises(kg.ArmorError) as ei:
        kg.dearmor("\n".join(bad))
    assert all(p.suggestions for p in ei.value.problems)


def test_aud2_too_many_lines_rejected_immediately() -> None:
    with pytest.raises(kg.ArmorError, match="troppo lunga"):
        kg.dearmor("\n".join(["kgenv1of1xxxx"] * 100), max_lines=50)
    huge = "\n".join(["kgenv1of1xxxx"] * (kg.MAX_ARMOR_LINES + 1))
    with pytest.raises(kg.ArmorError, match="troppo lunga"):
        kg.dearmor(huge)


def test_aud2_oversized_text_rejected_immediately() -> None:
    with pytest.raises(kg.ArmorError, match="troppo grande"):
        kg.dearmor("x" * (kg.MAX_ARMOR_BYTES + 1))


def test_aud2_valid_armor_unchanged_and_limits_fit_real_data() -> None:
    from kryptogram import kem

    sk = kem.generate()
    pk = (sk.public_key() if hasattr(sk, "public_key") else sk[1]).to_bytes()
    for ascii_mode in (False, True):
        text = kg.armor(pk, "pk", ascii_mode)
        assert kg.dearmor(text) == ("pk", pk)
        assert kg.dearmor(text, max_lines=64) == ("pk", pk)
        assert len(text.encode()) < 16 * 1024  # identity._PUBLIC_TEXT_LIMIT
        assert len(text.splitlines()) <= 64
    big = random.Random(2).randbytes(40 * 500 + 7)
    assert kg.dearmor(kg.armor(big, "env")) == ("env", big)
    assert kg.MAX_ARMOR_PAYLOAD == 8 * 1024 * 1024
    # il massimo teorico copre una busta da 8 MiB armata con i glifi
    full = kg.armor(b"\xff" * kg.LINE_BYTES * 3, "env")
    assert max(len(ln.encode()) + 2 for ln in full.splitlines()) <= kg._MAX_LINE_UTF8


def test_aud2_share_armor_suggestions_do_not_reveal_symbols() -> None:
    lines = kg.armor(b"quota segreta " * 4, "share", True).splitlines()
    sep = lines[0].rfind("1")
    bad = _corrupt(lines[0], sep + 7, "q" if lines[0][sep + 7] != "q" else "p")
    with pytest.raises(kg.ArmorError) as ei:
        kg.dearmor("\n".join([bad, *lines[1:]]))
    sugg = ei.value.problems[0].suggestions
    assert sugg and all("->" not in s for s in sugg)
