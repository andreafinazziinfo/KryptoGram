"""Test del recupero con quote Shamir (codex32, BIP-93): vettori ufficiali, proprieta', CLI."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import io
import itertools
import json
import os
import re
import secrets
import stat
from pathlib import Path

import pytest

from kryptogram import glyphs as kg
from kryptogram import recovery as rec

VECTORS = json.loads((Path(__file__).parent / "vectors" / "codex32_vectors.json").read_text(encoding="utf-8"))
V = VECTORS["valid"]
posix_only = pytest.mark.skipif(os.name != "posix", reason="permessi POSIX")


def sym(text: str) -> list[int]:
    return [rec.CHARSET.index(c) for c in text.lower()]


# --------------------------------------------------------------------------------------
# Vettori ufficiali BIP-93
# --------------------------------------------------------------------------------------
def test_vector_file_is_traceable() -> None:
    assert VECTORS["source"].startswith("https://github.com/bitcoin/bips")
    assert re.fullmatch(r"[0-9a-f]{64}", VECTORS["bip_text_sha256"])
    assert len(VECTORS["invalid"]) == 55


def test_vector1_unshared_secret() -> None:
    s = rec.parse_share(V["1"]["secret"])
    assert (s.threshold, s.identifier, s.index) == (0, "test", "s")
    assert s.seed().hex() == V["1"]["seed_hex"]
    assert s.encode() == V["1"]["secret"]


def test_vector2_uppercase_derive_and_recover() -> None:
    a, c = rec.parse_share(V["2"]["share_A"]), rec.parse_share(V["2"]["share_C"])
    assert (a.index, c.index, a.identifier, a.threshold) == ("a", "c", "name", 2)
    derived = rec.ms32_interpolate([a.data, c.data], rec.CHARSET.index("d"))
    assert rec.ms32_encode(derived) == V["2"]["derived_D"].lower()
    result = rec.recover_secret([a, c])
    assert result.seed.hex() == V["2"]["seed_hex"]
    secret = rec.ms32_encode(rec.ms32_recover([a.data, c.data]))
    assert secret == V["2"]["recovered_S"].lower()
    assert rec.parse_share(V["2"]["derived_D"]).encode() == V["2"]["derived_D"].lower()


def test_vector3_split_with_given_random_shares() -> None:
    d = V["3"]
    seed = bytes.fromhex(d["seed_hex"])
    # le quote "casuali" del BIP sono a e c: le si fornisce al generatore al posto del CSPRNG
    queue = [bytes(sym(d["share_a"][9:-13])), bytes(sym(d["share_c"][9:-13]))]
    shares = rec.split_secret(seed, 3, 5, "cash", rng=lambda _n: queue.pop(0))
    assert [s.encode() for s in shares] == [d["share_a"], d["share_c"], d["derived_d"], d["derived_e"], d["derived_f"]]
    secret = rec.Share(3, "cash", "s", tuple(rec.seed_to_symbols(seed)))
    assert secret.encode() == d["secret"]


def test_vector3_any_three_of_acdef_recover() -> None:
    d = V["3"]
    shares = [rec.parse_share(d[k]) for k in ("share_a", "share_c", "derived_d", "derived_e", "derived_f")]
    for combo in itertools.combinations(shares, 3):
        assert rec.recover_secret(list(combo)).seed.hex() == d["seed_hex"]


def test_vector3_and_4_alternative_secrets_decode_to_same_seed() -> None:
    for key in ("3", "4"):
        alts = V[key]["alternative_secrets"]
        assert len({rec.parse_share(a).seed() for a in alts}) == 1
        assert all(rec.parse_share(a).encode() == a for a in alts)
    assert len(V["4"]["alternative_secrets"]) == 16


def test_vector4_256_bit_secret() -> None:
    s = rec.parse_share(V["4"]["secret"])
    assert s.seed().hex() == V["4"]["seed_hex"]
    assert rec.Share(0, "leet", "s", tuple(rec.seed_to_symbols(s.seed()))).encode() == V["4"]["secret"]


def test_vector5_long_checksum_512_bit() -> None:
    text = V["5"]["secret"]
    assert text.isupper() and len(text) == 127
    s = rec.parse_share(text)
    assert s.seed().hex() == V["5"]["seed_hex"]
    assert s.encode() == text.lower()
    assert rec.ms32_verify_long_checksum(sym(text[3:]))


@pytest.mark.parametrize("n", range(3))
def test_vectors_6_7_8_all_other_seed_sizes(n: int) -> None:
    item = VECTORS["valid"]["6-8"][n]
    s = rec.parse_share(item["secret"])
    assert s.seed().hex() == item["seed_hex"]
    assert s.encode() == item["secret"]
    assert len(s.seed()) in (20, 24, 28)


def test_vectors_6_7_8_cover_20_24_28_bytes() -> None:
    assert sorted(len(bytes.fromhex(i["seed_hex"])) for i in V["6-8"]) == [20, 24, 28]


@pytest.mark.parametrize("bad", VECTORS["invalid"])
def test_invalid_vectors_rejected(bad: str) -> None:
    with pytest.raises(rec.Codex32Error):
        rec.parse_share(bad)


def test_checksum_primitives_match_reference() -> None:
    data = sym(V["1"]["secret"][3:-13])
    assert rec.ms32_create_regular_checksum(data) == sym("4nzvca9cmczlw")
    assert rec.ms32_create_checksum(data) == sym("4nzvca9cmczlw")
    assert rec.ms32_verify_checksum([*data, *rec.ms32_create_checksum(data)])
    long_data = sym(V["5"]["secret"][3:-15])
    assert rec.ms32_create_long_checksum(long_data) == sym("hpv80undvarhrak")
    assert not rec.ms32_verify_regular_checksum([*long_data, *sym("hpv80undvarhrak")])  # oltre 93 simboli espansi
    assert rec.bech32_mul(1, 1) == 1 and rec.bech32_mul(2, 16) == 9  # x * x^4 = x^5 = x^3 + 1
    for a in range(1, 32):
        assert rec.bech32_mul(a, rec.BECH32_INV[a]) == 1


def test_interpolation_of_codewords_is_codeword() -> None:
    """Proprieta' di base del BIP: le quote derivate hanno checksum valida (interpolando anche il checksum)."""
    a, c = rec.parse_share(V["3"]["share_a"]), rec.parse_share(V["3"]["share_c"])
    full = [[*s.data, *rec.ms32_create_checksum(s.data)] for s in (a, c)]
    derived = rec.ms32_interpolate(full, rec.CHARSET.index("d"))
    assert rec.ms32_verify_checksum(derived)


# --------------------------------------------------------------------------------------
# Correzione di un carattere, glifi, formati di ingresso
# --------------------------------------------------------------------------------------
def _corrupt(text: str, pos: int, repl: str = "q") -> str:
    if text[pos] == repl:
        repl = "p"
    return text[:pos] + repl + text[pos + 1 :]


@pytest.mark.parametrize("key", ["3", "5"])
def test_single_char_error_gives_suggestion(key: str) -> None:
    good = V[key]["secret"].lower() if key == "5" else V[key]["share_a"]
    for pos in (4, 20, len(good) - 1):
        bad = _corrupt(good, pos)
        with pytest.raises(rec.Codex32Error) as ei:
            rec.parse_share(bad)
        assert "checksum non valida" in str(ei.value)
        assert any(f"carattere {pos + 1} sospetto" in s for s in ei.value.suggestions), ei.value.suggestions
        _assert_no_share_leak(str(ei.value), good, bad)


def _assert_no_share_leak(text: str, good: str, bad: str) -> None:
    """AUD-3: il messaggio d'errore non contiene la quota (errata o corretta) ne' frammenti lunghi di essa."""
    low = text.lower()
    assert good.lower() not in low and bad.lower() not in low
    body = good.lower()[3:]
    assert not any(body[i : i + 8] in low for i in range(len(body) - 7))
    assert "->" not in text


def test_two_errors_no_false_suggestion() -> None:
    good = V["3"]["share_a"]
    bad = _corrupt(_corrupt(good, 12), 30)
    with pytest.raises(rec.Codex32Error) as ei:
        rec.parse_share(bad)
    assert all(good not in s for s in ei.value.suggestions)


def test_glyph_roundtrip_and_spacing() -> None:
    ascii_text = V["3"]["share_a"]
    glyph_text = kg.to_glyphs(ascii_text)
    assert glyph_text.startswith("ms1") and not glyph_text[3:].isascii()
    assert rec.parse_share(glyph_text).encode() == ascii_text
    spaced = rec.groups4(glyph_text)
    assert rec.parse_share(spaced).encode() == ascii_text
    assert rec.parse_share(rec.groups4(ascii_text)).encode() == ascii_text
    assert rec.parse_share("\n  " + ascii_text.upper() + " \n").encode() == ascii_text


def test_glyph_ascii_mix_rejected() -> None:
    glyph_text = kg.to_glyphs(V["3"]["share_a"])
    mixed = glyph_text[:-3] + V["3"]["share_a"][-3:]
    with pytest.raises(rec.Codex32Error):
        rec.parse_share(mixed)


def test_glyph_and_ascii_alphabets_map_one_to_one() -> None:
    assert rec.CHARSET == kg.CHARSET
    assert kg.to_ascii(kg.to_glyphs("ms1" + rec.CHARSET)) == "ms1" + rec.CHARSET


def test_glyph_error_position_and_suggestion() -> None:
    good = V["3"]["share_c"]
    glyph_bad = kg.to_glyphs(_corrupt(good, 25))
    with pytest.raises(rec.Codex32Error) as ei:
        rec.parse_share(glyph_bad)
    assert any("carattere 26 sospetto" in s for s in ei.value.suggestions)
    _assert_no_share_leak(str(ei.value), good, _corrupt(good, 25))


# --------------------------------------------------------------------------------------
# k-di-n e validazione rigorosa
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize(("k", "n", "size"), [(2, 3, 16), (3, 5, 32), (2, 2, 20), (9, 9, 24), (4, 7, 28), (2, 4, 64)])
def test_k_of_n_every_subset_recovers(k: int, n: int, size: int) -> None:
    seed = secrets.token_bytes(size)
    shares = rec.split_secret(seed, k, n)
    assert len({s.encode() for s in shares}) == n
    assert [s.index for s in shares] == list("acdefghjk"[:n]) if n <= 9 else True
    # le stringhe prodotte sono valide e rilette identiche
    parsed = [rec.parse_share(s.encode()) for s in shares]
    assert parsed == shares
    combos = list(itertools.combinations(parsed, k))
    for combo in combos[:60]:
        assert rec.recover_secret(list(combo)).seed == seed


def test_fewer_than_threshold_gives_no_secret_info_and_error() -> None:
    shares = rec.split_secret(secrets.token_bytes(16), 3, 5)
    with pytest.raises(rec.RecoveryError, match="insufficienti"):
        rec.recover_secret(shares[:2])
    # con k-1 quote il "recupero" forzato non da' il segreto
    seed = secrets.token_bytes(16)
    two = rec.split_secret(seed, 3, 5)[:2]
    forged = rec.ms32_interpolate([s.data for s in two], rec.CHARSET.index("s"))
    assert rec.symbols_to_seed(forged[6:]) != seed


def test_more_than_threshold_extras_verified() -> None:
    seed = secrets.token_bytes(16)
    shares = rec.split_secret(seed, 2, 4)
    assert rec.recover_secret(shares).seed == seed
    other = rec.split_secret(secrets.token_bytes(16), 2, 4, identifier=shares[0].identifier)
    with pytest.raises(rec.RecoveryError, match="non e' coerente"):
        rec.recover_secret([shares[0], shares[1], other[2]])


def test_mismatches_are_reported_per_share() -> None:
    a = rec.split_secret(secrets.token_bytes(16), 2, 3, identifier="dddd")
    b = rec.split_secret(secrets.token_bytes(16), 2, 3, identifier="eeee")
    with pytest.raises(rec.RecoveryError, match=r"quota 2 ha identificativo 'eeee'"):
        rec.recover_secret([a[0], b[1]])
    c = rec.split_secret(secrets.token_bytes(16), 3, 3, identifier="dddd")
    with pytest.raises(rec.RecoveryError, match=r"quota 2 ha soglia 3 invece di 2"):
        rec.recover_secret([a[0], c[1]])
    d = rec.split_secret(secrets.token_bytes(32), 2, 3, identifier="dddd")
    with pytest.raises(rec.RecoveryError, match="lunghezza diversa"):
        rec.recover_secret([a[0], d[1]])
    with pytest.raises(rec.RecoveryError, match=r"duplicata"):
        rec.recover_secret([a[0], a[0]])
    with pytest.raises(rec.RecoveryError, match="nessuna quota"):
        rec.recover_secret([])


def test_unshared_secret_alone_and_not_combinable() -> None:
    s = rec.parse_share(V["1"]["secret"])
    assert rec.recover_secret([s]).seed.hex() == V["1"]["seed_hex"]
    other = rec.split_secret(bytes(16), 2, 2)[0]
    with pytest.raises(rec.RecoveryError):
        rec.recover_secret([s, other])


def test_combine_strings_names_bad_share() -> None:
    shares = [s.encode() for s in rec.split_secret(secrets.token_bytes(16), 2, 3)]
    bad = _corrupt(shares[1], 15)
    with pytest.raises(rec.RecoveryError) as ei:
        rec.combine_strings([shares[0], bad])
    assert "quota 2:" in str(ei.value) and "carattere 16 sospetto" in str(ei.value)
    assert shares[1] not in str(ei.value)  # AUD-3


def test_parameter_validation() -> None:
    seed = bytes(16)
    for k, n in ((1, 3), (10, 12), (3, 2), (2, 32)):
        with pytest.raises(rec.RecoveryError):
            rec.split_secret(seed, k, n)
    with pytest.raises(rec.RecoveryError, match="byte"):
        rec.split_secret(bytes(17), 2, 3)
    for bad in ("abc", "abcde", "abcb", "ab1d"):  # 'b' e '1' fuori dall'alfabeto
        with pytest.raises(rec.RecoveryError):
            rec.split_secret(seed, 2, 3, identifier=bad)
    assert rec.split_secret(seed, 2, 3, identifier="CASH")[0].identifier == "cash"
    assert len(rec.split_secret(seed, 2, 31)) == 31


def test_csprng_used_for_random_shares(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def fake(n: int) -> bytes:
        calls.append(n)
        return secrets.token_bytes(n)

    rec.split_secret(bytes(16), 3, 3, rng=fake)
    assert calls == [26, 26]
    assert rec.split_secret.__defaults__ is not None and rec.secrets.token_bytes in rec.split_secret.__defaults__


# --------------------------------------------------------------------------------------
# Passphrase, dadi
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "size"),
    [
        ("a", 16),
        ("x" * 13, 16),
        ("x" * 14, 32),
        ("x" * 29, 32),
        ("x" * 30, 64),
        ("x" * 61, 64),
        ("è" * 30, 64),
        ("€ ü 🙂", 16),
    ],
)
def test_passphrase_frame_roundtrip(text: str, size: int) -> None:
    frame = rec.encode_passphrase_secret(text)
    assert len(frame) == size and frame.startswith(b"KP")
    assert rec.decode_passphrase_secret(frame) == text
    shares = rec.split_secret(frame, 2, 3)
    assert rec.decode_passphrase_secret(rec.recover_secret(shares[1:]).seed) == text


def test_passphrase_frame_limits_and_non_frames() -> None:
    with pytest.raises(rec.RecoveryError, match="troppo lunga"):
        rec.encode_passphrase_secret("x" * 62)
    with pytest.raises(rec.RecoveryError, match="vuota"):
        rec.encode_passphrase_secret("")
    assert rec.decode_passphrase_secret(secrets.token_bytes(32)) is None
    assert rec.decode_passphrase_secret(bytes(16)) is None
    dirty = bytearray(rec.encode_passphrase_secret("ciao"))
    dirty[-1] = 1  # il riempimento deve essere tutto zero
    assert rec.decode_passphrase_secret(bytes(dirty)) is None
    assert rec.decode_passphrase_secret(b"KP\x20ab" + bytes(11)) is None  # lunghezza oltre i dati
    assert rec.decode_passphrase_secret(b"KP\x02\xff\xfe" + bytes(11)) is None  # UTF-8 non valido
    assert rec.decode_passphrase_secret(b"KP" + bytes(14)) is None  # lunghezza 0


def test_dice_mixing_formula_and_limits() -> None:
    rolls = "123456" * 20
    csprng = bytes(range(64))
    out = rec.mix_dice(rolls, 32, csprng)
    assert out == hashlib.sha512(rolls.encode() + csprng).digest()[:32]
    assert rec.mix_dice(" ".join(rolls), 32, csprng) == out  # gli spazi si ignorano
    assert rec.mix_dice(rolls, 32, bytes(64)) != out  # il CSPRNG conta
    assert rec.mix_dice("1" * 50, 16, csprng) != rec.mix_dice("2" * 50, 16, csprng)
    assert rec.min_rolls(16) == 50 and rec.min_rolls(32) == 100 and rec.min_rolls(64) == 199
    with pytest.raises(rec.RecoveryError, match="almeno"):
        rec.mix_dice("1" * 49, 16)
    with pytest.raises(rec.RecoveryError, match="da 1 a 6"):
        rec.mix_dice("7" * 60, 16)
    assert rec.mix_dice(rolls, 20) != rec.mix_dice(rolls, 20)  # CSPRNG fresco a ogni chiamata


# --------------------------------------------------------------------------------------
# Pagine stampabili
# --------------------------------------------------------------------------------------
@posix_only
def test_print_pages_permissions_and_content(tmp_path: Path) -> None:
    shares = rec.split_secret(secrets.token_bytes(32), 2, 3, identifier="page")
    out = tmp_path / "pagine"
    files = rec.write_pages(out, shares)
    assert len(files) == 3 and stat.S_IMODE(out.stat().st_mode) == 0o700
    for pos, (path, share) in enumerate(zip(files, shares, strict=True), start=1):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        page = path.read_text(encoding="utf-8")
        assert f"QUOTA DI RECUPERO {pos} di 3" in page and "Soglia: servono 2 quote su 3" in page
        assert "non fotografarla" in page.lower() and "checksum" in page.lower()
        lines = {ln.strip() for ln in page.splitlines()}
        ascii_line = next(ln for ln in lines if ln.startswith("ms12 "))
        glyph_line = next(ln for ln in lines if ln.startswith("ms1 ") and not ln.isascii())
        assert rec.parse_share(ascii_line) == share
        assert rec.parse_share(glyph_line) == share
        assert "ms12" in page
    with pytest.raises(rec.RecoveryError, match="esiste gia'"):
        rec.write_pages(out, shares)


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------
class FakeTty(io.StringIO):
    def isatty(self) -> bool:
        return True


class Terminal:
    def __init__(self) -> None:
        self.answers: list[str] = []
        self.prompts: list[str] = []

    def getpass(self, prompt: str = "") -> str:
        self.prompts.append(prompt)
        return self.answers.pop(0)


@pytest.fixture
def term(monkeypatch: pytest.MonkeyPatch) -> Terminal:
    t = Terminal()
    monkeypatch.setattr("sys.stdin", FakeTty())
    monkeypatch.setattr(getpass, "getpass", t.getpass)
    monkeypatch.setattr("builtins.input", t.getpass)  # conferma interattiva di 'recovery split' (AUD-5)
    return t


def run(*argv: str) -> int:
    parser = argparse.ArgumentParser(prog="kryptogram")
    sub = parser.add_subparsers(dest="cmd", required=True)
    rec.register_cli(sub)
    args = parser.parse_args(list(argv))
    return rec.COMMANDS[args.cmd](args)


def shares_from(out: str) -> list[str]:
    return re.findall(r"^Quota \d+/\d+ \(indice \w\): (ms1\w+)$", out, re.M)


def test_register_cli_contract() -> None:
    assert set(rec.COMMANDS) == {"recovery"}
    assert callable(rec.COMMANDS["recovery"])


def test_cli_new_prints_shares_that_recover(capsys: pytest.CaptureFixture[str], term: Terminal) -> None:
    assert run("recovery", "new", "-k", "2", "-n", "3", "--bytes", "16", "--identifier", "test") == 0
    cap = capsys.readouterr()
    shares = shares_from(cap.out)
    assert len(shares) == 3 and all(s.startswith("ms12test") for s in shares)
    assert "soglia 2 di 3" in cap.out and "scrollback" in cap.err
    assert "glifi:" not in cap.out
    result = rec.combine_strings(shares[:2])
    assert len(result.seed) == 16 and rec.combine_strings(shares[1:]).seed == result.seed


def test_cli_new_glyphs_option(capsys: pytest.CaptureFixture[str], term: Terminal) -> None:
    assert run("recovery", "new", "--glyphs") == 0
    out = capsys.readouterr().out
    glyph_lines = [ln.split("glifi: ")[1] for ln in out.splitlines() if "glifi:" in ln]
    ascii_shares = shares_from(out)
    assert len(glyph_lines) == len(ascii_shares) == 3
    for g, a in zip(glyph_lines, ascii_shares, strict=True):
        assert kg.to_ascii(g) == a and not g[3:].isascii()


def test_cli_new_default_is_256_bit(capsys: pytest.CaptureFixture[str], term: Terminal) -> None:
    run("recovery", "new")
    assert len(rec.combine_strings(shares_from(capsys.readouterr().out)[:2]).seed) == 32


def test_cli_new_with_dice(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("123456" * 10 + "\n"))
    assert run("recovery", "new", "--bytes", "16", "--dice", "--rolls-stdin") == 0
    cap = capsys.readouterr()
    assert len(shares_from(cap.out)) == 3 and "SHA-512" in cap.err


def test_cli_new_dice_too_few_rolls_and_prompt_rules(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("1234\n"))
    with pytest.raises(rec.RecoveryError, match="almeno"):
        run("recovery", "new", "--dice", "--rolls-stdin")
    monkeypatch.setattr("sys.stdin", io.StringIO("1234\n"))
    with pytest.raises(rec.RecoveryError, match="stdin non interattivo"):  # senza --rolls-stdin: mai da stdin
        run("recovery", "new", "--dice")


def test_cli_param_errors(term: Terminal) -> None:
    with pytest.raises(rec.RecoveryError):
        run("recovery", "new", "-k", "5", "-n", "3")
    with pytest.raises(rec.RecoveryError, match="identificativo"):
        run("recovery", "new", "--identifier", "xyz")
    with pytest.raises(SystemExit):
        run("recovery", "new", "--bytes", "17")


def test_cli_split_hex_and_combine_interactive(capsys: pytest.CaptureFixture[str], term: Terminal) -> None:
    secret = "00112233445566778899aabbccddeeff"
    term.answers += ["si", secret, secret]
    assert run("recovery", "split", "-k", "3", "-n", "4", "--identifier", "acde") == 0
    shares = shares_from(capsys.readouterr().out)
    assert "Segreto esadecimale da dividere: " in term.prompts and "Conferma segreto: " in term.prompts
    term.answers += [shares[3], shares[0], shares[2]]
    assert run("recovery", "combine", "--allow-non-tty") == 0
    cap = capsys.readouterr()
    assert f"Esadecimale: {secret}" in cap.out and "appunti" in cap.err
    assert term.prompts[-3:] == ["Quota 1: ", "Quota 2: ", "Quota 3: "]
    assert "Soglia 3" in cap.err


def test_cli_split_hex_mismatch_wrong_size_and_non_hex(term: Terminal) -> None:
    term.answers += ["00" * 16, "11" * 16]
    with pytest.raises(rec.RecoveryError, match="non coincidono"):
        run("recovery", "split", "--accept-user-secret")
    term.answers += ["00" * 15, "00" * 15]
    with pytest.raises(rec.RecoveryError, match="16, 20, 24, 28, 32, 64"):
        run("recovery", "split", "--accept-user-secret")
    term.answers += ["zz" * 16, "zz" * 16]
    with pytest.raises(rec.RecoveryError, match="esadecimale"):
        run("recovery", "split", "--accept-user-secret")


def test_cli_split_passphrase_roundtrip_and_hex_override(capsys: pytest.CaptureFixture[str], term: Terminal) -> None:
    pw = "correct horse battery staple - è"
    term.answers += [pw, pw]
    assert run("recovery", "split", "--passphrase", "-n", "3") == 0
    shares = shares_from(capsys.readouterr().out)
    term.answers += [shares[2], shares[1]]
    assert run("recovery", "combine", "--allow-non-tty") == 0
    out = capsys.readouterr().out
    assert f"Passphrase: {pw}" in out and "Esadecimale" not in out
    term.answers += [shares[0], shares[1]]
    assert run("recovery", "combine", "--allow-non-tty", "--hex") == 0
    out = capsys.readouterr().out
    assert "Esadecimale: 4b50" in out and pw not in out


def test_cli_split_passphrase_errors(term: Terminal) -> None:
    term.answers += ["x" * 62, "x" * 62]
    with pytest.raises(rec.RecoveryError, match="troppo lunga"):
        run("recovery", "split", "--passphrase")
    term.answers += ["abc", "abd"]
    with pytest.raises(rec.RecoveryError, match="non coincidono"):
        run("recovery", "split", "--passphrase")


def test_cli_split_stdin_requires_explicit_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("00" * 16 + "\n"))
    with pytest.raises(rec.RecoveryError, match="stdin non interattivo"):
        run("recovery", "split")
    monkeypatch.setattr("sys.stdin", io.StringIO("00" * 16 + "\n"))
    with pytest.raises(rec.RecoveryError, match="--accept-user-secret"):  # AUD-5: serve la conferma esplicita
        run("recovery", "split", "--passphrase-stdin")
    monkeypatch.setattr("sys.stdin", io.StringIO("00" * 16 + "\n"))
    assert run("recovery", "split", "--passphrase-stdin", "--accept-user-secret") == 0


def test_cli_split_user_secret_warning_and_confirmation(capsys: pytest.CaptureFixture[str], term: Terminal) -> None:
    """AUD-5: il segreto esadecimale fornito dall'utente richiede un avviso forte e una conferma esplicita."""
    term.answers += ["no"]
    with pytest.raises(rec.RecoveryError, match="annullato"):
        run("recovery", "split")
    err = capsys.readouterr().err
    assert "ATTENZIONE" in err and "dizionario offline" in err and "recovery new" in err
    assert term.prompts == [term.prompts[0]] and "si" in term.prompts[0]  # nessun segreto chiesto prima del si
    term.answers += ["sì", "ab" * 16, "ab" * 16]
    assert run("recovery", "split") == 0
    assert "ATTENZIONE" in capsys.readouterr().err
    term.answers += ["ab" * 16, "ab" * 16]
    assert run("recovery", "split", "--accept-user-secret") == 0  # flag esplicito: avviso, nessuna domanda
    cap = capsys.readouterr()
    assert "ATTENZIONE" in cap.err and "ab" * 16 not in cap.err


def test_cli_combine_refuses_non_tty_stdout(term: Terminal) -> None:
    with pytest.raises(rec.RecoveryError, match="stdout non e' un terminale"):
        run("recovery", "combine")


def test_cli_combine_glyph_input_and_bad_share_retry(capsys: pytest.CaptureFixture[str], term: Terminal) -> None:
    seed = bytes.fromhex("ab" * 16)
    shares = [s.encode() for s in rec.split_secret(seed, 2, 3)]
    term.answers += [kg.to_glyphs(shares[0]), _corrupt(shares[1], 20), rec.groups4(kg.to_glyphs(shares[1]))]
    assert run("recovery", "combine", "--allow-non-tty") == 0
    cap = capsys.readouterr()
    assert "ab" * 16 in cap.out and "Quota non valida" in cap.err and "checksum" in cap.err


def test_cli_combine_bad_share_error_without_tty_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    shares = [s.encode() for s in rec.split_secret(bytes(16), 2, 3)]
    bad = _corrupt(shares[0], 20)
    monkeypatch.setattr("sys.stdin", io.StringIO(bad + "\n" + shares[1] + "\n"))
    with pytest.raises(rec.RecoveryError, match="quota 1: .*checksum non valida"):
        run("recovery", "combine", "--allow-non-tty", "--shares-stdin")


def test_cli_combine_shares_stdin_ok(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    shares = [s.encode() for s in rec.split_secret(bytes(range(16)), 2, 3)]
    monkeypatch.setattr("sys.stdin", io.StringIO(shares[2] + "\n" + shares[0] + "\n"))
    assert run("recovery", "combine", "--allow-non-tty", "--shares-stdin") == 0
    assert bytes(range(16)).hex() in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.StringIO(shares[2] + "\n"))
    with pytest.raises(rec.RecoveryError, match="fine dell'input"):
        run("recovery", "combine", "--allow-non-tty", "--shares-stdin")


@posix_only
def test_cli_combine_shares_file_permissions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    seed = bytes(range(32))
    shares = [s.encode() for s in rec.split_secret(seed, 2, 3)]
    f = tmp_path / "quote.txt"
    f.write_text("# quote\n" + shares[0] + "\n\n" + kg.to_glyphs(shares[2]) + "\n", encoding="utf-8")
    f.chmod(0o644)
    with pytest.raises(rec.RecoveryError, match="accessibile ad altri utenti"):
        run("recovery", "combine", "--allow-non-tty", "--shares-file", str(f))
    f.chmod(0o600)
    assert run("recovery", "combine", "--allow-non-tty", "--shares-file", str(f)) == 0
    assert seed.hex() in capsys.readouterr().out
    with pytest.raises(rec.RecoveryError, match="impossibile leggere"):
        run("recovery", "combine", "--allow-non-tty", "--shares-file", str(tmp_path / "manca.txt"))


@posix_only
def test_cli_combine_file_reports_which_share_is_bad(tmp_path: Path) -> None:
    shares = [s.encode() for s in rec.split_secret(bytes(16), 2, 3)]
    f = tmp_path / "q.txt"
    f.write_text(shares[0] + "\n" + _corrupt(shares[1], 22) + "\n", encoding="utf-8")
    f.chmod(0o600)
    with pytest.raises(rec.RecoveryError) as ei:
        run("recovery", "combine", "--allow-non-tty", "--shares-file", str(f))
    msg = str(ei.value)
    assert "quota 2:" in msg and "checksum non valida" in msg and "carattere 23 sospetto" in msg
    assert shares[1] not in msg  # AUD-3: la quota corretta non e' mai ristampata
    f.write_text(shares[0] + "\n", encoding="utf-8")
    with pytest.raises(rec.RecoveryError, match="insufficienti"):
        run("recovery", "combine", "--allow-non-tty", "--shares-file", str(f))


@posix_only
def test_cli_print_option(tmp_path: Path, capsys: pytest.CaptureFixture[str], term: Terminal) -> None:
    out = tmp_path / "stampa"
    assert run("recovery", "new", "-n", "3", "--print", str(out)) == 0
    assert "Pagine stampabili" in capsys.readouterr().out
    files = sorted(out.iterdir())
    assert len(files) == 3 and all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in files)


# --------------------------------------------------------------------------------------
# recovery check
# --------------------------------------------------------------------------------------
def _split(k: int, n: int, seed: bytes = bytes(range(32))) -> list[str]:
    return [sh.encode() for sh in rec.split_secret(seed, k, n, "test")]


def test_check_shares_ok_and_fingerprint_not_secret() -> None:
    seed = bytes(range(32))
    res = rec.check_shares(_split(3, 5, seed))
    assert (res.identifier, res.threshold, res.n_shares, res.subsets_checked) == ("test", 3, 5, 10)
    assert res.fingerprint == hashlib.sha256(seed).hexdigest()[:8] and seed.hex() not in res.fingerprint
    assert rec.check_shares(_split(2, 2)).subsets_checked == 1


def test_check_shares_caps_subsets() -> None:
    res = rec.check_shares(_split(5, 16))  # C(16,5) = 4368 > tetto
    assert res.subsets_checked == rec.CHECK_MAX_SUBSETS


def test_check_shares_detects_problems() -> None:
    shares = _split(3, 5)
    with pytest.raises(rec.RecoveryError, match="quote insufficienti"):
        rec.check_shares(shares[:2])
    with pytest.raises(rec.RecoveryError, match="duplicata"):
        rec.check_shares([*shares[:3], shares[0]])
    other = rec.split_secret(bytes(32), 3, 5, "altr")
    with pytest.raises(rec.RecoveryError, match="identificativo"):
        rec.check_shares([*shares[:3], other[3].encode()])
    with pytest.raises(rec.RecoveryError, match="quota 2"):
        rec.check_shares([shares[0], shares[1][:-1] + ("q" if shares[1][-1] != "q" else "p"), shares[2]])
    with pytest.raises(rec.RecoveryError, match="nessuna"):
        rec.check_shares([])
    # quota extra valida (checksum corretta) ma di un altro polinomio con stesso id/soglia/indice libero
    forged = rec.split_secret(bytes(range(1, 33)), 3, 5, "test")
    with pytest.raises(rec.RecoveryError, match="non e' coerente"):
        rec.check_shares([*shares[:3], forged[3].encode()])
    with pytest.raises(rec.RecoveryError, match="segreto non diviso"):
        rec.check_shares([rec.Share(0, "test", "s", tuple(rec.seed_to_symbols(bytes(16)))).encode()])


def test_cli_check_file_output_has_no_secret(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    seed = bytes(range(32))
    f = tmp_path / "quote.txt"
    f.write_text("\n".join(_split(2, 3, seed)) + "\n", encoding="utf-8")
    f.chmod(0o600)
    assert run("recovery", "check", "--shares-file", str(f)) == 0  # niente tty richiesto: non mostra il segreto
    out = capsys.readouterr().out
    assert "OK: quote coerenti (identificatore test, soglia 2, 3 quote)" in out
    assert hashlib.sha256(seed).hexdigest()[:8] in out and "fingerprint" in out
    assert seed.hex() not in out and "3 mesi" in out


def test_cli_check_stdin_reads_extra_shares_until_eof(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    shares = _split(2, 4)
    monkeypatch.setattr("sys.stdin", io.StringIO("\n".join(shares) + "\n"))
    assert run("recovery", "check", "--shares-stdin") == 0
    assert "4 quote" in capsys.readouterr().out


def test_cli_check_interactive_blank_line_ends(term: Terminal, capsys: pytest.CaptureFixture[str]) -> None:
    shares = _split(2, 3)
    term.answers = [shares[0], shares[1], shares[2], ""]
    assert run("recovery", "check") == 0
    assert "3 quote" in capsys.readouterr().out
    term.answers = [shares[0], shares[1], ""]
    assert run("recovery", "check") == 0
    assert "2 quote" in capsys.readouterr().out
    term.answers = [shares[0], shares[2], shares[2], ""]
    with pytest.raises(rec.RecoveryError, match="duplicata"):
        run("recovery", "check")


# --------------------------------------------------------------------------------------
# AUD-3: la quota (o la sua correzione) non finisce mai nei messaggi d'errore
# --------------------------------------------------------------------------------------
def test_aud3_error_text_has_position_only() -> None:
    good = V["3"]["share_a"]
    bad = _corrupt(good, 10)
    with pytest.raises(rec.Codex32Error) as ei:
        rec.parse_share(bad)
    assert "carattere 11 sospetto" in str(ei.value)
    _assert_no_share_leak(str(ei.value), good, bad)
    assert all(good[3:].lower() not in s for s in ei.value.suggestions)


def test_aud3_combine_strings_message_has_no_share() -> None:
    good = V["3"]["share_a"]
    bad = _corrupt(good, 10)
    with pytest.raises(rec.RecoveryError) as ei:
        rec.combine_strings([bad, V["3"]["share_c"]])
    assert "quota 1" in str(ei.value) and "carattere 11 sospetto" in str(ei.value)
    _assert_no_share_leak(str(ei.value), good, bad)
