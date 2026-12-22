#!/usr/bin/env python3
"""KryptoGram: armatura kg32 (bech32m con alfabeto di glifi) e Sigillo visivo.

Questo modulo e' uno strato di PRESENTAZIONE sopra la crittografia vera (NXS3):
non cifra nulla e non aggiunge riservatezza. Fornisce

* **kg32**: armatura testuale di byte con checksum bech32m (BIP-350), righe numerate da al massimo
  90 caratteri, riga finale di integrita'; alfabeto di 32 glifi oppure ASCII (bech32m puro, 1:1).
* **Sigillo KryptoGram**: impronta visiva di una chiave (randomart "drunken bishop" come OpenSSH,
  nome pronunciabile, impronta kg32 a gruppi di 4).

Specifica normativa: ``docs/spec-kg32.md``.

Nota: l'alfabeto fonetico di ``kryptogram.alphabet`` resta una notazione (monoalfabetica); la sicurezza viene
solo da NXS3. Qui i glifi sono un modo di *scrivere* byte gia' protetti.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import math
import os
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------------------
# bech32 / bech32m (BIP-173, BIP-350)
# --------------------------------------------------------------------------------------
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
MAX_LEN = 90
CHECKSUM_LEN = 6

# Alfabeto di 32 glifi: GLYPHS[i] corrisponde a CHARSET[i] (mappa 1:1). Vedi docs/spec-kg32.md.
GLYPHS = "⊕∿⊙∪⌁∆ƒ⅁⊥⌯⋔⋒⌐⌿≈↑⊞◊⋐≥⇒∴∞⋈∮⌂⌘∂∑∃∝∅"

_GLYPH_TO_CHAR = dict(zip(GLYPHS, CHARSET, strict=True))
_CHAR_TO_GLYPH = {c: g for g, c in _GLYPH_TO_CHAR.items()}
_CHAR_VALUE = {c: i for i, c in enumerate(CHARSET)}

SEPARATOR = "1"


class Bech32Error(ValueError):
    """Stringa bech32/bech32m non valida."""


def polymod(values: list[int]) -> int:
    """Polymod BIP-173/BIP-350 (BCH sul campo GF(32))."""
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GEN[i]
    return chk


def hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def create_checksum(hrp: str, data: list[int], const: int = BECH32M_CONST) -> list[int]:
    mod = polymod([*hrp_expand(hrp), *data, 0, 0, 0, 0, 0, 0]) ^ const
    return [(mod >> 5 * (5 - i)) & 31 for i in range(CHECKSUM_LEN)]


def verify_checksum(hrp: str, data: list[int], const: int = BECH32M_CONST) -> bool:
    return polymod([*hrp_expand(hrp), *data]) == const


def bech_encode(hrp: str, data: list[int], const: int = BECH32M_CONST) -> str:
    """Codifica bech32m (const=BECH32M_CONST) o bech32 (const=BECH32_CONST); HRP in minuscolo."""
    if not hrp or any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise Bech32Error("HRP vuoto o con caratteri fuori intervallo")
    if hrp != hrp.lower():
        raise Bech32Error("HRP deve essere minuscolo")
    if any(not 0 <= d < 32 for d in data):
        raise Bech32Error("simbolo dati fuori intervallo")
    out = hrp + SEPARATOR + "".join(CHARSET[d] for d in [*data, *create_checksum(hrp, data, const)])
    if len(out) > MAX_LEN:
        raise Bech32Error(f"stringa troppo lunga ({len(out)} > {MAX_LEN})")
    return out


def bech_decode(text: str, const: int = BECH32M_CONST, max_len: int = MAX_LEN) -> tuple[str, list[int]]:
    """Decodifica bech32m (default) validando checksum. Restituisce (hrp, simboli senza checksum)."""
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        raise Bech32Error("carattere fuori intervallo")
    if text != text.lower() and text != text.upper():
        raise Bech32Error("maiuscole e minuscole miste")
    text = text.lower()
    if len(text) > max_len:
        raise Bech32Error("stringa troppo lunga")
    pos = text.rfind(SEPARATOR)
    if pos < 1:
        raise Bech32Error("separatore assente o HRP vuoto")
    if pos + 1 + CHECKSUM_LEN > len(text):
        raise Bech32Error("checksum troppo corto")
    hrp = text[:pos]
    try:
        data = [_CHAR_VALUE[c] for c in text[pos + 1 :]]
    except KeyError:
        raise Bech32Error("carattere dati non valido") from None
    if not verify_checksum(hrp, data, const):
        raise Bech32Error("checksum non valida")
    return hrp, data[:-CHECKSUM_LEN]


def convertbits(data: bytes | list[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    """Conversione di gruppi di bit (come BIP-173). Con pad=False rifiuta padding non valido."""
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise Bech32Error("valore fuori intervallo")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise Bech32Error("padding non valido")
    return ret


# --------------------------------------------------------------------------------------
# Alfabeto glifi
# --------------------------------------------------------------------------------------
def _check_glyph_table() -> None:
    if len(GLYPHS) != 32 or len(set(GLYPHS)) != 32:
        raise RuntimeError("la tavola dei glifi deve avere 32 simboli distinti")
    for g in GLYPHS:
        if g.isspace() or unicodedata.combining(g) or unicodedata.normalize("NFKC", g) != g or g.isascii():
            raise RuntimeError(f"glifo non ammesso: U+{ord(g):04X}")


_check_glyph_table()


def to_glyphs(ascii_text: str) -> str:
    """Converte i simboli dati bech32 (dopo il separatore) in glifi; HRP e separatore restano ASCII."""
    pos = ascii_text.rfind(SEPARATOR)
    return ascii_text[: pos + 1] + "".join(_CHAR_TO_GLYPH[c] for c in ascii_text[pos + 1 :])


def to_ascii(text: str) -> str:
    """Converte una riga kg32 (glifi o ASCII) in bech32m ASCII. Rifiuta le miscele glifi/ASCII."""
    pos = text.rfind(SEPARATOR)
    if pos < 1:
        raise Bech32Error("separatore assente o HRP vuoto")
    tail = text[pos + 1 :]
    n_glyph = sum(1 for c in tail if c in _GLYPH_TO_CHAR)
    if n_glyph == 0:
        return text
    if n_glyph != len(tail):
        raise Bech32Error("miscela di glifi e caratteri ASCII nei dati")
    return text[: pos + 1] + "".join(_GLYPH_TO_CHAR[c] for c in tail)


# --------------------------------------------------------------------------------------
# Armatura kg32
# --------------------------------------------------------------------------------------
KINDS = {"env": "kgenv", "pk": "kgpk", "share": "kgsh"}
_HRP_TO_KIND = {v: k for k, v in KINDS.items()}
LINE_BYTES = 40  # 320 bit = 64 simboli esatti: nessun padding tranne l'ultima riga
MAX_LINES = 999_999
INTEGRITY_BYTES = 16
MAX_ARMOR_PAYLOAD = 8 * 1024 * 1024  # stesso limite di `cli._KG32_ARMOR_LIMIT`: l'armatura lavora in memoria
MAX_ARMOR_LINES = -(-MAX_ARMOR_PAYLOAD // LINE_BYTES) + 1  # righe dati + riga di integrita'
# Massimo teorico di byte UTF-8 per riga: HRP kgenv999999of999999 + separatore + (64 dati + 6 checksum) glifi da
# 3 byte + a capo CRLF.
_MAX_LINE_UTF8 = 19 + 1 + 70 * 3 + 2
MAX_ARMOR_BYTES = MAX_ARMOR_LINES * _MAX_LINE_UTF8
MAX_SUGGESTED_LINES = 3  # solo le prime righe errate ricevono la ricerca (costosa) di una correzione
_MAX_DESCRIBED_PROBLEMS = 10  # il messaggio di ArmorError elenca al massimo queste righe (``problems`` le ha tutte)
_HRP_RE = re.compile(r"^(kgenv|kgpk|kgsh)(?:([1-9][0-9]{0,5})of([1-9][0-9]{0,5})|(sum))$")


class ArmorError(ValueError):
    """Armatura non valida; ``problems`` elenca ogni riga sbagliata con eventuale correzione."""

    def __init__(self, problems: list[LineProblem]) -> None:
        self.problems = problems
        text = "; ".join(p.describe() for p in problems[:_MAX_DESCRIBED_PROBLEMS])
        if len(problems) > _MAX_DESCRIBED_PROBLEMS:
            text += f"; ... e altri {len(problems) - _MAX_DESCRIBED_PROBLEMS} problemi"
        super().__init__(text)


@dataclass(frozen=True)
class LineProblem:
    line_no: int  # numero di riga nel testo (1-based), 0 se riguarda l'insieme
    message: str
    suggestions: tuple[str, ...] = field(default=())

    def describe(self) -> str:
        where = f"riga {self.line_no}" if self.line_no else "armatura"
        out = f"{where}: {self.message}"
        if self.suggestions:
            out += " [correzione suggerita: " + " | ".join(self.suggestions) + "]"
        return out


def payload_digest(payload: bytes) -> bytes:
    """BLAKE2b-256 troncato a 16 byte della riga di integrita'."""
    return hashlib.blake2b(payload, digest_size=32).digest()[:INTEGRITY_BYTES]


def armor_lines(payload: bytes, kind: str, ascii_mode: bool = False) -> list[str]:
    """Armatura kg32: righe ``kgenvIofN1...`` piu' riga finale ``kgenvsum1...``."""
    if kind not in KINDS:
        raise ValueError(f"tipo sconosciuto: {kind!r} (ammessi: {', '.join(KINDS)})")
    base = KINDS[kind]
    n = max(1, math.ceil(len(payload) / LINE_BYTES))
    if n > MAX_LINES:
        raise ValueError("payload troppo grande per l'armatura kg32")
    lines = []
    for i in range(n):
        chunk = payload[i * LINE_BYTES : (i + 1) * LINE_BYTES]
        lines.append(bech_encode(f"{base}{i + 1}of{n}", convertbits(chunk, 8, 5, True)))
    lines.append(bech_encode(f"{base}sum", convertbits(payload_digest(payload), 8, 5, True)))
    return lines if ascii_mode else [to_glyphs(x) for x in lines]


def armor(payload: bytes, kind: str, ascii_mode: bool = False) -> str:
    return "\n".join(armor_lines(payload, kind, ascii_mode)) + "\n"


def _correct_line(line: str) -> list[str]:
    """Prova correzioni di un solo simbolo (sostituzione) o di uno scambio adiacente nei dati."""
    pos = line.rfind(SEPARATOR)
    if pos < 1 or len(line) > MAX_LEN:
        return []
    hrp = line[:pos].lower()
    if _HRP_RE.match(hrp) is None:
        return []
    secret_kind = hrp.startswith("kgsh")
    tail = line[pos + 1 :]
    glyph_mode = any(c in _GLYPH_TO_CHAR for c in tail)
    syms: list[int | None] = []
    for c in tail:
        if c in _GLYPH_TO_CHAR:
            syms.append(_CHAR_VALUE[_GLYPH_TO_CHAR[c]])
        else:
            syms.append(_CHAR_VALUE.get(c.lower()))
    if len(syms) < CHECKSUM_LEN:
        return []
    prefix = hrp_expand(hrp)

    def show(v: int) -> str:
        return GLYPHS[v] if glyph_mode else CHARSET[v]

    found: list[str] = []
    unknown = [i for i, s in enumerate(syms) if s is None]
    if len(unknown) <= 1:
        for i in range(len(syms)):
            if unknown and i != unknown[0]:
                continue
            for v in range(32):
                if syms[i] == v:
                    continue
                cand = [*syms[:i], v, *syms[i + 1 :]]
                if polymod([*prefix, *(int(x) for x in cand if x is not None)]) == BECH32M_CONST:
                    if secret_kind:  # righe di quote: mai il carattere sostitutivo, solo la posizione
                        found.append(f"simbolo {i + 1} dopo il separatore sospetto")
                    else:
                        found.append(f"simbolo {i + 1} dopo il separatore: {tail[i]!r} -> {show(v)!r}")
    if not unknown:
        for i in range(len(syms) - 1):
            a, b = syms[i], syms[i + 1]
            if a is None or b is None or a == b:
                continue
            swapped = [*syms[:i], b, a, *syms[i + 2 :]]
            if polymod([*prefix, *(int(x) for x in swapped if x is not None)]) == BECH32M_CONST:
                if secret_kind:
                    found.append(f"simboli {i + 1} e {i + 2} forse scambiati")
                else:
                    pair = f"{tail[i]}{tail[i + 1]} -> {tail[i + 1]}{tail[i]}"
                    found.append(f"simboli {i + 1} e {i + 2} scambiati: {pair}")
    return found


def dearmor(text: str, max_lines: int = MAX_ARMOR_LINES) -> tuple[str, bytes]:
    """Decodifica un'armatura kg32 (glifi o ASCII). Restituisce (kind, payload).

    Valida ogni riga e riporta in ``ArmorError.problems`` tutte le righe sbagliate (con correzione
    suggerita se basta un simbolo, ma solo per le prime ``MAX_SUGGESTED_LINES``: la ricerca costa ~60 ms a riga);
    poi controlla indici, conteggio e riga di integrita'. Un'armatura con piu' di ``max_lines`` righe non vuote
    (o oltre ``MAX_ARMOR_BYTES`` caratteri) e' rifiutata subito, prima di qualsiasi decodifica (difesa DoS).
    """
    if len(text) > MAX_ARMOR_BYTES:
        raise ArmorError([LineProblem(0, "armatura troppo grande")])
    raw = [(i + 1, ln.strip()) for i, ln in enumerate(text.splitlines()) if ln.strip()]
    if not raw:
        raise ArmorError([LineProblem(0, "armatura vuota")])
    if len(raw) > max_lines:
        raise ArmorError([LineProblem(0, f"armatura troppo lunga ({len(raw)} righe, massimo {max_lines})")])
    problems: list[LineProblem] = []
    data_lines: dict[int, tuple[int, bytes]] = {}  # indice -> (riga testo, byte)
    kinds: set[str] = set()
    totals: set[int] = set()
    integrity: tuple[int, bytes] | None = None
    n_suggested = 0

    for line_no, line in raw:
        try:
            hrp, data = bech_decode(to_ascii(line))
        except Bech32Error as exc:
            suggestions: tuple[str, ...] = ()
            if n_suggested < MAX_SUGGESTED_LINES:
                n_suggested += 1
                suggestions = tuple(_correct_line(line))
            problems.append(LineProblem(line_no, str(exc), suggestions))
            continue
        m = _HRP_RE.match(hrp)
        if m is None:
            problems.append(LineProblem(line_no, f"HRP sconosciuto: {hrp!r}"))
            continue
        kinds.add(_HRP_TO_KIND[m.group(1)])
        try:
            body = bytes(convertbits(data, 5, 8, False))
        except Bech32Error as exc:
            problems.append(LineProblem(line_no, str(exc)))
            continue
        if m.group(4):
            if integrity is not None:
                problems.append(LineProblem(line_no, "seconda riga di integrita'"))
            integrity = (line_no, body)
            continue
        idx, total = int(m.group(2)), int(m.group(3))
        totals.add(total)
        if idx > total:
            problems.append(LineProblem(line_no, f"indice {idx} oltre il totale {total}"))
        elif idx in data_lines:
            problems.append(LineProblem(line_no, f"riga {idx} duplicata"))
        else:
            data_lines[idx] = (line_no, body)

    if len(kinds) > 1:
        problems.append(LineProblem(0, "tipi misti nell'armatura: " + ", ".join(sorted(kinds))))
    if len(totals) > 1:
        problems.append(LineProblem(0, "totali di righe discordanti: " + ", ".join(map(str, sorted(totals)))))
    if problems:
        raise ArmorError(problems)

    total = next(iter(totals)) if totals else 0
    if total == 0:
        raise ArmorError([LineProblem(0, "nessuna riga dati")])
    missing = [i for i in range(1, total + 1) if i not in data_lines]
    if missing:
        problems.append(LineProblem(0, "righe mancanti: " + ", ".join(map(str, missing))))
    for idx, (line_no, body) in data_lines.items():
        last = idx == total
        if (not last and len(body) != LINE_BYTES) or (last and len(body) > LINE_BYTES):
            problems.append(LineProblem(line_no, f"lunghezza dati non valida ({len(body)} byte)"))
    if integrity is None:
        problems.append(LineProblem(0, "riga di integrita' mancante (armatura troncata?)"))
    if problems:
        raise ArmorError(problems)

    payload = b"".join(data_lines[i][1] for i in range(1, total + 1))
    if integrity is None:  # gia' escluso sopra; ristretto per mypy
        raise ArmorError([LineProblem(0, "riga di integrita' mancante")])
    if integrity[1] != payload_digest(payload):
        msg = "riga di integrita' non corrisponde: payload alterato o incompleto"
        raise ArmorError([LineProblem(integrity[0], msg)])
    return next(iter(kinds)), payload


# --------------------------------------------------------------------------------------
# Sigillo KryptoGram
# --------------------------------------------------------------------------------------
SIGIL_CONTEXT = b"KRYPTOGRAM-SIGIL-v1\x00"
FIELD_X = 17
FIELD_Y = 9
ASCII_RAMP = " .o+=*BOX@%&#/^"  # 15 livelli come OpenSSH
GLYPH_RAMP = " ·∙◦•○◌◎◉●░▒▓█▦"  # 15 livelli, densita' crescente
ASCII_MARKS = ("S", "E")
GLYPH_MARKS = ("⌖", "✶")

# 64 sillabe CV: 16 consonanti x 4 vocali; indice = 4 * consonante + vocale (6 bit).
_SYL_CONS = ("b", "ch", "d", "f", "g", "k", "l", "m", "n", "p", "r", "s", "sh", "t", "v", "z")
_SYL_VOWELS = ("a", "e", "i", "o")
SYLLABLES = tuple(c + v for c in _SYL_CONS for v in _SYL_VOWELS)
if len(ASCII_RAMP) != 15 or len(GLYPH_RAMP) != 15 or len(set(SYLLABLES)) != 64:
    raise RuntimeError("tavole sigillo non valide")


def sigil_digest(key: bytes) -> bytes:
    """BLAKE2b-256(b"KRYPTOGRAM-SIGIL-v1\\x00" || key)."""
    if not key:
        raise ValueError("chiave vuota")
    return hashlib.blake2b(SIGIL_CONTEXT + key, digest_size=32).digest()


def drunken_bishop(digest: bytes) -> list[list[int]]:
    """Randomart 'drunken bishop' (Loss, Limmer, von Gernler) identico a OpenSSH.

    Restituisce ``grid[y][x]`` con valori 0..14 (visite), 15 = partenza, 16 = arrivo.
    """
    grid = [[0] * FIELD_X for _ in range(FIELD_Y)]
    x, y = FIELD_X // 2, FIELD_Y // 2
    for byte in digest:
        val = byte
        for _ in range(4):
            x += 1 if val & 1 else -1
            y += 1 if val & 2 else -1
            x = min(max(x, 0), FIELD_X - 1)
            y = min(max(y, 0), FIELD_Y - 1)
            if grid[y][x] < 14:
                grid[y][x] += 1
            val >>= 2
    grid[FIELD_Y // 2][FIELD_X // 2] = 15
    grid[y][x] = 16
    return grid


def _border(label: str) -> str:
    left = (FIELD_X - len(label)) // 2
    return "+" + "-" * left + label + "-" * (FIELD_X - left - len(label)) + "+"


def render_randomart(digest: bytes, ascii_mode: bool = False) -> str:
    ramp = ASCII_RAMP if ascii_mode else GLYPH_RAMP
    start, end = ASCII_MARKS if ascii_mode else GLYPH_MARKS
    symbols = [*ramp, start, end]
    rows = [_border("[KRYPTOGRAM]")]
    for row in drunken_bishop(digest):
        rows.append("|" + "".join(symbols[v] for v in row) + "|")
    rows.append(_border("[BLAKE2b-256]"))
    return "\n".join(rows)


def sigil_name(digest: bytes) -> str:
    """Nome pronunciabile: 4 sillabe CV = 24 bit. Aiuto rapido, NON una garanzia di identita'."""
    value = int.from_bytes(digest[:3], "big")
    return "-".join(SYLLABLES[(value >> shift) & 63] for shift in (18, 12, 6, 0))


def fingerprint_symbols(digest: bytes) -> str:
    """Impronta completa: 256 bit -> 52 simboli kg32 ASCII (2 bit di padding)."""
    return "".join(CHARSET[v] for v in convertbits(digest, 8, 5, True))


def fingerprint_groups(digest: bytes, glyphs: bool = False) -> str:
    """Impronta completa a gruppi di 4 simboli (13 gruppi)."""
    syms = fingerprint_symbols(digest)
    if glyphs:
        syms = "".join(_CHAR_TO_GLYPH[c] for c in syms)
    return " ".join(syms[i : i + 4] for i in range(0, len(syms), 4))


def fingerprint_string(digest: bytes) -> str:
    """Impronta con checksum bech32m (HRP ``kgfp``), copiabile e verificabile."""
    return bech_encode("kgfp", convertbits(digest, 8, 5, True))


def render_sigil(key: bytes, ascii_mode: bool = False) -> str:
    digest = sigil_digest(key)
    return "\n".join(
        [
            render_randomart(digest, ascii_mode),
            f"Nome: {sigil_name(digest)}  (24 bit: aiuto rapido, non una garanzia)",
            f"Impronta: {fingerprint_groups(digest, glyphs=not ascii_mode)}",
        ]
    )


# --------------------------------------------------------------------------------------
# Estrazione chiave firmatario da busta NXS3 (parsing dell'header per specifica, sola lettura)
# --------------------------------------------------------------------------------------
_NXS3_MAGIC = b"NXS3"
_NXS3_HEADER_LEN = 56
_FLAG_SIGNED = 0x01
_FLAG_FIDO2 = 0x02


def _b64url_decode(text: str) -> bytes:
    clean = "".join(text.split())
    return base64.urlsafe_b64decode(clean + "=" * (-len(clean) % 4))


def signer_pk_from_envelope(data: bytes) -> bytes:
    """Estrae ``signer_pk`` (32 byte) da una busta NXS3 firmata, senza verificarla ne' decifrarla.

    Accetta binario, base64url (con o senza padding) o armatura kgenv. La chiave estratta NON e'
    autenticata da questa funzione: serve per mostrare il sigillo, la verifica resta in decrypt.
    """
    if not data.startswith(_NXS3_MAGIC):
        text = data.decode("utf-8", "replace").strip()
        try:
            data = dearmor(text)[1] if text.lower().startswith("kgenv") else _b64url_decode(text)
        except (ArmorError, ValueError) as exc:
            raise ValueError(f"busta non riconosciuta (ne' NXS3 binario, ne' base64url, ne' kgenv): {exc}") from None
    if len(data) < _NXS3_HEADER_LEN + 16 or not data.startswith(_NXS3_MAGIC) or data[4] != 3:
        raise ValueError("non e' una busta NXS3 valida")
    flags = data[5]
    if flags & ~(_FLAG_SIGNED | _FLAG_FIDO2):
        raise ValueError("flag riservati impostati")
    if not flags & _FLAG_SIGNED:
        raise ValueError("la busta non e' firmata: nessuna chiave del firmatario")
    if len(data) < _NXS3_HEADER_LEN + 32 + 16 + 64:
        raise ValueError("busta NXS3 firmata troppo corta")
    return data[_NXS3_HEADER_LEN : _NXS3_HEADER_LEN + 32]


# --------------------------------------------------------------------------------------
# Handler CLI
# --------------------------------------------------------------------------------------
def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def cmd_armor(args: argparse.Namespace) -> int:
    payload = Path(args.infile).read_bytes()
    text = armor(payload, args.kind, ascii_mode=bool(args.ascii))
    if args.kind == "share":
        _write_private(Path(args.outfile), text.encode("utf-8"))
    else:
        Path(args.outfile).write_bytes(text.encode("utf-8"))
    n_lines = text.count("\n")
    print(f"Armatura kg32 creata: {args.outfile} ({len(payload)} byte, {n_lines} righe incl. integrita')")
    return 0


def cmd_dearmor(args: argparse.Namespace) -> int:
    text = Path(args.infile).read_text(encoding="utf-8")
    kind, payload = dearmor(text)
    out = Path(args.outfile)
    if kind == "share":
        _write_private(out, payload)
    else:
        out.write_bytes(payload)
    print(f"Armatura valida (tipo {kind}): {args.outfile} ({len(payload)} byte)")
    return 0


def cmd_sigil(args: argparse.Namespace) -> int:
    if args.pubkey:
        hex_text = "".join(Path(args.pubkey).read_text(encoding="ascii").split())
        try:
            key = bytes.fromhex(hex_text.removeprefix("0x"))
        except ValueError:
            raise ValueError("il file della chiave pubblica non contiene esadecimale valido") from None
        if len(key) != 32:
            raise ValueError(f"chiave pubblica di {len(key)} byte invece di 32")
    else:
        key = signer_pk_from_envelope(Path(args.infile).read_bytes())
    print(render_sigil(key, ascii_mode=bool(args.ascii)))
    return 0


def register_cli(subparsers: Any) -> None:
    """Registra ``armor``, ``dearmor`` e ``sigil`` su un oggetto subparsers di argparse."""
    ar = subparsers.add_parser("armor", help="Armatura kg32 (bech32m a glifi) di un file binario")
    ar.add_argument("--in", dest="infile", required=True, help="File binario da armare")
    ar.add_argument("--out", dest="outfile", required=True, help="File di testo di uscita")
    ar.add_argument("--kind", required=True, choices=sorted(KINDS), help="env=busta, pk=chiave pubblica, share=quota")
    ar.add_argument("--ascii", action="store_true", help="Solo ASCII (bech32m puro, digitabile)")
    da = subparsers.add_parser("dearmor", help="Decodifica un'armatura kg32 (glifi o ASCII), verificando ogni riga")
    da.add_argument("--in", dest="infile", required=True, help="File di testo kg32")
    da.add_argument("--out", dest="outfile", required=True, help="File binario di uscita")
    sg = subparsers.add_parser("sigil", help="Sigillo KryptoGram: impronta visiva di una chiave pubblica")
    grp = sg.add_mutually_exclusive_group(required=True)
    grp.add_argument("--pubkey", help="File con la chiave pubblica Ed25519 in esadecimale (32 byte)")
    grp.add_argument("--in", dest="infile", help="Busta NXS3 firmata: usa la chiave del firmatario")
    sg.add_argument("--ascii", action="store_true", help="Randomart e impronta solo ASCII")
    ar.set_defaults(func=cmd_armor)
    da.set_defaults(func=cmd_dearmor)
    sg.set_defaults(func=cmd_sigil)


COMMANDS = {"armor": cmd_armor, "dearmor": cmd_dearmor, "sigil": cmd_sigil}
