#!/usr/bin/env python3
"""Genera ``kryptogram/data/wordlist.txt``: 8192 parole inventate, pronunciabili, deterministiche.

Regole (controllate dai test):
- esattamente 8192 parole (2**13: ogni parola vale esattamente 13 bit), tutte diverse;
- 4..8 lettere ASCII minuscole, sillabe aperte consonante+vocale in stile italiano; le consonanti usate hanno
  ciascuna un glifo distinto in ``kryptogram.alphabet`` (niente h/k/q/v/w/x/y/j, che condividono glifi con altre
  lettere);
- distanza di Damerau-Levenshtein tra due parole qualsiasi >= 2 (un errore di battitura non produce un'altra
  parola valida);
- ordine alfabetico: la posizione nel file e' l'indice della parola;
- generazione deterministica: PRNG a contatore SHA-256 con seed fisso (nessuna dipendenza dalla versione di Python).

Uso: ``python scripts/make_wordlist.py`` (riscrive il file) oppure ``--check`` (verifica senza scrivere).
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from collections.abc import Iterator
from pathlib import Path

SEED = b"KryptoGram-wordlist-v1"
WORD_COUNT = 8192
CONSONANTS = "bcdfglmnprstz"
VOWELS = "aeiou"
SYLLABLES = [c + v for c in CONSONANTS for v in VOWELS]
# (numero di sillabe, peso su 100): 4, 6 o 8 lettere
SYLLABLE_WEIGHTS = ((2, 5), (3, 70), (4, 25))
DEFAULT_OUTPUT = Path(__file__).resolve().parent.parent / "kryptogram" / "data" / "wordlist.txt"


def _stream(seed: bytes) -> Iterator[int]:
    """Flusso deterministico di interi a 32 bit (SHA-256 in modalita' contatore)."""
    counter = 0
    while True:
        block = hashlib.sha256(seed + counter.to_bytes(8, "big")).digest()
        for i in range(0, 32, 4):
            yield int.from_bytes(block[i : i + 4], "big")
        counter += 1


def _pick(stream: Iterator[int], n: int) -> int:
    """Intero uniforme in [0, n) per rifiuto (n <= 2**32)."""
    limit = (1 << 32) - ((1 << 32) % n)
    while True:
        value = next(stream)
        if value < limit:
            return value % n


def _variants(word: str) -> set[str]:
    """La parola e tutte le sue cancellazioni di un carattere: due parole a distanza <= 1 ne condividono una."""
    return {word, *(word[:i] + word[i + 1 :] for i in range(len(word)))}


def _swaps(word: str) -> Iterator[str]:
    for i in range(len(word) - 1):
        if word[i] != word[i + 1]:
            yield word[:i] + word[i + 1] + word[i] + word[i + 2 :]


def generate_wordlist(seed: bytes = SEED, count: int = WORD_COUNT) -> list[str]:
    """Restituisce ``count`` parole ordinate alfabeticamente (distanza di edit >= 2 tra tutte le coppie)."""
    stream = _stream(seed)
    total = sum(w for _, w in SYLLABLE_WEIGHTS)
    words: set[str] = set()
    index: set[str] = set()  # unione delle varianti delle parole accettate
    while len(words) < count:
        roll = _pick(stream, total)
        n_syll = SYLLABLE_WEIGHTS[-1][0]
        for syll, weight in SYLLABLE_WEIGHTS:
            if roll < weight:
                n_syll = syll
                break
            roll -= weight
        cand = "".join(SYLLABLES[_pick(stream, len(SYLLABLES))] for _ in range(n_syll))
        if cand in words or _variants(cand) & index or any(s in words for s in _swaps(cand)):
            continue
        words.add(cand)
        index |= _variants(cand)
    return sorted(words)


def render(words: list[str]) -> bytes:
    return ("\n".join(words) + "\n").encode("ascii")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Genera kryptogram/data/wordlist.txt (deterministico)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT, help="File di output")
    parser.add_argument("--check", action="store_true", help="Verifica che il file sia identico, senza scrivere")
    args = parser.parse_args(argv)
    data = render(generate_wordlist())
    if args.check:
        if not args.out.is_file() or args.out.read_bytes() != data:
            print(f"DIFFERENTE: {args.out} non coincide con l'output deterministico", file=sys.stderr)
            return 1
        print(f"OK: {args.out} identico ({len(data)} byte, sha256 {hashlib.sha256(data).hexdigest()})")
        return 0
    args.out.write_bytes(data)
    print(f"Scritto {args.out}: {WORD_COUNT} parole, sha256 {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
