#!/usr/bin/env python3
"""KryptoGram: Core Phonetic Library & Glyph Transliteration Engine.

Implementa la mappatura fonetica bidirezionale tra lingua naturale (italiano)
e l'alfabeto simbolico KryptoGram, con gestione di digrammi, vocali, numeri
e delimitatori di blocco.

Nota: la traslitterazione (anche con alfabeto dinamico a chiave) e' una notazione visiva /
offuscamento, NON offre riservatezza crittografica. Per cifrare usare kryptogram.crypto (formato KryptoGram NXS3).
"""

from __future__ import annotations

import re
import unicodedata

# Tavola fonetica ufficiale KryptoGram
# Vocali
VOWEL_MAP = {
    "a": "⊕",
    "e": "≋",
    "i": "∿",
    "o": "⊙",
    "u": "∪",
    "à": "⊕",
    "è": "≋",
    "é": "≋",
    "ì": "∿",
    "ò": "⊙",
    "ù": "∪",
}

# Consonanti e digrammi
CONSONANT_MAP = {
    "b": "⊓",
    "c": "⌁",
    "d": "∆",
    "f": "ƒ",
    "g": "⅁",
    "h": "⊥",
    "j": "⌇",
    "k": "⌁",
    "l": "⌯",
    "m": "⋔",
    "n": "⋒",
    "p": "⌐",
    "q": "⌁∪",
    "r": "⌿",
    "s": "≈",
    "t": "⊥",
    "v": "⌿",
    "w": "∪∪",
    "x": "⌁≈",
    "y": "∿",
    "z": "↑",
}

# Digrammi fonetici prioritari italiani
DIGRAPH_MAP = {
    "ch": "⌁",
    "gh": "⅁",
    "gn": "⅁⋒",
    "gl": "⌯∿",
    "gli": "⌯∿",
    "sc": "≈⌁",
    "sci": "≈∿",
    "ce": "⌁≋",
    "ci": "⌁∿",
    "ge": "⅁≋",
    "gi": "⅁∿",
    "qu": "⌁∪",
}

# Simboli speciali e punteggiatura
PUNCTUATION_MAP = {
    ".": "∴",
    ",": ",",
    ";": ";",
    ":": ":",
    "!": "!",
    "?": "?",
    "-": "-",
    "(": "(",
    ")": ")",
    "[": "⟦",
    "]": "⟧",
    ">=": "≥",
    "<=": "≤",
    "=>": "⇒",
}

# Tavola inversa per decodifica
REVERSE_GLYPH_MAP = {
    "⊕": "a",
    "∧": "a",  # variante maiuscola/iniziale
    "≋": "e",
    "∿": "i",
    "⊙": "o",
    "∪": "u",
    "⊓": "b",
    "⌁": "c",
    "∆": "d",
    "ƒ": "f",
    "⅁": "g",
    "⊥": "t",
    "⌇": "j",
    "⌯": "l",
    "⋔": "m",
    "⋒": "n",
    "⌐": "p",
    "⌿": "r",
    "≈": "s",
    "↑": "z",
    "∴": ".",
    "⇒": " allora ",
}


# Pool geometrico per la permutazione dinamica con chiave (26 glifi unici)
DYNAMIC_GLYPH_POOL = [
    "⊕", "≋", "∿", "⊙", "∪", "⊓", "⌁", "∆", "ƒ", "⅁",
    "⊥", "⌇", "⌯", "⋔", "⋒", "⌐", "⌿", "≈", "↑", "⌖",
    "⊞", "◊", "∇", "⋐", "⋑", "⨁"
]
BASE_ALPHABET_CHARS = list("abcdefghijklmnopqrstuvwxyz")


def derive_dynamic_alphabet(seed_key: str) -> tuple[dict[str, str], dict[str, str]]:
    """Deriva un alfabeto fonetico permutato deterministicamente tramite HMAC-SHA256 e Fisher-Yates.

    Genera una permutazione dei 26 glifi geometrici (sostituzione monoalfabetica).
    ATTENZIONE: e' offuscamento, NON cifratura. Lo spazio delle chiavi (26!, ~88 bit teorici) non
    conta: una sostituzione monoalfabetica si rompe con l'analisi delle frequenze su pochi caratteri
    di testo, e la permutazione e' derivata da una chiave con una semplice HMAC-SHA256 (non e' una
    KDF lenta, quindi chiavi deboli sono indovinabili). Per la riservatezza usare la cifratura NXS3.
    """
    import hashlib
    import hmac

    glyphs = list(DYNAMIC_GLYPH_POOL)
    h = hmac.new(b"KRYPTEX_DYNAMIC_ALPHABET_V2_SALT", seed_key.encode("utf-8"), hashlib.sha256).digest()
    for i in range(len(glyphs) - 1, 0, -1):
        sub_hash = hashlib.sha256(h + bytes([i])).digest()
        val = int.from_bytes(sub_hash[:4], "big")
        j = val % (i + 1)
        glyphs[i], glyphs[j] = glyphs[j], glyphs[i]

    fwd: dict[str, str] = {BASE_ALPHABET_CHARS[idx]: glyphs[idx] for idx in range(len(BASE_ALPHABET_CHARS))}
    for acc, base in [("à", "a"), ("è", "e"), ("é", "e"), ("ì", "i"), ("ò", "o"), ("ù", "u")]:
        fwd[acc] = fwd[base]
    rev: dict[str, str] = {glyphs[idx]: str(BASE_ALPHABET_CHARS[idx]) for idx in range(len(BASE_ALPHABET_CHARS))}
    return fwd, rev


def normalize_text(text: str) -> str:
    """Normalizza il testo rimuovendo caratteri non standard ma preservando accenti base."""
    text = unicodedata.normalize("NFC", text)
    return text


def italian_to_glyphs(text: str, wrap_blocks: bool = True, alphabet_key: str | None = None) -> str:
    """Converte una stringa di testo italiano in glifi KryptoGram.

    Se alphabet_key è fornito, utilizza la permutazione dinamica generata con quella chiave.
    I numeri vengono racchiusi tra delimitatori numerici ⟪...⟫.
    Le entità o frasi principali possono essere racchiuse in blocchi ⟦...⟧.
    """
    if not text:
        return ""

    text = normalize_text(text)
    output = []
    i = 0
    n = len(text)

    # Modalità dinamica con chiave
    if alphabet_key:
        dyn_fwd, _ = derive_dynamic_alphabet(alphabet_key)
        while i < n:
            char = text[i]
            if char.isdigit():
                num_start = i
                while i < n and (text[i].isdigit() or text[i] in ".,"):
                    i += 1
                output.append(f"⟪{text[num_start:i]}⟫")
                continue
            if text[i : i + 2] in ("=>", ">=", "<="):
                op = text[i : i + 2]
                output.append("⇒" if op == "=>" else ("≥" if op == ">=" else "≤"))
                i += 2
                continue
            if char in " \t\n\r":
                output.append(char)
                i += 1
                continue
            if char in PUNCTUATION_MAP:
                output.append(PUNCTUATION_MAP[char])
                i += 1
                continue
            lower_char = char.lower()
            if lower_char in dyn_fwd:
                output.append(dyn_fwd[lower_char])
            else:
                output.append(char)
            i += 1
    else:
        # Modalità canonica standard
        while i < n:
            char = text[i]

            # Gestione cifre numeriche
            if char.isdigit():
                num_start = i
                while i < n and (text[i].isdigit() or text[i] in ".,"):
                    i += 1
                num_str = text[num_start:i]
                output.append(f"⟪{num_str}⟫")
                continue

            # Gestione frecce e operatori speciali
            if text[i : i + 2] == "=>":
                output.append("⇒")
                i += 2
                continue
            if text[i : i + 2] == ">=":
                output.append("≥")
                i += 2
                continue
            if text[i : i + 2] == "<=":
                output.append("≤")
                i += 2
                continue

            # Spazi e ritorni a capo
            if char in " \t\n\r":
                output.append(char)
                i += 1
                continue

            # Punteggiatura
            if char in PUNCTUATION_MAP:
                output.append(PUNCTUATION_MAP[char])
                i += 1
                continue

            # Verifica digrammi (2 o 3 caratteri)
            lower_sub3 = text[i : i + 3].lower()
            lower_sub2 = text[i : i + 2].lower()

            if len(lower_sub3) == 3 and lower_sub3 in DIGRAPH_MAP:
                output.append(DIGRAPH_MAP[lower_sub3])
                i += 3
                continue
            if len(lower_sub2) == 2 and lower_sub2 in DIGRAPH_MAP:
                output.append(DIGRAPH_MAP[lower_sub2])
                i += 2
                continue

            # Singolo carattere
            lower_char = char.lower()
            if lower_char in VOWEL_MAP:
                if char == "A" and (i == 0 or text[i - 1] in " \t\n⟦"):
                    output.append("∧")
                else:
                    output.append(VOWEL_MAP[lower_char])
            elif lower_char in CONSONANT_MAP:
                output.append(CONSONANT_MAP[lower_char])
            else:
                output.append(char)

            i += 1

    result = "".join(output)

    if wrap_blocks and not result.startswith("⟦") and len(result) > 0:
        if result.endswith("∴"):
            result = f"⟦{result[:-1].strip()}⟧∴"
        else:
            result = f"⟦{result.strip()}⟧"

    return result


def glyphs_to_italian(glyph_text: str, alphabet_key: str | None = None) -> str:
    """Decodifica testo in glifi KryptoGram in italiano approssimato/fonetico.

    Se alphabet_key è fornito, applica la permutazione inversa dinamica.
    """
    if not glyph_text:
        return ""

    output = []
    i = 0
    n = len(glyph_text)

    if alphabet_key:
        _, dyn_rev = derive_dynamic_alphabet(alphabet_key)
        while i < n:
            char = glyph_text[i]
            if char == "⟪":
                end_idx = glyph_text.find("⟫", i)
                if end_idx != -1:
                    output.append(glyph_text[i + 1 : end_idx])
                    i = end_idx + 1
                    continue
            if char in ("⟦", "⟧"):
                i += 1
                continue
            if char in dyn_rev:
                output.append(dyn_rev[char])
            elif char == "∴":
                output.append(".")
            elif char == "⇒":
                output.append(" allora ")
            else:
                output.append(char)
            i += 1
    else:
        while i < n:
            char = glyph_text[i]

            if char == "⟪":
                end_idx = glyph_text.find("⟫", i)
                if end_idx != -1:
                    output.append(glyph_text[i + 1 : end_idx])
                    i = end_idx + 1
                    continue

            if char in ("⟦", "⟧"):
                i += 1
                continue

            if char in REVERSE_GLYPH_MAP:
                output.append(REVERSE_GLYPH_MAP[char])
            else:
                output.append(char)

            i += 1

    decoded = "".join(output)
    decoded = re.sub(r" +", " ", decoded)
    return decoded.strip()


def validate_glyphs(glyph_text: str) -> tuple[bool, list[str]]:
    """Valida la sintassi di una stringa di glifi KryptoGram verificando la corretta chiusura dei blocchi."""
    errors = []
    stack = []

    for idx, c in enumerate(glyph_text):
        if c in ("⟦", "⟪"):
            stack.append((c, idx))
        elif c == "⟧":
            if not stack or stack[-1][0] != "⟦":
                errors.append(f"Blocco ⟧ non aperto alla posizione {idx}")
            else:
                stack.pop()
        elif c == "⟫":
            if not stack or stack[-1][0] != "⟪":
                errors.append(f"Blocco numerico ⟫ non aperto alla posizione {idx}")
            else:
                stack.pop()

    while stack:
        opener, idx = stack.pop()
        errors.append(f"Delimitatore '{opener}' alla posizione {idx} non chiuso")

    return len(errors) == 0, errors


if __name__ == "__main__":
    import sys
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sample = "Andrea conferma l'appuntamento per domani alle 18:30. Portare i documenti cifrati."
    print("Testo Originale:", sample)
    glyphs = italian_to_glyphs(sample, wrap_blocks=True)
    print("KryptoGram generato:", glyphs)
    valid, errs = validate_glyphs(glyphs)
    print("Validazione Sintassi:", "OK" if valid else f"ERRORI: {errs}")
    back = glyphs_to_italian(glyphs)
    print("Decodifica Fonetica:", back)
