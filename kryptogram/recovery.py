#!/usr/bin/env python3
"""KryptoGram: segreto di recupero con condivisione di Shamir (codex32, BIP-93).

Implementa BIP-93 (https://github.com/bitcoin/bips/blob/master/bip-0093.mediawiki) esattamente:

* codice di controllo BCH a 13 caratteri (corto) o 15 caratteri (lungo, per il seme da 64 byte);
* stringa ``ms1`` + soglia + identificativo (4 caratteri) + indice della quota + payload + checksum;
* interpolazione di Lagrange su GF(32) per k-di-n (k = 2..9, n <= 31);
* i sei formati di seme del BIP: 16, 20, 24, 28, 32 e 64 byte.

L'alfabeto di codex32 e' quello bech32 (32 caratteri): coincide 1:1 con i glifi kg32 di ``kryptogram.glyphs``.
Una quota si puo' quindi scrivere e rileggere anche in glifi (HRP ``ms1`` in ASCII, dati in glifi).

Questo modulo non cifra nulla: divide un segreto in quote. Sotto la soglia le quote non danno alcuna informazione
sul segreto (sicurezza teorica dell'informazione, a patto che le quote casuali vengano da un CSPRNG).
Specifica d'uso: ``docs/spec-recovery.md``.

Segreti: letti SOLO dal terminale (getpass); da stdin non interattivo solo con opzioni esplicite
(``--passphrase-stdin``, ``--shares-stdin``, ``--rolls-stdin``); mai da argv ne' da variabili d'ambiente.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import math
import os
import secrets
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import glyphs as kg
from .passphrase import raw_passphrase_bytes

CHARSET = kg.CHARSET
HRP = "ms"
SEED_SIZES = (16, 20, 24, 28, 32, 64)
VALID_LENGTHS = (48, 54, 61, 67, 74, 127)  # lunghezze ammesse della stringa intera (BIP-93)
MIN_THRESHOLD, MAX_THRESHOLD = 2, 9
MAX_SHARES = 31  # indici distinti diversi da 's'
SECRET_INDEX = "s"
DEFAULT_BYTES = 32
PASSPHRASE_MAGIC = b"KP"
PASSPHRASE_FRAME_SIZES = (16, 32, 64)
PASSPHRASE_MAX_BYTES = 64 - len(PASSPHRASE_MAGIC) - 1  # 61
DICE_BITS_PER_ROLL = math.log2(6)
DICE_CONTEXT_NOTE = "SHA-512(dadi_ascii || csprng_64_byte)[:n]"

# Ordine degli indici assegnati alle quote: prima le lettere in ordine alfabetico (a, c, d, e, ...), poi le cifre.
_INDEX_ORDER = sorted(c for c in CHARSET if c.isalpha() and c != SECRET_INDEX) + sorted(
    c for c in CHARSET if c.isdigit()
)


class RecoveryError(ValueError):
    """Errore d'uso o di validazione del recupero (messaggio in italiano)."""


class Codex32Error(RecoveryError):
    """Stringa codex32 non valida; ``suggestions`` elenca le posizioni sospette (mai caratteri ne' quota corretta)."""

    def __init__(self, message: str, suggestions: tuple[str, ...] = ()) -> None:
        self.message = message
        self.suggestions = suggestions
        text = message
        if suggestions:
            text += " [da controllare: " + " | ".join(suggestions) + "]"
        super().__init__(text)


# --------------------------------------------------------------------------------------
# Checksum BCH (BIP-93, trascrizione del codice di riferimento)
# --------------------------------------------------------------------------------------
MS32_CONST = 0x10CE0795C2FD1E62A
MS32_LONG_CONST = 0x43381E570BF4798AB26
MS32_HRP_EXPANDED_LENGTH = 5  # bech32_hrp_expand("ms")
_GEN = (0x19DC500CE73FDE210, 0x1BFAE00DEF77FE529, 0x1FBD920FFFE7BEE52, 0x1739640BDEEE3FDAD, 0x07729A039CFC75F5A)
_LONG_GEN = (
    0x3D59D273535EA62D897,
    0x7A9BECB6361C6C51507,
    0x543F9B7E6C38D8A2A0E,
    0x0C577EAECCF1990D13C,
    0x1887F74F8DC71B10651,
)
_RESIDUE_INIT = 0x23181B3


def ms32_polymod(values: list[int]) -> int:
    residue = _RESIDUE_INIT
    for v in values:
        b = residue >> 60
        residue = ((residue & 0x0FFFFFFFFFFFFFFF) << 5) ^ v
        for i in range(5):
            residue ^= _GEN[i] if (b >> i) & 1 else 0
    return residue


def ms32_long_polymod(values: list[int]) -> int:
    residue = _RESIDUE_INIT
    for v in values:
        b = residue >> 70
        residue = ((residue & 0x3FFFFFFFFFFFFFFFFF) << 5) ^ v
        for i in range(5):
            residue ^= _LONG_GEN[i] if (b >> i) & 1 else 0
    return residue


def ms32_verify_regular_checksum(data: list[int]) -> bool:
    if MS32_HRP_EXPANDED_LENGTH + len(data) > 93:
        return False
    return ms32_polymod(data) == MS32_CONST


def ms32_verify_long_checksum(data: list[int]) -> bool:
    if MS32_HRP_EXPANDED_LENGTH + len(data) > 1023:
        return False
    return ms32_long_polymod(data) == MS32_LONG_CONST


def ms32_verify_checksum(data: list[int]) -> bool:
    if MS32_HRP_EXPANDED_LENGTH + len(data) >= 96:
        return ms32_verify_long_checksum(data)
    return ms32_verify_regular_checksum(data)


def ms32_create_regular_checksum(data: list[int]) -> list[int]:
    polymod = ms32_polymod([*data, *([0] * 13)]) ^ MS32_CONST
    return [(polymod >> 5 * (12 - i)) & 31 for i in range(13)]


def ms32_create_long_checksum(data: list[int]) -> list[int]:
    polymod = ms32_long_polymod([*data, *([0] * 15)]) ^ MS32_LONG_CONST
    return [(polymod >> 5 * (14 - i)) & 31 for i in range(15)]


def ms32_create_checksum(data: list[int]) -> list[int]:
    if MS32_HRP_EXPANDED_LENGTH + len(data) + 13 > 93:
        return ms32_create_long_checksum(data)
    return ms32_create_regular_checksum(data)


def ms32_encode(data: list[int]) -> str:
    combined = [*data, *ms32_create_checksum(data)]
    return HRP + "1" + "".join(CHARSET[d] for d in combined)


# --------------------------------------------------------------------------------------
# GF(32) e interpolazione di Lagrange
# --------------------------------------------------------------------------------------
BECH32_INV = (
    0, 1, 20, 24, 10, 8, 12, 29, 5, 11, 4, 9, 6, 28, 26, 31,
    22, 18, 17, 23, 2, 25, 16, 19, 3, 21, 14, 30, 13, 7, 27, 15,
)  # fmt: skip


def bech32_mul(a: int, b: int) -> int:
    res = 0
    for i in range(5):
        res ^= a if (b >> i) & 1 else 0
        a *= 2
        a ^= 41 if a >= 32 else 0
    return res


def bech32_lagrange(points: list[int], x: int) -> list[int]:
    n = 1
    c = []
    for i in points:
        n = bech32_mul(n, i ^ x)
        m = 1
        for j in points:
            m = bech32_mul(m, (x if i == j else i) ^ j)
        c.append(m)
    return [bech32_mul(n, BECH32_INV[i]) for i in c]


def ms32_interpolate(rows: list[list[int]], x: int) -> list[int]:
    """Interpola le stringhe (simboli senza checksum; indice in posizione 5) nel punto ``x``.

    Il BIP richiede ``x`` diverso da tutti gli indici forniti; se coincide con uno di essi restituisce quella riga.
    """
    for row in rows:
        if row[5] == x:
            return list(row)
    w = bech32_lagrange([s[5] for s in rows], x)
    res = []
    for i in range(len(rows[0])):
        n = 0
        for j in range(len(rows)):
            n ^= bech32_mul(w[j], rows[j][i])
        res.append(n)
    return res


def ms32_recover(rows: list[list[int]]) -> list[int]:
    return ms32_interpolate(rows, CHARSET.index(SECRET_INDEX))


# --------------------------------------------------------------------------------------
# Stringhe codex32: decodifica, codifica, correzione di un carattere
# --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Share:
    """Una stringa codex32 valida (quota oppure segreto con indice ``s``)."""

    threshold: int
    identifier: str
    index: str
    payload: tuple[int, ...] = field(repr=False)  # simboli a 5 bit (senza checksum); segreto: mai in repr (AUD2-10)

    @property
    def data(self) -> list[int]:
        header = [CHARSET.index(str(self.threshold)), *(CHARSET.index(c) for c in self.identifier)]
        return [*header, CHARSET.index(self.index), *self.payload]

    @property
    def is_secret(self) -> bool:
        return self.index == SECRET_INDEX

    def encode(self) -> str:
        return ms32_encode(self.data)

    def seed(self) -> bytes:
        return symbols_to_seed(list(self.payload))


def seed_to_symbols(seed: bytes) -> list[int]:
    """Bit del seme, MSB per primo, in gruppi di 5 con zeri di riempimento in coda."""
    return kg.convertbits(seed, 8, 5, True)


def symbols_to_seed(symbols: list[int]) -> bytes:
    """Gruppi di 8 bit; il gruppo incompleto finale (<= 4 bit) e' scartato senza controllarne il valore (BIP-93)."""
    acc = 0
    bits = 0
    out = bytearray()
    for s in symbols:
        acc = (acc << 5) | s
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
        acc &= (1 << bits) - 1
    if bits > 4:
        raise Codex32Error("payload di lunghezza non valida (gruppo incompleto di piu' di 4 bit)")
    if len(out) not in SEED_SIZES:
        raise Codex32Error(f"il seme decodificato e' di {len(out)} byte (ammessi: {', '.join(map(str, SEED_SIZES))})")
    return bytes(out)


def normalize(text: str) -> str:
    """Toglie ogni spazio (gruppi di 4, a capo) e porta glifi kg32 in ASCII bech32; non cambia le maiuscole."""
    compact = "".join(text.split())
    try:
        return kg.to_ascii(compact)
    except kg.Bech32Error as exc:
        raise Codex32Error(str(exc)) from None


def _suggest(ascii_lower: str) -> tuple[str, ...]:
    """Posizioni sospette per UN carattere errato (sostituzione nella parte dati).

    Una quota e' un segreto: il messaggio indica SOLO la posizione (es. «carattere 11 sospetto»), mai il carattere
    sostitutivo ne' la quota corretta ne' frammenti del segreto (AUD-3). Si confronta la posizione con l'originale.
    """
    pos = ascii_lower.rfind("1")
    if pos != 2 or ascii_lower[:2] != HRP or len(ascii_lower) not in VALID_LENGTHS:
        return ()
    body = ascii_lower[pos + 1 :]
    if any(c not in CHARSET for c in body):
        return ()
    data = [CHARSET.index(c) for c in body]
    found: list[str] = []
    for i, old in enumerate(data):
        for v in range(32):
            if v == old:
                continue
            cand = [*data[:i], v, *data[i + 1 :]]
            if _structure_ok(cand) and ms32_verify_checksum(cand):
                found.append(f"carattere {pos + 2 + i} sospetto")
    return tuple(dict.fromkeys(found))[:3]


def _structure_ok(data: list[int]) -> bool:
    return not (CHARSET[data[0]].isalpha() or (CHARSET[data[0]] == "0" and CHARSET[data[5]] != SECRET_INDEX))


def parse_share(text: str) -> Share:
    """Decodifica una stringa codex32 (ASCII minuscolo/maiuscolo, con spazi, oppure con glifi kg32).

    Segue ``ms32_decode`` del BIP-93 e aggiunge messaggi d'errore specifici. Con checksum sbagliato propone, se esiste,
    la correzione di un solo carattere (da NON applicare senza conferma dell'utente, come chiede il BIP).
    """
    ascii_text = normalize(text)
    if any(ord(c) < 33 or ord(c) > 126 for c in ascii_text):
        raise Codex32Error("carattere fuori intervallo")
    if ascii_text.lower() != ascii_text and ascii_text.upper() != ascii_text:
        raise Codex32Error("maiuscole e minuscole miste: la stringa deve essere tutta minuscola o tutta maiuscola")
    low = ascii_text.lower()
    pos = low.rfind("1")
    if pos < 2 or low[:pos] != HRP:
        raise Codex32Error("prefisso 'ms1' assente o non valido")
    if len(low) not in VALID_LENGTHS:
        raise Codex32Error(
            f"lunghezza {len(low)} non valida (ammesse: {', '.join(map(str, VALID_LENGTHS))} caratteri; "
            "stringa troncata, con caratteri in piu' o di un formato non supportato)"
        )
    body = low[pos + 1 :]
    bad = [i + pos + 2 for i, c in enumerate(body) if c not in CHARSET]
    if bad:
        raise Codex32Error("carattere non valido alla posizione " + ", ".join(map(str, bad)))
    data = [CHARSET.index(c) for c in body]
    if CHARSET[data[0]].isalpha():
        raise Codex32Error("la soglia (4o carattere) deve essere una cifra")
    if CHARSET[data[0]] == "0" and CHARSET[data[5]] != SECRET_INDEX:
        raise Codex32Error("soglia 0 ammessa solo per il segreto non diviso (indice 's')")
    if not ms32_verify_checksum(data):
        raise Codex32Error("checksum non valida", _suggest(low))
    payload_len = len(data) - (13 if MS32_HRP_EXPANDED_LENGTH + len(data) < 94 else 15) - 6
    threshold = int(CHARSET[data[0]])
    identifier = "".join(CHARSET[d] for d in data[1:5])
    index = CHARSET[data[5]]
    if index != SECRET_INDEX and not MIN_THRESHOLD <= threshold <= MAX_THRESHOLD:
        raise Codex32Error(f"soglia {threshold} non valida per una quota (ammesse {MIN_THRESHOLD}..{MAX_THRESHOLD})")
    payload = tuple(data[6 : 6 + payload_len])
    share = Share(threshold, identifier, index, payload)
    share.seed()  # controlla la dimensione del seme
    return share


# --------------------------------------------------------------------------------------
# Generazione e recupero
# --------------------------------------------------------------------------------------
def check_identifier(identifier: str) -> str:
    ident = identifier.lower()
    if len(ident) != 4 or any(c not in CHARSET for c in ident):
        raise RecoveryError(f"identificativo non valido: servono 4 caratteri dell'alfabeto bech32 ({CHARSET})")
    return ident


def random_identifier() -> str:
    return "".join(CHARSET[secrets.randbelow(32)] for _ in range(4))


def check_params(threshold: int, n_shares: int) -> None:
    if not MIN_THRESHOLD <= threshold <= MAX_THRESHOLD:
        raise RecoveryError(f"soglia non valida: {threshold} (ammesse {MIN_THRESHOLD}..{MAX_THRESHOLD})")
    if not threshold <= n_shares <= MAX_SHARES:
        raise RecoveryError(f"numero di quote non valido: {n_shares} (ammesse {threshold}..{MAX_SHARES})")


def split_secret(
    seed: bytes,
    threshold: int,
    n_shares: int,
    identifier: str | None = None,
    rng: Callable[[int], bytes] = secrets.token_bytes,
) -> list[Share]:
    """Divide ``seed`` in ``n_shares`` quote k-di-n (BIP-93 'existing secret').

    Si costruisce il segreto codex32 (indice ``s``), si generano k-1 quote casuali con i primi indici (a, c, d, ...)
    e le altre si derivano per interpolazione. Le quote restituite hanno gli indici a, c, d, e, ... in ordine.
    """
    check_params(threshold, n_shares)
    if len(seed) not in SEED_SIZES:
        raise RecoveryError(f"il segreto deve essere di {', '.join(map(str, SEED_SIZES))} byte (ricevuti {len(seed)})")
    ident = check_identifier(identifier) if identifier is not None else random_identifier()
    secret = Share(threshold, ident, SECRET_INDEX, tuple(seed_to_symbols(seed)))
    n_sym = len(secret.payload)
    base = [secret.data]
    for k in range(threshold - 1):
        rnd = [b & 31 for b in rng(n_sym)]
        share = Share(threshold, ident, _INDEX_ORDER[k], tuple(rnd))
        base.append(share.data)
    out: list[Share] = []
    for k in range(n_shares):
        index = _INDEX_ORDER[k]
        if k < threshold - 1:
            data = base[k + 1]
        else:
            data = ms32_interpolate(base, CHARSET.index(index))
        out.append(Share(threshold, ident, index, tuple(data[6:])))
    return out


@dataclass(frozen=True)
class Recovered:
    seed: bytes = field(repr=False)  # il segreto ricostruito: mai in repr (AUD2-10)
    identifier: str
    threshold: int
    used: tuple[str, ...]  # indici delle quote usate


def recover_secret(shares: list[Share]) -> Recovered:
    """Recupera il segreto da quote gia' decodificate, con controlli rigorosi.

    Richiede: stessa soglia, stesso identificativo, stessa lunghezza, indici distinti, almeno k quote. Se se ne
    forniscono piu' di k, le extra vengono verificate (devono coincidere con quanto derivato dalle prime k).
    """
    if not shares:
        raise RecoveryError("nessuna quota fornita")
    first = shares[0]
    problems: list[str] = []
    for n, s in enumerate(shares[1:], start=2):
        if s.threshold != first.threshold:
            problems.append(f"la quota {n} ha soglia {s.threshold} invece di {first.threshold}")
        if s.identifier != first.identifier:
            problems.append(f"la quota {n} ha identificativo '{s.identifier}' invece di '{first.identifier}'")
        if len(s.payload) != len(first.payload):
            problems.append(f"la quota {n} ha lunghezza diversa dalla prima")
    seen: dict[str, int] = {}
    for n, s in enumerate(shares, start=1):
        if s.index in seen:
            problems.append(f"la quota {n} ha lo stesso indice '{s.index}' della quota {seen[s.index]} (duplicata)")
        else:
            seen[s.index] = n
    if problems:
        raise RecoveryError("; ".join(problems))
    if first.threshold == 0:
        if len(shares) != 1:
            raise RecoveryError("soglia 0: e' un segreto non diviso, non si combina con altre stringhe")
        return Recovered(first.seed(), first.identifier, 0, (first.index,))
    k = first.threshold
    if len(shares) < k:
        raise RecoveryError(
            f"quote insufficienti: ne servono {k} (soglia dichiarata dalle quote), fornite {len(shares)}"
        )
    chosen = shares[:k]
    rows = [s.data for s in chosen]
    secret_data = ms32_recover(rows)
    for n, extra in enumerate(shares[k:], start=k + 1):
        expected = ms32_interpolate(rows, CHARSET.index(extra.index))
        if expected != extra.data:
            raise RecoveryError(
                f"la quota {n} (indice '{extra.index}') non e' coerente con le altre: appartiene a un altro "
                "insieme o e' stata alterata (la checksum da sola non lo rileva)"
            )
    secret = Share(k, first.identifier, SECRET_INDEX, tuple(secret_data[6:]))
    return Recovered(secret.seed(), first.identifier, k, tuple(s.index for s in chosen))


def combine_strings(texts: list[str]) -> Recovered:
    """Decodifica le stringhe (ASCII o glifi) e recupera il segreto; errori per quota con numero d'ordine."""
    shares: list[Share] = []
    errors: list[str] = []
    for n, text in enumerate(texts, start=1):
        try:
            shares.append(parse_share(text))
        except Codex32Error as exc:
            errors.append(f"quota {n}: {exc}")
    if errors:
        raise RecoveryError("; ".join(errors))
    return recover_secret(shares)


CHECK_MAX_SUBSETS = 1000  # sottoinsiemi di k quote verificati singolarmente (la coerenza globale e' sempre esatta)
CHECK_REMINDER_MONTHS = 3


@dataclass(frozen=True)
class CheckResult:
    identifier: str
    threshold: int
    n_shares: int
    subsets_checked: int
    # Primi 8 esadecimali di SHA-256 del segreto casuale. None per un segreto-passphrase (AUD2-3): 32 bit di un hash
    # veloce bastano a provare un dizionario offline, senza Argon2id.
    fingerprint: str | None


def check_shares(texts: list[str]) -> CheckResult:
    """Verifica un insieme di quote senza rivelare il segreto.

    Controlla checksum (per ogni quota), identificativo, soglia, lunghezza e indici distinti, che le quote siano
    almeno k e tutte sullo stesso polinomio, e che ogni sottoinsieme di k quote (fino a ``CHECK_MAX_SUBSETS``)
    ricostruisca lo stesso segreto. Solleva ``RecoveryError`` con la causa in italiano.
    """
    shares: list[Share] = []
    errors: list[str] = []
    for n, text in enumerate(texts, start=1):
        try:
            shares.append(parse_share(text))
        except Codex32Error as exc:
            errors.append(f"quota {n}: {exc}")
    if errors:
        raise RecoveryError("; ".join(errors))
    if not shares:
        raise RecoveryError("nessuna quota fornita")
    if shares[0].threshold == 0 or any(s.is_secret for s in shares):
        raise RecoveryError("tra le stringhe c'e' un segreto non diviso (soglia 0 / indice 's'): servono le quote")
    base = recover_secret(shares)  # controlli di struttura, minimo k e coerenza di tutte le quote
    k = base.threshold
    fingerprints = set()
    checked = 0
    for subset in itertools.islice(itertools.combinations(shares, k), CHECK_MAX_SUBSETS):
        fingerprints.add(recover_secret(list(subset)).seed)
        checked += 1
    if fingerprints != {base.seed}:
        raise RecoveryError("sottoinsiemi diversi ricostruiscono segreti diversi: le quote non sono coerenti")
    is_passphrase = decode_passphrase_secret(base.seed) is not None
    digest = None if is_passphrase else hashlib.sha256(base.seed).hexdigest()[:8]
    return CheckResult(base.identifier, k, len(shares), checked, digest)


# --------------------------------------------------------------------------------------
# Segreti: dadi, passphrase
# --------------------------------------------------------------------------------------
def min_rolls(n_bytes: int) -> int:
    return math.ceil(n_bytes * 8 / DICE_BITS_PER_ROLL)


def mix_dice(rolls: str, n_bytes: int, csprng: bytes | None = None) -> bytes:
    """Segreto = SHA-512(dadi_ascii || csprng_64_byte)[:n_bytes]. I dadi non possono ridurre l'entropia del CSPRNG."""
    clean = "".join(rolls.split())
    if not clean or any(c not in "123456" for c in clean):
        raise RecoveryError("i tiri devono essere cifre da 1 a 6")
    need = min_rolls(n_bytes)
    if len(clean) < need:
        raise RecoveryError(f"servono almeno {need} tiri di dado per {n_bytes} byte (forniti {len(clean)})")
    rnd = secrets.token_bytes(64) if csprng is None else csprng
    return hashlib.sha512(clean.encode("ascii") + rnd).digest()[:n_bytes]


def encode_passphrase_secret(passphrase: str) -> bytes:
    """Cornice: b'KP' || lunghezza (1 byte) || UTF-8 || zeri, portata a 16, 32 o 64 byte (la minima che basta).

    La passphrase NON e' normalizzata (KI-26): le quote devono restituirla identica, altrimenti un file cifrato in
    passato con la forma grezza non si riaprirebbe piu' (il secondo tentativo ha bisogno di quella forma).
    """
    raw = raw_passphrase_bytes(passphrase)
    if not raw:
        raise RecoveryError("passphrase vuota non ammessa")
    if len(raw) > PASSPHRASE_MAX_BYTES:
        raise RecoveryError(
            f"passphrase troppo lunga: {len(raw)} byte UTF-8 (massimo {PASSPHRASE_MAX_BYTES}, perche' la cornice "
            "ne usa 3 e il seme codex32 piu' grande e' di 64 byte)"
        )
    frame = PASSPHRASE_MAGIC + bytes([len(raw)]) + raw
    size = next(s for s in PASSPHRASE_FRAME_SIZES if s >= len(frame))
    return frame.ljust(size, b"\x00")


def decode_passphrase_secret(seed: bytes | bytearray) -> str | None:
    """Restituisce la passphrase se ``seed`` e' una cornice valida, altrimenti None (segreto binario)."""
    if len(seed) not in PASSPHRASE_FRAME_SIZES or not seed.startswith(PASSPHRASE_MAGIC):
        return None
    n = seed[2]
    if n == 0 or 3 + n > len(seed) or any(seed[3 + n :]):
        return None
    try:
        return seed[3 : 3 + n].decode("utf-8")
    except UnicodeDecodeError:
        return None


# --------------------------------------------------------------------------------------
# Pagina stampabile e file privati
# --------------------------------------------------------------------------------------
def groups4(text: str) -> str:
    return " ".join(text[i : i + 4] for i in range(0, len(text), 4))


def render_page(share: Share, position: int, total: int) -> str:
    ascii_text = share.encode()
    glyph_text = kg.to_glyphs(ascii_text)
    glyph_data = glyph_text[3:]
    return (
        f"KRYPTOGRAM - QUOTA DI RECUPERO {position} di {total}\n"
        f"{'=' * 60}\n"
        f"Soglia: servono {share.threshold} quote su {total} per ricostruire il segreto.\n"
        f"Identificativo del set: {share.identifier}   Indice di questa quota: {share.index}\n"
        "\n"
        "Quota (ASCII, gruppi di 4 caratteri; gli spazi si ignorano):\n"
        f"  {groups4(ascii_text)}\n"
        "\n"
        "Quota (glifi kg32; 'ms1' resta in ASCII, il resto e' in glifi):\n"
        f"  ms1 {groups4(glyph_data)}\n"
        "\n"
        "ISTRUZIONI\n"
        "- Questa quota da sola non rivela nulla del segreto. Conservala in un luogo FISICO diverso da quello\n"
        "  delle altre quote. Non fotografarla e non caricarla su cloud, e-mail o messaggistica.\n"
        "- Per ricostruire il segreto: 'kryptogram recovery combine' e digita (o incolla) le quote richieste.\n"
        "- La stringa ha una checksum (13 caratteri; 15 per i segreti da 64 byte) che rileva errori di copia:\n"
        "  se una quota e' illeggibile o sbagliata, 'combine' indica quale e la posizione del carattere sospetto\n"
        "  (non mostra la correzione). Ricopia sempre dall'originale e rileggi la stringa due volte.\n"
        "- Ogni 3 mesi esegui la prova di recupero descritta in docs/spec-recovery.md.\n"
    )


def _write_private_new(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # filesystem senza permessi POSIX


def write_pages(directory: Path, shares: list[Share]) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    written: list[Path] = []
    for pos, share in enumerate(shares, start=1):
        path = directory / f"quota-{share.identifier}-{pos:02d}-{share.index}.txt"
        try:
            _write_private_new(path, render_page(share, pos, len(shares)))
        except FileExistsError:
            raise RecoveryError(f"'{path}' esiste gia': non sovrascrivo una quota (scegli un'altra cartella)") from None
        written.append(path)
    return written


def check_private_file(path: Path) -> None:
    """Rifiuta file di quote leggibili da altri utenti (solo POSIX; su Windows il controllo non si applica)."""
    try:
        mode = path.stat().st_mode
    except OSError as exc:
        raise RecoveryError(f"impossibile leggere '{path}': {exc.strerror or exc}") from exc
    if not stat.S_ISREG(mode):
        raise RecoveryError(f"'{path}' non e' un file regolare")
    if os.name == "posix" and mode & 0o077:
        raise RecoveryError(
            f"'{path}' e' accessibile ad altri utenti (permessi {stat.S_IMODE(mode):04o}): eseguire 'chmod 600 {path}'"
        )


def read_shares_file(path: Path) -> list[str]:
    check_private_file(path)
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


# --------------------------------------------------------------------------------------
# Terminale
# --------------------------------------------------------------------------------------
def _secret_line(prompt: str, allow_stdin: bool) -> str:
    """Legge un segreto con le stesse regole della CLI (getpass; stdin solo se esplicito)."""
    from . import cli  # import ritardato: cli importa questo modulo

    try:
        return cli._read_secret_line(prompt, allow_stdin)
    except cli.CliError as exc:
        raise RecoveryError(str(exc)) from exc


def _is_tty(stream: Any) -> bool:
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def _warn(text: str) -> None:
    print(text, file=sys.stderr)


def _print_shares(shares: list[Share], glyphs: bool, pages: list[Path] | None) -> None:
    first = shares[0]
    print(f"Set di recupero '{first.identifier}': soglia {first.threshold} di {len(shares)} ({len(first.seed())} byte)")
    for pos, share in enumerate(shares, start=1):
        text = share.encode()
        print(f"Quota {pos}/{len(shares)} (indice {share.index}): {text}")
        if glyphs:
            print(f"    glifi: {kg.to_glyphs(text)}")
    if pages:
        print(f"Pagine stampabili scritte in {pages[0].parent} ({len(pages)} file, permessi 0600).")
    _warn(
        "Avviso: le quote sono ora visibili sullo schermo e nella scrollback del terminale. Copiale a mano o\n"
        "stampale, non fotografarle verso il cloud, non incollarle in chat o e-mail, poi svuota il terminale.\n"
        "Conservale in luoghi fisici separati: bastano 'soglia' quote per ricostruire il segreto."
    )


def _check_cli_params(args: argparse.Namespace) -> tuple[int, int]:
    k, n = int(args.threshold), int(args.n_shares)
    check_params(k, n)
    return k, n


def _self_test(shares: list[Share], seed: bytes) -> None:
    """Prima di mostrare le quote: ricostruzione di prova con le prime k e con le ultime k."""
    k = shares[0].threshold
    for subset in (shares[:k], shares[-k:]):
        if recover_secret(subset).seed != seed:
            raise RuntimeError("autotest delle quote fallito: nessuna quota e' stata mostrata")


def cmd_new(args: argparse.Namespace) -> int:
    k, n = _check_cli_params(args)
    n_bytes = int(args.bytes)
    if n_bytes not in SEED_SIZES:
        raise RecoveryError(f"--bytes deve essere uno tra {', '.join(map(str, SEED_SIZES))}")
    if args.dice:
        need = min_rolls(n_bytes)
        _warn(f"Dadi fisici: servono almeno {need} tiri (cifre 1-6, digitati in una sola riga).")
        rolls = _secret_line("Tiri di dado: ", bool(args.rolls_stdin))
        secret = mix_dice(rolls, n_bytes)
        _warn(f"Segreto = {DICE_CONTEXT_NOTE}: i dadi si aggiungono al CSPRNG, non lo sostituiscono.")
    else:
        secret = secrets.token_bytes(n_bytes)
    shares = split_secret(secret, k, n, args.identifier)
    _self_test(shares, secret)
    pages = write_pages(Path(args.print_dir), shares) if args.print_dir else None
    _print_shares(shares, bool(args.glyphs), pages)
    return 0


USER_SECRET_WARNING = (
    "ATTENZIONE: questo segreto esadecimale lo fornisci tu, non e' generato da 'kryptogram recovery new'. "
    "Se diventa la chiave di recupero ('identity from-recovery'), la sua chiave PUBBLICA permette a chiunque la "
    "veda (per esempio un server MCP o un destinatario) un attacco a dizionario offline: non c'e' alcuna KDF lenta. "
    "Usa solo segreti generati a caso (CSPRNG o dadi), MAI l'hash di una frase o di una password. "
    "Per un nuovo segreto di recupero usa 'kryptogram recovery new'."
)


def _confirm_user_secret(accepted: bool, interactive: bool) -> None:
    """AUD-5: avviso forte sui segreti forniti dall'utente; si prosegue solo con conferma esplicita o con il flag."""
    _warn(USER_SECRET_WARNING)
    if accepted:
        return
    if not interactive:
        raise RecoveryError("segreto fornito dall'utente: confermare con --accept-user-secret (stdin non "
                            "interattivo) oppure usare 'kryptogram recovery new'")
    answer = input("Il segreto e' davvero casuale (non derivato da una frase)? Digita 'si' per proseguire: ")
    if answer.strip().lower() not in ("si", "sì"):
        raise RecoveryError("annullato: usare 'kryptogram recovery new' per generare un segreto casuale")


def cmd_split(args: argparse.Namespace) -> int:
    k, n = _check_cli_params(args)
    allow = bool(args.passphrase_stdin)
    confirm = _is_tty(sys.stdin)
    if args.passphrase:
        text = _secret_line("Passphrase da dividere: ", allow)
        if confirm and text != _secret_line("Conferma passphrase: ", allow):
            raise RecoveryError("le due passphrase non coincidono")
        secret = encode_passphrase_secret(text)
        _warn("Nota: una passphrase divisa in quote NON puo' diventare chiave di recupero ('identity from-recovery' "
              "la rifiuta); per il recupero delle identita' usare 'kryptogram recovery new'.")
    else:
        _confirm_user_secret(bool(args.accept_user_secret), confirm)
        text = "".join(_secret_line("Segreto esadecimale da dividere: ", allow).split())
        if confirm and text != "".join(_secret_line("Conferma segreto: ", allow).split()):
            raise RecoveryError("i due segreti non coincidono")
        try:
            secret = bytes.fromhex(text.removeprefix("0x"))
        except ValueError:
            raise RecoveryError("il segreto non e' esadecimale valido") from None
        if len(secret) not in SEED_SIZES:
            raise RecoveryError(
                f"un segreto esadecimale deve essere di {', '.join(map(str, SEED_SIZES))} byte (ricevuti "
                f"{len(secret)}); per testo libero usare --passphrase (cornice con riempimento documentata)"
            )
    shares = split_secret(secret, k, n, args.identifier)
    _self_test(shares, secret)
    pages = write_pages(Path(args.print_dir), shares) if args.print_dir else None
    _print_shares(shares, bool(args.glyphs), pages)
    return 0


def _collect_shares(args: argparse.Namespace) -> list[str]:
    if args.shares_file:
        return read_shares_file(Path(args.shares_file))
    allow = bool(args.shares_stdin)
    interactive = _is_tty(sys.stdin)
    texts: list[str] = []
    needed = 1
    while len(texts) < needed:
        attempts = 0
        while True:
            line = _secret_line(f"Quota {len(texts) + 1}: ", allow)
            if not "".join(line.split()):
                raise RecoveryError("quota vuota")
            try:
                share = parse_share(line)
            except Codex32Error as exc:
                attempts += 1
                if interactive and attempts < 3:
                    _warn(f"Quota non valida: {exc}. Riprova.")
                    continue
                raise RecoveryError(f"quota {len(texts) + 1}: {exc}") from exc
            break
        texts.append(line)
        if len(texts) == 1:
            needed = max(share.threshold, 1)
            if needed > 1:
                _warn(f"Soglia {share.threshold}: servono {needed} quote (set '{share.identifier}').")
    return texts


def cmd_combine(args: argparse.Namespace) -> int:
    if not _is_tty(sys.stdout) and not args.allow_non_tty:
        raise RecoveryError(
            "stdout non e' un terminale: il segreto si mostra solo a schermo. Per forzare (sconsigliato: finisce "
            "in file, pipe o log) usare --allow-non-tty"
        )
    texts = _collect_shares(args)
    result = combine_strings(texts)
    passphrase = None if args.hex else decode_passphrase_secret(result.seed)
    used = ", ".join(result.used)
    print(f"Segreto ricostruito (set '{result.identifier}', {len(result.seed)} byte, quote usate: {used}).")
    if passphrase is not None:
        print(f"Passphrase: {passphrase}")
    else:
        print(f"Esadecimale: {result.seed.hex()}")
    _warn(
        "Avviso: il segreto e' visibile sullo schermo e nella scrollback. Non copiarlo negli appunti (molti "
        "sistemi ne conservano la cronologia), non fotografare lo schermo, nessuno deve vederlo; svuota il "
        "terminale dopo l'uso."
    )
    return 0


def _collect_shares_check(args: argparse.Namespace) -> list[str]:
    """Come ``_collect_shares`` ma dopo le prime k accetta quote extra (riga vuota o fine input = basta)."""
    if args.shares_file:
        return read_shares_file(Path(args.shares_file))
    texts = _collect_shares(args)
    allow = bool(args.shares_stdin)
    while len(texts) < MAX_SHARES:
        try:
            line = _secret_line(f"Quota {len(texts) + 1} (invio per terminare): ", allow)
        except RecoveryError:  # fine dell'input non interattivo
            break
        if not "".join(line.split()):
            break
        texts.append(line)
    return texts


def cmd_check(args: argparse.Namespace) -> int:
    result = check_shares(_collect_shares_check(args))
    print(f"OK: quote coerenti (identificatore {result.identifier}, soglia {result.threshold}, "
          f"{result.n_shares} quote)")
    if result.fingerprint is None:
        print("Impronta non mostrata: il segreto e' una passphrase e l'impronta permetterebbe di indovinarla offline.")
    else:
        print(f"Impronta del segreto (fingerprint, primi 8 esadecimali di SHA-256): {result.fingerprint}")
    print(f"Verificati {result.subsets_checked} sottoinsiemi di {result.threshold} quote: tutti ricostruiscono "
          "lo stesso segreto. Il segreto non viene mostrato.")
    print(f"Promemoria: ripeti questo controllo (e una prova di recupero con 'recovery combine') ogni "
          f"{CHECK_REMINDER_MONTHS} mesi, per accorgerti in tempo di quote perse o illeggibili.")
    return 0


def cmd_recovery(args: argparse.Namespace) -> int:
    handlers: dict[str, Callable[[argparse.Namespace], int]] = {
        "new": cmd_new,
        "split": cmd_split,
        "combine": cmd_combine,
        "check": cmd_check,
    }
    return handlers[args.recovery_cmd](args)


def _add_common(p: argparse.ArgumentParser, with_bytes: bool = False) -> None:
    p.add_argument("--threshold", "-k", type=int, default=2, help="Quote necessarie per ricostruire (2..9, default 2)")
    p.add_argument("--shares", "-n", dest="n_shares", type=int, default=3, help="Quote da produrre (k..31, default 3)")
    p.add_argument("--identifier", help="Identificativo del set: 4 caratteri bech32 (default casuale)")
    p.add_argument("--glyphs", action="store_true", help="Mostra ogni quota anche con l'alfabeto di glifi kg32")
    p.add_argument("--print", dest="print_dir", metavar="DIR", help="Scrive una pagina stampabile per quota (0600)")
    if with_bytes:
        p.add_argument("--bytes", type=int, default=DEFAULT_BYTES, choices=SEED_SIZES, help="Dimensione del segreto")


def register_cli(subparsers: Any) -> None:
    """Registra il comando ``recovery`` (new, split, combine, check) su un oggetto subparsers di argparse."""
    rec = subparsers.add_parser("recovery", help="Segreto di recupero con quote Shamir (codex32, BIP-93)")
    rsub = rec.add_subparsers(dest="recovery_cmd", required=True)
    new = rsub.add_parser("new", help="Genera un nuovo segreto casuale e stampa le quote")
    _add_common(new, with_bytes=True)
    new.add_argument("--dice", action="store_true", help="Aggiunge entropia da dadi fisici (mescolata con il CSPRNG)")
    new.add_argument("--rolls-stdin", action="store_true", help="Legge i tiri da stdin non interattivo")
    sp = rsub.add_parser("split", help="Divide in quote un segreto letto dal terminale")
    _add_common(sp)
    sp.add_argument("--passphrase", action="store_true", help="Il segreto e' una passphrase (UTF-8, max 61 byte)")
    sp.add_argument("--passphrase-stdin", action="store_true", help="Legge il segreto da stdin non interattivo")
    sp.add_argument("--accept-user-secret", action="store_true",
                    help="Conferma che il segreto esadecimale fornito e' casuale (CSPRNG/dadi, non derivato da una "
                         "frase): salta la domanda interattiva. Per un nuovo segreto usare 'recovery new'")
    co = rsub.add_parser("combine", help="Ricostruisce il segreto da k quote (ASCII o glifi)")
    co.add_argument("--shares-file", help="File con una quota per riga (permessi 0600 obbligatori su POSIX)")
    co.add_argument("--shares-stdin", action="store_true", help="Legge le quote da stdin non interattivo")
    co.add_argument("--hex", action="store_true", help="Mostra sempre in esadecimale, anche se e' una passphrase")
    co.add_argument("--allow-non-tty", action="store_true", help="Consente l'uscita su pipe/file (sconsigliato)")
    ck = rsub.add_parser("check", help="Verifica coerenza delle quote (checksum, set, soglia, ricostruzione) "
                                       "senza mostrare il segreto")
    ck.add_argument("--shares-file", help="File con una quota per riga (permessi 0600 obbligatori su POSIX)")
    ck.add_argument("--shares-stdin", action="store_true", help="Legge le quote da stdin non interattivo")
    rec.set_defaults(func=cmd_recovery)


COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {"recovery": cmd_recovery}
