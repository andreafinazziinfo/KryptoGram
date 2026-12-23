"""KryptoGram - unico punto in cui una passphrase diventa byte (KI-26).

La stessa passphrase con accenti puo' arrivare da tastiere e sistemi diversi con sequenze Unicode diverse (``é`` come
un solo carattere, oppure ``e`` + accento combinante). Regola (``docs/spec-nxs3.md`` e ``docs/spec-krg4.md``, sezione
«Passphrase»; NFKC come in NIST SP 800-63B rev. 3, la rev. 4 indica NFC):

- **cifratura e creazione**: sempre ``UTF-8(NFKC(passphrase))`` (:func:`passphrase_bytes`);
- **apertura**: prima la forma normalizzata; solo se l'autenticazione fallisce **e** la forma grezza ha byte diversi si
  prova anche quella (:func:`open_with_passphrase`), per i file creati prima della normalizzazione. Al massimo **un**
  secondo tentativo, quindi al massimo una Argon2id in piu'. Per una passphrase solo ASCII le due forme coincidono:
  nessun secondo tentativo e byte identici a prima.

Il modulo JavaScript equivalente e' ``web/passphrase.js``. Nessun messaggio d'errore contiene la passphrase o sue parti.
I ``bytes`` restituiti servono cosi' ad argon2-cffi e non sono azzerabili (``kryptogram/_memory.py``, KI-5): chi chiama
li passa subito alla KDF senza conservarli.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Callable
from typing import TypeVar

__all__ = ["LEGACY_PASSPHRASE_NOTICE", "open_with_passphrase", "passphrase_bytes", "raw_passphrase_bytes"]

LEGACY_PASSPHRASE_NOTICE = (
    "Avviso: file cifrato con passphrase non normalizzata (versione precedente di KryptoGram). Si apre ancora, ma su "
    "un altro sistema la stessa passphrase potrebbe non bastare: ricifralo per usare la forma normalizzata (NFKC)."
)

_T = TypeVar("_T")


def raw_passphrase_bytes(passphrase: str) -> bytes:
    """UTF-8 della passphrase cosi' com'e', senza normalizzazione (solo compatibilita' e quote di recupero)."""
    try:
        return passphrase.encode("utf-8")
    except UnicodeEncodeError:
        pass
    # Fuori dall'except: UnicodeEncodeError contiene la passphrase intera (``.object``) e non deve restare agganciata.
    raise ValueError("la passphrase contiene caratteri non validi (non codificabili in UTF-8)")


def passphrase_bytes(passphrase: str) -> bytes:
    """Byte della passphrase per la KDF: ``UTF-8(NFKC(passphrase))``."""
    return raw_passphrase_bytes(unicodedata.normalize("NFKC", passphrase))


def open_with_passphrase(
    passphrase: str, attempt: Callable[[bytes], _T], auth_error: type[Exception]
) -> tuple[_T, bool]:
    """Esegue ``attempt(byte)`` con la forma normalizzata e, se serve, UNA volta con quella grezza.

    ``attempt`` deriva la chiave e autentica; solo ``auth_error`` fa scattare il secondo tentativo (ogni altro errore
    passa subito). Restituisce ``(risultato, usata_la_forma_grezza)``. Se falliscono entrambi, l'errore e' quello del
    secondo tentativo: identico al primo, senza indicare che i tentativi sono stati due.
    """
    normalized = passphrase_bytes(passphrase)
    raw = raw_passphrase_bytes(passphrase)
    try:
        return attempt(normalized), False
    except auth_error:
        if raw == normalized:
            raise
    return attempt(raw), True
