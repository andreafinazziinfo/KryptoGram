"""Shim di compatibilita': modulo rinominato, usa ``kryptogram.alphabet`` (rimosso nella 1.3)."""

import runpy
import warnings

from kryptogram import alphabet as _new
from kryptogram.alphabet import *  # noqa: F403

warnings.warn("modulo rinominato: usa kryptogram.alphabet (rimosso nella 1.3)", DeprecationWarning,
              stacklevel=1 if __name__ == "__main__" else 2)

# Vecchi nomi delle funzioni di traslitterazione (alias deprecati).
italian_to_nexa = _new.italian_to_glyphs
nexa_to_italian = _new.glyphs_to_italian
validate_nexa = _new.validate_glyphs
globals().update({k: v for k, v in vars(_new).items() if k.isupper() or (k.startswith("_") and not k.startswith("__"))})

if __name__ == "__main__":
    runpy.run_module("kryptogram.alphabet", run_name="__main__")
