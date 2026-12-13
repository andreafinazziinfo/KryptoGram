"""Shim di compatibilita': modulo rinominato, usa ``kryptogram.legacy_encrypt`` (rimosso nella 1.3)."""

import runpy
import sys
import warnings

from kryptogram import legacy_encrypt as _new
from kryptogram.legacy_encrypt import *  # noqa: F403

warnings.warn("modulo rinominato: usa kryptogram.legacy_encrypt (rimosso nella 1.3)", DeprecationWarning,
              stacklevel=1 if __name__ == "__main__" else 2)
if __name__ != "__main__":
    sys.modules[__name__] = _new
else:  # esecuzione come script (es. ``python nexa_encrypt.py``)
    runpy.run_module("kryptogram.legacy_encrypt", run_name="__main__")
