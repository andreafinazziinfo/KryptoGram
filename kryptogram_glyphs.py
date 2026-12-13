"""Shim di compatibilita': modulo rinominato, usa ``kryptogram.glyphs`` (rimosso nella 1.3)."""

import runpy
import sys
import warnings

from kryptogram import glyphs as _new
from kryptogram.glyphs import *  # noqa: F403

warnings.warn("modulo rinominato: usa kryptogram.glyphs (rimosso nella 1.3)", DeprecationWarning,
              stacklevel=1 if __name__ == "__main__" else 2)
if __name__ != "__main__":
    sys.modules[__name__] = _new
else:  # esecuzione come script (es. ``python kryptogram_glyphs.py``)
    runpy.run_module("kryptogram.glyphs", run_name="__main__")
