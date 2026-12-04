"""Shim di compatibilita': modulo rinominato, usa ``kryptogram.gui`` (rimosso nella 1.3)."""

import runpy
import sys
import warnings

from kryptogram import gui as _new
from kryptogram.gui import *  # noqa: F403

warnings.warn("modulo rinominato: usa kryptogram.gui (rimosso nella 1.3)", DeprecationWarning,
              stacklevel=1 if __name__ == "__main__" else 2)
if __name__ != "__main__":
    sys.modules[__name__] = _new
else:  # esecuzione come script (es. ``python gui_nexa.py``)
    runpy.run_module("kryptogram.gui", run_name="__main__")
