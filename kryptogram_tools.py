"""Shim di compatibilita': modulo rinominato, usa ``kryptogram.tools`` (rimosso nella 1.3)."""

import sys
import warnings

from kryptogram import tools as _new
from kryptogram.tools import *  # noqa: F403

warnings.warn("modulo rinominato: usa kryptogram.tools (rimosso nella 1.3)", DeprecationWarning,
              stacklevel=1 if __name__ == "__main__" else 2)
if __name__ != "__main__":
    sys.modules[__name__] = _new
