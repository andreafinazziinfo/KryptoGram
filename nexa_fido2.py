"""Shim di compatibilita': modulo rinominato, usa ``kryptogram.fido2`` (rimosso nella 1.3)."""

import sys
import warnings

from kryptogram import fido2 as _new
from kryptogram.fido2 import *  # noqa: F403

warnings.warn("modulo rinominato: usa kryptogram.fido2 (rimosso nella 1.3)", DeprecationWarning,
              stacklevel=1 if __name__ == "__main__" else 2)
if __name__ != "__main__":
    sys.modules[__name__] = _new
