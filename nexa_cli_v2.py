"""Shim di compatibilita': modulo rinominato, usa ``kryptogram.cli`` (rimosso nella 1.3)."""

import sys
import warnings

from kryptogram import cli as _new
from kryptogram.cli import *  # noqa: F403

warnings.warn("modulo rinominato: usa kryptogram.cli (rimosso nella 1.3)", DeprecationWarning,
              stacklevel=1 if __name__ == "__main__" else 2)
if __name__ != "__main__":
    sys.modules[__name__] = _new

if __name__ == "__main__":
    raise SystemExit(_new.main())
