"""Shim di compatibilita': modulo rinominato, usa ``kryptogram.cyclelab`` (rimosso nella 1.3)."""

import runpy
import warnings

from kryptogram import cyclelab as _new
from kryptogram.cyclelab import *  # noqa: F403

warnings.warn("modulo rinominato: usa kryptogram.cyclelab (rimosso nella 1.3)", DeprecationWarning,
              stacklevel=1 if __name__ == "__main__" else 2)

CycleLabNexaBridge = _new.CycleLabBridge  # vecchio nome della classe (alias deprecato)
globals().update({k: v for k, v in vars(_new).items() if k.startswith("_") and not k.startswith("__")})

if __name__ == "__main__":
    runpy.run_module("kryptogram.cyclelab", run_name="__main__")
