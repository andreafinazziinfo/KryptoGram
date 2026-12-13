"""Alias deprecati dei nomi pubblici rinominati nella 1.2 (rimossi nella 1.3).

Questo file e' l'unico, insieme agli shim di primo livello, a contenere i vecchi nomi del progetto.
"""

from __future__ import annotations

import importlib
import warnings

# vecchio nome -> (modulo del pacchetto, nuovo nome)
RENAMED: dict[str, tuple[str, str]] = {
    "italian_to_nexa": ("alphabet", "italian_to_glyphs"),
    "nexa_to_italian": ("alphabet", "glyphs_to_italian"),
    "validate_nexa": ("alphabet", "validate_glyphs"),
    "CycleLabNexaBridge": ("cyclelab", "CycleLabBridge"),
}


def resolve_deprecated(name: str, package: str = "kryptogram") -> object:
    """Restituisce l'oggetto con il nuovo nome emettendo un DeprecationWarning; AttributeError se ignoto."""
    try:
        module, new_name = RENAMED[name]
    except KeyError:
        raise AttributeError(f"module {package!r} has no attribute {name!r}") from None
    warnings.warn(
        f"{name} e' stato rinominato: usa {package}.{module}.{new_name} (alias rimosso nella 1.3)",
        DeprecationWarning,
        stacklevel=3,
    )
    return getattr(importlib.import_module(f"{package}.{module}"), new_name)
