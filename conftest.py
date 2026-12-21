"""Pytest configuration and root import resolution."""

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

# Assicura che la root del repository sia sempre in sys.path
root_dir = Path(__file__).resolve().parent
if str(root_dir) not in sys.path:
    sys.path.insert(0, str(root_dir))


@pytest.fixture(autouse=True)
def _consenso_ganci_di_test(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """KI-4: gli hook KRYPTOGRAM_TEST_FAST_KDF / _FAKE_FIDO2 richiedono KRYPTOGRAM_ALLOW_TEST_HOOKS=1.

    Solo la suite di test lo imposta (anche per i sotto-processi, che ereditano os.environ).
    """
    monkeypatch.setenv("KRYPTOGRAM_ALLOW_TEST_HOOKS", "1")
    yield
