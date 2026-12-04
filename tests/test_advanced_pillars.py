"""Unit test suite per i 6 Pilastri di Sicurezza Avanzata (kryptogram/cyclelab.py).

Verifica formale conforme al Framework Operativo (1_DESIGN - 9 Pilastri):
1. Proof-of-Work Challenge (Anti-DoS / CPU Exhaustion)
2. Canary Tripwire & Honeypot Manager
3. Memory Locking (VirtualLock/mlock)
4. Duress Vault Anti-Coercizione Fisica
5. Audit Trail Immutabile Append-Only firmato Ed25519
6. Web Defense & CSP Headers
"""

from typing import Any

import pytest

from kryptogram.crypto import KDFParams, generate_ed25519_keypair
from kryptogram.cyclelab import (
    AuditTrailChain,
    CanaryTripwireManager,
    DuressVaultManager,
    MemoryLock,
    ProofOfWorkChallenge,
    VaultMode,
    WebSecurityHeaders,
)

FAST = KDFParams(8192, 1, 1)


def test_pow_challenge_generation_and_solving() -> None:
    """Verifica generazione, risoluzione e validazione del puzzle Proof-of-Work."""
    challenge_data = ProofOfWorkChallenge.generate_challenge(difficulty=3, ttl_seconds=60)
    chal = challenge_data["challenge"]
    diff = challenge_data["difficulty"]
    ts = challenge_data["timestamp"]

    # Risoluzione
    nonce = ProofOfWorkChallenge.solve_challenge(chal, diff)
    assert ProofOfWorkChallenge.verify_solution(chal, nonce, diff, ts, ttl_seconds=60) is True

    # Rifiuto nonce errato
    assert ProofOfWorkChallenge.verify_solution(chal, nonce + 1, diff, ts, ttl_seconds=60) is False

    # Rifiuto sfida scaduta
    assert ProofOfWorkChallenge.verify_solution(chal, nonce, diff, ts - 120, ttl_seconds=60) is False


def test_canary_tripwire_manager() -> None:
    """Verifica registrazione di token esca e attivazione immediata dei callback di emergenza."""
    canary = CanaryTripwireManager()
    token = canary.register_canary_token()

    assert canary.is_canary(token) is True
    assert canary.is_canary("LEGIT_TOKEN_123") is False

    incidents: list[dict[str, Any]] = []
    canary.register_emergency_callback(lambda meta: incidents.append(meta))

    # Attivazione honeypot
    triggered = canary.trigger_if_canary(token, {"source_ip": "198.51.100.23", "action": "UNAUTHORIZED_DB_READ"})
    assert triggered is True
    assert len(incidents) == 1
    assert incidents[0]["source_ip"] == "198.51.100.23"

    # Token non esca non attiva allarmi
    assert canary.trigger_if_canary("LEGIT_TOKEN_123") is False
    assert len(incidents) == 1


def test_memory_lock_and_unlock() -> None:
    """Verifica invocazione delle API di sistema VirtualLock/mlock sui buffer sensibili."""
    data = bytearray(b"MatassaSecretHarmonicsAndPivotCoefficients")
    # L'invocazione deve completare senza eccezioni
    locked = MemoryLock.lock_memory(data)
    assert isinstance(locked, bool)
    unlocked = MemoryLock.unlock_memory(data)
    assert isinstance(unlocked, bool)


def test_duress_vault_switching_and_panic_alarm() -> None:
    """Verifica separazione tra caveau reale e caveau di emergenza sotto minaccia fisica."""
    real_data = {"matassa_ip": "FORMULA_PROPRIETARIA_SEGRETISSIMA", "btc_balance": 15.5}
    decoy_data = {"matassa_ip": "MEDIA_MOBILE_SEMPLICE_SIMULATA", "btc_balance": 0.05}

    vault = DuressVaultManager(
        real_payload=real_data,
        decoy_payload=decoy_data,
        real_passphrase="RealEnclavePassword2026!",
        duress_passphrase="PanicDuressPassword911!",
        kdf_params=FAST,
    )

    # 1. Accesso Reale
    mode, payload = vault.unlock("RealEnclavePassword2026!")
    assert mode == VaultMode.REAL
    assert payload["matassa_ip"] == "FORMULA_PROPRIETARIA_SEGRETISSIMA"
    assert vault.panic_triggered is False

    # 2. Accesso sotto Coercizione (Duress)
    panic_alert_called: list[bool] = []
    mode_duress, payload_duress = vault.unlock(
        "PanicDuressPassword911!",
        panic_alert_callback=lambda: panic_alert_called.append(True),
    )
    assert mode_duress == VaultMode.DURESS
    assert payload_duress["matassa_ip"] == "MEDIA_MOBILE_SEMPLICE_SIMULATA"
    assert payload_duress["btc_balance"] == 0.05
    assert vault.panic_triggered
    assert len(panic_alert_called) == 1

    # 3. Password errata
    with pytest.raises(ValueError):
        vault.unlock("CompletelyWrongPassword!")


def test_duress_vault_keeps_no_plaintext_or_passphrases() -> None:
    """Dopo la costruzione l'oggetto contiene solo buste cifrate: niente passphrase ne' payload in chiaro."""
    real_pw, duress_pw = "RealEnclavePassword2026!", "PanicDuressPassword911!"
    vault = DuressVaultManager({"secret": "REAL-SECRET-VALUE"}, {"secret": "DECOY-VALUE"}, real_pw, duress_pw,
                               kdf_params=FAST)
    for value in vars(vault).values():
        assert not isinstance(value, (str, dict))
        if isinstance(value, bytes):
            assert value.startswith(b"NXS3")
            for needle in (real_pw, duress_pw, "REAL-SECRET-VALUE", "DECOY-VALUE"):
                assert needle.encode() not in value
    assert vault._real_envelope != vault._decoy_envelope  # type: ignore[attr-defined]
    assert len(vault._real_envelope) == len(vault._decoy_envelope)  # type: ignore[attr-defined]


def test_duress_vault_rejects_identical_passphrases() -> None:
    with pytest.raises(ValueError):
        DuressVaultManager({"a": 1}, {"a": 2}, "stessa-passphrase", "stessa-passphrase", kdf_params=FAST)


def test_duress_unlock_attempts_both_decryptions(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tempo simile: ogni unlock esegue due KDF, sia per la passphrase reale che per quella errata."""
    from kryptogram import cyclelab as cyclelab_bridge

    vault = DuressVaultManager({"a": 1}, {"a": 2}, "real-passphrase-1", "duress-passphrase-2", kdf_params=FAST)
    calls: list[int] = []
    original = cyclelab_bridge.unpack_envelope

    def counting(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(cyclelab_bridge, "unpack_envelope", counting)
    vault.unlock("real-passphrase-1")
    assert len(calls) == 2
    with pytest.raises(ValueError):
        vault.unlock("sbagliata")
    assert len(calls) == 4


def test_matassa_signed_package_requires_matching_identity() -> None:
    from kryptogram.cyclelab import CycleLabBridge

    signer = CycleLabBridge("pw-matassa", kdf_params=FAST)
    signer.generate_trading_identity()
    package = signer.export_matassa_package({"k": 1}, target_padding=1024)

    assert signer.load_matassa_package_to_ram(package) == {"k": 1}
    stranger = CycleLabBridge("pw-matassa", kdf_params=FAST)
    stranger.generate_trading_identity()
    with pytest.raises(ValueError):
        stranger.load_matassa_package_to_ram(package)
    # checksum BLAKE2b-256 del JSON decifrato
    import json as _json

    from kryptogram.crypto import hash_blake2b

    checksum = hash_blake2b(_json.dumps({"k": 1}, separators=(",", ":")).encode()).hex()
    assert signer.load_matassa_package_to_ram(package, expected_checksum=checksum) == {"k": 1}
    with pytest.raises(ValueError):
        signer.load_matassa_package_to_ram(package, expected_checksum="00" * 32)


def test_audit_trail_immutable_chain_and_tamper_detection() -> None:
    """Verifica append-only ledger firmato con Ed25519 e rilevamento di manomissioni."""
    vk, sk = generate_ed25519_keypair()
    audit = AuditTrailChain(signing_key=sk, verify_key=vk)

    audit.append_event("ADMIN_LOGIN", {"user": "andrea", "ip": "127.0.0.1"})
    audit.append_event("MATASSA_MODEL_LOADED", {"model_id": "matassa-v4-fourier"})
    audit.append_event("TRADE_ORDER_PLACED", {"symbol": "BTCUSDT", "action": "BUY", "qty": 0.5})

    assert len(audit.chain) == 3
    assert audit.verify_integrity() is True

    # Simulazione Manomissione: un hacker modifica il secondo record
    audit._chain[1]["record"]["details"]["model_id"] = "TAMPERED_FAKE_MODEL"
    assert not audit.verify_integrity()


def test_web_security_headers_compliance() -> None:
    """Verifica conformità degli header CSP e HSTS per frontend web."""
    headers = WebSecurityHeaders.get_hardened_headers()

    assert "Content-Security-Policy" in headers
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert "Strict-Transport-Security" in headers
    assert "max-age=63072000" in headers["Strict-Transport-Security"]
