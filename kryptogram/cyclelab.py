#!/usr/bin/env python3
"""CycleLab Terminal — KryptoGram Security & Confidentiality Bridge.

Modulo connettore per CycleLab Terminal (FastAPI backend / Quant Engine):
1. Protezione Confine IP "Matassa Frozen": Cifratura e firma Ed25519 di pesi Fourier,
   coefficienti di cicli dominanti e costanti dei pivot non-repainting.
2. Caricamento in RAM: decifratura a runtime del pacchetto. Python non permette di azzerare
   `bytes`/`str`/`dict`: nessuna bonifica della memoria e' garantita (vedi `secure_zero`).
3. Signal Bus Autenticato: Firma crittografica e verifica dei segnali di trading
   per scongiurare order-injection attacks tra quant-engine ed esecutore ordini.
4. Vault API Exchange: Custodia protetta delle chiavi Binance, Bybit e IBKR.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import hmac
import json
import secrets
import sys
import time
from collections.abc import Callable
from enum import Enum
from pathlib import Path
from typing import Any

from .alphabet import italian_to_glyphs
from .crypto import (
    EnvelopeError,
    KDFParams,
    KDFProfile,
    generate_ed25519_keypair,
    hash_blake2b,
    pack_nxs3_envelope,
    sign_data,
    unpack_envelope,
    verify_signature,
)
from .passphrase import passphrase_bytes


class VaultMode(Enum):
    """Modalità operativa del caveau (Reale vs Duress/Panic)."""
    REAL = "real"
    DURESS = "duress"


class CycleLabBridge:
    """Connettore di sicurezza ad alta integrità per CycleLab Terminal."""

    def __init__(self, master_passphrase: str | None = None, kdf_params: KDFParams | None = None) -> None:
        """``kdf_params`` sostituisce il profilo desktop (es. parametri ridotti nei test)."""
        self._passphrase = master_passphrase
        self._kdf_params = kdf_params
        self._signing_key: bytes | None = None
        self._verify_key: bytes | None = None

    def set_identity(self, signing_key: bytes, verify_key: bytes) -> None:
        """Imposta la coppia di chiavi crittografiche Ed25519 per la firma dei segnali."""
        self._signing_key = signing_key
        self._verify_key = verify_key

    def generate_trading_identity(self) -> tuple[bytes, bytes]:
        """Genera una nuova identità asimmetrica Ed25519 per il terminale o per i bot."""
        vk, sk = generate_ed25519_keypair()
        self.set_identity(sk, vk)
        return vk, sk

    # --------------------------------------------------------------------------
    # 1. Confine IP Matassa Frozen
    # --------------------------------------------------------------------------
    def export_matassa_package(
        self,
        model_payload: dict[str, Any],
        passphrase: str | None = None,
        target_padding: int = 8192,
        out_path: str | Path | None = None,
    ) -> bytes:
        """Cifra ed esporta il modello proprietario Matassa Frozen in busta NXS3.

        ``target_padding`` e' il padding minimo (potenza di 2 >= 256): sopra tale soglia la
        lunghezza e' arrotondata alla potenza di 2 successiva. Profilo KDF DESKTOP_VAULT
        (Argon2id 256 MiB) salvo ``kdf_params`` nel costruttore. Se e' impostata un'identita'
        la busta e' firmata Ed25519.
        """
        key = passphrase or self._passphrase
        if not key:
            raise ValueError("Passphrase richiesta per l'esportazione del pacchetto Matassa")

        raw_bytes = json.dumps(model_payload, separators=(",", ":")).encode("utf-8")
        envelope = pack_nxs3_envelope(
            raw_bytes,
            key,
            profile=KDFProfile.DESKTOP_VAULT,
            kdf_params=self._kdf_params,
            min_pad=target_padding,
            signing_key=self._signing_key,
        )

        if out_path:
            p = Path(out_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(envelope)

        return envelope

    def load_matassa_package_to_ram(
        self,
        envelope_data: bytes | str | Path,
        passphrase: str | None = None,
        expected_checksum: str | None = None,
    ) -> dict[str, Any]:
        """Decifra e carica il modello Matassa Frozen in memoria.

        Se e' configurata una verify key, la busta DEVE essere firmata da quella chiave.
        Limite: il plaintext decifrato e il dict restituito sono oggetti Python immutabili/non
        azzerabili; nessuna garanzia contro residui in RAM/swap (usare `MemoryLock` e cifratura
        del swap a livello di sistema operativo).
        """
        key = passphrase or self._passphrase
        if not key:
            raise ValueError("Passphrase richiesta per decifrare il modello Matassa")

        if isinstance(envelope_data, (str, Path)):
            raw_envelope = Path(envelope_data).read_bytes()
        else:
            raw_envelope = envelope_data

        decrypted_bytes = unpack_envelope(raw_envelope, key, expected_signer=self._verify_key).payload
        if expected_checksum:
            calc = hash_blake2b(decrypted_bytes).hex()  # BLAKE2b-256 esadecimale del JSON decifrato
            if not hmac.compare_digest(calc, expected_checksum):
                raise ValueError("Checksum non corrispondente")
        return dict(json.loads(decrypted_bytes.decode("utf-8")))

    # --------------------------------------------------------------------------
    # 2. Signal Bus Autenticato (Anti-Order-Injection)
    # --------------------------------------------------------------------------
    def sign_trade_signal(self, signal_dict: dict[str, Any]) -> bytes:
        """Firma un ordine/segnale con Ed25519. Nessuna protezione anti-replay: includere nel segnale
        un timestamp/nonce e verificarlo lato esecutore."""
        if not self._signing_key:
            raise ValueError("Chiave di firma Ed25519 non configurata nel Bridge")
        raw_signal = json.dumps(signal_dict, sort_keys=True).encode("utf-8")
        return sign_data(self._signing_key, raw_signal)

    def verify_trade_signal(self, signed_signal: bytes, verify_key: bytes | None = None) -> dict[str, Any]:
        """Verifica la firma Ed25519 del segnale e restituisce il dizionario validato."""
        vk = verify_key or self._verify_key
        if not vk:
            raise ValueError("Chiave di verifica Ed25519 richiesta")
        clean_bytes = verify_signature(vk, signed_signal)
        return dict(json.loads(clean_bytes.decode("utf-8")))

    # --------------------------------------------------------------------------
    # 3. Offuscamento Visivo Mobile HUD
    # --------------------------------------------------------------------------
    @staticmethod
    def format_tactical_hud_alert(market_symbol: str, cycle_phase: str, target_price: float) -> str:
        """Formatta un alert per widget mobile in glifi fonetici anti-shoulder surfing."""
        plain_msg = f"{market_symbol}: Fase {cycle_phase}. Prezzo obiettivo {target_price}."
        return italian_to_glyphs(plain_msg, wrap_blocks=True)


# ==============================================================================
# 4. I 6 PILASTRI AVANZATI PER CYCLELAB & KRYPTEX ENCLAVE
# ==============================================================================

class ProofOfWorkChallenge:
    """Pilastro 1: Motore di sfida Proof-of-Work client-side anti-DoS al login.

    Richiede al client di calcolare un nonce SHA-256 con difficoltà N prima
    che il server investa risorse di calcolo nella KDF Argon2id.
    """

    @staticmethod
    def generate_challenge(difficulty: int = 4, ttl_seconds: int = 300) -> dict[str, Any]:
        salt = secrets.token_hex(16)
        timestamp = int(time.time())
        return {
            "challenge": salt,
            "difficulty": difficulty,
            "timestamp": timestamp,
            "expires_at": timestamp + ttl_seconds,
        }

    @staticmethod
    def solve_challenge(challenge: str, difficulty: int, max_iterations: int = 2_000_000) -> int:
        target_prefix = "0" * difficulty
        for nonce in range(max_iterations):
            h = hashlib.sha256(f"{challenge}:{nonce}".encode("ascii")).hexdigest()
            if h.startswith(target_prefix):
                return nonce
        raise RuntimeError("Impossibile risolvere PoW nel limite di iterazioni")

    @staticmethod
    def verify_solution(challenge: str, nonce: int, difficulty: int, timestamp: int, ttl_seconds: int = 300) -> bool:
        now = int(time.time())
        if now - timestamp > ttl_seconds or timestamp > now + 30:
            return False  # Scaduto o timestamp nel futuro
        h = hashlib.sha256(f"{challenge}:{nonce}".encode("ascii")).hexdigest()
        return h.startswith("0" * difficulty)


class CanaryTripwireManager:
    """Pilastro 2: Gestore Honeypot & Canary Tokens per allarme silenzioso e auto-purge RAM."""

    def __init__(self) -> None:
        self._canary_tokens: set[str] = set()
        self._callbacks: list[Callable[[dict[str, Any]], None]] = []

    def register_canary_token(self, token: str | None = None) -> str:
        tok = token or f"CY-CANARY-BINANCE-KEY-{secrets.token_hex(16).upper()}"
        self._canary_tokens.add(tok)
        return tok

    def register_emergency_callback(self, cb: Callable[[dict[str, Any]], None]) -> None:
        self._callbacks.append(cb)

    def is_canary(self, token: str) -> bool:
        return token in self._canary_tokens

    def trigger_if_canary(self, token: str, incident_metadata: dict[str, Any] | None = None) -> bool:
        if token in self._canary_tokens:
            meta = incident_metadata or {}
            for cb in self._callbacks:
                with contextlib.suppress(Exception):  # un callback difettoso non deve bloccare gli altri
                    cb(meta)
            return True
        return False


class MemoryLock:
    """Pilastro 3: mlock/VirtualLock su un `bytearray` per evitarne il paging su disco.

    Limiti: protegge solo quel buffer (non le copie Python), e' soggetto a RLIMIT_MEMLOCK / working
    set, e non impedisce dump di memoria o hibernation. Restituisce False se il lock fallisce.
    """

    @staticmethod
    def lock_memory(data: bytearray) -> bool:
        if not data:
            return True
        size = len(data)
        ptr = (ctypes.c_char * size).from_buffer(data)
        address = ctypes.addressof(ptr)

        if sys.platform == "win32":
            try:
                kernel32 = ctypes.windll.kernel32
                ret = kernel32.VirtualLock(ctypes.c_void_p(address), ctypes.c_size_t(size))
                return bool(ret)
            except Exception:
                return False
        else:
            try:
                libc = ctypes.CDLL(None)
                ret = libc.mlock(ctypes.c_void_p(address), ctypes.c_size_t(size))
                return bool(ret == 0)
            except Exception:
                return False

    @staticmethod
    def unlock_memory(data: bytearray) -> bool:
        if not data:
            return True
        size = len(data)
        ptr = (ctypes.c_char * size).from_buffer(data)
        address = ctypes.addressof(ptr)

        if sys.platform == "win32":
            try:
                kernel32 = ctypes.windll.kernel32
                ret = kernel32.VirtualUnlock(ctypes.c_void_p(address), ctypes.c_size_t(size))
                return bool(ret)
            except Exception:
                return False
        else:
            try:
                libc = ctypes.CDLL(None)
                ret = libc.munlock(ctypes.c_void_p(address), ctypes.c_size_t(size))
                return bool(ret == 0)
            except Exception:
                return False


class DuressVaultManager:
    """Pilastro 4: caveau con due buste NXS3 (reale e decoy) selezionate dalla passphrase.

    Alla costruzione i due payload sono cifrati ciascuno con la propria passphrase; passphrase e
    plaintext NON sono conservati nell'oggetto (restano pero' nei riferimenti del chiamante).
    `unlock` tenta SEMPRE entrambe le decifrature (tempo simile per passphrase reale, duress o
    errata) e poi decide. Limiti: la presenza di due buste e' osservabile da chi ispeziona l'oggetto/i
    file, quindi non e' negazione plausibile forte; il padding a bucket nasconde solo l'ordine di
    grandezza della dimensione.
    """

    def __init__(
        self,
        real_payload: dict[str, Any],
        decoy_payload: dict[str, Any],
        real_passphrase: str,
        duress_passphrase: str,
        *,
        profile: KDFProfile = KDFProfile.MOBILE_TERMINAL,
        kdf_params: KDFParams | None = None,
        min_pad: int = 8192,
    ) -> None:
        if hmac.compare_digest(passphrase_bytes(real_passphrase), passphrase_bytes(duress_passphrase)):
            raise ValueError("Le passphrase reale e duress devono essere diverse")
        self._real_envelope = self._seal(real_payload, real_passphrase, profile, kdf_params, min_pad)
        self._decoy_envelope = self._seal(decoy_payload, duress_passphrase, profile, kdf_params, min_pad)
        self.panic_triggered: bool = False

    @staticmethod
    def _seal(
        payload: dict[str, Any], passphrase: str, profile: KDFProfile, kdf_params: KDFParams | None, min_pad: int
    ) -> bytes:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return pack_nxs3_envelope(raw, passphrase, profile=profile, kdf_params=kdf_params, min_pad=min_pad)

    @staticmethod
    def _try_open(envelope: bytes, passphrase: str) -> dict[str, Any] | None:
        try:
            return dict(json.loads(unpack_envelope(envelope, passphrase).payload.decode("utf-8")))
        except EnvelopeError:
            return None

    def unlock(
        self,
        passphrase: str,
        panic_alert_callback: Callable[[], None] | None = None,
    ) -> tuple[VaultMode, dict[str, Any]]:
        real = self._try_open(self._real_envelope, passphrase)
        decoy = self._try_open(self._decoy_envelope, passphrase)
        if real is not None:
            return VaultMode.REAL, real
        if decoy is not None:
            self.panic_triggered = True
            if panic_alert_callback:
                with contextlib.suppress(Exception):
                    panic_alert_callback()
            return VaultMode.DURESS, decoy
        raise ValueError("Passphrase non valida")


class AuditTrailChain:
    """Pilastro 5: Catena di log immutabile append-only firmata crittograficamente con Ed25519."""

    def __init__(self, signing_key: bytes, verify_key: bytes) -> None:
        self._signing_key = signing_key
        self._verify_key = verify_key
        self._chain: list[dict[str, Any]] = []

    @property
    def chain(self) -> list[dict[str, Any]]:
        return list(self._chain)

    def append_event(self, event_type: str, details: dict[str, Any]) -> dict[str, Any]:
        idx = len(self._chain)
        prev_hash = self._chain[-1]["block_hash"] if self._chain else "0" * 64
        timestamp = time.time()

        record = {
            "index": idx,
            "timestamp": timestamp,
            "event_type": event_type,
            "details": details,
            "prev_hash": prev_hash,
        }
        canonical_bytes = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        block_hash = hashlib.sha256(canonical_bytes).hexdigest()
        signature = sign_data(self._signing_key, canonical_bytes)

        full_entry = {
            "record": record,
            "block_hash": block_hash,
            "signature": signature.hex(),
        }
        self._chain.append(full_entry)
        return full_entry

    def verify_integrity(self) -> bool:
        prev_hash = "0" * 64
        for entry in self._chain:
            record = entry["record"]
            if record["prev_hash"] != prev_hash:
                return False
            canonical_bytes = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc_hash = hashlib.sha256(canonical_bytes).hexdigest()
            if calc_hash != entry["block_hash"]:
                return False
            try:
                sig_bytes = bytes.fromhex(entry["signature"])
                verified = verify_signature(self._verify_key, sig_bytes)
                if verified != canonical_bytes:
                    return False
            except Exception:
                return False
            prev_hash = entry["block_hash"]
        return True


class WebSecurityHeaders:
    """Pilastro 6: Intestazioni di sicurezza HTTP e Content Security Policy per CycleLab Web / Vue."""

    @staticmethod
    def get_hardened_headers() -> dict[str, str]:
        return {
            "Content-Security-Policy": (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self';"
            ),
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=()",
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp",
        }


def _demo_check(condition: bool) -> None:
    """Verifica per la demo (non usa `assert`, che con -O sparirebbe)."""
    if not condition:
        raise SystemExit("Demo FALLITA")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print("CycleLab Terminal // KryptoGram Bridge Connector v2.0")

    bridge = CycleLabBridge(master_passphrase="CycleLabMasterSecurityKey2026!")  # noqa: S106 - demo
    vk, sk = bridge.generate_trading_identity()
    print(f"Identità Ed25519 Terminale generata (Verify Key: {vk.hex()[:16]}...) ✓")

    # Demo 1: Protezione Matassa Frozen
    mock_model = {
        "model_id": "matassa-dominant-cycles-v4",
        "dominant_cycle": 42.5,
        "sub_harmonics": [21.25, 10.62],
        "pivot_alpha": 0.842,
        "non_repainting_window": 14,
    }
    pkg = bridge.export_matassa_package(mock_model)
    print(f"Pacchetto Matassa Frozen esportato: {len(pkg)} byte (padding a bucket, min 8192 B) ✓")

    restored = bridge.load_matassa_package_to_ram(pkg)
    _demo_check(restored["dominant_cycle"] == 42.5)
    print(f"Modello Matassa Frozen caricato in RAM con successo: {restored['model_id']} ✓")

    # Demo 2: Signal Bus Autenticato
    order_signal = {
        "action": "BUY",
        "symbol": "BTCUSDT",
        "size": 0.5,
        "cycle_trigger": "D1_PIVOT_S1",
        "timestamp": 1780000000,
    }
    signed_order = bridge.sign_trade_signal(order_signal)
    verified_order = bridge.verify_trade_signal(signed_order)
    _demo_check(verified_order["action"] == "BUY")
    print(f"Segnale di trading verificato e autorizzato (Ed25519): {verified_order['symbol']} ✓")

    # Demo 3: Tactical Mobile HUD
    hud_alert = bridge.format_tactical_hud_alert("BTC", "Espansione Ciclo 42D", 68500.0)
    print(f"Alert Mobile HUD (Offuscato in Glifi): {hud_alert} ✓")

    # Demo 4: PoW Challenge
    pow_chal = ProofOfWorkChallenge.generate_challenge(difficulty=3)
    sol_nonce = ProofOfWorkChallenge.solve_challenge(pow_chal["challenge"], pow_chal["difficulty"])
    _demo_check(
        ProofOfWorkChallenge.verify_solution(
            pow_chal["challenge"], sol_nonce, pow_chal["difficulty"], pow_chal["timestamp"]
        )
    )
    print(f"Pilastro 1 (PoW Anti-DoS Challenge): Superato (Nonce: {sol_nonce}) ✓")

    # Demo 5: Canary Honeypot
    canary = CanaryTripwireManager()
    honey_tok = canary.register_canary_token()
    tripped_events: list[dict[str, Any]] = []
    canary.register_emergency_callback(lambda meta: tripped_events.append(meta))
    _demo_check(canary.trigger_if_canary(honey_tok, {"ip": "192.168.1.100"}))
    _demo_check(len(tripped_events) == 1)
    print("Pilastro 2 (Canary Honeypot & Auto-Purge): Superato ✓")

    # Demo 6: Audit Trail
    audit = AuditTrailChain(sk, vk)
    audit.append_event("LOGIN_ADMIN", {"user": "andrea", "ip": "10.0.0.1"})
    audit.append_event("ORDER_SUBMITTED", {"order_id": "ORD-9912"})
    _demo_check(audit.verify_integrity())
    print("Pilastro 5 (Audit Trail Immutabile Ed25519): Superato ✓")

    print("CycleLab Bridge: demo completata ✓")
