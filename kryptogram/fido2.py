#!/usr/bin/env python3
"""KryptoGram - secondo fattore FIDO2 / YubiKey (WebAuthn PRF su CTAP2 ``hmac-secret``).

Specifica normativa: ``docs/spec-nxs3-fido2.md``.

Questo modulo contiene:
- :class:`PrfProvider`: interfaccia astratta (``enroll`` / ``evaluate``) usata dal livello crittografico;
- :class:`YubikeyPrfProvider`: implementazione reale con il pacchetto ``fido2`` (Yubico python-fido2 >= 2.0,
  importato solo all'uso: ``pip install kryptogram[yubikey]``);
- :class:`FakePrfProvider`: simulazione deterministica **solo per i test** (stessa semantica PRF delle chiavette);
- :class:`CredentialStore`: elenco **non segreto** delle credenziali registrate (``fido2.json``).

Nessuna funzione di questo modulo scrive su log o stampa PIN, output PRF o chiavi.
Questo modulo non importa ``kryptogram.crypto`` (nessuna dipendenza circolare).
"""

from __future__ import annotations

import base64
import contextlib
import functools
import getpass
import hashlib
import hmac
import importlib
import json
import os
import re
import sys
import tempfile
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_RP_ID = "kryptogram.local"
RP_NAME = "KryptoGram"
PRF_OUT_LEN = 32
PRF_INPUT_LEN = 32
ENV_CONFIG_DIR = "KRYPTOGRAM_CONFIG_DIR"
STORE_FILENAME = "fido2.json"
_STORE_VERSION = 1
_OPERATION_TIMEOUT_MS = 90_000
_INSTALL_HINT = "installa con: pip install kryptogram[yubikey]"


# --------------------------------------------------------------------------------------
# Errori
# --------------------------------------------------------------------------------------
class Fido2Error(Exception):
    """Errore FIDO2 (chiavetta, PIN, libreria, archivio credenziali)."""


class Fido2UnavailableError(Fido2Error):
    """Il pacchetto ``fido2`` non e' installato o non e' utilizzabile su questo sistema."""


class Fido2NoDeviceError(Fido2Error):
    """Nessuna chiavetta collegata, oppure nessuna contiene la credenziale richiesta."""


class Fido2CancelledError(Fido2Error):
    """Operazione annullata dall'utente o scaduta (tocco/PIN non forniti in tempo)."""


# --------------------------------------------------------------------------------------
# Tipi
# --------------------------------------------------------------------------------------
def b64u_encode(data: bytes) -> str:
    """Base64url senza padding."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64u_decode(text: str) -> bytes:
    """Decodifica Base64url (con o senza padding); ValueError se non valido."""
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


@dataclass(frozen=True)
class Credential:
    """Credenziale FIDO2 registrata. Solo dati NON segreti."""

    rp_id: str
    cred_id: bytes
    name: str
    created: str


def webauthn_prf_salt(prf_input: bytes) -> bytes:
    """Trasformazione di input WebAuthn PRF: ``SHA-256("WebAuthn PRF" || 0x00 || input)``."""
    return hashlib.sha256(b"WebAuthn PRF\x00" + prf_input).digest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_rp_id(rp_id: str) -> None:
    if not 1 <= len(rp_id) <= 253 or not rp_id.isascii():
        raise Fido2Error("rp_id non valido (1..253 caratteri ASCII)")


# --------------------------------------------------------------------------------------
# Descrittore di credenziale registrata dal browser (import / export)
# --------------------------------------------------------------------------------------
DESCRIPTOR_VERSION = 1
DESCRIPTOR_MAX_BYTES = 8192
MAX_NAME_LEN = 64
MAX_CRED_ID_LEN = 1023
_DESCRIPTOR_KEYS = ("version", "name", "rp_id", "cred_id", "created")
_LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_B64U_RE = re.compile(r"[A-Za-z0-9_-]+")
_CREATED_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def validate_hostname_rp_id(rp_id: Any) -> str:
    """Valida un ``rp_id`` di una credenziale importata: hostname minuscolo, senza schema/porta/percorso/IP."""
    if not isinstance(rp_id, str) or not 1 <= len(rp_id) <= 253 or not rp_id.isascii():
        raise Fido2Error("rp_id non valido (1..253 caratteri ASCII)")
    if rp_id != rp_id.lower():
        raise Fido2Error("rp_id non valido: deve essere minuscolo")
    if any(ch in rp_id for ch in ":/?#@[] \\"):
        raise Fido2Error("rp_id non valido: niente schema, porta, percorso o indirizzi IP (solo il nome dell'host)")
    labels = rp_id.split(".")
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        raise Fido2Error("rp_id non valido: ammesse solo lettere, cifre, trattini e punti (nome host)")
    if labels[-1].isdigit():
        raise Fido2Error("rp_id non valido: gli indirizzi IP non sono ammessi come rp_id WebAuthn")
    return rp_id


def validate_credential_name(name: Any) -> str:
    """Nome credenziale: stringa non vuota, al massimo 64 caratteri, senza caratteri di controllo."""
    if not isinstance(name, str) or not 1 <= len(name) <= MAX_NAME_LEN or not name.isprintable():
        raise Fido2Error(f"nome non valido (1..{MAX_NAME_LEN} caratteri stampabili)")
    return name


def check_new_credential_name(name: Any) -> str:
    """Nome di una credenziale NUOVA (registrazione, aggiunta, import): 1..64 caratteri stampabili.

    Le voci gia' salvate con nomi piu' lunghi continuano a caricarsi (``CredentialStore.load`` non lo applica).
    """
    if not isinstance(name, str) or not name:
        raise Fido2Error(f"nome credenziale non valido: servono da 1 a {MAX_NAME_LEN} caratteri stampabili")
    if len(name) > MAX_NAME_LEN:
        raise Fido2Error(f"nome credenziale troppo lungo ({len(name)} caratteri): il massimo e' {MAX_NAME_LEN}")
    if not name.isprintable():
        raise Fido2Error("nome credenziale non valido: contiene caratteri di controllo o non stampabili")
    return name


def credential_descriptor(cred: Credential) -> str:
    """Descrittore JSON (stesso formato esportato dal browser): 2 spazi di indentazione e a capo finale."""
    payload = {
        "version": DESCRIPTOR_VERSION,
        "name": cred.name,
        "rp_id": cred.rp_id,
        "cred_id": b64u_encode(cred.cred_id),
        "created": cred.created,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def parse_credential_descriptor(text: str, name_override: str | None = None) -> Credential:
    """Valida in modo rigoroso un descrittore JSON e restituisce la :class:`Credential`.

    Solleva :class:`Fido2Error` (messaggio italiano, senza dati segreti) per ogni campo non valido.
    """
    if len(text.encode("utf-8", "replace")) > DESCRIPTOR_MAX_BYTES:
        raise Fido2Error("descrittore troppo grande")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise Fido2Error("descrittore non valido: JSON non leggibile") from exc
    if not isinstance(data, dict):
        raise Fido2Error("descrittore non valido: atteso un oggetto JSON")
    version = data.get("version")
    if type(version) is not int or version != DESCRIPTOR_VERSION:
        raise Fido2Error(f"versione del descrittore non supportata (attesa {DESCRIPTOR_VERSION})")
    if set(data) != set(_DESCRIPTOR_KEYS):
        raise Fido2Error("descrittore non valido: campi mancanti o sconosciuti "
                         f"(attesi: {', '.join(_DESCRIPTOR_KEYS)})")
    name = validate_credential_name(name_override if name_override is not None else data["name"])
    rp_id = validate_hostname_rp_id(data["rp_id"])
    cid_text, created = data["cred_id"], data["created"]
    if not isinstance(cid_text, str) or not _B64U_RE.fullmatch(cid_text):
        raise Fido2Error("cred_id non valido: atteso Base64url senza padding")
    try:
        cred_id = b64u_decode(cid_text)
    except ValueError as exc:
        raise Fido2Error("cred_id non valido: Base64url non decodificabile") from exc
    if b64u_encode(cred_id) != cid_text:
        raise Fido2Error("cred_id non valido: Base64url non canonico")
    if not 1 <= len(cred_id) <= MAX_CRED_ID_LEN:
        raise Fido2Error(f"cred_id non valido: lunghezza 1..{MAX_CRED_ID_LEN} byte")
    if not isinstance(created, str) or not _CREATED_RE.fullmatch(created):
        raise Fido2Error("created non valido: atteso formato AAAA-MM-GGThh:mm:ssZ (UTC)")
    try:
        datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise Fido2Error("created non valido: data o ora inesistente") from exc
    return Credential(rp_id, cred_id, name, created)


def origin_for_rp_id(rp_id: str) -> str:
    """Origine usata nei client data della CLI per una credenziale con questo ``rp_id``.

    ``https://<rp_id>``; ``localhost`` (e ``*.localhost``) usano ``http://`` perche' python-fido2 e l'API WebAuthn
    di Windows accettano origini non-https solo per localhost. Nessuna porta: l'origine non e' mai vista
    dall'autenticatore (vedi docs/spec-nxs3-fido2.md, "Credenziali registrate dal browser").
    """
    if rp_id == "localhost" or rp_id.endswith(".localhost"):
        return f"http://{rp_id}"
    return f"https://{rp_id}"


class PrfProvider(ABC):
    """Sorgente di output PRF a 32 byte legati a una credenziale FIDO2."""

    @abstractmethod
    def enroll(self, rp_id: str, name: str) -> Credential:
        """Crea una credenziale non discoverable con PRF abilitato."""

    @abstractmethod
    def evaluate(
        self, rp_id: str, cred_ids: Sequence[bytes], prf_inputs: Mapping[bytes, bytes]
    ) -> tuple[bytes, bytes]:
        """Restituisce ``(cred_id_usata, prf_out_32)``.

        L'autenticatore sceglie quale tra ``cred_ids`` possiede; ``prf_inputs`` associa a ogni ``cred_id``
        il suo input PRF (32 byte). Solleva :class:`Fido2NoDeviceError` se nessuna e' disponibile e
        :class:`Fido2CancelledError` se l'utente annulla.
        """


class OncePrfProvider(PrfProvider):
    """Avvolge un provider per UNA decifratura: ogni valutazione avviene al massimo una volta (KI-26).

    L'output PRF non dipende dalla passphrase: se serve il secondo tentativo con la passphrase non normalizzata, PIN e
    tocco non si chiedono di nuovo. Vive solo per la durata della chiamata.
    """

    def __init__(self, inner: PrfProvider) -> None:
        self._inner = inner
        self._seen: dict[tuple[str, tuple[bytes, ...]], tuple[bytes, bytes] | Fido2NoDeviceError] = {}

    def enroll(self, rp_id: str, name: str) -> Credential:
        return self._inner.enroll(rp_id, name)

    def evaluate(
        self, rp_id: str, cred_ids: Sequence[bytes], prf_inputs: Mapping[bytes, bytes]
    ) -> tuple[bytes, bytes]:
        key = (rp_id, tuple(cred_ids))
        if key not in self._seen:
            try:
                self._seen[key] = self._inner.evaluate(rp_id, cred_ids, prf_inputs)
            except Fido2NoDeviceError as exc:
                self._seen[key] = exc
        found = self._seen[key]
        if isinstance(found, Fido2NoDeviceError):
            raise found
        return found


@dataclass
class Fido2EncryptParams:
    """Parametri di cifratura FIDO2 per ``pack_nxs3_envelope``.

    ``credentials``: credenziali per cui creare uno slot (1..8). ``confirm`` (opzionale) viene chiamata prima
    di ogni credenziale; se restituisce False la credenziale e' saltata. Le credenziali senza slot
    (saltate o non presenti) finiscono in ``skipped`` dopo la cifratura.
    """

    provider: PrfProvider
    credentials: Sequence[Credential]
    confirm: Callable[[Credential], bool] | None = None
    skipped: list[Credential] = field(default_factory=list)


# --------------------------------------------------------------------------------------
# Provider fittizio (SOLO TEST)
# --------------------------------------------------------------------------------------
class FakePrfProvider(PrfProvider):
    """Simulazione deterministica di una chiavetta PRF. **INSICURA: solo per test e vettori.**

    Ogni credenziale ha un segreto ``HMAC-SHA256(seed, "secret" || cred_id)``; l'output e'
    ``HMAC-SHA256(segreto, SHA-256("WebAuthn PRF" || 0x00 || input))``, come una chiavetta reale.

    - ``present``: insieme di ``cred_id`` posseduti dal "dispositivo" (None = li possiede tutti);
    - ``connected=False``: nessun dispositivo collegato;
    - ``cancel=True``: l'utente annulla ogni operazione.
    """

    def __init__(
        self,
        seed: bytes,
        *,
        present: Iterable[bytes] | None = None,
        connected: bool = True,
        cancel: bool = False,
    ) -> None:
        if not seed:
            raise ValueError("seed vuoto")
        self._seed = seed
        self.present: set[bytes] | None = set(present) if present is not None else None
        self.connected = connected
        self.cancel = cancel
        self.evaluations = 0

    def _cred_secret(self, cred_id: bytes) -> bytes:
        return hmac.new(self._seed, b"secret" + cred_id, hashlib.sha256).digest()

    def enroll(self, rp_id: str, name: str) -> Credential:
        _check_rp_id(rp_id)
        check_new_credential_name(name)
        if self.cancel:
            raise Fido2CancelledError("operazione annullata")
        if not self.connected:
            raise Fido2NoDeviceError("nessuna chiavetta collegata")
        cred_id = hmac.new(self._seed, b"cred" + rp_id.encode("ascii") + b"\x00" + name.encode("utf-8"),
                           hashlib.sha256).digest()
        if self.present is not None:
            self.present.add(cred_id)
        return Credential(rp_id, cred_id, name, "2026-01-01T00:00:00Z")

    def evaluate(
        self, rp_id: str, cred_ids: Sequence[bytes], prf_inputs: Mapping[bytes, bytes]
    ) -> tuple[bytes, bytes]:
        _check_rp_id(rp_id)
        if self.cancel:
            raise Fido2CancelledError("operazione annullata")
        if not self.connected:
            raise Fido2NoDeviceError("nessuna chiavetta collegata")
        for cid in cred_ids:
            if self.present is not None and cid not in self.present:
                continue
            prf_input = prf_inputs[cid]
            if len(prf_input) != PRF_INPUT_LEN:
                raise Fido2Error("input PRF di lunghezza errata")
            self.evaluations += 1
            out = hmac.new(self._cred_secret(cid), webauthn_prf_salt(prf_input), hashlib.sha256).digest()
            return cid, out
        raise Fido2NoDeviceError("nessuna chiavetta collegata contiene la credenziale richiesta")


# --------------------------------------------------------------------------------------
# Provider reale: python-fido2 >= 2.0
# --------------------------------------------------------------------------------------
def _load_fido2() -> Any:
    """Importa ``fido2`` solo quando serve, con messaggio italiano se manca o e' troppo vecchio."""
    try:
        importlib.import_module("fido2.client")
        importlib.import_module("fido2.hid")
        importlib.import_module("fido2.webauthn")
        ext = importlib.import_module("fido2.ctap2.extensions")
    except ImportError as exc:
        raise Fido2UnavailableError(f"pacchetto 'fido2' non disponibile ({_INSTALL_HINT})") from exc
    if not hasattr(ext, "AuthenticatorExtensionsPRFInputs"):
        raise Fido2UnavailableError(f"'fido2' troppo vecchio: serve la versione 2.x ({_INSTALL_HINT})")
    return importlib.import_module("fido2")


def _make_interaction() -> Any:
    """Istanza di ``UserInteraction`` con PIN da terminale (getpass) e avviso di tocco."""
    base: Any = importlib.import_module("fido2.client").UserInteraction

    class TerminalInteraction(base):  # type: ignore[misc,unused-ignore]
        def prompt_up(self) -> None:
            print("Tocca la YubiKey...", file=sys.stderr, flush=True)

        def request_pin(self, permissions: Any, rp_id: str | None) -> str | None:
            try:
                pin = getpass.getpass("PIN della YubiKey: ")
            except (EOFError, KeyboardInterrupt, OSError):
                return None
            return pin or None

        def request_uv(self, permissions: Any, rp_id: str | None) -> bool:
            print("Verifica utente richiesta sulla YubiKey...", file=sys.stderr, flush=True)
            return True

    return TerminalInteraction()


class YubikeyPrfProvider(PrfProvider):
    """Provider reale basato su ``fido2`` (Yubico python-fido2 2.x).

    Selezione del client: su Windows, se ``WindowsClient.is_available()`` e il processo non e' amministratore,
    si usa l'API WebAuthn di Windows (PRF consentito, PIN/tocco gestiti da Windows); altrimenti si
    enumerano i dispositivi ``CtapHidDevice.list_devices()`` con ``Fido2Client``.
    """

    def __init__(self, timeout_ms: int = _OPERATION_TIMEOUT_MS) -> None:
        self.timeout_ms = timeout_ms
        _load_fido2()

    # ---- selezione client (ganci sostituibili nei test) ----
    @staticmethod
    def _is_windows() -> bool:
        return sys.platform == "win32"

    @staticmethod
    def _is_admin() -> bool:
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined,unused-ignore]
        except (AttributeError, OSError):
            return False

    @staticmethod
    def _windows_client_available() -> bool:
        try:
            win = importlib.import_module("fido2.client.windows")
            return bool(win.WindowsClient.is_available())
        except (ImportError, AttributeError, OSError):
            return False

    @staticmethod
    def _collector(rp_id: str) -> Any:
        client_mod = importlib.import_module("fido2.client")
        return client_mod.DefaultClientDataCollector(origin_for_rp_id(rp_id))

    def _make_windows_client(self, rp_id: str) -> Any:
        win = importlib.import_module("fido2.client.windows")
        return win.WindowsClient(self._collector(rp_id))

    def _hid_devices(self) -> Iterator[Any]:
        hid = importlib.import_module("fido2.hid")
        devices: Iterator[Any] = iter(hid.CtapHidDevice.list_devices())
        return devices

    def _make_hid_client(self, device: Any, rp_id: str) -> Any:
        client_mod = importlib.import_module("fido2.client")
        return client_mod.Fido2Client(device, self._collector(rp_id), user_interaction=_make_interaction())

    def _use_windows_client(self) -> bool:
        return self._is_windows() and self._windows_client_available() and not self._is_admin()

    def _clients(self, rp_id: str) -> Iterator[tuple[Any, Callable[[], None]]]:
        """Genera ``(client, close)``; ``close`` libera il dispositivo HID."""
        if self._use_windows_client():
            yield self._make_windows_client(rp_id), (lambda: None)
            return
        try:
            devices = self._hid_devices()
            for dev in devices:
                try:
                    client = self._make_hid_client(dev, rp_id)
                except Exception:  # noqa: BLE001  dispositivo HID non utilizzabile: prova il prossimo
                    with contextlib.suppress(Exception):
                        dev.close()
                    continue
                yield client, functools.partial(_close_quietly, dev)
        except OSError as exc:
            raise Fido2NoDeviceError(_hid_hint(exc)) from exc

    # ---- operazioni ----
    def enroll(self, rp_id: str, name: str) -> Credential:
        _check_rp_id(rp_id)
        check_new_credential_name(name)
        found_client = False
        for client, close in self._clients(rp_id):
            found_client = True
            win = self._use_windows_client()
            # Windows abilita hmac-secret solo con un 'eval' PRF non vuoto: valore casuale scartato.
            prf: dict[str, Any] = {"eval": {"first": os.urandom(PRF_INPUT_LEN)}} if win else {}
            options = {
                "rp": {"id": rp_id, "name": RP_NAME},
                "user": {"id": os.urandom(32), "name": name, "displayName": name},
                "challenge": os.urandom(32),
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}],
                "authenticatorSelection": {"residentKey": "discouraged", "userVerification": "required"},
                "attestation": "none",
                "timeout": self.timeout_ms,
                "extensions": {"prf": prf},
            }
            try:
                response = client.make_credential(options)
            except Exception as exc:  # noqa: BLE001
                if _client_error_code(exc) == "DEVICE_INELIGIBLE":
                    continue
                raise _translate_error(exc) from exc
            finally:
                close()
            ext = response.client_extension_results
            prf_out = getattr(ext, "prf", None)
            if getattr(prf_out, "enabled", None) is not True:
                raise Fido2Error("la chiavetta non supporta PRF/hmac-secret: serve una YubiKey 5 con firmware >= 5.2")
            return Credential(rp_id, bytes(response.raw_id), name, _now_iso())
        raise Fido2NoDeviceError("nessuna chiavetta FIDO2 trovata: collega la YubiKey e riprova"
                                 if not found_client else "nessuna chiavetta utilizzabile")

    def evaluate(
        self, rp_id: str, cred_ids: Sequence[bytes], prf_inputs: Mapping[bytes, bytes]
    ) -> tuple[bytes, bytes]:
        _check_rp_id(rp_id)
        if not cred_ids:
            raise Fido2Error("nessuna credenziale richiesta")
        for cid in cred_ids:
            if len(prf_inputs[cid]) != PRF_INPUT_LEN:
                raise Fido2Error("input PRF di lunghezza errata")
        eval_by_cred = {b64u_encode(cid): {"first": prf_inputs[cid]} for cid in cred_ids}
        found_client = False
        for client, close in self._clients(rp_id):
            found_client = True
            options = {
                "challenge": os.urandom(32),
                "rpId": rp_id,
                "allowCredentials": [{"type": "public-key", "id": cid} for cid in cred_ids],
                "userVerification": "required",
                "timeout": self.timeout_ms,
                "extensions": {"prf": {"evalByCredential": eval_by_cred}},
            }
            try:
                selection = client.get_assertion(options)
                response = selection.get_response(0)
            except Exception as exc:  # noqa: BLE001
                if _client_error_code(exc) == "DEVICE_INELIGIBLE":
                    continue
                raise _translate_error(exc) from exc
            finally:
                close()
            used = bytes(response.raw_id)
            first = _extract_prf_first(response.client_extension_results)
            if used not in prf_inputs or first is None or len(first) != PRF_OUT_LEN:
                raise Fido2Error("la chiavetta non ha restituito un output PRF valido")
            return used, first
        if found_client:
            raise Fido2NoDeviceError("nessuna chiavetta collegata contiene una delle credenziali richieste")
        raise Fido2NoDeviceError("nessuna chiavetta FIDO2 trovata: collega la YubiKey e riprova")


def _close_quietly(device: Any) -> None:
    with contextlib.suppress(Exception):
        device.close()


def _hid_hint(exc: OSError) -> str:
    base = f"impossibile accedere ai dispositivi FIDO2 ({exc.strerror or exc})"
    if sys.platform.startswith("linux"):
        base += ": controlla le regole udev / i permessi su /dev/hidraw"
    return base


def _extract_prf_first(ext: Any) -> bytes | None:
    prf = getattr(ext, "prf", None)
    results = getattr(prf, "results", None)
    first = getattr(results, "first", None)
    return bytes(first) if isinstance(first, (bytes, bytearray)) else None


def _client_error_code(exc: BaseException) -> str | None:
    code = getattr(exc, "code", None)
    return getattr(code, "name", None) if code is not None and type(exc).__name__.endswith("Error") else None


def _translate_error(exc: Exception) -> Fido2Error:
    """Converte le eccezioni di python-fido2 in messaggi italiani senza dettagli sensibili."""
    if isinstance(exc, Fido2Error):
        return exc
    kind = _client_error_code(exc)
    cause = getattr(exc, "cause", None)
    cause_name = getattr(getattr(cause, "code", None), "name", "")
    if type(exc).__name__ == "PinRequiredError":
        return Fido2Error("PIN della YubiKey richiesto ma non fornito")
    if cause_name == "PIN_INVALID":
        return Fido2Error("PIN errato (attenzione: ogni errore riduce i tentativi residui prima del blocco)")
    if cause_name in {"PIN_BLOCKED", "PIN_AUTH_BLOCKED"}:
        return Fido2Error("PIN bloccato: scollega e ricollega la chiavetta; se persiste serve il reset FIDO2")
    if cause_name == "PIN_NOT_SET":
        return Fido2Error("nessun PIN FIDO2 impostato sulla YubiKey (impostalo con Yubico Authenticator)")
    if kind == "TIMEOUT":
        return Fido2CancelledError("operazione annullata o scaduta")
    if kind == "CONFIGURATION_UNSUPPORTED":
        return Fido2Error("la chiavetta non supporta la configurazione richiesta (PRF/hmac-secret o algoritmo)")
    if isinstance(exc, OSError):
        return Fido2Error(_hid_hint(exc))
    return Fido2Error("errore della chiavetta FIDO2" + (f" ({kind})" if kind else ""))


# --------------------------------------------------------------------------------------
# Archivio credenziali (solo dati non segreti)
# --------------------------------------------------------------------------------------
def config_dir() -> Path:
    """Cartella di configurazione: ``KRYPTOGRAM_CONFIG_DIR``, ``%APPDATA%\\kryptogram`` o ``~/.config/kryptogram``."""
    override = os.environ.get(ENV_CONFIG_DIR)
    if override:
        return Path(override)
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return base / "kryptogram"
    return Path.home() / ".config" / "kryptogram"


class CredentialStore:
    """Elenco delle credenziali registrate in ``fido2.json`` (0600, cartella 0700, scritture atomiche)."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path if path is not None else config_dir() / STORE_FILENAME

    def load(self) -> list[Credential]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise Fido2Error(f"impossibile leggere '{self.path}': {exc.strerror or exc}") from exc
        try:
            data = json.loads(raw)
            if not isinstance(data, dict) or data.get("version") != _STORE_VERSION:
                raise ValueError("versione")
            items = data["credentials"]
            if not isinstance(items, list):
                raise ValueError("credentials")
            creds = [self._parse_item(item) for item in items]
        except (ValueError, KeyError, TypeError) as exc:
            raise Fido2Error(f"file credenziali '{self.path}' non valido o corrotto") from exc
        return creds

    @staticmethod
    def _parse_item(item: Any) -> Credential:
        if not isinstance(item, dict):
            raise ValueError("voce")
        name, rp_id, created, cid = item["name"], item["rp_id"], item["created"], item["cred_id"]
        if not all(isinstance(v, str) for v in (name, rp_id, created, cid)) or not name:
            raise ValueError("campi")
        _check_rp_id(rp_id)
        return Credential(rp_id, b64u_decode(cid), name, created)

    def _save(self, creds: Sequence[Credential]) -> None:
        directory = self.path.parent
        try:
            if not directory.exists():
                directory.mkdir(parents=True, mode=0o700)
                with contextlib.suppress(OSError):
                    os.chmod(directory, 0o700)
            payload = {
                "version": _STORE_VERSION,
                "credentials": [
                    {"name": c.name, "rp_id": c.rp_id, "cred_id": b64u_encode(c.cred_id), "created": c.created}
                    for c in creds
                ],
            }
            text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
            fd, tmp = tempfile.mkstemp(prefix=".fido2-", suffix=".tmp", dir=directory)  # 0600
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(text)
                    fh.flush()
                    os.fsync(fh.fileno())
                with contextlib.suppress(OSError):
                    os.chmod(tmp, 0o600)
                os.replace(tmp, self.path)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
        except OSError as exc:
            raise Fido2Error(f"impossibile scrivere '{self.path}': {exc.strerror or exc}") from exc

    def add(self, cred: Credential) -> None:
        check_new_credential_name(cred.name)
        creds = self.load()
        if any(c.name == cred.name for c in creds):
            raise Fido2Error(f"esiste gia' una credenziale di nome '{cred.name}'")
        if any(c.cred_id == cred.cred_id and c.rp_id == cred.rp_id for c in creds):
            raise Fido2Error("credenziale gia' registrata")
        self._save([*creds, cred])

    def remove(self, name: str) -> Credential:
        creds = self.load()
        for c in creds:
            if c.name == name:
                self._save([x for x in creds if x is not c])
                return c
        raise Fido2Error(f"nessuna credenziale di nome '{name}'")

    def get(self, name: str) -> Credential:
        for c in self.load():
            if c.name == name:
                return c
        raise Fido2Error(f"nessuna credenziale di nome '{name}'")
