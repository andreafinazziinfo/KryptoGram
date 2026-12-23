#!/usr/bin/env python3
"""Genera (o verifica con --check) tests/vectors/krg4_recipients_vectors.json (docs/spec-krg4-recipients.md, "Vettori").

Vettori **di sola decifratura** (``ss_header`` casuale e encapsulation casuale: una busta non si riproduce byte per
byte). Contenuto:

- ``kem``: vettore KEM puro prodotto da ``@noble/post-quantum`` 0.7.1 (``ml_kem1024_p384``) con seed e randomness fissi
  (seed radice, ``ek``, ``ct``, ``ss``): il Python espande il seed come noble (SHAKE256 -> 64 B ML-KEM || 48 B P-384),
  decapsula ``ct`` e deve ottenere ``ss``. Il vettore e' congelato nel file; la generazione lo rigenera con Node solo se
  ``NOBLE_DIR`` (o ``web/node_modules``) e' disponibile, e in quel caso deve coincidere con quello congelato;
- ``identities``: chiavi di destinatario con seed fissi (derivati da costanti pubbliche: SOLO TEST);
- ``recovery``: segreto codex32 fisso, quote 2-di-3 deterministiche e chiave pubblica di recupero attesa;
- ``cases``: buste con destinatari (solo destinatari/``kdf_id`` 0, destinatari + passphrase, PSK, destinatari + FIDO2,
  firmata, piu' blocchi) con le aperture che devono riuscire (``opens``) e quelle che devono fallire (``fails``);
- ``forged``: buste malevole con DEK diverse negli slot, fermate dall'impegno sulla chiave (AUD-10).

Uso: ``python tests/vectors/make_krg4_recipients_vectors.py`` scrive il file; ``--check`` decifra tutto e confronta.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess  # noqa: S404 - solo per eseguire Node con argomenti fissi
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

sys.path.insert(0, str(Path(__file__).resolve().parent))

import krg4_forge as forge  # noqa: E402

from kryptogram import kem, pq, recovery  # noqa: E402
from kryptogram import v4 as kv4  # noqa: E402
from kryptogram.crypto import AuthenticationError, EnvelopeError, KDFParams  # noqa: E402
from kryptogram.fido2 import FakePrfProvider, Fido2EncryptParams  # noqa: E402

HERE = Path(__file__).resolve().parent
VECTORS_PATH = HERE / "krg4_recipients_vectors.json"
NOBLE_SCRIPT = HERE / "kem_noble_check.mjs"
FIXED_TS = 1700000000
KDF = {"m": 8192, "t": 1, "p": 1}
CHUNK = 4096
MIN_PAD = 256
FAKE_SEED = hashlib.sha256(b"KRYPTOGRAM-KRG4-RECIPIENTS-VECTORS-FAKE-FIDO2-SEED").digest()
SIGN_KEY = pq.CompositeSecretKey(hashlib.sha256(b"KRYPTOGRAM-KRG4-VECTORS-MLDSA-SEED").digest(),
                                 (int.from_bytes(hashlib.sha512(b"KRYPTOGRAM-KRG4-VECTORS-P384").digest(), "big")
                                  % (pq.P384_ORDER - 1) + 1).to_bytes(48, "big"))
RECOVERY_SECRET = hashlib.sha256(b"KRYPTOGRAM-KRG4-RECIPIENTS-VECTORS-RECOVERY-SECRET").digest()
ERRORS = {"EnvelopeError": EnvelopeError, "AuthenticationError": AuthenticationError}


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def fixed_identity(name: str) -> kem.RecipientSecretKey:
    """Identita' di test deterministica (INSICURA: costanti pubbliche)."""
    seed = hashlib.sha512(b"KRYPTOGRAM-KRG4-RECIPIENTS-VECTORS-MLKEM-" + name.encode()).digest()
    scalar = int.from_bytes(hashlib.sha384(b"KRYPTOGRAM-KRG4-RECIPIENTS-VECTORS-P384-" + name.encode()).digest(),
                            "big") % (pq.P384_ORDER - 1) + 1
    return kem.RecipientSecretKey(seed, scalar.to_bytes(48, "big"))


def noble_secret_from_seed(seed: bytes) -> kem.RecipientSecretKey:
    """Espansione del seed radice di noble ``ml_kem1024_p384``: SHAKE256(seed, 112) = ML-KEM (64) || P-384 (48)."""
    expanded = hashlib.shake_256(seed).digest(112)
    return kem.RecipientSecretKey(expanded[:64], expanded[64:])


def _det_rng() -> Any:
    counter = [0]

    def rng(n: int) -> bytes:
        out = b""
        while len(out) < n:
            out += hashlib.sha256(b"KRYPTOGRAM-RECIPIENTS-VECTORS-RNG" + bytes([counter[0]])).digest()
            counter[0] += 1
        return out[:n]

    return rng


def recovery_shares() -> list[str]:
    shares = recovery.split_secret(RECOVERY_SECRET, 2, 3, "test", rng=_det_rng())
    return [s.encode() for s in shares]


def find_noble_dir() -> Path | None:
    for cand in (os.environ.get("NOBLE_DIR"), str(ROOT / "web")):
        if cand and (Path(cand) / "node_modules" / "@noble" / "post-quantum" / "hybrid.js").exists():
            return Path(cand)
    return None


def run_noble(mode: str, *files: Path) -> bool:
    """Esegue ``kem_noble_check.mjs``; ``False`` se Node o noble mancano."""
    node = shutil.which("node")
    noble = find_noble_dir()
    if node is None or noble is None:
        return False
    env = {**os.environ, "NOBLE_DIR": str(noble)}
    proc = subprocess.run([node, str(NOBLE_SCRIPT), mode, *map(str, files)],  # noqa: S603
                          env=env, capture_output=True, text=True, timeout=120, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"kem_noble_check.mjs {mode} fallito: {proc.stderr.strip()}")
    return True


def noble_kem_vector() -> dict[str, str] | None:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "gen.json"
        if not run_noble("gen", out):
            return None
        return dict(json.loads(out.read_text(encoding="utf-8")))


def _cases() -> list[dict[str, Any]]:
    big = bytes((i * 31 + 7) % 251 for i in range(9000))
    return [
        {"name": "recipients-only-kdf0", "payload": b"solo destinatari: AI cieca", "to": ["alice"],
         "opens": [{"identities": ["alice"]}],
         "fails": [{"identities": ["bob"], "error": "AuthenticationError"},
                   {"passphrase": "qualsiasi", "error": "EnvelopeError"}]},
        {"name": "recipients-three-with-recovery", "payload": big, "to": ["alice", "bob", "@recovery"],
         "file_name": "tre.bin", "opens": [{"identities": ["alice"]}, {"identities": ["bob"]},
                                            {"identities": ["@recovery"]}, {"identities": ["bob", "alice"]}],
         "fails": [{"identities": ["carol"], "error": "AuthenticationError"}]},
        {"name": "recipients-pass-slot", "payload": b"destinatario + passphrase", "to": ["alice"],
         "passphrase": "vettore-passphrase",
         "opens": [{"identities": ["alice"]}, {"passphrase": "vettore-passphrase"}],
         "fails": [{"passphrase": "sbagliata", "error": "AuthenticationError"},
                   {"identities": ["bob"], "error": "AuthenticationError"}]},
        {"name": "recipients-psk", "payload": b"identita' e passphrase", "to": ["alice", "@recovery"],
         "passphrase": "vettore-psk", "psk": True,
         "opens": [{"identities": ["alice"], "passphrase": "vettore-psk"},
                   {"identities": ["@recovery"], "passphrase": "vettore-psk"}],
         "fails": [{"identities": ["alice"], "error": "EnvelopeError"},
                   {"passphrase": "vettore-psk", "error": "EnvelopeError"},
                   {"identities": ["alice"], "passphrase": "sbagliata", "error": "AuthenticationError"}]},
        {"name": "recipients-fido2", "payload": b"destinatario + passphrase + YubiKey", "to": ["alice"],
         "passphrase": "vettore-fido", "fido2": ["principale"],
         "opens": [{"identities": ["alice"]}, {"passphrase": "vettore-fido", "fido2_present": ["principale"]}],
         "fails": [{"passphrase": "vettore-fido", "fido2_present": [], "error": "Fido2NoDeviceError"}]},
        {"name": "recipients-signed", "payload": b"firmata e per destinatari", "to": ["bob"], "signed": True,
         "opens": [{"identities": ["bob"]}], "fails": [{"identities": ["alice"], "error": "AuthenticationError"}]},
    ]


def _keys() -> dict[str, kem.RecipientSecretKey]:
    keys = {n: fixed_identity(n) for n in ("alice", "bob", "carol")}
    keys["@recovery"] = kem.recovery_keypair(RECOVERY_SECRET)[0]
    return keys


def build_one(case: dict[str, Any]) -> dict[str, Any]:
    keys = _keys()
    payload: bytes = case["payload"]
    provider = FakePrfProvider(FAKE_SEED)
    creds = [provider.enroll("kryptogram.local", n) for n in case.get("fido2", [])]
    kdf = KDFParams(KDF["m"], KDF["t"], KDF["p"])
    envelope = kv4.pack_krg4(
        payload, case.get("passphrase"), kdf_params=kdf, chunk_size=CHUNK, min_pad=MIN_PAD,
        name=case.get("file_name"), timestamp=FIXED_TS,
        recipients=[keys[n].public_key() for n in case["to"]], psk=bool(case.get("psk")),
        fido2=Fido2EncryptParams(provider, creds) if creds else None,
        signing_key=SIGN_KEY if case.get("signed") else None)
    meta: dict[str, Any] = {"v": 4, "size": len(payload)}
    if case.get("file_name") is not None:
        meta["name"] = case["file_name"]
    meta["ts"] = FIXED_TS
    meta["p"] = "custom"
    info = kv4.inspect_header(envelope[: kv4.FIXED_HEADER_LEN + int.from_bytes(envelope[54:58], "big")])
    return {
        "name": case["name"], "data_b64url": _b64u(payload), "meta": meta, "kdf": dict(KDF) if case.get("passphrase")
        else None, "chunk_size": CHUNK, "to": case["to"], "passphrase": case.get("passphrase"),
        "psk": info.psk, "has_pass_slot": info.has_pass_slot, "recipients_count": info.recipients_count,
        "kdf_id": info.kdf_id, "signed": bool(case.get("signed")),
        "signer_pk_hex": SIGN_KEY.public_key().to_bytes().hex() if case.get("signed") else None,
        "fido2": {"fake_seed_hex": FAKE_SEED.hex(), "names": {c.cred_id.hex(): c.name for c in creds},
                  "creds": [{"name": c.name, "rp_id": c.rp_id, "cred_id_hex": c.cred_id.hex()} for c in creds]}
        if creds else None,
        "opens": case["opens"], "fails": case["fails"], "envelope_b64url": _b64u(envelope),
    }


def build_forged() -> list[dict[str, Any]]:
    """AUD-10: slot ``alice`` con DEK1, slot ``@recovery`` con DEK2, impegno su DEK1. La seconda busta ha il contenuto
    cifrato con DEK2: senza il controllo dell'impegno il recupero la aprirebbe."""
    keys = _keys()
    dek1, dek2 = (hashlib.sha256(b"KRYPTOGRAM-KRG4-RECIPIENTS-VECTORS-DEK" + bytes([i])).digest() for i in (1, 2))
    slots = [forge.Slot(dek1, keys["alice"].public_key()), forge.Slot(dek2, keys["@recovery"].public_key())]
    payload = b"contenuto forgiato"
    first = forge.forge(slots, content_dek=dek1, commit_to=dek1, payload=payload)
    second = forge.forge(slots, content_dek=dek2, commit_to=dek1, payload=payload)
    fail = "AuthenticationError"
    return [
        {"name": "split-dek-content-dek1", "data_b64url": _b64u(payload), "opens": [["alice"]],
         "fails": [{"identities": ["@recovery"], "error": fail}], "envelope_b64url": _b64u(first)},
        {"name": "split-dek-content-dek2", "data_b64url": _b64u(payload), "opens": [],
         "fails": [{"identities": ["@recovery"], "error": fail}, {"identities": ["alice"], "error": fail}],
         "envelope_b64url": _b64u(second)},
    ]


def build_vectors(existing_kem: dict[str, str] | None) -> dict[str, Any]:
    kem_vec = noble_kem_vector() or existing_kem
    if kem_vec is None:
        raise SystemExit("serve Node con @noble/post-quantum (NOBLE_DIR) per generare il vettore KEM la prima volta")
    keys = _keys()
    return {
        "format": "KRG4",
        "spec": "docs/spec-krg4-recipients.md",
        "note": "Vettori di sola decifratura; seed, KDF e FIDO2 finti: SOLO TEST.",
        "kem": kem_vec,
        "identities": {n: {"secret_hex": k.to_bytes().hex(), "public_hex": k.public_key().to_bytes().hex(),
                           "rid_hex": k.public_key().rid.hex()}
                       for n, k in keys.items() if n != "@recovery"},
        "recovery": {"secret_hex": RECOVERY_SECRET.hex(), "shares": recovery_shares(),
                     "public_hex": keys["@recovery"].public_key().to_bytes().hex()},
        "cases": [build_one(c) for c in _cases()],
        "forged": build_forged(),
    }


def _resolve_identities(names: list[str], keys: dict[str, kem.RecipientSecretKey]) -> list[kem.RecipientSecretKey]:
    return [keys[n] for n in names]


def check_kem(vec: dict[str, str]) -> list[str]:
    failures: list[str] = []
    sk = noble_secret_from_seed(bytes.fromhex(vec["seed"]))
    if sk.public_key().to_bytes() != bytes([1]) + bytes.fromhex(vec["ek"]):
        failures.append("kem: la chiave pubblica derivata dal seed noble non coincide con ek")
    if kem.decapsulate(sk, bytes.fromhex(vec["ct"])) != bytes.fromhex(vec["ss"]):
        failures.append("kem: la decapsulation del ct di noble non da' il ss di noble")
    return failures


def check(path: Path) -> list[str]:
    failures: list[str] = []
    doc = json.loads(path.read_text(encoding="utf-8"))
    failures += check_kem(doc["kem"])
    keys = _keys()
    for n, k in keys.items():
        if n == "@recovery":
            if k.public_key().to_bytes().hex() != doc["recovery"]["public_hex"]:
                failures.append("recovery: chiave pubblica diversa dal vettore")
            continue
        if k.to_bytes().hex() != doc["identities"][n]["secret_hex"]:
            failures.append(f"identita' {n}: chiave segreta diversa dal vettore")
        if k.public_key().to_bytes().hex() != doc["identities"][n]["public_hex"]:
            failures.append(f"identita' {n}: chiave pubblica diversa dal vettore")
    combined = recovery.combine_strings(doc["recovery"]["shares"][:2]).seed
    if combined.hex() != doc["recovery"]["secret_hex"]:
        failures.append("recovery: le quote non ricostruiscono il segreto")
    for case in doc["cases"]:
        name = case["name"]
        env = _unb64u(case["envelope_b64url"])
        expected_signer = bytes.fromhex(case["signer_pk_hex"]) if case["signer_pk_hex"] else None
        fido = case["fido2"]

        def provider(present: list[str] | None, fido: dict[str, Any] | None = fido) -> FakePrfProvider | None:
            if fido is None or present is None:
                return None
            allowed = {bytes.fromhex(c["cred_id_hex"]) for c in fido["creds"] if c["name"] in present}
            return FakePrfProvider(bytes.fromhex(fido["fake_seed_hex"]), present=allowed)

        for op in case["opens"]:
            try:
                res = kv4.unpack_krg4(env, op.get("passphrase"), identities=_resolve_identities(
                    op.get("identities", []), keys), expected_signer=expected_signer,
                    require_signature=case["signed"], prf_provider=provider(op.get("fido2_present")))
            except Exception as exc:  # noqa: BLE001 - qualunque eccezione e' un fallimento del vettore
                failures.append(f"{name} {op}: {type(exc).__name__}: {exc}")
                continue
            if res.payload != _unb64u(case["data_b64url"]) or res.metadata != case["meta"]:
                failures.append(f"{name} {op}: dati o metadati diversi")
        for op in case["fails"]:
            try:
                kv4.unpack_krg4(env, op.get("passphrase"), identities=_resolve_identities(
                    op.get("identities", []), keys), prf_provider=provider(op.get("fido2_present")))
            except Exception as exc:  # noqa: BLE001
                if type(exc).__name__ != op["error"]:
                    failures.append(f"{name} {op}: errore {type(exc).__name__} invece di {op['error']}")
            else:
                failures.append(f"{name} {op}: busta aperta ma doveva fallire")
        info = kv4.inspect_header(env[: kv4.FIXED_HEADER_LEN + int.from_bytes(env[54:58], "big")])
        if (info.recipients_count, info.has_pass_slot, info.psk, info.kdf_id) != (
                case["recipients_count"], case["has_pass_slot"], case["psk"], case["kdf_id"]):
            failures.append(f"{name}: intestazione diversa dal vettore")
    for case in doc["forged"]:
        env = _unb64u(case["envelope_b64url"])
        for names in case["opens"]:
            if kv4.unpack_krg4(env, identities=[keys[n] for n in names]).payload != _unb64u(case["data_b64url"]):
                failures.append(f"{case['name']} {names}: dati diversi")
        for op in case["fails"]:
            try:
                kv4.unpack_krg4(env, identities=[keys[n] for n in op["identities"]])
            except ERRORS[op["error"]]:
                continue
            failures.append(f"{case['name']} {op}: busta aperta ma doveva fallire")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="decifra tutti i vettori e confronta (non scrive)")
    args = parser.parse_args()
    if args.check:
        if not VECTORS_PATH.exists():
            print(f"{VECTORS_PATH.name} non esiste: generarlo senza --check", file=sys.stderr)
            return 1
        failures = check(VECTORS_PATH)
        for line in failures:
            print(f"FALLITO {line}", file=sys.stderr)
        if not failures:
            doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
            print(f"{VECTORS_PATH.name} OK ({len(doc['cases'])} vettori + KEM)")
        return 1 if failures else 0
    existing = None
    if VECTORS_PATH.exists():
        existing = json.loads(VECTORS_PATH.read_text(encoding="utf-8")).get("kem")
    doc = build_vectors(existing)
    if existing is not None and doc["kem"] != existing:
        print("ATTENZIONE: il vettore KEM di noble e' cambiato rispetto a quello congelato", file=sys.stderr)
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    VECTORS_PATH.write_text(text, encoding="utf-8")
    print(f"Scritto {VECTORS_PATH} ({len(text)} byte)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
