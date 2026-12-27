#!/usr/bin/env python3
"""Genera (o verifica con --check) tests/vectors/krg4_vectors.json (docs/spec-krg4.md, "Vettori di test").

I vettori sono **di sola decifratura**: l'``ss_header`` di ``secretstream`` e' casuale (libsodium), quindi una busta
non si riproduce byte per byte. Il file contiene buste valide (con payload, metadati e firmatario attesi) e buste da
rifiutare (con la classe di errore attesa). KDF ``m=8192,t=1,p=1`` (solo test), ``chunk_size`` 4096. Le chiavi di
firma sono fisse (derivate da costanti pubbliche) cosi' il firmatario e' stabile tra rigenerazioni; la firma ML-DSA non
e' deterministica, ma ogni vettore ne contiene una valida. La chiavetta FIDO2 e' un ``FakePrfProvider`` a seed fisso
(INSICURO, solo test): per ogni slot il file riporta ``prf_input`` e l'output PRF finto, cosi' una seconda
implementazione puo' verificare lo scarto HKDF senza chiavetta. ``commitment`` e' il vettore puro dell'impegno sulla
chiave (AUD-10); le buste dell'anteprima precedente sono congelate in ``krg4_uncommitted_vectors.json``.

Uso: ``python tests/vectors/make_krg4_vectors.py`` scrive il file; ``--check`` decifra tutti i vettori e confronta
``data`` e ``meta`` (non riscrive nulla).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

sys.path.insert(0, str(Path(__file__).resolve().parent))

import krg4_forge as forge  # noqa: E402

from kryptogram import pq  # noqa: E402
from kryptogram import v4 as kv4  # noqa: E402
from kryptogram.crypto import AuthenticationError, EnvelopeError, KDFParams, SignatureError  # noqa: E402
from kryptogram.fido2 import FakePrfProvider, Fido2EncryptParams  # noqa: E402

VECTORS_PATH = Path(__file__).resolve().parent / "krg4_vectors.json"
UNCOMMITTED_PATH = VECTORS_PATH.with_name("krg4_uncommitted_vectors.json")  # congelato: mai riscritto
FIXED_TS = 1700000000
KDF = {"m": 8192, "t": 1, "p": 1}
CHUNK = 4096
MIN_PAD = 256  # i vettori piccoli restano piccoli; i casi di confine usano P = 2 * CHUNK
FAKE_SEED = hashlib.sha256(b"KRYPTOGRAM-KRG4-VECTORS-FAKE-FIDO2-SEED").digest()
SIGN_KEY = pq.CompositeSecretKey(hashlib.sha256(b"KRYPTOGRAM-KRG4-VECTORS-MLDSA-SEED").digest(),
                                 (int.from_bytes(hashlib.sha512(b"KRYPTOGRAM-KRG4-VECTORS-P384").digest(), "big")
                                  % (pq.P384_ORDER - 1) + 1).to_bytes(48, "big"))
ERRORS = {"EnvelopeError": EnvelopeError, "AuthenticationError": AuthenticationError, "SignatureError": SignatureError}
UNICODE_TEXT = "Perché l'È così? àèìòù — 日本語 🔐"


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _exact_boundary_size(total: int) -> int:
    """Dimensione dati per cui ``4 + len(meta) + size == total`` (nessun nome, nessun ts)."""
    for size in range(total):
        meta_len = len(f'{{"v":4,"size":{size},"ts":{FIXED_TS},"p":"custom"}}'.encode())
        if 4 + meta_len + size == total:
            return size
    raise AssertionError("dimensione non trovata")


def _cases() -> list[dict[str, Any]]:
    pattern = bytes((i * 31 + 7) % 251 for i in range(10000))
    return [
        {"name": "empty", "passphrase": "vettore-vuoto", "payload": b""},
        {"name": "short-text", "passphrase": "correct horse battery", "payload": b"ciao mondo"},
        {"name": "multi-chunk", "passphrase": "grande", "payload": pattern},
        {"name": "named-unicode-lossless", "passphrase": "pässwörd-日本", "payload": UNICODE_TEXT.encode("utf-8"),
         "file_name": "relazione è.txt", "orig": UNICODE_TEXT},
        {"name": "padding-exact-chunk-boundary", "passphrase": "confine",
         "payload": bytes(_exact_boundary_size(2 * CHUNK))},
        {"name": "padding-one-byte-over-boundary", "passphrase": "confine-uno",
         "payload": bytes(_exact_boundary_size(2 * CHUNK) + 1)},
        {"name": "fido2-two-slots", "passphrase": "fido-due", "payload": "due chiavette: àèì".encode(),
         "fido2": ["principale", "riserva"], "present": ["riserva"]},
        {"name": "signed", "passphrase": "firmato", "payload": b"messaggio firmato" * 400, "signed": True},
        {"name": "signed-fido2-named", "passphrase": "firmato-fido", "payload": b"tutto insieme",
         "signed": True, "fido2": ["principale"], "present": ["principale"], "file_name": "x.bin"},
    ]


def _fido2_info(
    envelope: bytes, provider: FakePrfProvider, present: list[str], names: dict[bytes, str]
) -> dict[str, Any]:
    info = kv4.inspect_header(envelope[: kv4.FIXED_HEADER_LEN + struct.unpack_from(">I", envelope, 54)[0]])
    slots = []
    for slot in info.slots:
        _, prf_out = provider.evaluate(slot.rp_id.decode(), [slot.cred_id], {slot.cred_id: slot.prf_input})
        slots.append({"name": names[slot.cred_id], "rp_id": slot.rp_id.decode(), "cred_id_hex": slot.cred_id.hex(),
                      "prf_input_hex": slot.prf_input.hex(), "fake_prf_out_hex": prf_out.hex()})
    return {"fake_seed_hex": FAKE_SEED.hex(), "slots": slots, "present_at_decrypt": present}


def build_one(case: dict[str, Any]) -> dict[str, Any]:
    payload: bytes = case["payload"]
    provider = FakePrfProvider(FAKE_SEED)
    creds = [provider.enroll("kryptogram.local", n) for n in case.get("fido2", [])]
    names = {c.cred_id: c.name for c in creds}
    envelope = kv4.pack_krg4(
        payload, case["passphrase"], kdf_params=KDFParams(KDF["m"], KDF["t"], KDF["p"]), chunk_size=CHUNK,
        min_pad=MIN_PAD,
        name=case.get("file_name"), timestamp=FIXED_TS, lossless_orig_text=case.get("orig"),
        fido2=Fido2EncryptParams(provider, creds) if creds else None,
        signing_key=SIGN_KEY if case.get("signed") else None,
    )
    meta: dict[str, Any] = {"v": 4, "size": len(payload)}
    if case.get("file_name") is not None:
        meta["name"] = case["file_name"]
    meta["ts"] = FIXED_TS
    meta["p"] = "custom"
    if case.get("orig") is not None:
        meta["orig"] = case["orig"]
    out: dict[str, Any] = {
        "name": case["name"],
        "passphrase": case["passphrase"],
        "data_b64url": _b64u(payload),
        "meta": meta,
        "kdf": dict(KDF),
        "chunk_size": CHUNK,
        "min_pad": MIN_PAD,
        "signed": bool(case.get("signed")),
        "signer_pk_hex": SIGN_KEY.public_key().to_bytes().hex() if case.get("signed") else None,
        "fido2": _fido2_info(envelope, provider, case["present"], names) if creds else None,
        "envelope_b64url": _b64u(envelope),
    }
    return out


def _mutations(base: dict[str, Any], signed: dict[str, Any]) -> list[dict[str, Any]]:
    env = _unb64u(base["envelope_b64url"])
    start = kv4.FIXED_HEADER_LEN + struct.unpack_from(">I", env, 54)[0] + kv4.SS_HEADER_LEN
    full = CHUNK + 17
    chunks = [env[start + i * full : start + (i + 1) * full] for i in range(-(-(len(env) - start) // full))]
    senv = _unb64u(signed["envelope_b64url"])

    def flip(data: bytes, index: int) -> bytes:
        return data[:index] + bytes([data[index] ^ 1]) + data[index + 1 :]

    cases = [
        ("flipped-magic", flip(env, 0), "EnvelopeError", base["passphrase"]),
        ("flipped-salt-byte", flip(env, 20), "AuthenticationError", base["passphrase"]),
        ("flipped-chunk-size-byte", flip(env, 52), "EnvelopeError", base["passphrase"]),
        ("flipped-ss-header-byte", flip(env, start - 1), "AuthenticationError", base["passphrase"]),
        ("flipped-ciphertext-byte", flip(env, start + 100), "AuthenticationError", base["passphrase"]),
        ("wrong-passphrase", env, "AuthenticationError", "passphrase-sbagliata"),
        ("final-chunk-dropped", env[:start] + b"".join(chunks[:-1]), "EnvelopeError", base["passphrase"]),
        ("chunks-swapped", env[:start] + chunks[1] + chunks[0] + b"".join(chunks[2:]), "AuthenticationError",
         base["passphrase"]),
        ("bytes-after-final", env + b"\x00" * 40, "EnvelopeError", base["passphrase"]),
        ("signature-flipped", flip(senv, len(senv) - 10), "SignatureError", signed["passphrase"]),
        ("signature-stripped", senv[: -pq.SIGNATURE_LEN], "EnvelopeError", signed["passphrase"]),
        ("signed-flag-cleared", senv[:5] + b"\x00" + senv[6:], "EnvelopeError", signed["passphrase"]),
    ]
    return [{"name": n, "passphrase": p, "envelope_b64url": _b64u(e), "error": err} for n, e, err, p in cases]


def _commitment_example() -> dict[str, str]:
    """Vettore puro dell'impegno (docs/spec-krg4.md): ingressi fissi, riproducibile byte per byte."""
    key, salt = bytes(range(32)), bytes(range(32, 64))
    header = struct.pack(">4sBBHBBII32sII", b"KRG4", 4, 0, 1, 1, 1, 8192, 1, salt, CHUNK, 38)
    return {"key_hex": key.hex(), "header_hex": header.hex(), "commit_hex": forge.commitment(key, header).hex()}


def _commitment_rejects() -> list[dict[str, Any]]:
    """Buste coerenti in tutto tranne l'impegno (AUD-10), da un costruttore indipendente: solo il controllo del
    ``KEY_COMMIT`` le ferma, perche' il contenuto si decifrerebbe con la DEK dello slot aperto."""
    provider = FakePrfProvider(FAKE_SEED)
    creds = [provider.enroll("kryptogram.local", n) for n in ("principale", "riserva")]
    dek1, dek2 = (hashlib.sha256(b"KRYPTOGRAM-KRG4-VECTORS-DEK" + bytes([i])).digest() for i in (1, 2))
    slots = [forge.Slot(dek1, cred=creds[0]), forge.Slot(dek2, cred=creds[1])]
    pw = "due-dek"
    split = forge.forge(slots, content_dek=dek2, commit_to=dek1, passphrase=pw, provider=provider)
    wrong = forge.forge([forge.Slot(dek1, cred=creds[0])], content_dek=dek1, raw_commit=bytes(32), passphrase=pw,
                        provider=provider)
    missing = forge.forge([forge.Slot(dek1, cred=creds[0])], content_dek=dek1, passphrase=pw, provider=provider)
    names = {c.cred_id: c.name for c in creds}
    return [{"name": n, "passphrase": pw, "fido2": _fido2_info(env, provider, [present], names),
             "envelope_b64url": _b64u(env), "error": err}
            for n, env, present, err in (("commitment-other-dek-in-slot", split, "riserva", "AuthenticationError"),
                                         ("commitment-altered", wrong, "principale", "AuthenticationError"),
                                         ("commitment-missing", missing, "principale", "EnvelopeError"))]


def build_vectors() -> dict[str, Any]:
    cases = [build_one(c) for c in _cases()]
    base = build_one({"name": "reject-base", "passphrase": "rifiuto", "payload": bytes(range(256)) * 20})  # 2 blocchi
    signed = build_one({"name": "reject-signed", "passphrase": "rifiuto-firmato", "payload": b"firmato",
                        "signed": True})
    return {
        "format": "KRG4",
        "spec": "docs/spec-krg4.md",
        "note": "Vettori di sola decifratura (ss_header casuale); KDF e FIDO2 finti: SOLO TEST.",
        "commitment": _commitment_example(),
        "cases": cases,
        "reject": _mutations(base, signed) + _commitment_rejects(),
    }


def _provider_for(case: dict[str, Any]) -> FakePrfProvider | None:
    info = case.get("fido2")
    if info is None:
        return None
    seed = bytes.fromhex(info["fake_seed_hex"])
    present = {bytes.fromhex(s["cred_id_hex"]) for s in info["slots"] if s["name"] in info["present_at_decrypt"]}
    return FakePrfProvider(seed, present=present)


def check(path: Path) -> list[str]:
    """Decifra tutti i vettori e confronta dati, metadati, firma e FIDO2; verifica i rifiuti. Elenco degli errori."""
    failures: list[str] = []
    doc = json.loads(path.read_text(encoding="utf-8"))
    ex = doc["commitment"]
    header = bytes.fromhex(ex["header_hex"])
    if kv4._key_commitment(bytes.fromhex(ex["key_hex"]), header[18:50], header).hex() != ex["commit_hex"]:
        failures.append("commitment: valore diverso dal vettore")
    if ex != _commitment_example():
        failures.append("commitment: il costruttore indipendente da' un valore diverso")
    for case in doc["cases"]:
        name = case["name"]
        try:
            expected_signer = bytes.fromhex(case["signer_pk_hex"]) if case["signer_pk_hex"] else None
            res = kv4.unpack_krg4(_unb64u(case["envelope_b64url"]), case["passphrase"], expected_signer=expected_signer,
                                  require_signature=bool(case["signed"]), prf_provider=_provider_for(case))
        except Exception as exc:  # noqa: BLE001 - qualunque eccezione e' un fallimento del vettore
            failures.append(f"{name}: {type(exc).__name__}: {exc}")
            continue
        if res.payload != _unb64u(case["data_b64url"]):
            failures.append(f"{name}: dati diversi")
        if res.metadata != case["meta"] or list(res.metadata) != list(case["meta"]):
            failures.append(f"{name}: metadati diversi ({res.metadata})")
        if res.signed != case["signed"] or (res.signer_pk.hex() if res.signer_pk else None) != case["signer_pk_hex"]:
            failures.append(f"{name}: firma/firmatario diversi")
        if (res.fido2_cred_id is not None) != (case["fido2"] is not None):
            failures.append(f"{name}: uso FIDO2 inatteso")
        if case["fido2"] is not None:
            by_cred = {s["cred_id_hex"]: s["name"] for s in case["fido2"]["slots"]}
            used = by_cred.get(res.fido2_cred_id.hex() if res.fido2_cred_id else "")
            if used not in case["fido2"]["present_at_decrypt"]:
                failures.append(f"{name}: credenziale usata inattesa")
    for bad in doc["reject"]:
        name = f"reject/{bad['name']}"
        try:
            kv4.unpack_krg4(_unb64u(bad["envelope_b64url"]), bad["passphrase"], prf_provider=_provider_for(bad))
        except ERRORS[bad["error"]]:
            continue
        except Exception as exc:  # noqa: BLE001
            failures.append(f"{name}: errore diverso dall'atteso {bad['error']}: {type(exc).__name__}: {exc}")
        else:
            failures.append(f"{name}: busta accettata ma doveva essere rifiutata")
    return failures


def check_uncommitted(path: Path) -> list[str]:
    """Buste congelate dell'anteprima precedente (senza ``KEY_COMMIT``): rifiutate; leggibili solo su richiesta."""
    import make_krg4_recipients_vectors as rv

    failures: list[str] = []
    keys = rv._keys()
    for case in json.loads(path.read_text(encoding="utf-8"))["cases"]:
        env, ids = _unb64u(case["envelope_b64url"]), [keys[n] for n in case["identities"]]
        fido = case["fido2"]
        kw: dict[str, Any] = {"identities": ids, "prf_provider": _provider_for(case) if fido else None}
        try:
            kv4.unpack_krg4(env, case["passphrase"], **kw)
        except EnvelopeError as exc:
            if str(exc) != kv4.UNCOMMITTED_MESSAGE:
                failures.append(f"{case['name']}: messaggio inatteso: {exc}")
        else:
            failures.append(f"{case['name']}: busta senza impegno accettata")
        res = kv4.unpack_krg4(env, case["passphrase"], allow_uncommitted=True, **kw)
        if res.payload != _unb64u(case["data_b64url"]) or res.metadata != case["meta"]:
            failures.append(f"{case['name']}: dati o metadati diversi")
    return failures


def render(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="decifra tutti i vettori del file e confronta (non scrive)")
    args = parser.parse_args()
    if args.check:
        if not VECTORS_PATH.exists():
            print(f"{VECTORS_PATH.name} non esiste: generarlo senza --check", file=sys.stderr)
            return 1
        failures = check(VECTORS_PATH) + check_uncommitted(UNCOMMITTED_PATH)
        for line in failures:
            print(f"FALLITO {line}", file=sys.stderr)
        if not failures:
            doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
            print(f"{VECTORS_PATH.name} OK ({len(doc['cases'])} vettori, {len(doc['reject'])} rifiuti)")
        return 1 if failures else 0
    text = render(build_vectors())
    VECTORS_PATH.write_text(text, encoding="utf-8")
    print(f"Scritto {VECTORS_PATH} ({len(text)} byte)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
