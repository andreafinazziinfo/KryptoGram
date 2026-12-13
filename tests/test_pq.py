"""Test del prototipo di firma ibrida ML-DSA-87 + ECDSA P-384 (kryptogram_pq).

I test che richiedono un backend ML-DSA vengono saltati con pulizia se nessun backend e' installato.
"""

from __future__ import annotations

import pytest

import kryptogram_pq as pq

HAVE_BACKEND = bool(pq.available_backends())
needs_backend = pytest.mark.skipif(not HAVE_BACKEND, reason="nessun backend ML-DSA-87 (pip install 'cryptography>=47')")

PREFIX = b"KRG4" + bytes(range(60))
CIPHERTEXT = b"\x01\x02\x03" * 100


@pytest.fixture(scope="module")
def keys() -> tuple[pq.CompositeSecretKey, pq.CompositePublicKey]:
    return pq.generate_keypair()


@pytest.fixture(scope="module")
def good_sig(keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey]) -> bytes:
    return pq.sign(keys[0], PREFIX, CIPHERTEXT)


def _flip(data: bytes, index: int) -> bytes:
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


def test_size_constants_are_consistent() -> None:
    assert pq.PUBLIC_KEY_LEN == 1 + 2592 + 97 == 2690
    assert pq.SECRET_KEY_LEN == 1 + 32 + 48 == 81
    assert pq.SIGNATURE_LEN == 4627 + 96 == 4723
    assert pq.SUITE_MLDSA87_P384 == 0x02


def test_format_errors_do_not_need_backend() -> None:
    with pytest.raises(pq.PQFormatError):
        pq.CompositePublicKey.from_bytes(b"\x01" * 10)
    with pytest.raises(pq.PQFormatError):
        pq.CompositeSecretKey.from_bytes(b"\x01" * 10)
    with pytest.raises(pq.PQFormatError, match="sconosciuta"):
        pq.CompositePublicKey.from_bytes(b"\x7f" + bytes(pq.PUBLIC_KEY_LEN - 1))  # suite sconosciuta
    with pytest.raises(pq.PQFormatError, match="ritirata"):  # 0x01 (Ed25519) ritirata
        pq.CompositePublicKey.from_bytes(b"\x01" + bytes(pq.PUBLIC_KEY_LEN - 1))
    with pytest.raises(pq.PQFormatError, match="ritirata"):
        pq.CompositeSecretKey.from_bytes(b"\x01" + bytes(pq.SECRET_KEY_LEN - 1))
    with pytest.raises(pq.PQFormatError):  # scalare 0 e scalare >= n
        pq.CompositeSecretKey(bytes(32), bytes(48))
    with pytest.raises(pq.PQFormatError):
        pq.CompositeSecretKey(bytes(32), pq.P384_ORDER.to_bytes(48, "big"))
    with pytest.raises(pq.PQFormatError, match="punto"):  # punto non sulla curva
        pq.CompositePublicKey(bytes(pq.MLDSA87_PK_LEN), b"\x04" + bytes(96))


def test_constants_and_domain_separation() -> None:
    assert pq.SIGNATURE_TAG == b"KRYPTOGRAM-KRG4-HSIG-P384\x00"
    assert pq.MLDSA_CONTEXT == b"KRYPTOGRAM-KRG4-MLDSA87-P384-v1"
    assert len(pq.MLDSA_CONTEXT) <= 255
    assert pq.P384_ORDER.bit_length() == 384


def test_missing_backend_gives_clear_italian_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pq, "_BACKEND_FACTORIES", ())
    monkeypatch.setattr(pq, "_backend_cache", None)
    with pytest.raises(pq.PQBackendUnavailableError, match="Nessun backend post-quantum"):
        pq.generate_keypair()
    assert pq.available_backends() == []


@needs_backend
def test_signature_is_deterministic(keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes) -> None:
    """Il nonce ECDSA e' deterministico (RFC 6979); la parte ECDSA coincide tra due firme dello stesso messaggio."""
    again = pq.sign(keys[0], PREFIX, CIPHERTEXT)
    assert again[pq.MLDSA87_SIG_LEN :] == good_sig[pq.MLDSA87_SIG_LEN :]


@needs_backend
def test_roundtrip(keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes) -> None:
    pq.verify(keys[1], PREFIX, CIPHERTEXT, good_sig)
    pq.verify(keys[1], PREFIX, CIPHERTEXT, good_sig, expected_public_key=keys[1])
    pq.verify(keys[1], PREFIX, CIPHERTEXT, good_sig, expected_public_key=keys[1].to_bytes())


@needs_backend
def test_sizes(keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes) -> None:
    assert len(good_sig) == 4723
    assert len(keys[0].to_bytes()) == 81
    assert len(keys[1].to_bytes()) == 2690
    assert len(keys[1].mldsa) == 2592
    assert len(keys[1].p384) == 97
    assert keys[1].p384[0] == 0x04
    assert keys[1].to_bytes()[0] == keys[0].to_bytes()[0] == 0x02
    assert len(keys[1].fingerprint()) == 32


@needs_backend
def test_key_encoding_roundtrip(keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes) -> None:
    sk2 = pq.CompositeSecretKey.from_bytes(keys[0].to_bytes())
    pk2 = pq.CompositePublicKey.from_bytes(keys[1].to_bytes())
    assert sk2 == keys[0]
    assert pk2 == keys[1]
    assert sk2.public_key() == keys[1]
    pq.verify(pk2, PREFIX, CIPHERTEXT, good_sig)
    pq.verify(pk2, PREFIX, CIPHERTEXT, pq.sign(sk2, PREFIX, CIPHERTEXT))


@needs_backend
def test_invalid_mldsa_half_rejected(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes
) -> None:
    for index in (0, 1000, pq.MLDSA87_SIG_LEN - 1):
        with pytest.raises(pq.InvalidHybridSignatureError):
            pq.verify(keys[1], PREFIX, CIPHERTEXT, _flip(good_sig, index))


@needs_backend
def test_invalid_p384_half_rejected(keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes) -> None:
    for index in (pq.MLDSA87_SIG_LEN, pq.MLDSA87_SIG_LEN + 40, pq.SIGNATURE_LEN - 1):
        with pytest.raises(pq.InvalidHybridSignatureError):
            pq.verify(keys[1], PREFIX, CIPHERTEXT, _flip(good_sig, index))


@needs_backend
def test_stripped_component_rejected(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes
) -> None:
    only_pq = good_sig[: pq.MLDSA87_SIG_LEN]
    only_ec = good_sig[pq.MLDSA87_SIG_LEN :]
    for bad in (only_pq, only_ec, only_pq + bytes(96), bytes(4627) + only_ec, b"", good_sig + b"\x00", good_sig[:-1]):
        with pytest.raises(pq.InvalidHybridSignatureError):
            pq.verify(keys[1], PREFIX, CIPHERTEXT, bad)


@needs_backend
def test_substituted_component_rejected(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes
) -> None:
    other_sk, other_pk = pq.generate_keypair()
    other_sig = pq.sign(other_sk, PREFIX, CIPHERTEXT)
    # firma ML-DSA di un altro firmatario + ECDSA originale, e viceversa
    mixed1 = other_sig[: pq.MLDSA87_SIG_LEN] + good_sig[pq.MLDSA87_SIG_LEN :]
    mixed2 = good_sig[: pq.MLDSA87_SIG_LEN] + other_sig[pq.MLDSA87_SIG_LEN :]
    for bad in (mixed1, mixed2):
        with pytest.raises(pq.InvalidHybridSignatureError):
            pq.verify(keys[1], PREFIX, CIPHERTEXT, bad)
    # sostituzione di UNA componente della chiave pubblica (anti-stripping: l'hash della pk e' nel messaggio)
    pk_swap_ec = pq.CompositePublicKey(keys[1].mldsa, other_pk.p384)
    pk_swap_pq = pq.CompositePublicKey(other_pk.mldsa, keys[1].p384)
    for bad_pk in (pk_swap_ec, pk_swap_pq):
        with pytest.raises(pq.InvalidHybridSignatureError):
            pq.verify(bad_pk, PREFIX, CIPHERTEXT, good_sig)
    # identita' del firmatario attesa diversa
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX, CIPHERTEXT, good_sig, expected_public_key=other_pk)


@needs_backend
def test_tampered_message_rejected(keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes) -> None:
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX, CIPHERTEXT + b"x", good_sig)
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], _flip(PREFIX, 3), CIPHERTEXT, good_sig)
    # prefisso/ciphertext non possono "scorrere" l'uno nell'altro (lunghezza del prefisso nel messaggio)
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX + CIPHERTEXT[:1], CIPHERTEXT[1:], good_sig)


@needs_backend
def test_wrong_domain_tag_rejected(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], monkeypatch: pytest.MonkeyPatch
) -> None:
    sig = pq.sign(keys[0], PREFIX, CIPHERTEXT)
    pq.verify(keys[1], PREFIX, CIPHERTEXT, sig)
    # firma prodotta con un tag di dominio diverso (es. quello NXS3) non verifica
    monkeypatch.setattr(pq, "SIGNATURE_TAG", b"KRYPTOGRAM-NXS3-SIG\x00")
    wrong_tag_sig = pq.sign(keys[0], PREFIX, CIPHERTEXT)
    monkeypatch.undo()
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX, CIPHERTEXT, wrong_tag_sig)


@needs_backend
def test_wrong_mldsa_context_rejected(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pq, "MLDSA_CONTEXT", b"altro-contesto")
    sig = pq.sign(keys[0], PREFIX, CIPHERTEXT)
    monkeypatch.undo()
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX, CIPHERTEXT, sig)


@needs_backend
def test_ed25519_only_signature_not_accepted(keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey]) -> None:
    """Una firma Ed25519 NXS3 (64 byte) non e' mai accettata come firma ibrida, ne' da sola ne' come componente."""
    from nacl.signing import SigningKey

    sig64 = SigningKey(bytes(range(32))).sign(b"KRYPTOGRAM-NXS3-SIG\x00" + PREFIX + CIPHERTEXT).signature
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX, CIPHERTEXT, sig64)
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX, CIPHERTEXT, bytes(pq.MLDSA87_SIG_LEN) + sig64 + sig64[:32])


@needs_backend
def test_wrong_tag_swapped_with_old_ed25519_tag_rejected(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Il vecchio TAG della suite 0x01 ritirata non produce firme accettate."""
    monkeypatch.setattr(pq, "SIGNATURE_TAG", b"KRYPTOGRAM-KRG4-HSIG\x00")
    monkeypatch.setattr(pq, "MLDSA_CONTEXT", b"KRYPTOGRAM-KRG4-MLDSA87-v1")
    old_style = pq.sign(keys[0], PREFIX, CIPHERTEXT)
    monkeypatch.undo()
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX, CIPHERTEXT, old_style)


@needs_backend
def test_p384_r_s_out_of_range_rejected(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes
) -> None:
    n = pq.P384_ORDER
    head = good_sig[: pq.MLDSA87_SIG_LEN]
    good_r = good_sig[pq.MLDSA87_SIG_LEN : pq.MLDSA87_SIG_LEN + 48]
    good_s = good_sig[pq.MLDSA87_SIG_LEN + 48 :]
    zero, order, order_plus = bytes(48), n.to_bytes(48, "big"), (n + 1).to_bytes(48, "big")
    max_value = b"\xff" * 48
    for r, s in (
        (zero, good_s),
        (good_r, zero),
        (order, good_s),
        (good_r, order),
        (order_plus, good_s),
        (good_r, max_value),
        (max_value, max_value),
        (zero, zero),
    ):
        with pytest.raises(pq.InvalidHybridSignatureError):
            pq.verify(keys[1], PREFIX, CIPHERTEXT, head + r + s)
    # difesa diretta sul verificatore P-384: anche r + n (stessa classe modulo n) e' fuori intervallo
    msg = pq.signed_message(keys[1], PREFIX, CIPHERTEXT)
    assert pq._p384_verify(keys[1].p384, good_r + good_s, msg)
    r_int = int.from_bytes(good_r, "big")
    if r_int + n < 1 << 384:
        assert not pq._p384_verify(keys[1].p384, (r_int + n).to_bytes(48, "big") + good_s, msg)
    assert not pq._p384_verify(keys[1].p384, good_r + good_s[:-1], msg)


@needs_backend
def test_p384_wrong_key_and_message_rejected(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes
) -> None:
    _, other_pk = pq.generate_keypair()
    msg = pq.signed_message(keys[1], PREFIX, CIPHERTEXT)
    ec_sig = good_sig[pq.MLDSA87_SIG_LEN :]
    assert pq._p384_verify(keys[1].p384, ec_sig, msg)
    assert not pq._p384_verify(other_pk.p384, ec_sig, msg)
    assert not pq._p384_verify(keys[1].p384, ec_sig, msg + b"x")
    assert not pq._p384_verify(keys[1].p384[:-1], ec_sig, msg)


@needs_backend
def test_no_short_circuit_both_components_always_verified(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    real = pq._p384_verify

    def spy(point: bytes, signature: bytes, message: bytes) -> bool:
        calls.append("p384")
        return real(point, signature, message)

    monkeypatch.setattr(pq, "_p384_verify", spy)
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX, CIPHERTEXT, _flip(good_sig, 0))  # ML-DSA rotta: ECDSA verificata comunque
    assert calls == ["p384"]


def test_classify_signature() -> None:
    assert pq.classify_signature(False, None) is pq.SignatureStrength.NONE
    assert pq.classify_signature(True, None) is pq.SignatureStrength.LEGACY_ED25519
    assert pq.classify_signature(True, pq.SUITE_MLDSA87_P384) is pq.SignatureStrength.HYBRID_PQ
    legacy = "firma Ed25519: non più sufficiente da sola (avviso NSA dic. 2026)"
    assert pq.SignatureStrength.LEGACY_ED25519.message == legacy
    assert "ML-DSA-87" in pq.SignatureStrength.HYBRID_PQ.message
    assert pq.SignatureStrength.NONE.message == "nessuna firma"
    for bad in (0x01, 0x00, 0x7F):  # 0x01 ritirata, altri sconosciuti
        with pytest.raises(pq.PQFormatError):
            pq.classify_signature(True, bad)
    with pytest.raises(pq.PQFormatError):
        pq.classify_signature(False, pq.SUITE_MLDSA87_P384)


@needs_backend
def test_liboqs_verifies_cryptography_signatures_if_present(
    keys: tuple[pq.CompositeSecretKey, pq.CompositePublicKey], good_sig: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Interoperabilita': il backend liboqs (solo verifica, se installato) accetta le firme del backend cryptography."""
    if "liboqs" not in pq.available_backends():
        pytest.skip("liboqs non installato (opzionale, imposta OQS_INSTALL_PATH)")
    oqs_backend = next(b for b in pq._probe_backends() if b.name == "liboqs")
    monkeypatch.setattr(pq, "_backend_cache", [oqs_backend])
    pq.verify(keys[1], PREFIX, CIPHERTEXT, good_sig)
    with pytest.raises(pq.InvalidHybridSignatureError):
        pq.verify(keys[1], PREFIX, CIPHERTEXT, _flip(good_sig, 10))
    with pytest.raises(pq.PQBackendUnavailableError, match="solo di verifica"):
        pq.sign(keys[0], PREFIX, CIPHERTEXT)
