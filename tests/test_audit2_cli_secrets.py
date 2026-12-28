"""Secondo audit (dicembre 2026): AUD2-2, AUD2-3, AUD2-6, AUD2-10, AUD2-11."""

from __future__ import annotations

import io
import json
import os
import stat
import struct
import sys
import traceback
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from kryptogram import cli, crypto, identity, kem, passphrase, recovery, tools, viewer
from kryptogram import v4 as kv4
from kryptogram.crypto import AuthenticationError, DecryptResult, EnvelopeError, KDFParams
from kryptogram.fido2 import CredentialStore, FakePrfProvider, Fido2EncryptParams

FAST = KDFParams(8192, 1, 1)
PW = "passphrase di prova"
NFC, NFD = "perch\u00e9", "perche\u0301"
SECRET_TEXT = "TESTO-SEGRETISSIMO"
posix = pytest.mark.skipif(os.name == "nt", reason="permessi e symlink POSIX")


def _write_old_identity(
    directory: Path, name: str, monkeypatch: pytest.MonkeyPatch, pw: str = PW, *, commit: bool = False,
    raw_pw: bool = False, fido2: Fido2EncryptParams | None = None, params: KDFParams = FAST,
) -> kem.RecipientPublicKey:
    """Identita' come la scriveva l'anteprima precedente: senza ``KEY_COMMIT`` e, volendo, con passphrase grezza."""
    sk, pk = kem.generate()
    real_tlv = kv4._tlv
    with monkeypatch.context() as m:
        if not commit:
            m.setattr(kv4, "_tlv", lambda t, v: b"" if t == kv4.TLV_KEY_COMMIT else real_tlv(t, v))
            m.setattr(kv4, "_key_commitment", lambda *_a: b"")
            m.setattr(kv4, "KEY_COMMIT_LEN", -6)
        if raw_pw:
            m.setattr(kv4, "passphrase_bytes", passphrase.raw_passphrase_bytes)
        env = kv4.pack_krg4(sk.to_bytes(), pw, kdf_params=params, name=name, min_pad=256, fido2=fido2)
    assert (kv4.inspect_header(env).key_commit is not None) is commit
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{name}.krgid").write_bytes(env)
    (directory / f"{name}.krgpub").write_bytes(pk.to_bytes())
    return pk


def _info(path: Path) -> kv4.V4Info:
    return kv4.inspect_header(path.read_bytes())


@pytest.fixture
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Cartella ``identities`` di una configurazione isolata."""
    monkeypatch.setenv("KRYPTOGRAM_CONFIG_DIR", str(tmp_path / "config"))
    return tmp_path / "config" / "identities"


def run_cli(monkeypatch: pytest.MonkeyPatch, *args: str, stdin: str = "") -> int:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    return cli.main(list(args))


# --------------------------------------------------------------------------------------
# AUD2-2: identity rewrap
# --------------------------------------------------------------------------------------
def test_rewrap_old_identity_end_to_end(
    config: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pk = _write_old_identity(config, "pc", monkeypatch, NFD, raw_pw=True)
    krgid, old = config / "pc.krgid", (config / "pc.krgid").read_bytes()
    clear, envelope = tmp_path / "a.txt", tmp_path / "a.krg"
    clear.write_bytes(b"cifrato prima")
    assert run_cli(monkeypatch, "encrypt", "--v4", "--in", str(clear), "--out", str(envelope), "--no-passphrase",
                   "--to", str(config / "pc.krgpub")) == 0
    capsys.readouterr()

    assert run_cli(monkeypatch, "identity", "rewrap", "--name", "pc", "--backup", "--passphrase-stdin",
                   stdin=NFD + "\n") == 0
    got = capsys.readouterr()
    assert pk.rid.hex() in got.out and "impegno sulla chiave: aggiunto" in got.out and "NFC" in got.out
    assert NFD not in got.out + got.err and NFC not in got.out + got.err
    assert krgid.read_bytes() != old and _info(krgid).key_commit is not None
    assert _info(krgid).params == FAST  # stessi parametri Argon2id del file
    assert (config / "pc.krgid.bak").read_bytes() == old
    assert (config / "pc.krgpub").read_bytes() == pk.to_bytes()
    if os.name != "nt":
        assert {stat.S_IMODE((config / n).stat().st_mode) for n in ("pc.krgid", "pc.krgid.bak")} == {0o600}
    assert sorted(p.name for p in config.iterdir()) == ["pc.krgid", "pc.krgid.bak", "pc.krgpub"]
    assert [i.name for i in identity.list_identities()] == ["pc"]  # la copia .bak non e' un'identita'

    # la forma NFC (tastiera di un altro sistema) ora apre, e si decifra cio' che era stato cifrato prima
    notices: list[str] = []
    assert identity.load_identity("pc", NFC, notice=notices.append).public_key() == pk
    assert notices == []
    out = tmp_path / "out.txt"
    assert run_cli(monkeypatch, "decrypt", "--in", str(envelope), "--out", str(out), "--identity", "pc",
                   "--passphrase-stdin", stdin=NFC + "\n") == 0
    assert out.read_bytes() == b"cifrato prima"
    # un'altra esecuzione con --backup non sovrascrive la copia
    current = krgid.read_bytes()
    assert run_cli(monkeypatch, "identity", "rewrap", "--name", "pc", "--backup", "--passphrase-stdin",
                   stdin=NFC + "\n") == 1
    assert krgid.read_bytes() == current and (config / "pc.krgid.bak").read_bytes() == old


def test_rewrap_never_writes_the_secret_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_old_identity(tmp_path, "pc", monkeypatch)
    secret = identity.load_identity("pc", PW, directory=tmp_path).to_bytes()
    seen: list[bytes] = []
    real_commit = kv4._commit

    def spy(partial: Path, final: Path, overwrite: bool) -> None:
        seen.append(partial.read_bytes())
        real_commit(partial, final, overwrite)

    monkeypatch.setattr(kv4, "_commit", spy)
    wiped: list[int] = []
    real_wipe = identity.wipe
    monkeypatch.setattr(identity, "wipe", lambda b: (real_wipe(b), wiped.append(len(b)), None)[-1])
    identity.rewrap_identity("pc", PW, backup=True, directory=tmp_path)
    assert len(seen) == 2 and all(secret[1:65] not in s and secret[65:] not in s for s in seen)
    assert len(secret) in wiped


def test_rewrap_wrong_passphrase_and_mismatched_key_leave_file_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_old_identity(tmp_path, "pc", monkeypatch)
    old = (tmp_path / "pc.krgid").read_bytes()
    with pytest.raises(AuthenticationError):
        identity.rewrap_identity("pc", "sbagliata", backup=True, directory=tmp_path)
    (tmp_path / "pc.krgpub").write_bytes(kem.generate()[1].to_bytes())
    with pytest.raises(identity.IdentityError, match="non corrisponde"):
        identity.rewrap_identity("pc", PW, backup=True, directory=tmp_path)
    assert (tmp_path / "pc.krgid").read_bytes() == old
    assert sorted(p.name for p in tmp_path.iterdir()) == ["pc.krgid", "pc.krgpub"]
    with pytest.raises(identity.IdentityError, match="non trovata"):
        identity.rewrap_identity("altra", PW, directory=tmp_path)


def test_rewrap_failed_replace_keeps_original_and_drops_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_old_identity(tmp_path, "pc", monkeypatch)
    old = (tmp_path / "pc.krgid").read_bytes()
    monkeypatch.setattr(kv4.os, "replace", mock.Mock(side_effect=OSError("disco pieno")))
    with pytest.raises(OSError, match="disco pieno"):
        identity.rewrap_identity("pc", PW, backup=True, directory=tmp_path)
    assert (tmp_path / "pc.krgid").read_bytes() == old
    assert sorted(p.name for p in tmp_path.iterdir()) == ["pc.krgid", "pc.krgpub"]


def test_rewrap_detects_concurrent_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_old_identity(tmp_path, "pc", monkeypatch)
    real = kv4.encrypt_stream

    def racing(*a: Any, **k: Any) -> int:
        (tmp_path / "pc.krgid").write_bytes(b"altro programma")
        return real(*a, **k)

    monkeypatch.setattr(kv4, "encrypt_stream", racing)
    with pytest.raises(identity.IdentityError, match="cambiato"):
        identity.rewrap_identity("pc", PW, directory=tmp_path)
    assert (tmp_path / "pc.krgid").read_bytes() == b"altro programma"


@posix
def test_rewrap_refuses_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_old_identity(tmp_path / "vera", "pc", monkeypatch)
    ids = tmp_path / "ids"
    ids.mkdir()
    (ids / "pc.krgid").symlink_to(tmp_path / "vera" / "pc.krgid")
    with pytest.raises(identity.IdentityError, match="collegamento simbolico"):
        identity.rewrap_identity("pc", PW, directory=ids)
    assert (ids / "pc.krgid").is_symlink()


def test_rewrap_uses_named_profile_when_params_match(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Un file creato con un profilo predefinito resta con quel profilo; ``kdf_params`` esplicito lo cambia."""
    monkeypatch.setitem(identity.KDF_PARAMS, crypto.KDFProfile.MOBILE_TERMINAL, FAST)
    _write_old_identity(tmp_path, "pc", monkeypatch)
    identity.rewrap_identity("pc", PW, directory=tmp_path)
    res = kv4.unpack_krg4((tmp_path / "pc.krgid").read_bytes(), PW)
    assert res.metadata["p"] == crypto.KDFProfile.MOBILE_TERMINAL.value
    stronger = KDFParams(16384, 1, 1)
    out = identity.rewrap_identity("pc", PW, kdf_params=stronger, directory=tmp_path)
    assert out.had_commitment and _info(tmp_path / "pc.krgid").params == stronger


def test_rewrap_keeps_every_yubikey_or_gives_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    provider = FakePrfProvider(b"seed di prova")
    creds = [provider.enroll("kryptogram.local", n) for n in ("principale", "riserva")]
    pk = _write_old_identity(tmp_path, "yk", monkeypatch, fido2=Fido2EncryptParams(provider, creds))
    old = (tmp_path / "yk.krgid").read_bytes()
    with pytest.raises(identity.IdentityError, match="richiede la YubiKey"):
        identity.rewrap_identity("yk", PW, directory=tmp_path)
    one = FakePrfProvider(b"seed di prova", present={creds[0].cred_id})
    with pytest.raises(identity.IdentityError, match="NON e' stata modificata"):
        identity.rewrap_identity("yk", PW, one, directory=tmp_path)
    assert (tmp_path / "yk.krgid").read_bytes() == old

    provider.evaluations = 0
    identity.rewrap_identity("yk", PW, provider, directory=tmp_path)
    assert provider.evaluations == 3  # apertura + uno slot per chiavetta: la verifica non chiede altri tocchi
    info = _info(tmp_path / "yk.krgid")
    assert info.key_commit is not None and [s.cred_id for s in info.slots] == [c.cred_id for c in creds]
    for c in creds:
        alone = FakePrfProvider(b"seed di prova", present={c.cred_id})
        assert identity.load_identity("yk", PW, alone, directory=tmp_path).public_key() == pk
    names = [c.name for c in identity.identity_credentials("yk", creds[:1], directory=tmp_path)]
    assert names == ["principale", "slot 2"]


def test_rewrap_cli_yubikey(config: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv(cli.ENV_ALLOW_TEST_HOOKS, "1")
    monkeypatch.setenv(cli.ENV_FAKE_FIDO2, "1")
    provider = FakePrfProvider(cli._FAKE_FIDO2_SEED)
    creds = [provider.enroll("kryptogram.local", n) for n in ("principale", "riserva")]
    for c in creds:
        CredentialStore().add(c)
    _write_old_identity(config, "yk", monkeypatch, fido2=Fido2EncryptParams(provider, creds))
    old = (config / "yk.krgid").read_bytes()
    args = ("identity", "rewrap", "--name", "yk", "--passphrase-stdin")
    monkeypatch.setenv(cli.ENV_FAKE_FIDO2_PRESENT, "principale")
    assert run_cli(monkeypatch, *args, stdin=PW + "\n") == 1
    assert "'riserva'" in capsys.readouterr().err and (config / "yk.krgid").read_bytes() == old
    assert run_cli(monkeypatch, *args, "--fido2-name", "principale", stdin=PW + "\n") == 0  # scelta esplicita
    assert "'riserva' NON apre piu'" in capsys.readouterr().err
    assert [s.cred_id for s in _info(config / "yk.krgid").slots] == [creds[0].cred_id]


@pytest.mark.parametrize(("commit", "raw_pw", "expected"), [
    (False, False, ["AUD-10"]), (True, True, ["KI-26"]), (False, True, ["AUD-10", "KI-26"]), (True, False, [])])
def test_load_identity_notice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, commit: bool, raw_pw: bool, expected: list[str]
) -> None:
    _write_old_identity(tmp_path, "pc", monkeypatch, NFD, commit=commit, raw_pw=raw_pw)
    got: list[str] = []
    identity.load_identity("pc", NFD, directory=tmp_path, notice=got.append)
    assert len(got) == bool(expected)
    for word in expected:
        assert word in got[0] and "identity rewrap --name pc" in got[0] and NFD not in got[0]


@pytest.mark.parametrize("name", ["pc.krgid", "pc.krgid.bak", "PC.KRGID"])
def test_scan_suggests_rewrap_for_identities(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _write_old_identity(tmp_path / "ids", "pc", monkeypatch)
    raw = (tmp_path / "ids" / "pc.krgid").read_bytes()
    path = tmp_path / name
    path.write_bytes(raw)
    entry = tools.scan_file(path)
    assert entry.risk == tools.RISK_MIGRATE and "allow-uncommitted" not in entry.note
    assert f"identity rewrap --name {name[:2]}'" in entry.note and "in chiaro" in entry.note
    (tmp_path / "a.krg").write_bytes(raw)  # una busta qualsiasi: resta il consiglio di prima
    assert "decrypt --allow-uncommitted" in tools.scan_file(tmp_path / "a.krg").note


def test_decrypt_of_identity_file_warns(
    config: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_old_identity(config, "pc", monkeypatch)
    run_cli(monkeypatch, "decrypt", "--in", str(config / "pc.krgid"), "--out", str(tmp_path / "x"),
            "--passphrase-stdin", stdin=PW + "\n")
    assert "IN CHIARO" in capsys.readouterr().err


# --------------------------------------------------------------------------------------
# AUD2-3: impronta di recovery check
# --------------------------------------------------------------------------------------
def _shares(seed: bytes) -> list[str]:
    return [s.encode() for s in recovery.split_secret(seed, 2, 3)]


def test_check_has_no_fingerprint_for_passphrases(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import hashlib

    seed = recovery.encode_passphrase_secret("estate2026")
    texts = _shares(seed)
    assert recovery.check_shares(texts).fingerprint is None
    assert run_cli(monkeypatch, "recovery", "check", "--shares-stdin", stdin="\n".join(texts) + "\n") == 0
    out = capsys.readouterr().out
    assert "Impronta non mostrata" in out and "OK: quote coerenti" in out
    for algo in ("sha256", "sha512", "sha3_256", "blake2b"):
        assert hashlib.new(algo, seed).hexdigest()[:8] not in out
    random_seed = bytes(range(16))
    assert recovery.check_shares(_shares(random_seed)).fingerprint == hashlib.sha256(random_seed).hexdigest()[:8]


# --------------------------------------------------------------------------------------
# AUD2-6: scrittura atomica
# --------------------------------------------------------------------------------------
def _nxs3_file(tmp_path: Path) -> Path:
    path = tmp_path / "a.nxs3"
    path.write_bytes(crypto.pack_nxs3_envelope(b"chiaro nuovo", PW, kdf_params=FAST))
    return path


def _decrypt(monkeypatch: pytest.MonkeyPatch, src: Path, dst: Path, *extra: str) -> int:
    return run_cli(monkeypatch, "decrypt", "--in", str(src), "--out", str(dst), "--passphrase-stdin", *extra,
                   stdin=PW + "\n")


@posix
def test_decrypt_force_never_writes_into_the_old_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src, dst, target, link = _nxs3_file(tmp_path), tmp_path / "out", tmp_path / "vittima", tmp_path / "link"
    dst.write_bytes(b"vecchio")
    dst.chmod(0o644)
    with dst.open("rb") as reader:  # chi aveva gia' aperto il vecchio file 0644 non vede il chiaro nuovo
        assert _decrypt(monkeypatch, src, dst, "--force") == 0
        assert reader.read() == b"vecchio"
    assert dst.read_bytes() == b"chiaro nuovo" and stat.S_IMODE(dst.stat().st_mode) == 0o600
    target.write_bytes(b"intatto")
    link.symlink_to(target)
    assert _decrypt(monkeypatch, src, link) == 1  # senza --force
    assert _decrypt(monkeypatch, src, link, "--force") == 0
    assert target.read_bytes() == b"intatto" and not link.is_symlink() and link.read_bytes() == b"chiaro nuovo"
    dangling = tmp_path / "pendente"
    dangling.symlink_to(tmp_path / "non-esiste")
    assert _decrypt(monkeypatch, src, dangling) == 1
    assert dangling.is_symlink() and not (tmp_path / "non-esiste").exists()


def test_decrypt_force_interrupted_keeps_old_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src, dst = _nxs3_file(tmp_path), tmp_path / "out"
    dst.write_bytes(b"vecchio")
    monkeypatch.setattr(kv4.os, "fsync", mock.Mock(side_effect=KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        _decrypt(monkeypatch, src, dst, "--force")
    assert dst.read_bytes() == b"vecchio" and not list(tmp_path.glob("*.partial"))


@posix
def test_decrypt_force_refuses_special_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    src, fifo = _nxs3_file(tmp_path), tmp_path / "pipe"
    os.mkfifo(fifo)
    link = tmp_path / "link"
    link.symlink_to(fifo)
    for dst in (fifo, link, tmp_path):
        assert _decrypt(monkeypatch, src, dst, "--force") == 1
        assert "file regolare" in capsys.readouterr().err
    assert stat.S_ISFIFO(fifo.stat().st_mode) and link.is_symlink()


# --------------------------------------------------------------------------------------
# AUD2-10: nessun segreto in repr ed eccezioni
# --------------------------------------------------------------------------------------
def test_repr_hides_secrets() -> None:
    meta = {"v": 3, "orig": SECRET_TEXT, "name": SECRET_TEXT}
    objects: list[Any] = [DecryptResult(SECRET_TEXT.encode(), meta), kv4.V4Result(meta),
                          viewer.Opened(SECRET_TEXT.encode(), "NXS3", meta)]
    for obj in objects:
        assert SECRET_TEXT not in repr(obj) + str(obj) + f"{obj}"
    assert "format='NXS3'" in repr(objects[0])  # i dati non segreti restano
    seed = SECRET_TEXT.encode()[:16]
    shares = recovery.split_secret(seed, 2, 3)
    recovered = recovery.recover_secret(shares)
    assert recovered.seed == seed and "seed" not in repr(recovered) and recovered.identifier in repr(recovered)
    for share in shares:
        assert "payload" not in repr(share) and repr(share.payload) not in repr(share)
        assert share.encode() not in repr(share)
    assert shares[0] != shares[1] and len(set(shares)) == 3  # uguaglianza e hash invariati


def _chain(exc: BaseException | None) -> Iterator[BaseException]:
    while exc is not None:
        yield exc
        exc = exc.__cause__ or exc.__context__


def _nxs3(meta_raw: bytes) -> bytes:
    """Busta NXS3 autentica con metadati arbitrari."""
    plain = struct.pack(">II", len(meta_raw), 4) + meta_raw + b"dati"
    plain = plain.ljust(1 << (len(plain) - 1).bit_length(), b"\0")
    with mock.patch.object(crypto, "_build_plaintext", lambda *_a: plain):
        return crypto.pack_nxs3_envelope(b"", PW, kdf_params=FAST)


BAD_JSON = [
    b'{"v":3,"orig":"' + SECRET_TEXT.encode() + b'"',  # troncato
    b'{"v":3,"orig":"' + SECRET_TEXT.encode() + b'\xff"}',  # UTF-8 non valido
    b'{"v":4,"size":0,"orig":"' + SECRET_TEXT.encode() + b'\\ud800"}',  # surrogato isolato (KRG4)
]


@pytest.mark.parametrize("raw", BAD_JSON)
def test_metadata_errors_do_not_carry_plaintext(raw: bytes) -> None:
    calls: list[Any] = [lambda: crypto.unpack_envelope(_nxs3(raw), PW), lambda: kv4._parse_meta(bytearray(raw))]
    for call in calls:
        with pytest.raises(EnvelopeError) as err:
            call()
        for exc in _chain(err.value):
            held = (exc.args, getattr(exc, "doc", ""), getattr(exc, "object", ""))
            assert SECRET_TEXT not in repr(held)
        assert SECRET_TEXT not in "".join(traceback.format_exception(err.value))


# --------------------------------------------------------------------------------------
# AUD2-11: metadati NXS3 anomali
# --------------------------------------------------------------------------------------
DEEP = b"[" * 200_000 + b"]" * 200_000


@pytest.mark.parametrize("raw", [
    b'{"v":3,"p":[]}', b'{"v":3,"p":{}}', b'{"v":3,"p":null}', b'{"v":3,"p":1}', b'{"v":[]}', b'{"v":{}}',
    b'{"v":3,"ts":[]}', b'{"v":3,"ts":1.5}', b'{"v":3,"ts":NaN}', b'{"v":3,"orig":[]}', b'{"v":3,"x":1}',
    b"[]", b"null", b"3", b"", DEEP, b'{"v":3,"orig":' + DEEP + b"}", b'{"v":' + b"9" * 5000 + b"}",
], ids=lambda r: r[:16].decode())
def test_anomalous_nxs3_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: bytes) -> None:
    env = _nxs3(raw)
    with pytest.raises(EnvelopeError, match="^Metadata non validi"):
        crypto.unpack_envelope(env, PW)
    src, out = tmp_path / "a", tmp_path / "out"
    src.write_bytes(env)
    assert _decrypt(monkeypatch, src, out) == 1 and not out.exists()  # errore pulito, nessun traceback


@pytest.mark.parametrize("meta", [
    {"v": 3}, {"v": 3, "ts": 0, "p": "custom", "orig": "testo"}, {"v": 3, "ts": -5}, {"orig": "è", "v": 3}])
def test_valid_nxs3_metadata_unchanged(meta: dict[str, Any]) -> None:
    res = crypto.unpack_envelope(_nxs3(json.dumps(meta).encode()), PW)
    assert res.payload == b"dati" and res.metadata == meta


@pytest.mark.parametrize("raw", [b"[]", b"null", b'{"h":"\xc3\xa8"}', DEEP[:30_000] + DEEP[-30_000:]],
                         ids=["lista", "null", "hash-non-ascii", "annidato"])
def test_anomalous_nxs2_metadata(raw: bytes) -> None:
    """Stesse eccezioni non previste nel percorso legacy NXS2 (trovate correggendo AUD2-11)."""
    inner = struct.pack(">H", len(raw)) + raw + b"dati"
    header = b"NXS2" + b"\x02\x08" + bytes(16) + bytes(24)
    assert len(header) == crypto._NXS2_HEADER_LEN
    padded = struct.pack(">I", len(inner)) + inner
    with mock.patch.dict(crypto._LEGACY_NXS2_KDF, {crypto.KDFProfile.MOBILE_TERMINAL: FAST}):
        key = crypto._argon2id(PW.encode(), header[6:22], FAST)
        env = header + crypto.encrypt_xchacha20(padded, key, header[22:46], aad=crypto._NXS2_AAD)
        with pytest.raises(EnvelopeError, match="NXS2"):
            crypto.unpack_envelope(env, PW)
