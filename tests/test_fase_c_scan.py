"""Fase C: ``scan`` su buste KRG4 solo-destinatari (kdf_id 0, nessuna KDF) e su quelle con passphrase."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kryptogram import kem
from kryptogram import tools as kt
from kryptogram import v4 as kv4
from kryptogram.crypto import KDFParams

pytest.importorskip("cryptography")
FAST = KDFParams(8192, 1, 1)


@pytest.fixture(scope="module")
def pk() -> kem.RecipientPublicKey:
    return kem.generate()[1]


def _blind(pk: kem.RecipientPublicKey, **kw: object) -> bytes:
    return kv4.pack_krg4(b"contenuto", None, recipients=[pk], **kw)


def test_scan_recipients_only_has_no_kdf(tmp_path: Path, pk: kem.RecipientPublicKey) -> None:
    f = tmp_path / "blind.krg"
    f.write_bytes(_blind(pk))
    (e,) = kt.scan_paths([f])
    assert e.risk == kt.RISK_OK
    assert "nessuna KDF (solo destinatari)" in e.note
    assert "Argon2id" not in e.note and "ATTENZIONE" not in e.note and "KDF sotto" not in e.note
    assert "m=0" not in e.note
    assert e.kdf == "none"
    assert e.recipients_count == 1 and e.has_pass_slot is False and e.psk is False
    d = e.to_dict()
    assert d["kdf"] == "none" and d["risk"] == "ok" and d["recipients_count"] == 1
    json.dumps(d)  # serializzabile
    table = kt.format_scan_table([e])
    assert "nessuna KDF (solo destinatari)" in table and "ATTENZIONE" not in table


def test_scan_recipients_only_signed_and_base64(tmp_path: Path, pk: kem.RecipientPublicKey) -> None:
    import base64

    raw = _blind(pk)
    f = tmp_path / "blind.txt"
    f.write_bytes(base64.urlsafe_b64encode(raw).rstrip(b"="))
    (e,) = kt.scan_paths([f])
    assert e.kind == kt.KIND_KRG4 and e.container.startswith("base64")
    assert e.kdf == "none" and "nessuna KDF" in e.note and e.risk == kt.RISK_OK


def test_scan_recipients_with_passphrase_keeps_argon2_info(tmp_path: Path, pk: kem.RecipientPublicKey) -> None:
    f = tmp_path / "pw.krg"
    f.write_bytes(kv4.pack_krg4(b"x", "passphrase-di-prova", recipients=[pk], kdf_params=FAST))
    (e,) = kt.scan_paths([f])
    assert "Argon2id m=8 MiB t=1 p=1" in e.note and "nessuna KDF" not in e.note
    assert "ATTENZIONE: KDF sotto il profilo mobile" in e.note  # 8 MiB < 64 MiB: l'avviso resta per le buste con KDF
    assert e.kdf == {"m_cost_kib": 8192, "t_cost": 1, "parallelism": 1}
    assert e.has_pass_slot is True


def test_scan_cli_json_recipients_only(tmp_path: Path, pk: kem.RecipientPublicKey,
                                       capsys: pytest.CaptureFixture[str]) -> None:
    import kryptogram.cli as kg_cli

    f = tmp_path / "blind.krg"
    f.write_bytes(_blind(pk))
    assert kg_cli.main(["scan", "--json", str(f)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data[0]["kdf"] == "none" and data[0]["risk"] == "ok"
    assert "ATTENZIONE" not in data[0]["note"]
    assert kg_cli.main(["scan", str(f)]) == 0
    out = capsys.readouterr().out
    assert "nessuna KDF (solo destinatari)" in out and "ok=1" in out and "ATTENZIONE" not in out
