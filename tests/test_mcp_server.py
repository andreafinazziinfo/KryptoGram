"""Test del server MCP «AI cieca» (kryptogram.mcp_server): la logica gira senza il pacchetto ``mcp``."""

from __future__ import annotations

import asyncio
import io
import json
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from kryptogram import kem, pq
from kryptogram import mcp_server as ms
from kryptogram import v4 as kv4
from kryptogram.crypto import KDFParams

FAST = KDFParams(8192, 1, 1)


def _require_mcp() -> None:
    """SDK ``mcp`` per i test sugli strumenti registrati. In CI (``CI_REQUIRE_MCP=1``) la sua assenza e' un errore,
    non uno skip silenzioso (AUD2-5)."""
    try:
        import mcp  # noqa: F401
    except ImportError:
        if os.environ.get("CI_REQUIRE_MCP"):
            pytest.fail("CI_REQUIRE_MCP impostata ma il pacchetto 'mcp' manca (pip install -e .[dev])")
        pytest.skip("pacchetto 'mcp' non installato")


@pytest.fixture(autouse=True, scope="module")
def _hook_test_solo_per_questo_modulo() -> Iterator[None]:
    """KDF veloce di test (e consenso agli hook, KI-4) SOLO per i test di questo modulo (AUD-16): niente
    ``os.environ.setdefault`` all'import, che varrebbe per tutta la sessione pytest e per i sottoprocessi."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("KRYPTOGRAM_ALLOW_TEST_HOOKS", "1")
        mp.setenv("KRYPTOGRAM_TEST_FAST_KDF", "1")
        yield


@pytest.fixture(scope="module")
def keys() -> list[tuple[kem.RecipientSecretKey, kem.RecipientPublicKey]]:
    return [kem.generate(), kem.generate()]


@pytest.fixture
def env(tmp_path: Path, keys: Any) -> dict[str, Any]:
    root = tmp_path / "dati"
    root.mkdir()
    outside = tmp_path / "fuori"
    outside.mkdir()
    (tmp_path / "main.krgpub").write_bytes(keys[0][1].to_bytes())
    (tmp_path / "rec.krgpub").write_bytes(keys[1][1].to_bytes())
    cfg = {"recipient": "main.krgpub", "recovery": "rec.krgpub", "allowed_roots": [str(root)], "max_file_size_mib": 1}
    cfg_path = tmp_path / "mcp.json"
    cfg_path.write_text(json.dumps(cfg))
    policy = ms.BlindPolicy(ms.load_config(cfg_path))
    return {"root": root.resolve(), "outside": outside, "tmp": tmp_path, "policy": policy, "cfg": cfg,
            "cfg_path": cfg_path, "keys": keys}


def open_env(envelope: bytes, sk: kem.RecipientSecretKey) -> bytes:
    out = io.BytesIO()
    kv4.decrypt_stream(io.BytesIO(envelope), out, None, identities=[sk])
    return out.getvalue()


def test_encrypt_opens_with_identity_and_keeps_original(env: dict[str, Any]) -> None:
    src = env["root"] / "nota.txt"
    src.write_bytes(b"segreto da cifrare")
    res = env["policy"].encrypt_file(str(src))
    out = Path(res["out_path"])
    assert out == env["root"] / "nota.txt.krg" and res["original_kept"] and res["recipients"] == 2
    assert src.read_bytes() == b"segreto da cifrare"
    env_bytes = out.read_bytes()
    info = kv4.inspect_header(env_bytes[:65536])
    assert info.kdf_id == kv4.KDF_ID_NONE and info.recipients_count == 2 and not info.has_pass_slot
    for sk, _pk in env["keys"]:  # destinatario e recupero aprono entrambi
        assert open_env(env_bytes, sk) == b"segreto da cifrare"
    assert b"segreto da cifrare" not in env_bytes


def test_relative_path_and_out_dir_and_anonymize(env: dict[str, Any]) -> None:
    (env["root"] / "sub").mkdir()
    (env["root"] / "a.bin").write_bytes(b"x" * 10)
    res = env["policy"].encrypt_file("a.bin", out_path="sub", anonymize=True)
    out = Path(res["out_path"])
    assert out.parent == env["root"] / "sub" and out.suffix == ".krg" and "a.bin" not in out.name
    sk = env["keys"][0][0]
    result = kv4.decrypt_stream(io.BytesIO(out.read_bytes()), io.BytesIO(), None, identities=[sk])
    assert not result.meta.get("name")
    with pytest.raises(ms.McpError):
        env["policy"].encrypt_file("a.bin", out_path="sub/nome.krg", anonymize=True)


def test_no_overwrite_ever(env: dict[str, Any]) -> None:
    """AUD-1/KI-11: l'MCP non ha il parametro ``overwrite``; una busta esistente non viene mai sostituita."""
    import inspect

    assert "overwrite" not in inspect.signature(env["policy"].encrypt_file).parameters
    src = env["root"] / "f.txt"
    src.write_bytes(b"uno")
    first = env["policy"].encrypt_file(str(src))
    before = Path(first["out_path"]).read_bytes()
    with pytest.raises(ms.McpError, match="il file esiste: scegli un altro nome"):
        env["policy"].encrypt_file(str(src))
    with pytest.raises(TypeError):  # il parametro non esiste piu'
        env["policy"].encrypt_file(str(src), overwrite=True)
    assert Path(first["out_path"]).read_bytes() == before
    assert not list(env["root"].glob("*.partial")) and src.read_bytes() == b"uno"


def test_aud1_cannot_replace_existing_envelope(env: dict[str, Any]) -> None:
    """PoC AUD-1: out_path puntato a una busta esistente (unica copia) viene rifiutato, busta intatta byte per byte."""
    root = env["root"]
    (root / "tesoro.txt").write_bytes(b"CHIAVE DEL WALLET")
    env["policy"].encrypt_file(str(root / "tesoro.txt"))
    (root / "tesoro.txt").unlink()
    krg = root / "tesoro.txt.krg"
    before = krg.read_bytes()
    (root / "spazzatura.txt").write_bytes(b"nulla")
    for target in (str(krg), "tesoro.txt.krg", krg.as_posix()):
        with pytest.raises(ms.McpError, match="il file esiste"):
            env["policy"].encrypt_file(str(root / "spazzatura.txt"), out_path=target)
    assert krg.read_bytes() == before
    assert open_env(before, env["keys"][0][0]) == b"CHIAVE DEL WALLET"
    assert not list(root.glob("*.partial"))


def test_aud1_wrapper_ignores_or_rejects_extra_overwrite(env: dict[str, Any]) -> None:
    """Via SDK MCP, anche passando ``overwrite=true`` la busta esistente resta intatta."""
    _require_mcp()
    server = ms.build_server(env["policy"])
    root = env["root"]
    (root / "tesoro.txt").write_bytes(b"CHIAVE")
    env["policy"].encrypt_file(str(root / "tesoro.txt"))
    krg = root / "tesoro.txt.krg"
    before = krg.read_bytes()
    (root / "spazzatura.txt").write_bytes(b"nulla")

    async def go() -> Any:
        try:
            return await server.call_tool("encrypt_file", {"path": str(root / "spazzatura.txt"),
                                                           "out_path": str(krg), "overwrite": True})
        except Exception as exc:  # rifiutato (parametro sconosciuto) o ignorato e fallito: il file esiste
            return exc

    res = asyncio.run(go())
    assert "esiste" in str(getattr(res, "content", res)) or isinstance(res, Exception)
    assert krg.read_bytes() == before
    tool = [t for t in asyncio.run(server.list_tools()) if t.name == "encrypt_file"][0]
    schema = getattr(tool, "inputSchema", None) or tool.input_schema
    assert "overwrite" not in schema.get("properties", {})


def test_aud1_windows_safe_paths(env: dict[str, Any]) -> None:
    """Percorsi in stile Windows (backslash, ADS, nomi riservati) non permettono di sostituire o aggirare."""
    root = env["root"]
    (root / "a.txt").write_bytes(b"x")
    (root / "a.txt.krg").write_bytes(b"BUSTA ORIGINALE")
    for bad in ("a.txt.krg:ads", "a.txt.krg::$DATA", "CON.krg", "a.txt.krg.", "a.txt.krg "):
        try:
            env["policy"].encrypt_file(str(root / "a.txt"), out_path=str(root / bad))
        except ms.McpError:
            pass
    # anche con il nome nella forma consentita non si sostituisce
    with pytest.raises(ms.McpError, match="il file esiste"):
        env["policy"].encrypt_file("a.txt")
    assert (root / "a.txt.krg").read_bytes() == b"BUSTA ORIGINALE"


def test_outside_allowlist_rejected(env: dict[str, Any]) -> None:
    secret = env["outside"] / "x.txt"
    secret.write_bytes(b"x")
    for bad in (str(secret), "/etc/passwd", str(env["root"] / ".." / "fuori" / "x.txt"), "../fuori/x.txt"):
        with pytest.raises(ms.McpError) as err:
            env["policy"].encrypt_file(bad)
        assert str(env["outside"]) not in str(err.value) and "/etc" not in str(err.value)
    (env["root"] / "ok.txt").write_bytes(b"1")
    with pytest.raises(ms.McpError):
        env["policy"].encrypt_file(str(env["root"] / "ok.txt"), out_path=str(env["outside"]))
    with pytest.raises(ms.McpError):
        env["policy"].list_files(str(env["outside"]))
    with pytest.raises(ms.McpError):
        env["policy"].verify_file(str(secret))
    assert not list(env["outside"].glob("*.krg"))


def test_symlink_escape_rejected(env: dict[str, Any]) -> None:
    target = env["outside"] / "t.txt"
    target.write_bytes(b"x")
    (env["root"] / "link.txt").symlink_to(target)
    (env["root"] / "dirlink").symlink_to(env["outside"])
    for bad in ("link.txt", "dirlink/t.txt"):
        with pytest.raises(ms.McpError):
            env["policy"].encrypt_file(bad)
    with pytest.raises(ms.McpError):
        env["policy"].list_files("dirlink")
    (env["root"] / "ok.txt").write_bytes(b"1")
    with pytest.raises(ms.McpError):
        env["policy"].encrypt_file("ok.txt", out_path="dirlink")
    (env["root"] / "ok.txt.krg").symlink_to(env["outside"] / "nuovo.krg")  # destinazione = symlink in uscita
    with pytest.raises(ms.McpError):
        env["policy"].encrypt_file("ok.txt")
    assert not (env["outside"] / "nuovo.krg").exists()
    # un symlink che resta nell'allowlist e' ammesso
    (env["root"] / "vero.txt").write_bytes(b"1")
    (env["root"] / "interno.txt").symlink_to(env["root"] / "vero.txt")
    assert env["policy"].encrypt_file("interno.txt")["bytes_in"] == 1024  # AUD-13: arrotondato
    entries = env["policy"].list_files(".")["files"]
    assert all(e["path"] != "link.txt" for e in entries)  # i symlink non si elencano


def test_krgid_quotes_devices_rejected(env: dict[str, Any]) -> None:
    root = env["root"]
    (root / "io.krgid").write_bytes(b"KRG4....")
    (root / "quote-recupero.txt").write_text("ms1testxxxxxx")
    (root / "altro.txt").write_text("MS1QUOTA")
    names = ["io.krgid", "IO.KRGID", "quote-recupero.txt", "altro.txt", "."]
    if hasattr(os, "mkfifo"):  # le FIFO esistono solo su POSIX
        os.mkfifo(root / "pipe")
        names.append("pipe")
    for name in names:
        with pytest.raises(ms.McpError):
            env["policy"].encrypt_file(name)
    with pytest.raises(ms.McpError):
        env["policy"].verify_file("io.krgid")
    with pytest.raises(ms.McpError):
        env["policy"].encrypt_file("altro.txt", out_path="x.krgid")
    listed = [e["path"] for e in env["policy"].list_files(".")["files"]]
    assert "io.krgid" not in listed and "quote-recupero.txt" not in listed
    scanned = [e["path"] for e in env["policy"].scan(".")["entries"]]
    assert "io.krgid" not in scanned


def test_size_limit_and_nul(env: dict[str, Any]) -> None:
    (env["root"] / "grosso.bin").write_bytes(bytes(1024 * 1024 + 1))
    with pytest.raises(ms.McpError, match="troppo grande"):
        env["policy"].encrypt_file("grosso.bin")
    for bad in ("", "a\0b", None, 5):
        with pytest.raises(ms.McpError):
            env["policy"].encrypt_file(bad)  # type: ignore[arg-type]


def test_list_scan_and_verify(env: dict[str, Any]) -> None:
    (env["root"] / "p.txt").write_bytes(b"ciao")
    env["policy"].encrypt_file("p.txt")
    (env["root"] / "sub").mkdir()
    listing = env["policy"].list_files(".")
    kinds = {e["path"]: e["kind"] for e in listing["files"]}
    assert kinds["p.txt.krg"] == tools_kind() and set(listing) == {"files", "truncated"}
    assert "sub/" not in kinds
    scan = env["policy"].scan(".")["entries"]
    krg = next(e for e in scan if e["path"] == "p.txt.krg")
    assert krg["recipients_count"] == 2 and krg["path"] == "p.txt.krg"
    ver = env["policy"].verify_file("p.txt.krg")
    assert ver["structure_ok"] and ver["signature"] == "assente"
    raw = bytearray((env["root"] / "p.txt.krg").read_bytes())
    (env["root"] / "tronca.krg").write_bytes(bytes(raw[:100]))
    assert not env["policy"].verify_file("tronca.krg")["structure_ok"]
    assert env["policy"].verify_file("p.txt")["signature"] == "non applicabile"


def tools_kind() -> str:
    from kryptogram import tools

    return tools.KIND_KRG4


def signed_envelope(env: dict[str, Any], sk: pq.CompositeSecretKey) -> bytes:
    out = io.BytesIO()
    kv4.encrypt_stream(io.BytesIO(b"firmato"), 7, out, None, recipients=[env["keys"][0][1]], signing_key=sk)
    return out.getvalue()


def test_verify_signature(env: dict[str, Any], tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    try:
        sk, pk = pq.generate_keypair()
    except RuntimeError:
        pytest.skip("backend post-quantum non disponibile")
    other_pk = pq.generate_keypair()[1]
    data = signed_envelope(env, sk)
    (env["root"] / "s.krg").write_bytes(data)
    pol = env["policy"]
    res = pol.verify_file("s.krg")
    assert res["signed"] and res["signature"].startswith("valida (firmatario non verificato")
    for key, expect in ((pk, True), (other_pk, False)):
        kf = tmp_path / "sig.pub"
        kf.write_text(key.to_bytes().hex())
        cfg = dict(env["cfg"], signer_public_key=str(kf))
        cp = tmp_path / "c2.json"
        cp.write_text(json.dumps(cfg))
        res = ms.BlindPolicy(ms.load_config(cp)).verify_file("s.krg")
        assert res["signer_matches_configured"] is expect
    bad = bytearray(data)
    bad[len(bad) // 2] ^= 1
    (env["root"] / "m.krg").write_bytes(bytes(bad))
    assert pol.verify_file("m.krg")["signature"] == "NON VALIDA"


def test_public_identity(env: dict[str, Any]) -> None:
    res = env["policy"].public_identity()
    assert res["recipient"]["rid"] == env["keys"][0][1].rid.hex()
    assert res["recovery"]["rid"] == env["keys"][1][1].rid.hex()
    blob = json.dumps(res)
    assert env["keys"][0][1].to_bytes().hex() not in blob


def test_config_invalid(env: dict[str, Any], keys: Any) -> None:
    tmp, cfg = env["tmp"], env["cfg"]

    def write(**changes: Any) -> Path:
        c = dict(cfg, **changes)
        c = {k: v for k, v in c.items() if v is not None}
        p = tmp / "x.json"
        p.write_text(json.dumps(c))
        return p

    with pytest.raises(ms.ConfigError):
        ms.load_config(tmp / "nonesiste.json")
    (tmp / "rotto.json").write_text("{")
    with pytest.raises(ms.ConfigError):
        ms.load_config(tmp / "rotto.json")
    (tmp / "bad.krgpub").write_bytes(b"non una chiave")
    (tmp / "nome.krgid").write_bytes(keys[0][1].to_bytes())
    (tmp / "quote.krgpub").write_bytes(keys[0][1].to_bytes())
    for bad in (write(recipient="bad.krgpub"), write(recipient="nome.krgid"), write(recipient="manca.krgpub"),
                write(recipient=None), write(recovery="nome.krgid"), write(recovery="main.krgpub"),
                write(allowed_roots=[]), write(allowed_roots=[str(tmp / "nonesiste")]), write(allowed_roots=["/"]),
                write(max_file_size_mib=0), write(max_file_size_mib="9"), write(extra=1)):
        with pytest.raises(ms.ConfigError):
            ms.load_config(bad)


def test_config_toml_and_main_exit_codes(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    tmp = env["tmp"]
    toml = tmp / "c.toml"
    # Stringhe letterali TOML ('...'): i percorsi Windows con "\\" restano validi.
    toml.write_text(f"recipient = 'main.krgpub'\nallowed_roots = ['{env['root']}']\n")
    if ms.tomllib is not None:
        assert ms.load_config(toml).recovery is None
    assert ms.main(["--config", str(tmp / "no.json")]) == 2
    assert ms.main([]) == 2 or os.environ.get(ms.ENV_CONFIG)
    err = capsys.readouterr().err
    assert "Errore" in err
    assert ms.main(["--config", str(env["cfg_path"]), "--check"]) == 0
    assert env["keys"][0][1].rid.hex() in capsys.readouterr().out


def test_no_decrypt_surface() -> None:
    assert ms.TOOL_NAMES == ("encrypt_file", "list_files", "scan", "verify_file", "public_identity")
    assert not any("decrypt" in n or "open" in n or "view" in n for n in ms.TOOL_NAMES)
    assert not [n for n in dir(ms.BlindPolicy) if "decrypt" in n.lower()]
    src = Path(ms.__file__).read_text()
    for forbidden in ("decrypt_stream", "decrypt_file", "load_identity", "unpack_krg4", "decapsulate", "getpass"):
        assert forbidden not in src


def test_wrapper_lists_only_allowed_tools(env: dict[str, Any]) -> None:
    _require_mcp()
    server = ms.build_server(env["policy"])
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert names == set(ms.TOOL_NAMES)


def test_registered_tools_cannot_decrypt_or_read_contents(env: dict[str, Any]) -> None:
    """AUD-16: oltre al grep sul sorgente, enumera gli strumenti REALMENTE registrati nel server (via SDK):
    nessun nome/parametro ammette segreti o decifratura e nessuna risposta contiene il contenuto dei file."""
    _require_mcp()
    server = ms.build_server(env["policy"])
    tools = asyncio.run(server.list_tools())
    assert {t.name for t in tools} == set(ms.TOOL_NAMES)
    suspicious = ("decrypt", "decifr", "open", "read", "view", "show", "cat", "get_content", "reveal", "export")
    secret_params = ("pass", "secret", "identity", "key", "pin", "seed", "mnemonic", "psk", "recover", "restore")
    for t in tools:
        assert not any(w in t.name.lower() for w in suspicious), t.name
        props = (getattr(t, "inputSchema", None) or {}).get("properties", {})
        for pname in props:
            assert not any(w in pname.lower() for w in secret_params), (t.name, pname)
    marker = "CONTENUTO-SEGRETO-7Q3Z-MARKER"
    (env["root"] / "m.txt").write_text(marker * 3)
    (env["root"] / "sub").mkdir()
    (env["root"] / "sub" / "n.txt").write_text(marker)
    root = str(env["root"])
    calls: list[tuple[str, dict[str, Any]]] = [
        ("list_files", {"dir": root, "recursive": True}),
        ("scan", {"dir": root, "recursive": True}),
        ("verify_file", {"path": str(env["root"] / "m.txt")}),
        ("public_identity", {}),
        ("encrypt_file", {"path": str(env["root"] / "m.txt")}),
        ("encrypt_file", {"path": str(env["root"] / "m.txt"), "anonymize": True}),
    ]

    async def go() -> list[str]:
        outs = []
        for name, args in calls:
            try:
                outs.append(repr(await server.call_tool(name, args)))
            except Exception as exc:  # un errore (es. verify su file non-busta) non deve comunque rivelare il contenuto
                outs.append(repr(exc))
        return outs

    for out in asyncio.run(go()):
        assert marker not in out and marker.lower() not in out.lower()


def test_wrapper_call_encrypts_and_errors_are_italian(env: dict[str, Any]) -> None:
    _require_mcp()
    server = ms.build_server(env["policy"])
    (env["root"] / "w.txt").write_bytes(b"via mcp")

    async def go() -> Any:
        ok = await server.call_tool("encrypt_file", {"path": str(env["root"] / "w.txt")})
        try:
            bad = await server.call_tool("encrypt_file", {"path": "/etc/passwd"})
        except Exception as exc:  # il SDK puo' sollevare o restituire isError
            bad = exc
        return ok, bad

    ok, bad = asyncio.run(go())
    assert (env["root"] / "w.txt.krg").exists()
    assert "percorso non consentito" in str(getattr(bad, "content", bad)) or "percorso non consentito" in str(bad)
    assert ok is not None



def test_output_must_be_krg_so_other_files_cannot_be_clobbered(env: dict[str, Any]) -> None:
    """L'AI non deve poter toccare un file qualsiasi: la destinazione deve essere .krg (e mai sovrascritta)."""
    src = env["root"] / "a.txt"
    src.write_bytes(b"ciao")
    victim = env["root"] / "importante.txt"
    victim.write_bytes(b"dati")
    with pytest.raises(ms.McpError, match=r"\.krg"):
        env["policy"].encrypt_file(str(src), out_path=str(victim))
    assert victim.read_bytes() == b"dati"


# --------------------------------------------------------------------------------------
# AUD-12: filtri per nome
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", [
    "io.krgid", "IO.KRGID", "io.krgid.", "io.krgid ", "io.krgid. .", "io.krgid.bak", "io.krgid::$DATA",
    "io.krgid:ads", "file.txt:nascosto", "nota:1.txt", "io.krgid\uff1a\uff1a$DATA",  # ':' a larghezza piena
    "quota-ab12-01-a.txt", "QUOTA-AB12-01-A.TXT", "quote-recupero.txt", "le_quote.docx", "quote.", "shares.txt",
    "set.shares", "quota1.txt", "ms1qpzry9x8gf2tvdw0s3jn54khce6mua7l.txt", "MS1abc", "quote_",
    "con", "CON.txt", "nul.txt", "COM1", "lpt9.log", "com\u00b9.txt", "aux .txt",  # nomi riservati Windows
    "QUOTA-~1.TXT", "KRGID~1", "relazione~2.pdf",  # alias 8.3
    "...", " ",
])
def test_forbidden_names(name: str) -> None:
    assert ms._is_forbidden_name(name), name


@pytest.mark.parametrize("name", [
    "aliquota.pdf", "Aliquota.PDF", "quotazioni.xlsx", "quotidiano.txt", "equote.txt", "sharesheet.txt",
    "share.txt", "nota.txt", "relazione.pdf", "chiave.krgpub", "p.txt.krg", "conto.txt", "console.log",
    "ms2.txt", "misura1.txt", "foto 2026-12.jpg", "a.b.c", "x.krgidx", "",
])
def test_allowed_names(name: str) -> None:
    assert not ms._is_forbidden_name(name), name


def test_ads_and_colon_rejected_on_any_os(env: dict[str, Any]) -> None:
    """Su Linux ':' e' valido nei nomi: lo si rifiuta comunque (su Windows e' un flusso alternato NTFS)."""
    root = env["root"]
    for name in ("io.krgid::$DATA", "dati:flusso.txt"):
        try:
            (root / name).write_bytes(b"x")
        except OSError:  # Windows: ':' non e' creabile come nome normale
            continue
        with pytest.raises(ms.McpError):
            env["policy"].verify_file(name)
        with pytest.raises(ms.McpError):
            env["policy"].encrypt_file(name)
        assert name not in {e["path"] for e in env["policy"].list_files(".")["files"]}
        assert name not in {e["path"] for e in env["policy"].scan(".")["entries"]}
    (root / "ok.txt").write_bytes(b"x")
    for out in ("o:1.krg", "io.krgid::$DATA.krg"):
        with pytest.raises(ms.McpError):
            env["policy"].encrypt_file("ok.txt", out_path=out)


def test_false_positive_aliquota_now_encryptable(env: dict[str, Any]) -> None:
    (env["root"] / "aliquota.pdf").write_bytes(b"%PDF-1.7 finto")
    res = env["policy"].encrypt_file("aliquota.pdf")
    assert Path(res["out_path"]).name == "aliquota.pdf.krg"
    assert "aliquota.pdf" in {e["path"] for e in env["policy"].list_files(".")["files"]}
    # i veri file di quota prodotti da KryptoGram restano bloccati (nome e prefisso ms1 del contenuto)
    (env["root"] / "quota-ab12-01-a.txt").write_text("qualunque")
    (env["root"] / "ignoto.txt").write_text("ms1testxxxxxx")
    for name in ("quota-ab12-01-a.txt", "ignoto.txt"):
        with pytest.raises(ms.McpError):
            env["policy"].encrypt_file(name)


# --------------------------------------------------------------------------------------
# AUD-13: metadati arrotondati
# --------------------------------------------------------------------------------------
def test_bucket_rounding() -> None:
    assert [ms._bucket(n) for n in (0, 1, 1024, 1025, 3000, 4096, 4097, 10**6)] == [
        1024, 1024, 1024, 2048, 4096, 4096, 8192, 1 << 20]


def test_encrypt_sizes_rounded(env: dict[str, Any]) -> None:
    (env["root"] / "tre.txt").write_bytes(b"a" * 3000)
    res = env["policy"].encrypt_file("tre.txt")
    assert res["bytes_in"] == 4096 and res["bytes_out"] == ms._bucket((env["root"] / "tre.txt.krg").stat().st_size)
    assert res["bytes_out"] & (res["bytes_out"] - 1) == 0
    listing = env["policy"].list_files(".")["files"]
    assert {e["size"] for e in listing} <= {1 << k for k in range(10, 31)}
    assert all(e["size"] & (e["size"] - 1) == 0 for e in env["policy"].scan(".")["entries"])
    assert env["policy"].verify_file("tre.txt")["size"] == 4096


def test_scan_hides_glyph_percentage(env: dict[str, Any]) -> None:
    from kryptogram import tools

    (env["root"] / "g.txt").write_text("\u2295\u224b\u223f\u2299\u222a " * 20, encoding="utf-8")
    assert "%" in tools.scan_file(env["root"] / "g.txt").note  # la CLI locale continua a mostrarla
    for entry in env["policy"].scan(".")["entries"]:
        assert "%" not in entry["note"]
    entry = next(e for e in env["policy"].scan(".")["entries"] if e["path"] == "g.txt")
    assert entry["kind"] == tools.KIND_GLYPH and "glifi" not in entry["note"]
    assert "%" not in env["policy"].verify_file("g.txt")["note"]


# --------------------------------------------------------------------------------------
# AUD-14: impronta del destinatario
# --------------------------------------------------------------------------------------
def test_recipient_rid_ok_wrong_and_absent(env: dict[str, Any]) -> None:
    tmp, cfg = env["tmp"], env["cfg"]
    rid = env["keys"][0][1].rid.hex()

    def load(**extra: Any) -> ms.McpConfig:
        p = tmp / "rid.json"
        p.write_text(json.dumps({**cfg, **extra}))
        return ms.load_config(p)

    assert load().recipient.rid.hex() == rid  # retrocompatibile: senza campo
    assert load(recipient_rid=rid).recipient.rid.hex() == rid
    assert load(recipient_rid=rid.upper()).recipient.rid.hex() == rid
    wrong = env["keys"][1][1].rid.hex()  # rid valido ma di un'altra chiave
    for bad in (wrong, "0" * 64):
        with pytest.raises(ms.ConfigError, match="rid atteso"):
            load(recipient_rid=bad)
    for malformed in (rid[:16], rid + "00", "zz" * 32, 12, True, ["x"], ""):
        with pytest.raises(ms.ConfigError, match="recipient_rid"):
            load(recipient_rid=malformed)


def test_recipient_replaced_keypub_refuses_start(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    cfg = dict(env["cfg"], recipient_rid=env["keys"][0][1].rid.hex())
    env["cfg_path"].write_text(json.dumps(cfg))
    assert ms.main(["--config", str(env["cfg_path"]), "--check"]) == 0
    capsys.readouterr()
    (env["tmp"] / "main.krgpub").write_bytes(env["keys"][1][1].to_bytes())  # sostituzione del file
    assert ms.main(["--config", str(env["cfg_path"]), "--check"]) == 2
    assert "rid atteso" in capsys.readouterr().err


# --------------------------------------------------------------------------------------
# AUD2-1: impronta della chiave di recupero
# --------------------------------------------------------------------------------------
def test_recovery_rid_ok_wrong_and_malformed(env: dict[str, Any]) -> None:
    tmp, cfg = env["tmp"], env["cfg"]
    rid = env["keys"][1][1].rid.hex()

    def load(**extra: Any) -> ms.McpConfig:
        p = tmp / "rrid.json"
        p.write_text(json.dumps({**cfg, **extra}))
        return ms.load_config(p)

    assert not load().recovery_pinned  # retrocompatibile: senza campo
    ok = load(recovery_rid=rid)
    assert ok.recovery is not None and ok.recovery.rid.hex() == rid and ok.recovery_pinned
    assert load(recovery_rid=rid.upper()).recovery_pinned
    for bad in (env["keys"][0][1].rid.hex(), "0" * 64):
        with pytest.raises(ms.ConfigError, match="rid atteso"):
            load(recovery_rid=bad)
    for malformed in (rid[:16], rid + "00", "zz" * 32, 12, True, ["x"], ""):
        with pytest.raises(ms.ConfigError, match="recovery_rid"):
            load(recovery_rid=malformed)
    no_rec = {k: v for k, v in cfg.items() if k != "recovery"}
    (tmp / "norec.json").write_text(json.dumps({**no_rec, "recovery_rid": rid}))
    with pytest.raises(ms.ConfigError, match="manca 'recovery'"):
        ms.load_config(tmp / "norec.json")


def test_recovery_replaced_krgpub_refuses_start(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    cfg = dict(env["cfg"], recipient_rid=env["keys"][0][1].rid.hex(), recovery_rid=env["keys"][1][1].rid.hex())
    env["cfg_path"].write_text(json.dumps(cfg))
    assert ms.main(["--config", str(env["cfg_path"]), "--check"]) == 0
    capsys.readouterr()
    (env["tmp"] / "rec.krgpub").write_bytes(kem.generate()[1].to_bytes())  # l'attaccante sostituisce il recupero
    assert ms.main(["--config", str(env["cfg_path"]), "--check"]) == 2
    assert "rid atteso" in capsys.readouterr().err


# --------------------------------------------------------------------------------------
# AUD2-7: ogni voce elencata deve restare dentro le radici (giunzioni, symlink)
# --------------------------------------------------------------------------------------
def test_entries_skip_symlinked_dir_and_file_outside(env: dict[str, Any]) -> None:
    root, outside = env["root"], env["outside"]
    (outside / "segreto.txt").write_bytes(b"x" * 10)
    (root / "ok.txt").write_bytes(b"ciao")
    try:
        (root / "dirlink").symlink_to(outside, target_is_directory=True)
        (root / "filelink.txt").symlink_to(outside / "segreto.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlink non consentiti su questo sistema")
    pol = env["policy"]
    assert {e["path"] for e in pol.list_files(".", recursive=True)["files"]} == {"ok.txt"}
    assert {e["path"] for e in pol.scan(".", recursive=True)["entries"]} == {"ok.txt"}


def test_entries_skip_simulated_junction(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """Giunzione NTFS simulata: ``is_symlink()`` falso, ma attributo reparse point attivo (o ``realpath`` fuori)."""
    root, outside = env["root"], env["outside"]
    (outside / "segreto.txt").write_bytes(b"x" * 10)
    (root / "ok.txt").write_bytes(b"ciao")
    (root / "giunzione").mkdir()
    (root / "giunzione" / "dentro.txt").write_bytes(b"d")
    policy = env["policy"]
    real_realpath = os.path.realpath
    junction = str(root / "giunzione")

    # caso 1: la voce dichiara l'attributo reparse point
    real_is_reparse = policy._is_reparse
    monkeypatch.setattr(policy, "_is_reparse",
                        lambda st: real_is_reparse(st) or stat.S_ISDIR(st.st_mode))  # unica cartella = la giunzione
    names = {e["path"] for e in policy.list_files(".", recursive=True)["files"]}
    assert names == {"ok.txt"}
    monkeypatch.undo()

    # caso 2: nessun attributo, ma il realpath della cartella esce dalle radici (la giunzione punta fuori)
    (outside / "dentro.txt").write_bytes(b"f")

    def fake_realpath(p: Any, *a: Any, **k: Any) -> str:
        s = os.fspath(p)
        if s == junction or s.startswith(junction + os.sep):
            return str(outside / os.path.basename(s)) if s != junction else str(outside)
        return real_realpath(p, *a, **k)

    monkeypatch.setattr(os.path, "realpath", fake_realpath)
    names = {e["path"] for e in policy.scan(".", recursive=True)["entries"]}
    assert names == {"ok.txt"}
