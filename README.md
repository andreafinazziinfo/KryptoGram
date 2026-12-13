<div align="center">

# KryptoGram

**Cifratura di file e testo con passphrase (NXS3) e un conlang a glifi fonetici come notazione visiva.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![CI](https://github.com/andreafinazziinfo/kryptogram/actions/workflows/ci.yml/badge.svg)](https://github.com/andreafinazziinfo/kryptogram/actions/workflows/ci.yml)

*Stato: **Alpha**, non sottoposto ad audit crittografico indipendente.*

</div>

---

## Cos'è

KryptoGram contiene due componenti **indipendenti**, da non confondere:

1. **Cifratura NXS3** (la parte che protegge i dati). Busta simmetrica basata su passphrase:
   - KDF **Argon2id** (profili `desktop` 256 MiB / `mobile` 64 MiB);
   - cifratura autenticata **XChaCha20-Poly1305**, con l'intero header come dato associato (AAD);
   - **firme Ed25519 opzionali**, verificate prima della derivazione della chiave;
   - padding a bucket di potenza di 2 (la dimensione rivela solo l'ordine di grandezza);
   - stessa specifica implementata in Python (CLI/libreria) e nel Web Terminal: [docs/spec-nxs3.md](./docs/spec-nxs3.md).
2. **Conlang a glifi fonetici** (`⟦∧⋒∆⌿≋⊕⟧`). Una notazione simbolica che riscrive il testo italiano in fonemi, utile per
   note visive, cold storage su carta/metallo o per rendere un testo illeggibile a colpo d'occhio.
   **Non è cifratura.** È una sostituzione monoalfabetica: anche con la chiave d'alfabeto ("26!") è attaccabile con
   l'analisi delle frequenze (nei test dell'audit ~98% del testo recuperato senza chiave). Non affidarle riservatezza:
   se serve proteggere un contenuto, cifralo con NXS3.

## Stato e garanzie

- Versione **1.1.0**, Alpha. Nessun audit indipendente: non usarlo come unica difesa per dati critici.
- Nessuna componente **post-quantum**: NXS3 è simmetrico, senza scambio di chiavi. Un KEM ibrido è solo nella roadmap.
- Le versioni 1.0 dichiaravano ML-KEM/Kyber, firme verificate e sicurezza "al 100%": non era vero. Vedi [CHANGELOG.md](./CHANGELOG.md).

## Quick start

Requisiti: Python 3.10+.

```bash
pip install .            # dalla radice del repository
kryptogram --help
```

```bash
# Genera una coppia di chiavi Ed25519: chiave_firma.sk (segreta, 0600) e chiave_firma.pk (pubblica)
kryptogram keygen --out chiave_firma

# Cifra (la passphrase viene chiesta in modo interattivo, o letta da stdin)
kryptogram encrypt --in nota.txt --out nota.nxs3 --profile desktop

# Cifra e firma
kryptogram encrypt --in nota.txt --out nota.nxs3 --sign-key chiave_firma.sk

# Decifra
kryptogram decrypt --in nota.nxs3 --out nota_decifrata.txt

# Decifra solo se firmata da una chiave attesa / richiedendo una firma
kryptogram decrypt --in nota.nxs3 --out nota_decifrata.txt --verify-key chiave_firma.pk
kryptogram decrypt --in nota.nxs3 --out nota_decifrata.txt --require-signature
```

I nomi esatti delle opzioni sono mostrati da `kryptogram <comando> --help`. L'output testuale è Base64url senza padding.
Il flag `--nexa` traslittera in glifi **prima** di cifrare; la chiave d'alfabeto va passata con `--alphabet-key-file`,
`--alphabet-key-prompt` o `KRYPTOGRAM_ALPHABET_KEY`, mai in argv.

I file `NXS2` e `NEXA1` creati in precedenza restano decifrabili (sola lettura) per consentire la migrazione.

Sviluppo e test:

```bash
pip install -e .[dev]
pytest -q
ruff check .
```

## YubiKey (secondo fattore)

Opzionale: per aprire la busta servono la passphrase **e** una YubiKey (FIDO2) registrata, con PIN e tocco. Usa
l'estensione WebAuthn PRF (`hmac-secret`); specifica in [docs/spec-nxs3-fido2.md](./docs/spec-nxs3-fido2.md).

```bash
pip install .[yubikey]                     # installa anche il pacchetto fido2

# Registra la chiave principale e una di riserva (PIN + tocco per ciascuna)
kryptogram fido2 enroll --name principale
kryptogram fido2 enroll --name riserva
kryptogram fido2 list

# Cifra con tutte le chiavi registrate (se hai una sola porta, la CLI chiede di scambiarle: "s" salta)
kryptogram encrypt --in nota.txt --out nota.nxs3 --fido2
kryptogram encrypt --in nota.txt --out nota.nxs3 --fido2-name principale    # solo alcune

# Decifra: la YubiKey viene richiesta in automatico (passphrase + PIN + tocco)
kryptogram decrypt --in nota.nxs3 --out nota_decifrata.txt
```

**Limite importante**: le chiavi che dovranno aprire il file devono essere collegate **durante la cifratura**
(ogni chiave riceve il proprio slot). Una chiave registrata dopo, o non presente in quel momento, non aprirà quella
busta: la CLI avvisa quali chiavi sono rimaste escluse. Se perdi tutte le chiavi con slot, la busta è irrecuperabile.
Attenzione al PIN: un PIN errato consuma i tentativi residui prima del blocco.

## Web Terminal

Apri [index.html](./index.html) nel browser: cifra/decifra NXS3 interamente lato client (libsodium + Argon2id in WebAssembly,
nessuna chiamata di rete). Alcuni browser limitano WebAssembly da `file://`: in tal caso servi la cartella con
`python -m http.server` e apri `http://localhost:8000`. Il formato è identico a quello della CLI.

## Formato e sicurezza

- Specifica normativa: [docs/spec-nxs3.md](./docs/spec-nxs3.md); vettori di test in `tests/vectors/`.
- Whitepaper (in parte storico, NXS2): [docs/whitepaper.md](./docs/whitepaper.md).
- Segnalazione vulnerabilità e limiti noti: [SECURITY.md](./SECURITY.md).

**Limiti del modello di sicurezza**

- La sicurezza dipende dalla **passphrase**: Argon2id rallenta il brute force ma non lo rende impossibile. Usa frasi lunghe e casuali.
- Nessuna *forward secrecy*: chi ottiene la passphrase decifra tutte le buste cifrate con essa.
- Nessuna protezione post-quantum asimmetrica (non c'è parte asimmetrica oltre alle firme Ed25519, che un computer quantistico potrebbe falsificare).
- Python non può azzerare la memoria in modo affidabile: segreti possono restare in RAM/swap. `MemoryLock` è best effort.
- Un dispositivo compromesso (malware, keylogger) annulla ogni protezione.

## Componenti

| Percorso | Descrizione |
| --- | --- |
| `kryptogram.py`, `nexa_cli_v2.py` | CLI (`kryptogram`) |
| `nexa_crypto_v2.py` | Libreria NXS3 (lettura legacy NXS2/NEXA1) |
| `nexa_lib.py` | Conlang a glifi (offuscamento visivo) |
| `index.html`, `app.js`, `web/` | Web Terminal |
| `gui_nexa.py` | GUI Tkinter |
| `cyclelab_bridge.py` | Integrazione con CycleLab (progetto dell'autore) |
| `vscode_nexa_s/` | Estensione VS Code: usa la CLI installata, vedi il suo README |
| `obsidian_nexa_s/` | Plugin Obsidian: solo visualizzazione, **nessuna crittografia** |
| `run_ci.py` | Runner locale di test e controlli |
| [LOCAL_TODO.md](./LOCAL_TODO.md) | Verifiche manuali ancora da fare |

## Tavola dei glifi

Mappatura canonica pubblica (dialetto dimostrativo): [assets/glyph_table.svg](./assets/glyph_table.svg). Con una chiave
d'alfabeto la mappatura viene permutata, ma resta notazione, non cifratura (vedi sopra).

## Roadmap

- Modalità a chiave pubblica con **KEM ibrido** (X25519 + ML-KEM) via libreria validata: lavoro futuro, non implementato.
- Audit crittografico indipendente prima di qualsiasi dichiarazione di "sicuro".
- Release pubblicate e firmate.

## Licenza

[Apache License 2.0](./LICENSE). La licenza non concede diritti sui marchi *KryptoGram* e *CycleLab*.

*Autore: Andrea Finazzi*
