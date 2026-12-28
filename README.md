<div align="center">

# KryptoGram

**Cifratura di file e testo con passphrase (NXS3, KRG4) o per destinatari a chiave pubblica, e un conlang a glifi fonetici come notazione visiva.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![CI](https://github.com/andreafinazziinfo/kryptogram/actions/workflows/ci.yml/badge.svg)](https://github.com/andreafinazziinfo/kryptogram/actions/workflows/ci.yml)

*Stato: **Alpha**, non sottoposto ad audit crittografico indipendente.*

**Manuale d'uso passo per passo: [docs/MANUALE.md](./docs/MANUALE.md).**

</div>

---

## Cos'è

KryptoGram contiene due componenti **indipendenti**, da non confondere:

1. **Cifratura** (la parte che protegge i dati). Il formato storico e predefinito è **NXS3**, una busta simmetrica
   basata su passphrase (il formato **KRG4**, in anteprima, è descritto più sotto):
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

- Ultima versione pubblicata **1.1.0**; il ramo `main` è la 1.2 in sviluppo. Alpha, nessun audit indipendente: non
  usarlo come unica difesa per dati critici.
- **NXS3** (predefinito) è simmetrico, senza componenti post-quantum e senza scambio di chiavi. Le parti post-quantum
  (firma ibrida ML-DSA-87 + ECDSA P-384, destinatari ML-KEM-1024 + ECDH P-384) esistono solo nel formato **KRG4**, che
  resta **in anteprima** fino a una revisione indipendente.
- Le versioni 1.0 dichiaravano ML-KEM/Kyber, firme verificate e sicurezza "al 100%": non era vero. Vedi [CHANGELOG.md](./CHANGELOG.md).

## Quick start

Requisiti: Python 3.10+.

```bash
pip install .            # dalla radice del repository
kryptogram --help        # oppure: python -m kryptogram --help
```

Extra opzionali: `pip install ".[yubikey]"` (YubiKey), `".[pq]"` (KRG4: firma ibrida e destinatari), `".[mcp]"` (server MCP).
Installazione guidata per Windows e Proxmox: [docs/MANUALE.md](./docs/MANUALE.md).

```bash
# Genera una coppia di chiavi Ed25519: chiave_firma.sk (segreta, 0600) e chiave_firma.pk (pubblica)
kryptogram keygen --out chiave_firma

# Cifra (la passphrase viene chiesta solo dal terminale; per gli script serve --passphrase-stdin)
kryptogram encrypt --in nota.txt --out nota.nxs3 --profile desktop

# Cifra e firma
kryptogram encrypt --in nota.txt --out nota.nxs3 --sign-key chiave_firma.sk

# Decifra
kryptogram decrypt --in nota.nxs3 --out nota_decifrata.txt

# Decifra solo se firmata da una chiave attesa / richiedendo una firma
kryptogram decrypt --in nota.nxs3 --out nota_decifrata.txt --verify-key chiave_firma.pk
kryptogram decrypt --in nota.nxs3 --out nota_decifrata.txt --require-signature
```

I nomi esatti delle opzioni sono mostrati da `kryptogram <comando> --help` (anche per i sottocomandi, es.
`kryptogram recovery check --help`). L'output testuale è Base64url senza padding.
Il flag `--glyphs` (alias deprecato `--nexa`, rimosso nella 1.3) traslittera in glifi **prima** di cifrare; la chiave d'alfabeto va passata con `--alphabet-key-file`,
`--alphabet-key-prompt` o `KRYPTOGRAM_ALPHABET_KEY`, mai in argv.

I file `NXS2` e `NEXA1` creati in precedenza restano decifrabili (sola lettura) per consentire la migrazione.

Sviluppo e test:

```bash
pip install -e .[dev]
pytest -q
ruff check .
```

Per un ambiente riproducibile le dipendenze sono bloccate con hash in `requirements.lock` (runtime e extra),
`requirements-dev.lock` (sviluppo) e `requirements-release.lock` (strumenti di release): `pip install --require-hashes -r
requirements-dev.lock`. Si rigenerano con `scripts/update_locks.sh` (serve `uv`) quando cambia `pyproject.toml`. La CI
prova Python 3.10–3.13 su Linux e Windows (bloccanti) e solo Python 3.10 su macOS (`macos-15`, informativo: non blocca
la PR se GitHub non assegna il runner).

## YubiKey (secondo fattore)

Opzionale: per aprire la busta servono la passphrase **e** una YubiKey (FIDO2) registrata, con PIN e tocco. Usa
l'estensione WebAuthn PRF (`hmac-secret`); specifica in [docs/spec-nxs3-fido2.md](./docs/spec-nxs3-fido2.md).

```bash
pip install .[yubikey]                     # installa anche il pacchetto fido2

# Registra la chiave principale e una di riserva (PIN + tocco per ciascuna)
kryptogram fido2 enroll --name principale
kryptogram fido2 enroll --name riserva
kryptogram fido2 list                      # (kryptogram fido2 remove --name NOME toglie una voce dall'elenco locale)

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

## Strumenti per i tuoi file

```bash
# Scansione senza passphrase: formato, rischio (ok / migrare / esposto), parametri KDF
kryptogram scan ~/Documenti --json

# Migrazione dei file legacy (NXS2, NEXA1) a NXS3, con verifica byte per byte; gli originali non vengono toccati
kryptogram migrate ~/Documenti/vecchi --out-dir ~/Documenti/nxs3 --reuse-passphrase
# ...con --to v4 anche NXS3 -> KRG4 (anteprima)
kryptogram migrate ~/Documenti/nxs3 --to v4 --out-dir ~/Documenti/krg4 --reuse-passphrase

# Passphrase casuale: 7 parole da una lista fissa di 8192 = 91 bit (generatore crittografico del sistema)
kryptogram passgen --words 7 --show-glyphs
# ...oppure con dadi fisici (6 lanci per parola, i lanci scartati vanno ripetuti)
kryptogram dice --words 7

# Calibra Argon2id sul tuo computer (~2 s) e usa il profilo salvato
kryptogram calibrate --target-seconds 2 --name pc
kryptogram encrypt --in nota.txt --out nota.nxs3 --profile pc
```

- `scan` segnala come **esposto** il testo protetto solo dai glifi: è leggibile da chiunque.
- Le buste NXS2 della vecchia Web Terminal (AES-GCM/PBKDF2) non si migrano: vanno aperte con la versione precedente.
- La lista di parole (`kryptogram/data/wordlist.txt`) è riproducibile con `python scripts/make_wordlist.py --check`.

### Gestione dei segreti

Le passphrase si leggono **solo** dal terminale (senza eco). Per automazioni (estensione VS Code, GUI, script)
serve il flag esplicito `--passphrase-stdin`; le passphrase non vengono mai accettate da argomenti o variabili
d'ambiente. `encrypt` interattivo chiede la passphrase due volte.

Le lettere accentate funzionano allo stesso modo su ogni sistema: la passphrase è normalizzata (Unicode NFC) prima della
derivazione della chiave. I file cifrati con versioni precedenti si aprono ancora; se compare l'avviso «passphrase non
normalizzata», ricifrali (dettagli in [docs/MANUALE.md](./docs/MANUALE.md), sezione 2).

## Armatura kg32 e Sigillo KryptoGram

Strato di presentazione sopra NXS3: **non è cifratura**, la riservatezza viene solo da NXS3.

```bash
kryptogram armor   --in busta.nxs3 --out busta.kg32 --kind env   # glifi; --ascii per bech32m puro
kryptogram dearmor --in busta.kg32 --out busta.nxs3              # valida ogni riga e indica quella sbagliata
kryptogram sigil   --pubkey firmatario.pk                         # randomart + nome pronunciabile + impronta (chiave Ed25519 esadecimale)
kryptogram sigil   --in busta.nxs3                                # sigillo della chiave che ha firmato (busta NXS3 firmata)
```

Tipi: `env` (busta), `pk` (chiave pubblica), `share` (quota di recupero, file 0600). Ogni riga ha un checksum
bech32m e una riga finale controlla l'insieme; con un solo simbolo sbagliato `dearmor` propone la correzione.
Il nome pronunciabile del Sigillo è un aiuto rapido (24 bit): per confrontare due chiavi usa l'impronta completa.
Dettagli in `docs/spec-kg32.md`.

## Formato KRG4 (anteprima) e firma post-quantum

`kryptogram encrypt --v4` scrive il nuovo formato **KRG4** ([docs/spec-krg4.md](./docs/spec-krg4.md)). NXS3 resta il
formato predefinito; NXS3, NXS2 e NEXA1 restano leggibili.

- File di qualsiasi dimensione cifrati **a blocchi** in streaming (memoria costante), padding **Padmé** (al massimo
  ~12% in più), nome del file e metadati sempre cifrati, derivazioni **HKDF-SHA-512**.
- Firma ibrida post-quantum **ML-DSA-87 + ECDSA P-384**, verificata prima di derivare la chiave. Richiede
  `pip install ".[pq]"` (`cryptography >= 48`).
- **Impegno sulla chiave**: una busta con più destinatari non può contenere dati diversi secondo la chiave usata. Le buste
  KRG4 create prima di questa modifica vanno ricifrate (`decrypt --allow-uncommitted`, poi `encrypt --v4`).
- YubiKey come in NXS3; file decifrato rinominato solo dopo la verifica dell'ultimo blocco.

```bash
kryptogram keygen --pq --out chiave                                   # chiave.pqsk (0600) e chiave.pqpk
kryptogram encrypt --v4 --in archivio.zip --out archivio.krg --sign-key chiave.pqsk [--fido2]
kryptogram decrypt --in archivio.krg --out archivio.zip --verify-key chiave.pqpk --require-signature
kryptogram encrypt --v4 --anonymize --in relazione.docx --out ./cartella   # nome pubblico casuale
kryptogram decrypt --in ./cartella/3f9a....krg --restore-name --out-dir ./ripristino
kryptogram migrate ./archivio --to v4 --reuse-passphrase
```

Per `--v4` l'uscita è binaria; per testo usa `--armor base64url` o `--armor kg32`. Dopo l'avviso NSA del 2 dicembre
2026 le firme solo Ed25519 di NXS3 sono segnalate come non più sufficienti da sole, mai rifiutate.

## Cifratura per destinatari a chiave pubblica (AI cieca, anteprima)

Con `encrypt --v4 --to` si cifra **senza conoscere alcun segreto**, solo con la chiave pubblica del destinatario
([docs/spec-krg4-recipients.md](./docs/spec-krg4-recipients.md)). Serve a tre cose: un agente AI che cifra ma non può
decifrare, il segreto di recupero Shamir come destinatario di ogni file, più identità per lo stesso utente (PC, riserva).
Il KEM è ibrido **ML-KEM-1024 + ECDH P-384** (livello CNSA 2.0; nessun algoritmo inventato, nessuna cascata). Richiede
`pip install ".[pq]"`. Nella busta non c'è alcun identificativo del destinatario: in decifratura si provano tutti gli slot.

```bash
# 1. Identità: la chiave segreta resta cifrata (passphrase, e YubiKey con --fido2) in <config>/identities/pc.krgid
kryptogram identity new --name pc
kryptogram identity list                                     # nome, rid (SHA3-256) e se serve la YubiKey
kryptogram identity export --name pc --out pc.krgpub         # chiave pubblica da condividere (--armor per testo kg32)
kryptogram identity rewrap --name pc --backup                # aggiorna un'identità di una versione precedente (stessa passphrase e rid)

# 2. Destinatario di recupero: dalle quote codex32 si ricava SOLO la chiave pubblica (il segreto non si salva)
kryptogram recovery new --threshold 2 --shares 3 --print ./quote
kryptogram identity from-recovery --shares-file quote.txt --out recupero.krgpub

# 3. Cifra senza passphrase ("AI cieca"): nessuna KDF, nessun segreto; si apre solo con un'identità o col recupero
kryptogram encrypt --v4 --in relazione.docx --out relazione.krg --to pc.krgpub --to-recovery recupero.krgpub --no-passphrase
kryptogram encrypt --v4 --in nota.txt --out nota.krg --to pc.krgpub                  # con passphrase: la apre anche da sola
kryptogram encrypt --v4 --in nota.txt --out nota.krg --to pc.krgpub --psk            # servono identità E passphrase
# --to e --to-recovery si possono ripetere/combinare (fino a 16 destinatari in tutto)

# 4. Decifra con l'identità oppure con le quote di recupero
kryptogram decrypt --in relazione.krg --out relazione.docx --identity pc
kryptogram decrypt --in relazione.krg --out relazione.docx --recovery --shares-file quote.txt
```

- Fino a 16 destinatari (`--to` si ripete; `--to-recovery` aggiunge quello di recupero). `scan` mostra «nessuna KDF
  (solo destinatari)» per le buste create con `--no-passphrase`.
- `--psk` lega la chiave dei destinatari alla passphrase: il file resta protetto anche se cadessero sia ML-KEM sia P-384.
  Non si combina con `--fido2` (la YubiKey aprirebbe senza identità): la CLI rifiuta la combinazione.
- Gli errori di decifratura sono uniformi: non rivelano quale destinatario o slot ha fallito. Le chiavi segrete di
  identità e i buffer di lavoro che KryptoGram possiede (`bytearray`) sono azzerati dopo l'uso (best effort); passphrase,
  chiavi derivate e chiaro sono `str`/`bytes` di Python e non si possono azzerare (elenco in `SECURITY.md`, «Segreti in
  memoria»). Conserva comunque una copia di `pc.krgid` e le quote in luoghi diversi.
- L'AI (o qualunque programma senza identità né quote) può solo cifrare: non ha nulla con cui decifrare.

### Server MCP per l'AI (mini PC Proxmox)

`python -m kryptogram.mcp_server --config mcp.toml [--check]` (comando equivalente `kryptogram-mcp`; extra `pip install ".[mcp]"`) espone a un'AI solo cinque strumenti:
`encrypt_file` (sempre KRG4 verso le tue chiavi pubbliche, senza segreti), `list_files`, `scan`, `verify_file` e
`public_identity`. Nessuno strumento decifra; i percorsi devono stare nelle cartelle autorizzate, i file `.krgid` e le
quote sono rifiutati (filtro per nome normalizzato, anche con `:` o nomi riservati di Windows) e le destinazioni possono
essere solo file `.krg`; una busta esistente non viene mai sovrascritta. All'AI le dimensioni arrivano arrotondate alla
potenza di 2 per eccesso (minimo 1 KiB) e `scan` non riporta la percentuale di glifi. Nella configurazione puoi fissare
l'impronta attesa del destinatario con `recipient_rid` (il `rid` completo di 64 esadecimali, da
`kryptogram identity list --full`): se la chiave caricata è diversa il server non parte. Installazione e modello di
minaccia: [docs/mcp.md](./docs/mcp.md).

## Recupero con quote Shamir

`kryptogram recovery` divide un segreto in **K di N** quote con lo standard **codex32 (BIP-93)**: con meno di K quote
non si ricava nulla. Ogni quota ha un checksum che individua gli errori di copiatura e ne indica la posizione (senza mostrare la correzione).

```bash
kryptogram recovery new --threshold 2 --shares 3 --glyphs --print ./quote    # nuovo segreto di recupero, quote stampabili
kryptogram recovery split -k 2 -n 3 --passphrase                            # divide una passphrase (max 61 byte UTF-8)
kryptogram recovery combine                                                  # ricostruisce dalle quote, solo sul terminale
kryptogram recovery check --shares-file quote.txt                           # controlla le quote (ogni 3 mesi), senza mostrare il segreto
```

Per il **destinatario di recupero** (`identity from-recovery`) servono le quote di un segreto casuale creato con
`recovery new`: le quote di `recovery split --passphrase` (una passphrase tua) sono rifiutate, perché la chiave pubblica
di recupero sul server permetterebbe di indovinare la passphrase offline.

Conserva le quote in luoghi diversi e non fotografarle nel cloud. Procedura e prova periodica:
[docs/spec-recovery.md](./docs/spec-recovery.md).

## Visione sicura

- `kryptogram view FILE`: decifra in memoria e mostra il testo nel terminale, senza scrivere nulla su disco.
- `kryptogram open FILE [--app CMD]`: decifra in una cartella temporanea privata (0700), apre il file e alla chiusura
  lo sovrascrive e rimuove la cartella, anche con Ctrl+C. Su SSD e file system moderni la sovrascrittura non è
  garantita, e le applicazioni possono tenere copie in cache. Su Linux la cartella temporanea è creata in `/dev/shm` (RAM),
  quindi il file in chiaro non tocca il disco; `--tmpdir` sceglie un'altra base.

Entrambi supportano NXS3, NXS2, NEXA1 e KRG4 (con passphrase), firme e YubiKey. Le buste per destinatari a chiave
pubblica (`--to`) non si aprono con `view`/`open`: si usa `decrypt --identity` o `decrypt --recovery`.

## Web Terminal

Apri [index.html](./index.html) nel browser: cifra/decifra NXS3 interamente lato client (libsodium + Argon2id in WebAssembly,
nessuna chiamata di rete). Alcuni browser limitano WebAssembly da `file://`: in tal caso servi la cartella con
`python -m http.server` e apri `http://localhost:8000`. Il formato è identico a quello della CLI.

- **Solo verifica delle firme**: la Web Terminal non crea mai firme (si creano con `kryptogram encrypt --sign-key`).
- **KRG4 (anteprima)**: apre anche le buste KRG4, da testo Base64url o da file `.krg` (massimo 512 MiB, decifrato a
  blocchi). La firma ibrida ML-DSA-87 + ECDSA P-384 è verificata prima della derivazione della chiave; il firmatario
  atteso si indica in esadecimale o con il file `.pqpk`. Le buste per destinatari a chiave pubblica si aprono solo con
  la CLI.
  Le firme Ed25519 sono segnalate in ambra come non più sufficienti da sole (avviso NSA, dicembre 2026).
- **YubiKey nel browser**: decifra le buste con secondo fattore tramite WebAuthn PRF (USB-C sul PC, NFC sul telefono).
  Serve `https` oppure `http://localhost`, e la chiavetta va registrata per quel sito con il pulsante
  «Registra YubiKey per questo sito», che esporta un descrittore JSON.
- **Argon2id in un Web Worker**: la pagina resta reattiva durante la derivazione della chiave.

### Credenziali registrate dal browser

```bash
kryptogram fido2 import kryptogram-fido2-yubikey-web.json [--name NOME]   # aggiunge la credenziale del sito
kryptogram encrypt --in nota.txt --out nota.nxs3 --fido2                  # la busta avrà uno slot anche per il browser
kryptogram fido2 export --name yubikey-web --out backup.json              # stesso descrittore, come backup
kryptogram fido2 list                                                     # mostra anche l'rp_id di ogni credenziale
```

Nel browser una credenziale vale solo per il sito su cui è stata registrata (`localhost` e un host https sono
due credenziali diverse); la CLI può usarle tutte. Dettagli: `docs/spec-nxs3-fido2.md` e `web/README.md`.

## Formato e sicurezza

- Specifica normativa: [docs/spec-nxs3.md](./docs/spec-nxs3.md); vettori di test in `tests/vectors/`.
- KRG4 e destinatari: [docs/spec-krg4.md](./docs/spec-krg4.md), [docs/spec-krg4-recipients.md](./docs/spec-krg4-recipients.md); recupero: [docs/spec-recovery.md](./docs/spec-recovery.md); armatura kg32: [docs/spec-kg32.md](./docs/spec-kg32.md).
- Whitepaper (in parte storico, NXS2): [docs/whitepaper.md](./docs/whitepaper.md).
- Segnalazione vulnerabilità e limiti noti: [SECURITY.md](./SECURITY.md).
- Pacchetto per la revisione di sicurezza esterna (perimetro, primitive, modello di minaccia, domande, limiti noti): [docs/review/REVIEW.md](./docs/review/REVIEW.md).

**Limiti del modello di sicurezza**

- La sicurezza dipende dalla **passphrase**: Argon2id rallenta il brute force ma non lo rende impossibile. Usa frasi lunghe e casuali.
- Nessuna *forward secrecy*: chi ottiene la passphrase decifra tutte le buste cifrate con essa.
- Protezione post-quantum asimmetrica solo nella modalità a destinatari di KRG4 (ML-KEM-1024 + P-384, anteprima) e nelle firme ibride ML-DSA-87 + ECDSA P-384; NXS3 usa solo firme Ed25519, che un computer quantistico potrebbe falsificare.
- Python non può azzerare la memoria in modo affidabile: segreti possono restare in RAM/swap. `MemoryLock` e l'azzeramento delle chiavi dopo l'uso sono best effort.
- La Web Terminal non è ancora stata provata in browser reali (solo test automatici con jsdom).
- La passphrase è normalizzata NFC in cifratura e i file esistenti si aprono con un ripiego (KI-26); i limiti (KI-30, KI-31)
  sono in `SECURITY.md`. Le buste KRG4 portano un impegno sulla chiave (AUD-10): quelle dell'anteprima precedente si
  recuperano con `decrypt --allow-uncommitted` e si ricifrano. Le identità (`.krgid`) si aggiornano solo con
  `identity rewrap`: `decrypt` ne scriverebbe la chiave segreta in chiaro.
- Un dispositivo compromesso (malware, keylogger) annulla ogni protezione.

## Componenti

| Percorso | Descrizione |
| --- | --- |
| `kryptogram/` | Pacchetto Python (`python -m kryptogram`, comando `kryptogram`) |
| `kryptogram/cli.py`, `kryptogram/__main__.py` | CLI (`kryptogram`) |
| `kryptogram/crypto.py` | Libreria NXS3 (lettura legacy NXS2/NEXA1) |
| `kryptogram/alphabet.py` | Conlang a glifi (offuscamento visivo) |
| `index.html`, `app.js`, `web/` | Web Terminal |
| `kryptogram/gui.py` | GUI Tkinter (`kryptogram-gui`) |
| `kryptogram/cyclelab.py` | Integrazione con CycleLab (progetto dell'autore) |
| `vscode-kryptogram/` | Estensione VS Code: usa la CLI installata, vedi il suo README |
| `obsidian-kryptogram/` | Plugin Obsidian: solo visualizzazione, **nessuna crittografia** |
| `nexa_*.py`, `kryptogram_*.py`, `cyclelab_bridge.py`, `gui_nexa.py` | Shim di compatibilità con i vecchi nomi dei moduli (`DeprecationWarning`, rimossi nella 1.3) |
| `run_ci.py` | Runner locale di test e controlli |
| `kryptogram/mcp_server.py` | Server MCP «AI cieca» (`kryptogram-mcp`): solo cifratura e verifica |
| [docs/MANUALE.md](./docs/MANUALE.md) | Manuale d'uso |
| [LOCAL_TODO.md](./LOCAL_TODO.md) | Verifiche manuali ancora da fare |
| [CONTINUA.md](./CONTINUA.md) | Stato dei lavori e prompt per riprenderli |

## Tavola dei glifi

Mappatura canonica pubblica (dialetto dimostrativo): [assets/glyph_table.svg](./assets/glyph_table.svg). Con una chiave
d'alfabeto la mappatura viene permutata, ma resta notazione, non cifratura (vedi sopra).

## Verifica delle release

Le release sono costruite da GitHub Actions in modo riproducibile, con attestazioni Sigstore
(`gh attestation verify`) e SBOM CycloneDX; il file `SHA512SUMS` è firmato offline con **SLH-DSA-SHA2-256s**
(FIPS 205, basato solo su funzioni hash). Impronta SHA-256 della chiave pubblica di release: *da pubblicare alla
prima release*. Procedura e comandi: [docs/RELEASE.md](./docs/RELEASE.md). Se impronta o firma non coincidono, non
installare.

## Roadmap

- KRG4 come formato predefinito dopo una revisione indipendente (già implementati, in anteprima: Web Terminal in sola apertura/verifica, destinatari **ML-KEM-1024 + P-384** con il recupero come destinatario, server MCP).
- Quando sarà pubblicato lo standard HQC (FIPS 207, atteso nel 2027): valutare la suite KEM di riserva.
- Audit crittografico indipendente prima di qualsiasi dichiarazione di "sicuro".

## Licenza

[Apache License 2.0](./LICENSE). La licenza non concede diritti sui marchi *KryptoGram* e *CycleLab*.

*Autore: Andrea Finazzi*
