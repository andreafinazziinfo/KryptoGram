# KryptoGram: pacchetto per la revisione di sicurezza esterna

> **English summary.** KryptoGram is a personal, single-user file-encryption tool (Python CLI and library, a static
> browser "Web Terminal", and an MCP server). Its newest format, **KRG4**, is a streaming AEAD container
> (libsodium `secretstream`, XChaCha20-Poly1305) with an optional hybrid signature (ML-DSA-87 + ECDSA P-384), an
> optional hybrid KEM for public-key recipients (ML-KEM-1024 + ECDH P-384), Argon2id for passphrases and an optional
> FIDO2 hmac-secret/PRF second factor. An AI agent may *encrypt* to a public key but never decrypts ("blind AI"). The
> code is Alpha and has **never been independently reviewed**; KRG4 stays a "preview" until it is. We ask for an
> independent review of the design and implementation of KRG4 and its extensions (scope in section 3, threat model in
> `THREAT_MODEL.md`, specific questions in `QUESTIONS.md`, already-known weaknesses in `KNOWN_ISSUES.md`, primitives and
> libraries in `PRIMITIVES.md`). Documentation is in Italian (code comments and messages too); the specifications in
> `docs/spec-*.md` are precise and mostly formulas/tables. Please report findings privately (section 8). No guarantee
> of security is made anywhere in this package: it is written to be challenged.

Questo documento è il punto d'ingresso per chi non conosce il progetto. Tutto il pacchetto è in questa cartella
(`docs/review/`):

| File | Contenuto |
| --- | --- |
| `REVIEW.md` | Questo documento: scopo, perimetro, come ottenere/verificare/provare il codice, mappa dei file, come segnalare |
| `PRIMITIVES.md` | Primitive e librerie con versioni, dove si usano, costruzioni specifiche del progetto |
| `THREAT_MODEL.md` | Avversari, risorse, ipotesi di fiducia, cosa non è protetto |
| `QUESTIONS.md` | Domande mirate, ciascuna con file e funzione da guardare |
| `KNOWN_ISSUES.md` | Limiti e rischi già noti (per non riscoprirli), con stato |
| `AUDIT_2026-12.md` | Audit interno indipendente (dicembre 2026, commit 484e52c): voti, finding AUD-1..16, verifica dei punti corretti; la tabella iniziale riporta lo stato delle correzioni (tutte unite in `main`, AUD-10 compreso: PR #52) |
| `AUDIT_2026-12_ROUND2.md` | Secondo audit interno indipendente (27 dicembre 2026, commit b71f99c): voti, finding AUD2-1..12, esito delle voci KI «da verificare», piano di miglioramento |

## Decisioni prese dal proprietario (e già attuate in `main`)

Due punti emersi dall'audit interno erano scelte di progetto che cambiano il formato o la derivazione delle chiavi. Sono
state decise e implementate; chiediamo al revisore di giudicare sia la scelta sia la realizzazione (`QUESTIONS.md`, Q3b e
Q21).

**AUD-10: key commitment nelle buste KRG4 (PR #52, «opzione A»: impegno sulla chiave).** Il problema: gli slot dei
destinatari avvolgono la DEK con XChaCha20-Poly1305 e il flusso è un `secretstream` di libsodium, entrambi non
«committing»; un mittente malevolo (ad esempio l'AI, che può cifrare verso le chiavi dell'utente) avrebbe potuto in teoria
costruire una busta che si decifra in modo diverso con identità e chiave di recupero. Non era stato costruito un
attacco e l'impatto era basso. Scelta: ogni busta KRG4 porta il TLV obbligatorio `KEY_COMMIT` (0x0005), un valore
HKDF-SHA-512 derivato dalla DEK (o, senza slot, dalla chiave della passphrase) e dall'intestazione, verificato a tempo costante prima di decifrare
qualsiasi blocco. Costo: cambio di formato dell'anteprima: le buste KRG4 precedenti sono rifiutate salvo
`decrypt --allow-uncommitted` e vanno ricifrate; PC, server MCP e Web Terminal vanno aggiornati insieme. Alternativa
scartata: lasciare il limite documentato. Dettagli: `docs/spec-krg4.md` («Impegno sulla chiave»).

**KI-26: normalizzazione Unicode della passphrase (PR #53, «opzione A»: NFC).** Il problema: la passphrase era
codificata in UTF-8 così com'è digitata; la stessa frase accentata, composta (NFC) o scomposta (NFD) a seconda di
sistema e tastiera, dava chiavi diverse. Scelta: byte = `UTF-8(NFC(passphrase))` in cifratura e creazione; in apertura
forma normalizzata e, solo se l'autenticazione fallisce e i byte sono diversi, un unico secondo tentativo con la forma
grezza (così i file esistenti si aprono ancora). Nessun cambio di formato. **NFC e non NFKC**: è la forma indicata da
NIST SP 800-63B rev. 4 e unisce solo scritture equivalenti dello stesso carattere; NFKC appiattirebbe in silenzio
caratteri distinti (legature, larghezza piena). Limiti residui: KI-30 e KI-31 in `KNOWN_ISSUES.md`.

## 1. Cos'è KryptoGram

KryptoGram è lo strumento **personale di un singolo utente** per cifrare i propri file e testi. Non è un servizio, non
ha server centrali, account, rete o multiutenza.

- **CLI e libreria Python** (`kryptogram`, pacchetto in `kryptogram/`): cifra e decifra, firma, gestisce identità a
  chiave pubblica, quote di recupero (Shamir su codex32/BIP-93) e il secondo fattore YubiKey (FIDO2).
- **Web Terminal** (`index.html`, `app.js`, `web/`): pagina statica che funziona offline, per **aprire e verificare**
  buste NXS3 e KRG4 e per cifrare in NXS3. Non firma mai e non cifra in KRG4.
- **Server MCP «AI cieca»** (`kryptogram/mcp_server.py`, comando `kryptogram-mcp`): permette a un agente AI di
  **cifrare** verso chiavi pubbliche e verificare buste, **senza alcuno strumento che decifri o restituisca contenuti**.
  Le chiavi segrete e le quote di recupero non stanno sul server.
- **Formati**: NXS3 (predefinito, simmetrico a passphrase, Argon2id + XChaCha20-Poly1305, firma Ed25519 opzionale),
  **KRG4** (a flusso, per file di qualsiasi dimensione; firma ibrida; destinatari a chiave pubblica) e i formati
  legacy NXS2/NEXA1 (**sola lettura**, per la migrazione).
- L'alfabeto a glifi (`kryptogram/alphabet.py`, `glyphs.py`) è solo **notazione visiva**, non cifratura.

Principi di progetto (dichiarati, da verificare): nessun algoritmo inventato, nessuna cascata di cifrari, solo
primitive standard da librerie note; l'AI cifra ma non decifra mai; i formati vecchi restano leggibili.

Stato: **Alpha**. **KRG4 è «anteprima»** e non diventa il formato predefinito prima di questa revisione
(`SECURITY.md`).

## 2. Obiettivi della revisione

1. Trovare vulnerabilità e errori di costruzione in KRG4, nelle estensioni (firma ibrida, destinatari a chiave
   pubblica, slot FIDO2, slot passphrase) e nel recupero Shamir come destinatario.
2. Dire se le costruzioni specifiche del progetto (elencate in `PRIMITIVES.md`, sezione «Costruzioni da guardare con
   più attenzione») sono sane o vanno cambiate **prima** di congelare il formato.
3. Controllare che l'AI cieca (server MCP) non possa, per costruzione o per errore di implementazione, ottenere
   contenuti in chiaro, segreti o uscire dal perimetro autorizzato.
4. Controllare che la Web Terminal (JavaScript, librerie vendorizzate, CSP) non indebolisca KRG4/NXS3.
5. Segnalare ciò che manca o è fragile (documentazione, test, gestione degli errori) in ordine di gravità.

Non cerchiamo una certificazione né un «bollino»: cerchiamo problemi veri, scritti in modo che si possano correggere.

## 3. Perimetro

### In perimetro

- **KRG4**: `docs/spec-krg4.md`, `docs/spec-krg4-recipients.md`, `kryptogram/v4.py` (formato, derivazioni, flusso a
  blocchi, TLV, metadati, padding Padmé, scrittura atomica).
- **Firma ibrida** ML-DSA-87 + ECDSA P-384: `kryptogram/pq.py`, `docs/pq-design.md` (sezione 3).
- **KEM ibrido** ML-KEM-1024 + ECDH P-384, identità e chiavi pubbliche: `kryptogram/kem.py`,
  `kryptogram/identity.py`, `docs/pq-design.md` (sezione 4).
- **Recupero** (quote codex32 e destinatario derivato): `kryptogram/recovery.py`, `kem.recovery_keypair`,
  `docs/spec-recovery.md`.
- **Secondo fattore FIDO2**: `kryptogram/fido2.py`, slot in `v4.py` e `crypto.py`, `docs/spec-nxs3-fido2.md`.
- **NXS3** (formato predefinito attuale e base comune): `kryptogram/crypto.py`, `docs/spec-nxs3.md`.
- **Server MCP**: `kryptogram/mcp_server.py`, `docs/mcp.md`.
- **Web Terminal**: `web/krg4.js`, `web/nxs3.js`, `web/kdf-worker.js`, `web/kdf-client.js`, `web/siglabels.js`, `web/passphrase.js`,
  `app.js`, `index.html` (CSP), `web/vendor/` (versioni, hash, riproducibilità del bundle).
- **Strumenti che toccano segreti o chiaro**: `kryptogram/viewer.py` (`view`/`open`), `kryptogram/tools.py`
  (`migrate`, `scan`), `kryptogram/cli.py` (lettura di passphrase, ordine delle operazioni in `decrypt`), `kryptogram/passphrase.py` (normalizzazione NFC e ripiego, KI-26).
- **Catena di fornitura e rilascio**: `docs/RELEASE.md`, `scripts/release/`, `.github/workflows/`, dipendenze bloccate.

### Fuori perimetro

- Le **implementazioni** delle primitive nelle librerie esterne (libsodium, OpenSSL/`cryptography`, argon2-cffi,
  hash-wasm, `@noble/*`, python-fido2): ci interessa **come le usiamo**, non rifare l'audit di queste librerie
  (segnalare però versioni con vulnerabilità note).
- Il firmware YubiKey e il protocollo FIDO2/CTAP in sé.
- L'alfabeto a glifi, l'armatura kg32 e il Sigillo (presentazione, non cifratura); `kryptogram/cyclelab.py`,
  `gui.py`, `vscode-kryptogram/`, `obsidian-kryptogram/` (il plugin Obsidian non fa crittografia; l'estensione VS Code
  chiama la CLI).
- Il formato **NXS2/NEXA1**: sola lettura legacy, vulnerabilità note e dichiarate (`SECURITY.md`).
- Attacchi a un dispositivo già compromesso (malware, keylogger, lettura della RAM), coercizione, analisi del traffico
  oltre l'ordine di grandezza della dimensione (vedi `THREAT_MODEL.md`).
- La firma delle release con SLH-DSA (`scripts/release/slhdsa.py`) è in perimetro solo per la correttezza d'uso della
  libreria e del processo, non per l'algoritmo.

## 4. Come ottenere e verificare il codice

Il pacchetto è un archivio riproducibile `krg-review-<commit>.tar.gz` creato da `scripts/make_review_bundle.py`.

```text
krg-review-<commit>/
  COMMIT.txt          commit completo, SOURCE_DATE_EPOCH usato, data UTC
  MANIFEST.sha256     SHA-256 di tutti gli altri file (formato sha256sum)
  review/             questa cartella (docs/review/ dello stesso commit)
  source/             il sorgente del commit (git archive)
```

1. **Hash dell'archivio.** Chi ha preparato il pacchetto comunica l'hash SHA-256 dell'archivio su un canale **diverso**
   da quello usato per inviarlo. Verificare: `sha256sum krg-review-<commit>.tar.gz` (deve coincidere).
2. **Contenuto.** `tar xzf krg-review-<commit>.tar.gz && cd krg-review-<commit> && sha256sum -c MANIFEST.sha256`
   (tutte le righe devono dare `OK`).
3. **Riproducibilità.** Chi dispone del repository può rifare l'archivio:
   `python scripts/make_review_bundle.py --commit <commit>` e confrontare l'hash (due esecuzioni sullo stesso commit
   producono lo stesso file byte per byte; vedi `tests/test_review_bundle.py`). Senza `--commit` si impacchetta `HEAD`;
   `--out-dir <cartella>` cambia la cartella di uscita (default `dist/` nella radice del repository, non versionata) e
   `--repo <percorso>` indica un altro clone. Lo script stampa l'impronta SHA-256 e la scrive anche in
   `<archivio>.sha256`. Contiene **solo** il commit indicato, non le modifiche non committate: per consegnare la
   documentazione aggiornata, generare il pacchetto da un commit di `main` che la contiene. L'hash non è scritto nei
   documenti del repository (cambierebbe a ogni commit): si comunica a parte (punto 1).
4. **Repository.** Il commit completo è in `COMMIT.txt`. Se si lavora su un clone: `git rev-parse HEAD` deve restituire
   lo stesso valore. Il commit su cui fu scritta la prima versione di questo pacchetto era
   `d709eb3dd063487a191c72cc99b6bb24e74898d2` (ramo `main`; dato storico); il commit da esaminare è quello nel nome
   dell'archivio e in `COMMIT.txt`.
5. **Dipendenze del Web Terminal.** I file in `web/vendor/` sono copie di pacchetti npm; gli hash sono in
   `web/vendor/README.md` e verificati da `web/test/vendor.test.js`. Il bundle `noble-pq.min.js` si ricostruisce con
   `cd web && npm ci && npm run build:vendor` (deve produrre lo stesso sha256).

## 5. Come far girare i test

Requisiti: Python ≥ 3.10 (la CI usa 3.10–3.13 su Linux e Windows, bloccanti; su macOS solo 3.10, runner `macos-15`, non
bloccante), Node 22 per `web/`, `git`. Tutti i comandi
si lanciano dalla radice di `source/` salvo dove indicato. Esito osservato alla preparazione del pacchetto (Python
3.13, `cryptography` 51.0.0, senza liboqs): vedi sezione 5.1.

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"                             # PyNaCl, argon2-cffi, fido2, cryptography>=48, pytest, ruff, mypy, bandit, ...
# oppure, per le versioni esatte (lockfile con hash usati da lint, type-check, security e release; vedi scripts/update_locks.sh):
# pip install --require-hashes -r requirements-dev.lock && pip install --no-deps -e .

python -m pytest -q                                 # tutti i test Python (circa 3-4 minuti)
ruff check .                                        # lint
mypy --config-file mypy.ini -p kryptogram           # tipi
bandit -q -ll -r kryptogram                         # analisi statica di sicurezza (severità media e alta)

# Vettori di test condivisi Python <-> Web: devono essere riproducibili/decifrabili
python tests/vectors/generate_vectors.py --check
python tests/vectors/make_krg4_vectors.py --check
python tests/vectors/make_krg4_recipients_vectors.py --check
python tests/vectors/make_sigil_vectors.py --check
python tests/vectors/make_passphrase_unicode_vectors.py --check
python scripts/make_wordlist.py --check

# Web Terminal (Node 22)
cd web && npm ci && npm test && cd ..

# Controlli di integrazione end-to-end con la CLI (come la CI, in locale)
python run_ci.py
```

Note:

- Il confronto del KEM ibrido con `@noble/post-quantum` richiede `web/node_modules` (da `npm ci`):
  `pytest -q -rs tests/test_kem.py -k noble`; con `CI_REQUIRE_NOBLE=1` il test non può essere saltato.
- `tests/test_release.py` (firma SLH-DSA delle release) richiede liboqs nativa: senza, i test sono saltati.
- La CI (`.github/workflows/ci.yml`) esegue gli stessi controlli; `pip-audit` sui lockfile (`requirements*.lock`) controlla le
  vulnerabilità note di runtime, extra (cryptography, fido2, mcp), sviluppo e strumenti di release.
- Le variabili d'ambiente `KRYPTOGRAM_TEST_FAST_KDF=1` e `KRYPTOGRAM_TEST_FAKE_FIDO2=1` sono **ganci di test insicuri**
  (KDF ridotta e YubiKey simulata); sono usate da `run_ci.py` e dai test, non vanno mai usate per dati veri (vedi
  `KNOWN_ISSUES.md`, KI-4). Funzionano solo se è impostata anche `KRYPTOGRAM_ALLOW_TEST_HOOKS=1` (la impostano i test);
  altrimenti la CLI si rifiuta di proseguire con un errore.
- Per provare la CLI a mano con parametri KDF reali: `python -m kryptogram encrypt --help`,
  `python -m kryptogram decrypt --help`. L'uso interattivo chiede la passphrase senza mostrarla.

### 5.1 Risultati alla preparazione

I numeri esatti riportati qui sono quelli osservati su `main` al commit `9ebc506` (dopo le PR #52, #53, #55, #56 e #58, 28 dicembre 2026) in un
ambiente Linux con Python 3.13, `cryptography` 51.0.0 e Node 22, senza liboqs; il revisore deve poterli riprodurre. Eventuali differenze vanno segnalate.

| Controllo | Esito osservato |
| --- | --- |
| `python -m pytest -q` | 1261 passati, 13 saltati (1274 test). Saltati: liboqs nativa assente (9 test di `test_release.py` per SLH-DSA e 1 di `test_pq.py`), `blake3` e `tkinter` assenti, test dei permessi eseguito come root: vedi `pytest -rs`. Il confronto con noble non è saltato perché `web/node_modules` esiste (`npm ci`) |
| `ruff check .` | nessun problema |
| `mypy --config-file mypy.ini -p kryptogram` | nessun problema (22 file sorgente) |
| `bandit -q -ll -r kryptogram` | nessuna segnalazione |
| `tests/vectors/*.py --check`, `make_wordlist.py --check` | OK |
| `cd web && npm ci && npm test` | 152 test passati, 0 falliti; `npm ci`: 0 vulnerabilità segnalate |
| `python run_ci.py` | «Tutti gli stage superati» (7 stage) |

## 6. Mappa dei file critici per la sicurezza

Righe di codice al commit `9ebc506` (`main` dopo le PR #52, #53, #55, #56 e #58) (`wc -l`; la tabella invecchia a ogni modifica: per il commit consegnato fanno fede `COMMIT.txt` e `wc -l` sul sorgente). Ordine di lettura consigliato: specifiche, poi `v4.py`, `kem.py`,
`pq.py`, `identity.py`, `recovery.py`, `mcp_server.py`, `web/krg4.js`.

| File | Righe | Perché è critico |
| --- | ---: | --- |
| `kryptogram/v4.py` | 1578 | **Cuore di KRG4**: intestazione e TLV (`_parse_fixed_header`, `_parse_tlvs`), derivazioni (`_content_key`, `_slot_key`, `_recipient_key`, `_pass_slot_key`, `hkdf_sha512`), flusso a blocchi (`encrypt_stream`, `decrypt_stream`), metadati (`_parse_meta`), padding (`padme`), apertura delle buste con destinatari (`_try_identities`, `_open_recipients_envelope`), firma prima della KDF (`verify_envelope_signature`, `_verify_signed_envelope`), scrittura atomica (`atomic_write`, `_commit`) |
| `kryptogram/crypto.py` | 952 | NXS3 e legacy: `pack_nxs3_envelope`, `_parse_nxs3`, `_unpack_nxs3`, Argon2id (`_argon2id`, `KDF_PARAMS`, `validate_kdf_params`), `hkdf_sha256`, Ed25519, slot FIDO2 di NXS3, lettura legacy NXS2/NEXA1 |
| `kryptogram/kem.py` | 351 | KEM ibrido ML-KEM-1024 + ECDH P-384: `_combine`, `encapsulate`, `decapsulate`, `validate_ciphertext`, `point_on_curve`, derivazione del destinatario di recupero (`recovery_keypair`), `RecipientSecretKey` (azzeramento) |
| `kryptogram/identity.py` | 504 | File `.krgid` (chiave segreta cifrata come KRG4) e `.krgpub`: `create_identity`, `load_identity`, `parse_public`, `public_from_recovery` |
| `kryptogram/pq.py` | 461 | Firma ibrida: `signed_message`, `sign`, `verify`, `_p384_sign`, `_p384_verify`, scelta del backend (`cryptography` o liboqs), `classify_signature` |
| `kryptogram/recovery.py` | 901 | codex32/BIP-93 (checksum, interpolazione GF(32): `ms32_*`, `bech32_*`), `split_secret`, `recover_secret`, `parse_share`, lettura dei segreti da terminale/file |
| `kryptogram/fido2.py` | 687 | `YubikeyPrfProvider` (hmac-secret/PRF), `FakePrfProvider` (solo test), `CredentialStore`, descrittori delle credenziali |
| `kryptogram/mcp_server.py` | 622 | Server MCP: `BlindPolicy` (`_resolve`, `_open_source`, `_output_path`, `_resolve_loose`, `encrypt_file`, `verify_file`), `load_config`, `build_server` |
| `kryptogram/viewer.py` | 579 | `view`/`open`: chiaro temporaneo (`default_tmp_base`, `_wipe_file`, `wipe_directory`), `sanitize_for_terminal`, `sanitize_filename` |
| `kryptogram/tools.py` | 757 | `scan` (classificazione di buste), `migrate_to_v4_stream` (chiaro solo in RAM), generatore di passphrase |
| `kryptogram/cli.py` | 1660 | Ordine delle operazioni (`_cmd_decrypt_v4`: firma → segreti → decifratura), lettura delle passphrase (`read_passphrase`, `_read_secret_line`), ganci di test (`_kdf_for_encrypt`, `_get_provider`), `cmd_migrate`, `cmd_identity` |
| `kryptogram/passphrase.py`, `web/passphrase.js` | 65, 72 | Passphrase → byte (NFC) e secondo tentativo con la forma grezza (KI-26): unico punto per tutti i percorsi |
| `web/krg4.js` | 861 | KRG4 nel browser (sola apertura e verifica): `hkdfSha512`/`hmacSha512` costruiti su SHA-512 di libsodium, `parse`, `parseTlvs`, `parseMeta`, `signedMessage`, firma ibrida (ML-DSA con noble, ECDSA P-384 con WebCrypto), `decrypt` |
| `web/nxs3.js` | 660 | NXS3 nel browser (cifra e decifra, verifica Ed25519), slot FIDO2 |
| `web/kdf-worker.js` | 92 | Argon2id in Web Worker (hash-wasm) |
| `web/kdf-client.js` | 130 | Client del worker, ripiego sul thread principale |
| `app.js` | 1819 | Interfaccia: gestione di passphrase, file, WebAuthn/PRF, etichette delle firme (`web/siglabels.js`, 49 righe) |
| `index.html` | — | Politica CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'; ...`) |
| `web/vendor/` | — | `libsodium-sumo.js` e `libsodium-wrappers.js` (libsodium 0.8.4), `hashwasm-argon2.umd.min.js` (hash-wasm 4.13.0), `noble-pq.min.js` (bundle riproducibile di `@noble/post-quantum` 0.8.0: solo `ml_dsa87.verify` e `sha3_256`); file minificati, si verificano con gli hash di `web/vendor/README.md` |

Specifiche normative (da leggere prima del codice): `docs/spec-krg4.md`, `docs/spec-krg4-recipients.md`,
`docs/spec-nxs3.md`, `docs/spec-nxs3-fido2.md`, `docs/spec-recovery.md`, `docs/pq-design.md` (scelte e domande aperte),
`docs/mcp.md`, `docs/RELEASE.md`. Test utili per capire i casi limite: `tests/test_v4.py`, `tests/test_recipients.py`,
`tests/test_kem.py`, `tests/test_pq.py`, `tests/test_fase_c_security.py`, `tests/test_verify_before_unlock.py`,
`tests/test_mcp_server.py`, `tests/test_recovery.py`, `tests/test_fuzzing_properties.py`, `web/test/`.

## 7. Cosa ci aspettiamo dal rapporto

- Per ogni segnalazione: titolo; gravità proposta (critica/alta/media/bassa/informativa) e **motivazione**; componente e
  riferimento esatto (file e funzione, commit); descrizione; impatto realistico nel modello di minaccia
  (`THREAT_MODEL.md`); passi per riprodurre (comando o test) o argomento di sicurezza; correzione suggerita; grado di
  fiducia; se tocca NXS3, KRG4, Web Terminal, MCP o più parti.
- Una sezione per ciascuna domanda di `QUESTIONS.md` (anche solo «nessun problema trovato, ecco cosa è stato guardato»).
- Un elenco di ciò che **non** è stato guardato, per sapere la copertura reale.
- Un giudizio sintetico, con le condizioni, sulla possibilità di rendere KRG4 il formato predefinito.
- Evitare di rilevare di nuovo ciò che è in `KNOWN_ISSUES.md`, salvo per dissentire dalla classificazione (accettato /
  da correggere / da verificare) o dalla gravità.

## 8. Come segnalare i problemi

- **Canale**: segnalazione privata al proprietario del repository tramite le **GitHub Security Advisories** del
  repository (scheda *Security* → *Report a vulnerability*), come indicato in [`SECURITY.md`](../../SECURITY.md).
  Per un incarico commerciale o un rapporto lungo si concorda un canale cifrato con il proprietario (ad esempio una
  busta KRG4 verso la chiave pubblica che il proprietario fornisce all'avvio; anche in questo caso la revisione di quel
  formato è parte dell'incarico, quindi non fidarsene come unico mezzo).
- **Riservatezza**: non aprire issue o pull request pubbliche, non pubblicare dettagli prima dell'accordo. Non inviare
  mai passphrase, quote di recupero o file `.krgid` veri: servono solo dati di prova.
- **Divulgazione coordinata** (proposta, da confermare con il revisore all'inizio dell'incarico): le segnalazioni
  restano private finché non è disponibile una correzione o, al più tardi, per 90 giorni dalla consegna del rapporto;
  il proprietario risponde entro 7 giorni (`SECURITY.md`); le parti concordano insieme data e testo della pubblicazione
  e i crediti. Una vulnerabilità sfruttabile in modo grave su dati già cifrati viene comunicata subito.
- **Rapporto finale** (proposta, da concordare): pubblicare o riassumere l'esito della revisione, compresi i limiti,
  prima di togliere l'etichetta «anteprima» a KRG4. Se il revisore preferisce l'anonimato, va detto all'inizio.

## 9. Come funziona il lavoro sul codice durante la revisione

- Il revisore lavora su una copia: non serve (né è utile) toccare il repository vero. Nessun test richiede la rete,
  salvo `npm ci` e `pip install`.
- Per proporre correzioni: allegare patch o descrizione nel rapporto. Il proprietario le applica con una pull request
  dedicata e CI verde; i vettori di test in `tests/vectors/` sono **congelati** (non vanno rigenerati senza una ragione
  documentata) perché fissano il formato.
- Se qualcosa nel pacchetto è sbagliato o poco chiaro (compresa questa documentazione), segnalarlo: è parte del
  risultato utile.
