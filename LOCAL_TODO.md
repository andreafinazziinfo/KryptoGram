# LOCAL_TODO: prove da fare per forza in locale

Tutto il codice è testato automaticamente nel cloud e nella CI (Linux, Windows, macOS). Restano le cose che
**solo tu** puoi fare: usare la YubiKey fisica, i tuoi file reali, browser e telefono veri, VS Code e Obsidian, le
impostazioni del repository su GitHub e la chiave di firma offline. I comandi sono spiegati nel
[manuale](./docs/MANUALE.md); lo stato dei lavori in cloud è in [CONTINUA.md](./CONTINUA.md).

Spunta una voce solo quando ottieni il risultato atteso. Se qualcosa non va, annota il messaggio esatto.

## Ordine consigliato

1. Impostazioni GitHub: protezione di `main` e sicurezza del repository (sezione 1).
2. Installa sul PC e fai un backup dei file cifrati; lancia `kryptogram scan` (sezione 2).
3. Imposta il PIN della YubiKey e registrala (sezione 3).
4. Migra i file vecchi, crea identità e quote di recupero e prova gli strumenti quotidiani (sezioni 2, 4 e 6).
5. Prova la Web Terminal sul PC e sul telefono (sezione 5).
6. Server MCP su Proxmox (sezione 6).
7. Il resto (editor, GUI, release firmate, revisione esterna) quando hai tempo.

**Nota sui ganci di test.** Per le prove con dati e chiavetta veri **non impostare** `KRYPTOGRAM_TEST_FAST_KDF` né
`KRYPTOGRAM_TEST_FAKE_FIDO2` (KDF ridotta e YubiKey simulata: insicure). Se in un ambiente di test li imposti (script,
CI tua), devi impostare anche `KRYPTOGRAM_ALLOW_TEST_HOOKS=1`, **solo in quell'ambiente di test**: senza il consenso la
CLI rifiuta di proseguire con un errore. Non metterla mai nel profilo della shell né nelle variabili di sistema.

## 1. GitHub: protezioni e dipendenze

Tutte le PR di codice e di documentazione fino alla #50 (tranne quelle di Dependabot chiuse e sostituite) sono già **unite in `main`**;
qui restano solo le impostazioni del repository che puoi cambiare tu.

- [ ] **Tutto in un comando** dal tuo PC (`gh auth login` prima): `scripts/apply_github_settings.sh --dry-run`, poi
  `scripts/apply_github_settings.sh`. Applica le quattro voci seguenti (protezione di `main`, regola sui tag `v*`, ambiente
  `pypi`, Dependabot, segnalazione privata, permessi del workflow). L'AI non puo' farlo: il suo accesso a GitHub non
  include le impostazioni del repository. Le voci a mano sotto servono solo se preferisci l'interfaccia web.
- [ ] Settings → Branches: **protezione di `main`** (PR obbligatoria, controlli obbligatori: lint, type-check, security,
  test-matrix, web, interop).
- [ ] Per i futuri PR di Dependabot: unisci solo con CI verde; se toccano `web/` controlla che le copie in
  `web/vendor/` siano aggiornate insieme (vedi `web/vendor/README.md`), altrimenti fai aggiornare tutto in una PR unica.
- [ ] Settings → Code security: **Private vulnerability reporting**, **Dependabot alerts** e **security updates**.
- [ ] Settings → Actions → General: permessi del workflow in **sola lettura**.
- [ ] Settings → Rules → Rulesets: **regola sui tag `v*`** (nessuna cancellazione o riscrittura dei tag di release);
  e **solo chi ha i permessi** puo' creare tag `v*` (le attestazioni vincolano `--source-ref refs/tags/vX.Y.Z`).
- [ ] Settings → Environments → `pypi`: **Required reviewers** (tu) e deploy limitato ai tag `v*`. Serve prima di
  impostare `KRYPTOGRAM_PUBLISH_PYPI=true` (docs/RELEASE.md sez. 5).
- [ ] Dopo il merge del PR sulla catena di fornitura: controlla che i PR di Dependabot per `github-actions` aggiornino
  sia lo SHA sia il commento di versione; i lockfile Python (`requirements*.lock`) si rigenerano con
  `scripts/update_locks.sh` (serve `uv`) quando cambi `pyproject.toml`.
- [ ] Alla prima release reale: verifica `gh attestation verify ... --source-ref refs/tags/vX.Y.Z --signer-workflow
  andreafinazziinfo/KryptoGram/.github/workflows/release.yml` (docs/RELEASE.md sez. 3). Il job `release` non gira
  sulle PR e non e' stato provato prima di un tag.
- [ ] Facoltativo: il job macOS (`macos-15`, solo Python 3.10, non bloccante) a volte viene annullato perché GitHub non
  assegna una macchina in tempo (non è un errore del codice) e non blocca le PR. Non metterlo tra i controlli
  obbligatori della protezione di `main`; se vuoi renderlo bloccante, prima osserva che parta in modo affidabile.

## 2. I tuoi file

- [ ] **Backup** di tutti i file cifrati esistenti, prima di qualsiasi migrazione.
- [ ] `kryptogram scan <cartella>` sulle tue cartelle (Windows 11). Atteso: per ogni file formato e rischio. I testi
  protetti solo dai glifi sono segnati **esposto**: considera esposte anche le credenziali che contenevano e cambiale.
- [ ] `kryptogram migrate <cartella> --out-dir <nuova>` su una **copia**. Atteso: file nuovi, verifica superata,
  originali intatti. Apri a mano qualche file nuovo prima di eliminare i vecchi. Con `--to v4` ottieni il formato KRG4.
- [ ] **Identità `.krgid` vecchie** (senza impegno sulla chiave o con passphrase non normalizzata; AUD2-2): `kryptogram scan
  <cartella delle identità>` le segnala; per ciascuna `kryptogram identity rewrap --name NOME --backup` (stessa
  passphrase, chiave pubblica e `rid` invariati). Apri poi l'identità con `decrypt --identity` su una busta di prova e,
  solo dopo, elimina `NOME.krgid.bak`. Non usare `decrypt` sul `.krgid` (scriverebbe la chiave segreta in chiaro).
- [ ] **Impronte vecchie di `recovery check` per passphrase divise in quote** (AUD2-3): distruggi ogni impronta annotata,
  fotografata o finita in un log (con 32 bit si prova un dizionario offline); se la passphrase non è lunga e casuale,
  **cambiala** (nuova passphrase, nuove quote). Dopo l'aggiornamento il comando non stampa più l'impronta per questi segreti.
- [ ] Le buste della **vecchia Web Terminal** (AES-GCM/PBKDF2) non sono leggibili dalla nuova versione: aprile con la
  versione precedente (commit `46243a7`) e ricifrale.
- [ ] Se in un `.env` reale o nello storico git sono mai finiti valori veri, considerali compromessi e sostituiscili
  (`git log -p -- .env*`).

## 3. YubiKey 5C NFC

Specifiche: `docs/spec-nxs3-fido2.md`. Tutto è testato con una chiavetta simulata; qui serve quella vera.

### PC Windows 11 Pro

- [ ] Usa un terminale **non amministratore** (con i privilegi di admin la CLI userebbe l'accesso HID diretto).
- [ ] `pip install ".[yubikey,pq]"`, poi `kryptogram fido2 list` (atteso: nessuna YubiKey registrata).
- [ ] In **Yubico Authenticator** annota il firmware e imposta il **PIN FIDO2** (8+ caratteri). Dopo 8 PIN errati la
  parte FIDO2 si blocca e il reset cancella le credenziali: le buste legate a quella chiave diventano illeggibili.
  **Non provare PIN a caso.**
- [ ] `kryptogram fido2 enroll --name principale` (PIN + tocco), poi `--name riserva` con la seconda chiavetta.
- [ ] `kryptogram encrypt --in prova.txt --out prova.nxs3 --fido2`: la CLI chiede di inserire le chiavette una alla
  volta. Atteso: «2 slot YubiKey».
- [ ] `kryptogram decrypt` con la sola principale, poi con la sola riserva. Atteso: testo identico.
- [ ] Casi negativi: passphrase errata, nessuna chiavetta, chiavetta non registrata, tocco non dato. Atteso: errore
  chiaro, nessun traceback, nessun PIN o chiave stampati. Un PIN errato **una sola volta**, poi controlla i tentativi
  residui.

- [ ] **`identity rewrap` con una YubiKey vera** (AUD2-2: finora provato solo con la chiavetta simulata). Su un'identità
  di prova protetta anche da YubiKey: `kryptogram identity rewrap --name PROVA --backup` con la chiavetta collegata (PIN +
  tocco). Atteso: slot ricreati per le stesse chiavette, `rid` invariato, file riaperto con la passphrase e la chiavetta;
  con una chiavetta mancante il comando rinuncia e il file resta intatto (`--fido2-name` sceglie le chiavette). Prova poi la
  copia `PROVA.krgid.bak`.

### Mini PC Proxmox

- Non collegare la YubiKey al server: il server cifra solo con chiavi pubbliche (Fase C, sezione 6).

## 4. Strumenti quotidiani (CLI)

- [ ] `kryptogram encrypt` da terminale interattivo chiede la passphrase due volte senza mostrarla;
  `echo pw | kryptogram decrypt ...` fallisce senza `--passphrase-stdin`.
- [ ] `kryptogram passgen` (7 parole = 91 bit) e `kryptogram dice --words 7` con dadi veri.
- [ ] `kryptogram calibrate --name pc` sul PC; annota memoria e iterazioni; poi `encrypt --profile pc`.
- [ ] **KRG4**: `kryptogram keygen --pq --out chiave`, poi `encrypt --v4 --sign-key chiave.pqsk` di un file di qualche
  GB e `decrypt --verify-key chiave.pqpk --require-signature`. Atteso: memoria costante (Gestione attività) e file
  identico (confronta l'hash con `certutil -hashfile <file> SHA256`).
- [ ] `encrypt --v4 --fido2`, `--anonymize` e `decrypt --restore-name --out-dir`.
- [ ] **Recupero**: `kryptogram recovery new --threshold 2 --shares 3 --print .\quote`, stampa le quote, cancella i
  file, ricostruisci con `recovery combine` copiando a mano 2 quote (prova anche un errore di battitura: deve indicarlo
  e proporre la correzione). Poi `recovery check` (da ripetere **ogni 3 mesi**). Conserva le quote in **tre luoghi
  diversi**, mai fotografate nel cloud.
- [ ] `kryptogram view` su un file di testo e `kryptogram open` su un PDF: alla chiusura la cartella temporanea deve
  sparire.
- [ ] `kryptogram armor` / `dearmor` di una busta: stampa e ricopia a mano una riga per provare la segnalazione degli
  errori; controlla che i glifi si vedano bene in Windows Terminal.

## 5. Web Terminal

Avvia `python -m http.server 8000` nella cartella della repo e apri `http://localhost:8000` (usa `localhost`, non
`127.0.0.1`). La Web Terminal **verifica** le firme ma non le crea.

- [ ] **Chrome/Edge e Firefox sul PC**: cifra e decifra una frase. Atteso: nessun errore CSP in console (F12).
- [ ] **Passphrase con accenti** (KI-26): cifra dal PC con `perché così` (CLI) e apri nella pagina su Chrome/Edge, Firefox e
  Chrome Android; poi al contrario. Atteso: si apre ovunque, senza l'avviso «passphrase non normalizzata».
- [ ] **YubiKey nel browser**: «Registra YubiKey per questo sito» → PIN e tocco → scarica il descrittore →
  `kryptogram fido2 import <file>` → `kryptogram encrypt --fido2` → decifra nella pagina. Atteso: badge «Secondo
  fattore YubiKey verificato».
- [ ] **KRG4 con passphrase nel browser vero**: crea con la CLI `encrypt --v4` (passphrase, salt da 32 byte) e apri il
  file nella pagina su Chrome/Edge e Firefox. Atteso: si apre. È la prova reale della correzione del worker KDF (PR #33),
  finora coperta solo da test jsdom: se compare «salt KDF non valido», annota il messaggio esatto.
- [ ] **Busta KRG4 firmata** creata dalla CLI (`encrypt --v4 --sign-key`), su Chrome/Edge Windows 11 e Chrome Android:
  etichetta **verde** con il `.pqpk` come firmatario atteso, **ambra** senza. Serve https o `localhost`: aprendo da
  `file://` una busta firmata deve dare il messaggio chiaro «WebCrypto non disponibile» (quelle non firmate si aprono).
- [ ] **KRG4 con YubiKey** (`encrypt --v4 --fido2`): si apre nella pagina avvicinando o toccando la chiavetta.
- [ ] **File `.krg` grande** (qualche centinaio di MiB): si apre senza bloccare la pagina; il download ha il nome
  originale (con `--restore-name` lato CLI equivalente). Controlla anche l'aspetto dei nuovi pannelli KRG4.
- [ ] Una busta **per destinatari** (`--to`) nella pagina dà l'errore «apribile solo con la CLI».
- [ ] **Telefono Samsung, Chrome, NFC**: WebAuthn richiede https, quindi pubblica la Web Terminal su un host https
  (es. GitHub Pages: l'rp_id diventa `<utente>.github.io`). Registra lì la chiavetta, importa il descrittore nella CLI,
  cifra con `--fido2` e decifra sul telefono avvicinando la YubiKey all'antenna. Per i file da aprire sul telefono usa
  il profilo `mobile`.
- [ ] Durante Argon2id la pagina resta reattiva; aprendo da `file://` compare la nota gialla del ripiego.
- [ ] I glifi (⊕ ≋ ∿ ⌁ ⟦ ⟧) si vedono senza quadratini.
- [ ] **Header HTTP se pubblichi la pagina su un'origine web** (AUD-15): la CSP e' solo nel `<meta>`, quindi
  `frame-ancestors`, `X-Frame-Options` e `Cross-Origin-*` vanno impostati sul server (esempi nginx/Caddy in
  `docs/MANUALE.md` sez. 8). Verifica con `curl -sI https://<host>/` e con la console (F12, nessun errore CSP). **GitHub
  Pages non permette header personalizzati**: per la protezione completa usa un host che li consente o un proxy davanti.

## 6. Fase C: chiave pubblica e AI cieca

Specifica: `docs/spec-krg4-recipients.md`. Codice già in `main` (PR #10). Su Proxmox l'AI (o lo script) cifra **senza conoscere alcun segreto**: può solo chiudere, mai aprire.

- [ ] **Identità sul PC**: `kryptogram identity new --name pc` (passphrase digitata da te; con `--fido2` anche la
  YubiKey). Conserva una copia del file `.krgid` fuori dal PC.
- [ ] **Chiave pubblica**: `kryptogram identity export --name pc --out pc.krgpub`, copiala sul mini PC Proxmox.
- [ ] **Destinatario di recupero**: `kryptogram identity from-recovery --out recupero.krgpub` (le quote vengono da
  `recovery new`, segreto casuale; le quote di `recovery split --passphrase` sono rifiutate con errore: non usarle qui;
  digitando le quote quando richiesto, oppure `--shares-file` con un file 0600 da cancellare subito).
  Copia anche questo su Proxmox. Esegui il comando su una macchina fidata, poi chiudi il terminale.
- [ ] **Su Proxmox**: `kryptogram encrypt --v4 --to pc.krgpub --to-recovery recupero.krgpub --no-passphrase --in
  FILE --out FILE.krg`. Atteso: «nessun segreto usato».
- [ ] **Sul PC**: `kryptogram decrypt --identity pc --in FILE.krg --out FILE`; poi, come prova di emergenza,
  `kryptogram decrypt --recovery --in FILE.krg --out FILE` con le quote.
- [ ] `kryptogram scan` sulla cartella: le buste mostrano «destinatari: 2; passphrase: no».
- [ ] Prova che una busta alterata di un byte venga rifiutata senza lasciare file in uscita.

### Server MCP «AI cieca» su Proxmox

Guida completa: [docs/mcp.md](./docs/mcp.md).

- [ ] Crea l'utente `krgmcp` senza shell, il venv in `/opt/krg-mcp` e installa dal clone (`pip install '/percorso/clone[mcp]'`).
- [ ] Copia sul server **solo** i `.krgpub` (principale ed eventuale recupero), mai i `.krgid`; scrivi
  `/etc/krg-mcp/mcp.toml`.
- [ ] Sul PC: `kryptogram identity list --full` mostra il `rid` completo (64 esadecimali); mettilo in `mcp.toml` come
  `recipient_rid = "<rid>"` (AUD-14). Prova anche un valore sbagliato: il server deve rifiutare di partire.
- [ ] `python -m kryptogram.mcp_server --config /etc/krg-mcp/mcp.toml --check` stampa le impronte: confrontale con
  `kryptogram identity list` sul PC.
- [ ] Config volutamente sbagliata (chiave inesistente, un `.krgid`, cartella mancante): il server rifiuta di avviarsi.
- [ ] Collega il client MCP: l'AI deve vedere solo `encrypt_file`, `list_files`, `scan`, `verify_file`,
  `public_identity`.
- [ ] Fai cifrare un file di prova nella cartella autorizzata; copia il `.krg` sul PC e aprilo con
  `kryptogram decrypt --identity` (e con `--recovery --shares-file` se hai configurato il recupero).
- [ ] **Giunzioni (junction) NTFS su Windows** (AUD2-7: finora solo simulate): con il server in esecuzione su Windows,
  crea con `mklink /J` una giunzione dentro la cartella autorizzata che punta fuori (es. `C:\Windows`). `scan` e
  `list_files` non devono elencare nulla di ciò che sta dietro la giunzione (né nomi né tipo né dimensione); lo stesso con
  una giunzione a un livello più profondo e con un symlink (se i privilegi lo permettono). Un file normale accanto va
  elencato come prima.
- [ ] Percorsi vietati (`/etc/passwd`, `../`, un symlink verso fuori, un `.krgid`, una destinazione non `.krg`): tutti
  rifiutati con messaggio in italiano, senza percorsi esterni nel testo. Nomi vietati (AUD-12): `x.krgid`, `quota-1.txt`,
  `ms1abc.txt`, `CON.txt`, un nome con `:`; mentre `aliquota.pdf` e `quotazioni.xlsx` si cifrano.
- [ ] Le dimensioni che l'AI vede (`list_files`, `scan`, `encrypt_file`) sono potenze di 2 (minimo 1 KiB) e `scan` non
  mostra la percentuale di glifi (AUD-13).
- [ ] Riprova a cifrare lo stesso file: rifiuta (il file esiste: scegli un altro nome); l'originale resta. Anche con `overwrite=true` extra: busta intatta.
- [ ] Permessi: `krgmcp` legge solo la cartella autorizzata e i `.krgpub`; nessuna porta in ascolto; nei log
  (`journalctl`/stderr) nessun contenuto né percorso.

## 7. Editor

- [ ] **VS Code**: copia `vscode-kryptogram` in `%USERPROFILE%\.vscode\extensions\kryptogram`, riavvia. Cifra e
  decifra una selezione; nessuna cartella `kryptogram-*` rimasta in `%TEMP%`, anche dopo una passphrase errata. In una
  cartella in modalità Restricted con un falso `kryptogram/cli.py`, lo script non deve essere eseguito.
- [ ] **VS Code con passphrase accentata su Windows** (KI-31): cifra una selezione con `perché` dall'estensione, poi apri lo
  stesso file con `kryptogram decrypt` dal terminale. Se è rifiutato, KI-31 è confermato: annota la versione di Python e,
  fino alla correzione, usa nell'estensione passphrase senza accenti.
- [ ] **Obsidian**: copia `obsidian-kryptogram` in `<vault>/.obsidian/plugins/kryptogram/`. I blocchi ```` ```kryptogram ````
  mostrano «offuscamento visivo, non cifratura»; i blocchi ```` ```kryptogram-encrypted ```` mostrano la busta e il
  pulsante «Copia busta», senza mai decifrare.

## 8. GUI e memoria

- [ ] `kryptogram-gui` su Windows: cifra e decifra un file; nessuna passphrase visibile in Gestione attività.
- [ ] `pytest -q -k memory` su Windows: `MemoryLock` riesce o dichiara il limite, senza crash.

## 9. Release firmate (una tantum)

Procedura completa: `docs/RELEASE.md`.

- [ ] Installa liboqs e crea **offline** la chiave di release: `python scripts/release/slhdsa.py keygen --out kg-release`.
  Custodisci la chiave segreta come indicato (cifrata con KryptoGram su una chiavetta USB offline, più una copia di
  recupero) e pubblica l'impronta in README e SECURITY.
- [ ] GitHub: ambiente `pypi` con revisori obbligatori, regola che protegge i tag `v*` (le azioni sono già fissate a SHA
  nei workflow; per aggiornarle a mano vedi `docs/RELEASE.md` sez. 1.6); prova una release su un tag di test.
- [ ] Prima release: **prova `release.yml` su un tag di test** (es. `v0.0.0-test` su un ramo, poi cancellalo) e controlla che il
  job `build` passi con la catena di build tutta a hash (AUD2-4: `pip install --require-hashes` di `requirements-dev.lock` e
  `requirements-release.lock`, `--no-build-isolation`). Il workflow gira solo sui tag e non e' provabile dal cloud: la build
  e' stata provata solo in locale (wheel identica tra due build con `SOURCE_DATE_EPOCH`).
- [ ] PyPI, solo quando vuoi pubblicare: Trusted Publisher per `release.yml` e variabile `KRYPTOGRAM_PUBLISH_PYPI=true`.

## 10. Decisioni e revisione esterna

- [x] Firme ibride ML-DSA-87 + ECDSA P-384; Web Terminal solo in verifica; firme solo Ed25519 segnalate, mai
  rifiutate; chiave pubblica ML-KEM-1024 + P-384 (decisioni del 3 dicembre 2026).
- [ ] Revisione crittografica **indipendente** di KRG4 e della Fase C prima di rendere KRG4 il formato predefinito e
  prima di togliere l'etichetta «Alpha». Il **pacchetto per il revisore è pronto** in
  [`docs/review/`](./docs/review/REVIEW.md) (perimetro, primitive, modello di minaccia, domande, limiti noti). Restano
  da fare, per forza da te:
  - [ ] **Scegliere il revisore** (persona o azienda esterna, con esperienza in crittografia applicata e, se possibile,
    in Python/JavaScript e formati AEAD/KEM ibridi); concordare per iscritto perimetro, durata, costo, riservatezza e
    divulgazione coordinata (proposta in `docs/review/REVIEW.md`, sezione 8). Non condividere passphrase, quote o `.krgid`.
  - [ ] **Confermare con il revisore la finestra di divulgazione di 90 giorni** (le segnalazioni restano private fino a
    una correzione o, al più tardi, 90 giorni dalla consegna del rapporto; risposta del proprietario entro 7 giorni).
  - [ ] **Rileggere** `docs/review/KNOWN_ISSUES.md` (soprattutto la sezione 3, ipotesi da confermare) e decidere se
    correggere prima l'unico punto ancora «da correggere», KI-7 (prima release firmata, vedi sezione 9). KI-5 è
    migliorato (PR #47, limiti residui accettati); KI-2, KI-4, KI-6, KI-11, KI-16, KI-18, KI-19, KI-26 e KI-28 sono già
    corretti in `main`; AUD-10 è corretto in #52. KI-30 e KI-31 sono limiti documentati (KI-31 si prova in locale, vedi sopra).
  - [ ] **Generare il pacchetto** dal commit di `main` che vuoi far esaminare (ramo pulito, CI verde):
    `python scripts/make_review_bundle.py` (oppure `--commit <hash>`, `--out-dir <cartella>`); annota il nome
    `krg-review-<commit>.tar.gz` e lo SHA-256 stampato (viene scritto anche in `dist/<nome>.tar.gz.sha256`; `dist/` non va
    committata, e l'hash non va scritto nei documenti del repository). Il pacchetto contiene solo il commit indicato:
    generalo **dopo** l'unione della PR di allineamento della documentazione (#51): il formato KRG4 è cambiato con
    AUD-10 (#52), quindi un pacchetto più vecchio non va consegnato.
  - [ ] **Inviarlo** al revisore e comunicare l'hash dell'archivio **su un canale diverso** da quello dell'invio.
  - [ ] **Ricevere il rapporto** (canale privato concordato o GitHub Security Advisory), aprire un lavoro dedicato per
    ogni segnalazione (una PR per correzione, vettori di test aggiornati solo con motivazione), chiedere al revisore una
    verifica delle correzioni.
  - [ ] Solo dopo: decidere se rendere KRG4 il formato predefinito e togliere «anteprima»/«Alpha»; pubblicare l'esito
    (anche i limiti) in `SECURITY.md`.
