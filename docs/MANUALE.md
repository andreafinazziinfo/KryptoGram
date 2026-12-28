# Manuale d'uso di KryptoGram

Manuale pratico per l'uso quotidiano. Stato: **Alpha**, senza audit indipendente; il formato **KRG4** è in anteprima
(vedi [SECURITY.md](../SECURITY.md)). Ogni comando qui sotto esiste davvero: per le opzioni complete usa
`kryptogram <comando> --help` (anche per i sottocomandi, es. `kryptogram recovery check --help`).
Il comando equivale a `python -m kryptogram`.

## Indice

1. [Installazione](#1-installazione)
2. [Primi passi](#2-primi-passi)
3. [Uso quotidiano](#3-uso-quotidiano)
4. [YubiKey](#4-yubikey)
5. [Recupero con quote codex32](#5-recupero-con-quote-codex32)
6. [Identità e cifratura per destinatari (AI cieca)](#6-identità-e-cifratura-per-destinatari-ai-cieca)
7. [Server MCP su Proxmox](#7-server-mcp-su-proxmox)
8. [Web Terminal (PC e telefono)](#8-web-terminal-pc-e-telefono)
9. [Release e verifica delle firme](#9-release-e-verifica-delle-firme)
10. [Cosa NON fare](#10-cosa-non-fare)
11. [Risoluzione dei problemi](#11-risoluzione-dei-problemi)

## Quale formato uso?

| Formato | Quando | Come si crea |
| --- | --- | --- |
| **NXS3** | Predefinito: passphrase (+ YubiKey facoltativa), firma Ed25519 facoltativa | `kryptogram encrypt` |
| **KRG4** (anteprima) | File grandi (a blocchi), nome cifrato, firma ibrida post-quantum, destinatari a chiave pubblica | `kryptogram encrypt --v4` |
| `NXS2`, `NEXA1` | Solo lettura dei file vecchi, per migrarli | `kryptogram decrypt` / `migrate` |
| **kg32** | Solo trascrizione in testo (glifi o ASCII) di buste, chiavi pubbliche e quote: non è cifratura | `kryptogram armor` |

I glifi (`--glyphs`, `transliterate`) sono una notazione visiva e **non proteggono nulla**: la riservatezza viene
sempre dalla cifratura.

## 1. Installazione

Serve Python 3.10 o più recente. Dalla radice del repository (clone di `https://github.com/andreafinazziinfo/KryptoGram`).

### PC Windows 11 Pro

Apri **PowerShell non amministratore** (con i privilegi di amministratore la YubiKey verrebbe usata in modo diverso):

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install ".[yubikey,pq]"
kryptogram --help
```

- Extra `yubikey`: pacchetto `fido2`, serve per `kryptogram fido2 ...` e per `--fido2`.
- Extra `pq`: `cryptography>=48`, serve per KRG4 (firma ibrida, destinatari, `identity`).
- Senza extra funziona solo NXS3 senza YubiKey.
- Le configurazioni (identità, YubiKey registrate, profili KDF) stanno in `%APPDATA%\kryptogram`
  (cartella `identities` per le identità); si sposta con la variabile `KRYPTOGRAM_CONFIG_DIR`.
- Per aggiornare: `git pull`, poi di nuovo `python -m pip install ".[yubikey,pq]"`.

### Mini PC Proxmox (solo server MCP)

Sul server non serve la YubiKey e non va mai copiata un'identità. Installazione completa in
[mcp.md](./mcp.md); in breve, in un venv dedicato dal clone:

```bash
python3 -m venv /opt/krg-mcp/venv
/opt/krg-mcp/venv/bin/pip install '/percorso/del/clone[mcp]'
```

Extra `mcp`: pacchetto `mcp` e `cryptography>=48`.

### Sviluppo (facoltativo)

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
```

Per un ambiente riproducibile usa i lockfile con hash (li usano i job `lint`, `type-check`, `security` e la release; i job di test installano ancora con gli intervalli di `pyproject.toml`): `pip install --require-hashes -r requirements-dev.lock`
(runtime: `requirements.lock`; strumenti di release: `requirements-release.lock`). Dopo aver cambiato `pyproject.toml` si
rigenerano con `scripts/update_locks.sh` (serve `uv`). La CI prova Python 3.10–3.13 su Linux e Windows (bloccanti) e solo
3.10 su macOS (`macos-15`, informativo: non blocca la PR).

## 2. Primi passi

```bash
kryptogram passgen --words 7 --show-glyphs      # passphrase casuale: 7 parole = 91 bit
kryptogram dice --words 7                       # oppure con dadi fisici
kryptogram calibrate --target-seconds 2 --name pc   # facoltativo: profilo Argon2id tarato sul tuo PC
```

Poi una prova completa su un file inutile:

```bash
echo "prova" > prova.txt
kryptogram encrypt --in prova.txt --out prova.nxs3          # chiede la passphrase due volte
kryptogram decrypt --in prova.nxs3 --out prova_ok.txt
```

Le passphrase si digitano **solo nel terminale** (senza eco). Mai da argomenti o variabili d'ambiente.
`--passphrase-stdin` esiste solo per script e automazioni tue: non usarlo con un'AI.

### Passphrase con accenti e caratteri speciali

La stessa lettera `é` può arrivare dalla tastiera in due modi: un carattere solo, oppure `e` più un accento separato. Prima
davano chiavi diverse. Ora KryptoGram **normalizza** la passphrase (Unicode NFC) prima di usarla, nella CLI e nella Web
Terminal:

- i file **nuovi** si aprono da Windows, Android, macOS e browser, comunque sia composto l'accento;
- con una passphrase **senza accenti** (solo ASCII, come quelle di `passgen`) non cambia nulla;
- caratteri davvero diversi restano diversi: la legatura `ﬁ` non è `fi`, le lettere a larghezza piena non sono quelle
  normali;
- i file **vecchi** si aprono ancora: se la forma normalizzata non funziona, KryptoGram prova una volta quella
  originale. In quel caso (e quando sbagli una passphrase di questo tipo) l'attesa raddoppia;
- se vedi l'avviso «**file cifrato con passphrase non normalizzata**», decifra il file e cifralo di nuovo: da quel momento
  si apre ovunque. `migrate` lo fa da solo quando converte un formato vecchio;
- se un file vecchio con accenti non si apre su un dispositivo, prova su quello **dove l'hai creato**: serve la forma
  originale. Non cancellarlo;
- le versioni di KryptoGram precedenti a questa modifica possono non aprire i file nuovi se la passphrase contiene
  caratteri che la normalizzazione cambia: aggiorna tutti i dispositivi.

Consiglio: una passphrase generata con `kryptogram passgen` evita del tutto il problema.

## 3. Uso quotidiano

### Cifrare e decifrare in KRG4

```bash
pip install ".[pq]"                                    # una volta sola, se non l'hai già fatto
kryptogram encrypt --v4 --in archivio.zip --out archivio.krg
kryptogram decrypt --in archivio.krg --out archivio.zip
```

Opzioni utili di `encrypt --v4`: `--anonymize` (nome pubblico casuale; `--out` è una cartella), `--no-name` (non salva il
nome originale), `--chunk-size 1m`, `--armor` (testo Base64url) o `--armor kg32`, `--profile mobile|desktop|<nome>`.
Per riavere il nome originale: `kryptogram decrypt --in ./cartella/3f9a....krg --restore-name --out-dir ./ripristino`.
Durante la decifratura con `--restore-name` il contenuto viene scritto in un file nascosto `.krg4-<16 cifre>.partial`
(0600) nella cartella di uscita e rinominato solo alla fine, dopo la verifica. Se il programma viene interrotto (crash,
chiusura forzata, spegnimento) quel file può restare e contenere testo in chiaro non verificato: la decifratura
successiva nella stessa cartella lo cancella se ha più di un'ora (solo i file con quel nome esatto, file regolari tuoi
con permessi 0600; mai link né file di altri). Puoi anche cancellarlo a mano.
`--force` sovrascrive un file di destinazione esistente, in modo atomico; se la destinazione è un collegamento simbolico viene
sostituito il collegamento, non il file a cui punta.

**Buste KRG4 create con una versione precedente.** Dal dicembre 2026 ogni busta KRG4 contiene un impegno sulla chiave: garantisce
che si apra con lo stesso contenuto per tutti i destinatari. Le buste più vecchie non ce l'hanno e sono rifiutate con
«busta KRG4 senza impegno sulla chiave: ricifra». Per trovarle e aggiornarle:

```bash
kryptogram scan ./cartella                                                  # le vecchie hanno rischio «migrare»
kryptogram decrypt --in vecchio.krg --out archivio.zip --allow-uncommitted   # con --identity o --recovery se serve
kryptogram encrypt --v4 --in archivio.zip --out nuovo.krg                    # stesse opzioni di prima (--to, --fido2...)
```

Le identità (`.krgid`) già create continuano a funzionare, ma **non** usare `decrypt` su di loro: scriverebbe la chiave
segreta in chiaro. Si aggiornano con `identity rewrap` ([sezione 6](#aggiornare-unidentità-creata-con-una-versione-precedente)). I file NXS3 non sono interessati.

### Firma ibrida (KRG4) e firma Ed25519 (NXS3)

```bash
kryptogram keygen --pq --out chiave                    # chiave.pqsk (segreta, 0600) e chiave.pqpk (pubblica)
kryptogram encrypt --v4 --in contratto.pdf --out contratto.krg --sign-key chiave.pqsk
kryptogram decrypt --in contratto.krg --out contratto.pdf --verify-key chiave.pqpk --require-signature
```

La firma ibrida **ML-DSA-87 + ECDSA P-384** è valida solo se verificano entrambe le componenti ed è controllata prima di
derivare la chiave. Per NXS3 (firma Ed25519, non post-quantum):

```bash
kryptogram keygen --out chiave_firma                   # chiave_firma.sk e chiave_firma.pk
kryptogram encrypt --in nota.txt --out nota.nxs3 --sign-key chiave_firma.sk
kryptogram decrypt --in nota.nxs3 --out nota_ok.txt --verify-key chiave_firma.pk --require-signature
```

Una firma presente ma non valida è sempre un errore. Le firme solo Ed25519 sono segnalate come non più sufficienti da sole
(avviso NSA del dicembre 2026), mai rifiutate. Custodisci le chiavi segrete di firma (`.sk`, `.pqsk`) come le passphrase.

### Armatura kg32 e Sigillo

Per stampare o ricopiare a mano una busta, una chiave pubblica o una quota:

```bash
kryptogram armor   --in busta.nxs3 --out busta.kg32 --kind env     # glifi; aggiungi --ascii per testo ASCII
kryptogram dearmor --in busta.kg32 --out busta.nxs3                # indica le righe sbagliate (e, per le prime 3, la correzione)
kryptogram sigil   --pubkey chiave_firma.pk                        # impronta visiva di una chiave Ed25519 (esadecimale)
kryptogram sigil   --in busta.nxs3                                 # sigillo di chi ha firmato una busta NXS3
```

`--kind` vale `env` (busta), `pk` (chiave pubblica), `share` (quota). L'armatura non cifra: la riservatezza resta quella
della busta. Anche `decrypt` accetta direttamente file kg32.

### Scansione dei file (senza passphrase)

```bash
kryptogram scan "$HOME/Documenti"          # PowerShell: kryptogram scan "$HOME\Documents"
kryptogram scan cartella --json
```

Mostra per ogni file formato, rischio (ok / migrare / esposto) e parametri KDF. Un testo protetto solo dai glifi è
**esposto**: leggibile da chiunque. Le buste solo-destinatari mostrano «nessuna KDF (solo destinatari)».

### Migrare i vecchi file

```bash
kryptogram migrate cartella_vecchia --out-dir cartella_nxs3 --reuse-passphrase            # NXS2/NEXA1 -> NXS3
kryptogram migrate cartella_nxs3 --to v4 --out-dir cartella_krg4 --reuse-passphrase       # NXS3 -> KRG4
```

Prima di tutto un **backup** dei file originali e prova su una copia. `migrate` verifica ogni file byte per byte e non
tocca gli originali: aprine a mano qualcuno prima di eliminare i vecchi. Con `--to v4` il testo in chiaro resta solo in RAM (mai su disco)
e il file KRG4 cifrato viene scritto direttamente nella destinazione, senza file a metà se qualcosa va storto. Opzioni: `--profile`, `--sign-key`, `--fido2`,
`--force`. Le buste della vecchissima Web Terminal (AES-GCM/PBKDF2, «NXS2 web») non si migrano: vanno aperte con la
versione precedente del programma.

### Leggere senza lasciare file: `view` e `open`

```bash
kryptogram view appunti.krg                         # mostra il testo nel terminale, nulla su disco
kryptogram open relazione.krg                       # decifra in una cartella temporanea privata e apre l'app predefinita
kryptogram open relazione.krg --app notepad         # con un'app a scelta (--tmpdir sceglie la cartella temporanea)
```

Alla chiusura `open` sovrascrive e rimuove la cartella (su SSD la sovrascrittura non è garantita; su Linux la cartella è
in `/dev/shm`, cioè in RAM). Entrambi accettano `--verify-key` e `--require-signature`. **Non** aprono le buste per
destinatari (`--to`): per quelle serve `decrypt --identity` o `decrypt --recovery` (sezione 6).

### Traslitterazione in glifi

`kryptogram transliterate --text "ciao"` (e `--reverse`) o `encrypt --glyphs` riscrivono in glifi: solo notazione.
La chiave d'alfabeto va passata con `--alphabet-key-file` o `--alphabet-key-prompt`, mai in `--alphabet-key`.

## 4. YubiKey

Con la YubiKey 5C NFC come secondo fattore servono passphrase **e** chiavetta (PIN + tocco). Specifica:
[spec-nxs3-fido2.md](./spec-nxs3-fido2.md).

1. Con **Yubico Authenticator** imposta un PIN FIDO2 (8 o più caratteri). Dopo 8 PIN errati la parte FIDO2 si blocca e il
   reset cancella le credenziali: non provare PIN a caso.
2. Registra la chiave principale e quella di riserva:

   ```bash
   kryptogram fido2 enroll --name principale
   kryptogram fido2 enroll --name riserva
   kryptogram fido2 list
   ```

3. Cifra con **tutte** le chiavi collegate (la CLI chiede di inserirle una alla volta):

   ```bash
   kryptogram encrypt --in nota.txt --out nota.nxs3 --fido2
   kryptogram encrypt --v4 --in nota.txt --out nota.krg --fido2-name principale     # solo alcune
   ```

4. Decifra: la YubiKey viene chiesta in automatico.

   ```bash
   kryptogram decrypt --in nota.nxs3 --out nota_ok.txt
   ```

Limite importante: le chiavi che dovranno aprire il file devono essere collegate **durante la cifratura**. Una chiave
registrata dopo, o non presente in quel momento, non aprirà quella busta; se perdi tutte le chiavi con slot la busta è
irrecuperabile. Per togliere una voce dall'elenco locale: `kryptogram fido2 remove --name NOME`.

Credenziali registrate dal browser (sezione 8): `kryptogram fido2 import descrittore.json [--name NOME]` e
`kryptogram fido2 export --name NOME --out backup.json`. Con un'identità (sezione 6) la YubiKey può proteggere anche il
file `.krgid` (`identity new --name pc --fido2`).

Telefono Samsung: la YubiKey 5C NFC si usa solo dalla Web Terminal su https (sezione 8); la CLI gira sul PC.
Non collegare la YubiKey al server Proxmox.

## 5. Recupero con quote codex32

`recovery` divide un segreto in **K di N** quote (standard codex32, BIP-93): con meno di K quote non si ricava nulla.
Specifica e procedura: [spec-recovery.md](./spec-recovery.md). Consigliato **2 di 3**.

```bash
kryptogram recovery new --threshold 2 --shares 3 --glyphs --print ./quote      # nuovo segreto di recupero + pagine stampabili
kryptogram recovery split -k 2 -n 3 --passphrase                              # divide una passphrase tua (max 61 byte UTF-8)
kryptogram recovery split -k 2 -n 3                                            # divide un segreto esadecimale TUO (avviso + conferma)
kryptogram recovery combine                                                    # ricostruisce dalle quote, solo su terminale
kryptogram recovery check                                                      # controlla le quote senza mostrare il segreto
```

- `--print DIR` scrive una pagina per quota (file 0600): stampala, poi **cancella i file**. Conserva le quote in
  **luoghi fisici diversi**, su carta, mai fotografate né nel cloud, né per e-mail o chat.
- `combine` e `check` chiedono le quote una alla volta (nascoste); con `--shares-file FILE` leggono un file con una quota
  per riga (permessi 0600), da cancellare subito dopo. Se hai sbagliato un carattere, il programma indica la quota e la posizione sospetta («carattere 11 sospetto»),
  ma non ristampa mai la quota né la sua correzione: confronta la posizione con l'originale su carta.
- `check` mostra un'impronta di 8 cifre solo per i segreti casuali di `recovery new`. Per una passphrase non la mostra:
  basterebbe a indovinarla offline. Se ne hai annotata una con una versione precedente, distruggila; se la passphrase non
  è lunga e casuale, cambiala.
- Per il destinatario di recupero (sezione 6) usa `recovery new`: le quote di `split --passphrase` non sono accettate
  da `identity from-recovery`.
- **Prova ogni 3 mesi**: `kryptogram recovery check` con un sottoinsieme diverso di K quote, controllando a vista che ogni
  quota sia leggibile. Annota solo data ed esito. Se una quota è rovinata, genera un nuovo set e distruggi il vecchio.

## 6. Identità e cifratura per destinatari (AI cieca)

Con `--to` si cifra **solo con una chiave pubblica**: chi cifra (anche un'AI) non conosce alcun segreto e non può decifrare.
KEM ibrido **ML-KEM-1024 + ECDH P-384**, KRG4 in anteprima ([spec-krg4-recipients.md](./spec-krg4-recipients.md)).
Richiede l'extra `pq`.

### Sul PC: crea l'identità e la chiave pubblica

```bash
kryptogram identity new --name pc                       # chiede la passphrase; con --fido2 anche la YubiKey
kryptogram identity list                                # nome, rid (SHA3-256, troncato) e se serve la YubiKey
kryptogram identity list --full                         # come sopra, con il rid completo (64 esadecimali)
kryptogram identity export --name pc --out pc.krgpub    # chiave pubblica (--armor per testo kg32)
```

La chiave segreta è il file `pc.krgid` (cifrato, in `<config>\identities`). **Fanne una copia fuori dal PC** e non copiarla
mai su un server.

### Aggiornare un'identità creata con una versione precedente

Se `scan` o `decrypt --identity` segnalano un'identità senza impegno sulla chiave o con passphrase non normalizzata:

```bash
kryptogram identity rewrap --name pc --backup        # chiede la passphrase, che resta la stessa
kryptogram decrypt --in prova.krg --out prova.txt --identity pc      # prova che apra un tuo file
```

- La chiave segreta passa solo dalla memoria, mai in chiaro su disco. Il file nuovo è verificato prima di sostituire il
  vecchio; se qualcosa va storto quello vecchio resta com'era.
- La chiave pubblica e il `rid` **non cambiano**: `.krgpub`, server MCP e file già cifrati restano validi.
- `--backup` tiene il file precedente, sempre cifrato, in `pc.krgid.bak`. Dopo la prova cancellalo e sostituisci anche la
  copia che tieni fuori dal PC.
- Con la YubiKey servono un tocco per aprire e uno per ogni chiavetta: tienile tutte a portata. Se una manca il comando si
  ferma senza modifiche; se l'hai persa, scegli quelle rimaste con `--fido2-name NOME`.
- I parametri Argon2id restano quelli del file; per cambiarli usa `--profile NOME`.

### Destinatario di recupero

```bash
kryptogram identity from-recovery --out recupero.krgpub        # chiede le quote; salva solo la chiave PUBBLICA
```

Il segreto di recupero non viene stampato né salvato. Esegui il comando su una macchina fidata.

Servono le quote di un segreto **casuale** creato con `recovery new`. Le quote di `recovery split --passphrase` sono
**rifiutate** con un errore: dalla chiave pubblica di recupero, che va sul server, si potrebbe indovinare la passphrase
provando parole a tappeto. Quelle quote restano valide per ricordare la passphrase (`recovery combine`).

`recovery split` senza `--passphrase` (segreto esadecimale scritto da te) mostra un **avviso forte** e chiede di
digitare `si` (da stdin non interattivo serve `--accept-user-secret`): un esadecimale «fatto a mano», per esempio l'hash
di una frase o di una password, si indovina offline dalla chiave pubblica di recupero. Usa sempre `recovery new`.

> **Da fare se hai creato la chiave di recupero prima della PR #37** con le quote di `recovery split --passphrase`
> (o con un segreto esadecimale derivato da una frase): quella chiave di recupero è debole. **Ruotala**: crea un nuovo
> segreto con `recovery new`, rigenera la chiave pubblica con `identity from-recovery`, sostituisci il vecchio
> `recupero.krgpub` ovunque (anche sul server MCP) e ricifra i file importanti verso il nuovo destinatario. Le vecchie
> quote servono ancora per aprire i file già creati (`decrypt --recovery`): conservale finché non hai ricifrato tutto.

### Cifrare (anche da un'AI o da Proxmox)

```bash
kryptogram encrypt --v4 --in relazione.docx --out relazione.krg --to pc.krgpub --to-recovery recupero.krgpub --no-passphrase
kryptogram encrypt --v4 --in nota.txt --out nota.krg --to pc.krgpub              # la passphrase apre anche da sola
kryptogram encrypt --v4 --in nota.txt --out nota.krg --to pc.krgpub --psk        # servono identità E passphrase
```

`--psk` **non si combina con `--fido2`**: la YubiKey aprirebbe la busta con la sola passphrase, senza identità, quindi la
CLI rifiuta la combinazione. Scegli `--psk` (identità E passphrase) oppure `--fido2` (passphrase E YubiKey). Le buste
PSK+FIDO2 create con versioni precedenti si aprono ancora con identità e passphrase (la CLI mostra un avviso): ricifrale
senza `--fido2`, perché per loro la richiesta dell'identità non è garantita crittograficamente.

`--to` si può ripetere (fino a 16 destinatari). Con `--no-passphrase` non c'è nessuna KDF e nessun segreto: la busta si apre
solo con un'identità o con il recupero. Nella busta non c'è alcun identificativo del destinatario.

### Decifrare

```bash
kryptogram decrypt --in relazione.krg --out relazione.docx --identity pc
kryptogram decrypt --in relazione.krg --out relazione.docx --recovery --shares-file quote.txt     # emergenza (o senza --shares-file: le chiede)
```

`--identity` si ripete per più identità; `-v` indica con quale slot si è aperta la busta. Gli errori sono uniformi: non
rivelano quale destinatario ha fallito.

## 7. Server MCP su Proxmox

Il server `python -m kryptogram.mcp_server` (comando `kryptogram-mcp`, extra `mcp`) permette a un'AI di **cifrare** file verso
le tue chiavi pubbliche e di elencarli, scansionarli e verificarli, ma **mai decifrare**. Installazione, `mcp.toml`, utente
dedicato, configurazione del client e modello di minaccia: **[mcp.md](./mcp.md)**.

Consigliato: fissa nella configurazione l'impronta del destinatario, così il server non parte se qualcuno sostituisce il
`.krgpub`. Dal PC dove hai creato l'identità: `kryptogram identity list --full` (rid completo, 64 esadecimali) e poi
`recipient_rid = "<rid>"` in `mcp.toml`. Verifica con `--check`.
Se usi anche la chiave di recupero, fissa pure quella: `kryptogram identity from-recovery` (chiede le quote, stampa il `rid`
completo su stderr) e poi `recovery_rid = "<rid>"`. Senza, chi sostituisce `recupero.krgpub` legge ogni nuovo file senza che
te ne accorga; il server avvisa all'avvio se manca.

```bash
python -m kryptogram.mcp_server --config /etc/krg-mcp/mcp.toml --check     # stampa le impronte ed esce
python -m kryptogram.mcp_server --help
```

All'AI le dimensioni arrivano arrotondate alla potenza di 2 per eccesso (minimo 1 KiB) e `scan` non mostra la percentuale
di glifi; una busta `.krg` esistente non viene mai sovrascritta (ne servirebbe un altro nome).

Sul server vanno **solo** i `.krgpub`. Confronta le impronte di `--check` con `kryptogram identity list` sul PC. Il file
cifrato `.krg` lo copi sul PC e lo apri con `decrypt --identity pc` (o col recupero). L'originale in chiaro resta sul server:
rimuovilo tu.

## 8. Web Terminal (PC e telefono)

La pagina [index.html](../index.html) cifra/decifra NXS3 e apre/verifica KRG4 interamente nel browser, senza rete.
Note tecniche: [web/README.md](../web/README.md). **Non ancora provata in browser reali** (solo test automatici).

**PC**: nella cartella del repository esegui `python -m http.server 8000` e apri `http://localhost:8000` (usa `localhost`,
non `127.0.0.1`). Limiti: non firma mai (solo verifica), non cifra in KRG4, non apre le buste per destinatari (solo CLI).

**YubiKey nel browser** (WebAuthn PRF; serve `https` o `http://localhost`):

1. nella pagina premi «Registra YubiKey per questo sito» (PIN + tocco) e scarica il descrittore JSON;
2. sul PC: `kryptogram fido2 import kryptogram-fido2-yubikey-web.json`;
3. cifra con `kryptogram encrypt --in nota.txt --out nota.nxs3 --fido2` (la busta avrà uno slot anche per il browser);
4. decifra nella pagina con passphrase e YubiKey.

Una credenziale vale solo per il sito su cui è registrata (`localhost` e un host https sono due credenziali diverse).

**Telefono Samsung (Chrome, NFC)**: WebAuthn richiede https. Pubblica la Web Terminal su un host https di tua scelta (per
esempio GitHub Pages), registra lì la YubiKey, importa il descrittore nella CLI sul PC, cifra con `--fido2`; sul telefono
apri la pagina e avvicina la YubiKey all'antenna NFC. Per i file da aprire sul telefono usa il profilo `mobile`
(`encrypt --profile mobile`).

### Header HTTP quando la pagina e' servita da un'origine web (AUD-15)

La CSP in `index.html` e' dichiarata in un `<meta http-equiv>`: il browser ne applica la maggior parte, **ma
`frame-ancestors`, `sandbox` e `report-uri` non funzionano via `<meta>`**, e `X-Frame-Options` e i `Cross-Origin-*`
esistono solo come header HTTP. Con `python -m http.server` su `localhost` non serve nulla; se invece pubblichi la
pagina su un'origine web (host https), imposta **sul server** gli header seguenti (la CSP qui riprende quella del
`<meta>`, senza modificarla, e aggiunge `frame-ancestors`):

```
Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
```

`Cross-Origin-Embedder-Policy: require-corp` e' un di piu' facoltativo (la pagina carica solo risorse della propria
origine): attivalo solo dopo averla provata nei browser, perche' un errore lascia la pagina inutilizzabile. Se la
pagina deve poter essere incorniciata da un tuo sito, sostituisci `'none'`/`DENY` con `'self'`/`SAMEORIGIN`.

**nginx** (nel blocco `server` o `location /`; `always` li aggiunge anche alle risposte di errore):

```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" always;
add_header X-Frame-Options "DENY" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "no-referrer" always;
```

**Caddy** (`Caddyfile`):

```caddyfile
example.org {
    root * /srv/kryptogram
    file_server
    header {
        Content-Security-Policy "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        X-Frame-Options "DENY"
        Cross-Origin-Opener-Policy "same-origin"
        Cross-Origin-Resource-Policy "same-origin"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "no-referrer"
    }
}
```

**GitHub Pages: non e' possibile impostare header HTTP personalizzati.** Restano solo la CSP nel `<meta>` (senza
`frame-ancestors`) e nessun `X-Frame-Options`/`Cross-Origin-*`: la pagina potrebbe quindi essere incorniciata da un
altro sito (clickjacking). Se ti serve la protezione completa usa un host che permette gli header (nginx/Caddy su un
tuo server, oppure un host statico con file di header come Cloudflare Pages o Netlify, che usano un file `_headers`),
oppure un proxy davanti a GitHub Pages. Dopo la configurazione verifica con `curl -sI https://<host>/` e con la
console del browser (F12) che non compaiano errori CSP.

## 9. Release e verifica delle firme

Le release hanno attestazioni Sigstore, checksum, SBOM e una firma offline **SLH-DSA-SHA2-256s** su `SHA512SUMS`.
Procedura completa: [RELEASE.md](./RELEASE.md). Da utente:

```bash
gh attestation verify kryptogram-X.Y.Z-py3-none-any.whl --repo andreafinazziinfo/kryptogram
python scripts/release/slhdsa.py verify --pub kg-release.pk SHA512SUMS SHA512SUMS.slhdsa.sig
sha256sum -c SHA256SUMS
```

Controlla che l'impronta della chiave pubblica stampata coincida con quella pubblicata nel README e su un canale
indipendente. Se qualcosa non coincide, **non installare**. La firma richiede liboqs (vedi RELEASE.md); la chiave segreta di
release resta offline e non va mai in CI o su GitHub.

## 10. Cosa NON fare

- **Mai la passphrase (o le quote, o `.krgid`) nella chat con l'AI**, in un messaggio, in un prompt o in un file che l'AI
  può leggere. L'AI cifra, non decifra mai.
- Mai `.krgid` o quote di recupero sul server Proxmox o in una cartella autorizzata al server MCP; sul server solo `.krgpub`.
- Mai la passphrase in argv, variabili d'ambiente o cronologia della shell (`--alphabet-key` e simili sono sconsigliati).
- Mai fotografare le quote nel cloud, inviarle per e-mail/chat o tenerne due nello stesso posto.
- Non considerare i glifi, kg32 o il Sigillo come cifratura. Non affidare seed phrase ai soli glifi.
- Non provare PIN a caso sulla YubiKey (8 errori = blocco). Non perdere tutte le chiavi con slot.
- Non migrare senza backup; non eliminare gli originali prima di aver aperto a mano qualche file nuovo.
- Non usare KRG4 come unica difesa di dati critici (anteprima, senza revisione esterna).
- Passphrase con lettere accentate (KI-26): in cifratura è normalizzata NFC e i file esistenti si aprono ancora, ma una
  passphrase generata con `passgen` (solo parole senza accenti) evita ogni dubbio tra sistemi e tastiere.
- Non lanciare la CLI da un terminale amministratore con la YubiKey; non incollare comandi di cui non capisci le opzioni.
- Non mettere la chiave segreta di release (SLH-DSA) su GitHub o in CI.

## 11. Risoluzione dei problemi

| Sintomo | Causa probabile e rimedio |
| --- | --- |
| `stdin non interattivo: i segreti si leggono solo dal terminale` | Normale: la passphrase si digita nel terminale. Per script tuoi usa `--passphrase-stdin`. |
| `file cifrato con passphrase non normalizzata` | Il file è aperto correttamente. È stato creato da una versione precedente: ricifralo (sezione 2, «Passphrase con accenti»). |
| Una passphrase accentata giusta è rifiutata | File vecchio creato su un altro sistema: aprilo dal dispositivo dove l'hai creato e ricifralo. Con l'estensione VS Code su Windows vedi KI-31 in `docs/review/KNOWN_ISSUES.md`. |
| `Questa busta si apre solo con un'identità o con il recupero` | Busta creata con `--no-passphrase`: usa `decrypt --identity NOME` o `--recovery`; `view`/`open` non la aprono. |
| Errore su KRG4, firma ibrida o `identity` per libreria mancante | Installa l'extra: `python -m pip install ".[pq]"`. |
| `busta KRG4 senza impegno sulla chiave: ricifra` | Busta KRG4 di una versione precedente: aprila con `decrypt --allow-uncommitted` e ricifrala (sezione «Cifrare e decifrare in KRG4»). |
| `scan` dice «identita' senza impegno sulla chiave» | `kryptogram identity rewrap --name NOME` (sezione 6). Non usare `decrypt` sul file `.krgid`. |
| `fido2` non trovato | Installa l'extra: `python -m pip install ".[yubikey]"`. |
| La YubiKey non apre una busta | Non era collegata e registrata durante la cifratura; ricifra con tutte le chiavi collegate. |
| Il file di output esiste già | Aggiungi `--force` (sovrascrive) oppure scegli un altro nome. |
| `migrate` non apre una busta della vecchia Web Terminal | Le buste AES-GCM/PBKDF2 non si migrano: usa la versione precedente (commit `46243a7`) e ricifra. |
| Firma «ambra» nella Web Terminal | Firma valida ma firmatario non verificato, oppure solo Ed25519: indica il firmatario atteso (`.pqpk`). |
| «WebCrypto non disponibile» nella Web Terminal | Apri la pagina da `https` o `http://localhost`, non da `file://`. |
| WebAuthn/YubiKey non funziona nel browser | Serve https o `localhost`; la credenziale vale solo per quel sito. Usa `localhost`, non `127.0.0.1`. |
| `recovery combine` segnala una quota sbagliata | Ricopia la quota: il programma indica quota e posizione sospetta (mai la quota corretta); controlla di usare quote dello stesso set (stesso identificativo). |
| Il server MCP non parte | Esegui `--check`: la configurazione è rifiutata se manca la chiave, punta a un `.krgid`, o una cartella non esiste. Con `recipient_rid` (o `recovery_rid` per il recupero) il server non parte nemmeno se il `.krgpub` caricato ha un `rid` diverso o se il valore non è di 64 esadecimali (usa `identity list --full`, o `identity from-recovery` per il recupero). |
| Su Python 3.10 `mcp.toml` non funziona | Per Python 3.10 la configurazione deve essere `.json` (TOML richiede 3.11+). |
| Altro | Ripeti il comando con `--help`; in caso di dubbio non cancellare gli originali e annota il messaggio esatto. |
