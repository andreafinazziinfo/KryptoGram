# LOCAL_TODO: verifiche da fare in locale

Queste verifiche non si possono eseguire nel cloud (servono VS Code, Obsidian, browser reali, Windows/macOS, GitHub).
Spunta ogni voce solo dopo aver ottenuto il risultato atteso.

## 1. Estensione VS Code (`vscode-kryptogram`)

Prerequisito: `pip install .` dalla radice del repo, poi `kryptogram --help` funziona.

- [ ] **Installazione da cartella**: copia `vscode-kryptogram` in `~/.vscode/extensions/kryptogram` (Windows: `%USERPROFILE%\.vscode\extensions\kryptogram`), riavvia VS Code. Atteso: i comandi "KryptoGram: ..." compaiono nella Command Palette; le impostazioni `kryptogram.cliPath`, `kryptogram.pythonPath`, `kryptogram.profile` sono visibili in Settings.
- [ ] **Cifra/decifra selezione**: apri un file di testo, seleziona una frase, `Ctrl+Alt+E`, inserisci passphrase. Atteso: la selezione diventa una stringa Base64url (inizia con il prefisso NXS3 in base64); poi selezionala, esegui "Decifra Busta Selezionata" con la stessa passphrase: torna il testo originale. Con passphrase errata: errore, testo invariato.
- [ ] **File temporanei spariti**: durante e dopo l'operazione controlla `ls /tmp/kryptogram-*` (Windows: `dir %TEMP%\kryptogram-*`). Atteso: nessuna cartella residua dopo l'operazione, anche dopo un errore (prova con passphrase errata). Nessun file `.kryptogram_tmp_*` nel workspace.
- [ ] **Workspace non attendibile**: apri una cartella nuova in modalità Restricted, contenente un file `kryptogram/cli.py` che scrive `PWNED.txt`. Esegui "Cifra Selezione". Atteso: lo script NON viene eseguito (nessun `PWNED.txt`); viene usata solo la CLI installata. Verifica anche che un `.vscode/settings.json` del workspace con `kryptogram.cliPath` non venga rispettato (scope `machine`).
- [ ] **CLI assente**: imposta `kryptogram.cliPath` su un percorso inesistente. Atteso: errore "CLI KryptoGram non disponibile", selezione NON modificata.
- [ ] **Traslittera**: comando esplicito. Atteso: testo trasformato + avviso "offuscamento visivo, non cifratura".

## 2. Plugin Obsidian (`obsidian-kryptogram`)

- [ ] Copia `obsidian-kryptogram` in `<vault>/.obsidian/plugins/kryptogram/`, abilita il plugin in Impostazioni > Plugin della community. Atteso: caricamento senza errori nella console (`Ctrl+Shift+I`).
- [ ] Nota con blocco ```` ```kryptogram ```` (e, per compatibilità, ```` ```nexa ````): viene mostrato con badge "offuscamento visivo, non cifratura".
- [ ] Nota con blocco ```` ```kryptogram-encrypted ```` contenente una busta prodotta da `kryptogram encrypt`: viene mostrata la busta, il testo di aiuto e il pulsante "Copia busta" copia negli appunti. Atteso: nessuna dicitura "sbloccato"/"decifrato"; il plugin non decifra.
- [ ] Prova anche su Obsidian mobile (`isDesktopOnly: false`): il clipboard API deve funzionare o mostrare l'avviso.

## 3. Web Terminal (browser e mobile)

Prerequisito: checkout di questo branch (contiene `web/` con le librerie già vendorizzate). Prova sia `index.html` aperto come file sia servito: `python -m http.server 8000` e `http://localhost:8000/index.html`.

- [ ] **Chrome, Firefox, Safari (desktop)**: cifra e decifra una frase. Atteso: roundtrip ok, nessun errore CSP in console (F12 > Console, nessun "Refused to ...").
- [ ] **WebAssembly da `file://`**: i browser possono bloccare wasm/fetch da `file://` (soprattutto Chrome). Atteso: o funziona, o compare un messaggio chiaro; in tal caso documenta di usare `python -m http.server`.
- [ ] **Argon2id 256 MiB**: profilo `desktop`, misura tempo e memoria (DevTools > Performance/Memory). Atteso: completa senza crash in tempi accettabili (secondi); se fallisce per memoria, deve mostrare errore esplicito, non un risultato sbagliato.
- [ ] **Mobile (iOS Safari, Android Chrome)**: profilo `mobile` (64 MiB) e `desktop` (256 MiB). Atteso: `mobile` funziona; annota se `desktop` fallisce o rallenta molto.
- [ ] **Interoperabilità**: cifra nel Web e decifra con `kryptogram decrypt`, e viceversa. Atteso: testo identico in entrambe le direzioni; busta firmata verificata dall'altra parte.
- [ ] Nessun indicatore "PQC" né firma simulata nell'interfaccia.
- [ ] **Font e glifi**: i web font esterni sono stati rimossi per la CSP. Atteso: i glifi (⊕ ≋ ∿ ⌁ ⟦ ⟧) si vedono senza quadratini su tutti i browser; se mancano, valutare un font locale in `web/vendor/`.
- [ ] **Alfabeto con chiave**: usa `crypto.subtle`, disponibile solo in contesto sicuro (https o `localhost`, non `file://`). Atteso: funziona via `http://localhost:8000`; da `file://` mostra un errore chiaro.
- [ ] **Firma nel browser**: genera una chiave, cifra firmando, incolla la chiave pubblica come firmatario atteso e decifra. Atteso: badge verde con fingerprint; con una chiave diversa, errore. Senza firmatario atteso: badge ambra "firmatario NON verificato".
- [ ] **Blocco UI**: Argon2id gira sul thread principale; con profilo `desktop` la pagina si blocca qualche secondo. Valutare se spostarlo in un Web Worker.

## 4. GUI Tkinter (`kryptogram/gui.py`)

- [ ] **Windows** e **macOS**: `kryptogram-gui` (o `python -m kryptogram.gui`). Cifra e decifra un file. Atteso: finestra apre, nessuna passphrase visibile nei log/argv (`ps`/Task Manager), errore mostrato in caso di passphrase errata.
- [ ] Su Linux senza Tk (`ModuleNotFoundError: tkinter`): messaggio chiaro, non un traceback incomprensibile.

## 5. MemoryLock (mlock / VirtualLock)

- [ ] **Windows** e **macOS**: esegui i test (`pytest -q -k memory`) e prova manualmente `MemoryLock`. Atteso: o il lock riesce, o l'esito best effort è dichiarato (nessun crash, nessuna promessa di wipe garantito). Su macOS controlla il limite `ulimit -l`.

## 6. CI su GitHub

- [ ] Fai push del branch e verifica che tutti i job passino: lint, type-check, security, test-matrix (ubuntu/windows/macos x 3.10-3.13), web, interop. Atteso: tutti verdi; se `tests/vectors/generate_vectors.py --check` non esiste, adegua il job `interop`.
- [ ] Settings > Branches: abilita **branch protection** su `main` (PR obbligatoria, review, status checks obbligatori: lint, type-check, security, test-matrix, web, interop).
- [ ] Settings > Code security: abilita **Private vulnerability reporting** (richiesto da `SECURITY.md`), **Dependabot alerts** e **Dependabot security updates**; verifica che `.github/dependabot.yml` generi PR.

## 7. Migrazione dati e segreti

- [ ] **Ri-cifrare i vecchi file** NXS2 e quelli creati dal vecchio Web Terminal:
  `kryptogram decrypt --in vecchio.enc --out tmp.txt` poi `kryptogram encrypt --in tmp.txt --out nuovo.nxs3`; verifica con una decifratura; elimina in modo sicuro `tmp.txt` e i vecchi file (`shred -u` su Linux; su SSD/cloud la cancellazione sicura non è garantita). Le buste del vecchio Web Terminal (AES-GCM/PBKDF2) non sono leggibili dalla CLI: decifrale con la vecchia versione web prima di rimuoverla.
- [ ] **Ruota i segreti**: se nel `.env` reale o nello storico git sono mai comparsi valori veri (passphrase CycleLab, chiavi OmniRoute/API, pepper), considerali compromessi e sostituiscili. Controlla anche `git log -p -- .env*`.
- [ ] Ricifra con passphrase nuove i dati protetti con quelle passphrase.

## 8. YubiKey 5C NFC (secondo fattore FIDO2)

Codice e test automatici passano con una chiavetta simulata; **quanto segue si può verificare solo con la YubiKey reale**.
Prerequisito: branch `feature/yubikey-fido2`. Specifica: `docs/spec-nxs3-fido2.md`.

### Windows 11 Pro (desktop)

- [ ] **Terminale NON amministratore** (PowerShell normale, non "Esegui come amministratore"): con i privilegi di
  admin la CLI userebbe l'accesso HID diretto invece dell'API WebAuthn di Windows. Su Windows non serve nessuna
  regola udev.
- [ ] Installa: `pip install ".[yubikey]"` dalla radice del repo, poi `kryptogram --help` e `kryptogram fido2 list`
  (atteso: "Nessuna YubiKey registrata.").
- [ ] **Firmware**: apri Yubico Authenticator, collega la chiave, verifica il firmware. Per PRF/hmac-secret serve
  una YubiKey 5 (firmware >= 5.2): la 5C NFC e' ok. Annota la versione.
- [ ] **PIN FIDO2**: in Yubico Authenticator > Passkeys/FIDO2 imposta un PIN se non c'e' (minimo 4 caratteri, meglio 8+).
  Annota dove tieni il PIN. Attenzione: dopo **8 PIN errati** la parte FIDO2 si blocca e serve il reset (cancella le
  credenziali, quindi le buste restano illeggibili); dopo 3 errori consecutivi serve scollegare e ricollegare la chiave.
  **Non provare PIN a caso**: la CLI non ripete mai il tentativo da sola.
- [ ] **Registra la principale**: `kryptogram fido2 enroll --name principale`. Atteso: finestra di Windows Security
  (PIN, poi tocco). La CLI stampa "YubiKey 'principale' registrata". Se compare "non supporta PRF", annota il firmware.
- [ ] **Registra la riserva** (seconda YubiKey, se ne hai una): `kryptogram fido2 enroll --name riserva`.
  Con una sola porta USB-C: registra una chiave alla volta, scambiandole quando richiesto.
- [ ] `kryptogram fido2 list`: atteso elenco con entrambi i nomi (file `%APPDATA%\kryptogram\fido2.json`, senza segreti).
- [ ] **Cifra con entrambe**: `kryptogram encrypt --in prova.txt --out prova.nxs3 --fido2`. Atteso: per ogni chiave
  prompt "Inserisci la YubiKey 'NOME' e premi Invio (s = salta)": collega la chiave A, Invio, PIN + tocco; poi
  scambia con la B e ripeti. Atteso a fine comando: "2 slot YubiKey". Se salti la riserva la CLI avvisa che
  **non potra' aprire** quella busta.
- [ ] **Decifra**: `kryptogram decrypt --in prova.nxs3 --out prova_out.txt` con la sola chiave A, poi con la sola
  chiave B. Atteso: passphrase + PIN + tocco, testo identico, "YubiKey verificata".
- [ ] **Casi negativi**: (1) passphrase errata + chiave giusta -> "Autenticazione fallita"; (2) nessuna chiave collegata
  -> errore "nessuna chiavetta..." / operazione annullata dopo il timeout (90 s); (3) un'altra YubiKey non registrata
  -> errore, nessun traceback; (4) tocco non dato -> annullata. In nessun caso devono comparire PIN o chiavi nell'output.
- [ ] **PIN errato (una sola volta!)**: atteso "PIN errato (attenzione: ogni errore riduce i tentativi residui...)".
  Controlla i tentativi residui in Yubico Authenticator prima di proseguire.
- [ ] Prova anche con terminale amministratore: deve funzionare (via HID) oppure dare un errore chiaro; annota l'esito.

### Proxmox mini PC (Linux)

- Raccomandazione: **non usare la YubiKey sul server**. I server non dovrebbero richiedere un tocco umano; in una fase
  successiva (modalita' a chiave pubblica, "Fase C") i server cifreranno soltanto con chiavi pubbliche e la YubiKey
  servira' solo sul desktop per decifrare.
- Se vuoi comunque provarla (es. dopo aver passato la chiave a una VM): `pip install ".[yubikey]"` in un venv; servono i
  permessi su `/dev/hidraw*`: installa le regole udev di Yubico (`libfido2`/`yubikey-manager` forniscono
  `70-u2f.rules` / `69-yubikey.rules`) oppure aggiungi l'utente al gruppo con accesso hidraw; poi scollega e ricollega.
  Atteso: `kryptogram fido2 enroll --name server-test` chiede PIN su terminale e tocco; senza permessi la CLI
  segnala "controlla le regole udev / i permessi su /dev/hidraw".
- Le credenziali sono legate a `rp_id` (`kryptogram.local`) e all'ID della chiave, non alla macchina: una busta creata
  su Windows si apre su Linux con la stessa chiave e lo stesso `rp_id`.

### Samsung Android
- [ ] **PC, Chrome o Edge su `http://localhost:8000`** (avvia `python -m http.server 8000` nella cartella della repo; usa `localhost`, non `127.0.0.1`): «Registra YubiKey per questo sito» → PIN e tocco → scarica il descrittore → `kryptogram fido2 import <file>` → `kryptogram encrypt --fido2` con la chiavetta collegata → incolla la busta nella pagina e decifra. Atteso: badge «Secondo fattore YubiKey verificato» e testo in chiaro. Senza chiavetta: messaggio «Operazione annullata o scaduta». Busta senza slot per `localhost`: messaggio «nessuno slot YubiKey per questo sito».
- [ ] **Telefono Samsung, Chrome, NFC**: WebAuthn richiede https, quindi pubblica la Web Terminal su un host https (es. GitHub Pages: l'rp_id diventa `<utente>.github.io`). Ripeti la registrazione su quell'host, importa il descrittore nella CLI, cifra con `--fido2`, poi sul telefono decifra avvicinando la YubiKey all'antenna NFC. Con il profilo `desktop` (256 MiB) il telefono può esaurire la memoria: per i file da aprire in mobilità usa il profilo `mobile`.
- [ ] Durante Argon2id la pagina resta reattiva (Web Worker attivo); aprendo da `file://` compare invece la nota gialla sul thread principale.

## 9. Nuovi strumenti (scan, migrate, passgen, calibrate, armatura)

- [ ] `kryptogram scan` sulle tue cartelle reali su Windows 11. Atteso: ogni file con formato e rischio; i testi solo in glifi segnati come **esposto**.
- [ ] `kryptogram migrate --out-dir ...` su una copia dei vecchi file NXS2/NEXA1. Atteso: file `.nxs3` nuovi, verifica superata, originali intatti. Elimina i vecchi solo dopo aver aperto qualche file nuovo a mano.
- [ ] Terminale interattivo: `kryptogram encrypt` chiede la passphrase due volte senza mostrarla. `echo pw | kryptogram decrypt ...` deve fallire senza `--passphrase-stdin` e funzionare con il flag.
- [ ] `kryptogram calibrate` sul PC (e, quando ci sarà, sul telefono): annota memoria e iterazioni scelte.
- [ ] Estensione VS Code e GUI Tkinter dopo l'aggiunta di `--passphrase-stdin`: cifra e decifra una selezione/un file.
- [ ] `kryptogram armor --kind env` e `dearmor` di una busta reale; stampa e ricopia a mano una riga per provare la segnalazione degli errori. Verifica che i glifi si vedano bene nel font del tuo terminale (Windows Terminal).
- [ ] `pip install .` in un ambiente pulito: `kryptogram passgen` deve funzionare (la lista di parole va in `<venv>/share/kryptogram`).

## 10. Formato KRG4, recupero, visione sicura e release

- [ ] `kryptogram keygen --pq`, poi `encrypt --v4 --sign-key` di un file grande (qualche GB) e `decrypt --verify-key --require-signature`: memoria costante (Gestione attività di Windows) e file identico (confronta l'hash).
- [ ] `encrypt --v4 --fido2` con la YubiKey e decifratura; `--anonymize` e `decrypt --restore-name --out-dir`.
- [ ] `kryptogram recovery new --threshold 2 --shares 3 --print ./quote`: stampa le quote, cancella i file, ricostruisci con `recovery combine` copiando a mano 2 quote (prova anche un errore di battitura: deve indicarlo e proporre la correzione).
- [ ] `kryptogram view` su un file di testo e `kryptogram open` su un PDF o un documento: alla chiusura la cartella temporanea deve sparire.
- [ ] **Release** (una tantum, offline): installa liboqs, `python scripts/release/slhdsa.py keygen --out kg-release`, custodisci la chiave segreta come in `docs/RELEASE.md`, pubblica l'impronta in README e SECURITY.
- [ ] GitHub: ambiente `pypi` con revisori obbligatori, regola che protegge i tag `v*`, permessi Actions in sola lettura; fissa le azioni a SHA (`gh api repos/<owner>/<azione>/commits/<tag> --jq .sha`); prova una release su un tag di test.
- [ ] PyPI (solo quando vuoi pubblicare): Trusted Publisher per `release.yml` e variabile `KRYPTOGRAM_PUBLISH_PYPI=true`.

## 11. Decisioni aperte

- [x] **Roadmap PQ** (decisa il 3 dicembre 2026): firma ibrida ML-DSA-87 + ECDSA P-384; la Web Terminal solo verifica; i file firmati solo Ed25519 restano leggibili e vengono segnalati, mai rifiutati. Modalità a chiave pubblica ML-KEM-1024 + P-384 con `cryptography >= 47` (Fase C del piano).
- [ ] **Audit**: commissionare una revisione crittografica indipendente prima di rimuovere "Alpha" o di dichiarare il progetto "sicuro".
