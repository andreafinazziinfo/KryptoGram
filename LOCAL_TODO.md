# LOCAL_TODO: verifiche da fare in locale

Queste verifiche non si possono eseguire nel cloud (servono VS Code, Obsidian, browser reali, Windows/macOS, GitHub).
Spunta ogni voce solo dopo aver ottenuto il risultato atteso.

## 1. Estensione VS Code (`vscode_nexa_s`)

Prerequisito: `pip install .` dalla radice del repo, poi `kryptogram --help` funziona.

- [ ] **Installazione da cartella**: copia `vscode_nexa_s` in `~/.vscode/extensions/nexa-s` (Windows: `%USERPROFILE%\.vscode\extensions\nexa-s`), riavvia VS Code. Atteso: i comandi "NEXA-S: ..." compaiono nella Command Palette; le impostazioni `nexaS.cliPath`, `nexaS.pythonPath`, `nexaS.profile` sono visibili in Settings.
- [ ] **Cifra/decifra selezione**: apri un file di testo, seleziona una frase, `Ctrl+Alt+E`, inserisci passphrase. Atteso: la selezione diventa una stringa Base64url (inizia con il prefisso NXS3 in base64); poi selezionala, esegui "Decifra Busta Selezionata" con la stessa passphrase: torna il testo originale. Con passphrase errata: errore, testo invariato.
- [ ] **File temporanei spariti**: durante e dopo l'operazione controlla `ls /tmp/nexa-s-*` (Windows: `dir %TEMP%\nexa-s-*`). Atteso: nessuna cartella residua dopo l'operazione, anche dopo un errore (prova con passphrase errata). Nessun file `.nexa_tmp_*` nel workspace.
- [ ] **Workspace non attendibile**: apri una cartella nuova in modalità Restricted, contenente un file `nexa_cli_v2.py` che scrive `PWNED.txt`. Esegui "Cifra Selezione". Atteso: lo script NON viene eseguito (nessun `PWNED.txt`); viene usata solo la CLI installata. Verifica anche che un `.vscode/settings.json` del workspace con `nexaS.cliPath` non venga rispettato (scope `machine`).
- [ ] **CLI assente**: imposta `nexaS.cliPath` su un percorso inesistente. Atteso: errore "CLI KryptoGram non disponibile", selezione NON modificata.
- [ ] **Traslittera**: comando esplicito. Atteso: testo trasformato + avviso "offuscamento visivo, non cifratura".

## 2. Plugin Obsidian (`obsidian_nexa_s`)

- [ ] Copia `obsidian_nexa_s` in `<vault>/.obsidian/plugins/nexa-s-vault/`, abilita il plugin in Impostazioni > Plugin della community. Atteso: caricamento senza errori nella console (`Ctrl+Shift+I`).
- [ ] Nota con blocco ```` ```nexa ```` : viene mostrato con badge "offuscamento visivo, non cifratura".
- [ ] Nota con blocco ```` ```nexa-encrypted ```` contenente una busta prodotta da `kryptogram encrypt`: viene mostrata la busta, il testo di aiuto e il pulsante "Copia busta" copia negli appunti. Atteso: nessuna dicitura "sbloccato"/"decifrato"; il plugin non decifra.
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

## 4. GUI Tkinter (`gui_nexa.py`)

- [ ] **Windows** e **macOS**: `nexa-gui` (o `python gui_nexa.py`). Cifra e decifra un file. Atteso: finestra apre, nessuna passphrase visibile nei log/argv (`ps`/Task Manager), errore mostrato in caso di passphrase errata.
- [ ] Su Linux senza Tk (`ModuleNotFoundError: tkinter`): messaggio chiaro, non un traceback incomprensibile.

## 5. MemoryLock (mlock / VirtualLock)

- [ ] **Windows** e **macOS**: esegui i test (`pytest -q -k memory`) e prova manualmente `MemoryLock`. Atteso: o il lock riesce, o l'esito best effort è dichiarato (nessun crash, nessuna promessa di wipe garantito). Su macOS controlla il limite `ulimit -l`.

## 6. CI su GitHub

- [ ] Fai push del branch e verifica che tutti i job passino: lint, type-check, security, test-matrix (ubuntu/windows/macos x 3.10-3.13), web, interop. Atteso: tutti verdi; se `tests/vectors/generate_vectors.py --check` non esiste, adegua il job `interop`.
- [ ] Settings > Branches: abilita **branch protection** su `main` (PR obbligatoria, review, status checks obbligatori: lint, type-check, security, test-matrix, web, interop).
- [ ] Settings > Code security: abilita **Private vulnerability reporting** (richiesto da `SECURITY.md`), **Dependabot alerts** e **Dependabot security updates**; verifica che `.github/dependabot.yml` generi PR.

## 7. Migrazione dati e segreti

- [ ] **Ri-cifrare i vecchi file** NXS2 e quelli creati dal vecchio Web Terminal:
  `kryptogram decrypt --in vecchio.nexa --out tmp.txt` poi `kryptogram encrypt --in tmp.txt --out nuovo.nxs3`; verifica con una decifratura; elimina in modo sicuro `tmp.txt` e i vecchi file (`shred -u` su Linux; su SSD/cloud la cancellazione sicura non è garantita). Le buste del vecchio Web Terminal (AES-GCM/PBKDF2) non sono leggibili dalla CLI: decifrale con la vecchia versione web prima di rimuoverla.
- [ ] **Ruota i segreti**: se nel `.env` reale o nello storico git sono mai comparsi valori veri (passphrase CycleLab, chiavi OmniRoute/API, pepper), considerali compromessi e sostituiscili. Controlla anche `git log -p -- .env*`.
- [ ] Ricifra con passphrase nuove i dati protetti con quelle passphrase.

## 8. Decisioni aperte

- [ ] **Roadmap PQ**: decidere se serve una modalità a chiave pubblica. Opzioni: `liboqs-python` (binding a liboqs, richiede libreria nativa) oppure `cryptography` con ML-KEM (se la versione installata lo espone). Domanda per il proprietario: ti serve davvero un modo a chiave pubblica (cifrare per un destinatario senza passphrase condivisa)? Se no, resta simmetrico e si evita complessità.
- [ ] **Audit**: commissionare una revisione crittografica indipendente prima di rimuovere "Alpha" o di dichiarare il progetto "sicuro".
