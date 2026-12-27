# Modello di minaccia (sintesi per il revisore)

Questa è una sintesi **coerente con** [`SECURITY.md`](../../SECURITY.md) (sezioni «Modello di minaccia» e «Limiti noti»),
`docs/spec-krg4.md`, `docs/spec-krg4-recipients.md`, `docs/mcp.md` e `docs/spec-recovery.md`. Se trovi una
discrepanza tra questo file e quei documenti o il codice, è una segnalazione utile.

Premessa: KryptoGram è software **Alpha**, mai sottoposto ad audit indipendente. KRG4 è in **anteprima** fino a questa
revisione. Nulla qui è una garanzia: sono le **ipotesi di progetto** da mettere alla prova.

## 1. Contesto d'uso

Un solo utente («il proprietario») cifra i propri file su un PC (Windows 11 o Linux) e li conserva anche in luoghi non
fidati (cloud, chat, dischi rimovibili). Un agente AI o uno script su un server (mini PC Proxmox) può cifrare nuovi file
verso la chiave pubblica del proprietario, senza poterli leggere. Il proprietario si protegge dalla perdita
dell'identità con quote di recupero (Shamir) su carta, in luoghi diversi. Opzionalmente usa una YubiKey come secondo
fattore. Non esistono altri utenti, server centrali, account o condivisione tra persone (i «destinatari» di KRG4 sono
le chiavi pubbliche dello stesso proprietario: PC, riserva, recupero, ed eventualmente chi il proprietario sceglie).

## 2. Risorse da proteggere

| Risorsa | Dove vive | Obiettivo |
| --- | --- | --- |
| Contenuto dei file e dei testi | buste NXS3 / KRG4 | riservatezza e integrità |
| Nome del file originale e metadati (`size`, `ts`, profilo) | dentro il flusso cifrato (KRG4) | riservatezza (la dimensione resta visibile all'ordine di grandezza) |
| Passphrase | testa del proprietario / gestore di password | mai in chiaro su disco, mai nella chat con l'AI |
| Chiave segreta di identità (`.krgid`, 113 byte) | PC del proprietario, cifrata come busta KRG4 | riservatezza |
| Quote di recupero codex32 | carta, in luoghi diversi | meno di K quote non rivelano nulla |
| Chiave di firma composita (`.pqsk`) | PC del proprietario | integrità/autenticità delle buste firmate |
| Chiave di release SLH-DSA | offline, chiavetta cifrata | autenticità degli artefatti pubblicati |
| Credenziali FIDO2 (cred_id, rp_id) | `fido2.json` locale (non segreti) + YubiKey (segreto non estraibile) | secondo fattore |

## 3. Avversari considerati

| Avversario | Capacità assunta | Cosa ci si aspetta |
| --- | --- | --- |
| **A1. Chi ottiene le buste** (provider cloud, chat, disco rubato, backup) | legge e copia i file cifrati, offline, anche per anni; può provare passphrase a forza bruta | nessuna lettura senza passphrase / identità / quote / YubiKey; Argon2id rallenta il brute force |
| **A2. Chi modifica le buste** (cloud o disco compromessi, rete) | altera, tronca, riordina, duplica, sostituisce buste e loro parti | rilevamento (AEAD, `FINAL`, AD legate all'intestazione); nessun file in uscita su errore; nessun oracolo che distingua le cause oltre al minimo inevitabile |
| **A3. Avversario con computer quantistico** («harvest now, decrypt later») | rompe ECDH P-384, ECDSA, Ed25519; Grover sui simmetrici | KRG4 con destinatari: riservatezza finché regge ML-KEM-1024 **o** P-384 (combinatore ibrido); firma ibrida valida solo se reggono entrambe le componenti; NXS3 firmato Ed25519 non è resistente (segnalato) |
| **A4. «AI cieca» malevola o compromessa** (agente, script, server MCP) | usa gli strumenti MCP esposti; scrive nelle cartelle autorizzate; può cifrare, elencare, scandire e verificare; chi la controlla può riempire il disco ma non sovrascrivere un `.krg` esistente (nessun `overwrite` nell'MCP) | non ottiene mai chiaro, passphrase, `.krgid` o quote; non esce dalle cartelle autorizzate; non può cancellare gli originali né sovrascrivere buste |
| **A5. Contenuto malevolo** (busta o file creati dall'avversario, metadati ostili) | sceglie intestazione, TLV, parametri KDF, `meta.name`, JSON, lunghezze | nessun crash, nessun consumo di risorse sproporzionato (limiti KDF, `chunk_size`, TLV, `META_MAX`), nessuna scrittura fuori dalla destinazione (nome file sanificato); una busta KRG4 non può avere due contenuti diversi secondo lo slot usato (`KEY_COMMIT`, AUD-10) |
| **A6. Pagina web / catena di fornitura JS** | altera `web/vendor/` o la pagina servita; CDN | niente CDN, CSP restrittiva, copie vendorizzate con hash verificati da test; ma la sicurezza resta quella dell'origine servita |
| **A7. Chi ruba o legge il `.krgid`** | ha il file di identità cifrato | serve la passphrase (Argon2id) e l'eventuale YubiKey |
| **A8. Furto di una quota o due** | ha J < K quote | nessuna informazione sul segreto |

## 4. Ipotesi di fiducia

Si **assume** che:

1. Le primitive sono sicure e **correttamente implementate** nelle librerie (libsodium, OpenSSL, argon2, hash-wasm,
   `@noble/*`, python-fido2) alle versioni indicate in `PRIMITIVES.md`. La revisione guarda come sono usate.
2. Il **CSPRNG** del sistema (`os.urandom`, `secrets`, `crypto.getRandomValues` / `randombytes_buf`) è buono.
3. Il **PC del proprietario non è compromesso** durante la cifratura/decifratura e l'inserimento delle passphrase.
4. Il proprietario sceglie **passphrase robuste** (esiste `kryptogram passgen`: 7 parole = 91 bit) e **non le scrive
   mai nella chat con l'AI**.
5. La **YubiKey** mantiene il segreto `hmac-secret` e applica PIN e presenza fisica.
6. Le **quote di recupero** sono custodite in luoghi diversi e controllate periodicamente (`kryptogram recovery check`).
7. Il **server MCP** gira con un utente senza privilegi, senza porte in ascolto, con permessi di sistema che limitano le
   cartelle (la `allowlist` del programma è una seconda difesa, non l'unica); chi ha **root sul server** vede i file in
   chiaro durante la cifratura.
8. La **chiave pubblica** del destinatario usata dall'AI è quella giusta (il proprietario confronta le impronte/Sigilli
   con `kryptogram identity list` e `python -m kryptogram.mcp_server --config … --check`). Nessuna PKI.
9. La **chiave pubblica del firmatario atteso** viene ottenuta fuori banda: senza di essa una firma ibrida valida prova
   solo che chi ha firmato possiede *una* chiave, non *quale*.
10. Per le release: la chiave pubblica SLH-DSA è verificata su un canale indipendente dal repository.

## 5. Cosa NON è protetto (dichiarato)

- **Dispositivo compromesso**: malware, keylogger, lettura della RAM, swap, crash dump, estensioni del browser. Annulla
  qualsiasi protezione. L'azzeramento della memoria in Python è **best effort**: si azzerano i `bytearray` posseduti
  da KryptoGram (chiavi segrete di identità, segreto di recupero ricomposto, ingressi concatenati di HKDF, buffer di
  lavoro del chiaro); non si possono azzerare passphrase e quote (`str`), chiavi derivate e DEK (`bytes` richiesti da
  PyNaCl e argon2-cffi), chiavi di firma, blocchi di chiaro e stato interno delle librerie. Elenco completo in
  `SECURITY.md`, «Segreti in memoria» (KI-5).
- **Coercizione** (obbligo di rivelare passphrase o quote): fuori modello; nessuna negazione plausibile.
- **Analisi del traffico e della dimensione**: la dimensione rivela solo l'ordine di grandezza (bucket in NXS3, Padmé in
  KRG4, fino a ~12% di sovraccarico, ~3% per file molto grandi), non è protezione da traffic analysis completa. Il
  formato (`KRG4`/`NXS3` e i flag), la presenza di firma e FIDO2, il numero di destinatari/slot, i parametri KDF e la
  chiave pubblica del firmatario sono **in chiaro** nell'intestazione (nome, timestamp e `size` invece sono cifrati).
- **Forward secrecy**: assente. Chi ottiene la passphrase decifra tutte le buste cifrate con essa; chi ottiene un'identità
  decifra tutte le buste cifrate verso di essa.
- **Autenticità del mittente senza firma**: una busta non firmata non dimostra chi l'ha creata. In particolare ogni
  destinatario (e chiunque conosca la chiave pubblica) può creare buste valide; chi conosce la DEK può riscrivere una
  busta (non c'è firma sul contenuto da parte del mittente senza `--sign-key`).
- **Slot inservibili**: chi crea la busta (anche l'AI cieca) può scrivere uno slot che non si apre. `KEY_COMMIT` esclude
  due contenuti diversi, non garantisce che il recupero funzioni: va provato ogni tanto con `decrypt --recovery`.
- **Forza della passphrase**: Argon2id rallenta l'attacco ma non lo impedisce.
- **Costo di una busta ostile** (KI-27): con una passphrase non normalizzata un'apertura fallita costa fino a **due**
  Argon2id con i parametri della busta (KI-26), mai di più; con passphrase ASCII una sola.
- **YubiKey registrata dopo la cifratura**, o non collegata: non apre quella busta; se si perdono tutte le chiavette con
  slot (e non c'è altro modo di apertura) la busta è irrecuperabile.
- **Alfabeto a glifi, armatura kg32, Sigillo**: solo presentazione, non cifratura (sostituzione monoalfabetica).
- **Tracce su disco**: `view`/`open` non danno garanzie sul disco (la sovrascrittura dei temporanei non è garantita su
  SSD/journaling); l'estensione VS Code passa il testo in un file temporaneo privato; il chiaro di una decifratura
  in streaming è scritto in un `.partial` 0600 prima della verifica del blocco `FINAL`.
- **Web Terminal**: cifratura lato client in JavaScript; la sicurezza dipende dal browser e dall'origine della pagina.
  Non è stata provata in browser reali (solo test jsdom e interoperabilità con i vettori Python). Apre e verifica KRG4,
  ma **non** cifra in KRG4, non firma mai e non apre le buste per destinatari.
- **NXS3 è simmetrico**: nessun KEM; la firma Ed25519 è falsificabile da un computer quantistico.
- **Denial of service locale**: un file ostile può far spendere memoria/tempo entro i limiti dichiarati (Argon2id fino a
  1 GiB, blocchi fino a 16 MiB, ecc.); chi controlla l'AI può riempire il disco.

## 6. Confini di fiducia e flussi

```text
 [Proprietario] --passphrase/PIN/tocco--> [CLI Python] --KRG4/NXS3--> [disco / cloud]  <-- A1, A2, A3
        |                                      ^
        | .krgid (cifrato), quote su carta     | chiavi pubbliche (.krgpub)
        v                                      |
 [Web Terminal: apre/verifica, non firma]   [AI su Proxmox] --MCP (stdio)--> [server MCP: solo cifra/verifica]   <-- A4
```

- Il server MCP possiede **solo chiavi pubbliche** (destinatario, eventuale recupero, eventuale firmatario atteso per la
  verifica). Non ha codice che legga `.krgid`, quote o passphrase; rifiuta di avviarsi se la configurazione punta a un
  `.krgid`.
- Il Web Terminal non ha rete (`connect-src 'none'`), non ha `unsafe-eval` (solo `wasm-unsafe-eval` per il
  WebAssembly di libsodium), usa un Web Worker `'self'` per Argon2id.
- La verifica della firma è **prima** di chiedere segreti e di avviare la KDF (CLI e Web).

## 7. Obiettivi di sicurezza (da verificare)

Un revisore può leggere queste frasi come le «proprietà promesse»; la revisione dice se reggono.

1. **Riservatezza** del contenuto e dei metadati rispetto ad A1/A2 senza il segreto di apertura.
2. **Integrità** dell'intera busta: ogni byte di intestazione, estensioni e flusso influisce sull'esito (troncamento,
   riordino, taglio, estensione, sostituzione di slot, cambio dei parametri KDF).
3. **Nessun output utilizzabile su errore** (nella API di file: scrittura su `.partial` e rinomina solo dopo `FINAL`).
4. **Firma ibrida**: valida solo se entrambe le componenti verificano; verificata prima della KDF; legata a tutto il
   prefisso e all'hash del flusso cifrato; separazione di dominio dalle firme NXS3.
5. **AI cieca**: nessun percorso di codice del server MCP restituisce contenuto, decifra o legge segreti; perimetro dei
   file rispettato (allowlist, symlink, `..`, dispositivi).
6. **Recupero**: da K quote si riapre qualsiasi busta cifrata verso il destinatario di recupero; da meno di K non si
   ricava nulla.
7. **Uniformità degli errori**: l'errore di autenticazione non distingue tra passphrase errata, identità errata e
   busta alterata (`_GENERIC_AUTH`, `_GENERIC_AUTH_RECIPIENTS`), né quale slot ha funzionato.
8. **Robustezza al contenuto ostile**: nessun crash, nessun consumo sproporzionato, nessuna scrittura fuori destinazione.
