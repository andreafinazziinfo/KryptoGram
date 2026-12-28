# Politica di sicurezza

## Stato

KryptoGram e' software **Alpha**, non sottoposto ad audit crittografico indipendente. Non usarlo come unica
protezione per dati la cui perdita o divulgazione avrebbe conseguenze gravi. Il formato **KRG4** (e con esso la firma
ibrida, i destinatari a chiave pubblica e il server MCP) e' **in anteprima** fino a una revisione esterna indipendente;
NXS3 resta il formato predefinito.

## Versioni supportate

| Versione | Supporto |
| --- | --- |
| 1.1.x e ramo `main` (NXS3, KRG4 in anteprima) | Correzioni di sicurezza |
| 1.0.x (NXS2 / Web NXS2) | Non supportata: contiene vulnerabilita' note, migrare a NXS3 (solo lettura legacy in Python) |

## Segnalare una vulnerabilita'

Non aprire una issue pubblica. Usa le **GitHub Security Advisories** del repository
(scheda *Security* > *Report a vulnerability*). Indica versione, passi per riprodurre e impatto. Si punta a una
prima risposta entro 7 giorni.

## Verifica delle release

Le release sono firmate offline con SLH-DSA-SHA2-256s (FIPS 205) e attestate con Sigstore; procedura in
`docs/RELEASE.md`. L'impronta della chiave pubblica di release va verificata anche su un canale indipendente dal
repository. Se la chiave di release venisse compromessa o sostituita, lo annunceremo qui.

L'attestazione Sigstore va verificata vincolando tag e workflow, non solo il repository:

```bash
gh attestation verify kryptogram-X.Y.Z-py3-none-any.whl --repo andreafinazziinfo/KryptoGram \
    --source-ref refs/tags/vX.Y.Z \
    --signer-workflow andreafinazziinfo/KryptoGram/.github/workflows/release.yml
```

### Catena di fornitura

- Le GitHub Actions sono fissate per SHA di commit; le dipendenze Python di release e CI di sicurezza sono installate
  da lockfile con hash (`requirements*.lock`, `pip install --require-hashes`); `pip-audit` controlla anche
  `cryptography`, `fido2`, `mcp` e le dipendenze transitive. Dettagli: `docs/RELEASE.md`, sezione 1.6.
- **Da fare a mano su GitHub** (impostazioni non modificabili dal codice; elenco in `LOCAL_TODO.md`, sezioni 1 e 9):
  protezione del ramo `main`, regola sui tag `v*`, ambiente `pypi` con revisore obbligatorio, Dependabot alerts.

## Revisione esterna

KRG4 resta in anteprima finche' non e' stato sottoposto a una revisione crittografica **esterna e indipendente**. Il
pacchetto per il revisore e' pronto: [`docs/review/REVIEW.md`](./docs/review/REVIEW.md) (punto d'ingresso, perimetro, come
ottenere e verificare il codice e far girare i test), con `PRIMITIVES.md`, `THREAT_MODEL.md`, `QUESTIONS.md` e
`KNOWN_ISSUES.md` nella stessa cartella. L'archivio riproducibile si crea con `python scripts/make_review_bundle.py`.
La revisione non e' ancora stata fatta: nessun giudizio di sicurezza e' implicito in quei documenti. Un audit interno
indipendente, fatto da un agente AI a dicembre 2026 (`docs/review/AUDIT_2026-12.md`), ha prodotto correzioni gia' unite
ma **non sostituisce** la revisione umana esterna.

## Modello di minaccia

Formati e primitive (specifiche: `docs/spec-nxs3.md`, `docs/spec-krg4.md`, `docs/spec-krg4-recipients.md`):

| Formato | Protezione | Parte asimmetrica |
| --- | --- | --- |
| NXS3 (predefinito) | Argon2id + XChaCha20-Poly1305 con l'intero header come AAD; secondo fattore YubiKey (FIDO2 PRF) opzionale | Solo firma **Ed25519** opzionale: non e' post-quantum, e' segnalata come non piu' sufficiente da sola (mai rifiutata) |
| KRG4 (anteprima) | Cifratura a blocchi, padding Padme, nome e metadati cifrati, HKDF-SHA-512; stessa KDF e stesso secondo fattore di NXS3 | Firma ibrida **ML-DSA-87 + ECDSA P-384** (valida solo se verificano entrambe, controllata prima della derivazione della chiave) |
| KRG4 con destinatari (anteprima) | La chiave del file e' avvolta per ogni destinatario (1-16, nessun identificativo nella busta) | KEM ibrido **ML-KEM-1024 + ECDH P-384**; con `--psk` serve anche la passphrase (`--psk` con `--fido2` e' rifiutato); senza `--no-passphrase` anche la passphrase apre la busta |

Cosa si assume e cosa si vuole impedire:

- **Attaccante che ottiene le buste** (cloud, chat, disco rubato): senza passphrase, YubiKey, identita' o quote non
  legge nulla; Argon2id rallenta il brute force ma non lo rende impossibile. Con KRG4 a destinatari la riservatezza non
  dipende da una passphrase e resiste a un attaccante quantistico finche' regge almeno uno tra ML-KEM-1024 e P-384.
- **AI cieca** (agente AI, script o server MCP su Proxmox): puo' solo **cifrare** verso la chiave pubblica
  (`encrypt --v4 --to ... --no-passphrase`). Non possiede ne' legge `.krgid`, quote o passphrase, e non espone alcuno
  strumento che decifri o restituisca contenuti (`docs/mcp.md`). Le passphrase non vanno mai scritte nella chat con
  l'AI. Chi controlla l'AI puo' pero' riempire il disco, creare nuove buste, ma non sostituire un `.krg` esistente
  (l'MCP non ha alcun parametro `overwrite`: AUD-1/KI-11 corretto): permessi e backup sono la difesa. Chi ha root sul server vede i file in chiaro durante la
  cifratura. All'AI non si danno lunghezze esatte (dimensioni arrotondate alla potenza di 2, nessuna percentuale di
  glifi), i nomi dei file sono filtrati con un confronto normalizzato (anche contro `:` e nomi riservati di Windows) e
  nella configurazione si puo' fissare l'impronta del destinatario (`recipient_rid`, `identity list --full`): senza di
  essa, chi puo' sostituire il `.krgpub` sul server reindirizza la cifratura (AUD-12, AUD-13, AUD-14; `docs/mcp.md`).
- **Perdita dell'identita'**: il segreto di recupero codex32 (quote Shamir K di N) e' un destinatario derivato in modo
  deterministico; con meno di K quote non si ricava nulla. Le quote vanno conservate su carta, in luoghi diversi, e
  controllate ogni 3 mesi (`kryptogram recovery check`). La derivazione del destinatario di recupero non ha KDF lenta:
  serve un segreto casuale (`recovery new`). `identity from-recovery` rifiuta le quote di `recovery split --passphrase`,
  perche' la chiave pubblica di recupero sul server permetterebbe di indovinare la passphrase offline. `recovery split`
  con un segreto esadecimale fornito dall'utente avvisa e chiede conferma (`--accept-user-secret` da stdin): un hex
  derivato da una frase ha lo stesso problema. **Chi ha creato la chiave di recupero prima della PR #37 da una
  cornice-passphrase (`recovery split --passphrase`) o da un hex derivato da una frase deve ruotarla** (`recovery new`,
  nuovo `identity from-recovery`, sostituire `recupero.krgpub` anche sul server MCP, ricifrare); procedura in
  `docs/MANUALE.md`. Una KDF lenta per il destinatario di recupero e' lavoro futuro (cambierebbe il formato).
- **Fuori modello**: dispositivo compromesso (malware, keylogger, memoria), coercizione, analisi del traffico oltre
  l'ordine di grandezza della dimensione.

## Ganci di test

`KRYPTOGRAM_TEST_FAST_KDF=1` (Argon2id ridotto) e `KRYPTOGRAM_TEST_FAKE_FIDO2=1` (YubiKey simulata con seme pubblico)
esistono solo per i test. Funzionano soltanto se e' impostata anche `KRYPTOGRAM_ALLOW_TEST_HOOKS=1`; se uno di essi e'
impostato senza consenso, la CLI si rifiuta di proseguire (errore, exit code diverso da 0): nessuna cifratura debole
o FIDO2 finto in silenzio. Non impostare mai queste variabili per dati reali.

## Segreti in memoria: cosa si azzera e cosa no

Un oggetto `bytes`/`str` di Python e' immutabile: KryptoGram puo' solo smettere di usarlo. CPython di norma ne libera
subito la memoria, ma **non la cancella**: il contenuto resta finche' non viene sovrascritto, e puo' finire in swap o in
un crash dump. Si azzerano solo i `bytearray` posseduti da KryptoGram.

**Azzerati dopo l'uso, anche in caso di errore:**

- la chiave segreta di identita' (`RecipientSecretKey`): dalla CLI alla fine della decifratura, in `identity new` prima
  di cifrarla, in `identity from-recovery` appena ricavata la chiave pubblica. Chi usa l'API Python deve chiamare
  `wipe()` (o usare `with`);
- la sua codifica in chiaro durante `identity new` e `identity rewrap` e il buffer in cui viene decifrato il file `.krgid`;
- il segreto di recupero ricomposto dalle quote, nella copia `bytearray` tenuta dalla CLI;
- il materiale concatenato in ingresso a HKDF per slot YubiKey e destinatari;
- la copia di lavoro del chiaro nella migrazione a KRG4, il buffer dei blocchi in cifratura KRG4 e quello dei metadati in
  decifratura; il chiaro parziale di `unpack_krg4` se la decifratura fallisce.

**Non azzerabili (limite accettato):**

- passphrase, PIN della YubiKey e quote digitate: `getpass` e `stdin` restituiscono `str`; `argon2-cffi` accetta solo
  `bytes`, quindi serve anche la copia UTF-8 (due, normalizzata e grezza, durante un'apertura);
- chiave da Argon2id, DEK, chiavi di slot e chiave del contenuto: `argon2-cffi`, `hashlib`/`hmac` e `os.urandom` le
  restituiscono come `bytes`, e PyNaCl accetta solo `bytes`. In KRG4 i riferimenti sono rilasciati prima di elaborare i
  blocchi, ma **rilasciato non vuol dire azzerato**; una seconda copia `bytearray` non eliminerebbe l'originale;
- il chiaro: i blocchi passati a PyNaCl e quelli che restituisce, il contenuto intero in NXS3/NXS2/NEXA1 (anche nella
  migrazione), i metadati come `str` e il risultato restituito a chi chiama;
- le chiavi di firma (Ed25519 e composita ML-DSA-87 + P-384): campi `bytes` dell'API pubblica, lette da file esadecimali;
- gli oggetti interni di libsodium, OpenSSL e PyNaCl (lo stato di `secretstream` contiene la chiave), gli scalari P-384
  convertiti in `int`, il segreto prodotto da `recovery` e le copie fatte dal sistema operativo.

Conseguenza: chi puo' leggere la memoria del processo o un suo dump va considerato in grado di ottenere i segreti in uso.

## Limiti noti

- Azzeramento della memoria **best effort** (KI-5): Python non puo' azzerare la memoria in modo affidabile. Dettaglio in
  «Segreti in memoria» qui sopra. `MemoryLock` e' best effort.
- La **Web Terminal non e' stata provata in browser reali** (solo test automatici con jsdom e interoperabilita' con i
  vettori Python): le prove su Chrome/Edge/Firefox, su telefono e con YubiKey reale sono in `LOCAL_TODO.md`. Apre e
  verifica KRG4 ma non cifra in KRG4, non firma mai e non apre le buste per destinatari.
- **KRG4 e' in anteprima** fino a revisione esterna indipendente: non e' ancora il formato predefinito.
- NXS3 e' simmetrico: nessun KEM; la sua firma Ed25519 e' falsificabile da un computer quantistico. Per Grover la
  sicurezza simmetrica a 256 bit scende a ~128, comunque ampia.
- Nessuna forward secrecy: chi ottiene la passphrase decifra tutte le buste cifrate con essa.
- La sicurezza dipende dalla forza della passphrase: Argon2id rallenta il brute force ma non lo impedisce.
- Passphrase con caratteri non ASCII (KI-26, KI-30): in cifratura e' sempre normalizzata NFC. In apertura, se
  l'autenticazione fallisce e la forma digitata e' diversa da quella normalizzata, si prova anche quella, **una volta
  sola**: al massimo una Argon2id in piu', mai prima dei controlli di firma e policy. Un file vecchio cifrato con una forma
  non normalizzata si apre solo digitando la stessa forma. NFC unisce solo le
  scritture equivalenti dello stesso carattere: `ﬁ` e `fi`, o larghezza piena e normale, restano passphrase diverse.
- L'alfabeto a glifi (anche con chiave) e' una sostituzione monoalfabetica: **non e' cifratura** e si rompe con
  l'analisi delle frequenze. Non affidarvi alcuna riservatezza. Anche l'armatura kg32 e il Sigillo sono solo presentazione.
- La dimensione del file rivela solo l'ordine di grandezza (padding a bucket in NXS3, Padme in KRG4), non e' protezione
  da traffic analysis completa.
- Una YubiKey registrata dopo la cifratura, o non collegata in quel momento, non apre quella busta; se si perdono tutte
  le chiavi con slot e non c'e' altro modo di aprire (passphrase non basta), la busta e' irrecuperabile.
- Un endpoint compromesso (malware, keylogger) annulla qualsiasi protezione.
- La Web Terminal e' cifratura lato client in JavaScript: la sicurezza dipende dal browser e dall'origine della pagina.
  La CSP e' solo in un `<meta>` (`frame-ancestors`, `X-Frame-Options` e i `Cross-Origin-*` non si possono impostare
  cosi'): se la pagina e' servita da un'origine web, imposta gli header HTTP come in `docs/MANUALE.md` (sez. 8, «Header
  HTTP»; esempi nginx/Caddy). **GitHub Pages non permette header personalizzati** (AUD-15).
- Estensione VS Code: il testo in chiaro transita brevemente in un file temporaneo privato in `os.tmpdir()`.
- Il plugin Obsidian non esegue crittografia.
- `open` e `view` non danno garanzie sul disco: la sovrascrittura dei temporanei non e' garantita su SSD.
- Le buste KRG4 **PSK+FIDO2** create prima del divieto (AUD-4) si aprono ancora, solo con identita' E passphrase, ma
  per loro il requisito dell'identita' non e' crittografico: un decifratore diverso le apre con passphrase + YubiKey.
  La CLI avvisa; ricifrarle senza `--fido2`.
- Le buste KRG4 senza impegno sulla chiave (create prima di AUD-10) sono rifiutate. `decrypt --allow-uncommitted` le apre
  con un avviso, ma senza la garanzia che ogni destinatario veda lo stesso contenuto: ricifrarle. Per i `.krgid` usare **solo** `identity rewrap`: `decrypt` su un file di
  identita' scrive la chiave segreta in chiaro su disco (la CLI avvisa).
- Un'impronta di `recovery check` stampata da una versione precedente per una passphrase divisa in quote permette un
  dizionario offline (AUD2-3): distruggerla e, se la passphrase non e' lunga e casuale, cambiarla.
- `decrypt --restore-name` scrive il chiaro non ancora verificato in `<out-dir>/.krg4-<16 hex>.partial` (0600). Dopo
  un crash il parziale resta finche' una decifratura successiva nella stessa cartella non lo rimuove (se piu' vecchio di
  un'ora, solo file regolari dell'utente con 0600; su Windows solo nome, tipo ed eta'). Cancellarlo a mano se serve.
