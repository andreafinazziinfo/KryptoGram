# Limiti e rischi residui già noti

Elenco di ciò che **già sappiamo**, per non farvi perdere tempo a riscoprirlo e per mostrare dove siamo in dubbio.
Fonti: `SECURITY.md`, `CONTINUA.md`, `LOCAL_TODO.md`, `CHANGELOG.md`, `docs/pq-design.md`, le specifiche, i commenti nel
codice e la lettura del codice fatta per preparare questo pacchetto (le voci della sezione 3).

Stati:

- **accettato**: limite dichiarato e scelto, da documentare bene; si accetta di discuterne la gravità;
- **da correggere**: difetto riconosciuto, ancora da sistemare;
- **da verificare**: non sappiamo se sia un problema; chiediamo un giudizio.
- **migliorato in PR #N**: ridotto quanto possibile senza cambiare librerie o API; il residuo è elencato e accettato;
- **corretto in PR #N**: difetto già sistemato in `main`; resta qui perché chiediamo di controllare che la correzione
  sia sufficiente.

Riepilogo (29 voci): **corretto** 8 (KI-2, KI-4, KI-6, KI-11, KI-16, KI-18, KI-19, KI-28); **migliorato** 1 (KI-5,
limiti residui accettati); **da correggere** 1 (KI-7);
**da verificare** 9 (KI-1, KI-8, KI-14, KI-21, KI-23, KI-25, KI-26, KI-27, KI-29); **accettato** 10 (KI-3, KI-9, KI-10,
KI-12, KI-13, KI-15, KI-17, KI-20, KI-22, KI-24).

Decisioni del proprietario ancora **in sospeso** (descritte in `REVIEW.md`, «Decisioni in sospeso»): KI-26 (normalizzazione
Unicode della passphrase) e AUD-10 (key commitment nelle buste multi-destinatario, finding del rapporto
`AUDIT_2026-12.md`, che non ha una voce KI propria). Entrambe richiedono di cambiare derivazione o formato.

Se ritenete che uno stato o una gravità sia sbagliato, scrivetelo nel rapporto: è un'informazione preziosa.

## 1. Limiti dichiarati in `SECURITY.md` e nella documentazione

| ID | Limite | Stato | Dove |
| --- | --- | --- | --- |
| KI-1 | **Combinatore del KEM ibrido e firma composita non verificati sul testo normativo.** Il combinatore `SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ label)` segue la bozza CFRG come riportata dal README di `@noble/post-quantum` (il testo della bozza non è stato letto per intero) ed è confrontato byte per byte con `ml_kem1024_p384` di noble; la firma composita non segue il formato IETF (draft/RFC 10073: valori «da verificare», allineamento rinviato a una futura suite 0x03) | da verificare | `docs/pq-design.md` (sez. 3, 4, 7), `kryptogram/kem.py`, `kryptogram/pq.py` |
| KI-2 | **Derivazione del destinatario di recupero senza KDF lenta** e segreto che può essere una passphrase codificata (vedi anche KI-19): chi vede la chiave pubblica di recupero e il segreto è a bassa entropia può tentare un attacco a dizionario offline | corretto in PR #37 (`identity from-recovery` rifiuta il segreto-passphrase; resta il requisito di segreto casuale, documentato in `spec-krg4-recipients.md`) | `kem.recovery_keypair`, `recovery.encode_passphrase_secret`, `cli.cmd_identity` |
| KI-3 | **Azzeramento della memoria best effort**: Python non può azzerare in modo affidabile (stringhe/`bytes` immutabili, copie del GC). Le chiavi segrete di identità sono `bytearray` azzerate dopo l'uso; segreti possono restare in RAM, swap o crash dump. `MemoryLock` è best effort | accettato | `SECURITY.md`, `kem.RecipientSecretKey`, `kryptogram/_memory.py`, `cyclelab.MemoryLock` |
| KI-4 | **Ganci di test insicuri raggiungibili dall'ambiente**: `KRYPTOGRAM_TEST_FAST_KDF=1` (Argon2id m=8192, t=1, p=1 in cifratura) e `KRYPTOGRAM_TEST_FAKE_FIDO2=1` (YubiKey simulata con seme fisso e pubblico, `_FAKE_FIDO2_SEED`). Stampavano solo un avviso su stderr, senza altro controllo. **Corretto in PR #36**: ora richiedono anche `KRYPTOGRAM_ALLOW_TEST_HOOKS=1` (impostata solo da `conftest.py` e `run_ci.py`); con un hook a `1` e senza consenso la CLI esce con errore (exit code != 0) | corretto in PR #36 | `kryptogram/cli.py` (`_kdf_for_encrypt`, `_get_provider`), `fido2.FakePrfProvider` |
| KI-5 | **Copie del segreto non azzerate** nei percorsi di migrazione, caricamento identità e derivazione. **Migliorato in PR #47**: `load_identity` legge da una vista del buffer (niente `getvalue()`); la codifica della chiave segreta in `create_identity` è un `bytearray` azzerato; `public_from_recovery` azzera la chiave segreta derivata (prima restava intatta); il segreto di recupero non è più convertito in `bytes`; gli ingressi concatenati di HKDF, il buffer dei blocchi e quello dei metadati sono azzerati; meno copie del chiaro in NXS3 e nella migrazione; `repr` di `CompositeSecretKey` non mostra più i segreti. **Limiti residui**: `pw_key`, DEK, chiavi di slot e `content_key` restano `bytes` (richiesti da PyNaCl/argon2-cffi): in KRG4 sono rilasciati prima dello streaming, **non azzerati**; `old.payload` della migrazione è rilasciato subito, non azzerato; passphrase e quote sono `str`; chiavi di firma `bytes` nell'API pubblica; stato interno di libsodium/OpenSSL | migliorato in PR #47; residuo accettato | `kryptogram/_memory.py`, `kryptogram/identity.py`, `kryptogram/kem.py`, `kryptogram/v4.py`, `kryptogram/crypto.py`, `kryptogram/tools.py`; `SECURITY.md` («Segreti in memoria») |
| KI-6 | **Azioni GitHub indicate per versione (`@v7`), non per SHA** e **dipendenze Python per intervallo, senza file di blocco con hash** (le dipendenze npm sono esatte e con `package-lock.json`). `pip-audit` controlla solo `requirements.txt`. **Corretto nel PR «supply chain»**: Actions fissate per SHA (anche `pypi-publish`, prima un ramo), `mcp>=1.2,<3`, lockfile con hash (`requirements*.lock`) usati da release e job `security`, `pip-audit` sui lock; i job di test usano ancora gli intervalli. Restano a mano le impostazioni GitHub (`LOCAL_TODO.md` sez. 1) | **corretto in PR #42** (restano a mano le impostazioni GitHub) | `.github/workflows/`, `requirements*.txt`, `LOCAL_TODO.md` sez. 9 |
| KI-7 | **Release non ancora firmate/pubblicate**: la chiave di release SLH-DSA non è stata ancora generata; l'impronta nel README è «da pubblicare alla prima release»; protezione di `main`, ambiente `pypi` e regola sui tag non ancora configurati su GitHub | da correggere | `LOCAL_TODO.md` sez. 1 e 9, `docs/RELEASE.md` |
| KI-8 | **Web Terminal non provata in browser reali** (solo test automatici con jsdom e interoperabilità con i vettori Python); mancano prove su Chrome/Edge/Firefox, su telefono e con YubiKey reale (inclusa la verifica di `https`/WebCrypto). Apre e verifica KRG4 ma non cifra in KRG4, non firma e non apre le buste per destinatari | da verificare | `SECURITY.md`, `LOCAL_TODO.md` sez. 5, `web/` |
| KI-9 | **Nessuna forward secrecy**; la sicurezza dipende dalla forza della passphrase; la dimensione rivela solo l'ordine di grandezza | accettato | `SECURITY.md` |
| KI-10 | **NXS3 è simmetrico**: nessun KEM; firma Ed25519 falsificabile da un computer quantistico (segnalata, mai rifiutata automaticamente; `require_pq` opt-in) | accettato | `SECURITY.md`, `pq.classify_signature` |
| KI-11 | **Chi controlla l'AI** può riempire il disco e creare nuove buste nelle cartelle autorizzate; chi ha root sul server vede i file in chiaro durante la cifratura. La sostituzione di un `.krg` esistente via `overwrite=true` (AUD-1) è stata rimossa | **corretto in PR #40** (sovrascrittura, AUD-1); resta accettato il solo riempimento disco | `docs/mcp.md`, `SECURITY.md` |
| KI-12 | **Sovrascrittura dei temporanei di `view`/`open` non garantita** su SSD o filesystem con journaling/snapshot; l'estensione VS Code passa il testo in un file temporaneo privato in `os.tmpdir()`; il plugin Obsidian non cifra | accettato | `viewer.py`, `SECURITY.md` |
| KI-13 | **Migrazione da NXS3/NXS2/NEXA1 a KRG4 richiede RAM ≈ 2× la dimensione del sorgente** (AEAD a file intero nei formati vecchi); l'uscita KRG4 è in streaming | accettato | `tools.migrate_to_v4_stream` |
| KI-14 | **Padding Padmé non controllato in lettura** (`min_pad` non è nel file; si controlla solo `L ≤ P` e padding a zero) | da verificare | `docs/spec-krg4.md`, `v4._PlainParser` |
| KI-15 | **Formati legacy** NXS2 (con vulnerabilità note) e NEXA1 restano leggibili per la migrazione; le buste della vecchia Web Terminal (AES-GCM/PBKDF2) non sono leggibili dalla nuova | accettato | `SECURITY.md`, `LOCAL_TODO.md` sez. 2 |
| KI-16 | **Differenze note tra Web Terminal e CLI**: `meta.ts` oltre 2^53-1 era accettato da Python e rifiutato dal browser (AUD-11): ora entrambi rifiutano `\|ts\| > 2^53-1` in cifratura e in lettura (KRG4 e NXS3). Restano: `size` oltre 2^53 rifiutato dal browser; il browser non apre buste con destinatari | corretto in PR #46 (la parte `ts`; il resto accettato) | `web/README.md`, `docs/spec-krg4.md` |
| KI-17 | **HQC** (KEM di riserva non basato su reticoli) non incluso: lo standard (FIPS 207) è atteso nel 2027 | accettato | `CONTINUA.md` |

## 2. Cose già annotate come «da verificare» nelle specifiche

- `docs/spec-krg4.md`, «Da verificare prima della versione definitiva»: revisione indipendente della costruzione
  `content_key` / `chunk_ad`; allineamento della firma composita con RFC 10073 (suite 0x03); supporto Web (fatto: solo
  decifratura e verifica).
- `docs/pq-design.md`, sezione 7 «Ancora aperte»: valori di RFC 10073; `cryptography` come extra o dipendenza di base;
  combinatore KEM sul testo di `draft-irtf-cfrg-hybrid-kems`; verifica P-384 nel browser (scelto WebCrypto).
- `docs/pq-design.md`, sezione 2: `@noble/post-quantum` dichiara di non essere stata auditata e non garantisce il tempo
  costante (mitigazione: solo verifica nel browser).
- `docs/spec-krg4-recipients.md`: il tempo dei tentativi non deve rivelare quale slot ha funzionato oltre al minimo
  inevitabile (implementato provando tutti gli slot; da verificare con misure).

## 3. Rischi residui trovati leggendo il codice per questo pacchetto

Non erano in alcun elenco precedente; sono **ipotesi del proprietario da confermare o smentire**.

| ID | Osservazione | Stato | Dove |
| --- | --- | --- | --- |
| KI-18 | **Il worker Argon2id rifiuta il sale a 32 byte di KRG4.** `web/kdf-worker.js` impone `SALT_LEN = 16` (NXS3), mentre le buste KRG4 hanno un sale da 32 byte (`v4.SALT_LEN`). In `app.js` il client del worker è collegato a `KRG4.setKdfProvider`: con il worker attivo, l'apertura di una busta KRG4 protetta da passphrase dovrebbe fallire con «salt KDF non valido» (**confermato** chiamando `handleRequest` da Node: sale da 16 byte ok, da 32 byte rifiutato; non provato in un browser). I test usano la KDF diretta, non il worker. Non è una vulnerabilità ma un difetto funzionale che i test non vedono, e conferma KI-8 | corretto in PR #33 (il worker accetta 16 e 32 byte; test sul percorso worker) | `web/kdf-worker.js` (`check`), `web/kdf-client.js`, `app.js` (≈ riga 703) |
| KI-19 | **`identity from-recovery` non impedisce di usare un segreto-passphrase** (cornice `KP‖len‖UTF-8` di `recovery split --passphrase`) per derivare la chiave pubblica di recupero, che viene poi copiata sul server dell'AI. Dettagli in KI-2 | corretto in PR #37 (rifiuto con errore in `identity.public_from_recovery`) | `cli.cmd_identity` (`from-recovery`), `recovery.decode_passphrase_secret` |
| KI-20 | **Autenticità del mittente**: senza firma, ogni destinatario o chiunque conosca la DEK può creare una busta valida diversa; la modalità «AI cieca» ammette per scelta che chiunque conosca la chiave pubblica cifri. Non è documentato nelle specifiche come proprietà | accettato (da documentare) | `docs/spec-krg4-recipients.md`, `docs/mcp.md` |
| KI-21 | **TOCTOU nel server MCP in sola lettura**: `verify_file` apre un descrittore con `O_NOFOLLOW` ma poi riapre il percorso per nome (`tools.scan_file(real)`); `_entries`/`scan_file` aprono senza `O_NOFOLLOW` dopo controlli di `is_symlink` separati. Richiede che qualcuno con accesso in scrittura alla cartella autorizzata sostituisca file/cartelle tra i controlli; effetto: lettura di tipo/dimensione/nota di file esterni, non del contenuto | da verificare | `mcp_server.BlindPolicy.verify_file`, `_entries`, `tools.scan_file` |
| KI-22 | **Filtro dei segreti nel server MCP basato su nomi e prefissi** (`.krgid`, parole «quote/quota/shares», prefisso `ms1`): un file rinominato in modo diverso (ad esempio una quota copiata con altro nome in una cartella autorizzata) non è riconosciuto come segreto, salvo il controllo sui primi byte | accettato (le quote non devono stare sul server: `docs/mcp.md`) | `mcp_server._is_forbidden_name`, `_open_source` |
| KI-23 | **`_open_partial` cancella un `.partial` preesistente** con lo stesso nome (anche se non creato dal programma) prima di ricrearlo; nel server MCP il nome di destinazione `.krg` determina quindi un possibile `X.krg.partial` cancellato | da verificare (basso) | `v4._open_partial` |
| KI-24 | **Il chiaro di una decifratura è scritto nel `.partial` (0600) prima della verifica del blocco `FINAL`** (poi cancellato su errore); `decrypt_stream` su un file object scrive man mano e l'uso dell'uscita prima del ritorno senza eccezioni è responsabilità del chiamante (documentato nella docstring) | accettato | `v4.decrypt_stream`, `decrypt_file` |
| KI-25 | **HKDF/HMAC implementati nel progetto** (tre copie in Python e una in JavaScript, HMAC-SHA-512 costruito a mano nel browser), non da libreria. HKDF-SHA-512 è confrontato con `cryptography` in un test; mancano vettori ufficiali per HMAC-SHA-512 del browser | da verificare | `v4.hkdf_sha512`, `kem._hkdf_sha512`, `crypto.hkdf_sha256`, `web/krg4.js` (`hmacSha512`, `hkdfSha512`) |
| KI-26 | **Nessuna normalizzazione Unicode della passphrase** prima di UTF-8 e Argon2id: la stessa passphrase con accenti può dare chiavi diverse su sistemi che compongono diversamente i caratteri | da verificare (**decisione del proprietario in sospeso**: opzioni in `REVIEW.md`, «Decisioni in sospeso»; avvisi all'utente già in `README.md`, `MANUALE.md`, `SECURITY.md`) | `cli.read_passphrase`, `crypto._argon2id`, `web/*.js` |
| KI-27 | **Parametri KDF ostili prima dell'autenticazione**: l'intestazione di una busta non firmata può imporre fino a 1 GiB di memoria, t = 10, p = 16 prima di qualsiasi verifica (limiti come difesa DoS); nel browser il costo ricade sulla pagina | da verificare | `crypto.validate_kdf_params`, `v4._parse_fixed_header`, `web/kdf-worker.js` |
| KI-28 | **Documentazione non allineata** a `package.json`: `web/README.md` e parte di `docs/pq-design.md` e della CI (`NOBLE_VERSION: "0.7.1"` nel job `release-tools`) citavano `@noble/post-quantum` 0.7.1, mentre la versione vendorizzata è 0.8.0; il docstring iniziale di `kryptogram/pq.py` parla ancora di «prototipo… non collegato al formato busta» | corretto in PR #35 (documentazione e docstring di `pq.py`; nessun cambio di codice) | `web/README.md`, `docs/pq-design.md`, `.github/workflows/ci.yml`, `kryptogram/pq.py` |
| KI-29 | **Mancano misure di temporizzazione** sulle promesse «tempo costante» a livello di protocollo (provare tutti gli slot e identità) e prove di robustezza con parametri estremi (file di molti GiB, 16 destinatari, `chunk_size` minimo) | da verificare | `v4._try_identities`, `tests/test_fuzzing_properties.py` |
