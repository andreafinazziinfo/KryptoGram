# Domande mirate per il revisore

Ogni domanda indica dove guardare (file → funzione, tutti esistenti al commit del pacchetto) e perché ce la poniamo.
Non sono esaustive: sono i punti in cui noi, leggendo il nostro stesso codice, non siamo sicuri di essere obiettivi.
Per le notazioni (`PREFIX0`, `PREFIX`, `DEK`, `ss`) vedere `PRIMITIVES.md`, sezione 3. Prima di segnalare, controllare
`KNOWN_ISSUES.md`: alcune domande rimandano a voci già note (indicate come «KI-n»).

## A. Costruzioni crittografiche di KRG4

**Q1. Combinatore del KEM ibrido.** `kem.py` → `_combine`: `ss = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")`.
(a) Va bene che `ct_PQ` ed `ek_PQ` **non** entrino nell'hash (ci si affida al legame implicito di ML-KEM/FO), mentre
`ct_T` ed `ek_T` sì? (b) La separazione di dominio (etichetta in coda, nessun prefisso di lunghezza, tutte le lunghezze
sono fisse) è sufficiente? (c) Il combinatore è conforme alla bozza CFRG sui KEM ibrido (`ml_kem1024_p384`)? Il testo
della bozza non è stato letto integralmente: `docs/pq-design.md`, domande aperte n. 3 (KI-1). (d) `ss_T` è solo la
coordinata x di ECDH: è corretto per questa istanza?

**Q2. Legame di `ct` ed `ek` nell'avvolgimento.** `v4.py` → `_recipient_key` (`info = "KRYPTOGRAM-KRG4-RECIPIENT\x00" ‖ ct`),
`encrypt_stream`, `_try_identities`. La chiave di avvolgimento dipende da `ss` (che già lega `ct_T` ed `ek_T`) e da `ct`, ma
non da `rid`/`ek` del destinatario né dalla posizione dello slot né dal numero di destinatari. È possibile spostare,
duplicare o riutilizzare uno slot tra buste o all'interno della stessa busta con effetto utile per un attaccante?
Ricordiamo che l'AAD dei wrap è **solo** `header[0:58]` (non le estensioni) e che il legame con le estensioni passa da
`_content_key` (`SHA-512(PREFIX0)`): è sufficiente?

**Q3. Derivazione della chiave del contenuto.** `v4.py` → `_content_key`, `encrypt_stream`, `decrypt_stream`. La chiave è
legata a `PREFIX0` ma non a `ss_header`, che entra solo in `chunk_ad = SHA-512(PREFIX)` (AD di ogni blocco). Il
ragionamento in `docs/spec-krg4.md` («Da verificare prima della versione definitiva») regge? Ci sono problemi con
`ikm = pw_key` (senza slot) contro `ikm = DEK` (con slot FIDO2 o destinatari)? Il `salt` da 32 byte è usato sia per
Argon2id sia come `salt` HKDF di tutte le derivazioni: è un problema?

**Q4. Ambiguità di concatenazione nelle etichette HKDF.** `v4.py` → `_slot_key`: `info = KEY_INFO_SLOT ‖ rp_id ‖ cred_id`
senza lunghezze (in `crypto.py` stessa cosa per NXS3). `rp_id` e `cred_id` sono di lunghezza variabile: due coppie
diverse possono dare la stessa `info`? Il rischio ci sembra annullato dal fatto che `ikm` contiene `prf_out`, specifico
della credenziale, e che slot e lunghezze sono nell'intestazione autenticata: confermate?

**Q5. Gestione dei nonce nel flusso a blocchi e negli avvolgimenti.** `v4.py` → `encrypt_stream` (`init_push`, `push`,
tag `MESSAGE`/`FINAL`), `decrypt_stream` (`init_pull`, `pull`). Il flusso usa un solo `ss_header` casuale per busta e
`chunk_size` da 4 KiB a 16 MiB; gli slot usano nonce XChaCha20 casuali a 24 byte. Ci sono casi di riuso di coppia
(chiave, nonce)? Si guardino `_prepare_slots`, `_slots_block`, `encrypt_stream` (nonce di slot e PASS_SLOT) e il caso
`chunk_size` minimo con file molto grandi (numero di blocchi, rekey interno di secretstream).

**Q6. Troncamento, riordino e aggiunta di blocchi.** `v4.py` → `stream_layout`, `decrypt_stream` (controllo di
`TAG_FINAL`/`TAG_MESSAGE` per ogni blocco, `layout.n_chunks`), `_PlainParser`. Il numero di blocchi si ricava solo dalla
dimensione del file (ultimo blocco ≥ 18 byte). Sono possibili: troncamento a confine di blocco, byte aggiunti dopo
`FINAL`, scambio di blocchi tra due buste con la stessa chiave (DEK riusata?), attacchi sulla firma in coda
(`SIGNATURE_LEN`) per buste non firmate che «sembrano» firmate o viceversa (rimozione del flag SIGNED)?

**Q7. Ordine «firma prima della KDF».** `v4.py` → `verify_envelope_signature`, `_verify_signed_envelope`,
`_hash_cipher_region`, `decrypt_stream(verified=…)`; `cli.py` → `_cmd_decrypt_v4`. La firma è verificata in una prima
passata su tutto il file, prima di chiedere segreti; la seconda passata ricontrolla intestazione, firma e hash del
flusso. (a) Ci sono finestre TOCTOU sfruttabili (il file cambia tra le due passate, descrittori diversi)? (b) Verificare
prima della KDF crea un oracolo o un vantaggio per un attaccante (costo di una prima lettura completa, stato
dell'errore)? (c) Una busta **non firmata** passa sempre la verifica anticipata, e la scelta di `require_signature` è
del chiamante: l'API è abbastanza difficile da usare male?

**Q8. Firma ibrida: messaggio composito e policy.** `pq.py` → `signed_message`, `sign`, `verify`, `_p384_verify`,
`classify_signature`. (a) `M' = TAG ‖ SHA3-256(pk) ‖ u32(len(PREFIX)) ‖ PREFIX ‖ SHA-512(flusso)` è non ambiguo e lega
tutto ciò che serve? (b) ECDSA firma `M'` intero con SHA-384 e ML-DSA con contesto: ci sono problemi di
cross-protocollo con la firma NXS3 (`crypto.SIG_CONTEXT`)? (c) Si accetta ECDSA con `r`/`s` in `1..n-1` (malleabilità
high-S ammessa): è un problema per l'uso fatto? (d) La scelta di non seguire il formato composito IETF
(`docs/pq-design.md`, sezione 3) crea rischi? (e) L'assenza di una chiave attesa dà solo «firma valida, firmatario non
verificato»: l'interfaccia è chiara?

**Q9. Canonicalizzazione di intestazione ed estensioni TLV.** `v4.py` → `_parse_fixed_header`, `_parse_tlvs`,
`_parse_recipients`, `inspect_header`, `_HEADER_STRUCT`. Si rifiutano flag riservati, TLV sconosciuti, duplicati, fuori
ordine, più di 16, lunghezze incoerenti con i flag. Esistono due codifiche diverse della stessa busta logica (malleabilità
non autenticata) o letture parziali dei campi prima di aver finito i controlli strutturali? Il campo `ext_len` fino a
1 MiB prima di qualsiasi autenticazione è un problema di risorse?

**Q10. `kdf_id` 0 («nessuna KDF»).** `v4.py` → `_parse_fixed_header` (rami `KDF_ID_NONE`), `encrypt_stream`
(`use_kdf = passphrase is not None`), `_open_recipients_envelope`. È ammesso solo con destinatari, senza FIDO2/PSK/PASS_SLOT
e con `m=t=p=0`. Un attaccante può trasformare una busta con KDF in una senza (downgrade)? Le combinazioni ammesse
sono davvero tutte e sole quelle volute? Si noti che con `kdf_id` 0 **chiunque** conosca la chiave pubblica può
produrre buste valide (è lo scopo: «AI cieca»); va bene come proprietà?

**Q11. Oracoli di errore tra slot e destinatari.** `v4.py` → `_open_recipients_envelope`, `_try_identities`, `_unwrap_dek`,
`decrypt_stream`; `identity.py` → `load_identity`. L'errore di autenticazione è uniforme
(`_GENERIC_AUTH`, `_GENERIC_AUTH_RECIPIENTS`), ma altri messaggi (`EnvelopeError`: «si apre solo con un'identità…»,
«richiede identità e passphrase (PSK)», `Fido2NoDeviceError`) rivelano la struttura (che comunque è in chiaro
nell'intestazione). Il tempo di apertura distingue slot, identità o modalità (passphrase vs identità vs YubiKey)? La
promessa «si provano tutti gli slot anche dopo un successo» (`_try_identities`) è davvero a tempo costante rispetto al
risultato, tenendo conto che `_open_recipients_envelope` passa a PASS_SLOT/FIDO2 solo dopo?

**Q12. Modalità PSK.** `v4.py` → `_recipient_key` con `psk_key`, `encrypt_stream(psk=True)`, `_open_recipients_envelope`
(`info.psk`). Con PSK servono identità **e** passphrase. La chiave di slot è `HKDF(ss ‖ pw_key)`: la separazione fra
`ss` e `pw_key` (concatenazione senza lunghezze, `ss` di 32 byte fissi) è sufficiente? Ha senso la garanzia dichiarata
«resta protetto anche se cadessero sia ML-KEM sia P-384»? (AUD-4: PSK + FIDO2 è ora rifiutato in cifratura, perché gli
slot FIDO2 non dipendono dall'identità; le buste legacy si aprono solo dagli slot dei destinatari. È sufficiente?)

**Q13. Padmé e fuga di lunghezza.** `v4.py` → `padme`, `encrypt_stream` (`total = max(min_pad, padme(logical))`),
`stream_layout`, `_PlainParser`; confronto con `crypto.py` → `_bucket_size` (NXS3: potenze di 2). La dimensione del file
cifrato rivela la lunghezza entro il ~12% (3% per file grandi). È una scelta accettabile contro A1 che vede molti file?
`min_pad` non è nel file e il lettore non controlla che `P` sia quello atteso: un cifratore malevolo può usare il padding
come canale nascosto (non è nel modello, ma chiediamo se serve un controllo)? Il numero di blocchi `n` e le
lunghezze di `meta` (nome file lungo) aggiungono fughe?

**Q14. Derivazione deterministica del destinatario di recupero.** `kem.py` → `recovery_keypair` (`_hkdf_sha512`,
`RECOVERY_SALT`, `_scalar_valid`); `identity.py` → `public_from_recovery`; `recovery.py` → `encode_passphrase_secret`,
`split_secret`, `recover_secret`; `cli.py` → `cmd_identity` (`from-recovery`). (a) La derivazione di `seed_PQ` e dello
scalare P-384 dallo stesso `secret` con `info` diverse è sana? (b) Il segreto ricostruito può essere una **passphrase
codificata** (`recovery split --passphrase`): se poi si usa lo stesso segreto per `identity from-recovery`, la chiave
pubblica di recupero, che si copia sul server, permette un attacco a dizionario offline senza KDF lenta (KI-2).
Ora `public_from_recovery` rifiuta la cornice di passphrase (KI-2/KI-19 corretti): il controllo basta, o serve anche
una KDF? (c) Rifiuto/campionamento dello scalare: il ciclo fino a 256 tentativi è corretto?
(d) Chi ottiene K quote ottiene la chiave che apre **tutti** i file con destinatario di recupero, per sempre: accettabile?

**Q15. Slot FIDO2 «LUKS-style».** `v4.py` → `_prepare_slots`, `_slots_block`, `_unwrap_dek`, `_validate_credentials`;
`fido2.py` → `YubikeyPrfProvider.evaluate`, `webauthn_prf_salt`; `crypto.py` → `_build_fido2_slots`, `_parse_fido2_slots`.
(a) La chiave di slot `HKDF(pw_key ‖ prf_out, …)` e la DEK casuale avvolta per ogni credenziale sono costruite
correttamente? (b) L'input PRF è scelto a caso per slot e salvato in chiaro: è corretto? (c) Gli errori durante lo sblocco
(`match is None`, lunghezza PRF) sono uniformi? (d) Cosa succede con `rp_id` o `cred_id` ostili (lunghezze, caratteri)?
(e) Il browser usa `rp_id = location.hostname`: ci sono confusioni di origine?

## B. Implementazione e casi limite

**Q16. HKDF e HMAC implementati nel progetto.** `v4.py` → `hkdf_sha512`; `kem.py` → `_hkdf_sha512`; `crypto.py` →
`hkdf_sha256`; `web/krg4.js` → `hmacSha512`, `hkdfSha512`; `web/nxs3.js` → `hkdfSha256`. Non si usa una libreria HKDF: sono
implementazioni RFC 5869 su `hmac`/SHA-2 e (nel browser) HMAC costruito a mano su SHA-512 di libsodium. Sono corrette
(chiavi più lunghe del blocco, `salt` vuoto, contatore, lunghezza massima, azzeramento)? Conviene sostituirle con
implementazioni di libreria? Oggi HKDF-SHA-512 in Python è confrontato con `cryptography` (`tests/test_v4.py` →
`test_hkdf_sha512_matches_cryptography`) e HKDF-SHA-256 con i vettori RFC 5869 (`tests/test_fido2.py`, `web/test/fido2.test.js`); non
abbiamo verificato di avere vettori ufficiali per HKDF-SHA-512 né per HMAC-SHA-512 di `krg4.js`.

**Q17. Parametri Argon2id da dati non autenticati.** `crypto.py` → `validate_kdf_params`, `KDF_PARAMS`;
`v4.py` → `_parse_fixed_header`; `web/kdf-worker.js` → `check`, `LIMITS`. I limiti accettati in lettura vanno fino a
1 GiB, t=10, p=16 e vengono applicati **prima** di autenticare l'intestazione (in una busta non firmata, la KDF parte
comunque). Sono limiti ragionevoli come difesa DoS, specialmente nel browser? I profili `desktop` e `mobile` sono
adeguati rispetto alle raccomandazioni correnti?

**Q18. Metadati JSON e parità Python/JS.** `v4.py` → `_parse_meta`, `_build_meta`, `_check_text`, `sanitize_restored_name`;
`web/krg4.js` → `parseMeta`, `safeFileName`, `displayName`. Il parser JS è scritto a mano (rifiuta duplicati, ordine,
costanti, interi oltre 2^53) mentre Python usa `json.loads` con controlli: ci sono input accettati da uno e non
dall'altro con conseguenze di sicurezza (percorsi, nome ripristinato, spoofing bidi)? `sanitize_restored_name` copre i
casi Windows/Unicode dichiarati?

**Q19. Scrittura atomica e file parziali.** `v4.py` → `atomic_write`, `_open_partial`, `_commit`, `decrypt_file`,
`encrypt_file`. Il chiaro è scritto in `<dst>.partial` (0600, `O_EXCL|O_NOFOLLOW`) **prima** della verifica di `FINAL` e
rimosso su errore; un `.partial` preesistente viene cancellato; il commit usa `os.link` e ripiega su `os.replace`.
Ci sono condizioni di gara (cartella scrivibile da altri), problemi su Windows/SMB, mancanza di `fsync` della cartella,
perdita di dati su crash, o esposizione del chiaro parziale?

**Q20. Gestione dei segreti in memoria.** `kem.py` → `RecipientSecretKey` (`wipe`), `identity.py` → `load_identity`,
`create_identity`; `_memory.py` → `wipe`, `join_secret`, `MemoryReader`; `tools.py` → `migrate_to_v4_stream`; `cli.py` →
`_collect_recovery_secret`, `read_passphrase`; `v4.py` → `pw_key`/`dek` in `encrypt_stream`/`decrypt_stream` (`bytes`
richiesti da PyNaCl: rilasciati prima dello streaming, non azzerati). L'azzeramento è dichiarato «best effort» e i residui
sono elencati in `SECURITY.md`; restano copie evitabili in modo semplice (es. `combine_strings(...).seed`)? (KI-5)

**Q21. Normalizzazione e codifica della passphrase.** `cli.py` → `read_passphrase`; `crypto.py`/`v4.py` →
`passphrase.encode("utf-8")` prima di Argon2id; `web/*.js` → passphrase da UTF-8 (`TextEncoder`). Nessuna normalizzazione
Unicode (NFC/NFKC): la stessa passphrase digitata su sistemi diversi (macOS NFD, Windows NFC, tastiere virtuali) può dare
chiavi diverse. È un rischio di perdita di dati, e va corretto con una normalizzazione (che però cambierebbe il formato)?
**Decisione in sospeso del proprietario** (KI-26; opzioni in `REVIEW.md`, «Decisioni in sospeso»): NFC solo nelle nuove
cifrature con indicatore di versione, oppure nessun cambio di formato e, in decifratura, tentativi con la passphrase così
com'è, NFC e NFD? NFC o NFKC? Quale ripiego per le buste esistenti? Ci sono rischi nuovi (ad esempio passphrase diverse
che dopo NFKC coincidono)?

**Q22. Server MCP: allowlist, symlink, TOCTOU.** `mcp_server.py` → `BlindPolicy._resolve`, `_open_source`, `_output_path`,
`_resolve_loose`, `_inside`, `encrypt_file`, `verify_file`, `_entries`. I percorsi sono risolti con `realpath` e il file
aperto con `O_NOFOLLOW` (solo sull'ultimo componente): tra `realpath` e `open` un componente intermedio può diventare un
symlink? `verify_file` riapre per nome con `tools.scan_file(real)` dopo aver aperto il descrittore, e `_entries` /
`tools.scan_file` aprono senza `O_NOFOLLOW`: c'è un'esposizione (anche solo di tipo/dimensione/nota di file fuori
dall'allowlist)? Hard link verso file esterni? `os.replace` su destinazioni create da altri (l'MCP non ha più `overwrite`: AUD-1)? Su Windows
mancano `O_NOFOLLOW` e `O_NONBLOCK`: i controlli bastano?

**Q23. Server MCP: perimetro dell'«AI cieca».** `mcp_server.py` → `TOOL_NAMES`, `build_server`, `_guarded`,
`load_config`, `_load_public`, `_is_forbidden_name`, `_SECRET_PREFIXES`. Nessuno strumento restituisce contenuti, ma i
risultati contengono `note`, messaggi di errore (`str(exc)`) e metadati letti dall'intestazione: ci sono canali per far
uscire dati (nomi file, testo di errori, lunghezze) o per far leggere a `scan` file che dovrebbero restare privati
(quote, `.krgid` rinominati: il filtro, ora normalizzato e per parole (AUD-12), resta basato su nome e prefisso `ms1`,
quindi aggirabile con un altro nome)? I metadati verso l'AI (dimensioni a potenza di 2, niente percentuale di glifi:
AUD-13) bastano a non rivelare il contenuto? Un agente può indurre nel server un comportamento che cifra verso una chiave
diversa (con `recipient_rid` il server non parte se la chiave caricata non coincide: AUD-14)?

**Q24. CSP, vendoring e integrità della Web Terminal.** `index.html` (meta CSP; nessun attributo `integrity` sui
`<script>` locali), `web/vendor/README.md` (hash), `web/test/vendor.test.js`, `web/scripts/build-vendor.mjs`,
`web/vendor-src/noble-pq-entry.js`. La CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'`…)
è adeguata? Un `<meta>` CSP protegge quanto un'intestazione HTTP? I file minificati (libsodium con WebAssembly in linea
in base64, hash-wasm) corrispondono ai pacchetti npm dichiarati? `app.js` (1810 righe) ha punti di iniezione (XSS) con
contenuto controllato da una busta (nome file, metadati, etichette)?

**Q25. Canali laterali in JavaScript.** `web/krg4.js` → `p384PointValid` (BigInt su coordinate pubbliche), verifica ECDSA
(`r`, `s` come BigInt), `hmacSha512`/`hkdfSha512`, `ctEqual`, `parseMeta`; `web/nxs3.js`. Il codice JS tratta con
operazioni non a tempo costante (BigInt, confronti, `Array.find`) solo dati pubblici? I segreti (chiavi, PRF) passano mai
da BigInt, stringhe o confronti `===`? `sodium.memzero` è usato dove serve?

**Q26. Confini di fiducia tra Python e web per FIDO2/PRF.** `app.js` (WebAuthn con estensione `prf`), `web/nxs3.js` e
`web/krg4.js` (`slotKey`, `unwrapDek`), `fido2.py` → `parse_credential_descriptor`, `credential_descriptor`. Il descrittore
della credenziale esportato dal browser e importato nella CLI contiene solo dati non segreti; ci sono modi per far
usare a una busta un `rp_id`/`cred_id` diverso da quello atteso o per ingannare l'utente sul sito di registrazione?

**Q27. Test, vettori e copertura.** `tests/vectors/*.json`, `tests/test_v4.py`, `tests/test_recipients.py`,
`tests/test_fase_c_security.py`, `tests/test_fuzzing_properties.py`, `web/test/*.test.js`. I vettori KRG4 sono «di sola
decifratura» (`ss_header` casuale, firme non deterministiche): quali proprietà non sono coperte? Quali test mancano per
le proprietà dichiarate in `THREAT_MODEL.md`, sezione 7?

**Q28. Ganci di test raggiungibili in produzione.** `cli.py` → `_kdf_for_encrypt` (`KRYPTOGRAM_TEST_FAST_KDF=1`:
m=8192, t=1, p=1), `_get_provider` (`KRYPTOGRAM_TEST_FAKE_FIDO2=1` → `fido2.FakePrfProvider` con seme fisso pubblico,
`_FAKE_FIDO2_SEED`). Prima compariva solo un avviso su stderr; ora servono anche `KRYPTOGRAM_ALLOW_TEST_HOOKS=1` e, senza, la CLI esce con errore (KI-4 corretto). Resta la domanda: chi controlla l'ambiente del processo può indebolire una
cifratura senza che l'utente se ne accorga in uno script? Va rimosso dal codice di produzione? (KI-4)

**Q29. Catena di fornitura e rilascio.** `.github/workflows/ci.yml`, `release.yml`, `docs/RELEASE.md`, `scripts/release/slhdsa.py`,
`requirements*.txt`, `web/package-lock.json`. Le azioni GitHub sono ora fissate per SHA (commento di versione) e le
dipendenze Python di release/sicurezza hanno lockfile con hash (restano per intervallo nei job di test); la firma SLH-DSA delle release si verifica con una chiave pubblica da
pubblicare. Il processo è sufficiente per un progetto di un solo utente che distribuisce solo a sé stesso e a un piccolo
pubblico? (KI-6, KI-7)

**Q30. Quello che non abbiamo pensato.** Cosa farebbe un attaccante intelligente che non figura in `THREAT_MODEL.md`? Ci
sono scelte di progetto (un formato nuovo invece di uno standard come age/HPKE per i destinatari, combinatore proprio,
firma composita non IETF) che sconsigliereste, e con quale alternativa?

**Q31. Key commitment nelle buste multi-destinatario (AUD-10).** `v4.py` → `encrypt_stream`, `_recipient_key`,
`_try_identities`, `_open_recipients_envelope`. Gli slot avvolgono la DEK con XChaCha20-Poly1305 e il flusso è un
`secretstream`: nessuno dei due è «committing». Un mittente malevolo può costruire una busta con slot che avvolgono DEK
diverse (o un blocco che si autentica con due chiavi) in modo che identità e recupero la aprano con contenuti diversi?
Nel nostro modello (utente singolo, l'AI cifra verso le chiavi dell'utente, nessun oracolo di decifratura) l'impatto ci
sembra basso. **Decisione in sospeso del proprietario** (opzioni in `REVIEW.md`, «Decisioni in sospeso»): lasciare così e
documentare, oppure aggiungere un impegno sulla DEK (ad esempio `HKDF(DEK, "commit")` in un TLV autenticato o nel primo
blocco) con cambio di formato. Quale costruzione consigliate, e conviene farlo prima di congelare KRG4?
