# Specifica del formato KryptoGram v4 (KRG4)

Stato: **normativa, bozza 2** (23 dicembre 2026: impegno sulla chiave obbligatorio, AUD-10; la bozza 1 è del 4 dicembre). Sostituisce NXS3 come formato di scrittura quando l'utente sceglie
`--v4`; NXS3, NXS2 e NEXA1 restano leggibili per sempre. Riferimenti: `docs/spec-nxs3.md`,
`docs/spec-nxs3-fido2.md`, `docs/pq-design.md`.

Obiettivi rispetto a NXS3: file di qualsiasi dimensione senza caricarli in memoria (cifratura a blocchi), padding
Padmé, nome e metadati sempre cifrati, derivazioni con HKDF-SHA-512, firma ibrida post-quantum ML-DSA-87 + ECDSA
P-384, identificativo di suite per cambiare algoritmi senza cambiare formato, estensioni autenticate (TLV).

## Primitive (suite 0x0001)

| Ruolo | Algoritmo |
| --- | --- |
| KDF da passphrase | Argon2id (RFC 9106), output 32 byte |
| Derivazioni | HKDF-SHA-512 (RFC 5869) |
| Contenuto | libsodium `crypto_secretstream_xchacha20poly1305` (blocchi autenticati, ordine e troncamento protetti) |
| Avvolgimento DEK (slot FIDO2) | XChaCha20-Poly1305 IETF |
| Impegno sulla chiave | HKDF-SHA-512 con etichetta propria, 32 byte |
| Hash del prefisso / del flusso | SHA-512 |
| Firma (opzionale) | composita ML-DSA-87 + ECDSA P-384, suite firma 0x02 di `kryptogram/pq.py` |

Nessun fallback. Suite sconosciute sono rifiutate.

## Layout binario

Interi big-endian.

| Offset | Lunghezza | Campo | Valore |
| --- | --- | --- | --- |
| 0 | 4 | magic | `KRG4` |
| 4 | 1 | version | 0x04 |
| 5 | 1 | flags | bit 0 = SIGNED; bit 1 = FIDO2; bit 2 = RECIPIENTS; bit 3 = PSK; bit 4..7 = 0 (`spec-krg4-recipients.md`) |
| 6 | 2 | suite | 0x0001 |
| 8 | 1 | kdf_id | 0x01 = Argon2id; 0x00 = nessuna KDF (solo destinatari a chiave pubblica, `m`, `t`, `p` = 0; `spec-krg4-recipients.md`) |
| 9 | 1 | parallelism | 1..16 |
| 10 | 4 | m_cost_kib | 8192..1048576 |
| 14 | 4 | t_cost | 1..10 |
| 18 | 32 | salt | CSPRNG |
| 50 | 4 | chunk_size | potenza di 2, 4096..16777216 (default 1048576) |
| 54 | 4 | ext_len | lunghezza del blocco estensioni, 0..1048576 |
| 58 | ext_len | estensioni | sequenza di TLV |
| 58+ext_len | 24 | ss_header | header di `secretstream` |
| … | … | chunks | blocchi cifrati |
| fine-4723 | 4723 | signature | solo se SIGNED |

`PREFIX` = byte da 0 a `58 + ext_len + 24` esclusi (header, estensioni e `ss_header`).

### Estensioni TLV

Ogni TLV: `u16 type || u32 len || value`. Al massimo 16 TLV; ogni tipo al massimo una volta; i TLV devono essere in
ordine crescente di tipo; tipo sconosciuto → busta rifiutata (tutte le estensioni sono critiche). Le estensioni sono
dentro `PREFIX`, quindi autenticate e firmate. I TLV riempiono **esattamente** `ext_len` (nessun byte in eccesso, nessun
TLV troncato); il conteggio (> 16) si controlla prima di ogni altro controllo sui tipi. KEY_COMMIT è
obbligatorio, quindi in una busta valida `ext_len` ≥ 38. Il valore del TLV FIDO2_SLOTS è il blocco slot e lo riempie esattamente; il valore del TLV SIGNER
deve essere una chiave composita valida (lunghezza 2690, suite 0x02, punto P-384 sulla curva).

| Tipo | Nome | Contenuto | Obbligo |
| --- | --- | --- | --- |
| 0x0001 | FIDO2_SLOTS | stesso layout del blocco slot di `spec-nxs3-fido2.md` (n_slots, rp_id, cred_id, prf_input, wrap_nonce, wrapped_dek) | presente sse flag FIDO2 |
| 0x0002 | SIGNER | chiave pubblica composita di `pq.py` (2690 byte, primo byte = suite firma 0x02) | presente sse flag SIGNED |
| 0x0003 | RECIPIENTS | `docs/spec-krg4-recipients.md` | presente sse flag RECIPIENTS |
| 0x0004 | PASS_SLOT | `docs/spec-krg4-recipients.md` | facoltativo, solo con RECIPIENTS |
| 0x0005 | KEY_COMMIT | impegno sulla chiave, esattamente 32 byte (sezione «Impegno sulla chiave») | **sempre** presente |

## Chiavi

```
pw_key      = Argon2id(byte della passphrase, salt, m, t, p)          # 32 byte; vedi «Passphrase»
```

Senza FIDO2: `ikm = pw_key`.

Con FIDO2: `DEK` = 32 byte CSPRNG; per ogni slot

```
slot_key    = HKDF-SHA512(ikm = pw_key || prf_out, salt = salt,
                          info = "KRYPTOGRAM-KRG4-FIDO2-SLOT\x00" || rp_id || cred_id, L = 32)
wrapped_dek = XChaCha20-Poly1305(slot_key, wrap_nonce, DEK, aad = header[0:58])
```

e `ikm = DEK`. (La AAD del wrap è l'header fisso: le estensioni non possono riferirsi a sé stesse.) Poiché `ext_len` è
nell'header fisso, il cifratore deve conoscere quali credenziali ricevono uno slot (valutando il PRF) **prima** di
comporre l'header e di avvolgere la DEK. In tutte le derivazioni `salt` è il campo `salt` dell'header (32 byte); i
limiti di `n_slots`, `rp_id` e `cred_id` sono quelli di `spec-nxs3-fido2.md`.

Chiave del contenuto:

`ss_header` è generato da `crypto_secretstream_xchacha20poly1305_init_push(content_key)` e fa parte di `PREFIX`.
Per evitare una dipendenza circolare, la chiave è legata a `PREFIX0` (byte da 0 a `58 + ext_len`: header ed
estensioni), mentre ogni blocco usa come dati aggiuntivi (AD) l'hash dell'intero `PREFIX`, `ss_header` compreso:

```
content_key = HKDF-SHA512(ikm, salt, "KRYPTOGRAM-KRG4-CONTENT\x00" || SHA-512(PREFIX0), 32)
chunk_ad    = SHA-512(PREFIX)          # PREFIX = PREFIX0 || ss_header, uguale per tutti i blocchi
```

## Impegno sulla chiave (KEY_COMMIT)

XChaCha20-Poly1305 e `secretstream` non impegnano sulla chiave: un cifratore malevolo potrebbe mettere DEK diverse in
slot diversi e cercare un cifrato valido per entrambe («invisible salamander»), così che la stessa busta si apra con
contenuti diversi secondo l'identità usata. Il TLV `KEY_COMMIT` lo impedisce:

```
commit = HKDF-SHA512(ikm, salt = salt, info = "KRG4 key commitment v1\x00" || header[0:58], L = 32)
```

`ikm` è lo stesso di `content_key`: la DEK se ci sono slot (FIDO2, RECIPIENTS, PASS_SLOT), altrimenti `pw_key`. Trovare due
chiavi con lo stesso impegno richiede una collisione su 256 bit di HMAC-SHA-512 (circa 2^128 operazioni). L'impegno è in
`PREFIX0`: `content_key` dipende da esso e la firma, se presente, lo copre. Non può coprire le altre estensioni né sé
stesso, e non serve: le lega già `content_key`. Non rivela la DEK (uscita di una PRF su 32 byte casuali); con la sola
passphrase non dà a chi prova a indovinarla più di quanto dia già il primo blocco (il costo per tentativo resta Argon2id).

Chi apre DEVE:

```
ikm = apri_uno_slot(...)  oppure  pw_key                 # se nessuno slot si apre: ERRORE_AUTENTICAZIONE
atteso = HKDF-SHA512(ikm, salt, "KRG4 key commitment v1\x00" || header[0:58], 32)
se non confronto_tempo_costante(atteso, KEY_COMMIT): ERRORE_AUTENTICAZIONE
content_key = ...                                        # solo ora si deriva la chiave e si decifra il primo blocco
```

`ERRORE_AUTENTICAZIONE` è lo stesso (tipo e messaggio) di uno slot che non si apre e di un blocco alterato; nessun byte
di chiaro è prodotto.

Vettore (`commitment` in `krg4_vectors.json`):

```
ikm    = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
header = 4b5247340400000101010000200000000001202122232425262728292a
         2b2c2d2e2f303132333435363738393a3b3c3d3e3f0000100000000026
commit = d9cc9febc76e49485fa6345db44979f12cadd8554cf8e23827424b995c1dce73
```

### Compatibilità

Il byte di versione resta 0x04: la presenza del TLV distingue le due revisioni. Un lettore precedente rifiuta le buste nuove
(tipo 0x0005 sconosciuto). Una busta **senza** `KEY_COMMIT` (anteprima fino al 23 dicembre 2026) è rifiutata prima di firma
e KDF con «busta KRG4 senza impegno sulla chiave: ricifra»: KRG4 è un'anteprima e accettarla in silenzio permetterebbe a
un cifratore malevolo di omettere l'impegno. Per non perdere dati esistono due eccezioni, solo nella CLI/libreria Python:

- `decrypt --allow-uncommitted` (API: `allow_uncommitted=True`): richiesta esplicita, con avviso, per recuperare il
  contenuto e ricifrarlo. Un impegno presente è comunque verificato, e toglierlo da una busta nuova non serve
  (`content_key` cambia);
- i file di identità `.krgid` già esistenti si aprono ancora: rifiutarli renderebbe illeggibile ogni file cifrato verso
  quell'identità. Sono file locali e la chiave è confrontata con il `.krgpub`, se presente. `identity rewrap` li riscrive
  con l'impegno e la passphrase normalizzata, stessa coppia di chiavi, senza passare dal disco in chiaro (AUD2-2).

`scan` segnala le buste vecchie con rischio «migrare». NXS3, NXS2 e NEXA1 non cambiano.

## Passphrase

La passphrase è una stringa Unicode; i byte in ingresso ad Argon2id sono definiti così (KI-26):

```
nfc  = UTF-8(NFC(passphrase))         # Unicode Standard Annex #15
raw  = UTF-8(passphrase)              # forma grezza: solo per aprire i file esistenti
```

1. **Cifratura**: si DEVE usare `nfc`. Il formato della busta non cambia e non registra quale forma è stata usata.
2. **Decifratura**: si prova `nfc`. Solo se l'**autenticazione** fallisce **e** `raw ≠ nfc` si ripete la derivazione con
   `raw`, per le buste create prima di questa regola. Al massimo **un** secondo tentativo, mai altri; gli errori diversi
   dall'autenticazione (formato, firma, policy, chiavetta assente, memoria) non lo fanno scattare.
3. **Costo**: il secondo tentativo è un'altra Argon2id con gli stessi parametri della busta. Capita solo quando
   l'apertura fallisce e la passphrase non è già normalizzata. Con passphrase solo ASCII `raw = nfc`: byte, risultato e
   costo sono quelli di sempre. I controlli di limiti, firma e policy restano **prima** di ogni KDF.
4. **Errori**: se falliscono entrambi i tentativi l'errore è lo stesso di un tentativo solo. Se apre la forma grezza,
   l'implementazione DOVREBBE avvisare (`legacy_passphrase` in Python, `legacyPassphrase` nel web), senza mostrare la
   passphrase.
5. **YubiKey**: l'output PRF non dipende dalla passphrase e si riusa nel secondo tentativo (un solo PIN e un solo tocco).
6. **Dove si vede il fallimento**: con YubiKey, PASS_SLOT o PSK è l'unwrap della DEK; con la sola passphrase è
   `KEY_COMMIT`. Solo per le buste senza impegno (`--allow-uncommitted` e `.krgid` vecchi) è il primo blocco dello stream,
   controllato **prima** di emettere metadati o dati e solo se `raw ≠ nfc`. Una DEK avvolta correttamente ma diversa da
   quella impegnata, o un errore nei blocchi, non fanno scattare il secondo tentativo. Gli slot provati con un'identità senza PSK non
   dipendono dalla passphrase e si provano una volta sola.
7. **Identità** (`.krgid`): sono buste KRG4, vale la stessa regola.

**Limiti noti (KI-30).** (a) Una busta vecchia creata con una forma non normalizzata (es. `e` + accento combinante) si
apre solo digitando la **stessa** forma: dalla forma composta non si risale a quella grezza. (b) La normalizzazione è
stabile per i caratteri già assegnati, ma un carattere aggiunto a Unicode di recente può essere trattato in modo diverso
da due sistemi con tabelle Unicode di versioni diverse (Python 3.10: Unicode 13; versioni e browser più recenti: tabelle
più nuove).

**Perché NFC.** È la forma indicata da NIST SP 800-63B rev. 4 e risolve il problema reale: lo stesso carattere scritto
precomposto (`é`) oppure come base + accento combinante. Non unifica caratteri distinti: `ﬁ` (legatura) e `fi`, larghezza
piena e normale, spazio unificatore e spazio restano passphrase **diverse**, come nelle versioni precedenti. NFKC (o NFKD,
le forme della rev. 3) li appiattirebbe in silenzio e dipenderebbe da più dati delle tabelle Unicode.

Implementazioni: `kryptogram/passphrase.py` e `web/passphrase.js`, uniche per tutti i percorsi. Vettori:
`tests/vectors/passphrase_unicode_vectors.json`, prodotti e verificati da
`tests/vectors/make_passphrase_unicode_vectors.py --check` e letti anche dai test web.

## Flusso in chiaro

```
u32 meta_len || meta (JSON UTF-8) || data || padding (0x00)
```

- `meta`, chiavi ammesse nell'ordine: `v` (=4, obbligatoria), `size` (int, byte di `data`, obbligatoria), `name`
  (stringa, nome originale del file, opzionale), `ts` (int, opzionale, `|ts| <= 2^53-1`: valori maggiori sono
  rifiutati sia dal cifratore sia dal lettore, come nel Web Terminal), `p` (profilo), `orig` (testo originale per il
  ripristino lossless della traslitterazione, opzionale). JSON compatto, `ensure_ascii=False`. Chiavi sconosciute →
  rifiuto. `meta_len` ≤ 65536. Il lettore rifiuta anche chiavi duplicate e chiavi fuori dall'ordine indicato, valori
  di tipo errato (interi non booleani né decimali: `v`, `size`, `ts`; `p` ∈ {`desktop`, `mobile`, `custom`}; `name` e
  `orig` stringhe codificabili in UTF-8), costanti JSON `NaN`/`Infinity` e oggetti diversi dall'oggetto di primo
  livello. `meta` può occupare più blocchi (fino a 64 KiB con blocchi da 4 KiB).
- Lunghezza logica `L = 4 + meta_len + size`. Lunghezza del flusso `P = max(min_pad, padme(L))`, con `min_pad`
  potenza di 2 ≥ 256 (default 4096) e

```
padme(L): se L < 2: L
          E = floor(log2(L)); S = floor(log2(E)) + 1; z = E - S; mask = 2^z - 1
          return (L + mask) & ~mask
```

- Il flusso di `P` byte è diviso in blocchi di `chunk_size` (l'ultimo può essere più corto, ma non vuoto salvo `P = 0`,
  impossibile qui). Il decifratore ricava `P` dalla sola lunghezza del file: `C` = byte cifrati (file meno prefisso e
  firma), `n = ceil(C / (chunk_size + 17))`, l'ultimo blocco ha `C − (n−1)(chunk_size+17)` byte e deve essere ≥ 18;
  `P = C − 17n`. Non verifica che `P = max(min_pad, padme(L))` (`min_pad` non è nel file), solo `L ≤ P`. Ogni blocco è cifrato con `push(state, blocco, ad = chunk_ad, tag)`; tag `MESSAGE` per tutti tranne
  l'ultimo, `FINAL` per l'ultimo. Ogni blocco cifrato ha `len(blocco) + 17` byte.
- In decifratura: un tag `FINAL` prima della fine, o la fine senza `FINAL`, o byte dopo `FINAL` → errore. Tag diversi
  da `MESSAGE`/`FINAL` (`PUSH`, `REKEY`) → errore. Il padding deve essere tutto 0x00; `4 + meta_len + size ≤ P`
  (controllato appena `meta` è autenticato, prima di scrivere dati). Una busta alterata nella struttura (blocchi tolti,
  aggiunti o riordinati) può fallire con `AuthenticationError` (tag) oppure con un errore di struttura: in ogni caso
  nessun dato va usato.

## Firma

Se SIGNED: `stream_hash = SHA-512(tutti i blocchi cifrati concatenati)` e

```
signature = pq.sign(sk, prefix = PREFIX, ciphertext = stream_hash)     # 4723 byte, in coda al file
```

La chiave pubblica nel TLV SIGNER deve coincidere con quella usata. `stream_hash` è lo SHA-512 dei byte tra la fine di
`ss_header` e l'inizio della firma. In decifratura la firma si verifica **prima** della KDF (richiede una prima lettura
dell'intero file per `stream_hash`); durante la seconda passata (decifratura) il decifratore ricalcola l'hash e rifiuta
il file se è cambiato tra le due letture. Policy del chiamante come NXS3:
`expected_signer` (confronto a tempo costante della chiave composita) e `require_signature`. Una firma presente ma
non valida è sempre un errore.

## Limiti e ordine di verifica

1. magic, versione, flag riservati, suite, kdf_id, limiti KDF, `chunk_size`, `ext_len` e TLV (struttura, ordine,
   tipi, coerenza con i flag, presenza di `KEY_COMMIT`) — tutto prima della KDF;
2. firma (se presente) e policy;
3. Argon2id, eventuale PRF e unwrap della DEK (errore generico se fallisce);
4. impegno sulla chiave (stesso errore generico);
5. decifratura dei blocchi in streaming; il chiamante non deve usare l'output prima del blocco `FINAL` verificato
   (scrivere su file temporaneo e rinominare solo alla fine).

## Codifica testuale e nome del file

Base64url senza padding come NXS3; armatura kg32 con HRP `kgenv`. Estensione consigliata `.krg`. La CLI può dare al
file un nome casuale (`--anonymize`): il nome vero resta solo in `meta.name`. Il ripristino del nome
(`decrypt --restore-name`) usa solo l'ultimo componente di `meta.name` (`/` e `\` sono separatori) e rifiuta nomi
vuoti, `.` e `..`, caratteri di controllo o di formato Unicode (NUL, override bidi, ...), caratteri riservati di
Windows (`<>:"|?*`), nomi di dispositivo Windows, punto o spazio finale e più di 255 byte UTF-8; non sovrascrive
senza `--force`. Con `--restore-name` il nome finale è noto solo dopo l'autenticazione dei metadati, quindi il chiaro
viene scritto in un parziale `<out-dir>/.krg4-<16 hex>.partial` (0600, creato in esclusiva senza seguire link) e
rinominato solo dopo `FINAL`. Se il processo muore (crash, kill, spegnimento) il parziale resta e contiene chiaro **non
autenticato**: a ogni decifratura con `--restore-name` (API: `decrypt_file` con `partial_dir`) l'implementazione rimuove
da `out-dir` i parziali orfani (`cleanup_orphan_partials`): solo nome esatto `.krg4-` + 16 cifre esadecimali minuscole +
`.partial`, file regolare (mai symlink, mai seguiti), non modificati da almeno un'ora (`ORPHAN_PARTIAL_MAX_AGE`) e, su
POSIX, dell'utente corrente con permessi esattamente 0600. Su Windows il controllo di proprietario e permessi non è
disponibile: valgono nome, tipo e età. Nella CLI l'uscita di `encrypt --v4` è binaria (testo solo con `--armor`), perché il formato serve a
file di qualsiasi dimensione.

## Vettori di test

`tests/vectors/krg4_vectors.json`: casi con KDF `m=8192,t=1,p=1` e `chunk_size` piccolo (4096) per avere più blocchi.
`ss_header` è generato casualmente da libsodium, quindi i vettori sono **di sola decifratura** (non si riproducono byte
per byte); il generatore ha `--check` che decifra tutti i vettori e confronta `data` e `meta`. Casi: vuoto, testo breve, dati che superano più
blocchi, con nome, con padding esattamente al confine di un blocco, FIDO2 a 2 slot (PRF finta), firmato (solo verifica:
la firma ML-DSA non è deterministica, il vettore ne contiene una valida). Per l'impegno: il vettore puro
`commitment` e i rifiuti `commitment-*` (DEK diverse tra slot, impegno alterato, impegno assente), costruiti da
`tests/vectors/krg4_forge.py`. `krg4_uncommitted_vectors.json` contiene buste della bozza 1, congelate.

## Da verificare prima della versione definitiva

- Revisione indipendente della costruzione `content_key` / `chunk_ad`.
- Allineamento della firma composita con RFC 10073 (suite futura 0x03).
