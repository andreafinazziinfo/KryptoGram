# Primitive e librerie

Elenco di tutto ciò che è crittografia nel progetto, con versioni lette da `pyproject.toml`, `requirements*.txt`,
`web/package.json` e `web/vendor/README.md`. **Nessun algoritmo è inventato e non ci sono cascate di cifrari**: ogni
primitiva viene da una libreria nota. Quello che è specifico del progetto è **come** le primitive sono combinate
(sezione 3): è lì che serve l'occhio del revisore.

## 1. Librerie e versioni

### Python (`pyproject.toml`, `requirements.txt`)

| Libreria | Vincolo | Versione usata alla preparazione | Ruolo | Dove |
| --- | --- | --- | --- | --- |
| PyNaCl | `>=1.5,<2` (obbligatoria) | 1.6.2 | libsodium: XChaCha20-Poly1305, secretstream, Ed25519 | `crypto.py`, `v4.py` |
| argon2-cffi | `>=23.1` (obbligatoria) | 25.1.0 | Argon2id (`hash_secret_raw`, `Type.ID`) | `crypto._argon2id` |
| cryptography | `>=47,<52` (extra `pq`, `mcp`, `dev`) | 51.0.0 (OpenSSL incluso nella wheel) | ML-DSA-87, ML-KEM-1024, ECDSA/ECDH P-384 | `pq.py`, `kem.py` |
| fido2 (python-fido2) | `>=2.0,<3` (extra `yubikey`, `dev`) | 2.2.1 | CTAP2 `hmac-secret` / WebAuthn PRF con la YubiKey | `fido2.py` |
| mcp | `>=1.2` (extra `mcp`) | 2.3.0 | trasporto e schema del server MCP | `mcp_server.py` |
| liboqs-python + liboqs | opzionali; CI: liboqs 0.16.0, `liboqs-python==0.16.0.2` | non installata | (a) backend alternativo **di sola verifica** ML-DSA-87 (`pq._LiboqsBackend`); (b) firma delle release SLH-DSA-SHA2-256s | `pq.py`, `scripts/release/slhdsa.py` |
| blake3 | opzionale | non installata | solo per leggere vecchie buste NXS2 e per CycleLab (fuori perimetro) | `crypto.hash_blake3` |

Le dipendenze Python sono indicate **per intervalli** in `pyproject.toml` (`mcp>=1.2,<3`, `argon2-cffi<26`), e fissate con
hash nei lockfile `requirements.lock`, `requirements-dev.lock`, `requirements-release.lock` (vedi `KNOWN_ISSUES.md`, KI-6, e
`docs/RELEASE.md` sez. 1.6). La CI esegue `pip-audit` sui lockfile.

### JavaScript (Web Terminal; `web/package.json`, versioni esatte, `web/package-lock.json`)

| Libreria | Versione | Ruolo | Copia vendorizzata (`web/vendor/`) |
| --- | --- | --- | --- |
| libsodium-wrappers-sumo (libsodium-sumo, con WebAssembly in linea) | 0.8.4 | XChaCha20-Poly1305, secretstream, Ed25519 (solo verifica), SHA-256/512, `memzero`, `randombytes_buf` | `libsodium-sumo.js`, `libsodium-wrappers.js` |
| hash-wasm | 4.13.0 | Argon2id (libsodium `crypto_pwhash` supporta solo p=1) | `hashwasm-argon2.umd.min.js` |
| @noble/post-quantum | 0.8.0 (con @noble/hashes 2.5.0 e @noble/curves 2.5.0, solo `utils`/`modular`) | **solo** `ml_dsa87.verify` e `sha3_256`, nel bundle `noble-pq.min.js` costruito con esbuild 0.28.2 da `web/scripts/build-vendor.mjs` | `noble-pq.min.js` |
| WebCrypto (`crypto.subtle`, API del browser) | — | verifica ECDSA P-384 / SHA-384 (richiede contesto sicuro) | — |
| WebAuthn con estensione PRF (API del browser) | — | secondo fattore YubiKey | — |
| jsdom 31.3.0 | solo test | ambiente DOM dei test Node | — |

La libreria `@noble/post-quantum` dichiara di **non** essere stata auditata in modo indipendente e di non garantire il
tempo costante (`docs/pq-design.md`, sezione 2): per questo la Web Terminal la usa **solo per verificare**, mai per
firmare.

## 2. Primitive: dove, con quale libreria, uso standard?

Legenda «uso standard»: **sì** = chiamata diretta all'API della libreria con i parametri del relativo standard;
**sì (impl. propria)** = algoritmo standard ma implementato nel progetto sopra primitive della libreria (da rileggere
con attenzione); **no** = costruzione propria (descritta in sezione 3).

| Primitiva | Dove si usa (file → funzione) | Libreria | Uso standard? |
| --- | --- | --- | --- |
| **XChaCha20-Poly1305 (AEAD IETF, nonce 24 byte)** | NXS3: corpo e slot FIDO2 (`crypto.py` → `encrypt_xchacha20`, `decrypt_xchacha20`, `pack_nxs3_envelope`, `_build_fido2_slots`). KRG4: avvolgimento della DEK negli slot RECIPIENTS, PASS_SLOT e FIDO2 (`v4.py` → `encrypt_stream`, `_unwrap_dek`, `_try_identities`, `_open_recipients_envelope`). Web: `nxs3.js`, `krg4.js` (slot) | libsodium via PyNaCl (`crypto_aead_xchacha20poly1305_ietf_*`); libsodium-wrappers-sumo nel browser | **sì**. Nonce da 24 byte casuali (`os.urandom` / `randombytes_buf`), chiave diversa per ogni uso; l'AAD cambia secondo il contesto (vedi sezione 3) |
| **`crypto_secretstream_xchacha20poly1305`** | KRG4: flusso a blocchi del contenuto (`v4.py` → `encrypt_stream`: `init_push`, `push` con tag MESSAGE/FINAL; `decrypt_stream`: `init_pull`, `pull`). Web: `krg4.js` → `decrypt` | libsodium (PyNaCl `nacl.bindings`, libsodium-wrappers-sumo) | **sì**; un solo flusso per busta, AD per blocco = `SHA-512(PREFIX)` (vedi sezione 3) |
| **Argon2id** | NXS3 e KRG4: passphrase → chiave a 32 byte (`crypto.py` → `_argon2id`, `derive_key_argon2id`, `validate_kdf_params`; usata da `v4.py`). Web: `nxs3.js`, `krg4.js` → `deriveKey`; `kdf-worker.js` → `handleRequest` | argon2-cffi (`hash_secret_raw`, `Type.ID`); hash-wasm `argon2id` | **sì**. Profili e limiti sotto |
| **HKDF-SHA-512** (RFC 5869) | KRG4: tutte le derivazioni (`v4.py` → `hkdf_sha512`, `_content_key`, `_key_commitment`, `_slot_key`, `_recipient_key`, `_pass_slot_key`); recupero (`kem.py` → `_hkdf_sha512`, `recovery_keypair`). Web: `krg4.js` → `hkdfSha512`, `hmacSha512` | **nessuna libreria HKDF**: costruzione RFC 5869 sopra `hmac` e `hashlib.sha512` di Python; nel browser sopra SHA-512 di libsodium | **sì (impl. propria)**. Tre copie in Python (`v4.hkdf_sha512`, `kem._hkdf_sha512`, `crypto.hkdf_sha256`) e una in JS, verificate solo da vettori e test incrociati |
| **HKDF-SHA-256** | NXS3: solo chiave di slot FIDO2 (`crypto.py` → `hkdf_sha256`, `_slot_key`). Web: `nxs3.js` | come sopra | **sì (impl. propria)** |
| **ML-DSA-87 (FIPS 204), con contesto** | Firma ibrida KRG4 (`pq.py` → `sign`, `verify`, `_CryptographyBackend`). Web: verifica in `krg4.js` con `NoblePQ.mlDsa87Verify` | `cryptography` ≥ 47 (OpenSSL 3.5+) per firma e verifica; liboqs solo verifica; @noble/post-quantum solo verifica (browser) | **sì**. Chiave segreta = seme da 32 byte (`from_seed_bytes`); contesto `KRYPTOGRAM-KRG4-MLDSA87-P384-v1`; la firma è su un messaggio composito (sezione 3) |
| **ECDSA P-384 / SHA-384, nonce deterministico (RFC 6979)** | Seconda metà della firma ibrida (`pq.py` → `_p384_sign`, `_p384_verify`). Web: `krg4.js` con WebCrypto | `cryptography` (`deterministic_signing=True`); WebCrypto nel browser | **sì**. Firma `r‖s` a 96 byte (non DER); si controlla solo `1 ≤ r,s < n` (nessuna regola high-S) |
| **ML-KEM-1024 (FIPS 203)** | Parte post-quantum del KEM ibrido (`kem.py` → `encapsulate`, `decapsulate`, `RecipientSecretKey`) | `cryptography` (`MLKEM1024PrivateKey.from_seed_bytes`, rifiuto implicito) | **sì**. Chiave segreta = seme `d‖z` da 64 byte. Nessuna implementazione nel browser (le buste per destinatari si aprono solo con la CLI); in test `@noble/post-quantum` è usata per un confronto incrociato (`tests/test_kem.py`, `tests/vectors/kem_noble_check.mjs`) |
| **ECDH P-384** | Parte classica del KEM ibrido (`kem.py` → `encapsulate`, `decapsulate`); chiave effimera per ogni cifratura | `cryptography` (`ec.ECDH`) | **sì**. Segreto condiviso = coordinata x (48 byte); punto `ct_T` validato in Python puro prima dell'ECDH (`point_on_curve`, `validate_ciphertext`) |
| **SHA3-256** | Combinatore del KEM, impronta della chiave pubblica composita (`pq.py` → `CompositePublicKey.fingerprint`), `rid` dei destinatari (`kem.py` → `RecipientPublicKey.rid`). Web: `NoblePQ.sha3_256` | `hashlib` (Python); @noble/hashes (browser) | **sì** |
| **SHA-512 / SHA-256 / SHA-384** | SHA-512: AD dei blocchi, `content_key`, hash del flusso cifrato per la firma (`v4.py`); SHA-256: trasformazione dell'input PRF (`fido2.py` → `webauthn_prf_salt`); SHA-384 dentro ECDSA | `hashlib`; libsodium (`crypto_hash_sha512`) nel browser | **sì** |
| **Padmé** (PURBs, Nikitin et al. 2019) | KRG4: lunghezza del flusso in chiaro (`v4.py` → `padme`, `encrypt_stream`; `min_pad` ≥ 256, potenza di 2). NXS3 usa invece bucket a potenza di 2 (`crypto.py` → `_bucket_size`) | nessuna (10 righe di aritmetica intera) | **sì (impl. propria)** della formula pubblicata |
| **codex32 / BIP-93** (Shamir su GF(32), checksum BCH) | Quote di recupero (`recovery.py` → `split_secret`, `recover_secret`, `parse_share`, `ms32_*`, `bech32_lagrange`); vettori ufficiali in `tests/vectors/codex32_vectors.json` | **nessuna libreria**: implementazione propria del BIP-93 | **sì (impl. propria)**. Soglia 2..9, fino a 31 quote, segreti da 16 a 64 byte |
| **FIDO2 `hmac-secret` / WebAuthn PRF** | Secondo fattore (`fido2.py` → `YubikeyPrfProvider.evaluate`, `webauthn_prf_salt`); slot in `crypto.py` (NXS3) e `v4.py` (KRG4). Browser: `app.js` (WebAuthn con `prf`) | python-fido2; WebAuthn del browser | **sì**. Input PRF di 32 byte casuali per slot, output a 32 byte; `FakePrfProvider` è solo per test |
| **Ed25519** (legacy NXS3) | Firma opzionale di NXS3 (`crypto.py` → `sign_detached`, `verify_detached`, `SIG_CONTEXT`); Web: sola verifica in `nxs3.js` | libsodium (`crypto_sign_detached`, `crypto_sign_verify_detached`) | **sì**. Non post-quantum: segnalata come «non più sufficiente da sola», mai rifiutata automaticamente |
| **SLH-DSA-SHA2-256s (FIPS 205)** | **Solo** firma offline delle release (`scripts/release/slhdsa.py`); mai nel percorso utente dei dati | liboqs + liboqs-python | **sì**. Chiave pubblica 64 B, firma 29792 B |
| HMAC-SHA-256 con «pepper» | Helper applicativo separato (`crypto.py` → `derive_key_argon2id` con `pepper`); **NXS3 e KRG4 non lo usano** | `hmac` | fuori perimetro |
| BLAKE2b-256 / BLAKE3 | Solo controllo d'integrità delle vecchie buste NXS2 e di CycleLab | `hashlib`, `blake3` | fuori perimetro |

### Argon2id: parametri e profili reali

Valori letti da `kryptogram/crypto.py` (`KDF_PARAMS`, costanti `M_COST_*`, `T_COST_*`, `P_*`).

| Profilo | Memoria | Iterazioni (t) | Parallelismo (p) |
| --- | --- | --- | --- |
| `desktop` (predefinito, `KDFProfile.DESKTOP_VAULT`) | 262144 KiB (256 MiB) | 3 | 4 |
| `mobile` (`KDFProfile.MOBILE_TERMINAL`) | 65536 KiB (64 MiB) | 3 | 2 |
| `custom` | da `kryptogram calibrate` (profili in `profiles.json`), nei limiti sotto | | |

- **Limiti accettati in lettura** (difesa DoS: l'intestazione è controllata da un attaccante): memoria 8192..1048576 KiB,
  t 1..10, p 1..16 (`validate_kdf_params`; stessi limiti in `web/kdf-worker.js`).
- Sale: 16 byte in NXS3, **32 byte** in KRG4 (`SALT_LEN`); chiave derivata 32 byte; versione Argon2 predefinita delle
  librerie. I parametri e il sale sono nell'intestazione autenticata.
- Gancio di test insicuro: `KRYPTOGRAM_TEST_FAST_KDF=1` fa usare m=8192, t=1, p=1 in cifratura (vedi `KNOWN_ISSUES.md`).
- KRG4 con `kdf_id` 0 (nessuna KDF) è ammesso solo con destinatari a chiave pubblica e senza passphrase/FIDO2/PSK;
  `m`, `t`, `p` devono essere 0.

## 3. Costruzioni specifiche del progetto da guardare con più attenzione

Le specifiche dicono cosa **deve** succedere; il revisore è invitato a confrontarle con il codice e a contestarle.
Notazione come nelle specifiche: `PREFIX0 = header(58) ‖ estensioni`, `PREFIX = PREFIX0 ‖ ss_header(24)`.

### 3.1 Combinatore del KEM ibrido (`kem.py` → `_combine`, `encapsulate`, `decapsulate`)

```
ss = SHA3-256( ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384" )      ss_T = coordinata x di ECDH(esk, ek_T)
ct = ct_PQ(1568) ‖ ct_T(97)   ek = ek_PQ(1568) ‖ ek_T(97)
```

Segue la bozza CFRG sui KEM ibridi concreti (istanza `ml_kem1024_p384`; byte per byte uguale a `@noble/post-quantum` nel
test incrociato) ma la conformità alla bozza è **«da verificare»** (`docs/pq-design.md`, domande aperte, punto 3).
Si osservi che `ct_PQ` ed `ek_PQ` non entrano nell'hash (si fa affidamento sul legame implicito di ML-KEM). Per ogni
destinatario `ss` alimenta poi HKDF-SHA-512 (`_recipient_key`) con `info = "KRYPTOGRAM-KRG4-RECIPIENT\x00" ‖ ct`.

### 3.2 Derivazione delle chiavi KRG4 (`v4.py`)

```
pw_key      = Argon2id(UTF-8(NFC(passphrase)), salt32, m, t, p)          # solo se kdf_id = 1; ripiego grezzo: KI-26
content_key = HKDF-SHA512(ikm, salt, "KRYPTOGRAM-KRG4-CONTENT\x00" ‖ SHA-512(PREFIX0), 32)
chunk_ad    = SHA-512(PREFIX)                                            # AD di ogni blocco secretstream
ikm         = pw_key                          (solo passphrase)
            = DEK                             (con slot FIDO2 o RECIPIENTS: DEK casuale a 32 byte)
slot FIDO2  = HKDF-SHA512(pw_key ‖ prf_out, salt, "…FIDO2-SLOT\x00" ‖ rp_id ‖ cred_id, 32)
slot destin.= HKDF-SHA512(ss_i ‖ psk, salt, "…RECIPIENT\x00" ‖ ct_i, 32)       psk = pw_key se flag PSK, altrimenti vuoto
slot passph.= HKDF-SHA512(pw_key, salt, "…PASS-SLOT\x00", 32)
wrapped_dek = XChaCha20-Poly1305(chiave di slot, nonce casuale 24 B, DEK, AAD = header[0:58])
KEY_COMMIT  = HKDF-SHA512(ikm, salt, "KRG4 key commitment v1\x00" ‖ header[0:58], 32)      # TLV 0x0005, obbligatorio
```

Punti da guardare: la chiave del contenuto è legata a `PREFIX0` (header + estensioni) ma non a `ss_header` (che è prodotto
dopo, da `init_push`): il legame a `ss_header` passa solo da `chunk_ad`. L'AAD dei wrap è **solo l'header fisso**
(58 byte), non le estensioni (la specifica lo giustifica: le estensioni non possono riferirsi a sé stesse; il legame
passa da `content_key`). Salt e `info` sono separati per scopo con etichette `KRYPTOGRAM-KRG4-*`.

**Impegno sulla chiave** (AUD-10; `_key_commitment`, `_check_commitment`; `krg4.js` → `keyCommitment`): né XChaCha20-Poly1305
né secretstream impegnano sulla chiave. `KEY_COMMIT` fissa `ikm`: si ricalcola dopo l'apertura di uno slot e si confronta
a tempo costante prima di derivare `content_key`. La sicurezza richiesta è la resistenza alle collisioni di HKDF-SHA-512
troncato a 256 bit con `salt` e `info` fissi e `ikm` scelto dall'attaccante (32 byte): circa 2^128 operazioni classiche.

### 3.3 Firma ibrida su SHA-512 del flusso cifrato (`pq.py` → `signed_message`, `sign`, `verify`; `v4.py`)

```
stream_hash = SHA-512(blocchi cifrati)         # dalla fine di ss_header all'inizio della firma
M'          = "KRYPTOGRAM-KRG4-HSIG-P384\x00" ‖ SHA3-256(pk_composita) ‖ u32_be(len(PREFIX)) ‖ PREFIX ‖ stream_hash
firma       = ML-DSA-87(M', contesto "KRYPTOGRAM-KRG4-MLDSA87-P384-v1") ‖ ECDSA-P384-SHA384(M')     # 4627 + 96 = 4723 byte
```

Valida solo se **entrambe** le componenti verificano (nessun corto-circuito). La chiave pubblica composita (2690 byte) è
nel TLV SIGNER dentro l'header autenticato. Non segue il formato dei composti IETF (`docs/pq-design.md`, sezione 3:
differenze elencate, allineamento rinviato a una futura suite 0x03). La firma si verifica **prima** della KDF con una
prima passata sul file, e la seconda passata (decifratura) ricontrolla che il file non sia cambiato.

### 3.4 Padding Padmé e lunghezza (`v4.py` → `padme`, `stream_layout`, `_PlainParser`)

`P = max(min_pad, padme(4 + meta_len + size))`. Il decifratore ricava `P` solo dalla dimensione del file e controlla che
`4 + meta_len + size ≤ P` e che il resto sia tutto 0x00; **non** controlla che `P` sia quello che Padmé avrebbe prodotto
(`min_pad` non è nel file). Il metadato `size` è autenticato; il padding no oltre al fatto che è dentro blocchi autenticati.

### 3.5 Slot FIDO2 «LUKS-style» (`v4.py` → `_prepare_slots`, `_slots_block`, `_unwrap_dek`; `crypto.py`)

DEK casuale avvolta per ogni credenziale (fino a 8 slot), con chiave di slot da passphrase **e** output PRF. Ogni slot
porta `rp_id`, `cred_id`, input PRF casuale da 32 byte, nonce e DEK avvolta. In apertura si interroga la chiavetta per
gruppo di `rp_id` e si prova lo slot corrispondente alla credenziale usata.

### 3.6 Destinatari anonimi (`v4.py` → `_parse_recipients`, `_try_identities`, `_open_recipients_envelope`)

Fino a 16 voci `kem_suite ‖ ct(1665) ‖ wrap_nonce ‖ wrapped_dek`, **senza identificativo del destinatario**: in apertura
si decapsula e si prova l'unwrap con ogni voce e ogni identità, senza uscita anticipata dopo un successo; ML-KEM usa il
rifiuto implicito. Con il flag PSK la chiave di ogni slot include `pw_key`. Slot PASS_SLOT facoltativo; con `kdf_id` 0
nessun segreto serve per cifrare («AI cieca»).

### 3.7 Destinatario di recupero derivato dalle quote codex32 (`kem.py` → `recovery_keypair`; `identity.py` → `public_from_recovery`)

```
seed_PQ = HKDF-SHA512(secret, salt="KRYPTOGRAM-RECOVERY-v1", info="mlkem1024", 64)
scalare = primo candidato valido di HKDF-SHA512(secret, salt, info="p384" ‖ u8(i), 48), i = 0,1,…   (rifiuto se 0 o ≥ n)
```

Il «segreto» è quello ricostruito dalle quote Shamir (16..64 byte, default 32). Chiunque ottenga K quote può quindi
derivare la chiave che apre **ogni** file cifrato verso il destinatario di recupero; non c'è KDF lenta in questa
derivazione (il segreto è ad alta entropia per costruzione, ma può essere anche una passphrase codificata
(`recovery.py` → `encode_passphrase_secret`): vedi `QUESTIONS.md`).

### 3.8 Altro che il revisore troverà nel codice

- Metadati JSON canonici (`v4.py` → `_parse_meta`, `_build_meta`): ordine delle chiavi e duplicati controllati in lettura.
- Scrittura atomica `.partial` (0600) e rinomina (`atomic_write`, `_open_partial`, `_commit`).
- Identità su disco: `.krgid` è una normale busta KRG4 (con `min_pad` 256) che contiene la chiave segreta di 113 byte.
