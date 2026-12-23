# KRG4, estensione: destinatari a chiave pubblica (Fase C)

Stato: **normativa, bozza 1** (5 dicembre 2026); **implementata, anteprima** (`kryptogram/kem.py`,
`kryptogram/identity.py`, `kryptogram/v4.py`, CLI `identity` / `encrypt --to` / `decrypt --identity|--recovery`; vettori in
`tests/vectors/krg4_recipients_vectors.json`, KEM confrontato con `@noble/post-quantum` in CI). Come il resto di KRG4
resta in anteprima fino alla revisione indipendente. Estende `docs/spec-krg4.md`. Dal 23 dicembre 2026 ogni busta
porta anche il TLV `KEY_COMMIT` (AUD-10, `spec-krg4.md`).

Obiettivo: cifrare un file **senza conoscere alcun segreto**, usando solo una chiave pubblica. Serve a tre cose:
l'agente AI che cifra senza poter decifrare ("AI cieca"), il segreto di recupero Shamir come destinatario di ogni
file, e più identità per lo stesso utente (PC, riserva). Dopo l'avviso NSA del 2 dicembre 2026 il KEM è ibrido
**ML-KEM-1024 + ECDH P-384** (livello CNSA 2.0); X25519 non è usato.

## KEM ibrido (kem_suite 0x01, istanza MLKEM1024-P384)

```
ek = ek_PQ (1568) || ek_T (97, punto P-384 SEC1 non compresso)          # 1665 byte
ss_PQ, ct_PQ = ML-KEM-1024.Encaps(ek_PQ)                               # 32 B, 1568 B
esk effimero P-384; ct_T = punto pubblico di esk (97 B); ss_T = coordinata x di ECDH(esk, ek_T) (48 B)
ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")       # 32 byte
ct = ct_PQ || ct_T                                                     # 1665 byte
```

Il combinatore segue l'istanza MLKEM1024-P384 delle bozze CFRG sui KEM ibridi concreti. L'implementazione DEVE
coincidere byte per byte con `ml_kem1024_p384` di `@noble/post-quantum` (verificato da un test incrociato): se le due
fonti divergono, prevale la bozza CFRG e la differenza va documentata qui prima di andare oltre.

Decapsulazione: validare `ct_T` (sulla curva, non all'infinito) prima dell'ECDH; ML-KEM usa il rifiuto implicito.

## Chiavi

- **Chiave pubblica di destinatario** (file `.krgpub`, anche armatura kg32 con HRP `kgpk`):
  `0x01 (kem_suite) || ek` = 1666 byte. Identificativo: `rid = SHA3-256(chiave pubblica)`, mostrato come Sigillo.
- **Chiave segreta** (64 + 48 byte): `seed_PQ` (64 byte, `d || z` di FIPS 203) e scalare P-384 (48 byte, 1..n-1).
- **Identità** (file `.krgid` nella cartella di configurazione): la chiave segreta (`0x01 || seed_PQ || scalar`, 113 byte)
  cifrata come busta **KRG4** ordinaria con passphrase ed eventuale YubiKey, `meta.name` = nome dell'identità.
  La chiave segreta non esiste mai in chiaro su disco.
- **Destinatario di recupero**: derivato in modo deterministico dal segreto di recupero codex32 (16..64 byte, BIP-93):
  `seed_PQ = HKDF-SHA512(secret, salt="KRYPTOGRAM-RECOVERY-v1", info="mlkem1024", 64)`;
  scalare P-384 = primo candidato valido di
  `HKDF-SHA512(secret, salt="KRYPTOGRAM-RECOVERY-v1", info="p384" || u8(i), 48)` per i = 0, 1, … (rifiuto se 0 o ≥ n).
  Così le quote su carta bastano a ricostruire la chiave che apre ogni file.
  La derivazione **non ha una KDF lenta**: la chiave pubblica di recupero (che può stare sul server dell'AI) permette di
  verificare offline ogni ipotesi sul segreto. Per questo il segreto deve essere **ad alta entropia** (master secret
  casuale di `recovery new`, ≥ 128 bit). `identity from-recovery` (e `identity.public_from_recovery`) **rifiuta** un
  segreto che sia la cornice di passphrase di `recovery split --passphrase` (`"KP" || len || UTF-8 || zeri`,
  `spec-recovery.md` §4) e non produce alcuna chiave pubblica. La sola decifratura (`decrypt --recovery`) non cambia:
  `kem.recovery_keypair` accetta ancora qualunque segreto di 16..64 byte, quindi le buste già create restano apribili.
  Formato KRG4 e vettori invariati. Un segreto casuale di 16 byte ha probabilità trascurabile (< 2^-30) di sembrare
  una cornice; in quel caso basta generare un nuovo set.
  `recovery split` con un segreto **esadecimale fornito dall'utente** (non generato da `recovery new`) mostra un avviso
  forte e prosegue solo con conferma interattiva o con `--accept-user-secret` (AUD-5): un hex «fatto a mano» (per
  esempio l'hash di una frase) è a bassa entropia e la chiave pubblica di recupero ne permetterebbe il dizionario offline.
  **Lavoro futuro (non implementato, cambierebbe il formato):** un destinatario di recupero v2 con una KDF lenta a
  parametri fissi (Argon2id) applicata al segreto prima di HKDF, con nuovo `salt`/etichetta di versione e nuovi vettori;
  il destinatario v1 resterebbe leggibile. Finché non esiste, la sola difesa è l'alta entropia del segreto.

## Layout: nuove estensioni e flag

Flag di KRG4: bit 2 = **RECIPIENTS**, bit 3 = **PSK** (bit 4..7 restano 0).

| Tipo TLV | Nome | Contenuto |
| --- | --- | --- |
| 0x0003 | RECIPIENTS | `u8 n (1..16)`, poi per ognuno: `u8 kem_suite (0x01) || ct (1665) || wrap_nonce (24) || wrapped_dek (48)` |
| 0x0004 | PASS_SLOT | `wrap_nonce (24) || wrapped_dek (48)` |
| 0x0005 | KEY_COMMIT | impegno sulla DEK (32), obbligatorio: `spec-krg4.md` |

Non c'è alcun identificativo del destinatario nella busta (anonimato): in decifratura si provano tutti gli slot. I TLV
restano in ordine crescente di tipo; RECIPIENTS presente sse flag RECIPIENTS.

## Chiave del file

Con RECIPIENTS la busta usa sempre una **DEK** casuale (32 byte) avvolta per ogni modo di apertura:

| Slot | Chiave di avvolgimento |
| --- | --- |
| destinatario i | `HKDF-SHA512(ikm = ss_i || psk, salt, info = "KRYPTOGRAM-KRG4-RECIPIENT\x00" || ct_i, 32)` |
| PASS_SLOT | `HKDF-SHA512(ikm = pw_key, salt, info = "KRYPTOGRAM-KRG4-PASS-SLOT\x00", 32)` |
| FIDO2 | come `spec-krg4.md` (usa `pw_key || prf_out`) |

- `psk` = `pw_key` (Argon2id della passphrase) se il flag **PSK** è attivo, altrimenti stringa vuota. Con PSK il file
  resta protetto anche se cadessero sia ML-KEM sia P-384, ma per aprirlo serve anche la passphrase.
- **PSK e FIDO2 non si combinano** (AUD-4). Gli slot FIDO2 avvolgono la DEK con `pw_key || prf_out`, senza alcun
  contributo dell'identità: con PSK + FIDO2 chi ha passphrase + YubiKey aprirebbe la busta senza identità, e la regola
  «identità E passphrase» sarebbe solo un controllo del decifratore. Un cifratore conforme NON DEVE quindi produrre
  buste con i flag `PSK` e `FIDO2` insieme (l'implementazione solleva `ValueError`; la CLI rifiuta `--psk` con
  `--fido2`/`--fido2-name`). Le buste PSK+FIDO2 create da versioni precedenti restano **leggibili** (nessun vettore le usa,
  ma potrebbero esistere file legittimi): il decifratore di riferimento le apre solo dagli slot dei destinatari (identità
  E passphrase) e **non prova mai gli slot FIDO2** quando il flag PSK è attivo; la CLI avvisa di ricifrarle. Limite di
  garanzia per quelle buste: la richiesta dell'identità non è crittografica, un decifratore diverso apre con passphrase +
  YubiKey. Formato, flag e vettori non cambiano.
- `wrapped_dek = XChaCha20-Poly1305(chiave, wrap_nonce, DEK, aad = header[0:58])`.
- `ikm` per `content_key` = DEK (come per FIDO2 in `spec-krg4.md`).
- **kdf_id = 0x00 (nessuna KDF)** è ammesso solo se non ci sono PASS_SLOT, FIDO2 né PSK: in quel caso `m`, `t`, `p`
  devono essere 0 e la cifratura non richiede alcun segreto (modalità "AI cieca"). In tutti gli altri casi kdf_id = 0x01
  con i limiti di `spec-krg4.md`.
- Una busta con RECIPIENTS e senza PASS_SLOT si apre solo con un'identità o con il recupero.

## Una sola DEK per tutti gli slot (AUD-10)

Chi crea una busta (anche l'AI cifrante) sceglie il contenuto di ogni slot. L'impegno `KEY_COMMIT` obbliga tutti gli slot
validi a portare la stessa DEK:

```
per ogni identità e ogni slot: ss = Decaps(ct_i); dek = unwrap(HKDF(ss || psk, ...), wrapped_dek_i)   # nessuna uscita anticipata
dek = prima DEK aperta (poi PASS_SLOT, poi FIDO2); nessuna: ERRORE_AUTENTICAZIONE
se HKDF-SHA512(dek, salt, "KRG4 key commitment v1\x00" || header[0:58], 32) != KEY_COMMIT: ERRORE_AUTENTICAZIONE
```

Esempio: slot dell'identità con DEK1, slot di recupero con DEK2, impegno su DEK1. L'identità apre la busta, il recupero
fallisce con lo stesso errore di un'identità estranea, senza decifrare alcun blocco. Limite: l'impegno garantisce che non
esistano **due contenuti diversi**, non che ogni slot funzioni. Un cifratore malevolo può sempre scrivere uno slot
inservibile (DEK errata o byte casuali); lo si scopre solo provando ad aprire la busta con quell'identità.

## Ordine di verifica in decifratura

Come `spec-krg4.md` (struttura e limiti prima di tutto, poi firma e policy). Poi, nell'ordine scelto dal chiamante:
identità (decapsula ogni slot, prova l'unwrap, errore generico se nessuno si apre), recupero, passphrase, YubiKey.
Con il flag PSK si usano solo gli slot dei destinatari (servono identità e passphrase; gli slot FIDO2 eventualmente
presenti in buste legacy sono ignorati, vedi sopra).
Il tempo dei tentativi non deve rivelare quale slot ha funzionato oltre al minimo inevitabile (provare tutti gli slot
anche dopo un successo è raccomandato).

## Vettori

`tests/vectors/krg4_recipients_vectors.json`, di sola decifratura: identità con seed fissi, destinatario di recupero da
un segreto codex32 fisso, combinazioni (solo destinatari, destinatari + passphrase, PSK, destinatario + FIDO2, firmata),
e il caso kdf_id 0x00. `forged`: due buste con DEK diverse negli slot (AUD-10). Più un vettore KEM puro (seed, ek, ct, ss) verificato anche con `@noble/post-quantum`.
