# Specifica del formato KryptoGram NXS3 (KryptoGram v1.1)

Stato: **normativa**. Python (`kryptogram/crypto.py`) e Web Terminal (`web/nxs3.js`) DEVONO produrre e accettare
esattamente questo formato. I vettori di test in `tests/vectors/nxs3_vectors.json` sono la verità di riferimento.

NXS3 è cifratura **simmetrica basata su passphrase** con firma Ed25519 opzionale.
**Non** contiene componenti post-quantum né scambio di chiavi asimmetrico.

## Primitive

| Ruolo | Algoritmo |
| --- | --- |
| KDF | Argon2id (RFC 9106), output 32 byte, versione 0x13 |
| AEAD | XChaCha20-Poly1305 IETF (libsodium `crypto_aead_xchacha20poly1305_ietf_*`), nonce 24 byte |
| Firma (opzionale) | Ed25519 (RFC 8032), firma pura |

Nessun fallback: se una primitiva non è disponibile l'implementazione DEVE fallire con errore esplicito.

La passphrase entra in Argon2id come UTF-8 **senza normalizzazione Unicode** (nessun NFC/NFKC): comportamento attuale di
Python e Web Terminal. La normalizzazione (KI-26) e' una decisione aperta e cambierebbe la derivazione.

## Layout binario

Tutti gli interi sono big-endian.

| Offset | Lunghezza | Campo | Valore |
| --- | --- | --- | --- |
| 0 | 4 | magic | `NXS3` (0x4E 0x58 0x53 0x33) |
| 4 | 1 | version | 0x03 |
| 5 | 1 | flags | bit 0 = SIGNED; bit 1 = FIDO2 (estensione opzionale, vedi `docs/spec-nxs3-fido2.md`); bit 2..7 riservati, DEVONO essere 0 |
| 6 | 1 | kdf_id | 0x01 = Argon2id (unico valore ammesso) |
| 7 | 1 | parallelism | Argon2 `p`, 1..16 |
| 8 | 4 | m_cost_kib | Argon2 memoria in KiB, 8192..1048576 |
| 12 | 4 | t_cost | Argon2 iterazioni, 1..10 |
| 16 | 16 | salt | casuale CSPRNG |
| 32 | 24 | nonce | casuale CSPRNG |
| 56 | 32 | signer_pk | **solo se SIGNED**: chiave pubblica Ed25519 |
| 56 o 88 | N | ciphertext | output AEAD (include tag Poly1305 di 16 byte) |
| fine-64 | 64 | signature | **solo se SIGNED**: firma Ed25519 |

`HEADER` = byte 0..55. `PREFIX` = `HEADER` più `signer_pk` se presente (56 o 88 byte), più il blocco slot se
FIDO2 è impostato (vedi `docs/spec-nxs3-fido2.md`; senza il flag il formato è quello descritto qui, invariato).

### Regole

1. **AAD** dell'AEAD = `PREFIX` intero. Ogni bit dell'header è quindi autenticato.
2. **Firma**: messaggio firmato = `b"KRYPTOGRAM-NXS3-SIG\x00" || PREFIX || ciphertext`.
3. Il parser DEVE rifiutare: magic/versione errati, flag riservati (bit 2..7) ≠ 0, `kdf_id` ≠ 1, parametri KDF fuori
   intervallo (difesa DoS), busta più corta di `PREFIX + 16` (+64 se firmata).
4. **Ordine di verifica in decifratura**: (a) parsing e controllo limiti; (b) se SIGNED, verifica firma *prima*
   della KDF; (c) policy del chiamante; (d) KDF + AEAD.
5. **Policy firma** del decifratore:
   - `expected_signer` fornito → la busta DEVE essere SIGNED e `signer_pk` DEVE coincidere (confronto a tempo
     costante), altrimenti errore.
   - `require_signature=True` senza `expected_signer` → la busta DEVE essere SIGNED (identità restituita al chiamante).
   - Una firma presente ma non valida è SEMPRE un errore, anche senza policy.
6. Il risultato della decifratura riporta `signed` (bool) e `signer_pk` (bytes o null).

## Plaintext interno (prima della cifratura)

```
u32 meta_len || u32 payload_len || meta (JSON UTF-8, meta_len byte) || payload || padding (0x00)
```

- `meta` JSON, chiavi ammesse: `v` (=3, obbligatorio), `ts` (int secondi Unix, opzionale, `|ts| <= 2^53-1`: valori maggiori sono rifiutati da cifratore e lettore, Python e JS; il lettore JS richiede anche `ts >= 0`, Python accetta il segno),
  `p` (`"desktop"` | `"mobile"` | `"custom"`), `orig` (stringa, opzionale: testo originale per ripristino lossless).
  JSON compatto (`separators=(",", ":")`), chiavi in ordine di inserimento come sopra, caratteri non ASCII scritti
  direttamente in UTF-8 senza escape `\uXXXX` (Python `ensure_ascii=False`, equivalente a `JSON.stringify`).
  Il decifratore DEVE rifiutare chiavi sconosciute e tipi errati.
- **Padding a bucket**: sia `L = 8 + meta_len + payload_len`. La lunghezza finale è
  `P = max(min_pad, 2^ceil(log2(L)))`, con `min_pad` (default 4096) che DEVE essere potenza di 2 ≥ 256.
  Così la dimensione rivela solo l'ordine di grandezza, mai la lunghezza esatta.
- In decifratura: verificare `8 + meta_len + payload_len <= len(plaintext)` e che il padding sia tutto 0x00.
  La Web Terminal verifica anche che `len(plaintext)` sia una potenza di 2 ≥ 256 (controllo aggiuntivo, compatibile).

## Profili KDF predefiniti

| Profilo | m_cost_kib | t_cost | parallelism |
| --- | --- | --- | --- |
| `desktop` | 262144 (256 MiB) | 3 | 4 |
| `mobile` | 65536 (64 MiB) | 3 | 2 |

I parametri effettivi sono sempre letti dall'header, mai dedotti dal profilo.

## Codifica testuale

Base64url **senza** padding `=` (RFC 4648 §5). I decoder DEVONO accettare anche la forma con padding.

## Formati legacy (sola lettura)

- `NXS2` e `NEXA1` restano decifrabili in Python per migrazione, mai prodotti.
- `NXS2` ha header non autenticato: se la busta legacy è firmata la firma viene verificata
  (messaggio = header 46 byte || ciphertext); se il chiamante richiede una firma e la busta non è firmata → errore.
- La Web Terminal precedente scriveva `NXS2` con AES-GCM/PBKDF2: formato incompatibile, non supportato.

## Vettori di test

`tests/vectors/nxs3_vectors.json`: lista di oggetti
`{name, passphrase, payload_hex, meta, min_pad, kdf:{m,t,p}, salt_hex, nonce_hex, signing_seed_hex|null, envelope_b64url}`.
I vettori usano `m=8192, t=1, p=1` per essere rapidi; sono generati da Python con salt/nonce fissi e verificati da
entrambe le implementazioni.
