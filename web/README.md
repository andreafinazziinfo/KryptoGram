# KryptoGram Web Terminal: note tecniche (`web/`)

Pagina statica e offline (`index.html` + `app.js` + `style.css`), nessuna rete (`connect-src 'none'`).

| File | Ruolo |
| --- | --- |
| `nxs3.js` | NXS3 (docs/spec-nxs3.md): cifratura non firmata, decifratura con **sola verifica** delle firme e FIDO2 (docs/spec-nxs3-fido2.md); `decrypt(env, pass, {prf, expectedSigner, requireSignature})` |
| `krg4.js` | KRG4 (docs/spec-krg4.md, anteprima): **sola decifratura e verifica**, a blocchi (secretstream), HKDF-SHA-512, FIDO2 con la stessa funzione `prf`, firma ibrida ML-DSA-87 + ECDSA P-384 verificata prima della KDF; `decrypt(env, pass, {prf, expectedSigner, requireSignature, onProgress, onMeta})`. Le buste per destinatari a chiave pubblica (flag RECIPIENTS) sono rifiutate: si aprono solo con la CLI |
| `passphrase.js` | Unico punto in cui la passphrase diventa byte (NFC, KI-26), equivalente a `kryptogram/passphrase.py`; va caricato prima di `nxs3.js` e `krg4.js` |
| `kdf-worker.js` | Argon2id in un Web Worker (anche `worker_threads` di Node nei test); accetta salt da 16 byte (NXS3) e da 32 byte (KRG4); `worker-src 'self'`, niente `blob:` |
| `kdf-client.js` | Client del worker; se il worker non parte, KDF sul thread principale con nota visibile |
| `siglabels.js` | Etichette di robustezza della firma: Ed25519 = ambra (mai rifiutata); ibrida ML-DSA-87 + ECDSA P-384 = verde solo con firmatario atteso coincidente, altrimenti ambra "firma valida, firmatario non verificato" |
| `vendor/` | libsodium, hash-wasm e `noble-pq.min.js` (ML-DSA-87 solo verifica + SHA3-256, bundle riproducibile con `npm run build:vendor`; vedi `vendor/README.md`) |
| `vendor-src/`, `scripts/build-vendor.mjs` | sorgente e script di costruzione del bundle `noble-pq.min.js` (esbuild, `@noble/post-quantum` 0.8.0) |

## Passphrase: normalizzazione NFC

`encrypt` usa sempre `UTF-8(NFC(passphrase))`. `decrypt` prova prima quella forma; solo se l'autenticazione fallisce e la
forma digitata e' diversa la prova una volta sola (file creati prima della normalizzazione) e restituisce
`legacyPassphrase: true`: la pagina mostra allora l'avviso ambra «File cifrato con passphrase non normalizzata». Una
passphrase ASCII ha sempre un solo tentativo. La funzione `prf` (YubiKey) e' chiamata una volta sola. Una passphrase passata
come `Uint8Array` si usa cosi' com'e'. Regola completa: `docs/spec-krg4.md`, «Passphrase».

## Firme: solo verifica

Il Web Terminal **non firma mai** (nessuna chiave di firma, nessun `signingSeed`: `encrypt` rifiuta ogni opzione di firma).
Le firme si creano solo con la CLI (`kryptogram encrypt --sign-key`). Qui si verificano: la firma e' controllata prima
della KDF, con firmatario atteso e/o "richiedi firma valida". Ed25519 e' sempre segnalato in ambra
("firma Ed25519: non più sufficiente da sola (avviso NSA dic. 2026)"), mai rifiutato. I test costruiscono buste firmate
con un helper solo-test (`test/helpers/signing.js`) o con i vettori Python.

## KRG4 nel browser (anteprima, solo apertura e verifica)

- Il Vault riconosce il formato dal magic (`KRG4` o `NXS3`). Una busta si apre incollando il Base64url oppure scegliendo un
  file (`.krg`): il file e' letto per intero in memoria, **massimo 512 MiB** (oltre: messaggio chiaro, usare la CLI), ma
  decifrato blocco per blocco; i dati sono resi disponibili solo dopo il blocco `FINAL` verificato.
- Ordine (spec): struttura e limiti -> firma ibrida -> policy (firmatario atteso, richiedi firma) -> Argon2id (+ PRF/YubiKey)
  -> impegno sulla chiave -> blocchi. La firma ibrida e' valida solo se verificano **entrambe** le componenti (nessun corto-circuito): ML-DSA-87 con
  `noble-pq.min.js`, ECDSA P-384 / SHA-384 con **WebCrypto** (`crypto.subtle`, in contesto sicuro: https o `http://localhost`;
  senza WebCrypto una busta firmata e' rifiutata con messaggio chiaro, le non firmate funzionano).
- "Firmatario atteso": chiave pubblica composita (2690 byte = 5380 caratteri esadecimali) incollata o da file `.pqpk`
  (`kryptogram keygen --pq`). Etichetta verde solo se la firma e' valida **e** il firmatario atteso coincide; firma valida
  senza firmatario atteso: ambra "firma valida, firmatario non verificato". L'impronta mostrata e' SHA3-256 della chiave.
- Il nome (`meta.name`) e' mostrato con i caratteri di controllo/bidi neutralizzati; il download usa solo l'ultimo componente
  e rifiuta nomi non sicuri (stesse regole di `decrypt --restore-name`), ripiegando su `decifrato.bin`.
- Impegno sulla chiave (TLV `KEY_COMMIT`, AUD-10): ricalcolato e confrontato a tempo costante prima di decifrare il primo
  blocco; se non coincide, stesso errore di una passphrase errata. Le buste senza impegno (anteprima precedente) sono
  rifiutate prima della KDF (`E_UNCOMMITTED`): si recuperano solo con la CLI (`decrypt --allow-uncommitted`). L'ispettore
  ne mostra comunque la struttura.
- Il browser non cifra in KRG4 e non firma mai (`test/no-signing.test.js`).
- Differenze note rispetto alla CLI: interi di `size` oltre 2^53 sono rifiutati. `meta.ts` oltre 2^53-1 e' rifiutato
  anche dalla CLI Python (KI-16, corretto): `|ts| <= 2^53-1` in KRG4 e NXS3, sia in cifratura sia in lettura.
  Resta una differenza minore: `nxs3.js` rifiuta anche un `ts` **negativo** (richiede un intero sicuro `>= 0`), mentre
  Python accetta `|ts| <= 2^53-1` con segno; `krg4.js` accetta un intero sicuro con segno. Nessuna busta reale ha un `ts`
  negativo (`ts` e' il tempo Unix di cifratura).
- La CSP e' solo nel `<meta>` di `index.html`: se la pagina e' servita da un'origine web imposta anche gli header HTTP
  (`Content-Security-Policy` con `frame-ancestors`, `X-Frame-Options`, `Cross-Origin-*`): vedi `docs/MANUALE.md` sez. 8.

## YubiKey / FIDO2 nel browser

- **Decifratura**: la busta ha il flag FIDO2; servono passphrase + una chiavetta registrata per **questo sito**
  (`rp_id` = `location.hostname`). La pagina chiama WebAuthn con l'estensione PRF e passa l'output a `NXS3.decrypt`.
- **Registrazione**: pulsante "Registra YubiKey per questo sito". La cifratura con YubiKey resta solo nella CLI.
- WebAuthn funziona solo in contesto sicuro: `https://` oppure `http://localhost` (non `file://`, non un indirizzo IP).
  La credenziale vale solo per il nome host con cui e' stata creata.

### Descrittore della credenziale (esportato dal browser, importabile nella CLI)

Contiene solo dati non segreti, gli stessi campi di una voce di `fido2.json` della CLI:

```json
{
  "version": 1,
  "name": "yubikey-web",
  "rp_id": "esempio.github.io",
  "cred_id": "<base64url senza padding>",
  "created": "2026-12-04T10:15:30Z"
}
```

`version` = 1; `name` 1-64 caratteri; `rp_id` = hostname della pagina (ASCII, 1..253); `cred_id` = base64url senza `=`
(1..1023 byte); `created` = UTC `YYYY-MM-DDTHH:MM:SSZ`.

## Test

`cd web && npm test` (node:test + jsdom). Vettori: `../tests/vectors/*.json` (sola lettura), tra cui `krg4_vectors.json` (decifratura
di tutti i casi, FIDO2 con PRF finta e firmati). `test/helpers/krg4enc.js` e' un costruttore di buste KRG4 **solo per i test**
(indipendente da `krg4.js`: HKDF di `node:crypto`) per fabbricare casi limite; non e' mai caricato dalla pagina.
