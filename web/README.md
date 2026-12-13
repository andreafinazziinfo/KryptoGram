# KryptoGram Web Terminal: note tecniche (`web/`)

Pagina statica e offline (`index.html` + `app.js` + `style.css`), nessuna rete (`connect-src 'none'`).

| File | Ruolo |
| --- | --- |
| `nxs3.js` | NXS3 (docs/spec-nxs3.md): cifratura non firmata, decifratura con **sola verifica** delle firme e FIDO2 (docs/spec-nxs3-fido2.md); `decrypt(env, pass, {prf, expectedSigner, requireSignature})` |
| `kdf-worker.js` | Argon2id in un Web Worker (anche `worker_threads` di Node nei test); `worker-src 'self'`, niente `blob:` |
| `kdf-client.js` | Client del worker; se il worker non parte, KDF sul thread principale con nota visibile |
| `siglabels.js` | Etichette di robustezza della firma (Ed25519 = ambra, mai rifiutata); gancio per la futura etichetta ibrida PQ |
| `vendor/` | libsodium e hash-wasm (vedi `vendor/README.md`) |

## Firme: solo verifica

Il Web Terminal **non firma mai** (nessuna chiave di firma, nessun `signingSeed`: `encrypt` rifiuta ogni opzione di firma).
Le firme si creano solo con la CLI (`kryptogram encrypt --sign-key`). Qui si verificano: la firma e' controllata prima
della KDF, con firmatario atteso e/o "richiedi firma valida". Ed25519 e' sempre segnalato in ambra
("firma Ed25519: non più sufficiente da sola (avviso NSA dic. 2026)"), mai rifiutato. I test costruiscono buste firmate
con un helper solo-test (`test/helpers/signing.js`) o con i vettori Python.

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

`cd web && npm test` (node:test + jsdom). Vettori: `../tests/vectors/*.json` (sola lettura).
