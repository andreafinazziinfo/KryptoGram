# Dipendenze vendorizzate (browser)

File copiati senza modifiche da `node_modules` (installati con `npm install` in `web/`, versioni bloccate
da `package-lock.json`). Servono per far funzionare la pagina offline, senza CDN e senza build.
Ordine di caricamento in `index.html`: `libsodium-sumo.js`, `libsodium-wrappers.js`, `hashwasm-argon2.umd.min.js`, `noble-pq.min.js`, `nxs3.js`, `krg4.js`, `kdf-client.js`, `siglabels.js`, `app.js`.

| File | Pacchetto npm | Versione | Licenza | SHA-256 |
| --- | --- | --- | --- | --- |
| `libsodium-sumo.js` | `libsodium-sumo` (dist/modules-sumo/libsodium-sumo.js) | 0.8.4 | ISC (`LICENSE.libsodium-sumo`) | `a3d0b7eb2c24ba6b5401d88717e65bc6a92786d211bc8b91ed746d24226180f3` |
| `libsodium-wrappers.js` | `libsodium-wrappers-sumo` (dist/modules-sumo/libsodium-wrappers.js) | 0.8.4 | ISC (`LICENSE.libsodium-wrappers-sumo`) | `4e2c5442899321d7d9aea69bef71a3c24a6eab5911b74a5c1ad8bc8c733b0a15` |
| `hashwasm-argon2.umd.min.js` | `hash-wasm` (dist/argon2.umd.min.js) | 4.13.0 | MIT (`LICENSE.hash-wasm`) | `acfe11b015852f593aaddc51116f71dc7850e4551e6b34d42c1f88cf39635f03` |
| `noble-pq.min.js` | bundle IIFE (global `NoblePQ`) di `@noble/post-quantum` (`ml_dsa87.verify`, `@noble/hashes` `sha3_256`), costruito con esbuild da `scripts/build-vendor.mjs` | post-quantum 0.8.0, hashes 2.5.0, curves 2.5.0 (solo `utils`/`modular`), esbuild 0.28.2 | MIT, Paul Miller (`LICENSE.noble-post-quantum`; stessa licenza per hashes e curves) | `3291494a89d23cff7b839283498f06dbf898741396575235220cdedd0cf2033d` |

Note:
- `libsodium-sumo.js` contiene il WebAssembly in linea (base64): richiede `'wasm-unsafe-eval'` nella CSP, non `'unsafe-eval'`.
- `hash-wasm` e' usato per Argon2id perche' `crypto_pwhash` di libsodium supporta solo parallelismo p=1.
- Aggiornamento: `cd web && npm update`, ricopiare i file, ricalcolare gli hash (`sha256sum vendor/*.js`).
  Il test `web/test/vendor.test.js` verifica che gli hash in questo file coincidano con i file presenti **e** che
  `libsodium-sumo.js`, `libsodium-wrappers.js` e `hashwasm-argon2.umd.min.js` siano identici byte per byte ai file
  corrispondenti in `web/node_modules` (installati da `package-lock.json` con `npm ci`): aggiornare solo il README non basta.

## `noble-pq.min.js` (KRG4: solo verifica)

Non e' una copia di un file di `node_modules`: e' un bundle riproducibile. Esporta solo
`NoblePQ.mlDsa87Verify(sig, msg, publicKey, context) -> boolean` (ML-DSA-87, FIPS 204, con contesto) e
`NoblePQ.sha3_256(bytes)` (impronta della chiave composita, parte del messaggio firmato M'). Nessuna funzione di firma e'
raggiungibile dalla pagina. ECDSA P-384 non e' nel bundle: usa WebCrypto (`crypto.subtle`).

Ricostruzione: `cd web && npm ci && npm run build:vendor` (stampa dimensione e sha256). Il bundle e' deterministico (versioni
bloccate da `package-lock.json`; sorgente: `vendor-src/noble-pq-entry.js`). `test/vendor.test.js` ricostruisce il bundle in
memoria e lo confronta byte per byte con il file presente, oltre a controllarne l'hash in questa tabella.
Aggiornamento: cambiare la versione in `package.json`, `npm install`, `npm run build:vendor`, aggiornare l'hash qui.
