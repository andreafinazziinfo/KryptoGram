# Dipendenze vendorizzate (browser)

File copiati senza modifiche da `node_modules` (installati con `npm install` in `web/`, versioni bloccate
da `package-lock.json`). Servono per far funzionare la pagina offline, senza CDN e senza build.
Ordine di caricamento in `index.html`: `libsodium-sumo.js`, `libsodium-wrappers.js`, `hashwasm-argon2.umd.min.js`, `noble-pq.min.js`, `nxs3.js`, `krg4.js`, `kdf-client.js`, `siglabels.js`, `app.js`.

| File | Pacchetto npm | Versione | Licenza | SHA-256 |
| --- | --- | --- | --- | --- |
| `libsodium-sumo.js` | `libsodium-sumo` (dist/modules-sumo/libsodium-sumo.js) | 0.7.16 | ISC (`LICENSE.libsodium-sumo`) | `8af4b73a41e3712d888070d6f86b753a5d07416bd70e4296673c2cc4129f8c3a` |
| `libsodium-wrappers.js` | `libsodium-wrappers-sumo` (dist/modules-sumo/libsodium-wrappers.js) | 0.7.15 | ISC (`LICENSE.libsodium-wrappers-sumo`) | `b7105ad0513c847eb19aa3b38dde1a2034cfbe689986195d5669dcabe24c8723` |
| `hashwasm-argon2.umd.min.js` | `hash-wasm` (dist/argon2.umd.min.js) | 4.12.0 | MIT (`LICENSE.hash-wasm`) | `dcec617a2e1b700fa132d1583a186cb70611113395e869f2dd6cc82b415d3094` |
| `noble-pq.min.js` | bundle IIFE (global `NoblePQ`) di `@noble/post-quantum` (`ml_dsa87.verify`, `@noble/hashes` `sha3_256`), costruito con esbuild da `scripts/build-vendor.mjs` | post-quantum 0.7.1, hashes 2.4.0, curves 2.4.0 (solo `utils`/`modular`), esbuild 0.28.2 | MIT, Paul Miller (`LICENSE.noble-post-quantum`; stessa licenza per hashes e curves) | `b4987ff540d5306b0c9d9e0d9980980655d0c785d2950d27bb03963a849bdcf9` |

Note:
- `libsodium-sumo.js` contiene il WebAssembly in linea (base64): richiede `'wasm-unsafe-eval'` nella CSP, non `'unsafe-eval'`.
- `hash-wasm` e' usato per Argon2id perche' `crypto_pwhash` di libsodium supporta solo parallelismo p=1.
- Aggiornamento: `cd web && npm update`, ricopiare i file, ricalcolare gli hash (`sha256sum vendor/*.js`).
  Il test `web/test/vendor.test.js` verifica che gli hash in questo file coincidano con i file presenti.

## `noble-pq.min.js` (KRG4: solo verifica)

Non e' una copia di un file di `node_modules`: e' un bundle riproducibile. Esporta solo
`NoblePQ.mlDsa87Verify(sig, msg, publicKey, context) -> boolean` (ML-DSA-87, FIPS 204, con contesto) e
`NoblePQ.sha3_256(bytes)` (impronta della chiave composita, parte del messaggio firmato M'). Nessuna funzione di firma e'
raggiungibile dalla pagina. ECDSA P-384 non e' nel bundle: usa WebCrypto (`crypto.subtle`).

Ricostruzione: `cd web && npm ci && npm run build:vendor` (stampa dimensione e sha256). Il bundle e' deterministico (versioni
bloccate da `package-lock.json`; sorgente: `vendor-src/noble-pq-entry.js`). `test/vendor.test.js` ricostruisce il bundle in
memoria e lo confronta byte per byte con il file presente, oltre a controllarne l'hash in questa tabella.
Aggiornamento: cambiare la versione in `package.json`, `npm install`, `npm run build:vendor`, aggiornare l'hash qui.
