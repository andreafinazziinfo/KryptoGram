# Dipendenze vendorizzate (browser)

File copiati senza modifiche da `node_modules` (installati con `npm install` in `web/`, versioni bloccate
da `package-lock.json`). Servono per far funzionare la pagina offline, senza CDN e senza build.
Ordine di caricamento in `index.html`: `libsodium-sumo.js`, `libsodium-wrappers.js`, `hashwasm-argon2.umd.min.js`, `nxs3.js`, `app.js`.

| File | Pacchetto npm | Versione | Licenza | SHA-256 |
| --- | --- | --- | --- | --- |
| `libsodium-sumo.js` | `libsodium-sumo` (dist/modules-sumo/libsodium-sumo.js) | 0.7.16 | ISC (`LICENSE.libsodium-sumo`) | `8af4b73a41e3712d888070d6f86b753a5d07416bd70e4296673c2cc4129f8c3a` |
| `libsodium-wrappers.js` | `libsodium-wrappers-sumo` (dist/modules-sumo/libsodium-wrappers.js) | 0.7.15 | ISC (`LICENSE.libsodium-wrappers-sumo`) | `b7105ad0513c847eb19aa3b38dde1a2034cfbe689986195d5669dcabe24c8723` |
| `hashwasm-argon2.umd.min.js` | `hash-wasm` (dist/argon2.umd.min.js) | 4.12.0 | MIT (`LICENSE.hash-wasm`) | `dcec617a2e1b700fa132d1583a186cb70611113395e869f2dd6cc82b415d3094` |

Note:
- `libsodium-sumo.js` contiene il WebAssembly in linea (base64): richiede `'wasm-unsafe-eval'` nella CSP, non `'unsafe-eval'`.
- `hash-wasm` e' usato per Argon2id perche' `crypto_pwhash` di libsodium supporta solo parallelismo p=1.
- Aggiornamento: `cd web && npm update`, ricopiare i file, ricalcolare gli hash (`sha256sum vendor/*.js`).
  Il test `web/test/vendor.test.js` verifica che gli hash in questo file coincidano con i file presenti.
