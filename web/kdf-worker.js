/**
 * KryptoGram - Web Worker per Argon2id (docs/spec-nxs3.md).
 *
 * Sposta la derivazione della chiave fuori dal thread principale, cosi' l'interfaccia non si blocca.
 * Lo stesso file funziona in tre contesti:
 *   - Web Worker classico (browser): `new Worker('web/kdf-worker.js')`; carica hash-wasm con importScripts
 *     (vendor/hashwasm-argon2.umd.min.js, relativo a questo file). CSP: serve `worker-src 'self'`; niente blob:.
 *   - worker_threads di Node (test): `new Worker(path)`; hash-wasm via require.
 *   - modulo Node: `require('./kdf-worker.js')` espone handleRequest() come funzione pura (testabile direttamente).
 *
 * Protocollo (postMessage):
 *   dal worker, appena pronto:  { type: 'ready' }
 *   richiesta:  { id, type: 'argon2id', password: Uint8Array, salt: Uint8Array(16 per NXS3, 32 per KRG4), m, t, p }
 *   risposta:   { id, ok: true, key: Uint8Array(32) }  oppure  { id, ok: false, error: { name, message } }
 * I limiti di m/t/p sono gli stessi di docs/spec-nxs3.md (difesa DoS) e sono ricontrollati qui.
 */
(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
    let wt = null;
    try { wt = require('worker_threads'); } catch (e) { wt = null; }
    if (wt && !wt.isMainThread && wt.parentPort) {
      const port = wt.parentPort;
      const hw = require('hash-wasm');
      port.on('message', async (req) => {
        const res = await api.handleRequest(req, hw);
        port.postMessage(res);
      });
      port.postMessage({ type: 'ready' });
    }
  } else if (typeof importScripts === 'function') {
    importScripts('vendor/hashwasm-argon2.umd.min.js');
    root.onmessage = async (ev) => {
      const res = await api.handleRequest(ev.data, root.hashwasm);
      if (res.ok) {
        res.key = Uint8Array.from(res.key); // copia: il buffer originale puo' essere una vista sulla memoria wasm
        root.postMessage(res, [res.key.buffer]);
      } else root.postMessage(res);
    };
    root.postMessage({ type: 'ready' });
  } else {
    root.KdfWorkerCore = api;
  }
})(typeof self !== 'undefined' ? self : (typeof globalThis !== 'undefined' ? globalThis : this), function () {
  'use strict';

  const LIMITS = Object.freeze({ p: [1, 16], m: [8192, 1048576], t: [1, 10] });
  const KEY_LEN = 32;
  const SALT_LEN = 16; // NXS3
  const SALT_LENS = Object.freeze([16, 32]); // NXS3 = 16 byte, KRG4 = 32 byte (docs/spec-krg4.md)

  function check(req) {
    if (!req || typeof req !== 'object') throw new RangeError('richiesta KDF non valida');
    if (req.type !== 'argon2id') throw new RangeError('tipo di richiesta KDF sconosciuto');
    if (!(req.password && typeof req.password.length === 'number' && req.password.length > 0 && req.password.BYTES_PER_ELEMENT === 1)) {
      throw new RangeError('password KDF non valida');
    }
    if (!(req.salt && req.salt.BYTES_PER_ELEMENT === 1 && SALT_LENS.includes(req.salt.length))) throw new RangeError('salt KDF non valido');
    for (const k of ['m', 't', 'p']) {
      const v = req[k];
      if (!Number.isInteger(v) || v < LIMITS[k][0] || v > LIMITS[k][1]) throw new RangeError('parametro KDF ' + k + ' fuori intervallo');
    }
  }

  /**
   * Funzione pura: esegue Argon2id con la libreria `hashwasm` data. Non solleva mai: gli errori tornano in { ok:false }.
   * @returns {Promise<{id:*, ok:boolean, key?:Uint8Array, error?:{name:string,message:string}}>}
   */
  async function handleRequest(req, hashwasm) {
    const id = req && req.id;
    try {
      check(req);
      if (!hashwasm || typeof hashwasm.argon2id !== 'function') throw new Error('hash-wasm (argon2id) non disponibile nel worker');
      const key = await hashwasm.argon2id({
        password: req.password,
        salt: req.salt,
        parallelism: req.p,
        iterations: req.t,
        memorySize: req.m,
        hashLength: KEY_LEN,
        outputType: 'binary',
      });
      return { id, ok: true, key };
    } catch (err) {
      return { id, ok: false, error: { name: (err && err.name) || 'Error', message: (err && err.message) || String(err) } };
    }
  }

  return { handleRequest, LIMITS, KEY_LEN, SALT_LEN, SALT_LENS };
});
