/**
 * KryptoGram - client del Web Worker Argon2id (web/kdf-worker.js).
 *
 * createKdfClient({ workerFactory, mainKdf, onNote, readyTimeoutMs }) -> { derive, mode, terminate }
 *   workerFactory: () => Worker   (browser: () => new Worker('web/kdf-worker.js'))
 *   mainKdf:       (password, salt, {m,t,p}) => Promise<Uint8Array>   (fallback sul thread principale)
 *   onNote:        (testo) => void   (messaggio VISIBILE all'utente quando si ricade sul thread principale)
 * Il fallback avviene SOLO se il worker non si avvia (costruzione che fallisce, errore di caricamento o timeout):
 * un errore di derivazione dentro il worker (es. memoria insufficiente) NON ricade in silenzio sul thread principale:
 * la derivazione in corso fallisce e, se il worker poi cade del tutto (evento error), quelle successive passano al
 * thread principale mostrando comunque la nota visibile (AUD-15).
 * Nessun worker blob:, nessuna rete.
 */
(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.KdfClient = api;
})(typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : this), function () {
  'use strict';

  const FALLBACK_NOTE = 'Web Worker non disponibile in questo contesto: Argon2id viene eseguito nel thread principale e la pagina può restare ferma per qualche secondo.';

  function createKdfClient(opts) {
    const { workerFactory, mainKdf } = opts;
    const onNote = opts.onNote || (() => {});
    const readyTimeoutMs = opts.readyTimeoutMs === undefined ? 8000 : opts.readyTimeoutMs;
    if (typeof mainKdf !== 'function') throw new TypeError('mainKdf obbligatorio');

    let mode = 'idle'; // idle | starting | worker | main
    let worker = null;
    let starting = null; // worker creato ma non ancora pronto
    let startP = null;
    let nextId = 1;
    const pending = new Map();

    function settleAll(err) {
      for (const [, p] of pending) p.reject(err);
      pending.clear();
    }

    function toMain(reason) {
      if (mode === 'main') return;
      mode = 'main';
      for (const w of [worker, starting]) if (w) { try { w.terminate(); } catch (e) { /* ignorato */ } }
      worker = null;
      starting = null;
      onNote(FALLBACK_NOTE + (reason ? ' (' + reason + ')' : ''));
    }

    function start() {
      if (startP) return startP;
      mode = 'starting';
      startP = new Promise((resolve) => {
        if (typeof workerFactory !== 'function') { toMain('Worker non supportato'); resolve(); return; }
        let w;
        try { w = workerFactory(); } catch (err) { toMain(err && err.name ? err.name : 'costruzione fallita'); resolve(); return; }
        if (!w) { toMain('Worker non supportato'); resolve(); return; }
        starting = w;
        const timer = readyTimeoutMs > 0 ? setTimeout(() => { toMain('timeout di avvio'); resolve(); }, readyTimeoutMs) : null;
        w.onmessage = (ev) => {
          const d = ev && ev.data;
          if (!d) return;
          if (d.type === 'ready') {
            if (mode !== 'starting') return;
            if (timer) clearTimeout(timer);
            worker = w;
            starting = null;
            mode = 'worker';
            resolve();
            return;
          }
          const p = pending.get(d.id);
          if (!p) return;
          pending.delete(d.id);
          if (d.ok) p.resolve(Uint8Array.from(d.key));
          else {
            const e = new Error(d.error && d.error.message ? d.error.message : 'KDF fallita');
            if (d.error && d.error.name) e.name = d.error.name;
            p.reject(e);
          }
        };
        w.onerror = (ev) => {
          if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
          if (mode === 'starting') {
            if (timer) clearTimeout(timer);
            toMain('errore di caricamento del worker');
            resolve();
          } else {
            // Errore del worker in esercizio (AUD-15): le derivazioni IN CORSO falliscono con l'errore (nessuna
            // ricaduta silenziosa); quelle SUCCESSIVE passano al thread principale, ma con la nota VISIBILE
            // (toMain la emette una sola volta e termina il worker).
            const err = new Error('Errore del Web Worker Argon2id');
            toMain('errore del worker in esercizio');
            settleAll(err);
          }
        };
      });
      return startP;
    }

    async function derive(password, salt, kdf) {
      await start();
      if (mode !== 'worker') return mainKdf(password, salt, kdf);
      return new Promise((resolve, reject) => {
        const id = nextId++;
        pending.set(id, { resolve, reject });
        try {
          worker.postMessage({ id, type: 'argon2id', password: Uint8Array.from(password), salt: Uint8Array.from(salt), m: kdf.m, t: kdf.t, p: kdf.p });
        } catch (err) {
          pending.delete(id);
          reject(err);
        }
      });
    }

    function terminate() {
      for (const w of [worker, starting]) if (w) { try { w.terminate(); } catch (e) { /* ignorato */ } }
      worker = null;
      starting = null;
      startP = null;
      mode = 'idle';
      settleAll(new Error('KDF interrotta'));
    }

    return { derive, terminate, start, get mode() { return mode; } };
  }

  return { createKdfClient, FALLBACK_NOTE };
});
