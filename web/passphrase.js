/**
 * KryptoGram - unico punto in cui una passphrase diventa byte nel browser (KI-26). Equivale a kryptogram/passphrase.py.
 *
 * Regola (docs/spec-nxs3.md e docs/spec-krg4.md, sezione «Passphrase»):
 *   - cifratura: sempre UTF-8(NFKC(passphrase));
 *   - apertura: prima la forma normalizzata; solo se l'autenticazione fallisce E la forma grezza ha byte diversi si
 *     prova anche quella (file creati prima della normalizzazione). Al massimo UN secondo tentativo (una Argon2id in
 *     piu'). Per una passphrase solo ASCII le due forme coincidono: nessun secondo tentativo.
 * Una passphrase data come Uint8Array si usa cosi' com'e' (nessuna normalizzazione, nessun secondo tentativo).
 * Nessun errore contiene la passphrase. Va caricato prima di nxs3.js e krg4.js (globale `KryptoPassphrase`).
 */
(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.KryptoPassphrase = api;
})(typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : this), function () {
  'use strict';

  const LEGACY_NOTICE = 'File cifrato con passphrase non normalizzata (versione precedente di KryptoGram): si apre ancora, ma su un altro sistema la stessa passphrase potrebbe non bastare. Ricifralo.';

  /** UTF-8 della passphrase cosi' com'e' (solo compatibilita' con i file esistenti). */
  function rawPassphraseBytes(passphrase) {
    if (typeof passphrase !== 'string') throw new TypeError('la passphrase deve essere una stringa');
    return new TextEncoder().encode(passphrase);
  }

  /** Byte della passphrase per la KDF: UTF-8(NFKC(passphrase)). */
  function passphraseBytes(passphrase) {
    if (typeof passphrase !== 'string') throw new TypeError('la passphrase deve essere una stringa');
    return new TextEncoder().encode(passphrase.normalize('NFKC'));
  }

  function sameBytes(a, b) {
    return a.length === b.length && a.every((x, i) => x === b[i]);
  }

  /**
   * Esegue attempt(byte, puoRiprovare) con la forma normalizzata e, se serve, UNA volta con quella grezza.
   * Solo un errore per cui isAuthError(err) e' vero fa scattare il secondo tentativo; ogni altro errore passa subito.
   * I byte derivati dalla stringa sono azzerati alla fine (best effort).
   * @returns {Promise<{value: *, legacy: boolean}>}  legacy = aperta solo con la forma grezza
   */
  async function openWithPassphrase(passphrase, attempt, isAuthError) {
    if (typeof passphrase !== 'string') return { value: await attempt(passphrase, false), legacy: false };
    const normalized = passphraseBytes(passphrase);
    const raw = rawPassphraseBytes(passphrase);
    const canRetry = !sameBytes(raw, normalized);
    try {
      try {
        return { value: await attempt(normalized, canRetry), legacy: false };
      } catch (err) {
        if (!canRetry || !isAuthError(err)) throw err;
      }
      return { value: await attempt(raw, canRetry), legacy: true };
    } finally {
      normalized.fill(0);
      raw.fill(0);
    }
  }

  /** La funzione PRF si chiama una volta sola per decifratura: il secondo tentativo non richiede di nuovo PIN e tocco. */
  function oncePrf(prf) {
    let result = null;
    return (slots) => {
      if (result === null) result = Promise.resolve(prf(slots));
      return result;
    };
  }

  return { passphraseBytes, rawPassphraseBytes, openWithPassphrase, oncePrf, LEGACY_NOTICE };
});
