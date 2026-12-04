/**
 * KryptoGram - etichette di robustezza della firma (SOLA VERIFICA: il Web Terminal non e' una fonte di verita'
 * sulle politiche di firma, mostra soltanto lo stato).
 *
 * Decisione del titolare (3 dic 2026): le buste NXS3 firmate solo con Ed25519 restano valide e non vengono mai
 * rifiutate, ma sono segnalate in ambra: "firma Ed25519: non più sufficiente da sola (avviso NSA dic. 2026)".
 *
 * describeSignature({ scheme, signerVerified, fingerprint }) -> { level, cls, text }
 *   scheme: 'none' | 'ed25519'        (futuro: 'hybrid-mldsa87-p384', vedi HOOK)
 *   level:  'neutral' | 'amber' | 'ok'
 */
(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.SigLabels = api;
})(typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : this), function () {
  'use strict';

  const ED25519_WARNING = 'firma Ed25519: non più sufficiente da sola (avviso NSA dic. 2026)';
  const ED25519_VERIFIED_WARNING = 'firmatario verificato, ma firma Ed25519 non più sufficiente da sola (avviso NSA dic. 2026)';

  function describeSignature(info) {
    const scheme = (info && info.scheme) || 'none';
    const fp = info && info.fingerprint ? 'impronta ' + info.fingerprint + ' • ' : '';
    switch (scheme) {
      case 'none':
        return { level: 'neutral', cls: 'badge-neutral', text: 'Busta non firmata' };
      case 'ed25519':
        // Mai un rifiuto: solo avviso ambra, anche quando il firmatario atteso coincide.
        return {
          level: 'amber',
          cls: 'badge-amber',
          text: fp + (info.signerVerified ? ED25519_VERIFIED_WARNING : 'firmatario NON verificato • ' + ED25519_WARNING),
        };
      // HOOK (futuro, solo verifica): quando la Web Terminal leggera' il formato post-quantum KryptoGram, aggiungere qui
      //   case 'hybrid-mldsa87-p384':  -> { level: 'ok', cls: 'badge-emerald', text: 'firma ibrida ML-DSA-87 + P-384 ...' }
      // Nessun formato PQ esiste ancora nel web: oggi questo ramo non e' raggiungibile.
      default:
        return { level: 'amber', cls: 'badge-amber', text: 'schema di firma non riconosciuto: nessuna garanzia' };
    }
  }

  return { describeSignature, ED25519_WARNING, ED25519_VERIFIED_WARNING };
});
