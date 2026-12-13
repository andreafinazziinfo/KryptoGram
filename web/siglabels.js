/**
 * KryptoGram - etichette di robustezza della firma (SOLA VERIFICA: il Web Terminal non e' una fonte di verita'
 * sulle politiche di firma, mostra soltanto lo stato).
 *
 * Decisione del titolare (3 dic 2026): le buste NXS3 firmate solo con Ed25519 restano valide e non vengono mai
 * rifiutate, ma sono segnalate in ambra: "firma Ed25519: non più sufficiente da sola (avviso NSA dic. 2026)".
 *
 * describeSignature({ scheme, signerVerified, fingerprint }) -> { level, cls, text }
 *   scheme: 'none' | 'ed25519' | 'hybrid-mldsa87-p384'   (KRG4: firma ibrida ML-DSA-87 + ECDSA P-384)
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
  const HYBRID_VERIFIED = 'firma ibrida ML-DSA-87 + ECDSA P-384 verificata';
  const HYBRID_UNVERIFIED = 'firma valida, firmatario non verificato';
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
      case 'hybrid-mldsa87-p384':
        // La firma e' SEMPRE stata verificata (altrimenti la decifratura fallisce): verde solo se il firmatario atteso
        // coincide; senza firmatario atteso la firma prova l'integrita', non l'identita' -> ambra.
        if (info.signerVerified) return { level: 'ok', cls: 'badge-emerald', text: fp + HYBRID_VERIFIED };
        return { level: 'amber', cls: 'badge-amber', text: fp + HYBRID_UNVERIFIED };
      default:
        return { level: 'amber', cls: 'badge-amber', text: 'schema di firma non riconosciuto: nessuna garanzia' };
    }
  }

  return { describeSignature, ED25519_WARNING, ED25519_VERIFIED_WARNING, HYBRID_VERIFIED, HYBRID_UNVERIFIED };
});
