// Punto d'ingresso del bundle web/vendor/noble-pq.min.js (solo VERIFICA ML-DSA-87: il Web Terminal non firma).
// Esporta il global `NoblePQ` con una sola funzione: mlDsa87Verify(sig, msg, publicKey, context) -> boolean.
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export function mlDsa87Verify(sig, msg, publicKey, context) {
  return ml_dsa87.verify(sig, msg, publicKey, { context });
}

// SHA3-256: impronta della chiave composita (entra nel messaggio firmato M'); non esiste in libsodium ne' in WebCrypto.
export { sha3_256 } from '@noble/hashes/sha3.js';
