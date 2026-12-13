'use strict';
// Riproduce FakePrfProvider di Python (INSICURO: solo test):
//   segreto_cred = HMAC-SHA256(seed, "secret" || cred_id)
//   prf_out      = HMAC-SHA256(segreto_cred, SHA-256("WebAuthn PRF" || 0x00 || prf_input))
const crypto = require('node:crypto');

const hmac = (key, data) => new Uint8Array(crypto.createHmac('sha256', key).update(data).digest());
const sha256 = (data) => new Uint8Array(crypto.createHash('sha256').update(data).digest());

function webauthnPrfSalt(prfInput) {
  return sha256(Buffer.concat([Buffer.from('WebAuthn PRF\x00', 'latin1'), Buffer.from(prfInput)]));
}

function fakePrfOut(seed, credId, prfInput) {
  const secret = hmac(seed, Buffer.concat([Buffer.from('secret'), Buffer.from(credId)]));
  return hmac(secret, webauthnPrfSalt(prfInput));
}

/**
 * Funzione `prf` per NXS3.decrypt. `present`: array di cred_id (Uint8Array) posseduti dalla "chiavetta"
 * (null = tutti). Sceglie il primo slot posseduto, come un autenticatore reale.
 */
function makeFakePrf(seed, { present = null, calls = null } = {}) {
  return async (slots) => {
    if (calls) calls.push(slots);
    for (const s of slots) {
      if (present && !present.some((p) => Buffer.compare(Buffer.from(p), Buffer.from(s.credId)) === 0)) continue;
      return { credId: s.credId, prfOut: fakePrfOut(seed, s.credId, s.prfInput) };
    }
    const err = new Error('nessuna chiavetta collegata contiene la credenziale richiesta');
    err.name = 'NoDeviceError';
    throw err;
  };
}

module.exports = { fakePrfOut, makeFakePrf, webauthnPrfSalt, sha256, hmac };
