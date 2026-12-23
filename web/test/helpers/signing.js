'use strict';
// SOLO TEST (mai caricato dalla pagina): il Web Terminal non firma. Questo helper costruisce buste NXS3 firmate
// Ed25519 per testare la VERIFICA, usando libsodium direttamente. Il formato e' quello di docs/spec-nxs3.md.
const sodium = require('libsodium-wrappers-sumo');
const hashwasm = require('hash-wasm');
const { passphraseBytes } = require('../../passphrase.js');

const SIG_CONTEXT = Buffer.from('KRYPTOGRAM-NXS3-SIG\x00', 'latin1');
const cat = (...a) => Uint8Array.from(Buffer.concat(a.map((x) => Buffer.from(x))));

async function keyFromSeed(seed) {
  await sodium.ready;
  const kp = sodium.crypto_sign_seed_keypair(Uint8Array.from(seed));
  return { seed: Uint8Array.from(seed), publicKey: Uint8Array.from(kp.publicKey), privateKey: kp.privateKey };
}

async function generateKey() {
  await sodium.ready;
  return keyFromSeed(sodium.randombytes_buf(32));
}

/**
 * Come NXS3.encrypt, ma con opts.signingSeed produce una busta firmata (header con flag SIGNED + signer_pk, firma
 * sul messaggio "KRYPTOGRAM-NXS3-SIG\0" || PREFIX || ciphertext). Senza signingSeed delega a NXS3.encrypt.
 */
async function encrypt(NXS3, payload, pass, opts = {}) {
  const { signingSeed, ...rest } = opts;
  if (!signingSeed) return NXS3.encrypt(payload, pass, rest);
  await sodium.ready;
  const base = await NXS3.encrypt(payload, pass, rest); // non firmata: stesso framing, padding e meta
  const e = NXS3.parse(Uint8Array.from(base.envelope));
  const key = await hashwasm.argon2id({
    password: typeof pass === 'string' ? passphraseBytes(pass) : Uint8Array.from(pass), salt: Uint8Array.from(e.salt),
    parallelism: e.kdf.p, iterations: e.kdf.t, memorySize: e.kdf.m, hashLength: 32, outputType: 'binary',
  });
  const nonce = Uint8Array.from(e.nonce);
  const plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, Uint8Array.from(e.ciphertext), Uint8Array.from(e.prefix), nonce, key);
  const kp = await keyFromSeed(signingSeed);
  const prefix = cat(e.header, kp.publicKey);
  prefix[5] |= 0x01;
  const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, prefix, null, nonce, key);
  const sig = sodium.crypto_sign_detached(cat(SIG_CONTEXT, prefix, ct), kp.privateKey);
  const envelope = cat(prefix, ct, sig);
  return { envelope, b64url: NXS3.toB64url(envelope), info: { ...base.info, signed: true, signerPk: kp.publicKey, envelopeLength: envelope.length } };
}

module.exports = { keyFromSeed, generateKey, encrypt };
