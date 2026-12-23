'use strict';
// SOLO TEST: costruttore indipendente di buste KRG4 (non firmate) per fabbricare casi limite (padding, tag, FINAL,
// meta) che il Web Terminal non puo' produrre: il codice di produzione (web/krg4.js) non cifra e non firma mai.
// Le derivazioni usano node:crypto (HKDF-SHA512), non krg4.js: e' anche un controllo incrociato dell'implementazione.
const crypto = require('node:crypto');
const sodium = require('libsodium-wrappers-sumo');
const hashwasm = require('hash-wasm');

const sha512 = (d) => new Uint8Array(crypto.createHash('sha512').update(d).digest());
const hkdf = (ikm, salt, info, len) => new Uint8Array(crypto.hkdfSync('sha512', ikm, salt, info, len));
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const tlv = (type, value) => Buffer.concat([u16(type), u32(value.length), Buffer.from(value)]);

function fixedHeader({ flags = 0, suite = 1, kdfId = 1, p = 1, m = 8192, t = 1, salt, chunkSize = 4096, extLen = 0 }) {
  const h = Buffer.alloc(58);
  h.write('KRG4', 0, 'latin1');
  h[4] = 4; h[5] = flags; h.writeUInt16BE(suite, 6); h[8] = kdfId; h[9] = p;
  h.writeUInt32BE(m, 10); h.writeUInt32BE(t, 14);
  Buffer.from(salt).copy(h, 18);
  h.writeUInt32BE(chunkSize, 50); h.writeUInt32BE(extLen, 54);
  return h;
}

/** Plaintext interno: u32 meta_len || meta || data || padding (padTo = lunghezza totale del flusso, default 256 minimo). */
function plainStream(data, { meta = null, padTo = 256, rawMeta = null } = {}) {
  const metaBytes = Buffer.from(rawMeta !== null ? rawMeta : JSON.stringify(meta || { v: 4, size: data.length, ts: 1700000000, p: 'custom' }), 'utf8');
  const body = Buffer.concat([u32(metaBytes.length), metaBytes, Buffer.from(data)]);
  const total = Math.max(padTo, body.length);
  return Buffer.concat([body, Buffer.alloc(total - body.length)]);
}

/**
 * @param {object} o  pass, plain (Buffer, flusso gia' completo), chunkSize, flags, ext (Buffer di TLV), tags(i,n)->tag,
 *                    commit ('auto' = TLV KEY_COMMIT calcolato e aggiunto in coda; null = nessuno; Buffer = valore dato),
 *                    dek (Buffer: se presente ikm = dek, altrimenti ikm = pw_key), mutateHeader(h), kdf {m,t,p}
 * @returns {Promise<{envelope:Buffer, prefix:Buffer, chunks:Buffer[], start:number, ssHeader:Buffer, pwKey:Buffer}>}
 */
async function build(o) {
  await sodium.ready;
  const kdf = o.kdf || { m: 8192, t: 1, p: 1 };
  const chunkSize = o.chunkSize || 4096;
  const salt = o.salt || crypto.randomBytes(32);
  const commit = o.commit === undefined ? 'auto' : o.commit;
  let ext = o.ext || Buffer.alloc(0);
  const extLen = ext.length + (commit === null ? 0 : 6 + 32);
  const header = fixedHeader({ flags: o.flags || 0, p: kdf.p, m: kdf.m, t: kdf.t, salt, chunkSize, extLen, ...(o.header || {}) });
  const pwKey = Buffer.from(await hashwasm.argon2id({ password: o.pass, salt, parallelism: kdf.p, iterations: kdf.t, memorySize: kdf.m, hashLength: 32, outputType: 'binary' }));
  const ikm = o.ikm ? Buffer.from(o.ikm(pwKey, header)) : pwKey;
  if (commit !== null) {
    const value = commit === 'auto' ? hkdf(ikm, salt, Buffer.concat([Buffer.from('KRG4 key commitment v1\x00'), header]), 32) : commit;
    ext = Buffer.concat([ext, tlv(0x0005, value)]);
  }
  const prefix0 = Buffer.concat([header, ext]);
  const key = hkdf(ikm, salt, Buffer.concat([Buffer.from('KRYPTOGRAM-KRG4-CONTENT\x00'), sha512(prefix0)]), 32);
  const init = sodium.crypto_secretstream_xchacha20poly1305_init_push(key);
  const ssHeader = Buffer.from(init.header);
  const prefix = Buffer.concat([prefix0, ssHeader]);
  const ad = sha512(prefix);
  const plain = o.plain;
  const n = Math.max(1, Math.ceil(plain.length / chunkSize));
  const chunks = [];
  for (let i = 0; i < n; i++) {
    const piece = plain.subarray(i * chunkSize, Math.min(plain.length, (i + 1) * chunkSize));
    const tag = o.tags ? o.tags(i, n) : (i === n - 1 ? sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL : sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE);
    chunks.push(Buffer.from(sodium.crypto_secretstream_xchacha20poly1305_push(init.state, piece, ad, tag)));
  }
  return { envelope: Buffer.concat([prefix, ...chunks]), prefix, chunks, start: prefix.length, ssHeader, pwKey, header, salt };
}

module.exports = { build, plainStream, fixedHeader, tlv, u16, u32, sha512, hkdf };
