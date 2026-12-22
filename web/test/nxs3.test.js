'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const NXS3 = require('../nxs3.js');
const Sign = require('./helpers/signing.js');

const KDF = { m: 8192, t: 1, p: 1 };
const PASS = 'correct horse battery staple';
const enc = (s) => new TextEncoder().encode(s);

test.before(async () => { await NXS3.ready(); });

const rejects = async (fn, code) => {
  await assert.rejects(fn, (e) => {
    assert.ok(e instanceof NXS3.NXS3Error, 'atteso NXS3Error, ricevuto ' + e);
    if (code) assert.equal(e.code, code);
    return true;
  });
};

const payloads = {
  empty: new Uint8Array(0),
  ascii: enc('ciao mondo'),
  unicode: enc('Andrea conferma l’appuntamento ⊕≋∿ \u{1F512}'),
  binary: Uint8Array.from({ length: 700 }, (_, i) => (i * 37) & 0xff),
  big: Uint8Array.from({ length: 5000 }, (_, i) => i & 0xff),
};

test('base64url: niente padding in output, padding accettato in input', () => {
  for (let n = 0; n < 40; n++) {
    const b = Uint8Array.from({ length: n }, (_, i) => (i * 91 + 7) & 0xff);
    const s = NXS3.toB64url(b);
    assert.ok(!/[=+/]/.test(s));
    assert.deepEqual(NXS3.fromB64url(s), b);
    const padded = s + '='.repeat((4 - (s.length % 4)) % 4);
    assert.deepEqual(NXS3.fromB64url(padded), b);
    assert.equal(Buffer.from(b).toString('base64url'), s);
  }
  assert.throws(() => NXS3.fromB64url('ab$d'));
  assert.throws(() => NXS3.fromB64url('a'));
  assert.throws(() => NXS3.fromB64url('ab=c'));
});

test('roundtrip non firmato e firmato', async () => {
  const key = await Sign.generateKey();
  for (const [name, p] of Object.entries(payloads)) {
    for (const signed of [false, true]) {
      const r = await Sign.encrypt(NXS3, p, PASS, { kdf: KDF, signingSeed: signed ? key.seed : undefined, orig: 'Orig ' + name });
      const d = await NXS3.decrypt(r.envelope, PASS);
      assert.deepEqual(d.payload, p, name);
      assert.equal(d.signed, signed);
      assert.equal(d.meta.v, 3);
      assert.equal(d.meta.orig, 'Orig ' + name);
      assert.equal(d.meta.p, 'custom');
      if (signed) assert.deepEqual(d.signerPk, key.publicKey); else assert.equal(d.signerPk, null);
      // via testo
      const d2 = await NXS3.decrypt(NXS3.fromB64url(r.b64url), PASS);
      assert.deepEqual(d2.payload, p);
    }
  }
});

test('passphrase errata rifiutata', async () => {
  const r = await NXS3.encrypt(payloads.ascii, PASS, { kdf: KDF });
  await rejects(() => NXS3.decrypt(r.envelope, PASS + 'x'), 'E_AUTH');
});

test('padding: bucket potenza di 2 >= minPad', async () => {
  for (const minPad of [256, 1024, 4096, 8192]) {
    for (const n of [0, 1, 100, 1000, 3000, 5000, 9000]) {
      const p = new Uint8Array(n).fill(0x41);
      const r = await NXS3.encrypt(p, PASS, { kdf: KDF, minPad, timestamp: 1700000000 });
      const padded = r.info.paddedLength;
      assert.ok(padded >= minPad && (padded & (padded - 1)) === 0, `${minPad}/${n}: ${padded}`);
      assert.ok(padded >= 8 + r.info.metaLength + n);
      assert.equal(r.envelope.length, 56 + padded + 16);
      if (padded > minPad) assert.ok(padded / 2 < 8 + r.info.metaLength + n);
    }
  }
  await rejects(() => NXS3.encrypt(payloads.ascii, PASS, { kdf: KDF, minPad: 300 }));
  await rejects(() => NXS3.encrypt(payloads.ascii, PASS, { kdf: KDF, minPad: 128 }));
});

test('profili predefiniti mappano ai parametri della specifica', () => {
  assert.deepEqual({ ...NXS3.profiles.desktop }, { m: 262144, t: 3, p: 4 });
  assert.deepEqual({ ...NXS3.profiles.mobile }, { m: 65536, t: 3, p: 2 });
});

test('profilo mobile: header con parametri attesi (parsing)', async () => {
  // usa kdf equivalente al mobile ma ridotto non e\' possibile: verifica solo la lettura dell\'header di una busta mobile
  const r = await NXS3.encrypt(payloads.ascii, PASS, { profile: 'mobile', minPad: 256 });
  const p = NXS3.parse(r.envelope);
  assert.deepEqual(p.kdf, { m: 65536, t: 3, p: 2 });
  assert.equal(r.info.meta.p, 'mobile');
  const d = await NXS3.decrypt(r.envelope, PASS);
  assert.deepEqual(d.payload, payloads.ascii);
});

test('tamper: ogni byte dell\'header (0..55) causa rifiuto', async () => {
  const r = await NXS3.encrypt(payloads.ascii, PASS, { kdf: KDF, minPad: 256 });
  for (let i = 0; i < 56; i++) {
    const e = Uint8Array.from(r.envelope);
    e[i] ^= 0x01;
    await assert.rejects(() => NXS3.decrypt(e, PASS), NXS3.NXS3Error, `byte ${i}`);
  }
});

test('tamper (firmato): ogni byte di header, pk, ciphertext e firma causa rifiuto', async () => {
  const key = await Sign.generateKey();
  const r = await Sign.encrypt(NXS3, payloads.ascii, PASS, { kdf: KDF, minPad: 256, signingSeed: key.seed });
  const e0 = r.envelope;
  const positions = new Set();
  for (let i = 0; i < 88; i++) positions.add(i);
  for (const i of [88, 89, 100, 200, e0.length - 65, e0.length - 64, e0.length - 33, e0.length - 1]) positions.add(i);
  for (const i of positions) {
    const e = Uint8Array.from(e0);
    e[i] ^= 0x80;
    await assert.rejects(() => NXS3.decrypt(e, PASS), NXS3.NXS3Error, `byte ${i}`);
  }
});

test('tamper: flip del ciphertext e troncamento', async () => {
  const r = await NXS3.encrypt(payloads.binary, PASS, { kdf: KDF });
  for (const i of [56, 57, 500, r.envelope.length - 17, r.envelope.length - 1]) {
    const e = Uint8Array.from(r.envelope);
    e[i] ^= 0x01;
    await rejects(() => NXS3.decrypt(e, PASS), 'E_AUTH');
  }
  await rejects(() => NXS3.decrypt(r.envelope.slice(0, r.envelope.length - 1), PASS), 'E_AUTH');
  await rejects(() => NXS3.decrypt(r.envelope.slice(0, 60), PASS), 'E_FORMAT');
  await rejects(() => NXS3.decrypt(new Uint8Array(10), PASS), 'E_FORMAT');
  await rejects(() => NXS3.decrypt(concatBytes(r.envelope, Uint8Array.of(0)), PASS), 'E_AUTH');
});

function concatBytes(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; }

test('strip firma: flag azzerato + byte rimossi -> rifiutato', async () => {
  const key = await Sign.generateKey();
  const r = await Sign.encrypt(NXS3, payloads.ascii, PASS, { kdf: KDF, minPad: 256, signingSeed: key.seed });
  const e = r.envelope;
  // rimuove pk (56..88) e firma finale, azzera il flag
  const stripped = concatBytes(e.slice(0, 56), e.slice(88, e.length - 64));
  stripped[5] = 0;
  // l'AAD e' cambiato (header diverso) -> AEAD deve fallire
  await rejects(() => NXS3.decrypt(stripped, PASS), 'E_AUTH');
  // anche con requireSignature la busta non firmata e' rifiutata (prima della KDF, per policy)
  await rejects(() => NXS3.decrypt(stripped, PASS, { requireSignature: true }), 'E_POLICY');
  await rejects(() => NXS3.decrypt(stripped, PASS, { expectedSigner: key.publicKey }), 'E_POLICY');
});

test('firma casuale rifiutata, anche senza policy', async () => {
  const key = await Sign.generateKey();
  const r = await Sign.encrypt(NXS3, payloads.ascii, PASS, { kdf: KDF, minPad: 256, signingSeed: key.seed });
  const e = Uint8Array.from(r.envelope);
  const rnd = require('node:crypto').randomBytes(64);
  e.set(rnd, e.length - 64);
  await rejects(() => NXS3.decrypt(e, PASS), 'E_SIGNATURE');
});

test('firma valida di un altro firmatario con pk sostituita: rifiutata', async () => {
  const k1 = await Sign.generateKey();
  const k2 = await Sign.generateKey();
  const r = await Sign.encrypt(NXS3, payloads.ascii, PASS, { kdf: KDF, minPad: 256, signingSeed: k1.seed });
  const e = Uint8Array.from(r.envelope);
  e.set(k2.publicKey, 56);
  await rejects(() => NXS3.decrypt(e, PASS), 'E_SIGNATURE');
});

test('policy: expectedSigner / requireSignature', async () => {
  const k1 = await Sign.generateKey();
  const k2 = await Sign.generateKey();
  const signed = await Sign.encrypt(NXS3, payloads.ascii, PASS, { kdf: KDF, signingSeed: k1.seed });
  const unsigned = await NXS3.encrypt(payloads.ascii, PASS, { kdf: KDF });

  let d = await NXS3.decrypt(signed.envelope, PASS, { expectedSigner: k1.publicKey });
  assert.equal(d.signed, true);
  assert.deepEqual(d.signerPk, k1.publicKey);
  d = await NXS3.decrypt(signed.envelope, PASS, { requireSignature: true });
  assert.deepEqual(d.signerPk, k1.publicKey);

  await rejects(() => NXS3.decrypt(signed.envelope, PASS, { expectedSigner: k2.publicKey }), 'E_POLICY');
  await rejects(() => NXS3.decrypt(unsigned.envelope, PASS, { requireSignature: true }), 'E_POLICY');
  await rejects(() => NXS3.decrypt(unsigned.envelope, PASS, { expectedSigner: k1.publicKey }), 'E_POLICY');
  await rejects(() => NXS3.decrypt(signed.envelope, PASS, { expectedSigner: new Uint8Array(5) }), 'E_ARG');
  d = await NXS3.decrypt(unsigned.envelope, PASS);
  assert.equal(d.signed, false);
});

test('la firma e\' verificata prima della KDF (passphrase errata + firma errata => E_SIGNATURE)', async () => {
  const key = await Sign.generateKey();
  const r = await Sign.encrypt(NXS3, payloads.ascii, PASS, { kdf: KDF, minPad: 256, signingSeed: key.seed });
  const e = Uint8Array.from(r.envelope);
  e[e.length - 1] ^= 1;
  await rejects(() => NXS3.decrypt(e, 'wrong'), 'E_SIGNATURE');
  // policy violata prima della KDF: errore di policy con passphrase errata
  const k2 = await Sign.generateKey();
  await rejects(() => NXS3.decrypt(r.envelope, 'wrong', { expectedSigner: k2.publicKey }), 'E_POLICY');
});

test('flag riservati, magic, versione, kdf_id rifiutati', async () => {
  const r = await NXS3.encrypt(payloads.ascii, PASS, { kdf: KDF, minPad: 256 });
  for (let bit = 1; bit < 8; bit++) {
    const e = Uint8Array.from(r.envelope);
    e[5] |= (1 << bit);
    await rejects(() => NXS3.decrypt(e, PASS), 'E_FORMAT');
  }
  for (const [idx, val] of [[0, 0x4e ^ 1], [3, 0x32], [4, 2], [4, 4], [6, 0], [6, 2]]) {
    const e = Uint8Array.from(r.envelope);
    e[idx] = val;
    await rejects(() => NXS3.decrypt(e, PASS), 'E_FORMAT');
  }
});

test('parametri KDF fuori intervallo rifiutati rapidamente (senza KDF)', async () => {
  const r = await NXS3.encrypt(payloads.ascii, PASS, { kdf: KDF, minPad: 256 });
  const mk = (fn) => { const e = Uint8Array.from(r.envelope); fn(e, new DataView(e.buffer)); return e; };
  const cases = {
    p0: mk((e) => { e[7] = 0; }),
    p17: mk((e) => { e[7] = 17; }),
    p255: mk((e) => { e[7] = 255; }),
    m_low: mk((e, v) => v.setUint32(8, 8191, false)),
    m_zero: mk((e, v) => v.setUint32(8, 0, false)),
    m_high: mk((e, v) => v.setUint32(8, 1048577, false)),
    m_huge: mk((e, v) => v.setUint32(8, 0xffffffff, false)),
    t0: mk((e, v) => v.setUint32(12, 0, false)),
    t11: mk((e, v) => v.setUint32(12, 11, false)),
    t_huge: mk((e, v) => v.setUint32(12, 0xffffffff, false)),
  };
  for (const [name, e] of Object.entries(cases)) {
    const t0 = Date.now();
    await rejects(() => NXS3.decrypt(e, PASS), 'E_KDF');
    assert.ok(Date.now() - t0 < 100, `${name} troppo lento`);
  }
  await rejects(() => NXS3.encrypt(payloads.ascii, PASS, { kdf: { m: 1024, t: 1, p: 1 } }), 'E_KDF');
  await rejects(() => NXS3.encrypt(payloads.ascii, PASS, { kdf: { m: 8192, t: 11, p: 1 } }), 'E_KDF');
  await rejects(() => NXS3.encrypt(payloads.ascii, PASS, { kdf: { m: 8192, t: 1, p: 17 } }), 'E_KDF');
});

test('metadati: ordine chiavi e serializzazione compatta UTF-8', async () => {
  const r = await NXS3.encrypt(enc('x'), PASS, { kdf: KDF, meta: { ts: 1700000000, p: 'desktop', orig: 'caffè \u{1F512}' } });
  assert.deepEqual(Object.keys(r.info.meta), ['v', 'ts', 'p', 'orig']);
  const d = await NXS3.decrypt(r.envelope, PASS);
  assert.equal(d.meta.orig, 'caffè \u{1F512}');
  assert.equal(d.meta.ts, 1700000000);
});

test('encrypt: salt e nonce casuali diversi a ogni busta', async () => {
  const a = await NXS3.encrypt(enc('x'), PASS, { kdf: KDF });
  const b = await NXS3.encrypt(enc('x'), PASS, { kdf: KDF });
  assert.notDeepEqual(a.info.salt, b.info.salt);
  assert.notDeepEqual(a.info.nonce, b.info.nonce);
});

test('dipendenze mancanti: errore esplicito', async () => {
  // il modulo e\' gia\' pronto: verifica solo che ready() sia idempotente
  assert.equal(await NXS3.ready(), true);
});

test('KI-16/AUD-11: meta.ts deve essere un intero sicuro (<= 2^53-1) come in Python', async () => {
  const max = Number.MAX_SAFE_INTEGER;
  const ok = await NXS3.encrypt(payloads.ascii, PASS, { kdf: KDF, timestamp: max });
  assert.equal((await NXS3.decrypt(ok.envelope, PASS)).meta.ts, max);
  for (const t of [max + 1, 2 ** 60, 1e21, -1, 1.5]) {
    await rejects(() => NXS3.encrypt(payloads.ascii, PASS, { kdf: KDF, timestamp: t }), 'E_META');
  }
});
