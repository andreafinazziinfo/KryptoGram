'use strict';
// KRG4 (docs/spec-krg4.md): sola decifratura e verifica. Vettori Python + buste fabbricate da un costruttore di test.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const sodium = require('libsodium-wrappers-sumo');
const KRG4 = require('../krg4.js');
const { makeFakePrf } = require('./helpers/fakeprf.js');
const B = require('./helpers/krg4enc.js');
const V = require('../../tests/vectors/krg4_vectors.json');

const b64 = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const hex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const enc = (s) => new TextEncoder().encode(s);
const flip = (bytes, i, mask = 0x01) => { const c = Uint8Array.from(bytes); c[i] ^= mask; return c; };
const cases = Object.fromEntries(V.cases.map((c) => [c.name, c]));
const envOf = (name) => b64(cases[name].envelope_b64url);

let realDeps;
let kdfCalls = 0;
test.before(async () => {
  await KRG4.ready();
  realDeps = { sodium, hashwasm: require('hash-wasm'), noblePq: null, subtle: crypto.webcrypto.subtle };
  KRG4.setKdfProvider(null);
});

const spyKdf = () => {
  kdfCalls = 0;
  KRG4.setKdfProvider(async (pw, salt, kdf) => { kdfCalls += 1; return new Uint8Array(await require('hash-wasm').argon2id({ password: pw, salt, parallelism: kdf.p, iterations: kdf.t, memorySize: kdf.m, hashLength: 32, outputType: 'binary' })); });
};
const noSpy = () => KRG4.setKdfProvider(null);

const rejects = async (fn, code, re) => {
  await assert.rejects(fn, (e) => {
    assert.ok(e instanceof KRG4.KRG4Error, 'atteso KRG4Error, ricevuto ' + (e && e.stack));
    if (code) assert.ok(Array.isArray(code) ? code.includes(e.code) : e.code === code, `codice ${e.code} (${e.message}), atteso ${code}`);
    if (re) assert.match(e.message, re);
    return true;
  });
};

function prfFor(c) {
  const f = c.fido2;
  if (!f) return undefined;
  const present = f.slots.filter((s) => f.present_at_decrypt.includes(s.name)).map((s) => hex(s.cred_id_hex));
  return makeFakePrf(hex(f.fake_seed_hex), { present });
}

/* ------------------------------------------------------------------ vettori Python */
test('vettori: TUTTI i casi decifrano e coincidono su data e meta (incl. FIDO2 con PRF finta e firmati)', async () => {
  assert.ok(V.cases.length >= 9);
  const seen = { signed: 0, fido2: 0 };
  for (const c of V.cases) {
    const r = await KRG4.decrypt(b64(c.envelope_b64url), c.passphrase, { prf: prfFor(c) });
    assert.deepEqual(Buffer.from(r.data), Buffer.from(b64(c.data_b64url)), c.name + ': data');
    assert.equal(JSON.stringify(r.meta), JSON.stringify(c.meta), c.name + ': meta (ordine incluso)');
    assert.equal(r.meta.size, r.data.length);
    assert.equal(r.signed, c.signed, c.name);
    assert.equal(r.fido2, !!c.fido2, c.name);
    assert.equal(r.chunkSize, c.chunk_size);
    assert.deepEqual(r.kdf, c.kdf);
    if (c.signed) {
      seen.signed++;
      assert.equal(Buffer.from(r.signerPk).toString('hex'), c.signer_pk_hex);
      assert.equal(r.signatureStrength, 'hybrid_pq');
      assert.equal(KRG4.fingerprint(r.signerPk), crypto.createHash('sha3-256').update(r.signerPk).digest('hex'));
    } else {
      assert.equal(r.signerPk, null);
      assert.equal(r.signatureStrength, 'none');
    }
    if (c.fido2) {
      seen.fido2++;
      const used = c.fido2.slots.find((s) => c.fido2.present_at_decrypt.includes(s.name));
      assert.equal(Buffer.from(r.credId).toString('hex'), used.cred_id_hex, 'slot usato = chiavetta presente');
    } else assert.equal(r.credId, null);
  }
  assert.ok(seen.signed >= 2 && seen.fido2 >= 2);
});

test('vettori: firmatario atteso come hex e come file .pqpk (testo con a capo)', async () => {
  const c = cases.signed;
  const pk = KRG4.parseSignerKey(c.signer_pk_hex);
  assert.equal(pk.length, 2690);
  assert.deepEqual(KRG4.parseSignerKey(enc(c.signer_pk_hex + '\n')), pk);
  assert.deepEqual(KRG4.parseSignerKey(c.signer_pk_hex.match(/.{1,64}/g).join(' ')), pk);
  const r = await KRG4.decrypt(b64(c.envelope_b64url), c.passphrase, { expectedSigner: pk, requireSignature: true });
  assert.equal(r.signed, true);
  assert.throws(() => KRG4.parseSignerKey('abcd'), (e) => e.code === 'E_ARG');
  assert.throws(() => KRG4.parseSignerKey(enc('zz'.repeat(2690))), (e) => e.code === 'E_ARG');
  const badSuite = Uint8Array.from(pk); badSuite[0] = 0x01;
  assert.throws(() => KRG4.parseSignerKey(toHexStr(badSuite)), (e) => e.code === 'E_FORMAT');
  const offCurve = Uint8Array.from(pk); offCurve[2690 - 1] ^= 1;
  assert.throws(() => KRG4.parseSignerKey(toHexStr(offCurve)), (e) => e.code === 'E_FORMAT' && /P-384/.test(e.message));
});
const toHexStr = (b) => Buffer.from(b).toString('hex');

test('vettori di rifiuto: ogni caso e\' rifiutato con la classe attesa', async () => {
  const map = { EnvelopeError: ['E_FORMAT', 'E_INNER', 'E_META', 'E_UNCOMMITTED'], AuthenticationError: ['E_AUTH'], SignatureError: ['E_SIGNATURE'] };
  for (const r of V.reject) {
    const allowed = r.name === 'bytes-after-final' ? ['E_FORMAT', 'E_AUTH'] : map[r.error];
    await rejects(() => KRG4.decrypt(b64(r.envelope_b64url), r.passphrase, { prf: prfFor(r) }), allowed, null).catch((e) => { throw new Error(r.name + ': ' + e.message); });
  }
});

/* ------------------------------------------------------------------ AUD-10: impegno sulla chiave */
const UNCOMMITTED = require('../../tests/vectors/krg4_uncommitted_vectors.json');

/** Esegue fn contando gli avvii di secretstream: 0 = nessun blocco toccato. */
async function countStreams(fn) {
  let n = 0;
  const spy = Object.create(sodium);
  spy.crypto_secretstream_xchacha20poly1305_init_pull = (...a) => { n += 1; return sodium.crypto_secretstream_xchacha20poly1305_init_pull(...a); };
  await KRG4.ready({ sodium: spy });
  try { await fn(); } finally { await KRG4.ready({ sodium }); }
  return n;
}

test('AUD-10: vettore puro dell\'impegno (HKDF di KRG4 e di node:crypto)', () => {
  const c = V.commitment;
  const header = hex(c.header_hex);
  const info = Buffer.concat([Buffer.from('KRG4 key commitment v1\x00'), header]);
  assert.equal(toHexStr(KRG4.hkdfSha512(hex(c.key_hex), header.subarray(18, 50), new Uint8Array(info), 32)), c.commit_hex);
  assert.equal(toHexStr(B.hkdf(hex(c.key_hex), header.subarray(18, 50), info, 32)), c.commit_hex);
});

test('AUD-10: DEK diverse tra slot o impegno alterato -> stesso errore di una chiave errata, nessun blocco decifrato', async () => {
  const by = Object.fromEntries(V.reject.map((r) => [r.name, r]));
  const messages = new Set();
  const attempt = async (r, pass) => {
    let meta = 0;
    const n = await countStreams(() => assert.rejects(
      () => KRG4.decrypt(b64(r.envelope_b64url), pass, { prf: prfFor(r), onMeta: () => { meta += 1; } }),
      (e) => { assert.equal(e.code, 'E_AUTH'); messages.add(e.message); return true; }));
    assert.equal(n, 0, r.name + ': secretstream avviato');
    assert.equal(meta, 0);
  };
  for (const name of ['commitment-other-dek-in-slot', 'commitment-altered']) {
    await attempt(by[name], by[name].passphrase);
    await attempt(by[name], 'passphrase errata');
  }
  assert.equal(messages.size, 1, 'errore uniforme');
  // solo passphrase: impegno sbagliato, contenuto coerente
  const plain = B.plainStream(Buffer.from('ciao'));
  const bad = await B.build({ pass: PASS, plain, commit: Buffer.alloc(32) });
  const seen = [];
  const n = await countStreams(async () => {
    for (const p of [PASS, 'errata']) await assert.rejects(() => KRG4.decrypt(new Uint8Array(bad.envelope), p), (e) => { seen.push(e.code + e.message); return true; });
  });
  assert.equal(n, 0);
  assert.equal(new Set(seen).size, 1);
});

test('AUD-10: buste senza impegno (anteprima precedente) rifiutate prima della KDF con messaggio chiaro', async () => {
  const re = /^busta KRG4 senza impegno sulla chiave: ricifra/;
  spyKdf();
  try {
    for (const c of UNCOMMITTED.cases.filter((x) => !x.identities.length)) {
      assert.equal(KRG4.parse(b64(c.envelope_b64url)).keyCommit, null, 'l\'ispettore puo\' leggerne la struttura');
      await rejects(() => KRG4.decrypt(b64(c.envelope_b64url), c.passphrase, { prf: prfFor(c) }), 'E_UNCOMMITTED', re);
    }
    const b = await B.build({ pass: PASS, plain: B.plainStream(Buffer.from('x')), commit: null });
    await rejects(() => KRG4.decrypt(new Uint8Array(b.envelope), PASS), 'E_UNCOMMITTED', re);
    for (const len of [0, 31, 33]) {
      const s = await B.build({ pass: PASS, plain: B.plainStream(Buffer.from('x')), commit: null, ext: B.tlv(5, Buffer.alloc(len)) });
      await rejects(() => KRG4.decrypt(new Uint8Array(s.envelope), PASS), 'E_FORMAT', /KEY_COMMIT di lunghezza errata/);
    }
    assert.equal(kdfCalls, 0);
  } finally { noSpy(); }
});

/* ------------------------------------------------------------------ HKDF */
test('HKDF-SHA-512: coincide con node:crypto per molte lunghezze, salt vuoto e chiavi lunghe', () => {
  for (const [ikmLen, saltLen, info, len] of [[32, 32, 'a', 32], [64, 32, 'KRYPTOGRAM-KRG4-CONTENT\x00xx', 32], [32, 0, '', 64], [200, 150, 'x'.repeat(300), 100], [1, 5, 'i', 1], [32, 32, 'z', 255 * 64]]) {
    const ikm = crypto.randomBytes(ikmLen); const salt = crypto.randomBytes(saltLen);
    const mine = KRG4.hkdfSha512(Uint8Array.from(ikm), Uint8Array.from(salt), enc(info), len);
    const ref = new Uint8Array(crypto.hkdfSync('sha512', ikm, salt, Buffer.from(info), len));
    assert.deepEqual(mine, ref);
  }
  const k = crypto.randomBytes(300);
  assert.deepEqual(KRG4.hmacSha512(Uint8Array.from(k), enc('dati')), new Uint8Array(crypto.createHmac('sha512', k).update('dati').digest()));
  assert.throws(() => KRG4.hkdfSha512(new Uint8Array(1), new Uint8Array(1), new Uint8Array(0), 255 * 64 + 1), (e) => e.code === 'E_ARG');
});

/* ------------------------------------------------------------------ busta fabbricata: round trip e flusso interno */
const PASS = 'passphrase di prova';
const kdfOpt = { m: 8192, t: 1, p: 1 };

test('costruttore indipendente (HKDF di node:crypto): round trip a piu\' blocchi e confini', async () => {
  for (const [size, chunk, padTo] of [[0, 4096, 256], [100, 4096, 256], [4092 - 40, 4096, 4096], [10000, 4096, 12288], [5000, 8192, 8192], [20000, 4096, 4096 * 5]]) {
    const data = crypto.randomBytes(size);
    const meta = { v: 4, size, name: 'f ü.bin', ts: 5, p: 'custom' };
    const b = await B.build({ pass: PASS, plain: B.plainStream(data, { meta, padTo }), chunkSize: chunk });
    const r = await KRG4.decrypt(new Uint8Array(b.envelope), PASS);
    assert.deepEqual(Buffer.from(r.data), data, `size ${size} chunk ${chunk}`);
    assert.deepEqual(r.meta, meta);
  }
});

test('flusso interno: padding non nullo, size oltre il flusso, meta oltre il flusso, FINAL anticipato, ultimo MESSAGE, tag PUSH/REKEY', async () => {
  // padding non nullo
  const p = B.plainStream(Buffer.from('ciao'), { padTo: 256 }); p[p.length - 1] = 1;
  await rejects(async () => KRG4.decrypt(new Uint8Array((await B.build({ pass: PASS, plain: p })).envelope), PASS), 'E_INNER', /Padding/);
  // size dichiarata maggiore del flusso
  const big = B.plainStream(Buffer.alloc(0), { rawMeta: '{"v":4,"size":99999,"p":"custom"}', padTo: 256 });
  await rejects(async () => KRG4.decrypt(new Uint8Array((await B.build({ pass: PASS, plain: big })).envelope), PASS), 'E_INNER', /incoerenti/);
  // meta_len oltre il flusso
  const ml = B.plainStream(Buffer.alloc(0), { padTo: 256 }); ml.writeUInt32BE(70000, 0);
  await rejects(async () => KRG4.decrypt(new Uint8Array((await B.build({ pass: PASS, plain: ml })).envelope), PASS), 'E_INNER', /metadata/);
  // meta non valido
  for (const raw of ['{"v":4,"size":1,"size":1}', '{"size":1,"v":4}', '{"v":4,"size":1,"x":1}', '{"v":4,"size":1.0}', '{"v":4,"size":true}', '[]', '{"v":4,"size":1} x', '{"v":3,"size":1}', '{"v":4,"size":NaN}']) {
    const pl = B.plainStream(Buffer.alloc(1), { rawMeta: raw, padTo: 256 });
    await rejects(async () => KRG4.decrypt(new Uint8Array((await B.build({ pass: PASS, plain: pl })).envelope), PASS), 'E_META', null);
  }
  // tag anomali (multi-blocco: 3 blocchi)
  const plain3 = B.plainStream(crypto.randomBytes(8000), { meta: { v: 4, size: 8000, p: 'custom' }, padTo: 8192 + 100 });
  const T = { M: 0, PUSH: sodium.crypto_secretstream_xchacha20poly1305_TAG_PUSH, REKEY: sodium.crypto_secretstream_xchacha20poly1305_TAG_REKEY, F: 3 };
  for (const [name, tagsFn, code] of [
    ['FINAL anticipato', (i, n) => (i === 0 ? T.F : (i === n - 1 ? T.F : T.M)), 'E_FORMAT'],
    ['manca FINAL', () => T.M, 'E_FORMAT'],
    ['PUSH a meta', (i, n) => (i === 1 ? T.PUSH : (i === n - 1 ? T.F : T.M)), 'E_FORMAT'],
    ['REKEY a meta', (i, n) => (i === 1 ? T.REKEY : (i === n - 1 ? T.F : T.M)), 'E_FORMAT'],
    ['PUSH finale', (i, n) => (i === n - 1 ? T.PUSH : T.M), 'E_FORMAT'],
  ]) {
    const b = await B.build({ pass: PASS, plain: plain3, tags: tagsFn });
    await rejects(() => KRG4.decrypt(new Uint8Array(b.envelope), PASS), code, null);
    assert.ok(name);
  }
  // controllo: stesso flusso, tag giusti -> ok
  const ok = await B.build({ pass: PASS, plain: plain3 });
  assert.equal((await KRG4.decrypt(new Uint8Array(ok.envelope), PASS)).data.length, 8000);
});

test('struttura a blocchi: scambio, rimozione, duplicazione, troncamento, byte dopo FINAL, FINAL spostato', async () => {
  const plain = B.plainStream(crypto.randomBytes(9000), { meta: { v: 4, size: 9000, p: 'custom' }, padTo: 12288 });
  const b = await B.build({ pass: PASS, plain });
  assert.equal(b.chunks.length, 3);
  const [c0, c1, c2] = b.chunks;
  const mk = (...parts) => new Uint8Array(Buffer.concat([b.prefix, ...parts]));
  const variants = {
    swap01: mk(c1, c0, c2), swap12: mk(c0, c2, c1), dropFirst: mk(c1, c2), dropMiddle: mk(c0, c2), dropLast: mk(c0, c1),
    dup: mk(c0, c1, c1, c2), extraChunkAfterFinal: mk(c0, c1, c2, c0), trailingZeros: new Uint8Array(Buffer.concat([b.envelope, Buffer.alloc(40)])),
    trailing1: new Uint8Array(Buffer.concat([b.envelope, Buffer.alloc(1)])), truncated1: b.envelope.subarray(0, b.envelope.length - 1),
    truncatedTag: b.envelope.subarray(0, b.envelope.length - 17), onlyPrefix: new Uint8Array(b.prefix), noCipher17: mk(c0.subarray(0, 17)),
  };
  for (const [name, env] of Object.entries(variants)) {
    await rejects(() => KRG4.decrypt(new Uint8Array(env), PASS), null, null).catch((e) => { throw new Error(name + ': ' + e.message); });
  }
  assert.equal((await KRG4.decrypt(new Uint8Array(b.envelope), PASS)).data.length, 9000);
});

/* ------------------------------------------------------------------ manomissioni byte per byte */
test('manomissione: ogni byte di header, estensioni e ss_header (bit flip) rifiuta la busta non firmata e FIDO2', async () => {
  for (const name of ['short-text', 'fido2-two-slots']) {
    const env = envOf(name);
    const c = cases[name];
    const info = KRG4.parse(env);
    for (let i = 0; i < info.prefixLen; i++) {
      // qualunque errore va bene (anche un errore del PRF se lo slot e' stato alterato), mai un successo
      await assert.rejects(() => KRG4.decrypt(flip(env, i), c.passphrase, { prf: prfFor(c) }), undefined, `${name}: byte ${i} accettato`);
    }
    // alcuni byte di ciphertext e il tag finale
    for (const i of [info.prefixLen, info.prefixLen + 5, env.length - 1, env.length - 17]) {
      await rejects(() => KRG4.decrypt(flip(env, i), c.passphrase, { prf: prfFor(c) }), 'E_AUTH', null);
    }
  }
});

test('manomissione: busta firmata, ogni byte dell\'header fisso, delle estensioni (a campione) e dell\'ss_header', async () => {
  const c = cases.signed;
  const env = envOf('signed');
  const info = KRG4.parse(env);
  spyKdf();
  try {
    const idx = [...Array(58).keys(), 58, 59, 63, 64, 100, 1000, 2000, 2650, info.prefix0Len - 1, ...Array.from({ length: 24 }, (_, k) => info.prefix0Len + k)];
    for (const i of idx) {
      await rejects(() => KRG4.decrypt(flip(env, i), c.passphrase, {}), null, null).catch((e) => { throw new Error(`byte ${i}: ${e.message}`); });
    }
    // qualsiasi modifica al prefisso che lascia valida la struttura e' bloccata dalla firma PRIMA della KDF
    kdfCalls = 0;
    await rejects(() => KRG4.decrypt(flip(env, 18), c.passphrase, {}), 'E_SIGNATURE'); // salt
    await rejects(() => KRG4.decrypt(flip(env, info.prefix0Len + 3), c.passphrase, {}), 'E_SIGNATURE'); // ss_header
    await rejects(() => KRG4.decrypt(flip(env, 14 + 3), c.passphrase, {}), ['E_SIGNATURE', 'E_KDF']); // t_cost 1 -> 0
    assert.equal(kdfCalls, 0, 'la KDF non deve partire con firma non valida');
  } finally { noSpy(); }
});

/* ------------------------------------------------------------------ firma: ordine, AND, politica */
test('firma: verificata PRIMA della KDF (spia sulla KDF), policy prima della KDF', async () => {
  const c = cases.signed;
  const env = envOf('signed');
  const info = KRG4.parse(env);
  spyKdf();
  try {
    // firma valida: la KDF parte una volta
    await KRG4.decrypt(env, c.passphrase, {});
    assert.equal(kdfCalls, 1);
    // firma alterata in ogni componente: nessuna KDF
    const sigStart = info.signatureStart;
    for (const off of [0, 1, 2000, 4626, 4627, 4627 + 47, 4627 + 48, 4627 + 95]) {
      kdfCalls = 0;
      await rejects(() => KRG4.decrypt(flip(env, sigStart + off), c.passphrase, {}), 'E_SIGNATURE', /ML-DSA-87 \+ ECDSA P-384/);
      assert.equal(kdfCalls, 0, 'offset firma ' + off);
    }
    // ciphertext alterato: la firma (stream_hash) fallisce prima della KDF
    kdfCalls = 0;
    await rejects(() => KRG4.decrypt(flip(env, info.cipherStart + 50), c.passphrase, {}), 'E_SIGNATURE');
    assert.equal(kdfCalls, 0);
    // firmatario atteso diverso (firma valida): errore di policy, nessuna KDF
    const other = Uint8Array.from(info.signerPk); other[100] ^= 1;
    kdfCalls = 0;
    await rejects(() => KRG4.decrypt(env, c.passphrase, { expectedSigner: other }), 'E_POLICY', /diverso/);
    assert.equal(kdfCalls, 0);
    // busta non firmata con firmatario atteso o firma richiesta: nessuna KDF
    for (const o of [{ expectedSigner: info.signerPk }, { requireSignature: true }]) {
      kdfCalls = 0;
      await rejects(() => KRG4.decrypt(envOf('short-text'), cases['short-text'].passphrase, o), 'E_POLICY', /non firmata/);
      assert.equal(kdfCalls, 0);
    }
    // busta FIDO2 senza funzione prf: nessuna KDF
    kdfCalls = 0;
    await rejects(() => KRG4.decrypt(envOf('fido2-two-slots'), cases['fido2-two-slots'].passphrase, {}), 'E_FIDO2_REQUIRED');
    assert.equal(kdfCalls, 0);
  } finally { noSpy(); }
});

test('firma: scambio del firmatario nel TLV, firma tolta, firma di un\'altra busta', async () => {
  const c = cases.signed;
  const env = envOf('signed');
  const info = KRG4.parse(env);
  const sigStart = info.signatureStart;
  const tlv = info.tlvs.find((t) => t.name === 'SIGNER');
  // altro firmatario sintatticamente valido (punto P-384 vero, ML-DSA pk casuale)
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey.export({ format: 'jwk' });
  const point = Buffer.concat([Buffer.from([4]), Buffer.from(ec.x, 'base64url'), Buffer.from(ec.y, 'base64url')]);
  const otherPk = Buffer.concat([Buffer.from([2]), crypto.randomBytes(2592), point]);
  const swapped = Uint8Array.from(env);
  swapped.set(otherPk, tlv.valueOffset);
  await rejects(() => KRG4.decrypt(swapped, c.passphrase, {}), 'E_SIGNATURE');
  // solo la componente classica sostituita (ML-DSA invariata): ancora rifiutata
  const half = Uint8Array.from(env);
  half.set(point, tlv.valueOffset + 1 + 2592);
  await rejects(() => KRG4.decrypt(half, c.passphrase, {}), 'E_SIGNATURE');
  // solo la componente ML-DSA sostituita
  const half2 = Uint8Array.from(env);
  half2.set(crypto.randomBytes(2592), tlv.valueOffset + 1);
  await rejects(() => KRG4.decrypt(half2, c.passphrase, {}), 'E_SIGNATURE');
  // punto non sulla curva: rifiutato in struttura (prima di qualunque verifica)
  const off = Uint8Array.from(env);
  off[tlv.valueOffset + 2689] ^= 1;
  await rejects(() => KRG4.decrypt(off, c.passphrase, {}), 'E_FORMAT', /P-384/);
  // firma tolta ma flag SIGNED invariato
  await rejects(() => KRG4.decrypt(env.subarray(0, sigStart), c.passphrase, {}), ['E_FORMAT', 'E_SIGNATURE', 'E_AUTH']);
  // firma troncata / allungata di un byte
  await rejects(() => KRG4.decrypt(env.subarray(0, env.length - 1), c.passphrase, {}), ['E_FORMAT', 'E_SIGNATURE']);
  await rejects(() => KRG4.decrypt(new Uint8Array(Buffer.concat([env, Buffer.from([0])])), c.passphrase, {}), ['E_FORMAT', 'E_SIGNATURE']);
  // firma di un'altra busta firmata: scambio
  const a = envOf('signed');
  const bEnv = envOf('signed-fido2-named');
  const mix = Uint8Array.from(a);
  mix.set(bEnv.subarray(KRG4.parse(bEnv).signatureStart), sigStart);
  await rejects(() => KRG4.decrypt(mix, c.passphrase, {}), 'E_SIGNATURE');
});

test('firma: AND senza corto-circuito (spia su ML-DSA e su WebCrypto), mai una sola componente', async () => {
  const c = cases.signed;
  const env = envOf('signed');
  const info = KRG4.parse(env);
  // spie: avvolgono le dipendenze vere
  const vm = require('node:vm'); const fs = require('node:fs'); const path = require('node:path');
  const sb = { Uint8Array, ArrayBuffer, DataView, TextEncoder, TextDecoder, BigInt, crypto: crypto.webcrypto };
  vm.createContext(sb);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'vendor', 'noble-pq.min.js'), 'utf8'), sb);
  const calls = { pq: 0, ec: 0, pqResult: null, ecResult: null };
  const noblePq = {
    sha3_256: sb.NoblePQ.sha3_256,
    mlDsa87Verify: (...a) => { calls.pq += 1; calls.pqResult = sb.NoblePQ.mlDsa87Verify(...a); return calls.pqResult; },
  };
  const subtle = {
    importKey: (...a) => crypto.webcrypto.subtle.importKey(...a),
    verify: async (...a) => { calls.ec += 1; calls.ecResult = await crypto.webcrypto.subtle.verify(...a); return calls.ecResult; },
  };
  await KRG4.ready({ sodium, hashwasm: realDeps.hashwasm, noblePq, subtle });
  try {
    const reset = () => { calls.pq = 0; calls.ec = 0; calls.pqResult = calls.ecResult = null; };
    // tutto valido
    reset();
    await KRG4.decrypt(env, c.passphrase, {});
    assert.deepEqual([calls.pq, calls.ec, calls.pqResult, calls.ecResult], [1, 1, true, true]);
    // ML-DSA corrotta: ECDSA viene comunque verificata (e passa)
    reset();
    await rejects(() => KRG4.decrypt(flip(env, info.signatureStart + 10), c.passphrase, {}), 'E_SIGNATURE');
    assert.deepEqual([calls.pq, calls.ec, calls.pqResult], [1, 1, false]);
    // ECDSA corrotta: ML-DSA verificata comunque (e passa), la busta e' rifiutata
    reset();
    await rejects(() => KRG4.decrypt(flip(env, info.signatureStart + 4627 + 5), c.passphrase, {}), 'E_SIGNATURE');
    assert.deepEqual([calls.pq, calls.ec, calls.pqResult, calls.ecResult], [1, 1, true, false]);
    // r = 0 e s >= n: ECDSA respinta senza chiamare WebCrypto, ML-DSA comunque verificata
    for (const patch of [(s) => s.fill(0, 4627, 4627 + 48), (s) => s.fill(0xff, 4627 + 48, 4723)]) {
      reset();
      const e2 = Uint8Array.from(env);
      patch(e2.subarray(info.signatureStart));
      await rejects(() => KRG4.decrypt(e2, c.passphrase, {}), 'E_SIGNATURE');
      assert.equal(calls.pq, 1);
    }
    // nessuna WebCrypto: errore chiaro, la busta non firmata funziona comunque
    await KRG4.ready({ sodium, hashwasm: realDeps.hashwasm, noblePq, subtle: false });
    await rejects(() => KRG4.decrypt(env, c.passphrase, {}), 'E_SIG_BACKEND', /WebCrypto/);
    const plainOk = await KRG4.decrypt(envOf('short-text'), cases['short-text'].passphrase, {});
    assert.equal(plainOk.signed, false);
  } finally {
    await KRG4.ready({ sodium, hashwasm: realDeps.hashwasm, noblePq: null, subtle: crypto.webcrypto.subtle });
  }
});

test('WebCrypto e verifica propria concordano: chiave del vettore importabile come P-384 raw', async () => {
  const pk = KRG4.parseSignerKey(cases.signed.signer_pk_hex);
  const key = await crypto.webcrypto.subtle.importKey('raw', pk.subarray(1 + 2592), { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
  assert.ok(key);
  // un punto con x,y < p ma fuori curva e' respinto dal controllo strutturale come da WebCrypto
  const bad = Uint8Array.from(pk.subarray(1 + 2592)); bad[96] ^= 1;
  await assert.rejects(crypto.webcrypto.subtle.importKey('raw', bad, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']));
  assert.throws(() => KRG4.parseSignerKey(toHexStr(Buffer.concat([Buffer.from([2]), pk.subarray(1, 2593), bad]))), (e) => e.code === 'E_FORMAT');
});

/* ------------------------------------------------------------------ header/TLV prima della KDF */
function syntheticEnv({ header = {}, ext = Buffer.alloc(0), flags = 0, tail = 40, extLenOverride = null } = {}) {
  const h = B.fixedHeader({ flags, salt: crypto.randomBytes(32), extLen: extLenOverride === null ? ext.length : extLenOverride, ...header });
  return new Uint8Array(Buffer.concat([h, ext, Buffer.alloc(24, 7), Buffer.alloc(tail, 9)]));
}

test('header e limiti: tutto respinto PRIMA della KDF (spia), messaggi chiari', async () => {
  spyKdf();
  try {
    const tooBigExt = syntheticEnv({ header: {}, extLenOverride: 1048577 });
    const cases2 = [
      ['magic', (() => { const e = syntheticEnv(); e[0] = 0x4e; return e; })(), 'E_FORMAT', /Magic/],
      ['versione', (() => { const e = syntheticEnv(); e[4] = 3; return e; })(), 'E_FORMAT', /Versione/],
      ['flag riservato bit3', syntheticEnv({ flags: 0x08 }), 'E_FORMAT', /riservati/],
      ['flag riservato bit7', syntheticEnv({ flags: 0x80 }), 'E_FORMAT', /riservati/],
      ['suite', syntheticEnv({ header: { suite: 2 } }), 'E_FORMAT', /Suite/],
      ['kdf_id', syntheticEnv({ header: { kdfId: 2 } }), 'E_FORMAT', /kdf_id/],
      ['p=0', syntheticEnv({ header: { p: 0 } }), 'E_KDF', /\bp\b/],
      ['p=17', syntheticEnv({ header: { p: 17 } }), 'E_KDF', /\bp\b/],
      ['m basso', syntheticEnv({ header: { m: 8191 } }), 'E_KDF', /\bm\b/],
      ['m alto', syntheticEnv({ header: { m: 1048577 } }), 'E_KDF', /\bm\b/],
      ['m enorme', syntheticEnv({ header: { m: 0xffffffff } }), 'E_KDF', /\bm\b/],
      ['t=0', syntheticEnv({ header: { t: 0 } }), 'E_KDF', /\bt\b/],
      ['t=11', syntheticEnv({ header: { t: 11 } }), 'E_KDF', /\bt\b/],
      ['chunk non potenza di 2', syntheticEnv({ header: { chunkSize: 5000 } }), 'E_FORMAT', /chunk_size/],
      ['chunk 2048', syntheticEnv({ header: { chunkSize: 2048 } }), 'E_FORMAT', /chunk_size/],
      ['chunk 2^25', syntheticEnv({ header: { chunkSize: 33554432 } }), 'E_FORMAT', /chunk_size/],
      ['chunk 0', syntheticEnv({ header: { chunkSize: 0 } }), 'E_FORMAT', /chunk_size/],
      ['ext_len > 1 MiB', tooBigExt, 'E_FORMAT', /estensioni troppo grande/],
      ['ext_len oltre il file', syntheticEnv({ extLenOverride: 5000 }), 'E_FORMAT', /troppo corta/],
      ['busta corta', new Uint8Array(30), 'E_FORMAT', /troppo corta/],
      ['senza chunk', syntheticEnv({ tail: 0 }), 'E_FORMAT', /troncata/],
      ['chunk da 17 byte', syntheticEnv({ tail: 17 }), 'E_FORMAT', /troncata/],
      ['ultimo blocco corto', syntheticEnv({ tail: 4113 + 17 }), 'E_FORMAT', /ultimo blocco/],
    ];
    for (const [name, env, code, re] of cases2) {
      await rejects(() => KRG4.decrypt(env, 'x', {}), code, re).catch((e) => { throw new Error(name + ': ' + e.message); });
    }
    assert.equal(kdfCalls, 0, 'nessuna KDF per input malformati');
  } finally { noSpy(); }
});

test('TLV: ordine, duplicati, sconosciuti, conteggio prima dei tipi, troncamenti, coerenza con i flag', async () => {
  const sig = hex(cases.signed.signer_pk_hex);
  const fidoEnv = b64(cases['fido2-two-slots'].envelope_b64url);
  const fidoTlv = KRG4.parse(fidoEnv).tlvs[0];
  const fido = Buffer.from(fidoEnv.subarray(fidoTlv.valueOffset, fidoTlv.valueOffset + fidoTlv.length));
  const T = B.tlv;
  spyKdf();
  try {
    const run = async (name, ext, flags, code, re, extra = {}) => {
      await rejects(() => KRG4.decrypt(syntheticEnv({ ext, flags, ...extra }), 'x', {}), code, re).catch((e) => { throw new Error(name + ': ' + e.message); });
    };
    await run('sconosciuto', T(0x0009, Buffer.alloc(1)), 0, 'E_FORMAT', /sconosciuta 0x0009/);
    await run('sconosciuto 0', T(0x0000, Buffer.alloc(0)), 0, 'E_FORMAT', /sconosciuta/);
    await run('duplicato', Buffer.concat([T(0x0002, sig), T(0x0002, sig)]), 1, 'E_FORMAT', /duplicato/);
    await run('fuori ordine', Buffer.concat([T(0x0002, sig), T(0x0001, fido)]), 3, 'E_FORMAT', /ordine/);
    await run('17 TLV: conteggio prima dei tipi', Buffer.concat(Array.from({ length: 17 }, () => T(0x0005, Buffer.alloc(0)))), 0, 'E_FORMAT', /Troppe estensioni/);
    await run('17 TLV tutti uguali', Buffer.concat(Array.from({ length: 17 }, () => T(0x0001, Buffer.alloc(0)))), 0, 'E_FORMAT', /Troppe estensioni/);
    await run('TLV troncato (intestazione)', Buffer.from([0, 2, 0, 0]), 1, 'E_FORMAT', /troncato/);
    await run('TLV oltre il blocco', Buffer.concat([T(0x0002, sig), Buffer.from([0, 9, 0, 0, 0, 5, 1])]), 1, 'E_FORMAT', /fuori dal blocco/);
    await run('lunghezza TLV enorme', Buffer.from([0, 2, 0xff, 0xff, 0xff, 0xff]), 1, 'E_FORMAT', /fuori dal blocco/);
    await run('byte in eccesso nel blocco', Buffer.concat([T(0x0002, sig), Buffer.from([0xaa, 0xbb, 0xcc])]), 1, 'E_FORMAT', /troncato/);
    await run('flag FIDO2 senza TLV', Buffer.alloc(0), 2, 'E_FORMAT', /incoerenti/);
    await run('flag SIGNED senza TLV', Buffer.alloc(0), 1, 'E_FORMAT', /incoerenti/);
    await run('TLV SIGNER senza flag', T(0x0002, sig), 0, 'E_FORMAT', /incoerenti/);
    await run('TLV FIDO2 senza flag', T(0x0001, fido), 0, 'E_FORMAT', /incoerenti/);
    await run('slot con byte in eccesso', T(0x0001, Buffer.concat([fido, Buffer.from([0])])), 2, 'E_FORMAT', /eccesso/);
    await run('slot troncati', T(0x0001, fido.subarray(0, fido.length - 1)), 2, 'E_FORMAT', /troncato/);
    await run('0 slot', T(0x0001, Buffer.from([0])), 2, 'E_FORMAT', /slot FIDO2/);
    await run('9 slot', T(0x0001, Buffer.from([9])), 2, 'E_FORMAT', /slot FIDO2/);
    await run('signer corto', T(0x0002, sig.subarray(0, 2689)), 1, 'E_FORMAT', /lunghezza errata/);
    await run('signer lungo', T(0x0002, Buffer.concat([sig, Buffer.from([0])])), 1, 'E_FORMAT', /lunghezza errata/);
    await run('signer suite ritirata 0x01', T(0x0002, Buffer.concat([Buffer.from([1]), sig.subarray(1)])), 1, 'E_FORMAT', /suite/);
    await run('signer punto non compresso errato', T(0x0002, Buffer.concat([sig.subarray(0, 2593), Buffer.from([2]), sig.subarray(2594)])), 1, 'E_FORMAT', /P-384/);
    await run('ext_len = 0 con flag FIDO2', Buffer.alloc(0), 2, 'E_FORMAT', /incoerenti/);
    assert.equal(kdfCalls, 0);
    // TLV validi di controllo (struttura OK): parse non solleva
    KRG4.parse(syntheticEnv({ ext: T(0x0002, sig), flags: 1, tail: 4723 + 60 }));
    KRG4.parse(syntheticEnv({ ext: Buffer.alloc(0), flags: 0, tail: 60 }));
  } finally { noSpy(); }
});

/* ------------------------------------------------------------------ RECIPIENTS */
test('RECIPIENTS: flag bit 2 e TLV 0x0003 -> errore chiaro "apribile solo con la CLI", mai KEM nel browser', async () => {
  spyKdf();
  try {
    const re = /busta per destinatari a chiave pubblica: apribile solo con la CLI/;
    for (const flags of [0x04, 0x05, 0x06, 0x07, 0x0c, 0x04 | 0x80]) {
      await rejects(() => KRG4.decrypt(syntheticEnv({ flags }), 'x', {}), 'E_RECIPIENTS', re);
      assert.throws(() => KRG4.parse(syntheticEnv({ flags })), (e) => e.code === 'E_RECIPIENTS' && re.test(e.message));
    }
    await rejects(() => KRG4.decrypt(syntheticEnv({ ext: B.tlv(0x0003, Buffer.alloc(10)), flags: 0 }), 'x', {}), 'E_RECIPIENTS', re);
    await rejects(() => KRG4.decrypt(syntheticEnv({ ext: B.tlv(0x0003, Buffer.alloc(10)), flags: 0x04 }), 'x', { requireSignature: true }), 'E_RECIPIENTS', re);
    assert.equal(kdfCalls, 0);
    // un file corto con flag RECIPIENTS ha comunque il magic: errore chiaro. Magic sbagliato: errore di magic
    const bad = syntheticEnv({ flags: 4 }); bad[0] = 0x58;
    await rejects(() => KRG4.decrypt(bad, 'x', {}), 'E_FORMAT', /Magic/);
  } finally { noSpy(); }
});

/* ------------------------------------------------------------------ meta, nomi, limiti */
test('KI-16/AUD-11: meta.ts oltre 2^53-1 rifiutato (come in Python), 2^53-1 e -(2^53-1) accettati', () => {
  const max = Number.MAX_SAFE_INTEGER;
  assert.equal(KRG4.parseMeta(enc('{"v":4,"size":1,"ts":' + max + '}')).ts, max);
  assert.equal(KRG4.parseMeta(enc('{"v":4,"size":1,"ts":-' + max + '}')).ts, -max);
  for (const t of [String(max + 1), '9007199254740993', '99999999999999999999', '-' + (max + 1)]) {
    assert.throws(() => KRG4.parseMeta(enc('{"v":4,"size":1,"ts":' + t + '}')), (e) => e.code === 'E_META', t);
  }
});

test('meta: parser rigoroso (chiavi duplicate/sconosciute/fuori ordine, tipi, costanti, testo extra, BOM, surrogati)', () => {
  const ok = (s) => KRG4.parseMeta(enc(s));
  const bad = (s) => assert.throws(() => KRG4.parseMeta(typeof s === 'string' ? enc(s) : s), (e) => e.code === 'E_META', String(s));
  assert.deepEqual(ok('{"v":4,"size":3}'), { v: 4, size: 3 });
  assert.deepEqual(ok(' {"v":4, "size":3 ,"name":"a\\u00e8\\"b","ts":-5,"p":"mobile","orig":"x"} '), { v: 4, size: 3, name: 'aè"b', ts: -5, p: 'mobile', orig: 'x' });
  assert.deepEqual(ok('{"v":4,"size":0,"name":"日本語 \u{1F512}"}').name, '日本語 \u{1F512}');
  assert.deepEqual(ok('{"v":4,"size":-0}'), { v: 4, size: 0 });
  for (const s of [
    '', '{', '[]', '"x"', '{}', '{"v":4}', '{"size":1}', '{"v":4,"size":1,"v":4}', '{"v":4,"size":1,"extra":1}', '{"size":1,"v":4}', '{"v":4,"size":1,"ts":1,"name":"a"}',
    '{"v":4,"size":1.0}', '{"v":4,"size":1e2}', '{"v":4,"size":1.5}', '{"v":4.0,"size":1}', '{"v":4,"size":true}', '{"v":4,"size":null}', '{"v":4,"size":"1"}', '{"v":"4","size":1}',
    '{"v":4,"size":-1}', '{"v":3,"size":1}', '{"v":4,"size":NaN}', '{"v":4,"size":Infinity}', '{"v":4,"size":-Infinity}', '{"v":4,"size":01}', '{"v":4,"size":+1}',
    '{"v":4,"size":99999999999999999999}', '{"v":4,"size":1,"ts":1.5}', '{"v":4,"size":1,"p":"x"}', '{"v":4,"size":1,"p":1}', '{"v":4,"size":1,"name":1}', '{"v":4,"size":1,"name":null}',
    '{"v":4,"size":1,"orig":[]}', '{"v":4,"size":1,"name":{"a":1}}', '{"v":4,"size":1} x', '{"v":4,"size":1}{}', '{"v":4,"size":1,}', '{"v":4,,"size":1}', '{v:4,"size":1}',
    "{'v':4,'size':1}", '{"v":4,"size":1,"name":"\\ud800"}', '{"v":4,"size":1,"name":"\\udc00x"}', '{"v":4,"size":1,"name":"a\nb"}', '{"v":4,"size":1,"name":"a\\x"}',
  ]) bad(s);
  bad(Uint8Array.from([0xef, 0xbb, 0xbf, ...enc('{"v":4,"size":1}')])); // BOM
  bad(Uint8Array.from([0x7b, 0xff, 0x7d])); // UTF-8 non valido
  assert.deepEqual(ok('{"v":4,"size":1,"name":"\\ud83d\\udd12"}').name, '\u{1F512}'); // coppia surrogata valida
});

test('nome del file: stesse regole di sanitize_restored_name; visualizzazione sicura', () => {
  const S = KRG4.safeFileName;
  assert.equal(S('relazione.txt'), 'relazione.txt');
  assert.equal(S('a/b/c.txt'), 'c.txt');
  assert.equal(S('..\\..\\x.txt'), 'x.txt');
  assert.equal(S('relazione è.txt'), 'relazione è.txt');
  for (const bad of ['', '.', '..', '/', 'a\u0000b', 'a‮b', 'a​b', 'con', 'CON.txt', 'nul.tar.gz', 'COM1', 'lpt9.x', 'a<b', 'a>b', 'a:b', 'a"b', 'a|b', 'a?b', 'a*b', 'nome.', 'nome ', 'a\nb', 'a\tb', 'x'.repeat(256), 'é'.repeat(128), null, 5]) {
    assert.equal(S(bad), null, JSON.stringify(bad));
  }
  assert.equal(S('x'.repeat(255)), 'x'.repeat(255));
  assert.equal(S('é'.repeat(127)), 'é'.repeat(127));
  // visualizzazione: controlli/bidi neutralizzati e tronco
  assert.equal(KRG4.displayName('a‮b\u0000c'), 'a�b�c');
  assert.equal(KRG4.displayName('x'.repeat(500), 10), 'x'.repeat(10) + '…');
  assert.equal(KRG4.displayName(5), '');
});

test('limite di input 512 MiB: messaggio chiaro, nessun lavoro', async () => {
  spyKdf();
  try {
    const huge = new Uint8Array(512 * 1024 * 1024 + 1);
    await rejects(() => KRG4.decrypt(huge, 'x', {}), 'E_TOOBIG', /512 MiB.*CLI/);
    assert.equal(kdfCalls, 0);
    assert.equal(KRG4.maxInput, 512 * 1024 * 1024);
  } finally { noSpy(); }
});

test('argomenti: passphrase vuota, expectedSigner di lunghezza errata, KDF provider non valido', async () => {
  const env = envOf('short-text');
  await rejects(() => KRG4.decrypt(env, '', {}), 'E_ARG');
  await rejects(() => KRG4.decrypt(env, 'x', { expectedSigner: new Uint8Array(32) }), 'E_ARG');
  assert.throws(() => KRG4.setKdfProvider(5), (e) => e.code === 'E_ARG');
  await rejects(() => KRG4.decrypt('str', 'x', {}), 'E_ARG');
  assert.equal(KRG4.isKrg4(env), true);
  assert.equal(KRG4.isKrg4(enc('NXS3')), false);
});

test('FIDO2: chiavetta sbagliata o PRF alterata -> errore generico; PRF non chiamata se la firma e\' invalida', async () => {
  const c = cases['signed-fido2-named'];
  const calls = [];
  const r = await KRG4.decrypt(b64(c.envelope_b64url), c.passphrase, { prf: makeFakePrf(hex(c.fido2.fake_seed_hex), { calls }), expectedSigner: hex(c.signer_pk_hex) });
  assert.equal(calls.length, 1);
  assert.equal(r.fido2, true);
  assert.equal(r.signed, true);
  assert.equal(new TextDecoder().decode(r.data), 'tutto insieme');
  // PRF con seed sbagliato
  await rejects(() => KRG4.decrypt(b64(c.envelope_b64url), c.passphrase, { prf: makeFakePrf(new Uint8Array(32)) }), 'E_AUTH', /chiavetta/);
  // passphrase sbagliata
  await rejects(() => KRG4.decrypt(b64(c.envelope_b64url), 'no', { prf: makeFakePrf(hex(c.fido2.fake_seed_hex)) }), 'E_AUTH');
  // risposta prf malformata
  for (const bad of [null, {}, { credId: new Uint8Array(3), prfOut: new Uint8Array(32) }, { credId: hex(c.fido2.slots[0].cred_id_hex), prfOut: new Uint8Array(31) }]) {
    await rejects(() => KRG4.decrypt(b64(c.envelope_b64url), c.passphrase, { prf: async () => bad }), 'E_AUTH');
  }
  // firma invalida: la PRF non viene mai chiamata
  const c2 = [];
  await rejects(() => KRG4.decrypt(flip(b64(c.envelope_b64url), KRG4.parse(b64(c.envelope_b64url)).signatureStart + 3), c.passphrase, { prf: makeFakePrf(hex(c.fido2.fake_seed_hex), { calls: c2 }) }), 'E_SIGNATURE');
  assert.equal(c2.length, 0);
  // errore della PRF (nessuna chiavetta) passa invariato
  await assert.rejects(() => KRG4.decrypt(b64(c.envelope_b64url), c.passphrase, { prf: makeFakePrf(hex(c.fido2.fake_seed_hex), { present: [] }) }), (e) => e.name === 'NoDeviceError');
});

test('onProgress/onMeta: meta prima dei dati, progressi per blocco; nessuna API di cifratura o firma', async () => {
  const c = cases['multi-chunk'];
  const events = [];
  let metaAt = -1;
  await KRG4.decrypt(b64(c.envelope_b64url), c.passphrase, { onProgress: (p) => events.push(p), onMeta: () => { metaAt = events.length; } });
  assert.ok(events.some((e) => e.stage === 'kdf'));
  assert.equal(events.filter((e) => e.stage === 'decrypt').length, KRG4.parse(b64(c.envelope_b64url)).nChunks);
  assert.ok(metaAt >= 1);
  for (const n of Object.keys(KRG4)) assert.ok(!/^(encrypt|sign$|signMessage|generate|keypair)/i.test(n), 'API vietata: ' + n);
});

test('RECIPIENTS: tutti i vettori della Fase C (se presenti) sono rifiutati con l\'errore chiaro, senza KDF', async () => {
  const f = require('node:path').join(__dirname, '..', '..', 'tests', 'vectors', 'krg4_recipients_vectors.json');
  if (!require('node:fs').existsSync(f)) return;
  const R = JSON.parse(require('node:fs').readFileSync(f, 'utf8'));
  assert.ok(R.cases.length >= 1);
  spyKdf();
  try {
    for (const c of R.cases) {
      const env = b64(c.envelope_b64url);
      assert.ok(env[5] & 0x04, c.name + ': flag RECIPIENTS atteso');
      await rejects(() => KRG4.decrypt(env, c.passphrase || 'x', { requireSignature: true }), 'E_RECIPIENTS', /apribile solo con la CLI/);
    }
    assert.equal(kdfCalls, 0);
  } finally { noSpy(); }
});

test('vettori KRG4 con passphrase si aprono anche passando dal controllo del worker KDF (sale da 32 byte, come nel browser)', async () => {
  const core = require('../kdf-worker.js');
  const hw = require('hash-wasm');
  let calls = 0;
  KRG4.setKdfProvider(async (pw, salt, kdf) => {
    calls += 1;
    const r = await core.handleRequest({ id: calls, type: 'argon2id', password: Uint8Array.from(pw), salt: Uint8Array.from(salt), m: kdf.m, t: kdf.t, p: kdf.p }, hw);
    if (!r.ok) throw new Error(r.error.message);
    return r.key;
  });
  try {
    const plain = V.cases.filter((c) => !c.fido2 && !c.signed)[0];
    const r = await KRG4.decrypt(b64(plain.envelope_b64url), plain.passphrase, {});
    assert.deepEqual(Buffer.from(r.data), Buffer.from(b64(plain.data_b64url)));
    assert.ok(calls >= 1, 'il provider (worker) deve essere stato usato');
  } finally { KRG4.setKdfProvider(null); }
});
