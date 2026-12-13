'use strict';
// Busta NXS3 con secondo fattore FIDO2 (docs/spec-nxs3-fido2.md): vettori Python, limiti, manomissioni, HKDF.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const hashwasm = require('hash-wasm');
const NXS3 = require('../nxs3.js');
const Sign = require('./helpers/signing.js');
const { fakePrfOut, makeFakePrf } = require('./helpers/fakeprf.js');

const VECTORS = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'tests', 'vectors', 'nxs3_fido2_vectors.json'), 'utf8'));
const PLAIN_VECTORS = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'tests', 'vectors', 'nxs3_vectors.json'), 'utf8'));
const hex = NXS3.fromHex;

/** KDF "spia": conta le chiamate; per parametri originali usa Argon2id reale (con cache), altrimenti una chiave finta. */
function makeKdfSpy(vec) {
  const spy = { calls: 0, real: 0, cache: new Map() };
  spy.provider = async (pass, salt, kdf) => {
    spy.calls++;
    const same = kdf.m === vec.kdf.m && kdf.t === vec.kdf.t && kdf.p === vec.kdf.p && Buffer.from(salt).equals(Buffer.from(hex(vec.salt_hex))) &&
      Buffer.from(pass).equals(Buffer.from(vec.passphrase));
    if (!same) return new Uint8Array(crypto.randomBytes(32));
    if (!spy.cache.has('k')) {
      spy.real++;
      spy.cache.set('k', await hashwasm.argon2id({ password: pass, salt, parallelism: kdf.p, iterations: kdf.t, memorySize: kdf.m, hashLength: 32, outputType: 'binary' }));
    }
    return Uint8Array.from(spy.cache.get('k'));
  };
  return spy;
}

const seedOf = (vec) => hex(vec.fake_seed_hex);
const envOf = (vec) => NXS3.fromB64url(vec.envelope_b64url);
const flip = (bytes, i, mask = 0x01) => { const c = Uint8Array.from(bytes); c[i] ^= mask; return c; };

const rejects = async (promise, code) => {
  try { await promise; } catch (e) {
    if (code) assert.equal(e.code, code, `codice atteso ${code}, ottenuto ${e.code}: ${e.message}`);
    return e;
  }
  assert.fail('atteso un rifiuto');
};

test.before(async () => { await NXS3.ready(); });
test.afterEach(() => NXS3.setKdfProvider(null));

/* ------------------------------------------------------------------ HKDF */
test('HKDF-SHA256: RFC 5869 Appendice A.1, A.2, A.3', () => {
  const h = NXS3.hkdfSha256;
  // A.1
  assert.equal(NXS3.toHex(h(hex('0b'.repeat(22)), hex('000102030405060708090a0b0c'), hex('f0f1f2f3f4f5f6f7f8f9'), 42)),
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
  // A.3 (salt vuoto)
  assert.equal(NXS3.toHex(h(hex('0b'.repeat(22)), new Uint8Array(0), new Uint8Array(0), 42)),
    '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8');
  // A.2 (input lunghi: chiave HMAC > 64 byte non e' il caso, ma salt/info/ikm da 80 byte)
  const seq = (a, b) => Uint8Array.from({ length: b - a + 1 }, (_, i) => a + i);
  assert.equal(NXS3.toHex(h(seq(0x00, 0x4f), seq(0x60, 0xaf), seq(0xb0, 0xff), 82)),
    'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87');
  // coerenza con l'HKDF di Node
  const ikm = crypto.randomBytes(64), salt = crypto.randomBytes(16), info = crypto.randomBytes(40);
  assert.equal(NXS3.toHex(h(ikm, salt, info, 32)), Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32)).toString('hex'));
  assert.throws(() => h(ikm, salt, info, 0), /HKDF/);
});

/* ------------------------------------------------------------------ vettori Python */
test('il PRF fittizio JS riproduce gli output memorizzati nei vettori', () => {
  for (const v of VECTORS) for (const s of v.slots) {
    assert.equal(NXS3.toHex(fakePrfOut(seedOf(v), hex(s.cred_id_hex), hex(s.prf_input_hex))), s.fake_prf_out_hex, v.name);
  }
});

for (const v of VECTORS) {
  test(`vettore ${v.name}: decifratura con ogni slot`, async () => {
    const env = envOf(v);
    const e = NXS3.parse(env);
    assert.equal(e.fido2, true);
    assert.equal(e.slots.length, v.slots.length);
    assert.equal(e.signed, !!v.signing_seed_hex);
    for (let k = 0; k < v.slots.length; k++) {
      // la chiavetta possiede SOLO lo slot k
      const present = [hex(v.slots[k].cred_id_hex)];
      const d = await NXS3.decrypt(env, v.passphrase, { prf: makeFakePrf(seedOf(v), { present }) });
      assert.equal(NXS3.toHex(d.payload), v.payload_hex);
      assert.equal(d.fido2, true);
      assert.equal(NXS3.toHex(d.credId), v.slots[k].cred_id_hex);
      assert.equal(d.signed, !!v.signing_seed_hex);
      assert.deepEqual(d.meta.v, 3);
    }
  });

  test(`vettore ${v.name}: la funzione prf riceve solo rp_id, cred_id, prf_input`, async () => {
    const calls = [];
    await NXS3.decrypt(envOf(v), v.passphrase, { prf: makeFakePrf(seedOf(v), { calls }) });
    assert.equal(calls.length, 1);
    assert.deepEqual(calls[0].map((s) => Object.keys(s).sort()), v.slots.map(() => ['credId', 'prfInput', 'rpId']));
    assert.deepEqual(calls[0].map((s) => [s.rpId, NXS3.toHex(s.credId), NXS3.toHex(s.prfInput)]),
      v.slots.map((s) => [s.rp_id, s.cred_id_hex, s.prf_input_hex]));
  });
}

/* ------------------------------------------------------------------ errori generici */
test('passphrase errata, credenziale errata, PRF errato: stesso errore generico', async () => {
  const v = VECTORS[1];
  const env = envOf(v);
  const good = makeFakePrf(seedOf(v));
  const msgs = new Set();
  // passphrase errata
  msgs.add((await rejects(NXS3.decrypt(env, 'passphrase sbagliata', { prf: good }), 'E_AUTH')).message);
  // chiavetta di un altro "seed" (stessa credenziale, PRF diverso)
  msgs.add((await rejects(NXS3.decrypt(env, v.passphrase, { prf: makeFakePrf(new Uint8Array(32).fill(7)) }), 'E_AUTH')).message);
  // credId sconosciuto
  msgs.add((await rejects(NXS3.decrypt(env, v.passphrase, { prf: async () => ({ credId: new Uint8Array(32).fill(1), prfOut: new Uint8Array(32) }) }), 'E_AUTH')).message);
  // prfOut di lunghezza errata / risposta vuota
  msgs.add((await rejects(NXS3.decrypt(env, v.passphrase, { prf: async (s) => ({ credId: s[0].credId, prfOut: new Uint8Array(31) }) }), 'E_AUTH')).message);
  msgs.add((await rejects(NXS3.decrypt(env, v.passphrase, { prf: async () => null }), 'E_AUTH')).message);
  // slot corretto ma PRF dello slot sbagliato
  msgs.add((await rejects(NXS3.decrypt(env, v.passphrase, { prf: async (s) => ({ credId: s[0].credId, prfOut: fakePrfOut(seedOf(v), s[1].credId, s[1].prfInput) }) }), 'E_AUTH')).message);
  assert.equal(msgs.size, 1, 'messaggi di errore diversi: ' + [...msgs].join(' | '));
  assert.ok(!/passphrase errata\W*$/i.test([...msgs][0]) || /chiavetta/.test([...msgs][0]), 'il messaggio non deve distinguere il fattore');
});

test('senza funzione prf: errore esplicito PRIMA della KDF; gli errori della prf passano invariati', async () => {
  const v = VECTORS[0];
  const spy = makeKdfSpy(v);
  NXS3.setKdfProvider(spy.provider);
  await rejects(NXS3.decrypt(envOf(v), v.passphrase), 'E_FIDO2_REQUIRED');
  await rejects(NXS3.decrypt(envOf(v), v.passphrase, {}), 'E_FIDO2_REQUIRED');
  assert.equal(spy.calls, 0);
  const cancelled = Object.assign(new Error('annullato'), { name: 'Fido2UiError', code: 'cancelled' });
  const e = await rejects(NXS3.decrypt(envOf(v), v.passphrase, { prf: async () => { throw cancelled; } }));
  assert.equal(e, cancelled);
});

test('busta FIDO2 firmata: firma e policy controllate PRIMA di KDF e PRF', async () => {
  const v = VECTORS.find((x) => x.signing_seed_hex);
  const spy = makeKdfSpy(v);
  NXS3.setKdfProvider(spy.provider);
  const prfCalls = [];
  const prf = makeFakePrf(seedOf(v), { calls: prfCalls });
  const env = envOf(v);
  // manomissione di un byte dello slot: la firma copre il blocco slot
  const slotStart = 56 + 32;
  await rejects(NXS3.decrypt(flip(env, slotStart + 5), v.passphrase, { prf }), 'E_SIGNATURE');
  // firmatario atteso errato
  await rejects(NXS3.decrypt(env, v.passphrase, { prf, expectedSigner: new Uint8Array(32) }), 'E_POLICY');
  assert.equal(spy.calls, 0);
  assert.equal(prfCalls.length, 0);
  const pk = (await Sign.keyFromSeed(hex(v.signing_seed_hex))).publicKey;
  const d = await NXS3.decrypt(env, v.passphrase, { prf, expectedSigner: pk });
  assert.equal(d.signed, true);
  assert.deepEqual(d.signerPk, pk);
  assert.equal(spy.calls, 1);
});

/* ------------------------------------------------------------------ limiti rigidi (prima della KDF) */
test('limiti degli slot: rifiutati in parsing, KDF e PRF mai invocate', async () => {
  const v = VECTORS[0];
  const spy = makeKdfSpy(v);
  NXS3.setKdfProvider(spy.provider);
  const prfCalls = [];
  const prf = makeFakePrf(seedOf(v), { calls: prfCalls });
  const env = envOf(v);
  const e = NXS3.parse(env);
  const rpLen = e.slots[0].rpIdBytes.length;
  const OFF_N = 56, OFF_RPLEN = 57, OFF_RP = 58, OFF_CREDLEN = 58 + rpLen;
  const withByte = (off, val) => { const c = Uint8Array.from(env); c[off] = val; return c; };
  const bad = {
    'n_slots=0': withByte(OFF_N, 0),
    'n_slots=9': withByte(OFF_N, 9),
    'n_slots=255': withByte(OFF_N, 255),
    'rp_id_len=0': withByte(OFF_RPLEN, 0),
    'rp_id_len=254': withByte(OFF_RPLEN, 254),
    'rp_id_len=255': withByte(OFF_RPLEN, 255),
    'rp_id non ASCII': withByte(OFF_RP, 0xc3),
    'cred_id_len=0': (() => { const c = Uint8Array.from(env); c[OFF_CREDLEN] = 0; c[OFF_CREDLEN + 1] = 0; return c; })(),
    'cred_id_len=1024': (() => { const c = Uint8Array.from(env); c[OFF_CREDLEN] = 0x04; c[OFF_CREDLEN + 1] = 0x00; return c; })(),
    'cred_id_len=65535': (() => { const c = Uint8Array.from(env); c[OFF_CREDLEN] = 0xff; c[OFF_CREDLEN + 1] = 0xff; return c; })(),
    'flag riservato bit 2': withByte(5, env[5] | 0x04),
    'flag riservato bit 7': withByte(5, env[5] | 0x80),
  };
  for (const [name, b] of Object.entries(bad)) {
    await rejects(NXS3.decrypt(b, v.passphrase, { prf }), 'E_FORMAT').catch((err) => { err.message = name + ': ' + err.message; throw err; });
  }
  assert.equal(spy.calls, 0, 'la KDF non deve essere chiamata');
  assert.equal(prfCalls.length, 0, 'la PRF non deve essere chiamata');
});

test('limiti degli slot: troncamenti rifiutati prima della KDF', async () => {
  for (const v of VECTORS) {
    const spy = makeKdfSpy(v);
    NXS3.setKdfProvider(spy.provider);
    const env = envOf(v);
    const e = NXS3.parse(env);
    const tail = e.signed ? 64 : 0;
    const slotsEnd = e.prefix.length;
    const prf = makeFakePrf(seedOf(v));
    // ogni lunghezza che non lascia spazio a slot completi + tag Poly1305 (+ firma) deve fallire in parsing
    for (let len = 0; len < slotsEnd + 16 + tail; len++) {
      await rejects(NXS3.decrypt(env.slice(0, len), v.passphrase, { prf }), 'E_FORMAT');
    }
    assert.equal(spy.calls, 0, v.name + ': KDF chiamata su busta troncata');
    // troncature successive: sempre un rifiuto (E_AUTH/E_SIGNATURE dopo il parsing)
    for (const cut of [1, 7, 16, 100, env.length - slotsEnd - 16 - tail]) {
      if (cut <= 0 || env.length - cut < 0) continue;
      await rejects(NXS3.decrypt(env.slice(0, env.length - cut), v.passphrase, { prf }));
    }
  }
});

test('slot duplicato, n_slots oltre i presenti, flag FIDO2 aggiunto/rimosso: rifiutati', async () => {
  const two = VECTORS[1];
  const env = envOf(two);
  const e = NXS3.parse(env);
  const rpLen = e.slots[0].rpIdBytes.length;
  const credLen = e.slots[0].credId.length;
  const slotSize = 1 + rpLen + 2 + credLen + 32 + 24 + 48;
  const dup = Uint8Array.from(env);
  dup.set(env.slice(57, 57 + slotSize), 57 + slotSize); // slot 2 = copia dello slot 1
  const spy = makeKdfSpy(two);
  NXS3.setKdfProvider(spy.provider);
  const prf = makeFakePrf(seedOf(two));
  const err = await rejects(NXS3.decrypt(dup, two.passphrase, { prf }), 'E_FORMAT');
  assert.match(err.message, /duplicato/);
  assert.equal(spy.calls, 0);
  // n_slots piu' grande dei presenti: rifiuto (a parsing o ad autenticazione)
  await rejects(NXS3.decrypt(flip(env, 56, 0x0a), two.passphrase, { prf }));
  // flag FIDO2 rimosso: gli slot diventano "ciphertext" -> autenticazione fallita
  const noFlag = Uint8Array.from(env); noFlag[5] &= ~0x02;
  await rejects(NXS3.decrypt(noFlag, two.passphrase, { prf }), 'E_AUTH');
  // flag FIDO2 su una busta NXS3 normale: rifiutata
  const plain = PLAIN_VECTORS.find((x) => !x.signing_seed_hex);
  const penv = NXS3.fromB64url(plain.envelope_b64url);
  const withFlag = Uint8Array.from(penv); withFlag[5] |= 0x02;
  await rejects(NXS3.decrypt(withFlag, plain.passphrase, { prf }));
  // e una busta FIDO2 senza passphrase corretta / con prf mancante resta un rifiuto, mai un successo
  await rejects(NXS3.decrypt(env, 'x'.repeat(12), { prf }));
});

/* ------------------------------------------------------------------ manomissioni byte per byte */
for (const v of VECTORS) {
  test(`manomissione ${v.name}: ogni byte di header, slot e coda (due maschere) fa fallire`, async () => {
    const spy = makeKdfSpy(v);
    NXS3.setKdfProvider(spy.provider);
    const prf = makeFakePrf(seedOf(v));
    const env = envOf(v);
    const e = NXS3.parse(env);
    // sanity: la busta originale si apre
    assert.equal(NXS3.toHex((await NXS3.decrypt(env, v.passphrase, { prf })).payload), v.payload_hex);
    const positions = new Set();
    for (let i = 0; i < e.prefix.length; i++) positions.add(i);          // HEADER + signer_pk + blocco slot
    for (let i = env.length - 90; i < env.length; i++) positions.add(i); // ultimi byte (tag / firma)
    for (let i = e.prefix.length; i < env.length; i += 211) positions.add(i); // campione del ciphertext
    let n = 0;
    for (const i of positions) {
      for (const mask of [0x01, 0x80]) {
        const err = await rejects(NXS3.decrypt(flip(env, i, mask), v.passphrase, { prf }));
        assert.ok(err instanceof NXS3.NXS3Error, `byte ${i}: errore inatteso ${err && err.name}: ${err && err.message}`);
        n++;
      }
    }
    assert.ok(n > 2 * e.prefix.length);
  });
}
