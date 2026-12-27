'use strict';
// KI-26: passphrase -> byte (NFC) nel browser, stessi vettori di Python (tests/test_passphrase_unicode.py).
const test = require('node:test');
const assert = require('node:assert/strict');
const hashwasm = require('hash-wasm');
const NXS3 = require('../nxs3.js');
const KRG4 = require('../krg4.js');
const Pass = require('../passphrase.js');
const B = require('./helpers/krg4enc.js');
const { makeFakePrf } = require('./helpers/fakeprf.js');
const V = require('../../tests/vectors/passphrase_unicode_vectors.json');
const FIDO = require('../../tests/vectors/nxs3_fido2_vectors.json');

const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const NFC = 'perch\u00e9 cos\u00ec';
const NFD = 'perche\u0301 cosi\u0300';
const OTHER_NFD = 'caffe\u0300 lungo';
const raw = (s) => Uint8Array.from(Buffer.from(s, 'utf8'));
const KDF = { m: 8192, t: 1, p: 1 };
const argon = (password, salt, k) => hashwasm.argon2id({ password, salt, parallelism: k.p, iterations: k.t, memorySize: k.m, hashLength: 32, outputType: 'binary' });

/** Conta le derivazioni e registra i byte ricevuti (copiati: i buffer sono azzerati dopo l'uso). */
async function counting(mod, fn) {
  const calls = [];
  const buffers = [];
  mod.setKdfProvider(async (pw, salt, k) => { calls.push(hex(pw)); buffers.push(pw); return argon(pw, salt, k); });
  try { return { result: await fn(calls), calls, buffers }; } finally { mod.setKdfProvider(null); }
}
const authError = (e) => e.code === 'E_AUTH';

test.before(async () => { await NXS3.ready(); await KRG4.ready(); });

test('ASCII: byte identici a prima', () => {
  const all = Array.from({ length: 128 }, (_, i) => String.fromCharCode(i)).join('');
  assert.equal(hex(Pass.passphraseBytes(all)), Buffer.from(all, 'latin1').toString('hex'));
  assert.equal(hex(Pass.rawPassphraseBytes(all)), Buffer.from(all, 'latin1').toString('hex'));
});

test('NFC non appiattisce i caratteri di compatibilita\'', () => {
  for (const s of ['\ufb01losofia', '\uff30\uff11', 'due\u00a0parole']) {
    assert.notEqual(s.normalize('NFKC'), s);
    assert.equal(hex(Pass.passphraseBytes(s)), hex(raw(s)));
  }
});

for (const c of V.cases) {
  test(`vettore ${c.name}: byte, Argon2id e busta come in Python`, async () => {
    assert.equal(hex(Pass.passphraseBytes(c.passphrase)), c.nfc_utf8_hex);
    assert.equal(hex(Pass.rawPassphraseBytes(c.passphrase)), c.raw_utf8_hex);
    for (const n of [16, 32]) {
      assert.equal(hex(await argon(Pass.passphraseBytes(c.passphrase), unhex(c[`salt${n}_hex`]), V.kdf)), c[`argon2id_nfc_salt${n}_hex`]);
    }
    const env = NXS3.fromB64url(c.envelope_b64url);
    const { result, calls } = await counting(NXS3, () => NXS3.decrypt(env, c.passphrase));
    assert.equal(hex(result.payload), c.payload_hex);
    assert.equal(result.legacyPassphrase, c.legacy);
    assert.deepEqual(calls, c.legacy ? [c.nfc_utf8_hex, c.raw_utf8_hex] : [c.nfc_utf8_hex]);
    for (const w of c.rejected) await assert.rejects(NXS3.decrypt(env, w), authError);
  });
}

test('NXS3: cifratura sempre normalizzata, apertura con entrambe le forme, buffer azzerati', async () => {
  for (const typed of [NFC, NFD]) {
    const enc = await counting(NXS3, () => NXS3.encrypt(raw('ciao'), typed, { kdf: KDF }));
    assert.deepEqual(enc.calls, [hex(raw(NFC))]);
    assert.ok(enc.buffers[0].every((x) => x === 0));
    for (const pw of [NFC, NFD]) {
      const dec = await counting(NXS3, () => NXS3.decrypt(enc.result.envelope, pw));
      assert.equal(dec.result.legacyPassphrase, false);
      assert.equal(dec.calls.length, 1);
      assert.ok(dec.buffers[0].every((x) => x === 0));
    }
  }
});

test('Uint8Array: usata cosi\' com\'e\', mai modificata, nessun secondo tentativo', async () => {
  const bytes = raw(NFD);
  const { envelope } = await NXS3.encrypt(raw('x'), bytes, { kdf: KDF });
  assert.equal((await NXS3.decrypt(envelope, bytes)).legacyPassphrase, false);
  assert.equal(hex(bytes), hex(raw(NFD)));
  assert.equal((await NXS3.decrypt(envelope, NFD)).legacyPassphrase, true);
  const { calls } = await counting(NXS3, () => assert.rejects(NXS3.decrypt(envelope, raw(NFC)), authError));
  assert.equal(calls.length, 1);
});

test('KRG4: forma normalizzata, busta vecchia con secondo tentativo, errore uniforme', async () => {
  const data = Buffer.alloc(9000, 7);
  const build = (pass) => B.build({ pass, plain: B.plainStream(data), chunkSize: 4096 }).then((b) => new Uint8Array(b.envelope));
  const fresh = await build(raw(NFC));
  const old = await build(raw(NFD));
  for (const [env, pw, legacy, n] of [[fresh, NFC, false, 1], [fresh, NFD, false, 1], [old, NFD, true, 2]]) {
    const { result, calls } = await counting(KRG4, () => KRG4.decrypt(env, pw, {}));
    assert.equal(hex(result.data), hex(data));
    assert.equal(result.legacyPassphrase, legacy);
    assert.equal(calls.length, n);
  }
  const messages = new Set();
  for (const [pw, n] of [['sbagliata', 1], [OTHER_NFD, 2]]) {
    const { calls } = await counting(KRG4, () => assert.rejects(KRG4.decrypt(fresh, pw, {}), (e) => { messages.add(e.message); return authError(e); }));
    assert.equal(calls.length, n);
  }
  assert.equal(messages.size, 1);
  // ultimo blocco alterato: la chiave e' gia' confermata dall'impegno, nessun secondo tentativo
  const bad = Uint8Array.from(fresh); bad[bad.length - 1] ^= 1;
  const { calls } = await counting(KRG4, () => assert.rejects(KRG4.decrypt(bad, NFD, {}), authError));
  assert.equal(calls.length, 1);
});

test('KRG4: impegno sulla chiave e passphrase (AUD-10 + KI-26): errore uniforme dopo il ripiego, mai blocchi decifrati', async () => {
  const plain = B.plainStream(Buffer.from('dati'));
  const good = new Uint8Array((await B.build({ pass: raw(NFC), plain })).envelope);
  const bad = new Uint8Array((await B.build({ pass: raw(NFC), plain, commit: Buffer.alloc(32) })).envelope);
  const seen = new Set();
  for (const [env, pw, n] of [[bad, NFC, 1], [bad, NFD, 2], [good, 'errata', 1], [good, OTHER_NFD, 2]]) {
    const stages = [];
    const { calls } = await counting(KRG4, () => assert.rejects(KRG4.decrypt(env, pw, { onProgress: (p) => stages.push(p.stage) }), (e) => { seen.add(e.message); return authError(e); }));
    assert.equal(calls.length, n);
    assert.ok(!stages.includes('decrypt'));
  }
  assert.equal(seen.size, 1);
  // YubiKey: slot valido con DEK diversa da quella impegnata. La passphrase e' gia' confermata dall'unwrap: un solo
  // tentativo e un solo tocco, come in Python, anche se la forma digitata non e' normalizzata.
  const sodium = require('libsodium-wrappers-sumo');
  const [salt, dek, prfOut, credId] = [1, 2, 3, 4].map((x) => Buffer.alloc(32, x));
  const rp = Buffer.from('kryptogram.local');
  const nonce = Buffer.alloc(24, 5);
  const blockLen = 1 + 1 + rp.length + 2 + credId.length + 32 + 24 + 48;
  const header = B.fixedHeader({ flags: 2, salt, extLen: 6 + blockLen + 38 });
  const slotKey = B.hkdf(Buffer.concat([Buffer.from(await argon(raw(NFC), salt, KDF)), prfOut]), salt, Buffer.concat([Buffer.from('KRYPTOGRAM-KRG4-FIDO2-SLOT\x00'), rp, credId]), 32);
  const wrapped = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(dek, header, null, nonce, slotKey);
  const ext = B.tlv(1, Buffer.concat([Buffer.from([1, rp.length]), rp, B.u16(credId.length), credId, Buffer.alloc(32, 6), nonce, wrapped]));
  for (const [commit, ok] of [['auto', true], [Buffer.alloc(32), false]]) {
    const b = await B.build({ pass: raw(NFC), plain, salt, flags: 2, ext, ikm: () => dek, commit });
    let touches = 0;
    const open = () => KRG4.decrypt(new Uint8Array(b.envelope), NFD, { prf: async () => { touches += 1; return { credId: new Uint8Array(credId), prfOut: new Uint8Array(prfOut) }; } });
    const { calls } = await counting(KRG4, () => (ok ? open() : assert.rejects(open, authError)));
    assert.equal(calls.length, 1);
    assert.equal(touches, 1);
  }
});

test('KRG4: il vettore Python con passphrase accentata si apre anche in NFD', async () => {
  const c = require('../../tests/vectors/krg4_vectors.json').cases.find((x) => /[^\x00-\x7f]/.test(x.passphrase));
  const typed = c.passphrase.normalize('NFD');
  assert.notEqual(typed, c.passphrase);
  const r = await KRG4.decrypt(NXS3.fromB64url(c.envelope_b64url), typed, {});
  assert.equal(Buffer.from(r.data).toString('base64url'), c.data_b64url);
  assert.equal(r.legacyPassphrase, false);
});

test('FIDO2: due tentativi di passphrase, un solo tocco; annullamento senza secondo tentativo', async () => {
  const v = FIDO[0];
  const env = NXS3.fromB64url(v.envelope_b64url);
  const touches = [];
  const wrong = await counting(NXS3, () => assert.rejects(NXS3.decrypt(env, NFD, { prf: makeFakePrf(unhex(v.fake_seed_hex), { calls: touches }) }), authError));
  assert.equal(wrong.calls.length, 2);
  assert.equal(touches.length, 1);
  const cancelled = await counting(NXS3, () => assert.rejects(NXS3.decrypt(env, NFD, { prf: async () => { throw new Error('annullato'); } }), /annullato/));
  assert.equal(cancelled.calls.length, 1);
});

test('un errore della KDF (non di autenticazione) non fa scattare il secondo tentativo', async () => {
  const env = NXS3.fromB64url(V.cases[1].envelope_b64url);
  let n = 0;
  NXS3.setKdfProvider(async () => { n += 1; throw new Error('memoria insufficiente'); });
  try { await assert.rejects(NXS3.decrypt(env, NFD), /memoria/); } finally { NXS3.setKdfProvider(null); }
  assert.equal(n, 1);
});
