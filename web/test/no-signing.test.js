'use strict';
// Il Web Terminal NON firma mai: solo verifica. Le firme si creano con la CLI (kryptogram encrypt --sign-key).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const NXS3 = require('../nxs3.js');

const root = path.join(__dirname, '..', '..');
const read = (...p) => fs.readFileSync(path.join(root, ...p), 'utf8');
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');

test.before(async () => { await NXS3.ready(); });

test('nxs3.js non espone alcuna API di firma o generazione chiavi', () => {
  const names = Object.keys(NXS3);
  for (const n of names) assert.ok(!/sign(?!er|ature)|keypair|generateKey|privateKey|seed/i.test(n), 'API sospetta: ' + n);
  assert.ok(!('generateSigningKey' in NXS3) && !('signingKeyFromSeed' in NXS3));
  const code = strip(read('web', 'nxs3.js'));
  assert.ok(!/crypto_sign_detached|crypto_sign_seed_keypair|crypto_sign_keypair|crypto_sign\(/.test(code), 'primitive di firma nel codice di produzione');
  assert.match(code, /crypto_sign_verify_detached/); // la verifica resta
});

test('encrypt rifiuta ogni opzione di firma e produce sempre buste non firmate', async () => {
  const kdf = { m: 8192, t: 1, p: 1 };
  for (const opt of [{ signingSeed: new Uint8Array(32) }, { signingKey: new Uint8Array(32) }, { sign: true }, { privateKey: new Uint8Array(64) }]) {
    await assert.rejects(NXS3.encrypt(Uint8Array.of(1), 'passphrase', { kdf, ...opt }), (e) => e.code === 'E_ARG' && /non firma/.test(e.message));
  }
  const r = await NXS3.encrypt(Uint8Array.of(1), 'passphrase', { kdf });
  assert.equal(r.envelope[5] & 0x01, 0);
  assert.equal(r.info.signed, false);
  assert.equal(r.info.signerPk, null);
});

test('app.js e index.html: nessuna UI o codice di firma, solo verifica', () => {
  const html = read('index.html');
  const app = strip(read('app.js'));
  for (const id of ['genSigningKeyBtn', 'vaultSignCheck', 'signKeyFingerprint', 'signerPkOutput', 'clSignOrderBtn']) {
    assert.ok(!html.includes(id) && !app.includes(id), 'residuo: ' + id);
  }
  assert.ok(!/signingSeed|signingKey|generateSigningKey|ensureSigningKey|crypto_sign_detached/.test(app));
  assert.ok(!/Genera chiave di firma|Firma Ed25519 \(chiave di sessione\)/.test(html));
  // verifica intatta
  for (const id of ['expectedSignerInput', 'requireSigCheck']) assert.ok(html.includes(`id="${id}"`), id);
  assert.match(html, /Le firme si creano solo con la CLI \(kryptogram encrypt --sign-key\)/);
  assert.match(app, /expectedSigner/);
  assert.match(app, /requireSignature/);
});
