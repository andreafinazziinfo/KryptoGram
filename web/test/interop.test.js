'use strict';
// Interoperabilita' con i vettori generati da Python (tests/vectors/nxs3_vectors.json).
// Se il file manca, i test vengono saltati.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const NXS3 = require('../nxs3.js');
const Sign = require('./helpers/signing.js');

const FILES = ['nxs3_vectors.json', 'web_generated.json'].map((f) => path.join(__dirname, '..', '..', 'tests', 'vectors', f));

test.before(async () => { await NXS3.ready(); });

for (const file of FILES) {
  const exists = fs.existsSync(file);
  test('vettori ' + path.basename(file), { skip: exists ? false : 'file vettori non presente: ' + file }, async (t) => {
    const vectors = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.ok(Array.isArray(vectors) && vectors.length > 0);
    for (const v of vectors) {
      await t.test(v.name, async () => {
        const envelope = NXS3.fromB64url(v.envelope_b64url);
        const payload = NXS3.fromHex(v.payload_hex);
        // decifratura
        const d = await NXS3.decrypt(envelope, v.passphrase);
        assert.deepEqual(d.payload, payload);
        assert.equal(d.signed, !!v.signing_seed_hex);
        // ricifratura byte-identica
        const opts = {
          kdf: v.kdf, minPad: v.min_pad,
          meta: v.meta, _salt: NXS3.fromHex(v.salt_hex), _nonce: NXS3.fromHex(v.nonce_hex),
        };
        if (v.signing_seed_hex) {
          opts.signingSeed = NXS3.fromHex(v.signing_seed_hex);
          assert.deepEqual(d.signerPk, (await Sign.keyFromSeed(opts.signingSeed)).publicKey);
        }
        const r = await Sign.encrypt(NXS3, payload, v.passphrase, opts);
        assert.equal(r.b64url, NXS3.toB64url(envelope).replace(/=+$/, ''));
        assert.deepEqual(r.envelope, envelope);
      });
    }
  });
}
