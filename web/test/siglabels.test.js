'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { describeSignature, ED25519_WARNING, ED25519_VERIFIED_WARNING } = require('../siglabels.js');

test('messaggi esatti decisi dal titolare (3 dic 2026)', () => {
  assert.equal(ED25519_WARNING, 'firma Ed25519: non più sufficiente da sola (avviso NSA dic. 2026)');
  assert.equal(ED25519_VERIFIED_WARNING, 'firmatario verificato, ma firma Ed25519 non più sufficiente da sola (avviso NSA dic. 2026)');
});

test('Ed25519: sempre ambra, mai rifiuto, anche con firmatario verificato', () => {
  const unverified = describeSignature({ scheme: 'ed25519', signerVerified: false, fingerprint: 'aaaa:bbbb' });
  assert.equal(unverified.level, 'amber');
  assert.equal(unverified.cls, 'badge-amber');
  assert.ok(unverified.text.includes(ED25519_WARNING));
  assert.ok(unverified.text.includes('firmatario NON verificato'));
  assert.ok(unverified.text.includes('aaaa:bbbb'));
  const verified = describeSignature({ scheme: 'ed25519', signerVerified: true, fingerprint: 'aaaa:bbbb' });
  assert.equal(verified.level, 'amber');
  assert.equal(verified.cls, 'badge-amber');
  assert.ok(verified.text.includes(ED25519_VERIFIED_WARNING));
  assert.ok(!verified.text.includes('NON verificato'));
});

test('busta non firmata: neutro; schema ignoto: ambra senza garanzie', () => {
  assert.deepEqual(describeSignature({ scheme: 'none' }), { level: 'neutral', cls: 'badge-neutral', text: 'Busta non firmata' });
  assert.deepEqual(describeSignature(undefined).level, 'neutral');
  const unknown = describeSignature({ scheme: 'schema-sconosciuto' });
  assert.equal(unknown.level, 'amber');
  assert.match(unknown.text, /non riconosciuto/);
});

test('ibrida ML-DSA-87 + ECDSA P-384 (KRG4): verde solo con firmatario atteso, altrimenti ambra', () => {
  const { HYBRID_VERIFIED, HYBRID_UNVERIFIED } = require('../siglabels.js');
  assert.equal(HYBRID_VERIFIED, 'firma ibrida ML-DSA-87 + ECDSA P-384 verificata');
  assert.equal(HYBRID_UNVERIFIED, 'firma valida, firmatario non verificato');
  const ok = describeSignature({ scheme: 'hybrid-mldsa87-p384', signerVerified: true, fingerprint: 'ab'.repeat(32) });
  assert.equal(ok.level, 'ok');
  assert.equal(ok.cls, 'badge-emerald');
  assert.ok(ok.text.includes(HYBRID_VERIFIED) && ok.text.includes('ab'.repeat(32)));
  assert.ok(!/NON|non verificato/.test(ok.text));
  const un = describeSignature({ scheme: 'hybrid-mldsa87-p384', signerVerified: false, fingerprint: 'cd'.repeat(32) });
  assert.equal(un.level, 'amber');
  assert.equal(un.cls, 'badge-amber');
  assert.ok(un.text.includes(HYBRID_UNVERIFIED) && un.text.includes('cd'.repeat(32)));
  assert.ok(!un.text.includes(HYBRID_VERIFIED));
  assert.equal(describeSignature({ scheme: 'hybrid-mldsa87-p384' }).level, 'amber'); // senza info: mai verde
  assert.ok(!/Ed25519/.test(ok.text + un.text));
});
