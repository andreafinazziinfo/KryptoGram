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

test('busta non firmata: neutro; schema ignoto: ambra senza garanzie; nessun formato PQ ancora nel web', () => {
  assert.deepEqual(describeSignature({ scheme: 'none' }), { level: 'neutral', cls: 'badge-neutral', text: 'Busta non firmata' });
  assert.deepEqual(describeSignature(undefined).level, 'neutral');
  const unknown = describeSignature({ scheme: 'hybrid-mldsa87-p384' }); // HOOK futuro: oggi non riconosciuto
  assert.equal(unknown.level, 'amber');
  assert.match(unknown.text, /non riconosciuto/);
});
