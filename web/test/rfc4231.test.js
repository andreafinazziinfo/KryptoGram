'use strict';
// Vettori ufficiali RFC 4231 (HMAC-SHA-512, casi 1-7) per l'HMAC di web/krg4.js, e HKDF-SHA-512 (RFC 5869) con gli
// ingressi dell'Appendice A (l'RFC 5869 fornisce vettori solo per SHA-256/SHA-1: le uscite SHA-512 qui sotto sono
// calcolate con `hmac`/`hashlib` e con `cryptography` di Python, che concordano, e con `node:crypto`). Solo test (KI-25).
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const KRG4 = require('../krg4.js');

const hex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const ascii = (s) => new Uint8Array(Buffer.from(s, 'latin1'));
const toHex = (b) => Buffer.from(b).toString('hex');

test.before(async () => { await KRG4.ready(); });

// [caso, chiave, dati, HMAC-SHA-512 atteso (il caso 5 e' troncato a 128 bit dall'RFC)]
const RFC4231 = [
  ['1', hex('0b'.repeat(20)), ascii('Hi There'),
    '87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854'],
  ['2', ascii('Jefe'), ascii('what do ya want for nothing?'),
    '164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737'],
  ['3', hex('aa'.repeat(20)), hex('dd'.repeat(50)),
    'fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb'],
  ['4', hex('0102030405060708090a0b0c0d0e0f10111213141516171819'), hex('cd'.repeat(50)),
    'b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd'],
  ['5 (troncato a 128 bit)', hex('0c'.repeat(20)), ascii('Test With Truncation'), '415fad6271580a531d4179bc891d87a6'],
  // chiave piu' lunga del blocco (131 > 128 byte): va prima riassunta con SHA-512
  ['6', hex('aa'.repeat(131)), ascii('Test Using Larger Than Block-Size Key - Hash Key First'),
    '80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598'],
  ['7', hex('aa'.repeat(131)),
    ascii('This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.'),
    'e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58'],
];

for (const [name, key, data, expected] of RFC4231) {
  test(`HMAC-SHA-512: RFC 4231, caso ${name}`, () => {
    const mac = toHex(KRG4.hmacSha512(key, data));
    assert.equal(mac.slice(0, expected.length), expected);
    // coerenza con node:crypto sullo stesso ingresso
    assert.equal(mac, crypto.createHmac('sha512', key).update(data).digest('hex'));
  });
}

test('HKDF-SHA-512: ingressi di RFC 5869 Appendice A (A.1, A.2, A.3)', () => {
  const h = KRG4.hkdfSha512;
  const seq = (a, b) => Uint8Array.from({ length: b - a + 1 }, (_, i) => a + i);
  const cases = [
    [hex('0b'.repeat(22)), hex('000102030405060708090a0b0c'), hex('f0f1f2f3f4f5f6f7f8f9'), 42,
      '832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb'],
    [seq(0x00, 0x4f), seq(0x60, 0xaf), seq(0xb0, 0xff), 82,
      'ce6c97192805b346e6161e821ed165673b84f400a2b514b2fe23d84cd189ddf1b695b48cbd1c8388441137b3ce28f16aa64ba33ba466b24df6cfcb021ecff235f6a2056ce3af1de44d572097a8505d9e7a93'],
    [hex('0b'.repeat(22)), new Uint8Array(0), new Uint8Array(0), 42,
      'f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac'],
  ];
  for (const [ikm, salt, info, len, expected] of cases) {
    assert.equal(toHex(h(ikm, salt, info, len)), expected);
    assert.equal(expected, Buffer.from(crypto.hkdfSync('sha512', ikm, salt, info, len)).toString('hex'));
  }
});
