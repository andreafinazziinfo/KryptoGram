#!/usr/bin/env node
'use strict';
// Genera ../tests/vectors/web_generated.json (stesso schema di nxs3_vectors.json) con l'implementazione web,
// cosi' che Python possa verificare l'output web. Parametri KDF ridotti (m=8192,t=1,p=1). Deterministico.
const fs = require('node:fs');
const path = require('node:path');
const NXS3 = require('../nxs3.js');
const Sign = require('../test/helpers/signing.js'); // solo test: il Web Terminal non firma

const enc = (s) => new TextEncoder().encode(s);
const hex = (b) => NXS3.toHex(b);
const seq = (n, start) => Uint8Array.from({ length: n }, (_, i) => (start + i * 7) & 0xff);

const CASES = [
  { name: 'web-unsigned-ascii', passphrase: 'web passphrase 1', payload: enc('ciao mondo'), meta: { ts: 1700000000, p: 'custom' }, min_pad: 4096, signed: false },
  { name: 'web-unsigned-empty', passphrase: 'web passphrase 2', payload: new Uint8Array(0), meta: { ts: 1700000001, p: 'custom' }, min_pad: 256, signed: false },
  { name: 'web-unsigned-unicode-orig', passphrase: 'passè-⊕≋', payload: enc('⟦⊕≋∿⟧'), meta: { ts: 1700000002, p: 'custom', orig: 'Caffè \u{1F512} àù' }, min_pad: 1024, signed: false },
  { name: 'web-unsigned-bucket-grow', passphrase: 'web passphrase 4', payload: seq(5000, 3), meta: { ts: 1700000003, p: 'custom' }, min_pad: 4096, signed: false },
  { name: 'web-signed-ascii', passphrase: 'web passphrase 5', payload: enc('ordine firmato'), meta: { ts: 1700000004, p: 'custom' }, min_pad: 4096, signed: true },
  { name: 'web-signed-binary', passphrase: 'web passphrase 6', payload: seq(700, 11), meta: { ts: 1700000005, p: 'custom', orig: 'bin' }, min_pad: 1024, signed: true },
  { name: 'web-signed-no-ts', passphrase: 'web passphrase 7', payload: enc('senza timestamp'), meta: { p: 'custom' }, min_pad: 256, signed: true },
];

(async () => {
  await NXS3.ready();
  const kdf = { m: 8192, t: 1, p: 1 };
  const out = [];
  CASES.forEach((c, i) => { c.salt = seq(16, 0x10 + i); c.nonce = seq(24, 0x40 + i); c.seed = c.signed ? seq(32, 0x80 + i) : null; });
  for (const c of CASES) {
    const r = await Sign.encrypt(NXS3, c.payload, c.passphrase, {
      kdf, minPad: c.min_pad, meta: c.meta, _salt: c.salt, _nonce: c.nonce, signingSeed: c.seed || undefined,
    });
    out.push({
      name: c.name,
      passphrase: c.passphrase,
      payload_hex: hex(c.payload),
      meta: r.info.meta,
      min_pad: c.min_pad,
      kdf,
      salt_hex: hex(c.salt),
      nonce_hex: hex(c.nonce),
      signing_seed_hex: c.seed ? hex(c.seed) : null,
      envelope_b64url: r.b64url,
    });
  }
  const dest = path.join(__dirname, '..', '..', 'tests', 'vectors', 'web_generated.json');
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, JSON.stringify(out, null, 2) + '\n');
  console.log('scritti ' + out.length + ' vettori in ' + dest);
})().catch((e) => { console.error(e); process.exit(1); });
