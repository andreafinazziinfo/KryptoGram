'use strict';
// Verifica che il codice caricato nel browser (web/vendor/*.js + nxs3.js come script classici,
// senza require) funzioni e produca buste decifrabili dalla build Node.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const Sign = require('./helpers/signing.js');

const dir = path.join(__dirname, '..');

test('i file vendorizzati corrispondono a vendor/README.md (sha256)', () => {
  const readme = fs.readFileSync(path.join(dir, 'vendor', 'README.md'), 'utf8');
  const files = fs.readdirSync(path.join(dir, 'vendor')).filter((f) => f.endsWith('.js'));
  assert.ok(files.length >= 3);
  for (const f of files) {
    const h = crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, 'vendor', f))).digest('hex');
    assert.ok(readme.includes(h), `hash di ${f} non presente nel README`);
  }
});

test('caricamento browser-like (script classici in contesto senza require/module)', async () => {
  const ctx = {
    TextEncoder, TextDecoder, console, setTimeout, clearTimeout, queueMicrotask,
    WebAssembly, crypto: crypto.webcrypto, Uint8Array, URL, performance,
  };
  ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
  vm.createContext(ctx);
  for (const f of ['libsodium-sumo.js', 'libsodium-wrappers.js', 'hashwasm-argon2.umd.min.js']) {
    vm.runInContext(fs.readFileSync(path.join(dir, 'vendor', f), 'utf8'), ctx, { filename: f });
  }
  vm.runInContext(fs.readFileSync(path.join(dir, 'nxs3.js'), 'utf8'), ctx, { filename: 'nxs3.js' });
  assert.ok(ctx.NXS3 && ctx.sodium && ctx.hashwasm, 'global NXS3/sodium/hashwasm attesi');
  await ctx.NXS3.ready();
  const key = await Sign.generateKey();
  const payload = new TextEncoder().encode('browser');
  const r = await Sign.encrypt(ctx.NXS3, payload, 'pw', { kdf: { m: 8192, t: 1, p: 2 }, signingSeed: key.seed, timestamp: 1 });
  // decifra con la build Node (dipendenze da node_modules)
  const NXS3 = require('../nxs3.js');
  await NXS3.ready();
  const d = await NXS3.decrypt(Uint8Array.from(r.envelope), 'pw', { expectedSigner: Uint8Array.from(key.publicKey) });
  assert.equal(new TextDecoder().decode(d.payload), 'browser');
});
