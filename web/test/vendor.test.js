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
  assert.ok(files.length >= 4);
  assert.ok(files.includes('noble-pq.min.js'), 'bundle noble-pq mancante');
  for (const f of files) {
    const h = crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, 'vendor', f))).digest('hex');
    assert.ok(readme.includes(h), `hash di ${f} non presente nel README`);
  }
});

// AUD-9: confronto NON circolare. I file vendor devono essere identici byte per byte a quelli dei pacchetti
// installati in node_modules da package-lock.json (`npm ci`, che verifica gli hash di integrita' del lockfile).
// Chi altera il vendor ma non il lockfile viene scoperto anche se aggiorna il README.
const NODE_MODULES_SOURCES = {
  'libsodium-sumo.js': ['libsodium-sumo', 'dist', 'modules-sumo', 'libsodium-sumo.js'],
  'libsodium-wrappers.js': ['libsodium-wrappers-sumo', 'dist', 'modules-sumo', 'libsodium-wrappers.js'],
  'hashwasm-argon2.umd.min.js': ['hash-wasm', 'dist', 'argon2.umd.min.js'],
};

test('i file vendorizzati libsodium e hash-wasm coincidono con node_modules (da package-lock.json)', () => {
  const nm = path.join(dir, 'node_modules');
  assert.ok(fs.existsSync(nm), 'node_modules mancante: eseguire `npm ci` in web/ prima dei test');
  const lock = JSON.parse(fs.readFileSync(path.join(dir, 'package-lock.json'), 'utf8'));
  for (const [vendorFile, parts] of Object.entries(NODE_MODULES_SOURCES)) {
    const pkgName = parts[0];
    const entry = lock.packages[`node_modules/${pkgName}`];
    assert.ok(entry && entry.integrity, `${pkgName} non presente (con integrity) in package-lock.json`);
    const installed = JSON.parse(fs.readFileSync(path.join(nm, pkgName, 'package.json'), 'utf8'));
    assert.equal(installed.version, entry.version, `${pkgName}: versione installata diversa dal lockfile`);
    const src = fs.readFileSync(path.join(nm, ...parts));
    const vendored = fs.readFileSync(path.join(dir, 'vendor', vendorFile));
    assert.ok(Buffer.compare(src, vendored) === 0, `${vendorFile} differisce da node_modules/${parts.join('/')}`);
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
  vm.runInContext(fs.readFileSync(path.join(dir, 'passphrase.js'), 'utf8'), ctx, { filename: 'passphrase.js' });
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

test('noble-pq.min.js: bundle riproducibile da @noble/post-quantum 0.8.0 (esbuild), solo verifica ML-DSA-87 + SHA3-256', { skip: (() => { try { require('esbuild'); require('@noble/post-quantum/ml-dsa.js'); return false; } catch (e) { return 'esbuild/@noble non installati'; } })() }, async () => {
  const pkg = require('../package.json');
  assert.equal(pkg.devDependencies['@noble/post-quantum'], '0.8.0', 'versione bloccata');
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'node_modules', '@noble', 'post-quantum', 'package.json'), 'utf8')).version, '0.8.0');
  const { execFileSync } = require('node:child_process');
  const file = path.join(dir, 'vendor', 'noble-pq.min.js');
  const before = fs.readFileSync(file);
  // ricostruzione in un file temporaneo: deve produrre gli stessi byte
  const tmp = path.join(require('node:os').tmpdir(), `noble-pq-${process.pid}-${Date.now()}.min.js`);
  execFileSync(process.execPath, [path.join(dir, 'scripts', 'build-vendor.mjs'), '--out', tmp], { cwd: dir, stdio: 'pipe' });
  const after = fs.readFileSync(tmp);
  fs.unlinkSync(tmp);
  assert.ok(Buffer.compare(before, after) === 0, 'il bundle non e\' riproducibile / non corrisponde ai sorgenti');
  assert.ok(after.length < 64 * 1024, 'bundle inatteso: troppo grande');
  const readme = fs.readFileSync(path.join(dir, 'vendor', 'README.md'), 'utf8');
  assert.ok(readme.includes('0.8.0') && readme.includes(crypto.createHash('sha256').update(after).digest('hex')));
  // contenuto: API minima, nessun accesso a rete/eval
  const code = after.toString('utf8');
  assert.ok(!/\beval\(|new Function|fetch\(|XMLHttpRequest|WebSocket/.test(code), 'codice sospetto nel bundle');
  const ctx = vm.createContext({ Uint8Array, TextEncoder, TextDecoder, crypto: crypto.webcrypto });
  vm.runInContext(code, ctx);
  assert.deepEqual(Object.keys(ctx.NoblePQ).sort(), ['mlDsa87Verify', 'sha3_256']);
  const msg = Uint8Array.from(Buffer.from('abc'));
  assert.equal(Buffer.from(ctx.NoblePQ.sha3_256(msg)).toString('hex'), crypto.createHash('sha3-256').update('abc').digest('hex'));
  // verifica ML-DSA-87 su una firma vera generata da noble stesso (solo test): contesto rispettato, sig alterata respinta
  const { ml_dsa87 } = require('@noble/post-quantum/ml-dsa.js');
  const kp = ml_dsa87.keygen(new Uint8Array(32).fill(7));
  const context = Uint8Array.from(Buffer.from('KRYPTOGRAM-KRG4-MLDSA87-P384-v1'));
  const sig = ml_dsa87.sign(msg, kp.secretKey, { context });
  assert.equal(ctx.NoblePQ.mlDsa87Verify(sig, msg, kp.publicKey, context), true);
  assert.equal(ctx.NoblePQ.mlDsa87Verify(sig, msg, kp.publicKey, Uint8Array.from(Buffer.from('altro'))), false);
  const bad = Uint8Array.from(sig); bad[100] ^= 1;
  assert.equal(ctx.NoblePQ.mlDsa87Verify(bad, msg, kp.publicKey, context), false);
});

test('KRG4 in contesto browser-like (script classici: libsodium, hash-wasm, noble-pq, krg4.js) verifica e decifra un vettore firmato', async () => {
  const ctx = {
    TextEncoder, TextDecoder, console, setTimeout, clearTimeout, queueMicrotask,
    WebAssembly, crypto: crypto.webcrypto, Uint8Array, URL, performance,
  };
  ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
  vm.createContext(ctx);
  for (const f of ['libsodium-sumo.js', 'libsodium-wrappers.js', 'hashwasm-argon2.umd.min.js', 'noble-pq.min.js']) {
    vm.runInContext(fs.readFileSync(path.join(dir, 'vendor', f), 'utf8'), ctx, { filename: f });
  }
  vm.runInContext(fs.readFileSync(path.join(dir, 'passphrase.js'), 'utf8'), ctx, { filename: 'passphrase.js' });
  vm.runInContext(fs.readFileSync(path.join(dir, 'krg4.js'), 'utf8'), ctx, { filename: 'krg4.js' });
  assert.ok(ctx.KRG4 && ctx.NoblePQ, 'global KRG4/NoblePQ attesi');
  await ctx.KRG4.ready();
  const V = require('../../tests/vectors/krg4_vectors.json');
  const c = V.cases.find((x) => x.name === 'signed');
  const r = await ctx.KRG4.decrypt(Uint8Array.from(Buffer.from(c.envelope_b64url, 'base64url')), c.passphrase, {
    expectedSigner: ctx.KRG4.parseSignerKey(c.signer_pk_hex),
  });
  assert.equal(r.signed, true);
  assert.equal(r.meta.size, 6800);
  assert.equal(Buffer.from(r.data).toString('base64url'), c.data_b64url);
  // senza WebCrypto la busta firmata si rifiuta con un messaggio chiaro, quella non firmata funziona
  const ctx2 = { ...ctx, crypto: { getRandomValues: crypto.webcrypto.getRandomValues.bind(crypto.webcrypto) } };
  ctx2.window = ctx2; ctx2.self = ctx2; ctx2.globalThis = ctx2;
  vm.createContext(ctx2);
  for (const f of ['libsodium-sumo.js', 'libsodium-wrappers.js', 'hashwasm-argon2.umd.min.js', 'noble-pq.min.js']) {
    vm.runInContext(fs.readFileSync(path.join(dir, 'vendor', f), 'utf8'), ctx2, { filename: f });
  }
  vm.runInContext(fs.readFileSync(path.join(dir, 'passphrase.js'), 'utf8'), ctx2, { filename: 'passphrase.js' });
  vm.runInContext(fs.readFileSync(path.join(dir, 'krg4.js'), 'utf8'), ctx2, { filename: 'krg4.js' });
  await ctx2.KRG4.ready();
  await assert.rejects(ctx2.KRG4.decrypt(Uint8Array.from(Buffer.from(c.envelope_b64url, 'base64url')), c.passphrase, {}), (e) => e.code === 'E_SIG_BACKEND' && /WebCrypto/.test(e.message));
  const u = V.cases.find((x) => x.name === 'short-text');
  const ru = await ctx2.KRG4.decrypt(Uint8Array.from(Buffer.from(u.envelope_b64url, 'base64url')), u.passphrase, {});
  assert.equal(ru.signed, false);
});
