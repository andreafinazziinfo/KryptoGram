'use strict';
// Argon2id in Web Worker: logica pura, worker reale (worker_threads), client con fallback, integrazione con NXS3.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const hashwasm = require('hash-wasm');
const NXS3 = require('../nxs3.js');
const core = require('../kdf-worker.js');
const { createKdfClient, FALLBACK_NOTE } = require('../kdf-client.js');
const { NodeWebWorker } = require('./helpers/nodeworker.js');

const PASS = Uint8Array.from(Buffer.from('una passphrase di test'));
const SALT = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
const direct = (kdf, pass = PASS, salt = SALT) => hashwasm.argon2id({
  password: pass, salt, parallelism: kdf.p, iterations: kdf.t, memorySize: kdf.m, hashLength: 32, outputType: 'binary',
});
const mainKdf = (pass, salt, kdf) => direct(kdf, pass, salt);

test.before(async () => { await NXS3.ready(); });
test.afterEach(() => NXS3.setKdfProvider(null));

test('handleRequest (funzione pura): risultato identico a hash-wasm diretto', async () => {
  const kdf = { m: 8192, t: 2, p: 2 };
  const r = await core.handleRequest({ id: 7, type: 'argon2id', password: PASS, salt: SALT, ...kdf }, hashwasm);
  assert.equal(r.ok, true);
  assert.equal(r.id, 7);
  assert.deepEqual(Buffer.from(r.key), Buffer.from(await direct(kdf)));
});

test('handleRequest: richieste non valide o fuori limite -> ok:false (mai eccezioni, mai KDF)', async () => {
  let calls = 0;
  const spy = { argon2id: async () => { calls++; return new Uint8Array(32); } };
  const good = { id: 1, type: 'argon2id', password: PASS, salt: SALT, m: 8192, t: 1, p: 1 };
  const variants = [
    { ...good, m: 8191 }, { ...good, m: 1048577 }, { ...good, t: 0 }, { ...good, t: 11 }, { ...good, p: 0 }, { ...good, p: 17 },
    { ...good, m: 8192.5 }, { ...good, m: '8192' }, { ...good, password: new Uint8Array(0) }, { ...good, password: 'testo' },
    { ...good, salt: new Uint8Array(15) }, { ...good, salt: new Uint8Array(17) }, { ...good, salt: new Uint8Array(31) },
    { ...good, salt: new Uint8Array(33) }, { ...good, salt: new Uint8Array(0) }, { ...good, salt: undefined }, { ...good, type: 'scrypt' }, null, undefined, 42,
  ];
  for (const req of variants) {
    const r = await core.handleRequest(req, spy);
    assert.equal(r.ok, false, JSON.stringify(req));
    assert.ok(r.error && typeof r.error.message === 'string');
  }
  assert.equal(calls, 0);
  const noLib = await core.handleRequest(good, null);
  assert.equal(noLib.ok, false);
  assert.match(noLib.error.message, /hash-wasm/);
});

test('worker reale (worker_threads): usato dal client, stesso risultato, thread principale libero', async () => {
  const notes = [];
  const client = createKdfClient({ workerFactory: () => new NodeWebWorker(), mainKdf: async () => assert.fail('fallback inatteso'), onNote: (t) => notes.push(t) });
  try {
    await client.start();
    assert.equal(client.mode, 'worker');
    const kdf = { m: 65536, t: 3, p: 1 };
    let ticks = 0;
    const timer = setInterval(() => { ticks++; }, 5);
    const key = await client.derive(PASS, SALT, kdf);
    clearInterval(timer);
    assert.ok(key instanceof Uint8Array && key.length === 32);
    assert.deepEqual(Buffer.from(key), Buffer.from(await direct(kdf)));
    assert.ok(ticks >= 3, `il thread principale doveva restare libero (tick=${ticks})`);
    assert.deepEqual(notes, []);
    // richieste concorrenti con id distinti
    const [a, b] = await Promise.all([client.derive(PASS, SALT, { m: 8192, t: 1, p: 1 }), client.derive(PASS, SALT, { m: 8192, t: 2, p: 1 })]);
    assert.notDeepEqual(Buffer.from(a), Buffer.from(b));
    assert.deepEqual(Buffer.from(a), Buffer.from(await direct({ m: 8192, t: 1, p: 1 })));
    // parametri fuori limite: rifiutati dal worker, NESSUN fallback silenzioso
    await assert.rejects(client.derive(PASS, SALT, { m: 4, t: 1, p: 1 }), /fuori intervallo/);
    assert.equal(client.mode, 'worker');
  } finally {
    client.terminate();
  }
});

test('integrazione NXS3: cifra/decifra con KDF nel worker; interoperabile con i vettori', async () => {
  const client = createKdfClient({ workerFactory: () => new NodeWebWorker(), mainKdf, onNote: () => {} });
  NXS3.setKdfProvider(client.derive);
  try {
    const vectors = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'tests', 'vectors', 'nxs3_vectors.json'), 'utf8'));
    const v = vectors[0];
    const d = await NXS3.decrypt(NXS3.fromB64url(v.envelope_b64url), v.passphrase);
    assert.equal(NXS3.toHex(d.payload), v.payload_hex);
    assert.equal(client.mode, 'worker');
    const r = await NXS3.encrypt(Uint8Array.of(1, 2, 3), 'passphrase lunga', { kdf: { m: 8192, t: 1, p: 1 } });
    NXS3.setKdfProvider(null);
    assert.deepEqual((await NXS3.decrypt(r.envelope, 'passphrase lunga')).payload, Uint8Array.of(1, 2, 3));
  } finally {
    client.terminate();
  }
});

test('fallback: Worker non disponibile / costruzione fallita -> thread principale con nota visibile', async () => {
  for (const workerFactory of [null, () => { throw new DOMException('bloccato', 'SecurityError'); }, () => null]) {
    const notes = [];
    const client = createKdfClient({ workerFactory, mainKdf, onNote: (t) => notes.push(t) });
    const key = await client.derive(PASS, SALT, { m: 8192, t: 1, p: 1 });
    assert.equal(client.mode, 'main');
    assert.deepEqual(Buffer.from(key), Buffer.from(await direct({ m: 8192, t: 1, p: 1 })));
    assert.equal(notes.length, 1);
    assert.ok(notes[0].startsWith(FALLBACK_NOTE));
    await client.derive(PASS, SALT, { m: 8192, t: 1, p: 1 });
    assert.equal(notes.length, 1, 'la nota va mostrata una sola volta');
  }
});

test('fallback: errore di caricamento del worker o mancato avvio (timeout)', async () => {
  const notes = [];
  const bad = createKdfClient({ workerFactory: () => new NodeWebWorker(path.join(__dirname, 'non-esiste.js')), mainKdf, onNote: (t) => notes.push(t) });
  await bad.derive(PASS, SALT, { m: 8192, t: 1, p: 1 });
  assert.equal(bad.mode, 'main');
  assert.equal(notes.length, 1);

  const silent = { postMessage() {}, terminate() { this.dead = true; }, onmessage: null, onerror: null };
  const notes2 = [];
  const slow = createKdfClient({ workerFactory: () => silent, mainKdf, onNote: (t) => notes2.push(t), readyTimeoutMs: 30 });
  await slow.derive(PASS, SALT, { m: 8192, t: 1, p: 1 });
  assert.equal(slow.mode, 'main');
  assert.equal(silent.dead, true);
  assert.match(notes2[0], /timeout/);
});

test('il worker non usa blob:/eval e la pagina dichiara worker-src \'self\'', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'kdf-worker.js'), 'utf8') + fs.readFileSync(path.join(__dirname, '..', 'kdf-client.js'), 'utf8');
  const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.ok(!/blob:|createObjectURL|\beval\(|new Function/.test(code));
  const html = fs.readFileSync(path.join(__dirname, '..', '..', 'index.html'), 'utf8');
  assert.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)[1], /worker-src 'self'/);
  const app = fs.readFileSync(path.join(__dirname, '..', '..', 'app.js'), 'utf8');
  assert.match(app, /new window\.Worker\('web\/kdf-worker\.js'\)/);
});

test('contesto Web Worker classico simulato (importScripts, nessun require/module): protocollo e hash-wasm vendorizzato', async () => {
  const vm = require('node:vm');
  const crypto = require('node:crypto');
  const sent = [];
  const ctx = { TextEncoder, TextDecoder, console, setTimeout, clearTimeout, queueMicrotask, WebAssembly, crypto: crypto.webcrypto, Uint8Array, performance, URL };
  ctx.self = ctx; ctx.globalThis = ctx;
  ctx.postMessage = (m) => sent.push(m);
  ctx.importScripts = (rel) => {
    assert.equal(rel, 'vendor/hashwasm-argon2.umd.min.js'); // relativo al file del worker (web/)
    vm.runInContext(fs.readFileSync(path.join(__dirname, '..', rel), 'utf8'), ctx);
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'kdf-worker.js'), 'utf8'), ctx);
  assert.deepEqual(JSON.parse(JSON.stringify(sent[0])), { type: 'ready' });
  assert.equal(typeof ctx.onmessage, 'function');
  const kdf = { m: 8192, t: 1, p: 1 };
  await ctx.onmessage({ data: { id: 9, type: 'argon2id', password: PASS, salt: SALT, ...kdf } });
  const r = sent[1];
  assert.equal(r.id, 9);
  assert.equal(r.ok, true);
  assert.deepEqual(Buffer.from(r.key), Buffer.from(await direct(kdf)));
  await ctx.onmessage({ data: { id: 10, type: 'argon2id', password: PASS, salt: SALT, m: 1, t: 1, p: 1 } });
  assert.equal(sent[2].ok, false);
});

test('handleRequest: sale da 32 byte (KRG4) accettato e identico a hash-wasm diretto; 16 byte (NXS3) invariato', async () => {
  assert.deepEqual([...core.SALT_LENS], [16, 32]);
  for (const n of [16, 32]) {
    const salt = Uint8Array.from({ length: n }, (_, i) => (i * 7 + 3) & 0xff);
    const r = await core.handleRequest({ id: n, type: 'argon2id', password: PASS, salt, m: 8192, t: 1, p: 1 }, hashwasm);
    assert.equal(r.ok, true, 'salt ' + n + ': ' + (r.error && r.error.message));
    assert.deepEqual(Buffer.from(r.key), Buffer.from(await direct({ m: 8192, t: 1, p: 1 }, PASS, salt)));
  }
});

test('AUD-15: errore del worker in esercizio -> derivazione in corso respinta, poi thread principale CON nota visibile', async () => {
  const notes = [];
  let w;
  const workerFactory = () => {
    w = {
      postMessage() { /* la derivazione resta in sospeso finche' il worker non muore */ },
      terminate() { this.dead = true; },
      onmessage: null,
      onerror: null,
    };
    queueMicrotask(() => w.onmessage({ data: { type: 'ready' } }));
    return w;
  };
  const client = createKdfClient({ workerFactory, mainKdf, onNote: (t) => notes.push(t) });
  const kdf = { m: 8192, t: 1, p: 1 };
  await client.start();
  assert.equal(client.mode, 'worker');
  assert.equal(notes.length, 0);
  const inflight = client.derive(PASS, SALT, kdf);
  await new Promise((r) => setImmediate(r));
  w.onerror({ preventDefault() {} });
  await assert.rejects(inflight, /Web Worker Argon2id/);
  assert.equal(client.mode, 'main');
  assert.equal(w.dead, true, 'il worker guasto viene terminato');
  assert.equal(notes.length, 1, 'la nota visibile va mostrata al passaggio al thread principale');
  assert.ok(notes[0].startsWith(FALLBACK_NOTE));
  assert.match(notes[0], /in esercizio/);
  const key = await client.derive(PASS, SALT, kdf);
  assert.deepEqual(Buffer.from(key), Buffer.from(await direct(kdf)));
  assert.equal(notes.length, 1, 'nota mostrata una sola volta');
});
