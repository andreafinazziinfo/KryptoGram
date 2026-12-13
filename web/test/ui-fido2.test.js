'use strict';
// UI (jsdom): pulsante di registrazione YubiKey, decifratura FIDO2 via WebAuthn PRF finto (vettori Python),
// messaggi di errore, nota di fallback del worker, etichette di robustezza della firma.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

let JSDOM, VirtualConsole, requestInterceptor;
try { ({ JSDOM, VirtualConsole, requestInterceptor } = require('jsdom')); } catch (e) { /* jsdom opzionale */ }
const SKIP = JSDOM ? false : 'jsdom non installato';

const NXS3 = require('../nxs3.js');
const Sign = require('./helpers/signing.js');
const { fakePrfOut } = require('./helpers/fakeprf.js');
const { NodeWebWorker } = require('./helpers/nodeworker.js');

const root = path.join(__dirname, '..', '..');
const VECTORS = JSON.parse(fs.readFileSync(path.join(root, 'tests', 'vectors', 'nxs3_fido2_vectors.json'), 'utf8'));
const hex = NXS3.fromHex;
const plain = (x) => JSON.parse(JSON.stringify(x)); // porta array/oggetti del realm jsdom nel realm di Node

test.before(async () => { await NXS3.ready(); });

const waitFor = async (fn, ms = 20000) => {
  const t0 = Date.now();
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() - t0 > ms) throw new Error('timeout in attesa della condizione');
    await new Promise((r) => setTimeout(r, 25));
  }
};

const MIME = { '.js': 'text/javascript', '.html': 'text/html', '.css': 'text/css', '.json': 'application/json' };

/**
 * Serve https://<host>/<path> dai file del repository (nessuna rete).
 * jsdom >= 27 non ha piu' ResourceLoader: si usa un interceptor undici (requestInterceptor) che risponde
 * con una Response sintetica, cosi' la richiesta non raggiunge mai il dispatcher (rete).
 */
function makeLoader() {
  return {
    interceptors: [requestInterceptor((request) => {
      const u = new URL(request.url);
      const file = path.join(root, decodeURIComponent(u.pathname));
      if (!file.startsWith(root) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
        return new Response('not found', { status: 404 });
      }
      return new Response(fs.readFileSync(file), { headers: { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' } });
    })],
  };
}

/**
 * Carica index.html come pagina https://<host>/ con WebAuthn finto.
 * opts: host, secure, workers (true = vero kdf-worker.js in worker_threads; false = nessun Worker),
 *       create(options) / get(options): implementazioni di navigator.credentials
 */
async function boot(opts = {}) {
  const host = opts.host || 'kryptogram.local';
  const errors = [];
  const vc = new VirtualConsole();
  vc.on('jsdomError', (e) => errors.push(String(e && e.message)));
  const calls = { create: [], get: [], blobs: [], downloads: [] };
  const workers = [];
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const dom = new JSDOM(html, {
    url: `https://${host}/index.html`, runScripts: 'dangerously', resources: makeLoader(), pretendToBeVisual: true, virtualConsole: vc,
    beforeParse(win) {
      win.TextEncoder = class { encode(s) { return new win.Uint8Array(new TextEncoder().encode(s)); } };
      win.TextDecoder = class {
        constructor(l, o) { this.d = new TextDecoder(l, o); }
        decode(b) { return this.d.decode(Uint8Array.from(b)); }
      };
      Object.defineProperty(win, 'isSecureContext', { value: opts.secure !== false, configurable: true });
      win.PublicKeyCredential = function PublicKeyCredential() {};
      Object.defineProperty(win.navigator, 'credentials', {
        configurable: true,
        value: {
          create: async (o) => { calls.create.push(o); return opts.create(o); },
          get: async (o) => { calls.get.push(o); return opts.get(o); },
        },
      });
      if (opts.workers) {
        win.Worker = class {
          constructor() {
            this.inner = new NodeWebWorker();
            workers.push(this.inner);
            this.inner.onmessage = (ev) => { if (this.onmessage) this.onmessage(ev); };
            this.inner.onerror = (ev) => { if (this.onerror) this.onerror(ev); };
          }
          postMessage(m) { this.inner.postMessage({ ...m, password: new Uint8Array(m.password), salt: new Uint8Array(m.salt) }); }
          terminate() { return this.inner.terminate(); }
        };
      } else {
        delete win.Worker;
      }
      win.URL.createObjectURL = () => 'blob:test';
      win.URL.revokeObjectURL = () => {};
      win.Blob = class { constructor(parts, o) { this.text = parts.join(''); this.type = o && o.type; calls.blobs.push(this); } };
      win.HTMLAnchorElement.prototype.click = function click() { calls.downloads.push(this.download); };
    },
  });
  const w = dom.window;
  const d = w.document;
  await waitFor(() => w.NXS3 && w.sodium && w.hashwasm && w.KdfClient && w.SigLabels && d.getElementById('inputText') && d.getElementById('inputText').value.length > 0);
  const $ = (id) => d.getElementById(id);
  const click = (id) => $(id).dispatchEvent(new w.Event('click', { bubbles: true }));
  return { w, d, $, click, errors, calls, close: () => { w.close(); workers.forEach((x) => x.terminate()); } };
}

const credFor = (vec, i) => hex(vec.slots[i].cred_id_hex);
const prfOutFor = (vec, i) => hex(vec.slots[i].fake_prf_out_hex);
const assertionFor = (vec, i, extra) => ({
  rawId: credFor(vec, i).buffer.slice(0),
  getClientExtensionResults: () => ({ prf: { results: { first: prfOutFor(vec, i).buffer.slice(0) } } }),
  ...extra,
});

async function decryptVector(app, vec) {
  app.$('vaultPassphrase').value = vec.passphrase;
  app.$('vaultEnvelopeOutput').value = vec.envelope_b64url;
  app.$('expectedSignerInput').value = '';
  app.$('requireSigCheck').checked = false;
  app.click('decryptActionBtn');
  await waitFor(() => /Rifiutato|YubiKey:|✓ Busta/.test(app.$('vaultStatusMessage').textContent) && !app.$('decryptActionBtn').disabled);
  return app.$('vaultStatusMessage').textContent;
}

test('UI: pannello YubiKey, pulsante di registrazione, rp_id, CSP con worker-src', { skip: SKIP }, async () => {
  const app = await boot({ workers: true, create: async () => null, get: async () => null });
  try {
    const btn = app.$('fido2EnrollBtn');
    assert.ok(btn, 'pulsante di registrazione mancante');
    assert.equal(btn.textContent.trim(), 'Registra YubiKey per questo sito');
    assert.match(app.$('fido2RpIdLabel').textContent, /kryptogram\.local/);
    assert.equal(app.$('fido2DescriptorBox').hidden, true);
    const csp = app.d.querySelector('meta[http-equiv="Content-Security-Policy"]').content;
    assert.match(csp, /worker-src 'self'/);
    assert.match(csp, /script-src 'self' 'wasm-unsafe-eval'/);
    assert.ok(!/blob:/.test(csp));
    assert.equal(app.$('kdfNote').hidden, true, 'con il worker attivo nessuna nota di fallback');
    assert.deepEqual(app.errors, []);
  } finally { app.close(); }
});

test('UI: registrazione credenziale -> parametri WebAuthn e descrittore JSON per la CLI', { skip: SKIP }, async () => {
  const credId = Uint8Array.from({ length: 64 }, (_, i) => (i * 7 + 3) & 0xff);
  const app = await boot({
    workers: true, get: async () => null,
    create: async () => ({ rawId: credId.buffer.slice(0), getClientExtensionResults: () => ({ prf: { enabled: true } }) }),
  });
  try {
    app.$('fido2NameInput').value = 'yubikey-pc';
    app.click('fido2EnrollBtn');
    await waitFor(() => !app.$('fido2DescriptorBox').hidden);
    const o = app.calls.create[0].publicKey;
    assert.deepEqual({ id: o.rp.id, name: o.rp.name }, { id: 'kryptogram.local', name: 'KryptoGram' });
    assert.deepEqual(plain(o.pubKeyCredParams.map((p) => [p.type, p.alg])), [['public-key', -7], ['public-key', -8]]);
    assert.equal(o.authenticatorSelection.residentKey, 'discouraged');
    assert.equal(o.authenticatorSelection.userVerification, 'required');
    assert.deepEqual(JSON.parse(JSON.stringify(o.extensions)), { prf: {} });
    assert.ok(o.user.id.length >= 16 && o.challenge.length === 32);
    const text = app.$('fido2DescriptorOutput').value;
    const desc = JSON.parse(text);
    assert.deepEqual(Object.keys(desc), ['version', 'name', 'rp_id', 'cred_id', 'created']);
    assert.equal(desc.version, 1);
    assert.equal(desc.name, 'yubikey-pc');
    assert.equal(desc.rp_id, 'kryptogram.local');
    assert.equal(desc.cred_id, NXS3.toB64url(credId));
    assert.match(desc.created, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    assert.match(app.$('fido2Status').textContent, /registrata/);
    // download
    app.click('fido2DownloadBtn');
    assert.equal(app.calls.downloads[0], 'kryptogram-fido2-yubikey-pc.json');
    assert.equal(app.calls.blobs.at(-1).text, text);
    assert.match(app.calls.blobs.at(-1).type, /^application\/json/);
    assert.deepEqual(app.errors, []);
  } finally { app.close(); }
});

test('UI: registrazione, errori chiari (PRF assente, annullata, contesto non sicuro, nome vuoto)', { skip: SKIP }, async () => {
  let mode = 'noprf';
  const create = async () => {
    if (mode === 'cancel') throw Object.assign(new Error('x'), { name: 'NotAllowedError' });
    if (mode === 'security') throw Object.assign(new Error('x'), { name: 'SecurityError' });
    return { rawId: new Uint8Array(32).buffer, getClientExtensionResults: () => ({ prf: { enabled: false } }) };
  };
  const app = await boot({ workers: false, create, get: async () => null });
  try {
    const run = async () => {
      app.$('fido2Status').textContent = '';
      app.click('fido2EnrollBtn');
      await waitFor(() => app.$('fido2Status').textContent && !app.$('fido2EnrollBtn').disabled);
      return app.$('fido2Status').textContent;
    };
    assert.match(await run(), /PRF/);
    assert.ok(app.$('fido2DescriptorBox').hidden);
    mode = 'cancel';
    assert.match(await run(), /annullata o scaduta/);
    mode = 'security';
    assert.match(await run(), /rp_id "kryptogram\.local"/);
    app.$('fido2NameInput').value = '  ';
    assert.match(await run(), /nome/);
    assert.equal(app.calls.create.length, 3);
  } finally { app.close(); }
});

test('UI: contesto non sicuro (file://, http, IP): messaggio con https o localhost, WebAuthn mai chiamato', { skip: SKIP }, async () => {
  for (const [host, secure] of [['kryptogram.local', false], ['127.0.0.1', true]]) {
    const app = await boot({ host, secure, workers: false, create: async () => assert.fail('create'), get: async () => assert.fail('get') });
    try {
      app.click('fido2EnrollBtn');
      await waitFor(() => /https|localhost/.test(app.$('fido2Status').textContent));
      assert.match(app.$('fido2Status').textContent, /localhost/);
      app.$('vaultPassphrase').value = VECTORS[0].passphrase;
      const msg = await decryptVector(app, VECTORS[0]);
      assert.match(msg, /^YubiKey: /);
      assert.match(msg, /https|localhost/);
      assert.equal(app.calls.get.length + app.calls.create.length, 0);
    } finally { app.close(); }
  }
});

for (const vi of [0, 1, 2]) {
  test(`UI: decifratura busta FIDO2 del vettore "${VECTORS[vi].name}" con WebAuthn PRF finto`, { skip: SKIP }, async () => {
    const vec = VECTORS[vi];
    const use = vec.slots.length - 1; // per i vettori a due slot usa la "riserva" (secondo slot)
    const app = await boot({
      workers: true, create: async () => null,
      get: async (o) => {
        const idx = vec.slots.findIndex((s) => o.publicKey.allowCredentials.some((c) => Buffer.from(c.id).equals(Buffer.from(hex(s.cred_id_hex)))) && s === vec.slots[use]);
        assert.ok(idx >= 0, 'slot atteso non offerto');
        return assertionFor(vec, idx);
      },
    });
    try {
      const status = await decryptVector(app, vec);
      assert.match(status, /✓ Busta NXS3 decifrata/);
      assert.match(status, /YubiKey verificato/);
      assert.equal(app.$('vaultEnvelopeOutput').value, Buffer.from(vec.payload_hex, 'hex').toString('utf8'));
      // parametri WebAuthn
      const o = app.calls.get[0].publicKey;
      assert.equal(o.rpId, 'kryptogram.local');
      assert.equal(o.userVerification, 'required');
      assert.equal(o.challenge.length, 32);
      assert.deepEqual(plain(o.allowCredentials.map((c) => [c.type, NXS3.toHex(Uint8Array.from(c.id))])), vec.slots.map((s) => ['public-key', s.cred_id_hex]));
      const evals = o.extensions.prf.evalByCredential;
      assert.deepEqual(plain(Object.keys(evals)), vec.slots.map((s) => NXS3.toB64url(hex(s.cred_id_hex))));
      vec.slots.forEach((s) => assert.equal(NXS3.toHex(Uint8Array.from(evals[NXS3.toB64url(hex(s.cred_id_hex))].first)), s.prf_input_hex));
      // etichetta firma
      if (vec.signing_seed_hex) {
        assert.ok(app.d.querySelector('#vaultStatusMessage .badge-amber'));
        assert.match(app.$('vaultStatusMessage').textContent, /firma Ed25519: non più sufficiente da sola \(avviso NSA dic\. 2026\)/);
        assert.match(app.$('vaultStatusMessage').textContent, /firmatario NON verificato/);
      } else {
        assert.ok(app.d.querySelector('#vaultStatusMessage .badge-neutral'));
      }
      assert.deepEqual(app.errors, []);
    } finally { app.close(); }
  });
}

test('UI: busta FIDO2 firmata con firmatario atteso: ambra combinato, mai rifiutata', { skip: SKIP }, async () => {
  const vec = VECTORS.find((v) => v.signing_seed_hex);
  const app = await boot({ workers: false, create: async () => null, get: async () => assertionFor(vec, 0) });
  try {
    app.$('vaultPassphrase').value = vec.passphrase;
    app.$('vaultEnvelopeOutput').value = vec.envelope_b64url;
    app.$('expectedSignerInput').value = NXS3.toHex((await Sign.keyFromSeed(hex(vec.signing_seed_hex))).publicKey);
    app.click('decryptActionBtn');
    await waitFor(() => /firmatario verificato/.test(app.$('vaultStatusMessage').textContent));
    assert.match(app.$('vaultStatusMessage').textContent, /firmatario verificato, ma firma Ed25519 non più sufficiente da sola \(avviso NSA dic\. 2026\)/);
    assert.ok(app.d.querySelector('#vaultStatusMessage .badge-amber'));
    assert.ok(!app.d.querySelector('#vaultStatusMessage .badge-emerald') || !/Firma Ed25519 verificata/.test(app.$('vaultStatusMessage').textContent));
  } finally { app.close(); }
});

test('UI: nessuno slot per questo sito -> spiegazione; errori WebAuthn e PRF -> messaggi italiani', { skip: SKIP }, async () => {
  const vec = VECTORS[0];
  // sito diverso da quello degli slot
  const other = await boot({ host: 'altro.example.org', workers: false, create: async () => null, get: async () => assert.fail('get non deve essere chiamato') });
  try {
    const msg = await decryptVector(other, vec);
    assert.match(msg, /^YubiKey: /);
    assert.match(msg, /nessuno slot YubiKey per questo sito \(altro\.example\.org\)/);
    assert.match(msg, /kryptogram\.local/);
    assert.match(msg, /Registra YubiKey per questo sito/);
    assert.equal(other.calls.get.length, 0);
  } finally { other.close(); }

  let mode = 'cancel';
  const app = await boot({
    workers: false, create: async () => null,
    get: async () => {
      if (mode === 'cancel') throw Object.assign(new Error('x'), { name: 'NotAllowedError' });
      if (mode === 'noprf') return { rawId: credFor(vec, 0).buffer.slice(0), getClientExtensionResults: () => ({}) };
      if (mode === 'wrongcred') return { rawId: new Uint8Array(32).buffer, getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).buffer } } }) };
      if (mode === 'wrongprf') return { rawId: credFor(vec, 0).buffer.slice(0), getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).buffer } } }) };
      return null;
    },
  });
  try {
    assert.match(await decryptVector(app, vec), /^YubiKey: Operazione annullata o scaduta/);
    mode = 'noprf';
    assert.match(await decryptVector(app, vec), /^YubiKey: .*estensione PRF/);
    mode = 'wrongcred';
    assert.match(await decryptVector(app, vec), /^YubiKey: .*non appartiene a questa busta/);
    mode = 'wrongprf'; // PRF sbagliato = errore generico di autenticazione, nessun dettaglio sul fattore
    const generic = await decryptVector(app, vec);
    assert.match(generic, /^Rifiutato: Autenticazione fallita/);
  } finally { app.close(); }
});

test('UI: fallback del worker -> nota visibile e decifratura comunque funzionante', { skip: SKIP }, async () => {
  const vec = VECTORS[0];
  const app = await boot({ workers: false, create: async () => null, get: async () => assertionFor(vec, 0) });
  try {
    await waitFor(() => !app.$('kdfNote').hidden);
    assert.match(app.$('kdfNote').textContent, /thread principale/);
    assert.match(await decryptVector(app, vec), /✓ Busta NXS3 decifrata/);
  } finally { app.close(); }
});

test('UI: cifratura NXS3 senza YubiKey invariata, con KDF nel worker; busta non FIDO2 non chiama WebAuthn', { skip: SKIP }, async () => {
  const app = await boot({ workers: true, create: async () => null, get: async () => assert.fail('WebAuthn non deve essere usato') });
  try {
    app.$('vaultKdfProfileSelect').value = 'mobile';
    app.$('vaultPassphrase').value = 'una passphrase di test';
    app.click('encryptActionBtn');
    await waitFor(() => /^[A-Za-z0-9_-]{100,}$/.test(app.$('vaultEnvelopeOutput').value));
    const env = NXS3.fromB64url(app.$('vaultEnvelopeOutput').value);
    assert.equal(env[5] & 0x02, 0, 'la cifratura web non imposta il flag FIDO2');
    await waitFor(() => !app.$('encryptActionBtn').disabled);
    app.click('decryptActionBtn');
    await waitFor(() => /✓ Busta NXS3/.test(app.$('vaultStatusMessage').textContent));
    assert.ok(app.d.querySelector('#vaultStatusMessage .badge-neutral'));
    assert.equal(app.calls.get.length, 0);
  } finally { app.close(); }
});
