'use strict';
// UI (jsdom): apertura di buste KRG4 (testo Base64url e file), riconoscimento automatico KRG4/NXS3, etichette di firma,
// firmatario atteso (hex e file .pqpk), nome file sanitizzato e download, ispettore, errori, CSP invariata.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const B = require('./helpers/krg4enc.js');

let JSDOM, VirtualConsole;
try { ({ JSDOM, VirtualConsole } = require('jsdom')); } catch (e) { /* jsdom opzionale */ }
const SKIP = JSDOM ? false : 'jsdom non installato';

const root = path.join(__dirname, '..', '..');
const html = path.join(root, 'index.html');
const V = require('../../tests/vectors/krg4_vectors.json');
const vec = (name) => V.cases.find((c) => c.name === name);
const sha3hex = (hex) => crypto.createHash('sha3-256').update(Buffer.from(hex, 'hex')).digest('hex');
const grouped = (h) => h.match(/.{1,8}/g).join(' ');

const CSP_EXPECTED = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";

const waitFor = async (fn, ms = 30000) => {
  const t0 = Date.now();
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() - t0 > ms) throw new Error('timeout in attesa della condizione');
    await new Promise((r) => setTimeout(r, 25));
  }
};

async function boot() {
  const errors = [];
  const calls = { downloads: [], blobs: [] };
  const vc = new VirtualConsole();
  vc.on('jsdomError', (e) => errors.push(String(e && e.message)));
  const dom = await JSDOM.fromFile(html, {
    runScripts: 'dangerously', resources: 'usable', pretendToBeVisual: true, virtualConsole: vc,
    beforeParse(win) {
      win.TextEncoder = class { encode(s) { return new win.Uint8Array(new TextEncoder().encode(s)); } };
      win.TextDecoder = class {
        constructor(l, o) { this.d = new TextDecoder(l, o); }
        decode(b) { return this.d.decode(Uint8Array.from(b)); }
      };
      // jsdom non ha crypto.subtle: il browser reale si' (contesto sicuro). Si inietta quello di Node.
      Object.defineProperty(win.crypto, 'subtle', { value: crypto.webcrypto.subtle, configurable: true });
      win.URL.createObjectURL = (b) => { calls.blobs.push(b); return 'blob:test'; };
      win.URL.revokeObjectURL = () => {};
      win.Blob = class { constructor(parts, o) { this.parts = parts; this.type = o && o.type; } };
      win.HTMLAnchorElement.prototype.click = function click() { calls.downloads.push({ name: this.download, href: this.href }); };
    },
  });
  const w = dom.window;
  const d = w.document;
  await waitFor(() => w.NXS3 && w.KRG4 && w.NoblePQ && w.sodium && w.hashwasm && w.SigLabels);
  await waitFor(() => d.getElementById('inputText').value.length > 0);
  const $ = (id) => d.getElementById(id);
  const click = (id) => $(id).dispatchEvent(new w.Event('click', { bubbles: true }));
  const status = () => $('vaultStatusMessage').textContent;
  const done = () => !$('decryptActionBtn').disabled && /✓|Rifiutato|YubiKey:|Errore/.test(status());
  const setFile = (inputId, name, bytes) => {
    const input = $(inputId);
    const file = new w.File([typeof bytes === 'string' ? bytes : new w.Uint8Array(bytes)], name);
    Object.defineProperty(input, 'files', { value: [file], configurable: true });
    input.dispatchEvent(new w.Event('change', { bubbles: true }));
    return file;
  };
  const decrypt = async ({ pass, text, expected = '', require: req = false }) => {
    $('vaultPassphrase').value = pass;
    if (text !== undefined) $('vaultEnvelopeOutput').value = text;
    $('expectedSignerInput').value = expected;
    $('requireSigCheck').checked = req;
    $('vaultStatusMessage').textContent = 'in attesa';
    click('decryptActionBtn');
    await waitFor(done);
    return status();
  };
  return { w, d, $, click, status, done, setFile, decrypt, errors, calls, close: () => w.close() };
}

test('UI KRG4: CSP invariata, script locali, nessun inline, nessuna UI di firma o di cifratura KRG4', { skip: SKIP }, () => {
  const src = fs.readFileSync(html, 'utf8');
  assert.equal(/http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(src)[1], CSP_EXPECTED);
  const scripts = [...src.matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(scripts.indexOf('web/vendor/noble-pq.min.js') > scripts.indexOf('web/vendor/hashwasm-argon2.umd.min.js'));
  assert.ok(scripts.indexOf('web/krg4.js') > scripts.indexOf('web/nxs3.js') && scripts.indexOf('web/krg4.js') < scripts.indexOf('app.js'));
  for (const s of scripts) assert.ok(!/^[a-z]+:\/\//.test(s), 'script remoto: ' + s);
  for (const id of ['vaultFileInput', 'expectedSignerFile', 'krg4Result', 'krg4DownloadBtn', 'krg4Layout', 'inspectFileInput']) assert.ok(src.includes(`id="${id}"`), id);
  const app = fs.readFileSync(path.join(root, 'app.js'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.ok(!/KRG4\.(encrypt|sign)/.test(app));
  assert.ok(!/innerHTML|eval\(|new Function/.test(app));
});

test('UI KRG4: testo Base64url non firmato, riconoscimento automatico, risultato e nome nel file', { skip: SKIP }, async () => {
  const app = await boot();
  try {
    const c = vec('named-unicode-lossless');
    const st = await app.decrypt({ pass: c.passphrase, text: c.envelope_b64url });
    assert.match(st, /Busta KRG4 decifrata/);
    assert.match(st, /Busta non firmata/);
    assert.ok(app.d.querySelector('#vaultStatusMessage .badge-neutral'));
    assert.ok(app.$('vaultEnvelopeOutput').value.includes(Buffer.from(c.data_b64url, 'base64url').toString('utf8')));
    assert.match(app.$('vaultEnvelopeOutput').value, /RIPRISTINO LOSSLESS/); // meta.orig presente nel vettore
    assert.equal(app.$('krg4Result').hidden, false);
    const rows = app.$('krg4ResultRows').textContent;
    assert.match(rows, /relazione è\.txt/);
    assert.match(rows, /49 B/);
    assert.match(rows, /Argon2id 8 MiB, t=1, p=1/);
    assert.match(rows, /4\.0 KiB \(4096 B\) per blocco/);
    assert.match(app.$('krg4DownloadNote').textContent, /relazione è\.txt/);
    // download con il nome originale (sanitizzato)
    app.click('krg4DownloadBtn');
    assert.equal(app.calls.downloads.at(-1).name, 'relazione è.txt');
    assert.deepEqual(Buffer.from(app.calls.blobs.at(-1).parts[0]), Buffer.from(c.data_b64url, 'base64url'));
    // un NXS3 si apre ancora con lo stesso pulsante e nasconde il pannello KRG4
    const NXS3 = require('../nxs3.js');
    await NXS3.ready();
    const r = await NXS3.encrypt(new TextEncoder().encode('vecchio formato'), 'una passphrase di test', { kdf: { m: 8192, t: 1, p: 1 } });
    const st2 = await app.decrypt({ pass: 'una passphrase di test', text: r.b64url });
    assert.match(st2, /Busta NXS3 decifrata/);
    assert.equal(app.$('krg4Result').hidden, true);
    // errori: passphrase sbagliata, flag richiesta firma su busta non firmata
    const st3 = await app.decrypt({ pass: 'sbagliata', text: c.envelope_b64url });
    assert.match(st3, /Rifiutato: Autenticazione fallita/);
    assert.equal(app.$('krg4Result').hidden, true);
    const st4 = await app.decrypt({ pass: c.passphrase, text: c.envelope_b64url, require: true });
    assert.match(st4, /Rifiutato: Firma richiesta ma busta non firmata/);
    assert.deepEqual(app.errors, []);
  } finally { app.close(); }
});

test('UI KRG4: busta firmata, firmatario atteso (hex e file .pqpk), etichette verde/ambra, impronta SHA3-256', { skip: SKIP }, async () => {
  const app = await boot();
  try {
    const c = vec('signed');
    const fp = grouped(sha3hex(c.signer_pk_hex));
    // senza firmatario atteso: firma valida ma firmatario non verificato (ambra, mai verde)
    let st = await app.decrypt({ pass: c.passphrase, text: c.envelope_b64url });
    assert.match(st, /✓ Busta KRG4 decifrata/);
    assert.match(st, /firma valida, firmatario non verificato/);
    assert.ok(!/firma ibrida ML-DSA-87 \+ ECDSA P-384 verificata/.test(st));
    assert.ok(app.d.querySelector('#vaultStatusMessage .badge-amber'));
    assert.ok(!app.d.querySelector('#vaultStatusMessage .badge-emerald'));
    assert.ok(st.includes(fp), 'impronta SHA3-256 raggruppata nel messaggio');
    assert.ok(app.$('krg4ResultRows').textContent.includes(fp));
    assert.match(app.$('vaultEnvelopeOutput').value, /^messaggio firmato/);
    // firmatario atteso in hex: verde
    st = await app.decrypt({ pass: c.passphrase, text: c.envelope_b64url, expected: c.signer_pk_hex });
    assert.match(st, /firma ibrida ML-DSA-87 \+ ECDSA P-384 verificata/);
    assert.ok(app.d.querySelector('#vaultStatusMessage .badge-emerald'));
    assert.ok(!app.d.querySelector('#vaultStatusMessage .badge-amber'));
    assert.ok(!/Ed25519/.test(st));
    // firmatario atteso da file .pqpk (testo esadecimale con a capo)
    app.$('expectedSignerInput').value = '';
    app.setFile('expectedSignerFile', 'chiave.pqpk', c.signer_pk_hex + '\n');
    await waitFor(() => app.$('expectedSignerInput').value.length === 5380);
    assert.equal(app.$('expectedSignerInput').value, c.signer_pk_hex);
    assert.match(app.status(), new RegExp(sha3hex(c.signer_pk_hex)));
    app.$('vaultStatusMessage').textContent = 'x';
    app.$('vaultEnvelopeOutput').value = c.envelope_b64url;
    app.$('vaultPassphrase').value = c.passphrase;
    app.click('decryptActionBtn');
    await waitFor(() => app.done());
    assert.match(app.status(), /verificata/);
    // firmatario atteso sbagliato (stessa lunghezza): rifiutato, nessun badge verde
    const wrong = c.signer_pk_hex.slice(0, 200) + (c.signer_pk_hex[200] === '0' ? '1' : '0') + c.signer_pk_hex.slice(201);
    st = await app.decrypt({ pass: c.passphrase, text: c.envelope_b64url, expected: wrong });
    assert.match(st, /Rifiutato: Firmatario diverso/);
    assert.ok(!app.d.querySelector('#vaultStatusMessage .badge-emerald'));
    // chiave Ed25519 (64 caratteri) per una busta KRG4: messaggio chiaro
    st = await app.decrypt({ pass: c.passphrase, text: c.envelope_b64url, expected: '00'.repeat(32) });
    assert.match(st, /serve la chiave pubblica composita/);
    // esadecimale non valido
    st = await app.decrypt({ pass: c.passphrase, text: c.envelope_b64url, expected: 'zz'.repeat(2690) });
    assert.match(st, /Rifiutato: Firmatario atteso non valido/);
    // file chiave non valido
    app.$('vaultStatusMessage').textContent = 'in attesa';
    app.setFile('expectedSignerFile', 'rotta.pqpk', 'abcd');
    await waitFor(() => /Rifiutato: Firmatario atteso non valido/.test(app.status()));
    assert.deepEqual(app.errors, []);
  } finally { app.close(); }
});

test('UI KRG4: apertura da file, manomissione, formato non riconosciuto, ispettore', { skip: SKIP }, async () => {
  const app = await boot();
  try {
    const c = vec('signed-fido2-named');
    const plain = vec('multi-chunk');
    // file KRG4 non firmato a piu' blocchi
    app.setFile('vaultFileInput', 'grande.krg', Buffer.from(plain.envelope_b64url, 'base64url'));
    await waitFor(() => /KRG4/.test(app.$('vaultFileInfo').textContent) && !app.$('vaultFileClearBtn').hidden);
    assert.match(app.$('vaultFileInfo').textContent, /grande\.krg/);
    app.$('vaultEnvelopeOutput').value = '';
    let st = await app.decrypt({ pass: plain.passphrase });
    assert.match(st, /✓ Busta KRG4 decifrata/);
    // contenuto binario: non mostrato come testo, scaricabile intero
    assert.match(app.$('vaultEnvelopeOutput').value, /^\[contenuto di 10000 byte/);
    app.click('krg4DownloadBtn');
    assert.equal(app.calls.downloads.at(-1).name, 'decifrato.bin');
    assert.deepEqual(Buffer.from(app.calls.blobs.at(-1).parts[0]), Buffer.from(plain.data_b64url, 'base64url'));
    // ispettore sul file caricato
    app.click('inspectEnvelopeBtn');
    await waitFor(() => !app.$('krg4Layout').hidden && app.$('krg4LayoutRows').textContent.includes('ss_header'));
    assert.match(app.$('krg4LayoutRows').textContent, /Argon2id • m=8192 KiB \(8 MiB\) • t=1 • p=1/);
    assert.match(app.$('krg4LayoutRows').textContent, /chunk_size.*4096 B/);
    assert.match(app.$('krg4LayoutRows').textContent, /3 blocchi/);
    assert.ok(!/Firma ibrida/.test(app.$('krg4LayoutRows').textContent));
    assert.equal(app.$('krg4Legend').hidden, false);
    assert.equal(app.d.querySelector('.byte-legend').hidden, true);
    assert.match(app.$('hexDumpViewer').textContent, /^00000000\s+4b 52 47 34 04/); // "KRG4" + versione
    assert.match(app.$('inspTagStatus').textContent, /NON VERIFICATA/);
    assert.ok(app.d.getElementById('section-inspector').classList.contains('active'));

    // manomissione del file in memoria: rifiutato
    app.click('tamperTestBtn');
    assert.match(app.status(), /Bit manomesso nel byte/);
    st = await app.decrypt({ pass: plain.passphrase });
    assert.match(st, /Rifiutato/);
    assert.equal(app.$('krg4Result').hidden, true);

    // file FIDO2 firmato: senza WebAuthn (jsdom) l'errore e' chiaro e arriva DOPO la verifica della firma
    app.setFile('vaultFileInput', 'yk.krg', Buffer.from(c.envelope_b64url, 'base64url'));
    await waitFor(() => /yk\.krg/.test(app.$('vaultFileInfo').textContent));
    st = await app.decrypt({ pass: c.passphrase });
    assert.match(st, /YubiKey: WebAuthn/);

    // file non riconosciuto
    app.setFile('vaultFileInput', 'x.bin', new Uint8Array(100).fill(7));
    await waitFor(() => /formato non riconosciuto/.test(app.$('vaultFileInfo').textContent));
    st = await app.decrypt({ pass: 'x' });
    assert.match(st, /Rifiutato/);

    // rimozione del file: torna al testo
    app.click('vaultFileClearBtn');
    assert.ok(app.$('vaultFileClearBtn').hidden);
    assert.match(app.$('vaultFileInfo').textContent, /Nessun file selezionato/);

    // ispettore da file (busta firmata): TLV SIGNER e firma
    app.setFile('inspectFileInput', 'firmata.krg', Buffer.from(vec('signed').envelope_b64url, 'base64url'));
    await waitFor(() => /TLV 0x0002 SIGNER/.test(app.$('krg4LayoutRows').textContent));
    assert.match(app.$('krg4LayoutRows').textContent, /Firma ibrida/);
    assert.ok(app.$('krg4LayoutRows').textContent.includes(grouped(sha3hex(vec('signed').signer_pk_hex))));
    app.setFile('inspectFileInput', 'fido.krg', Buffer.from(vec('fido2-two-slots').envelope_b64url, 'base64url'));
    await waitFor(() => /TLV 0x0001 FIDO2_SLOTS/.test(app.$('krg4LayoutRows').textContent));
    assert.match(app.$('krg4LayoutRows').textContent, /2 slot: kryptogram\.local, kryptogram\.local/);
    // busta per destinatari: errore chiaro anche nell'ispettore
    const rec = Buffer.concat([B.fixedHeader({ flags: 4, salt: crypto.randomBytes(32) }), Buffer.alloc(80, 3)]);
    app.setFile('inspectFileInput', 'dest.krg', rec);
    await waitFor(() => /apribile solo con la CLI/.test(app.$('inspectMessage').textContent));
    // formato sconosciuto
    app.setFile('inspectFileInput', 'boh.bin', new Uint8Array(50));
    await waitFor(() => /Formato non riconosciuto/.test(app.$('inspectMessage').textContent));
    assert.deepEqual(app.errors, []);
  } finally { app.close(); }
});

test('UI KRG4: busta per destinatari a chiave pubblica -> errore chiaro, nessuna KDF; file troppo grande', { skip: SKIP }, async () => {
  const app = await boot();
  try {
    const rec = Buffer.concat([B.fixedHeader({ flags: 4, salt: crypto.randomBytes(32) }), Buffer.alloc(80, 3)]);
    app.setFile('vaultFileInput', 'dest.krg', rec);
    await waitFor(() => /dest\.krg/.test(app.$('vaultFileInfo').textContent));
    const st = await app.decrypt({ pass: 'una passphrase' });
    assert.match(st, /Rifiutato: busta per destinatari a chiave pubblica: apribile solo con la CLI/);
    // anche incollata come testo
    const st2 = await app.decrypt({ pass: 'una passphrase', text: rec.toString('base64url') });
    assert.match(st2, /apribile solo con la CLI/);
    // file oltre 512 MiB: rifiutato prima della lettura (File finto con size grande)
    const input = app.$('vaultFileInput');
    const big = new app.w.File(['x'], 'enorme.krg');
    Object.defineProperty(big, 'size', { value: 512 * 1024 * 1024 + 1 });
    Object.defineProperty(input, 'files', { value: [big], configurable: true });
    input.dispatchEvent(new app.w.Event('change', { bubbles: true }));
    await waitFor(() => /troppo grande per il browser.*512 MiB.*CLI/.test(app.$('vaultFileInfo').textContent));
    assert.ok(app.$('vaultFileClearBtn').hidden);
    assert.deepEqual(app.errors, []);
  } finally { app.close(); }
});

test('UI KRG4: nome file ostile e markup nei metadati non creano elementi; download con nome sicuro', { skip: SKIP }, async () => {
  const app = await boot();
  try {
    const evil = '<img src=x onerror="window.__xss=1">‮gpj.exe';
    const data = Buffer.from('<script>window.__xss=2</script> ciao');
    const b = await B.build({ pass: 'passphrase xss', plain: B.plainStream(data, { meta: { v: 4, size: data.length, name: evil, ts: 1, p: 'custom', orig: '<b>x</b>' } }) });
    const st = await app.decrypt({ pass: 'passphrase xss', text: b.envelope.toString('base64url') });
    assert.match(st, /✓ Busta KRG4 decifrata/);
    assert.equal(app.d.querySelectorAll('#krg4Result img, #krg4Result script, #vaultStatusMessage img, #vaultStatusMessage script, #krg4ResultRows b').length, 0);
    assert.ok(!app.w.__xss);
    assert.ok(!app.$('krg4ResultRows').textContent.includes('‮'), 'carattere bidi neutralizzato nella visualizzazione');
    assert.ok(app.$('krg4ResultRows').textContent.includes('<img src=x'), 'il testo e\' mostrato, non interpretato');
    app.click('krg4DownloadBtn');
    assert.equal(app.calls.downloads.at(-1).name, 'decifrato.bin', 'nome non sicuro (bidi, caratteri riservati): nome di ripiego');
    assert.match(app.$('krg4DownloadNote').textContent, /decifrato\.bin/);
    // percorso nel nome: solo l'ultimo componente
    const b2 = await B.build({ pass: 'passphrase xss', plain: B.plainStream(Buffer.from('x'), { meta: { v: 4, size: 1, name: '../../etc/passwd', p: 'custom' } }) });
    await app.decrypt({ pass: 'passphrase xss', text: b2.envelope.toString('base64url') });
    app.click('krg4DownloadBtn');
    assert.equal(app.calls.downloads.at(-1).name, 'passwd');
    assert.deepEqual(app.errors, []);
  } finally { app.close(); }
});

test('UI: avviso «passphrase non normalizzata» solo se e\' servito il secondo tentativo (KRG4 e NXS3)', { skip: SKIP }, async () => {
  const app = await boot();
  try {
    const nfc = 'perch\u00e9 cos\u00ec';
    const nfd = 'perche\u0301 cosi\u0300';
    const notice = /passphrase non normalizzata/;
    const krg4 = async (pass) => (await B.build({ pass: Uint8Array.from(Buffer.from(pass)), plain: B.plainStream(Buffer.from('testo')) })).envelope.toString('base64url');
    const NXS3 = require('../nxs3.js');
    await NXS3.ready();
    const nxs3 = async (pass) => (await NXS3.encrypt(new TextEncoder().encode('testo'), Uint8Array.from(Buffer.from(pass)), { kdf: { m: 8192, t: 1, p: 1 } })).b64url;
    for (const make of [krg4, nxs3]) {
      let st = await app.decrypt({ pass: nfd, text: await make(nfd) });
      assert.match(st, /decifrata/);
      assert.match(st, notice);
      assert.ok(!st.includes(nfd) && !st.includes(nfc), 'la passphrase non compare');
      st = await app.decrypt({ pass: nfd, text: await make(nfc) });
      assert.match(st, /decifrata/);
      assert.ok(!notice.test(st));
      st = await app.decrypt({ pass: 'caffe\u0300 lungo', text: await make(nfc) });
      assert.match(st, /Rifiutato: Autenticazione fallita/);
      assert.ok(!notice.test(st));
    }
    assert.deepEqual(app.errors, []);
  } finally { app.close(); }
});
