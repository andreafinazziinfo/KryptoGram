'use strict';
// Smoke test dell'interfaccia: carica ../index.html con jsdom (script locali, nessuna rete) ed esegue il Vault.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const Sign = require('./helpers/signing.js');
const NXS3Node = require('../nxs3.js');
const path = require('node:path');

let JSDOM, VirtualConsole;
try { ({ JSDOM, VirtualConsole } = require('jsdom')); } catch (e) { /* jsdom opzionale */ }

const root = path.join(__dirname, '..', '..');
const html = path.join(root, 'index.html');

const waitFor = async (fn, ms = 20000) => {
  const t0 = Date.now();
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() - t0 > ms) throw new Error('timeout in attesa della condizione');
    await new Promise((r) => setTimeout(r, 25));
  }
};

test('CSP presente e rigorosa; nessun riferimento PQC/Kyber/ML-KEM; nessun inline', () => {
  const src = fs.readFileSync(html, 'utf8');
  const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(src);
  assert.ok(csp, 'meta CSP mancante');
  for (const d of ["default-src 'self'", "script-src 'self' 'wasm-unsafe-eval'", "style-src 'self'", "connect-src 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'none'", "img-src 'self' data:"]) {
    assert.ok(csp[1].includes(d), 'direttiva mancante: ' + d);
  }
  assert.ok(!/unsafe-inline|unsafe-eval(?!')/.test(csp[1].replace("'wasm-unsafe-eval'", '')));
  const app = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
  for (const f of [src, app]) {
    assert.ok(!/PQC|FLAG_PQ|Kyber|ML-KEM|post-quantum|POST-QUANTUM|Post-Quantum/i.test(f.replace(/nessuna componente post-quantum|Nessuna componente post-quantum/gi, '')), 'riferimento PQC residuo');
    assert.ok(!/ style="|\son[a-z]+="/.test(f.replace(/[^\n]*\/\/.*$/gm, '')) || f === app, 'stile/handler inline in index.html');
  }
  assert.ok(!/https?:\/\//.test(src.replace(/<!--[\s\S]*?-->/g, '')), 'URL esterni in index.html');
  assert.ok(!/innerHTML|eval\(|new Function/.test(app.replace(/\/\/.*$/gm, '')), 'innerHTML/eval in app.js');
});

test('UI: cifra/decifra NXS3, verifica firma (mai creazione), XSS neutralizzato', { skip: JSDOM ? false : 'jsdom non installato' }, async () => {
  const errors = [];
  const vc = new VirtualConsole();
  vc.on('jsdomError', (e) => errors.push(String(e && e.message)));
  const dom = await JSDOM.fromFile(html, { runScripts: 'dangerously', resources: 'usable', pretendToBeVisual: true, virtualConsole: vc,
    beforeParse(win) {
      // jsdom non espone TextEncoder/TextDecoder: i browser reali si'. Adattatori che restituiscono tipi della finestra.
      win.TextEncoder = class { encode(s) { return new win.Uint8Array(new TextEncoder().encode(s)); } };
      win.TextDecoder = class {
        constructor(l, o) { this.d = new TextDecoder(l, o); }
        decode(b) { return this.d.decode(Uint8Array.from(b)); }
      };
    } });
  const w = dom.window;
  const d = w.document;
  await waitFor(() => w.NXS3 && w.sodium && w.hashwasm);
  await waitFor(() => d.getElementById('inputText').value.length > 0); // preset iniziale
  const $ = (id) => d.getElementById(id);
  const click = (id) => $(id).dispatchEvent(new w.Event('click', { bubbles: true }));

  // XSS: testo utente con markup non deve creare elementi
  $('inputText').value = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>';
  $('inputText').dispatchEvent(new w.Event('input', { bubbles: true }));
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(d.querySelectorAll('#phoneticBreakdown img, #phoneticBreakdown script').length, 0);
  assert.ok(!w.__xss);
  assert.ok(d.querySelector('#phoneticBreakdown .token-orig'));

  $('inputText').value = 'Perché l\'È così? àèìòù';
  $('inputText').dispatchEvent(new w.Event('input', { bubbles: true }));
  $('vaultKdfProfileSelect').value = 'mobile';
  $('vaultPassphrase').value = 'una passphrase di test';
  $('vaultPaddingSelect').value = '1024';

  // non firmato
  click('encryptActionBtn');
  await waitFor(() => /^[A-Za-z0-9_-]{100,}$/.test($('vaultEnvelopeOutput').value));
  const env1 = $('vaultEnvelopeOutput').value;
  assert.match($('vaultStatusMessage').textContent, /NXS3/);
  assert.match($('vaultStatusMessage').textContent, /non firmata/);
  assert.ok(!/PQC/.test($('vaultStatusMessage').textContent));
  assert.ok(w.NXS3.fromB64url(env1).slice(0, 4).every((b, i) => b === 'NXS3'.charCodeAt(i)));

  click('decryptActionBtn');
  await waitFor(() => /ORIGINALE/.test($('vaultEnvelopeOutput').value));
  assert.match($('vaultEnvelopeOutput').value, /Perché l'È così\? àèìòù/);
  assert.match($('vaultStatusMessage').textContent, /Busta non firmata/);
  assert.ok(d.querySelector('#vaultStatusMessage .badge-neutral'), 'busta non firmata: badge neutro');
  assert.ok(!d.querySelector('#vaultStatusMessage .badge-amber'));

  // firmato: il Web Terminal NON firma; la busta firmata e' prodotta da un helper di test (come farebbe la CLI)
  assert.equal($('genSigningKeyBtn'), null, 'nessuna UI di firma');
  assert.equal($('vaultSignCheck'), null, 'nessuna UI di firma');
  assert.match($('verifyOnlyNote').textContent, /kryptogram encrypt --sign-key/);
  await NXS3Node.ready();
  const key = await Sign.generateKey();
  const pkHex = NXS3Node.toHex(key.publicKey);
  const signedRes = await Sign.encrypt(NXS3Node, new TextEncoder().encode('ordine'), 'una passphrase di test', {
    kdf: { m: 8192, t: 1, p: 1 }, signingSeed: key.seed, orig: 'ordine',
  });
  const env2 = signedRes.b64url;
  $('vaultEnvelopeOutput').value = env2;

  // senza firmatario atteso: valida ma NON verificato
  click('decryptActionBtn');
  await waitFor(() => /ORIGINALE/.test($('vaultEnvelopeOutput').value));
  assert.match($('vaultStatusMessage').textContent, /firmatario NON verificato/);
  assert.ok(!/firmatario verificato/.test($('vaultStatusMessage').textContent));
  assert.match($('vaultStatusMessage').textContent, /firma Ed25519: non più sufficiente da sola \(avviso NSA dic\. 2026\)/);
  assert.ok(d.querySelector('#vaultStatusMessage .badge-amber'), 'badge ambra atteso per Ed25519');

  // con firmatario atteso corretto: firmatario verificato ma Ed25519 comunque in ambra (mai rifiutata)
  $('vaultEnvelopeOutput').value = env2;
  $('expectedSignerInput').value = pkHex;
  click('decryptActionBtn');
  await waitFor(() => /firmatario verificato, ma firma Ed25519 non più sufficiente da sola \(avviso NSA dic\. 2026\)/.test($('vaultStatusMessage').textContent));
  assert.ok(d.querySelector('#vaultStatusMessage .badge-amber'));
  assert.ok(!d.querySelector('#vaultStatusMessage .badge-emerald'));

  // firmatario atteso sbagliato: rifiutato
  $('vaultEnvelopeOutput').value = env2;
  $('expectedSignerInput').value = '00'.repeat(32);
  click('decryptActionBtn');
  await waitFor(() => /Rifiutato/.test($('vaultStatusMessage').textContent));
  assert.ok(!/firmatario verificato/.test($('vaultStatusMessage').textContent));

  // requireSignature su busta non firmata: rifiutato
  $('vaultEnvelopeOutput').value = env1;
  $('expectedSignerInput').value = '';
  $('requireSigCheck').checked = true;
  click('decryptActionBtn');
  await waitFor(() => /Rifiutato/.test($('vaultStatusMessage').textContent));

  // manomissione
  $('requireSigCheck').checked = false;
  $('vaultEnvelopeOutput').value = env2;
  click('tamperTestBtn');
  click('decryptActionBtn');
  await waitFor(() => /Rifiutato/.test($('vaultStatusMessage').textContent) && !$('decryptActionBtn').disabled);

  // legacy NXS2
  $('vaultEnvelopeOutput').value = w.NXS3.toB64url(new Uint8Array([0x4e, 0x58, 0x53, 0x32, ...new Uint8Array(80)]));
  click('decryptActionBtn');
  await waitFor(() => /legacy/.test($('vaultStatusMessage').textContent));

  assert.ok(!/PQC|Post-Quantum|ML-KEM|Kyber/i.test(d.body.textContent.replace(/nessuna componente post-quantum/gi, '')), 'testo PQC residuo nel DOM');
  assert.deepEqual(errors, []);
  w.close();
});
