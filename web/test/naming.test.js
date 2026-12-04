'use strict';
// Rinomina: nessun "NEXA/Nexa/nexa" nei file web, tranne il magic del formato legacy NEXA1 (riconosciuto per dare un errore chiaro).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..', '..');
const webDir = path.join(root, 'web');
const files = [
  path.join(root, 'app.js'), path.join(root, 'index.html'), path.join(root, 'style.css'),
  ...fs.readdirSync(webDir).filter((f) => f.endsWith('.js')).map((f) => path.join(webDir, f)),
  ...fs.readdirSync(path.join(webDir, 'scripts')).filter((f) => f.endsWith('.js')).map((f) => path.join(webDir, 'scripts', f)),
];

test('nessun NEXA/Nexa/nexa nei file web (allowlist: magic legacy NEXA1)', () => {
  assert.ok(files.length >= 8, 'file attesi mancanti');
  const offenders = [];
  for (const f of files) {
    fs.readFileSync(f, 'utf8').split('\n').forEach((line, i) => {
      if (/nexa/i.test(line.replace(/NEXA1/g, ''))) offenders.push(`${path.relative(root, f)}:${i + 1}: ${line.trim().slice(0, 100)}`);
    });
  }
  assert.deepEqual(offenders, []);
});

test('le menzioni consentite sono solo NEXA1 (formato legacy)', () => {
  const app = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
  const hits = app.split('\n').filter((l) => /nexa/i.test(l));
  assert.ok(hits.length >= 1);
  for (const l of hits) assert.match(l, /NEXA1/);
});

test('testi utente: alfabeto/glifi KryptoGram', () => {
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  assert.match(html, /Glifi KryptoGram/);
  const app = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
  assert.match(app, /glifi KryptoGram/);
  assert.ok(/ITA_TO_GLIFI/.test(app) && !/ITA_TO_NEXA/.test(app));
});
