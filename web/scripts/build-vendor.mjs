// Ricostruisce in modo riproducibile web/vendor/noble-pq.min.js (IIFE, global `NoblePQ`) da @noble/post-quantum.
// Uso: cd web && npm ci && node scripts/build-vendor.mjs [--out file]   (stampa versione, dimensione e sha256)
// Poi aggiornare l'hash in web/vendor/README.md (verificato da test/vendor.test.js).
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.join(here, '..');
const pkg = (n) => JSON.parse(readFileSync(path.join(webDir, 'node_modules', n, 'package.json'), 'utf8')).version;
const versions = {
  pq: pkg('@noble/post-quantum'), hashes: pkg('@noble/hashes'), curves: pkg('@noble/curves'),
  esbuild: pkg('esbuild'),
};
const banner = `/*! noble-pq ${versions.pq} (ml_dsa87.verify) + @noble/hashes ${versions.hashes} + @noble/curves ${versions.curves} - MIT (c) Paul Miller (paulmillr.com); bundle esbuild ${versions.esbuild} */`;

const outArg = process.argv.indexOf('--out');
const out = outArg > 0 ? path.resolve(process.argv[outArg + 1]) : path.join(webDir, 'vendor', 'noble-pq.min.js');
const res = await build({
  entryPoints: [path.join(webDir, 'vendor-src', 'noble-pq-entry.js')],
  bundle: true, minify: true, format: 'iife', globalName: 'NoblePQ', target: 'es2020', platform: 'browser',
  legalComments: 'none', banner: { js: banner }, charset: 'ascii', write: false, logLevel: 'warning',
});
writeFileSync(out, res.outputFiles[0].contents);
const buf = readFileSync(out);
console.log(JSON.stringify({ file: path.relative(webDir, out), bytes: buf.length, sha256: createHash('sha256').update(buf).digest('hex'), versions }, null, 2));
