#!/usr/bin/env node
// Verificatore indipendente (Node + @noble/post-quantum, SLH-DSA-SHA2-256s) per il cross-check di slhdsa.py.
// NON installare in web/: usa una cartella temporanea.
//
//   mkdir /tmp/noble && cd /tmp/noble && npm init -y && npm i @noble/post-quantum@0.7.1
//   NOBLE_DIR=/tmp/noble node scripts/release/verify_noble.mjs PREFIX.pk SHA512SUMS SHA512SUMS.slhdsa.sig
//
// Stesso formato e stessa separazione di dominio di slhdsa.py (vedi la docstring di quel file).
// Esce con 0 solo se la firma e' valida.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { join } from "node:path";

const [pkPath, sumsPath, sigPath] = process.argv.slice(2);
if (!pkPath || !sumsPath || !sigPath) {
  console.error("uso: NOBLE_DIR=<cartella con node_modules> node verify_noble.mjs PREFIX.pk SHA512SUMS SHA512SUMS.slhdsa.sig");
  process.exit(2);
}
const fail = (m) => { console.error("ERRORE: " + m); process.exit(1); };

const modPath = join(process.env.NOBLE_DIR ?? process.cwd(), "node_modules", "@noble", "post-quantum", "slh-dsa.js");
let slh;
try {
  ({ slh_dsa_sha2_256s: slh } = await import(pathToFileURL(modPath).href));
} catch (e) {
  fail("@noble/post-quantum non trovato (imposta NOBLE_DIR): " + e.message);
}

const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const ascii = (s) => Uint8Array.from(Buffer.from(s, "latin1"));

const pkFile = new Uint8Array(readFileSync(pkPath));
if (pkFile.length !== 6 + 2 + 64 || !eq(pkFile.slice(0, 6), ascii("KGSLHK")) || pkFile[6] !== 1 || pkFile[7] !== 1) fail("file chiave pubblica non valido");
const pk = pkFile.slice(8);

const sigFile = new Uint8Array(readFileSync(sigPath));
if (sigFile.length !== 6 + 1 + 32 + 29792) fail("lunghezza del file di firma errata");
if (!eq(sigFile.slice(0, 6), ascii("KGSLH1")) || sigFile[6] !== 1) fail("header di firma non valido");
const fpInSig = sigFile.slice(7, 39);
const sig = sigFile.slice(39);

const fp = new Uint8Array(createHash("sha256").update(pk).digest());
if (!eq(fp, fpInSig)) fail("impronta della chiave diversa da quella nella firma");

const sums = readFileSync(sumsPath);
const digest = createHash("sha512").update(sums).digest();
const msg = new Uint8Array(Buffer.concat([Buffer.from("KRYPTOGRAM-RELEASE-v1\x00", "latin1"), digest]));
const context = ascii("KRYPTOGRAM-RELEASE-v1");

let ok = false;
try { ok = slh.verify(sig, msg, pk, { context }); } catch { ok = false; }
if (!ok) fail("FIRMA NON VALIDA (noble)");
console.log("OK: firma SLH-DSA-SHA2-256s valida (@noble/post-quantum). Impronta " + Buffer.from(fp).toString("hex"));
