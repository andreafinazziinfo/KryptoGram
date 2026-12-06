#!/usr/bin/env node
// Cross-check indipendente del KEM ibrido ML-KEM-1024 + ECDH P-384 (docs/spec-krg4-recipients.md) con
// @noble/post-quantum (ml_kem1024_p384). NON installare in web/: usa una cartella temporanea.
//
//   mkdir /tmp/noble && cd /tmp/noble && npm init -y && npm i @noble/post-quantum@0.7.1
//   NOBLE_DIR=/tmp/noble node tests/vectors/kem_noble_check.mjs gen   OUT.json
//   NOBLE_DIR=/tmp/noble node tests/vectors/kem_noble_check.mjs encaps IN.json OUT.json   # IN: {"ek": hex 1665 B}
//   NOBLE_DIR=/tmp/noble node tests/vectors/kem_noble_check.mjs decaps IN.json OUT.json   # IN: {"seed": hex, "ct": hex}
//
// gen:    seed radice fisso (32 B: 0x00..0x1f) e randomness di encapsulation fissa (80 B: 32 ML-KEM || 48 P-384)
//         -> {seed, rand, ek, ct, ss} (esadecimale). Il Python espande il seed come noble (SHAKE256 -> 64 B ML-KEM
//         || 48 B P-384, scalare = primi 48 B big-endian) e deve ottenere lo stesso ss decapsulando ct.
// encaps: encapsulation (randomness del CSPRNG) verso una ek prodotta dal Python -> {ct, ss}.
// decaps: decapsulation con la chiave noble a partire da un ct prodotto dal Python -> {ss}.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [mode, a, b] = process.argv.slice(2);
const fail = (m) => { console.error("ERRORE: " + m); process.exit(1); };
if (!["gen", "encaps", "decaps"].includes(mode)) fail("uso: kem_noble_check.mjs gen|encaps|decaps ...");

const modPath = join(process.env.NOBLE_DIR ?? process.cwd(), "node_modules", "@noble", "post-quantum", "hybrid.js");
let kem;
try {
  ({ ml_kem1024_p384: kem } = await import(pathToFileURL(modPath).href));
} catch (e) {
  fail("@noble/post-quantum non trovato (imposta NOBLE_DIR): " + e.message);
}
const hex = (u) => Buffer.from(u).toString("hex");
const unhex = (s) => new Uint8Array(Buffer.from(s, "hex"));

if (mode === "gen") {
  if (!a) fail("manca OUT.json");
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
  const rand = Uint8Array.from({ length: 80 }, (_, i) => (i * 7 + 1) & 255);
  const { publicKey } = kem.keygen(seed);
  const { cipherText, sharedSecret } = kem.encapsulate(publicKey, rand);
  writeFileSync(a, JSON.stringify({
    noble: "@noble/post-quantum ml_kem1024_p384", seed: hex(seed), rand: hex(rand),
    ek: hex(publicKey), ct: hex(cipherText), ss: hex(sharedSecret),
  }));
} else if (mode === "encaps") {
  if (!a || !b) fail("uso: encaps IN.json OUT.json");
  const ek = unhex(JSON.parse(readFileSync(a, "utf8")).ek);
  const { cipherText, sharedSecret } = kem.encapsulate(ek);
  writeFileSync(b, JSON.stringify({ ct: hex(cipherText), ss: hex(sharedSecret) }));
} else {
  if (!a || !b) fail("uso: decaps IN.json OUT.json");
  const inp = JSON.parse(readFileSync(a, "utf8"));
  writeFileSync(b, JSON.stringify({ ss: hex(kem.decapsulate(unhex(inp.ct), unhex(inp.seed))) }));
}
