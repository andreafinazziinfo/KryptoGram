/**
 * KryptoGram KRG4 - implementazione JavaScript (browser + Node): SOLA DECIFRATURA E VERIFICA.
 *
 * Implementa docs/spec-krg4.md (normativa) e la costruzione della firma composita di docs/pq-design.md par. 3.
 * Il Web Terminal NON cifra in KRG4 e NON firma mai: questo modulo non ha alcuna API di cifratura o di firma.
 * Le buste con il flag RECIPIENTS (chiave pubblica, Fase C) sono rifiutate con un errore chiaro: si aprono solo con la CLI.
 *
 * decrypt(envelope, passphrase, { expectedSigner, requireSignature, prf, onProgress, onMeta })
 *   -> { data, meta, signed, signerPk, fido2, credId, kdf, chunkSize, signatureStrength, legacyPassphrase }
 * Ordine (spec): struttura e limiti (prima di ogni KDF) -> firma ibrida (prima della KDF) -> policy -> Argon2id
 * (+ PRF e unwrap della DEK) -> impegno sulla chiave (TLV KEY_COMMIT, AUD-10) -> blocchi secretstream uno per uno. Nessun dato e' restituito prima di FINAL verificato.
 * Le buste senza impegno sulla chiave (anteprima precedente) sono rifiutate: si recuperano solo con la CLI.
 *
 * Dipendenze (iniettate o globali):
 *   - web/passphrase.js (global `KryptoPassphrase`): passphrase -> byte (NFC, KI-26)
 *   - libsodium-wrappers-sumo (global `sodium`): secretstream, XChaCha20-Poly1305, SHA-512
 *   - hash-wasm (global `hashwasm`) oppure setKdfProvider(fn) (Web Worker): Argon2id
 *   - NoblePQ (web/vendor/noble-pq.min.js): ML-DSA-87 (solo verifica) e SHA3-256
 *   - WebCrypto (crypto.subtle): ECDSA P-384 / SHA-384 (solo verifica; in browser richiede contesto sicuro)
 */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(root, true);
  } else {
    root.KRG4 = factory(root, false);
  }
})(typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : this), function (root, isNode) {
  'use strict';

  /* ------------------------------------------------------------------ costanti */
  const enc = new TextEncoder();
  const MAGIC = Uint8Array.of(0x4b, 0x52, 0x47, 0x34); // "KRG4"
  const VERSION = 0x04;
  const FLAG_SIGNED = 0x01;
  const FLAG_FIDO2 = 0x02;
  const FLAG_RECIPIENTS = 0x04;
  const SUITE_1 = 0x0001;
  const KDF_ARGON2ID = 0x01;
  const FIXED_HEADER_LEN = 58;
  const SS_HEADER_LEN = 24;
  const SS_ABYTES = 17;
  const SALT_LEN = 32;
  const CHUNK_MIN = 4096;
  const CHUNK_MAX = 16777216;
  const EXT_MAX = 1048576;
  const TLV_MAX_COUNT = 16;
  const TLV_FIDO2_SLOTS = 0x0001;
  const TLV_SIGNER = 0x0002;
  const TLV_RECIPIENTS = 0x0003;
  const TLV_KEY_COMMIT = 0x0005;
  const KEY_COMMIT_LEN = 32;
  const META_MAX = 65536;
  const KEY_LEN = 32;
  const MAX_INPUT = 512 * 1024 * 1024; // il browser legge tutto il file in memoria
  const READ_BLOCK = 1 << 20;
  const YIELD_EVERY = 8 * 1024 * 1024;

  const MLDSA_PK_LEN = 2592;
  const MLDSA_SIG_LEN = 4627;
  const P384_PK_LEN = 97;
  const P384_SIG_LEN = 96;
  const SIGNER_PK_LEN = 1 + MLDSA_PK_LEN + P384_PK_LEN; // 2690
  const SIGNATURE_LEN = MLDSA_SIG_LEN + P384_SIG_LEN; // 4723
  const SUITE_SIG_MLDSA87_P384 = 0x02;
  const SIG_TAG = enc.encode('KRYPTOGRAM-KRG4-HSIG-P384\x00');
  const MLDSA_CONTEXT = enc.encode('KRYPTOGRAM-KRG4-MLDSA87-P384-v1');
  const KEY_INFO_CONTENT = enc.encode('KRYPTOGRAM-KRG4-CONTENT\x00');
  const KEY_INFO_SLOT = enc.encode('KRYPTOGRAM-KRG4-FIDO2-SLOT\x00');
  const KEY_INFO_COMMIT = enc.encode('KRG4 key commitment v1\x00');

  const P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973n;
  const P384_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFFn;
  const P384_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEFn;

  const FIDO2 = Object.freeze({
    MAX_SLOTS: 8, RP_ID_MAX: 253, CRED_ID_MAX: 1023, PRF_INPUT_LEN: 32, WRAP_NONCE_LEN: 24,
    WRAPPED_DEK_LEN: KEY_LEN + 16, PRF_OUT_LEN: 32,
  });
  const LIMITS = Object.freeze({ p: [1, 16], m: [8192, 1048576], t: [1, 10] });
  const META_ORDER = ['v', 'size', 'name', 'ts', 'p', 'orig'];
  const PROFILE_NAMES = ['desktop', 'mobile', 'custom'];

  const AUTH_FAIL_MSG = 'Autenticazione fallita: passphrase errata o busta alterata';
  const AUTH_FAIL_FIDO2 = 'Autenticazione fallita: passphrase errata, chiavetta errata o busta manomessa';
  const RECIPIENTS_MSG = 'busta per destinatari a chiave pubblica: apribile solo con la CLI';
  const UNCOMMITTED_MSG = "busta KRG4 senza impegno sulla chiave: ricifra (creata da un'anteprima precedente; per recuperarne " +
    "il contenuto usa la CLI: 'kryptogram decrypt --allow-uncommitted')";
  const SIG_STRENGTH = Object.freeze({
    NONE: 'none', HYBRID_PQ: 'hybrid_pq',
  });
  const SIG_STRENGTH_MESSAGES = Object.freeze({
    none: 'nessuna firma',
    hybrid_pq: 'firma ibrida ML-DSA-87 + ECDSA P-384',
  });

  /* ------------------------------------------------------------------ errori */
  class KRG4Error extends Error {
    constructor(code, message) {
      super(message || code);
      this.name = 'KRG4Error';
      this.code = code;
    }
  }
  const fail = (code, msg) => { throw new KRG4Error(code, msg); };
  const isAuthError = (err) => err instanceof KRG4Error && err.code === 'E_AUTH';

  /* ------------------------------------------------------------------ dipendenze */
  // Passphrase -> byte (NFC, KI-26): un solo modulo per NXS3 e KRG4
  const Pass = isNode ? require('./passphrase.js') : root.KryptoPassphrase;
  let sodium = null;
  let hashwasm = null;
  let noblePq = null;
  let subtle = null;
  let readyPromise = null;

  /** Node: esegue il bundle vendorizzato (gli stessi byte della pagina web) in un contesto vm con i globali di Node. */
  function loadNobleInNode() {
    try {
      const fs = require('node:fs');
      const path = require('node:path');
      const vm = require('node:vm');
      const code = fs.readFileSync(path.join(__dirname, 'vendor', 'noble-pq.min.js'), 'utf8');
      const sandbox = { Uint8Array, ArrayBuffer, DataView, TextEncoder, TextDecoder, BigInt, crypto: require('node:crypto').webcrypto };
      vm.createContext(sandbox);
      vm.runInContext(code, sandbox, { filename: 'noble-pq.min.js' });
      return sandbox.NoblePQ || null;
    } catch (e) {
      return null;
    }
  }

  function locateDeps(deps) {
    deps = deps || {};
    let s = deps.sodium || null;
    let h = deps.hashwasm || null;
    let n = deps.noblePq || null;
    let sub = deps.subtle === false ? false : (deps.subtle || null);
    if (!s) {
      if (root && root.sodium) s = root.sodium;
      else if (isNode) { try { s = require('libsodium-wrappers-sumo'); } catch (e) { s = null; } }
    }
    if (!h) {
      if (root && root.hashwasm) h = root.hashwasm;
      else if (isNode) { try { h = require('hash-wasm'); } catch (e) { h = null; } }
    }
    if (!n) {
      if (root && root.NoblePQ) n = root.NoblePQ;
      else if (isNode) { n = loadNobleInNode(); }
    }
    if (sub === null) {
      if (root && root.crypto && root.crypto.subtle) sub = root.crypto.subtle;
      else if (isNode) { try { sub = require('node:crypto').webcrypto.subtle; } catch (e) { sub = null; } }
    }
    return { s, h, n, sub };
  }

  /**
   * Inizializza le dipendenze. Fallisce con errore esplicito se una primitiva manca (nessun fallback).
   * La mancanza di WebCrypto NON impedisce l'avvio (le buste non firmate funzionano): una busta firmata fallisce
   * con un messaggio chiaro al momento della verifica.
   * @param {{sodium?: object, hashwasm?: object, noblePq?: object, subtle?: object}} [deps]
   */
  function ready(deps) {
    if (readyPromise && !deps) return readyPromise;
    readyPromise = (async () => {
      const { s, h, n, sub } = locateDeps(deps);
      if (!Pass) fail('E_DEP', 'web/passphrase.js non caricato: impossibile procedere');
      if (!s) fail('E_DEP', 'libsodium (sodium) non disponibile: impossibile procedere');
      if (!h || typeof h.argon2id !== 'function') fail('E_DEP', 'hash-wasm (argon2id) non disponibile: impossibile procedere');
      if (!n || typeof n.mlDsa87Verify !== 'function' || typeof n.sha3_256 !== 'function') {
        fail('E_DEP', 'noble-pq (ML-DSA-87, SHA3-256) non disponibile: impossibile procedere');
      }
      await s.ready;
      const need = [
        'crypto_aead_xchacha20poly1305_ietf_decrypt', 'crypto_secretstream_xchacha20poly1305_init_pull',
        'crypto_secretstream_xchacha20poly1305_pull', 'crypto_hash_sha512', 'crypto_hash_sha512_init',
        'crypto_hash_sha512_update', 'crypto_hash_sha512_final', 'memcmp', 'memzero',
      ];
      for (const fn of need) {
        if (typeof s[fn] !== 'function') fail('E_DEP', 'Primitiva mancante in libsodium: ' + fn);
      }
      sodium = s;
      hashwasm = h;
      noblePq = n;
      subtle = sub || null;
      return true;
    })();
    readyPromise.catch(() => { readyPromise = null; });
    return readyPromise;
  }

  function need() {
    if (!sodium || !hashwasm || !noblePq) fail('E_NOT_READY', 'KRG4.ready() non ancora completato');
  }

  let kdfProvider = null;
  /**
   * Sostituisce la KDF (es. con il client del Web Worker). fn(passphrase, salt, {m,t,p}) -> Promise<Uint8Array(32)>.
   * null = ripristina hash-wasm sul thread corrente.
   */
  function setKdfProvider(fn) {
    if (fn !== null && typeof fn !== 'function') fail('E_ARG', 'KDF provider non valido');
    kdfProvider = fn;
  }

  async function deriveKey(passphrase, salt, kdf) {
    need();
    if (kdfProvider) {
      const k = await kdfProvider(passphrase, salt, { m: kdf.m, t: kdf.t, p: kdf.p });
      if (!(k instanceof Uint8Array) || k.length !== KEY_LEN) fail('E_KDF', 'KDF: output non valido');
      return k;
    }
    return hashwasm.argon2id({
      password: passphrase, salt, parallelism: kdf.p, iterations: kdf.t, memorySize: kdf.m, hashLength: KEY_LEN, outputType: 'binary',
    });
  }

  /* ------------------------------------------------------------------ utilita' byte */
  function toHex(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
    return s;
  }
  function fromHex(hex) {
    if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) fail('E_HEX', 'Esadecimale non valido');
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  function concat(...arrs) {
    let n = 0;
    for (const a of arrs) n += a.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
  }
  function u32(n) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n, false);
    return b;
  }
  function checkPassphrase(x) {
    if (typeof x !== 'string' && !(x instanceof Uint8Array)) fail('E_ARG', 'passphrase deve essere Uint8Array o stringa');
    if (x.length === 0) fail('E_ARG', 'Passphrase vuota non ammessa');
  }
  const isPow2 = (n) => Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0;
  const ctEqual = (a, b) => a.length === b.length && sodium.memcmp(a, b);

  /* ------------------------------------------------------------------ SHA-512, HMAC, HKDF (RFC 2104, RFC 5869) */
  const sha512 = (data) => sodium.crypto_hash_sha512(data);

  /** SHA-512 in streaming (libsodium) su una regione di byte: niente copia dell'intero file nella memoria WASM. */
  function sha512Region(bytes) {
    const st = sodium.crypto_hash_sha512_init();
    for (let o = 0; o < bytes.length; o += READ_BLOCK) {
      sodium.crypto_hash_sha512_update(st, bytes.subarray(o, Math.min(o + READ_BLOCK, bytes.length)));
    }
    return sodium.crypto_hash_sha512_final(st);
  }

  /** HMAC-SHA-512 costruito su SHA-512 di libsodium (qualsiasi lunghezza di chiave; blocco da 128 byte). */
  function hmacSha512(key, data) {
    need();
    const BLOCK = 128;
    let k = key;
    if (k.length > BLOCK) k = sha512(k);
    const ipad = new Uint8Array(BLOCK).fill(0x36);
    const opad = new Uint8Array(BLOCK).fill(0x5c);
    for (let i = 0; i < k.length; i++) { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
    return sha512(concat(opad, sha512(concat(ipad, data))));
  }

  /** HKDF-SHA-512 (RFC 5869): extract + expand. salt vuoto = 64 zeri. */
  function hkdfSha512(ikm, salt, info, length) {
    need();
    if (!Number.isInteger(length) || length < 1 || length > 255 * 64) fail('E_ARG', 'HKDF: lunghezza non valida');
    const prk = hmacSha512(salt && salt.length ? salt : new Uint8Array(64), ikm);
    const out = new Uint8Array(length);
    let t = new Uint8Array(0);
    for (let i = 1, o = 0; o < length; i++) {
      t = hmacSha512(prk, concat(t, info, Uint8Array.of(i)));
      out.set(t.subarray(0, Math.min(64, length - o)), o);
      o += 64;
    }
    sodium.memzero(prk);
    return out;
  }

  const slotKey = (pwKey, prfOut, salt, rpIdBytes, credId) => {
    const ikm = concat(pwKey, prfOut);
    try { return hkdfSha512(ikm, salt, concat(KEY_INFO_SLOT, rpIdBytes, credId), KEY_LEN); } finally { sodium.memzero(ikm); }
  };
  const contentKey = (ikm, salt, prefix0) => hkdfSha512(ikm, salt, concat(KEY_INFO_CONTENT, sha512(prefix0)), KEY_LEN);
  /** Impegno sulla chiave (AUD-10): HKDF-SHA512(ikm, salt, "KRG4 key commitment v1\\0" || header[0:58], 32). */
  const keyCommitment = (ikm, salt, header) => hkdfSha512(ikm, salt, concat(KEY_INFO_COMMIT, header), KEY_COMMIT_LEN);

  /* ------------------------------------------------------------------ chiave pubblica composita */
  /** Punto SEC1 non compresso valido sulla curva P-384 (y^2 = x^3 - 3x + b mod p). Solo dati pubblici. */
  function p384PointValid(point) {
    if (point.length !== P384_PK_LEN || point[0] !== 0x04) return false;
    const x = BigInt('0x' + toHex(point.subarray(1, 49)));
    const y = BigInt('0x' + toHex(point.subarray(49, 97)));
    if (x >= P384_P || y >= P384_P) return false;
    const lhs = (y * y) % P384_P;
    const rhs = (((x * x) % P384_P) * x - 3n * x + P384_B) % P384_P;
    return lhs === ((rhs + P384_P) % P384_P);
  }

  /** Controlla la codifica della chiave composita (2690 byte, suite 0x02, punto P-384 sulla curva). */
  function checkCompositePk(pk) {
    if (!(pk instanceof Uint8Array) || pk.length !== SIGNER_PK_LEN) fail('E_FORMAT', 'Chiave del firmatario di lunghezza errata');
    if (pk[0] !== SUITE_SIG_MLDSA87_P384) fail('E_FORMAT', 'Chiave del firmatario: suite di firma non supportata');
    if (!p384PointValid(pk.subarray(1 + MLDSA_PK_LEN))) fail('E_FORMAT', 'Chiave del firmatario non valida: punto P-384 non valido');
    return pk;
  }

  /** Impronta SHA3-256 (esadecimale, 64 caratteri) della chiave pubblica composita completa. Entra anche in M'. */
  function fingerprint(pk) {
    need();
    return toHex(noblePq.sha3_256(pk));
  }

  /**
   * Chiave pubblica attesa da esadecimale (spazi, due punti e a capo ignorati) oppure dai byte di un file .pqpk
   * (testo esadecimale come scritto da `kryptogram keygen --pq`; sono accettati anche i 2690 byte grezzi).
   */
  function parseSignerKey(input) {
    let hex;
    if (typeof input === 'string') hex = input;
    else if (input instanceof Uint8Array) {
      if (input.length === SIGNER_PK_LEN) return checkCompositePk(Uint8Array.from(input));
      let text;
      try { text = new TextDecoder('utf-8', { fatal: true }).decode(input); } catch (e) { return fail('E_ARG', 'File chiave non valido: atteso testo esadecimale'); }
      hex = text;
    } else return fail('E_ARG', 'Chiave del firmatario: attesa stringa esadecimale o file');
    hex = hex.replace(/[\s:]/g, '');
    if (hex.length !== SIGNER_PK_LEN * 2 || !/^[0-9a-fA-F]+$/.test(hex)) {
      fail('E_ARG', 'Firmatario atteso non valido: servono ' + (SIGNER_PK_LEN * 2) + ' caratteri esadecimali (chiave pubblica composita, 2690 byte).');
    }
    return checkCompositePk(fromHex(hex));
  }

  /* ------------------------------------------------------------------ verifica della firma ibrida */
  async function ecdsaP384Verify(point, sig, message) {
    if (!subtle) fail('E_SIG_BACKEND', 'WebCrypto non disponibile: la verifica ECDSA P-384 richiede un contesto sicuro (https:// o http://localhost) o Node recente');
    if (sig.length !== P384_SIG_LEN) return false;
    const r = BigInt('0x' + toHex(sig.subarray(0, 48)));
    const s = BigInt('0x' + toHex(sig.subarray(48)));
    if (!(r >= 1n && r < P384_ORDER && s >= 1n && s < P384_ORDER)) return false; // nessuna regola high-S
    try {
      const key = await subtle.importKey('raw', Uint8Array.from(point), { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
      return !!(await subtle.verify({ name: 'ECDSA', hash: 'SHA-384' }, key, Uint8Array.from(sig), Uint8Array.from(message)));
    } catch (e) {
      return false;
    }
  }

  /** M' = TAG || SHA3-256(pk composita) || u32be(len(prefix)) || prefix || ciphertext (ciphertext = SHA-512 del flusso). */
  function signedMessage(pk, prefix, ciphertext) {
    return concat(SIG_TAG, noblePq.sha3_256(pk), u32(prefix.length), prefix, ciphertext);
  }

  /** AND delle due componenti, sempre entrambe eseguite (nessun corto-circuito). */
  async function verifyHybrid(pk, prefix, ciphertext, signature) {
    if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE_LEN) return false;
    const msg = signedMessage(pk, prefix, ciphertext);
    let okPq = false;
    try {
      okPq = noblePq.mlDsa87Verify(signature.subarray(0, MLDSA_SIG_LEN), msg, pk.subarray(1, 1 + MLDSA_PK_LEN), MLDSA_CONTEXT) === true;
    } catch (e) {
      okPq = false;
    }
    const okEc = await ecdsaP384Verify(pk.subarray(1 + MLDSA_PK_LEN), signature.subarray(MLDSA_SIG_LEN), msg);
    return okPq && okEc;
  }

  /* ------------------------------------------------------------------ parsing */
  function parseFido2Slots(value) {
    let pos = 0;
    const take = (n) => {
      if (!(n >= 0) || pos + n > value.length) fail('E_FORMAT', 'Blocco slot FIDO2 troncato o fuori limite');
      const chunk = value.slice(pos, pos + n);
      pos += n;
      return chunk;
    };
    const nSlots = take(1)[0];
    if (nSlots < 1 || nSlots > FIDO2.MAX_SLOTS) fail('E_FORMAT', 'Numero di slot FIDO2 non valido (1..' + FIDO2.MAX_SLOTS + ')');
    const slots = [];
    const seen = new Set();
    for (let i = 0; i < nSlots; i++) {
      const rpLen = take(1)[0];
      if (rpLen < 1 || rpLen > FIDO2.RP_ID_MAX) fail('E_FORMAT', 'Lunghezza rp_id FIDO2 non valida');
      const rpIdBytes = take(rpLen);
      for (let j = 0; j < rpIdBytes.length; j++) if (rpIdBytes[j] > 0x7f) fail('E_FORMAT', 'rp_id FIDO2 non ASCII');
      const lenBytes = take(2);
      const credLen = (lenBytes[0] << 8) | lenBytes[1];
      if (credLen < 1 || credLen > FIDO2.CRED_ID_MAX) fail('E_FORMAT', 'Lunghezza cred_id FIDO2 non valida');
      const credId = take(credLen);
      const prfInput = take(FIDO2.PRF_INPUT_LEN);
      const wrapNonce = take(FIDO2.WRAP_NONCE_LEN);
      const wrappedDek = take(FIDO2.WRAPPED_DEK_LEN);
      const rpId = String.fromCharCode.apply(null, rpIdBytes);
      const dupKey = rpId + '\u0000' + toHex(credId);
      if (seen.has(dupKey)) fail('E_FORMAT', 'Slot FIDO2 duplicato');
      seen.add(dupKey);
      slots.push({ rpId, rpIdBytes, credId, prfInput, wrapNonce, wrappedDek });
    }
    if (pos !== value.length) fail('E_FORMAT', 'Blocco slot FIDO2 con byte in eccesso');
    return slots;
  }

  function checkKdf(kdf) {
    for (const name of ['m', 't', 'p']) {
      const v = kdf[name];
      if (v < LIMITS[name][0] || v > LIMITS[name][1]) {
        fail('E_KDF', 'Parametro KDF ' + name + ' fuori intervallo (' + LIMITS[name][0] + '..' + LIMITS[name][1] + ')');
      }
    }
    return kdf;
  }

  const TLV_NAMES = { [TLV_FIDO2_SLOTS]: 'FIDO2_SLOTS', [TLV_SIGNER]: 'SIGNER', [TLV_RECIPIENTS]: 'RECIPIENTS', [TLV_KEY_COMMIT]: 'KEY_COMMIT' };

  /** TLV rigorosi: max 16 (contati prima di ogni altro controllo), ordine crescente, unici, tipi noti, coerenti con i flag. */
  function parseTlvs(ext, flags, extOffset) {
    const entries = [];
    let pos = 0;
    const dv = new DataView(ext.buffer, ext.byteOffset, ext.byteLength);
    while (pos < ext.length) {
      if (entries.length >= TLV_MAX_COUNT) fail('E_FORMAT', 'Troppe estensioni TLV (massimo 16)');
      if (pos + 6 > ext.length) fail('E_FORMAT', 'TLV troncato');
      const type = dv.getUint16(pos, false);
      const len = dv.getUint32(pos + 2, false);
      pos += 6;
      if (pos + len > ext.length) fail('E_FORMAT', 'TLV fuori dal blocco estensioni');
      entries.push({ type, name: TLV_NAMES[type] || ('0x' + type.toString(16).padStart(4, '0')), offset: extOffset + pos - 6, valueOffset: extOffset + pos, length: len, value: ext.slice(pos, pos + len) });
      pos += len;
    }
    let slotsValue = null;
    let signerValue = null;
    let keyCommit = null;
    let last = -1;
    for (const e of entries) {
      if (e.type === last) fail('E_FORMAT', 'TLV duplicato');
      if (e.type < last) fail('E_FORMAT', 'TLV non in ordine crescente di tipo');
      last = e.type;
      if (e.type === TLV_FIDO2_SLOTS) slotsValue = e.value;
      else if (e.type === TLV_SIGNER) signerValue = e.value;
      else if (e.type === TLV_RECIPIENTS) fail('E_RECIPIENTS', RECIPIENTS_MSG);
      else if (e.type === TLV_KEY_COMMIT) keyCommit = e.value;
      else fail('E_FORMAT', 'Estensione sconosciuta 0x' + e.type.toString(16).padStart(4, '0') + ': busta rifiutata');
    }
    if (((flags & FLAG_FIDO2) !== 0) !== (slotsValue !== null)) fail('E_FORMAT', 'Flag FIDO2 e TLV FIDO2_SLOTS incoerenti');
    if (((flags & FLAG_SIGNED) !== 0) !== (signerValue !== null)) fail('E_FORMAT', 'Flag SIGNED e TLV SIGNER incoerenti');
    const slots = slotsValue !== null ? parseFido2Slots(slotsValue) : [];
    const signerPk = signerValue !== null ? checkCompositePk(signerValue) : null;
    if (keyCommit !== null && keyCommit.length !== KEY_COMMIT_LEN) fail('E_FORMAT', 'TLV KEY_COMMIT di lunghezza errata');
    return { entries, slots, signerPk, keyCommit };
  }

  /**
   * Parsing rigoroso della busta intera; NON esegue KDF, PRF o verifica di firma.
   * Restituisce anche il layout (offset) per l'ispettore. keyCommit e' null per le buste senza impegno sulla chiave
   * (anteprima precedente): la struttura si puo' ispezionare, ma decrypt() le rifiuta.
   */
  function parse(envelope) {
    if (!(envelope instanceof Uint8Array)) fail('E_ARG', 'envelope deve essere Uint8Array');
    if (envelope.length < FIXED_HEADER_LEN) fail('E_FORMAT', 'Busta KRG4 troppo corta');
    for (let i = 0; i < 4; i++) if (envelope[i] !== MAGIC[i]) fail('E_FORMAT', 'Magic non riconosciuto (atteso KRG4)');
    if (envelope[4] !== VERSION) fail('E_FORMAT', 'Versione KRG4 non supportata');
    const flags = envelope[5];
    if (flags & FLAG_RECIPIENTS) fail('E_RECIPIENTS', RECIPIENTS_MSG);
    if (flags & ~(FLAG_SIGNED | FLAG_FIDO2)) fail('E_FORMAT', 'Flag riservati impostati: busta rifiutata');
    const dv = new DataView(envelope.buffer, envelope.byteOffset, envelope.byteLength);
    const suite = dv.getUint16(6, false);
    if (suite !== SUITE_1) fail('E_FORMAT', 'Suite KRG4 non supportata: 0x' + suite.toString(16).padStart(4, '0'));
    if (envelope[8] !== KDF_ARGON2ID) fail('E_FORMAT', 'kdf_id non supportato');
    const kdf = checkKdf({ p: envelope[9], m: dv.getUint32(10, false), t: dv.getUint32(14, false) });
    const chunkSize = dv.getUint32(50, false);
    if (!(chunkSize >= CHUNK_MIN && chunkSize <= CHUNK_MAX && isPow2(chunkSize))) fail('E_FORMAT', 'chunk_size non valido (potenza di 2 tra 4096 e 16777216)');
    const extLen = dv.getUint32(54, false);
    if (extLen > EXT_MAX) fail('E_FORMAT', 'Blocco estensioni troppo grande');
    if (FIXED_HEADER_LEN + extLen + SS_HEADER_LEN > envelope.length) fail('E_FORMAT', 'Busta KRG4 troppo corta');
    const ext = envelope.slice(FIXED_HEADER_LEN, FIXED_HEADER_LEN + extLen);
    const { entries, slots, signerPk, keyCommit } = parseTlvs(ext, flags, FIXED_HEADER_LEN);

    const signed = (flags & FLAG_SIGNED) !== 0;
    const prefix0Len = FIXED_HEADER_LEN + extLen;
    const prefixLen = prefix0Len + SS_HEADER_LEN;
    const tailLen = signed ? SIGNATURE_LEN : 0;
    const cipherLen = envelope.length - prefixLen - tailLen;
    const full = chunkSize + SS_ABYTES;
    if (cipherLen < SS_ABYTES + 1) fail('E_FORMAT', 'Busta KRG4 troncata');
    const nChunks = Math.ceil(cipherLen / full);
    const last = cipherLen - (nChunks - 1) * full;
    if (last < SS_ABYTES + 1) fail('E_FORMAT', 'Busta KRG4 troncata o alterata: ultimo blocco troppo corto');
    return {
      flags, signed, fido2: (flags & FLAG_FIDO2) !== 0, kdf, chunkSize, extLen,
      salt: envelope.slice(18, 50), header: envelope.slice(0, FIXED_HEADER_LEN),
      tlvs: entries.map((e) => ({ type: e.type, name: e.name, offset: e.offset, valueOffset: e.valueOffset, length: e.length })),
      slots, signerPk, keyCommit,
      ssHeader: envelope.slice(prefix0Len, prefixLen),
      prefix0Len, prefixLen, tailLen, cipherLen, nChunks, plainLen: cipherLen - SS_ABYTES * nChunks,
      cipherStart: prefixLen, signatureStart: signed ? envelope.length - SIGNATURE_LEN : null,
      fileLength: envelope.length,
    };
  }

  /** Vero se i primi byte sono il magic KRG4. */
  function isKrg4(bytes) {
    return bytes instanceof Uint8Array && bytes.length >= 4 && bytes[0] === MAGIC[0] && bytes[1] === MAGIC[1] && bytes[2] === MAGIC[2] && bytes[3] === MAGIC[3];
  }

  /* ------------------------------------------------------------------ meta (JSON rigoroso) */
  const wellFormed = (s) => !/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(s);

  /**
   * Parser JSON minimale e rigoroso per i metadati (oggetto piatto di interi e stringhe): rifiuta chiavi duplicate,
   * sconosciute o fuori ordine, decimali/esponenti, booleani, null, annidamenti, NaN/Infinity e testo dopo l'oggetto.
   */
  function parseMeta(bytes) {
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch (e) { return fail('E_META', 'Metadata non validi'); }
    let pos = 0;
    const bad = (why) => fail('E_META', 'Metadata non validi' + (why ? ': ' + why : ''));
    const ws = () => { while (pos < text.length && ' \t\n\r'.includes(text[pos])) pos++; };
    const readString = () => {
      if (text[pos] !== '"') bad();
      const start = pos++;
      for (;;) {
        if (pos >= text.length) bad();
        const c = text.charCodeAt(pos);
        if (c < 0x20) bad();
        if (c === 0x5c) { pos += 2; continue; }
        if (c === 0x22) { pos++; break; }
        pos++;
      }
      try { return JSON.parse(text.slice(start, pos)); } catch (e) { return bad(); }
    };
    ws();
    if (text[pos] !== '{') bad();
    pos++;
    const obj = {};
    const keys = [];
    ws();
    if (text[pos] === '}') pos++;
    else {
      for (;;) {
        ws();
        const key = readString();
        ws();
        if (text[pos] !== ':') bad();
        pos++;
        ws();
        let value;
        if (text[pos] === '"') value = readString();
        else {
          const m = /-?(?:0|[1-9][0-9]*)/y;
          m.lastIndex = pos;
          const r = m.exec(text);
          if (!r) bad();
          pos += r[0].length;
          if (/[.eE0-9]/.test(text[pos] || '')) bad('numero non intero');
          const big = BigInt(r[0]);
          if (big > BigInt(Number.MAX_SAFE_INTEGER) || big < -BigInt(Number.MAX_SAFE_INTEGER)) bad('intero fuori intervallo');
          value = Number(big);
        }
        if (keys.includes(key)) bad('chiave duplicata');
        if (!META_ORDER.includes(key)) bad('chiave sconosciuta');
        keys.push(key);
        obj[key] = value;
        ws();
        if (text[pos] === ',') { pos++; continue; }
        if (text[pos] === '}') { pos++; break; }
        bad();
      }
    }
    ws();
    if (pos !== text.length) bad();
    const order = keys.map((k) => META_ORDER.indexOf(k));
    for (let i = 1; i < order.length; i++) if (order[i] < order[i - 1]) bad('chiavi fuori ordine');
    const isInt = (x) => typeof x === 'number' && Number.isInteger(x);
    if (!isInt(obj.v) || obj.v !== VERSION) bad('versione');
    if (!isInt(obj.size) || obj.size < 0) bad('size');
    if ('name' in obj && !(typeof obj.name === 'string' && wellFormed(obj.name))) bad('name');
    if ('ts' in obj && !isInt(obj.ts)) bad('ts');
    if ('p' in obj && !(typeof obj.p === 'string' && PROFILE_NAMES.includes(obj.p))) bad('p');
    if ('orig' in obj && !(typeof obj.orig === 'string' && wellFormed(obj.orig))) bad('orig');
    return obj;
  }

  /* ------------------------------------------------------------------ nome del file (ripristino sicuro) */
  const WIN_RESERVED = new Set(['con', 'prn', 'aux', 'nul', ...Array.from({ length: 9 }, (_, i) => 'com' + (i + 1)), ...Array.from({ length: 9 }, (_, i) => 'lpt' + (i + 1))]);

  /**
   * Nome sicuro per il download a partire da meta.name (stesse regole di sanitize_restored_name della CLI):
   * solo l'ultimo componente (/ e \ sono separatori); rifiuta (restituisce null) nomi vuoti, '.', '..', caratteri di
   * controllo/formato Unicode, caratteri riservati di Windows, nomi di dispositivo, punto o spazio finale, > 255 byte.
   */
  function safeFileName(name) {
    if (typeof name !== 'string') return null;
    const parts = name.replace(/\\/g, '/').split('/').filter((p) => p);
    const base = parts.length ? parts[parts.length - 1] : '';
    if (base === '' || base === '.' || base === '..') return null;
    if (/\p{C}/u.test(base)) return null;
    if (/[<>:"|?*]/.test(base) || /[. ]$/.test(base)) return null;
    if (WIN_RESERVED.has(base.split('.')[0].trim().toLowerCase())) return null;
    if (enc.encode(base).length > 255) return null;
    return base;
  }

  /** Nome per la VISUALIZZAZIONE: sostituisce controlli/formato Unicode (bidi, NUL, ...) con U+FFFD e tronca. */
  function displayName(name, maxLen) {
    if (typeof name !== 'string') return '';
    const lim = maxLen || 120;
    const cleaned = name.replace(/\p{C}/gu, '�');
    const chars = Array.from(cleaned);
    return chars.length > lim ? chars.slice(0, lim).join('') + '…' : cleaned;
  }

  /* ------------------------------------------------------------------ flusso in chiaro */
  /** Interpreta u32 meta_len || meta || dati || padding blocco per blocco; i dati vanno direttamente in `out`. */
  class PlainParser {
    constructor(total, onMeta) {
      this.total = total;
      this.onMetaCb = onMeta;
      this.stage = 0; // 0 u32 meta_len, 1 meta, 2 dati, 3 padding
      this.lenBuf = [];
      this.metaBuf = null;
      this.metaFill = 0;
      this.metaLen = 0;
      this.dataLeft = 0;
      this.out = null;
      this.outPos = 0;
      this.meta = null;
    }

    feed(block) {
      let pos = 0;
      const n = block.length;
      while (pos < n) {
        if (this.stage === 0) {
          while (pos < n && this.lenBuf.length < 4) this.lenBuf.push(block[pos++]);
          if (this.lenBuf.length === 4) {
            this.metaLen = ((this.lenBuf[0] << 24) | (this.lenBuf[1] << 16) | (this.lenBuf[2] << 8) | this.lenBuf[3]) >>> 0;
            if (this.metaLen > META_MAX || 4 + this.metaLen > this.total) fail('E_INNER', 'Plaintext interno corrotto: lunghezza dei metadata');
            this.metaBuf = new Uint8Array(this.metaLen);
            this.stage = 1;
            if (this.metaLen === 0) this.finishMeta();
          }
        } else if (this.stage === 1) {
          const take = Math.min(this.metaLen - this.metaFill, n - pos);
          this.metaBuf.set(block.subarray(pos, pos + take), this.metaFill);
          this.metaFill += take;
          pos += take;
          if (this.metaFill === this.metaLen) this.finishMeta();
        } else if (this.stage === 2) {
          const take = Math.min(this.dataLeft, n - pos);
          this.out.set(block.subarray(pos, pos + take), this.outPos);
          this.outPos += take;
          pos += take;
          this.dataLeft -= take;
          if (this.dataLeft === 0) this.stage = 3;
        } else {
          for (let i = pos; i < n; i++) if (block[i] !== 0) fail('E_INNER', 'Padding non valido');
          pos = n;
        }
      }
    }

    finishMeta() {
      const meta = parseMeta(this.metaBuf);
      if (4 + this.metaLen + meta.size > this.total) fail('E_INNER', 'Plaintext interno corrotto: lunghezze incoerenti');
      this.meta = meta;
      this.out = new Uint8Array(meta.size);
      this.dataLeft = meta.size;
      this.stage = meta.size ? 2 : 3;
      if (this.onMetaCb) this.onMetaCb(meta);
    }

    finish() {
      if (this.meta === null || this.stage !== 3) fail('E_INNER', 'Plaintext interno corrotto: flusso incompleto');
      return { meta: this.meta, data: this.out };
    }
  }

  const yieldTurn = () => new Promise((resolve) => setTimeout(resolve, 0));

  /* ------------------------------------------------------------------ DEK FIDO2 */
  async function unwrapDek(e, pwKey, prf) {
    const offered = e.slots.map((sl) => ({ rpId: sl.rpId, credId: sl.credId.slice(), prfInput: sl.prfInput.slice() }));
    const res = await prf(offered);
    if (!res || !(res.credId instanceof Uint8Array) || !(res.prfOut instanceof Uint8Array) || res.prfOut.length !== FIDO2.PRF_OUT_LEN) {
      fail('E_AUTH', AUTH_FAIL_FIDO2);
    }
    const slot = e.slots.find((sl) => sl.credId.length === res.credId.length && sodium.memcmp(sl.credId, res.credId) &&
      (res.rpId === undefined || res.rpId === sl.rpId));
    if (!slot) fail('E_AUTH', AUTH_FAIL_FIDO2);
    const sk = slotKey(pwKey, res.prfOut, e.salt, slot.rpIdBytes, slot.credId);
    try {
      const dek = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, slot.wrappedDek, e.header, slot.wrapNonce, sk);
      return { dek, credId: slot.credId.slice(), rpId: slot.rpId };
    } catch (err) {
      return fail('E_AUTH', AUTH_FAIL_FIDO2);
    } finally {
      sodium.memzero(sk);
    }
  }

  /* ------------------------------------------------------------------ decifratura */
  /**
   * @param {Uint8Array} envelope  busta intera (max 512 MiB)
   * @param {string|Uint8Array} passphrase
   * @param {{expectedSigner?: Uint8Array, requireSignature?: boolean,
   *          prf?: (slots) => Promise<{credId:Uint8Array, prfOut:Uint8Array, rpId?:string}>,
   *          onProgress?: (info:{stage:string, done?:number, total?:number}) => void,
   *          onMeta?: (meta:object) => void}} [opts]
   *   expectedSigner: chiave pubblica composita (2690 byte); confronto a tempo costante.
   * @returns {Promise<{data:Uint8Array, meta:object, signed:boolean, signerPk:(Uint8Array|null), fido2:boolean,
   *                    credId:(Uint8Array|null), kdf:object, chunkSize:number, signatureStrength:string, legacyPassphrase:boolean}>}
   *   legacyPassphrase: aperta solo con la passphrase non normalizzata (KI-26)
   */
  async function decrypt(envelope, passphrase, opts) {
    need();
    opts = opts || {};
    const progress = typeof opts.onProgress === 'function' ? opts.onProgress : () => {};
    checkPassphrase(passphrase);
    if (opts.expectedSigner !== undefined && opts.expectedSigner !== null &&
        !(opts.expectedSigner instanceof Uint8Array && opts.expectedSigner.length === SIGNER_PK_LEN)) {
      fail('E_ARG', 'expectedSigner deve essere Uint8Array di ' + SIGNER_PK_LEN + ' byte (chiave pubblica composita)');
    }
    if (envelope instanceof Uint8Array && envelope.length > MAX_INPUT) {
      fail('E_TOOBIG', 'File troppo grande per il browser (massimo 512 MiB): usa la CLI');
    }

    // (a) struttura, limiti e TLV: tutto prima di firma e KDF
    const e = parse(envelope);
    if (e.keyCommit === null) fail('E_UNCOMMITTED', UNCOMMITTED_MSG);
    const prefix = envelope.subarray(0, e.prefixLen);
    const prefix0 = envelope.subarray(0, e.prefix0Len);
    const cipher = envelope.subarray(e.cipherStart, e.cipherStart + e.cipherLen);

    // (b) firma PRIMA della KDF
    if (e.signed) {
      progress({ stage: 'verify' });
      const streamHash = sha512Region(cipher);
      const ok = await verifyHybrid(e.signerPk, prefix, streamHash, envelope.subarray(e.signatureStart));
      if (!ok) fail('E_SIGNATURE', 'Firma ibrida ML-DSA-87 + ECDSA P-384 non valida');
    }

    // (c) policy del chiamante
    if (opts.expectedSigner) {
      if (!e.signed) fail('E_POLICY', 'Firma richiesta ma busta non firmata');
      if (!ctEqual(e.signerPk, opts.expectedSigner)) fail('E_POLICY', 'Firmatario diverso da quello atteso');
    } else if (opts.requireSignature && !e.signed) {
      fail('E_POLICY', 'Firma richiesta ma busta non firmata');
    }
    if (e.fido2 && typeof opts.prf !== 'function') {
      fail('E_FIDO2_REQUIRED', 'Questa busta richiede la YubiKey (secondo fattore FIDO2)');
    }

    // (d) KDF + (FIDO2: unwrap della DEK) + impegno + chiave del contenuto; passphrase normalizzata, poi (al massimo una volta) grezza
    const chunkAd = sha512(prefix);
    const prf = e.fido2 ? Pass.oncePrf(opts.prf) : null;
    const { value: { key, credUsed }, legacy } = await Pass.openWithPassphrase(passphrase, async (pass) => {
      progress({ stage: 'kdf' });
      const pwKey = await deriveKey(pass, e.salt, e.kdf);
      let ikm = pwKey;
      let cred = null;
      let k = null;
      try {
        if (e.fido2) {
          const un = await unwrapDek(e, pwKey, prf);
          ikm = un.dek;
          cred = un.credId;
        }
        // Impegno sulla chiave (sempre presente: controllato sopra), a tempo costante, PRIMA di qualsiasi blocco. Senza
        // YubiKey dice anche se la passphrase e' giusta: se non torna si prova la forma grezza. Con la YubiKey la
        // passphrase e' gia' confermata dall'unwrap: nessun secondo tentativo, l'errore e' sollevato sotto.
        if (ctEqual(keyCommitment(ikm, e.salt, e.header), e.keyCommit)) k = contentKey(ikm, e.salt, prefix0);
        else if (!e.fido2) fail('E_AUTH', AUTH_FAIL_MSG);
      } finally {
        sodium.memzero(pwKey);
        if (ikm !== pwKey) sodium.memzero(ikm);
      }
      return { key: k, credUsed: cred };
    }, isAuthError);
    if (key === null) fail('E_AUTH', AUTH_FAIL_FIDO2); // DEK diversa da quella impegnata

    // (e) blocchi in streaming
    let state;
    try {
      state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(e.ssHeader, key);
    } catch (err) {
      fail('E_AUTH', AUTH_FAIL_MSG);
    } finally {
      sodium.memzero(key);
    }
    const TAG_MESSAGE = sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
    const TAG_FINAL = sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL;
    const parser = new PlainParser(e.plainLen, opts.onMeta);
    const full = e.chunkSize + SS_ABYTES;
    let off = e.cipherStart;
    let left = e.cipherLen;
    let sinceYield = 0;
    for (let i = 0; i < e.nChunks; i++) {
      const piece = envelope.subarray(off, off + Math.min(full, left));
      off += piece.length;
      left -= piece.length;
      let r;
      try {
        r = sodium.crypto_secretstream_xchacha20poly1305_pull(state, piece, chunkAd);
      } catch (err) {
        r = false;
      }
      if (!r || !r.message) fail('E_AUTH', e.fido2 ? AUTH_FAIL_FIDO2 : AUTH_FAIL_MSG);
      const isLast = i === e.nChunks - 1;
      if (r.tag === TAG_FINAL) {
        if (!isLast) fail('E_FORMAT', 'Stream KRG4 terminato prima della fine del file (FINAL anticipato)');
      } else if (r.tag === TAG_MESSAGE) {
        if (isLast) fail('E_FORMAT', 'Stream KRG4 troncato: manca il blocco FINAL');
      } else {
        fail('E_FORMAT', 'Tag di blocco KRG4 non ammesso');
      }
      parser.feed(r.message);
      sodium.memzero(r.message);
      progress({ stage: 'decrypt', done: i + 1, total: e.nChunks });
      sinceYield += piece.length;
      if (sinceYield >= YIELD_EVERY) { sinceYield = 0; await yieldTurn(); }
    }
    const res = parser.finish();
    return {
      data: res.data,
      meta: res.meta,
      signed: e.signed,
      signerPk: e.signerPk,
      fido2: e.fido2,
      credId: credUsed,
      kdf: e.kdf,
      chunkSize: e.chunkSize,
      signatureStrength: e.signed ? SIG_STRENGTH.HYBRID_PQ : SIG_STRENGTH.NONE,
      legacyPassphrase: legacy,
    };
  }

  return {
    ready, decrypt, parse, parseMeta, isKrg4, setKdfProvider, parseSignerKey, fingerprint, hkdfSha512, hmacSha512,
    safeFileName, displayName, toHex, fromHex,
    limits: LIMITS, maxInput: MAX_INPUT,
    constants: Object.freeze({
      FIXED_HEADER_LEN, SS_HEADER_LEN, SS_ABYTES, SIGNER_PK_LEN, SIGNATURE_LEN, CHUNK_MIN, CHUNK_MAX, EXT_MAX, META_MAX,
      FLAG_SIGNED, FLAG_FIDO2, FLAG_RECIPIENTS, TLV_KEY_COMMIT, KEY_COMMIT_LEN,
    }),
    signatureStrength: SIG_STRENGTH,
    signatureStrengthMessages: SIG_STRENGTH_MESSAGES,
    fido2Limits: FIDO2,
    KRG4Error,
  };
});
