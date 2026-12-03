/**
 * KryptoGram NXS3 - implementazione JavaScript (browser + Node).
 *
 * Implementa docs/spec-nxs3.md (normativa): cifratura simmetrica basata su passphrase
 * (Argon2id + XChaCha20-Poly1305 IETF) con firma Ed25519 opzionale.
 * Nessun componente post-quantum, nessuno scambio di chiavi asimmetrico.
 *
 * Dipendenze (iniettate o globali):
 *   - libsodium-wrappers-sumo  (global `sodium`)   -> AEAD, Ed25519, CSPRNG, memzero
 *   - hash-wasm                (global `hashwasm`) -> Argon2id con parallelismo p>1
 *     (crypto_pwhash di libsodium supporta solo p=1, quindi non e' usabile).
 *
 * Browser: caricare web/vendor/libsodium-sumo.js, libsodium-wrappers.js, hashwasm-argon2.umd.min.js
 *          prima di questo file; espone il global `NXS3`.
 * Node:    module.exports; le dipendenze vengono cercate con require() se non iniettate.
 */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(root, true);
  } else {
    root.NXS3 = factory(root, false);
  }
})(typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : this), function (root, isNode) {
  'use strict';

  /* ------------------------------------------------------------------ costanti */
  const MAGIC = Uint8Array.of(0x4e, 0x58, 0x53, 0x33); // "NXS3"
  const VERSION = 0x03;
  const FLAG_SIGNED = 0x01;
  const KDF_ARGON2ID = 0x01;
  const HEADER_LEN = 56;
  const PK_LEN = 32;
  const SIG_LEN = 64;
  const TAG_LEN = 16;
  const SALT_LEN = 16;
  const NONCE_LEN = 24;
  const KEY_LEN = 32;
  const SIG_CONTEXT = new TextEncoder().encode('KRYPTOGRAM-NXS3-SIG\x00');

  const LIMITS = Object.freeze({
    p: [1, 16],
    m: [8192, 1048576], // KiB
    t: [1, 10],
  });
  const DEFAULT_MIN_PAD = 4096;
  const MIN_PAD_FLOOR = 256;
  const MAX_PAYLOAD = 256 * 1024 * 1024;
  const MAX_META = 1024 * 1024;

  const PROFILES = Object.freeze({
    desktop: Object.freeze({ m: 262144, t: 3, p: 4 }),
    mobile: Object.freeze({ m: 65536, t: 3, p: 2 }),
  });
  const PROFILE_NAMES = ['desktop', 'mobile', 'custom'];

  /* ------------------------------------------------------------------ errori */
  class NXS3Error extends Error {
    constructor(code, message) {
      super(message || code);
      this.name = 'NXS3Error';
      this.code = code;
    }
  }
  const fail = (code, msg) => { throw new NXS3Error(code, msg); };

  /* ------------------------------------------------------------------ dipendenze */
  let sodium = null;
  let hashwasm = null;
  let readyPromise = null;

  function locateDeps(deps) {
    deps = deps || {};
    let s = deps.sodium || null;
    let h = deps.hashwasm || null;
    if (!s) {
      if (root && root.sodium) s = root.sodium;
      else if (isNode) { try { s = require('libsodium-wrappers-sumo'); } catch (e) { s = null; } }
    }
    if (!h) {
      if (root && root.hashwasm) h = root.hashwasm;
      else if (isNode) { try { h = require('hash-wasm'); } catch (e) { h = null; } }
    }
    return { s, h };
  }

  /**
   * Inizializza le dipendenze. Fallisce con errore esplicito se una primitiva manca (nessun fallback).
   * @param {{sodium?: object, hashwasm?: object}} [deps]
   */
  function ready(deps) {
    if (readyPromise && !deps) return readyPromise;
    readyPromise = (async () => {
      const { s, h } = locateDeps(deps);
      if (!s) fail('E_DEP', 'libsodium (sodium) non disponibile: impossibile procedere');
      if (!h || typeof h.argon2id !== 'function') fail('E_DEP', 'hash-wasm (argon2id) non disponibile: impossibile procedere');
      await s.ready;
      const need = [
        'crypto_aead_xchacha20poly1305_ietf_encrypt', 'crypto_aead_xchacha20poly1305_ietf_decrypt',
        'crypto_sign_detached', 'crypto_sign_verify_detached', 'crypto_sign_seed_keypair',
        'randombytes_buf', 'memcmp', 'memzero', 'crypto_hash_sha256',
      ];
      for (const fn of need) {
        if (typeof s[fn] !== 'function') fail('E_DEP', 'Primitiva mancante in libsodium: ' + fn);
      }
      sodium = s;
      hashwasm = h;
      return true;
    })();
    readyPromise.catch(() => { readyPromise = null; });
    return readyPromise;
  }

  function need() {
    if (!sodium || !hashwasm) fail('E_NOT_READY', 'NXS3.ready() non ancora completato');
  }

  /* ------------------------------------------------------------------ utilita' byte */
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const B64_REV = (() => {
    const r = new Int16Array(128).fill(-1);
    for (let i = 0; i < 64; i++) r[B64.charCodeAt(i)] = i;
    return r;
  })();

  /** Base64url SENZA padding (RFC 4648 par.5). */
  function toB64url(bytes) {
    let out = '';
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += B64[(n >>> 18) & 63] + B64[(n >>> 12) & 63] + B64[(n >>> 6) & 63] + B64[n & 63];
    }
    const rem = bytes.length - i;
    if (rem === 1) {
      const n = bytes[i] << 16;
      out += B64[(n >>> 18) & 63] + B64[(n >>> 12) & 63];
    } else if (rem === 2) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += B64[(n >>> 18) & 63] + B64[(n >>> 12) & 63] + B64[(n >>> 6) & 63];
    }
    return out;
  }

  /** Decoder base64url: accetta anche la forma con padding '='. Rifiuta ogni altro carattere. */
  function fromB64url(str) {
    if (typeof str !== 'string') fail('E_B64', 'Base64url non valido: atteso testo');
    let s = str;
    const padMatch = /=+$/.exec(s);
    if (padMatch) {
      if (padMatch[0].length > 2 || s.length % 4 !== 0) fail('E_B64', 'Base64url non valido: padding errato');
      s = s.slice(0, s.length - padMatch[0].length);
    }
    if (s.length % 4 === 1) fail('E_B64', 'Base64url non valido: lunghezza errata');
    const out = new Uint8Array(Math.floor((s.length * 3) / 4));
    let acc = 0, bits = 0, o = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      const v = c < 128 ? B64_REV[c] : -1;
      if (v < 0) fail('E_B64', 'Base64url non valido: carattere non ammesso');
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[o++] = (acc >>> bits) & 0xff;
        acc &= (1 << bits) - 1;
      }
    }
    return out;
  }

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

  function toBytes(x, what) {
    if (what === 'passphrase' && (x === '' || (x instanceof Uint8Array && x.length === 0))) fail('E_ARG', 'Passphrase vuota non ammessa');
    if (x instanceof Uint8Array) return x;
    if (typeof x === 'string') return new TextEncoder().encode(x);
    fail('E_ARG', what + ' deve essere Uint8Array o stringa');
  }

  function isPow2(n) { return Number.isInteger(n) && n > 0 && (n & (n - 1)) === 0 && n <= 0x40000000; }

  function nextPow2(n) {
    let p = 1;
    while (p < n) p *= 2;
    return p;
  }

  /** Impronta leggibile di una chiave pubblica: primi 8 byte di SHA-256, in esadecimale a gruppi di 4. */
  function fingerprint(pk) {
    need();
    const h = sodium.crypto_hash_sha256(pk).subarray(0, 8);
    return toHex(h).match(/.{4}/g).join(':');
  }

  /* ------------------------------------------------------------------ parametri KDF */
  function checkKdf(kdf) {
    if (!kdf || typeof kdf !== 'object') fail('E_KDF', 'Parametri KDF mancanti');
    const { m, t, p } = kdf;
    for (const [name, v] of [['m', m], ['t', t], ['p', p]]) {
      if (!Number.isInteger(v)) fail('E_KDF', 'Parametro KDF ' + name + ' non intero');
      if (v < LIMITS[name][0] || v > LIMITS[name][1]) {
        fail('E_KDF', 'Parametro KDF ' + name + ' fuori intervallo (' + LIMITS[name][0] + '..' + LIMITS[name][1] + ')');
      }
    }
    return { m, t, p };
  }

  async function deriveKey(passphrase, salt, kdf) {
    need();
    const key = await hashwasm.argon2id({
      password: passphrase,
      salt,
      parallelism: kdf.p,
      iterations: kdf.t,
      memorySize: kdf.m,
      hashLength: KEY_LEN,
      outputType: 'binary',
    });
    return key;
  }

  /* ------------------------------------------------------------------ meta JSON */
  /** Serializza come Python json.dumps(..., separators=(",",":"), ensure_ascii=False): UTF-8 diretto, senza escape \uXXXX. */
  function metaToBytes(meta) {
    const ordered = { v: 3 };
    if (meta.ts !== undefined && meta.ts !== null) ordered.ts = meta.ts;
    if (meta.p !== undefined && meta.p !== null) ordered.p = meta.p;
    if (meta.orig !== undefined && meta.orig !== null) ordered.orig = meta.orig;
    const json = JSON.stringify(ordered);
    return new TextEncoder().encode(json);
  }

  function validateMeta(obj) {
    if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) fail('E_META', 'Metadati non validi');
    for (const k of Object.keys(obj)) {
      if (!['v', 'ts', 'p', 'orig'].includes(k)) fail('E_META', 'Metadati: chiave non ammessa');
    }
    if (obj.v !== 3) fail('E_META', 'Metadati: versione errata');
    if ('ts' in obj && !(Number.isInteger(obj.ts) && obj.ts >= 0)) fail('E_META', 'Metadati: ts non valido');
    if ('p' in obj && !PROFILE_NAMES.includes(obj.p)) fail('E_META', 'Metadati: profilo non valido');
    if ('orig' in obj && typeof obj.orig !== 'string') fail('E_META', 'Metadati: orig non valido');
    return obj;
  }

  /* ------------------------------------------------------------------ chiavi di firma */
  /** Genera un seed Ed25519 casuale (32 byte) e la chiave pubblica corrispondente. */
  function generateSigningKey() {
    need();
    const seed = sodium.randombytes_buf(32);
    return signingKeyFromSeed(seed);
  }
  function signingKeyFromSeed(seed) {
    need();
    if (!(seed instanceof Uint8Array) || seed.length !== 32) fail('E_ARG', 'Il seed Ed25519 deve essere di 32 byte');
    const kp = sodium.crypto_sign_seed_keypair(seed);
    return { seed: Uint8Array.from(seed), publicKey: kp.publicKey, privateKey: kp.privateKey };
  }

  /* ------------------------------------------------------------------ cifratura */
  /**
   * @param {Uint8Array} payload
   * @param {string|Uint8Array} passphrase
   * @param {object} [opts]
   *   profile: 'desktop'|'mobile' (default 'desktop')  oppure  kdf: {m,t,p}
   *   minPad: potenza di 2 >= 256 (default 4096)
   *   signingSeed: Uint8Array(32) per firmare (opzionale)
   *   meta: {ts?, p?, orig?}   orig: stringa   timestamp: secondi Unix (null = ometti)
   *   _salt, _nonce: SOLO per test/vettori deterministici
   * @returns {Promise<{envelope:Uint8Array, b64url:string, info:object}>}
   */
  async function encrypt(payload, passphrase, opts) {
    need();
    opts = opts || {};
    if (!(payload instanceof Uint8Array)) fail('E_ARG', 'payload deve essere Uint8Array');
    if (payload.length > MAX_PAYLOAD) fail('E_ARG', 'payload troppo grande');
    const pass = toBytes(passphrase, 'passphrase');

    // KDF
    let kdf, profileName;
    if (opts.kdf) {
      kdf = checkKdf(opts.kdf);
      profileName = 'custom';
      if (opts.profile && PROFILES[opts.profile] &&
          PROFILES[opts.profile].m === kdf.m && PROFILES[opts.profile].t === kdf.t && PROFILES[opts.profile].p === kdf.p) {
        profileName = opts.profile;
      }
    } else {
      profileName = opts.profile || 'desktop';
      if (!PROFILES[profileName]) fail('E_ARG', 'Profilo sconosciuto');
      kdf = checkKdf(PROFILES[profileName]);
    }

    // padding
    const minPad = opts.minPad === undefined ? DEFAULT_MIN_PAD : opts.minPad;
    if (!isPow2(minPad) || minPad < MIN_PAD_FLOOR) fail('E_ARG', 'minPad deve essere una potenza di 2 >= 256');

    // meta
    const metaIn = Object.assign({}, opts.meta || {});
    if (opts.orig !== undefined) metaIn.orig = opts.orig;
    if (opts.timestamp !== undefined) {
      if (opts.timestamp === null) delete metaIn.ts; else metaIn.ts = opts.timestamp;
    } else if (!opts.meta) {
      metaIn.ts = Math.floor(Date.now() / 1000);
    }
    if (metaIn.p === undefined || metaIn.p === null) metaIn.p = profileName;
    const metaObj = validateMeta(Object.assign({ v: 3 }, metaIn));
    const metaBytes = metaToBytes(metaObj);
    if (metaBytes.length > MAX_META) fail('E_ARG', 'metadati troppo grandi');

    // plaintext interno
    const L = 8 + metaBytes.length + payload.length;
    const P = Math.max(minPad, nextPow2(L));
    const plain = new Uint8Array(P);
    const dv = new DataView(plain.buffer);
    dv.setUint32(0, metaBytes.length, false);
    dv.setUint32(4, payload.length, false);
    plain.set(metaBytes, 8);
    plain.set(payload, 8 + metaBytes.length);

    // salt / nonce
    const salt = opts._salt ? Uint8Array.from(opts._salt) : sodium.randombytes_buf(SALT_LEN);
    const nonce = opts._nonce ? Uint8Array.from(opts._nonce) : sodium.randombytes_buf(NONCE_LEN);
    if (salt.length !== SALT_LEN || nonce.length !== NONCE_LEN) fail('E_ARG', 'salt/nonce di lunghezza errata');

    // firma opzionale
    let kp = null;
    if (opts.signingSeed) kp = signingKeyFromSeed(opts.signingSeed);
    const signed = !!kp;

    // header
    const prefixLen = HEADER_LEN + (signed ? PK_LEN : 0);
    const prefix = new Uint8Array(prefixLen);
    prefix.set(MAGIC, 0);
    prefix[4] = VERSION;
    prefix[5] = signed ? FLAG_SIGNED : 0;
    prefix[6] = KDF_ARGON2ID;
    prefix[7] = kdf.p;
    const hv = new DataView(prefix.buffer);
    hv.setUint32(8, kdf.m, false);
    hv.setUint32(12, kdf.t, false);
    prefix.set(salt, 16);
    prefix.set(nonce, 32);
    if (signed) prefix.set(kp.publicKey, HEADER_LEN);

    const key = await deriveKey(pass, salt, kdf);
    let ct;
    try {
      ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, prefix, null, nonce, key);
    } finally {
      sodium.memzero(key);
    }

    let envelope;
    if (signed) {
      const sig = sodium.crypto_sign_detached(concat(SIG_CONTEXT, prefix, ct), kp.privateKey);
      envelope = concat(prefix, ct, sig);
      sodium.memzero(kp.privateKey);
    } else {
      envelope = concat(prefix, ct);
    }

    return {
      envelope,
      b64url: toB64url(envelope),
      info: {
        signed,
        signerPk: signed ? kp.publicKey : null,
        kdf: { m: kdf.m, t: kdf.t, p: kdf.p },
        profile: profileName,
        salt, nonce,
        meta: metaObj,
        payloadLength: payload.length,
        metaLength: metaBytes.length,
        paddedLength: P,
        paddingLength: P - L,
        ciphertextLength: ct.length,
        envelopeLength: envelope.length,
      },
    };
  }

  /* ------------------------------------------------------------------ parsing */
  /** Parsing rigoroso della busta; NON esegue KDF. */
  function parse(envelope) {
    if (!(envelope instanceof Uint8Array)) fail('E_ARG', 'envelope deve essere Uint8Array');
    if (envelope.length < HEADER_LEN) fail('E_FORMAT', 'Busta troppo corta');
    for (let i = 0; i < 4; i++) if (envelope[i] !== MAGIC[i]) fail('E_FORMAT', 'Magic non riconosciuto (atteso NXS3)');
    if (envelope[4] !== VERSION) fail('E_FORMAT', 'Versione non supportata');
    const flags = envelope[5];
    if ((flags & ~FLAG_SIGNED) !== 0) fail('E_FORMAT', 'Flag riservati non zero');
    if (envelope[6] !== KDF_ARGON2ID) fail('E_FORMAT', 'kdf_id non supportato');
    const dv = new DataView(envelope.buffer, envelope.byteOffset, envelope.byteLength);
    const kdf = checkKdf({ p: envelope[7], m: dv.getUint32(8, false), t: dv.getUint32(12, false) });
    const signed = (flags & FLAG_SIGNED) !== 0;
    const prefixLen = HEADER_LEN + (signed ? PK_LEN : 0);
    const minLen = prefixLen + TAG_LEN + (signed ? SIG_LEN : 0);
    if (envelope.length < minLen) fail('E_FORMAT', 'Busta troppo corta');
    const ctEnd = envelope.length - (signed ? SIG_LEN : 0);
    return {
      signed,
      kdf,
      salt: envelope.slice(16, 32),
      nonce: envelope.slice(32, 56),
      prefix: envelope.slice(0, prefixLen),
      signerPk: signed ? envelope.slice(HEADER_LEN, HEADER_LEN + PK_LEN) : null,
      ciphertext: envelope.slice(prefixLen, ctEnd),
      signature: signed ? envelope.slice(ctEnd) : null,
    };
  }

  /**
   * @param {Uint8Array} envelope
   * @param {string|Uint8Array} passphrase
   * @param {{expectedSigner?: Uint8Array, requireSignature?: boolean}} [opts]
   * @returns {Promise<{payload:Uint8Array, meta:object, signed:boolean, signerPk:(Uint8Array|null)}>}
   */
  async function decrypt(envelope, passphrase, opts) {
    need();
    opts = opts || {};
    const pass = toBytes(passphrase, 'passphrase');
    if (opts.expectedSigner !== undefined && opts.expectedSigner !== null &&
        !(opts.expectedSigner instanceof Uint8Array && opts.expectedSigner.length === PK_LEN)) {
      fail('E_ARG', 'expectedSigner deve essere Uint8Array di 32 byte');
    }

    // (a) parsing e limiti
    const e = parse(envelope);

    // (b) firma PRIMA della KDF
    if (e.signed) {
      const msg = concat(SIG_CONTEXT, e.prefix, e.ciphertext);
      let ok = false;
      try { ok = sodium.crypto_sign_verify_detached(e.signature, msg, e.signerPk); } catch (err) { ok = false; }
      if (!ok) fail('E_SIGNATURE', 'Firma Ed25519 non valida');
    }

    // (c) policy del chiamante
    if (opts.expectedSigner) {
      if (!e.signed) fail('E_POLICY', 'Firma richiesta ma busta non firmata');
      if (!sodium.memcmp(e.signerPk, opts.expectedSigner)) fail('E_POLICY', 'Firmatario diverso da quello atteso');
    } else if (opts.requireSignature && !e.signed) {
      fail('E_POLICY', 'Firma richiesta ma busta non firmata');
    }

    // (d) KDF + AEAD
    const key = await deriveKey(pass, e.salt, e.kdf);
    let plain;
    try {
      plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, e.ciphertext, e.prefix, e.nonce, key);
    } catch (err) {
      fail('E_AUTH', 'Autenticazione fallita: passphrase errata o busta manomessa');
    } finally {
      sodium.memzero(key);
    }

    // plaintext interno
    if (plain.length < 8) fail('E_INNER', 'Plaintext interno corrotto');
    const dv = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
    const metaLen = dv.getUint32(0, false);
    const payloadLen = dv.getUint32(4, false);
    if (metaLen > MAX_META || 8 + metaLen + payloadLen > plain.length) fail('E_INNER', 'Plaintext interno corrotto: lunghezze incongruenti');
    const end = 8 + metaLen + payloadLen;
    for (let i = end; i < plain.length; i++) {
      if (plain[i] !== 0) fail('E_INNER', 'Plaintext interno corrotto: padding non nullo');
    }
    // il padding deve corrispondere a un bucket valido (lunghezza potenza di 2 >= 256)
    if (!isPow2(plain.length) || plain.length < MIN_PAD_FLOOR) fail('E_INNER', 'Plaintext interno corrotto: lunghezza non a bucket');
    let meta;
    try {
      meta = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain.subarray(8, 8 + metaLen)));
    } catch (err) {
      fail('E_META', 'Metadati non validi');
    }
    validateMeta(meta);
    return {
      payload: plain.slice(8 + metaLen, end),
      meta,
      signed: e.signed,
      signerPk: e.signerPk,
      kdf: e.kdf,
    };
  }

  return {
    ready, encrypt, decrypt, parse,
    generateSigningKey, signingKeyFromSeed, fingerprint,
    toB64url, fromB64url, toHex, fromHex,
    profiles: PROFILES, limits: LIMITS,
    constants: Object.freeze({ HEADER_LEN, PK_LEN, SIG_LEN, TAG_LEN, DEFAULT_MIN_PAD, MIN_PAD_FLOOR }),
    NXS3Error,
  };
});
