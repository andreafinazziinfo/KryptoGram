/**
 * KryptoGram NXS3 - implementazione JavaScript (browser + Node).
 *
 * Implementa docs/spec-nxs3.md (normativa): cifratura simmetrica basata su passphrase
 * (Argon2id + XChaCha20-Poly1305 IETF); le firme Ed25519 si SOLO VERIFICANO (mai create nel browser), piu' l'estensione FIDO2 / YubiKey
 * (docs/spec-nxs3-fido2.md) in SOLA DECIFRATURA: la cifratura con YubiKey e' solo CLI.
 * Nessun componente post-quantum, nessuno scambio di chiavi asimmetrico.
 *
 * Decifratura FIDO2: decrypt(env, pass, { prf: async (slots) => ({ credId, prfOut }) }). Il chiamante fornisce la
 * funzione PRF (nel browser: WebAuthn, vedi app.js), cosi' questo modulo resta testabile in Node.
 * KDF: di default hash-wasm sul thread corrente; setKdfProvider(fn) permette di spostarla in un Web Worker.
 *
 * Dipendenze (iniettate o globali):
 *   - libsodium-wrappers-sumo  (global `sodium`)   -> AEAD, Ed25519, CSPRNG, memzero
 *   - hash-wasm                (global `hashwasm`) -> Argon2id con parallelismo p>1
 *     (crypto_pwhash di libsodium supporta solo p=1, quindi non e' usabile).
 *
 * Browser: caricare web/vendor/libsodium-sumo.js, libsodium-wrappers.js, hashwasm-argon2.umd.min.js e
 *          web/passphrase.js prima di questo file; espone il global `NXS3`.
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
  const FLAG_FIDO2 = 0x02;
  const KDF_ARGON2ID = 0x01;
  const HEADER_LEN = 56;
  const PK_LEN = 32;
  const SIG_LEN = 64;
  const TAG_LEN = 16;
  const SALT_LEN = 16;
  const NONCE_LEN = 24;
  const KEY_LEN = 32;
  const SIG_CONTEXT = new TextEncoder().encode('KRYPTOGRAM-NXS3-SIG\x00');
  // Estensione FIDO2 (docs/spec-nxs3-fido2.md)
  const FIDO2 = Object.freeze({
    MAX_SLOTS: 8, RP_ID_MAX: 253, CRED_ID_MAX: 1023, PRF_INPUT_LEN: 32, WRAP_NONCE_LEN: 24,
    WRAPPED_DEK_LEN: KEY_LEN + TAG_LEN, PRF_OUT_LEN: 32,
  });
  const FIDO2_SLOT_INFO = new TextEncoder().encode('KRYPTOGRAM-NXS3-FIDO2-SLOT\x00');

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
  const isAuthError = (err) => err instanceof NXS3Error && err.code === 'E_AUTH';

  /* ------------------------------------------------------------------ dipendenze */
  // Passphrase -> byte (NFKC, KI-26): un solo modulo per NXS3 e KRG4
  const Pass = isNode ? require('./passphrase.js') : root.KryptoPassphrase;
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
      if (!Pass) fail('E_DEP', 'web/passphrase.js non caricato: impossibile procedere');
      if (!s) fail('E_DEP', 'libsodium (sodium) non disponibile: impossibile procedere');
      if (!h || typeof h.argon2id !== 'function') fail('E_DEP', 'hash-wasm (argon2id) non disponibile: impossibile procedere');
      await s.ready;
      const need = [
        'crypto_aead_xchacha20poly1305_ietf_encrypt', 'crypto_aead_xchacha20poly1305_ietf_decrypt',
        'crypto_sign_verify_detached',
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

  function checkPassphrase(x) {
    if (typeof x !== 'string' && !(x instanceof Uint8Array)) fail('E_ARG', 'passphrase deve essere Uint8Array o stringa');
    if (x.length === 0) fail('E_ARG', 'Passphrase vuota non ammessa');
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

  /* ------------------------------------------------------------------ HMAC / HKDF (RFC 2104, RFC 5869) */
  /** HMAC-SHA256 costruito su SHA-256 di libsodium (qualsiasi lunghezza di chiave; sincrono, nessuna WebCrypto). */
  function hmacSha256(key, data) {
    need();
    const BLOCK = 64;
    let k = key;
    if (k.length > BLOCK) k = sodium.crypto_hash_sha256(k);
    const ipad = new Uint8Array(BLOCK).fill(0x36);
    const opad = new Uint8Array(BLOCK).fill(0x5c);
    for (let i = 0; i < k.length; i++) { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
    const inner = sodium.crypto_hash_sha256(concat(ipad, data));
    return sodium.crypto_hash_sha256(concat(opad, inner));
  }

  /** HKDF-SHA256 (RFC 5869): extract + expand. salt vuoto = 32 zeri. */
  function hkdfSha256(ikm, salt, info, length) {
    need();
    if (!Number.isInteger(length) || length < 1 || length > 255 * 32) fail('E_ARG', 'HKDF: lunghezza non valida');
    const prk = hmacSha256(salt && salt.length ? salt : new Uint8Array(32), ikm);
    const out = new Uint8Array(length);
    let t = new Uint8Array(0);
    for (let i = 1, o = 0; o < length; i++) {
      t = hmacSha256(prk, concat(t, info, Uint8Array.of(i)));
      out.set(t.subarray(0, Math.min(32, length - o)), o);
      o += 32;
    }
    sodium.memzero(prk);
    return out;
  }

  /** slot_key = HKDF-SHA256(pw_key || prf_out, salt dell'header, "KRYPTOGRAM-NXS3-FIDO2-SLOT\0" || rp_id || cred_id, 32). */
  function slotKey(pwKey, prfOut, salt, rpIdBytes, credId) {
    const ikm = concat(pwKey, prfOut);
    try {
      return hkdfSha256(ikm, salt, concat(FIDO2_SLOT_INFO, rpIdBytes, credId), KEY_LEN);
    } finally {
      sodium.memzero(ikm);
    }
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

  let kdfProvider = null;
  /**
   * Sostituisce la KDF (es. con un client verso un Web Worker). fn(passphrase:Uint8Array, salt:Uint8Array,
   * {m,t,p}) -> Promise<Uint8Array(32)>. null = ripristina hash-wasm sul thread corrente.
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
    if ('ts' in obj && !(Number.isSafeInteger(obj.ts) && obj.ts >= 0)) fail('E_META', 'Metadati: ts non valido');
    if ('p' in obj && !PROFILE_NAMES.includes(obj.p)) fail('E_META', 'Metadati: profilo non valido');
    if ('orig' in obj && typeof obj.orig !== 'string') fail('E_META', 'Metadati: orig non valido');
    return obj;
  }

  /* ------------------------------------------------------------------ cifratura */
  /**
   * @param {Uint8Array} payload
   * @param {string|Uint8Array} passphrase
   * @param {object} [opts]
   *   profile: 'desktop'|'mobile' (default 'desktop')  oppure  kdf: {m,t,p}
   *   minPad: potenza di 2 >= 256 (default 4096)
   *   (nessuna firma: il Web Terminal verifica soltanto; le firme si creano con la CLI. Opzioni di firma -> E_ARG)
   *   meta: {ts?, p?, orig?}   orig: stringa   timestamp: secondi Unix (null = ometti)
   *   _salt, _nonce: SOLO per test/vettori deterministici
   * @returns {Promise<{envelope:Uint8Array, b64url:string, info:object}>}
   */
  async function encrypt(payload, passphrase, opts) {
    need();
    opts = opts || {};
    for (const k of ['signingSeed', 'signingKey', 'sign', 'privateKey']) {
      if (opts[k] !== undefined && opts[k] !== null && opts[k] !== false) fail('E_ARG', 'Il Web Terminal non firma: le firme si creano solo con la CLI');
    }
    if (!(payload instanceof Uint8Array)) fail('E_ARG', 'payload deve essere Uint8Array');
    if (payload.length > MAX_PAYLOAD) fail('E_ARG', 'payload troppo grande');
    checkPassphrase(passphrase);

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

    // header (mai firmata: nessun flag SIGNED, nessuna signer_pk)
    const prefixLen = HEADER_LEN;
    const prefix = new Uint8Array(prefixLen);
    prefix.set(MAGIC, 0);
    prefix[4] = VERSION;
    prefix[5] = 0;
    prefix[6] = KDF_ARGON2ID;
    prefix[7] = kdf.p;
    const hv = new DataView(prefix.buffer);
    hv.setUint32(8, kdf.m, false);
    hv.setUint32(12, kdf.t, false);
    prefix.set(salt, 16);
    prefix.set(nonce, 32);

    const pass = typeof passphrase === 'string' ? Pass.passphraseBytes(passphrase) : passphrase; // sempre NFKC
    let key;
    try {
      key = await deriveKey(pass, salt, kdf);
    } finally {
      if (pass !== passphrase) sodium.memzero(pass);
    }
    let ct;
    try {
      ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, prefix, null, nonce, key);
    } finally {
      sodium.memzero(key);
    }

    const envelope = concat(prefix, ct);

    return {
      envelope,
      b64url: toB64url(envelope),
      info: {
        signed: false,
        signerPk: null,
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
  /**
   * Blocco slot FIDO2 con limiti rigidi (nessuna KDF). `limit` = fine massima del blocco (il ciphertext deve
   * conservare almeno il tag Poly1305). Ogni lettura oltre `limit` e' un errore.
   */
  function parseFido2Slots(envelope, offset, limit) {
    let pos = offset;
    const take = (n) => {
      if (!(n >= 0) || pos + n > limit) fail('E_FORMAT', 'Blocco slot FIDO2 troncato o fuori limite');
      const chunk = envelope.slice(pos, pos + n);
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
    return { slots, end: pos };
  }

  /** Parsing rigoroso della busta; NON esegue KDF (ne' PRF). */
  function parse(envelope) {
    if (!(envelope instanceof Uint8Array)) fail('E_ARG', 'envelope deve essere Uint8Array');
    if (envelope.length < HEADER_LEN) fail('E_FORMAT', 'Busta troppo corta');
    for (let i = 0; i < 4; i++) if (envelope[i] !== MAGIC[i]) fail('E_FORMAT', 'Magic non riconosciuto (atteso NXS3)');
    if (envelope[4] !== VERSION) fail('E_FORMAT', 'Versione non supportata');
    const flags = envelope[5];
    if ((flags & ~(FLAG_SIGNED | FLAG_FIDO2)) !== 0) fail('E_FORMAT', 'Flag riservati non zero');
    if (envelope[6] !== KDF_ARGON2ID) fail('E_FORMAT', 'kdf_id non supportato');
    const dv = new DataView(envelope.buffer, envelope.byteOffset, envelope.byteLength);
    const kdf = checkKdf({ p: envelope[7], m: dv.getUint32(8, false), t: dv.getUint32(12, false) });
    const signed = (flags & FLAG_SIGNED) !== 0;
    const fido2 = (flags & FLAG_FIDO2) !== 0;
    const pkEnd = HEADER_LEN + (signed ? PK_LEN : 0);
    const tail = signed ? SIG_LEN : 0;
    if (envelope.length < pkEnd + TAG_LEN + tail) fail('E_FORMAT', 'Busta troppo corta');
    let prefixLen = pkEnd;
    let slots = [];
    if (fido2) {
      const r = parseFido2Slots(envelope, pkEnd, envelope.length - tail - TAG_LEN);
      slots = r.slots;
      prefixLen = r.end;
    }
    const ctEnd = envelope.length - tail;
    return {
      signed,
      fido2,
      slots,
      kdf,
      salt: envelope.slice(16, 32),
      nonce: envelope.slice(32, 56),
      header: envelope.slice(0, HEADER_LEN),
      prefix: envelope.slice(0, prefixLen),
      signerPk: signed ? envelope.slice(HEADER_LEN, HEADER_LEN + PK_LEN) : null,
      ciphertext: envelope.slice(prefixLen, ctEnd),
      signature: signed ? envelope.slice(ctEnd) : null,
    };
  }

  const AUTH_FAIL_MSG = 'Autenticazione fallita: passphrase errata, chiavetta errata o busta manomessa';

  /**
   * Apre la DEK con la funzione PRF del chiamante. Ogni errore di unwrap e' un E_AUTH generico (non rivela quale
   * fattore sia sbagliato); gli errori sollevati dalla funzione PRF (annullamento, nessuna chiavetta, ...) passano invariati.
   */
  async function unwrapDek(e, pwKey, prf) {
    const offered = e.slots.map((sl) => ({ rpId: sl.rpId, credId: sl.credId.slice(), prfInput: sl.prfInput.slice() }));
    const res = await prf(offered);
    if (!res || !(res.credId instanceof Uint8Array) || !(res.prfOut instanceof Uint8Array) || res.prfOut.length !== FIDO2.PRF_OUT_LEN) {
      fail('E_AUTH', AUTH_FAIL_MSG);
    }
    const slot = e.slots.find((sl) => sl.credId.length === res.credId.length && sodium.memcmp(sl.credId, res.credId) &&
      (res.rpId === undefined || res.rpId === sl.rpId));
    if (!slot) fail('E_AUTH', AUTH_FAIL_MSG);
    const sk = slotKey(pwKey, res.prfOut, e.salt, slot.rpIdBytes, slot.credId);
    try {
      const dek = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, slot.wrappedDek, e.header, slot.wrapNonce, sk);
      return { dek, credId: slot.credId.slice(), rpId: slot.rpId };
    } catch (err) {
      return fail('E_AUTH', AUTH_FAIL_MSG);
    } finally {
      sodium.memzero(sk);
    }
  }

  /**
   * @param {Uint8Array} envelope
   * @param {string|Uint8Array} passphrase
   * @param {{expectedSigner?: Uint8Array, requireSignature?: boolean,
   *          prf?: (slots: {rpId:string, credId:Uint8Array, prfInput:Uint8Array}[]) => Promise<{credId:Uint8Array, prfOut:Uint8Array, rpId?:string}>}} [opts]
   *   prf: obbligatoria per le buste FIDO2 (flag bit 1); chiamata DOPO parsing, firma, policy e KDF.
   * @returns {Promise<{payload:Uint8Array, meta:object, signed:boolean, signerPk:(Uint8Array|null), fido2:boolean, credId:(Uint8Array|null), kdf:object, legacyPassphrase:boolean}>}
   *   legacyPassphrase: aperta solo con la passphrase non normalizzata (KI-26)
   */
  async function decrypt(envelope, passphrase, opts) {
    need();
    opts = opts || {};
    checkPassphrase(passphrase);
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

    if (e.fido2 && typeof opts.prf !== 'function') {
      fail('E_FIDO2_REQUIRED', 'Questa busta richiede la YubiKey (secondo fattore FIDO2)');
    }

    // (d) KDF + (FIDO2: unwrap della DEK) + AEAD; passphrase normalizzata, poi (al massimo una volta) grezza
    const prf = e.fido2 ? Pass.oncePrf(opts.prf) : null;
    const { value: { plain, credUsed }, legacy } = await Pass.openWithPassphrase(passphrase, async (pass) => {
      const pwKey = await deriveKey(pass, e.salt, e.kdf);
      let key = pwKey;
      let cred = null;
      try {
        if (e.fido2) {
          const un = await unwrapDek(e, pwKey, prf);
          key = un.dek;
          cred = un.credId;
        }
        try {
          return { plain: sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, e.ciphertext, e.prefix, e.nonce, key), credUsed: cred };
        } catch (err) {
          return fail('E_AUTH', e.fido2 ? AUTH_FAIL_MSG : 'Autenticazione fallita: passphrase errata o busta manomessa');
        }
      } finally {
        sodium.memzero(pwKey);
        if (key !== pwKey) sodium.memzero(key);
      }
    }, isAuthError);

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
      fido2: e.fido2,
      credId: credUsed,
      legacyPassphrase: legacy,
    };
  }

  return {
    ready, encrypt, decrypt, parse, setKdfProvider, hkdfSha256, hmacSha256,
    fingerprint,
    toB64url, fromB64url, toHex, fromHex,
    profiles: PROFILES, limits: LIMITS,
    constants: Object.freeze({ HEADER_LEN, PK_LEN, SIG_LEN, TAG_LEN, DEFAULT_MIN_PAD, MIN_PAD_FLOOR, FLAG_SIGNED, FLAG_FIDO2 }),
    fido2Limits: FIDO2,
    NXS3Error,
  };
});
