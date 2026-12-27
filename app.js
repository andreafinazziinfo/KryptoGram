/**
 * KryptoGram // Sovereign Cryptographic Terminal & Phonetic Studio
 * Core Client Application (JavaScript ES6+)
 * 
 * Features:
 * - Phonetic Transliteration Engine (Italiano <-> Glifi KryptoGram)
 * - Keyed alphabet permutation (sostituzione monoalfabetica: OFFUSCAMENTO VISIVO, non cifratura)
 * - Tactile Virtual Glyph Keyboard
 * - Vault NXS3 (web/nxs3.js): Argon2id + XChaCha20-Poly1305; firme Ed25519 solo VERIFICATE (mai create nel browser)
 *   (docs/spec-nxs3.md).
 * - KRG4 (web/krg4.js, docs/spec-krg4.md, anteprima): SOLA apertura e verifica. La firma ibrida ML-DSA-87 + ECDSA P-384
 *   si verifica (ML-DSA con web/vendor/noble-pq.min.js, ECDSA con WebCrypto) prima della KDF; il browser non firma e non
 *   cifra in KRG4. Le buste per destinatari a chiave pubblica (flag RECIPIENTS) si aprono solo con la CLI.
 * - Argon2id in un Web Worker (web/kdf-worker.js, web/kdf-client.js): l'interfaccia non si blocca.
 * - YubiKey / FIDO2 (docs/spec-nxs3-fido2.md): decifratura di buste con secondo fattore via WebAuthn PRF
 *   e registrazione di una credenziale per questo sito (la cifratura con YubiKey e' solo CLI).
 * - Etichette di robustezza della firma (web/siglabels.js): solo stato in sola verifica.
 * - Padding a bucket & Base64url
 * - Web Audio API Synthesizer Feedback
 * - Canonical Hex Dump & Byte Inspector
 * - CycleLab Financial Showcase Presets
 */

(() => {
  'use strict';

  /* ==========================================================================
     1. TAVOLA FONETICA UFFICIALE KRYPTOGRAM (Kryptós + Grámma)
     ========================================================================== */
  const VOWEL_MAP = {
    'a': '⊕', 'e': '≋', 'i': '∿', 'o': '⊙', 'u': '∪',
    'à': '⊕', 'è': '≋', 'é': '≋', 'ì': '∿', 'ò': '⊙', 'ù': '∪'
  };

  const CONSONANT_MAP = {
    'b': '⊓', 'c': '⌁', 'd': '∆', 'f': 'ƒ', 'g': '⅁',
    'h': '⊥', 'j': '⌇', 'k': '⌁', 'l': '⌯', 'm': '⋔',
    'n': '⋒', 'p': '⌐', 'q': '⌁∪', 'r': '⌿', 's': '≈',
    't': '⊥', 'v': '⌿', 'w': '∪∪', 'x': '⌁≈', 'y': '∿', 'z': '↑'
  };

  const DIGRAPH_MAP = {
    'ch': '⌁', 'gh': '⅁', 'gn': '⅁⋒', 'gl': '⌯∿', 'gli': '⌯∿',
    'sc': '≈⌁', 'sci': '≈∿', 'ce': '⌁≋', 'ci': '⌁∿',
    'ge': '⅁≋', 'gi': '⅁∿', 'qu': '⌁∪'
  };

  const PUNCTUATION_MAP = {
    '.': '∴', ',': ',', ';': ';', ':': ':', '!': '!', '?': '?',
    '-': '-', '(': '(', ')': ')', '[': '⟦', ']': '⟧',
    '>=': '≥', '<=': '≤', '=>': '⇒', '%': '%'
  };

  const REVERSE_GLYPH_MAP = {
    '⊕': 'a', '∧': 'a', '≋': 'e', '∿': 'i', '⊙': 'o', '∪': 'u',
    '⊓': 'b', '⌁': 'c', '∆': 'd', 'ƒ': 'f', '⅁': 'g', '⊥': 't',
    '⌇': 'j', '⌯': 'l', '⋔': 'm', '⋒': 'n', '⌐': 'p', '⌿': 'r',
    '≈': 's', '↑': 'z', '∴': '.', '⇒': ' allora ', '≥': ' >= ', '≤': ' <= '
  };

  /* ==========================================================================
     1.1 ALFABETO CON CHIAVE (permutazione dei glifi: offuscamento visivo, NON cifratura)
     ========================================================================== */
  const DYNAMIC_GLYPH_POOL = [
    '⊕', '≋', '∿', '⊙', '∪', '⊓', '⌁', '∆', 'ƒ', '⅁',
    '⊥', '⌇', '⌯', '⋔', '⋒', '⌐', '⌿', '≈', '↑', '⌖',
    '⊞', '◊', '∇', '⋐', '⋑', '⨁'
  ];
  const BASE_ALPHABET_CHARS = 'abcdefghijklmnopqrstuvwxyz'.split('');
  const dynamicAlphabetCache = new Map();

  async function deriveDynamicAlphabet(seedKey) {
    if (!seedKey) return null;
    if (dynamicAlphabetCache.has(seedKey)) {
      return dynamicAlphabetCache.get(seedKey);
    }
    const glyphs = [...DYNAMIC_GLYPH_POOL];
    const enc = new TextEncoder();
    const saltKey = await crypto.subtle.importKey(
      'raw',
      enc.encode('KRYPTEX_DYNAMIC_ALPHABET_V2_SALT'),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const h = new Uint8Array(await crypto.subtle.sign('HMAC', saltKey, enc.encode(seedKey)));

    for (let i = glyphs.length - 1; i > 0; i--) {
      const buf = new Uint8Array(h.length + 1);
      buf.set(h, 0);
      buf[h.length] = i;
      const subHashBuffer = await crypto.subtle.digest('SHA-256', buf);
      const dv = new DataView(subHashBuffer);
      const val = dv.getUint32(0, false);
      const j = val % (i + 1);
      const tmp = glyphs[i];
      glyphs[i] = glyphs[j];
      glyphs[j] = tmp;
    }

    const fwd = {};
    BASE_ALPHABET_CHARS.forEach((c, idx) => {
      fwd[c] = glyphs[idx];
    });
    // Accenti base
    [['à', 'a'], ['è', 'e'], ['é', 'e'], ['ì', 'i'], ['ò', 'o'], ['ù', 'u']].forEach(([acc, base]) => {
      fwd[acc] = fwd[base];
    });

    const rev = {};
    BASE_ALPHABET_CHARS.forEach((c, idx) => {
      rev[glyphs[idx]] = c;
    });

    const result = { fwd, rev };
    dynamicAlphabetCache.set(seedKey, result);
    return result;
  }

  /* ==========================================================================
     2. WEB AUDIO SYNTHESIZER (Cyber Acoustic Feedback)
     ========================================================================== */
  class CyberAudio {
    constructor() {
      this.ctx = null;
      this.enabled = true;
    }

    init() {
      if (!this.ctx && (window.AudioContext || window.webkitAudioContext)) {
        this.ctx = new (window.AudioContext || window.webkitAudioContext)();
      }
      if (this.ctx && this.ctx.state === 'suspended') {
        this.ctx.resume();
      }
    }

    playClick(freq = 800, duration = 0.03, type = 'sine') {
      if (!this.enabled) return;
      try {
        this.init();
        if (!this.ctx) return;
        const osc = this.ctx.createOscillator();
        const gain = this.ctx.createGain();
        osc.type = type;
        osc.frequency.setValueAtTime(freq, this.ctx.currentTime);
        osc.frequency.exponentialRampToValueAtTime(120, this.ctx.currentTime + duration);

        gain.gain.setValueAtTime(0.06, this.ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, this.ctx.currentTime + duration);

        osc.connect(gain);
        gain.connect(this.ctx.destination);
        osc.start();
        osc.stop(this.ctx.currentTime + duration);
      } catch (e) {
        // Fallback silenzioso
      }
    }

    playGlyphTone(glyph) {
      if (!this.enabled) return;
      const charCode = glyph.charCodeAt(0);
      const freq = 300 + (charCode % 600);
      this.playClick(freq, 0.08, 'triangle');
    }

    playSuccess() {
      if (!this.enabled) return;
      try {
        this.init();
        if (!this.ctx) return;
        const now = this.ctx.currentTime;
        [523.25, 659.25, 783.99, 1046.50].forEach((f, idx) => {
          const osc = this.ctx.createOscillator();
          const gain = this.ctx.createGain();
          osc.type = 'sine';
          osc.frequency.setValueAtTime(f, now + idx * 0.06);
          gain.gain.setValueAtTime(0.08, now + idx * 0.06);
          gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.06 + 0.12);
          osc.connect(gain);
          gain.connect(this.ctx.destination);
          osc.start(now + idx * 0.06);
          osc.stop(now + idx * 0.06 + 0.12);
        });
      } catch (e) {}
    }

    playError() {
      if (!this.enabled) return;
      try {
        this.init();
        if (!this.ctx) return;
        const now = this.ctx.currentTime;
        const osc = this.ctx.createOscillator();
        const gain = this.ctx.createGain();
        osc.type = 'sawtooth';
        osc.frequency.setValueAtTime(150, now);
        osc.frequency.linearRampToValueAtTime(80, now + 0.25);
        gain.gain.setValueAtTime(0.1, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 0.25);
        osc.connect(gain);
        gain.connect(this.ctx.destination);
        osc.start(now);
        osc.stop(now + 0.25);
      } catch (e) {}
    }
  }

  const audio = new CyberAudio();

  /* ==========================================================================
     3. MOTORE DI TRASLITTERAZIONE FONETICA KRYPTOGRAM
     ========================================================================== */
  function transliterateItalianToGlifi(text, wrapBlocks = true, dynamicTable = null) {
    if (!text) return { result: '', breakdown: [] };
    const clean = text.normalize('NFC');
    const output = [];
    const breakdown = [];
    const n = clean.length;
    let i = 0;

    // Se alfabeto con chiave attivo (sostituzione monoalfabetica: solo offuscamento)
    if (dynamicTable && dynamicTable.fwd) {
      while (i < n) {
        const char = clean[i];

        if (/\d/.test(char)) {
          let numStart = i;
          while (i < n && /[\d\.,]/.test(clean[i])) {
            i++;
          }
          const numStr = clean.slice(numStart, i);
          const glyphToken = `⟪${numStr}⟫`;
          output.push(glyphToken);
          breakdown.push({ orig: numStr, glyph: glyphToken });
          continue;
        }

        if (clean.slice(i, i + 2) === '=>') {
          output.push('⇒');
          breakdown.push({ orig: '=>', glyph: '⇒' });
          i += 2;
          continue;
        }
        if (clean.slice(i, i + 2) === '>=') {
          output.push('≥');
          breakdown.push({ orig: '>=', glyph: '≥' });
          i += 2;
          continue;
        }
        if (clean.slice(i, i + 2) === '<=') {
          output.push('≤');
          breakdown.push({ orig: '<=', glyph: '≤' });
          i += 2;
          continue;
        }

        if (/\s/.test(char)) {
          output.push(char);
          i++;
          continue;
        }

        if (PUNCTUATION_MAP[char]) {
          const pGlyph = PUNCTUATION_MAP[char];
          output.push(pGlyph);
          breakdown.push({ orig: char, glyph: pGlyph });
          i++;
          continue;
        }

        const lower = char.toLowerCase();
        if (dynamicTable.fwd[lower]) {
          const g = dynamicTable.fwd[lower];
          output.push(g);
          breakdown.push({ orig: char, glyph: g });
        } else {
          output.push(char);
          breakdown.push({ orig: char, glyph: char });
        }

        i++;
      }
    } else {
      // Modalità canonica standard
      while (i < n) {
        const char = clean[i];

        // Gestione numeri (es: 18, 18:30, 30%)
        if (/\d/.test(char)) {
          let numStart = i;
          while (i < n && /[\d\.,]/.test(clean[i])) {
            i++;
          }
          const numStr = clean.slice(numStart, i);
          const glyphToken = `⟪${numStr}⟫`;
          output.push(glyphToken);
          breakdown.push({ orig: numStr, glyph: glyphToken });
          continue;
        }

        // Operatori speciali
        if (clean.slice(i, i + 2) === '=>') {
          output.push('⇒');
          breakdown.push({ orig: '=>', glyph: '⇒' });
          i += 2;
          continue;
        }
        if (clean.slice(i, i + 2) === '>=') {
          output.push('≥');
          breakdown.push({ orig: '>=', glyph: '≥' });
          i += 2;
          continue;
        }
        if (clean.slice(i, i + 2) === '<=') {
          output.push('≤');
          breakdown.push({ orig: '<=', glyph: '≤' });
          i += 2;
          continue;
        }

        // Spaziature
        if (/\s/.test(char)) {
          output.push(char);
          i++;
          continue;
        }

        // Punteggiatura mappata
        if (PUNCTUATION_MAP[char]) {
          const pGlyph = PUNCTUATION_MAP[char];
          output.push(pGlyph);
          breakdown.push({ orig: char, glyph: pGlyph });
          i++;
          continue;
        }

        // Digrammi fonetici (priorità lunghezza 3 e 2)
        const sub3 = clean.slice(i, i + 3).toLowerCase();
        const sub2 = clean.slice(i, i + 2).toLowerCase();

        if (sub3.length === 3 && DIGRAPH_MAP[sub3]) {
          output.push(DIGRAPH_MAP[sub3]);
          breakdown.push({ orig: clean.slice(i, i + 3), glyph: DIGRAPH_MAP[sub3] });
          i += 3;
          continue;
        }

        if (sub2.length === 2 && DIGRAPH_MAP[sub2]) {
          output.push(DIGRAPH_MAP[sub2]);
          breakdown.push({ orig: clean.slice(i, i + 2), glyph: DIGRAPH_MAP[sub2] });
          i += 2;
          continue;
        }

        // Singolo fonema
        const lower = char.toLowerCase();
        if (VOWEL_MAP[lower]) {
          // Se lettera A maiuscola iniziale di parola, usa variante '∧'
          let g = VOWEL_MAP[lower];
          if (char === 'A' && (i === 0 || /[\s\t\n⟦]/.test(clean[i - 1]))) {
            g = '∧';
          }
          output.push(g);
          breakdown.push({ orig: char, glyph: g });
        } else if (CONSONANT_MAP[lower]) {
          const g = CONSONANT_MAP[lower];
          output.push(g);
          breakdown.push({ orig: char, glyph: g });
        } else {
          output.push(char);
          breakdown.push({ orig: char, glyph: char });
        }

        i++;
      }
    }

    let result = output.join('');
    if (wrapBlocks && result.length > 0 && !result.startsWith('⟦')) {
      if (result.endsWith('∴')) {
        result = `⟦${result.slice(0, -1).trim()}⟧∴`;
      } else {
        result = `⟦${result.trim()}⟧`;
      }
    }

    return { result, breakdown };
  }

  function transliterateGlifiToItalian(glifiText, dynamicTable = null) {
    if (!glifiText) return '';
    const output = [];
    const n = glifiText.length;
    let i = 0;

    const revMap = (dynamicTable && dynamicTable.rev) ? dynamicTable.rev : REVERSE_GLYPH_MAP;

    while (i < n) {
      const char = glifiText[i];

      // Blocco numerico ⟪...⟫
      if (char === '⟪') {
        const end = glifiText.indexOf('⟫', i);
        if (end !== -1) {
          output.push(glifiText.slice(i + 1, end));
          i = end + 1;
          continue;
        }
      }

      // Delimitatori di busta
      if (char === '⟦' || char === '⟧') {
        i++;
        continue;
      }

      // Mappatura inversa
      if (revMap[char]) {
        output.push(revMap[char]);
      } else {
        output.push(char);
      }

      i++;
    }

    return output.join('').replace(/\s+/g, ' ').trim();
  }

  function validateGlifiSyntax(text) {
    const stack = [];
    for (let idx = 0; idx < text.length; idx++) {
      const c = text[idx];
      if (c === '⟦' || c === '⟪') {
        stack.push(c);
      } else if (c === '⟧') {
        if (!stack.length || stack[stack.length - 1] !== '⟦') return false;
        stack.pop();
      } else if (c === '⟫') {
        if (!stack.length || stack[stack.length - 1] !== '⟪') return false;
        stack.pop();
      }
    }
    return stack.length === 0;
  }

  function calculateShannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    const freqs = {};
    for (const c of str) {
      freqs[c] = (freqs[c] || 0) + 1;
    }
    let entropy = 0;
    const len = str.length;
    for (const count of Object.values(freqs)) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  /* ==========================================================================
     4. CRITTOGRAFIA CLIENT-SIDE: NXS3 (vedi docs/spec-nxs3.md e web/nxs3.js)
     Passphrase -> Argon2id -> XChaCha20-Poly1305; firme solo VERIFICATE (Ed25519 legacy in NXS3).
     KRG4 (web/krg4.js): solo apertura e verifica. Se il motore NXS3 non e' caricato, il Vault si rifiuta di operare.
     ========================================================================== */
  const NXS3 = window.NXS3 || null;
  const KRG4 = window.KRG4 || null;
  const textEnc = new TextEncoder();
  const textDec = new TextDecoder('utf-8', { fatal: true });

  const MiB = (kib) => `${Math.round(kib / 1024)} MiB`;

  function startsWithAscii(bytes, str) {
    if (bytes.length < str.length) return false;
    for (let i = 0; i < str.length; i++) if (bytes[i] !== str.charCodeAt(i)) return false;
    return true;
  }

  async function nxs3Encrypt(text, passphrase, opts) {
    await NXS3.ready();
    const res = await NXS3.encrypt(textEnc.encode(text), passphrase, opts);
    return {
      envelopeBytes: res.envelope,
      b64url: res.b64url,
      kdf: res.info.kdf,
      profile: res.info.profile,
      hasOrig: typeof res.info.meta.orig === 'string',
      paddedLength: res.info.paddedLength,
      payloadLength: res.info.payloadLength,
      paddingLength: res.info.paddingLength,
    };
  }

  async function nxs3Decrypt(envelopeBytes, passphrase, policy) {
    await NXS3.ready();
    // Magic dei formati LEGACY (solo riconoscimento per un errore chiaro): NXS2 e NEXA1.
    if (startsWithAscii(envelopeBytes, 'NXS2') || startsWithAscii(envelopeBytes, 'NEXA1')) {
      throw new Error('Formato legacy (NXS2/NEXA1) non supportato dal Web Terminal: il vecchio formato web non era compatibile con Python. Usa la CLI Python per la migrazione.');
    }
    const res = await NXS3.decrypt(envelopeBytes, passphrase, policy);
    let text;
    try {
      text = textDec.decode(res.payload);
    } catch (e) {
      throw new Error('Il payload decifrato non è testo UTF-8 valido');
    }
    return {
      text,
      recoveredOriginal: typeof res.meta.orig === 'string' ? res.meta.orig : null,
      signed: res.signed,
      signerPk: res.signerPk,
      meta: res.meta,
      kdf: res.kdf,
      fido2: !!res.fido2,
      credId: res.credId || null,
      legacyPassphrase: !!res.legacyPassphrase,
    };
  }

  /** Decifra una busta KRG4 (sola apertura): restituisce i byte, i metadati e lo stato della firma. */
  async function krg4Decrypt(envelopeBytes, passphrase, policy) {
    await KRG4.ready();
    return KRG4.decrypt(envelopeBytes, passphrase, policy);
  }

  const formatBytes = (n) => {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB (${n} B)`;
    return `${(n / (1024 * 1024)).toFixed(2)} MiB (${n} B)`;
  };

  /** Legge un File in un Uint8Array (File.arrayBuffer se disponibile, altrimenti FileReader). Massimo 512 MiB. */
  function readFileBytes(file) {
    const max = KRG4 ? KRG4.maxInput : 512 * 1024 * 1024;
    if (file.size > max) {
      return Promise.reject(new Error(`File troppo grande per il browser (${formatBytes(file.size)}; massimo 512 MiB): usa la CLI.`));
    }
    if (typeof file.arrayBuffer === 'function') return file.arrayBuffer().then((b) => new Uint8Array(b));
    return new Promise((resolve, reject) => {
      const fr = new FileReader();
      fr.onload = () => resolve(new Uint8Array(fr.result));
      fr.onerror = () => reject(new Error('Lettura del file non riuscita.'));
      fr.readAsArrayBuffer(file);
    });
  }

  /* ==========================================================================
     4.1 WEBAUTHN / YUBIKEY (PRF): docs/spec-nxs3-fido2.md
     Il Web Terminal DECIFRA buste FIDO2 e registra credenziali; non cifra mai con YubiKey (solo CLI).
     ========================================================================== */
  class Fido2UiError extends Error {
    constructor(code, message) {
      super(message);
      this.name = 'Fido2UiError';
      this.code = code;
    }
  }

  const getRpId = () => (window.location && window.location.hostname) || '';
  const isIpHost = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':');
  const bytesEqual = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const asBytes = (x) => Uint8Array.from(ArrayBuffer.isView(x) ? new Uint8Array(x.buffer, x.byteOffset, x.byteLength) : new Uint8Array(x));
  const randomBytes = (n) => { const b = new Uint8Array(n); window.crypto.getRandomValues(b); return b; };
  const WEBAUTHN_TIMEOUT_MS = 120000;

  /** Controlla contesto sicuro e API WebAuthn; solleva Fido2UiError con messaggio italiano chiaro. */
  function assertWebAuthnAvailable() {
    const host = getRpId();
    if (!window.isSecureContext || !host) {
      throw new Fido2UiError('insecure', 'WebAuthn (YubiKey) richiede un contesto sicuro: apri la pagina da https:// oppure da http://localhost (non da file://). L\'rp_id della credenziale è il nome host della pagina.');
    }
    if (isIpHost(host)) {
      throw new Fido2UiError('insecure', `WebAuthn non accetta un indirizzo IP (${host}) come rp_id: usa un nome host, ad esempio http://localhost.`);
    }
    if (!navigator.credentials || typeof navigator.credentials.get !== 'function' || typeof window.PublicKeyCredential === 'undefined') {
      throw new Fido2UiError('unsupported', 'Questo browser non supporta WebAuthn (navigator.credentials): usa una versione recente di Chrome o Edge (Windows 11) o Chrome su Android.');
    }
    return host;
  }

  function mapWebAuthnError(err, host) {
    if (err instanceof Fido2UiError) return err;
    const name = err && err.name;
    if (name === 'NotAllowedError') {
      return new Fido2UiError('cancelled', 'Operazione annullata o scaduta: PIN o tocco della chiavetta non completati, oppure la chiavetta collegata non contiene una credenziale di questa busta.');
    }
    if (name === 'SecurityError') {
      return new Fido2UiError('insecure', `Il browser rifiuta l'rp_id "${host}": WebAuthn richiede https oppure http://localhost e un nome host valido (non un indirizzo IP).`);
    }
    if (name === 'NotSupportedError') {
      return new Fido2UiError('unsupported', 'La chiavetta o il browser non supportano gli algoritmi o le estensioni richieste (serve una YubiKey 5 con PRF/hmac-secret).');
    }
    if (name === 'InvalidStateError') {
      return new Fido2UiError('state', 'La chiavetta risulta già registrata per questo sito o è in uno stato non valido.');
    }
    if (name === 'AbortError') {
      return new Fido2UiError('cancelled', 'Operazione interrotta.');
    }
    return new Fido2UiError('error', `Errore WebAuthn${name ? ' (' + name + ')' : ''}: ${(err && err.message) || err}`);
  }

  const PRF_UNSUPPORTED_MSG = 'Il browser o la chiavetta non supportano l\'estensione PRF (hmac-secret): servono Chrome/Edge recenti (116 o successivi) e una YubiKey 5 con firmware recente. Su Windows 11 il PIN della chiavetta deve essere impostato.';

  /**
   * Fornitore PRF reale (WebAuthn) per NXS3.decrypt(..., { prf }). Considera SOLO gli slot con rp_id === hostname.
   * @param {(text:string)=>void} [onStage] aggiornamento testo di stato
   */
  function createWebAuthnPrf(onStage) {
    return async function webauthnPrf(slots) {
      const host = assertWebAuthnAvailable();
      const mine = slots.filter((sl) => sl.rpId === host);
      if (mine.length === 0) {
        const others = [...new Set(slots.map((sl) => sl.rpId))].join(', ');
        throw new Fido2UiError('no-slot', `Questa busta non ha nessuno slot YubiKey per questo sito (${host}); gli slot sono per: ${others}. Una credenziale funziona solo con il dominio con cui è stata creata: registra una credenziale per questo sito con "Registra YubiKey per questo sito" e fai aggiungere lo slot con la CLI, oppure apri questa pagina dal dominio degli slot.`);
      }
      if (onStage) onStage('Collega la YubiKey (USB o NFC), inserisci il PIN e tocca la chiavetta...');
      const evalByCredential = {};
      for (const sl of mine) evalByCredential[NXS3.toB64url(sl.credId)] = { first: sl.prfInput };
      let assertion;
      try {
        assertion = await navigator.credentials.get({
          publicKey: {
            challenge: randomBytes(32),
            rpId: host,
            allowCredentials: mine.map((sl) => ({ type: 'public-key', id: sl.credId })),
            userVerification: 'required',
            timeout: WEBAUTHN_TIMEOUT_MS,
            extensions: { prf: { evalByCredential } },
          },
        });
      } catch (err) {
        throw mapWebAuthnError(err, host);
      }
      if (!assertion) throw new Fido2UiError('cancelled', 'Operazione annullata.');
      let ext = {};
      try { ext = assertion.getClientExtensionResults() || {}; } catch (e) { ext = {}; }
      const first = ext.prf && ext.prf.results && ext.prf.results.first;
      if (!first) throw new Fido2UiError('prf-unsupported', PRF_UNSUPPORTED_MSG);
      const prfOut = asBytes(first);
      if (prfOut.length !== 32) throw new Fido2UiError('prf-unsupported', PRF_UNSUPPORTED_MSG);
      const raw = asBytes(assertion.rawId);
      const slot = mine.find((sl) => bytesEqual(sl.credId, raw));
      if (!slot) throw new Fido2UiError('wrong-credential', 'La chiavetta ha risposto con una credenziale che non appartiene a questa busta.');
      return { credId: slot.credId, rpId: slot.rpId, prfOut };
    };
  }

  /** Registra una credenziale non discoverable con PRF per questo sito. Restituisce il descrittore (non segreto). */
  async function enrollCredential(name) {
    const host = assertWebAuthnAvailable();
    if (typeof navigator.credentials.create !== 'function') {
      throw new Fido2UiError('unsupported', 'Questo browser non supporta la creazione di credenziali WebAuthn.');
    }
    let cred;
    try {
      cred = await navigator.credentials.create({
        publicKey: {
          rp: { id: host, name: 'KryptoGram' },
          user: { id: randomBytes(16), name, displayName: name },
          challenge: randomBytes(32),
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }],
          authenticatorSelection: { residentKey: 'discouraged', requireResidentKey: false, userVerification: 'required' },
          attestation: 'none',
          timeout: WEBAUTHN_TIMEOUT_MS,
          extensions: { prf: {} },
        },
      });
    } catch (err) {
      throw mapWebAuthnError(err, host);
    }
    if (!cred) throw new Fido2UiError('cancelled', 'Operazione annullata.');
    let ext = {};
    try { ext = cred.getClientExtensionResults() || {}; } catch (e) { ext = {}; }
    if (!(ext.prf && ext.prf.enabled === true)) throw new Fido2UiError('prf-unsupported', PRF_UNSUPPORTED_MSG);
    return {
      version: 1,
      name,
      rp_id: host,
      cred_id: NXS3.toB64url(asBytes(cred.rawId)),
      created: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    };
  }

  /* ==========================================================================
     4.2 ARGON2ID IN WEB WORKER (web/kdf-worker.js) e ETICHETTE DI FIRMA (web/siglabels.js)
     ========================================================================== */
  const SigLabels = window.SigLabels || {
    describeSignature: () => ({ level: 'amber', cls: 'badge-amber', text: 'etichette di firma non caricate (web/siglabels.js)' }),
  };

  function setupKdfWorker(onNote) {
    if (!NXS3 || !window.KdfClient) return null;
    const client = window.KdfClient.createKdfClient({
      workerFactory: typeof window.Worker === 'function' ? () => new window.Worker('web/kdf-worker.js') : null,
      mainKdf: (password, salt, kdf) => window.hashwasm.argon2id({
        password, salt, parallelism: kdf.p, iterations: kdf.t, memorySize: kdf.m, hashLength: 32, outputType: 'binary',
      }),
      onNote,
    });
    NXS3.setKdfProvider(client.derive);
    if (KRG4) KRG4.setKdfProvider(client.derive);
    return client;
  }

  /* ==========================================================================
     5. GENERATORE CANONICAL HEX DUMP
     ========================================================================== */
  function generateHexDump(bytes, maxBytes = 256) {
    const lines = [];
    const len = Math.min(bytes.length, maxBytes);

    for (let offset = 0; offset < len; offset += 16) {
      const chunk = bytes.slice(offset, offset + 16);
      const offsetHex = offset.toString(16).padStart(8, '0');
      
      let hexParts = [];
      let asciiParts = [];

      for (let i = 0; i < 16; i++) {
        if (i < chunk.length) {
          const b = chunk[i];
          hexParts.push(b.toString(16).padStart(2, '0'));
          asciiParts.push((b >= 32 && b <= 126) ? String.fromCharCode(b) : '.');
        } else {
          hexParts.push('  ');
          asciiParts.push(' ');
        }
        if (i === 7) hexParts.push(' ');
      }

      lines.push(`${offsetHex}  ${hexParts.join(' ')}  |${asciiParts.join('')}|`);
    }

    if (bytes.length > maxBytes) {
      lines.push(`... [Troncato: ${bytes.length - maxBytes} byte ulteriori nel payload]`);
    }

    return lines.join('\n');
  }

  /* ==========================================================================
     6. INIZIALIZZAZIONE UI E CONTROLLER
     ========================================================================== */
  document.addEventListener('DOMContentLoaded', () => {
    // Elementi DOM
    const navTabs = document.querySelectorAll('.nav-tab');
    const tabPanes = document.querySelectorAll('.tab-pane');

    const inputText = document.getElementById('inputText');
    const outputGlyphs = document.getElementById('outputGlyphs');
    const inputTextCount = document.getElementById('inputTextCount');
    const outputGlyphCount = document.getElementById('outputGlyphCount');
    const syntaxStatus = document.getElementById('syntaxStatus');
    const entropyMetric = document.getElementById('entropyMetric');
    const phoneticBreakdown = document.getElementById('phoneticBreakdown');
    const wrapBlocksCheck = document.getElementById('wrapBlocksCheck');
    const swapDirectionBtn = document.getElementById('swapDirectionBtn');
    const swapLabel = document.getElementById('swapLabel');
    const clearInputBtn = document.getElementById('clearInputBtn');
    const copyInputBtn = document.getElementById('copyInputBtn');
    const copyGlyphsBtn = document.getElementById('copyGlyphsBtn');
    const sendToVaultBtn = document.getElementById('sendToVaultBtn');
    const downloadGlyphsBtn = document.getElementById('downloadGlyphsBtn');

    // Selettore Permutazione Dinamica Keyed
    const alphabetModeSelect = document.getElementById('alphabetModeSelect');
    const alphabetKeyWrapper = document.getElementById('alphabetKeyWrapper');
    const alphabetKeyInput = document.getElementById('alphabetKeyInput');
    const transliterateBtn = document.getElementById('transliterateBtn');

    // Audio toggle
    const soundToggleBtn = document.getElementById('soundToggleBtn');
    const soundStatusText = document.getElementById('soundStatusText');

    // Keyboard
    const glyphKeys = document.querySelectorAll('.glyph-key');
    const keyboardBuffer = document.getElementById('keyboardBuffer');
    const clearBufferBtn = document.getElementById('clearBufferBtn');
    const insertBufferToEditorBtn = document.getElementById('insertBufferToEditorBtn');

    // Vault
    const vaultPassphrase = document.getElementById('vaultPassphrase');
    const togglePassEye = document.getElementById('togglePassEye');
    const passStrengthBar = document.getElementById('passStrengthBar');
    const passStrengthHint = document.getElementById('passStrengthHint');
    const vaultPaddingSelect = document.getElementById('vaultPaddingSelect');
    const vaultEnvelopeOutput = document.getElementById('vaultEnvelopeOutput');
    const envelopeByteCount = document.getElementById('envelopeByteCount');
    const vaultStatusMessage = document.getElementById('vaultStatusMessage');
    const encryptActionBtn = document.getElementById('encryptActionBtn');
    const decryptActionBtn = document.getElementById('decryptActionBtn');
    const copyEnvelopeBtn = document.getElementById('copyEnvelopeBtn');
    const tamperTestBtn = document.getElementById('tamperTestBtn');
    const inspectEnvelopeBtn = document.getElementById('inspectEnvelopeBtn');

    // Vault NXS3 Controls
    const vaultKdfProfileSelect = document.getElementById('vaultKdfProfileSelect');
    const vaultLosslessCheck = document.getElementById('vaultLosslessCheck');
    const expectedSignerInput = document.getElementById('expectedSignerInput');
    const requireSigCheck = document.getElementById('requireSigCheck');
    const expectedSignerFile = document.getElementById('expectedSignerFile');

    // KRG4: apertura da file, risultato e ispettore
    const vaultFileInput = document.getElementById('vaultFileInput');
    const vaultFileInfo = document.getElementById('vaultFileInfo');
    const vaultFileClearBtn = document.getElementById('vaultFileClearBtn');
    const krg4Result = document.getElementById('krg4Result');
    const krg4ResultTitle = document.getElementById('krg4ResultTitle');
    const krg4ResultRows = document.getElementById('krg4ResultRows');
    const krg4DownloadBtn = document.getElementById('krg4DownloadBtn');
    const krg4DownloadNote = document.getElementById('krg4DownloadNote');
    const krg4Legend = document.getElementById('krg4Legend');
    const krg4Layout = document.getElementById('krg4Layout');
    const krg4LayoutRows = document.getElementById('krg4LayoutRows');
    const inspectFileInput = document.getElementById('inspectFileInput');
    const inspectMessage = document.getElementById('inspectMessage');

    // FIDO2 / YubiKey + nota KDF
    const fido2EnrollBtn = document.getElementById('fido2EnrollBtn');
    const fido2NameInput = document.getElementById('fido2NameInput');
    const fido2Status = document.getElementById('fido2Status');
    const fido2RpIdLabel = document.getElementById('fido2RpIdLabel');
    const fido2DescriptorBox = document.getElementById('fido2DescriptorBox');
    const fido2DescriptorOutput = document.getElementById('fido2DescriptorOutput');
    const fido2DownloadBtn = document.getElementById('fido2DownloadBtn');
    const fido2CopyBtn = document.getElementById('fido2CopyBtn');
    const kdfNote = document.getElementById('kdfNote');

    // CycleLab Tactical Buttons
    const clFreezeMatassaBtn = document.getElementById('clFreezeMatassaBtn');
    const clOrderBtn = document.getElementById('clOrderBtn');
    const clMobileHudBtn = document.getElementById('clMobileHudBtn');

    // Inspector
    const hexDumpViewer = document.getElementById('hexDumpViewer');
    const inspTotalSize = document.getElementById('inspTotalSize');
    const inspPayloadSize = document.getElementById('inspPayloadSize');
    const inspPaddingSize = document.getElementById('inspPaddingSize');
    const inspTagStatus = document.getElementById('inspTagStatus');

    // Preset
    const showcaseLoadBtns = document.querySelectorAll('.showcase-load-btn');
    const sampleChips = document.querySelectorAll('.chip');
    const quickPresetBtn = document.getElementById('quickPresetBtn');
    const launchCycleLabDemoBtn = document.getElementById('launchCycleLabDemoBtn');

    let currentDirection = 'ITA_TO_GLIFI'; // o 'GLIFI_TO_ITA'
    let currentEnvelopeBytes = null;
    let keyboardBufferText = '';

    // Preset Data
    const PRESETS = {
      andrea: "Andrea conferma l'appuntamento per domani alle 18:30. Portare i documenti cifrati.",
      cyclelab: "Se il rendimento annuale è ≥ 8%, allora aumenta la posizione del 10%.",
      security: "Ricordati di ruotare le passphrase ogni 3 mesi e di conservare le chiavi offline.",
      matassa: "Matassa Core: Ciclo Dominante 42.5 giorni. Pivot non-repainting confermato. Confine IP Frozen."
    };

    // Tab Navigation
    function switchTab(tabId) {
      audio.playClick(600, 0.04);
      navTabs.forEach(t => t.classList.toggle('active', t.dataset.tab === tabId));
      tabPanes.forEach(p => p.classList.toggle('active', p.id === `section-${tabId}`));
    }

    navTabs.forEach(tab => {
      tab.addEventListener('click', () => switchTab(tab.dataset.tab));
    });

    // Sound Toggle
    soundToggleBtn.addEventListener('click', () => {
      audio.enabled = !audio.enabled;
      soundStatusText.textContent = audio.enabled ? 'ON' : 'OFF';
      soundToggleBtn.classList.toggle('muted', !audio.enabled);
      if (audio.enabled) audio.playClick(880, 0.05);
    });

    // Aggiornamento Live della Traslitterazione
    async function updateTransliteration() {
      const raw = inputText.value;
      inputTextCount.textContent = `${raw.length} caratteri`;

      // Determina dialetto dinamico se selezionato
      let dynamicTable = null;
      if (alphabetModeSelect && alphabetModeSelect.value === 'dynamic') {
        const seed = (alphabetKeyInput && alphabetKeyInput.value) || '';
        if (seed) {
          try {
            dynamicTable = await deriveDynamicAlphabet(seed);
          } catch (e) {
            console.warn('Errore derivazione alfabeto dinamico:', e);
          }
        }
      }

      if (currentDirection === 'ITA_TO_GLIFI') {
        const wrap = wrapBlocksCheck.checked;
        const { result, breakdown } = transliterateItalianToGlifi(raw, wrap, dynamicTable);
        outputGlyphs.value = result;
        outputGlyphCount.textContent = `${result.length} glifi`;

        const isValid = validateGlifiSyntax(result);
        syntaxStatus.textContent = isValid ? 'VALIDA' : 'ATTENZIONE BLOCCHI';
        syntaxStatus.className = isValid ? 'text-emerald' : 'text-rose';

        const entropy = calculateShannonEntropy(result);
        entropyMetric.textContent = `${entropy.toFixed(2)} bit`;

        // Render Breakdown
        renderPhoneticBreakdown(breakdown);
      } else {
        const italianDecoded = transliterateGlifiToItalian(raw, dynamicTable);
        outputGlyphs.value = italianDecoded;
        outputGlyphCount.textContent = `${italianDecoded.length} caratteri`;
        syntaxStatus.textContent = 'DECODIFICATO';
        syntaxStatus.className = 'text-cyan';
        setBreakdownHint(`Decodifica inversa attiva da glifi a testo naturale (${dynamicTable ? 'alfabeto con chiave' : 'canonico standard'}).`);
      }
    }

    function setBreakdownHint(text) {
      phoneticBreakdown.textContent = '';
      const hint = document.createElement('div');
      hint.className = 'empty-hint';
      hint.textContent = text;
      phoneticBreakdown.appendChild(hint);
    }

    function renderPhoneticBreakdown(breakdown) {
      if (!breakdown || breakdown.length === 0) {
        setBreakdownHint("Digita del testo sopra per visualizzare l'albero di scomposizione fonetica.");
        return;
      }

      phoneticBreakdown.textContent = '';
      breakdown.slice(0, 30).forEach(tok => {
        const div = document.createElement('div');
        div.className = 'phoneme-token';
        // testo utente: SOLO textContent (nessun innerHTML)
        const glyphSpan = document.createElement('span');
        glyphSpan.className = 'token-glyph';
        glyphSpan.textContent = tok.glyph;
        const origSpan = document.createElement('span');
        origSpan.className = 'token-orig';
        origSpan.textContent = tok.orig;
        div.append(glyphSpan, origSpan);
        div.addEventListener('click', () => audio.playGlyphTone(tok.glyph));
        phoneticBreakdown.appendChild(div);
      });

      if (breakdown.length > 30) {
        const more = document.createElement('div');
        more.className = 'empty-hint';
        more.textContent = `+ altri ${breakdown.length - 30} fonemi...`;
        phoneticBreakdown.appendChild(more);
      }
    }

    inputText.addEventListener('input', () => {
      audio.playClick(450, 0.015);
      updateTransliteration();
    });

    wrapBlocksCheck.addEventListener('change', () => {
      audio.playClick(500, 0.02);
      updateTransliteration();
    });

    if (alphabetModeSelect) {
      alphabetModeSelect.addEventListener('change', () => {
        audio.playClick(600, 0.03);
        const isDynamic = alphabetModeSelect.value === 'dynamic';
        if (alphabetKeyWrapper) {
          alphabetKeyWrapper.style.display = isDynamic ? 'block' : 'none';
        }
        if (isDynamic && alphabetKeyInput) {
          alphabetKeyInput.focus();
        }
        updateTransliteration();
      });
    }

    if (alphabetKeyInput) {
      alphabetKeyInput.addEventListener('input', () => {
        audio.playClick(480, 0.015);
        updateTransliteration();
      });
    }

    if (transliterateBtn) {
      transliterateBtn.addEventListener('click', () => {
        audio.playClick(700, 0.04);
        updateTransliteration();
      });
    }

    // Inversione Direzione
    swapDirectionBtn.addEventListener('click', () => {
      audio.playClick(750, 0.05);
      if (currentDirection === 'ITA_TO_GLIFI') {
        currentDirection = 'GLIFI_TO_ITA';
        swapLabel.textContent = 'GLIFI → ITA';
        inputText.placeholder = "Incolla o digita glifi KryptoGram (es: '⟦∧⋒∆⌿≋⊕⟧')...";
      } else {
        currentDirection = 'ITA_TO_GLIFI';
        swapLabel.textContent = 'ITA → GLIFI';
        inputText.placeholder = "Digita o incolla testo in italiano...";
      }
      // Scambio testi correnti
      const prevOut = outputGlyphs.value;
      inputText.value = prevOut;
      updateTransliteration();
    });

    clearInputBtn.addEventListener('click', () => {
      audio.playClick(300, 0.03);
      inputText.value = '';
      outputGlyphs.value = '';
      updateTransliteration();
    });

    // Copia e Download
    copyInputBtn.addEventListener('click', async () => {
      audio.playClick(900, 0.04);
      await navigator.clipboard.writeText(inputText.value);
      copyInputBtn.textContent = 'Copiato! ✓';
      setTimeout(() => copyInputBtn.textContent = 'Copia Testo', 1500);
    });

    copyGlyphsBtn.addEventListener('click', async () => {
      audio.playClick(900, 0.04);
      await navigator.clipboard.writeText(outputGlyphs.value);
      copyGlyphsBtn.textContent = '✓';
      setTimeout(() => copyGlyphsBtn.textContent = '📋', 1500);
    });

    sendToVaultBtn.addEventListener('click', () => {
      audio.playClick(700, 0.04);
      switchTab('vault');
    });

    downloadGlyphsBtn.addEventListener('click', () => {
      audio.playClick(850, 0.05);
      const blob = new Blob([outputGlyphs.value], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `kryptogram_${Date.now()}.kg2`;
      a.click();
      URL.revokeObjectURL(url);
    });

    // Tastiera Virtuale Glifi
    glyphKeys.forEach(key => {
      key.addEventListener('click', () => {
        const glyph = key.dataset.glyph;
        audio.playGlyphTone(glyph);
        keyboardBufferText += glyph;
        keyboardBuffer.textContent = keyboardBufferText || '⟦ ⟧';

        // Animazione pulsazione tasto
        key.classList.add('pulse');
        setTimeout(() => key.classList.remove('pulse'), 150);
      });
    });

    clearBufferBtn.addEventListener('click', () => {
      audio.playClick(350, 0.03);
      keyboardBufferText = '';
      keyboardBuffer.textContent = '⟦ ⟧';
    });

    insertBufferToEditorBtn.addEventListener('click', () => {
      audio.playClick(700, 0.04);
      if (keyboardBufferText) {
        inputText.value += (inputText.value ? ' ' : '') + keyboardBufferText;
        updateTransliteration();
        switchTab('studio');
      }
    });

    // Passphrase Strength Meter
    vaultPassphrase.addEventListener('input', () => {
      const pass = vaultPassphrase.value;
      let score = 0;
      if (pass.length >= 8) score += 25;
      if (pass.length >= 14) score += 25;
      if (/[A-Z]/.test(pass) && /[a-z]/.test(pass)) score += 20;
      if (/\d/.test(pass)) score += 15;
      if (/[^A-Za-z0-9]/.test(pass)) score += 15;

      passStrengthBar.style.width = `${score}%`;
      if (score < 40) {
        passStrengthBar.style.backgroundColor = 'var(--accent-rose)';
        passStrengthHint.textContent = 'Forza: Debole (Aggiungi lunghezza o simboli)';
      } else if (score < 75) {
        passStrengthBar.style.backgroundColor = 'var(--accent-amber)';
        passStrengthHint.textContent = 'Forza: Media (aggiungi lunghezza: Argon2id rallenta ma non salva passphrase deboli)';
      } else {
        passStrengthBar.style.backgroundColor = 'var(--accent-emerald)';
        passStrengthHint.textContent = 'Forza: Alta (preferisci comunque una passphrase lunga di più parole)';
      }
    });

    togglePassEye.addEventListener('click', () => {
      const isPass = vaultPassphrase.type === 'password';
      vaultPassphrase.type = isPass ? 'text' : 'password';
      togglePassEye.textContent = isPass ? '🔒' : '👁️';
    });

    // ---- Helper UI (nessun innerHTML con dati utente) ----
    function setStatus(cls, ...parts) {
      vaultStatusMessage.textContent = '';
      parts.forEach(p => vaultStatusMessage.append(p));
      vaultStatusMessage.className = `envelope-status ${cls}`;
    }

    function makeBadge(cls, text) {
      const b = document.createElement('span');
      b.className = `badge ${cls} sig-badge`;
      b.textContent = text;
      return b;
    }

    function setButton(btn, icon, label, busy) {
      btn.textContent = '';
      const i = document.createElement('span');
      i.className = busy ? 'status-dot' : 'btn-icon';
      if (!busy) i.textContent = icon;
      const l = document.createElement('span');
      l.textContent = (busy ? ' ' : '') + label;
      btn.append(i, l);
    }

    const nextPaint = () => new Promise(r => setTimeout(r, 50));

    // Argon2id in Web Worker: se il worker non parte, nota VISIBILE e KDF sul thread principale
    const kdfClient = setupKdfWorker((text) => {
      if (kdfNote) { kdfNote.textContent = text; kdfNote.hidden = false; }
    });
    if (kdfClient) kdfClient.start();

    const kdfWhere = () => (kdfClient && kdfClient.mode === 'worker' ? ' in un Web Worker (la pagina resta reattiva)' : ' nel thread principale (la pagina può restare ferma)');

    /** Mostra stato + secondi trascorsi finche' non viene fermato. Restituisce la funzione di stop. */
    function startProgress(getText) {
      const t0 = Date.now();
      const render = () => setStatus('text-amber', document.createTextNode(`${getText()}... ${Math.floor((Date.now() - t0) / 1000)} s`));
      render();
      const id = setInterval(render, 500);
      return () => clearInterval(id);
    }
    const toHexStr = (b) => NXS3.toHex(b);

    function describeKdfWork(kdf) {
      return `Argon2id ${MiB(kdf.m)}, t=${kdf.t}, p=${kdf.p}`;
    }

    function explainError(err) {
      if (err && err.name === 'RangeError' && /memory|allocation/i.test(err.message || '')) {
        return 'Memoria insufficiente per il profilo KDF scelto: prova il profilo "mobile".';
      }
      return err && err.message ? err.message : String(err);
    }

    /** Firmatario atteso dal campo (hex, incollato o caricato da file): NXS3 = Ed25519 32 byte, KRG4 = chiave composita 2690 byte. */
    function parseExpectedSigner(kind) {
      const raw = (expectedSignerInput.value || '').replace(/[\s:]/g, '');
      if (!raw) return null;
      if (kind === 'krg4') {
        if (/^[0-9a-fA-F]{64}$/.test(raw)) {
          throw new Error('Questa è una busta KRG4: serve la chiave pubblica composita ML-DSA-87 + ECDSA P-384 (5380 caratteri esadecimali, oppure un file .pqpk), non una chiave Ed25519 da 64 caratteri.');
        }
        return KRG4.parseSignerKey(raw);
      }
      if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
        throw new Error('Firmatario atteso non valido: servono 64 caratteri esadecimali (chiave pubblica Ed25519, 32 byte). Per le buste KRG4 serve la chiave composita (.pqpk).');
      }
      return NXS3.fromHex(raw);
    }

    // ---- Busta da file (KRG4/NXS3 binari) ----
    let loadedFile = null; // { name, bytes }
    let lastKrg4 = null; // { data, meta } dell'ultima decifratura KRG4 (per il download)

    function setFileInfo(text) { if (vaultFileInfo) vaultFileInfo.textContent = text; }

    function clearLoadedFile() {
      loadedFile = null;
      if (vaultFileInput) vaultFileInput.value = '';
      if (vaultFileClearBtn) vaultFileClearBtn.hidden = true;
      setFileInfo('Nessun file selezionato: si usa il testo Base64url nel box a destra. Il file è letto per intero in memoria (massimo 512 MiB); per file più grandi usa la CLI.');
    }

    if (vaultFileInput) {
      vaultFileInput.addEventListener('change', async () => {
        const f = vaultFileInput.files && vaultFileInput.files[0];
        if (!f) { clearLoadedFile(); return; }
        setFileInfo('Lettura del file in corso...');
        try {
          const bytes = await readFileBytes(f);
          loadedFile = { name: f.name, bytes };
          if (vaultFileClearBtn) vaultFileClearBtn.hidden = false;
          const fmt = KRG4 && KRG4.isKrg4(bytes) ? 'KRG4' : (startsWithAscii(bytes, 'NXS3') ? 'NXS3' : 'formato non riconosciuto');
          setFileInfo(`File caricato: ${KRG4 ? KRG4.displayName(f.name, 80) : f.name} • ${formatBytes(bytes.length)} • ${fmt}. Inserisci la passphrase e premi "Decifra Busta".`);
        } catch (err) {
          clearLoadedFile();
          setFileInfo(explainError(err));
        }
      });
    }
    if (vaultFileClearBtn) vaultFileClearBtn.addEventListener('click', () => { audio.playClick(500, 0.03); clearLoadedFile(); });

    if (expectedSignerFile) {
      expectedSignerFile.addEventListener('change', async () => {
        const f = expectedSignerFile.files && expectedSignerFile.files[0];
        if (!f) return;
        try {
          if (f.size > 65536) throw new Error('File chiave troppo grande (massimo 64 KiB): serve un file .pqpk.');
          const bytes = await readFileBytes(f);
          const key = KRG4 ? KRG4.parseSignerKey(bytes) : null;
          if (key) {
            expectedSignerInput.value = KRG4.toHex(key);
          } else {
            expectedSignerInput.value = textDec.decode(bytes).replace(/\s+/g, '');
          }
          setStatus('text-emerald', document.createTextNode(`Chiave pubblica del firmatario caricata da file: impronta SHA3-256 ${key ? KRG4.fingerprint(key) : ''}`));
        } catch (err) {
          expectedSignerFile.value = '';
          setStatus('text-rose', document.createTextNode(`Rifiutato: ${explainError(err)}`));
        }
      });
    }

    // Operazione Cifratura Envelope (NXS3)
    encryptActionBtn.addEventListener('click', async () => {
      const pass = vaultPassphrase.value;
      if (!NXS3) {
        audio.playError();
        setStatus('text-rose', document.createTextNode('Motore NXS3 non caricato (web/nxs3.js o librerie in web/vendor mancanti): cifratura disabilitata.'));
        return;
      }
      if (!pass || pass.length < 8) {
        audio.playError();
        setStatus('text-rose', document.createTextNode('Errore: inserisci una passphrase (minimo 8 caratteri).'));
        vaultPassphrase.focus();
        return;
      }

      // Seleziona il testo da cifrare (priorità ai glifi generati nello Studio)
      const dataToEncrypt = outputGlyphs.value || inputText.value || 'Testo di default KryptoGram';
      const minPad = parseInt(vaultPaddingSelect.value, 10);
      const profile = vaultKdfProfileSelect ? vaultKdfProfileSelect.value : 'desktop';
      const lossless = vaultLosslessCheck ? vaultLosslessCheck.checked : false;
      const originalText = inputText.value.trim();

      encryptActionBtn.disabled = true;
      setButton(encryptActionBtn, '', 'Derivazione chiave...', true);

      let stopProgress = () => {};
      try {
        const prof = NXS3.profiles[profile];
        stopProgress = startProgress(() => `Derivazione chiave in corso (${describeKdfWork(prof)})${kdfWhere()}`);
        await nextPaint();

        const opts = { profile, minPad };
        if (lossless && originalText) opts.orig = originalText;

        const result = await nxs3Encrypt(dataToEncrypt, pass, opts);
        stopProgress();
        currentEnvelopeBytes = result.envelopeBytes;

        vaultEnvelopeOutput.value = result.b64url;
        envelopeByteCount.textContent = `${result.envelopeBytes.length} byte`;
        const sigText = 'non firmata (le firme si creano solo con la CLI)';
        setStatus('text-emerald', document.createTextNode(
          `✓ Cifratura NXS3 completata: ${result.envelopeBytes.length} B • ${describeKdfWork(result.kdf)} • bucket ${result.paddedLength} B • testo originale: ${result.hasOrig ? 'incluso' : 'no'} • ${sigText}`
        ));

        updateInspector(result);
        audio.playSuccess();
      } catch (err) {
        audio.playError();
        stopProgress();
        setStatus('text-rose', document.createTextNode(`Errore cifratura: ${explainError(err)}`));
      } finally {
        stopProgress();
        encryptActionBtn.disabled = false;
        setButton(encryptActionBtn, '🔒', 'Cifra e Genera Busta (NXS3)', false);
      }
    });

    // ---- KRG4: presentazione del risultato (solo textContent: nessun innerHTML con dati dell'utente) ----
    function addRow(container, key, value) {
      const row = document.createElement('div');
      row.className = 'krg4-row';
      const k = document.createElement('span');
      k.className = 'krg4-k';
      k.textContent = key;
      const v = document.createElement('span');
      v.className = 'krg4-v';
      if (value instanceof Node) v.append(value); else v.textContent = String(value);
      row.append(k, v);
      container.append(row);
    }

    const groupHex = (h) => h.match(/.{1,8}/g).join(' ');

    function describeFlags(flags) {
      const names = [];
      if (flags & 0x01) names.push('firmata');
      if (flags & 0x02) names.push('FIDO2');
      return names.length ? names.join(', ') : 'nessuno';
    }

    function renderKrg4Result(dec, expectedMatched) {
      const meta = dec.meta;
      lastKrg4 = { data: dec.data, meta };
      krg4ResultRows.textContent = '';
      const shownName = KRG4.displayName(meta.name || '', 120);
      addRow(krg4ResultRows, 'Nome nel file', meta.name !== undefined ? shownName : '(nessun nome salvato nella busta)');
      addRow(krg4ResultRows, 'Dimensione', formatBytes(meta.size));
      if (Number.isInteger(meta.ts)) {
        const dt = new Date(meta.ts * 1000);
        addRow(krg4ResultRows, 'Data di cifratura', Number.isFinite(dt.getTime()) && Math.abs(meta.ts) < 8.64e12 ? dt.toISOString() : String(meta.ts));
      }
      addRow(krg4ResultRows, 'Derivazione chiave', describeKdfWork(dec.kdf));
      addRow(krg4ResultRows, 'Blocchi', `${formatBytes(dec.chunkSize)} per blocco (secretstream XChaCha20-Poly1305, ordine e fine del flusso autenticati)`);
      if (meta.p) addRow(krg4ResultRows, 'Profilo', meta.p);
      let lab;
      let fpGrouped = null;
      if (dec.signed) {
        fpGrouped = groupHex(KRG4.fingerprint(dec.signerPk));
        lab = SigLabels.describeSignature({ scheme: 'hybrid-mldsa87-p384', signerVerified: !!expectedMatched, fingerprint: fpGrouped });
        addRow(krg4ResultRows, 'Firma', makeBadge(lab.cls, lab.text));
        addRow(krg4ResultRows, 'Impronta firmatario (SHA3-256)', fpGrouped);
      } else {
        lab = SigLabels.describeSignature({ scheme: 'none' });
        addRow(krg4ResultRows, 'Firma', makeBadge(lab.cls, lab.text));
      }
      if (dec.fido2) addRow(krg4ResultRows, 'YubiKey', `secondo fattore verificato (credenziale ${NXS3 ? NXS3.toB64url(dec.credId).slice(0, 12) : ''}…)`);
      krg4ResultTitle.textContent = 'Busta KRG4 decifrata (anteprima del formato)';
      const safe = KRG4.safeFileName(meta.name);
      krg4DownloadBtn.dataset.fileName = safe || 'decifrato.bin';
      krg4DownloadNote.textContent = safe
        ? `Il file sarà salvato come "${KRG4.displayName(safe, 80)}".`
        : (meta.name !== undefined ? 'Il nome originale non è utilizzabile in sicurezza: il file sarà salvato come "decifrato.bin".' : 'Nessun nome nella busta: il file sarà salvato come "decifrato.bin".');
      krg4Result.hidden = false;
      return { lab, fpGrouped };
    }

    if (krg4DownloadBtn) {
      krg4DownloadBtn.addEventListener('click', () => {
        audio.playClick(850, 0.05);
        if (!lastKrg4) return;
        const blob = new Blob([lastKrg4.data], { type: 'application/octet-stream' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = krg4DownloadBtn.dataset.fileName || 'decifrato.bin';
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
      });
    }

    // Operazione Decifratura Envelope (NXS3 e KRG4: formato riconosciuto dal magic)
    decryptActionBtn.addEventListener('click', async () => {
      const pass = vaultPassphrase.value;
      const rawInput = vaultEnvelopeOutput.value.trim();

      if (!NXS3 && !KRG4) {
        audio.playError();
        setStatus('text-rose', document.createTextNode('Motore NXS3 non caricato: decifratura disabilitata.'));
        return;
      }
      if (!pass) {
        audio.playError();
        setStatus('text-rose', document.createTextNode('Errore: inserisci la passphrase per decifrare.'));
        vaultPassphrase.focus();
        return;
      }
      if (!rawInput && !loadedFile) {
        audio.playError();
        setStatus('text-rose', document.createTextNode('Errore: nessuna busta nel box e nessun file selezionato.'));
        return;
      }

      decryptActionBtn.disabled = true;
      setButton(decryptActionBtn, '', 'Verifica e decifratura...', true);
      krg4Result.hidden = true;
      lastKrg4 = null;

      let stopProgress = () => {};
      try {
        let envelopeBytes;
        if (loadedFile) {
          envelopeBytes = loadedFile.bytes;
        } else {
          if (!NXS3) throw new Error('Motore NXS3 non caricato (web/nxs3.js): impossibile leggere il testo Base64url.');
          try {
            envelopeBytes = NXS3.fromB64url(rawInput.replace(/\s+/g, ''));
          } catch (e) {
            throw new Error('Il contenuto del box non è una busta Base64url valida.');
          }
        }
        const isKrg4 = !!(KRG4 && KRG4.isKrg4(envelopeBytes));
        if (!isKrg4 && !NXS3) throw new Error('Motore NXS3 non caricato: decifratura disabilitata.');
        const expectedSigner = parseExpectedSigner(isKrg4 ? 'krg4' : 'nxs3');
        const policy = {};
        if (expectedSigner) policy.expectedSigner = expectedSigner;
        if (requireSigCheck && requireSigCheck.checked) policy.requireSignature = true;

        let stage = `Verifica busta e derivazione chiave (Argon2id) in corso${kdfWhere()}`;
        stopProgress = startProgress(() => stage);
        policy.prf = createWebAuthnPrf((text) => { stage = text; });
        await nextPaint();

        if (isKrg4) {
          policy.onProgress = (p) => {
            if (p.stage === 'verify') stage = 'Verifica della firma ibrida ML-DSA-87 + ECDSA P-384 (prima della derivazione della chiave)';
            else if (p.stage === 'kdf') stage = `Derivazione chiave (Argon2id) in corso${kdfWhere()}`;
            else if (p.stage === 'decrypt') stage = `Decifratura dei blocchi: ${p.done} di ${p.total}`;
          };
          const dec = await krg4Decrypt(envelopeBytes, pass, policy);
          stopProgress();
          const { lab, fpGrouped } = renderKrg4Result(dec, !!expectedSigner);
          let shown = null;
          if (dec.data.length <= 1024 * 1024) {
            try {
              const t = textDec.decode(dec.data);
              if (!t.includes('\u0000')) shown = t;
            } catch (e) { shown = null; }
          }
          if (shown !== null && typeof dec.meta.orig === 'string') {
            vaultEnvelopeOutput.value = `[RIPRISTINO LOSSLESS ORTOGRAFIA ORIGINALE]:\n${dec.meta.orig}\n\n[PAYLOAD GLIFI DECIFRATO]:\n${shown}`;
            envelopeByteCount.textContent = `${dec.meta.orig.length} car. (originali)`;
          } else if (shown !== null) {
            vaultEnvelopeOutput.value = shown;
            envelopeByteCount.textContent = `${shown.length} caratteri (decifrati)`;
          } else {
            vaultEnvelopeOutput.value = `[contenuto di ${dec.data.length} byte, non mostrato come testo: usa "Scarica file decifrato"]`;
            envelopeByteCount.textContent = `${dec.data.length} byte (decifrati)`;
          }
          const parts = [document.createTextNode('✓ Busta KRG4 decifrata: integrità autenticata (secretstream XChaCha20-Poly1305, blocco finale verificato).')];
          if (dec.fido2) parts.push(makeBadge('badge-emerald', 'Secondo fattore YubiKey verificato'));
          parts.push(makeBadge(lab.cls, lab.text));
          if (dec.legacyPassphrase) parts.push(makeBadge('badge-amber', window.KryptoPassphrase.LEGACY_NOTICE));
          if (dec.signed) {
            const pk = document.createElement('div');
            pk.className = 'mono-small';
            pk.textContent = `Impronta SHA3-256 della chiave pubblica composita: ${fpGrouped}`;
            parts.push(pk);
          }
          setStatus('text-emerald', ...parts);
          audio.playSuccess();
          return;
        }

        const dec = await nxs3Decrypt(envelopeBytes, pass, policy);
        stopProgress();

        if (dec.recoveredOriginal) {
          vaultEnvelopeOutput.value = `[RIPRISTINO LOSSLESS ORTOGRAFIA ORIGINALE]:\n${dec.recoveredOriginal}\n\n[PAYLOAD GLIFI DECIFRATO]:\n${dec.text}`;
          envelopeByteCount.textContent = `${dec.recoveredOriginal.length} car. (originali)`;
        } else {
          vaultEnvelopeOutput.value = dec.text;
          envelopeByteCount.textContent = `${dec.text.length} caratteri (decifrati)`;
        }

        const parts = [document.createTextNode('✓ Busta NXS3 decifrata: integrità autenticata (XChaCha20-Poly1305).')];
        if (dec.fido2) {
          parts.push(makeBadge('badge-emerald', `Secondo fattore YubiKey verificato (credenziale ${NXS3.toB64url(dec.credId).slice(0, 12)}…)`));
        }
        if (dec.legacyPassphrase) parts.push(makeBadge('badge-amber', window.KryptoPassphrase.LEGACY_NOTICE));
        if (dec.signed) {
          const fp = NXS3.fingerprint(dec.signerPk);
          // Ed25519: mai rifiutata, sempre ambra (avviso NSA dic. 2026). signerVerified = firmatario atteso coincidente
          // (la firma e' gia' stata verificata e il confronto e' a tempo costante in NXS3.decrypt).
          const lab = SigLabels.describeSignature({ scheme: 'ed25519', signerVerified: !!expectedSigner, fingerprint: fp });
          parts.push(makeBadge(lab.cls, lab.text));
          const pk = document.createElement('div');
          pk.className = 'mono-small';
          pk.textContent = `Chiave pubblica firmatario: ${toHexStr(dec.signerPk)}`;
          parts.push(pk);
        } else {
          const lab = SigLabels.describeSignature({ scheme: 'none' });
          parts.push(makeBadge(lab.cls, lab.text));
        }
        setStatus('text-emerald', ...parts);
        audio.playSuccess();
      } catch (err) {
        stopProgress();
        audio.playError();
        const prefix = err instanceof Fido2UiError ? 'YubiKey' : 'Rifiutato';
        setStatus('text-rose', document.createTextNode(`${prefix}: ${explainError(err)}`));
      } finally {
        stopProgress();
        decryptActionBtn.disabled = false;
        setButton(decryptActionBtn, '🔓', 'Decifra Busta (NXS3 / KRG4)', false);
      }
    });

    // ---- YubiKey / FIDO2: registrazione credenziale per questo sito ----
    function setFidoStatus(cls, text) {
      if (!fido2Status) return;
      fido2Status.textContent = text;
      fido2Status.className = `fido-status ${cls}`;
    }

    if (fido2RpIdLabel) {
      const host = getRpId();
      fido2RpIdLabel.textContent = `rp_id di questo sito: ${host || '(nessuno: pagina aperta da file://)'}`;
    }

    if (fido2EnrollBtn) {
      fido2EnrollBtn.addEventListener('click', async () => {
        audio.playClick(800, 0.04);
        const name = ((fido2NameInput && fido2NameInput.value) || '').trim();
        if (!name || name.length > 64) {
          setFidoStatus('text-rose', 'Inserisci un nome per la credenziale (1-64 caratteri).');
          return;
        }
        fido2EnrollBtn.disabled = true;
        fido2DescriptorBox.hidden = true;
        setFidoStatus('text-amber', 'Collega la YubiKey (USB o NFC), inserisci il PIN e tocca la chiavetta quando richiesto...');
        try {
          const desc = await enrollCredential(name);
          fido2DescriptorOutput.value = JSON.stringify(desc, null, 2) + '\n';
          fido2DescriptorBox.hidden = false;
          setFidoStatus('text-emerald', `✓ Credenziale "${desc.name}" registrata per ${desc.rp_id} (PRF abilitato). Salva il descrittore: serve alla CLI per aggiungere lo slot di questo sito alle buste. Non contiene segreti.`);
          audio.playSuccess();
        } catch (err) {
          audio.playError();
          setFidoStatus('text-rose', explainError(err));
        } finally {
          fido2EnrollBtn.disabled = false;
        }
      });
    }

    if (fido2DownloadBtn) {
      fido2DownloadBtn.addEventListener('click', () => {
        audio.playClick(850, 0.05);
        if (!fido2DescriptorOutput.value) return;
        let safe = 'credenziale';
        try { safe = JSON.parse(fido2DescriptorOutput.value).name.replace(/[^A-Za-z0-9_.-]+/g, '_') || safe; } catch (e) { /* nome di default */ }
        const blob = new Blob([fido2DescriptorOutput.value], { type: 'application/json;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `kryptogram-fido2-${safe}.json`;
        a.click();
        URL.revokeObjectURL(url);
      });
    }

    if (fido2CopyBtn) {
      fido2CopyBtn.addEventListener('click', async () => {
        audio.playClick(900, 0.04);
        try {
          await navigator.clipboard.writeText(fido2DescriptorOutput.value);
          fido2CopyBtn.textContent = 'Copiato ✓';
        } catch (e) {
          fido2CopyBtn.textContent = 'Copia non riuscita';
        }
        setTimeout(() => { fido2CopyBtn.textContent = 'Copia'; }, 1500);
      });
    }

    // Test di Manomissione (Chaos & Resilience Test - Pilastro 6)
    tamperTestBtn.addEventListener('click', () => {
      audio.playClick(300, 0.05);
      if (loadedFile) {
        // File aperto da disco: si altera un bit in memoria (il file su disco non cambia)
        const t = Math.floor(loadedFile.bytes.length / 2);
        loadedFile.bytes[t] ^= 0x01;
        const strong = document.createElement('strong');
        strong.textContent = `Bit manomesso nel byte ${t} del file in memoria!`;
        setStatus('text-rose', strong, document.createTextNode(' Clicca ora "Decifra Busta": la firma o il tag di autenticazione rifiuteranno la busta.'));
        audio.playClick(200, 0.1, 'sawtooth');
        return;
      }
      const currentB64 = vaultEnvelopeOutput.value.trim();
      if (!NXS3 || !currentB64 || currentB64.startsWith('⟦') || currentB64.startsWith('[')) {
        setStatus('text-amber', document.createTextNode('Cifra prima un messaggio per poter testare la manomissione del pacchetto.'));
        return;
      }

      try {
        const bytes = NXS3.fromB64url(currentB64.replace(/\s+/g, ''));
        // Altera un singolo bit a metà della busta
        const targetByte = Math.floor(bytes.length / 2);
        bytes[targetByte] ^= 0x01; // flip 1 bit

        vaultEnvelopeOutput.value = NXS3.toB64url(bytes);
        const strong = document.createElement('strong');
        strong.textContent = `Bit manomesso nel byte ${targetByte}!`;
        setStatus('text-rose', strong, document.createTextNode(' Clicca ora "Decifra Busta": la firma o il tag Poly1305 rifiuteranno il pacchetto.'));
        audio.playClick(200, 0.1, 'sawtooth');
      } catch (e) {
        setStatus('text-rose', document.createTextNode('Errore durante la manipolazione del pacchetto.'));
      }
    });

    const nxs3Legend = document.querySelector('.byte-legend');

    function setInspectorMode(mode) {
      if (nxs3Legend) nxs3Legend.hidden = mode === 'krg4';
      if (krg4Legend) krg4Legend.hidden = mode !== 'krg4';
      if (krg4Layout) krg4Layout.hidden = mode !== 'krg4';
    }

    function setInspectNote(text, cls) {
      if (!inspectMessage) return;
      inspectMessage.textContent = text;
      inspectMessage.className = `sign-note ${cls || ''}`.trim();
    }

    /** Ispezione di una busta KRG4: SOLO struttura (nessuna chiave, nessuna decifratura, nessuna verifica di firma). */
    async function inspectKrg4(bytes) {
      setInspectorMode('krg4');
      hexDumpViewer.textContent = generateHexDump(bytes, 320);
      inspTotalSize.textContent = `${bytes.length} Byte`;
      krg4LayoutRows.textContent = '';
      let info;
      try {
        info = KRG4.parse(bytes);
      } catch (err) {
        inspPayloadSize.textContent = 'n/d';
        inspPaddingSize.textContent = 'n/d';
        inspTagStatus.textContent = 'STRUTTURA NON VALIDA';
        inspTagStatus.className = 's-val text-rose';
        setInspectNote(`Busta KRG4 non valida: ${explainError(err)}`, 'text-rose');
        const e = document.createElement('div');
        e.className = 'krg4-row';
        e.textContent = explainError(err);
        krg4LayoutRows.append(e);
        return;
      }
      await KRG4.ready();
      const R = (name, off, len, val) => addRow(krg4LayoutRows, name, `+${off} • ${len} B • ${val}`);
      R('Magic, versione, flag', 0, 6, `KRG4 • versione 4 • flag 0x${info.flags.toString(16).padStart(2, '0')} (${describeFlags(info.flags)})`);
      R('Suite', 6, 2, '0x0001 (Argon2id, HKDF-SHA-512, secretstream XChaCha20-Poly1305)');
      R('KDF', 8, 10, `Argon2id • m=${info.kdf.m} KiB (${MiB(info.kdf.m)}) • t=${info.kdf.t} • p=${info.kdf.p}`);
      R('Salt', 18, 32, groupHex(KRG4.toHex(info.salt)));
      R('chunk_size', 50, 4, `${info.chunkSize} B`);
      R('ext_len', 54, 4, `${info.extLen} B di estensioni TLV`);
      if (info.tlvs.length === 0) addRow(krg4LayoutRows, 'Estensioni TLV', 'nessuna');
      for (const t of info.tlvs) {
        let detail = '';
        if (t.name === 'FIDO2_SLOTS') {
          detail = `${info.slots.length} slot: ${info.slots.map((sl) => KRG4.displayName(sl.rpId, 60)).join(', ')}`;
        } else if (t.name === 'SIGNER') {
          detail = `chiave pubblica composita (suite 0x02: ML-DSA-87 2592 B + P-384 97 B) • SHA3-256 ${groupHex(KRG4.fingerprint(info.signerPk))}`;
        } else if (t.name === 'KEY_COMMIT') {
          detail = `impegno sulla chiave ${groupHex(KRG4.toHex(info.keyCommit))}, controllato solo alla decifratura`;
        }
        R(`TLV 0x${t.type.toString(16).padStart(4, '0')} ${t.name}`, t.offset, 6 + t.length, `valore ${t.length} B${detail ? ' • ' + detail : ''} (autenticato e firmato)`);
      }
      R('ss_header (secretstream)', info.prefix0Len, 24, groupHex(KRG4.toHex(info.ssHeader)));
      R('Blocchi cifrati', info.cipherStart, info.cipherLen, `${info.nChunks} blocchi da al più ${info.chunkSize + 17} B (dati + 17 B di tag); l'ultimo ha tag FINAL`);
      if (info.signed) R('Firma ibrida', info.signatureStart, 4723, 'ML-DSA-87 (4627 B) || ECDSA P-384 r||s (96 B); verificata solo alla decifratura');
      inspPayloadSize.textContent = `${info.plainLen} Byte (meta + dati + padding, cifrati)`;
      inspPaddingSize.textContent = 'non visibile senza chiave';
      inspTagStatus.textContent = 'NON VERIFICATA (serve la decifratura)';
      inspTagStatus.className = 's-val text-amber';
      if (info.keyCommit === null) {
        setInspectNote("Busta KRG4 senza impegno sulla chiave (anteprima precedente): qui non si apre. Recuperala con la CLI (decrypt --allow-uncommitted) e ricifrala.", 'text-amber');
        return;
      }
      setInspectNote('Solo struttura: nessuna chiave, nessuna decifratura, nessuna verifica di firma.', '');
    }

    function inspectNxs3Bytes(bytes) {
      setInspectorMode('nxs3');
      hexDumpViewer.textContent = generateHexDump(bytes, 320);
      inspTotalSize.textContent = `${bytes.length} Byte`;
      inspPayloadSize.textContent = 'n/d (cifrato)';
      inspPaddingSize.textContent = 'n/d (cifrato)';
      let note = 'Busta NXS3: solo struttura.';
      try {
        const e = NXS3.parse(bytes);
        inspTagStatus.textContent = `NON VERIFICATA (NXS3${e.signed ? ', firmata Ed25519' : ''}${e.fido2 ? ', FIDO2' : ''})`;
        inspTagStatus.className = 's-val text-amber';
      } catch (err) {
        inspTagStatus.textContent = 'STRUTTURA NON VALIDA';
        inspTagStatus.className = 's-val text-rose';
        note = `Busta NXS3 non valida: ${explainError(err)}`;
      }
      setInspectNote(note, '');
    }

    async function inspectAny(bytes) {
      if (KRG4 && KRG4.isKrg4(bytes)) { await inspectKrg4(bytes); return true; }
      if (NXS3 && startsWithAscii(bytes, 'NXS3')) { inspectNxs3Bytes(bytes); return true; }
      setInspectNote('Formato non riconosciuto (attesi magic KRG4 o NXS3).', 'text-rose');
      return false;
    }

    if (inspectFileInput) {
      inspectFileInput.addEventListener('change', async () => {
        const f = inspectFileInput.files && inspectFileInput.files[0];
        if (!f) return;
        setInspectNote('Lettura del file in corso...', '');
        try {
          const bytes = await readFileBytes(f);
          await inspectAny(bytes);
        } catch (err) {
          setInspectNote(explainError(err), 'text-rose');
        }
      });
    }

    inspectEnvelopeBtn.addEventListener('click', async () => {
      audio.playClick(650, 0.03);
      let bytes = null;
      if (loadedFile) bytes = loadedFile.bytes;
      else {
        const raw = vaultEnvelopeOutput.value.trim().replace(/\s+/g, '');
        if (NXS3 && /^[A-Za-z0-9_-]{16,}$/.test(raw)) {
          try { bytes = NXS3.fromB64url(raw); } catch (e) { bytes = null; }
        }
      }
      if (bytes && KRG4 && KRG4.isKrg4(bytes)) await inspectAny(bytes);
      else if (bytes && NXS3 && startsWithAscii(bytes, 'NXS3')) {
        // busta appena cifrata nel Vault: l'ispettore e' gia' aggiornato con le dimensioni reali
        if (!currentEnvelopeBytes || currentEnvelopeBytes.length !== bytes.length) inspectNxs3Bytes(bytes);
      }
      switchTab('inspector');
    });

    copyEnvelopeBtn.addEventListener('click', async () => {
      audio.playClick(900, 0.04);
      await navigator.clipboard.writeText(vaultEnvelopeOutput.value);
      copyEnvelopeBtn.textContent = '✓';
      setTimeout(() => copyEnvelopeBtn.textContent = '📋', 1500);
    });

    function updateInspector(encResult) {
      if (!encResult || !encResult.envelopeBytes) return;
      setInspectorMode('nxs3');
      setInspectNote('', '');
      hexDumpViewer.textContent = generateHexDump(encResult.envelopeBytes, 320);
      inspTotalSize.textContent = `${encResult.envelopeBytes.length} Byte`;
      inspPayloadSize.textContent = `${encResult.payloadLength} Byte`;
      inspPaddingSize.textContent = `${encResult.paddingLength} Byte`;
      inspTagStatus.textContent = 'CIFRATO (AEAD), NON FIRMATO';
      inspTagStatus.className = 's-val text-emerald';
    }

    // Caricamento Preset
    function loadPreset(presetKey) {
      audio.playClick(800, 0.04);
      const text = PRESETS[presetKey];
      if (!text) return;
      inputText.value = text;
      currentDirection = 'ITA_TO_GLIFI';
      swapLabel.textContent = 'ITA → GLIFI';
      updateTransliteration();
      switchTab('studio');
    }

    showcaseLoadBtns.forEach(btn => {
      btn.addEventListener('click', () => loadPreset(btn.dataset.load));
    });

    sampleChips.forEach(chip => {
      chip.addEventListener('click', () => loadPreset(chip.dataset.sample));
    });

    quickPresetBtn.addEventListener('click', () => loadPreset('cyclelab'));
    launchCycleLabDemoBtn.addEventListener('click', () => loadPreset('cyclelab'));

    // Simulazioni CycleLab v2.0
    if (clFreezeMatassaBtn) {
      clFreezeMatassaBtn.addEventListener('click', () => {
        audio.playClick(900, 0.06);
        inputText.value = "Matassa Core IP: Ciclo Dominante 42.5 giorni. Pivot non-repainting. Matrice pesi ciclici confermata. Accesso RAM volatile protetto.";
        currentDirection = 'ITA_TO_GLIFI';
        updateTransliteration();
        vaultPaddingSelect.value = "8192";
        if (vaultKdfProfileSelect) vaultKdfProfileSelect.value = "desktop";
        switchTab('vault');
        setTimeout(() => encryptActionBtn.click(), 250);
      });
    }

    if (clOrderBtn) {
      clOrderBtn.addEventListener('click', () => {
        audio.playClick(950, 0.06);
        inputText.value = "[CYCLELAB-ORDER-BUS] ACTION: BUY | SYMBOL: BTCUSDT | QTY: 0.50 | PRICE: 64500.00 | SL: 63200.00 | TP: 68000.00";
        currentDirection = 'ITA_TO_GLIFI';
        updateTransliteration();
        vaultPaddingSelect.value = "4096";
        switchTab('vault');
        setTimeout(() => encryptActionBtn.click(), 250);
      });
    }

    if (clMobileHudBtn) {
      clMobileHudBtn.addEventListener('click', () => {
        audio.playClick(1100, 0.08);
        inputText.value = "SEGNALE CYCLELAB: BUY BTCUSDT A 64500 CONFERMATO DAI CICLI 10D E 40D";
        currentDirection = 'ITA_TO_GLIFI';
        wrapBlocksCheck.checked = true;
        updateTransliteration();
        switchTab('studio');
      });
    }

    // Inizializzazione iniziale con preset dimostrativo
    loadPreset('andrea');
    vaultPassphrase.dispatchEvent(new Event('input'));
  });

})();
