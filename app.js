/**
 * KryptoGram // Sovereign Cryptographic Terminal & Phonetic Studio
 * Core Client Application (JavaScript ES6+)
 * 
 * Features:
 * - Phonetic Transliteration Engine (Italiano <-> Glifi KryptoGram)
 * - Keyed alphabet permutation (sostituzione monoalfabetica: OFFUSCAMENTO VISIVO, non cifratura)
 * - Tactile Virtual Glyph Keyboard
 * - Vault NXS3 (web/nxs3.js): Argon2id + XChaCha20-Poly1305, firma Ed25519 opzionale
 *   (docs/spec-nxs3.md). Nessuna componente post-quantum.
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
  function transliterateItalianToNexa(text, wrapBlocks = true, dynamicTable = null) {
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

  function transliterateNexaToItalian(nexaText, dynamicTable = null) {
    if (!nexaText) return '';
    const output = [];
    const n = nexaText.length;
    let i = 0;

    const revMap = (dynamicTable && dynamicTable.rev) ? dynamicTable.rev : REVERSE_GLYPH_MAP;

    while (i < n) {
      const char = nexaText[i];

      // Blocco numerico ⟪...⟫
      if (char === '⟪') {
        const end = nexaText.indexOf('⟫', i);
        if (end !== -1) {
          output.push(nexaText.slice(i + 1, end));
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

  function validateNexaSyntax(text) {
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
     Passphrase -> Argon2id -> XChaCha20-Poly1305, firma Ed25519 opzionale.
     Nessuna componente post-quantum. Se il motore NXS3 non e' caricato, il Vault si rifiuta di operare.
     ========================================================================== */
  const NXS3 = window.NXS3 || null;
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
      isSigned: res.info.signed,
      signerPk: res.info.signerPk,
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
    };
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
    const vaultSignCheck = document.getElementById('vaultSignCheck');
    const genSigningKeyBtn = document.getElementById('genSigningKeyBtn');
    const signKeyFingerprint = document.getElementById('signKeyFingerprint');
    const signerPkOutput = document.getElementById('signerPkOutput');
    const expectedSignerInput = document.getElementById('expectedSignerInput');
    const requireSigCheck = document.getElementById('requireSigCheck');

    // CycleLab Tactical Buttons
    const clFreezeMatassaBtn = document.getElementById('clFreezeMatassaBtn');
    const clSignOrderBtn = document.getElementById('clSignOrderBtn');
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

    let currentDirection = 'ITA_TO_NEXA'; // o 'NEXA_TO_ITA'
    let currentEnvelopeBytes = null;
    let keyboardBufferText = '';
    let signingKey = null; // { seed, publicKey } solo in memoria, mai persistita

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

      if (currentDirection === 'ITA_TO_NEXA') {
        const wrap = wrapBlocksCheck.checked;
        const { result, breakdown } = transliterateItalianToNexa(raw, wrap, dynamicTable);
        outputGlyphs.value = result;
        outputGlyphCount.textContent = `${result.length} glifi`;

        const isValid = validateNexaSyntax(result);
        syntaxStatus.textContent = isValid ? 'VALIDA' : 'ATTENZIONE BLOCCHI';
        syntaxStatus.className = isValid ? 'text-emerald' : 'text-rose';

        const entropy = calculateShannonEntropy(result);
        entropyMetric.textContent = `${entropy.toFixed(2)} bit`;

        // Render Breakdown
        renderPhoneticBreakdown(breakdown);
      } else {
        const italianDecoded = transliterateNexaToItalian(raw, dynamicTable);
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
      if (currentDirection === 'ITA_TO_NEXA') {
        currentDirection = 'NEXA_TO_ITA';
        swapLabel.textContent = 'GLIFI → ITA';
        inputText.placeholder = "Incolla o digita glifi KryptoGram (es: '⟦∧⋒∆⌿≋⊕⟧')...";
      } else {
        currentDirection = 'ITA_TO_NEXA';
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

    function updateSigningKeyUi() {
      if (!signingKey) {
        signerPkOutput.value = '';
        signKeyFingerprint.textContent = 'Nessuna chiave di firma in sessione.';
        return;
      }
      signerPkOutput.value = toHexStr(signingKey.publicKey);
      signKeyFingerprint.textContent = `Impronta: ${NXS3.fingerprint(signingKey.publicKey)}`;
    }

    async function ensureSigningKey() {
      await NXS3.ready();
      if (!signingKey) {
        signingKey = NXS3.generateSigningKey();
        updateSigningKeyUi();
      }
      return signingKey;
    }

    if (genSigningKeyBtn) {
      genSigningKeyBtn.addEventListener('click', async () => {
        audio.playClick(800, 0.04);
        try {
          await NXS3.ready();
          signingKey = NXS3.generateSigningKey();
          updateSigningKeyUi();
          vaultSignCheck.checked = true;
          setStatus('text-emerald', document.createTextNode('Nuova chiave di firma Ed25519 generata in memoria. Condividi la chiave pubblica con chi dovrà verificare le tue buste.'));
        } catch (err) {
          setStatus('text-rose', document.createTextNode(`Errore: ${explainError(err)}`));
        }
      });
    }

    function parseExpectedSigner() {
      const raw = (expectedSignerInput.value || '').replace(/[\s:]/g, '');
      if (!raw) return null;
      if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
        throw new Error('Firmatario atteso non valido: servono 64 caratteri esadecimali (chiave pubblica Ed25519, 32 byte).');
      }
      return NXS3.fromHex(raw);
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
      const wantSign = vaultSignCheck ? vaultSignCheck.checked : false;
      const originalText = inputText.value.trim();

      encryptActionBtn.disabled = true;
      setButton(encryptActionBtn, '', 'Derivazione chiave...', true);

      try {
        const prof = NXS3.profiles[profile];
        setStatus('text-amber', document.createTextNode(`Derivazione chiave in corso (${describeKdfWork(prof)})... la pagina può restare ferma qualche secondo.`));
        await nextPaint();

        const opts = { profile, minPad };
        if (lossless && originalText) opts.orig = originalText;
        if (wantSign) opts.signingSeed = (await ensureSigningKey()).seed;

        const result = await nxs3Encrypt(dataToEncrypt, pass, opts);
        currentEnvelopeBytes = result.envelopeBytes;

        vaultEnvelopeOutput.value = result.b64url;
        envelopeByteCount.textContent = `${result.envelopeBytes.length} byte`;
        const sigText = result.isSigned ? `firmata Ed25519 (impronta ${NXS3.fingerprint(result.signerPk)})` : 'non firmata';
        setStatus('text-emerald', document.createTextNode(
          `✓ Cifratura NXS3 completata: ${result.envelopeBytes.length} B • ${describeKdfWork(result.kdf)} • bucket ${result.paddedLength} B • testo originale: ${result.hasOrig ? 'incluso' : 'no'} • ${sigText}`
        ));

        updateInspector(result);
        audio.playSuccess();
      } catch (err) {
        audio.playError();
        setStatus('text-rose', document.createTextNode(`Errore cifratura: ${explainError(err)}`));
      } finally {
        encryptActionBtn.disabled = false;
        setButton(encryptActionBtn, '🔒', 'Cifra e Genera Busta (NXS3)', false);
      }
    });

    // Operazione Decifratura Envelope (NXS3)
    decryptActionBtn.addEventListener('click', async () => {
      const pass = vaultPassphrase.value;
      const rawInput = vaultEnvelopeOutput.value.trim();

      if (!NXS3) {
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
      if (!rawInput) {
        audio.playError();
        setStatus('text-rose', document.createTextNode('Errore: nessuna busta nel box.'));
        return;
      }

      decryptActionBtn.disabled = true;
      setButton(decryptActionBtn, '', 'Verifica e decifratura...', true);

      try {
        let envelopeBytes;
        try {
          envelopeBytes = NXS3.fromB64url(rawInput.replace(/\s+/g, ''));
        } catch (e) {
          throw new Error('Il contenuto del box non è una busta Base64url valida.');
        }
        const expectedSigner = parseExpectedSigner();
        const policy = {};
        if (expectedSigner) policy.expectedSigner = expectedSigner;
        if (requireSigCheck && requireSigCheck.checked) policy.requireSignature = true;

        setStatus('text-amber', document.createTextNode('Verifica busta e derivazione chiave (Argon2id) in corso...'));
        await nextPaint();

        const dec = await nxs3Decrypt(envelopeBytes, pass, policy);

        if (dec.recoveredOriginal) {
          vaultEnvelopeOutput.value = `[RIPRISTINO LOSSLESS ORTOGRAFIA ORIGINALE]:\n${dec.recoveredOriginal}\n\n[PAYLOAD GLIFI DECIFRATO]:\n${dec.text}`;
          envelopeByteCount.textContent = `${dec.recoveredOriginal.length} car. (originali)`;
        } else {
          vaultEnvelopeOutput.value = dec.text;
          envelopeByteCount.textContent = `${dec.text.length} caratteri (decifrati)`;
        }

        const parts = [document.createTextNode('✓ Busta NXS3 decifrata: integrità autenticata (XChaCha20-Poly1305).')];
        if (dec.signed) {
          const fp = NXS3.fingerprint(dec.signerPk);
          if (expectedSigner) {
            // la firma e' stata verificata E il firmatario coincide con quello atteso (controllo a tempo costante)
            parts.push(makeBadge('badge-emerald', `Firma Ed25519 verificata ✓ firmatario atteso ${fp}`));
          } else {
            parts.push(makeBadge('badge-amber', `Firma valida, firmatario NON verificato (impronta ${fp})`));
          }
          const pk = document.createElement('div');
          pk.className = 'mono-small';
          pk.textContent = `Chiave pubblica firmatario: ${toHexStr(dec.signerPk)}`;
          parts.push(pk);
        } else {
          parts.push(makeBadge('badge-amber', 'Busta non firmata'));
        }
        setStatus('text-emerald', ...parts);
        audio.playSuccess();
      } catch (err) {
        audio.playError();
        setStatus('text-rose', document.createTextNode(`Rifiutato: ${explainError(err)}`));
      } finally {
        decryptActionBtn.disabled = false;
        setButton(decryptActionBtn, '🔓', 'Decifra Busta (NXS3)', false);
      }
    });

    // Test di Manomissione (Chaos & Resilience Test - Pilastro 6)
    tamperTestBtn.addEventListener('click', () => {
      audio.playClick(300, 0.05);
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

    inspectEnvelopeBtn.addEventListener('click', () => {
      audio.playClick(650, 0.03);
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
      hexDumpViewer.textContent = generateHexDump(encResult.envelopeBytes, 320);
      inspTotalSize.textContent = `${encResult.envelopeBytes.length} Byte`;
      inspPayloadSize.textContent = `${encResult.payloadLength} Byte`;
      inspPaddingSize.textContent = `${encResult.paddingLength} Byte`;
      inspTagStatus.textContent = encResult.isSigned ? 'CIFRATO (AEAD) + FIRMATO (Ed25519)' : 'CIFRATO (AEAD), NON FIRMATO';
      inspTagStatus.className = 's-val text-emerald';
    }

    // Caricamento Preset
    function loadPreset(presetKey) {
      audio.playClick(800, 0.04);
      const text = PRESETS[presetKey];
      if (!text) return;
      inputText.value = text;
      currentDirection = 'ITA_TO_NEXA';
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
        currentDirection = 'ITA_TO_NEXA';
        updateTransliteration();
        vaultPaddingSelect.value = "8192";
        if (vaultKdfProfileSelect) vaultKdfProfileSelect.value = "desktop";
        switchTab('vault');
        setTimeout(() => encryptActionBtn.click(), 250);
      });
    }

    if (clSignOrderBtn) {
      clSignOrderBtn.addEventListener('click', () => {
        audio.playClick(950, 0.06);
        inputText.value = "[CYCLELAB-ORDER-BUS] ACTION: BUY | SYMBOL: BTCUSDT | QTY: 0.50 | PRICE: 64500.00 | SL: 63200.00 | TP: 68000.00";
        currentDirection = 'ITA_TO_NEXA';
        updateTransliteration();
        vaultPaddingSelect.value = "4096";
        if (vaultSignCheck) vaultSignCheck.checked = true;
        switchTab('vault');
        setTimeout(() => encryptActionBtn.click(), 250);
      });
    }

    if (clMobileHudBtn) {
      clMobileHudBtn.addEventListener('click', () => {
        audio.playClick(1100, 0.08);
        inputText.value = "SEGNALE CYCLELAB: BUY BTCUSDT A 64500 CONFERMATO DAI CICLI 10D E 40D";
        currentDirection = 'ITA_TO_NEXA';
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
