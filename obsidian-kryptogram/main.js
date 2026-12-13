/**
 * KryptoGram // Obsidian Plugin (v2.2.0)
 *
 * IMPORTANTE: questo plugin NON contiene crittografia.
 * - I blocchi ```kryptogram vengono solo visualizzati con uno stile dedicato (notazione/offuscamento visivo).
 * - I blocchi ```kryptogram-encrypted mostrano una busta NXS3 (Base64url) gia' prodotta altrove
 *   (CLI `kryptogram` o Web Terminal) e permettono di copiarla. La decifratura NON avviene qui.
 * - Compatibilita': i vecchi linguaggi ```nexa e ```nexa-encrypted restano alias (deprecati) dei nuovi.
 */

const { Plugin, Notice } = require('obsidian');

const GLYPH_LANGUAGES = ['kryptogram', 'nexa'];
const ENCRYPTED_LANGUAGES = ['kryptogram-encrypted', 'nexa-encrypted'];

function renderGlyphBlock(source, el) {
  const container = el.createEl('div', { cls: 'kryptogram-glyph-block' });
  container.createEl('div', {
    cls: 'kryptogram-header-badge',
    text: 'KryptoGram glifi fonetici (offuscamento visivo, non cifratura)',
  });
  container.createEl('div', { cls: 'kryptogram-glyph-content', text: source.trim() });
}

function renderEncryptedBlock(source, el) {
  const envelope = source.trim();
  const card = el.createEl('div', { cls: 'kryptogram-encrypted-card' });
  card.createEl('div', {
    cls: 'kryptogram-header-badge kryptogram-enc-badge',
    text: 'Busta NXS3 (contenuto cifrato altrove)',
  });
  card.createEl('div', { cls: 'kryptogram-enc-preview', text: envelope });
  card.createEl('div', {
    cls: 'kryptogram-enc-help',
    text: 'Questo plugin non decifra. Copia la busta e usa: kryptogram decrypt --in busta.txt --out nota.txt, oppure il Web Terminal.',
  });

  const btn = card.createEl('button', { cls: 'kryptogram-decrypt-btn', text: 'Copia busta' });
  btn.onclick = async () => {
    try {
      await navigator.clipboard.writeText(envelope);
      new Notice('Busta copiata negli appunti.');
    } catch (e) {
      new Notice('Copia non riuscita: seleziona il testo manualmente.');
    }
  };
}

class KryptoGramPlugin extends Plugin {
  async onload() {
    // Blocchi ```kryptogram (e alias deprecato ```nexa): glifi fonetici (solo rendering)
    for (const lang of GLYPH_LANGUAGES) {
      this.registerMarkdownCodeBlockProcessor(lang, renderGlyphBlock);
    }
    // Blocchi ```kryptogram-encrypted (e alias deprecato ```nexa-encrypted): busta NXS3 da decifrare fuori da Obsidian
    for (const lang of ENCRYPTED_LANGUAGES) {
      this.registerMarkdownCodeBlockProcessor(lang, renderEncryptedBlock);
    }
  }

  onunload() {}
}

module.exports = KryptoGramPlugin;
