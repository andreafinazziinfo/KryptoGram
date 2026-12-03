/**
 * NEXA-S // Obsidian Plugin (v2.1.0)
 *
 * IMPORTANTE: questo plugin NON contiene crittografia.
 * - I blocchi ```nexa vengono solo visualizzati con uno stile dedicato (notazione/offuscamento visivo).
 * - I blocchi ```nexa-encrypted mostrano una busta NXS3 (Base64url) gia' prodotta altrove
 *   (CLI `kryptogram` o Web Terminal) e permettono di copiarla. La decifratura NON avviene qui.
 */

const { Plugin, Notice } = require('obsidian');

class NexaVaultPlugin extends Plugin {
  async onload() {
    // Blocchi ```nexa: glifi fonetici (solo rendering)
    this.registerMarkdownCodeBlockProcessor('nexa', (source, el) => {
      const container = el.createEl('div', { cls: 'nexa-glyph-block' });
      container.createEl('div', {
        cls: 'nexa-header-badge',
        text: 'NEXA-S glifi fonetici (offuscamento visivo, non cifratura)',
      });
      container.createEl('div', { cls: 'nexa-glyph-content', text: source.trim() });
    });

    // Blocchi ```nexa-encrypted: busta NXS3 da decifrare fuori da Obsidian
    this.registerMarkdownCodeBlockProcessor('nexa-encrypted', (source, el) => {
      const envelope = source.trim();
      const card = el.createEl('div', { cls: 'nexa-encrypted-card' });
      card.createEl('div', {
        cls: 'nexa-header-badge nexa-enc-badge',
        text: 'Busta NXS3 (contenuto cifrato altrove)',
      });
      card.createEl('div', { cls: 'nexa-enc-preview', text: envelope });
      card.createEl('div', {
        cls: 'nexa-enc-help',
        text: 'Questo plugin non decifra. Copia la busta e usa: kryptogram decrypt --in busta.txt --out nota.txt, oppure il Web Terminal.',
      });

      const btn = card.createEl('button', { cls: 'nexa-decrypt-btn', text: 'Copia busta' });
      btn.onclick = async () => {
        try {
          await navigator.clipboard.writeText(envelope);
          new Notice('Busta copiata negli appunti.');
        } catch (e) {
          new Notice('Copia non riuscita: seleziona il testo manualmente.');
        }
      };
    });
  }

  onunload() {}
}

module.exports = NexaVaultPlugin;
