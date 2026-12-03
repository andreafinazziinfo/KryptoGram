/**
 * NEXA-S VS Code Extension (v2.1.0)
 *
 * Comandi:
 * - Traslitterazione (Italiano <-> glifi): SOLO offuscamento visivo, NON cifratura.
 * - Cifratura/decifratura di selezioni tramite la CLI `kryptogram` (formato NXS3).
 * - Apertura del Web Terminal dall'estensione stessa (mai dal workspace).
 *
 * Sicurezza:
 * - Nessuno script viene mai eseguito dal workspace: la CLI e' quella configurata in
 *   `nexaS.cliPath` (default: comando `kryptogram` nel PATH, cioe' il pacchetto installato).
 * - Processo avviato con array di argomenti, senza shell.
 * - La passphrase viaggia solo su stdin, mai in argv o su disco.
 * - I file temporanei stanno in os.tmpdir() (mkdtemp, modo 0o600) e sono cancellati in `finally`.
 * - Nessun fallback silenzioso: se la CLI manca, la cifratura NON avviene.
 */

const vscode = require('vscode');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const os = require('os');

// Tavola fonetica interna per traslitterazione istantanea senza invocare processi esterni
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

function transliterateText(text) {
  if (!text) return '';
  const clean = text.normalize('NFC');
  const output = [];
  const n = clean.length;
  let i = 0;

  // Se è già in glifi, esegui inversione approssimata
  if (clean.includes('⟦') || clean.includes('⊕') || clean.includes('≋')) {
    return clean
      .replace(/⟦|⟧/g, '')
      .replace(/⟪(\d+)⟫/g, '$1')
      .replace(/⊕/g, 'a').replace(/∧/g, 'A')
      .replace(/≋/g, 'e').replace(/∿/g, 'i')
      .replace(/⊙/g, 'o').replace(/∪/g, 'u')
      .replace(/⊓/g, 'b').replace(/⌁/g, 'c')
      .replace(/∆/g, 'd').replace(/ƒ/g, 'f')
      .replace(/⅁/g, 'g').replace(/⊥/g, 't')
      .replace(/⌯/g, 'l').replace(/⋔/g, 'm')
      .replace(/⋒/g, 'n').replace(/⌐/g, 'p')
      .replace(/⌿/g, 'r').replace(/≈/g, 's')
      .replace(/↑/g, 'z').replace(/∴/g, '.');
  }

  while (i < n) {
    const char = clean[i];
    if (/\d/.test(char)) {
      let numStart = i;
      while (i < n && /[\d\.,]/.test(clean[i])) i++;
      output.push(`⟪${clean.slice(numStart, i)}⟫`);
      continue;
    }
    if (/\s/.test(char)) {
      output.push(char);
      i++;
      continue;
    }
    if (char === '.') {
      output.push('∴');
      i++;
      continue;
    }

    const sub3 = clean.slice(i, i + 3).toLowerCase();
    const sub2 = clean.slice(i, i + 2).toLowerCase();
    if (sub3.length === 3 && DIGRAPH_MAP[sub3]) {
      output.push(DIGRAPH_MAP[sub3]);
      i += 3;
      continue;
    }
    if (sub2.length === 2 && DIGRAPH_MAP[sub2]) {
      output.push(DIGRAPH_MAP[sub2]);
      i += 2;
      continue;
    }

    const lower = char.toLowerCase();
    if (VOWEL_MAP[lower]) {
      output.push(char === 'A' ? '∧' : VOWEL_MAP[lower]);
    } else if (CONSONANT_MAP[lower]) {
      output.push(CONSONANT_MAP[lower]);
    } else {
      output.push(char);
    }
    i++;
  }

  const res = output.join('');
  return `⟦${res}⟧`;
}

const OBFUSCATION_WARNING =
  'Traslitterazione NEXA-S: offuscamento visivo, non cifratura. Il testo resta recuperabile da chiunque.';
const CLI_MISSING_MESSAGE =
  'NEXA-S: CLI KryptoGram non disponibile, la cifratura NON e\' stata eseguita. ' +
  'Installa il pacchetto (pip install kryptogram) oppure imposta "nexaS.cliPath" / "nexaS.pythonPath".';
const TIMEOUT_MS = 120000;

/** Costruisce comando e argomenti della CLI dalle impostazioni utente (mai dal workspace). */
function resolveCli() {
  const cfg = vscode.workspace.getConfiguration('nexaS');
  const pythonPath = (cfg.get('pythonPath') || '').trim();
  const cliPath = (cfg.get('cliPath') || 'kryptogram').trim() || 'kryptogram';
  if (pythonPath) {
    return { command: pythonPath, prefixArgs: ['-m', 'kryptogram'] };
  }
  return { command: cliPath, prefixArgs: [] };
}

/**
 * Esegue la CLI senza shell. La passphrase e' scritta su stdin con l'opzione esplicita --passphrase-stdin
 * (mai in argv ne' in variabili d'ambiente).
 * Risolve con {code, stdout, stderr}; rifiuta con {missing:true} se il binario non esiste.
 */
function runCli(args, passphrase) {
  const { command, prefixArgs } = resolveCli();
  return new Promise((resolve, reject) => {
    let proc;
    try {
      proc = spawn(command, [...prefixArgs, ...args, '--passphrase-stdin'], {
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      reject({ missing: true, error: err });
      return;
    }
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => proc.kill(), TIMEOUT_MS);
    proc.stdout.on('data', d => { stdout += d.toString('utf-8'); });
    proc.stderr.on('data', d => { stderr += d.toString('utf-8'); });
    proc.on('error', err => {
      clearTimeout(timer);
      reject({ missing: err && err.code === 'ENOENT', error: err });
    });
    proc.on('close', code => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
    proc.stdin.on('error', () => { /* il processo e' terminato prima di leggere stdin */ });
    proc.stdin.end(`${passphrase}\n`);
  });
}

/** Directory temporanea privata (0o700 da mkdtemp) in os.tmpdir(), con file creati 0o600. */
function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-s-'));
  const cleanup = () => {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* best effort */ }
  };
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(cleanup);
}

function writePrivate(file, content) {
  fs.writeFileSync(file, content, { encoding: 'utf-8', mode: 0o600 });
}

async function askPassphrase(prompt) {
  return vscode.window.showInputBox({
    prompt,
    password: true,
    placeHolder: 'Passphrase',
    ignoreFocusOut: true,
  });
}

function reportCliFailure(err, fallbackMessage) {
  if (err && err.missing) {
    vscode.window.showErrorMessage(CLI_MISSING_MESSAGE);
  } else {
    vscode.window.showErrorMessage(fallbackMessage);
  }
}

async function transformSelection(editor, selection, makeEdit) {
  const ok = await editor.edit(builder => makeEdit(builder));
  if (!ok) {
    vscode.window.showErrorMessage('NEXA-S: impossibile modificare il documento (selezione cambiata o documento in sola lettura).');
  }
  return ok;
}

function activate(context) {
  // Comando 1: Traslitterazione esplicita (offuscamento visivo, NON cifratura)
  const cmdTransliterate = vscode.commands.registerCommand('nexa-s.transliterateSelection', async () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return;
    const selection = editor.selection;
    const text = editor.document.getText(selection);
    if (!text) {
      vscode.window.showWarningMessage('Seleziona del testo da traslitterare.');
      return;
    }
    const result = transliterateText(text);
    if (await transformSelection(editor, selection, b => b.replace(selection, result))) {
      vscode.window.showWarningMessage(OBFUSCATION_WARNING);
    }
  });

  // Comando 2: Cifratura selezione con la CLI KryptoGram (NXS3)
  const cmdEncrypt = vscode.commands.registerCommand('nexa-s.encryptSelection', async () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return;
    const selection = editor.selection;
    const text = editor.document.getText(selection);
    if (!text) {
      vscode.window.showWarningMessage('Seleziona del testo da cifrare.');
      return;
    }
    const passphrase = await askPassphrase('Passphrase per cifrare la selezione (usa una passphrase lunga e casuale)');
    if (!passphrase) return;
    const profile = vscode.workspace.getConfiguration('nexaS').get('profile') === 'mobile' ? 'mobile' : 'desktop';

    try {
      const envelope = await withTempDir(async dir => {
        const tempIn = path.join(dir, 'in.txt');
        const tempOut = path.join(dir, 'out.nxs3');
        writePrivate(tempIn, text);
        const res = await runCli(['encrypt', '--in', tempIn, '--out', tempOut, '--profile', profile], passphrase);
        if (res.code !== 0 || !fs.existsSync(tempOut)) {
          throw { cliFailed: true, stderr: res.stderr };
        }
        return fs.readFileSync(tempOut, 'utf-8').trim();
      });
      if (await transformSelection(editor, selection, b => b.replace(selection, envelope))) {
        vscode.window.showInformationMessage('NEXA-S: selezione cifrata (busta NXS3, Base64url).');
      }
    } catch (err) {
      reportCliFailure(err, 'NEXA-S: cifratura fallita. La selezione NON e\' stata modificata.');
    }
  });

  // Comando 3: Decifratura selezione con la CLI KryptoGram (NXS3, legacy NXS2/NEXA1 in sola lettura)
  const cmdDecrypt = vscode.commands.registerCommand('nexa-s.decryptSelection', async () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return;
    const selection = editor.selection;
    const text = editor.document.getText(selection).trim();
    if (!text) {
      vscode.window.showWarningMessage('Seleziona la busta cifrata da decifrare.');
      return;
    }
    const passphrase = await askPassphrase('Passphrase per decifrare la busta');
    if (!passphrase) return;

    try {
      const plain = await withTempDir(async dir => {
        const tempIn = path.join(dir, 'in.nxs3');
        const tempOut = path.join(dir, 'out.txt');
        writePrivate(tempIn, text);
        const res = await runCli(['decrypt', '--in', tempIn, '--out', tempOut], passphrase);
        if (res.code !== 0 || !fs.existsSync(tempOut)) {
          throw { cliFailed: true, stderr: res.stderr };
        }
        return fs.readFileSync(tempOut, 'utf-8');
      });
      if (await transformSelection(editor, selection, b => b.replace(selection, plain))) {
        vscode.window.showInformationMessage('NEXA-S: busta decifrata e autenticata.');
      }
    } catch (err) {
      reportCliFailure(err, 'NEXA-S: decifratura fallita (passphrase errata, busta corrotta o manomessa). Il testo NON e\' stato modificato.');
    }
  });

  // Comando 4: Web Terminal incluso nell'estensione (mai quello del workspace)
  const cmdOpenTerminal = vscode.commands.registerCommand('nexa-s.openTerminal', () => {
    const indexPath = path.join(context.extensionPath, 'web', 'index.html');
    if (fs.existsSync(indexPath)) {
      vscode.env.openExternal(vscode.Uri.file(indexPath));
    } else {
      vscode.window.showErrorMessage(
        'NEXA-S: Web Terminal non incluso in questa installazione. Aprilo manualmente dal repository KryptoGram (index.html).'
      );
    }
  });

  context.subscriptions.push(cmdTransliterate, cmdEncrypt, cmdDecrypt, cmdOpenTerminal);
}

function deactivate() {}

module.exports = { activate, deactivate };
