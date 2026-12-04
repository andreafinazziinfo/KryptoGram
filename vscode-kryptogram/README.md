# KryptoGram per VS Code (v2.2.0)

Estensione per cifrare/decifrare selezioni di testo con la CLI **KryptoGram** (formato NXS3: XChaCha20-Poly1305 + Argon2id) e per traslitterare testo in glifi fonetici.

> **Traslitterazione = offuscamento visivo, non cifratura.** Il comando "Traslittera" è reversibile da chiunque conosca la tabella (pubblica). Per proteggere dati usa "Cifra Selezione".

## Requisiti

Installa la CLI (non viene mai cercata né eseguita dal workspace aperto):

```bash
pip install kryptogram     # oppure, dal repository: pip install .
kryptogram --help
```

## Impostazioni

| Impostazione | Default | Descrizione |
| --- | --- | --- |
| `kryptogram.cliPath` | `kryptogram` | Comando o percorso assoluto della CLI. |
| `kryptogram.pythonPath` | vuoto | Se impostato, esegue `<python> -m kryptogram` (venv dedicato). Ha precedenza su `cliPath`. |
| `kryptogram.profile` | `desktop` | Profilo Argon2id (`desktop` 256 MiB, `mobile` 64 MiB). |

Le vecchie chiavi `nexaS.cliPath|pythonPath|profile` sono ancora lette come ripiego (con un avviso di deprecazione mostrato una sola volta) e verranno rimosse nella 1.3: rinominale in `kryptogram.*`. I file `.nexa` restano associati al linguaggio.

Le impostazioni hanno scope `machine`: un workspace non attendibile non può reindirizzarle a un eseguibile arbitrario.

## Comandi

- **KryptoGram: Cifra Selezione (NXS3)** (`Ctrl+Alt+E`): sostituisce la selezione con una busta NXS3 in Base64url.
- **KryptoGram: Decifra Busta Selezionata**: decifra e autentica la selezione (accetta anche NXS2/NEXA1 legacy).
- **KryptoGram: Traslittera Selezione** (`Ctrl+Alt+N`): solo offuscamento visivo, mostra sempre un avviso.
- **KryptoGram: Apri Web Terminal**: apre il terminale web incluso nell'estensione, se presente.

## Comportamento di sicurezza

- Nessuno script viene eseguito dal workspace; la CLI è avviata con array di argomenti, senza shell.
- La passphrase passa solo da stdin (mai in argv, mai su disco).
- I file temporanei sono creati in una cartella privata di `os.tmpdir()` (modo `0o600`) e rimossi sempre, anche in caso di errore. Il testo in chiaro transita comunque brevemente su disco: su sistemi con requisiti elevati preferisci la CLI diretta con pipe.
- Se la CLI non è disponibile compare un errore e **la selezione non viene modificata**: non esiste più alcun fallback silenzioso.
- Workspace non attendibili: supporto `limited` (vedi `capabilities.untrustedWorkspaces`).

## Installazione dalla cartella

Copia `vscode-kryptogram` in `~/.vscode/extensions/kryptogram` e riavvia VS Code, oppure usa `code --install-extension` su un pacchetto `.vsix` (`npx @vscode/vsce package`).
