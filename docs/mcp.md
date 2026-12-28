# Server MCP «AI cieca»

## Cos'è

`kryptogram.mcp_server` è un server [MCP](https://modelcontextprotocol.io) (trasporto **stdio**) che permette a
un'AI di **cifrare** file verso la tua chiave pubblica **senza poterli mai decifrare**. La chiave segreta (`.krgid`)
e le quote di recupero non stanno sul server e il server non ha alcun codice che le legga.

Strumenti esposti (solo questi):

| Strumento | Cosa fa |
|---|---|
| `encrypt_file(path, out_path?, anonymize=false)` | Cifra in KRG4 (`--v4`) verso il destinatario configurato e l'eventuale recupero. Nessuna passphrase, PSK o FIDO2 (`kdf_id` 0). Restituisce `bytes_in`/`bytes_out` solo come ordine di grandezza (potenza di 2 per eccesso, minimo 1 KiB). Scrittura atomica (`.partial` poi rinomina), **mai** sovrascrittura (se la destinazione esiste: errore «il file esiste: scegli un altro nome»; non esiste alcun parametro `overwrite`), l'originale non viene mai toccato. `out_path` è una cartella o un file con estensione `.krg` (l'AI non può creare file di altro tipo); con `anonymize=true` il nome è casuale (`<hex>.krg`) e il nome originale non entra nei metadati. |
| `list_files(dir, recursive=false)` | Elenco di nome, dimensione (arrotondata), tipo di busta e rischio. |
| `scan(dir, recursive=true)` | Stato delle buste (come `kryptogram scan`): solo metadati in chiaro dell'intestazione; dimensioni arrotondate e nessuna percentuale di glifi. |
| `verify_file(path)` | Controllo della struttura e, se la busta KRG4 è firmata, verifica della firma ibrida ML-DSA-87 + ECDSA P-384 (con la chiave `signer_public_key` della configurazione, se presente). Nessuna decifratura. |
| `public_identity()` | `rid` (SHA3-256) e Sigillo delle chiavi pubbliche configurate. |

Non esistono, e non vanno aggiunti, strumenti `decrypt`, `view/open`, né qualunque strumento che restituisca il
contenuto di un file (in chiaro **o** cifrato).

## Modello di minaccia

L'AI **può**: cifrare file dentro le cartelle autorizzate verso le tue chiavi pubbliche; creare nuovi file `.krg`
(mai sovrascrivere: nessun parametro `overwrite`, AUD-1/KI-11); vedere nomi, dimensioni e metadati di intestazione delle buste; conoscere le
tue impronte pubbliche. Chi controlla l'AI può quindi **riempire il disco** di buste; **non può** sostituire né sovrascrivere
una busta esistente (corretto in AUD-1/KI-11): i permessi della cartella e i backup restano la tua difesa.

L'AI **non può**: decifrare, leggere il contenuto di file, leggere `.krgid`, quote o passphrase, uscire dalle cartelle
autorizzate, cancellare o modificare i file originali.

Difese nel server:

- Ogni percorso viene risolto con `realpath` (symlink seguiti) e deve stare in una cartella di `allowed_roots`.
  Sono rifiutati `..`, percorsi assoluti fuori allowlist, symlink che escono, destinazioni che sono symlink,
  dispositivi e FIFO (il file si apre con `O_NOFOLLOW`, si controlla `fstat` sul descrittore).
- Filtri per nome (AUD-12), applicati a ogni sistema operativo e in modo «fail closed»: il nome si normalizza (NFKC,
  minuscole, senza spazi e punti finali) e si confronta **per parole**, non per sottostringa. Rifiutati: `*.krgid` e
  qualunque nome con la parola `krgid` (anche `io.krgid.bak`); le quote codex32, cioe' le parole `quota`, `quote`,
  `shares` (o seguite da cifre, es. `quota1.txt`) come `quota-<id>-<NN>-<indice>.txt` o `*.shares`, e i nomi che
  iniziano con `ms1`; qualunque nome con `:` (flussi alternativi NTFS `file.krgid::$DATA`, anche su Linux dove il
  carattere sarebbe valido); i nomi riservati di Windows (`CON`, `NUL`, `COM1`, ... anche con estensione) e gli alias
  brevi 8.3 (`~1`). `aliquota.pdf` o `quotazioni.xlsx` non sono piu' respinti. Anche il contenuto iniziale `ms1`/`MS1`
  viene rifiutato.
- Metadati verso l'AI (AUD-13): dimensioni (`bytes_in`, `bytes_out`, `size` di `list_files`/`scan`/`verify_file`)
  arrotondate alla potenza di 2 per eccesso (minimo 1 KiB: ~40 valori possibili, piu' grossolano del KiB, che
  rivelerebbe ancora la lunghezza quasi esatta); `scan` non riporta la percentuale di glifi (la nota dice solo che il
  testo e' leggibile). La CLI locale `kryptogram scan` continua a mostrarla.
- Limite di dimensione (`max_file_size_mib`, predefinito 512).
- Messaggi d'errore in italiano senza percorsi fuori allowlist; log solo su stderr, mai contenuti né percorsi.
- Si rifiuta di avviarsi se la configurazione manca o è invalida, se una chiave pubblica non è valida o se punta a un
  `.krgid`.

## Installazione su Proxmox

Esempio in una VM/CT Debian/Ubuntu. Il server è locale: non apre porte di rete.

```bash
# utente dedicato, senza privilegi e senza shell di login
sudo useradd --system --create-home --home-dir /opt/krg-mcp --shell /usr/sbin/nologin krgmcp

# ambiente virtuale e installazione (con l'extra mcp)
sudo -u krgmcp python3 -m venv /opt/krg-mcp/venv
# (finché il pacchetto non è su PyPI: da un clone o da una wheel della release; poi, ad esempio:)
sudo -u krgmcp /opt/krg-mcp/venv/bin/pip install '/percorso/del/clone[mcp]'

# cartelle: l'AI scrive qui, l'utente krgmcp non ha altro accesso
sudo install -d -o krgmcp -g krgmcp -m 0700 /srv/krg/inbox
sudo install -d -o krgmcp -g krgmcp -m 0755 /etc/krg-mcp
```

Copia sul server **solo** i `.krgpub` (mai i `.krgid`) in `/etc/krg-mcp/` e rendili di proprietà di root, in sola lettura
per `krgmcp`. Poi crea `/etc/krg-mcp/mcp.toml`:

```toml
recipient = "/etc/krg-mcp/principale.krgpub"
recovery  = "/etc/krg-mcp/recupero.krgpub"       # facoltativo
allowed_roots = ["/srv/krg/inbox"]
max_file_size_mib = 256                           # facoltativo (predefinito 512)
# signer_public_key = "/etc/krg-mcp/firma.pub"    # facoltativo: chiave pubblica di firma (esadecimale)
recipient_rid = "<64 caratteri esadecimali>"      # consigliato: impronta attesa del destinatario (AUD-14)
recovery_rid  = "<64 caratteri esadecimali>"      # consigliato se c'e' 'recovery': impronta attesa del recupero (AUD2-1)
```

**Impronta del destinatario (`recipient_rid`).** Senza questo campo chi puo' sostituire il file `.krgpub` (fuori dagli
strumenti MCP) redirige la cifratura al riavvio. Con il campo il server **non parte** se il `rid` (SHA3-256) della chiave
caricata e' diverso. Il valore va preso dal tuo PC, non dal server: `kryptogram identity list --full` mostra il `rid`
completo (64 esadecimali; senza `--full` e' troncato e non e' accettato), oppure `kryptogram identity new` lo stampa alla
creazione. Servono tutti i 64 caratteri (niente prefissi). Senza il campo il comportamento e' invariato.

**Impronta del recupero (`recovery_rid`, AUD2-1).** Stesse regole per la chiave di recupero: se `recupero.krgpub` viene
sostituito, l'attaccante avrebbe uno slot in ogni nuovo file e tu continueresti ad aprirli senza accorgertene (peggio del
caso del destinatario). Con `recovery_rid` il server **non parte** se il `rid` e' diverso o il valore non e' di 64
esadecimali; il campo senza `recovery` e' un errore. Il valore lo ottieni dal PC con `kryptogram identity from-recovery`
(chiede le quote e stampa su stderr `rid (SHA3-256): ...`, completo), oppure dall'impronta mostrata alla creazione della
chiave pubblica di recupero. Se `recovery` e' configurata senza `recovery_rid`, all'avvio compare un avviso su stderr.

Controllo: `sudo -u krgmcp /opt/krg-mcp/venv/bin/python -m kryptogram.mcp_server --config /etc/krg-mcp/mcp.toml --check`
stampa le impronte ed esce. In alternativa alla riga di comando: variabile `KRYPTOGRAM_MCP_CONFIG`.
Il comando `kryptogram-mcp` è equivalente a `python -m kryptogram.mcp_server`.

Configurazione del client MCP (esempio per un client che avvia il server via SSH, formato `mcpServers`):

```json
{
  "mcpServers": {
    "kryptogram": {
      "command": "ssh",
      "args": ["-T", "krgmcp@proxmox-krg", "/opt/krg-mcp/venv/bin/python", "-m", "kryptogram.mcp_server",
               "--config", "/etc/krg-mcp/mcp.toml"]
    }
  }
}
```

Se il client gira sulla stessa macchina basta `"command": "/opt/krg-mcp/venv/bin/python"` con gli stessi argomenti.
Per l'accesso SSH usa una chiave dedicata e, in `authorized_keys`, `command="…",restrict` con il comando del server.

## Limiti

- Protegge la **riservatezza** dei file cifrati; non protegge i file in chiaro finché stanno sul disco del server: dopo la
  cifratura l'originale resta (per scelta) e va rimosso da te.
- Il server vede il file in chiaro durante la cifratura: chi controlla il server (root) lo vede. L'AI invece no.
- Il rifiuto di `.krgid` e quote si basa su nome e contenuto iniziale (su Windows l'ACL resta il vero controllo): tieni comunque quei file fuori dalle cartelle autorizzate.
- La firma delle buste non è prodotta dal server (non ha chiavi di firma): `verify_file` verifica solo buste firmate altrove.
- Non c'è limite di frequenza né quota di spazio: usa quote del filesystem sulla cartella autorizzata.
- Con `recipient_rid` il server rifiuta un `.krgpub` sostituito, ma non protegge da chi modifica il file di configurazione stesso: rendi di proprieta' di root anche `mcp.toml`.
- Su Windows i controlli `O_NOFOLLOW`/FIFO sono più deboli: il server è pensato per Linux.
- Python 3.10: la configurazione deve essere JSON (TOML richiede Python 3.11+).
