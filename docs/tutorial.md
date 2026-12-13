# Tutorial KryptoGram - Primi passi

> Stato: Alpha, senza audit indipendente. Qui si usa la cifratura NXS3 ([spec](./spec-nxs3.md)); i glifi sono solo notazione visiva.
> Per l'uso completo (KRG4, YubiKey, recupero, AI cieca, Web Terminal) vedi il [manuale](./MANUALE.md).

## 1) Installazione

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install .          # dalla radice del repository
kryptogram --help
```

## 2) Cifrare un file

```bash
echo "Appuntamento domani alle 18." > nota.txt
kryptogram encrypt --in nota.txt --out nota.nxs3 --new-passphrase
```

- Inserisci due volte la passphrase quando richiesto: usa una frase lunga e casuale, è l'unica difesa contro il brute force.
- `nota.nxs3` è Base64url senza padding: puoi incollarlo in chat o salvarlo su cloud (la busta è autenticata e cifrata).
- Opzionale `--glyphs` (il vecchio `--nexa` resta come alias deprecato): traslittera in glifi prima di cifrare. È solo notazione visiva e non aggiunge sicurezza.

## 3) Decifrare

```bash
kryptogram decrypt --in nota.nxs3 --out nota_decifrata.txt
cat nota_decifrata.txt
```

Se il file è stato modificato anche di un solo bit, la decifratura fallisce (cifratura autenticata).

## 4) Firmare e verificare (opzionale)

```bash
kryptogram keygen --out chiave_firma
kryptogram encrypt --in nota.txt --out nota.nxs3 --sign-key chiave_firma.sk
kryptogram decrypt --in nota.nxs3 --out nota_decifrata.txt --verify-key chiave_firma.pk
```

Una firma presente ma non valida è sempre un errore; `--require-signature` rifiuta le buste non firmate. Conserva la chiave privata di firma al sicuro. Controlla i nomi esatti delle opzioni con `kryptogram <comando> --help`.

## 5) GUI (opzionale)

```bash
kryptogram-gui
```

Seleziona file di input/output, inserisci la passphrase e clicca "Cifra" o "Decifra". Richiede Tkinter. La GUI usa NXS3: per KRG4, destinatari e recupero serve la CLI.

## 6) Estensione VS Code

Vedi [vscode-kryptogram/README.md](../vscode-kryptogram/README.md): usa la CLI `kryptogram` installata (mai script del workspace). Il comando "Traslittera" è offuscamento visivo, non cifratura.

## 7) Migrare file vecchi (NXS2 / Web Terminal 1.0)

```bash
kryptogram decrypt --in vecchio.enc --out vecchio.txt     # legge NXS2/NEXA1
kryptogram encrypt --in vecchio.txt --out nuovo.nxs3
```

Poi elimina in modo sicuro i file in chiaro e le vecchie buste. Le buste prodotte dal vecchio Web Terminal (AES-GCM/PBKDF2) non sono compatibili.
