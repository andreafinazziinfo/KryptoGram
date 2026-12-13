# Casi d'uso e integrazioni

> Stato: Alpha, non sottoposto ad audit indipendente. Questo documento sostituisce la versione 1.0, che
> conteneva affermazioni non vere: supporto post-quantum (allora mai implementato), firme Ed25519 "non ripudiabili" mai
> verificate, glifi "immuni all'analisi di frequenza" e repository "sicuro al 100%". Specifiche attuali:
> [spec-nxs3.md](./spec-nxs3.md) (NXS3), [spec-krg4.md](./spec-krg4.md) e
> [spec-krg4-recipients.md](./spec-krg4-recipients.md) (KRG4, anteprima). Uso pratico: [MANUALE.md](./MANUALE.md).

## Due livelli, da tenere separati

| Livello | Cosa è | Protezione reale |
| --- | --- | --- |
| **NXS3** (cifratura) | Argon2id + XChaCha20-Poly1305, firma Ed25519 opzionale | Riservatezza e integrità, **se la passphrase è forte** |
| **Glifi** (conlang) | Sostituzione fonetica monoalfabetica, con o senza chiave d'alfabeto | **Nessuna**: offuscamento visivo, rotto dall'analisi delle frequenze |

### Principio di Kerckhoffs e codice pubblico

Pubblicare il codice non indebolisce NXS3: la sicurezza dipende solo dalla passphrase. Per i glifi, la tabella
canonica è pubblica e anche la variante con chiave ("26!", ~88 bit di spazio teorico) è una sostituzione semplice: un
attaccante con testo sufficiente la recupera per frequenze senza conoscere la chiave (nell'audit ~98% recuperato).
Lo spazio delle chiavi non equivale alla sicurezza. Non usare i glifi per proteggere informazioni.

Utile per: leggibilità ridotta a colpo d'occhio (shoulder surfing casuale), note mnemoniche, estetica.
Non utile per: segretezza contro un avversario motivato, OCR/crawler/LLM, cold storage di seed phrase.

## Matrice degli usi

| Ambito | Uso ragionevole | Strumento | Avvertenze |
| --- | --- | --- | --- |
| File e note personali | Cifrare documenti prima di caricarli su cloud | `kryptogram encrypt/decrypt` | Passphrase lunga e casuale; backup della passphrase |
| Scambio file su canali non sicuri | Inviare una busta NXS3 (Base64url) via email/chat | CLI o Web Terminal | La passphrase va scambiata su un canale separato; nessuna forward secrecy |
| Integrità e provenienza | Verificare che una busta provenga da una chiave nota | `keygen`, `--sign-key`, `--verify-key`, `--require-signature` | Le firme Ed25519 non sono post-quantum; custodire la chiave privata |
| Editor (VS Code) | Cifrare/decifrare selezioni | Estensione `vscode-kryptogram` (usa la CLI installata) | Testo in chiaro transita brevemente in un temp privato |
| Obsidian | Visualizzare glifi e conservare buste NXS3 | Plugin `obsidian-kryptogram` | Il plugin non cifra né decifra |
| Agente AI che deve cifrare file | Cifrare verso la tua chiave pubblica senza poter decifrare ("AI cieca") | `encrypt --v4 --to ... --no-passphrase`, server MCP ([mcp.md](./mcp.md)) | KRG4 in anteprima; la chiave segreta (`.krgid`) e le quote non vanno mai sul server |
| Cold storage fisico | Se serve segretezza, incidere/stampare una **busta NXS3** o usare metodi dedicati (es. BIP-39 con passphrase, Shamir) | CLI | **Non** affidare seed phrase ai soli glifi |
| Backup a lungo termine | Archiviare buste NXS3 insieme alla specifica | `docs/spec-nxs3.md` | Conservare anche i vettori di test e la versione del software |

## Integrazione con CycleLab Terminal

`kryptogram/cyclelab.py` è un connettore sperimentale per il progetto CycleLab dell'autore: cifra pacchetti di dati (ad es. modelli o
configurazioni) con NXS3 e li carica in memoria al momento dell'uso.

- Cifratura at-rest di file con la stessa busta NXS3 (passphrase + Argon2id).
- Firma opzionale Ed25519 dei pacchetti, verificata in decifratura.
- Limiti: Python non azzera la memoria in modo affidabile; un host compromesso espone i segreti in RAM; un keystore
  cifrato con passphrase non sostituisce un vero secret manager/HSM.
- Per segnali firmati tra servizi la firma Ed25519 autentica il messaggio ma non impedisce il replay: servono nonce,
  timestamp e verifica lato ricevente (non forniti dal formato).

Il piano di difesa anti-scraping è in [plans/ANTISCRAPING_IP_DEFENSE_9P_PLAN.md](./plans/ANTISCRAPING_IP_DEFENSE_9P_PLAN.md) (documento storico).

## Roadmap sicurezza

1. Audit crittografico indipendente (anche di KRG4 e dei destinatari a chiave pubblica).
2. La modalità a chiave pubblica con KEM ibrido **ML-KEM-1024 + ECDH P-384** è implementata in anteprima in KRG4 ([spec-krg4-recipients.md](./spec-krg4-recipients.md)); resta da fare la revisione esterna.
3. Release firmate ([RELEASE.md](./RELEASE.md)) e verifica di interoperabilità continua Python/Web con i vettori NXS3 e KRG4.
