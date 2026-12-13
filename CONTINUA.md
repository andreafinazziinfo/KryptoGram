# Continuazione dei lavori in cloud

Stato al 13 dicembre 2026. Serve a riprendere il lavoro in una **nuova chat cloud** senza perdere il filo.
Le cose da fare per forza sul tuo PC sono in [`LOCAL_TODO.md`](./LOCAL_TODO.md).

## Dove siamo

- PR #1–#9 unite in `main` (audit, NXS3, YubiKey, rinomina, web, release, KRG4, recupero, Web Terminal KRG4).
- PR #10 (`feature/fase-c`): Fase C completa, destinatari a chiave pubblica ML-KEM-1024 + P-384 e AI cieca.
- PR #11 (`feature/mcp-server`, sopra la #10): server MCP per Proxmox, solo cifratura e verifica.

Il piano del miglioramento in cloud è completato. Resta quasi tutto lato locale (prove su PC, telefono, YubiKey e
Proxmox), più le voci qui sotto.

## Cosa resta (cloud)

1. Unire la #10 e poi la #11 dopo che la CI è verde (la #11 va ribasata su `main` dopo la #10).
2. Facoltativo: `cli.py` può usare `tools.migrate_to_v4_stream` per scrivere direttamente sul file di destinazione.
3. Facoltativo: la CLI potrebbe verificare la firma di una busta per destinatari prima di sbloccare l'identità
   (richiede una prima passata sul file).
4. Quando esce lo standard HQC (FIPS 207, atteso nel 2027): valutare la suite KEM di riserva prevista dal piano.
5. Revisione esterna indipendente prima di rendere KRG4 il formato predefinito (vedi `LOCAL_TODO.md`, sezione 10).

## Regole da rispettare (non negoziabili)

- Le passphrase non passano mai nella chat dell'AI; l'AI cifra ma non decifra mai (AI cieca).
- Nessun algoritmo inventato o segreto, nessuna cascata; i glifi sono solo presentazione.
- Il Web Terminal non firma mai. I formati vecchi (NXS3/NXS2/NEXA1) restano leggibili per sempre.
- Le chiavi segrete di release non vanno mai in CI o su GitHub.
- Un ramo e una PR dedicata per ogni lavoro; sub-agent con Sonnet (Opus per le parti critiche) e controllo finale.

## Prompt da incollare nella nuova chat

```text
Lavoriamo sulla mia repo https://github.com/andreafinazziinfo/KryptoGram. Leggi prima CONTINUA.md e LOCAL_TODO.md
su main, poi docs/spec-krg4.md e docs/spec-krg4-recipients.md.

Controlla lo stato delle PR aperte e della CI, poi completa quello che CONTINUA.md elenca in «Cosa resta (cloud)»
che ti indico. Lancia sub-agent con Sonnet (Opus per le parti critiche di sicurezza) con file assegnati senza
sovrapposizioni; poi controlla tu il loro lavoro ed esegui tutti i test: pytest, ruff check ., mypy --config-file
mypy.ini -p kryptogram, bandit -q -ll -r kryptogram, gli script in tests/vectors con --check, cd web && npm test,
python run_ci.py. Una PR dedicata per ogni lavoro; segui la CI fino al verde. Aggiorna LOCAL_TODO.md e CONTINUA.md.
Rispetta le «Regole da rispettare» di CONTINUA.md. Rispondi in italiano.
```
