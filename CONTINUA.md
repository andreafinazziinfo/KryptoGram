# Continuazione dei lavori in cloud

Stato al 13 dicembre 2026. Serve a riprendere il lavoro in una **nuova chat cloud** senza perdere il filo.
Le cose da fare per forza sul tuo PC sono in [`LOCAL_TODO.md`](./LOCAL_TODO.md).

## Dove siamo

- PR #1–#10 unite in `main`: audit, NXS3, YubiKey, rinomina, Web Terminal, release, KRG4, recupero, Web Terminal KRG4 e
  Fase C (destinatari a chiave pubblica ML-KEM-1024 + P-384, AI cieca).
- PR #18: server MCP per Proxmox, solo cifratura e verifica. Unita in `main`.
- PR #19: libsodium 0.8.4, hash-wasm 4.13.0, jsdom 31 e copie vendorizzate in `web/vendor/`. Unita in `main`.
- PR #20: manuale d'uso ([docs/MANUALE.md](./docs/MANUALE.md)) e documentazione allineata al codice. Unita in `main`.
- PR #21: Actions v7, pip-audit 2.10.1, jsdom 31.1.0 (sostituisce le PR di Dependabot). Unita in `main`.
- PR #22: firma verificata prima di chiedere passphrase, identità o quote.
- `migrate --to v4`: il chiaro resta solo in RAM, il KRG4 cifrato va diretto sul file di destinazione.
- Pacchetto per la revisione esterna (`docs/review/`, `scripts/make_review_bundle.py`): pronto, la revisione non è ancora iniziata.

Il piano del miglioramento in cloud è completato. Resta quasi tutto lato locale (prove su PC, telefono, YubiKey e
Proxmox), più le voci qui sotto.

## Cosa resta (cloud)

1. Quando esce lo standard HQC (FIPS 207, atteso nel 2027): valutare la suite KEM di riserva prevista dal piano.
2. Revisione esterna indipendente prima di rendere KRG4 il formato predefinito. **Il pacchetto per il revisore è pronto**
   in [`docs/review/`](./docs/review/REVIEW.md) (`REVIEW.md`, `PRIMITIVES.md`, `THREAT_MODEL.md`, `QUESTIONS.md`,
   `KNOWN_ISSUES.md`) e si genera con `python scripts/make_review_bundle.py`. Mancano solo i passi che spettano a te
   (scegliere il revisore, inviare il pacchetto, ricevere il rapporto: `LOCAL_TODO.md`, sezione 10). Prima, in cloud,
   si possono correggere i punti «da correggere» di `docs/review/KNOWN_ISSUES.md` (in particolare KI-4, KI-18, KI-19).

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
