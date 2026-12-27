# Continuazione dei lavori in cloud

Stato al 27 dicembre 2026 (PR #1–#53 unite, tranne la PR di documentazione #51 se ancora aperta). Serve a riprendere il lavoro in una **nuova chat cloud** senza perdere il filo.
Le cose da fare per forza sul tuo PC sono in [`LOCAL_TODO.md`](./LOCAL_TODO.md).

## Dove siamo

- PR #1–#10 unite in `main`: audit, NXS3, YubiKey, rinomina, Web Terminal, release, KRG4, recupero, Web Terminal KRG4 e
  Fase C (destinatari a chiave pubblica ML-KEM-1024 + P-384, AI cieca).
- PR #18: server MCP per Proxmox, solo cifratura e verifica.
- PR #19: libsodium 0.8.4, hash-wasm 4.13.0, jsdom 31 e copie vendorizzate in `web/vendor/`.
- PR #20: manuale d'uso ([docs/MANUALE.md](./docs/MANUALE.md)) e documentazione allineata al codice.
- PR #21: Actions v7, pip-audit 2.10.1 (sostituisce le PR di Dependabot); poi altre PR di Dependabot unite con CI verde
  (tra cui jsdom 31.3.0 e `@noble/post-quantum` 0.8.0 con bundle `noble-pq.min.js` ricostruito).
- PR #22: firma verificata prima di chiedere passphrase, identità o quote.
- PR #23: `migrate --to v4`, il chiaro resta solo in RAM e il KRG4 cifrato va diretto sul file di destinazione.
- PR #33: il worker KDF del Web Terminal accetta anche il salt da 32 byte di KRG4 (KI-18).
- PR #34: pacchetto per la revisione esterna (`docs/review/`, `scripts/make_review_bundle.py`).
- PR #35: documentazione allineata a `@noble/post-quantum` 0.8.0 e docstring di `pq.py` (KI-28).
- PR #36: i ganci di test `KRYPTOGRAM_TEST_FAST_KDF` / `KRYPTOGRAM_TEST_FAKE_FIDO2` richiedono anche
  `KRYPTOGRAM_ALLOW_TEST_HOOKS=1` (KI-4).
- PR #37: `identity from-recovery` rifiuta il segreto-passphrase di `recovery split --passphrase` (KI-2, KI-19).
- PR #38: allineamento della documentazione. PR #39: rapporto dell'audit indipendente (`docs/review/AUDIT_2026-12.md`).
- PR #40-#43: correzioni dell'audit (AUD-1 MCP senza `overwrite`; AUD-2/3 armatura e quota; AUD-4/5/6 PSK+FIDO2, avviso
  sui segreti, parziali orfani; AUD-7/8/9 supply chain con SHA e lockfile con hash). PR #44: stato delle correzioni nei
  documenti.
- PR #45: server MCP (AUD-12 filtri per nome normalizzati, AUD-13 dimensioni a potenza di 2 e niente percentuale di
  glifi, AUD-14 campo `recipient_rid` e `identity list --full`). PR #46: AUD-11/15/16 (`meta.ts` ≤ 2^53-1 in Python e
  Web, nota del worker KDF, header HTTP documentati, test). PR #47: meno copie dei segreti in memoria e azzeramento dove
  possibile (KI-5). PR #48: `cryptography>=48`. PR #49-#50: CI macOS (`macos-15`, solo Python 3.10, non bloccante;
  interoperabilità indipendente dalla matrice). PR #52: AUD-10, impegno sulla chiave in KRG4. PR #53: KI-26, passphrase
  NFC. PR #51: allineamento della documentazione.

Il piano di correzione dell'audit in cloud è completato. Le due decisioni sono prese e attuate: **AUD-10** (impegno sulla
chiave `KEY_COMMIT` obbligatorio in KRG4, `decrypt --allow-uncommitted` per le buste dell'anteprima) in PR #52, e **KI-26**
(passphrase normalizzata NFC, con un solo ripiego sulla forma grezza; NFC e non NFKC per NIST SP 800-63B rev. 4) in PR #53.
AUD-5 resta mitigato; restano KI-30 (limiti accettati) e KI-31 (codifica di `--passphrase-stdin` su Windows, da provare:
`LOCAL_TODO.md`). I punti di `docs/review/KNOWN_ISSUES.md` ancora «da correggere» si riducono a KI-7 (prima release,
quindi da te); KI-5 è migliorato con limiti residui accettati. Restano le prove lato locale (PC, telefono, YubiKey,
Proxmox, browser) e le voci qui sotto. PC, server MCP e Web Terminal vanno aggiornati insieme (formato KRG4 cambiato).

## Cosa resta (cloud)

1. Quando esce lo standard HQC (FIPS 207, atteso nel 2027): valutare la suite KEM di riserva prevista dal piano.
2. **Revisione esterna indipendente** prima di rendere KRG4 il formato predefinito e togliere l'etichetta «anteprima».
   Il pacchetto per il revisore è pronto in [`docs/review/`](./docs/review/REVIEW.md) (`REVIEW.md`, `PRIMITIVES.md`,
   `THREAT_MODEL.md`, `QUESTIONS.md`, `KNOWN_ISSUES.md`) e si genera con `python scripts/make_review_bundle.py` da un
   commit di `main`. I passi che spettano a te (scegliere il revisore, consegnare il pacchetto, confermare la finestra
   di divulgazione di 90 giorni, ricevere il rapporto) sono in `LOCAL_TODO.md`, sezione 10. Quando arriva il rapporto: una
   PR dedicata per ogni segnalazione. **Rigenera il pacchetto** da un commit di `main` che contenga #51, #52 e #53 (il formato KRG4 è
   cambiato dopo l'ultima consegna possibile): `scripts/make_review_bundle.py --commit <hash>` impacchetta solo il commit
   indicato.
3. **Nuovo audit completo con un agente indipendente**: fatto a dicembre 2026 (`docs/review/AUDIT_2026-12.md`); da ripetere
   dopo le correzioni più grandi o prima di una release, partendo da `docs/review/` e dal codice di `main`; ogni punto trovato diventa un lavoro
   dedicato. È un controllo in più, non sostituisce la revisione esterna umana del punto 2. Un **nuovo audit indipendente**
   ha senso ora, dopo il cambio di formato di #52 e la derivazione di #53, o prima della prima release.
4. **Da verificare** (voci «da verificare» di `docs/review/KNOWN_ISSUES.md`, ancora da lavorare): KI-1 (testo
   della bozza CFRG del combinatore KEM), KI-8 (browser reali, in locale), KI-14 (Padmé non controllato in lettura),
   KI-21 (TOCTOU MCP in sola lettura), KI-23 (`_open_partial`), KI-25 (HKDF/HMAC: vettori ufficiali per HMAC-SHA-512 nel
   browser), KI-27 (parametri KDF ostili: tetto più basso nel browser), KI-29 (misure di temporizzazione). KI-30 e KI-31 sono
   documentate. Si possono affidare a un lavoro dedicato (una PR per voce) o lasciare al revisore.

## Regole da rispettare (non negoziabili)

- Le passphrase non passano mai nella chat dell'AI; l'AI cifra ma non decifra mai (AI cieca).
- Nessun algoritmo inventato o segreto, nessuna cascata; i glifi sono solo presentazione.
- Il Web Terminal non firma mai. I formati vecchi (NXS3/NXS2/NEXA1) restano leggibili per sempre.
- Le chiavi segrete di release non vanno mai in CI o su GitHub.
- I ganci di test (`KRYPTOGRAM_TEST_FAST_KDF`, `KRYPTOGRAM_TEST_FAKE_FIDO2`) si usano solo in ambiente di test e con
  `KRYPTOGRAM_ALLOW_TEST_HOOKS=1`; mai per dati veri.
- Un ramo e una PR dedicata per ogni lavoro; sub-agent con Sonnet (Opus per le parti critiche) e controllo finale.
- Si unisce una PR solo con la CI verde, via REST con `gh api -X PUT repos/andreafinazziinfo/KryptoGram/pulls/<N>/merge
  -f sha=<hash della testa verificata>`, così non si unisce per sbaglio un commit diverso da quello controllato.
- Commit in italiano che terminano con i trailer `Co-Authored-By: Claude <modello> <noreply@anthropic.com>` e
  `Claude-Session: <URL della sessione>`.
- Le PR si aprono e si uniscono via REST (`gh api repos/andreafinazziinfo/KryptoGram/pulls ...`), perché GraphQL è
  bloccata nell'ambiente cloud (`gh pr create` non funziona).

## Prompt da incollare nella nuova chat

```text
Lavoriamo sulla mia repo https://github.com/andreafinazziinfo/KryptoGram. Leggi prima CONTINUA.md e LOCAL_TODO.md
su main, poi docs/spec-krg4.md e docs/spec-krg4-recipients.md.

Controlla lo stato delle PR aperte e della CI, poi completa quello che CONTINUA.md elenca in «Cosa resta (cloud)»
che ti indico (AUD-10 e KI-26 sono già corrette in #52 e #53). Lancia sub-agent con Sonnet (Opus per le parti critiche di sicurezza) con file assegnati senza
sovrapposizioni; poi controlla tu il loro lavoro ed esegui tutti i test: pytest, ruff check ., mypy --config-file
mypy.ini -p kryptogram, bandit -q -ll -r kryptogram, gli script in tests/vectors con --check, cd web && npm test,
python run_ci.py. Una PR dedicata per ogni lavoro; segui la CI fino al verde. Aggiorna LOCAL_TODO.md e CONTINUA.md.
Rispetta le «Regole da rispettare» di CONTINUA.md (merge solo a CI verde con `-f sha`, trailer nei commit, PR via
REST). Rispondi in italiano.
```
