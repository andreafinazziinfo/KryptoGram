# Continuazione dei lavori in cloud

Stato al 28 dicembre 2026 (PR #1–#58 unite; ogni PR fino alla #58 è in `main`). Serve a riprendere il lavoro in una **nuova chat cloud** senza perdere il filo.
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
- PR #54: secondo audit indipendente (`docs/review/AUDIT_2026-12_ROUND2.md`, AUD2-1..12). PR #55: release con hash,
  documentazione allineata, vettori RFC 4231 nel web (AUD2-4, AUD2-12, KI-25). PR #56: server MCP (`recovery_rid`, voci
  verificate una per una, test MCP obbligatori in CI: AUD2-1, AUD2-5, AUD2-7). PR #57: script per le impostazioni di
  sicurezza di GitHub (`scripts/apply_github_settings.sh`, da eseguire dal PC). PR #58: `identity rewrap`, scrittura atomica
  NXS3, niente segreti in `repr`, niente impronta per i segreti-passphrase (AUD2-2, 3, 6, 10, 11). Il secondo audit è
  chiuso: AUD2-8 e AUD2-9 sono informativi e restano accettati. Stato per finding in `AUDIT_2026-12_ROUND2.md`.

Il piano di correzione dell'audit in cloud è completato. Le due decisioni sono prese e attuate: **AUD-10** (impegno sulla
chiave `KEY_COMMIT` obbligatorio in KRG4, `decrypt --allow-uncommitted` per le buste dell'anteprima) in PR #52, e **KI-26**
(passphrase normalizzata NFC, con un solo ripiego sulla forma grezza; NFC e non NFKC per NIST SP 800-63B rev. 4) in PR #53.
AUD-5 resta mitigato; restano KI-30 (limiti accettati) e KI-31 (codifica di `--passphrase-stdin` su Windows, da provare:
`LOCAL_TODO.md`). I punti di `docs/review/KNOWN_ISSUES.md` ancora «da correggere» si riducono a KI-7 (prima release,
quindi da te); KI-5 è migliorato con limiti residui accettati. Restano le prove lato locale (PC, telefono, YubiKey,
Proxmox, browser) e le voci qui sotto. PC, server MCP e Web Terminal vanno aggiornati insieme (formato KRG4 cambiato).

## Cosa resta (cloud)

Voci «da verificare» di `docs/review/KNOWN_ISSUES.md` ancora aperte per il lavoro in cloud: **KI-1** (combinatore del KEM
ibrido: il secondo audit lo ritiene corrispondente alle bozze CFRG, ma il testo va riletto sull'originale; la firma
composita non segue RFC 10073), **KI-8** (browser reali: in locale), **KI-21** (TOCTOU MCP: resta `verify_file`, che riapre
il percorso per nome), **KI-23** (`_open_partial` cancella un `.partial` altrui), **KI-29** (misure di temporizzazione:
file di molti GiB non provati) e **KI-31** (`--passphrase-stdin` su Windows: da provare in locale). KI-14 e KI-27 sono
accettabili secondo il secondo audit (decisione da prendere); KI-25 è corretto (PR #55). Una PR dedicata per voce.

Difetti residui noti, senza voce KI, da correggere con PR dedicate:

1. **`glyphs._write_private`** (`kryptogram/glyphs.py`) segue i symlink e non scrive in modo atomico: è la stessa classe di
   AUD2-6, rimasta fuori da PR #58. Correzione: `v4.atomic_write`.
2. **`decrypt --force` di KRG4 verso file speciali** (pipe, `/dev/*`, cartelle): da riesaminare con la scrittura atomica
   (PR #58 rifiuta le destinazioni non regolari per i formati vecchi e per i file 0600 della CLI).
3. **Divergenza `web/nxs3.js` e Python con `ts` < 0**: il browser e Python non trattano allo stesso modo un `meta.ts`
   negativo (KI-16 copre solo `|ts| > 2^53-1`). Allineare e aggiungere un vettore.

Altro:

4. **HQC** (KEM di riserva): quando esce lo standard (FIPS 207, atteso nel 2027), valutare la suite di riserva prevista
   dal piano (KI-17).
5. **Revisione esterna umana indipendente** prima di rendere KRG4 il formato predefinito e togliere l'etichetta «anteprima»
   (rafforzata da AUD2-9: NXS3, il predefinito, non impegna sulla chiave). Il pacchetto per il revisore è in
   [`docs/review/`](./docs/review/REVIEW.md) e si genera con `python scripts/make_review_bundle.py --commit <hash>` da un
   commit di `main`: **rigeneralo** da un commit che contenga le PR #52–#58. I passi che spettano a te sono in `LOCAL_TODO.md`,
   sezione 10. Quando arriva il rapporto: una PR dedicata per ogni segnalazione.
6. **Audit interni**: due giri fatti (`AUDIT_2026-12.md`, `AUDIT_2026-12_ROUND2.md`). Dopo le correzioni del secondo giro basta
   una verifica mirata; un nuovo audit completo ha senso prima di una release. Non sostituisce la revisione umana del punto 5.

Prove che spettano a te (PC, YubiKey, Windows, browser, Proxmox, GitHub): `LOCAL_TODO.md`, compresi `identity rewrap` con una
YubiKey vera, le giunzioni NTFS in `scan`/`list_files`, l'aggiornamento delle identità `.krgid` vecchie e la distruzione delle
vecchie impronte di `recovery check`.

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
