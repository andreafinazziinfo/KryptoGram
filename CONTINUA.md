# Continuazione dei lavori in cloud

Stato al 6 dicembre 2026. Questo file serve a riprendere il lavoro in una **nuova chat cloud** senza perdere il filo.
Le cose da fare per forza sul tuo PC restano in [`LOCAL_TODO.md`](./LOCAL_TODO.md).

## Dove siamo

PR aperte, in pila (ognuna si appoggia alla precedente; si uniscono in ordine):

| PR | Ramo | Contenuto | Stato |
|---|---|---|---|
| #1–#7 | vari | audit, NXS3, YubiKey, rinomina, web, release, KRG4 + recupero | pronte, CI verde |
| #8 | `feature/leftovers` | migrate in streaming, `recovery check`, `open` in RAM, nomi FIDO2 | pronta |
| #9 | `feature/web-krg4` | Web Terminal apre e verifica KRG4 | pronta |
| bozza | `feature/fase-c` | Fase C: destinatari a chiave pubblica ML-KEM-1024 + P-384, identità, AI cieca | **da completare** |

Fase C, già fatto e verificato (945 test passati, ruff/mypy/bandit puliti, `run_ci.py` verde):
`kryptogram/kem.py`, `kryptogram/identity.py`, RECIPIENTS/PASS_SLOT/PSK in `v4.py`, comandi `identity
new|list|export|from-recovery`, `encrypt --v4 --to/--to-recovery/--no-passphrase/--psk`, `decrypt
--identity/--recovery [--shares-file]`, vettori `tests/vectors/krg4_recipients_vectors.json`. Prova a mano riuscita:
cifratura `--to … --no-passphrase`, apertura con l'identità, rifiuto di un byte alterato e di una passphrase errata.

## Cosa manca

1. **Fase C, rifiniture**
   - `scan` su una busta solo-destinatari (kdf_id 0) mostra «Argon2id m=0 … ATTENZIONE: KDF sotto il profilo mobile»:
     deve dire «nessuna KDF (solo destinatari)» senza avviso.
   - Rivedere `cli.py`/`v4.py`/`identity.py` contro `docs/spec-krg4-recipients.md` (ordine dei controlli prima di
     qualsiasi decapsulazione, limiti n 1..16, nessun id dei destinatari, cancellazione delle chiavi in memoria).
   - Test CLI end-to-end di `identity from-recovery` + `encrypt --to-recovery` + `decrypt --recovery --shares-file`.
   - `tests/vectors/kem_noble_check.mjs` (confronto con `@noble/post-quantum` `ml_kem1024_p384`): agganciarlo al job
     `interop` della CI (serve `npm ci` in `web/`).
   - README, CHANGELOG e stato in `docs/spec-krg4-recipients.md`.
   - Togliere lo stato di bozza alla PR e aggiornare la descrizione.
2. **Server MCP** (nuova PR sopra la Fase C): `kryptogram/mcp_server.py` per il mini PC Proxmox con **solo** gli
   strumenti `encrypt` (sempre `--v4 --to`, senza segreti), `list`/`scan`, `verify` e `public_identity`. **Mai**
   decrypt, mai accesso a `.krgid` o quote; percorsi limitati a una allowlist di cartelle; test e `docs/mcp.md`.
3. **Documento del piano**: aggiornare la tabella «Stato» (PR #8, #9, Fase C, MCP).
4. **LOCAL_TODO.md**: aggiungere le prove del server MCP su Proxmox.
5. Facoltativo: `cli.py` può usare `tools.migrate_to_v4_stream` per scrivere direttamente sul file di destinazione.

## Regole da rispettare (non negoziabili)

- Le passphrase non passano mai nella chat dell'AI; l'AI cifra ma non decifra mai (AI cieca).
- Nessun algoritmo inventato o segreto, nessuna cascata; i glifi sono solo presentazione.
- Il Web Terminal non firma mai. I formati vecchi (NXS3/NXS2/NEXA1) restano leggibili per sempre.
- Le chiavi segrete di release non vanno mai in CI o su GitHub.
- Un ramo e una PR dedicata per ogni lavoro; sub-agent con Sonnet e controllo finale prima della PR.

## Prompt da incollare nella nuova chat

```text
Lavoriamo sulla mia repo https://github.com/andreafinazziinfo/KryptoGram. Leggi prima CONTINUA.md e LOCAL_TODO.md
sul ramo feature/fase-c, poi docs/spec-krg4.md e docs/spec-krg4-recipients.md.

Obiettivo: completare quello che CONTINUA.md elenca in «Cosa manca», in quest'ordine:
1) rifiniture della Fase C sul ramo feature/fase-c (la PR in bozza), poi togli la bozza;
2) server MCP in una nuova PR dedicata sopra feature/fase-c, solo strumenti che cifrano/verificano, mai decrypt;
3) aggiorna README, CHANGELOG, LOCAL_TODO.md (prove locali nuove) e CONTINUA.md.

Lancia sub-agent con Sonnet per i lavori, con file assegnati senza sovrapposizioni; poi controlla tu il loro lavoro
ed esegui tutti i test: pytest, ruff check ., mypy --config-file mypy.ini -p kryptogram, bandit -q -ll -r
kryptogram, gli script dei vettori con --check, cd web && npm test, python run_ci.py. Apri una PR dedicata per ogni
lavoro (le PR in pila, base = ramo precedente) e segui la CI fino al verde. Rispetta le «Regole da rispettare» di
CONTINUA.md. Rispondi in italiano.
```
