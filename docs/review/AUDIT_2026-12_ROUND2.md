# Audit indipendente KryptoGram, secondo giro (dicembre 2026)

> Fotografia del commit `b71f99c`. Lo stato delle correzioni è nella tabella «Stato delle correzioni» qui sotto (sezione 1); il dettaglio è in `KNOWN_ISSUES.md` e nel `CHANGELOG.md`. Il testo dei finding (sezioni 1-8) resta quello originale.

Revisore: agente AI indipendente, senza contesto precedente (non sostituisce una revisione umana esterna). Data: 2026-12-27.
Oggetto: `https://github.com/andreafinazziinfo/KryptoGram`, `main` @ `b71f99c` (clone locale, codice non modificato).
Finding numerati `AUD2-N`; quelli del primo giro sono `AUD-N` (`AUDIT_2026-12.md`).

Metodo: (1) lettura del codice senza aprire `docs/review/`; (2) confronto con `KNOWN_ISSUES.md`, `QUESTIONS.md`,
`THREAT_MODEL.md` e il primo rapporto; (3) suite e PoC locali, chiavi generate al volo, nessun segreto reale. I PoC non sono nel repo.

## 1. Verdetto

**Nessun finding critico o alto.** Non ho trovato modi per leggere una busta senza i segreti giusti, per alterarla senza
che si noti, né per far decifrare qualcosa all'AI collegata via MCP.

- L'**impegno sulla chiave** (AUD-10) è corretto: posizione, copertura, uniformità dell'errore e rifiuto delle buste senza
  impegno reggono su tutte le strade di apertura provate.
- La **normalizzazione NFC** (KI-26) è corretta: al massimo due tentativi, stesso comportamento in Python e JS salvo i limiti
  già dichiarati in KI-30.
- Il problema principale è nel **server MCP**: `recipient_rid` protegge solo il destinatario principale. Chi sostituisce il
  file della chiave di **recupero** legge ogni nuovo file, e il proprietario non se ne accorge perché continua ad aprirli (AUD2-1).
- Il resto sono difetti di bordo: il consiglio di `scan` sui `.krgid` vecchi porta la chiave segreta in chiaro su disco
  (AUD2-2), l'impronta di `recovery check` è un oracolo sulle passphrase (AUD2-3), la CI salta i test MCP reali (AUD2-5).

Totale: 1 MEDIA, 6 BASSE, 5 INFORMATIVE.

### Stato delle correzioni

Aggiornato dopo l'unione delle PR #55, #56 e #58 (tutte in `main`). I lavori in sospeso sono in `CONTINUA.md` e `LOCAL_TODO.md`.

| Finding | Gravità | Stato | PR | Nota |
| --- | --- | --- | --- | --- |
| AUD2-1 | MEDIA | **corretto** | #56 | campo `recovery_rid`; con `recovery` e senza impronta il server avvisa su stderr, con impronta diversa non parte |
| AUD2-2 | BASSA | **corretto** | #58 | `identity rewrap --name NOME [--backup]`; nota di `scan` corretta; avvisi su `decrypt --identity` e su `decrypt` di un `.krgid`. Resta da eseguire sulle identità vecchie (`LOCAL_TODO.md`) e da provare con una YubiKey vera |
| AUD2-3 | BASSA | **corretto** | #58 | `recovery check` non stampa più l'impronta dei segreti-passphrase; le impronte già annotate vanno distrutte (`LOCAL_TODO.md`) |
| AUD2-4 | BASSA | **corretto** | #55 | `release.yml` installa solo da lockfile con hash e usa `--no-build-isolation`; il workflow gira solo sui tag, prova su un tag di test in `LOCAL_TODO.md` sez. 9 |
| AUD2-5 | BASSA | **corretto** | #56 | `mcp` nell'extra `dev`; `CI_REQUIRE_MCP=1` nel job `test-matrix` trasforma lo skip in errore |
| AUD2-6 | BASSA | **corretto** | #58 | scrittura atomica anche per NXS3/NXS2/NEXA1 e per gli altri file 0600 della CLI; resta `glyphs._write_private` (vedi `CONTINUA.md`) |
| AUD2-7 | BASSA | **corretto, prova su Windows in sospeso** | #56 | ogni voce di `scan`/`list_files` è verificata (symlink, giunzioni, reparse point, `realpath`); giunzione provata solo simulata (`LOCAL_TODO.md`) |
| AUD2-8 | INFORMATIVA | **accettato, documentato** | — | informativo: nessuna correzione al codice. Il canale temporale (numero di derivazioni Argon2id con passphrase non NFC) resta come descritto nel finding e nella specifica («Passphrase», punto 6); irrilevante nell'uso previsto |
| AUD2-9 | INFORMATIVA | **accettato, documentato** | — | informativo: nessuna correzione al codice. NXS3 non impegna sulla chiave e il formato è congelato (come per gli slot FIDO2, KI-10/AUD-10); un motivo in più per la revisione esterna prima di rendere KRG4 predefinito |
| AUD2-10 | INFORMATIVA | **corretto** | #58 | `repr` senza segreti, errori sui metadati senza JSON in `__cause__`/`__context__` |
| AUD2-11 | INFORMATIVA | **corretto** | #58 | metadati NXS3/NXS2 anomali danno `EnvelopeError` |
| AUD2-12 | INFORMATIVA | **corretto** | #55 | sette testi allineati al codice |

Voci KI collegate: KI-25 corretto (#55, vettori RFC 4231 nel web); KI-21 e KI-23 restano «da verificare» (la lettura dal descrittore di #56 riduce il TOCTOU ma non è stata ancora riesaminata, né è cambiato `_open_partial`).

## 2. Voti (1-10)

| Sezione | Voto | Primo giro | Motivazione |
| --- | --- | --- | --- |
| Crittografia del formato | **9** | 8 | Impegno verificato prima di ogni blocco, legato all'header e coperto da `content_key` e firma. Nessun downgrade trovato. Resta la firma composita non IETF; NXS3, il predefinito, non ha impegno (AUD2-9). |
| Implementazione Python | **8** | 7 | 60 000 intestazioni mutate: solo `EnvelopeError`. Restano la scrittura non atomica di `decrypt --force` NXS3 (AUD2-6) e due eccezioni non previste sui metadati NXS3 (AUD2-11). |
| Server MCP | **7** | 7 | Nessuna superficie di lettura, nessun `overwrite`, metadati arrotondati. Ma la chiave di recupero non è fissata (AUD2-1); `scan` riapre per nome e su Windows può seguire le giunzioni (AUD2-7, KI-21). |
| Web Terminal | **8** | 8 | 20 000 buste mutate: stesso esito strutturale di Python. HMAC conforme a RFC 4231. Mai provata in browser reali (KI-8). |
| Gestione dei segreti | **7** | 6 | Meno copie, azzeramenti corretti, nessuna regressione trovata. Restano `repr` con segreti (AUD2-10), l'impronta di `recovery check` (AUD2-3) e il percorso `.krgid` (AUD2-2). |
| Supply chain / CI | **7** | 5 | Tutti gli SHA delle Actions corrispondono al tag dichiarato, lock con hash, attestazioni solo su tag. Ma la release installa il backend di build senza hash (AUD2-4) e `main` non è protetto (KI-7). |
| Test | **8** | 7 | 1202 test Python e 144 web, vettori riproducibili, buoni test sull'impegno. I test sugli strumenti MCP registrati non girano nelle PR (AUD2-5). |
| Documentazione | **7** | 7 | Molto onesta e dettagliata; alcune frasi non seguono più il codice (AUD2-12). |

## 3. Finding

Stato: **CONFERMATO (PoC)** = riprodotto eseguendo codice; **PLAUSIBILE** = letto o solo simulato.

### AUD2-1: MEDIA, CONFERMATO (PoC)
**La chiave di recupero del server MCP non è fissata: chi sostituisce quel file legge tutti i nuovi file, senza sintomi.**
- Dove: `kryptogram/mcp_server.py:183` (`_check_recipient_rid` solo per `recipient`), `:186` (`recovery` caricata senza controllo).
- Scenario: `recipient_rid` è impostato. L'attaccante (fuori dagli strumenti MCP, stesso presupposto di AUD-14) sostituisce
  `recupero.krgpub` con la propria chiave. Al riavvio il server parte e ogni busta ha uno slot per l'attaccante.
- PoC: server partito; la stessa busta si apre sia con l'identità dell'attaccante sia con quella del proprietario.
- Perché MEDIA: `docs/mcp.md` lo dichiara come limite («lasciato al confronto con `--check`»), ma il caso è **peggiore** di
  AUD-14. Lì il proprietario non apre più i file e se ne accorge; qui tutto sembra funzionare.
- Correzione: campo `recovery_rid` con le stesse regole; se `recipient_rid` è presente e `recovery` è configurata,
  **rifiutare l'avvio** senza `recovery_rid`; avviso su stderr all'avvio se mancano entrambe le impronte.

### AUD2-2: BASSA, CONFERMATO (PoC)
**Per un `.krgid` senza impegno `scan` consiglia una procedura che scrive in chiaro la chiave segreta e può rompere l'identità.**
- Dove: `kryptogram/tools.py:235` (nota «decrypt --allow-uncommitted, poi encrypt --v4»), `kryptogram/identity.py:253`
  (`allow_uncommitted=True` senza avviso; `legacy_passphrase` ignorato).
- Scenario: l'utente lancia `kryptogram scan` sulla cartella delle identità, vede «migrare» e segue il consiglio.
- PoC: `decrypt --allow-uncommitted` scrive 113 byte, cioè la chiave segreta intera (la specifica promette che «non esiste mai
  in chiaro su disco»). Dopo `encrypt --v4` il file è rifiutato («contiene l'identita' 'chiaro.bin', non 'io'»), a meno che il
  file in chiaro avesse per caso il nome dell'identità.
- Inoltre aprendo un'identità senza impegno, o con la passphrase nella forma vecchia, non compare alcun avviso (stderr vuoto), e
  non esiste un comando per ricifrarla.
- Correzione: `kryptogram identity rewrap NOME` (tutto in memoria, scrittura atomica, verifica prima della sostituzione), utile
  anche per cambiare passphrase; nota di `scan` specifica per i `.krgid`; avviso in `load_identity`/CLI.

### AUD2-3: BASSA, CONFERMATO (PoC)
**L'impronta di `recovery check` permette di indovinare offline una passphrase divisa in quote.**
- Dove: `kryptogram/recovery.py:503` (primi 32 bit di `SHA-256(seed)`), stampata a `:840`.
- Scenario: con `recovery split --passphrase` il segreto è una cornice a bassa entropia. L'output del controllo trimestrale sembra
  innocuo («il segreto non viene mostrato») e può finire in un log, in una foto o in un appunto. Chi lo vede filtra un
  dizionario con un solo SHA-256 per tentativo, senza Argon2id.
- PoC: `estate2026` ritrovata tra 15 000 candidati in 0,02 s, in Python puro. A 32 bit restano falsi positivi su dizionari enormi,
  ma i candidati superstiti sono pochissimi.
- Con un segreto casuale di `recovery new` (almeno 128 bit) il problema non esiste.
- Correzione: non stampare l'impronta se `decode_passphrase_secret(seed)` riconosce la cornice, oppure calcolarla con Argon2id.

### AUD2-4: BASSA, CONFERMATO (PoC)
**Il job che costruisce la release esegue `setuptools` e `wheel` scaricati senza hash.**
- Dove: `.github/workflows/release.yml:58` (`pip install --no-deps -e .` con isolamento di build attivo), `:56`
  (`pip install --upgrade pip`, anch'esso senza hash).
- Scenario: una versione malevola di `setuptools`, `wheel` o `packaging` su PyPI viene eseguita nel job `build` **prima** della
  creazione di sdist e wheel, che poi ricevono checksum e attestazione Sigstore validi. Il commento nel workflow dichiara di voler
  evitare proprio questo, ma lo fa solo nel passo successivo.
- PoC: stesso comando in locale con `-v`: `Collecting setuptools>=64`, `Collecting wheel`, `Successfully installed packaging-26.4
  setuptools-84.2.1 wheel-0.48.0`.
- Correzione: spostare la suite in un job separato da cui `build` dipende; oppure installare prima `requirements-release.lock` e usare
  `--no-build-isolation`. Togliere l'aggiornamento di pip o fissarlo con hash.

### AUD2-5: BASSA, CONFERMATO (PoC)
**I test sugli strumenti MCP realmente registrati non girano in nessun job delle PR.**
- Dove: `pyproject.toml:34` (l'extra `dev` non contiene `mcp`); `ci.yml`, job `test-matrix` e `interop` (`pip install -e .[dev]`);
  `tests/test_mcp_server.py`, quattro `importorskip("mcp")`.
- Effetto: sono saltati `test_registered_tools_cannot_decrypt_or_read_contents` (la correzione di AUD-16),
  `test_wrapper_lists_only_allowed_tools`, `test_wrapper_call_encrypts_and_errors_are_italian` e
  `test_aud1_wrapper_ignores_or_rejects_extra_overwrite`. Sono i test della promessa «AI cieca» e girano solo in `release.yml`.
- Prova: con `.[dev]` risultano saltati; con `requirements-dev.lock` passano tutti e quattro.
- Correzione: aggiungere `mcp` all'extra `dev` e, in CI, una variabile che trasformi lo skip in errore (come `CI_REQUIRE_NOBLE`).

### AUD2-6: BASSA, CONFERMATO (PoC)
**`decrypt --force` di una busta NXS3 scrive il chiaro nel file esistente: segue i symlink, mantiene i vecchi permessi durante la
scrittura e non è atomico.**
- Dove: `kryptogram/cli.py:251-271` (`_write_private`, `O_TRUNC` senza `O_NOFOLLOW`, `chmod` solo dopo), usato a `:508`.
- PoC: file preesistente 0644, il chiaro è scritto con modo 0644 e solo dopo diventa 0600; con un symlink viene sovrascritto il
  bersaglio. Per lettura: un'interruzione a metà lascia il file troncato.
- KRG4 non è toccato (usa `atomic_write`). La GUI passa sempre `--force`.
- Correzione: usare `v4.atomic_write(path, overwrite=force)` anche qui.

### AUD2-7: BASSA, PLAUSIBILE (simulato, serve Windows)
**Su Windows `scan` e `list_files` del server MCP possono seguire una giunzione NTFS fuori dalle cartelle autorizzate.**
- Dove: `kryptogram/tools.py:314-330` (`os.walk` più `is_symlink`), `kryptogram/mcp_server.py:362-385` (nessun controllo `_inside` sui
  file trovati). Una giunzione non è un symlink per `is_symlink()`, e `os.walk` controlla solo i symlink.
- Prova: simulando `is_symlink=False` su una cartella che punta fuori, `scan` elenca tipo e nome del file esterno.
- Effetto: nomi, tipo di busta e ordine di grandezza; mai il contenuto. L'AI non può creare giunzioni con gli strumenti MCP.
- Correzione: in `_entries` tenere solo i file con `realpath` dentro `allowed_roots`; chiude anche parte di KI-21.

### AUD2-8: INFORMATIVA, CONFERMATO (PoC)
**Il numero di Argon2id distingue «slot aperto ma impegno errato» da «slot non aperto» se la passphrase non è in forma NFC.**
- Dove: `kryptogram/v4.py:1008` (l'impegno è verificato fuori da `attempt`) e `:1310`; stesso schema in `web/krg4.js` con YubiKey.
- PoC: con PASS_SLOT 1 derivazione nel primo caso, 2 nel secondo; messaggio identico.
- È il comportamento descritto nella specifica («Passphrase», punto 6), ma il canale temporale non è citato. Serve un attaccante che
  proponga molte buste e misuri i tempi, più una passphrase non normalizzata: irrilevante nell'uso previsto.
- Correzione: una riga in specifica; oppure verificare l'impegno dentro `attempt`.

### AUD2-9: INFORMATIVA, CONFERMATO (PoC)
**NXS3, il formato predefinito, non impegna sulla chiave nemmeno con la sola passphrase.**
- Dove: `kryptogram/crypto.py` (`_unpack_nxs3`). `KNOWN_ISSUES.md` cita solo gli slot FIDO2.
- PoC: busta il cui tag è valido per **due** passphrase scelte. Con quelle due l'errore è «Plaintext interno corrotto», con
  un'altra è «Autenticazione fallita»: è un oracolo a partizione.
- Limiti: serve un servizio automatico che apra buste altrui con la tua passphrase e riveli l'esito. Per ragionamento, non per prova:
  due contenuti entrambi **validi** richiederebbero di forzare intestazione interna e JSON sotto due chiavi, fuori portata.
- Correzione: documentarlo. È un motivo in più per rendere KRG4 il predefinito dopo la revisione esterna.

### AUD2-10: INFORMATIVA, CONFERMATO (PoC)
**Segreti ancora visibili in `repr` ed eccezioni.**
- `recovery.Recovered` (`recovery.py:392`) mostra il seme, `recovery.Share` (`:208`) il payload della quota, `crypto.DecryptResult`
  (`crypto.py:178`) il chiaro. Con metadati JSON malformati ma autentici, `__cause__.doc` contiene il JSON decifrato, `orig` compreso
  (`v4.py:500`; per lettura anche `crypto.py:663`).
- La CLI non li stampa: il rischio riguarda chi usa la libreria con log o tracciamento degli errori.
- Correzione: `field(repr=False)` e `raise ... from None` sui metadati.

### AUD2-11: INFORMATIVA, CONFERMATO (PoC)
**Metadati NXS3 anomali sollevano eccezioni diverse da `EnvelopeError`.**
- Dove: `crypto.py:677` (`"p": []` dà `TypeError`, con traceback nella CLI) e `:663` (JSON molto annidato dà `RecursionError`).
- Serve conoscere la passphrase, quindi l'effetto è solo robustezza. KRG4 gestisce già entrambi i casi.
- Correzione: riportare in NXS3 gli stessi controlli di `v4._parse_meta`.

### AUD2-12: INFORMATIVA (lettura)
**Documentazione non allineata al codice.**

| File | Frase | Realtà |
| --- | --- | --- |
| `docs/spec-recovery.md:19-22` | lo slot di recupero «NON esiste», il TLV `recipients` è «riservato e rifiutato» | implementato |
| `README.md:251`, `recovery.py:586` (stampato sulle quote) | `combine` «propone la correzione» | dal fix AUD-3 indica solo la posizione |
| `docs/spec-krg4.md:33-35` | flag «bit 2..7 = 0», `kdf_id` solo 0x01 | bit 2 e 3 e `kdf_id` 0 sono in uso (`spec-krg4-recipients.md`) |
| `docs/spec-krg4.md:282` | supporto nella Web Terminal da fare | fatto |
| `docs/review/REVIEW.md:25` | correzioni unite «tranne AUD-10» | AUD-10 è unito (PR #52) |
| `docs/review/REVIEW.md:38` | impegno «derivato dalla chiave del contenuto» | derivato dalla DEK o da `pw_key`, non da `content_key` |
| `kryptogram/kem.py:17` | `cryptography` >= 47 | minimo 48 (PR #48) |

## 4. Aree prioritarie: cosa ho controllato

**(a) Impegno sulla chiave (eseguito).** Sei strade: passphrase, FIDO2, identità, PASS_SLOT, PSK, destinatari più FIDO2.
In ognuna impegno alterato, ultimo byte alterato e segreto errato danno stesso tipo e stesso messaggio. Togliendo il TLV la
busta è rifiutata, e con `--allow-uncommitted` fallisce l'autenticazione: nessun downgrade. L'assenza dell'impegno è controllata
prima di firma e KDF, il valore dopo la KDF e prima dei blocchi, con confronto a tempo costante (lettura). Il recupero usa la
stessa strada delle identità.

**(b) Passphrase (eseguito).** Vettori Unicode riproducibili da Python e letti dal web. Confermati i limiti KI-30:
`U+16D67 U+16D67` è composto da Node 22 (Unicode 17) e non da Python 3.13 (Unicode 15.1); un surrogato isolato è rifiutato da Python e sostituito da JS. Duress
(lettura): passphrase reale e di coercizione costano lo stesso numero di KDF.

**(c) Azzeramento (lettura, più suite).** Nessuna regressione: le `memoryview` sono consumate prima dell'azzeramento e gli errori
passano da `finally`. Residui in AUD2-10.

**(d) MCP (eseguito).** Nessuno strumento restituisce contenuti. Per nome passano `quotaRecupero.txt` e `mieQuote.txt` (parole
unite), coerente con KI-22 «accettato».

**(e) Supply chain (eseguito).** 9 Actions su 9: lo SHA è quello del tag indicato. `pip-audit` sui tre lock e `npm audit`: nessuna
vulnerabilità nota. Il job `interop` non dipende dalla matrice. `continue-on-error` su macOS nasconde però anche i **veri**
fallimenti dei test, non solo il runner assente. GitHub riporta `main` con `protected: false` e nessun ruleset: con l'unione
automatica delle PR è la voce di KI-7 da fare per prima. Non c'è un'esecuzione pianificata di `pip-audit`.

**(f) Specifiche, codice, vettori (eseguito).** Tutti i generatori con `--check` passano; differenze solo testuali (AUD2-12).

## 5. Voci KI «da verificare»

| KI | Esito proposto | Prova |
| --- | --- | --- |
| KI-1 | **Chiudibile per il combinatore**, aperta per la firma | `draft-irtf-cfrg-hybrid-kems-12` definisce `KDF(ss_PQ, ss_T, ct_T, ek_T, label)`; `draft-irtf-cfrg-concrete-hybrid-kems-04` indica per MLKEM1024-P384 SHA3-256, etichetta `MLKEM1024-P384` e punti non compressi: coincide con `kem._combine`. Testi consultati tramite estrazione automatica della pagina, da rileggere sull'originale. Differenza: la bozza espande un seme da 32 byte con SHAKE-256, KryptoGram conserva 64 + 48 byte; non cambia `ek`, `ct` e `ss`. Confronto con noble: 2 test passati. RFC 10073 non verificata. |
| KI-8 | Resta aperta | servono browser reali e YubiKey |
| KI-14 | **Accettabile** | una busta con 300 000 byte di riempimento per 1 byte si apre: è solo un canale nascosto di chi già sceglie il contenuto |
| KI-21 | **Confermata, da correggere** (bassa) | scambiando la cartella tra i controlli, `verify_file` descrive un file esterno (tipo, dimensione, nota). Correzione: far leggere a `scan_file` il descrittore già aperto |
| KI-23 | **Confermata**, bassa | `encrypt_file` con `out_path="x.krg"` cancella un `x.krg.partial` altrui. Correzione: nome parziale casuale anche qui |
| KI-25 | **Chiudibile** | HMAC-SHA-512 JS conforme a RFC 4231 (casi 1, 2, 6); HKDF JS uguale a `node:crypto`; le tre copie Python coerenti con `cryptography`. Aggiungere i vettori RFC 4231 alla suite web |
| KI-27 | **Accettabile per la CLI** | caso peggiore (1 GiB, t=10, p=16): 5,1 s e circa 1 GiB su 2 CPU, il doppio con passphrase non NFC. Nel browser non misurato: resta consigliato un tetto più basso |
| KI-29 | **Chiudibile per gli slot** | 16 destinatari, mediane: slot 1 23,3-23,6 ms, slot 16 22,8 ms, nessuno 23,5 ms; differenze dell'ordine della variabilità tra prove. File di molti GiB non provati |
| KI-31 | **Confermata in simulazione** | busta creata con stdin letto in cp1252, poi non apribile con stdin UTF-8. Da provare su Windows |

## 6. Suite eseguite

Linux, Python 3.13.18, Node 22.23.5, utente root.

- `pytest` con `.[dev]`: **1202 passati, 17 saltati** (186 s). Con `requirements-dev.lock`: **1205 passati, 14 saltati**.
- Saltati con il lock: 10 per `liboqs` assente, più `blake3`, `tkinter`, un controllo di permessi non provabile da root e il
  confronto KEM con noble (quel clone non aveva `node_modules`; rieseguito a parte con `CI_REQUIRE_NOBLE=1`: passato).
- `npm ci && npm test`: **144 passati**, 0 saltati. `ruff`, `mypy`, `bandit -ll`: nessun problema.
- CI su `b71f99c`: tutti i 15 job verdi (Ubuntu e Windows con Python 3.10-3.13, macOS con 3.10).

## 7. Cosa non ho potuto verificare

- **Windows**: giunzioni, ACL al posto di 0600, `os.link` su NTFS/exFAT, codifica reale di stdin.
- **Browser reali e YubiKey reale** (KI-8); pressione di memoria di Argon2id a 1 GiB nel browser.
- **Firma SLH-DSA** in locale (manca `liboqs`): mi baso sul job `release-tools` verde.
- `release.yml` dall'inizio alla fine: nessun tag creato. Le impostazioni GitHub di dettaglio danno 403.
- Vettori ufficiali delle bozze CFRG (il sito non è raggiungibile per lo scaricamento diretto) e formato composito di RFC 10073.
- Letti solo in superficie: `alphabet.py`, `viewer.py`, `app.js`, estensioni VS Code e Obsidian.

## 8. Piano di miglioramento

Costo: **S** = fino a circa 50 righe con test, una PR; **M** = 50-250 righe con test, una PR; **L** = più PR o prove manuali.

| Priorità | Intervento | Chiude | Costo |
| --- | --- | --- | --- |
| 1 | `recovery_rid` obbligatorio quando si usa `recipient_rid` con `recovery`, avviso all'avvio, `docs/mcp.md` | AUD2-1 | S |
| 1 | Protezione di `main` con controlli obbligatori e regola sui tag `v*` (a mano, dal proprietario) | KI-7 (parte) | S |
| 2 | `mcp` nell'extra `dev`, skip vietato in CI | AUD2-5 | S |
| 2 | `identity rewrap`, nota corretta in `scan`, avvisi su `.krgid` vecchi | AUD2-2 | M |
| 2 | Release: test in un job separato, nessun backend senza hash | AUD2-4 | S |
| 3 | Niente impronta per i segreti-passphrase | AUD2-3 | S |
| 3 | `decrypt` NXS3 con scrittura atomica | AUD2-6 | S |
| 3 | MCP: `realpath` per ogni voce, `scan_file` sul descrittore, parziale con nome casuale | AUD2-7, KI-21, KI-23 | M |
| 4 | `repr=False`, `from None`, controlli sui metadati NXS3 | AUD2-10, AUD2-11 | S |
| 4 | Allineamento dei testi, note su NXS3 e sul canale temporale, vettori RFC 4231 nel web | AUD2-8, AUD2-9, AUD2-12, KI-25 | S |
| 5 | Prove su Windows 11, browser e YubiKey reali (dal PC del proprietario) | KI-8, KI-31, AUD2-7 | L |
| 6 | Revisione **umana** esterna di KRG4, poi eventuale passaggio a predefinito | KI-1, AUD2-9 | L |

**Serve un altro audit interno?** Non subito. Dopo le priorità 1-3 basta una verifica mirata delle correzioni. Il passo che
aggiunge più garanzie è la revisione umana esterna, insieme alle prove su dispositivi reali.
