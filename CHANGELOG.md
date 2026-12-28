# Changelog

Formato ispirato a [Keep a Changelog](https://keepachangelog.com/it/1.1.0/).

## [Unreleased]

### Documentazione: chiusura del secondo audit
- Stato di AUD2-1..12 con i numeri di PR (#55, #56, #58; AUD2-8 e AUD2-9 informativi, accettati), `KNOWN_ISSUES.md` (KI-25, KI-21), numeri di `REVIEW.md` ricalcolati su `main` (1274 test Python, 152 web), `CONTINUA.md` e prove in `LOCAL_TODO.md` (rewrap con YubiKey, giunzioni su Windows, identità vecchie, impronte di `recovery check`). Nessun cambio di codice.

### Server MCP: impronta del recupero, voci verificate una per una, test MCP obbligatori in CI (AUD2-1, AUD2-7, AUD2-5)
- **AUD2-1**: nuovo campo opzionale `recovery_rid` in `mcp.toml` (64 esadecimali, confronto a tempo costante). Se il
  `recupero.krgpub` e' stato sostituito il server non parte; senza `recovery` il campo e' un errore. Se `recovery` e'
  configurata senza `recovery_rid` il server avvisa su stderr. Impronta: `kryptogram identity from-recovery`. `docs/mcp.md` e
  `docs/MANUALE.md` aggiornati; tolta la frase che lasciava il controllo al solo `--check`.
- **AUD2-7**: `scan` e `list_files` verificano **ogni** voce, non solo la radice: niente symlink, giunzioni NTFS o reparse
  point, `realpath` dentro `allowed_roots`; i metadati si leggono dal descrittore aperto con `O_NOFOLLOW`, ricontrollando
  tipo e identita' del file (meno TOCTOU). Test con symlink reali e giunzione simulata.
- **AUD2-5**: `mcp` entra nell'extra `dev`; nel job `test-matrix` `CI_REQUIRE_MCP=1` fa fallire (invece di saltare) i quattro
  test sugli strumenti registrati se l'SDK manca. I lockfile contenevano gia' `mcp`: non rigenerati.

### Release: catena di build tutta con hash; documentazione allineata; vettori RFC 4231 nel web (AUD2-4, AUD2-12, KI-25)
- **AUD2-4**: nel job `build` di `release.yml` i test non installano piu' `pip --upgrade` ne' `setuptools`/`wheel` senza hash:
  si installano `requirements-dev.lock` (contiene `pip` con hash) e `requirements-release.lock`, poi `pip install --no-deps
  --no-build-isolation -e .`. Il build resta con `--no-isolation` da `requirements-release.lock`. Provato in locale (due
  build con lo stesso `SOURCE_DATE_EPOCH` danno la stessa wheel); il workflow gira solo sui tag, la prova su un tag di
  test e' in `LOCAL_TODO.md` (sezione 9). Aggiornato `docs/RELEASE.md`. Documentato che solo la wheel e' riproducibile bit a bit (la sdist ha l'ora nell'intestazione gzip).
- **AUD2-12**: allineati sette testi al codice: `docs/spec-recovery.md` (slot di recupero ora implementato), `README.md` e
  testo stampato sulle quote (`combine` indica la posizione, non la correzione), `docs/spec-krg4.md` (flag bit 2 e 3,
  `kdf_id` 0, Web Terminal gia' fatta), `docs/review/REVIEW.md` (AUD-10 unito, impegno derivato dalla DEK o da `pw_key`),
  `kryptogram/kem.py` (`cryptography` >= 48).
- **KI-25**: nuovi test `web/test/rfc4231.test.js` con i casi 1-7 di RFC 4231 (HMAC-SHA-512) e gli ingressi di RFC 5869
  App. A per HKDF-SHA-512. Solo test, nessun cambio di codice produttivo.

### Secondo audit: segreti e CLI (AUD2-2, AUD2-3, AUD2-6, AUD2-10, AUD2-11)
- **AUD2-2**: nuovo comando `kryptogram identity rewrap --name NOME [--backup]`. Ricifra un `.krgid` nel formato attuale
  (impegno sulla chiave, passphrase normalizzata NFC) con la **stessa** passphrase, senza mai scrivere la chiave segreta in
  chiaro: busta nuova riaperta e confrontata in memoria, poi sostituzione atomica. Chiave pubblica e `rid` non cambiano; a
  ogni errore il file resta intatto. Con YubiKey ricrea gli slot delle stesse chiavette e rinuncia se ne manca una
  (`--fido2-name` per sceglierle). `--backup` tiene la busta precedente, cifrata, in `NOME.krgid.bak`.
- Per i `.krgid` senza impegno `scan` indica `identity rewrap` e non piu' `decrypt --allow-uncommitted`, che scriveva la
  chiave segreta in chiaro su disco. `decrypt --identity` avvisa se l'identita' e' da aggiornare; `decrypt` di un `.krgid`
  avvisa che scrivera' la chiave in chiaro.
- **AUD2-3**: `recovery check` non calcola ne' stampa piu' l'impronta se il segreto e' una passphrase
  (`recovery split --passphrase`): 32 bit di SHA-256 permettevano di provare un dizionario offline. Resta per i segreti
  casuali. API: `CheckResult.fingerprint` puo' essere `None`. **Se hai annotato o condiviso una di quelle impronte,
  distruggila**; se la passphrase non e' lunga e casuale, cambiala.
- **AUD2-6**: `decrypt --force` di NXS3/NXS2/NEXA1, e gli altri file scritti dalla CLI con 0600 (`encrypt` NXS3, `migrate`,
  `keygen`, `fido2 export`), usano la stessa scrittura atomica di KRG4: mai chiaro in un file con i vecchi permessi, un
  symlink di destinazione viene sostituito e non seguito, un'interruzione lascia il file esistente. Una destinazione che non
  e' un file regolare (`/dev/stdout`, pipe, cartella) e' ora rifiutata.
- **AUD2-10**: `repr` di `Recovered`, `Share`, `DecryptResult`, `V4Result` e `viewer.Opened` non mostra piu' segreti,
  chiaro e metadati; gli errori sui metadati non portano piu' il JSON decifrato in `__cause__` ne' in `__context__`.
- **AUD2-11**: metadati NXS3 anomali (`"p": []`, JSON molto annidato) danno `EnvelopeError` e non piu'
  `TypeError`/`RecursionError`; stessa correzione per NXS2 (metadati non oggetto, `h` non ASCII). I metadati validi sono
  accettati come prima.
- Nessun cambio di formato, vettori invariati. Test: `tests/test_audit2_cli_secrets.py`.

### Impostazioni GitHub in un comando
- Nuovo `scripts/apply_github_settings.sh` (con `--dry-run`): protezione di `main` (PR obbligatoria, controlli lint/mypy/security/web/interop e test Linux e Windows su Python 3.10 e 3.13, niente force push; macOS non obbligatorio), regola sui tag `v*`, ambiente `pypi` con revisore obbligatorio, Dependabot alerts e security updates, segnalazione privata, permessi del workflow in sola lettura. Da eseguire dal PC del proprietario (servono permessi di amministratore).

### KRG4: impegno sulla chiave obbligatorio (AUD-10, cambio di formato dell'anteprima) (PR #52)
- Ogni busta KRG4 porta il nuovo TLV `KEY_COMMIT` (0x0005): `HKDF-SHA512(DEK, salt, "KRG4 key commitment v1\0" || header, 32)`,
  o sulla chiave della passphrase se non ci sono slot. Chi apre lo verifica a tempo costante dopo aver ottenuto la chiave e
  prima di decifrare qualsiasi blocco. Un cifrante malevolo (anche l'AI) non puo' piu' costruire una busta con contenuti
  diversi per identita' diverse. Stesso controllo in Python e nel Web Terminal.
- Errore uniforme: slot che non si apre, DEK diversa, impegno alterato e blocco alterato danno lo stesso messaggio (prima, in
  una busta con destinatari, il blocco alterato ne dava uno diverso).
- **Compatibilita'**: le buste KRG4 create prima sono rifiutate («busta KRG4 senza impegno sulla chiave: ricifra»). Si
  recuperano con il nuovo `decrypt --allow-uncommitted`, poi si ricifrano; `scan` le segnala come «migrare». Le identita'
  `.krgid` esistenti si aprono ancora. Le versioni precedenti di KryptoGram non aprono le buste nuove. NXS3, NXS2 e NEXA1
  invariati.
- Vettori KRG4 rigenerati, con buste malevole (DEK diverse tra slot); buste vecchie congelate in
  `tests/vectors/krg4_uncommitted_vectors.json`. Test in `tests/test_key_commitment.py` e `web/test/krg4.test.js`.
- **Cosa fare con i file KRG4 dell'anteprima gia' creati:** aprirli con `kryptogram decrypt --allow-uncommitted` e
  ricifrarli. **PC, server MCP e Web Terminal vanno aggiornati insieme**: una versione precedente non apre le buste nuove
  e una nuova rifiuta le vecchie senza il flag.

### Passphrase con accenti: normalizzazione Unicode NFC (KI-26) (PR #53)
- La stessa passphrase accentata poteva dare chiavi diverse su sistemi diversi (`é` precomposto oppure `e` + accento). Ora i
  byte sono sempre `UTF-8(NFC(passphrase))` in cifratura e creazione (NXS3, KRG4, identita' `.krgid`, `migrate`, Web
  Terminal), con un solo modulo per lato: `kryptogram/passphrase.py` e `web/passphrase.js`.
- Scelta NFC e non NFKC: e' la forma indicata da NIST SP 800-63B rev. 4 e unisce solo scritture equivalenti dello stesso
  carattere. Legature, larghezza piena e spazio unificatore restano distinti dai caratteri normali, come prima.
- **I file esistenti si aprono ancora**: se la forma normalizzata non si autentica e quella digitata e' diversa, si prova
  anche quella, una volta sola (NXS3, KRG4, NXS2, NEXA1). La CLI, `view`/`open` e la pagina web avvisano che conviene
  ricifrare. Una Argon2id in piu' solo in quel caso o con una passphrase errata non normalizzata; con la YubiKey PIN e tocco
  restano uno solo.
- Nessun cambio di formato; passphrase solo ASCII identiche byte per byte; vettori esistenti invariati. Firma e policy
  restano prima di ogni KDF.
- Compatibilita': le versioni precedenti non aprono un file nuovo se NFC modifica la passphrase digitata. L'API
  `derive_key_argon2id` / `derive_dual_part_credential` normalizza anch'essa: `normalize=False` restituisce la chiave di prima.
  `recovery split --passphrase` conserva invece la forma esatta, per non perdere l'accesso ai file vecchi.
- Una passphrase non codificabile in UTF-8 da' un errore che non ne riporta piu' i caratteri.
- Nuovi vettori `tests/vectors/passphrase_unicode_vectors.json` (`--check` in CI, verificati anche dai test web). Limiti
  noti: KI-30 e KI-31 in `docs/review/KNOWN_ISSUES.md`.

### Documentazione: allineamento dopo l'audit (PR #51)
- Solo documentazione e commenti. `README.md`, `docs/MANUALE.md`, `SECURITY.md`, `web/README.md`: lockfile e
  `scripts/update_locks.sh`, matrice CI (macOS solo 3.10, non bloccante), `identity list --full` e `recipient_rid`, filtri e
  dimensioni dell'MCP, cosa si azzera in memoria e cosa no.
- Pacchetto per il revisore: sezione «Decisioni prese» in `docs/review/REVIEW.md` (AUD-10 e KI-26, con la motivazione),
  righe di codice e risultati dei test ricalcolati (1206 test Python, 144 test web), minimo `cryptography>=48` in `PRIMITIVES.md` e `pq-design.md`, tabella
  di stato di `AUDIT_2026-12.md` con le PR giuste. `CONTINUA.md` e `LOCAL_TODO.md` aggiornati; voci di questo changelog
  ordinate e con il numero di PR.
- Annotata una differenza minore: `web/nxs3.js` rifiuta un `ts` negativo, Python lo accetta.

### CI: macOS non bloccante, interoperabilita' indipendente (PR #50)
- Il job macOS (`continue-on-error`) e' informativo: il job di interoperabilita' non dipende piu' da `test-matrix`, cosi' un runner macOS mai assegnato non lo fa saltare. Linux e Windows restano bloccanti.

### CI: runner macOS esplicito e timeout (PR #49)
- I job `Test (..., macos-latest)` restavano senza runner e venivano annullati dopo 15-30 minuti, rendendo rossa la CI senza errori di codice. La matrice mantiene il nome `macos-latest`, ma ora usa il runner `macos-15`; aggiunto `timeout-minutes: 30` ai test. Su macOS resta solo Python 3.10 (capacita' dei runner scarsa); Linux e Windows coprono tutte le versioni.

### Dipendenze: `cryptography` minimo 48 (PR #48)
- Il minimo dichiarato passa da 47 a 48 (`pyproject.toml`, `requirements-dev.txt`, messaggi d'errore, documenti). Con 47.0.0 il backend
  non offre ML-KEM-1024 e ML-DSA-87 (`PQBackendUnavailableError`, 78 test falliti in un ambiente pulito); con 48.0.0 i test KEM, destinatari e
  firma passano. I lockfile (51.0.1) non cambiano.

### Sicurezza: meno copie dei segreti in memoria (KI-5, PR #47)
- `identity from-recovery` non azzerava la chiave segreta derivata dalle quote: ora lo fa appena ottenuta la chiave
  pubblica. Se il calcolo della chiave pubblica fallisce, `kem.generate` e `kem.recovery_keypair` azzerano la segreta.
- `load_identity` legge la chiave dal buffer decifrato senza copiarla in `bytes`; `create_identity` la codifica in un
  `bytearray` azzerato anche su errore; il segreto di recupero non e' piu' convertito in `bytes`.
- Azzerati anche: ingressi concatenati di HKDF (slot YubiKey, destinatari), buffer dei blocchi in cifratura KRG4, buffer
  dei metadati in decifratura, chiaro parziale di `unpack_krg4` se la decifratura fallisce. Meno copie del chiaro
  in `pack_nxs3_envelope` e nella migrazione a KRG4.
- `repr` di `CompositeSecretKey` non mostra piu' seed e scalare (potevano finire in log e traceback).
- **Limiti residui** (Python e librerie): passphrase, chiavi derivate, DEK, chiavi di firma e blocchi di chiaro sono
  `str`/`bytes` non azzerabili. In KRG4 le chiavi sono rilasciate prima dello streaming, non azzerate. Elenco completo in
  `SECURITY.md`, «Segreti in memoria».
- Nuovo modulo interno `kryptogram/_memory.py`, test in `tests/test_memory_wipe.py`. Formati, vettori e firme delle API
  invariati.

### Allineamento `meta.ts`, nota del worker KDF, header HTTP e test (AUD-11, AUD-15, AUD-16, KI-16, PR #46)
- **AUD-11 / KI-16**: `meta.ts` oltre 2^53-1 era accettato da Python e rifiutato dal Web Terminal. Ora Python rifiuta
  `|ts| > 2^53-1` sia in cifratura (`ValueError`) sia in lettura (`EnvelopeError`), per KRG4 e NXS3; `web/nxs3.js` richiede
  un intero sicuro (prima `JSON.parse` poteva dare un float arrotondato). Nessun vettore ne' busta legittima usa valori
  simili (verificato: i `ts` dei vettori sono ~1,7·10^9): vettori e formato invariati. Specifiche e `web/README.md` aggiornati;
  test su entrambi i lati.
- **AUD-15**: dopo un errore del worker Argon2id in esercizio, le derivazioni successive passavano al thread principale
  senza la nota visibile, contro il commento di testa di `web/kdf-client.js`. Il codice era sbagliato (non il commento,
  che descrive l'intento di non ricadere in silenzio): ora il passaggio emette la nota (una sola volta) e termina il worker;
  la derivazione in corso continua a fallire con l'errore. Test in `web/test/kdf-worker.test.js`.
- **AUD-15 (header)**: documentati in `docs/MANUALE.md` (sez. 8), `SECURITY.md` e `web/README.md` gli header HTTP
  (`Content-Security-Policy` con `frame-ancestors`, `X-Frame-Options`, `Cross-Origin-*`) per quando la pagina e' servita
  da un'origine web, con esempi nginx/Caddy; GitHub Pages non permette header personalizzati. Voce in `LOCAL_TODO.md`.
  La CSP in `index.html` non e' stata modificata.
- **AUD-16**: rimosso `test_scan_krg4_without_phase_c_attributes_has_no_extra_keys` (sempre saltato: `inspect_header`
  espone gia' gli attributi Fase C, quindi era codice morto); `test_mcp_server.py` non imposta piu'
  `KRYPTOGRAM_TEST_FAST_KDF` all'import ma con una fixture di modulo (che imposta anche
  `KRYPTOGRAM_ALLOW_TEST_HOOKS=1` e ripristina l'ambiente); nuovo test che enumera gli strumenti realmente registrati
  nel server MCP (via SDK), verifica che nessuno decifri/legga contenuti (`test_no_decrypt_surface` resta).

### Server MCP: filtri per nome, metadati e impronta del destinatario (AUD-12, AUD-13, AUD-14, PR #45)
- **AUD-12**: i filtri per nome non si aggirano piu' con i flussi alternativi NTFS (`file.krgid::$DATA`): ogni nome con
  `:` e' rifiutato (anche su Linux). Il confronto e' normalizzato (NFKC, minuscole, senza spazi/punti finali) e per
  parole, non per sottostringa: `aliquota.pdf` e `quotazioni.xlsx` ora si cifrano; restano bloccati `*.krgid` (anche
  `io.krgid.bak`), `quota-<id>-<NN>-<indice>.txt`, `quote`, `shares`, `ms1...`, i nomi riservati di Windows (`CON`, `NUL`,
  `COM1`...) e gli alias 8.3 (`~1`), in modo «fail closed». Allowlist, realpath, `O_NOFOLLOW`, destinazioni `.krg` e
  assenza di sovrascrittura invariati.
- **AUD-13**: `encrypt_file` (`bytes_in`, `bytes_out`) e le dimensioni di `list_files`/`scan`/`verify_file` sono arrotondate
  alla potenza di 2 per eccesso (minimo 1 KiB); `scan` dell'MCP non riporta piu' la percentuale di glifi
  (`tools.scan_file(..., show_glyph_ratio=False)`; la CLI locale e' invariata).
- **AUD-14**: nuovo campo opzionale `recipient_rid` (64 esadecimali) nella configurazione: se presente e diverso dal `rid`
  della chiave `recipient` caricata, il server non parte. `kryptogram identity list --full` mostra il rid completo.
  Senza il campo nulla cambia. Documentato in `docs/mcp.md` e `docs/MANUALE.md`.

### Sicurezza: DoS dell'armatura kg32 e eco della quota codex32 (AUD-2, AUD-3, PR #43)
- **AUD-2**: `glyphs.dearmor` calcolava le correzioni (~60 ms a riga, 0,9 s per KiB) per OGNI riga errata: un file `.kg` o
  una «chiave pubblica» ostili di pochi KiB bloccavano la CLI per minuti. Ora le correzioni sono cercate solo per le prime
  3 righe errate (le altre sono segnalate senza correzione) e il messaggio d'errore elenca al massimo 10 righe. Un'armatura
  oltre 209 717 righe / 8 MiB di payload e' rifiutata subito; `_read_input` (CLI e viewer) legge al massimo
  `MAX_ARMOR_BYTES` per i file che iniziano con `kgenv`; le chiavi pubbliche armate sono limitate a 16 KiB / 64 righe
  (reali: ~9 KiB con i glifi, 43 righe; prima il limite era 1 MiB). Formato e vettori invariati: le armature valide
  funzionano come prima.
- **AUD-3**: un errore su una quota codex32 non ristampa piu' la quota corretta: il messaggio dice solo la quota e la
  posizione («quota 2: checksum non valida [da controllare: carattere 11 sospetto]»), mai il carattere sostitutivo ne' la
  stringa. Vale anche per `recovery combine/check`, `identity from-recovery` e per i suggerimenti delle righe `kgsh`.
- Test di regressione in `tests/test_glyphs.py`, `tests/test_recovery.py`, `tests/test_cli_v2.py`; documentazione allineata
  (`docs/MANUALE.md`, `docs/spec-kg32.md`, `docs/spec-recovery.md`).

### Catena di fornitura e CI (KI-6, AUD-7, AUD-8, AUD-9, PR #42)
- Tutte le GitHub Actions fissate per SHA di commit con commento di versione; `pypa/gh-action-pypi-publish` (era il ramo
  `release/v1`) fissata su `v1.14.3`. Dependabot `github-actions` aggiorna SHA e commento.
- `mcp>=1.2,<3` (provate 1.30.0 e 2.4.0), `argon2-cffi<26`; `pip-audit` aggiunto all'extra `dev`.
- Lockfile con hash universali `requirements.lock`, `requirements-dev.lock`, `requirements-release.lock`
  (`scripts/update_locks.sh`); usati da release (test, build con `--no-isolation`, SBOM da ambiente pulito) e dai job
  `lint`, `type-check`, `security`. `pip-audit` controlla runtime + extra, sviluppo e strumenti di release.
- Release: `attest` solo per i tag `refs/tags/v*`; verifica documentata con `--source-ref` e `--signer-workflow`.
- `web/test/vendor.test.js` confronta libsodium e hash-wasm con `node_modules` (da `npm ci`), non solo col README.

### Sicurezza: PSK senza FIDO2, avviso sui segreti di recupero forniti a mano, parziali orfani (AUD-4, AUD-5, AUD-6, PR #41)
- **AUD-4**: `encrypt_stream(psk=True, fido2=...)` e `encrypt --v4 --psk --fido2` sono ora rifiutati con un errore
  chiaro: gli slot FIDO2 aprono la DEK con passphrase + YubiKey senza identita', quindi «identita' E passphrase» non
  era una proprieta' crittografica. Le buste PSK+FIDO2 gia' create restano leggibili, ma solo dagli slot dei
  destinatari (identita' E passphrase): il decifratore non prova piu' gli slot FIDO2 con il flag PSK (prima bastava
  un'identita' qualsiasi, anche sbagliata, con passphrase + YubiKey). La CLI avvisa di ricifrarle. Formato, flag e
  vettori invariati.
- **AUD-5**: `recovery split` con un segreto esadecimale fornito dall'utente mostra un avviso forte (attacco a dizionario
  offline dalla chiave pubblica di recupero) e prosegue solo con conferma interattiva (`si`) o con il nuovo flag
  `--accept-user-secret` (obbligatorio da stdin non interattivo: **cambia il comportamento degli script** che usavano
  `--passphrase-stdin` con un hex). **Azione consigliata:** chi ha creato la chiave di recupero prima della PR #37 da una
  cornice-passphrase (`recovery split --passphrase`) o da un hex derivato da una frase deve **ruotarla** (`recovery new`,
  `identity from-recovery`, sostituire `recupero.krgpub` anche sul server MCP, ricifrare; le vecchie quote aprono ancora
  i file gia' creati). Una KDF lenta nel destinatario di recupero resta lavoro futuro (`docs/spec-krg4-recipients.md`).
- **AUD-6**: `decrypt_file` con `partial_dir` (CLI `decrypt --restore-name`) rimuove all'avvio i parziali orfani
  `.krg4-<16 hex>.partial` lasciati da decifrature interrotte (chiaro non autenticato): solo nome esatto, file regolari
  (mai symlink), piu' vecchi di un'ora e, su POSIX, dell'utente corrente con permessi 0600. Nuova funzione
  `v4.cleanup_orphan_partials`.
- Test di regressione in `tests/test_recipients.py`, `tests/test_cli_v2.py`, `tests/test_recovery.py`, `tests/test_v4.py`.
  Aggiornati `docs/spec-krg4-recipients.md`, `docs/spec-krg4.md`, `docs/spec-recovery.md`, `docs/MANUALE.md`,
  `README.md`, `SECURITY.md`, `docs/review/QUESTIONS.md`.

### Sicurezza: l'MCP non puo' piu' sovrascrivere buste esistenti (AUD-1, KI-11, PR #40)
- Rimosso del tutto il parametro `overwrite` dallo strumento MCP `encrypt_file` (firma, docstring, schema JSON). Se la
  destinazione esiste, errore chiaro «il file esiste: scegli un altro nome» e la busta resta intatta byte per byte: un'AI
  compromessa non puo' piu' distruggere l'unica copia di un file cifrato. Nessun suffisso automatico (il nome derivato
  `<file>.krg` che esiste gia' da' errore). La CLI non cambia (`encrypt --force` resta per l'utente).
- Un eventuale `overwrite=true` passato comunque da un client non ha effetto: la destinazione esistente e' rifiutata.
- Documentazione allineata (`docs/mcp.md`, `SECURITY.md`, `THREAT_MODEL.md`, `QUESTIONS.md`, `LOCAL_TODO.md`);
  KI-11 ora «corretto in questa PR» (resta accettato solo il riempimento del disco).
- Nuovi test: PoC AUD-1, `overwrite` extra via SDK MCP, percorsi in stile Windows.

### Documentazione: rapporto di audit e stato delle correzioni (PR #39, #44)
- Aggiunto `docs/review/AUDIT_2026-12.md`, rapporto dell'audit indipendente (nessun finding Critico o Alto; AUD-1..AUD-16, in correzione con PR dedicate). La PR #44 aggiorna lo stato dei finding AUD-1..9 nel rapporto, in `KNOWN_ISSUES.md` (KI-6 corretto in #42, KI-11 in #40) e in `CONTINUA.md`.

### Documentazione: allineamento finale allo stato di main (PR #38)
- `docs/review/KNOWN_ISSUES.md` con i riferimenti alle PR #33, #35, #36, #37 e il riepilogo; `CONTINUA.md`, `LOCAL_TODO.md`, `README.md`, `web/README.md` e il pacchetto `docs/review/` allineati allo stato di `main`. Solo documentazione.

### Ganci di test protetti da consenso esplicito (KI-4, PR #36)
- `KRYPTOGRAM_TEST_FAST_KDF=1` e `KRYPTOGRAM_TEST_FAKE_FIDO2=1` non bastano piu': servono anche `KRYPTOGRAM_ALLOW_TEST_HOOKS=1`
  (impostata dalla suite di test, da `conftest.py`, e da `run_ci.py`). Se un hook e' attivo senza consenso la CLI termina
  con errore chiaro (exit code != 0) invece di cifrare con KDF debole o usare una YubiKey finta. Nuovi test in
  `tests/test_ki4_test_hooks_guard.py`.

### Documentazione: @noble/post-quantum 0.8.0 (KI-28, PR #35)
- `web/README.md`, `docs/pq-design.md`, `docs/RELEASE.md`, gli esempi in `scripts/release/verify_noble.mjs` e
  `tests/vectors/kem_noble_check.mjs` e `NOBLE_VERSION` del job `release-tools` in `.github/workflows/ci.yml` citano ora
  `@noble/post-quantum` 0.8.0, come `web/package.json` e il bundle vendorizzato. `NOBLE_VERSION` serve solo al
  verificatore SLH-DSA indipendente (non ricostruisce il bundle). Restano 0.7.1 solo i riferimenti storici ai vettori
  generati con quella versione.
- Il docstring di `kryptogram/pq.py` non parla piu' di «prototipo non collegato al formato busta»: descrive il ruolo
  reale (firma ibrida usata da KRG4). Nessuna modifica al comportamento del codice.

### Fix: il worker KDF della Web Terminal accetta il salt da 32 byte (KI-18, PR #33)
- `web/kdf-worker.js` accetta ora salt da 16 byte (NXS3) e da 32 byte (KRG4). Prima rifiutava il salt KRG4, quindi nel
  browser (dove il worker e' attivo) i file KRG4 con passphrase non si aprivano. Aggiunti test sul percorso worker con
  salt da 32 byte.

### Sicurezza: destinatario di recupero solo da segreti casuali (KI-2, KI-19, PR #37)
- `identity from-recovery` rifiuta con un errore chiaro le quote di `recovery split --passphrase` (cornice `KP`): la
  derivazione del destinatario di recupero (HKDF, senza KDF lenta) avrebbe permesso, a chi vede la chiave pubblica di
  recupero sul server dell'AI, un attacco a dizionario offline sulla passphrase. Nessuna chiave pubblica viene scritta o
  stampata; il messaggio non contiene il segreto. Il controllo e' in `identity.public_from_recovery` (nuova funzione
  `identity.is_passphrase_recovery_secret`).
- Nessun cambio al formato KRG4, a `kem.recovery_keypair` ne' ai vettori: `decrypt --recovery` apre come prima tutte le
  buste gia' create. Aggiornati `docs/spec-krg4-recipients.md`, `docs/spec-recovery.md`, `docs/MANUALE.md`,
  `SECURITY.md` e `docs/review/KNOWN_ISSUES.md`. Test in `tests/test_recipients.py` e `tests/test_cli_v2.py`.

### Pacchetto per la revisione di sicurezza esterna (PR #34)
- Nuova cartella `docs/review/`: `REVIEW.md` (punto d'ingresso, con riassunto in inglese: perimetro, come ottenere/verificare
  il codice e far girare i test, mappa dei file critici, come segnalare), `PRIMITIVES.md` (primitive, librerie e versioni,
  costruzioni specifiche da guardare), `THREAT_MODEL.md`, `QUESTIONS.md` (30 domande mirate con file e funzione; poi 31 con Q31 su AUD-10) e
  `KNOWN_ISSUES.md` (limiti e rischi residui con stato accettato / da correggere / da verificare).
- `scripts/make_review_bundle.py` crea l'archivio riproducibile `krg-review-<commit>.tar.gz` (sorgente del commit,
  `docs/review/`, `COMMIT.txt`, `MANIFEST.sha256`; timestamp e ordine deterministici da `SOURCE_DATE_EPOCH` o dalla data
  del commit; solo libreria standard e git) e stampa lo SHA-256. Test: `tests/test_review_bundle.py`.
- Collegamenti da `README.md`, `SECURITY.md` (sezione «Revisione esterna»), `LOCAL_TODO.md` (sezione 10, passi per
  l'utente) e `CONTINUA.md`. Solo documentazione e script: nessuna modifica a codice del programma, test esistenti o specifiche.

### CI: mypy 2.5 e test instabile (PR #31)
- `kryptogram/fido2.py`: annotazione di tipo in `_hid_devices` (`no-any-return` di mypy 2.5.0), senza cambi di comportamento.
- `tests/test_verify_before_unlock.py::test_pinned_hash_mismatch_detected_and_no_output`: una volta su 256 l'ultimo byte del prefisso era gia' `0x00` e il test non cambiava nulla; ora inverte un bit.

### Dipendenze (Dependabot: PR #24, #25, #26, #27, #28, #30)
- GitHub Actions: `attest-build-provenance` 2 -> 4 (#24), `download-artifact` 4 -> 8 (#25), `upload-artifact` 4 -> 7 (#26), `attest-sbom` 2 -> 4 (#28), `cache` 4 -> 6 (#30).
- Web Terminal (solo test): `jsdom` 31.2.0 -> 31.3.0 (#27).

### Dipendenze: `@noble/post-quantum` 0.8.0 (PR #32)
- Web Terminal: `@noble/post-quantum` 0.7.1 -> 0.8.0 (hashes/curves 2.5.0); bundle `noble-pq.min.js` ricostruito (stesso Sostituisce la PR #29 di Dependabot.
  `mlDsa87Verify`/`sha3_256`, API invariata), nuovo sha256 in `web/vendor/README.md`. Vettori KRG4 e KEM ibrido invariati.

### Migrazione a KRG4: chiaro solo in RAM (PR #23)
- `tools.migrate_to_v4_stream`: il chiaro intermedio resta in un `bytearray` in memoria (azzerato a fine lavoro, anche
  in caso di errore); eliminato lo spool su disco (cartella temporanea + file 0600). La verifica finale resta.
- `kryptogram migrate --to v4`: la busta KRG4 viene scritta direttamente con `v4.atomic_write` (`.partial` 0600 in
  esclusiva, rinomina atomica, nessun file a errore) invece di essere costruita in memoria. `migrate_to_v4` invariata.
- `v4.atomic_write` apre il parziale in lettura/scrittura (`w+b`) per consentire la verifica per rilettura.

### Verifica della firma prima dello sblocco (CLI) (PR #22)
- `decrypt` di buste KRG4 firmate verifica firma ibrida e policy (`--verify-key`/`--require-signature`) **prima** di
  chiedere passphrase o quote e di sbloccare l'identita' (`--identity`/`--recovery`): con firma non valida o policy non
  rispettata errore uniforme, nessuna richiesta di segreti, nessun file in uscita. Prima passata in streaming
  (`v4.verify_envelope_signature`), poi la decifratura sullo stesso descrittore ricontrolla intestazione, firma e hash:
  se il file cambia tra le due passate fallisce. Formato e specifica invariati; `view`/`open` non cambiano (non
  usano identita').

### Dipendenze (PR #21; sostituisce le PR di Dependabot #11, #12, #13, #16; #17, jsdom 31.2.0, unita a parte)
- GitHub Actions: `actions/checkout` v4 -> v7, `actions/setup-python` v5 -> v7, `actions/setup-node` v4 -> v7 in `ci.yml` e `release.yml` (solo versioni; permessi e logica invariati).
- `pip-audit>=2.10.1` in `requirements-dev.txt`; `jsdom` 31.0.1 -> 31.1.0 (versione esatta) in `web/`.

### Server MCP «AI cieca» (PR #18)
- `kryptogram/mcp_server.py` (extra `mcp`, comando `kryptogram-mcp`): server MCP su stdio per il mini PC Proxmox con
  soli strumenti `encrypt_file`, `list_files`, `scan`, `verify_file`, `public_identity`; nessuna decifratura.
- Configurazione TOML/JSON con chiavi pubbliche e allowlist di cartelle; avvio rifiutato con config non valida o con
  un `.krgid`. Percorsi risolti (symlink compresi) dentro l'allowlist, file aperti con `O_NOFOLLOW`, rifiuto di
  `.krgid`, quote, dispositivi e FIFO; destinazioni solo `.krg`; log senza percorsi né contenuti. `docs/mcp.md`.

### Fase C: destinatari a chiave pubblica e «AI cieca» (anteprima) (PR #10)
- KRG4 con destinatari (`docs/spec-krg4-recipients.md`): KEM ibrido **ML-KEM-1024 + ECDH P-384** (`kryptogram/kem.py`,
  confrontato byte per byte con `@noble/post-quantum`), DEK avvolta per ogni destinatario (da 1 a 16, nessun
  identificativo nella busta), slot passphrase facoltativo (`PASS_SLOT`) e modalità `--psk`; `kdf_id` 0 (nessuna KDF) per
  la cifratura senza segreti.
- Nuovi comandi: `identity new|list|export|from-recovery` (`.krgid` cifrato + `.krgpub`), `encrypt --v4 --to PUBFILE
  [--to-recovery PUBFILE] [--no-passphrase|--psk]`, `decrypt --identity NOME | --recovery [--shares-file FILE]`.
  Il segreto di recupero codex32 è un destinatario derivato in modo deterministico: le quote su carta bastano.
- `scan` su una busta solo-destinatari mostra «nessuna KDF (solo destinatari)» (JSON: `kdf: "none"`), senza l'avviso
  sulla KDF e senza rischio alzato.
- Revisione di sicurezza: le chiavi segrete (`RecipientSecretKey`) sono `bytearray` azzerabili (`wipe()`, blocco
  `with`) e la CLI le azzera dopo l'uso; il buffer con la chiave segreta in chiaro è azzerato dopo la lettura del
  `.krgid`; `decrypt` verifica la coerenza della dimensione della busta prima di chiedere quote o passphrase
  dell'identità; l'errore di apertura via YubiKey di una busta con destinatari è identico a quello degli altri modi.
- CI: il job `interop` esegue anche `make_krg4_recipients_vectors.py --check` e il cross-check con
  `@noble/post-quantum` (da `web/node_modules`; con `CI_REQUIRE_NOBLE=1` il test non può essere saltato).
- Nuovi test: `tests/test_fase_c_scan.py`, `test_fase_c_cli_e2e.py` (CLI end-to-end con quote e identità),
  `test_fase_c_security.py`.

### Web Terminal: apertura e verifica KRG4
- `web/krg4.js`: apertura di buste KRG4 nel browser (testo Base64url o file `.krg` fino a 512 MiB), secretstream a
  blocchi, HKDF-SHA-512, slot FIDO2. La firma ibrida ML-DSA-87 + ECDSA P-384 è verificata prima della KDF, sempre su
  entrambe le componenti.
- Etichetta verde solo se il firmatario coincide con quello atteso (esadecimale o file `.pqpk`); ambra «firma valida,
  firmatario non verificato» altrimenti. Ed25519 legacy resta ambra. Ispettore di header e TLV KRG4.
- Bundle `web/vendor/noble-pq.min.js` (`@noble/post-quantum` 0.7.1, ricostruibile con `npm run build:vendor`, sha256
  verificato nei test). CSP invariata; nel browser nessuna firma e nessuna cifratura KRG4. Le buste per destinatari a
  chiave pubblica si aprono solo con la CLI.

### Migrazione in streaming, verifica delle quote e rifiniture
- `migrate --to v4` scrive KRG4 in streaming da uno spool privato (0600, cartella 0700 rimossa anche in caso di
  errore) e verifica il risultato rileggendolo con SHA-512. Limite: NXS3/NXS2/NEXA1 sono AEAD su tutto il file, quindi
  il picco di RAM resta circa 4 volte il contenuto della sorgente.
- `scan` mostra destinatari, slot passphrase e PSK delle buste KRG4 quando disponibili (chiavi JSON
  `recipients_count`, `has_pass_slot`, `psk`).
- Nuovo `kryptogram recovery check`: controlla checksum, insieme, soglia, indici e la ricostruzione da ogni sottoinsieme
  di K quote; stampa solo un'impronta di 8 cifre esadecimali del segreto.
- `open` su Linux usa `/dev/shm` (RAM) come base predefinita; `--tmpdir` la sostituisce.
- FIDO2: i nuovi nomi delle credenziali sono limitati a 1..64 caratteri stampabili; i nomi più lunghi già salvati si
  caricano ancora.
- `run_ci.py`: nuovo stage KRG4 (firma post-quantum, `--anonymize`, `--restore-name`).

### Formato KRG4, recupero, visione sicura e release
- Formato **KRG4** in anteprima (`docs/spec-krg4.md`): `encrypt --v4 [--chunk-size] [--anonymize] [--no-name]
  [--armor base64url|kg32]`, cifratura a blocchi in streaming, padding Padmé, metadati e nome cifrati, HKDF-SHA-512,
  firma ibrida ML-DSA-87 + ECDSA P-384 (`keygen --pq`), YubiKey; `decrypt` riconosce KRG4 (binario, base64url, kg32)
  e `--restore-name --out-dir`; `migrate --to v4`; `scan` riconosce KRG4. NXS3 resta il formato predefinito.
- `kryptogram recovery new|split|combine`: quote Shamir codex32 (BIP-93, tutti i vettori ufficiali), quote in glifi e
  pagine stampabili, entropia opzionale da dadi; `docs/spec-recovery.md`.
- `kryptogram view` (decifratura solo in memoria) e `kryptogram open` (cartella temporanea privata, pulizia anche con
  Ctrl+C); sanificazione di nomi e caratteri di controllo del terminale.
- Release riproducibili con SBOM, attestazioni Sigstore e firma offline SLH-DSA-SHA2-256s (`scripts/release/`,
  `docs/RELEASE.md`); pubblicazione su PyPI predisposta ma disattivata.
- `decrypt` accetta l'armatura kg32 anche per NXS3; `scan` e `decrypt` segnalano le firme solo Ed25519.

### Corretto
- `migrate`: un file Base64url senza padding con lunghezza non multipla di 4 perdeva gli ultimi 1-3 caratteri.

### Web Terminal e YubiKey dal browser
- Decifratura nel browser delle buste NXS3 con YubiKey (WebAuthn PRF) e pulsante «Registra YubiKey per questo sito»,
  che esporta un descrittore JSON; la cifratura con YubiKey resta nella CLI. Richiede https o localhost.
- Argon2id in un Web Worker (`web/kdf-worker.js`, CSP `worker-src 'self'`), con ripiego visibile sul thread principale.
- La Web Terminal **non firma piu'**: solo verifica. Le firme Ed25519 sono segnalate in ambra come non piu'
  sufficienti da sole (avviso NSA dic. 2026), mai rifiutate. Predisposta l'etichetta per la futura firma ibrida.
- CLI: `kryptogram fido2 import` / `fido2 export` (descrittore JSON v1 con validazione rigorosa di rp_id, cred_id e
  nome); `fido2 list` mostra l'rp_id.
- Corretto: per rp_id `localhost` la CLI usava l'origine `https://localhost`, rifiutata da python-fido2 e da Windows;
  ora `http://localhost`.
- Testi e identificatori della Web Terminal rinominati in KryptoGram; il test dei nomi copre anche la Web Terminal.

### Rinominato
- Il progetto si chiama solo **KryptoGram**: i vecchi nomi (NEXA-S, Nexa, `nexa_*`) sono ritirati. Il formato su disco
  non cambia (magic `NXS3`, `NXS2`, `NEXA1` in sola lettura; vettori di test invariati byte per byte): ora si descrive
  come "formato KryptoGram NXS3".
- Nuovo pacchetto Python `kryptogram/` al posto dei moduli di primo livello: `nexa_crypto_v2` -> `kryptogram.crypto`,
  `nexa_cli_v2` -> `kryptogram.cli`, `nexa_fido2` -> `kryptogram.fido2`, `nexa_lib` -> `kryptogram.alphabet`,
  `kryptogram_glyphs` -> `kryptogram.glyphs`, `kryptogram_tools` -> `kryptogram.tools`, `kryptogram_pq` -> `kryptogram.pq`,
  `nexa_encrypt` -> `kryptogram.legacy_encrypt`, `cyclelab_bridge` -> `kryptogram.cyclelab`, `gui_nexa` -> `kryptogram.gui`.
  Esecuzione con `python -m kryptogram`. La lista parole e' ora una risorsa del pacchetto (`kryptogram/data/wordlist.txt`,
  stessi byte e stesso SHA-256), caricata con `importlib.resources`: rimossi il ripiego in `sys.prefix/share` e i `data-files`.
- Funzioni: `italian_to_nexa` / `nexa_to_italian` / `validate_nexa` -> `italian_to_glyphs` / `glyphs_to_italian` /
  `validate_glyphs`; `CycleLabNexaBridge` -> `CycleLabBridge` (i vecchi nomi restano come alias con `DeprecationWarning`).
- CLI: l'opzione `--nexa` e' ora `--glyphs`; `--nexa` resta come alias nascosto e deprecato (avviso su stderr).
  `NEXA_PASSPHRASE` resta nell'elenco delle variabili d'ambiente ignorate con avviso (controllo di sicurezza).
- Script: `nexa-gui` -> `kryptogram-gui`. Versione `1.2.0.dev0`.
- Estensione VS Code: cartella `vscode-kryptogram`, id `kryptogram`, comandi `kryptogram.*`, impostazioni `kryptogram.cliPath|pythonPath|profile`
  (le vecchie `nexaS.*` sono lette come ripiego con un avviso unico). Plugin Obsidian: cartella `obsidian-kryptogram`, id `kryptogram`,
  blocchi ```` ```kryptogram ```` (il vecchio ```` ```nexa ```` resta alias).
- **Compatibilita'**: i vecchi moduli di primo livello restano come shim che emettono `DeprecationWarning`
  ("modulo rinominato: usa kryptogram.X (rimosso nella 1.3)"); `python nexa_cli_v2.py ...` continua a funzionare.
  Gli shim e gli alias saranno rimossi nella 1.3.

### Aggiunto
- **Secondo fattore FIDO2 / YubiKey** (estensione NXS3 opzionale, `docs/spec-nxs3-fido2.md`): flag `FIDO2` (bit 1),
  blocco slot autenticato (AAD, coperto dalla firma), chiave dati casuale (DEK) avvolta per ogni chiavetta con
  HKDF-SHA256 su `pw_key || PRF`. Le buste senza il flag restano identiche byte per byte (vettori invariati).
- Nuovo modulo `nexa_fido2.py`: `PrfProvider`, `YubikeyPrfProvider` (python-fido2 >= 2.0, WebAuthn PRF; su
  Windows usa l'API WebAuthn senza privilegi di amministratore), `FakePrfProvider` (solo test),
  `CredentialStore` (`~/.config/kryptogram/fido2.json`, `%APPDATA%\kryptogram\fido2.json`).
- API: `pack_nxs3_envelope(..., fido2=Fido2EncryptParams(...))`, `unpack_envelope(..., prf_provider=...)`,
  `hkdf_sha256` (RFC 5869).
- CLI: `kryptogram fido2 enroll|list|remove`, `encrypt --fido2 / --fido2-name` (prompt sequenziale per piu'
  chiavette su una sola porta, avviso sulle chiavi escluse), `decrypt` usa la YubiKey in automatico.
- Extra opzionale `pip install kryptogram[yubikey]`; nuovi vettori `tests/vectors/nxs3_fido2_vectors.json`.

- `kryptogram scan` (classificazione senza passphrase: NXS3, NXS2, NXS2 della vecchia Web Terminal, NEXA1,
  involucri base64, testo solo in glifi; rischio ok/migrare/esposto; legge al massimo 64 KiB per file) e
  `kryptogram migrate` (NXS2/NEXA1 -> NXS3 con verifica byte per byte, originali mai eliminati).
- `kryptogram passgen` e `kryptogram dice`: passphrase a parole da una lista fissa di 8192 parole pronunciabili
  (13 bit per parola, 7 parole = 91 bit) dal generatore crittografico o da dadi fisici (rejection sampling esatto);
  lista riproducibile con `scripts/make_wordlist.py`.
- `kryptogram calibrate` e profili KDF con nome (`profiles.json`, `encrypt --profile NOME`).
- Armatura kg32 (`armor` / `dearmor`, bech32m BIP-350 con 32 glifi o ASCII, checksum per riga, correzione suggerita)
  e Sigillo KryptoGram (`sigil`: randomart stile OpenSSH, nome pronunciabile, impronta); `docs/spec-kg32.md`.
- Prototipo `kryptogram_pq.py` di firma ibrida ML-DSA-87 + ECDSA P-384 (`cryptography >= 47`, extra `pq`; minimo poi portato a 48, PR #48) e
  `docs/pq-design.md`; non ancora usato nel formato delle buste.

### Sicurezza
- Le passphrase si leggono solo dal terminale; lo stdin non interattivo richiede `--passphrase-stdin`; argomenti e
  variabili d'ambiente non sono mai accettati. Estensione VS Code, GUI e `run_ci.py` passano il flag.

### Incompatibilita'
- Gli script che passano la passphrase via pipe a `encrypt`/`decrypt` devono aggiungere `--passphrase-stdin`.

## [1.1.0] - Security hardening

Release di correzione a seguito di un audit di sicurezza verificato con PoC. Introduce il formato **NXS3**
(vedi `docs/spec-nxs3.md`); NXS2 e NEXA1 restano solo in lettura (Python).

Gli ID corrispondono al report di audit (commit `46243a7`).

### Sicurezza (critiche)
- **C1** `nexa_encrypt.py`: senza `cryptography` ripiegava su uno XOR con keystream SHA-256 ripetuto ogni 32 byte;
  il padding di zeri esponeva il keystream (plaintext recuperabile senza passphrase). Rimosso ogni codice crittografico
  casalingo: il modulo e' ora uno shim su NXS3.
- **C2** Alfabeto "26!" presentato come protezione: e' una sostituzione monoalfabetica rotta dall'analisi delle
  frequenze (98% recuperato senza chiave). Documentato come offuscamento visivo, non cifratura; chiave d'alfabeto non
  piu' consigliata in argv (`--alphabet-key-file`, `--alphabet-key-prompt`, `KRYPTOGRAM_ALPHABET_KEY`).
- **C3** Post-quantum dichiarato ma assente: ML-KEM/Kyber e X25519 non partecipavano alla busta e `pqcrypto-kyber` non
  esiste su PyPI. Rimossi codice morto, flag `--pq`, dipendenza e dichiarazioni; un KEM ibrido resta in roadmap.

### Sicurezza (alte)
- **H1** Firma Ed25519 della busta mai verificata (rimovibile o sostituibile con byte casuali). In NXS3 la firma copre
  header, chiave pubblica e ciphertext ed e' verificata prima della KDF; policy `expected_signer` / `require_signature`;
  CLI `keygen`, `--sign-key`, `--verify-key`, `--require-signature`. Le buste NXS2 legacy firmate ora sono verificate.
- **H2** Web Terminal: firma generata con byte casuali, badge "Firma Verificata" e "PQC: ON" falsi. Riscritta su NXS3
  (libsodium + Argon2id via hash-wasm, librerie vendorizzate con hash), badge solo dopo verifica reale.
- **H3** Fallback a `cryptography` che troncava il nonce XChaCha20 a 12 byte (buste non interoperabili tra macchine).
  Ora un solo backend obbligatorio (PyNaCl + argon2-cffi), nessun fallback silenzioso.
- **H4** Estensione VS Code eseguiva `nexa_cli_v2.py` dal workspace aperto (furto passphrase / esecuzione di codice da
  repository ostili), scriveva il testo in chiaro nel workspace e, senza CLI, sostituiva la selezione con sola
  traslitterazione dicendo "glifi protetti". Ora usa solo la CLI configurata/installata senza shell, file temporanei
  in `os.tmpdir()` (0600) rimossi sempre, errore esplicito se la CLI manca.

### Sicurezza (medie)
- **M1** Header (flag, salt, nonce) non autenticato: in NXS3 l'intero header e' AAD; flag riservati e parametri KDF
  fuori limite rifiutati prima di qualsiasi KDF (anti-DoS).
- **M2** Padding che spariva oltre 4 KB rivelando la lunghezza esatta: ora bucket a potenza di 2 (min 4096 di default).
- **M3** Fallback silenziosi BLAKE3->BLAKE2b e Argon2->PBKDF2 che cambiavano l'output tra macchine: rimossi; hash
  interno eliminato (ridondante con Poly1305); parametri Argon2 scritti nell'header.
- **M4** Python (XChaCha20 + Argon2id) e Web (AES-GCM + PBKDF2) usavano lo stesso magic con formati incompatibili:
  ora un unico formato NXS3 con specifica e vettori di test condivisi, verificati in CI in entrambe le direzioni.
- **M5** `DuressVaultManager` teneva payload reale e passphrase in chiaro; `secure_zero` azzerava una copia e chiamava
  una funzione inesistente. Ora il caveau conserva solo due buste NXS3; `secure_zero` usa `ctypes.memset` e la
  documentazione dichiara i limiti dell'azzeramento in Python.

### Basse
- **L1** CLI: chiave d'alfabeto in argv (cronologia/`ps`), `--lossless` non disattivabile, sovrascrittura silenziosa.
  Ora avviso su `--alphabet-key`, `--no-lossless`, `--force`, output con permessi 0600, errori senza traceback.
- **L2** Web Terminal: `innerHTML` con testo dell'utente. Ora solo `textContent`/DOM, CSP rigorosa senza
  `unsafe-inline`, nessuna risorsa esterna (font di sistema).

### Qualita' e trasparenza
- `pip install .` installava un pacchetto vuoto e il comando `kryptogram` falliva: ora `py-modules` esplicito.
- Classifier "Production/Stable" -> Alpha; README, whitepaper e documenti senza dichiarazioni non vere.
- Plugin Obsidian: simulava uno sblocco; ora dichiara di non eseguire crittografia.
- `.env.example` con valori verosimili e variabili mai lette: solo placeholder e variabili usate.
- Ruff esteso (E, F, W, B, S, UP, I), mypy piu' severo, bandit e pip-audit in CI.

### Altro
- Packaging: versione 1.1.0, dipendenze `PyNaCl>=1.5,<2`, `argon2-cffi>=23.1` (rimossa `cryptography`, non piu' usata); extra `dev`; `requirements-dev.txt`; rimosso `requirements_v2.txt`.
- CI: lint, type-check, security, matrice test (Linux/Windows/macOS x Python 3.10-3.13), web, interop; Dependabot.
- Aggiunti `SECURITY.md` e `LOCAL_TODO.md`.

### Migrazione
Ri-cifrare i file NXS2 (e quelli prodotti dal vecchio Web Terminal, non compatibili) con NXS3: decifrare con la CLI 1.1 (solo NXS2/NEXA1 Python) e cifrare di nuovo.

## [1.0.0]

Prima release: formato NXS2, alfabeto fonetico a glifi con permutazione, CLI, GUI Tkinter, Web Terminal, estensione VS Code, plugin Obsidian, bridge CycleLab.
