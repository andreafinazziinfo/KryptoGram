# Release di KryptoGram: firma, verifica, riproducibilita'

Questo documento descrive come si pubblica e come si verifica una release. Le release sono protette da **tre livelli indipendenti**:

| Livello | Cosa garantisce | Chi lo produce |
|---|---|---|
| Attestazioni Sigstore (`gh attestation verify`) | il file e' stato costruito dal workflow `release.yml` di questo repository, da quel commit | GitHub Actions (keyless, OIDC) |
| Checksum `SHA256SUMS` / `SHA512SUMS` + SBOM CycloneDX | integrita' e contenuto delle dipendenze di runtime | GitHub Actions |
| Firma **SLH-DSA-SHA2-256s** (FIPS 205) di `SHA512SUMS` | il proprietario ha approvato esattamente quei file; resiste a un attaccante quantistico e non dipende da assunzioni su reticoli o curve ellittiche | proprietario, **offline** |

Perche' SLH-DSA: e' basata solo su funzioni hash (la scelta piu' conservativa tra gli standard NIST), quindi resta valida anche se le assunzioni su ML-DSA o sulle curve ellittiche venissero incrinate. Perche' offline: la chiave segreta non deve mai toccare la CI; una compromissione del repository o dei runner non permette di forgiare la firma finale.

Parametri: SLH-DSA-SHA2-256s (livello NIST 5), chiave pubblica 64 byte, chiave segreta 128 byte, firma 29 792 byte (file `.slhdsa.sig` di 29 831 byte con intestazione). La firma "s" e' piccola ma lenta (circa 1 s a firma); verificare e' velocissimo.

## 1. Preparazione una tantum

### 1.1 Installare liboqs (solo sulla macchina del proprietario)

Serve la libreria nativa liboqs >= 0.15 (provata con 0.16.0) piu' `pip install liboqs-python`.

Linux / macOS / WSL (consigliato su Windows: WSL con Ubuntu):

```bash
pip install liboqs-python
git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs
cmake -S liboqs -B liboqs/build -GNinja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=$HOME/_oqs \
      -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON \
      -DOQS_MINIMAL_BUILD="SIG_slh_dsa_pure_sha2_256s"
cmake --build liboqs/build && cmake --install liboqs/build
export OQS_INSTALL_PATH=$HOME/_oqs
```

Windows nativo: installare Visual Studio Build Tools (carico "Sviluppo desktop con C++"), CMake e Ninja, poi stessi comandi cmake da "x64 Native Tools Command Prompt", con `-DCMAKE_INSTALL_PREFIX=%USERPROFILE%\_oqs` e `set OQS_INSTALL_PATH=%USERPROFILE%\_oqs` (la cartella deve contenere `bin\oqs.dll`).

Importante: lo strumento non fa mai partire l'auto-build di liboqs-python (lento e fragile); se la libreria nativa manca, si ferma con le istruzioni.

### 1.2 Generare la coppia di chiavi (su macchina offline)

```bash
python scripts/release/slhdsa.py keygen --out kg-release
```

Produce `kg-release.sk` (segreta, permessi 0600, non sovrascrive file esistenti) e `kg-release.pk` (pubblica), e stampa l'**impronta SHA-256** della chiave pubblica (64 caratteri esadecimali, a gruppi di 8). Annotare l'impronta.

### 1.3 Dove custodire la chiave segreta

1. Cifrare `kg-release.sk` con KryptoGram stesso (passphrase lunga, generata con il tool) e tenere solo la versione cifrata su una **chiavetta USB offline**; cancellare l'originale in chiaro (su SSD la cancellazione non e' garantita: meglio generare la chiave direttamente su un volume cifrato o su un sistema live senza disco).
2. **Copia di recupero stampata**: stampare la versione cifrata (o la chiave in esadecimale, 256 caratteri, in due blocchi con checksum visivo) e la passphrase in buste separate, in luoghi fisici diversi.
3. Una seconda chiavetta, in luogo diverso. Verificare una volta all'anno di saper decifrare e firmare un file di prova.
4. La chiave pubblica `kg-release.pk` e' pubblica: va committata o allegata a ogni release (vedi 1.4).

Se la chiave segreta e' compromessa o persa: generare una nuova coppia, pubblicare un avviso in `SECURITY.md`, cambiare l'impronta pubblicata e firmare le release successive con la nuova chiave. Le firme vecchie restano verificabili con la vecchia chiave pubblica, che va conservata.

### 1.4 Pubblicare la chiave pubblica e l'impronta

Mettere `kg-release.pk` nel repository (es. `docs/keys/kg-release.pk`) e pubblicare l'impronta in `README.md` e `SECURITY.md` (testo proposto nel rapporto di consegna di questa funzionalita'; la forma e': "Impronta SHA-256 della chiave pubblica di release SLH-DSA-SHA2-256s: `<64 hex>`"). L'impronta va pubblicata anche su un canale indipendente dal repository (profilo GitHub, sito, firma sulle note di rilascio) in modo che un attaccante non possa cambiare chiave e impronta insieme.

### 1.5 Configurazione GitHub (una tantum)

- Settings > Actions > General: "Workflow permissions" = Read repository contents; lasciare gli workflow del repository abilitati.
- Settings > Environments > nuovo environment `pypi`: attivare **Required reviewers** (il proprietario) e limitare i branch/tag di deploy a `v*`. Serve solo se si abilita PyPI (sezione 5).
- Settings > Tags > "Rulesets": proteggere i tag `v*` (nessuna cancellazione o riscrittura).
- Le attestazioni richiedono un repository pubblico (o GitHub Enterprise per i privati).
- Settings > Branches (o Rulesets): **protezione di `main`** (PR obbligatoria, controlli obbligatori lint, type-check, security, test-matrix, web, interop). I workflow non possono configurarla da soli.
- Settings > Code security: **Dependabot alerts** e **security updates** (i PR di Dependabot per le Actions aggiornano SHA e commento di versione).

Queste impostazioni non si possono cambiare dal codice: l'elenco da spuntare e' in `LOCAL_TODO.md`, sezioni 1 e 9.

### 1.6 Catena di fornitura: SHA delle Actions e lockfile con hash

- Tutte le GitHub Actions in `.github/workflows/*.yml` sono fissate per **SHA di commit completo** con il commento della versione (`uses: actions/checkout@<sha40> # v7.0.1`). Dependabot (`github-actions` in `.github/dependabot.yml`) propone gli aggiornamenti di SHA e commento. `pypa/gh-action-pypi-publish` era un ramo (`release/v1`): ora e' fissata sul tag `v1.14.3`.
- Per aggiungere o aggiornare a mano un'Action: risolvere il tag con `git ls-remote --tags https://github.com/<owner>/<repo> '<tag>*'` (per un tag annotato usare la riga `<tag>^{}`, che e' il commit), incollare lo SHA e il tag nel commento.
- **Lockfile Python con hash**, universali (un solo file per ubuntu/windows/macos e Python 3.10-3.13, con marker di ambiente):
  - `requirements.lock`: runtime + extra `yubikey`, `pq`, `mcp`;
  - `requirements-dev.lock`: come sopra + extra `dev` (pytest, ruff, mypy, bandit, pip-audit), vincolato a `requirements.lock`;
  - `requirements-release.lock` (da `requirements-release.in`): `build`, `cyclonedx-bom`, `setuptools`, `wheel`.
  - Si rigenerano con `scripts/update_locks.sh` (richiede `uv`); farlo in ogni PR che cambia `pyproject.toml` o `requirements-release.in`, e rivedere il diff.
  - Si installano con `pip install --require-hashes -r requirements.lock` (poi `pip install --no-deps -e .` per il pacchetto).
- Nel workflow `release.yml` i test (`pip install --require-hashes` di `requirements-dev.lock` e `requirements-release.lock`, poi `pip install --no-deps --no-build-isolation -e .`: niente `pip install --upgrade pip`, `pip` e' nel lock di sviluppo), il build (`python -m build --no-isolation` in un venv con `requirements-release.lock`, quindi `setuptools`/`wheel` con hash), l'SBOM e `pip-audit` usano i lock con hash (AUD2-4). Residuo: il `pip` iniziale e' quello dell'immagine/`actions/setup-python` (non scaricato da PyPI) e viene sostituito dalla versione con hash del lock; `build` e `setuptools` restano soggetti alla compromissione del lock stesso, che si rivede nel diff. L'SBOM e' generato da un ambiente pulito creato con `requirements.lock` piu' la wheel appena costruita, cioe' l'insieme di dipendenze che un utente installa davvero.
- Il job `security` di `ci.yml` esegue `pip-audit` su tutti e tre i lock (cryptography, fido2, mcp e dipendenze transitive incluse). I job di test (`test-matrix`, `interop`) installano ancora con `pip install -e .[dev]` (intervalli): servono anche a vedere in anticipo se una nuova versione di una dipendenza rompe i test.
- `mcp` e' limitato a `>=1.2,<3` (provate: 1.30.0 e 2.4.0; il codice supporta entrambe le API). Prima di consentire una major successiva, provare `tests/test_mcp_server.py`.

## 2. Procedura di release

1. Aggiornare versione in `pyproject.toml` e `CHANGELOG.md`, merge su `main` con CI verde (incluso il job `release-tools`).
2. Creare e pubblicare il tag firmato: `git tag -s vX.Y.Z -m "KryptoGram X.Y.Z" && git push origin vX.Y.Z`. Il tag deve coincidere con la versione di `pyproject.toml`, altrimenti la build si ferma.
3. Il workflow `Release` parte da solo sul tag (le attestazioni e la pubblicazione girano **solo** per i tag `refs/tags/v*`; un avvio manuale su un ramo costruisce soltanto, senza attestare): esegue i test, costruisce sdist e wheel in modo riproducibile, genera l'SBOM, i checksum e le attestazioni Sigstore, e crea una **release in bozza** con `*.whl`, `*.tar.gz`, `kryptogram-sbom.cdx.json`, `SHA256SUMS`, `SHA512SUMS`. Non contiene la firma SLH-DSA.
4. Su una cartella di lavoro pulita scaricare **tutti** gli asset della bozza (`gh release download vX.Y.Z --dir rel`) e verificare le attestazioni (sezione 3, punto 1).
5. Offline, con la chiave segreta: `python scripts/release/slhdsa.py sign --key kg-release.sk rel/SHA512SUMS` produce `rel/SHA512SUMS.slhdsa.sig`. Lo strumento rifiuta un `SHA512SUMS` malformato e si auto-verifica prima di scrivere.
6. Verificare subito la firma e i file con la chiave pubblica: `python scripts/release/slhdsa.py verify --pub kg-release.pk rel/SHA512SUMS rel/SHA512SUMS.slhdsa.sig` (ricalcola anche gli hash dei file presenti) e il cross-check noble (sezione 3).
7. Caricare la firma: `gh release upload vX.Y.Z rel/SHA512SUMS.slhdsa.sig kg-release.pk`.
8. Rivedere le note, poi **pubblicare** la bozza (`gh release edit vX.Y.Z --draft=false`). Se abilitato, l'approvazione dell'environment `pypi` pubblica su PyPI: farlo solo dopo la firma.

Nota: i file caricati su PyPI sono gli stessi byte della release (stesso artefatto del job `build`); PyPI non conosce la firma SLH-DSA, quindi chi vuole il livello massimo scarica da GitHub Releases e verifica.

## 3. Verifica da parte degli utenti

Scaricare gli asset della release (wheel o sdist, `SHA256SUMS`, `SHA512SUMS`, `SHA512SUMS.slhdsa.sig`, la chiave pubblica) nella stessa cartella.

1. **Attestazione di provenienza (Sigstore)**:

   ```bash
   gh attestation verify kryptogram-X.Y.Z-py3-none-any.whl --repo andreafinazziinfo/KryptoGram \
       --source-ref refs/tags/vX.Y.Z \
       --signer-workflow andreafinazziinfo/KryptoGram/.github/workflows/release.yml
   gh attestation verify kryptogram-X.Y.Z.tar.gz          --repo andreafinazziinfo/KryptoGram \
       --source-ref refs/tags/vX.Y.Z \
       --signer-workflow andreafinazziinfo/KryptoGram/.github/workflows/release.yml
   ```

   `--source-ref` e `--signer-workflow` sono essenziali: senza, la verifica accetterebbe anche un artefatto costruito
   da un altro ramo o da un altro workflow dello stesso repository (AUD-8). Il job `attest` gira comunque solo per i tag
   `refs/tags/v*`. Per l'SBOM: `gh attestation verify <file> --repo ... --predicate-type https://cyclonedx.org/bom`
   (con le stesse due opzioni).

2. **Firma SLH-DSA e checksum** (richiede liboqs, vedi 1.1):

   ```bash
   # controllare che l'impronta stampata coincida con quella pubblicata in README/SECURITY
   python scripts/release/slhdsa.py verify --pub kg-release.pk SHA512SUMS SHA512SUMS.slhdsa.sig
   ```

   Il comando fallisce (codice 1) se la firma non e' valida, se la chiave non e' quella che ha firmato, o se un file elencato presente nella cartella ha un hash diverso. I file elencati ma assenti sono segnalati e saltati. Il comando stampa l'impronta della chiave: deve coincidere con quella pubblicata.

3. **Cross-check indipendente** con un'altra implementazione (Node + `@noble/post-quantum`, JavaScript puro, non sottoposta ad audit: serve solo come seconda opinione, non sostituisce la verifica 2):

   ```bash
   mkdir /tmp/noble && (cd /tmp/noble && npm init -y && npm install --ignore-scripts @noble/post-quantum@0.8.0)
   NOBLE_DIR=/tmp/noble node scripts/release/verify_noble.mjs kg-release.pk SHA512SUMS SHA512SUMS.slhdsa.sig
   ```

   Non installare noble dentro `web/`.

4. `sha256sum -c SHA256SUMS` (o `sha512sum -c SHA512SUMS`) per i file scaricati.

### Formato (per chi vuole reimplementare la verifica)

- Messaggio firmato: `b"KRYPTOGRAM-RELEASE-v1\x00" || SHA-512(contenuto esatto di SHA512SUMS)`.
- SLH-DSA-SHA2-256s "pure" con **context string FIPS 205** `b"KRYPTOGRAM-RELEASE-v1"` (oltre al prefisso nel messaggio: entrambi sono obbligatori).
- File `.slhdsa.sig`: `"KGSLH1"` (6) | alg `0x01` (1) | SHA-256 della chiave pubblica grezza (32) | firma (29 792). Lunghezza esatta 29 831; qualunque altra e' rifiutata.
- File chiave: `"KGSLHK"` (6) | alg `0x01` | tipo (`0x01` pubblica, `0x02` segreta) | chiave grezza (64 o 128 byte).
- Meccanismo liboqs: `SLH_DSA_PURE_SHA2_256S` (lo strumento lo scopre da `oqs.get_enabled_sig_mechanisms()`).

## 4. Build riproducibile

Il workflow imposta `SOURCE_DATE_EPOCH` alla data del commit del tag (`git log -1 --pretty=%ct`) e costruisce con `python -m build`. Per controllare:

```bash
git clone https://github.com/andreafinazziinfo/kryptogram && cd kryptogram
git checkout vX.Y.Z
export SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)"
python3.12 -m venv .rb && .rb/bin/pip install build
.rb/bin/python -m build --sdist --wheel --outdir dist
sha256sum dist/*          # confrontare con SHA256SUMS della release
```

Gli hash di wheel e sdist devono coincidere con quelli in `SHA256SUMS`. Se differiscono, controllare nell'ordine: stessa versione di Python (la CI usa 3.12), stessa versione di `build`/`setuptools` (vedere il log del job `build`: versioni stampate), checkout pulito (nessun file non tracciato, perche' sdist li includerebbe), stesso `SOURCE_DATE_EPOCH`. La **sdist** (`.tar.gz`) invece **non** e' riproducibile bit a bit: il contenuto estratto e' identico, ma l'intestazione gzip scritta da setuptools contiene l'ora di creazione (differisce di pochi secondi tra due build; `SOURCE_DATE_EPOCH` non la fissa). Per la sdist confronta quindi il contenuto estratto (`tar xzf` e `diff -r`), non l'hash; l'hash che conta e' quello in `SHA256SUMS`, calcolato dopo il build. L'SBOM **non** e' riproducibile bit a bit (contiene timestamp e numero di serie) ed e' attestato separatamente.

## 5. Abilitare la pubblicazione su PyPI (opzionale, disattivata di default)

La pubblicazione usa Trusted Publishing (OIDC): nessun token o password nel repository.

1. Su pypi.org, creare il progetto `kryptogram` (o, per un progetto nuovo, un "pending publisher") > Publishing > aggiungere un **Trusted Publisher** GitHub: owner `andreafinazziinfo`, repository `kryptogram`, workflow `release.yml`, environment `pypi`.
2. Su GitHub creare l'environment `pypi` con Required reviewers (sezione 1.5).
3. Attivare: Settings > Secrets and variables > Actions > **Variables** > `KRYPTOGRAM_PUBLISH_PYPI` = `true`. Rimuoverla o metterla a un altro valore disattiva il job.
4. Alla prossima release, dopo build e attestazioni, il job `pypi` attende l'approvazione manuale dell'environment; approvarlo solo dopo aver firmato (sezione 2, punto 8).
5. Consigliato: provare prima con TestPyPI duplicando temporaneamente il job con `repository-url: https://test.pypi.org/legacy/`.

## 6. Manutenzione del workflow

- Le azioni sono fissate alla versione maggiore (`@v4`, `@v2`, `@release/v1`). Per fissarle a uno SHA completo: `gh api repos/<owner>/<azione>/commits/<tag> --jq .sha` e sostituire `@vN` con `@<sha> # vN`. Il test `tests/test_release.py` accetta entrambe le forme e rifiuta rami mobili.
- Aggiornare periodicamente liboqs (`LIBOQS_VERSION` in `ci.yml`) e `@noble/post-quantum`; dopo l'aggiornamento rieseguire l'intero flusso keygen/sign/verify su una chiave di prova.
