# Proposta post-quantum per KryptoGram (KRG4)

Stato: **proposta di progetto** (non normativa; le specifiche normative sono `docs/spec-krg4.md` e `docs/spec-krg4-recipients.md`). Codice di riferimento: `kryptogram/pq.py`, test: `tests/test_pq.py`.
Nessuna modifica al formato NXS3 (`docs/spec-nxs3.md`): i componenti post-quantum sono usati solo dal formato KRG4 (anteprima).

## 1. Contesto e threat model

- NXS3 e' cifratura **simmetrica a passphrase** (Argon2id + XChaCha20-Poly1305): non e' toccata da un avversario
  quantistico oltre il dimezzamento generico di Grover (chiave a 256 bit: margine ampio).
- L'unica parte asimmetrica di NXS3 e' la firma **Ed25519 opzionale** (legacy: segnalata, mai rifiutata, vedi sez. 3). Un computer quantistico crittograficamente rilevante
  (CRQC) con Shor la falsifica. Il rischio e' **asimmetrico nel tempo**: un'integrita' verificata oggi con Ed25519 non
  e' falsificabile oggi, ma un archivio firmato oggi e "fidato" tra 15 anni lo sarebbe solo se la firma regge.
  Per le firme non esiste "harvest now, decrypt later" classico; esiste la **falsificazione futura** di artefatti a
  lunga vita (backup, release, documenti legali).
- Il futuro modo a chiave pubblica (cifratura verso un destinatario) invece **e'** esposto a harvest-now-decrypt-later:
  per questo va ibrido dal primo giorno.
- Perche **ibrido** (PQ + classico) e non solo PQ: ML-KEM/ML-DSA sono giovani (FIPS 203/204, 2024) e le
  implementazioni sono recenti; l'ibrido regge se **almeno una** delle due famiglie regge. Le basi sono indipendenti
  (reticoli vs curve ellittiche), quindi un attacco di crittoanalisi ai reticoli non azzera la sicurezza e un CRQC non
  azzera quella PQ. Il costo e' di dimensione (4,7 KB di firma) e non di sicurezza.
- Quadro esterno (dal brief del progetto, **non verificato** qui: da citare con link prima della pubblicazione):
  avviso NSA del 2 dic 2026 / CNSA 2.0 (ML-KEM-1024, ML-DSA-87; SLH-DSA/LMS per firmware), lettura di F. Valsorda
  (Ed25519/X25519/P-256 considerati insufficienti da soli; RSA-3072/P-384 transitori; il 3 dic 2026 il titolare ha deciso P-384 al posto di Ed25519), e valutazione degli articoli
  Anthropic del 30 nov 2026 (attacco quantistico ai reticoli giudicato lontano). Da qui la scelta dei parametri
  **categoria 5**: ML-DSA-87 e ML-KEM-1024.

## 2. Valutazione librerie (eseguita il 2026-12-03, Linux x86-64, Python 3.13, Node 22)

| Libreria | Versione | Algoritmi | Installazione | Windows 11 | Note (tempo costante / audit) | Verdetto |
| --- | --- | --- | --- | --- | --- | --- |
| **pyca/cryptography** | 51.0.0 (ML-DSA da 47.0.0, ma con 47.0.0 mancano ML-KEM-1024 e ML-DSA-87: minimo 48 dalla PR #48; 50.0.1 verificata) | ML-DSA-44/65/87, ML-KEM-768/1024 (+ ECDH P-384, Ed25519, SHA-3 gia' presenti). **Nessuna SLH-DSA** | `pip install "cryptography>=48"` (wheel; nessun AWS-LC/BoringSSL necessario: la wheel incorpora OpenSSL 4.0.2) | Si': wheel `win_amd64` per 47.0.0 e 51.0.0 (tag `cp38/cp39-abi3`, quindi anche Python 3.10) | Primitive native di OpenSSL (implementazioni mature/C, tempo costante a carico di OpenSSL). API in `hazmat`; chiave privata ML-DSA = seed 32 byte; `context` FIPS 204 supportato | **Raccomandata (Python)** |
| liboqs-python + liboqs | 0.16.0.2 + liboqs 0.16.0 | ML-DSA, ML-KEM, SLH-DSA (+ Falcon, ecc.) | `pip install liboqs-python` **compila liboqs da GitHub al primo `import`** (cmake+git+compilatore, minuti; non e' una wheel). Usata qui: build manuale in `/tmp` (`cmake -DBUILD_SHARED_LIBS=ON -DOQS_MINIMAL_BUILD=...`, 45 s) + `OQS_INSTALL_PATH` | Possibile ma onerosa (MSVC/cmake); nessuna wheel con libreria nativa | liboqs dichiara uso sperimentale/ricerca (non audit di produzione). ML-DSA: nessuna keygen da seed nell'API Python 0.16 (chiave espansa di 4896 byte, formato diverso) | Solo **verifica / SLH-DSA per firma release**; non per il percorso utente |
| pqcrypto (PyPI) | 1.0.0 | ML-KEM, ML-DSA, SLH-DSA, McEliece, HQC, SNTRUP | wheel `manylinux`/`win_amd64` (`cp39-abi3`) | Si' (wheel scaricata) | Non valutata in profondita' (PQClean/PQClean-derivata); dipendenza in piu' | Alternativa, **da verificare** |
| kyber-py 1.2.0 / dilithium-py 1.5.1 | 1.2.0 / 1.5.1 | ML-KEM / ML-DSA, Python puro | `pip install` (puro Python) | Si' | **Non a tempo costante**, implementazione didattica in puro Python (da verificare cio' che dichiarano i README) | **No** (solo test) |
| **@noble/post-quantum** (npm) | 0.8.0 (8 dic 2026; verificata anche la 0.7.1, 27 ago 2026), Node >= 20.19, MIT | ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA (SHA2/SHAKE 128/192/256 s/f), Falcon (round 3, non FN-DSA), ibridi `ml_kem1024_p384`, X-Wing | `npm install @noble/post-quantum` (puro JS, dipende da `@noble/hashes` e `@noble/curves` 2.5.0) | Indipendente dal SO (browser/Node) | README: "**non** auditata in modo indipendente"; auto-audit sulla 0.6.1 (apr 2026); **non** dichiara tempo costante (loop di rifiuto ML-DSA dipendenti dal segreto). Mitigazione: la Web Terminal **solo verifica**, non firma mai (decisione 3 dic 2026, sez. 3) | **Raccomandata (Web)**, con avvertenza esplicita |

Verifiche pratiche eseguite: ML-DSA-87 keygen da seed / firma / verifica con `cryptography` 51.0.0 (firma 4627 B, pk 2592 B,
~5 ms firma, ~0,3 ms verifica); **interoperabilita' confermata**: una firma ML-DSA-87 con contesto
`KRYPTOGRAM-KRG4-MLDSA87-v1` (contesto della prima bozza; l'attuale e' `KRYPTOGRAM-KRG4-MLDSA87-P384-v1`, interoperabilita'
da riconfermare con lo stesso test) prodotta da `cryptography` e' verificata da `@noble/post-quantum` 0.7.1 (prova eseguita sulla 0.7.1; la 0.8.0 oggi vendorizzata e' coperta dai test web) (e dal backend
liboqs 0.16.0). ECDSA P-384 con nonce deterministico verificata in `cryptography` 51.0.0. `ml_kem1024_p384` di noble: encapsulation key e ciphertext da 1665 byte, segreto da 32 byte.
Rete: GitHub, PyPI, npm e `datatracker.ietf.org` raggiungibili; una pagina IETF (hybrid-kems-12) non e' stata
scaricabile nella sessione (il draft delle firme composite e' stato letto via `datatracker.ietf.org`, sez. 3), per cui il combinatore e' riportato dal README di noble e marcato "da verificare".

**Scelta:** Python = `cryptography>=48` (extra `pq`); Web = `@noble/post-quantum` **fissata a versione esatta** + `integrity`
(SRI/lockfile), vendored come gli altri moduli noble della Web Terminal. SLH-DSA per le release = liboqs o noble, fuori dal percorso utente.

## 3. Firma ibrida ML-DSA-87 + ECDSA P-384 (KRG4, suite 0x02)

### Decisioni (3 dic 2026)

Decise dal titolare del progetto dopo l'avviso NSA che indica le curve a 256 bit (Ed25519 inclusa) come piu' deboli,
con P-384 come curva transitoria approvata:

1. La firma ibrida e' **ML-DSA-87 + ECDSA P-384** (SHA-384). Ed25519 e' **sostituita del tutto** nel composito.
   La suite `0x01` (ML-DSA-87 + Ed25519, prima bozza di questo documento) e' **ritirata**: il valore non va riusato e il
   codice non conserva alcun percorso Ed25519 (`0x01` viene rifiutato come "suite ritirata").
2. **Web Terminal: solo verifica** (vedi sotto).
3. **File vecchi: segnalare, mai rifiutare** (vedi "Politica sui file legacy").

### Regola
La firma e' valida **se e solo se** verificano **entrambe** le componenti, sullo stesso messaggio composito. Nessuna
modalita' "o", nessun corto-circuito (entrambe le verifiche sono sempre eseguite), nessun downgrade a una sola componente.

### Parametri e dimensioni

| Elemento | Codifica | Byte |
| --- | --- | --- |
| Chiave pubblica composita | `suite(1)=0x02 \|\| mldsa87_pk(2592) \|\| p384_pk(97)` | **2690** |
| Chiave segreta composita | `suite(1)=0x02 \|\| mldsa87_seed(32) \|\| p384_scalare(48)` | **81** |
| Firma composita | `mldsa87_sig(4627) \|\| r(48) \|\| s(48)` | **4723** |

- `p384_pk` = punto SEC1 **non compresso** (`0x04 || X || Y`, 97 byte); validato sulla curva alla costruzione della chiave.
- Firma ECDSA: **SHA-384, nonce deterministico (RFC 6979)** tramite `ec.ECDSA(hashes.SHA384(), deterministic_signing=True)`
  (disponibile in `cryptography` 51.0.0, verificato: due firme dello stesso messaggio sono identiche). La codifica e' a
  lunghezza fissa **`r || s` da 96 byte** (big-endian 48+48), convertita da/verso DER solo dentro il modulo. Il
  verificatore richiede lunghezza esatta e `1 <= r, s <= n-1`; **nessuna** regola high-S (non esiste per ECDSA in generale).
- Chiave segreta: seed FIPS 204 da 32 byte + scalare P-384 da 48 byte con `1 <= d <= n-1` (generazione per rejection
  sampling dal CSPRNG di sistema).

### Messaggio firmato

```
M' = TAG || SHA3-256(pk_composita) || u32_be(len(prefix)) || prefix || ciphertext
TAG = "KRYPTOGRAM-KRG4-HSIG-P384\x00"
ctx ML-DSA (FIPS 204) = "KRYPTOGRAM-KRG4-MLDSA87-P384-v1"
```

- ML-DSA-87 firma `M'` con il contesto FIPS 204 sopra; ECDSA P-384 firma `M'` (SHA-384 interno). La separazione di
  dominio per ECDSA e' nel TAG. `TAG` e contesto differiscono da NXS3 (`KRYPTOGRAM-NXS3-SIG\x00`) e dalla suite ritirata
  (`KRYPTOGRAM-KRG4-HSIG\x00`): nessun riuso cross-protocollo o cross-suite (test dedicati).
- `u32_be(len(prefix))` rende la concatenazione non ambigua (prefisso e ciphertext non possono "scorrere").
- `prefix` = intestazione KRG4 (magic, versione, flags, parametri KDF, salt, nonce, **chiave pubblica composita**),
  che come in NXS3 e' anche l'AAD dell'AEAD.

### Allineamento con l'IETF (LAMPS composite signatures)

Testo letto il 2026-12-03 su datatracker: `draft-ietf-lamps-pq-composite-sigs-19` (nel frattempo pubblicato come **RFC 10073**,
Proposed Standard, novembre 2026; il testo dell'RFC non era raggiungibile dalla sessione, quindi differenze tra draft-19 e RFC
sono **da verificare**). La lettura e' avvenuta tramite un estrattore automatico di pagina, non con il testo integrale a mano:
i valori sotto sono **da verificare** sul testo normativo prima di dichiarare conformita'. Per `id-MLDSA87-ECDSA-P384-SHA512`
(OID 1.3.6.1.5.5.7.6.49) il draft prevede:

- `M' = Prefix || Label || len(ctx) || ctx || PH(M)`, con `Prefix = "CompositeAlgorithmSignatures2025"`,
  `Label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"`, `PH = SHA-512`; ML-DSA firma `M'` con `ctx = Label`;
  ECDSA (ecdsa-with-SHA384, secp384r1) firma `M'`;
- chiave pubblica = ML-DSA pk || punto X9.62 non compresso; firma = ML-DSA sig || **`Ecdsa-Sig-Value` DER**;
  chiave privata = seed ML-DSA 32 byte || ECPrivateKey (RFC 5915).

**KryptoGram NON segue il messaggio rappresentativo del draft**: e' un **profilo KryptoGram**, non interoperabile con
quegli OID (una firma KRG4 non verifica con un verificatore RFC 10073 e viceversa). Differenze volute:

| Aspetto | Draft IETF (da verificare) | KryptoGram suite 0x02 |
| --- | --- | --- |
| Prefisso / label | `CompositeAlgorithmSignatures2025` / `COMPSIG-MLDSA87-ECDSA-P384-SHA512` | `KRYPTOGRAM-KRG4-HSIG-P384\x00` |
| Contenuto firmato | `PH(M)` = SHA-512 del messaggio | `SHA3-256(pk_composita)`, lunghezza prefisso, prefisso, ciphertext (nessun pre-hash: firma sul contenuto) |
| Legame alla chiave | nessun hash della pk in `M'` | hash della pk composita in `M'` (anti-sostituzione di una componente) |
| Contesto ML-DSA | `Label` | `KRYPTOGRAM-KRG4-MLDSA87-P384-v1` |
| Firma ECDSA | DER | `r \|\| s` fisso 96 byte |
| Nonce ECDSA | libero | deterministico (RFC 6979) |
| Chiave segreta | ECPrivateKey RFC 5915 | scalare grezzo da 48 byte, con byte suite |

Motivo: la busta KRG4 firma l'intestazione e il ciphertext (non un messaggio pre-hashato), lega il firmatario alla coppia
di chiavi e usa codifiche a lunghezza fissa per parser stretti. Le **primitive** e i **parametri** coincidono con il draft
(ML-DSA-87, ECDSA P-384 con SHA-384, punto non compresso X9.62, seed ML-DSA da 32 byte). Passare al formato del draft e'
possibile in futuro come nuova suite (es. `0x03`), senza toccare la `0x02`.

### Anti-stripping / anti-sostituzione

1. **Flag SIGNED + suite nell'header**: una busta KRG4 firmata che perde la firma o una componente non e' piu'
   "non firmata": il flag e' autenticato dall'AAD e dal prefisso firmato; il parser rifiuta lunghezza di firma != 4723.
2. **Hash della pk composita in `M'`**: entrambe le firme coprono *entrambe* le chiavi. Sostituire una sola componente della
   chiave cambia `M'` e invalida tutto.
3. **AND, senza corto-circuito** (test con spia sulla verifica ECDSA).
4. **Politica del chiamante** (come NXS3): `expected_signer` = pk composita completa (confronto a tempo costante);
   `require_signature` rifiuta buste non firmate. Una firma presente ma invalida e' sempre un errore.
5. **Ordine di verifica** invariato: parsing -> firma (prima della KDF) -> policy -> KDF+AEAD.
6. Il verificatore **non accetta** una firma di sola Ed25519 (64 byte) ne' su suite 0x02 ne' come componente (test dedicati).

### Web Terminal: solo verifica

Il browser (`@noble/post-quantum`, JS non dichiarato a tempo costante) **verifica soltanto**, **non firma mai**:
ML-DSA-87 con `@noble/post-quantum` e ECDSA P-384 con WebCrypto (`ECDSA`, `P-384`, `SHA-384`; la firma `r || s` a 96 byte e'
gia' nel formato raw atteso da WebCrypto) oppure con la curva `p384` di `@noble/curves`. La **firma avviene solo nella CLI Python**
(`cryptography`, primitive OpenSSL). Cosi' le chiavi segrete non entrano mai nel browser e il rischio di canali laterali dei
cicli di rifiuto ML-DSA in JS non riguarda i segreti. Nel browser la verifica deve eseguire entrambe le componenti senza
corto-circuito e validare l'intervallo di `r`/`s` e il punto della chiave come la CLI.

### Politica sui file legacy (NXS3 firmati solo Ed25519)

- I file NXS3 firmati solo con Ed25519 restano **accettati per sempre**: nessun rifiuto automatico, nessun cutoff.
- Tutti gli strumenti (CLI, GUI, Web Terminal, estensioni) devono pero' **segnalarli** con il messaggio
  `firma Ed25519: non più sufficiente da sola (avviso NSA dic. 2026)`.
- Helper: `classify_signature(signed: bool, suite: int | None) -> SignatureStrength` in `kryptogram/pq.py`:
  `NONE` (non firmato), `LEGACY_ED25519` (firmato, nessuna suite = NXS3), `HYBRID_PQ` (suite 0x02). Suite `0x01` (ritirata) o
  sconosciute sollevano `PQFormatError`. Ogni valore ha un `.message` italiano.
- `require_pq` e' un'opzione **opt-in dell'utente, default off**: solo se attivata rifiuta i file senza firma ibrida.
- Possibile **co-firma** per archivi esistenti: una firma ibrida detached su `hash(file NXS3)` senza ricifrare.
- Le nuove firme usano KRG4 ibrido; l'Ed25519 di NXS3 **non** entra piu' nella coppia ibrida (la componente classica e'
  una nuova chiave P-384): l'identita' va ri-ancorata con `expected_signer` sulla pk composita.

## 4. Modo a chiave pubblica (futuro): KEM ibrido ML-KEM-1024 + ECDH P-384

Schizzo in stile CFRG "concrete hybrid KEMs" (istanza **MLKEM1024-P384**, `draft-irtf-cfrg-concrete-hybrid-kems-03`,
sez. 4.3: PRG SHAKE-256, KDF SHA3-256, label `MLKEM1024-P384`, `ek`/`ct` da 1665 byte = 1568 + 97 con punto P-384 non compresso
SEC1, segreto 32 byte). Per il framework si cita `draft-irtf-cfrg-hybrid-kems` (revisione 12 elencata nel README di noble;
**non scaricata**, quindi i dettagli sotto sono "da verificare" sul testo del draft); X-Wing (`draft-connolly-cfrg-xwing-kem-10`) e'
l'analogo ML-KEM-768 + X25519 ed e' meno adatto (livello categoria 3, X25519 considerato debole dal quadro CNSA).

```
ss_PQ, ct_PQ = ML-KEM-1024.Encaps(ek_PQ)            // 32 B, 1568 B
(esk, ct_T)  = P-384 ECDH effimero; ss_T = ECDH(esk, ek_T)   // ct_T = punto non compresso 97 B
ss = SHA3-256( ss_PQ || ss_T || ct_T || ek_T || label )      // label = "MLKEM1024-P384"
ct = ct_PQ || ct_T   (1665 B);  ek = ek_PQ || ek_T (1665 B)
```

- Il combinatore "C2PRI" (QSF) **omette** `ct_PQ` e `ek_PQ` perche' ML-KEM soddisfa la proprieta' C2PRI; **include** `ct_T`
  e `ek_T` (l'ECDH da solo non lega ciphertext/chiave). Formula e ordine esatti: **da verificare** su hybrid-kems-12.
- In KryptoGram il `ss` alimenta HKDF con info `KRYPTOGRAM-KRG4-KEM|` + hash dell'header per derivare la chiave del file
  (o una KEK che avvolge la chiave del file, per piu' destinatari). Il label ed `ek` sono nel contesto, quindi nessun
  riuso cross-protocollo.
- Decapsulazione ML-KEM: rifiuto implicito (FIPS 203); validare il punto P-384 (sulla curva, non infinito) prima dell'ECDH.
- Chiavi di identita': stessa struttura "composita" della sez. 3 (suite id + hash in `M'`).

## 5. Firma delle release con SLH-DSA

- Scopo: firmare gli artefatti di release (wheel, sdist, bundle Web) con una firma **hash-based**, le cui ipotesi sono
  le piu' conservative (solo sicurezza della funzione hash), indipendenti dai reticoli. Chiave pubblica piccola (64 B), firma
  grande (~29,8 KB) e lenta (~1,6 s con liboqs 0.16, `SLH-DSA-SHA2-256s`, misurata): accettabile per rilasci rari, non per file utente.
- Parametri proposti: **SLH-DSA-SHA2-256s** (categoria 5, firma piccola) o `SHAKE-256s`; entrambe misurate: pk 64, sk 128, sig 29792 B.
- Implementazione: liboqs (build in CI) o noble (`slh_dsa_sha2_256s`); `cryptography` **non** espone SLH-DSA.
- Si affianca (non sostituisce) a eventuali firme/attestazioni gia' in uso: doppia firma ibrida di release
  (SLH-DSA + ECDSA P-384, coerente con la suite 0x02). CNSA 2.0 prevede LMS/XMSS per il firmware (stateful: richiedono gestione dello stato; per un progetto
  open source SLH-DSA stateless e' piu' sicuro operativamente).
- La chiave pubblica di release va pubblicata in `SECURITY.md` e nel repository (fingerprint SHA3-256) e **ancorata** in piu' canali.

## 6. Piano e test

- Fase 1 (prototipo iniziale, oggi integrato in KRG4): `kryptogram/pq.py` + `tests/test_pq.py` (roundtrip, meta' ML-DSA o P-384 invalida, componente
  tolta o sostituita, TAG e contesto errati, `r`/`s` fuori intervallo, nonce deterministico, nessun corto-circuito, codifica
  chiavi, dimensioni, `classify_signature`, cross-check liboqs se presente, assenza backend con errore italiano chiaro).
- Fase 2: integrare in busta KRG4 (magic, flags, layout), vettori di test condivisi Python/JS in `tests/vectors/`.
- Fase 3: modo a chiave pubblica ML-KEM-1024 + P-384, vettori da draft CFRG.
- Fase 4: SLH-DSA per release.

## 7. Decisioni e domande aperte

Decise il 2026-12-03: suite `0x02` ML-DSA-87 + ECDSA P-384 (sez. 3); suite `0x01` ritirata; Web Terminal solo verifica;
NXS3 solo-Ed25519 segnalati e mai rifiutati (`require_pq` opt-in, default off); `cryptography` come backend di firma.

Ancora aperte:

1. Verificare sul testo normativo di RFC 10073 i valori citati da draft-19 (sez. 3) ed eventualmente aggiungere una suite
   `0x03` conforme al formato IETF.
2. `cryptography` come extra `pq` o dipendenza di base (e' gia' richiesta per la lettura legacy NEXA1/NXS2)?
3. Combinatore KEM: confermare formula e ordine sul testo di `draft-irtf-cfrg-hybrid-kems` (**da verificare**).
4. Verifica P-384 nel browser: WebCrypto o `@noble/curves` `p384` (scelta e test di interoperabilita' con le firme della CLI).
