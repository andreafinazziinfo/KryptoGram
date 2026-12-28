# Specifica del segreto di recupero con quote Shamir (codex32, BIP-93)

Stato: **normativa, bozza 1** (4 dicembre 2026). Implementazione di riferimento: `kryptogram/recovery.py`.
Vettori di conformita': `tests/vectors/codex32_vectors.json` (estratti dal testo del BIP-93, con URL della fonte e
SHA-256 del testo usato), verificati da `tests/test_recovery.py`.

## 1. Cosa si divide e a cosa serve

Il **segreto di recupero** e' una sequenza di byte (16, 20, 24, 28, 32 o 64) che viene divisa in *n* **quote**:
bastano *k* quote (la **soglia**) per ricostruirlo, con meno di *k* quote non si ottiene nessuna informazione sul
segreto (sicurezza teorica dell'informazione, non computazionale: nessuna potenza di calcolo, anche futura o
quantistica, aiuta). Lo schema e' quello di Shamir su GF(32) cosi' come lo definisce codex32 (BIP-93).

Il modulo **non cifra nulla** e non sostituisce NXS3/KRG4: serve a non avere un unico punto di perdita.

- **Oggi** il segreto di recupero puo' proteggere una **passphrase principale**: la passphrase che apre i file
  (o la chiave di firma) si divide con `recovery split --passphrase`; se la memoria o il gestore di password vanno
  persi, k quote la restituiscono.
- **Con la Fase C (implementata, anteprima)** il segreto di recupero e' un **destinatario di ogni file**: una busta KRG4 con
  destinatari contiene anche uno slot apribile con il segreto di recupero, cosi' che k quote riaprano *qualunque* file anche
  senza passphrase (`kryptogram decrypt --recovery`; derivazione in `spec-krg4-recipients.md`, «Destinatario di recupero»).
  Le buste NXS3 non hanno uno slot di recupero. Le quote create con `recovery new` sono quelle usate per questo scopo.

## 2. Formato (BIP-93, versione corrente)

Stringa `ms1` + soglia (1 cifra: `2`..`9`, oppure `0` per un segreto non diviso) + identificativo (4 caratteri bech32)
+ indice della quota (1 carattere bech32; `s` e' riservato al segreto) + payload + checksum, con l'alfabeto bech32
`qpzry9x8gf2tvdw0s3jn54khce6mua7l`. Maiuscole e minuscole non si mescolano (tutto minuscolo preferibile; tutto
maiuscolo per la scrittura a mano).

| Segreto | Caratteri di payload | Lunghezza stringa | Checksum |
| --- | --- | --- | --- |
| 16 byte | 26 | 48 | corta (13 caratteri) |
| 20 byte | 32 | 54 | corta |
| 24 byte | 39 | 61 | corta |
| 28 byte | 45 | 67 | corta |
| 32 byte | 52 | 74 | corta |
| 64 byte | 103 | 127 | lunga (15 caratteri) |

Il checksum e' il codice BCH del BIP (rileva qualunque errore su al massimo 8 caratteri; corregge fino a 4
sostituzioni). Una stringa con checksum sbagliato **non si usa mai**: `combine` indica quale quota e' sbagliata e,
se un solo carattere basta, ne indica la posizione sospetta («carattere 11 sospetto»). Non ristampa mai la quota,
ne' il carattere sostitutivo ne' la stringa corretta (la quota e' un segreto: un terminale registrato o uno stderr
catturato la rivelerebbe); si confronta la posizione con l'originale. Il BIP vieta comunque di procedere in
automatico con la stringa corretta.

Le quote derivano da interpolazione di Lagrange su GF(32): le stesse quote funzionano per qualunque scelta di *k* tra
quelle esistenti. `recovery new` e `recovery split` assegnano gli indici `a, c, d, e, f, g, h, j, ...` (lettere in
ordine alfabetico, poi le cifre; max 31 quote). Soglia ammessa: 2..9.

### 2.1 Glifi kg32

L'alfabeto di codex32 e' lo stesso di bech32, quindi coincide **1:1** con la tavola dei glifi kg32
(`docs/spec-kg32.md`): `ms1` resta in ASCII, soglia, identificativo, indice, payload e checksum diventano glifi.
`combine` accetta indifferentemente ASCII (minuscolo o maiuscolo) o glifi, con o senza spazi (gruppi di 4) o a capo;
una riga che mescola glifi e ASCII nei dati e' rifiutata.

## 3. Generazione del segreto

- `recovery new`: segreto casuale da `secrets.token_bytes` (CSPRNG del sistema). Default 32 byte.
- `recovery new --dice`: **entropia da dadi fisici** mescolata al CSPRNG, senza mai poter peggiorare il risultato:

  `segreto = SHA-512(dadi_ascii || csprng_64_byte)[:n]`

  dove `dadi_ascii` e' la sequenza dei tiri come cifre ASCII `1`..`6` (spazi ignorati) e `csprng_64_byte` sono 64 byte
  freschi di `secrets.token_bytes`. Servono almeno `ceil(8n / log2(6))` tiri (50 per 16 byte, 100 per 32, 199 per 64).
  Si usa un hash e non uno XOR: anche dadi truccati o ripetitivi non riducono l'entropia del CSPRNG, e un CSPRNG
  difettoso viene comunque rinforzato dai dadi. Il segreto cosi' prodotto non e' ripetibile.
- Le quote casuali interne sono prese dal CSPRNG; prima di mostrare le quote il programma le ricombina (prime *k* e
  ultime *k*) e verifica che diano il segreto.

## 4. Cosa si divide con `split`

- **Segreto esadecimale** (default): deve avere esattamente 16, 20, 24, 28, 32 o 64 byte; altre lunghezze sono
  **rifiutate** (nessun riempimento implicito di dati binari).
- **Passphrase** (`--passphrase`): testo UTF-8 di 1..**61** byte, inserito due volte da terminale (getpass). Si codifica
  in una cornice riconoscibile:

  `cornice = 0x4B 0x50 ("KP") || lunghezza (1 byte) || UTF-8 || zeri`

  portata alla **minima** dimensione ammessa tra **16, 32 o 64 byte** (zeri di riempimento). Il limite di 61 byte e' 64
  meno i 3 byte di intestazione. `combine` riconosce la cornice (magic `KP`, lunghezza coerente, riempimento tutto a
  zero, UTF-8 valido) e mostra la passphrase; altrimenti mostra il segreto in esadecimale. `--hex` forza
  l'esadecimale. Da meno di *k* quote non emerge nulla della passphrase, nemmeno la sua lunghezza (resta visibile solo la
  dimensione della cornice: 16, 32 o 64 byte, cioe' la lunghezza delle stringhe).
- Una passphrase divisa cosi' **non puo' diventare destinatario di recupero**: `identity from-recovery` rifiuta la
  cornice, perche' la chiave pubblica derivata (senza KDF lenta) consentirebbe un attacco a dizionario offline sulla
  passphrase (`spec-krg4-recipients.md`, «Destinatario di recupero»). Per il destinatario di recupero usare
  `recovery new` (segreto casuale).
- La passphrase nella cornice **non e' normalizzata** (KI-26): `combine` restituisce la forma esatta che era stata divisa,
  cosi' si riaprono anche i file cifrati in passato con una forma non normalizzata (`spec-krg4.md`, «Passphrase»).
- Passphrase piu' lunghe di 61 byte: usare una passphrase generata (`kryptogram passgen`) o dividere un segreto casuale
  e conservare la passphrase cifrata altrove.

## 5. Uso della CLI

```
kryptogram recovery new --threshold 2 --shares 3 [--bytes 32] [--identifier acde] [--dice] [--glyphs] [--print DIR]
kryptogram recovery split --threshold 2 --shares 3 [--passphrase] [--accept-user-secret] [--glyphs] [--print DIR]
kryptogram recovery combine [--shares-file FILE] [--hex]
kryptogram recovery check [--shares-file FILE]     # controlla le quote senza mostrare il segreto
```

- `split` senza `--passphrase` (segreto esadecimale fornito dall'utente) stampa un avviso forte e chiede di digitare
  `si` prima di leggere il segreto; da stdin non interattivo serve `--accept-user-secret`. Un hex non casuale (hash di
  una frase) usato come chiave di recupero e' attaccabile offline dalla chiave pubblica (`spec-krg4-recipients.md`).
- I segreti si leggono **solo** dal terminale (getpass). Da stdin non interattivo solo con le opzioni esplicite
  `--passphrase-stdin` (split), `--shares-stdin` (combine), `--rolls-stdin` (new --dice); mai da argv o ambiente.
- `combine` chiede una quota alla volta (nascosta) finche' ne ha *k* (la soglia si legge dalla prima quota). Con
  `--shares-file` il file (una quota per riga, `#` per i commenti) deve avere permessi `0600` (controllo su POSIX).
  Con piu' di *k* quote le extra vengono verificate contro le prime *k* (un set misto o alterato e' rifiutato anche
  se ogni singola checksum e' corretta).
- `combine` stampa il segreto **solo se stdout e' un terminale** (`--allow-non-tty` per forzare, sconsigliato) e avvisa
  di schermo, scrollback e appunti.
- `check` stampa un'impronta (primi 8 esadecimali di SHA-256) **solo** per un segreto casuale. Se il segreto e' la cornice
  di `split --passphrase` non la calcola: 32 bit di un hash veloce permettono di filtrare un dizionario offline senza
  Argon2id (AUD2-3). Nella libreria `CheckResult.fingerprint` e' `None`.
- `--print DIR` scrive una pagina di testo per quota (`quota-<id>-<NN>-<indice>.txt`, cartella 0700, file 0600, mai
  sovrascritti): stringa ASCII a gruppi di 4, riga in glifi, istruzioni in italiano e nota sul checksum.

### Validazione rigorosa

`combine` rifiuta, con messaggio per quota: identificativi diversi, soglie diverse, lunghezze diverse, indici duplicati,
meno di *k* quote, checksum errate (con numero d'ordine della quota, posizione sospetta del carattere se
un solo carattere basta, mai la quota ne' la correzione), lunghezze non ammesse, maiuscole e minuscole mescolate, prefisso diverso da `ms1`. Limite
noto del BIP: il checksum rileva errori casuali, **non** quote costruite ad arte da un malintenzionato; le quote vanno
custodite da persone fidate e il test periodico (par. 7) serve proprio a scoprire quote danneggiate.

## 6. Come conservare le quote

- **Luoghi fisici separati**: ogni quota in un posto diverso (casa, cassetta di sicurezza, persona di fiducia in
  un'altra citta'). Chi controlla meno di *k* luoghi non ottiene nulla.
- **Carta**, non cloud: stampa o trascrizione a mano (maiuscolo, a gruppi di 4). Non fotografare le quote verso
  servizi cloud o galleria sincronizzata, non inviarle per e-mail o chat, non incollarle in documenti sincronizzati,
  non lasciarle negli appunti, nella cronologia della shell o in file di testo sul disco (se necessario, file `0600`
  su disco cifrato e poi cancellato).
- Scrivere sulla pagina (o in un foglio a parte) **identificativo**, **soglia** e **data**; non scrivere a cosa servono.
- Non tenere due quote nello stesso posto, ne' una quota insieme al dispositivo che custodisce la passphrase.
- Dopo l'uso: svuotare il terminale (`clear`; scrollback) e chiudere la sessione.

### Soglia consigliata

**2 di 3** per l'uso personale: sopravvive alla perdita di una quota e richiede due luoghi compromessi per
un furto. Per piu' persone o importi alti: 3 di 5. Evitare 2 di 2 (nessuna ridondanza: perdere una quota perde il
segreto) e soglie alte con poche quote. Piu' alta e' la soglia, piu' sono i luoghi da proteggere e da raggiungere in caso
di emergenza.

## 7. Prova di recupero ogni 3 mesi

1. Da un terminale privato eseguire `kryptogram recovery check` (verifica checksum, set, soglia e ricostruzione senza mostrare il segreto) oppure `kryptogram recovery combine` con **k** quote prelevate dai loro luoghi (o dalle
   copie in cassaforte), scegliendo ogni volta un sottoinsieme diverso.
2. Verificare che l'identificativo mostrato sia quello atteso e che il segreto (o la passphrase) sia corretto:
   per una passphrase, controllare che apra un file di prova.
3. Controllare a vista ogni quota: leggibile, senza macchie, senza correzioni dubbie; se un carattere e' incerto,
   `combine` indica la quota e la posizione sospetta.
4. Se una quota e' danneggiata o perduta: ricostruire il segreto con le altre, generare un **nuovo set** (nuovo
   identificativo) con `split`, distribuirlo e distruggere le quote vecchie. Non si "ripara" una quota singola
   mescolandola a un set diverso.
5. Annotare data ed esito (non il contenuto) dove si conservano le quote.

## 8. Fonti e conformita'

BIP-93, <https://github.com/bitcoin/bips/blob/master/bip-0093.mediawiki> (testo grezzo usato per i vettori:
`raw.githubusercontent.com/bitcoin/bips/master/bip-0093.mediawiki`, SHA-256 riportato nel file dei vettori). Si
implementano tutti i vettori del BIP: 1 (segreto non diviso), 2 (quote A/C maiuscole, derivata D, segreto S),
3 (divisione 3-di-5 e le 4 varianti del segreto), 4 (segreto da 256 bit e le 16 varianti), 5 (segreto da 512 bit con
checksum lungo), 6-8 (seme da 20, 24 e 28 byte) e tutte le 55 stringhe non valide (checksum, lunghezze, soglia,
prefisso, maiuscole e minuscole mescolate).
