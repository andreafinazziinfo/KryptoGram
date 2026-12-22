# Specifica kg32 e Sigillo KryptoGram (v1)

Stato: **normativa**. Implementazione di riferimento: `kryptogram/glyphs.py`. Corpus di conformita' congelato:
`tests/vectors/sigil_vectors.json` (generato e verificato da `tests/vectors/make_sigil_vectors.py --check`).

## Cosa e' e cosa NON e'

kg32 e il Sigillo sono uno **strato di presentazione** sopra la crittografia vera (NXS3, `docs/spec-nxs3.md`).
Non cifrano e non danno riservatezza: l'alfabeto fonetico di `kryptogram.alphabet` e' monoalfabetico e resta una notazione.
kg32 serve a *trascrivere* byte gia' protetti (buste, chiavi pubbliche, quote di recupero) in modo leggibile,
copiabile a mano e con rilevamento errori. Il Sigillo serve a *riconoscere* una chiave a colpo d'occhio.
Entrambi sono privi di segreti: chiunque puo' ricalcolarli.

## 1. Armatura kg32

### 1.1 Codice base: bech32m

Si usa bech32m esattamente come BIP-350: stessa funzione `polymod` (generatori `0x3b6a57b2, 0x26508e6d,
0x1ea119fa, 0x3d4233dd, 0x2a1462b3`), checksum di 6 simboli, costante finale `0x2bc830a3`, espansione dell'HRP
(`ord(c)>>5`, `0`, `ord(c)&31`), separatore `1` (l'ultimo `1` della stringa), lunghezza massima **90** caratteri,
HRP non vuoto in ASCII 33..126. Alfabeto standard `qpzry9x8gf2tvdw0s3jn54khce6mua7l`. L'implementazione supera
tutti i vettori ufficiali BIP-350 (stringhe bech32m valide/non valide e indirizzi segwit v0-v16), incorporati in
`tests/test_glyphs.py`.

### 1.2 Mappa a glifi (1:1)

Il simbolo di indice *i* dell'alfabeto bech32 (0..31) e' sostituito dal glifo *i* della tavola. **Solo i simboli
dati e di checksum** sono mappati: HRP e separatore `1` restano ASCII. La modalita' `--ascii` emette la stringa
bech32m pura; le due forme si convertono l'una nell'altra senza perdita e hanno la stessa checksum.
Un decoder DEVE rifiutare una riga che mescola glifi e ASCII nei dati. Il decoder ASCII accetta anche la forma
interamente maiuscola (BIP-173); la forma a glifi e' solo minuscola per l'HRP.

Criteri di scelta della tavola: 22 glifi vengono dall'inventario del progetto (`kryptogram.alphabet`: pool dinamico e
simboli speciali), 10 sono simboli matematici aggiunti perche' l'inventario, tolti i quasi-doppioni, non arriva
a 32. Esclusi: `≋` (simile a `≈`), `⨁` (simile a `⊕`), `⊓` (simile a `∪`), `⌇` (simile a `⌁`), `∇` (simile a
`∆`), `⋑` (specchio di `⋐`), `⌖` (simile a `⊕`/`⊙`; riservato a "partenza" nel randomart), `≤` (specchio di
`≥`), `ℵ` (NFKC lo trasforma in una lettera ebraica). Vincoli verificati dai test: 32 punti di codice distinti,
nessuno e' spazio, combinante o di categoria Z/C/M, tutti invarianti sotto NFC e NFKC (la copia/incolla non li
altera), nessuno ASCII. "Visivamente distinti" e' un criterio di progetto, non una proprieta' dimostrata:
coppie come `⊕`/`⊞` o `∞`/`∝` restano vicine in alcuni font; per questo la modalita' ASCII e il suggerimento di
correzione esistono.

| i | bech32 | glifo | punto di codice | nome Unicode | origine |
| --- | --- | --- | --- | --- | --- |
| 0 | `q` | ⊕ | U+2295 | Circled Plus | kryptogram.alphabet |
| 1 | `p` | ∿ | U+223F | Sine Wave | kryptogram.alphabet |
| 2 | `z` | ⊙ | U+2299 | Circled Dot Operator | kryptogram.alphabet |
| 3 | `r` | ∪ | U+222A | Union | kryptogram.alphabet |
| 4 | `y` | ⌁ | U+2301 | Electric Arrow | kryptogram.alphabet |
| 5 | `9` | ∆ | U+2206 | Increment | kryptogram.alphabet |
| 6 | `x` | ƒ | U+0192 | Latin Small Letter F With Hook | kryptogram.alphabet |
| 7 | `8` | ⅁ | U+2141 | Turned Sans-Serif Capital G | kryptogram.alphabet |
| 8 | `g` | ⊥ | U+22A5 | Up Tack | kryptogram.alphabet |
| 9 | `f` | ⌯ | U+232F | Symmetry | kryptogram.alphabet |
| 10 | `2` | ⋔ | U+22D4 | Pitchfork | kryptogram.alphabet |
| 11 | `t` | ⋒ | U+22D2 | Double Intersection | kryptogram.alphabet |
| 12 | `v` | ⌐ | U+2310 | Reversed Not Sign | kryptogram.alphabet |
| 13 | `d` | ⌿ | U+233F | Apl Functional Symbol Slash Bar | kryptogram.alphabet |
| 14 | `w` | ≈ | U+2248 | Almost Equal To | kryptogram.alphabet |
| 15 | `0` | ↑ | U+2191 | Upwards Arrow | kryptogram.alphabet |
| 16 | `s` | ⊞ | U+229E | Squared Plus | kryptogram.alphabet |
| 17 | `3` | ◊ | U+25CA | Lozenge | kryptogram.alphabet |
| 18 | `j` | ⋐ | U+22D0 | Double Subset | kryptogram.alphabet |
| 19 | `n` | ≥ | U+2265 | Greater-Than Or Equal To | kryptogram.alphabet |
| 20 | `5` | ⇒ | U+21D2 | Rightwards Double Arrow | kryptogram.alphabet |
| 21 | `4` | ∴ | U+2234 | Therefore | kryptogram.alphabet |
| 22 | `k` | ∞ | U+221E | Infinity | estensione |
| 23 | `h` | ⋈ | U+22C8 | Bowtie | estensione |
| 24 | `c` | ∮ | U+222E | Contour Integral | estensione |
| 25 | `e` | ⌂ | U+2302 | House | estensione |
| 26 | `6` | ⌘ | U+2318 | Place Of Interest Sign | estensione |
| 27 | `m` | ∂ | U+2202 | Partial Differential | estensione |
| 28 | `u` | ∑ | U+2211 | N-Ary Summation | estensione |
| 29 | `a` | ∃ | U+2203 | There Exists | estensione |
| 30 | `7` | ∝ | U+221D | Proportional To | estensione |
| 31 | `l` | ∅ | U+2205 | Empty Set | estensione |

### 1.3 Righe, HRP, integrita'

Il payload e' diviso in blocchi da **40 byte** (320 bit = 64 simboli esatti, nessun padding tranne l'ultimo
blocco). Ogni blocco e' una riga indipendente con checksum propria:

```
<base><i>of<N>1<simboli dati><6 simboli checksum>
```

- `<base>` = `kgenv` (busta NXS3 o altro), `kgpk` (chiave pubblica), `kgsh` (quota di recupero).
- `i` = indice della riga da 1 a `N`, `N` = numero totale di righe (1..999999), interi decimali senza zeri iniziali.
  Esempio: `kgenv3of12`. Una riga lunga al massimo 90 caratteri anche nel caso peggiore
  (5 + 6 + 2 + 6 HRP + 1 + 64 + 6 = 90).
- Conversione 8->5 bit con padding di zeri solo sull'ultima riga (l'ultima puo' avere 0..40 byte; un payload
  vuoto produce una riga dati vuota). Il decoder usa la conversione 5->8 stretta di BIP-173 (padding < 5 bit e nullo).
- **Riga di integrita'** finale, HRP `<base>sum`: dati = primi 16 byte di `BLAKE2b-256(payload intero)`
  (26 simboli + checksum). Protegge dall'ordine sbagliato, righe mancanti o duplicate, e da righe valide
  appartenenti a un altro payload.

Il testo armato e' formato da queste righe separate da `\n` (anche un `\n` finale); il decoder ignora righe vuote
e spazi ai margini.

### 1.4 Decodifica e diagnosi

Il decoder DEVE validare ogni riga e riportare **tutte** le righe errate (numero di riga del testo), poi
controllare: stesso tipo (`kgenv`/`kgpk`/`kgsh`) e stesso `N` ovunque, indici in 1..`N` senza duplicati, righe
mancanti, lunghezza 40 byte per le righe non finali, presenza e correttezza della riga di integrita'.

**Correzione suggerita.** Se una riga ha checksum errata, il decoder prova (a) ogni sostituzione di un solo
simbolo dei dati/checksum con ciascuno dei 31 altri, (b) lo scambio di due simboli adiacenti, e propone quelle
per cui il checksum torna valido. Un simbolo che non appartiene all'alfabeto e' trattato come l'errore. La
correzione e' solo un *suggerimento* mostrato all'utente: non viene mai applicata in automatico. La ricerca costa ~60 ms a riga: il decoder la fa solo per le prime 3 righe errate
(le altre sono segnalate senza correzione) e rifiuta subito un'armatura con piu' di 209 717 righe (8 MiB di payload) o,
per una chiave pubblica `kgpk`, con piu' di 64 righe / 16 KiB. Per le righe `kgsh` (quote) il suggerimento indica
solo la posizione, mai il simbolo sostitutivo. Per righe di
al piu' 89 caratteri la distanza minima del codice BCH (>= 5) rende unica la correzione di una sostituzione.

## 2. Sigillo KryptoGram

Input: byte della chiave (per NXS3 il `signer_pk` Ed25519 di 32 byte).

```
digest = BLAKE2b-256( b"KRYPTOGRAM-SIGIL-v1\x00" || key )     (32 byte)
```

### 2.1 Randomart (drunken bishop)

Algoritmo identico a OpenSSH (`sshkey.c`, `fingerprint_randomart`), dall'articolo *The drunken bishop: An analysis
of the OpenSSH fingerprint visualization algorithm* (Dirk Loss, Tobias Limmer, Alexander von Gernler, 2009).
Campo 17 x 9, alfiere in (8, 4). Per ogni byte del digest, 4 mosse dai 2 bit meno significativi: `x += 1` se il
bit 0 e' 1 altrimenti `-1`; `y += 1` se il bit 1 e' 1 altrimenti `-1`; coordinate limitate al campo; il contatore
della cella cresce fino a un massimo di 14. A fine percorso la cella di partenza vale 15 (marca partenza) e quella
di arrivo 16 (marca arrivo, prevale se coincidono). Test: l'output ASCII coincide con il ciclo C di OpenSSH.

Rampa a 15 livelli (indici 0..14), partenza e arrivo:

| modalita' | rampa | partenza | arrivo |
| --- | --- | --- | --- |
| ASCII (`--ascii`) | ` .o+=*BOX@%&#/^` | `S` | `E` |
| glifi | ` ·∙◦•○◌◎◉●░▒▓█▦` | `⌖` | `✶` |

Cornice: `+--[KRYPTOGRAM]---+` in alto e `+--[BLAKE2b-256]--+` in basso (larghezza interna 17, centratura come
OpenSSH). I glifi della rampa possono avere larghezza non uniforme in alcuni terminali: usare un font a
spaziatura fissa o `--ascii`.

### 2.2 Nome pronunciabile

Primi 24 bit del digest (big-endian) in 4 gruppi da 6 bit, ciascuno indice nella tavola di 64 sillabe CV
`consonante x vocale` con consonanti `b ch d f g k l m n p r s sh t v z` e vocali `a e i o`
(indice = 4 * consonante + vocale). Sillabe unite da `-`, es. `sha-be-me-ge`.
**E' un aiuto rapido, non una garanzia**: 24 bit significano che con ~4.800 chiavi la probabilita' di una
collisione di nomi supera il 50% (paradosso del compleanno) e un avversario puo' cercare una chiave con un dato
nome in ~2^24 tentativi. Per decidere se due chiavi sono la stessa va confrontata l'impronta completa.

### 2.3 Impronta completa

I 32 byte del digest convertiti 8->5 bit (52 simboli, 2 bit di padding nulli) nell'alfabeto bech32 ASCII e
scritti in **13 gruppi da 4** separati da spazio. `fingerprint_string` produce la stessa informazione come stringa
bech32m con HRP `kgfp` (con checksum, copiabile).

## 3. Comandi CLI

```
kryptogram armor   --in F --out F --kind env|pk|share [--ascii]
kryptogram dearmor --in F --out F
kryptogram sigil   (--pubkey FILE_HEX | --in BUSTA) [--ascii]
```

- `armor`: scrive il testo kg32; con `--kind share` il file e' creato con permessi 0600.
- `dearmor`: valida tutto, scrive i byte (0600 per `share`); in caso di errore elenca ogni riga sbagliata e le
  correzioni suggerite e non scrive nulla.
- `sigil`: `--pubkey` legge un file con la chiave pubblica Ed25519 in esadecimale (32 byte); `--in` accetta una
  busta NXS3 *firmata* (binaria, base64url o armata `kgenv`) e usa il `signer_pk` del layout (byte 56..87). La
  chiave estratta NON e' verificata da `sigil`: la verifica della firma spetta a `decrypt`.

## 4. Limiti noti

- Una checksum rileva errori casuali, non manomissioni: un avversario ricalcola checksum e riga di integrita'.
  L'autenticita' viene da NXS3 (AEAD e firma), mai da kg32.
- Il Sigillo non e' una prova di identita' se si confrontano solo nome o randomart: servono impronta completa o
  un canale fidato.
- La correzione automatica dei suggerimenti non e' fatta: l'utente conferma sempre.
