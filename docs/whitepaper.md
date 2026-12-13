# NEXA-S / KryptoGram — Whitepaper Tecnico

> **Nota (v1.1.0).** Le sezioni su **NXS2** (formato v2, KEM ibrido ML-KEM-768 + X25519, BLAKE3, benchmark stimati)
> sono **storiche**. La specifica [spec-nxs3.md](./spec-nxs3.md) le sostituisce ed è normativa.
> In particolare: il supporto post-quantum **non è mai stato implementato** (la libreria `pqcrypto-kyber` citata non
> esiste su PyPI), le firme Ed25519 di NXS2 non venivano verificate, e l'alfabeto a glifi non è cifratura.
> NXS3 è cifratura simmetrica a passphrase (Argon2id + XChaCha20-Poly1305) con firma Ed25519 opzionale e verificata.
> Il software è Alpha e non ha subito audit indipendente. Dove questo documento contraddice la spec NXS3 o il README, vale la spec.

## Abstract

KryptoGram è un sistema di cifratura simmetrica basata su passphrase (formato NXS3: Argon2id + XChaCha20-Poly1305,
firme Ed25519 opzionali) affiancato da una notazione simbolica fonetica usata come offuscamento visivo (non cifratura).
Non include crittografia post-quantum; un KEM ibrido è lavoro futuro. Stato: Alpha, non sottoposto ad audit indipendente.

---

## 1. Introduzione

### 1.1 Contesto

I computer quantistici sufficientemente grandi renderebbero insicuri gli algoritmi asimmetrici attuali (RSA, ECC, X25519, Ed25519) via algoritmo di Shor, mentre la cifratura simmetrica a 256 bit conserva circa 128 bit di sicurezza contro Grover. NXS3 usa solo primitive simmetriche per la riservatezza, ma **non offre** protezione post-quantum per le firme Ed25519.

### 1.2 Obiettivo

Fornire una busta cifrata semplice, interoperabile (Python e Web) e verificabile, con parametri KDF dichiarati nell'header e autenticati. Il post-quantum (KEM ibrido) è un obiettivo futuro, non implementato.

---

## 2. Stack Crittografico

### 2.1 Cifratura Simmetrica: XChaCha20-Poly1305

**Motivazione:**
- AEAD (Authenticated Encryption with Associated Data)
- Chiave 256 bit, nonce 192 bit (XChaCha20 riduce rischio nonce misuse)
- Implementazione libsodium a tempo costante in software
- Prestazioni solide anche senza accelerazione hardware AES

**Parametri:**
- Chiave: 256 bit (32 byte)
- Nonce: 192 bit (24 byte)
- Tag autenticazione: 128 bit (16 byte)

### 2.2 Derivazione Chiavi: Argon2id

**Motivazione:**
- Winner Password Hashing Competition (2015)
- Resistente a GPU, ASIC, side-channel
- Combina resistenza memory-hard (Argon2i) e data-dependent (Argon2d)

**Parametri (v2.0):**
- Memoria: 256 MB (262144 KB)
- Iterazioni: 3
- Parallelismo: 4 thread
- Output: 256 bit (32 byte)

### 2.3 (NON IMPLEMENTATO) Scambio Chiavi Ibrido: X25519 + ML-KEM-768

> Sezione storica e di progetto: nessun codice NXS3/NXS2 implementa questo schema. Resta come ipotesi di roadmap.

**Motivazione:**
- **X25519**: Classico ECDH, veloce, sicuro contro attacchi classici
- **ML-KEM-768 (Kyber)**: Post-quantum KEM, standard NIST FIPS 203 (2024)
- **Ibrido**: Sicurezza contro attacchi classici E quantum

**Implementazione:**
```
shared_secret = HKDF-SHA256(
    X25519(peer_public, client_secret) || 
    ML-KEM-768-Encapsulate(peer_public)
)
```

**Dimensioni:**
- X25519 pubkey: 32 byte
- ML-KEM-768 pubkey: 1184 byte
- ML-KEM-768 ciphertext: 1088 byte
- Overhead totale: ~2.3 KB per file

### 2.4 Firma Digitale: Ed25519

**Motivazione:**
- Più veloce di RSA-4096 (10x firma, 100x verifica)
- Chiavi corte (32 byte pubblica, 64 byte firma)
- Deterministica (no rischio nonce reuse)
- Fornita da libsodium/PyNaCl (libreria largamente usata)

**Uso in NEXA-S:**
- Firma metadata (filename, timestamp, hash BLAKE3)
- In NXS3: firma su `prefisso || ciphertext`, verificata prima della KDF (vedi spec); opzionale (`--sign-key`)
- In NXS2 la firma non veniva verificata in decifratura (bug corretto con NXS3)

### 2.5 (Storico) Hash: BLAKE3

> NXS3 non usa BLAKE3.

**Motivazione:**
- 3-10x più veloce di SHA-256
- Sicurezza equivalente (256 bit output)
- Supporto hashing incrementale (file grandi)
- Parte di libsodium (gratis)

**Fallback:**
- Se BLAKE3 non disponibile: hashlib.blake2b (SHA-256 compatibile)

---

## 3. Formato Contenitore v2 (STORICO, NXS2)

> Superato da NXS3: layout e regole normative in [spec-nxs3.md](./spec-nxs3.md). Il diagramma seguente descrive NXS2, comprese sezioni PQ mai implementate.

### 3.1 Struttura

```
┌─────────────────────────────────────────────┐
│ Header (48 byte)                            │
│ - Magic: "NXS2" (4 byte)                    │
│ - Version: 2 (1 byte)                       │
│ - Flags: PQ, Signed (1 byte)                │
│ - Salt Argon2id (16 byte)                   │
│ - Nonce XChaCha20 (24 byte)                 │
│ - Padding riservato (2 byte)                │
├─────────────────────────────────────────────┤
│ KEM Public Keys (se flag PQ)                │
│ - ML-KEM-768 pubkey (1184 byte)             │
│ - X25519 pubkey (32 byte)                   │
├─────────────────────────────────────────────┤
│ KEM Ciphertext (se flag PQ)                 │
│ - ML-KEM-768 ciphertext (1088 byte)         │
├─────────────────────────────────────────────┤
│ Firma Ed25519 (se flag Signed)              │
│ - Verify key (32 byte)                      │
│ - Signature (64 byte)                       │
├─────────────────────────────────────────────┤
│ Metadata (JSON, cifrato)                    │
│ - filename, plaintext_bytes, padding_bytes, │
│   timestamp, hash_blake3, ecc.              │
├─────────────────────────────────────────────┤
│ Ciphertext (XChaCha20-Poly1305)             │
│ - Dati cifrati + tag (16 byte)              │
└─────────────────────────────────────────────┘
```

### 3.2 Overhead

| Modalità | Overhead |
|----------|----------|
| Legacy (v1.3) | ~200 byte |
| v2.0 PQ | +2.3 KB |
| v2.0 Signed | +96 byte |
| v2.0 PQ+Signed | +2.4 KB |

---

## 4. Sicurezza e Threat Model

### 4.1 Garanzie e limiti (NXS3)

| Aspetto | Valutazione |
|---------|-------------|
| Riservatezza dei dati cifrati | Dipende dalla **forza della passphrase**: Argon2id rende costoso il brute force ma non lo impedisce |
| Integrità/autenticità | AEAD sull'intera busta (header come AAD); firma Ed25519 opzionale |
| Attaccante quantistico | Grover dimezza i bit simmetrici (256 -> ~128); le firme Ed25519 non sono post-quantum |
| Forward secrecy | Assente (chiave derivata solo da passphrase) |
| Analisi del traffico | Il padding a bucket nasconde la lunghezza esatta, non l'ordine di grandezza |
| Alfabeto a glifi | **Nessuna** garanzia crittografica: sostituzione monoalfabetica, rotta dall'analisi delle frequenze |

Le stime di tempo "> 10^77 anni" riportate in versioni precedenti non sono una garanzia e sono state rimosse.

### 4.2 Vulnerabilità Residue

1. **Computer quantistici**: le firme Ed25519 sarebbero falsificabili; NXS3 non ha componenti post-quantum.

2. **Attacchi side-channel**: Argon2id (variante ibrida) ha una componente dipendente dai dati; nessuna garanzia contro side-channel locali.

3. **Backdoor nelle librerie**: PyNaCl, argon2-cffi (e libsodium nel web) sono open source e largamente usate, ma KryptoGram stesso non è stato auditato.

4. **Endpoint compromesso**: Se il PC dell'utente è infetto (keylogger, malware), nessuna crittografia protegge. Fuori scope.

5. **Memoria**: Python non può azzerare in modo affidabile i segreti in RAM.

---

## 5. Performance

I benchmark e il confronto con v1.3 delle versioni precedenti erano stime non misurate e sono stati rimossi. Il costo dominante è Argon2id (profilo `desktop`: 256 MiB, t=3, p=4; `mobile`: 64 MiB, t=3, p=2); misura sul tuo hardware.

---

## 6. Compatibilità e Migrazione

### 6.1 Forward Compatibility

- La CLI 1.1 legge NXS2 e NEXA1 (sola lettura) e scrive solo NXS3
- Le versioni precedenti NON leggono NXS3 (magic `NXS3`)
- Il vecchio Web Terminal scriveva un NXS2 incompatibile (AES-GCM/PBKDF2): non supportato

### 6.2 Migrazione Consigliata

1. Decifrare tutti i file v1.3
2. Ricifrare con NXS3 (`kryptogram encrypt`, opzionalmente `--sign-key`)
3. Eliminare in modo sicuro i vecchi file e conservare le chiavi di firma in backup

---

## 7. Conclusioni

NXS3 combina primitive standard e ben studiate (Argon2id, XChaCha20-Poly1305, Ed25519) in un formato semplice, con header autenticato, parametri KDF validati e padding a bucket. Limiti: nessuna protezione post-quantum, nessuna forward secrecy, dipendenza dalla passphrase, software Alpha senza audit indipendente. Il glifo-conlang è una notazione visiva, non una misura di sicurezza.

---

## 8. Riferimenti

1. NIST FIPS 203: ML-KEM (Kyber) - https://csrc.nist.gov/pubs/fips/203/final
2. RFC 8439: ChaCha20-Poly1305 (XChaCha20: draft-irtf-cfrg-xchacha) - https://datatracker.ietf.org/doc/html/rfc8439
3. RFC 8032: Ed25519 - https://datatracker.ietf.org/doc/html/rfc8032
4. RFC 9106: Argon2 - https://datatracker.ietf.org/doc/html/rfc9106
5. BLAKE3: https://github.com/BLAKE3-team/BLAKE3

---

*Andrea Finazzi - Settembre 2026*
