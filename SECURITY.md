# Politica di sicurezza

## Stato

KryptoGram 1.1.x e' software **Alpha**, non sottoposto ad audit crittografico indipendente. Non usarlo come unica
protezione per dati la cui perdita o divulgazione avrebbe conseguenze gravi.

## Versioni supportate

| Versione | Supporto |
| --- | --- |
| 1.1.x (NXS3) | Correzioni di sicurezza |
| 1.0.x (NXS2 / Web NXS2) | Non supportata: contiene vulnerabilita' note, migrare a NXS3 (solo lettura legacy in Python) |

## Segnalare una vulnerabilita'

Non aprire una issue pubblica. Usa le **GitHub Security Advisories** del repository
(scheda *Security* > *Report a vulnerability*). Indica versione, passi per riprodurre e impatto. Si punta a una
prima risposta entro 7 giorni.

## Verifica delle release

Le release sono firmate offline con SLH-DSA-SHA2-256s (FIPS 205) e attestate con Sigstore; procedura in
`docs/RELEASE.md`. L'impronta della chiave pubblica di release va verificata anche su un canale indipendente dal
repository. Se la chiave di release venisse compromessa o sostituita, lo annunceremo qui.

## Limiti noti

- Nessuna crittografia post-quantum: NXS3 e' simmetrico (XChaCha20-Poly1305 + Argon2id); un attaccante quantistico
  resta limitato da Grover (sicurezza simmetrica dimezzata, 256 bit -> ~128), ma non c'e' scambio di chiavi.
  Un KEM ibrido (X25519 + ML-KEM) e' lavoro futuro, non implementato.
- Nessuna forward secrecy: chi ottiene la passphrase decifra tutte le buste cifrate con essa.
- La sicurezza dipende dalla forza della passphrase: Argon2id rallenta il brute force ma non lo impedisce.
- Python non puo' azzerare la memoria in modo affidabile (stringhe/bytes immutabili, copie del GC): segreti
  possono restare in RAM, swap o crash dump. `MemoryLock` e' best effort.
- L'alfabeto a glifi (anche con chiave) e' una sostituzione monoalfabetica: **non e' cifratura** e si rompe con
  l'analisi delle frequenze. Non affidarvi alcuna riservatezza.
- La dimensione del file rivela solo l'ordine di grandezza (padding a bucket), non e' protezione da traffic analysis completa.
- Un endpoint compromesso (malware, keylogger) annulla qualsiasi protezione.
- Il Web Terminal e' cifratura lato client in JavaScript: la sicurezza dipende dal browser e dall'origine della pagina.
- Estensione VS Code: il testo in chiaro transita brevemente in un file temporaneo privato in `os.tmpdir()`.
- Il plugin Obsidian non esegue crittografia.
