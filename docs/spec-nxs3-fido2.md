# Formato KryptoGram NXS3, estensione: secondo fattore FIDO2 (YubiKey)

Stato: **normativa**, estende `docs/spec-nxs3.md`. Obiettivo: per decifrare servono la passphrase **e** una
chiave di sicurezza FIDO2 registrata (es. YubiKey 5C NFC), con PIN e tocco fisico.

## Scelte di progetto

- Si usa l'estensione **WebAuthn PRF** (sopra CTAP2 `hmac-secret`), non `hmac-secret` grezzo: è abilitata di
  default su Windows (API WebAuthn, senza privilegi di amministratore), Linux/macOS (CTAP diretto) e nei browser,
  e produce lo stesso output ovunque per la stessa credenziale e lo stesso input.
- Credenziali **non discoverable** (resident key `discouraged`): l'ID credenziale è salvato nella busta. Funzionano
  anche su Android con chiave via NFC.
- `userVerification = required`: PIN della chiavetta + tocco a ogni operazione.
- Più chiavette = più **slot**, stile LUKS: una chiave dati casuale (DEK) è avvolta una volta per slot. Basta la
  passphrase più **una** delle chiavette registrate nella busta.

## Layout

Il bit 1 di `flags` (`FIDO2`) diventa valido. Se impostato, subito dopo `signer_pk` (o dopo l'HEADER se la busta
non è firmata) segue il blocco slot, che fa parte di `PREFIX` (quindi è nell'AAD ed è coperto dalla firma).

```
u8  n_slots                       1..8
ripetuto n_slots volte:
  u8  rp_id_len                   1..253
  rp_id                           ASCII
  u16 cred_id_len                 1..1023
  cred_id
  32  prf_input                   casuale CSPRNG, unico per slot e per busta
  24  wrap_nonce                  casuale CSPRNG
  48  wrapped_dek                 XChaCha20-Poly1305(slot_key, wrap_nonce, DEK, aad=HEADER) = 32 + tag 16
```

## Derivazione

```
pw_key   = Argon2id(passphrase, salt, m, t, p)                         # 32 byte, come NXS3
prf_out  = PRF(credenziale_i, prf_input_i)                             # 32 byte, dalla chiavetta
slot_key = HKDF-SHA256(ikm = pw_key || prf_out,
                       salt = salt dell'header,
                       info = "KRYPTOGRAM-NXS3-FIDO2-SLOT\x00" || rp_id || cred_id, L = 32)
DEK      = 32 byte casuali (CSPRNG)
```

Il contenuto è cifrato come in NXS3 ma con chiave **DEK** invece di `pw_key`; AAD = `PREFIX` intero.

Decifratura: parsing e limiti (n_slots, lunghezze), firma, policy, Argon2id una volta, richiesta di asserzione
con `allowCredentials` = tutti i `cred_id` dello slot con lo stesso `rp_id`, PRF eval con `prf_input` dello slot
corrispondente alla credenziale restituita, unwrap della DEK, decifratura. Ogni errore di unwrap è un errore di
autenticazione generico (nessun dettaglio su quale fattore era sbagliato).

## Registrazione

`kryptogram fido2 enroll --name NOME` crea una credenziale (rp_id predefinito `kryptogram.local`, user handle
casuale, algoritmo ES256 o EdDSA, PRF abilitato) e salva in `~/.config/kryptogram/fido2.json` (Windows:
`%APPDATA%\kryptogram\fido2.json`) solo dati **non segreti**: nome, rp_id, cred_id (base64url), data. File 0600.

`kryptogram fido2 list` (nome, rp_id, data, ID) e `kryptogram fido2 remove --name NOME` gestiscono l'elenco;
`fido2 import` e `fido2 export` scambiano credenziali con il browser (sezione seguente).

In cifratura `--fido2` usa tutte le chiavette registrate presenti (o `--fido2-name` ripetibile). Una chiavetta non
presente non può ricevere uno slot: la CLI avvisa se una chiave registrata viene esclusa (tipicamente la riserva).

## Limiti noti

- Le chiavette che devono aprire il file vanno collegate al momento della cifratura (limite simmetrico di PRF).
  La modalità a chiave pubblica (Fase C) risolve il caso della riserva.
- Una credenziale creata con un `rp_id` funziona solo con lo stesso `rp_id`: la Web Terminal (origine diversa)
  richiede una credenziale propria, registrata dal browser e importata nella CLI (sezione seguente).

## Credenziali registrate dal browser

La Web Terminal registra una credenziale per il **proprio** hostname (WebAuthn lega ogni credenziale a un `rp_id`
che deve essere l'host dell'origine della pagina o un suo suffisso registrabile) ed esporta un **descrittore**
JSON, solo dati non segreti: chiavi in quest'ordine, indentazione di 2 spazi, a capo finale.

```json
{
  "version": 1,
  "name": "yubikey-web",
  "rp_id": "esempio.github.io",
  "cred_id": "<base64url senza padding>",
  "created": "2026-12-04T10:15:30Z"
}
```

Sono gli stessi campi di una voce `credentials[]` di `fido2.json`, piu' `version`.

### Comandi

- `kryptogram fido2 import FILE [--name NOME]`: valida, rifiuta duplicati e salva (scrittura atomica, 0600).
  `--name` sostituisce il nome del descrittore (necessario se il nome e' gia' in uso).
- `kryptogram fido2 export --name NOME [--out FILE [--force]]`: stesso descrittore (stdout se manca `--out`),
  per simmetria e copia di sicurezza.

### Validazione (rigorosa; ogni violazione e' un errore, nulla viene salvato)

- file UTF-8 di al massimo 8 KiB, oggetto JSON con **esattamente** i cinque campi (nessuno mancante o in piu');
- `version` intero uguale a 1 (non booleano, non stringa);
- `rp_id`: ASCII 1..253, minuscolo, solo nome host (etichette di lettere, cifre, trattini, 1..63 caratteri, senza
  trattino iniziale/finale, niente punto finale ne' etichette vuote; `localhost` ammesso); niente schema, porta,
  percorso, `@`, parentesi, spazi; niente indirizzi IP (WebAuthn li vieta come `rp_id`; l'ultima etichetta non puo'
  essere numerica);
- `cred_id`: Base64url **canonico senza padding** (alfabeto `A-Za-z0-9_-`), 1..1023 byte decodificati;
- `name`: 1..64 caratteri stampabili;
- `created`: `AAAA-MM-GGThh:mm:ssZ` (UTC) con data e ora esistenti;
- duplicato = stesso `rp_id` e stesso `cred_id`; conflitto di nome = nome gia' presente (risolvibile con `--name`).

### Regole di rp_id e origine

- Nel **browser** una credenziale funziona solo per il suo `rp_id` (e per origini che lo hanno come host o suffisso
  registrabile): la Web Terminal puo' usare solo le credenziali registrate per il proprio hostname.
- La **CLI** puo' usare qualunque credenziale importata: per un `rp_id` X l'origine dei client data e'
  `https://X`, tranne `localhost` (e `*.localhost`) che usa `http://localhost`, senza porta. L'origine serve solo
  a superare la verifica `rp_id`/origine del client (python-fido2, API WebAuthn di Windows) e finisce in
  `clientDataJSON`, che l'autenticatore firma ma non interpreta: l'output PRF (CTAP2 `hmac-secret`) e'
  `HMAC-SHA-256(CredRandom, salt)` con `CredRandom` proprio della credenziale e `salt` derivato dall'input PRF
  (`SHA-256("WebAuthn PRF" || 0x00 || input)`); non dipende dall'origine, dalla porta ne' dal client usato.
  Una credenziale registrata da una pagina su `http://localhost:8000` si valuta quindi con `http://localhost`.
  L'autenticatore verifica invece l'hash dell'`rp_id` (incluso nell'ID credenziale non discoverable): per questo
  l'`rp_id` va conservato esattamente e viene memorizzato nello slot della busta.
- Cifrare con una credenziale importata richiede la chiavetta collegata, come per ogni altra (vedi Limiti noti);
  una busta cifrata con slot per `esempio.github.io` si apre sia dalla Web Terminal (sullo stesso host) sia dalla CLI.
