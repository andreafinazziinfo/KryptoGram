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

`kryptogram fido2 list` e `kryptogram fido2 remove --name NOME` gestiscono l'elenco.

In cifratura `--fido2` usa tutte le chiavette registrate presenti (o `--fido2-name` ripetibile). Una chiavetta non
presente non può ricevere uno slot: la CLI avvisa se una chiave registrata viene esclusa (tipicamente la riserva).

## Limiti noti

- Le chiavette che devono aprire il file vanno collegate al momento della cifratura (limite simmetrico di PRF).
  La modalità a chiave pubblica (Fase C) risolve il caso della riserva.
- Una credenziale creata con un `rp_id` funziona solo con lo stesso `rp_id`: la Web Terminal (origine diversa)
  richiederà una credenziale propria, registrata come slot aggiuntivo.
