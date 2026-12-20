# SEP2 format specification

SEP2 is the strong SEP container. It replaces the repeating-key XOR of SEP1 with real ciphers and a real key
derivation, authenticates everything, and gives every file a fresh salt and nonce. Reference implementation:
`reference/sep2-crypto.js`. Native implementation: `src/sep2.cpp`. They are byte-compatible and tested against each other.

## Why SEP1 needed replacing

SEP1's XOR layer used `password + salt` repeated to 1024 bytes as the key. There was no key derivation, so:

- known plaintext (any file header) reveals `password + salt` directly, with no cracking needed;
- the salt is stored in clear next to the ciphertext;
- with a key file the salt is never consumed, so every file under one key shares one keystream (two-time pad);
- nothing is authenticated outside the AES-GCM layer, and `sep_key`/`sep_pwd` have no AES layer at all.

SEP1 files remain decryptable. New files should be written as SEP2.

## Suites

| id | name | keystream / cipher | integrity |
|----|------|--------------------|-----------|
| 1 | ChaCha20-Poly1305 (default) | ChaCha20, RFC 8439 | Poly1305 |
| 2 | HMAC-CTR | HMAC-SHA256(encKey, nonce \|\| u32be(block)), 32 bytes per block, XORed with the data | HMAC-SHA256(macKey, ...) truncated to 16 bytes (encrypt-then-MAC) |
| 3 | AES-256-GCM | AES-256-GCM | GCM tag |

All suites share the same container, KDF and key schedule. Suite 2 is the one that stays a "SEP-style" XOR stream
cipher but with a keystream from a real PRF.

## Container (big-endian integers)

The 36-byte header is passed as AAD to every chunk, so any change to it fails decryption.

| offset | size | field |
|--------|------|-------|
| 0 | 4 | magic `SEP2` |
| 4 | 1 | format version = 1 |
| 5 | 1 | suite id |
| 6 | 1 | flags: bit0 password used, bit1 key file used, bit2 gzip |
| 7 | 1 | KDF id = 1 (PBKDF2-HMAC-SHA256) |
| 8 | 4 | KDF iterations (default 600000) |
| 12 | 16 | salt, random per file |
| 28 | 7 | nonce prefix, random per file |
| 35 | 1 | chunk size as log2 (default 16 = 64 KiB; valid 10..24) |
| 36 | ... | chunks |

Each chunk is `ciphertext || 16-byte tag`. Every chunk except the last holds exactly `2^log2` plaintext bytes; the last
holds the remainder (it may be empty only if the whole payload is empty). The reader decides "final" by how many bytes
remain, so no length field is needed.

Chunk nonce (12 bytes) = `noncePrefix(7) || u32be(chunkIndex) || finalFlag(1)`. Because the index and the final flag
are inside the nonce, reordering, duplicating, dropping or truncating chunks makes authentication fail.

## Key schedule

```
ikm    = u32be(len(password)) || password(UTF-8) || u32be(len(keyfile)) || keyfile
master = PBKDF2-HMAC-SHA256(ikm, salt, iterations, 32 bytes)
encKey = HMAC-SHA256(master, "SEP2 enc" || suiteId || 0x01)     (HKDF-Expand, one block)
macKey = HMAC-SHA256(master, "SEP2 mac" || suiteId || 0x01)     (suite 2 only)
```

The password and key file are length-prefixed so the two inputs cannot be shifted into each other. Password only,
key file only, or both are all valid; the flags in the header record which are required to decrypt.

## Plaintext

`[extLen u8][ext UTF-8][file bytes]`, gzip-compressed when flag bit2 is set. The extension is therefore encrypted too.

## What it protects, and what it does not

- Wrong password or key, modified header, modified ciphertext, truncation and chunk reordering are all detected
  before any plaintext is returned.
- Two encryptions of the same file with the same password produce unrelated output.
- It does not hide the file size (rounded only by compression), the suite, the iteration count or which credential
  types are needed. Those are in the clear header.
- Password strength still matters. PBKDF2 slows guessing but a weak password is still weak. 600000 iterations is the
  OWASP figure for PBKDF2-HMAC-SHA256. Argon2id would be better where available and is a candidate for a future KDF id.
- Whole files are still held in memory by both implementations; the chunked format allows a streaming
  implementation later without changing the file format.
