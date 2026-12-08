---
id: "cryptography-algorithm-selection-password-hashing"
domain: "cryptography"
title: "Algorithm selection, nonce limits and password hashing"
source_url: "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"
source_version: "OWASP Cheat Sheet Series / NIST SP 800-38D / ASVS 5.0 V11"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-327", "CWE-328", "CWE-916", "CWE-323", "CWE-338", "CWE-208"]
owasp_ids: ["A04:2025"]
asvs_chapters: ["V9", "V11"]
attack_ids: ["T1110.002"]
related_ids: ["cryptography-aead-kdf", "cryptography-crypto-state", "cryptography-post-quantum-migration", "identity-authn-mfa-recovery"]
---
# Algorithm selection, nonce limits and password hashing

## Control objective

Most cryptographic failures in applications are a wrong primitive, a reused nonce, a predictable random value or a fast hash on a password. Check that each use names an approved algorithm with correct parameters, and that passwords are stored with a memory-hard function tuned to the hardware.

## Architecture and review signals

- MD5 or SHA-1 used for signatures, integrity or password storage; DES, 3DES, RC4 or Blowfish for encryption; RSA below 2048 bits; ECB mode; CBC without a separate MAC, which enables padding-oracle attacks.
- AES-GCM or ChaCha20-Poly1305 with a nonce that can repeat under one key: a counter reset on restart, a random 96-bit nonce used for more than about 2^32 messages per key, or the same key shared by several writers.
- Tokens, reset codes or keys generated with a general-purpose generator (`Math.random`, `random.random`, `rand()`) instead of the operating system CSPRNG.
- Secrets, MACs or tokens compared with `==`, which leaks the position of the first difference through timing.
- Passwords stored with a plain or salted fast hash (SHA-256, SHA-512), or with a slow hash whose work factor was set years ago and never raised.
- Argon2 memory set too low for its parallelism: a server-grade authentication backend keeps memory well above parallelism (Authelia, built on go-crypt, defaults Argon2id to 3 iterations, 64 MiB of memory and 4 lanes, and its config validator rejects a memory value below a fixed multiple of the parallelism). PBKDF2 tuned below modern floors (SHA-512 under 310,000 iterations, SHA-256 under 600,000) or using `pbkdf2-sha1`.
- An algorithm chosen by the caller, for example a JWT `alg` header accepted without an allowlist.

## Defensive pattern

Use authenticated encryption: AES-256-GCM or ChaCha20-Poly1305, with a nonce that is unique per key by construction, or an extended-nonce or misuse-resistant mode when many writers share a key. Hash with SHA-256 or longer, sign with Ed25519, ECDSA P-256 or RSA of at least 3072 bits, and plan the move described in the post-quantum note. Draw randomness from `secrets`, `crypto.randomBytes`, `crypto/rand` or `getrandom`. Compare secrets in constant time (`hmac.compare_digest`, `crypto.timingSafeEqual`). Store passwords with Argon2id; OWASP's floor is 19 MiB of memory, 2 iterations and 1 degree of parallelism, and a production authentication server tunes higher (Authelia ships 64 MiB, 3 iterations, 4 lanes). Keep the memory cost well above the parallelism, not a small multiple of it. Where Argon2id is unavailable use scrypt (N=2^17, r=8, p=1), then bcrypt with a work factor of at least 10 and a 72-byte input limit, then PBKDF2-HMAC-SHA256 with 600,000 iterations when FIPS validation is required. Store the parameters with each hash and rehash on the next successful login when they are raised.

## Verification

Search the code and configuration for the weak names above and confirm each hit at its call site. Test that two encryptions of the same plaintext under one key never share a nonce, including across a process restart. Test that a token with an unexpected `alg`, or signed with the public key as an HMAC secret, is rejected. Read one stored password record and confirm it carries the algorithm and parameters, then raise the parameters in a fixture and confirm the next login upgrades the record.

## Primary references

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [Authelia password hashing defaults and validation (reference baseline)](https://www.authelia.com/reference/guides/passwords/)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [NIST SP 800-38D, Galois/Counter Mode](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [MITRE CWE-916](https://cwe.mitre.org/data/definitions/916.html)
- [MITRE CWE-323](https://cwe.mitre.org/data/definitions/323.html)
