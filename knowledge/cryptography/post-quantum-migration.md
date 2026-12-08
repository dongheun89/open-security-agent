---
id: "cryptography-post-quantum-migration"
domain: "cryptography"
title: "Post-quantum migration: ML-KEM, ML-DSA and hybrid key exchange"
source_url: "https://csrc.nist.gov/pubs/ir/8547/final"
source_version: "NIST IR 8547 (final, 2026) / FIPS 203, 204, 205 (2024) / ASVS 5.0 V11"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-327", "CWE-326", "CWE-757"]
owasp_ids: ["A04:2025"]
asvs_chapters: ["V11", "V12"]
attack_ids: ["T1040"]
related_ids: ["cryptography-crypto-agility-inventory", "cryptography-algorithm-selection-password-hashing", "networking-tls-quic", "cryptography-pki-rotation"]
---
# Post-quantum migration: ML-KEM, ML-DSA and hybrid key exchange

## Control objective

A large quantum computer running Shor's algorithm breaks RSA, finite-field and elliptic-curve Diffie-Hellman, ECDSA and EdDSA. No such machine exists today, but traffic recorded now can be decrypted later (harvest now, decrypt later). Any data that must stay confidential beyond the migration date is therefore already exposed if its key exchange is classical. Migrate key establishment first, then signatures. NIST IR 8547 deprecates the quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035. The UK NCSC asks for discovery and a plan by 2028, priority migrations by 2031 and completion by 2035. Treat this as a baseline for every review: a system with no cryptographic inventory, or with classical-only key exchange for long-lived secrets and no dated plan, has an open finding.

## Architecture and review signals

- TLS, SSH, VPN or message-encryption endpoints that negotiate only classical groups (`x25519`, `secp256r1`, `ffdhe*`) for data with a multi-year confidentiality lifetime.
- Long-lived signatures with no replacement path: firmware and boot chains, code signing roots, document signatures, certificate authorities with validity past 2035.
- Hard-coded algorithm names, key sizes or signature lengths in schemas, database columns, protocol buffers and tokens, which block a swap. ML-KEM-768 public keys are 1,184 bytes and ciphertexts 1,088 bytes; an ML-DSA-65 signature is 3,309 bytes against 64 for Ed25519.
- Libraries below the versions that ship the standards: OpenSSL before 3.5, OpenSSH before 10.0, Go before 1.24 (and before 1.27 for the `crypto/mldsa` signing API), JDK before 24.
- Application code that calls a quantum-vulnerable key or signature primitive directly. In pycryptodome and its `Cryptodome.*` twin: `Crypto.PublicKey.RSA`, `ECC`, `DSA`, `ElGamal` and `Crypto.Protocol.DH.key_agreement`. Its standardized post-quantum replacements are `Crypto.PublicKey.MLKEM`, `MLDSA`, `SLHDSA`, the signature modules `Crypto.Signature.mldsa` and `slhdsa`, and the hybrid KEMs in `Crypto.PublicKey.Hybrid` (`MLKEM768_X25519`, the X-Wing construction). In Go 1.27, `crypto/mldsa`; the `crypto-inventory` analyzer recognizes these names and the FIPS parameter-set tokens (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHA2-128s`).
- Experimental code in production paths: liboqs describes itself as a prototyping library; pre-standard `Kyber` or `Dilithium` code points do not interoperate with the final ML-KEM and ML-DSA.
- Network devices that drop a ClientHello split across packets, which the larger hybrid key share causes.

## Defensive pattern

Use the standardized algorithms: ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures, and SLH-DSA (FIPS 205) where a conservative hash-based signature is worth its size. FN-DSA and HQC are selected but not yet published as standards, so do not build compliance on them. Deploy key exchange as a hybrid that combines a classical and a post-quantum share, so a flaw in either one alone does not expose the session: `X25519MLKEM768` in TLS 1.3 and `mlkem768x25519-sha256` in SSH. BSI and ANSSI recommend hybrids; NSA CNSA 2.0 accepts pure ML-KEM-1024 and ML-DSA-87. Keep symmetric cryptography at AES-256 and SHA-384 or longer where a regulator asks for it; Grover's algorithm only halves the effective strength. Use stateful hash signatures (LMS, XMSS) only for firmware signing with hardware-enforced state, because reusing one-time state forges signatures. Quantum key distribution is not a substitute: NCSC and NSA do not endorse it for these uses. For signatures, migrate the negotiable positions first: an identity provider can add ML-DSA (FIPS 204) as a JWS signing algorithm behind a capability check so it never advertises an algorithm the running binary cannot perform, as Authelia does with Go 1.27's `crypto/mldsa` for its OIDC issuer (`ML-DSA-44`, `-65`, `-87`) while keeping classical RS256/ES256/EdDSA for older clients.

## Verification

Record the negotiated group on each endpoint with `openssl s_client -connect host:443 -groups X25519MLKEM768` (OpenSSL 3.5 or later) or `ssh -v`, and normalize the captured transcript with `python3 -m open_security_agent handshake-evidence <openssl-sclient|ssh-verbose|testssl-json> <transcript> --scope <dir>` to verify `pqc_key_exchange_verified: true` without storing hostnames or subjects. Inspect certificate bundles with `python3 -m open_security_agent x509-evidence <cert.pem> --scope <dir>` to verify standardized OIDs, RSA key sizes, and NIST IR 8547 (2030/2035) validity horizons. Add a regression test that fails when a server stops offering the hybrid group. Test the largest expected handshake through every proxy, load balancer and inspection device on the path. For stored data, test decrypting an old record after switching the active algorithm.

## Primary references

- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [UK NCSC, Timelines for migration to post-quantum cryptography](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- [IETF, Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
- [OpenSSH release notes](https://www.openssh.org/releasenotes.html)
- [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes)
- [pycryptodome: post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, hybrid KEMs)](https://www.pycryptodome.org/src/public_key/public_key)
- [MITRE CWE-327](https://cwe.mitre.org/data/definitions/327.html)
