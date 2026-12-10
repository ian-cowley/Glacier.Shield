# Plain-English Guide to Post-Quantum Cryptography (PQC)

If you manage servers, ship code, or oversee IT risk without a cryptography background, this guide translates what `Glacier.Shield` reports into concrete decisions.

---

## Why Migrate Before Quantum Computers Exist?

Today's public-key encryption (RSA, ECDSA, ECDH, X25519, Ed25519) relies on math problems that take classical supercomputers millions of years to solve. A sufficiently large **Cryptographically Relevant Quantum Computer (CRQC)** could break those problems in hours using Shor's algorithm.

The immediate problem is **Harvest Now, Decrypt Later (HNDL)**—also called *Store Now, Decrypt Later (SNDL)*:

1. An attacker records encrypted network traffic (TLS/HTTPS, VPNs, SSH) or copies encrypted backups and archives today.
2. They store that ciphertext cheaply.
3. Years from now, when quantum hardware matures, they decrypt what they captured today.

If your data needs to stay confidential for 5, 10, or 20+ years—customer records, health data, source code, legal files, private keys, or long-lived secrets—anything encrypted with classical-only key exchange today is already exposed to future decryption.

Symmetric ciphers like **AES-256** and hashes like **SHA-384** or **SHA-512** are affected far less. Quantum search (Grover's algorithm) weakens brute-force resistance by roughly half the bit exponent, so doubling key size from 128 bits to 256 bits restores strong quantum margin.

---

## How `Glacier.Shield` Prioritizes Risk (`P0` / `P1` / `P2` / `Info`)

Every finding in a `Glacier.Shield` report maps to one of four action tiers:

| Priority | Plain-English Label | Meaning | Typical Examples |
| :--- | :--- | :--- | :--- |
| **`P0`** | **Fix Now (Broken Today)** | Vulnerable to classical attackers *right now*—no quantum computer required. | MD5, SHA-1, RC4, DES/3DES, ECB mode, RSA under 2048 bits, DSA, TLS 1.0/1.1, disabled cert validation, unencrypted private keys on disk, CBC/SHA-1 SSH settings. |
| **`P1`** | **Plan Upgrade (Quantum-Vulnerable)** | Safe against ordinary computers today, but breakable by future quantum computers (and exposed to Harvest Now, Decrypt Later). | Classical-only TLS or SSH key exchange without hybrid PQC, TLS 1.2 fallback left enabled alongside TLS 1.3, RSA-2048/4096 or ECDSA/Ed25519 keys, classical JWT/envelope signing. |
| **`P2`** | **Harden Margin (Long-Term)** | Sound classically, but below long-term 256-bit quantum security margins. | AES-128 where CNSA 2.0 / AES-256 margin is required; 128-bit symmetric preferences. |
| **`Info`** | **PQC / Hybrid Ready** | Post-quantum or hybrid protection already detected in code, config, or live handshake. | `X25519MLKEM768` observed on TLS 1.3, `mlkem768x25519-sha256` offered on SSH, `ML-KEM` / `ML-DSA` / `SLH-DSA` primitives. |

---

## What "Hybrid PQC" Means

Instead of throwing away proven classical math overnight, modern standards pair a classical algorithm with a post-quantum algorithm inside the same handshake:

- **TLS 1.3 (`X25519MLKEM768`):** Combines classical `X25519` elliptic-curve key exchange with NIST's `ML-KEM-768` (FIPS 203). Both must be broken for an attacker to recover the session key.
- **OpenSSH (`mlkem768x25519-sha256`):** Default in OpenSSH 10.0+ (introduced in 9.9). Pairs `X25519` with `ML-KEM-768` so recorded SSH sessions cannot be decrypted later even if `X25519` falls to quantum computing.

Hybrid mode gives you immediate protection against Harvest Now, Decrypt Later without giving up the decades of battle-testing behind `X25519`.

---

## Algorithm Cheat Sheet

| Purpose | Broken Today (`P0`) | Quantum-Vulnerable (`P1`) | Target Standard |
| :--- | :--- | :--- | :--- |
| **Encryption / Key Exchange** | RSA `< 2048`, PKCS#1 v1.5, DES, 3DES, RC4, ECB | Classical RSA `>= 2048`, ECDH, X25519, DH | **ML-KEM** ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) or Hybrid (`X25519MLKEM768` / `mlkem768x25519-sha256`) + **AES-256-GCM** |
| **Digital Signatures** | DSA, RSA `< 2048`, SHA-1 / MD5 signatures | Classical RSA `>= 2048`, ECDSA, Ed25519 | **ML-DSA** ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) or **SLH-DSA** ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) |
| **Hashing** | MD5, SHA-1 | SHA-256 (`P2` only if CNSA 2.0 192-bit margin needed) | **SHA-256 / SHA-384 / SHA-512 / SHA-3 / BLAKE3** |
| **Transport** | SSLv3, TLS 1.0, TLS 1.1; SSH CBC/RC4/SHA-1 | TLS 1.2 or classical-only TLS 1.3 / SSH | **TLS 1.3 + `X25519MLKEM768`** ([RFC 9954](https://datatracker.ietf.org/doc/rfc9954/), [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/)); **OpenSSH 9.9+/10.0+ `mlkem768x25519-sha256`** |

---

## Reading Warnings, Skipped Files, and Failed Probes

- **Skipped files or "Permission Denied" notices:** `Glacier.Shield` runs read-only and never elevates privileges or unlocks protected files on its own. If your user account cannot read `/etc/ssl/private` or an admin-protected key folder, `Shield` logs a calm notice and finishes scanning everything else. Re-run with read access only if you need those protected directories audited.
- **Skipped symlinks or oversized files:** Symlinks are skipped by default to avoid directory loops; files larger than 4 MiB are skipped to keep scans fast. Neither alters any file on disk.
- **Failed TLS or SSH probes:** If a host times out, refuses a connection, or fails DNS lookup, a firewall, offline service, or closed port is usually the reason. Local repository scan results in the same report remain valid.
- **Test/placeholder certificates:** Findings marked as placeholder or test assets (for example `localhost` or `example.com` fixtures) can stay in local dev fixtures—just confirm they are never shipped to production.

---

## Authoritative Standards & Migration References

- [NIST Post-Quantum Cryptography Portal](https://csrc.nist.gov/projects/post-quantum-cryptography) — Official standardization status, transition timelines, and reference papers.
- [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) — Standard for post-quantum key encapsulation (encryption key establishment).
- [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) — Primary standard for post-quantum digital signatures.
- [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) — Stateless hash-based backup signature standard.
- [CISA Post-Quantum Cryptography Initiative](https://www.cisa.gov/topics/cybersecurity-best-practices/post-quantum-cryptography) — US guidance on cryptographic discovery, prioritization, and vendor readiness.
- [UK NCSC PQC Migration Timelines](https://www.ncsc.gov.uk/guidance/timelines-for-migration-to-post-quantum-cryptography) — Phased migration milestones (discovery, high-priority upgrades, full transition).
- [IETF RFC 9954 — Hybrid Key Exchange in TLS 1.3](https://datatracker.ietf.org/doc/rfc9954/) & [IETF RFC 10024 — PQ/T Hybrid Key Agreement (`X25519MLKEM768`)](https://datatracker.ietf.org/doc/rfc10024/) — Internet standards for hybrid PQC in TLS 1.3.
- [OpenSSH Post-Quantum Cryptography](https://www.openssh.com/pq.html) — Official OpenSSH guidance on `mlkem768x25519-sha256` and downgrade warnings.
