# Glacier.Shield (`glacier-pqc`) — Legal Notice, Knowledge Cutoff, & Liability Disclaimer

**Tool Version:** `1.0.0`  
**Code Change Date (UTC):** `2026-12-04`  
**Ruleset Date (UTC):** `2026-12-04`  

## What This Means for You (Plain-English Summary)

- **Safe on production code and servers:** `Glacier.Shield` opens files read-only and performs passive TLS/SSH handshakes only. It never edits files, rotates keys, or restarts services.
- **Snapshot as of `2026-12-04 UTC`:** Classifications reflect cryptographic standards published up to this date. Standards and runtime versions change over time.
- **Verify before changing production:** Every config snippet in a report is an illustrative example, not an automated patch. Always test changes in staging and confirm against current [NIST PQC](https://csrc.nist.gov/projects/post-quantum-cryptography), [CISA](https://www.cisa.gov/topics/cybersecurity-best-practices/post-quantum-cryptography), [UK NCSC](https://www.ncsc.gov.uk/guidance/timelines-for-migration-to-post-quantum-cryptography), and vendor documentation.

## 1. Strictly Read-Only — Updates Nothing

`Glacier.Shield` (`glacier-pqc`) is a **strictly read-only** inspection and advisory utility. It **never** modifies, patches, deletes, rotates, re-keys, changes permissions on, or restarts any scanned file, directory, certificate, private key, configuration file, source repository, or live network service.

- All target filesystem reads use read-only, non-mutating shared access (`FileAccess.Read`).
- All network probes (`probe --tls`, `probe --ssh`) perform passive, metadata-only handshake inspection with zero credentials and zero mutating commands.
- `--out <path>` writes only a new standalone report file (refusing symlinks/reparse points, refusing paths inside or equal to scanned targets, and failing atomically if a file already exists unless `--overwrite-report` is explicitly passed).

## 2. Point-in-Time Knowledge Cutoff (`2026-12-04 UTC`)

All cryptographic classifications, post-quantum standards mappings (including NIST FIPS 203/204/205, CNSA 2.0, TLS 1.3 hybrid key exchange [RFC 9954](https://datatracker.ietf.org/doc/rfc9954/) / [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/), [OpenSSH PQC key exchange](https://www.openssh.com/pq.html), RFC 9106 Argon2id, and RFC 8452 AES-256-GCM-SIV), and migration recommendations emitted by `Glacier.Shield` are provided **to the best of our knowledge at the time of production (code/ruleset date: `2026-12-04 UTC`)**.

Cryptographic standards, vulnerability advisories, algorithm deprecations, and vendor runtime support evolve continuously after this date.

## 3. Advisory Only — No Certification & "AS IS" Warranty Disclaimer

- Outputs, scores, HTML/JSON reports, CBOMs, SARIF reports, and illustrative reference snippets produced by `Glacier.Shield` are **advisory only** and do **not** constitute legal, regulatory, audit, security, or compliance certification.
- THE SOFTWARE AND ALL OUTPUTS ARE PROVIDED **"AS IS"**, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, ACCURACY, OR COMPLETENESS.
- IN NO EVENT SHALL THE AUTHORS, CONTRIBUTORS, OR COPYRIGHT HOLDERS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, LOSS OF DATA, SERVICE INTERRUPTION, COMPLIANCE PENALTIES, OR SECURITY INCIDENTS) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE OR ITS RECOMMENDATIONS.
- Operators are solely responsible for independently verifying all findings and recommendations against current NIST, CISA, NSA, and vendor documentation, and for validating any configuration or code changes in isolated non-production environments prior to deployment.
