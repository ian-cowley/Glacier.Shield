![Glacier.Shield Banner](assets/banner.jpg)

# Glacier.Shield (`glacier-pqc`)

[![License: MIT](https://img.shields.io/badge/License-MIT-0891b2.svg)](LICENSE)
[![.NET 10+](https://img.shields.io/badge/.NET-10%2B-512bd4.svg)](https://dotnet.microsoft.com/)
[![glaciersoftware.dev](https://img.shields.io/badge/glaciersoftware.dev-Glacier%20Software-06b6d4.svg)](https://glaciersoftware.dev)
[![Native AOT](https://img.shields.io/badge/Native%20AOT-Compatible-10b981.svg)](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/)

`Glacier.Shield` (`glacier-pqc`) is a pure C# `.NET 10+` Native AOT **strictly read-only** post-quantum cryptography (PQC) readiness scanner, passive TLS/SSH wire prober, and migration advisor.

> [!IMPORTANT]
> **Read-Only & Point-in-Time Notice (`2026-12-04 UTC`):** `Glacier.Shield` updates nothing (zero edits, key rotations, or restarts). Classifications and recommendations are advisory only, provided **"AS IS"** without warranty, to the best of our knowledge at the time of production (`CodeChangeDateUtc = 2026-12-04`, `RulesetDateUtc = 2026-12-04`). See [DISCLAIMER.md](DISCLAIMER.md).

## What It Checks

- **Read-Only Code, Config & Key Inventory (`scan`):** Inspects X.509 certificates (PEM/DER), metadata-only private keys (`OPENSSH PRIVATE KEY`, PKCS#8, PKCS#1/SEC1, `.pfx`/`.p12` presence without touching secret material), OpenSSH/Nginx/Apache/Caddy/HAProxy/OpenSSL/Kestrel/YAML/TOML/JSONC configs, and comment-stripped multi-language source files. Supports `--discover-system` for standard OS config/cert directories on Windows, Linux, and macOS.
- **Passive Network Probes (`probe`):** Inspects `--tls host[:port][@sni]` (`SslStream` + RFC 8446/10024 hybrid KEX group `X25519MLKEM768` check + optional `--check-tls12-fallback`) and `--ssh host[:port]` (`SSH_MSG_KEXINIT` hybrid PQC KEX check) without sending credentials.
- **Consolidated Executive & Engineering Report (`report`):** Combines repeatable `--scan`, `--tls`, and `--ssh` targets into one report with an Executive Scorecard, **Top 3 Priority Actions**, plain-English explanations, grouped Coverage & Access notices, and deduplicated migration guidance.
- **Six Output Formats (`--format`):**
  - `html` — Standalone single-file Obsidian/Glacial-Cyan executive report (zero external assets, print-friendly light theme).
  - `markdown` (`md`) — Structured report for PRs, wikis, and tickets.
  - `text` (`txt`) — Clean terminal summary.
  - `json` — Native structured JSON report.
  - `cbom` (`cyclonedx`) — CycloneDX 1.6 Cryptographic Bill of Materials JSON.
  - `sarif` — SARIF 2.1.0 JSON for code scanning dashboards.

## How to Read Your Report

1. **Verdict & Scorecard (`P0` / `P1` / `P2` / `Info`):**
   - **`P0` (Fix Now):** Broken against classical attackers today (MD5, SHA-1, RC4, DES/3DES, RSA `< 2048`, DSA, TLS 1.0/1.1, unencrypted private keys).
   - **`P1` (Plan Upgrade):** Vulnerable to future quantum computers and *Harvest Now, Decrypt Later* attacks (classical-only TLS/SSH key exchange, RSA/ECDSA/Ed25519 keys, TLS 1.2 fallback left enabled).
   - **`P2` (Harden Margin):** 128-bit symmetric encryption where 256-bit quantum margin (AES-256) is targeted.
   - **`Info` (PQC / Hybrid Ready):** Hybrid or post-quantum cryptography already observed (`X25519MLKEM768`, `mlkem768x25519-sha256`, `ML-KEM`, `ML-DSA`, `SLH-DSA`).
2. **Top 3 Priority Actions:** Ranked summary of the highest-impact steps to take first, with affected target counts.
3. **Coverage & Access Notices:** Unreadable directories (for example `/etc/ssl/private` without `sudo`), symlinks, and files over 4 MiB are skipped safely and grouped cleanly so you know what was covered without alarming noise.

New to post-quantum terminology? Read the [Plain-English PQC Guide](docs/pqc-guide.md).

## Quick Start

```powershell
glacier-pqc scan .\my-repo --format html --out .\reports\pqc-scan.html
glacier-pqc scan --discover-system --format markdown --out .\reports\host-scan.md
glacier-pqc probe --tls example.com:443 --check-tls12-fallback
glacier-pqc probe --ssh bastion.example.com:22
glacier-pqc report --scan .\repo1 --scan .\repo2 --tls example.com:443 --ssh bastion.example.com:22 --check-tls12-fallback --format html --out .\reports\pqc-readiness.html
glacier-pqc recommend --stack all
glacier-pqc disclaimer
```

## Build & Native AOT Publish

```powershell
dotnet build Glacier.Shield.slnx -c Release
dotnet test tests/Glacier.Shield.Tests/Glacier.Shield.Tests.csproj -c Release --no-build
dotnet publish src/Glacier.Shield.Cli/Glacier.Shield.Cli.csproj -c Release -r win-x64
```

## Documentation & Authoritative Standards

- [Plain-English PQC Guide](docs/pqc-guide.md) — Harvest Now Decrypt Later, `P0`/`P1`/`P2` priorities, hybrid PQC, and reading warnings.
- [User Manual & CLI Reference](docs/manual.md) — Commands, formats (`html`, `markdown`, `text`, `json`, `cbom`, `sarif`), `--discover-system`, and exit codes.
- [Architecture & Security Specification](docs/architecture.md) — Read-only invariants, zero-`string` key parsing, probe bounds, and AOT serialization.
- [Legal Notice & Liability Disclaimer](DISCLAIMER.md) — Point-in-time cutoff (`2026-12-04 UTC`) and AS-IS notice.
- **Official Standards:** [NIST PQC Portal](https://csrc.nist.gov/projects/post-quantum-cryptography) · [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) · [CISA PQC](https://www.cisa.gov/topics/cybersecurity-best-practices/post-quantum-cryptography) · [UK NCSC PQC](https://www.ncsc.gov.uk/guidance/timelines-for-migration-to-post-quantum-cryptography) · [IETF RFC 9954](https://datatracker.ietf.org/doc/rfc9954/) / [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) · [OpenSSH PQC](https://www.openssh.com/pq.html)
- [License](LICENSE)
