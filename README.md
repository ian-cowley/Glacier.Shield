![Glacier.Shield Banner](assets/banner.jpg)

# Glacier.Shield (`glacier-pqc`)

[![License: MIT](https://img.shields.io/badge/License-MIT-0891b2.svg)](LICENSE)
[![.NET 10+](https://img.shields.io/badge/.NET-10%2B-512bd4.svg)](https://dotnet.microsoft.com/)
[![Native AOT](https://img.shields.io/badge/Native%20AOT-Compatible-10b981.svg)](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/)
[![Glacier Ecosystem](https://img.shields.io/badge/Glacier-Ecosystem-06b6d4.svg)](https://github.com/ian-cowley/Glacier.Ecosystem)
[![Website](https://img.shields.io/badge/Website-glaciersoftware.dev-06b6d4.svg)](https://glaciersoftware.dev/)

`Glacier.Shield` (`glacier-pqc`) is a pure C# `.NET 10+` Native AOT **strictly read-only** post-quantum cryptography (PQC) readiness scanner, passive TLS/SSH wire prober, and migration advisor.

It inspects certificates, metadata-only key headers, server configs, source repositories, and live handshakes without external runtime dependencies, file edits, key rotations, or service restarts. Classifications and guidance are advisory only (`CodeChangeDateUtc = 2026-12-04`, `RulesetDateUtc = 2026-12-04`; see [DISCLAIMER.md](DISCLAIMER.md)).

![Glacier.Shield Overview](assets/overview.jpg)

## Quick Start

Build and test from source, or publish the standalone `glacier-pqc` Native AOT CLI:

```powershell
dotnet build Glacier.Shield.slnx -c Release
dotnet test tests/Glacier.Shield.Tests/Glacier.Shield.Tests.csproj -c Release --no-build
dotnet publish src/Glacier.Shield.Cli/Glacier.Shield.Cli.csproj -c Release -r win-x64
```

Run read-only scans, passive TLS/SSH probes, and consolidated HTML/CBOM/SARIF reports:

```powershell
glacier-pqc scan .\my-repo --format html --out .\reports\pqc-scan.html
glacier-pqc scan --discover-system --format markdown --out .\reports\host-scan.md
glacier-pqc probe --tls example.com:443 --check-tls12-fallback
glacier-pqc probe --ssh bastion.example.com:22
glacier-pqc report --scan .\repo1 --tls example.com:443 --ssh bastion.example.com:22 --format html --out .\reports\pqc-readiness.html
```

## Highlights

- **Read-Only Code, Config & Key Inventory (`scan`):** Inspects X.509 certificates, metadata-only private keys (`OPENSSH`, PKCS#8, PKCS#1/SEC1, `.pfx`/`.p12` presence without touching secret bodies), OpenSSH/Nginx/Apache/Caddy/HAProxy/OpenSSL/Kestrel/YAML/TOML/JSONC configs, and comment-stripped multi-language source files.
- **Passive TLS & SSH Probes (`probe`):** Checks TLS 1.3 hybrid KEX groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), optional TLS 1.2 fallback, and OpenSSH `SSH_MSG_KEXINIT` hybrid KEX (`mlkem768x25519-sha256`, `mlkem1024nistp384-sha384`) without sending credentials.
- **Actionable Scorecard (`P0` / `P1` / `P2` / `Info`):** Flags classically broken primitives (`P0`), Harvest Now Decrypt Later targets (`P1`), 128-bit symmetric margin (`P2`), and active hybrid/PQC deployments (`Info`), emitting Top 3 Priority Actions and grouped access diagnostics.
- **Six Report Formats:** Outputs standalone Obsidian/Glacial-Cyan `html`, `markdown`, `text`, native `json`, CycloneDX 1.6 `cbom`, and SARIF 2.1.0 `sarif` with safe `--out` target guards (`SafeReportWriter`).
- **Zero-`string` Key Parsing:** Key metadata inspection uses rented `byte[]`/`char[]` buffers scrubbed via `CryptographicOperations.ZeroMemory`.

### Severity Levels

- **`P0` (Fix Now):** Broken classical primitives (MD5, SHA-1, RC4, DES/3DES, RSA `< 2048`, DSA, TLS 1.0/1.1, unencrypted keys).
- **`P1` (Plan Upgrade):** Vulnerable to Harvest Now, Decrypt Later (classical-only TLS/SSH KEX, RSA/ECDSA/Ed25519 keys, TLS 1.2 fallback).
- **`P2` (Harden Margin):** 128-bit symmetric encryption targeted for 256-bit quantum margin (`AES-256`).
- **`Info` (PQC / Hybrid Ready):** Hybrid or post-quantum cryptography observed (`X25519MLKEM768`, `mlkem768x25519-sha256`, `ML-KEM`, `ML-DSA`, `SLH-DSA`).

## Go Deeper

- [Getting Started Tutorial](docs/tutorials/01_getting_started.md) — First scan, passive TLS/SSH probe, and consolidated HTML report
- [Plain-English PQC Guide](docs/pqc-guide.md) — Harvest Now Decrypt Later, `P0`/`P1`/`P2` priorities, and hybrid PQC basics
- [User Manual & CLI Reference](docs/manual.md) — Full CLI commands, `--discover-system`, formats, and exit codes
- [Architecture & Security Specification](docs/architecture.md) — Read-only invariants, zero-`string` key parsing, and Native AOT JSON context
- [Legal Notice & Liability Disclaimer](DISCLAIMER.md) — Point-in-time knowledge cutoff (`2026-12-04 UTC`) and AS-IS notice · [Security Policy](SECURITY.md)

## Part of the Glacier Ecosystem

`Glacier.Shield` works alongside the security and verification tools in [Glacier.Ecosystem](https://github.com/ian-cowley/Glacier.Ecosystem):

- [Glacier.Codec](https://github.com/ian-cowley/Glacier.Codec) — Pure C# FIPS 203 `ML-KEM`, FIPS 204 `ML-DSA`, FIPS 205 `SLH-DSA`, and `HybridKem` implementations
- [Glacier.Remote](https://github.com/ian-cowley/Glacier.Remote) — LAN desktop transport secured with TLS 1.3 and `ML-KEM-1024 + HQC-256`
- [Glacier.Cluster](https://github.com/ian-cowley/Glacier.Cluster) — Multi-node compute runtime using `ML-KEM-1024 + HQC-256` authenticated transport
- [Glacier.Cli](https://github.com/ian-cowley/Glacier.Cli) — Unified workspace CLI with repository security checks

## Credits & Support

Created by **Ian Cowley** — **[Glacier Software](https://glaciersoftware.dev/)** · MIT License ([LICENSE](LICENSE))

- **Website & Docs:** [glaciersoftware.dev](https://glaciersoftware.dev/)
- **Ecosystem Hub:** [Glacier.Ecosystem](https://github.com/ian-cowley/Glacier.Ecosystem)
- **All Repositories:** [github.com/ian-cowley](https://github.com/ian-cowley)
- **GitHub Sponsors:** [github.com/sponsors/ian-cowley](https://github.com/sponsors/ian-cowley)
- **Buy Me a Coffee:** [buymeacoffee.com/glaciersoftware](https://buymeacoffee.com/glaciersoftware)
