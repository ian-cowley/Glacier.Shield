# Getting Started with Glacier.Shield

This guide walks you through building `glacier-pqc`, running a read-only local repository scan, probing a TLS or SSH endpoint passively, and generating an executive HTML readiness report.

`Glacier.Shield` opens target files in read-only mode and runs passive handshakes only. It never modifies files, rotates keys, or restarts services.

## Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/)
- Optional: Native AOT C++ toolchain (Visual Studio Build Tools on Windows, `clang` and `zlib` headers on Linux) if publishing a standalone binary

## 1. Build and Test from Source

From the `Glacier.Shield` directory:

```powershell
dotnet build Glacier.Shield.slnx -c Release
dotnet test tests/Glacier.Shield.Tests/Glacier.Shield.Tests.csproj -c Release --no-build
```

To publish a single-file Native AOT executable (`glacier-pqc`):

```powershell
dotnet publish src/Glacier.Shield.Cli/Glacier.Shield.Cli.csproj -c Release -r win-x64
```

## 2. Scan a Local Codebase or Configuration Directory

Run `scan` against any local folder to inventory certificates, key metadata, server configurations, and cryptographic API calls in source code:

```powershell
dotnet run --project src/Glacier.Shield.Cli/Glacier.Shield.Cli.csproj -c Release -- scan .\my-service --format text
```

To inspect standard OS certificate and SSH/TLS configuration paths on the current machine:

```powershell
glacier-pqc scan --discover-system --format markdown --out .\reports\host-scan.md
```

Note that `--out` refuses to write inside a scanned target directory or overwrite an existing report unless you pass `--overwrite-report`.

## 3. Probe Live TLS and SSH Endpoints Passively

Inspect whether a public or internal endpoint negotiates hybrid post-quantum key exchange (`X25519MLKEM768` on TLS 1.3 or `mlkem768x25519-sha256` on OpenSSH) without sending credentials:

```powershell
glacier-pqc probe --tls example.com:443 --check-tls12-fallback
glacier-pqc probe --ssh bastion.example.com:22
```

## 4. Combine Targets into One Executive Report

Use `report` to merge multiple `--scan`, `--tls`, and `--ssh` targets into a single Obsidian/Glacial-Cyan HTML dashboard, JSON report, CycloneDX 1.6 CBOM, or SARIF 2.1.0 file:

```powershell
glacier-pqc report `
  --scan .\api-gateway `
  --tls api.example.com:443 `
  --ssh bastion.example.com:22 `
  --check-tls12-fallback `
  --format html `
  --out .\reports\pqc-readiness.html
```

Findings are ranked into four severity buckets: `P0` (broken today, such as SHA-1, RC4, or TLS 1.0), `P1` (vulnerable to Harvest Now, Decrypt Later), `P2` (128-bit symmetric margin), and `Info` (hybrid or PQC already active).

## Next Steps

- [Plain-English PQC Guide](../pqc-guide.md) — Background on Harvest Now, Decrypt Later, hybrid key exchange, and severity rankings
- [User Manual & CLI Reference](../manual.md) — Full flags, output formats (`html`, `markdown`, `text`, `json`, `cbom`, `sarif`), and exit codes
- [Architecture & Security Specification](../architecture.md) — Zero-`string` key parsing, `--out` path safety checks, and Native AOT design
- [Legal Notice & Liability Disclaimer](../../DISCLAIMER.md) — Point-in-time ruleset cutoff (`2026-12-04 UTC`) and advisory scope
