# Security Policy

## Scope & Threat Model

`Glacier.Shield` (`glacier-pqc`) is a strictly read-only post-quantum cryptography readiness scanner and passive TLS/SSH probe tool built on `.NET 10.0` Native AOT with zero third-party runtime packages.

- **Strictly Read-Only Execution:**
  - All filesystem target reads use `FileAccess.Read` and `FileShare.ReadWrite | FileShare.Delete`; the tool never edits, deletes, rotates, re-keys, or restarts scanned files or services.
  - Network probes (`probe --tls`, `probe --ssh`) run passive, metadata-only handshake checks without sending authentication credentials or mutating commands.
- **Zero-`string` Key Parsing & Redaction:**
  - Private key inspection reads metadata only (algorithm OID, curve/modulus size, cipher/KDF header) into rented `byte[]`/`char[]` buffers scrubbed via `CryptographicOperations.ZeroMemory` and `Array.Clear` in `finally`.
  - Reports (`text`, `markdown`, `html`, `json`, `cbom`, `sarif`) never echo private key bodies, passphrases, API tokens, or raw secrets, and sanitize untrusted wire strings and HTML output (`WebUtility.HtmlEncode`).
- **Safe Output Writer (`SafeReportWriter`):**
  - `--out <path>` blocks empty paths, Windows device names, NTFS Alternate Data Streams, user symlinks/junctions, and paths inside or equal to scanned targets, creating new files atomically (`FileMode.CreateNew`) unless `--overwrite-report` is explicitly passed.
- **Zero Telemetry & Advisory Scope:** `Glacier.Shield` makes no background network calls outside explicit `--tls`/`--ssh` targets. See [DISCLAIMER.md](DISCLAIMER.md) for the point-in-time ruleset notice (`2026-12-04 UTC`).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` (.NET 10.0) | Yes |

## Reporting a Vulnerability

If you discover a parser bounds issue, path-traversal bypass in `SafeReportWriter`, or secret-echo bug in `Glacier.Shield`:

1. **Please do not open a public GitHub issue** with exploit details.
2. Use **GitHub Private Vulnerability Reporting** under the **Security** tab of this repository to submit a confidential report.
3. Include reproduction steps, affected command (`scan`, `probe`, `report`), and any suggested mitigation. We will acknowledge reports promptly and coordinate a fix before public disclosure.
