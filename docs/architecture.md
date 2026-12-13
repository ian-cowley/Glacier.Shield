# Glacier.Shield (`glacier-pqc`) Architecture & Security Specification

**Status:** v1.0 Production Specification  
**Target Solution:** `Glacier.Shield/Glacier.Shield.slnx` (`.NET 10`, `TreatWarningsAsErrors=true`, `IsAotCompatible=true`, `IsTrimmable=true`, `PublishAot=true` on CLI)  
**Zero External NuGet Runtime Dependencies:** Pure `.NET 10` BCL (`System.Security.Cryptography`, `System.Formats.Asn1`, `System.Net.Security`, `System.Text.Json` source-gen) for Core & CLI; offline test packages only in `Directory.Packages.props`.  
**Pinned Metadata Dates:** `CodeChangeDateUtc = "2026-12-04"`, `RulesetDateUtc = "2026-12-04"`.

---

## 1. Non-Negotiable Legal, Read-Only, & Zero-Secret Invariants

1. **Strictly Read-Only — Updates Nothing:**
   - `Glacier.Shield` **NEVER** modifies, patches, deletes, rotates, chowns, chmods, or restarts any scanned file, configuration, certificate, private key, repository, or live network service.
   - All target reads open files strictly with `FileAccess.Read` and `FileShare.ReadWrite | FileShare.Delete`.
   - All network probes (`--tls`, `--ssh`) are passive metadata-only handshakes (never send credentials, userauth, or mutation commands).
   - No `git init`, `gh repo create`, `git commit`, or `git push` is ever invoked by the tool or build scripts.

2. **Safe Report Output Writer (`SafeReportWriter` for `--out <path>`):**
   - Rejects empty/whitespace paths, Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1`–`COM9`, `LPT1`–`LPT9`), Windows NTFS Alternate Data Streams (`:`), directories, and `FileAttributes.Device`.
   - Resolves the output path and every existing ancestor segment-by-segment (resolving standard macOS system symlinks `/tmp`, `/var`, `/etc` -> `/private/*`) and rejects user symlinks/junctions (`FileAttributes.ReparsePoint` / `LinkTarget != null`).
   - Canonicalizes every scanned target using OS-appropriate case comparison (`OrdinalIgnoreCase` on Windows and macOS, `Ordinal` on Linux) and refuses `--out` if equal to or inside any scanned target.
   - Opens new files with `FileMode.CreateNew` unless `--overwrite-report` is explicitly specified; under `--overwrite-report`, refuses symlinks (including dangling links), directories, devices, or read-only files.

3. **Zero-`string` Private-Key Parsing & Zero Secret Leakage:**
   - Private key inspection parses metadata only (algorithm OID/type, modulus bit size / curve, encryption status, cipher/KDF name, file path, 1-based line number) using rented `byte[]` / `char[]` buffers scrubbed via `CryptographicOperations.ZeroMemory` / `Array.Clear` in `finally`.
   - **NEVER** echo, serialize, log, or embed private key material, PEM inner Base64 bodies, passphrases, API tokens, `.env` values, connection strings, or raw unredacted config values in any finding, `Evidence`, Text, Markdown, HTML, JSON, CBOM, or SARIF output.
   - Untrusted wire/file strings (SSH banners, algorithm name-lists, TLS peer `Subject`/`Issuer` CNs, paths) are sanitized via `SanitizeUntrustedSingleLine`, JSON-escaped via STJ, and HTML-encoded via `WebUtility.HtmlEncode` in HTML reports.

4. **Mandatory Liability Protection & Point-in-Time Declarations (`ShieldDeclarations`):**
   - `Directory.Build.props` and `ShieldDeclarations` pin `ToolVersion = "1.0.0"`, `CodeChangeDateUtc = "2026-12-04"`, and `RulesetDateUtc = "2026-12-04"`.
   - Every command (`scan`, `probe`, `report`, `recommend`, `disclaimer`, `version`, `--help`) and every format (`text`, `markdown`, `html`, `json`, `cbom`, `sarif`) embeds `ReadOnlyStatement`, `KnowledgeCutoffStatement`, `AdvisoryDisclaimerStatement`, and both UTC dates.

---

## 2. Architecture Overview

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {
  'background': '#0f1014',
  'primaryColor': '#181a20',
  'primaryTextColor': '#e5e7eb',
  'primaryBorderColor': '#06b6d4',
  'lineColor': '#8b93a3',
  'secondaryColor': '#131419',
  'tertiaryColor': '#1e2028',
  'fontFamily': 'Inter, Segoe UI, sans-serif'
}}}%%
flowchart LR
    CLI["Glacier.Shield.Cli (glacier-pqc)"] --> SCAN["ShieldScanner"]
    CLI --> TLS["TlsProbeClient"]
    CLI --> SSH["SshProbeClient"]
    CLI --> REC["RecommendationEngine"]
    SCAN --> DET["Cert/Key, Config, Source Detectors"]
    SCAN --> CONS["ConsolidatedReportBuilder"]
    TLS --> CONS
    SSH --> CONS
    REC --> CONS
    CONS --> FMT["ShieldReportFormatter (Text / MD / HTML / JSON / CBOM / SARIF)"]
    FMT --> WRITER["SafeReportWriter"]
```

---

## 3. Core Components (`Glacier.Shield.Core`)

### 3.1 `scan` Engine (`Glacier.Shield.Core.Scanning`)

- **`ScanOptions` Anti-DoS Controls:** `MaxFileBytes` default `4 MiB` (`[1024, 16 MiB]`), `MaxDirectoryDepth` default `64` (`[1, 128]`), `MaxFilesScanned` default `50_000` (`[1, 500_000]`), `FollowSymlinks` default `false`.
- **Resilient Traversal & Access Diagnostics:** Captures permission errors (`UnauthorizedAccessException`, `SecurityException`), I/O errors, dangling symlinks, depth/file caps, and oversized files as classified `ScanDiagnostic` records (`DiagnosticCategory` + plain-English cause + remediation) without crashing multi-target runs. Optional `--discover-system` probes OS-specific standard paths safely and records an `OsStoreNotScanned` informational notice for Windows Cert Store / macOS Keychain.
- **Detectors:**
  1. **`CertificateAndKeyDetector`:** X.509 PEM/DER (including Ed25519/Ed448/X25519/X448 OIDs, expiry, and placeholder detection), `OPENSSH PRIVATE KEY`, PKCS#8, PKCS#1/SEC1, `.pfx`/`.p12` ASN.1 presence metadata, and OpenSSH `.pub`/`authorized_keys`/`known_hosts` (ignoring `@revoked` and quote-delimited options).
  2. **`ConfigCryptoDetector`:** OpenSSH (`sshd_config`, `sshd_config.d/*.conf`), Nginx, Apache (`httpd.conf`, `apache2.conf`, `sites-*`), Caddy, HAProxy, `.NET` `appsettings*.json`/`web.config`, `openssl.cnf`, YAML/K8s/Helm, TOML, INI, JSONC, and Dockerfile—stripping inline/block comments and ignoring negated algorithms (`-alg`, `!ALG`, `no-sslv3`).
  3. **`SourceCodeCryptoDetector`:** Comment-aware, multi-line lexical pre-pass across C#, Python, Go, Rust, JS/TS, Java, Kotlin, C/C++, Shell, PowerShell, SQL, Lua, Ruby, PHP, and dependency manifests—flagging broken `P0` algorithms, quantum-vulnerable `P1` asymmetric primitives, `P2` 128-bit symmetric margin, and `Info` PQC/hybrid adoption.

### 3.2 Passive Live `probe` Engine (`Glacier.Shield.Core.Probing`)

- **`ProbeOptions`:** `Timeout` default `5s` (`[500 ms, 30 s]`), `CheckTls12Fallback` default `false`, optional `SniHostName`.
- **TLS Probe (`TlsProbeClient`):** Stage 1 `SslStream` inspection + Stage 2 bounded RFC 8446 `ClientHello` checking `X25519MLKEM768` (`0x11EC`), `SecP256r1MLKEM768` (`0x11EB`), `SecP384r1MLKEM1024` (`0x11ED`) + optional Stage 3 TLS 1.2 fallback check. Uses per-stage sub-timeouts so Stage 1 results survive Stage 2/3 timeouts, IPv4+IPv6 connection fallback, `IdnMapping` Punycode SNI, and structured `ProbeErrorKind` classification.
- **SSH Probe (`SshProbeClient`):** Bounded RFC 4253 banner (`<= 256 B`, max 4 pre-banner lines) + single `SSH_MSG_KEXINIT` packet (`<= 32 KiB`), classifying `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512*`, legacy `SSH-1.*` banners, and weak ciphers/MACs.

### 3.3 Advisory `recommend` & `report` Engine

- `RecommendationEngine` emits prioritized `P0`/`P1`/`P2` recommendations with plain-English summaries, ordered action steps, curated authoritative links (NIST PQC/FIPS 203/204/205, CISA, NCSC, IETF RFC 9954/10024, OpenSSH), and clearly marked illustrative reference snippets (`DefaultSnippetWarning`).
- `ConsolidatedReportBuilder` aggregates multi-target `ScanReport` and `ProbeReport` outputs, deduplicates recommendations (suppressing hybrid-KEX migration advice on stacks/targets already negotiating PQC hybrid), and computes `TopActions` (Top 3 Priority Actions).

### 3.4 Output Formats & Native AOT (`Glacier.Shield.Core.Reporting` & `Serialization`)

- Supports `Text`, `Markdown`, `Html` (standalone Obsidian/Glacial-Cyan HTML with `@media print` light theme and zero external assets), `Json` (native `ShieldJsonContext` serialization), `Cbom` (CycloneDX 1.6 JSON), and `Sarif` (SARIF 2.1.0 JSON).
- **CLI Exit Codes:** `0` = success / below `--fail-on`, `1` = finding `>= --fail-on`, `2` = invalid CLI usage / all probes failed / `--out` guard rejection.
- `ShieldJsonContext : JsonSerializerContext` provides 100% reflection-free `PublishAot=true` compilation.
