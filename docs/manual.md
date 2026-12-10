# Glacier.Shield (`glacier-pqc`) User Manual

`glacier-pqc` is a strictly read-only CLI that audits source repositories, server configs, certificates, private-key metadata, and live TLS/SSH endpoints for classical weaknesses and post-quantum readiness.

---

## 1. Commands at a Glance

| Command | What It Does | Modifies Anything? |
| :--- | :--- | :--- |
| `glacier-pqc scan <path...>` | Scans directories/files for weak or quantum-vulnerable algorithms, keys, certs, and configs. | No (`FileAccess.Read` only) |
| `glacier-pqc probe --tls <host[:port][@sni]>` | Inspects live TLS 1.3/1.2 support, certificate chain, and `X25519MLKEM768` hybrid PQC negotiation. | No (passive handshake only) |
| `glacier-pqc probe --ssh <host[:port]>` | Reads SSH banner and one `SSH_MSG_KEXINIT` packet to inspect KEX, ciphers, MACs, and host-key algorithms. | No (never authenticates) |
| `glacier-pqc report` | Combines multiple `--scan`, `--tls`, and `--ssh` targets into one consolidated report with Top 3 actions. | No |
| `glacier-pqc recommend` | Prints migration guidance and illustrative snippets for a target stack without scanning. | No |
| `glacier-pqc disclaimer` / `version` | Prints the legal notice, knowledge cutoff (`2026-12-04 UTC`), and tool version. | No |

---

## 2. Choosing an Output Format (`--format`)

| `--format` | Best Audience | Notes |
| :--- | :--- | :--- |
| `html` | Executives, IT managers, security leads | Standalone single-file Obsidian/Glacial-Cyan HTML report with Executive Scorecard, Top 3 Actions, plain-English explanations, and print-friendly light mode. Zero external CDN dependencies. |
| `markdown` (`md`) | Pull requests, GitHub/GitLab docs, engineering wikis | Structured Markdown with Executive Summary, Top 3 Actions, Live Probe table, Coverage/Access notices, and grouped findings. |
| `text` (`txt`) | Terminal / quick CLI checks | Compact console view leading with Verdict, Top 3 Actions, Coverage notices, and grouped findings. |
| `json` | Dashboards, scripts, custom tooling | Full native JSON serialization of `ScanReport`, `ProbeReport`, `RecommendReport`, or `ConsolidatedReport`. |
| `cbom` (`cyclonedx`) | Supply-chain & cryptographic inventory pipelines | Standards-compliant **CycloneDX 1.6** Cryptographic Bill of Materials JSON. |
| `sarif` | GitHub Code Scanning, Azure DevOps, IDE problem panes | Standards-compliant **SARIF 2.1.0** JSON with forward-slash artifact URIs and logical endpoint locations. |

---

## 3. Common Workflows

### Share an Executive HTML Report (Code + Live Servers)

```powershell
glacier-pqc report `
  --scan C:\src\my-service `
  --tls api.example.com:443 `
  --ssh bastion.example.com:22 `
  --check-tls12-fallback `
  --format html `
  --out C:\reports\pqc-readiness.html
```

### Scan Local OS Crypto & SSH Configs Safely (`--discover-system`)

`--discover-system` inspects standard OS paths on the current host (for example `/etc/ssl`, `/etc/ssh`, `/etc/nginx`, `~/.ssh` on Linux/macOS, or `%ProgramData%\ssh` and `%USERPROFILE%\.ssh` on Windows) without failing if optional directories do not exist or require elevated permissions:

```powershell
glacier-pqc scan --discover-system --format html --out C:\reports\host-pqc.html
```

Note: Operating system certificate stores (Windows Certificate Store, macOS Keychain) are not read automatically; if you manage certs there, export public `.cer`/`.pem` certificates to a folder and scan that folder, or note the `OsStoreNotScanned` info notice in the report.

### Gate CI/CD on Broken Classical Cryptography (`--fail-on`)

```powershell
glacier-pqc scan .\src --format sarif --out .\artifacts\pqc.sarif --fail-on p0
```

Exit codes:
- `0`: Completed cleanly, and all findings are below `--fail-on`.
- `1`: At least one finding met or exceeded `--fail-on` (`p0`, `p1`, or `p2`).
- `2`: Invalid CLI arguments, every probe failed, or `--out` violated safety guards.

---

## 4. Safe Output File Guards (`--out`)

When writing a report file with `--out <file>`:
1. `Glacier.Shield` refuses to overwrite existing files unless you pass `--overwrite-report`.
2. It refuses to write inside any scanned directory or onto any scanned file.
3. It refuses symlinks/junctions along the output path (allowing standard macOS system symlinks `/tmp`, `/var`, `/etc` -> `/private/*`), Windows reserved device names (`CON`, `NUL`, etc.), and NTFS Alternate Data Streams (`:` on Windows).

---

## 5. Key CLI Options Reference

- **Scan options:** `--max-file-bytes <bytes>` (default 4 MiB), `--max-depth <n>` (default 64), `--max-files <n>` (default 50,000), `--follow-symlinks`, `--skip-dirs <a,b>`, `--discover-system`.
- **Probe options:** `--sni <hostname>`, `--check-tls12-fallback`, `--timeout-ms <ms>` / `--timeout <s>` (500 ms to 30 s, default 5 s).
- **Recommendation profiles:** `--stack all|openssh|nginx|caddy|haproxy|dotnet|glacier-codec`.

For plain-English background on the findings and links to NIST, CISA, NCSC, IETF, and OpenSSH specifications, see [pqc-guide.md](pqc-guide.md).
