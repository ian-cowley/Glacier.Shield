namespace Glacier.Shield.Core.Scanning;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Glacier.Shield.Core.Models;

/// <summary>
/// Strictly read-only parser for infrastructure and application TLS/SSH configurations
/// (OpenSSH, Nginx, Caddy, HAProxy, Apache, OpenSSL, ASP.NET Core / web.config, YAML/K8s, TOML, INI, Dockerfile).
/// Emits canonical fixed directive and algorithm tokens only — never arbitrary config values or secrets.
/// </summary>
internal static partial class ConfigCryptoDetector
{
    private const int MaxConfigLineChars = 16_384;

    private enum ConfigCommentStyle
    {
        Hash = 0,     // # (SSH, Nginx, Apache, HAProxy, Caddy, YAML, TOML, Dockerfile)
        Ini = 1,      // # and ; (INI, openssl.cnf)
        Jsonc = 2,    // // and /* ... */ (appsettings*.json, *.jsonc)
        Xml = 3       // <!-- ... --> (.config, web.config)
    }

    private sealed record PendingProtocolFinding(CryptoFinding Finding, bool AllowsTls13);

    private static readonly string[] SshHybridKexTokens =
    [
        "mlkem768x25519-sha256",
        "mlkem1024nistp384-sha384",
        "sntrup761x25519-sha512@openssh.com",
        "sntrup761x25519-sha512"
    ];

    private static readonly string[] TlsHybridGroupTokens =
    [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "X25519Kyber768Draft00"
    ];

    [GeneratedRegex(@"^\s*(?<dir>KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)\s+(?<val>.+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex SshDirectiveRegex();

    [GeneratedRegex(@"^\s*(?<dir>ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_conf_command)\s+(?<val>[^;]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex NginxDirectiveRegex();

    [GeneratedRegex(@"^\s*(?<dir>SSLProtocol|SSLCipherSuite|SSLOpenSSLConfCmd)\s+(?<val>.+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex ApacheDirectiveRegex();

    [GeneratedRegex(@"^\s*(?<dir>ssl-default-bind-options|ssl-default-bind-ciphersuites|ssl-default-bind-ciphers|ssl-default-bind-curves|bind\s+.+?\bssl)\b(?<val>.*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex HAProxyDirectiveRegex();

    [GeneratedRegex(@"^\s*(?<dir>protocols|curves|ciphers)\s+(?<val>[^{}]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex CaddyDirectiveRegex();

    [GeneratedRegex(@"^\s*(?<dir>MinProtocol|CipherString|Ciphersuites|Curves|Groups)\s*=\s*(?<val>.+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex OpenSslCnfDirectiveRegex();

    [GeneratedRegex(@"^\s*(?:-\s*)?[""']?(?<dir>ssl_protocols|ssl_ciphers|tlsMinVersion|minTlsVersion|minVersion|cipherSuites|curves|groups)[""']?\s*[:=]\s*(?<val>.+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex StructuredTlsDirectiveRegex();

    [GeneratedRegex(@"(?i)(?:SslProtocols|EnabledSslProtocols|CipherSuitesPolicy|tlsMinVersion|minTlsVersion|minVersion)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex AppTlsSettingRegex();

    [GeneratedRegex(@"^\s*ENV\s+(?<val>.+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex DockerEnvRegex();

    public static bool IsCandidateFile(string path)
    {
        string name = Path.GetFileName(path);
        string ext = Path.GetExtension(path);

        if (name.Contains("sshd_config", StringComparison.OrdinalIgnoreCase) ||
            name.Contains("ssh_config", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("Caddyfile", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("Caddyfile.", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("haproxy.cfg", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("nginx.conf", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("httpd.conf", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("apache2.conf", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("ssl.conf", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("web.config", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("openssl.cnf", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("openssl.cfg", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("Dockerfile.", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (name.StartsWith("appsettings", StringComparison.OrdinalIgnoreCase) &&
            (ext.Equals(".json", StringComparison.OrdinalIgnoreCase) || ext.Equals(".jsonc", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return ext is ".conf" or ".cfg" or ".config" or ".cnf" or ".caddy" or ".jsonc" or ".yaml" or ".yml" or ".toml" or ".ini" or ".dockerfile";
    }

    public static void AnalyzeFileContent(
        string filePath,
        ReadOnlySpan<byte> rawBytes,
        List<CryptoFinding> findings,
        List<ScanDiagnostic> diagnostics)
    {
        if (rawBytes.IsEmpty)
        {
            return;
        }

        Encoding encoding = DetectTextEncoding(rawBytes, out int bomBytes);
        ReadOnlySpan<byte> payload = rawBytes.Slice(bomBytes);
        if (bomBytes == 0 && IsLikelyBinary(payload))
        {
            return;
        }

        string fileName = Path.GetFileName(filePath);
        string ext = Path.GetExtension(filePath);
        string normPath = filePath.Replace('\\', '/');

        bool isSshConfig = fileName.Contains("ssh", StringComparison.OrdinalIgnoreCase) ||
                           normPath.Contains("/sshd_config.d/", StringComparison.OrdinalIgnoreCase) ||
                           normPath.Contains("/ssh_config.d/", StringComparison.OrdinalIgnoreCase);

        bool isApache = fileName.Contains("httpd", StringComparison.OrdinalIgnoreCase) ||
                        fileName.Contains("apache", StringComparison.OrdinalIgnoreCase) ||
                        fileName.Contains("ssl.conf", StringComparison.OrdinalIgnoreCase) ||
                        fileName.Contains("default-ssl", StringComparison.OrdinalIgnoreCase) ||
                        normPath.Contains("/apache2/", StringComparison.OrdinalIgnoreCase) ||
                        normPath.Contains("/httpd/", StringComparison.OrdinalIgnoreCase);

        bool isOpenSsl = ext.Equals(".cnf", StringComparison.OrdinalIgnoreCase) ||
                         fileName.Contains("openssl", StringComparison.OrdinalIgnoreCase);

        bool isHAProxy = fileName.Contains("haproxy", StringComparison.OrdinalIgnoreCase) ||
                         (ext.Equals(".cfg", StringComparison.OrdinalIgnoreCase) && !isOpenSsl);

        bool isCaddy = fileName.Equals("Caddyfile", StringComparison.OrdinalIgnoreCase) ||
                       fileName.StartsWith("Caddyfile.", StringComparison.OrdinalIgnoreCase) ||
                       fileName.Contains("caddy", StringComparison.OrdinalIgnoreCase) ||
                       ext.Equals(".caddy", StringComparison.OrdinalIgnoreCase);

        bool isDotNetConfig = fileName.StartsWith("appsettings", StringComparison.OrdinalIgnoreCase) ||
                              ext.Equals(".config", StringComparison.OrdinalIgnoreCase) ||
                              ext.Equals(".jsonc", StringComparison.OrdinalIgnoreCase);

        bool isStructured = ext is ".yaml" or ".yml" or ".toml" or ".ini";
        bool isDockerfile = fileName.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase) ||
                            fileName.StartsWith("Dockerfile.", StringComparison.OrdinalIgnoreCase) ||
                            ext.Equals(".dockerfile", StringComparison.OrdinalIgnoreCase);

        bool isNginx = fileName.Contains("nginx", StringComparison.OrdinalIgnoreCase) ||
                       normPath.Contains("/nginx/", StringComparison.OrdinalIgnoreCase) ||
                       (ext.Equals(".conf", StringComparison.OrdinalIgnoreCase) && !isSshConfig && !isApache && !isOpenSsl && !isCaddy);

        ConfigCommentStyle commentStyle = isDotNetConfig
            ? (ext.Equals(".config", StringComparison.OrdinalIgnoreCase) ? ConfigCommentStyle.Xml : ConfigCommentStyle.Jsonc)
            : (isOpenSsl || ext.Equals(".ini", StringComparison.OrdinalIgnoreCase)
                ? ConfigCommentStyle.Ini
                : ConfigCommentStyle.Hash);

        int maxChars = encoding.GetMaxCharCount(payload.Length);
        char[] charBuf = ArrayPool<char>.Shared.Rent(Math.Max(1, maxChars));

        try
        {
            int charsDecoded = encoding.GetChars(payload, charBuf);
            string[] lines = StripConfigComments(charBuf.AsSpan(0, charsDecoded), commentStyle);

            // Content-aware fallback for generic .conf files (e.g. sites-enabled/site.conf or ssh drop-in)
            if (ext.Equals(".conf", StringComparison.OrdinalIgnoreCase))
            {
                DetectConfStackByContent(lines, ref isSshConfig, ref isApache, ref isNginx);
            }

            bool hasHybridTlsGroupInFile = false;
            var pendingProtocolFindings = new List<PendingProtocolFinding>();

            int caddyBraceDepth = 0;
            int caddyServersBlockDepth = -1;

            for (int i = 0; i < lines.Length; i++)
            {
                int lineNum = i + 1;
                string line = lines[i];
                if (line.Length == 0 || line.Length > MaxConfigLineChars)
                {
                    continue;
                }

                string trimmed = line.Trim();
                if (trimmed.Length == 0)
                {
                    continue;
                }

                if (isCaddy)
                {
                    UpdateCaddyBlockState(trimmed, ref caddyBraceDepth, ref caddyServersBlockDepth);
                }

                try
                {
                    if (isSshConfig)
                    {
                        Match sshMatch = SshDirectiveRegex().Match(line);
                        if (sshMatch.Success)
                        {
                            AnalyzeSshDirective(filePath, lineNum, sshMatch.Groups["dir"].Value, sshMatch.Groups["val"].Value, findings);
                            continue;
                        }
                    }

                    if (isNginx)
                    {
                        Match ngxMatch = NginxDirectiveRegex().Match(line);
                        if (ngxMatch.Success)
                        {
                            AnalyzeTlsDirective(filePath, lineNum, "Nginx", ngxMatch.Groups["dir"].Value, ngxMatch.Groups["val"].Value, "REC-P1-TLS-HYBRID-KEX-NGINX", findings, pendingProtocolFindings, ref hasHybridTlsGroupInFile);
                            continue;
                        }
                    }

                    if (isApache)
                    {
                        Match apMatch = ApacheDirectiveRegex().Match(line);
                        if (apMatch.Success)
                        {
                            AnalyzeTlsDirective(filePath, lineNum, "Apache", apMatch.Groups["dir"].Value, apMatch.Groups["val"].Value, "REC-P1-TLS-HYBRID-KEX-NGINX", findings, pendingProtocolFindings, ref hasHybridTlsGroupInFile);
                            continue;
                        }
                    }

                    if (isHAProxy)
                    {
                        Match haMatch = HAProxyDirectiveRegex().Match(line);
                        if (haMatch.Success)
                        {
                            AnalyzeTlsDirective(filePath, lineNum, "HAProxy", haMatch.Groups["dir"].Value, haMatch.Groups["val"].Value, "REC-P1-TLS-HYBRID-KEX-HAPROXY", findings, pendingProtocolFindings, ref hasHybridTlsGroupInFile);
                            continue;
                        }
                    }

                    if (isCaddy && caddyServersBlockDepth < 0)
                    {
                        Match cadMatch = CaddyDirectiveRegex().Match(line);
                        if (cadMatch.Success && !IsCaddyHttpProtocolDirective(cadMatch.Groups["dir"].Value, cadMatch.Groups["val"].Value))
                        {
                            AnalyzeTlsDirective(filePath, lineNum, "Caddy", cadMatch.Groups["dir"].Value, cadMatch.Groups["val"].Value, "REC-P1-TLS-HYBRID-KEX-CADDY", findings, pendingProtocolFindings, ref hasHybridTlsGroupInFile);
                            continue;
                        }
                    }

                    if (isOpenSsl)
                    {
                        Match sslMatch = OpenSslCnfDirectiveRegex().Match(line);
                        if (sslMatch.Success)
                        {
                            AnalyzeTlsDirective(filePath, lineNum, "OpenSSL", sslMatch.Groups["dir"].Value, sslMatch.Groups["val"].Value, "REC-P1-TLS-HYBRID-KEX-NGINX", findings, pendingProtocolFindings, ref hasHybridTlsGroupInFile);
                            continue;
                        }
                    }

                    if (isStructured)
                    {
                        Match stMatch = StructuredTlsDirectiveRegex().Match(line);
                        if (stMatch.Success)
                        {
                            string dir = stMatch.Groups["dir"].Value;
                            string val = stMatch.Groups["val"].Value;
                            if (!dir.Equals("minVersion", StringComparison.OrdinalIgnoreCase) || LooksLikeTlsValue(val))
                            {
                                string stack = ext is ".yaml" or ".yml" ? "YAML/K8s" : "Config";
                                AnalyzeTlsDirective(filePath, lineNum, stack, dir, val, "REC-P1-TLS-HYBRID-KEX-NGINX", findings, pendingProtocolFindings, ref hasHybridTlsGroupInFile);
                                continue;
                            }
                        }
                    }

                    if (isDockerfile)
                    {
                        Match envMatch = DockerEnvRegex().Match(line);
                        if (envMatch.Success)
                        {
                            string envVal = envMatch.Groups["val"].Value;
                            if (Regex.IsMatch(envVal, @"\b(?:NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)\s*=\s*[""']?0[""']?", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(50)))
                            {
                                findings.Add(new CryptoFinding(
                                    RuleId: "SHIELD-CFG-DOCKER-TLS-BYPASS",
                                    Title: "Dockerfile Disables TLS Certificate Verification via Environment Variable",
                                    AssetKind: CryptoAssetKind.ProtocolConfig,
                                    Algorithm: "TLS CertValidationBypass",
                                    QuantumRisk: QuantumRisk.BrokenClassical,
                                    Severity: CryptoSeverity.Critical,
                                    Priority: MigrationPriority.P0,
                                    StandardsMapping: "RFC 8996 / NIST SP 800-52 Rev. 2",
                                    TargetPathOrEndpoint: filePath,
                                    LineNumber: lineNum,
                                    LogicalLocation: null,
                                    CanonicalEvidence: "Stack=Dockerfile; EnvBypass=Detected",
                                    RecommendationId: "REC-P0-TLS-LEGACY-PROTOCOLS"));
                            }
                        }
                    }

                    if (isDotNetConfig && AppTlsSettingRegex().IsMatch(line))
                    {
                        string combined = CollectJsonArrayIfMultiline(lines, ref i, line);
                        AnalyzeAppTlsLine(filePath, lineNum, combined, findings);
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    diagnostics.Add(new ScanDiagnostic("RegexTimeout", filePath, $"Config line {lineNum} exceeded regex timeout."));
                }
            }

            foreach (PendingProtocolFinding pending in pendingProtocolFindings)
            {
                if (hasHybridTlsGroupInFile && pending.AllowsTls13)
                {
                    continue;
                }

                findings.Add(pending.Finding);
            }
        }
        finally
        {
            ArrayPool<char>.Shared.Return(charBuf, clearArray: false);
        }
    }

    private static void DetectConfStackByContent(string[] lines, ref bool isSsh, ref bool isApache, ref bool isNginx)
    {
        foreach (string line in lines)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            if (SshDirectiveRegex().IsMatch(line))
            {
                isSsh = true;
            }
            if (ApacheDirectiveRegex().IsMatch(line))
            {
                isApache = true;
                isNginx = false;
            }
            if (NginxDirectiveRegex().IsMatch(line))
            {
                isNginx = true;
            }
        }
    }

    private static void UpdateCaddyBlockState(string trimmed, ref int depth, ref int serversBlockDepth)
    {
        bool opensServers = Regex.IsMatch(trimmed, @"^servers\s*\{", RegexOptions.CultureInvariant);
        foreach (char ch in trimmed)
        {
            if (ch == '{')
            {
                depth++;
                if (opensServers && serversBlockDepth < 0)
                {
                    serversBlockDepth = depth;
                    opensServers = false;
                }
            }
            else if (ch == '}')
            {
                if (depth == serversBlockDepth)
                {
                    serversBlockDepth = -1;
                }
                if (depth > 0)
                {
                    depth--;
                }
            }
        }
    }

    private static bool IsCaddyHttpProtocolDirective(string directive, string rawVal)
    {
        if (!directive.Equals("protocols", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string[] tokens = rawVal.Split([' ', '\t', ','], StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0)
        {
            return false;
        }

        foreach (string tok in tokens)
        {
            if (!tok.Equals("h1", StringComparison.OrdinalIgnoreCase) &&
                !tok.Equals("h2", StringComparison.OrdinalIgnoreCase) &&
                !tok.Equals("h2c", StringComparison.OrdinalIgnoreCase) &&
                !tok.Equals("h3", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }

    private static string CollectJsonArrayIfMultiline(string[] lines, ref int index, string firstLine)
    {
        if (!firstLine.Contains('[') || firstLine.Contains(']'))
        {
            return firstLine;
        }

        var sb = new StringBuilder(firstLine);
        int limit = Math.Min(lines.Length, index + 32);
        for (int j = index + 1; j < limit; j++)
        {
            sb.Append(' ').Append(lines[j].Trim());
            index = j;
            if (lines[j].Contains(']'))
            {
                break;
            }
        }
        return sb.ToString();
    }

    private static bool LooksLikeTlsValue(string val) =>
        val.Contains("tls", StringComparison.OrdinalIgnoreCase) ||
        val.Contains("ssl", StringComparison.OrdinalIgnoreCase) ||
        val.Contains("VersionTLS", StringComparison.OrdinalIgnoreCase);

    private static void AnalyzeSshDirective(
        string filePath,
        int lineNum,
        string directive,
        string rawVal,
        List<CryptoFinding> findings)
    {
        // OpenSSH supports -alg1,alg2 (remove list), +alg (append), ^alg (prepend).
        // Ignore negated (-alg / -alg1,alg2) tokens so hardening exclusions do not trigger false positives.
        string[] listArgs = rawVal.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        var activeTokens = new List<string>();
        foreach (string listArg in listArgs)
        {
            if (listArg.StartsWith('-'))
            {
                continue;
            }

            foreach (string tok in listArg.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                if (tok.StartsWith('-'))
                {
                    continue;
                }
                string clean = tok.TrimStart('+', '^');
                if (clean.Length > 0)
                {
                    activeTokens.Add(clean);
                }
            }
        }

        if (activeTokens.Count == 0)
        {
            return;
        }

        if (directive.Equals("KexAlgorithms", StringComparison.OrdinalIgnoreCase))
        {
            var detectedHybrid = new List<string>();
            bool hasWeakSha1 = false;

            foreach (string alg in activeTokens)
            {
                foreach (string token in SshHybridKexTokens)
                {
                    if (alg.Equals(token, StringComparison.OrdinalIgnoreCase))
                    {
                        detectedHybrid.Add(token);
                    }
                }

                if (alg.Contains("group1-sha1", StringComparison.OrdinalIgnoreCase) ||
                    alg.Contains("group14-sha1", StringComparison.OrdinalIgnoreCase) ||
                    alg.Contains("diffie-hellman-group-exchange-sha1", StringComparison.OrdinalIgnoreCase))
                {
                    hasWeakSha1 = true;
                }
            }

            if (hasWeakSha1)
            {
                findings.Add(new CryptoFinding(
                    RuleId: "SHIELD-CFG-SSH-WEAK-KEX",
                    Title: "OpenSSH Config Allows Broken SHA-1 Key Exchange",
                    AssetKind: CryptoAssetKind.ProtocolConfig,
                    Algorithm: "SSH SHA-1 KEX",
                    QuantumRisk: QuantumRisk.BrokenClassical,
                    Severity: CryptoSeverity.Critical,
                    Priority: MigrationPriority.P0,
                    StandardsMapping: "NIST SP 800-131A Rev. 2 / OpenSSH 9.9+",
                    TargetPathOrEndpoint: filePath,
                    LineNumber: lineNum,
                    LogicalLocation: null,
                    CanonicalEvidence: "Directive=KexAlgorithms; Token=sha1-kex",
                    RecommendationId: "REC-P1-OPENSSH-HYBRID-KEX"));
            }

            if (detectedHybrid.Count > 0)
            {
                findings.Add(new CryptoFinding(
                    RuleId: "SHIELD-CFG-SSH-HYBRID-KEX",
                    Title: "OpenSSH Config Advertises Post-Quantum Hybrid Key Exchange",
                    AssetKind: CryptoAssetKind.ProtocolConfig,
                    Algorithm: string.Join(", ", detectedHybrid),
                    QuantumRisk: QuantumRisk.HybridPqc,
                    Severity: CryptoSeverity.Info,
                    Priority: MigrationPriority.Info,
                    StandardsMapping: "NIST FIPS 203 / OpenSSH 9.9+",
                    TargetPathOrEndpoint: filePath,
                    LineNumber: lineNum,
                    LogicalLocation: null,
                    CanonicalEvidence: $"Directive=KexAlgorithms; HybridPqc={string.Join(",", detectedHybrid)}",
                    RecommendationId: string.Empty));
            }
            else
            {
                findings.Add(new CryptoFinding(
                    RuleId: "SHIELD-CFG-SSH-CLASSICAL-KEX",
                    Title: "OpenSSH KexAlgorithms Lacks Post-Quantum Hybrid KEX",
                    AssetKind: CryptoAssetKind.ProtocolConfig,
                    Algorithm: "Classical SSH KEX",
                    QuantumRisk: QuantumRisk.QuantumVulnerable,
                    Severity: CryptoSeverity.High,
                    Priority: MigrationPriority.P1,
                    StandardsMapping: "NIST FIPS 203 (mlkem768x25519-sha256) / OpenSSH 9.9+",
                    TargetPathOrEndpoint: filePath,
                    LineNumber: lineNum,
                    LogicalLocation: null,
                    CanonicalEvidence: "Directive=KexAlgorithms; HybridPqc=Absent",
                    RecommendationId: "REC-P1-OPENSSH-HYBRID-KEX"));
            }
        }
        else if (directive.Equals("Ciphers", StringComparison.OrdinalIgnoreCase))
        {
            foreach (string alg in activeTokens)
            {
                if (alg.Contains("3des", StringComparison.OrdinalIgnoreCase) ||
                    alg.Contains("arcfour", StringComparison.OrdinalIgnoreCase) ||
                    alg.Contains("-cbc", StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new CryptoFinding(
                        RuleId: "SHIELD-CFG-SSH-WEAK-CIPHER",
                        Title: "OpenSSH Config Permits Legacy CBC / 3DES / RC4 Ciphers",
                        AssetKind: CryptoAssetKind.ProtocolConfig,
                        Algorithm: "SSH Legacy Cipher",
                        QuantumRisk: QuantumRisk.BrokenClassical,
                        Severity: CryptoSeverity.Critical,
                        Priority: MigrationPriority.P0,
                        StandardsMapping: "NIST SP 800-131A Rev. 2 / OpenSSH",
                        TargetPathOrEndpoint: filePath,
                        LineNumber: lineNum,
                        LogicalLocation: null,
                        CanonicalEvidence: "Directive=Ciphers; WeakCipher=Detected",
                        RecommendationId: "REC-P0-SSH-WEAK-CIPHER-MAC"));
                    break;
                }
            }
        }
        else if (directive.Equals("MACs", StringComparison.OrdinalIgnoreCase))
        {
            foreach (string alg in activeTokens)
            {
                if (alg.Contains("hmac-md5", StringComparison.OrdinalIgnoreCase) ||
                    alg.Contains("hmac-sha1", StringComparison.OrdinalIgnoreCase) ||
                    alg.Contains("umac-64", StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new CryptoFinding(
                        RuleId: "SHIELD-CFG-SSH-WEAK-MAC",
                        Title: "OpenSSH Config Permits Legacy MD5/SHA-1/UMAC-64 MACs",
                        AssetKind: CryptoAssetKind.ProtocolConfig,
                        Algorithm: "SSH Weak MAC",
                        QuantumRisk: QuantumRisk.BrokenClassical,
                        Severity: CryptoSeverity.Critical,
                        Priority: MigrationPriority.P0,
                        StandardsMapping: "NIST SP 800-131A Rev. 2",
                        TargetPathOrEndpoint: filePath,
                        LineNumber: lineNum,
                        LogicalLocation: null,
                        CanonicalEvidence: "Directive=MACs; WeakMac=Detected",
                        RecommendationId: "REC-P0-SSH-WEAK-CIPHER-MAC"));
                    break;
                }
            }
        }
        else if (directive.Equals("HostKeyAlgorithms", StringComparison.OrdinalIgnoreCase) ||
                 directive.Equals("PubkeyAcceptedAlgorithms", StringComparison.OrdinalIgnoreCase) ||
                 directive.Equals("PubkeyAcceptedKeyTypes", StringComparison.OrdinalIgnoreCase) ||
                 directive.Equals("CASignatureAlgorithms", StringComparison.OrdinalIgnoreCase))
        {
            foreach (string alg in activeTokens)
            {
                if (alg.Contains("ssh-dss", StringComparison.OrdinalIgnoreCase) ||
                    alg.StartsWith("ssh-rsa", StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new CryptoFinding(
                        RuleId: "SHIELD-CFG-SSH-LEGACY-SIG",
                        Title: "OpenSSH Config Permits Legacy ssh-rsa (SHA-1) or ssh-dss Host/User/CA Keys",
                        AssetKind: CryptoAssetKind.ProtocolConfig,
                        Algorithm: "ssh-rsa / ssh-dss",
                        QuantumRisk: QuantumRisk.BrokenClassical,
                        Severity: CryptoSeverity.High,
                        Priority: MigrationPriority.P0,
                        StandardsMapping: "RFC 8332 / OpenSSH 8.8+",
                        TargetPathOrEndpoint: filePath,
                        LineNumber: lineNum,
                        LogicalLocation: null,
                        CanonicalEvidence: $"Directive={directive}; LegacyKeyAlg=Detected",
                        RecommendationId: "REC-P0-PRIVATE-KEY-HYGIENE"));
                    break;
                }
            }
        }
    }

    private static void AnalyzeTlsDirective(
        string filePath,
        int lineNum,
        string stack,
        string directive,
        string rawVal,
        string defaultRecId,
        List<CryptoFinding> findings,
        List<PendingProtocolFinding> pendingProtocolFindings,
        ref bool hasHybridTlsGroupInFile)
    {
        string[] spaceTokens = rawVal.Split([' ', '\t', ',', '[', ']', '"', '\''], StringSplitOptions.RemoveEmptyEntries);

        bool hasLegacyProto = false;
        bool explicitlyMentionsAll = false;
        bool explicitlyExcludesTls12 = false;
        bool explicitlyMentionsTls12 = false;
        bool explicitlyMentionsTls13 = false;

        for (int t = 0; t < spaceTokens.Length; t++)
        {
            string tok = spaceTokens[t];
            if (tok.StartsWith('-') || tok.StartsWith("no-", StringComparison.OrdinalIgnoreCase))
            {
                if (tok.Equals("-TLSv1.2", StringComparison.OrdinalIgnoreCase) ||
                    tok.Equals("no-tlsv12", StringComparison.OrdinalIgnoreCase))
                {
                    explicitlyExcludesTls12 = true;
                }
                continue;
            }

            string clean = tok.TrimStart('+');
            if (clean.Equals("all", StringComparison.OrdinalIgnoreCase))
            {
                explicitlyMentionsAll = true;
            }
            if (clean.Equals("TLSv1.3", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("tls1.3", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("VersionTLS13", StringComparison.OrdinalIgnoreCase))
            {
                explicitlyMentionsTls13 = true;
            }
            if (clean.Equals("TLSv1.2", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("tls1.2", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("VersionTLS12", StringComparison.OrdinalIgnoreCase))
            {
                explicitlyMentionsTls12 = true;
            }

            if (clean.Equals("TLSv1.0", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("TLSv1.1", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("tls1.0", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("tls1.1", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("VersionTLS10", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("VersionTLS11", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("SSLv2", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("SSLv3", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("TLSv1", StringComparison.OrdinalIgnoreCase) ||
                clean.Equals("tls1", StringComparison.OrdinalIgnoreCase))
            {
                hasLegacyProto = true;
            }
        }

        if (hasLegacyProto)
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-CFG-TLS-LEGACY-PROTO",
                Title: $"{stack} Configuration Enables Deprecated SSL/TLS (< TLS 1.2)",
                AssetKind: CryptoAssetKind.ProtocolConfig,
                Algorithm: "SSLv3/TLS 1.0/TLS 1.1",
                QuantumRisk: QuantumRisk.BrokenClassical,
                Severity: CryptoSeverity.Critical,
                Priority: MigrationPriority.P0,
                StandardsMapping: "RFC 8996 / NIST SP 800-52 Rev. 2",
                TargetPathOrEndpoint: filePath,
                LineNumber: lineNum,
                LogicalLocation: null,
                CanonicalEvidence: $"Stack={stack}; Directive={directive}; LegacyProtocol=Enabled",
                RecommendationId: "REC-P0-TLS-LEGACY-PROTOCOLS"));
        }

        // Cipher suites: split on ':' / ',' / whitespace and ignore '!' and '-' OpenSSL exclusions.
        string[] cipherTokens = rawVal.Split([':', ',', ' ', '\t', '"', '\'', '[', ']'], StringSplitOptions.RemoveEmptyEntries);
        foreach (string cTok in cipherTokens)
        {
            if (cTok.StartsWith('!') || cTok.StartsWith('-'))
            {
                continue;
            }

            if (cTok.Contains("RC4", StringComparison.OrdinalIgnoreCase) ||
                cTok.Contains("3DES", StringComparison.OrdinalIgnoreCase) ||
                cTok.Contains("MD5", StringComparison.OrdinalIgnoreCase) ||
                cTok.Contains("EXP-", StringComparison.OrdinalIgnoreCase) ||
                cTok.Equals("EXPORT", StringComparison.OrdinalIgnoreCase) ||
                cTok.Equals("aNULL", StringComparison.OrdinalIgnoreCase) ||
                cTok.Equals("eNULL", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new CryptoFinding(
                    RuleId: "SHIELD-CFG-TLS-WEAK-CIPHER",
                    Title: $"{stack} Configuration Permits Broken TLS Cipher (RC4/3DES/MD5/EXPORT)",
                    AssetKind: CryptoAssetKind.ProtocolConfig,
                    Algorithm: "Weak TLS Cipher",
                    QuantumRisk: QuantumRisk.BrokenClassical,
                    Severity: CryptoSeverity.Critical,
                    Priority: MigrationPriority.P0,
                    StandardsMapping: "NIST SP 800-52 Rev. 2",
                    TargetPathOrEndpoint: filePath,
                    LineNumber: lineNum,
                    LogicalLocation: null,
                    CanonicalEvidence: $"Stack={stack}; Directive={directive}; WeakCipher=Detected",
                    RecommendationId: "REC-P0-BROKEN-HASH-CIPHER"));
                break;
            }
        }

        var foundGroups = new List<string>();
        foreach (string group in TlsHybridGroupTokens)
        {
            if (rawVal.Contains(group, StringComparison.OrdinalIgnoreCase))
            {
                foundGroups.Add(group);
            }
        }

        bool isGroupDirective =
            directive.Contains("curve", StringComparison.OrdinalIgnoreCase) ||
            directive.Contains("Groups", StringComparison.OrdinalIgnoreCase) ||
            ((directive.Equals("ssl_conf_command", StringComparison.OrdinalIgnoreCase) ||
              directive.Equals("SSLOpenSSLConfCmd", StringComparison.OrdinalIgnoreCase)) &&
             Regex.IsMatch(rawVal, @"^\s*(?:Groups|Curves)\b", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(50)));

        bool isProtocolDirective =
            directive.Contains("protocols", StringComparison.OrdinalIgnoreCase) ||
            directive.Equals("SSLProtocol", StringComparison.OrdinalIgnoreCase) ||
            directive.Equals("ssl-default-bind-options", StringComparison.OrdinalIgnoreCase) ||
            directive.Equals("MinProtocol", StringComparison.OrdinalIgnoreCase) ||
            directive.Equals("tlsMinVersion", StringComparison.OrdinalIgnoreCase) ||
            directive.Equals("minTlsVersion", StringComparison.OrdinalIgnoreCase) ||
            directive.Equals("minVersion", StringComparison.OrdinalIgnoreCase);

        if (foundGroups.Count > 0)
        {
            hasHybridTlsGroupInFile = true;
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-CFG-TLS-HYBRID-GROUP",
                Title: $"{stack} Configuration Enables Hybrid PQC Key Exchange Groups",
                AssetKind: CryptoAssetKind.ProtocolConfig,
                Algorithm: string.Join(", ", foundGroups),
                QuantumRisk: QuantumRisk.HybridPqc,
                Severity: CryptoSeverity.Info,
                Priority: MigrationPriority.Info,
                StandardsMapping: "NIST FIPS 203 / IETF TLS 1.3 Hybrid KEX",
                TargetPathOrEndpoint: filePath,
                LineNumber: lineNum,
                LogicalLocation: null,
                CanonicalEvidence: $"Stack={stack}; Directive={directive}; HybridGroups={string.Join(",", foundGroups)}",
                RecommendationId: string.Empty));
        }
        else if (isGroupDirective)
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-CFG-TLS-CLASSICAL",
                Title: $"{stack} TLS Group/Curve Config Uses Classical-Only Key Exchange",
                AssetKind: CryptoAssetKind.ProtocolConfig,
                Algorithm: "Classical TLS Curves/Groups",
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.High,
                Priority: MigrationPriority.P1,
                StandardsMapping: "NIST FIPS 203 (X25519MLKEM768) / OpenSSL 3.5+",
                TargetPathOrEndpoint: filePath,
                LineNumber: lineNum,
                LogicalLocation: null,
                CanonicalEvidence: $"Stack={stack}; Directive={directive}; HybridGroups=Absent",
                RecommendationId: defaultRecId));
        }
        else if (isProtocolDirective)
        {
            bool allowsTls13 = explicitlyMentionsTls13 || explicitlyMentionsAll ||
                               (directive.Equals("ssl-default-bind-options", StringComparison.OrdinalIgnoreCase) && !explicitlyMentionsTls12);
            bool tls13Only = (explicitlyMentionsTls13 && !explicitlyMentionsTls12 && !explicitlyMentionsAll) ||
                             (explicitlyMentionsAll && explicitlyExcludesTls12);

            var candidate = new CryptoFinding(
                RuleId: "SHIELD-CFG-TLS-CLASSICAL",
                Title: tls13Only
                    ? $"{stack} Config Pinning TLS 1.3 Without Explicit Hybrid PQC Group Directive"
                    : $"{stack} TLS Config Allows Classical TLS 1.2 / Lacks Explicit Hybrid PQC Groups",
                AssetKind: CryptoAssetKind.ProtocolConfig,
                Algorithm: tls13Only ? "TLS 1.3 (No Explicit PQC Group)" : "TLS 1.2/1.3 Classical",
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.High,
                Priority: MigrationPriority.P1,
                StandardsMapping: "NIST FIPS 203 (X25519MLKEM768) / OpenSSL 3.5+",
                TargetPathOrEndpoint: filePath,
                LineNumber: lineNum,
                LogicalLocation: null,
                CanonicalEvidence: $"Stack={stack}; Directive={directive}; HybridGroups=Absent",
                RecommendationId: defaultRecId);

            pendingProtocolFindings.Add(new PendingProtocolFinding(candidate, allowsTls13));
        }
    }

    private static void AnalyzeAppTlsLine(
        string filePath,
        int lineNum,
        string line,
        List<CryptoFinding> findings)
    {
        if (line.Contains("minVersion", StringComparison.OrdinalIgnoreCase) &&
            !line.Contains("tlsMinVersion", StringComparison.OrdinalIgnoreCase) &&
            !line.Contains("minTlsVersion", StringComparison.OrdinalIgnoreCase) &&
            !LooksLikeTlsValue(line))
        {
            return;
        }

        bool hasTls13 = line.Contains("Tls13", StringComparison.OrdinalIgnoreCase) ||
                        Regex.IsMatch(line, @"\bTLS\s*v?1\.3\b", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(50));

        bool hasTls12 = line.Contains("Tls12", StringComparison.OrdinalIgnoreCase) ||
                        Regex.IsMatch(line, @"\bTLS\s*v?1\.2\b", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(50));

        bool hasLegacy =
            line.Contains("Tls11", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("Tls10", StringComparison.OrdinalIgnoreCase) ||
            Regex.IsMatch(line, @"\b(?:Ssl2|Ssl3|SSLv2|SSLv3|TLS\s*v?1\.[01]|TLSv1(?!\.)|SslProtocols\.Tls(?!1[23])|SslProtocols\.Default)\b", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(50)) ||
            Regex.IsMatch(line, @"[""'](?:Tls|Default)[""'](?!\s*:)", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(50));

        if (hasLegacy)
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-CFG-DOTNET-LEGACY-TLS",
                Title: "Application Configuration Enables Deprecated SSL/TLS (< TLS 1.2)",
                AssetKind: CryptoAssetKind.ProtocolConfig,
                Algorithm: "Legacy SslProtocols",
                QuantumRisk: QuantumRisk.BrokenClassical,
                Severity: CryptoSeverity.Critical,
                Priority: MigrationPriority.P0,
                StandardsMapping: "RFC 8996 / .NET 10 Kestrel",
                TargetPathOrEndpoint: filePath,
                LineNumber: lineNum,
                LogicalLocation: null,
                CanonicalEvidence: "Stack=.NET Config; LegacySslProtocols=Detected",
                RecommendationId: "REC-P0-TLS-LEGACY-PROTOCOLS"));
        }
        else if (hasTls12 && !hasTls13)
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-CFG-DOTNET-TLS12",
                Title: "Application Configuration Pins Classical TLS 1.2 Instead of TLS 1.3",
                AssetKind: CryptoAssetKind.ProtocolConfig,
                Algorithm: "TLS 1.2",
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.High,
                Priority: MigrationPriority.P1,
                StandardsMapping: "NIST FIPS 203 / .NET 10 TLS 1.3",
                TargetPathOrEndpoint: filePath,
                LineNumber: lineNum,
                LogicalLocation: null,
                CanonicalEvidence: "Stack=.NET Config; PinnedProtocol=Tls12",
                RecommendationId: "REC-P1-DOTNET-TLS-KESTREL"));
        }

        if (line.Contains("CipherSuitesPolicy", StringComparison.OrdinalIgnoreCase))
        {
            if (line.Contains("RC4", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("3DES", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("_DES_", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("MD5", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new CryptoFinding(
                    RuleId: "SHIELD-CFG-TLS-WEAK-CIPHER",
                    Title: ".NET CipherSuitesPolicy Permits Weak Cipher Suite",
                    AssetKind: CryptoAssetKind.ProtocolConfig,
                    Algorithm: "Weak TLS Cipher",
                    QuantumRisk: QuantumRisk.BrokenClassical,
                    Severity: CryptoSeverity.Critical,
                    Priority: MigrationPriority.P0,
                    StandardsMapping: "NIST SP 800-52 Rev. 2",
                    TargetPathOrEndpoint: filePath,
                    LineNumber: lineNum,
                    LogicalLocation: null,
                    CanonicalEvidence: "Stack=.NET Config; WeakCipher=Detected",
                    RecommendationId: "REC-P0-BROKEN-HASH-CIPHER"));
            }
            else if (line.Contains("AES_128", StringComparison.OrdinalIgnoreCase) ||
                     line.Contains("AES128", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new CryptoFinding(
                    RuleId: "SHIELD-CFG-DOTNET-AES128",
                    Title: ".NET CipherSuitesPolicy Configures 128-bit Symmetric Cipher (CNSA 2.0 Margin)",
                    AssetKind: CryptoAssetKind.ProtocolConfig,
                    Algorithm: "AES-128",
                    QuantumRisk: QuantumRisk.QuantumVulnerable,
                    Severity: CryptoSeverity.Medium,
                    Priority: MigrationPriority.P2,
                    StandardsMapping: "NSA CNSA 2.0",
                    TargetPathOrEndpoint: filePath,
                    LineNumber: lineNum,
                    LogicalLocation: null,
                    CanonicalEvidence: "Stack=.NET Config; SymmetricMargin=AES-128",
                    RecommendationId: "REC-P2-QUANTUM-SYMMETRIC-MARGIN"));
            }
        }
    }

    private static string[] StripConfigComments(ReadOnlySpan<char> text, ConfigCommentStyle style)
    {
        var lines = new List<string>();
        var current = new StringBuilder();
        bool inBlock = false;
        char activeQuote = '\0';
        bool onlyWs = true;

        int i = 0;
        while (i < text.Length)
        {
            char c = text[i];

            if (c == '\r' || c == '\n')
            {
                lines.Add(current.ToString());
                current.Clear();
                activeQuote = '\0';
                onlyWs = true;
                if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                {
                    i += 2;
                }
                else
                {
                    i++;
                }
                continue;
            }

            if (inBlock)
            {
                if (style == ConfigCommentStyle.Xml && c == '-' && i + 2 < text.Length && text[i + 1] == '-' && text[i + 2] == '>')
                {
                    inBlock = false;
                    i += 3;
                    continue;
                }
                if (style == ConfigCommentStyle.Jsonc && c == '*' && i + 1 < text.Length && text[i + 1] == '/')
                {
                    inBlock = false;
                    i += 2;
                    continue;
                }
                i++;
                continue;
            }

            if (activeQuote != '\0')
            {
                current.Append(c);
                onlyWs = false;
                if (c == '\\' && i + 1 < text.Length)
                {
                    current.Append(text[i + 1]);
                    i += 2;
                    continue;
                }
                if (c == activeQuote)
                {
                    activeQuote = '\0';
                }
                i++;
                continue;
            }

            if (style == ConfigCommentStyle.Xml && c == '<' && i + 3 < text.Length && text[i + 1] == '!' && text[i + 2] == '-' && text[i + 3] == '-')
            {
                inBlock = true;
                i += 4;
                continue;
            }

            if (style == ConfigCommentStyle.Jsonc)
            {
                if (c == '/' && i + 1 < text.Length && text[i + 1] == '/')
                {
                    i = SkipToEol(text, i + 2);
                    continue;
                }
                if (c == '/' && i + 1 < text.Length && text[i + 1] == '*')
                {
                    inBlock = true;
                    i += 2;
                    continue;
                }
            }

            if (style is ConfigCommentStyle.Hash or ConfigCommentStyle.Ini)
            {
                if (c == '#' || (style == ConfigCommentStyle.Ini && c == ';'))
                {
                    i = SkipToEol(text, i + 1);
                    continue;
                }
            }

            // Also honor leading // comments in non-JSON config files if present at line start
            if (onlyWs && c == '/' && i + 1 < text.Length && text[i + 1] == '/')
            {
                i = SkipToEol(text, i + 2);
                continue;
            }

            if (c is '"' or '\'')
            {
                current.Append(c);
                activeQuote = c;
                onlyWs = false;
                i++;
                continue;
            }

            if (!char.IsWhiteSpace(c))
            {
                onlyWs = false;
            }

            current.Append(c);
            i++;
        }

        if (current.Length > 0)
        {
            lines.Add(current.ToString());
        }

        return lines.ToArray();
    }

    private static int SkipToEol(ReadOnlySpan<char> text, int idx)
    {
        while (idx < text.Length && text[idx] != '\n' && text[idx] != '\r')
        {
            idx++;
        }
        return idx;
    }

    private static Encoding DetectTextEncoding(ReadOnlySpan<byte> bytes, out int bomLength)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            bomLength = 3;
            return Encoding.UTF8;
        }
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            bomLength = 2;
            return Encoding.Unicode;
        }
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            bomLength = 2;
            return Encoding.BigEndianUnicode;
        }
        bomLength = 0;
        return Encoding.UTF8;
    }

    private static bool IsLikelyBinary(ReadOnlySpan<byte> bytes)
    {
        int checkLen = Math.Min(bytes.Length, 1024);
        for (int i = 0; i < checkLen; i++)
        {
            if (bytes[i] == 0)
            {
                return true;
            }
        }
        return false;
    }
}
