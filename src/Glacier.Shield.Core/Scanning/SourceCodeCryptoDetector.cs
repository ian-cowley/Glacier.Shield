namespace Glacier.Shield.Core.Scanning;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Glacier.Shield.Core.Models;

/// <summary>
/// Multi-language static cryptographic usage detector backed by compile-time
/// <see cref="GeneratedRegexAttribute"/> patterns with 100 ms ReDoS timeouts and
/// stateful per-language lexical comment/docstring/prose stripping.
/// Emits canonical rule vocabulary tokens only — never arbitrary matched literal strings.
/// </summary>
internal static partial class SourceCodeCryptoDetector
{
    private enum CommentStyle
    {
        None = 0,
        CStyle = 1,            // //, ///, /* ... */ (supports nested /* */ for Rust)
        Python = 2,            // #, standalone """...""" / '''...''' docstrings
        PowerShell = 3,        // #, <# ... #>
        Hash = 4,              // # (shell, ruby, yaml, toml, tf/hcl, requirements.txt)
        Sql = 5,               // --, /* ... */
        Lua = 6,               // --, --[[ ... ]]
        Xml = 7,               // <!-- ... -->
        Jsonc = 8              // //, /* ... */ (manifest JSONs)
    }

    private sealed record CryptoPatternRule(
        string RuleId,
        string Title,
        CryptoAssetKind AssetKind,
        string Algorithm,
        QuantumRisk QuantumRisk,
        CryptoSeverity Severity,
        MigrationPriority Priority,
        string StandardsMapping,
        string CanonicalEvidence,
        string RecommendationId,
        Func<Regex> PatternFactory);

    private static readonly HashSet<string> SupportedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".py", ".go", ".rs", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
        ".java", ".kt", ".kts", ".scala", ".swift", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
        ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1", ".psd1",
        ".sql", ".lua", ".rb", ".pl", ".pm", ".php",
        ".csproj", ".fsproj", ".vbproj", ".props", ".targets", ".xml",
        ".toml", ".mod", ".yaml", ".yml", ".tf", ".hcl"
    };

    private static readonly HashSet<string> ManifestFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Cargo.toml",
        "go.mod",
        "package.json",
        "composer.json",
        "requirements.txt",
        "pyproject.toml"
    };

    [GeneratedRegex(@"(?:\b(?:MD5\.Create|MD5\.HashData|hashlib\.md5|md5\.New|crypto/md5|EVP_md5|Digest::MD5|Md5::new)\b|\b(?:hashlib\.new|MessageDigest\.getInstance|createHash)\s*\(\s*['""]md5['""])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex BrokenMd5Regex();

    [GeneratedRegex(@"(?:\b(?:SHA1\.Create|SHA1\.HashData|hashlib\.sha1|sha1\.New|crypto/sha1|EVP_sha1|Digest::SHA1|Sha1::new)\b|\b(?:hashlib\.new|createHash)\s*\(\s*['""]sha-?1['""]|\bMessageDigest\.getInstance\s*\(\s*['""]SHA-?1['""])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex BrokenSha1Regex();

    [GeneratedRegex(@"(?:\b(?:DES\.Create|DES\.new|DES3\.new|TripleDES\.Create|TripleDESCryptoServiceProvider|DESCryptoServiceProvider|RC2\.Create|RC2CryptoServiceProvider|CipherMode\.ECB|EVP_des|EVP_rc4|EVP_rc2|RC4\.Create|ARC4\.Create|ARC4\.new|RC4_set_key)\b|(?:Cipher\.getInstance|createCipheriv|createCipher)\s*\(\s*['""](?:[^'""]*\/)?(?:DES(?:ede)?|3DES|RC2|RC4|ARC4|[^'""]*\/ECB\/[^'""]*)['""]|['""](?:RC4|ARC4|DES-CBC|DES-EDE3-CBC|AES-128-ECB|AES-256-ECB|aes128-cbc|aes256-cbc|3des-cbc)['""])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex BrokenCipherModeRegex();

    [GeneratedRegex(@"(?:\b(?:SslProtocols\.Tls(?:11)?(?!\d)|SslProtocols\.Ssl[23]|TLSv1\.[01](?!\d)|SSLv[23]|DangerousAcceptAnyServerCertificateValidator|InsecureSkipVerify\s*[:=]\s*true|insecureSkipVerify\s*[:=]\s*true|rejectUnauthorized\s*:\s*false|ssl_verify\s*=\s*False|verify_ssl\s*=\s*False|CERT_NONE)\b|(?:requests|httpx|urllib3|session|aiohttp)[^\n]*\bverify\s*=\s*False\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['""]?0['""]?)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex BrokenTlsOrCertBypassRegex();

    [GeneratedRegex(@"\b(?:RSAEncryptionPadding\.Pkcs1|rsa\.(?:Encrypt|Decrypt|Sign|Verify)PKCS1v15|padding\.PKCS1v15|PKCS1v15|RSA_PKCS1_PADDING|RSA\.Create\s*\(\s*(?:512|1024)\s*\)|RSACryptoServiceProvider\s*\(\s*(?:512|1024)\s*\)|rsa\.GenerateKey\s*\([^,]+,\s*(?:512|1024)\s*\)|RSA\.generate\s*\(\s*(?:512|1024)\s*\)|generate_private_key\s*\([^)]*key_size\s*=\s*(?:512|1024)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex BrokenRsaPkcs1Regex();

    [GeneratedRegex(@"\b(?:DSA\.Create|DSACryptoServiceProvider|crypto/dsa|DSA\.generate|dsa\.generate_private_key|EVP_PKEY_DSA)\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex BrokenDsaRegex();

    [GeneratedRegex(@"(?:\b(?:RSA\.Create|RSACryptoServiceProvider|rsa\.GenerateKey|crypto/rsa|EVP_PKEY_RSA|RSA\.generate)\b|['""](?:RS256|RS384|RS512|PS256|PS384|PS512)['""]|\bSecurityAlgorithms\.(?:Rsa|Rs|Ps)\w*(?:256|384|512)\b)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex QuantumVulnerableRsaRegex();

    [GeneratedRegex(@"(?:\b(?:ECDsa\.Create|ECDiffieHellman|ECDsaCng|ECDiffieHellmanCng|crypto/ecdsa|crypto/ecdh|crypto/ed25519|Ed25519|Ed448|X448)\b|(?<![A-Za-z0-9])(?:X25519|secp256r1|secp384r1|prime256v1)(?![A-Za-z0-9]|[:\-_\/]?MLKEM)|['""](?:ES256|ES384|ES512|EdDSA)['""])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex QuantumVulnerableEccRegex();

    [GeneratedRegex(@"\b(?:DiffieHellman\.Create|DiffieHellmanCng|createDiffieHellman|crypto/dh|EVP_PKEY_DH)\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex ClassicalDhRegex();

    [GeneratedRegex(@"\b(?:AES-?128|Aes128|TLS_AES_128_GCM_SHA256|aes128-gcm)\b|\bKeySize\s*=\s*128\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex Aes128MarginRegex();

    [GeneratedRegex(@"\b(?:MlKem(?:512|768|1024)|ML-KEM(?:-\d+)?|MlDsa(?:44|65|87)|ML-DSA(?:-\d+)?|SlhDsa|SLH-DSA|HybridKem|MlKem1024Hqc256|FrodoKem|Hqc(?:128|192|256)|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768Draft00|mlkem768x25519|mlkem1024nistp384|sntrup761x25519|crypto/mlkem|GlacierEnvelope|PqcClusterTransport|Glacier\.Codec|liboqs|pqcrypto)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex PqcOrHybridAdoptionRegex();

    [GeneratedRegex(@"https?://[^\s'""`<>)]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 50)]
    private static partial Regex UrlRegex();

    [GeneratedRegex(@"(?:""(?:[^""\\]|\\.)*""|'(?:[^'\\]|\\.)*')", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 50)]
    private static partial Regex QuotedStringRegex();

    [GeneratedRegex(@"\b(?:use|using|not|never|deprecated|disabled|avoid|replace|replaced|migrate|migrating|migration|support|supports|supported|instead|legacy|broken|weak|warning|error|failed|invalid|prohibited|forbidden|rejected|removed|todo|fixme)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 50)]
    private static partial Regex ProseHintWordRegex();

    [GeneratedRegex(@"^\s*(?:Console\.Write\w*|Debug\.Write\w*|Trace\.Write\w*|_?log(?:ger)?\.\w+|logging\.\w+|print(?:ln!)?|eprintln!|fmt\.Print\w*|echo\s|Write-(?:Host|Output|Warning|Error|Verbose|Debug)|throw\s+new\s+\w*(?:Exception|Error)|raise\s+\w*(?:Error|Exception))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 50)]
    private static partial Regex LogOrExceptionLineRegex();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 50)]
    private static partial Regex CollapseWhitespaceRegex();

    private static readonly CryptoPatternRule[] Rules =
    [
        new("SHIELD-SRC-PQC", "Source Code / Dependency Uses Post-Quantum or Hybrid PQC Primitives", CryptoAssetKind.Algorithm, "ML-KEM / ML-DSA / SLH-DSA / Hybrid PQC", QuantumRisk.HybridPqc, CryptoSeverity.Info, MigrationPriority.Info, "NIST FIPS 203 / 204 / 205", "Rule=PqcAdopted", string.Empty, PqcOrHybridAdoptionRegex),
        new("SHIELD-SRC-MD5", "Source Code Uses Broken MD5 Hash", CryptoAssetKind.Algorithm, "MD5", QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "NIST SP 800-131A Rev. 2", "Rule=BrokenHash; Alg=MD5", "REC-P0-BROKEN-HASH-CIPHER", BrokenMd5Regex),
        new("SHIELD-SRC-SHA1", "Source Code Uses Broken/Deprecated SHA-1 Hash", CryptoAssetKind.Algorithm, "SHA-1", QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "NIST SP 800-131A Rev. 2", "Rule=BrokenHash; Alg=SHA-1", "REC-P0-BROKEN-HASH-CIPHER", BrokenSha1Regex),
        new("SHIELD-SRC-WEAK-CIPHER", "Source Code Uses Broken Cipher or ECB Mode (DES/3DES/RC4/ECB)", CryptoAssetKind.Algorithm, "DES/3DES/RC4/ECB", QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "NIST SP 800-131A Rev. 2 / SP 800-38D", "Rule=WeakCipherOrMode; Alg=DES/3DES/RC4/ECB", "REC-P0-BROKEN-HASH-CIPHER", BrokenCipherModeRegex),
        new("SHIELD-SRC-TLS-BYPASS", "Source Code Uses Legacy TLS (< 1.2) or Disables Certificate Validation", CryptoAssetKind.ProtocolConfig, "LegacyTLS / CertValidationBypass", QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "RFC 8996 / NIST SP 800-52 Rev. 2", "Rule=LegacyTlsOrBypass", "REC-P0-TLS-LEGACY-PROTOCOLS", BrokenTlsOrCertBypassRegex),
        new("SHIELD-SRC-RSA-WEAK", "Source Code Uses Weak RSA (< 2048-bit) or PKCS#1 v1.5 Padding", CryptoAssetKind.Algorithm, "RSA < 2048 / PKCS#1 v1.5", QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "NIST SP 800-131A Rev. 2 / RFC 8017", "Rule=WeakRsaOrPkcs1", "REC-P0-BROKEN-HASH-CIPHER", BrokenRsaPkcs1Regex),
        new("SHIELD-SRC-DSA", "Source Code Uses Deprecated Classical DSA Signature Algorithm", CryptoAssetKind.Algorithm, "DSA", QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "NIST SP 800-131A Rev. 2 / FIPS 186-5", "Rule=BrokenAsymmetric; Alg=DSA", "REC-P0-BROKEN-HASH-CIPHER", BrokenDsaRegex),
        new("SHIELD-SRC-RSA", "Source Code Uses Quantum-Vulnerable RSA Asymmetric Cryptography", CryptoAssetKind.Algorithm, "RSA", QuantumRisk.QuantumVulnerable, CryptoSeverity.High, MigrationPriority.P1, "NIST FIPS 203/204 Migration Target", "Rule=ClassicalAsymmetric; Alg=RSA", "REC-P1-ASYMMETRIC-PQC-MIGRATION", QuantumVulnerableRsaRegex),
        new("SHIELD-SRC-ECC", "Source Code Uses Quantum-Vulnerable ECC (ECDSA/ECDH/X25519/Ed25519)", CryptoAssetKind.Algorithm, "ECC (ECDSA/ECDH/X25519/Ed25519)", QuantumRisk.QuantumVulnerable, CryptoSeverity.High, MigrationPriority.P1, "NIST FIPS 203/204 Migration Target", "Rule=ClassicalAsymmetric; Alg=ECC", "REC-P1-ASYMMETRIC-PQC-MIGRATION", QuantumVulnerableEccRegex),
        new("SHIELD-SRC-DSA-DH", "Source Code Uses Classical Diffie-Hellman Key Exchange", CryptoAssetKind.Algorithm, "Diffie-Hellman", QuantumRisk.QuantumVulnerable, CryptoSeverity.High, MigrationPriority.P1, "NIST FIPS 203 Migration Target", "Rule=ClassicalAsymmetric; Alg=DH", "REC-P1-ASYMMETRIC-PQC-MIGRATION", ClassicalDhRegex),
        new("SHIELD-SRC-AES128", "Source Code References 128-bit Symmetric Keying (Grover 64-bit Margin)", CryptoAssetKind.Algorithm, "AES-128", QuantumRisk.QuantumVulnerable, CryptoSeverity.Medium, MigrationPriority.P2, "NSA CNSA 2.0 (AES-256 Target)", "Rule=SymmetricMargin; Alg=AES-128", "REC-P2-QUANTUM-SYMMETRIC-MARGIN", Aes128MarginRegex)
    ];

    public static bool IsCandidateFile(string path)
    {
        string name = Path.GetFileName(path);
        string ext = Path.GetExtension(path);

        // Leave appsettings*.json / *.jsonc strictly to ConfigCryptoDetector to avoid duplicate/prose FPs.
        if (name.StartsWith("appsettings", StringComparison.OrdinalIgnoreCase) &&
            (ext.Equals(".json", StringComparison.OrdinalIgnoreCase) || ext.Equals(".jsonc", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        if (ManifestFileNames.Contains(name))
        {
            return true;
        }

        return SupportedExtensions.Contains(ext);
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

        int maxChars = encoding.GetMaxCharCount(payload.Length);
        char[] charBuf = ArrayPool<char>.Shared.Rent(Math.Max(1, maxChars));

        try
        {
            int charsDecoded = encoding.GetChars(payload, charBuf);
            ReadOnlySpan<char> decoded = charBuf.AsSpan(0, charsDecoded);
            CommentStyle style = GetCommentStyle(filePath);
            string[] lines = ExtractCommentStrippedLines(decoded, style, Path.GetExtension(filePath));

            var matchedPerLine = new HashSet<(int Line, string RuleId)>();

            for (int i = 0; i < lines.Length; i++)
            {
                int lineNum = i + 1;
                string line = lines[i];
                if (line.Length == 0 || line.Length > 16_384)
                {
                    if (line.Length > 16_384)
                    {
                        diagnostics.Add(new ScanDiagnostic("SkippedLongLine", filePath, $"Line {lineNum} exceeded 16,384 characters (minified line guard)."));
                    }
                    continue;
                }

                string evalLine = SanitizeNonCryptoProseAndUrls(line);
                if (string.IsNullOrWhiteSpace(evalLine))
                {
                    continue;
                }

                bool rsaWeakMatched = false;
                bool pqcHybridMatched = false;

                foreach (CryptoPatternRule rule in Rules)
                {
                    if (rule.RuleId == "SHIELD-SRC-RSA" && rsaWeakMatched)
                    {
                        continue;
                    }

                    try
                    {
                        if (rule.PatternFactory().IsMatch(evalLine))
                        {
                            if (rule.RuleId == "SHIELD-SRC-ECC" && pqcHybridMatched && IsOnlyHybridToken(evalLine))
                            {
                                continue;
                            }

                            if (rule.RuleId == "SHIELD-SRC-RSA-WEAK")
                            {
                                rsaWeakMatched = true;
                            }
                            else if (rule.RuleId == "SHIELD-SRC-PQC")
                            {
                                pqcHybridMatched = true;
                            }

                            matchedPerLine.Add((lineNum, rule.RuleId));
                            findings.Add(BuildFinding(rule, filePath, lineNum));
                        }
                    }
                    catch (RegexMatchTimeoutException)
                    {
                        diagnostics.Add(new ScanDiagnostic("RegexTimeout", filePath, $"Line {lineNum} timed out matching rule {rule.RuleId}."));
                        break;
                    }
                }
            }

            // Multi-line statement sliding window (up to 3 consecutive lines) for split calls like:
            //   MessageDigest.getInstance(\n "MD5") or RSA.Create(\n 1024)
            for (int i = 0; i + 1 < lines.Length; i++)
            {
                string l0 = lines[i];
                if (string.IsNullOrWhiteSpace(l0) || l0.Length > 4096)
                {
                    continue;
                }

                int maxSpan = Math.Min(3, lines.Length - i);
                var sb = new StringBuilder(l0);
                for (int span = 2; span <= maxSpan; span++)
                {
                    string next = lines[i + span - 1];
                    if (next.Length > 4096)
                    {
                        break;
                    }
                    sb.Append(' ').Append(next);
                    string joined = CollapseWhitespaceRegex().Replace(SanitizeNonCryptoProseAndUrls(sb.ToString()), " ");
                    if (joined.Length > 8192)
                    {
                        break;
                    }

                    int startLine = i + 1;
                    bool rsaWeakMatched = AlreadyMatchedInRange(matchedPerLine, i + 1, i + span, "SHIELD-SRC-RSA-WEAK");
                    bool pqcHybridMatched = AlreadyMatchedInRange(matchedPerLine, i + 1, i + span, "SHIELD-SRC-PQC");

                    foreach (CryptoPatternRule rule in Rules)
                    {
                        if (rule.RuleId == "SHIELD-SRC-RSA" && rsaWeakMatched)
                        {
                            continue;
                        }

                        if (AlreadyMatchedInRange(matchedPerLine, i + 1, i + span, rule.RuleId))
                        {
                            continue;
                        }

                        try
                        {
                            if (rule.PatternFactory().IsMatch(joined))
                            {
                                if (rule.RuleId == "SHIELD-SRC-ECC" && pqcHybridMatched && IsOnlyHybridToken(joined))
                                {
                                    continue;
                                }

                                if (rule.RuleId == "SHIELD-SRC-RSA-WEAK")
                                {
                                    rsaWeakMatched = true;
                                }
                                else if (rule.RuleId == "SHIELD-SRC-PQC")
                                {
                                    pqcHybridMatched = true;
                                }

                                matchedPerLine.Add((startLine, rule.RuleId));
                                findings.Add(BuildFinding(rule, filePath, startLine));
                            }
                        }
                        catch (RegexMatchTimeoutException)
                        {
                            break;
                        }
                    }
                }
            }
        }
        finally
        {
            ArrayPool<char>.Shared.Return(charBuf, clearArray: false);
        }
    }

    private static CryptoFinding BuildFinding(CryptoPatternRule rule, string filePath, int lineNum) =>
        new(
            RuleId: rule.RuleId,
            Title: rule.Title,
            AssetKind: rule.AssetKind,
            Algorithm: rule.Algorithm,
            QuantumRisk: rule.QuantumRisk,
            Severity: rule.Severity,
            Priority: rule.Priority,
            StandardsMapping: rule.StandardsMapping,
            TargetPathOrEndpoint: filePath,
            LineNumber: lineNum,
            LogicalLocation: null,
            CanonicalEvidence: rule.CanonicalEvidence,
            RecommendationId: rule.RecommendationId);

    private static bool AlreadyMatchedInRange(HashSet<(int Line, string RuleId)> matched, int startLine, int endLine, string ruleId)
    {
        for (int ln = startLine; ln <= endLine; ln++)
        {
            if (matched.Contains((ln, ruleId)))
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsOnlyHybridToken(string line)
    {
        // Avoid suppressing ECC if a separate standalone classical token (e.g. ECDsa.Create) also exists.
        return !line.Contains("ECDsa", StringComparison.Ordinal) &&
               !line.Contains("ECDiffieHellman", StringComparison.Ordinal) &&
               !line.Contains("Ed25519", StringComparison.Ordinal) &&
               !line.Contains("crypto/ec", StringComparison.Ordinal);
    }

    private static string SanitizeNonCryptoProseAndUrls(string line)
    {
        string cleaned = UrlRegex().Replace(line, " ");
        bool isLogOrThrow = LogOrExceptionLineRegex().IsMatch(cleaned);

        cleaned = QuotedStringRegex().Replace(cleaned, match =>
        {
            string literal = match.Value;
            if (isLogOrThrow)
            {
                // Preserve pure single-token algorithm literals only if not inside a sentence.
                return literal.Contains(' ') ? "\" \"" : literal;
            }

            if (literal.Contains(' ') && ProseHintWordRegex().IsMatch(literal))
            {
                return "\" \"";
            }

            return literal;
        });

        return cleaned;
    }

    private static Encoding DetectTextEncoding(ReadOnlySpan<byte> bytes, out int bomLength)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            bomLength = 3;
            return Encoding.UTF8;
        }
        if (bytes.Length >= 4 && bytes[0] == 0xFF && bytes[1] == 0xFE && bytes[2] == 0x00 && bytes[3] == 0x00)
        {
            bomLength = 4;
            return Encoding.UTF32;
        }
        if (bytes.Length >= 4 && bytes[0] == 0x00 && bytes[1] == 0x00 && bytes[2] == 0xFE && bytes[3] == 0xFF)
        {
            bomLength = 4;
            return new UTF32Encoding(bigEndian: true, byteOrderMark: false);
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

    private static CommentStyle GetCommentStyle(string filePath)
    {
        string name = Path.GetFileName(filePath);
        string ext = Path.GetExtension(filePath);

        if (name.Equals("package.json", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("composer.json", StringComparison.OrdinalIgnoreCase))
        {
            return CommentStyle.Jsonc;
        }

        if (name.Equals("requirements.txt", StringComparison.OrdinalIgnoreCase))
        {
            return CommentStyle.Hash;
        }

        return ext.ToLowerInvariant() switch
        {
            ".py" => CommentStyle.Python,
            ".ps1" or ".psm1" or ".psd1" => CommentStyle.PowerShell,
            ".sh" or ".bash" or ".zsh" or ".ksh" or ".rb" or ".pl" or ".pm" or ".yaml" or ".yml" or ".toml" or ".tf" or ".hcl" => CommentStyle.Hash,
            ".sql" => CommentStyle.Sql,
            ".lua" => CommentStyle.Lua,
            ".csproj" or ".fsproj" or ".vbproj" or ".props" or ".targets" or ".xml" => CommentStyle.Xml,
            ".mod" => CommentStyle.CStyle,
            _ => CommentStyle.CStyle
        };
    }

    private static string[] ExtractCommentStrippedLines(ReadOnlySpan<char> text, CommentStyle style, string ext)
    {
        bool singleQuoteIsString = ext.ToLowerInvariant() switch
        {
            ".js" or ".jsx" or ".mjs" or ".cjs" or ".ts" or ".tsx" or ".mts" or ".cts" or ".php" or ".py" or ".rb" or ".sh" or ".bash" or ".zsh" or ".ps1" or ".psm1" or ".psd1" or ".sql" or ".lua" or ".yaml" or ".yml" or ".toml" => true,
            _ => false
        };
        bool nestedBlockComments = ext.Equals(".rs", StringComparison.OrdinalIgnoreCase);
        bool csharpStyleStrings = ext.Equals(".cs", StringComparison.OrdinalIgnoreCase);
        bool backtickStrings = ext.ToLowerInvariant() is ".go" or ".js" or ".jsx" or ".mjs" or ".cjs" or ".ts" or ".tsx" or ".mts" or ".cts";
        bool hashAlsoAllowedInPhp = ext.Equals(".php", StringComparison.OrdinalIgnoreCase);

        var lines = new List<string>();
        var currentLine = new StringBuilder();

        int blockDepth = 0;
        bool inXmlComment = false;
        bool inPsBlockComment = false;
        bool inLuaBlockComment = false;
        bool inPyDocstringDouble = false;
        bool inPyDocstringSingle = false;

        char activeQuote = '\0';
        bool inVerbatimQuote = false;
        bool inBacktick = false;
        bool onlyWhitespaceOnLine = true;

        int i = 0;
        while (i < text.Length)
        {
            char c = text[i];

            // Normalize CRLF / LF / CR to exact line boundary
            if (c == '\r' || c == '\n')
            {
                lines.Add(currentLine.ToString());
                currentLine.Clear();
                onlyWhitespaceOnLine = true;

                // Single-line strings (not backtick/verbatim/docstring) reset at EOL
                if (!inVerbatimQuote && !inBacktick && !inPyDocstringDouble && !inPyDocstringSingle)
                {
                    activeQuote = '\0';
                }
                else
                {
                    currentLine.Append(' ');
                }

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

            // Inside active multi-line block comments / docstrings
            if (blockDepth > 0)
            {
                if (nestedBlockComments && c == '/' && i + 1 < text.Length && text[i + 1] == '*')
                {
                    blockDepth++;
                    i += 2;
                    continue;
                }
                if (c == '*' && i + 1 < text.Length && text[i + 1] == '/')
                {
                    blockDepth--;
                    i += 2;
                    continue;
                }
                i++;
                continue;
            }

            if (inXmlComment)
            {
                if (c == '-' && i + 2 < text.Length && text[i + 1] == '-' && text[i + 2] == '>')
                {
                    inXmlComment = false;
                    i += 3;
                    continue;
                }
                i++;
                continue;
            }

            if (inPsBlockComment)
            {
                if (c == '#' && i + 1 < text.Length && text[i + 1] == '>')
                {
                    inPsBlockComment = false;
                    i += 2;
                    continue;
                }
                i++;
                continue;
            }

            if (inLuaBlockComment)
            {
                if (c == ']' && i + 1 < text.Length && text[i + 1] == ']')
                {
                    inLuaBlockComment = false;
                    i += 2;
                    continue;
                }
                i++;
                continue;
            }

            if (inPyDocstringDouble)
            {
                if (c == '\\' && i + 1 < text.Length)
                {
                    i += 2;
                    continue;
                }
                if (c == '"' && i + 2 < text.Length && text[i + 1] == '"' && text[i + 2] == '"')
                {
                    inPyDocstringDouble = false;
                    i += 3;
                    continue;
                }
                i++;
                continue;
            }

            if (inPyDocstringSingle)
            {
                if (c == '\\' && i + 1 < text.Length)
                {
                    i += 2;
                    continue;
                }
                if (c == '\'' && i + 2 < text.Length && text[i + 1] == '\'' && text[i + 2] == '\'')
                {
                    inPyDocstringSingle = false;
                    i += 3;
                    continue;
                }
                i++;
                continue;
            }

            // Inside active string literal
            if (inBacktick)
            {
                currentLine.Append(c);
                onlyWhitespaceOnLine = false;
                if (c == '`')
                {
                    inBacktick = false;
                }
                else if (c == '\\' && !ext.Equals(".go", StringComparison.OrdinalIgnoreCase) && i + 1 < text.Length)
                {
                    currentLine.Append(text[i + 1]);
                    i += 2;
                    continue;
                }
                i++;
                continue;
            }

            if (activeQuote != '\0')
            {
                currentLine.Append(c);
                onlyWhitespaceOnLine = false;

                if (inVerbatimQuote)
                {
                    if (c == activeQuote)
                    {
                        if (i + 1 < text.Length && text[i + 1] == activeQuote)
                        {
                            currentLine.Append(text[i + 1]);
                            i += 2;
                            continue;
                        }
                        activeQuote = '\0';
                        inVerbatimQuote = false;
                    }
                    i++;
                    continue;
                }

                if (style == CommentStyle.Sql && activeQuote == '\'' && c == '\'' && i + 1 < text.Length && text[i + 1] == '\'')
                {
                    currentLine.Append('\'');
                    i += 2;
                    continue;
                }

                if (style == CommentStyle.PowerShell && activeQuote == '"' && c == '`' && i + 1 < text.Length)
                {
                    currentLine.Append(text[i + 1]);
                    i += 2;
                    continue;
                }

                if (c == '\\' && style != CommentStyle.Xml && !(style == CommentStyle.PowerShell && activeQuote == '\'') && i + 1 < text.Length)
                {
                    currentLine.Append(text[i + 1]);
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

            // Outside strings & comments: check comment openers first
            if (style is CommentStyle.CStyle or CommentStyle.Jsonc)
            {
                if (c == '/' && i + 1 < text.Length && text[i + 1] == '/')
                {
                    i = SkipToEndOfLine(text, i + 2);
                    continue;
                }
                if (c == '/' && i + 1 < text.Length && text[i + 1] == '*')
                {
                    blockDepth = 1;
                    i += 2;
                    continue;
                }
                if (hashAlsoAllowedInPhp && c == '#')
                {
                    i = SkipToEndOfLine(text, i + 1);
                    continue;
                }
            }
            else if (style == CommentStyle.Python)
            {
                if (c == '#')
                {
                    i = SkipToEndOfLine(text, i + 1);
                    continue;
                }
                if (onlyWhitespaceOnLine && c == '"' && i + 2 < text.Length && text[i + 1] == '"' && text[i + 2] == '"')
                {
                    inPyDocstringDouble = true;
                    i += 3;
                    continue;
                }
                if (onlyWhitespaceOnLine && c == '\'' && i + 2 < text.Length && text[i + 1] == '\'' && text[i + 2] == '\'')
                {
                    inPyDocstringSingle = true;
                    i += 3;
                    continue;
                }
            }
            else if (style == CommentStyle.PowerShell)
            {
                if (c == '<' && i + 1 < text.Length && text[i + 1] == '#')
                {
                    inPsBlockComment = true;
                    i += 2;
                    continue;
                }
                if (c == '#')
                {
                    i = SkipToEndOfLine(text, i + 1);
                    continue;
                }
            }
            else if (style == CommentStyle.Hash)
            {
                if (c == '#' && (onlyWhitespaceOnLine || (i > 0 && char.IsWhiteSpace(text[i - 1]))))
                {
                    i = SkipToEndOfLine(text, i + 1);
                    continue;
                }
            }
            else if (style == CommentStyle.Sql)
            {
                if (c == '-' && i + 1 < text.Length && text[i + 1] == '-')
                {
                    i = SkipToEndOfLine(text, i + 2);
                    continue;
                }
                if (c == '/' && i + 1 < text.Length && text[i + 1] == '*')
                {
                    blockDepth = 1;
                    i += 2;
                    continue;
                }
            }
            else if (style == CommentStyle.Lua)
            {
                if (c == '-' && i + 3 < text.Length && text[i + 1] == '-' && text[i + 2] == '[' && text[i + 3] == '[')
                {
                    inLuaBlockComment = true;
                    i += 4;
                    continue;
                }
                if (c == '-' && i + 1 < text.Length && text[i + 1] == '-')
                {
                    i = SkipToEndOfLine(text, i + 2);
                    continue;
                }
            }
            else if (style == CommentStyle.Xml)
            {
                if (c == '<' && i + 3 < text.Length && text[i + 1] == '!' && text[i + 2] == '-' && text[i + 3] == '-')
                {
                    inXmlComment = true;
                    i += 4;
                    continue;
                }
            }

            // Check string openers
            if (csharpStyleStrings && c == '@' && i + 1 < text.Length && text[i + 1] == '"')
            {
                currentLine.Append("@\"");
                activeQuote = '"';
                inVerbatimQuote = true;
                onlyWhitespaceOnLine = false;
                i += 2;
                continue;
            }

            if (backtickStrings && c == '`')
            {
                currentLine.Append(c);
                inBacktick = true;
                onlyWhitespaceOnLine = false;
                i++;
                continue;
            }

            if (c == '"')
            {
                currentLine.Append(c);
                activeQuote = '"';
                inVerbatimQuote = false;
                onlyWhitespaceOnLine = false;
                i++;
                continue;
            }

            if (c == '\'' && singleQuoteIsString)
            {
                currentLine.Append(c);
                activeQuote = '\'';
                inVerbatimQuote = false;
                onlyWhitespaceOnLine = false;
                i++;
                continue;
            }

            if (!char.IsWhiteSpace(c))
            {
                onlyWhitespaceOnLine = false;
            }

            currentLine.Append(c);
            i++;
        }

        if (currentLine.Length > 0 || (text.Length > 0 && (text[^1] == '\n' || text[^1] == '\r')))
        {
            if (currentLine.Length > 0)
            {
                lines.Add(currentLine.ToString());
            }
        }

        return lines.ToArray();
    }

    private static int SkipToEndOfLine(ReadOnlySpan<char> text, int index)
    {
        while (index < text.Length && text[index] != '\n' && text[index] != '\r')
        {
            index++;
        }
        return index;
    }
}
