namespace Glacier.Shield.Core.Scanning;

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Models;

/// <summary>
/// Strictly read-only metadata detector for X.509 certificates (PEM/DER), PKCS#12 keystores,
/// OpenSSH keys, PuTTY keys, and PKCS#8/PKCS#1 private keys. Zero private-key material is converted to
/// <see cref="string"/> or emitted into findings; all rented key buffers are scrubbed in <c>finally</c>.
/// </summary>
internal static class CertificateAndKeyDetector
{
    // NIST PQC OIDs (FIPS 203 / 204 / 205)
    private static readonly HashSet<string> PqcAlgorithmOids = new(StringComparer.Ordinal)
    {
        "2.16.840.1.101.3.4.3.17", // ML-DSA-44
        "2.16.840.1.101.3.4.3.18", // ML-DSA-65
        "2.16.840.1.101.3.4.3.19", // ML-DSA-87
        "2.16.840.1.101.3.4.4.1",  // ML-KEM-512
        "2.16.840.1.101.3.4.4.2",  // ML-KEM-768
        "2.16.840.1.101.3.4.4.3",  // ML-KEM-1024
        "2.16.840.1.101.3.4.3.20", // SLH-DSA-SHA2-128s
        "2.16.840.1.101.3.4.3.21", // SLH-DSA-SHA2-128f
        "2.16.840.1.101.3.4.3.22", // SLH-DSA-SHA2-192s
        "2.16.840.1.101.3.4.3.23", // SLH-DSA-SHA2-192f
        "2.16.840.1.101.3.4.3.24", // SLH-DSA-SHA2-256s
        "2.16.840.1.101.3.4.3.25"  // SLH-DSA-SHA2-256f
    };

    public static bool IsCandidateFile(string path)
    {
        string name = Path.GetFileName(path);
        string ext = Path.GetExtension(path);

        if (ext.Equals(".pem", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".crt", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".cer", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".der", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".key", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".pub", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".pfx", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".p12", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".ppk", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return name.Equals("authorized_keys", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("authorized_keys2", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("known_hosts", StringComparison.OrdinalIgnoreCase) ||
               name.StartsWith("id_rsa", StringComparison.OrdinalIgnoreCase) ||
               name.StartsWith("id_ecdsa", StringComparison.OrdinalIgnoreCase) ||
               name.StartsWith("id_ed25519", StringComparison.OrdinalIgnoreCase) ||
               name.StartsWith("id_dsa", StringComparison.OrdinalIgnoreCase);
    }

    public static void AnalyzeBytes(
        string filePath,
        ReadOnlySpan<byte> rawBytes,
        List<CryptoFinding> findings)
    {
        string ext = Path.GetExtension(filePath);
        if (ext.Equals(".pfx", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".p12", StringComparison.OrdinalIgnoreCase))
        {
            AnalyzePkcs12Metadata(filePath, rawBytes, findings);
            return;
        }

        if (ext.Equals(".ppk", StringComparison.OrdinalIgnoreCase))
        {
            AnalyzePuttyKeyHeader(filePath, rawBytes, findings);
            return;
        }

        if (ContainsAsciiMarker(rawBytes, "-----BEGIN "u8))
        {
            AnalyzePemBuffer(filePath, rawBytes, findings);
            return;
        }

        if (ext.Equals(".pub", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(filePath).Equals("authorized_keys", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(filePath).Equals("authorized_keys2", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(filePath).Equals("known_hosts", StringComparison.OrdinalIgnoreCase))
        {
            AnalyzeSshPublicKeyLines(filePath, rawBytes, findings);
            return;
        }

        if (ext.Equals(".cer", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".der", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".crt", StringComparison.OrdinalIgnoreCase))
        {
            TryAnalyzeDerCertificate(filePath, 1, rawBytes, findings);
        }
    }

    private static void AnalyzePkcs12Metadata(string filePath, ReadOnlySpan<byte> rawBytes, List<CryptoFinding> findings)
    {
        if (rawBytes.Length < 8 || rawBytes[0] != 0x30)
        {
            return;
        }

        // Validate real ASN.1 DER PFX structure (version == 3 + ContentInfo SEQUENCE) so text files starting with '0' (0x30) never false-positive.
        byte[]? rented = null;
        try
        {
            rented = ArrayPool<byte>.Shared.Rent(rawBytes.Length);
            rawBytes.CopyTo(rented);
            var reader = new AsnReader(rented.AsMemory(0, rawBytes.Length), AsnEncodingRules.DER);
            AsnReader pfx = reader.ReadSequence();
            if (!pfx.TryReadInt32(out int version) || version != 3)
            {
                return;
            }
            AsnReader authSafe = pfx.ReadSequence();
            _ = authSafe.ReadObjectIdentifier();
        }
        catch (AsnContentException)
        {
            return;
        }
        finally
        {
            if (rented != null)
            {
                CryptographicOperations.ZeroMemory(rented.AsSpan(0, rawBytes.Length));
                ArrayPool<byte>.Shared.Return(rented);
            }
        }

        // Presence metadata only — never attempts password guessing or decryption.
        findings.Add(new CryptoFinding(
            RuleId: "SHIELD-KEYSTORE-PKCS12",
            Title: "PKCS#12 (.pfx/.p12) Keystore Inventory (Metadata Presence Only)",
            AssetKind: CryptoAssetKind.Keystore,
            Algorithm: "PKCS#12 Keystore",
            QuantumRisk: QuantumRisk.QuantumVulnerable,
            Severity: CryptoSeverity.Medium,
            Priority: MigrationPriority.P1,
            StandardsMapping: "RFC 7292 / NIST FIPS 203-205",
            TargetPathOrEndpoint: filePath,
            LineNumber: 1,
            LogicalLocation: null,
            CanonicalEvidence: "Keystore=PKCS12; PasswordGuessing=Skipped",
            RecommendationId: "REC-P1-ASYMMETRIC-PQC-MIGRATION",
            IsPlaceholderOrTest: IsPlaceholderPath(filePath)));
    }

    private static void AnalyzePuttyKeyHeader(string filePath, ReadOnlySpan<byte> rawBytes, List<CryptoFinding> findings)
    {
        int headerLen = Math.Min(rawBytes.Length, 1024);
        string header = Encoding.ASCII.GetString(rawBytes.Slice(0, headerLen));
        if (!header.StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal))
        {
            return;
        }

        string algorithm = "unknown";
        bool? isEncrypted = null;

        string[] lines = header.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (string line in lines)
        {
            if (line.StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal))
            {
                int colon = line.IndexOf(':');
                if (colon > 0 && colon + 1 < line.Length)
                {
                    algorithm = line.Substring(colon + 1).Trim();
                }
            }
            else if (line.StartsWith("Encryption:", StringComparison.Ordinal))
            {
                string enc = line.Substring("Encryption:".Length).Trim();
                isEncrypted = !enc.Equals("none", StringComparison.OrdinalIgnoreCase);
                break;
            }
        }

        bool isDsa = algorithm.Equals("ssh-dss", StringComparison.OrdinalIgnoreCase);
        bool unencrypted = isEncrypted == false;
        QuantumRisk risk = isDsa ? QuantumRisk.BrokenClassical : QuantumRisk.QuantumVulnerable;
        CryptoSeverity sev = (unencrypted || isDsa) ? CryptoSeverity.Critical : CryptoSeverity.High;
        MigrationPriority prio = (unencrypted || isDsa) ? MigrationPriority.P0 : MigrationPriority.P1;
        string recId = (unencrypted || isDsa) ? "REC-P0-PRIVATE-KEY-HYGIENE" : "REC-P1-SSH-AUTH-KEYS";

        findings.Add(new CryptoFinding(
            RuleId: unencrypted ? "SHIELD-KEY-PUTTY-UNENCRYPTED" : "SHIELD-KEY-PUTTY",
            Title: unencrypted
                ? "Unencrypted PuTTY Private Key (.ppk) on Disk"
                : "Encrypted PuTTY Private Key (.ppk) Metadata",
            AssetKind: CryptoAssetKind.PrivateKeyMetadata,
            Algorithm: ShieldDeclarations.SanitizeUntrustedSingleLine(algorithm, 48),
            QuantumRisk: risk,
            Severity: sev,
            Priority: prio,
            StandardsMapping: "PuTTY Key Format / NIST FIPS 204 Migration Target",
            TargetPathOrEndpoint: filePath,
            LineNumber: 1,
            LogicalLocation: null,
            CanonicalEvidence: $"KeyFormat=PPK; Alg={ShieldDeclarations.SanitizeUntrustedSingleLine(algorithm, 32)}; Encrypted={isEncrypted?.ToString() ?? "unknown"}",
            RecommendationId: recId,
            IsEncrypted: isEncrypted,
            IsPlaceholderOrTest: IsPlaceholderPath(filePath)));
    }

    private static void AnalyzePemBuffer(string filePath, ReadOnlySpan<byte> rawBytes, List<CryptoFinding> findings)
    {
        int maxChars = Encoding.UTF8.GetMaxCharCount(rawBytes.Length);
        char[] charBuf = ArrayPool<char>.Shared.Rent(maxChars);
        int charsDecoded = 0;

        try
        {
            charsDecoded = Encoding.UTF8.GetChars(rawBytes, charBuf);
            ReadOnlySpan<char> fullSpan = charBuf.AsSpan(0, charsDecoded);
            ReadOnlySpan<char> remaining = fullSpan;
            int baseCharOffset = 0;
            bool isTestPath = IsPlaceholderPath(filePath);

            while (PemEncoding.TryFind(remaining, out PemFields fields))
            {
                int absStart = baseCharOffset + fields.Location.Start.Value;
                if (!IsPemStartCommentedOut(fullSpan, absStart))
                {
                    int headerLine = CountLinesUpTo(fullSpan.Slice(0, absStart));
                    ReadOnlySpan<char> label = remaining[fields.Label];
                    ReadOnlySpan<char> blockSpan = remaining[fields.Location];
                    ReadOnlySpan<char> b64Span = remaining[fields.Base64Data];

                    if (label.Equals("CERTIFICATE", StringComparison.Ordinal) ||
                        label.Equals("X509 CERTIFICATE", StringComparison.Ordinal))
                    {
                        DecodeAndInspectPemBlock(b64Span, fields.DecodedDataLength, der =>
                            TryAnalyzeDerCertificate(filePath, headerLine, der.Span, findings));
                    }
                    else if (label.Equals("OPENSSH PRIVATE KEY", StringComparison.Ordinal))
                    {
                        DecodeAndInspectPemBlock(b64Span, fields.DecodedDataLength, der =>
                            AnalyzeOpenSshPrivateKeyHeader(filePath, headerLine, der.Span, findings));
                    }
                    else if (label.Equals("ENCRYPTED PRIVATE KEY", StringComparison.Ordinal))
                    {
                        DecodeAndInspectPemBlock(b64Span, fields.DecodedDataLength, der =>
                            AnalyzeEncryptedPkcs8Header(filePath, headerLine, der, findings));
                    }
                    else if (label.Equals("PRIVATE KEY", StringComparison.Ordinal))
                    {
                        DecodeAndInspectPemBlock(b64Span, fields.DecodedDataLength, der =>
                            AnalyzeUnencryptedPkcs8Header(filePath, headerLine, der, findings));
                    }
                    else if (label.Equals("RSA PRIVATE KEY", StringComparison.Ordinal))
                    {
                        bool rfc1421Encrypted = blockSpan.Contains("Proc-Type:", StringComparison.OrdinalIgnoreCase) &&
                                                blockSpan.Contains("ENCRYPTED", StringComparison.OrdinalIgnoreCase);
                        if (rfc1421Encrypted)
                        {
                            if (IsValidBase64OrRfc1421Body(b64Span))
                            {
                                findings.Add(new CryptoFinding(
                                    RuleId: "SHIELD-KEY-PKCS1-RSA-ENC",
                                    Title: "Encrypted Legacy PKCS#1 RSA Private Key (Quantum-Vulnerable Asymmetric Key)",
                                    AssetKind: CryptoAssetKind.PrivateKeyMetadata,
                                    Algorithm: "RSA (Encrypted PKCS#1)",
                                    QuantumRisk: QuantumRisk.QuantumVulnerable,
                                    Severity: CryptoSeverity.High,
                                    Priority: MigrationPriority.P1,
                                    StandardsMapping: "NIST FIPS 203/204 Migration Target",
                                    TargetPathOrEndpoint: filePath,
                                    LineNumber: headerLine,
                                    LogicalLocation: null,
                                    CanonicalEvidence: "KeyFormat=PKCS1-RSA; Encrypted=true; LegacyProcType=true",
                                    RecommendationId: "REC-P1-ASYMMETRIC-PQC-MIGRATION",
                                    IsEncrypted: true,
                                    IsPlaceholderOrTest: isTestPath));
                            }
                        }
                        else
                        {
                            DecodeAndInspectPemBlock(b64Span, fields.DecodedDataLength, der =>
                                AnalyzePkcs1RsaPrivateKeyMetadata(filePath, headerLine, der, findings));
                        }
                    }
                    else if (label.Equals("EC PRIVATE KEY", StringComparison.Ordinal))
                    {
                        bool rfc1421Encrypted = blockSpan.Contains("Proc-Type:", StringComparison.OrdinalIgnoreCase) &&
                                                blockSpan.Contains("ENCRYPTED", StringComparison.OrdinalIgnoreCase);
                        if (rfc1421Encrypted)
                        {
                            if (IsValidBase64OrRfc1421Body(b64Span))
                            {
                                findings.Add(new CryptoFinding(
                                    RuleId: "SHIELD-KEY-SEC1-EC-ENC",
                                    Title: "Encrypted Classical EC Private Key (Quantum-Vulnerable)",
                                    AssetKind: CryptoAssetKind.PrivateKeyMetadata,
                                    Algorithm: "ECDSA/ECDH (SEC1)",
                                    QuantumRisk: QuantumRisk.QuantumVulnerable,
                                    Severity: CryptoSeverity.High,
                                    Priority: MigrationPriority.P1,
                                    StandardsMapping: "NIST FIPS 204 / RFC 5915",
                                    TargetPathOrEndpoint: filePath,
                                    LineNumber: headerLine,
                                    LogicalLocation: null,
                                    CanonicalEvidence: "KeyFormat=SEC1-EC; Encrypted=true",
                                    RecommendationId: "REC-P1-ASYMMETRIC-PQC-MIGRATION",
                                    IsEncrypted: true,
                                    IsPlaceholderOrTest: isTestPath));
                            }
                        }
                        else
                        {
                            DecodeAndInspectPemBlock(b64Span, fields.DecodedDataLength, der =>
                            {
                                if (IsValidDerSequence(der))
                                {
                                    findings.Add(new CryptoFinding(
                                        RuleId: "SHIELD-KEY-UNENCRYPTED-EC",
                                        Title: "Unencrypted Classical EC Private Key on Disk",
                                        AssetKind: CryptoAssetKind.PrivateKeyMetadata,
                                        Algorithm: "ECDSA/ECDH (SEC1)",
                                        QuantumRisk: QuantumRisk.QuantumVulnerable,
                                        Severity: CryptoSeverity.Critical,
                                        Priority: MigrationPriority.P0,
                                        StandardsMapping: "NIST FIPS 204 / RFC 5915",
                                        TargetPathOrEndpoint: filePath,
                                        LineNumber: headerLine,
                                        LogicalLocation: null,
                                        CanonicalEvidence: "KeyFormat=SEC1-EC; Encrypted=false",
                                        RecommendationId: "REC-P0-PRIVATE-KEY-HYGIENE",
                                        IsEncrypted: false,
                                        IsPlaceholderOrTest: isTestPath));
                                }
                            });
                        }
                    }
                    else if (label.Equals("DSA PRIVATE KEY", StringComparison.Ordinal))
                    {
                        bool rfc1421Encrypted = blockSpan.Contains("Proc-Type:", StringComparison.OrdinalIgnoreCase) &&
                                                blockSpan.Contains("ENCRYPTED", StringComparison.OrdinalIgnoreCase);
                        bool valid = rfc1421Encrypted
                            ? IsValidBase64OrRfc1421Body(b64Span)
                            : IsValidUnencryptedPemSequence(b64Span, fields.DecodedDataLength);

                        if (valid)
                        {
                            findings.Add(new CryptoFinding(
                                RuleId: "SHIELD-KEY-DSA-BROKEN",
                                Title: "Legacy DSA Private Key (Broken / Deprecated Asymmetric Key)",
                                AssetKind: CryptoAssetKind.PrivateKeyMetadata,
                                Algorithm: "DSA",
                                QuantumRisk: QuantumRisk.BrokenClassical,
                                Severity: CryptoSeverity.Critical,
                                Priority: MigrationPriority.P0,
                                StandardsMapping: "NIST SP 800-131A Rev. 2 / FIPS 186-5",
                                TargetPathOrEndpoint: filePath,
                                LineNumber: headerLine,
                                LogicalLocation: null,
                                CanonicalEvidence: $"KeyFormat=PKCS1-DSA; Encrypted={rfc1421Encrypted.ToString().ToLowerInvariant()}",
                                RecommendationId: "REC-P0-PRIVATE-KEY-HYGIENE",
                                IsEncrypted: rfc1421Encrypted,
                                IsPlaceholderOrTest: isTestPath));
                        }
                    }
                }

                int advance = fields.Location.End.Value;
                if (advance <= 0 || advance > remaining.Length)
                {
                    break;
                }

                baseCharOffset += advance;
                remaining = remaining.Slice(advance);
            }
        }
        finally
        {
            Array.Clear(charBuf, 0, charsDecoded);
            ArrayPool<char>.Shared.Return(charBuf);
        }
    }

    private static bool IsPemStartCommentedOut(ReadOnlySpan<char> fullSpan, int absStart)
    {
        int lineStart = absStart;
        while (lineStart > 0 && fullSpan[lineStart - 1] != '\n' && fullSpan[lineStart - 1] != '\r')
        {
            lineStart--;
        }

        ReadOnlySpan<char> prefix = fullSpan.Slice(lineStart, absStart - lineStart).TrimStart();
        return prefix.StartsWith('#') ||
               prefix.StartsWith("//", StringComparison.Ordinal) ||
               prefix.StartsWith("/*", StringComparison.Ordinal) ||
               prefix.StartsWith("<!--", StringComparison.Ordinal) ||
               prefix.StartsWith("--", StringComparison.Ordinal) ||
               prefix.StartsWith(';');
    }

    private static bool IsValidBase64OrRfc1421Body(ReadOnlySpan<char> span)
    {
        var sb = new StringBuilder();
        int i = 0;
        while (i < span.Length)
        {
            int nl = span.Slice(i).IndexOfAny('\r', '\n');
            ReadOnlySpan<char> line = nl >= 0 ? span.Slice(i, nl) : span.Slice(i);
            i = nl >= 0 ? i + nl + 1 : span.Length;

            ReadOnlySpan<char> trimmed = line.Trim();
            if (trimmed.IsEmpty ||
                trimmed.StartsWith("Proc-Type:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("DEK-Info:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            sb.Append(trimmed);
        }

        if (sb.Length < 4)
        {
            return false;
        }

        string b64 = sb.ToString();
        byte[] buf = ArrayPool<byte>.Shared.Rent((b64.Length * 3) / 4 + 4);
        int written = 0;
        try
        {
            return Convert.TryFromBase64String(b64, buf, out written) && written > 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buf.AsSpan(0, written));
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static bool IsValidUnencryptedPemSequence(ReadOnlySpan<char> base64Span, int decodedCapacity)
    {
        bool ok = false;
        DecodeAndInspectPemBlock(base64Span, decodedCapacity, der => ok = IsValidDerSequence(der));
        return ok;
    }

    private static bool IsValidDerSequence(ReadOnlyMemory<byte> der)
    {
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            _ = reader.ReadSequence();
            return true;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    private delegate void DerInspector(ReadOnlyMemory<byte> der);

    private static void DecodeAndInspectPemBlock(ReadOnlySpan<char> base64Span, int decodedCapacity, DerInspector inspector)
    {
        if (decodedCapacity <= 0 || decodedCapacity > 4 * 1024 * 1024)
        {
            return;
        }

        byte[] derBuf = ArrayPool<byte>.Shared.Rent(decodedCapacity);
        int bytesWritten = 0;
        try
        {
            if (Convert.TryFromBase64Chars(base64Span, derBuf, out bytesWritten))
            {
                inspector(derBuf.AsMemory(0, bytesWritten));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derBuf.AsSpan(0, Math.Max(bytesWritten, Math.Min(decodedCapacity, derBuf.Length))));
            ArrayPool<byte>.Shared.Return(derBuf);
        }
    }

    private static void TryAnalyzeDerCertificate(
        string filePath,
        int lineNumber,
        ReadOnlySpan<byte> der,
        List<CryptoFinding> findings)
    {
        try
        {
            using X509Certificate2 cert = X509CertificateLoader.LoadCertificate(der);
            InspectX509CertificateMetadata(filePath, lineNumber, cert, findings);
        }
        catch (CryptographicException)
        {
            // Ignore malformed cert blobs safely without aborting directory scan.
        }
    }

    internal static void InspectX509CertificateMetadata(
        string filePath,
        int lineNumber,
        X509Certificate2 cert,
        List<CryptoFinding> findings)
    {
        string sigOid = cert.SignatureAlgorithm.Value ?? string.Empty;
        string sigName = cert.SignatureAlgorithm.FriendlyName ?? sigOid;
        string pkOid = cert.PublicKey.Oid.Value ?? string.Empty;
        string subject = ShieldDeclarations.SanitizeUntrustedSingleLine(cert.Subject, 128);
        string thumbprint = cert.GetCertHashString(HashAlgorithmName.SHA256);

        bool isExpired = cert.NotAfter.ToUniversalTime() < DateTime.UtcNow;
        bool isPlaceholderOrTest = IsPlaceholderOrTestCertificate(filePath, cert.Subject, cert.Issuer);

        (string algDisplay, int? keyBits, QuantumRisk risk, CryptoSeverity severity, MigrationPriority priority, string recId) =
            ClassifyPublicKey(cert, pkOid, sigOid);

        if (sigName.Contains("SHA1", StringComparison.OrdinalIgnoreCase) ||
            sigName.Contains("MD5", StringComparison.OrdinalIgnoreCase) ||
            sigOid is "1.2.840.113549.1.1.4" or "1.2.840.113549.1.1.5" or "1.2.840.10040.4.3" or "1.2.840.10045.4.1")
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-CERT-WEAK-SIG",
                Title: "X.509 Certificate Uses Weak Signature Algorithm (MD5/SHA-1)",
                AssetKind: CryptoAssetKind.Certificate,
                Algorithm: sigName,
                QuantumRisk: QuantumRisk.BrokenClassical,
                Severity: CryptoSeverity.Critical,
                Priority: MigrationPriority.P0,
                StandardsMapping: "NIST SP 800-131A Rev. 2 / CA/B Forum Baseline",
                TargetPathOrEndpoint: filePath,
                LineNumber: lineNumber,
                LogicalLocation: null,
                CanonicalEvidence: $"CertSig={ShieldDeclarations.SanitizeUntrustedSingleLine(sigName, 64)}; Thumbprint={thumbprint[..16]}",
                RecommendationId: "REC-P0-BROKEN-HASH-CIPHER",
                KeySizeBits: keyBits,
                IsPlaceholderOrTest: isPlaceholderOrTest,
                IsExpired: isExpired));
        }

        string evidence = keyBits.HasValue
            ? $"CertPublicKey={algDisplay}; Bits={keyBits.Value}; Sig={ShieldDeclarations.SanitizeUntrustedSingleLine(sigName, 48)}; Subject={subject}"
            : $"CertPublicKey={algDisplay}; Sig={ShieldDeclarations.SanitizeUntrustedSingleLine(sigName, 48)}; Subject={subject}";

        findings.Add(new CryptoFinding(
            RuleId: risk == QuantumRisk.BrokenClassical
                ? "SHIELD-CERT-WEAK-KEY"
                : (risk is QuantumRisk.HybridPqc or QuantumRisk.QuantumSafe ? "SHIELD-CERT-PQC" : "SHIELD-CERT-CLASSICAL"),
            Title: risk switch
            {
                QuantumRisk.BrokenClassical => "X.509 Certificate Uses Weak Classical Public Key (< 2048-bit RSA or DSA)",
                QuantumRisk.QuantumSafe or QuantumRisk.HybridPqc => "X.509 Certificate Uses Post-Quantum Public Key",
                _ => "X.509 Certificate Uses Quantum-Vulnerable Classical Public Key"
            },
            AssetKind: CryptoAssetKind.Certificate,
            Algorithm: algDisplay,
            QuantumRisk: risk,
            Severity: severity,
            Priority: priority,
            StandardsMapping: risk is QuantumRisk.QuantumSafe or QuantumRisk.HybridPqc
                ? "NIST FIPS 204 / FIPS 205"
                : "NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) Migration Target",
            TargetPathOrEndpoint: filePath,
            LineNumber: lineNumber,
            LogicalLocation: null,
            CanonicalEvidence: evidence,
            RecommendationId: recId,
            KeySizeBits: keyBits,
            IsPlaceholderOrTest: isPlaceholderOrTest,
            IsExpired: isExpired));
    }

    private static (string Alg, int? Bits, QuantumRisk Risk, CryptoSeverity Severity, MigrationPriority Priority, string RecId) ClassifyPublicKey(
        X509Certificate2 cert,
        string pkOid,
        string sigOid)
    {
        if (PqcAlgorithmOids.Contains(pkOid) || PqcAlgorithmOids.Contains(sigOid))
        {
            return (cert.PublicKey.Oid.FriendlyName ?? pkOid, null, QuantumRisk.QuantumSafe, CryptoSeverity.Info, MigrationPriority.Info, string.Empty);
        }

        // RFC 8410 EdDSA / X25519 / X448 OIDs (GetECDsaPublicKey returns null in .NET)
        switch (pkOid)
        {
            case "1.3.101.112":
                return ("Ed25519", 256, QuantumRisk.QuantumVulnerable, CryptoSeverity.High, MigrationPriority.P1, "REC-P1-ASYMMETRIC-PQC-MIGRATION");
            case "1.3.101.113":
                return ("Ed448", 448, QuantumRisk.QuantumVulnerable, CryptoSeverity.High, MigrationPriority.P1, "REC-P1-ASYMMETRIC-PQC-MIGRATION");
            case "1.3.101.110":
                return ("X25519", 256, QuantumRisk.QuantumVulnerable, CryptoSeverity.High, MigrationPriority.P1, "REC-P1-ASYMMETRIC-PQC-MIGRATION");
            case "1.3.101.111":
                return ("X448", 448, QuantumRisk.QuantumVulnerable, CryptoSeverity.High, MigrationPriority.P1, "REC-P1-ASYMMETRIC-PQC-MIGRATION");
        }

        using RSA? rsa = cert.GetRSAPublicKey();
        if (rsa != null)
        {
            int bits = rsa.KeySize;
            return bits < 2048
                ? ($"RSA-{bits}", bits, QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "REC-P0-BROKEN-HASH-CIPHER")
                : ($"RSA-{bits}", bits, QuantumRisk.QuantumVulnerable, CryptoSeverity.High, MigrationPriority.P1, "REC-P1-ASYMMETRIC-PQC-MIGRATION");
        }

        using ECDsa? ecdsa = cert.GetECDsaPublicKey();
        if (ecdsa != null)
        {
            int bits = ecdsa.KeySize;
            return ($"ECDSA-P{bits}", bits, QuantumRisk.QuantumVulnerable, CryptoSeverity.High, MigrationPriority.P1, "REC-P1-ASYMMETRIC-PQC-MIGRATION");
        }

        using DSA? dsa = cert.GetDSAPublicKey();
        if (dsa != null)
        {
            int bits = dsa.KeySize;
            return ($"DSA-{bits}", bits, QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "REC-P0-PRIVATE-KEY-HYGIENE");
        }

        string friendly = cert.PublicKey.Oid.FriendlyName ?? pkOid;
        return (string.IsNullOrEmpty(friendly) ? "UnknownPublicKey" : friendly, null, QuantumRisk.Unknown, CryptoSeverity.Low, MigrationPriority.P2, "REC-P1-ASYMMETRIC-PQC-MIGRATION");
    }

    private static void AnalyzeOpenSshPrivateKeyHeader(
        string filePath,
        int headerLine,
        ReadOnlySpan<byte> decoded,
        List<CryptoFinding> findings)
    {
        ReadOnlySpan<byte> magic = "openssh-key-v1\0"u8;
        if (!decoded.StartsWith(magic))
        {
            return;
        }

        int offset = magic.Length;
        if (!TryReadSshStringAscii(decoded, ref offset, 64, out string cipherName) ||
            !TryReadSshStringAscii(decoded, ref offset, 64, out string kdfName) ||
            !TrySkipSshBytes(decoded, ref offset) ||
            offset + 4 > decoded.Length)
        {
            return;
        }

        uint numKeys = BinaryPrimitives.ReadUInt32BigEndian(decoded.Slice(offset, 4));
        offset += 4;
        if (numKeys == 0 || !TryReadSshBlobSlice(decoded, ref offset, out ReadOnlySpan<byte> pubKeyBlob))
        {
            return;
        }

        // Stop immediately after reading the public key header blob (never touch private key bytes).
        int pkOffset = 0;
        string keyType = TryReadSshStringAscii(pubKeyBlob, ref pkOffset, 64, out string kt) ? kt : "unknown";
        int? keyBits = EstimateSshPublicKeyBits(keyType, pubKeyBlob.Slice(pkOffset));
        bool isEncrypted = !string.Equals(cipherName, "none", StringComparison.Ordinal);
        bool isHardwareHandle = keyType.StartsWith("sk-", StringComparison.OrdinalIgnoreCase);

        (QuantumRisk risk, CryptoSeverity sev, MigrationPriority prio, string recId) = ClassifySshKeyType(keyType, keyBits);
        if (!isEncrypted && !isHardwareHandle && risk != QuantumRisk.BrokenClassical)
        {
            sev = CryptoSeverity.Critical;
            prio = MigrationPriority.P0;
            recId = "REC-P0-PRIVATE-KEY-HYGIENE";
        }

        string ruleId = isHardwareHandle
            ? "SHIELD-KEY-OPENSSH-SK"
            : (isEncrypted ? "SHIELD-KEY-OPENSSH" : "SHIELD-KEY-OPENSSH-UNENCRYPTED");
        string title = isHardwareHandle
            ? "OpenSSH Hardware-Backed FIDO2 Key Handle (Quantum-Vulnerable Classical Key)"
            : (isEncrypted
                ? "OpenSSH Private Key Metadata (Quantum-Vulnerable Classical Key)"
                : "Unencrypted OpenSSH Private Key on Disk");

        findings.Add(new CryptoFinding(
            RuleId: ruleId,
            Title: title,
            AssetKind: CryptoAssetKind.PrivateKeyMetadata,
            Algorithm: keyBits.HasValue ? $"{keyType} ({keyBits.Value}-bit)" : keyType,
            QuantumRisk: risk,
            Severity: sev,
            Priority: prio,
            StandardsMapping: "OpenSSH Key Format / NIST FIPS 204 Migration Target",
            TargetPathOrEndpoint: filePath,
            LineNumber: headerLine,
            LogicalLocation: null,
            CanonicalEvidence: $"KeyFormat=OpenSSH-v1; KeyType={ShieldDeclarations.SanitizeUntrustedSingleLine(keyType, 48)}; Encrypted={isEncrypted}; HardwareHandle={isHardwareHandle}; Kdf={ShieldDeclarations.SanitizeUntrustedSingleLine(kdfName, 32)}",
            RecommendationId: recId,
            KeySizeBits: keyBits,
            IsEncrypted: isEncrypted,
            IsPlaceholderOrTest: IsPlaceholderPath(filePath)));
    }

    private static void AnalyzeEncryptedPkcs8Header(
        string filePath,
        int headerLine,
        ReadOnlyMemory<byte> der,
        List<CryptoFinding> findings)
    {
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            AsnReader seq = reader.ReadSequence();
            AsnReader algSeq = seq.ReadSequence();
            string kdfOid = algSeq.ReadObjectIdentifier();

            bool weakPbe = kdfOid.StartsWith("1.2.840.113549.1.5.", StringComparison.Ordinal) &&
                           !kdfOid.Equals("1.2.840.113549.1.5.13", StringComparison.Ordinal); // 1.5.13 = PBES2

            if (!weakPbe && kdfOid.Equals("1.2.840.113549.1.5.13", StringComparison.Ordinal) && algSeq.HasData)
            {
                weakPbe = IsWeakPbes2Parameters(algSeq);
            }

            findings.Add(new CryptoFinding(
                RuleId: weakPbe ? "SHIELD-KEY-PKCS8-WEAK-PBE" : "SHIELD-KEY-PKCS8-ENCRYPTED",
                Title: weakPbe
                    ? "Encrypted PKCS#8 Private Key Uses Legacy PBES1 or Weak PBES2 Parameters (SHA-1/3DES/RC2)"
                    : "Encrypted PKCS#8 Private Key Metadata",
                AssetKind: CryptoAssetKind.PrivateKeyMetadata,
                Algorithm: weakPbe ? "PKCS#8 Weak PBE" : "PKCS#8 PBES2",
                QuantumRisk: weakPbe ? QuantumRisk.BrokenClassical : QuantumRisk.QuantumVulnerable,
                Severity: weakPbe ? CryptoSeverity.Critical : CryptoSeverity.Medium,
                Priority: weakPbe ? MigrationPriority.P0 : MigrationPriority.P1,
                StandardsMapping: "RFC 8018 / RFC 9106 (Argon2id)",
                TargetPathOrEndpoint: filePath,
                LineNumber: headerLine,
                LogicalLocation: null,
                CanonicalEvidence: $"KeyFormat=PKCS8-Encrypted; KdfOid={ShieldDeclarations.SanitizeUntrustedSingleLine(kdfOid, 48)}",
                RecommendationId: weakPbe ? "REC-P0-PRIVATE-KEY-HYGIENE" : "REC-P1-ASYMMETRIC-PQC-MIGRATION",
                IsEncrypted: true,
                IsPlaceholderOrTest: IsPlaceholderPath(filePath)));
        }
        catch (AsnContentException)
        {
        }
    }

    private static bool IsWeakPbes2Parameters(AsnReader algSeq)
    {
        try
        {
            AsnReader pbes2Params = algSeq.ReadSequence();
            AsnReader kdfSeq = pbes2Params.ReadSequence();
            string kdfAlg = kdfSeq.ReadObjectIdentifier();
            if (kdfAlg.Equals("1.2.840.113549.1.5.12", StringComparison.Ordinal) && kdfSeq.HasData)
            {
                AsnReader pbkdf2Params = kdfSeq.ReadSequence();
                _ = pbkdf2Params.ReadOctetString(); // salt
                _ = pbkdf2Params.ReadInteger();     // iterationCount
                if (pbkdf2Params.HasData && pbkdf2Params.PeekTag() == Asn1Tag.Integer)
                {
                    _ = pbkdf2Params.ReadInteger(); // optional keyLength
                }
                if (pbkdf2Params.HasData && pbkdf2Params.PeekTag() == Asn1Tag.Sequence)
                {
                    AsnReader prfSeq = pbkdf2Params.ReadSequence();
                    string prfOid = prfSeq.ReadObjectIdentifier();
                    if (prfOid.Equals("1.2.840.113549.2.7", StringComparison.Ordinal)) // hmacWithSHA1
                    {
                        return true;
                    }
                }
            }

            if (pbes2Params.HasData)
            {
                AsnReader encSeq = pbes2Params.ReadSequence();
                string encOid = encSeq.ReadObjectIdentifier();
                if (encOid is "1.2.840.113549.3.7" or "1.2.840.113549.3.2" or "1.3.14.3.2.7") // 3DES, RC2, DES
                {
                    return true;
                }
            }
        }
        catch (AsnContentException)
        {
        }

        return false;
    }

    private static void AnalyzeUnencryptedPkcs8Header(
        string filePath,
        int headerLine,
        ReadOnlyMemory<byte> der,
        List<CryptoFinding> findings)
    {
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            AsnReader seq = reader.ReadSequence();
            _ = seq.ReadInteger(); // version
            AsnReader algSeq = seq.ReadSequence();
            string algOid = algSeq.ReadObjectIdentifier();

            bool isPqc = PqcAlgorithmOids.Contains(algOid);
            int? keyBits = null;
            string algName = algOid switch
            {
                "1.2.840.113549.1.1.1" => "RSA",
                "1.2.840.10045.2.1" => "ECDSA/ECDH",
                "1.3.101.112" => "Ed25519",
                "1.3.101.113" => "Ed448",
                "1.3.101.110" => "X25519",
                "1.3.101.111" => "X448",
                "1.2.840.10040.4.1" => "DSA",
                _ => isPqc ? $"PQC-OID({algOid})" : algOid
            };

            if (algOid == "1.2.840.113549.1.1.1" && seq.HasData)
            {
                try
                {
                    ReadOnlyMemory<byte> innerPkcs1 = seq.ReadOctetString();
                    var innerReader = new AsnReader(innerPkcs1, AsnEncodingRules.DER);
                    AsnReader rsaSeq = innerReader.ReadSequence();
                    _ = rsaSeq.ReadInteger(); // version
                    ReadOnlySpan<byte> modulus = rsaSeq.ReadIntegerBytes().Span;
                    keyBits = ComputePositiveBigEndianBitLength(modulus);
                    algName = $"RSA-{keyBits.Value}";
                }
                catch (AsnContentException)
                {
                }
            }

            QuantumRisk risk = isPqc
                ? QuantumRisk.QuantumSafe
                : ((algOid == "1.2.840.10040.4.1" || keyBits is < 2048) ? QuantumRisk.BrokenClassical : QuantumRisk.QuantumVulnerable);

            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-KEY-UNENCRYPTED-PKCS8",
                Title: "Unencrypted PKCS#8 Private Key on Disk",
                AssetKind: CryptoAssetKind.PrivateKeyMetadata,
                Algorithm: algName,
                QuantumRisk: risk,
                Severity: CryptoSeverity.Critical,
                Priority: MigrationPriority.P0,
                StandardsMapping: "RFC 5958 / RFC 9106",
                TargetPathOrEndpoint: filePath,
                LineNumber: headerLine,
                LogicalLocation: null,
                CanonicalEvidence: keyBits.HasValue
                    ? $"KeyFormat=PKCS8; Encrypted=false; Bits={keyBits.Value}; AlgOid={ShieldDeclarations.SanitizeUntrustedSingleLine(algOid, 48)}"
                    : $"KeyFormat=PKCS8; Encrypted=false; AlgOid={ShieldDeclarations.SanitizeUntrustedSingleLine(algOid, 48)}",
                RecommendationId: "REC-P0-PRIVATE-KEY-HYGIENE",
                KeySizeBits: keyBits,
                IsEncrypted: false,
                IsPlaceholderOrTest: IsPlaceholderPath(filePath)));
        }
        catch (AsnContentException)
        {
        }
    }

    private static void AnalyzePkcs1RsaPrivateKeyMetadata(
        string filePath,
        int headerLine,
        ReadOnlyMemory<byte> der,
        List<CryptoFinding> findings)
    {
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            AsnReader seq = reader.ReadSequence();
            _ = seq.ReadInteger(); // version
            ReadOnlySpan<byte> modulus = seq.ReadIntegerBytes().Span;
            int bits = ComputePositiveBigEndianBitLength(modulus);

            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-KEY-UNENCRYPTED-RSA",
                Title: "Unencrypted PKCS#1 RSA Private Key on Disk",
                AssetKind: CryptoAssetKind.PrivateKeyMetadata,
                Algorithm: $"RSA-{bits}",
                QuantumRisk: bits < 2048 ? QuantumRisk.BrokenClassical : QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.Critical,
                Priority: MigrationPriority.P0,
                StandardsMapping: "RFC 8017 / NIST FIPS 203-204 Migration Target",
                TargetPathOrEndpoint: filePath,
                LineNumber: headerLine,
                LogicalLocation: null,
                CanonicalEvidence: $"KeyFormat=PKCS1-RSA; Bits={bits}; Encrypted=false",
                RecommendationId: "REC-P0-PRIVATE-KEY-HYGIENE",
                KeySizeBits: bits,
                IsEncrypted: false,
                IsPlaceholderOrTest: IsPlaceholderPath(filePath)));
        }
        catch (AsnContentException)
        {
        }
    }

    private static void AnalyzeSshPublicKeyLines(
        string filePath,
        ReadOnlySpan<byte> rawBytes,
        List<CryptoFinding> findings)
    {
        int maxChars = Encoding.UTF8.GetMaxCharCount(rawBytes.Length);
        char[] charBuf = ArrayPool<char>.Shared.Rent(maxChars);
        int charsDecoded = 0;
        bool isTestPath = IsPlaceholderPath(filePath);
        bool isAuthorizedKeys = Path.GetFileName(filePath).StartsWith("authorized_keys", StringComparison.OrdinalIgnoreCase);

        try
        {
            charsDecoded = Encoding.UTF8.GetChars(rawBytes, charBuf);
            ReadOnlySpan<char> span = charBuf.AsSpan(0, charsDecoded);
            int lineNum = 0;

            while (!span.IsEmpty)
            {
                lineNum++;
                int nl = span.IndexOfAny('\r', '\n');
                ReadOnlySpan<char> line = nl >= 0 ? span.Slice(0, nl) : span;
                if (nl >= 0)
                {
                    int advance = (span[nl] == '\r' && nl + 1 < span.Length && span[nl + 1] == '\n') ? nl + 2 : nl + 1;
                    span = span.Slice(advance);
                }
                else
                {
                    span = ReadOnlySpan<char>.Empty;
                }

                line = line.Trim();
                if (line.IsEmpty || line[0] == '#')
                {
                    continue;
                }

                // Skip revoked keys in known_hosts (@revoked markers explicitly block deprecated keys)
                if (line.StartsWith("@revoked", StringComparison.OrdinalIgnoreCase) &&
                    (line.Length == 8 || line[8] is ' ' or '\t'))
                {
                    continue;
                }

                ReadOnlySpan<char> searchSpan = line;
                if (line.StartsWith("@cert-authority", StringComparison.OrdinalIgnoreCase) &&
                    line.Length > 15 && (line[15] is ' ' or '\t'))
                {
                    searchSpan = line.Slice(15).TrimStart();
                    int hostEnd = searchSpan.IndexOfAny(' ', '\t');
                    if (hostEnd < 0)
                    {
                        continue;
                    }
                    searchSpan = searchSpan.Slice(hostEnd).TrimStart();
                }

                int tokStart = FindSshKeyTypeToken(searchSpan, isAuthorizedKeys, out int tokLen);
                if (tokStart < 0)
                {
                    continue;
                }

                ReadOnlySpan<char> keyTypeSpan = searchSpan.Slice(tokStart, tokLen);
                string keyType = new string(keyTypeSpan);
                ReadOnlySpan<char> afterType = searchSpan.Slice(tokStart + tokLen).TrimStart();
                int nextSpace = afterType.IndexOfAny(' ', '\t');
                ReadOnlySpan<char> b64Blob = nextSpace >= 0 ? afterType.Slice(0, nextSpace) : afterType;

                if (b64Blob.IsEmpty || b64Blob.Length > 16_384)
                {
                    continue;
                }

                int? keyBits = null;
                bool validSshKeyBlob = false;
                byte[] decoded = ArrayPool<byte>.Shared.Rent((b64Blob.Length * 3) / 4 + 4);
                try
                {
                    if (Convert.TryFromBase64Chars(b64Blob, decoded, out int written))
                    {
                        int off = 0;
                        if (TryReadSshStringAscii(decoded.AsSpan(0, written), ref off, 64, out string innerType) &&
                            innerType.Equals(keyType, StringComparison.Ordinal))
                        {
                            validSshKeyBlob = true;
                            keyBits = EstimateSshPublicKeyBits(innerType, decoded.AsSpan(off, written - off));
                        }
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(decoded);
                }

                if (!validSshKeyBlob)
                {
                    continue;
                }

                (QuantumRisk risk, CryptoSeverity sev, MigrationPriority prio, string recId) = ClassifySshKeyType(keyType, keyBits);
                findings.Add(new CryptoFinding(
                    RuleId: risk == QuantumRisk.BrokenClassical ? "SHIELD-SSHPUB-BROKEN" : "SHIELD-SSHPUB-CLASSICAL",
                    Title: risk == QuantumRisk.BrokenClassical
                        ? "SSH Public Key Uses Deprecated/Weak Classical Algorithm"
                        : "SSH Public Key Uses Quantum-Vulnerable Classical Algorithm",
                    AssetKind: CryptoAssetKind.PublicKey,
                    Algorithm: keyBits.HasValue ? $"{keyType} ({keyBits.Value}-bit)" : keyType,
                    QuantumRisk: risk,
                    Severity: sev,
                    Priority: prio,
                    StandardsMapping: "OpenSSH Public Key / NIST FIPS 204 Migration Target",
                    TargetPathOrEndpoint: filePath,
                    LineNumber: lineNum,
                    LogicalLocation: null,
                    CanonicalEvidence: keyBits.HasValue
                        ? $"KeyType={keyType}; Bits={keyBits.Value}"
                        : $"KeyType={keyType}",
                    RecommendationId: recId,
                    KeySizeBits: keyBits,
                    IsPlaceholderOrTest: isTestPath));
            }
        }
        finally
        {
            Array.Clear(charBuf, 0, charsDecoded);
            ArrayPool<char>.Shared.Return(charBuf);
        }
    }

    private static (QuantumRisk Risk, CryptoSeverity Severity, MigrationPriority Priority, string RecId) ClassifySshKeyType(
        string keyType,
        int? keyBits)
    {
        if (keyType.Equals("ssh-dss", StringComparison.OrdinalIgnoreCase))
        {
            return (QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "REC-P0-PRIVATE-KEY-HYGIENE");
        }

        if ((keyType.Equals("ssh-rsa", StringComparison.OrdinalIgnoreCase) ||
             keyType.Equals("ssh-rsa-cert-v01@openssh.com", StringComparison.OrdinalIgnoreCase)) &&
            keyBits is < 2048)
        {
            return (QuantumRisk.BrokenClassical, CryptoSeverity.Critical, MigrationPriority.P0, "REC-P0-BROKEN-HASH-CIPHER");
        }

        return (QuantumRisk.QuantumVulnerable, CryptoSeverity.Medium, MigrationPriority.P1, "REC-P1-SSH-AUTH-KEYS");
    }

    private static int FindSshKeyTypeToken(ReadOnlySpan<char> line, bool isAuthorizedKeys, out int tokenLen)
    {
        int idx = 0;
        while (idx < line.Length)
        {
            while (idx < line.Length && (line[idx] == ' ' || line[idx] == '\t')) idx++;
            if (idx >= line.Length) break;

            int start = idx;
            bool inQuotes = false;
            while (idx < line.Length)
            {
                char c = line[idx];
                if (c == '\\' && inQuotes && idx + 1 < line.Length)
                {
                    idx += 2;
                    continue;
                }
                if (c == '"')
                {
                    inQuotes = !inQuotes;
                    idx++;
                    continue;
                }
                if (!inQuotes && (c == ' ' || c == '\t'))
                {
                    break;
                }
                idx++;
            }

            ReadOnlySpan<char> tok = line.Slice(start, idx - start);
            if (!isAuthorizedKeys || !tok.Contains('"'))
            {
                if (tok.StartsWith("ssh-", StringComparison.Ordinal) ||
                    tok.StartsWith("ecdsa-sha2-", StringComparison.Ordinal) ||
                    tok.StartsWith("sk-ssh-", StringComparison.Ordinal) ||
                    tok.StartsWith("sk-ecdsa-sha2-", StringComparison.Ordinal))
                {
                    tokenLen = tok.Length;
                    return start;
                }
            }
        }

        tokenLen = 0;
        return -1;
    }

    private static int? EstimateSshPublicKeyBits(string keyType, ReadOnlySpan<byte> rest)
    {
        if (keyType.StartsWith("ssh-ed25519", StringComparison.Ordinal) || keyType.StartsWith("sk-ssh-ed25519", StringComparison.Ordinal))
        {
            return 256;
        }
        if (keyType.Contains("nistp256", StringComparison.Ordinal)) return 256;
        if (keyType.Contains("nistp384", StringComparison.Ordinal)) return 384;
        if (keyType.Contains("nistp521", StringComparison.Ordinal)) return 521;

        if (keyType.Equals("ssh-rsa", StringComparison.Ordinal))
        {
            int off = 0;
            if (TrySkipSshBytes(rest, ref off) && TryReadSshBlobSlice(rest, ref off, out ReadOnlySpan<byte> modulus))
            {
                return ComputePositiveBigEndianBitLength(modulus);
            }
        }

        return null;
    }

    private static bool IsPlaceholderOrTestCertificate(string filePath, string subject, string issuer)
    {
        if (IsPlaceholderPath(filePath))
        {
            return true;
        }

        return ContainsPlaceholderIndicator(subject) || ContainsPlaceholderIndicator(issuer);
    }

    private static bool ContainsPlaceholderIndicator(string dn) =>
        dn.Contains("CN=localhost", StringComparison.OrdinalIgnoreCase) ||
        dn.Contains("example.com", StringComparison.OrdinalIgnoreCase) ||
        dn.Contains("example.org", StringComparison.OrdinalIgnoreCase) ||
        dn.Contains("example.net", StringComparison.OrdinalIgnoreCase) ||
        dn.Contains(".local", StringComparison.OrdinalIgnoreCase) ||
        dn.Contains(".test", StringComparison.OrdinalIgnoreCase) ||
        dn.Contains("ssl-cert-snakeoil", StringComparison.OrdinalIgnoreCase) ||
        dn.Contains("Internet Widgits", StringComparison.OrdinalIgnoreCase);

    private static bool IsPlaceholderPath(string filePath)
    {
        string norm = filePath.Replace('\\', '/');
        return norm.Contains("/tests/", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains("/test/", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains("/testdata/", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains("/fixtures/", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains("/examples/", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains("/samples/", StringComparison.OrdinalIgnoreCase);
    }

    private static int ComputePositiveBigEndianBitLength(ReadOnlySpan<byte> bytes)
    {
        int i = 0;
        while (i < bytes.Length && bytes[i] == 0) i++;
        if (i >= bytes.Length) return 0;

        byte first = bytes[i];
        int topBits = 8 - System.Numerics.BitOperations.LeadingZeroCount((uint)first << 24);
        return ((bytes.Length - i - 1) * 8) + topBits;
    }

    private static bool TryReadSshStringAscii(ReadOnlySpan<byte> data, ref int offset, int maxLen, out string value)
    {
        value = string.Empty;
        if (offset + 4 > data.Length) return false;
        uint len = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4));
        offset += 4;
        if (len > (uint)maxLen || offset + (int)len > data.Length) return false;
        value = Encoding.ASCII.GetString(data.Slice(offset, (int)len));
        offset += (int)len;
        return true;
    }

    private static bool TrySkipSshBytes(ReadOnlySpan<byte> data, ref int offset)
    {
        if (offset + 4 > data.Length) return false;
        uint len = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4));
        offset += 4;
        if (len > (uint)(data.Length - offset)) return false;
        offset += (int)len;
        return true;
    }

    private static bool TryReadSshBlobSlice(ReadOnlySpan<byte> data, ref int offset, out ReadOnlySpan<byte> blob)
    {
        blob = default;
        if (offset + 4 > data.Length) return false;
        uint len = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, 4));
        offset += 4;
        if (len > (uint)(data.Length - offset)) return false;
        blob = data.Slice(offset, (int)len);
        offset += (int)len;
        return true;
    }

    private static bool ContainsAsciiMarker(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
        => haystack.IndexOf(needle) >= 0;

    private static int CountLinesUpTo(ReadOnlySpan<char> slice)
    {
        int count = 1;
        for (int i = 0; i < slice.Length; i++)
        {
            char c = slice[i];
            if (c == '\n')
            {
                count++;
            }
            else if (c == '\r' && (i + 1 >= slice.Length || slice[i + 1] != '\n'))
            {
                count++;
            }
        }
        return count;
    }
}
