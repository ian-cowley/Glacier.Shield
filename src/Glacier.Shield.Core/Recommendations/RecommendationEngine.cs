namespace Glacier.Shield.Core.Recommendations;

using System;
using System.Collections.Generic;
using System.Linq;
using Glacier.Shield.Core.Models;

/// <summary>
/// Plain-English explanation and next-step guidance for an individual <see cref="CryptoFinding"/>.
/// </summary>
public sealed record FindingGuidance(
    string WhatWasFound,
    string WhyItMatters,
    string WhatToDoNext,
    string? ReferenceUrl);

/// <summary>
/// Produces prioritized advisory P0/P1/P2 PQC migration recommendations, plain-English finding
/// explanations, Top 3 actions, and clearly marked illustrative configuration snippets.
/// Outputs are advisory only and never auto-applied.
/// </summary>
public static class RecommendationEngine
{
    public const string DefaultSnippetWarning =
        "ILLUSTRATIVE REFERENCE SNIPPET ONLY — Verify installed software/crypto-library versions (e.g., OpenSSH 9.9+/10.0+, OpenSSL 3.5+, .NET 10), review against current NIST/CISA/NCSC/vendor guidance, and validate in non-production before deploying.";

    public static readonly ReferenceLink NistPqcPortal = new(
        "NIST Post-Quantum Cryptography Portal",
        "https://csrc.nist.gov/projects/post-quantum-cryptography");

    public static readonly ReferenceLink NistFips203 = new(
        "NIST FIPS 203 (ML-KEM Key Encapsulation)",
        "https://csrc.nist.gov/pubs/fips/203/final");

    public static readonly ReferenceLink NistFips204 = new(
        "NIST FIPS 204 (ML-DSA Digital Signatures)",
        "https://csrc.nist.gov/pubs/fips/204/final");

    public static readonly ReferenceLink NistFips205 = new(
        "NIST FIPS 205 (SLH-DSA Hash-Based Signatures)",
        "https://csrc.nist.gov/pubs/fips/205/final");

    public static readonly ReferenceLink CisaPqc = new(
        "CISA Post-Quantum Cryptography Guidance",
        "https://www.cisa.gov/topics/cybersecurity-best-practices/post-quantum-cryptography");

    public static readonly ReferenceLink NcscPqc = new(
        "UK NCSC PQC Migration Timelines",
        "https://www.ncsc.gov.uk/guidance/timelines-for-migration-to-post-quantum-cryptography");

    public static readonly ReferenceLink IetfTlsHybridFramework = new(
        "IETF RFC 9954 (Hybrid Key Exchange in TLS 1.3)",
        "https://datatracker.ietf.org/doc/rfc9954/");

    public static readonly ReferenceLink IetfTlsHybridMlkem = new(
        "IETF RFC 10024 (X25519MLKEM768 for TLS 1.3)",
        "https://datatracker.ietf.org/doc/rfc10024/");

    public static readonly ReferenceLink OpenSshPqc = new(
        "OpenSSH Post-Quantum Cryptography",
        "https://www.openssh.com/pq.html");

    private static readonly IReadOnlyDictionary<string, RecommendationItem> Catalog = BuildCatalog();

    public static IReadOnlyList<RecommendationItem> BuildForFindings(IEnumerable<CryptoFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        IReadOnlyList<CryptoFinding> findingList = findings as IReadOnlyList<CryptoFinding> ?? findings.ToArray();
        (HashSet<string> tlsHybridTargets, HashSet<string> sshHybridTargets) = CollectHybridReadyTargets(findingList);

        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var items = new List<RecommendationItem>();

        foreach (CryptoFinding finding in findingList)
        {
            string effectiveRecId = ResolveEffectiveRecommendationId(finding, tlsHybridTargets, sshHybridTargets);
            if (string.IsNullOrEmpty(effectiveRecId))
            {
                continue;
            }

            if (seenIds.Add(effectiveRecId) && Catalog.TryGetValue(effectiveRecId, out RecommendationItem? item))
            {
                items.Add(item);
            }
        }

        return items
            .OrderByDescending(static r => r.Priority)
            .ThenBy(static r => r.Id, StringComparer.Ordinal)
            .ToArray();
    }

    public static IReadOnlyList<TopActionSummary> BuildTopActions(
        IReadOnlyList<CryptoFinding> findings,
        IReadOnlyList<RecommendationItem> recommendations,
        int maxActions = 3)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(recommendations);

        if (findings.Count == 0 || maxActions <= 0)
        {
            return Array.Empty<TopActionSummary>();
        }

        (HashSet<string> tlsHybridTargets, HashSet<string> sshHybridTargets) = CollectHybridReadyTargets(findings);
        var recLookup = new Dictionary<string, RecommendationItem>(StringComparer.Ordinal);
        foreach (RecommendationItem r in recommendations)
        {
            recLookup.TryAdd(r.Id, r);
        }

        var buckets = new Dictionary<string, (MigrationPriority Priority, List<CryptoFinding> Findings)>(StringComparer.Ordinal);
        foreach (CryptoFinding f in findings)
        {
            if (f.Priority == MigrationPriority.Info)
            {
                continue;
            }

            string recId = ResolveEffectiveRecommendationId(f, tlsHybridTargets, sshHybridTargets);
            string key = string.IsNullOrEmpty(recId) ? $"RULE:{f.RuleId}" : recId;

            if (!buckets.TryGetValue(key, out var bucket))
            {
                bucket = (f.Priority, new List<CryptoFinding>());
                buckets[key] = bucket;
            }
            else if (f.Priority > bucket.Priority)
            {
                buckets[key] = (f.Priority, bucket.Findings);
            }

            buckets[key].Findings.Add(f);
        }

        if (buckets.Count == 0)
        {
            return Array.Empty<TopActionSummary>();
        }

        var ordered = buckets
            .OrderByDescending(static kv => kv.Value.Priority)
            .ThenByDescending(static kv => kv.Value.Findings.Count)
            .ThenBy(static kv => kv.Key, StringComparer.Ordinal)
            .Take(maxActions)
            .ToArray();

        var result = new List<TopActionSummary>(ordered.Length);
        for (int i = 0; i < ordered.Length; i++)
        {
            string key = ordered[i].Key;
            List<CryptoFinding> groupFindings = ordered[i].Value.Findings;
            MigrationPriority priority = ordered[i].Value.Priority;
            CryptoFinding sample = groupFindings[0];

            string recId = key.StartsWith("RULE:", StringComparison.Ordinal) ? sample.RuleId : key;
            RecommendationItem? rec = recLookup.TryGetValue(recId, out RecommendationItem? foundRec)
                ? foundRec
                : (Catalog.TryGetValue(recId, out RecommendationItem? catalogRec) ? catalogRec : null);

            FindingGuidance sampleGuidance = DescribeFinding(sample);
            string actionTitle = rec?.Title ?? sample.Title;
            string whyItMatters = rec?.PlainEnglishSummary ?? sampleGuidance.WhyItMatters;

            string[] sampleTargets = groupFindings
                .Select(static f => f.LineNumber.HasValue
                    ? $"{f.TargetPathOrEndpoint}:{f.LineNumber.Value}"
                    : f.TargetPathOrEndpoint)
                .Distinct(StringComparer.Ordinal)
                .Take(3)
                .ToArray();

            result.Add(new TopActionSummary(
                Rank: i + 1,
                Priority: priority,
                RecommendationId: recId,
                ActionTitle: actionTitle,
                WhyItMattersPlainEnglish: whyItMatters,
                AffectedCount: groupFindings.Count,
                SampleTargets: sampleTargets));
        }

        return result;
    }

    public static FindingGuidance DescribeFinding(CryptoFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);

        string what = !string.IsNullOrWhiteSpace(finding.PlainEnglishSummary)
            ? finding.PlainEnglishSummary!
            : BuildDefaultWhatWasFound(finding);

        string why = !string.IsNullOrWhiteSpace(finding.WhyItMatters)
            ? finding.WhyItMatters!
            : BuildDefaultWhyItMatters(finding);

        string next = !string.IsNullOrWhiteSpace(finding.NextStep)
            ? finding.NextStep!
            : BuildDefaultNextStep(finding);

        string? refUrl = !string.IsNullOrWhiteSpace(finding.ReferenceUrl)
            ? finding.ReferenceUrl
            : ResolveDefaultReferenceUrl(finding);

        if (finding.IsExpired && !what.Contains("expired", StringComparison.OrdinalIgnoreCase))
        {
            what += " This certificate is expired and should be renewed.";
        }

        if (finding.IsPlaceholderOrTest && !what.Contains("test", StringComparison.OrdinalIgnoreCase))
        {
            what += " Looks like a test or placeholder asset—confirm it is not used in production.";
        }

        return new FindingGuidance(what, why, next, refUrl);
    }

    public static RecommendReport BuildForProfile(RecommendationProfile profile, IEnumerable<CryptoFinding>? findings = null)
    {
        IReadOnlyList<CryptoFinding> findingList = findings?.ToArray() ?? Array.Empty<CryptoFinding>();
        var result = new List<RecommendationItem>();

        if (findingList.Count > 0)
        {
            result.AddRange(BuildForFindings(findingList));
        }

        if (result.Count == 0 || profile != RecommendationProfile.All)
        {
            var existingIds = new HashSet<string>(result.Select(static r => r.Id), StringComparer.Ordinal);
            foreach (RecommendationItem item in Catalog.Values)
            {
                if (MatchesProfile(item, profile) && existingIds.Add(item.Id))
                {
                    result.Add(item);
                }
            }
        }

        RecommendationItem[] ordered = result
            .OrderByDescending(static r => r.Priority)
            .ThenBy(static r => r.Id, StringComparer.Ordinal)
            .ToArray();

        return new RecommendReport(
            Profile: profile,
            FindingsEvaluated: findingList.Count,
            GeneratedAtUtc: DateTimeOffset.UtcNow,
            Recommendations: ordered);
    }

    private static bool MatchesProfile(RecommendationItem item, RecommendationProfile profile) => profile switch
    {
        RecommendationProfile.All => true,
        RecommendationProfile.OpenSsh => item.Stack.Equals("OpenSSH", StringComparison.OrdinalIgnoreCase)
            || item.Id.Equals("REC-P0-PRIVATE-KEY-HYGIENE", StringComparison.Ordinal),
        RecommendationProfile.Nginx => item.Stack.Equals("Nginx / OpenSSL 3.5+", StringComparison.OrdinalIgnoreCase),
        RecommendationProfile.Caddy => item.Stack.Equals("Caddy / Go crypto/tls", StringComparison.OrdinalIgnoreCase),
        RecommendationProfile.HAProxy => item.Stack.Equals("HAProxy / OpenSSL 3.5+", StringComparison.OrdinalIgnoreCase),
        RecommendationProfile.DotNet => item.Stack.Equals(".NET 10 / Kestrel", StringComparison.OrdinalIgnoreCase),
        RecommendationProfile.GlacierCodec => item.Stack.Equals("Glacier.Codec / GlacierEnvelope", StringComparison.OrdinalIgnoreCase),
        _ => false
    };

    private static (HashSet<string> TlsHybridTargets, HashSet<string> SshHybridTargets) CollectHybridReadyTargets(
        IReadOnlyList<CryptoFinding> findingList)
    {
        var tlsHybridTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sshHybridTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (CryptoFinding f in findingList)
        {
            if (string.IsNullOrWhiteSpace(f.TargetPathOrEndpoint))
            {
                continue;
            }

            if (f.RuleId is "SHIELD-PROBE-TLS-HYBRID-PQC" or "SHIELD-CFG-TLS-HYBRID-GROUP")
            {
                tlsHybridTargets.Add(f.TargetPathOrEndpoint);
            }
            else if (f.RuleId is "SHIELD-PROBE-SSH-HYBRID-PQC" or "SHIELD-CFG-SSH-HYBRID-KEX")
            {
                sshHybridTargets.Add(f.TargetPathOrEndpoint);
            }
        }

        return (tlsHybridTargets, sshHybridTargets);
    }

    private static string ResolveEffectiveRecommendationId(
        CryptoFinding finding,
        HashSet<string> tlsHybridTargets,
        HashSet<string> sshHybridTargets)
    {
        if (string.Equals(finding.RuleId, "SHIELD-SSHPUB-CLASSICAL", StringComparison.Ordinal))
        {
            return "REC-P1-SSH-AUTH-KEYS";
        }

        if (string.IsNullOrWhiteSpace(finding.RecommendationId))
        {
            return string.Empty;
        }

        string recId = finding.RecommendationId;

        if (!string.IsNullOrWhiteSpace(finding.TargetPathOrEndpoint))
        {
            if (recId is "REC-P1-TLS-HYBRID-KEX-NGINX"
                    or "REC-P1-TLS-HYBRID-KEX-CADDY"
                    or "REC-P1-TLS-HYBRID-KEX-HAPROXY"
                    or "REC-P1-DOTNET-TLS-KESTREL" &&
                tlsHybridTargets.Contains(finding.TargetPathOrEndpoint))
            {
                return string.Empty;
            }

            if (recId is "REC-P1-OPENSSH-HYBRID-KEX" &&
                sshHybridTargets.Contains(finding.TargetPathOrEndpoint))
            {
                return string.Empty;
            }
        }

        if (string.Equals(recId, "REC-P1-GLACIER-ENVELOPE-PQC", StringComparison.Ordinal))
        {
            bool glacierContext =
                finding.TargetPathOrEndpoint.Contains("Glacier", StringComparison.OrdinalIgnoreCase) ||
                finding.CanonicalEvidence.Contains("Glacier", StringComparison.OrdinalIgnoreCase) ||
                finding.Title.Contains("Glacier", StringComparison.OrdinalIgnoreCase);

            if (!glacierContext)
            {
                return "REC-P1-ASYMMETRIC-PQC-MIGRATION";
            }
        }

        return recId;
    }

    private static string BuildDefaultWhatWasFound(CryptoFinding f)
    {
        return f.RuleId switch
        {
            "SHIELD-SRC-MD5" => $"Source code references the broken MD5 hash ({f.Algorithm}).",
            "SHIELD-SRC-SHA1" => $"Source code references the deprecated SHA-1 hash ({f.Algorithm}).",
            "SHIELD-SRC-WEAK-CIPHER" => $"Source code uses a weak or broken cipher/mode ({f.Algorithm}).",
            "SHIELD-SRC-TLS-BYPASS" => "Source code allows outdated TLS (< 1.2) or disables certificate verification.",
            "SHIELD-SRC-RSA-WEAK" => "Source code uses weak RSA (< 2048-bit) or legacy PKCS#1 v1.5 encryption padding.",
            "SHIELD-SRC-RSA" => "Source code uses classical RSA public-key cryptography.",
            "SHIELD-SRC-ECC" => $"Source code uses classical elliptic-curve cryptography ({f.Algorithm}).",
            "SHIELD-SRC-DSA" => "Source code uses classically broken DSA digital signatures.",
            "SHIELD-SRC-DSA-DH" => $"Source code uses classical DSA or Diffie-Hellman ({f.Algorithm}).",
            "SHIELD-SRC-AES128" => "Source code uses 128-bit AES symmetric encryption.",
            "SHIELD-SRC-PQC" => $"Post-quantum or hybrid cryptographic primitives detected ({f.Algorithm}).",
            "SHIELD-CFG-SSH-WEAK-KEX" => "SSH config enables weak or SHA-1 key-exchange algorithms.",
            "SHIELD-CFG-SSH-HYBRID-KEX" => $"SSH config includes post-quantum hybrid key exchange ({f.Algorithm}).",
            "SHIELD-CFG-SSH-CLASSICAL-KEX" => "SSH config uses classical-only key exchange without a hybrid PQC option.",
            "SHIELD-CFG-SSH-WEAK-CIPHER" => "SSH config enables legacy CBC, 3DES, or RC4 ciphers.",
            "SHIELD-CFG-SSH-WEAK-MAC" => "SSH config enables weak SHA-1, MD5, or 64-bit UMAC message authentication codes.",
            "SHIELD-CFG-SSH-LEGACY-SIG" => "SSH config enables legacy SHA-1 or DSA signature algorithms.",
            "SHIELD-CFG-TLS-LEGACY-PROTO" => "Server config permits deprecated SSLv3, TLS 1.0, or TLS 1.1 protocols.",
            "SHIELD-CFG-TLS-WEAK-CIPHER" => "Server config permits weak or broken TLS ciphers.",
            "SHIELD-CFG-TLS-HYBRID-GROUP" => $"Server config enables post-quantum hybrid TLS curves/groups ({f.Algorithm}).",
            "SHIELD-CFG-TLS-CLASSICAL" => "Server TLS config relies on classical-only groups without hybrid PQC.",
            "SHIELD-CFG-DOTNET-LEGACY-TLS" => ".NET config permits legacy SSL/TLS (< 1.2) protocols.",
            "SHIELD-CFG-DOTNET-TLS12" => ".NET config enables or pins TLS 1.2 without enforcing TLS 1.3.",
            "SHIELD-CERT-WEAK-SIG" => $"Certificate uses a weak signature algorithm ({f.Algorithm}).",
            "SHIELD-CERT-WEAK-KEY" => $"Certificate uses a classically weak public key ({f.Algorithm}).",
            "SHIELD-CERT-CLASSICAL" => $"Certificate uses a classical public key ({f.Algorithm}) without PQC signatures.",
            "SHIELD-CERT-PQC" => $"Certificate uses post-quantum or hybrid cryptography ({f.Algorithm}).",
            "SHIELD-KEY-UNENCRYPTED-PKCS8" or "SHIELD-KEY-UNENCRYPTED-RSA" or "SHIELD-KEY-UNENCRYPTED-EC" or "SHIELD-KEY-OPENSSH-UNENCRYPTED"
                => $"Private key file on disk has no passphrase encryption ({f.Algorithm}).",
            "SHIELD-KEY-PKCS8-WEAK-PBE" => "Encrypted private key uses an outdated SHA-1/PBES1 passphrase wrapper.",
            "SHIELD-KEY-DSA-BROKEN" => "Private key uses legacy DSA, which is classically broken.",
            "SHIELD-KEY-OPENSSH" or "SHIELD-KEY-PKCS8-ENCRYPTED" or "SHIELD-KEY-PKCS1-RSA-ENC" or "SHIELD-KEY-SEC1-EC-ENC"
                => $"Passphrase-protected classical private key metadata detected ({f.Algorithm}).",
            "SHIELD-KEYSTORE-PKCS12" => "PKCS#12 (.pfx/.p12) certificate/key bundle detected.",
            "SHIELD-SSHPUB-BROKEN" => $"SSH public/authorized key uses a broken classical key type ({f.Algorithm}).",
            "SHIELD-SSHPUB-CLASSICAL" => $"SSH public/authorized key uses a classical algorithm ({f.Algorithm}).",
            "SHIELD-PROBE-TLS-CERT-UNTRUSTED" => "Live TLS endpoint presented a certificate that failed trust/hostname verification.",
            "SHIELD-PROBE-TLS-NON-TLS13" => $"Live TLS endpoint negotiated {f.Algorithm} instead of TLS 1.3.",
            "SHIELD-PROBE-TLS12-FALLBACK" => "Live TLS endpoint supports TLS 1.3, but still accepts classical TLS 1.2 fallback.",
            "SHIELD-PROBE-TLS-HYBRID-PQC" => $"Live TLS endpoint selected post-quantum hybrid key exchange ({f.Algorithm}).",
            "SHIELD-PROBE-TLS-NO-HYBRID-OBSERVED" => "Live TLS 1.3 endpoint negotiated a classical-only key exchange without hybrid PQC.",
            "SHIELD-PROBE-TLS-WEAK-CERT" => $"Live TLS endpoint uses a weak certificate key or signature ({f.Algorithm}).",
            "SHIELD-PROBE-SSH-HYBRID-PQC" => $"Live SSH endpoint offers post-quantum hybrid key exchange ({f.Algorithm}).",
            "SHIELD-PROBE-SSH-CLASSICAL-KEX" => "Live SSH endpoint offers classical-only key exchange (no ML-KEM/NTRU hybrid).",
            "SHIELD-PROBE-SSH-WEAK-KEX-OR-SIG" => "Live SSH endpoint offers weak SHA-1 or DSA key exchange/host-key algorithms.",
            "SHIELD-PROBE-SSH-WEAK-CIPHER-MAC" => "Live SSH endpoint offers legacy CBC ciphers or SHA-1/MD5/64-bit MACs.",
            _ => f.Title
        };
    }

    private static string BuildDefaultWhyItMatters(CryptoFinding f)
    {
        return f.QuantumRisk switch
        {
            QuantumRisk.BrokenClassical =>
                "Broken today without a quantum computer: attackers with ordinary hardware can forge signatures, crack keys, or intercept traffic.",
            QuantumRisk.QuantumVulnerable when f.Priority == MigrationPriority.P2 =>
                "Secure against ordinary computers today, but a future quantum computer reduces 128-bit symmetric security to roughly 64-bit search effort; long-term standards target 256-bit keys (AES-256).",
            QuantumRisk.QuantumVulnerable =>
                "Vulnerable to 'Harvest Now, Decrypt Later': encrypted traffic or signed data captured today can be stored and broken once large quantum computers exist.",
            QuantumRisk.HybridPqc or QuantumRisk.QuantumSafe =>
                "Adds post-quantum protection alongside proven classical cryptography, blocking Harvest Now, Decrypt Later attacks.",
            _ => "Requires review to verify cryptographic strength and post-quantum readiness."
        };
    }

    private static string BuildDefaultNextStep(CryptoFinding f)
    {
        if (f.QuantumRisk is QuantumRisk.HybridPqc or QuantumRisk.QuantumSafe)
        {
            return "No immediate action needed; keep software patched and verify peer/client compatibility.";
        }

        if (!string.IsNullOrWhiteSpace(f.RecommendationId) &&
            Catalog.TryGetValue(f.RecommendationId, out RecommendationItem? rec) &&
            rec.ActionSteps is { Count: > 0 })
        {
            return rec.ActionSteps[0];
        }

        return f.Priority switch
        {
            MigrationPriority.P0 => "Replace this broken algorithm or insecure setting as soon as possible and rotate exposed keys.",
            MigrationPriority.P1 => "Schedule an upgrade to hybrid PQC (TLS 1.3 X25519MLKEM768 / OpenSSH 9.9+ mlkem768x25519-sha256) or FIPS 203/204 primitives.",
            MigrationPriority.P2 => "Prefer 256-bit symmetric ciphers (AES-256-GCM) and SHA-384/SHA-512 during your next crypto refresh.",
            _ => "Review against current NIST/CISA/vendor guidance."
        };
    }

    private static string? ResolveDefaultReferenceUrl(CryptoFinding f)
    {
        if (f.RuleId.Contains("SSH", StringComparison.OrdinalIgnoreCase))
        {
            return OpenSshPqc.Url;
        }

        if (f.RuleId.Contains("TLS", StringComparison.OrdinalIgnoreCase))
        {
            return IetfTlsHybridMlkem.Url;
        }

        return f.Priority switch
        {
            MigrationPriority.P0 => CisaPqc.Url,
            MigrationPriority.P1 => NistFips203.Url,
            MigrationPriority.P2 => NcscPqc.Url,
            _ => NistPqcPortal.Url
        };
    }

    private static Dictionary<string, RecommendationItem> BuildCatalog()
    {
        var items = new RecommendationItem[]
        {
            new(
                Id: "REC-P0-BROKEN-HASH-CIPHER",
                Priority: MigrationPriority.P0,
                Stack: "General Crypto",
                Title: "Replace Broken Classical Algorithms (MD5, SHA-1, RC4, DES/3DES, ECB, RSA < 2048)",
                Rationale: "MD5, SHA-1, RC4, DES/3DES, ECB mode, and sub-2048-bit RSA/DSA are broken against classical adversaries today and must be replaced immediately before or alongside PQC migration.",
                StandardsReference: "NIST SP 800-131A Rev. 2 / FIPS 180-4 / FIPS 202 / BLAKE3",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                // C# (.NET 10) illustrative replacement:
                byte[] digest = SHA256.HashData(data); // or SHA384 / BLAKE3
                using var aes = new AesGcm(key32, tagSizeInBytes: 16);
                """,
                PlainEnglishSummary: "These algorithms can already be broken by ordinary computers today—fix them first before planning quantum upgrades.",
                ActionSteps:
                [
                    "Replace MD5 and SHA-1 hashes/signatures with SHA-256, SHA-384, SHA-3, or BLAKE3 (keep MD5 only if strictly required for non-security checksums).",
                    "Replace DES, 3DES, RC4, and ECB mode with authenticated encryption such as AES-256-GCM or ChaCha20-Poly1305.",
                    "Replace any RSA key smaller than 2048 bits and remove PKCS#1 v1.5 encryption padding in favor of OAEP or ML-KEM."
                ],
                ReferenceLinks: [CisaPqc, NistPqcPortal, NistFips203]),

            new(
                Id: "REC-P0-TLS-LEGACY-PROTOCOLS",
                Priority: MigrationPriority.P0,
                Stack: "Nginx / OpenSSL 3.5+",
                Title: "Disable SSLv3, TLS 1.0, and TLS 1.1 and Re-Enable Certificate Verification",
                Rationale: "TLS 1.0 and 1.1 lack modern authenticated encryption and are retired across browsers and compliance baselines. Disabling certificate checks exposes connections to active interception.",
                StandardsReference: "RFC 8996 / NIST SP 800-52 Rev. 2 / IETF RFC 9954 & 10024",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # Nginx illustrative TLS 1.3 + hybrid PQC snippet (OpenSSL 3.5+ required):
                ssl_protocols TLSv1.3;
                ssl_conf_command Groups X25519MLKEM768:X25519:prime256v1;
                ssl_prefer_server_ciphers off;
                """,
                PlainEnglishSummary: "Old SSL/TLS versions or skipped certificate checks let attackers intercept or tamper with traffic today on normal networks.",
                ActionSteps:
                [
                    "Disable SSLv3, TLS 1.0, and TLS 1.1 on servers and clients; require TLS 1.3 (or TLS 1.2 minimum only if legacy clients require it).",
                    "Remove any code that bypasses TLS certificate validation (such as DangerousAcceptAnyServerCertificateValidator or verify=False).",
                    "Enable hybrid post-quantum key exchange (X25519MLKEM768) once running OpenSSL 3.5+ or Go 1.24+."
                ],
                ReferenceLinks: [IetfTlsHybridFramework, IetfTlsHybridMlkem, CisaPqc]),

            new(
                Id: "REC-P0-PRIVATE-KEY-HYGIENE",
                Priority: MigrationPriority.P0,
                Stack: "Keys & Certificates",
                Title: "Protect Unencrypted Private Keys on Disk and Retire DSA / Legacy SHA-1 Wrappers",
                Rationale: "Unencrypted private keys on disk and legacy SHA-1/3DES PBES1 wrappers risk immediate key theft if backups or files are read. DSA (ssh-dss) and short RSA keys are classically insecure.",
                StandardsReference: "RFC 8018 / RFC 9106 (Argon2id) / NIST SP 800-131A Rev. 2",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # Neutral private-key protection & rotation checklist (validate before running):
                # 1. Restrict file permissions (chmod 600 on Linux/macOS; owner-only ACL on Windows).
                # 2. Encrypt interactive/backup keys with a strong passphrase (PKCS#8 PBES2/AES-256 or Argon2id),
                #    or store service keys in an OS secret vault / HSM / KMS instead of plaintext files.
                # 3. Replace any DSA (ssh-dss) or RSA < 2048 keys with Ed25519, FIDO2 (*-sk), or PQC keys.
                """,
                PlainEnglishSummary: "Plaintext private keys or legacy DSA keys can be stolen and reused immediately if someone reads a disk, snapshot, or backup.",
                ActionSteps:
                [
                    "Verify strict read permissions (owner-only) and move long-lived service keys into a secrets manager, KMS, or HSM where possible.",
                    "Add strong passphrase encryption to interactive keys (avoiding legacy PBES1/SHA-1 wrappers) and rotate keys that were ever exposed.",
                    "Retire all DSA (ssh-dss) keys immediately and replace with Ed25519, FIDO2 hardware keys, or ML-DSA where supported."
                ],
                ReferenceLinks: [CisaPqc, OpenSshPqc, NistFips204]),

            new(
                Id: "REC-P0-SSH-WEAK-CIPHER-MAC",
                Priority: MigrationPriority.P0,
                Stack: "OpenSSH",
                Title: "Remove Weak OpenSSH Ciphers (*-cbc, 3DES, RC4) and Legacy MACs (hmac-sha1*, umac-64*, MD5)",
                Rationale: "Offering CBC-mode ciphers, 3DES, RC4, or SHA-1/MD5/64-bit MACs weakens SSH transport integrity and confidentiality. Restrict sshd_config to AEAD ciphers and Encrypt-then-MAC SHA-2 algorithms.",
                StandardsReference: "NIST SP 800-131A Rev. 2 / OpenSSH Hardening Baseline",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # /etc/ssh/sshd_config illustrative AEAD + ETM cipher/MAC restriction:
                # Explicitly remove *-cbc, 3des-cbc, hmac-sha1*, umac-64*, and hmac-md5*
                Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
                MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
                """,
                PlainEnglishSummary: "Your SSH server still advertises outdated encryption or integrity algorithms that have known classical weaknesses.",
                ActionSteps:
                [
                    "Restrict OpenSSH Ciphers to chacha20-poly1305@openssh.com and aes256-gcm@openssh.com (removing all *-cbc, 3des, and arcfour).",
                    "Restrict MACs to hmac-sha2-512-etm@openssh.com and hmac-sha2-256-etm@openssh.com (removing hmac-sha1*, umac-64*, and hmac-md5*).",
                    "Test with an active SSH session open before reloading sshd so administrative access is not locked out."
                ],
                ReferenceLinks: [OpenSshPqc, CisaPqc]),

            new(
                Id: "REC-P1-OPENSSH-HYBRID-KEX",
                Priority: MigrationPriority.P1,
                Stack: "OpenSSH",
                Title: "Enable Post-Quantum Hybrid Key Exchange in OpenSSH (mlkem768x25519-sha256)",
                Rationale: "Classical-only SSH key exchange (curve25519-sha256, ecdh-sha2-*) is exposed to Harvest Now, Decrypt Later capture. OpenSSH 9.9+/10.0+ negotiates mlkem768x25519-sha256 by default when enabled.",
                StandardsReference: "NIST FIPS 203 (ML-KEM-768) / OpenSSH 9.9+ / 10.0+",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # /etc/ssh/sshd_config illustrative snippet (OpenSSH 9.9+ / 10.0+):
                KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com
                Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
                MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
                """,
                PlainEnglishSummary: "SSH logins work fine today, but recorded SSH sessions could be decrypted in the future unless hybrid post-quantum key exchange is enabled.",
                ActionSteps:
                [
                    "Upgrade OpenSSH servers and bastion clients to OpenSSH 9.9 or 10.0+ (OpenSSH 10.0 enables mlkem768x25519-sha256 by default).",
                    "Ensure KexAlgorithms lists mlkem768x25519-sha256 (and/or sntrup761x25519-sha512) ahead of classical fallback groups.",
                    "Verify negotiation with 'ssh -v user@host' and look for 'kex: algorithm: mlkem768x25519-sha256'."
                ],
                ReferenceLinks: [OpenSshPqc, NistFips203, NcscPqc]),

            new(
                Id: "REC-P1-SSH-AUTH-KEYS",
                Priority: MigrationPriority.P1,
                Stack: "OpenSSH",
                Title: "Inventory Classical SSH Authorized/Public Keys and Plan PQC Auth Readiness",
                Rationale: "Classical SSH authentication keys (RSA, ECDSA, Ed25519) remain safe against ordinary computers today, but will eventually require quantum-resistant authentication or hardware-bound rotation workflows.",
                StandardsReference: "NIST FIPS 204 (ML-DSA) / OpenSSH Post-Quantum Roadmap",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # OpenSSH authentication key hygiene (authorized_keys / *.pub):
                # 1. Remove any remaining ssh-dss or < 2048-bit ssh-rsa keys immediately.
                # 2. Prefer Ed25519 or hardware FIDO2 keys (ed25519-sk) today.
                # 3. Track OpenSSH upstream support for PQC user/host authentication signatures.
                """,
                PlainEnglishSummary: "These SSH login keys use classical algorithms; they are safe from Harvest Now, Decrypt Later traffic capture, but should be inventoried for future quantum signature upgrades.",
                ActionSteps:
                [
                    "Audit ~/.ssh/authorized_keys and *.pub files to purge stale keys and replace any RSA keys with Ed25519 or FIDO2 hardware keys.",
                    "Pair SSH authentication with hybrid post-quantum key exchange (mlkem768x25519-sha256) on the server so session traffic is protected immediately.",
                    "Monitor OpenSSH releases for standardized ML-DSA authentication key types."
                ],
                ReferenceLinks: [OpenSshPqc, NistFips204, NcscPqc]),

            new(
                Id: "REC-P1-TLS-HYBRID-KEX-NGINX",
                Priority: MigrationPriority.P1,
                Stack: "Nginx / OpenSSL 3.5+",
                Title: "Enable TLS 1.3 Hybrid PQC Key Exchange (X25519MLKEM768) in Reverse Proxies",
                Rationale: "Classical ECDHE (X25519/P-256) TLS sessions recorded today can be decrypted once a quantum computer is built. TLS 1.3 hybrid groups (X25519MLKEM768) stop Harvest Now, Decrypt Later while preserving classical security.",
                StandardsReference: "NIST FIPS 203 / IETF RFC 9954 & RFC 10024 (X25519MLKEM768 = 0x11EC)",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # Nginx + OpenSSL 3.5+ illustrative snippet:
                ssl_protocols TLSv1.3;
                ssl_conf_command Groups X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;
                """,
                PlainEnglishSummary: "HTTPS traffic is encrypted today, but an attacker recording it now could decrypt it later with a quantum computer unless hybrid PQC key exchange is enabled.",
                ActionSteps:
                [
                    "Confirm your reverse proxy is built against OpenSSL 3.5+ (or BoringSSL/AWS-LC with ML-KEM support).",
                    "Configure TLS 1.3 and advertise X25519MLKEM768 first in the server's supported groups list.",
                    "Re-run 'glacier-pqc probe --tls <host>' to verify Hybrid PQC is negotiated on the wire."
                ],
                ReferenceLinks: [IetfTlsHybridMlkem, IetfTlsHybridFramework, NistFips203]),

            new(
                Id: "REC-P1-TLS-DISABLE-TLS12-FALLBACK",
                Priority: MigrationPriority.P1,
                Stack: "Nginx / OpenSSL 3.5+",
                Title: "Disable Classical TLS 1.2 Fallback When TLS 1.3 Is Already Active",
                Rationale: "TLS 1.3 hybrid PQC key exchange is already active on this endpoint, but keeping TLS 1.2 enabled lets clients or active downgrade attacks fall back to classical-only handshakes.",
                StandardsReference: "RFC 8446 / IETF RFC 9954 / NSA CNSA 2.0",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # Nginx illustrative TLS 1.3-only hardening (remove TLSv1.2 where clients support TLS 1.3):
                ssl_protocols TLSv1.3;
                """,
                PlainEnglishSummary: "Your server already supports quantum-safe hybrid TLS 1.3, but still accepts older TLS 1.2 connections that lack post-quantum protection.",
                ActionSteps:
                [
                    "Check access logs to confirm whether any legitimate clients still require TLS 1.2.",
                    "Where all supported clients use TLS 1.3, remove TLSv1.2 from your reverse proxy configuration.",
                    "Re-test with '--check-tls12-fallback' after deploying to staging."
                ],
                ReferenceLinks: [IetfTlsHybridFramework, CisaPqc, NcscPqc]),

            new(
                Id: "REC-P1-TLS-CERT-VALIDATION",
                Priority: MigrationPriority.P1,
                Stack: "Nginx / OpenSSL 3.5+",
                Title: "Fix TLS Certificate Hostname, SNI Routing, or Intermediate CA Chain",
                Rationale: "The TLS endpoint presented a certificate that failed chain or hostname validation. Confirm --sni matches a Subject Alternative Name (SAN) on the leaf certificate and verify the server sends the full intermediate CA chain.",
                StandardsReference: "RFC 5280 / RFC 6066 (SNI) / CA/B Forum Baseline Requirements",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # Nginx illustrative full-chain + SNI virtual host alignment:
                server_name example.com;
                ssl_certificate /etc/ssl/certs/fullchain.pem;
                ssl_certificate_key /etc/ssl/private/privkey.pem;
                """,
                PlainEnglishSummary: "Browsers and API clients cannot verify this server's identity because the certificate is untrusted, expired, missing an intermediate chain, or served for a different hostname.",
                ActionSteps:
                [
                    "Check whether you probed by IP without '@sni' or '--sni <hostname>'; if the certificate is genuinely untrusted/self-signed, issue a trusted CA certificate.",
                    "Verify the server sends fullchain.pem (leaf + intermediate CA) rather than only the leaf certificate.",
                    "Check certificate expiration dates and automate renewal."
                ],
                ReferenceLinks: [CisaPqc, NistPqcPortal]),

            new(
                Id: "REC-P1-TLS-HYBRID-KEX-CADDY",
                Priority: MigrationPriority.P1,
                Stack: "Caddy / Go crypto/tls",
                Title: "Configure Caddy TLS 1.3 Baseline and Go Hybrid ML-KEM Support",
                Rationale: "Go 1.24+ crypto/tls enables X25519MLKEM768 in TLS 1.3 by default; pinning TLS 1.3 minimum prevents downgrade to classical TLS 1.2.",
                StandardsReference: "NIST FIPS 203 / IETF RFC 10024 / RFC 8446",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # Caddyfile illustrative snippet (Caddy built with Go 1.24+):
                example.com {
                    tls {
                        protocols tls1.3
                    }
                }
                """,
                PlainEnglishSummary: "Caddy built with Go 1.24+ supports hybrid post-quantum TLS automatically once TLS 1.3 is enabled.",
                ActionSteps:
                [
                    "Ensure Caddy is compiled with Go 1.24 or newer (which enables X25519MLKEM768 by default in TLS 1.3).",
                    "Set 'protocols tls1.3' in your Caddyfile if older TLS 1.2 clients are not required.",
                    "Verify with 'glacier-pqc probe --tls <host>'."
                ],
                ReferenceLinks: [IetfTlsHybridMlkem, NistFips203]),

            new(
                Id: "REC-P1-TLS-HYBRID-KEX-HAPROXY",
                Priority: MigrationPriority.P1,
                Stack: "HAProxy / OpenSSL 3.5+",
                Title: "Configure HAProxy TLS 1.3 Hybrid Curves (X25519MLKEM768)",
                Rationale: "Restricting HAProxy frontends to TLS 1.3 with hybrid ML-KEM curves blocks Harvest Now, Decrypt Later exposure on edge load balancers.",
                StandardsReference: "NIST FIPS 203 / IETF RFC 10024 / OpenSSL 3.5+",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                # haproxy.cfg global section illustrative snippet (OpenSSL 3.5+):
                global
                    ssl-default-bind-options ssl-min-ver TLSv1.3
                    ssl-default-bind-curves X25519MLKEM768:X25519:prime256v1
                    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
                """,
                PlainEnglishSummary: "Your HAProxy load balancer currently negotiates classical-only TLS; updating OpenSSL and bind curves adds quantum-resistant key exchange.",
                ActionSteps:
                [
                    "Run HAProxy linked against OpenSSL 3.5+.",
                    "Add X25519MLKEM768 at the front of ssl-default-bind-curves and set ssl-min-ver TLSv1.3 where compatible.",
                    "Verify hybrid negotiation on the live VIP with 'glacier-pqc probe --tls <host>'."
                ],
                ReferenceLinks: [IetfTlsHybridMlkem, IetfTlsHybridFramework, NistFips203]),

            new(
                Id: "REC-P1-DOTNET-TLS-KESTREL",
                Priority: MigrationPriority.P1,
                Stack: ".NET 10 / Kestrel",
                Title: "Enforce TLS 1.3 on .NET 10 Kestrel & Plan ML-KEM/ML-DSA Migration",
                Rationale: ".NET 10 delegates TLS hybrid groups to the host TLS provider (OpenSSL 3.5+ on Linux or updated Windows Schannel). Enforcing TLS 1.3 prevents classical TLS 1.2 fallback.",
                StandardsReference: "NIST FIPS 203/204 / .NET 10 Kestrel HttpsConnectionAdapterOptions",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                // Program.cs (.NET 10 Kestrel) illustrative snippet:
                builder.WebHost.ConfigureKestrel(options =>
                {
                    options.ConfigureHttpsDefaults(https =>
                    {
                        https.SslProtocols = System.Security.Authentication.SslProtocols.Tls13;
                    });
                });
                """,
                PlainEnglishSummary: "Your .NET configuration permits TLS 1.2, which lacks hybrid post-quantum key exchange.",
                ActionSteps:
                [
                    "Configure Kestrel or SslServerAuthenticationOptions to prefer or require SslProtocols.Tls13 where client compatibility allows.",
                    "Host behind OpenSSL 3.5+ (Linux) or PQC-enabled Schannel/reverse proxy (Nginx/Caddy) so X25519MLKEM768 is negotiated.",
                    "Use .NET 10 MLKem / MLDsa APIs (where supported by the host OS provider) for application-layer key wrapping and signatures."
                ],
                ReferenceLinks: [NistFips203, NistFips204, IetfTlsHybridMlkem]),

            new(
                Id: "REC-P1-ASYMMETRIC-PQC-MIGRATION",
                Priority: MigrationPriority.P1,
                Stack: "Application Crypto & Keys",
                Title: "Plan Migration of Classical RSA/ECC/DH Data & Signatures to Post-Quantum Standards",
                Rationale: "Classical RSA, ECDSA, ECDH, X25519, Ed25519, and Diffie-Hellman primitives are vulnerable to future quantum computers (Shor's algorithm). Long-lived encrypted files, backups, tokens, and software signatures should plan migration to NIST FIPS 203 (ML-KEM) and FIPS 204/205 (ML-DSA / SLH-DSA).",
                StandardsReference: "NIST FIPS 203 / FIPS 204 / FIPS 205 / CISA & NCSC PQC Guidance",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                // Stack-neutral migration priorities for classical RSA/ECC/DH:
                // 1. Data-at-rest & key wrapping: adopt hybrid KEM (e.g., X25519 + ML-KEM-768/1024) + AES-256-GCM.
                //    (.NET teams using Glacier.Codec can use GlacierEnvelope .gpqc hybrid envelopes.)
                // 2. Long-lived signatures (code signing, root/intermediate CAs, firmware): plan ML-DSA (FIPS 204) / SLH-DSA (FIPS 205).
                // 3. Short-lived tokens (e.g., 5-minute JWTs): prioritize transport hybrid TLS 1.3 first, then crypto-agile signing.
                """,
                PlainEnglishSummary: "This code, certificate, or key relies on classical RSA/ECC/DH math that works today, but a future quantum computer could break it—leaving long-lived encrypted data exposed to Harvest Now, Decrypt Later.",
                ActionSteps:
                [
                    "Separate high-urgency items (data stored encrypted for 5+ years, root/long-lived certs) from short-lived session tokens.",
                    "Ensure applications use crypto-agile abstractions rather than hardcoding RSA or ECDSA algorithm IDs.",
                    "Adopt NIST FIPS 203 (ML-KEM) hybrid encryption for stored data/envelopes and track FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) support in your runtime."
                ],
                ReferenceLinks: [NistPqcPortal, NistFips203, NistFips204, NistFips205, CisaPqc, NcscPqc]),

            new(
                Id: "REC-P1-GLACIER-ENVELOPE-PQC",
                Priority: MigrationPriority.P1,
                Stack: "Glacier.Codec / GlacierEnvelope",
                Title: "Migrate Stored Secrets, Envelopes, Signatures, and Cluster Transport to Hybrid PQC",
                Rationale: "Long-lived RSA/ECDSA/X25519 data-at-rest, JWTs, certificates, and cluster RPC links should migrate to dual-assumption PQC hybrid encryption (ML-KEM-1024 + HQC-256) and FIPS 204/205 signatures.",
                StandardsReference: "NIST FIPS 203 / FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) / RFC 9106",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                // Glacier.Codec GlacierEnvelope (.gpqc v1) illustrative usage:
                // Default dual-PQC KEM: HybridKem.MlKem1024Hqc256 + CommittingAead + Argon2id
                using var recipients = new EnvelopeRecipientSet()
                    .AddKemRecipient(recipientHybridPublicKey);
                await GlacierEnvelope.EncryptAsync(plaintextStream, gpqcOutStream, recipients);
                """,
                PlainEnglishSummary: "For Glacier .NET services, long-lived envelopes and cluster links should move from classical RSA/ECC to GlacierEnvelope hybrid post-quantum encryption.",
                ActionSteps:
                [
                    "Encrypt long-lived backups, archives, and secrets with GlacierEnvelope (.gpqc v1) using HybridKem.MlKem1024Hqc256.",
                    "Protect interactive/passphrase keys with Argon2id (RFC 9106).",
                    "Plan ML-DSA / SLH-DSA signature migration for artifact and cluster authentication."
                ],
                ReferenceLinks: [NistFips203, NistFips204, NistFips205]),

            new(
                Id: "REC-P2-QUANTUM-SYMMETRIC-MARGIN",
                Priority: MigrationPriority.P2,
                Stack: "General Crypto",
                Title: "Upgrade 128-bit Symmetric Ciphers (AES-128) & Short Hashes Toward 256-bit CNSA 2.0 Targets",
                Rationale: "Quantum search (Grover's algorithm) roughly halves symmetric key search effort; long-term standards such as CNSA 2.0 specify AES-256 and SHA-384/SHA-512/SHA3-384 for sustained quantum security margins.",
                StandardsReference: "NSA CNSA 2.0 / NIST SP 800-38D / UK NCSC PQC Guidance",
                SnippetWarning: DefaultSnippetWarning,
                IllustrativeSnippet: """
                // Prefer 256-bit AEAD keys (AES-256-GCM / XChaCha20-Poly1305) and >= 256/384-bit digests:
                // TLS_AES_256_GCM_SHA384 over TLS_AES_128_GCM_SHA256 where 256-bit quantum margin is required.
                """,
                PlainEnglishSummary: "AES-128 is still secure today, so this is a lower-priority hardening step: switching to AES-256 and SHA-384 gives extra long-term quantum safety margin.",
                ActionSteps:
                [
                    "Prioritize P0 (broken today) and P1 (hybrid TLS/SSH and RSA/ECC migration) items first.",
                    "During routine upgrades, switch AES-128 defaults to AES-256-GCM (or ChaCha20-Poly1305) and SHA-384/SHA-512 where policy requires 256-bit margins."
                ],
                ReferenceLinks: [NcscPqc, NistPqcPortal])
        };

        return items.ToDictionary(static i => i.Id, StringComparer.Ordinal);
    }
}
