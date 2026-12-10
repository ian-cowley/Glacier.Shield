namespace Glacier.Shield.Tests.Core;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Recommendations;
using Glacier.Shield.Core.Reporting;
using Glacier.Shield.Core.Serialization;
using Xunit;

public sealed class ShieldReportingTests
{
    [Fact]
    public void ConsolidatedAndFormatters_BuildTopThreeActions_AndPlainEnglishSections()
    {
        CryptoFinding[] findings =
        [
            new(
                "SHIELD-SRC-MD5",
                "Source Code Uses Broken MD5 Hash",
                CryptoAssetKind.Algorithm,
                "MD5",
                QuantumRisk.BrokenClassical,
                CryptoSeverity.Critical,
                MigrationPriority.P0,
                "NIST SP 800-131A Rev. 2",
                "src/Auth/TokenHasher.cs",
                42,
                null,
                "Rule=BrokenHash; Alg=MD5",
                "REC-P0-BROKEN-HASH-CIPHER"),
            new(
                "SHIELD-KEY-UNENCRYPTED-PKCS8",
                "Unencrypted PKCS#8 Private Key",
                CryptoAssetKind.PrivateKeyMetadata,
                "RSA-2048",
                QuantumRisk.QuantumVulnerable,
                CryptoSeverity.Critical,
                MigrationPriority.P0,
                "RFC 8018",
                "keys/service.key",
                1,
                null,
                "Encrypted=false",
                "REC-P0-PRIVATE-KEY-HYGIENE",
                KeySizeBits: 2048,
                IsEncrypted: false),
            new(
                "SHIELD-SRC-RSA",
                "Source Code Uses Quantum-Vulnerable RSA Asymmetric Cryptography",
                CryptoAssetKind.Algorithm,
                "RSA",
                QuantumRisk.QuantumVulnerable,
                CryptoSeverity.High,
                MigrationPriority.P1,
                "NIST FIPS 203/204 Migration Target",
                "src/Crypto/KeyWrap.cs",
                15,
                null,
                "Rule=ClassicalAsymmetric; Alg=RSA",
                "REC-P1-GLACIER-ENVELOPE-PQC"),
            new(
                "SHIELD-SRC-AES128",
                "Source Code References 128-bit Symmetric Keying",
                CryptoAssetKind.Algorithm,
                "AES-128",
                QuantumRisk.QuantumVulnerable,
                CryptoSeverity.Medium,
                MigrationPriority.P2,
                "NSA CNSA 2.0",
                "src/Crypto/AesHelper.cs",
                8,
                null,
                "Rule=SymmetricMargin; Alg=AES-128",
                "REC-P2-QUANTUM-SYMMETRIC-MARGIN")
        ];

        var scan = new ScanReport(
            ScannedTargets: ["C:\\work\\app"],
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Summary: new ScanSummary(10, 2, 3, 2, 1, 1, 0, 0, DirectoriesSkipped: 1, PermissionErrorCount: 1, IoErrorCount: 0),
            Findings: findings,
            Diagnostics:
            [
                new ScanDiagnostic(
                    "DirectoryEnumError",
                    "C:\\work\\app\\restricted",
                    "Access denied",
                    DiagnosticCategory.PermissionDenied,
                    "Read permission was denied for this folder.",
                    "Re-run with read access if you need this directory audited."),
                new ScanDiagnostic(
                    "OversizedFile",
                    "C:\\work\\app\\archive.bin",
                    "File exceeds 4 MiB",
                    DiagnosticCategory.OversizedFile)
            ],
            Recommendations: RecommendationEngine.BuildForFindings(findings));

        var failedProbe = new ProbeReport(
            Protocol: ProbeProtocol.Ssh,
            Target: "bastion.internal:22",
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Succeeded: false,
            ErrorMessage: "Connection timed out",
            TlsDetails: null,
            SshDetails: null,
            Findings: Array.Empty<CryptoFinding>(),
            Recommendations: Array.Empty<RecommendationItem>(),
            ErrorKind: ProbeErrorKind.Timeout,
            ErrorCausePlainEnglish: "SSH probe timed out waiting for port 22.",
            ErrorRemediation: "Verify firewall rules and SSH service status; local scans remain valid.");

        ConsolidatedReport consolidated = ConsolidatedReportBuilder.Build([scan], [failedProbe]);

        Assert.NotNull(consolidated.TopActions);
        Assert.Equal(3, consolidated.TopActions!.Count);
        Assert.Equal(1, consolidated.TopActions[0].Rank);
        Assert.Equal(MigrationPriority.P0, consolidated.TopActions[0].Priority);
        Assert.Contains(consolidated.Recommendations, r => r.Id == "REC-P1-ASYMMETRIC-PQC-MIGRATION");
        Assert.DoesNotContain(consolidated.Recommendations, r => r.Id == "REC-P1-GLACIER-ENVELOPE-PQC");

        string text = ShieldReportFormatter.FormatConsolidatedReport(consolidated, ReportFormat.Text);
        Assert.Contains("Top 3 Priority Actions", text, StringComparison.Ordinal);
        Assert.Contains("What was found:", text, StringComparison.Ordinal);
        Assert.Contains("Why it matters:", text, StringComparison.Ordinal);
        Assert.Contains("Coverage & Access Notices", text, StringComparison.Ordinal);
        Assert.Contains("Permission Denied / Unreadable", text, StringComparison.Ordinal);
        Assert.Contains("SSH probe timed out waiting for port 22.", text, StringComparison.Ordinal);

        string md = ShieldReportFormatter.FormatConsolidatedReport(consolidated, ReportFormat.Markdown);
        Assert.Contains("## Top 3 Priority Actions", md, StringComparison.Ordinal);
        Assert.Contains("## Coverage & Access Notices", md, StringComparison.Ordinal);
        Assert.Contains("Unreachable endpoint `bastion.internal:22`", md, StringComparison.Ordinal);
        Assert.Contains("Harvest Now, Decrypt Later", md, StringComparison.Ordinal);
        Assert.Contains("https://csrc.nist.gov/pubs/fips/203/final", md, StringComparison.Ordinal);
    }

    [Fact]
    public void Formatter_HtmlReport_IsSelfContainedObsidianCyan_PrintReady_AndXssSafe()
    {
        const string xssPayload = "<script>alert('xss')</script><img src=x onerror=alert(1)>";

        CryptoFinding[] findings =
        [
            new(
                "SHIELD-SRC-SHA1",
                "Source Code Uses Broken/Deprecated SHA-1 Hash",
                CryptoAssetKind.Algorithm,
                "SHA-1",
                QuantumRisk.BrokenClassical,
                CryptoSeverity.Critical,
                MigrationPriority.P0,
                "NIST SP 800-131A Rev. 2",
                $"src/{xssPayload}.cs",
                7,
                null,
                "Rule=BrokenHash; Alg=SHA-1",
                "REC-P0-BROKEN-HASH-CIPHER")
        ];

        var scan = new ScanReport(
            ScannedTargets: [$"C:\\repo\\{xssPayload}"],
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Summary: new ScanSummary(1, 1, 1, 1, 0, 0, 0, 0),
            Findings: findings,
            Diagnostics: [new ScanDiagnostic("SkippedUnreadableFile", $"C:\\repo\\{xssPayload}.key", xssPayload, DiagnosticCategory.PermissionDenied)],
            Recommendations: RecommendationEngine.BuildForFindings(findings));

        string html = ShieldReportFormatter.FormatScanReport(scan, ReportFormat.Html);

        Assert.StartsWith("<!DOCTYPE html>", html, StringComparison.Ordinal);
        Assert.Contains("#0f1014", html, StringComparison.Ordinal);
        Assert.Contains("#06b6d4", html, StringComparison.Ordinal);
        Assert.Contains("#22d3ee", html, StringComparison.Ordinal);
        Assert.Contains("@media print", html, StringComparison.Ordinal);
        Assert.Contains("tabular-nums", html, StringComparison.Ordinal);
        Assert.Contains("viewBox=\"0 0 64 64\"", html, StringComparison.Ordinal);
        Assert.Contains("Strictly Read-Only", html, StringComparison.Ordinal);
        Assert.Contains("Top 3 Priority Actions", html, StringComparison.Ordinal);
        Assert.Contains("What was found", html, StringComparison.Ordinal);
        Assert.Contains("Why it matters", html, StringComparison.Ordinal);
        Assert.Contains("What to do next", html, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.CodeChangeDateUtc, html, StringComparison.Ordinal);
        Assert.Contains("AS IS", html, StringComparison.Ordinal);
        Assert.Contains("updates nothing", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("to the best of our knowledge", html, StringComparison.OrdinalIgnoreCase);

        // Zero external scripts/stylesheets and strict HTML encoding of untrusted strings
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;alert(", html, StringComparison.Ordinal);
        Assert.Contains("&lt;img src=x onerror=alert(1)&gt;", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Formatter_JsonCbomSarif_EmitValidJsonWithDeclarationsAndCoverageCounts()
    {
        CryptoFinding[] findings =
        [
            new(
                "SHIELD-SSHPUB-CLASSICAL",
                "SSH Public Key Uses Classical Algorithm",
                CryptoAssetKind.PublicKey,
                "ssh-ed25519",
                QuantumRisk.QuantumVulnerable,
                CryptoSeverity.Medium,
                MigrationPriority.P1,
                "NIST FIPS 204",
                "/home/user/.ssh/authorized_keys",
                3,
                null,
                "Alg=ssh-ed25519",
                "REC-P1-OPENSSH-HYBRID-KEX")
        ];

        var scan = new ScanReport(
            ScannedTargets: ["/home/user/.ssh"],
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Summary: new ScanSummary(2, 3, 1, 0, 1, 0, 0, 0),
            Findings: findings,
            Diagnostics: [new ScanDiagnostic("SkippedUnreadableFile", "/etc/ssh/ssh_host_key", "Access denied", DiagnosticCategory.PermissionDenied)],
            Recommendations: RecommendationEngine.BuildForFindings(findings));

        Assert.Contains(scan.Recommendations, r => r.Id == "REC-P1-SSH-AUTH-KEYS");

        string json = ShieldReportFormatter.FormatScanReport(scan, ReportFormat.Json);
        using (JsonDocument doc = JsonDocument.Parse(json))
        {
            Assert.Equal("glacier-shield-report/1.0", doc.RootElement.GetProperty("schema").GetString());
            Assert.Equal(ShieldDeclarations.CodeChangeDateUtc, doc.RootElement.GetProperty("declarations").GetProperty("codeChangeDateUtc").GetString());
            JsonElement reportEl = doc.RootElement.GetProperty("report");
            Assert.True(reportEl.GetProperty("TopActions").GetArrayLength() >= 1);
            JsonElement firstFinding = reportEl.GetProperty("Findings")[0];
            Assert.False(string.IsNullOrWhiteSpace(firstFinding.GetProperty("PlainEnglishSummary").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(firstFinding.GetProperty("WhyItMatters").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(firstFinding.GetProperty("NextStep").GetString()));
        }

        string cbomJson = ShieldReportFormatter.FormatScanReport(scan, ReportFormat.Cbom);
        CycloneDxBom? bom = JsonSerializer.Deserialize(cbomJson, ShieldJsonContext.Default.CycloneDxBom);
        Assert.NotNull(bom);
        Assert.Contains(bom!.Metadata.Tools.Components[0].Properties, p => p.Name == "glacier-shield:filesSkipped" && p.Value == "3");
        Assert.Contains(bom.Metadata.Tools.Components[0].Properties, p => p.Name == "glacier-shield:accessWarningCount" && p.Value == "1");

        string sarifJson = ShieldReportFormatter.FormatScanReport(scan, ReportFormat.Sarif);
        SarifLog? sarif = JsonSerializer.Deserialize(sarifJson, ShieldJsonContext.Default.SarifLog);
        Assert.NotNull(sarif);
        Assert.Equal("3", sarif!.Runs[0].Invocations[0].Properties["filesSkipped"]);
        Assert.Equal("1", sarif.Runs[0].Invocations[0].Properties["accessWarningCount"]);
        Assert.False(string.IsNullOrWhiteSpace(sarif.Runs[0].Tool.Driver.Rules[0].HelpUri));
    }

    [Fact]
    public void RecommendationEngine_HandlesPrivateKeyNeutrality_GlacierProfile_AndCertFlags()
    {
        IReadOnlyList<RecommendationItem> keyRecs = RecommendationEngine.BuildForFindings([
            new CryptoFinding(
                "SHIELD-KEY-UNENCRYPTED-PKCS8",
                "Unencrypted PKCS#8 Private Key",
                CryptoAssetKind.PrivateKeyMetadata,
                "RSA-2048",
                QuantumRisk.QuantumVulnerable,
                CryptoSeverity.Critical,
                MigrationPriority.P0,
                "RFC 8018",
                "certs/api.key",
                1,
                null,
                "Encrypted=false",
                "REC-P0-PRIVATE-KEY-HYGIENE")
        ]);

        RecommendationItem keyRec = Assert.Single(keyRecs);
        Assert.DoesNotContain("KexAlgorithms", keyRec.IllustrativeSnippet, StringComparison.Ordinal);
        Assert.NotNull(keyRec.ActionSteps);
        Assert.NotEmpty(keyRec.ActionSteps!);
        Assert.NotNull(keyRec.ReferenceLinks);
        Assert.NotEmpty(keyRec.ReferenceLinks!);

        RecommendReport glacierProfile = RecommendationEngine.BuildForProfile(RecommendationProfile.GlacierCodec);
        Assert.Contains(glacierProfile.Recommendations, r => r.Id == "REC-P1-GLACIER-ENVELOPE-PQC");

        IReadOnlyList<RecommendationItem> suppressedCaddy = RecommendationEngine.BuildForFindings([
            new CryptoFinding(
                "SHIELD-CFG-TLS-CLASSICAL",
                "Classical TLS",
                CryptoAssetKind.ProtocolConfig,
                "TLS",
                QuantumRisk.QuantumVulnerable,
                CryptoSeverity.High,
                MigrationPriority.P1,
                "NIST FIPS 203",
                "Caddyfile",
                4,
                null,
                "Classical",
                "REC-P1-TLS-HYBRID-KEX-CADDY"),
            new CryptoFinding(
                "SHIELD-CFG-TLS-HYBRID-GROUP",
                "Hybrid TLS Group Configured",
                CryptoAssetKind.ProtocolConfig,
                "X25519MLKEM768",
                QuantumRisk.HybridPqc,
                CryptoSeverity.Info,
                MigrationPriority.Info,
                "NIST FIPS 203",
                "Caddyfile",
                5,
                null,
                "X25519MLKEM768",
                string.Empty)
        ]);
        Assert.DoesNotContain(suppressedCaddy, r => r.Id == "REC-P1-TLS-HYBRID-KEX-CADDY");

        FindingGuidance expiredTestGuidance = RecommendationEngine.DescribeFinding(new CryptoFinding(
            "SHIELD-CERT-CLASSICAL",
            "Classical X.509 Certificate",
            CryptoAssetKind.Certificate,
            "RSA-2048",
            QuantumRisk.QuantumVulnerable,
            CryptoSeverity.High,
            MigrationPriority.P1,
            "NIST FIPS 204",
            "fixtures/localhost.pem",
            1,
            null,
            "RSA-2048",
            "REC-P1-ASYMMETRIC-PQC-MIGRATION",
            KeySizeBits: 2048,
            IsPlaceholderOrTest: true,
            IsExpired: true));

        Assert.Contains("expired", expiredTestGuidance.WhatWasFound, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("test", expiredTestGuidance.WhatWasFound, StringComparison.OrdinalIgnoreCase);
    }
}
