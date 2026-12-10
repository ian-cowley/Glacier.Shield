namespace Glacier.Shield.Tests.Core;

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Recommendations;
using Glacier.Shield.Core.Reporting;
using Glacier.Shield.Core.Serialization;
using Xunit;

public sealed class ShieldComplianceAndWriterTests
{
    [Fact]
    public void ShieldDeclarations_MatchesAssemblyMetadataDatesAndRequiredClauses()
    {
        Assembly asm = typeof(ShieldDeclarations).Assembly;
        var metadata = asm.GetCustomAttributes<AssemblyMetadataAttribute>()
            .ToDictionary(static a => a.Key, static a => a.Value, StringComparer.Ordinal);

        Assert.Equal(ShieldDeclarations.CodeChangeDateUtc, metadata["CodeChangeDateUtc"]);
        Assert.Equal(ShieldDeclarations.RulesetDateUtc, metadata["RulesetDateUtc"]);
        Assert.Equal("2026-12-04", ShieldDeclarations.CodeChangeDateUtc);
        Assert.Equal("2026-12-04", ShieldDeclarations.RulesetDateUtc);

        string banner = ShieldDeclarations.GetBannerText();
        Assert.Contains("2026-12-04", banner, StringComparison.Ordinal);
        Assert.Contains("to the best of our knowledge", banner, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("updates nothing", banner, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("AS IS", banner, StringComparison.Ordinal);
        Assert.Contains("WITHOUT WARRANTY OF ANY KIND", banner, StringComparison.Ordinal);
    }

    [Fact]
    public void SafeReportWriter_EnforcesCreateNew_ScannedRootBoundary_AndReservedNames()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldWriterTests_" + Guid.NewGuid().ToString("N"));
        string scannedDir = Path.Combine(tempRoot, "repo");
        string scannedFile = Path.Combine(scannedDir, "secret.pem");
        Directory.CreateDirectory(scannedDir);
        File.WriteAllText(scannedFile, "placeholder");

        try
        {
            // Sibling prefix path (repo_out.md) MUST be allowed outside C:\...\repo\
            string siblingReport = Path.Combine(tempRoot, "repo_out.md");
            string written = SafeReportWriter.WriteReport(siblingReport, "report-v1", [scannedDir], overwriteReport: false);
            Assert.Equal(SafeReportWriter.ResolveFinalCanonicalTarget(siblingReport), written);

            // Duplicate write without --overwrite-report MUST fail (CreateNew)
            Assert.Throws<IOException>(() =>
                SafeReportWriter.WriteReport(siblingReport, "report-v2", [scannedDir], overwriteReport: false));

            // --overwrite-report succeeds on normal writable file
            SafeReportWriter.WriteReport(siblingReport, "report-v2", [scannedDir], overwriteReport: true);
            Assert.Equal("report-v2", File.ReadAllText(siblingReport));

            // --overwrite-report refuses ReadOnly file
            File.SetAttributes(siblingReport, FileAttributes.ReadOnly);
            Assert.Throws<UnauthorizedAccessException>(() =>
                SafeReportWriter.WriteReport(siblingReport, "report-v3", [scannedDir], overwriteReport: true));
            File.SetAttributes(siblingReport, FileAttributes.Normal);

            // Refuses writing inside scanned directory or onto scanned target file
            Assert.Throws<UnauthorizedAccessException>(() =>
                SafeReportWriter.WriteReport(Path.Combine(scannedDir, "out.json"), "x", [scannedDir], overwriteReport: true));
            Assert.Throws<UnauthorizedAccessException>(() =>
                SafeReportWriter.WriteReport(scannedFile, "x", [scannedFile], overwriteReport: true));

            // Refuses NTFS ADS (Windows-only) and device namespace prefixes
            if (OperatingSystem.IsWindows())
            {
                Assert.Throws<ArgumentException>(() =>
                    SafeReportWriter.WriteReport(Path.Combine(tempRoot, "out.json:ads"), "x"));
                Assert.Throws<ArgumentException>(() =>
                    SafeReportWriter.WriteReport(Path.Combine(tempRoot, "CON.txt"), "x"));
            }
            else
            {
                string colonPath = Path.Combine(tempRoot, "host:443.md");
                string writtenColon = SafeReportWriter.WriteReport(colonPath, "colon-ok", [scannedDir], overwriteReport: false);
                Assert.Equal(SafeReportWriter.ResolveFinalCanonicalTarget(colonPath), writtenColon);
            }
            Assert.Throws<ArgumentException>(() =>
                SafeReportWriter.WriteReport(@"\\.\NUL", "x"));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                foreach (string f in Directory.GetFiles(tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void Formatter_EmitsDeclarationsAcrossAllFormats_EvenWithZeroFindings()
    {
        var emptyScan = new ScanReport(
            ScannedTargets: ["C:\\work\\sample"],
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Summary: new ScanSummary(1, 0, 1, 0, 0, 0, 0, 0),
            Findings: Array.Empty<CryptoFinding>(),
            Diagnostics: Array.Empty<ScanDiagnostic>(),
            Recommendations: Array.Empty<RecommendationItem>());

        foreach (ReportFormat fmt in Enum.GetValues<ReportFormat>())
        {
            string rendered = ShieldReportFormatter.FormatScanReport(emptyScan, fmt);
            Assert.Contains("2026-12-04", rendered, StringComparison.Ordinal);
            Assert.Contains("AS IS", rendered, StringComparison.Ordinal);
            Assert.Contains("to the best of our knowledge", rendered, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("updates nothing", rendered, StringComparison.OrdinalIgnoreCase);
        }

        // Validate CycloneDX 1.6 & SARIF 2.1.0 round-trip JSON + forward-slash URIs / logicalLocations
        var probe = new ProbeReport(
            Protocol: ProbeProtocol.Tls,
            Target: "example.internal:443",
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Succeeded: true,
            ErrorMessage: null,
            TlsDetails: null,
            SshDetails: null,
            Findings:
            [
                new CryptoFinding(
                    "SHIELD-PROBE-TLS-NO-HYBRID-OBSERVED",
                    "No Hybrid PQC Observed",
                    CryptoAssetKind.ProtocolEndpoint,
                    "Tls13",
                    QuantumRisk.QuantumVulnerable,
                    CryptoSeverity.High,
                    MigrationPriority.P1,
                    "NIST FIPS 203",
                    "example.internal:443",
                    null,
                    "tls://example.internal:443",
                    "HybridPqcObserved=false",
                    "REC-P1-TLS-HYBRID-KEX-NGINX")
            ],
            Recommendations: RecommendationEngine.BuildForProfile(RecommendationProfile.Nginx).Recommendations);

        string cbomJson = ShieldReportFormatter.FormatProbeReport(probe, ReportFormat.Cbom);
        CycloneDxBom? bom = JsonSerializer.Deserialize(cbomJson, ShieldJsonContext.Default.CycloneDxBom);
        Assert.NotNull(bom);
        Assert.Equal("CycloneDX", bom!.BomFormat);
        Assert.Equal("1.6", bom.SpecVersion);
        Assert.Single(bom.Components);
        Assert.Equal("cryptographic-asset", bom.Components[0].Type);

        string sarifJson = ShieldReportFormatter.FormatProbeReport(probe, ReportFormat.Sarif);
        SarifLog? sarif = JsonSerializer.Deserialize(sarifJson, ShieldJsonContext.Default.SarifLog);
        Assert.NotNull(sarif);
        Assert.Equal("2.1.0", sarif!.Version);
        Assert.Single(sarif.Runs);
        Assert.Null(sarif.Runs[0].Results[0].Locations[0].PhysicalLocation);
        Assert.NotNull(sarif.Runs[0].Results[0].Locations[0].LogicalLocations);
        Assert.Equal("tls://example.internal:443", sarif.Runs[0].Results[0].Locations[0].LogicalLocations![0].Name);

        Assert.Equal(1, ShieldReportFormatter.EvaluateExitCode(probe.Findings, FailOnLevel.P1, probe.Succeeded));
        Assert.Equal(0, ShieldReportFormatter.EvaluateExitCode(probe.Findings, FailOnLevel.P0, probe.Succeeded));
        Assert.Equal(2, ShieldReportFormatter.EvaluateExitCode(probe.Findings, FailOnLevel.None, operationSucceeded: false));
    }

    [Fact]
    public void Formatter_ConsolidatedReport_RendersReadableMarkdownAndFullCbomSarif_WithConditionalHybridSuppression()
    {
        var scanFindings = Enumerable.Range(1, 7)
            .Select(i => new CryptoFinding(
                RuleId: "SHIELD-SRC-MD5",
                Title: "Source Code Uses Broken MD5 Hash",
                AssetKind: CryptoAssetKind.Algorithm,
                Algorithm: "MD5",
                QuantumRisk: QuantumRisk.BrokenClassical,
                Severity: CryptoSeverity.Critical,
                Priority: MigrationPriority.P0,
                StandardsMapping: "NIST SP 800-131A Rev. 2",
                TargetPathOrEndpoint: $@"C:\repo\src\File{i}.cs",
                LineNumber: 10 + i,
                LogicalLocation: null,
                CanonicalEvidence: "Rule=BrokenHash; Alg=MD5",
                RecommendationId: "REC-P0-BROKEN-HASH-CIPHER"))
            .ToArray();

        var scanReport = new ScanReport(
            ScannedTargets: [@"C:\repo"],
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Summary: new ScanSummary(7, 1, 2, 7, 0, 0, 0, 0),
            Findings: scanFindings,
            Diagnostics: [new ScanDiagnostic("OversizedFile", @"C:\repo\big.bin", "Skipped oversized file")],
            Recommendations: RecommendationEngine.BuildForFindings(scanFindings));

        var hybridTlsProbe = new ProbeReport(
            Protocol: ProbeProtocol.Tls,
            Target: "65.21.55.250:443@glacier.cowleyshouse.co.uk",
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Succeeded: true,
            ErrorMessage: null,
            TlsDetails: new TlsProbeDetails(
                SniHost: "glacier.cowleyshouse.co.uk",
                NegotiatedProtocol: "Tls13",
                NegotiatedCipherSuite: "TLS_AES_256_GCM_SHA384",
                AlpnProtocol: "h2",
                CertificateTrusted: true,
                SslPolicyErrorsSummary: "None",
                CertificateSubject: "CN=glacier.cowleyshouse.co.uk",
                CertificateIssuer: "CN=Let's Encrypt",
                CertificateNotBeforeUtc: DateTimeOffset.UtcNow.AddDays(-10),
                CertificateNotAfterUtc: DateTimeOffset.UtcNow.AddDays(80),
                CertificatePublicKeyAlgorithm: "ECDSA-P256",
                CertificateKeySizeBits: 256,
                CertificateSignatureAlgorithm: "sha384ECDSA",
                CertificateSha256Thumbprint: "AABB",
                HybridPqcObserved: true,
                ObservedHybridGroup: "X25519MLKEM768",
                HybridCheckNote: "Hybrid PQC group X25519MLKEM768 (0x11EC) selected via HelloRetryRequest.",
                Tls12FallbackChecked: true,
                Tls12Accepted: true,
                Tls12CipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
            SshDetails: null,
            Findings:
            [
                new CryptoFinding(
                    "SHIELD-PROBE-TLS12-FALLBACK",
                    "TLS Endpoint Accepts Classical TLS 1.2 Fallback Connections",
                    CryptoAssetKind.ProtocolEndpoint,
                    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                    QuantumRisk.QuantumVulnerable,
                    CryptoSeverity.Medium,
                    MigrationPriority.P1,
                    "RFC 8446 / NSA CNSA 2.0",
                    "65.21.55.250:443@glacier.cowleyshouse.co.uk",
                    null,
                    "tls://65.21.55.250:443@glacier.cowleyshouse.co.uk",
                    "Protocol=TLS12; FallbackAccepted=true",
                    "REC-P1-TLS-DISABLE-TLS12-FALLBACK"),
                new CryptoFinding(
                    "SHIELD-PROBE-TLS-HYBRID-PQC",
                    "TLS 1.3 Endpoint Observed Selecting Hybrid PQC Key Exchange Group",
                    CryptoAssetKind.ProtocolEndpoint,
                    "X25519MLKEM768",
                    QuantumRisk.HybridPqc,
                    CryptoSeverity.Info,
                    MigrationPriority.Info,
                    "NIST FIPS 203",
                    "65.21.55.250:443@glacier.cowleyshouse.co.uk",
                    null,
                    "tls://65.21.55.250:443@glacier.cowleyshouse.co.uk",
                    "ObservedGroup=X25519MLKEM768",
                    string.Empty)
            ],
            Recommendations: Array.Empty<RecommendationItem>());

        ConsolidatedReport consolidated = ConsolidatedReportBuilder.Build([scanReport], [hybridTlsProbe]);

        Assert.True(consolidated.AllOperationsSucceeded);
        Assert.Equal(7, consolidated.TotalFilesScanned);
        Assert.Equal(7, consolidated.P0Count);
        Assert.Equal(1, consolidated.P1Count);
        Assert.Equal(1, consolidated.InfoCount);
        Assert.DoesNotContain(consolidated.Recommendations, r => r.Id == "REC-P1-TLS-HYBRID-KEX-NGINX");
        Assert.Contains(consolidated.Recommendations, r => r.Id == "REC-P1-TLS-DISABLE-TLS12-FALLBACK");
        Assert.Contains(consolidated.Recommendations, r => r.Id == "REC-P0-BROKEN-HASH-CIPHER");

        string md = ShieldReportFormatter.FormatConsolidatedReport(consolidated, ReportFormat.Markdown);
        Assert.Contains("> [!WARNING]", md, StringComparison.Ordinal);
        Assert.Contains("## Executive Summary", md, StringComparison.Ordinal);
        Assert.Contains("## Live Network Probe Summary", md, StringComparison.Ordinal);
        Assert.Contains("## Repository / Directory Scan Summary", md, StringComparison.Ordinal);
        Assert.Contains("## Grouped Findings Overview", md, StringComparison.Ordinal);
        Assert.Contains("| `SHIELD-SRC-MD5` | P0 |", md, StringComparison.Ordinal);
        Assert.Contains("(+2 more)", md, StringComparison.Ordinal);
        Assert.Contains("> [!CAUTION]", md, StringComparison.Ordinal);
        Assert.Contains("CodeChangeDateUtc=2026-12-04", md, StringComparison.Ordinal);

        string text = ShieldReportFormatter.FormatConsolidatedReport(consolidated, ReportFormat.Text);
        Assert.Contains("Consolidated Read-Only Readiness Summary", text, StringComparison.Ordinal);
        Assert.Contains("CodeDateUtc=2026-12-04", text, StringComparison.Ordinal);

        // CBOM & SARIF contain full ungrouped finding dataset (7 scan + 2 probe = 9)
        string cbomJson = ShieldReportFormatter.FormatConsolidatedReport(consolidated, ReportFormat.Cbom);
        CycloneDxBom? bom = JsonSerializer.Deserialize(cbomJson, ShieldJsonContext.Default.CycloneDxBom);
        Assert.NotNull(bom);
        Assert.Equal(9, bom!.Components.Count);

        string sarifJson = ShieldReportFormatter.FormatConsolidatedReport(consolidated, ReportFormat.Sarif);
        SarifLog? sarif = JsonSerializer.Deserialize(sarifJson, ShieldJsonContext.Default.SarifLog);
        Assert.NotNull(sarif);
        Assert.Equal(9, sarif!.Runs[0].Results.Count);
        Assert.Contains(sarif.Runs[0].Results, r => r.Locations[0].PhysicalLocation != null);
        Assert.Contains(sarif.Runs[0].Results, r => r.Locations[0].LogicalLocations != null);

        // When an additional classical-only TLS endpoint finding exists, REC-P1-TLS-HYBRID-KEX-NGINX IS included
        var classicalTlsProbe = new ProbeReport(
            Protocol: ProbeProtocol.Tls,
            Target: "legacy.example.internal:443",
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Succeeded: true,
            ErrorMessage: null,
            TlsDetails: null,
            SshDetails: null,
            Findings:
            [
                new CryptoFinding(
                    "SHIELD-PROBE-TLS-NO-HYBRID-OBSERVED",
                    "No Hybrid PQC Observed",
                    CryptoAssetKind.ProtocolEndpoint,
                    "X25519",
                    QuantumRisk.QuantumVulnerable,
                    CryptoSeverity.High,
                    MigrationPriority.P1,
                    "NIST FIPS 203",
                    "legacy.example.internal:443",
                    null,
                    "tls://legacy.example.internal:443",
                    "HybridPqcObserved=false",
                    "REC-P1-TLS-HYBRID-KEX-NGINX")
            ],
            Recommendations: Array.Empty<RecommendationItem>());

        ConsolidatedReport mixed = ConsolidatedReportBuilder.Build([scanReport], [hybridTlsProbe, classicalTlsProbe]);
        Assert.Contains(mixed.Recommendations, r => r.Id == "REC-P1-TLS-HYBRID-KEX-NGINX");
    }

    [Fact]
    public void PathHelpers_ExpandTilde_NormalizeSarifUri_AndSerializeEnumsAsStringsInAotJson()
    {
        string expectedHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(expectedHome))
        {
            Assert.Equal(expectedHome, SafeReportWriter.ExpandUserTilde("~"));
            Assert.Equal(Path.Combine(expectedHome, "sub", "out.json"), SafeReportWriter.ExpandUserTilde("~/sub/out.json"));
        }

        Assert.Equal("file:///C:/repo/src/Crypto.cs", ShieldDeclarations.NormalizeSarifUri(@"C:\repo\src\Crypto.cs"));
        Assert.Equal("file://server/share/Crypto.cs", ShieldDeclarations.NormalizeSarifUri(@"\\server\share\Crypto.cs"));
        Assert.Equal("src/Crypto.cs", ShieldDeclarations.NormalizeSarifUri(@"./src\Crypto.cs"));

        var diag = new ScanDiagnostic(
            Code: "PermissionDeniedDirectory",
            Path: "/etc/ssl/private",
            Detail: "Access denied",
            Category: DiagnosticCategory.PermissionDenied,
            PlainEnglishCause: "Protected key folder.",
            Remediation: "Run with sudo if authorized.");
        string diagJson = JsonSerializer.Serialize(diag, ShieldJsonContext.Default.ScanDiagnostic);
        Assert.Contains("\"PermissionDenied\"", diagJson, StringComparison.Ordinal);

        var probe = new ProbeReport(
            Protocol: ProbeProtocol.Tls,
            Target: "127.0.0.1:443",
            StartedAtUtc: DateTimeOffset.UtcNow,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Succeeded: false,
            ErrorMessage: "Connection refused",
            TlsDetails: null,
            SshDetails: null,
            Findings: Array.Empty<CryptoFinding>(),
            Recommendations: Array.Empty<RecommendationItem>(),
            ErrorKind: ProbeErrorKind.ConnectionRefused,
            ErrorCausePlainEnglish: "Host refused TCP connection.",
            ErrorRemediation: "Start service.");
        string probeJson = JsonSerializer.Serialize(probe, ShieldJsonContext.Default.ProbeReport);
        Assert.Contains("\"ConnectionRefused\"", probeJson, StringComparison.Ordinal);
        Assert.Contains("\"Tls\"", probeJson, StringComparison.Ordinal);
    }

    [Fact]
    public void SafeReportWriter_RejectsDanglingSymlink_AndScannerHandlesMultiTargetAndSystemDiscovery()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "GlacierShieldPathTests_" + Guid.NewGuid().ToString("N"));
        string validDir = Path.Combine(tempRoot, "valid");
        string missingDir = Path.Combine(tempRoot, "missing");
        Directory.CreateDirectory(validDir);
        File.WriteAllText(Path.Combine(validDir, "Sample.cs"), "var h = MD5.Create();");

        try
        {
            // Multi-target scan preserves valid target findings and logs TargetNotFound diagnostic
            ScanReport multi = Glacier.Shield.Core.Scanning.ShieldScanner.Scan([validDir, missingDir]);
            Assert.Contains(multi.Findings, f => f.RuleId == "SHIELD-SRC-MD5");
            Assert.Contains(multi.Diagnostics, d => d.Category == DiagnosticCategory.TargetNotFound && d.Path == Path.GetFullPath(missingDir));

            // System discovery completes safely without crashing
            ScanReport sysReport = Glacier.Shield.Core.Scanning.ShieldScanner.Scan(
                Array.Empty<string>(),
                new Glacier.Shield.Core.Scanning.ScanOptions { DiscoverSystemDefaults = true });
            if (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
            {
                Assert.Contains(sysReport.Diagnostics, d => d.Category == DiagnosticCategory.OsStoreNotScanned);
            }

            // Windows locked-file resilience test
            if (OperatingSystem.IsWindows())
            {
                string lockedFile = Path.Combine(validDir, "locked.cs");
                File.WriteAllText(lockedFile, "var x = MD5.Create();");
                using var lockStream = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                ScanReport lockedReport = Glacier.Shield.Core.Scanning.ShieldScanner.Scan([validDir]);
                Assert.Contains(lockedReport.Diagnostics, d => d.Category == DiagnosticCategory.FileLocked && d.Path == lockedFile);
                Assert.True(lockedReport.Summary.IoErrorCount >= 1);
            }

            // Symlink tests when OS / privileges allow creating symlinks
            string danglingLink = Path.Combine(tempRoot, "dangling_out.md");
            string nonexistentTarget = Path.Combine(tempRoot, "never_created.md");
            bool symlinkCreated = false;
            try
            {
                File.CreateSymbolicLink(danglingLink, nonexistentTarget);
                symlinkCreated = true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                // Windows without Developer Mode / SeCreateSymbolicLinkPrivilege skips symlink creation cleanly
            }

            if (symlinkCreated)
            {
                Assert.Throws<UnauthorizedAccessException>(() =>
                    SafeReportWriter.WriteReport(danglingLink, "must-not-follow", overwriteReport: true));
                Assert.False(File.Exists(nonexistentTarget));
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }
}
