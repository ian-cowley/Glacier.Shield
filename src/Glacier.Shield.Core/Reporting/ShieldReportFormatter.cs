namespace Glacier.Shield.Core.Reporting;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Entropy;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Recommendations;
using Glacier.Shield.Core.Serialization;

/// <summary>
/// Renders scan, probe, recommendation, and consolidated outputs across Text, Markdown,
/// standalone Obsidian/Glacial-Cyan HTML, native JSON, CycloneDX 1.6 CBOM, and SARIF 2.1.0,
/// unconditionally embedding <see cref="ShieldDeclarations"/>.
/// </summary>
public static class ShieldReportFormatter
{
    private const string SarifSchemaUrl = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
    private const string PqcGuideRelativeLink = "docs/pqc-guide.md";

    private static readonly JsonWriterOptions JsonWriterOpts = new() { Indented = true };

    public static int EvaluateExitCode(IReadOnlyList<CryptoFinding> findings, FailOnLevel failOn, bool operationSucceeded = true)
    {
        if (!operationSucceeded)
        {
            return 2;
        }

        if (failOn == FailOnLevel.None || findings == null || findings.Count == 0)
        {
            return 0;
        }

        MigrationPriority threshold = failOn switch
        {
            FailOnLevel.P0 => MigrationPriority.P0,
            FailOnLevel.P1 => MigrationPriority.P1,
            FailOnLevel.P2 => MigrationPriority.P2,
            _ => MigrationPriority.Info
        };

        foreach (CryptoFinding f in findings)
        {
            if (f.Priority >= threshold)
            {
                return 1;
            }
        }

        return 0;
    }

    public static string FormatScanReport(ScanReport report, ReportFormat format)
    {
        ArgumentNullException.ThrowIfNull(report);

        return format switch
        {
            ReportFormat.Cbom => BuildCbom(report.CompletedAtUtc, report.Findings, report.Recommendations, report.Summary.FilesSkipped, report.Diagnostics.Count),
            ReportFormat.Sarif => BuildSarif(report.Findings, executionSuccessful: true, isProbe: false, report.Summary.FilesSkipped, report.Diagnostics.Count),
            ReportFormat.Html => FormatScanHtml(report),
            ReportFormat.Json => FormatScanJson(report),
            ReportFormat.Markdown => FormatScanMarkdown(report),
            _ => FormatScanText(report)
        };
    }

    public static string FormatProbeReport(ProbeReport report, ReportFormat format)
    {
        ArgumentNullException.ThrowIfNull(report);

        return format switch
        {
            ReportFormat.Cbom => BuildCbom(report.CompletedAtUtc, report.Findings, report.Recommendations),
            ReportFormat.Sarif => BuildSarif(report.Findings, executionSuccessful: report.Succeeded, isProbe: true),
            ReportFormat.Html => FormatProbeHtml(report),
            ReportFormat.Json => FormatProbeJson(report),
            ReportFormat.Markdown => FormatProbeMarkdown(report),
            _ => FormatProbeText(report)
        };
    }

    public static string FormatRecommendReport(RecommendReport report, ReportFormat format)
    {
        ArgumentNullException.ThrowIfNull(report);

        return format switch
        {
            ReportFormat.Cbom => BuildCbom(report.GeneratedAtUtc, Array.Empty<CryptoFinding>(), report.Recommendations),
            ReportFormat.Sarif => BuildSarif(Array.Empty<CryptoFinding>(), executionSuccessful: true, isProbe: false),
            ReportFormat.Html => FormatRecommendHtml(report),
            ReportFormat.Json => FormatRecommendJson(report),
            ReportFormat.Markdown => FormatRecommendMarkdown(report),
            _ => FormatRecommendText(report)
        };
    }

    public static string FormatConsolidatedReport(ConsolidatedReport report, ReportFormat format)
    {
        ArgumentNullException.ThrowIfNull(report);

        int filesSkipped = report.ScanReports.Sum(static s => s.Summary.FilesSkipped);
        int diagCount = report.ScanReports.Sum(static s => s.Diagnostics.Count);

        return format switch
        {
            ReportFormat.Cbom => BuildCbom(report.GeneratedAtUtc, report.AllFindings, report.Recommendations, filesSkipped, diagCount),
            ReportFormat.Sarif => BuildSarif(report.AllFindings, executionSuccessful: report.AllOperationsSucceeded, isProbe: false, filesSkipped, diagCount),
            ReportFormat.Html => FormatConsolidatedHtml(report),
            ReportFormat.Json => FormatConsolidatedJson(report),
            ReportFormat.Markdown => FormatConsolidatedMarkdown(report),
            _ => FormatConsolidatedText(report)
        };
    }

    public static string FormatEntropyReport(
        EntropyAssessmentReport report,
        ReportFormat format,
        HybridEntropyAttestation? attestation = null)
    {
        ArgumentNullException.ThrowIfNull(report);

        return format switch
        {
            ReportFormat.Json => FormatEntropyJson(report),
            ReportFormat.Markdown => FormatEntropyMarkdown(report, attestation),
            _ => FormatEntropyText(report, attestation)
        };
    }

    private static string FormatEntropyJson(EntropyAssessmentReport report)
    {
        string payload = JsonSerializer.Serialize(report, ShieldJsonContext.Default.EntropyAssessmentReport);
        return WrapJsonWithDeclarations("entropy", payload);
    }

    public static string FormatEntropySelfTestReport(EntropyStartupSelfTestResult result, ReportFormat format)
    {
        ArgumentNullException.ThrowIfNull(result);

        if (format == ReportFormat.Json)
        {
            string payload = JsonSerializer.Serialize(result, ShieldJsonContext.Default.EntropyStartupSelfTestResult);
            return WrapJsonWithDeclarations("entropy-self-test", payload);
        }

        var sb = new StringBuilder();
        AppendTextTopReadOnlyBadge(sb);
        sb.AppendLine();
        sb.AppendLine("=== Glacier.Shield Entropy Startup Self-Test ===");
        sb.AppendLine($"Status:              {(result.Passed ? "PASS" : "FAIL")}");
        sb.AppendLine($"Sample Size:         {result.SampleBytes} bytes per stream");
        sb.AppendLine($"Elapsed:             {result.ElapsedMs.ToString("F2", CultureInfo.InvariantCulture)} ms");
        sb.AppendLine($"OS CSPRNG Health:    {(result.OsHealthPassed ? "PASS" : "FAIL")} (maxRun={result.OsMaxRunLength}, cutoff={result.RepetitionCutoff}, distinctBlocks={result.OsDistinctBlocks})");
        sb.AppendLine($"Hybrid Seed Health:  {(result.HybridHealthPassed ? "PASS" : "FAIL")} (maxRun={result.HybridMaxRunLength}, cutoff={result.RepetitionCutoff}, distinctFromOs={result.HybridDistinctFromOs})");
        if (result.GauntletReport != null)
        {
            sb.AppendLine($"Full Gauntlet:       {result.GauntletReport.Verdict.ToString().ToUpperInvariant()} (H1={result.GauntletReport.ShannonEntropyBitsPerByte.ToString("F4", CultureInfo.InvariantCulture)}, H_inf={result.GauntletReport.MinEntropyBitsPerByte.ToString("F4", CultureInfo.InvariantCulture)}, MarsagliaP={result.GauntletReport.MarsagliaKsPValue.ToString("E2", CultureInfo.InvariantCulture)})");
        }
        if (result.FailureReasons.Count > 0)
        {
            sb.AppendLine("Failure Reasons:");
            foreach (string reason in result.FailureReasons)
            {
                sb.AppendLine($"  - {reason}");
            }
        }
        sb.AppendLine();
        AppendTextLegalFooter(sb, result.CheckedAtUtc);
        return sb.ToString();
    }

    private static string FormatEntropyText(EntropyAssessmentReport report, HybridEntropyAttestation? attestation)
    {
        var sb = new StringBuilder();
        AppendTextTopReadOnlyBadge(sb);
        sb.AppendLine();
        sb.AppendLine("=== Glacier.Shield Entropy Health Gauntlet ===");
        sb.AppendLine($"Source:              {ShieldDeclarations.SanitizeUntrustedSingleLine(report.SourceLabel, 160)}");
        sb.AppendLine($"Verdict:             {report.Verdict.ToString().ToUpperInvariant()}");
        sb.AppendLine($"Sample Size:         {report.SampleBytes} bytes ({report.SampleBits} bits)");
        sb.AppendLine($"Shannon H1:          {report.ShannonEntropyBitsPerByte.ToString("F5", CultureInfo.InvariantCulture)} bits/byte");
        sb.AppendLine($"Min-Entropy H_inf:   {report.MinEntropyBitsPerByte.ToString("F5", CultureInfo.InvariantCulture)} bits/byte");
        sb.AppendLine($"Monobit Test:        ones={report.OnesFraction.ToString("F6", CultureInfo.InvariantCulture)} p={report.MonobitPValue.ToString("E3", CultureInfo.InvariantCulture)}");
        sb.AppendLine($"Byte Chi-Square:     stat={report.ByteChiSquareStat.ToString("F2", CultureInfo.InvariantCulture)} df=255 p={report.ByteChiSquarePValue.ToString("E3", CultureInfo.InvariantCulture)}");
        sb.AppendLine($"Runs Test (SP800-22): p={report.RunsPValue.ToString("E3", CultureInfo.InvariantCulture)}");
        sb.AppendLine($"Max |Autocorr| (1-16): {report.MaxAbsAutocorrelation.ToString("F5", CultureInfo.InvariantCulture)}");
        sb.AppendLine($"ZLib Ratio:          {report.CompressionRatio.ToString("F5", CultureInfo.InvariantCulture)}");
        sb.AppendLine($"Marsaglia (9,-6,1):  triplets={report.MarsagliaTripletsEvaluated} zeroFrac={report.MarsagliaModZeroFraction.ToString("F6", CultureInfo.InvariantCulture)} ks={report.MarsagliaKsStat.ToString("F5", CultureInfo.InvariantCulture)} p={report.MarsagliaKsPValue.ToString("E3", CultureInfo.InvariantCulture)} emptyBins={report.MarsagliaEmptyBinFraction.ToString("F4", CultureInfo.InvariantCulture)}");
        Sp80090BHealthResult h = report.Sp80090BHealth;
        sb.AppendLine($"SP 800-90B RCT:      {(h.RepetitionCountPassed ? "PASS" : "FAIL")} (maxRun={h.MaxRunLength}, cutoff={h.RepetitionCutoff})");
        sb.AppendLine($"SP 800-90B APT:      {(h.AdaptiveProportionPassed ? "PASS" : "FAIL")} (maxWindow={h.MaxWindowCount}, cutoff={h.AdaptiveCutoff}, W={h.WindowSize})");
        if (report.MinEntropyBitsPerByte > 0.0)
        {
            sb.AppendLine($"LHL Input (256b+64b): {report.RequiredRawBytesForSecurityTarget(256.0, 64.0)} raw bytes required");
        }
        if (attestation != null)
        {
            sb.AppendLine($"Hybrid Seeder:       osSeed={attestation.OsCsprngSeedBytes}B jitterRaw={attestation.RawJitterBytesHarvested}B ({attestation.ConditioningRatio}:1) threadRace={attestation.UsedThreadRaceJitter} jitterHealth={(attestation.JitterHealthPassed ? "PASS" : "WARN")} elapsed={attestation.ElapsedMs.ToString("F2", CultureInfo.InvariantCulture)}ms");
        }
        if (report.FailureReasons.Count > 0)
        {
            sb.AppendLine("Failed Checks:");
            foreach (string reason in report.FailureReasons)
            {
                sb.AppendLine($"  - {reason}");
            }
        }
        sb.AppendLine();
        AppendTextLegalFooter(sb, report.EvaluatedAtUtc);
        return sb.ToString();
    }

    private static string FormatEntropyMarkdown(EntropyAssessmentReport report, HybridEntropyAttestation? attestation)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Glacier.Shield Entropy Health Gauntlet — `{ShieldDeclarations.SanitizeUntrustedSingleLine(report.SourceLabel, 120)}`");
        sb.AppendLine();
        sb.AppendLine($"> **Verdict:** `{report.Verdict.ToString().ToUpperInvariant()}` | **Sample:** `{report.SampleBytes}` bytes (`{report.SampleBits}` bits) | **Read-Only:** Yes");
        sb.AppendLine();
        sb.AppendLine("| Metric | Value |");
        sb.AppendLine("| :--- | :--- |");
        sb.AppendLine($"| Shannon Entropy (`H1`) | `{report.ShannonEntropyBitsPerByte.ToString("F5", CultureInfo.InvariantCulture)}` bits/byte |");
        sb.AppendLine($"| Min-Entropy (`H_inf`) | `{report.MinEntropyBitsPerByte.ToString("F5", CultureInfo.InvariantCulture)}` bits/byte |");
        sb.AppendLine($"| Monobit Frequency | ones=`{report.OnesFraction.ToString("F6", CultureInfo.InvariantCulture)}`, p=`{report.MonobitPValue.ToString("E3", CultureInfo.InvariantCulture)}` |");
        sb.AppendLine($"| Byte Chi-Square (`df=255`) | stat=`{report.ByteChiSquareStat.ToString("F2", CultureInfo.InvariantCulture)}`, p=`{report.ByteChiSquarePValue.ToString("E3", CultureInfo.InvariantCulture)}` |");
        sb.AppendLine($"| Runs Test (SP 800-22) | p=`{report.RunsPValue.ToString("E3", CultureInfo.InvariantCulture)}` |");
        sb.AppendLine($"| Max \\|Autocorr\\| (lags 1–16) | `{report.MaxAbsAutocorrelation.ToString("F5", CultureInfo.InvariantCulture)}` |");
        sb.AppendLine($"| ZLib Compression Ratio | `{report.CompressionRatio.ToString("F5", CultureInfo.InvariantCulture)}` |");
        sb.AppendLine($"| Marsaglia `(9,-6,1)` Spectral | zeroFrac=`{report.MarsagliaModZeroFraction.ToString("F6", CultureInfo.InvariantCulture)}`, KS=`{report.MarsagliaKsStat.ToString("F5", CultureInfo.InvariantCulture)}`, p=`{report.MarsagliaKsPValue.ToString("E3", CultureInfo.InvariantCulture)}`, emptyBins=`{report.MarsagliaEmptyBinFraction.ToString("F4", CultureInfo.InvariantCulture)}` |");
        Sp80090BHealthResult h = report.Sp80090BHealth;
        sb.AppendLine($"| SP 800-90B RCT | `{(h.RepetitionCountPassed ? "PASS" : "FAIL")}` (maxRun=`{h.MaxRunLength}`, cutoff=`{h.RepetitionCutoff}`) |");
        sb.AppendLine($"| SP 800-90B APT (`W={h.WindowSize}`) | `{(h.AdaptiveProportionPassed ? "PASS" : "FAIL")}` (maxWindow=`{h.MaxWindowCount}`, cutoff=`{h.AdaptiveCutoff}`) |");
        if (attestation != null)
        {
            sb.AppendLine($"| Hybrid Seeder | osSeed=`{attestation.OsCsprngSeedBytes}` B, jitterRaw=`{attestation.RawJitterBytesHarvested}` B (`{attestation.ConditioningRatio}:1`), threadRace=`{attestation.UsedThreadRaceJitter}` |");
        }
        if (report.FailureReasons.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("## Failed Checks");
            foreach (string reason in report.FailureReasons)
            {
                sb.AppendLine($"- `{reason}`");
            }
        }
        sb.AppendLine();
        AppendMarkdownLegalFooter(sb, report.EvaluatedAtUtc);
        return sb.ToString();
    }

    // -------------------------------------------------------------------------
    // Plain-Text (Console) Formatting
    // -------------------------------------------------------------------------

    private static string FormatScanText(ScanReport report)
    {
        IReadOnlyList<TopActionSummary> topActions = ResolveTopActions(report.TopActions, report.Findings, report.Recommendations);
        var sb = new StringBuilder();
        AppendTextTopReadOnlyBadge(sb);
        sb.AppendLine();
        sb.AppendLine("=== Glacier.Shield Read-Only Scan Summary ===");
        sb.AppendLine($"Verdict:             {ComputeVerdictText(report.Summary.P0Count, report.Summary.P1Count, report.Summary.P2Count, report.Summary.HybridOrPqcCount, allProbesOk: true)}");
        sb.AppendLine($"Targets:             {string.Join(", ", report.ScannedTargets.Select(static t => ShieldDeclarations.SanitizeUntrustedSingleLine(t, 260)))}");
        sb.AppendLine($"Files Scanned:       {report.Summary.FilesScanned} (Skipped: {report.Summary.FilesSkipped}, Dirs Visited: {report.Summary.DirectoriesVisited}, Dirs Skipped: {report.Summary.DirectoriesSkipped})");
        sb.AppendLine($"Scorecard:           P0 Fix Now={report.Summary.P0Count} | P1 Plan Upgrade={report.Summary.P1Count} | P2 Harden={report.Summary.P2Count} | Info PQC-Ready={report.Summary.HybridOrPqcCount}");
        sb.AppendLine();

        AppendTopActionsText(sb, topActions);
        AppendGroupedFindingsText(sb, report.Findings);
        AppendDiagnosticsText(sb, report.Diagnostics);
        AppendRecommendationsText(sb, report.Recommendations);
        AppendTextLegalFooter(sb, report.CompletedAtUtc);
        return sb.ToString();
    }

    private static string FormatProbeText(ProbeReport report)
    {
        IReadOnlyList<TopActionSummary> topActions = ResolveTopActions(report.TopActions, report.Findings, report.Recommendations);
        var sb = new StringBuilder();
        AppendTextTopReadOnlyBadge(sb);
        sb.AppendLine();
        sb.AppendLine($"=== Glacier.Shield Passive {report.Protocol.ToString().ToUpperInvariant()} Probe ===");
        sb.AppendLine($"Target:    {report.Target}");
        sb.AppendLine($"Status:    {(report.Succeeded ? "Connected (passive read-only inspection)" : "Blocked / Failed")}");
        if (!report.Succeeded)
        {
            (string cause, string hint, string rawErr) = DescribeProbeFailure(report);
            sb.AppendLine($"Cause:     {cause}");
            sb.AppendLine($"Next Step: {hint}");
            if (!string.IsNullOrWhiteSpace(rawErr))
            {
                sb.AppendLine($"Detail:    {rawErr}");
            }
        }

        if (report.TlsDetails is { } tls)
        {
            sb.AppendLine($"Negotiated Protocol:  {tls.NegotiatedProtocol} ({tls.NegotiatedCipherSuite})");
            sb.AppendLine($"Certificate Health:   {(tls.CertificateTrusted ? "Trusted" : $"Untrusted ({tls.SslPolicyErrorsSummary})")}");
            sb.AppendLine($"Leaf Public Key:      {tls.CertificatePublicKeyAlgorithm} (Sig: {tls.CertificateSignatureAlgorithm})");
            sb.AppendLine($"Leaf Subject:         {ShieldDeclarations.SanitizeUntrustedSingleLine(tls.CertificateSubject, 180)}");
            sb.AppendLine($"Hybrid PQC Observed:  {(tls.HybridPqcObserved ? $"Yes ({tls.ObservedHybridGroup ?? "Hybrid PQC"})" : "No (Classical only)")} — {ShieldDeclarations.SanitizeUntrustedSingleLine(tls.HybridCheckNote, 200)}");
            if (tls.Tls12FallbackChecked)
            {
                sb.AppendLine($"TLS 1.2 Fallback:     {(tls.Tls12Accepted == true ? $"Accepted ({tls.Tls12CipherSuite ?? "unknown"}) — downgrade risk" : "Rejected (TLS 1.3 enforced)")}");
            }
        }

        if (report.SshDetails is { } ssh)
        {
            sb.AppendLine($"Server Banner:        {ssh.ServerBanner}");
            sb.AppendLine($"Hybrid PQC KEX:       {(ssh.HybridPqcOffered ? $"Offered ({string.Join(", ", ssh.OfferedHybridKexAlgorithms)})" : "Classical Only (no ML-KEM/NTRU hybrid)")}");
            sb.AppendLine($"KEX Algorithms:       {SummarizeList(ssh.KexAlgorithms, 5)}");
            sb.AppendLine($"Host Key Algorithms:  {SummarizeList(ssh.ServerHostKeyAlgorithms, 5)}");
            sb.AppendLine($"Ciphers (C2S):        {SummarizeList(ssh.EncryptionAlgorithmsC2S, 5)}");
            sb.AppendLine($"MACs (C2S):           {SummarizeList(ssh.MacAlgorithmsC2S, 5)}");
        }

        sb.AppendLine();
        AppendTopActionsText(sb, topActions);
        AppendGroupedFindingsText(sb, report.Findings);
        AppendRecommendationsText(sb, report.Recommendations);
        AppendTextLegalFooter(sb, report.CompletedAtUtc);
        return sb.ToString();
    }

    private static string FormatRecommendText(RecommendReport report)
    {
        var sb = new StringBuilder();
        AppendTextTopReadOnlyBadge(sb);
        sb.AppendLine();
        sb.AppendLine($"=== Glacier.Shield Advisory Migration Recommendations (Profile: {report.Profile}) ===");
        sb.AppendLine();
        AppendRecommendationsText(sb, report.Recommendations);
        AppendTextLegalFooter(sb, report.GeneratedAtUtc);
        return sb.ToString();
    }

    private static string FormatConsolidatedText(ConsolidatedReport report)
    {
        IReadOnlyList<TopActionSummary> topActions = ResolveTopActions(report.TopActions, report.AllFindings, report.Recommendations);
        int totalSkipped = report.ScanReports.Sum(static s => s.Summary.FilesSkipped);
        var allDiags = report.ScanReports.SelectMany(static s => s.Diagnostics).ToArray();

        var sb = new StringBuilder();
        AppendTextTopReadOnlyBadge(sb);
        sb.AppendLine();
        sb.AppendLine("=== Glacier.Shield Consolidated Read-Only Readiness Summary ===");
        sb.AppendLine($"Verdict:             {ComputeVerdictText(report.P0Count, report.P1Count, report.P2Count, report.InfoCount, report.AllOperationsSucceeded)}");
        sb.AppendLine($"Repos/Paths Scanned: {report.ScanReports.Count} (Files Scanned: {report.TotalFilesScanned}, Skipped: {totalSkipped})");
        sb.AppendLine($"Live Endpoints:      {report.ProbeReports.Count} (All Succeeded: {report.AllOperationsSucceeded})");
        sb.AppendLine($"Scorecard:           P0 Fix Now={report.P0Count} | P1 Plan Upgrade={report.P1Count} | P2 Harden={report.P2Count} | Info PQC-Ready={report.InfoCount}");
        sb.AppendLine();

        AppendTopActionsText(sb, topActions);

        sb.AppendLine("--- Live Network Probe Summary ---");
        if (report.ProbeReports.Count == 0)
        {
            sb.AppendLine("No live network probes requested.");
        }
        else
        {
            foreach (ProbeReport probe in report.ProbeReports)
            {
                if (!probe.Succeeded)
                {
                    (string cause, string hint, _) = DescribeProbeFailure(probe);
                    sb.AppendLine($"[{probe.Protocol.ToString().ToUpperInvariant()}] {probe.Target} | FAILED | {cause} | {hint}");
                }
                else
                {
                    (string versionCipher, string hybridStatus, string fallbackOrWeak, string certTrust) = DescribeProbeColumns(probe);
                    sb.AppendLine($"[{probe.Protocol.ToString().ToUpperInvariant()}] {probe.Target} | OK | {versionCipher} | Hybrid={hybridStatus} | Legacy/Weak={fallbackOrWeak} | Cert={certTrust}");
                }
            }
        }
        sb.AppendLine();

        sb.AppendLine("--- Repository / Directory Scan Summary ---");
        if (report.ScanReports.Count == 0)
        {
            sb.AppendLine("No filesystem targets scanned.");
        }
        else
        {
            foreach (ScanReport scan in report.ScanReports)
            {
                string targets = string.Join(", ", scan.ScannedTargets.Select(static t => ShieldDeclarations.SanitizeUntrustedSingleLine(t, 200)));
                sb.AppendLine($"{targets} | Files={scan.Summary.FilesScanned} | P0={scan.Summary.P0Count} P1={scan.Summary.P1Count} P2={scan.Summary.P2Count} Info={scan.Summary.InfoCount} | Skipped={scan.Summary.FilesSkipped} Notices={scan.Diagnostics.Count}");
            }
        }
        sb.AppendLine();

        AppendDiagnosticsText(sb, allDiags);
        AppendGroupedFindingsText(sb, report.AllFindings);
        AppendRecommendationsText(sb, report.Recommendations);
        AppendTextLegalFooter(sb, report.GeneratedAtUtc);
        return sb.ToString();
    }

    private static void AppendTextTopReadOnlyBadge(StringBuilder sb)
    {
        sb.AppendLine($"{ShieldDeclarations.ToolName} v{ShieldDeclarations.ToolVersion} | STRICTLY READ-ONLY (updates nothing) | Ruleset={ShieldDeclarations.RulesetDateUtc}");
    }

    private static void AppendTextLegalFooter(StringBuilder sb, DateTimeOffset generatedAtUtc)
    {
        sb.AppendLine("--- Legal Notice & Point-in-Time Cutoff ---");
        sb.AppendLine(ShieldDeclarations.GetBannerText());
        sb.AppendLine($"Generated (UTC): {generatedAtUtc:O} | CodeDateUtc={ShieldDeclarations.CodeChangeDateUtc} | RulesetDateUtc={ShieldDeclarations.RulesetDateUtc} | Guide: {PqcGuideRelativeLink}");
    }

    private static void AppendTopActionsText(StringBuilder sb, IReadOnlyList<TopActionSummary> actions)
    {
        sb.AppendLine("--- Top 3 Priority Actions ---");
        if (actions.Count == 0)
        {
            sb.AppendLine("No immediate P0/P1/P2 remediation actions required.");
            sb.AppendLine();
            return;
        }

        foreach (TopActionSummary act in actions)
        {
            string samples = act.SampleTargets.Count > 0 ? $" | Examples: {string.Join(", ", act.SampleTargets.Select(static s => ShieldDeclarations.SanitizeUntrustedSingleLine(s, 90)))}" : string.Empty;
            sb.AppendLine($"{act.Rank}. [{FormatPriorityPlain(act.Priority)}] {act.ActionTitle} ({act.AffectedCount} affected{samples})");
            sb.AppendLine($"   Why: {act.WhyItMattersPlainEnglish}");
        }
        sb.AppendLine();
    }

    private static void AppendGroupedFindingsText(StringBuilder sb, IReadOnlyList<CryptoFinding> findings)
    {
        sb.AppendLine("--- Findings Summary (Plain English) ---");
        if (findings.Count == 0)
        {
            sb.AppendLine("No cryptographic findings recorded.");
            sb.AppendLine();
            return;
        }

        foreach (GroupedFindingDetail row in BuildGroupedFindingDetails(findings))
        {
            sb.AppendLine($"[{FormatPriorityPlain(row.Priority)}] {row.RuleId} x{row.Count} — {row.Sample.Title}");
            sb.AppendLine($"  What was found: {row.Guidance.WhatWasFound}");
            sb.AppendLine($"  Why it matters: {row.Guidance.WhyItMatters}");
            sb.AppendLine($"  What to do:     {row.Guidance.WhatToDoNext}");
            sb.AppendLine($"  Locations:      {row.LocationsSummary}");
            if (!string.IsNullOrWhiteSpace(row.Guidance.ReferenceUrl))
            {
                sb.AppendLine($"  Learn more:     {row.Guidance.ReferenceUrl}");
            }
        }
        sb.AppendLine();
    }

    private static void AppendDiagnosticsText(StringBuilder sb, IReadOnlyList<ScanDiagnostic> diagnostics)
    {
        if (diagnostics.Count == 0)
        {
            return;
        }

        sb.AppendLine("--- Coverage & Access Notices (Read-Only Skips) ---");
        sb.AppendLine("Note: Skipped paths were left untouched for safety or permissions; all accessible files were still scanned.");
        foreach (GroupedDiagnosticRow grp in BuildGroupedDiagnostics(diagnostics))
        {
            sb.AppendLine($"* {grp.Label} ({grp.Count}): {grp.PlainEnglishCause}");
            sb.AppendLine($"  Tip: {grp.Remediation}");
            sb.AppendLine($"  Sample paths: {grp.SamplePaths}");
        }
        sb.AppendLine();
    }

    private static void AppendRecommendationsText(StringBuilder sb, IReadOnlyList<RecommendationItem> recs)
    {
        sb.AppendLine("--- Advisory Migration Recommendations ---");
        if (recs.Count == 0)
        {
            sb.AppendLine("No action items generated.");
            sb.AppendLine();
            return;
        }

        foreach (RecommendationItem rec in recs)
        {
            sb.AppendLine($"[{FormatPriorityPlain(rec.Priority)}] {rec.Id} ({rec.Stack}): {rec.Title}");
            if (!string.IsNullOrWhiteSpace(rec.PlainEnglishSummary))
            {
                sb.AppendLine($"  Plain English: {rec.PlainEnglishSummary}");
            }
            sb.AppendLine($"  Technical Note: {rec.Rationale}");
            if (rec.ActionSteps is { Count: > 0 })
            {
                sb.AppendLine("  What to do next:");
                for (int i = 0; i < rec.ActionSteps.Count; i++)
                {
                    sb.AppendLine($"    {i + 1}. {rec.ActionSteps[i]}");
                }
            }
            sb.AppendLine($"  Standards: {rec.StandardsReference}");
            if (rec.ReferenceLinks is { Count: > 0 })
            {
                sb.AppendLine($"  Links:     {string.Join(" | ", rec.ReferenceLinks.Select(static l => $"{l.Label}: {l.Url}"))}");
            }
            sb.AppendLine($"  Warning:   {rec.SnippetWarning}");
            sb.AppendLine("  Illustrative Snippet:");
            sb.AppendLine(rec.IllustrativeSnippet);
            sb.AppendLine();
        }
    }

    // -------------------------------------------------------------------------
    // Markdown Formatting
    // -------------------------------------------------------------------------

    private static string FormatScanMarkdown(ScanReport report)
    {
        IReadOnlyList<TopActionSummary> topActions = ResolveTopActions(report.TopActions, report.Findings, report.Recommendations);
        var sb = new StringBuilder();
        AppendMarkdownTopHeader(sb, "Glacier.Shield Read-Only Cryptographic Scan Report");
        sb.AppendLine();
        sb.AppendLine("## Executive Summary");
        sb.AppendLine();
        sb.AppendLine("| Metric | Value |");
        sb.AppendLine("| :--- | :--- |");
        sb.AppendLine($"| Verdict | {EscapeMarkdownCell(ComputeVerdictText(report.Summary.P0Count, report.Summary.P1Count, report.Summary.P2Count, report.Summary.HybridOrPqcCount, allProbesOk: true))} |");
        sb.AppendLine($"| Targets | `{string.Join(", ", report.ScannedTargets.Select(static t => ShieldDeclarations.SanitizeUntrustedSingleLine(t, 200)))}` |");
        sb.AppendLine($"| Files Scanned / Skipped | {report.Summary.FilesScanned} scanned / {report.Summary.FilesSkipped} skipped (Dirs visited: {report.Summary.DirectoriesVisited}, skipped: {report.Summary.DirectoriesSkipped}) |");
        sb.AppendLine($"| Priority Scorecard | **P0 (Fix Now):** {report.Summary.P0Count} · **P1 (Plan Upgrade):** {report.Summary.P1Count} · **P2 (Harden):** {report.Summary.P2Count} · **Info (PQC/Hybrid Ready):** {report.Summary.HybridOrPqcCount} |");
        sb.AppendLine($"| Code / Ruleset Date (UTC) | `{ShieldDeclarations.CodeChangeDateUtc}` / `{ShieldDeclarations.RulesetDateUtc}` |");
        sb.AppendLine();

        AppendTopActionsMarkdown(sb, topActions);
        AppendDiagnosticsMarkdown(sb, report.Diagnostics);
        AppendGroupedFindingsMarkdown(sb, report.Findings);
        AppendRecommendationsMarkdown(sb, report.Recommendations);
        AppendMarkdownLegalFooter(sb, report.CompletedAtUtc);
        return sb.ToString();
    }

    private static string FormatProbeMarkdown(ProbeReport report)
    {
        IReadOnlyList<TopActionSummary> topActions = ResolveTopActions(report.TopActions, report.Findings, report.Recommendations);
        var sb = new StringBuilder();
        AppendMarkdownTopHeader(sb, $"Glacier.Shield Passive {report.Protocol.ToString().ToUpperInvariant()} Probe Report");
        sb.AppendLine();
        sb.AppendLine("## Executive Summary");
        sb.AppendLine();
        sb.AppendLine($"- **Target:** `{EscapeMarkdownCell(report.Target)}`");
        sb.AppendLine($"- **Probe Status:** `{(report.Succeeded ? "Connected (passive read-only)" : "Blocked / Failed")}`");
        if (!report.Succeeded)
        {
            (string cause, string hint, string rawErr) = DescribeProbeFailure(report);
            sb.AppendLine($"- **What Happened:** {EscapeMarkdownCell(cause)}");
            sb.AppendLine($"- **What To Do Next:** {EscapeMarkdownCell(hint)}");
            if (!string.IsNullOrWhiteSpace(rawErr))
            {
                sb.AppendLine($"- **Technical Detail:** `{EscapeMarkdownCell(rawErr)}`");
            }
        }

        if (report.TlsDetails is { } tls)
        {
            sb.AppendLine($"- **Negotiated Protocol / Cipher:** `{tls.NegotiatedProtocol}` / `{tls.NegotiatedCipherSuite}`");
            sb.AppendLine($"- **Certificate Trusted:** `{tls.CertificateTrusted}` (`{tls.SslPolicyErrorsSummary}`)");
            sb.AppendLine($"- **Leaf Key / Signature:** `{tls.CertificatePublicKeyAlgorithm}` / `{tls.CertificateSignatureAlgorithm}`");
            sb.AppendLine($"- **Hybrid PQC Observed:** `{tls.HybridPqcObserved}` — {ShieldDeclarations.SanitizeUntrustedSingleLine(tls.HybridCheckNote, 200)}");
            if (tls.Tls12FallbackChecked)
            {
                sb.AppendLine($"- **TLS 1.2 Fallback Accepted:** `{tls.Tls12Accepted}` (`{tls.Tls12CipherSuite ?? "none"}`)");
            }
        }

        if (report.SshDetails is { } ssh)
        {
            sb.AppendLine($"- **SSH Banner:** `{ssh.ServerBanner}`");
            sb.AppendLine($"- **Hybrid PQC KEX Offered:** `{ssh.HybridPqcOffered}` (`{string.Join(", ", ssh.OfferedHybridKexAlgorithms)}`)");
            sb.AppendLine($"- **KEX Algorithms:** `{SummarizeList(ssh.KexAlgorithms, 8)}`");
        }

        sb.AppendLine();
        AppendTopActionsMarkdown(sb, topActions);
        AppendGroupedFindingsMarkdown(sb, report.Findings);
        AppendRecommendationsMarkdown(sb, report.Recommendations);
        AppendMarkdownLegalFooter(sb, report.CompletedAtUtc);
        return sb.ToString();
    }

    private static string FormatRecommendMarkdown(RecommendReport report)
    {
        var sb = new StringBuilder();
        AppendMarkdownTopHeader(sb, $"Glacier.Shield Advisory Migration Recommendations (`{report.Profile}`)");
        sb.AppendLine();
        AppendRecommendationsMarkdown(sb, report.Recommendations);
        AppendMarkdownLegalFooter(sb, report.GeneratedAtUtc);
        return sb.ToString();
    }

    private static string FormatConsolidatedMarkdown(ConsolidatedReport report)
    {
        IReadOnlyList<TopActionSummary> topActions = ResolveTopActions(report.TopActions, report.AllFindings, report.Recommendations);
        int okProbes = report.ProbeReports.Count(static p => p.Succeeded);
        int failedProbes = report.ProbeReports.Count - okProbes;
        int totalSkipped = report.ScanReports.Sum(static s => s.Summary.FilesSkipped);
        var allDiags = report.ScanReports.SelectMany(static s => s.Diagnostics).ToArray();

        string overallStatus = report.AllOperationsSucceeded
            ? "All scans and live probes succeeded"
            : $"{failedProbes} live probe(s) unreachable/failed — accessible targets and scans remain valid";

        var sb = new StringBuilder();
        AppendMarkdownTopHeader(sb, "Glacier.Shield Consolidated Read-Only PQC Readiness Report");
        sb.AppendLine();

        sb.AppendLine("## Executive Summary");
        sb.AppendLine();
        sb.AppendLine("| Metric | Value |");
        sb.AppendLine("| :--- | :--- |");
        sb.AppendLine($"| Overall Verdict | {EscapeMarkdownCell(ComputeVerdictText(report.P0Count, report.P1Count, report.P2Count, report.InfoCount, report.AllOperationsSucceeded))} |");
        sb.AppendLine($"| Repos / Paths Scanned | {report.ScanReports.Count} ({report.TotalFilesScanned} files scanned, {totalSkipped} skipped) |");
        sb.AppendLine($"| Live Endpoints Probed | {report.ProbeReports.Count} ({okProbes} succeeded, {failedProbes} failed) |");
        sb.AppendLine($"| Priority Scorecard | **P0 (Fix Now):** {report.P0Count} · **P1 (Plan Upgrade):** {report.P1Count} · **P2 (Harden):** {report.P2Count} · **Info (PQC/Hybrid Ready):** {report.InfoCount} |");
        sb.AppendLine($"| Operational Status | {EscapeMarkdownCell(overallStatus)} |");
        sb.AppendLine();

        AppendTopActionsMarkdown(sb, topActions);

        sb.AppendLine("## Live Network Probe Summary");
        sb.AppendLine();
        if (report.ProbeReports.Count == 0)
        {
            sb.AppendLine("No live network probes requested.");
            sb.AppendLine();
        }
        else
        {
            sb.AppendLine("| Target | Protocol | Version / Cipher | Quantum Protection (Hybrid PQC) | Legacy / Weak Exposure | Cert Trust |");
            sb.AppendLine("| :--- | :--- | :--- | :--- | :--- | :--- |");
            foreach (ProbeReport probe in report.ProbeReports)
            {
                (string versionCipher, string hybridStatus, string fallbackOrWeak, string certTrust) = DescribeProbeColumns(probe);
                sb.AppendLine($"| `{EscapeMarkdownCell(probe.Target)}` | {probe.Protocol.ToString().ToUpperInvariant()} | {EscapeMarkdownCell(versionCipher)} | {EscapeMarkdownCell(hybridStatus)} | {EscapeMarkdownCell(fallbackOrWeak)} | {EscapeMarkdownCell(certTrust)} |");
            }
            sb.AppendLine();

            foreach (ProbeReport failed in report.ProbeReports.Where(static p => !p.Succeeded))
            {
                (string cause, string hint, _) = DescribeProbeFailure(failed);
                sb.AppendLine($"> [!NOTE]");
                sb.AppendLine($"> **Unreachable endpoint `{EscapeMarkdownCell(failed.Target)}`:** {EscapeMarkdownCell(cause)} *Next step:* {EscapeMarkdownCell(hint)}");
                sb.AppendLine();
            }

            CryptoFinding[] probeFindings = report.ProbeReports.SelectMany(static p => p.Findings).ToArray();
            if (probeFindings.Length > 0)
            {
                sb.AppendLine("### Live Probe Finding Details");
                sb.AppendLine();
                AppendFindingsTableMarkdown(sb, probeFindings);
            }
        }

        sb.AppendLine("## Repository / Directory Scan Summary");
        sb.AppendLine();
        if (report.ScanReports.Count == 0)
        {
            sb.AppendLine("No filesystem targets scanned.");
            sb.AppendLine();
        }
        else
        {
            sb.AppendLine("| Target | Files Scanned | P0 (Fix Now) | P1 (Upgrade) | P2 (Margin) | Info (PQC) | Coverage Notices |");
            sb.AppendLine("| :--- | ---: | ---: | ---: | ---: | ---: | :--- |");
            foreach (ScanReport scan in report.ScanReports)
            {
                string targets = string.Join(", ", scan.ScannedTargets.Select(static t => ShieldDeclarations.SanitizeUntrustedSingleLine(t, 160)));
                string diagSummary = $"{scan.Summary.FilesSkipped} skipped / {scan.Diagnostics.Count} notice(s)";
                sb.AppendLine($"| `{EscapeMarkdownCell(targets)}` | {scan.Summary.FilesScanned} | {scan.Summary.P0Count} | {scan.Summary.P1Count} | {scan.Summary.P2Count} | {scan.Summary.InfoCount} | {EscapeMarkdownCell(diagSummary)} |");
            }
            sb.AppendLine();
        }

        AppendDiagnosticsMarkdown(sb, allDiags);
        AppendGroupedFindingsMarkdown(sb, report.AllFindings);
        AppendRecommendationsMarkdown(sb, report.Recommendations);
        AppendMarkdownLegalFooter(sb, report.GeneratedAtUtc);
        return sb.ToString();
    }

    private static void AppendMarkdownTopHeader(StringBuilder sb, string heading)
    {
        sb.AppendLine($"# {heading}");
        sb.AppendLine();
        sb.AppendLine($"> [!NOTE]");
        sb.AppendLine($"> **Strictly Read-Only — Updates Nothing.** `Glacier.Shield` inspects files and handshakes without making edits. New to these terms? See the [Plain-English PQC Guide]({PqcGuideRelativeLink}).");
    }

    private static void AppendMarkdownLegalFooter(StringBuilder sb, DateTimeOffset generatedAtUtc)
    {
        sb.AppendLine("## Legal Notice, Knowledge Cutoff & Disclaimer");
        sb.AppendLine();
        sb.AppendLine("> [!WARNING]");
        sb.AppendLine($"> **{ShieldDeclarations.ReadOnlyStatement}**");
        sb.AppendLine($"> {ShieldDeclarations.KnowledgeCutoffStatement}");
        sb.AppendLine($"> {ShieldDeclarations.AdvisoryDisclaimerStatement}");
        sb.AppendLine(">");
        sb.AppendLine($"> `GeneratedUtc={generatedAtUtc:O}` | `CodeChangeDateUtc={ShieldDeclarations.CodeChangeDateUtc}` | `RulesetDateUtc={ShieldDeclarations.RulesetDateUtc}` | `Version={ShieldDeclarations.ToolVersion}`");
    }

    private static void AppendTopActionsMarkdown(StringBuilder sb, IReadOnlyList<TopActionSummary> actions)
    {
        sb.AppendLine("## Top 3 Priority Actions");
        sb.AppendLine();
        if (actions.Count == 0)
        {
            sb.AppendLine("No immediate P0, P1, or P2 actions needed based on scanned inputs.");
            sb.AppendLine();
            return;
        }

        foreach (TopActionSummary act in actions)
        {
            string samples = act.SampleTargets.Count > 0
                ? string.Join(", ", act.SampleTargets.Select(static s => $"`{EscapeMarkdownCell(s)}`"))
                : "none";
            sb.AppendLine($"{act.Rank}. **[{FormatPriorityPlain(act.Priority)}] {EscapeMarkdownCell(act.ActionTitle)}** ({act.AffectedCount} affected)");
            sb.AppendLine($"   - **Why it matters:** {EscapeMarkdownCell(act.WhyItMattersPlainEnglish)}");
            sb.AppendLine($"   - **Representative targets:** {samples}");
        }
        sb.AppendLine();
    }

    private static void AppendDiagnosticsMarkdown(StringBuilder sb, IReadOnlyList<ScanDiagnostic> diagnostics)
    {
        if (diagnostics.Count == 0)
        {
            return;
        }

        sb.AppendLine("## Coverage & Access Notices");
        sb.AppendLine();
        sb.AppendLine("`Glacier.Shield` skipped the items below safely without altering permissions or content. Results for all accessible files remain complete.");
        sb.AppendLine();
        sb.AppendLine("| Category | Count | Plain-English Reason | What To Do |");
        sb.AppendLine("| :--- | ---: | :--- | :--- |");
        foreach (GroupedDiagnosticRow grp in BuildGroupedDiagnostics(diagnostics))
        {
            sb.AppendLine($"| {EscapeMarkdownCell(grp.Label)} | {grp.Count} | {EscapeMarkdownCell(grp.PlainEnglishCause)} | {EscapeMarkdownCell(grp.Remediation)} |");
        }
        sb.AppendLine();
        sb.AppendLine("<details>");
        sb.AppendLine($"<summary>View sample skipped paths ({diagnostics.Count} total notice(s))</summary>");
        sb.AppendLine();
        foreach (ScanDiagnostic diag in diagnostics.Take(50))
        {
            sb.AppendLine($"- `[{diag.Code}]` `{EscapeMarkdownCell(diag.Path)}` — {EscapeMarkdownCell(diag.Detail)}");
        }
        if (diagnostics.Count > 50)
        {
            sb.AppendLine($"- *...and {diagnostics.Count - 50} more notices.*");
        }
        sb.AppendLine();
        sb.AppendLine("</details>");
        sb.AppendLine();
    }

    private static void AppendGroupedFindingsMarkdown(StringBuilder sb, IReadOnlyList<CryptoFinding> findings)
    {
        sb.AppendLine("## Grouped Findings Overview");
        sb.AppendLine();
        if (findings.Count == 0)
        {
            sb.AppendLine("No cryptographic findings recorded.");
            sb.AppendLine();
            return;
        }

        IReadOnlyList<GroupedFindingDetail> grouped = BuildGroupedFindingDetails(findings);
        sb.AppendLine("| Rule ID | Priority | Plain-English Summary | Count | Representative Locations (up to 5) |");
        sb.AppendLine("| :--- | :--- | :--- | ---: | :--- |");
        foreach (GroupedFindingDetail row in grouped)
        {
            sb.AppendLine($"| `{row.RuleId}` | {row.Priority} | {EscapeMarkdownCell(row.Guidance.WhatWasFound)} | {row.Count} | {EscapeMarkdownCell(row.LocationsSummary)} |");
        }
        sb.AppendLine();

        sb.AppendLine("### Plain-English Finding Details");
        sb.AppendLine();
        foreach (GroupedFindingDetail row in grouped)
        {
            sb.AppendLine($"#### [{FormatPriorityPlain(row.Priority)}] `{row.RuleId}` — {EscapeMarkdownCell(row.Sample.Title)} ({row.Count})");
            sb.AppendLine($"- **What was found:** {EscapeMarkdownCell(row.Guidance.WhatWasFound)}");
            sb.AppendLine($"- **Why it matters:** {EscapeMarkdownCell(row.Guidance.WhyItMatters)}");
            sb.AppendLine($"- **What to do next:** {EscapeMarkdownCell(row.Guidance.WhatToDoNext)}");
            if (!string.IsNullOrWhiteSpace(row.Guidance.ReferenceUrl))
            {
                sb.AppendLine($"- **Reference:** [{row.Guidance.ReferenceUrl}]({row.Guidance.ReferenceUrl})");
            }
            sb.AppendLine();
        }
    }

    private static void AppendFindingsTableMarkdown(StringBuilder sb, IReadOnlyList<CryptoFinding> findings)
    {
        sb.AppendLine("| Priority | Rule | What Was Found | Why It Matters | Location |");
        sb.AppendLine("| :--- | :--- | :--- | :--- | :--- |");
        foreach (CryptoFinding f in findings)
        {
            FindingGuidance g = RecommendationEngine.DescribeFinding(f);
            string loc = f.LineNumber.HasValue
                ? $"{ShieldDeclarations.SanitizeUntrustedSingleLine(f.TargetPathOrEndpoint, 160)}:{f.LineNumber.Value}"
                : ShieldDeclarations.SanitizeUntrustedSingleLine(f.TargetPathOrEndpoint, 160);
            sb.AppendLine($"| {FormatPriorityPlain(f.Priority)} | `{f.RuleId}` | {EscapeMarkdownCell(g.WhatWasFound)} | {EscapeMarkdownCell(g.WhyItMatters)} | `{EscapeMarkdownCell(loc)}` |");
        }
        sb.AppendLine();
    }

    private static void AppendRecommendationsMarkdown(StringBuilder sb, IReadOnlyList<RecommendationItem> recs)
    {
        sb.AppendLine("## Advisory Recommendations");
        sb.AppendLine();
        if (recs.Count == 0)
        {
            sb.AppendLine("No action items generated.");
            sb.AppendLine();
            return;
        }

        foreach (RecommendationItem rec in recs)
        {
            sb.AppendLine($"### [{FormatPriorityPlain(rec.Priority)}] `{rec.Id}` — {rec.Title}");
            sb.AppendLine($"- **Area / Stack:** {rec.Stack}");
            if (!string.IsNullOrWhiteSpace(rec.PlainEnglishSummary))
            {
                sb.AppendLine($"- **Why it matters:** {rec.PlainEnglishSummary}");
            }
            sb.AppendLine($"- **Technical Rationale:** {rec.Rationale}");
            if (rec.ActionSteps is { Count: > 0 })
            {
                sb.AppendLine("- **What to do next:**");
                for (int i = 0; i < rec.ActionSteps.Count; i++)
                {
                    sb.AppendLine($"  {i + 1}. {rec.ActionSteps[i]}");
                }
            }
            sb.AppendLine($"- **Standards:** {rec.StandardsReference}");
            if (rec.ReferenceLinks is { Count: > 0 })
            {
                sb.AppendLine($"- **Authoritative Links:** {string.Join(" · ", rec.ReferenceLinks.Select(static l => $"[{l.Label}]({l.Url})"))}");
            }
            sb.AppendLine();
            sb.AppendLine($"> [!CAUTION]");
            sb.AppendLine($"> {rec.SnippetWarning}");
            sb.AppendLine();
            sb.AppendLine("```text");
            sb.AppendLine(rec.IllustrativeSnippet);
            sb.AppendLine("```");
            sb.AppendLine();
        }
    }

    // -------------------------------------------------------------------------
    // Native JSON Formatting (Zero-Reflection AOT via Utf8JsonWriter + ShieldJsonContext)
    // -------------------------------------------------------------------------

    private static string FormatScanJson(ScanReport report)
    {
        ScanReport enriched = report with
        {
            Findings = EnrichFindings(report.Findings),
            Diagnostics = EnrichDiagnostics(report.Diagnostics),
            TopActions = ResolveTopActions(report.TopActions, report.Findings, report.Recommendations)
        };
        string payload = JsonSerializer.Serialize(enriched, ShieldJsonContext.Default.ScanReport);
        return WrapJsonWithDeclarations("scan", payload);
    }

    private static string FormatProbeJson(ProbeReport report)
    {
        ProbeReport enriched = report with
        {
            Findings = EnrichFindings(report.Findings),
            TopActions = ResolveTopActions(report.TopActions, report.Findings, report.Recommendations)
        };
        string payload = JsonSerializer.Serialize(enriched, ShieldJsonContext.Default.ProbeReport);
        return WrapJsonWithDeclarations("probe", payload);
    }

    private static string FormatRecommendJson(RecommendReport report)
    {
        string payload = JsonSerializer.Serialize(report, ShieldJsonContext.Default.RecommendReport);
        return WrapJsonWithDeclarations("recommend", payload);
    }

    private static string FormatConsolidatedJson(ConsolidatedReport report)
    {
        ConsolidatedReport enriched = report with
        {
            ScanReports = report.ScanReports.Select(static s => s with
            {
                Findings = EnrichFindings(s.Findings),
                Diagnostics = EnrichDiagnostics(s.Diagnostics),
                TopActions = ResolveTopActions(s.TopActions, s.Findings, s.Recommendations)
            }).ToArray(),
            ProbeReports = report.ProbeReports.Select(static p => p with
            {
                Findings = EnrichFindings(p.Findings),
                TopActions = ResolveTopActions(p.TopActions, p.Findings, p.Recommendations)
            }).ToArray(),
            AllFindings = EnrichFindings(report.AllFindings),
            TopActions = ResolveTopActions(report.TopActions, report.AllFindings, report.Recommendations)
        };
        string payload = JsonSerializer.Serialize(enriched, ShieldJsonContext.Default.ConsolidatedReport);
        return WrapJsonWithDeclarations("consolidated", payload);
    }

    private static string WrapJsonWithDeclarations(string reportType, string reportRawJson)
    {
        var buffer = new ArrayBufferWriter<byte>(4096);
        using (var writer = new Utf8JsonWriter(buffer, JsonWriterOpts))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", "glacier-shield-report/1.0");
            writer.WriteString("reportType", reportType);
            writer.WriteStartObject("declarations");
            writer.WriteString("toolName", ShieldDeclarations.ToolName);
            writer.WriteString("toolVersion", ShieldDeclarations.ToolVersion);
            writer.WriteString("codeChangeDateUtc", ShieldDeclarations.CodeChangeDateUtc);
            writer.WriteString("rulesetDateUtc", ShieldDeclarations.RulesetDateUtc);
            writer.WriteBoolean("readOnly", true);
            writer.WriteString("readOnlyStatement", ShieldDeclarations.ReadOnlyStatement);
            writer.WriteString("knowledgeCutoffStatement", ShieldDeclarations.KnowledgeCutoffStatement);
            writer.WriteString("advisoryDisclaimerStatement", ShieldDeclarations.AdvisoryDisclaimerStatement);
            writer.WriteEndObject();
            writer.WritePropertyName("report");
            writer.WriteRawValue(reportRawJson, skipInputValidation: true);
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    // -------------------------------------------------------------------------
    // Standalone Obsidian / Glacial-Cyan HTML Formatting
    // -------------------------------------------------------------------------

    private static string FormatScanHtml(ScanReport report)
    {
        IReadOnlyList<TopActionSummary> topActions = ResolveTopActions(report.TopActions, report.Findings, report.Recommendations);
        var body = new StringBuilder();
        AppendHtmlExecutiveSection(
            body,
            ComputeVerdictText(report.Summary.P0Count, report.Summary.P1Count, report.Summary.P2Count, report.Summary.HybridOrPqcCount, allProbesOk: true),
            report.Summary.P0Count,
            report.Summary.P1Count,
            report.Summary.P2Count,
            report.Summary.HybridOrPqcCount,
            [
                ("Targets", string.Join(", ", report.ScannedTargets.Select(static t => ShieldDeclarations.SanitizeUntrustedSingleLine(t, 160)))),
                ("Files Scanned", $"{report.Summary.FilesScanned.ToString(CultureInfo.InvariantCulture)} ({report.Summary.FilesSkipped} skipped)"),
                ("Directories", $"{report.Summary.DirectoriesVisited.ToString(CultureInfo.InvariantCulture)} visited ({report.Summary.DirectoriesSkipped} skipped)"),
                ("Ruleset Date", $"{ShieldDeclarations.RulesetDateUtc} UTC")
            ]);

        AppendHtmlTopActions(body, topActions);
        AppendHtmlDiagnostics(body, report.Diagnostics);
        AppendHtmlGroupedFindings(body, report.Findings);
        AppendHtmlRecommendations(body, report.Recommendations);

        return WrapHtmlDocument(
            "Glacier.Shield Read-Only Cryptographic Scan Report",
            report.CompletedAtUtc,
            body.ToString());
    }

    private static string FormatProbeHtml(ProbeReport report)
    {
        IReadOnlyList<TopActionSummary> topActions = ResolveTopActions(report.TopActions, report.Findings, report.Recommendations);
        int p0 = report.Findings.Count(static f => f.Priority == MigrationPriority.P0);
        int p1 = report.Findings.Count(static f => f.Priority == MigrationPriority.P1);
        int p2 = report.Findings.Count(static f => f.Priority == MigrationPriority.P2);
        int info = report.Findings.Count(static f => f.Priority == MigrationPriority.Info);

        var body = new StringBuilder();
        AppendHtmlExecutiveSection(
            body,
            ComputeVerdictText(p0, p1, p2, info, report.Succeeded),
            p0,
            p1,
            p2,
            info,
            [
                ("Protocol", report.Protocol.ToString().ToUpperInvariant()),
                ("Target", report.Target),
                ("Status", report.Succeeded ? "Connected (passive)" : "Blocked / Failed"),
                ("Ruleset Date", $"{ShieldDeclarations.RulesetDateUtc} UTC")
            ]);

        AppendHtmlTopActions(body, topActions);
        AppendHtmlProbeCards(body, [report]);
        AppendHtmlGroupedFindings(body, report.Findings);
        AppendHtmlRecommendations(body, report.Recommendations);

        return WrapHtmlDocument(
            $"Glacier.Shield Passive {report.Protocol.ToString().ToUpperInvariant()} Probe Report",
            report.CompletedAtUtc,
            body.ToString());
    }

    private static string FormatRecommendHtml(RecommendReport report)
    {
        var body = new StringBuilder();
        body.AppendLine("<section class=\"panel\">");
        body.AppendLine($"<h2>Advisory Migration Guide — Profile: <code>{Html(report.Profile.ToString())}</code></h2>");
        body.AppendLine("<p class=\"muted\">Prioritized post-quantum and classical hardening steps with reference configuration snippets. Validate all snippets in staging before production rollout.</p>");
        body.AppendLine("</section>");
        AppendHtmlRecommendations(body, report.Recommendations);

        return WrapHtmlDocument(
            $"Glacier.Shield Migration Recommendations ({report.Profile})",
            report.GeneratedAtUtc,
            body.ToString());
    }

    private static string FormatConsolidatedHtml(ConsolidatedReport report)
    {
        IReadOnlyList<TopActionSummary> topActions = ResolveTopActions(report.TopActions, report.AllFindings, report.Recommendations);
        int okProbes = report.ProbeReports.Count(static p => p.Succeeded);
        int totalSkipped = report.ScanReports.Sum(static s => s.Summary.FilesSkipped);
        var allDiags = report.ScanReports.SelectMany(static s => s.Diagnostics).ToArray();

        var body = new StringBuilder();
        AppendHtmlExecutiveSection(
            body,
            ComputeVerdictText(report.P0Count, report.P1Count, report.P2Count, report.InfoCount, report.AllOperationsSucceeded),
            report.P0Count,
            report.P1Count,
            report.P2Count,
            report.InfoCount,
            [
                ("Repos / Paths", $"{report.ScanReports.Count} ({report.TotalFilesScanned} files scanned, {totalSkipped} skipped)"),
                ("Live Endpoints", $"{report.ProbeReports.Count} ({okProbes} connected, {report.ProbeReports.Count - okProbes} failed)"),
                ("Access Notices", $"{allDiags.Length} notice(s)"),
                ("Ruleset Date", $"{ShieldDeclarations.RulesetDateUtc} UTC")
            ]);

        AppendHtmlTopActions(body, topActions);
        if (report.ProbeReports.Count > 0)
        {
            AppendHtmlProbeCards(body, report.ProbeReports);
        }

        if (report.ScanReports.Count > 0)
        {
            body.AppendLine("<section class=\"panel\">");
            body.AppendLine("<h2>Repository &amp; Directory Scan Coverage</h2>");
            body.AppendLine("<div class=\"table-wrap\"><table><thead><tr><th>Target</th><th class=\"num\">Scanned</th><th class=\"num\">P0</th><th class=\"num\">P1</th><th class=\"num\">P2</th><th class=\"num\">Info</th><th>Coverage Notices</th></tr></thead><tbody>");
            foreach (ScanReport scan in report.ScanReports)
            {
                string targetStr = string.Join(", ", scan.ScannedTargets.Select(static t => ShieldDeclarations.SanitizeUntrustedSingleLine(t, 160)));
                body.AppendLine($"<tr><td><code>{Html(targetStr)}</code></td><td class=\"num\">{scan.Summary.FilesScanned}</td><td class=\"num\">{scan.Summary.P0Count}</td><td class=\"num\">{scan.Summary.P1Count}</td><td class=\"num\">{scan.Summary.P2Count}</td><td class=\"num\">{scan.Summary.InfoCount}</td><td>{scan.Summary.FilesSkipped} skipped / {scan.Diagnostics.Count} notice(s)</td></tr>");
            }
            body.AppendLine("</tbody></table></div></section>");
        }

        AppendHtmlDiagnostics(body, allDiags);
        AppendHtmlGroupedFindings(body, report.AllFindings);
        AppendHtmlRecommendations(body, report.Recommendations);

        return WrapHtmlDocument(
            "Glacier.Shield Consolidated PQC Readiness Report",
            report.GeneratedAtUtc,
            body.ToString());
    }

    private static void AppendHtmlExecutiveSection(
        StringBuilder sb,
        string verdictText,
        int p0,
        int p1,
        int p2,
        int info,
        IReadOnlyList<(string Label, string Value)> scopePairs)
    {
        string verdictClass = p0 > 0 ? "badge-p0" : (p1 > 0 ? "badge-p1" : (p2 > 0 ? "badge-p2" : "badge-ok"));
        sb.AppendLine("<section class=\"panel\">");
        sb.AppendLine("<div class=\"verdict-row\">");
        sb.AppendLine($"<div><div class=\"eyebrow\">EXECUTIVE READINESS VERDICT</div><h2 class=\"verdict-title\">{Html(verdictText)}</h2></div>");
        sb.AppendLine($"<span class=\"pill {verdictClass}\">{(p0 > 0 ? "Action Needed Now" : (p1 > 0 ? "Upgrade Planned" : (p2 > 0 ? "Margin Hardening" : "PQC Healthy")))}</span>");
        sb.AppendLine("</div>");

        sb.AppendLine("<div class=\"kpi-grid\">");
        sb.AppendLine($"<div class=\"kpi kpi-p0\"><div class=\"kpi-label\">P0 · Fix Now</div><div class=\"kpi-val num\">{p0}</div><div class=\"kpi-sub\">Broken against today's computers</div></div>");
        sb.AppendLine($"<div class=\"kpi kpi-p1\"><div class=\"kpi-label\">P1 · Plan Upgrade</div><div class=\"kpi-val num\">{p1}</div><div class=\"kpi-sub\">Exposed to Harvest Now, Decrypt Later</div></div>");
        sb.AppendLine($"<div class=\"kpi kpi-p2\"><div class=\"kpi-label\">P2 · Harden Margin</div><div class=\"kpi-val num\">{p2}</div><div class=\"kpi-sub\">128-bit symmetric margin upgrades</div></div>");
        sb.AppendLine($"<div class=\"kpi kpi-info\"><div class=\"kpi-label\">Info · PQC / Hybrid Ready</div><div class=\"kpi-val num\">{info}</div><div class=\"kpi-sub\">Post-quantum or hybrid detected</div></div>");
        sb.AppendLine("</div>");

        sb.AppendLine("<div class=\"meta-grid\">");
        foreach ((string label, string val) in scopePairs)
        {
            sb.AppendLine($"<div class=\"meta-item\"><span class=\"meta-label\">{Html(label)}</span><span class=\"meta-val\">{Html(val)}</span></div>");
        }
        sb.AppendLine("</div></section>");
    }

    private static void AppendHtmlTopActions(StringBuilder sb, IReadOnlyList<TopActionSummary> actions)
    {
        sb.AppendLine("<section class=\"panel\">");
        sb.AppendLine("<h2>Top 3 Priority Actions</h2>");
        if (actions.Count == 0)
        {
            sb.AppendLine("<p class=\"muted\">No immediate P0, P1, or P2 remediation actions were triggered.</p>");
            sb.AppendLine("</section>");
            return;
        }

        sb.AppendLine("<div class=\"action-list\">");
        foreach (TopActionSummary act in actions)
        {
            string prioClass = PriorityBadgeClass(act.Priority);
            sb.AppendLine("<div class=\"action-card\">");
            sb.AppendLine($"<div class=\"action-head\"><span class=\"rank-badge num\">#{act.Rank}</span><span class=\"pill {prioClass}\">{Html(FormatPriorityPlain(act.Priority))}</span><span class=\"affected-count num\">{act.AffectedCount} affected</span></div>");
            sb.AppendLine($"<h3>{Html(act.ActionTitle)}</h3>");
            sb.AppendLine($"<p>{Html(act.WhyItMattersPlainEnglish)}</p>");
            if (act.SampleTargets.Count > 0)
            {
                sb.AppendLine("<div class=\"sample-tags\">");
                foreach (string sample in act.SampleTargets)
                {
                    sb.AppendLine($"<code>{Html(ShieldDeclarations.SanitizeUntrustedSingleLine(sample, 100))}</code>");
                }
                sb.AppendLine("</div>");
            }
            sb.AppendLine("</div>");
        }
        sb.AppendLine("</div></section>");
    }

    private static void AppendHtmlProbeCards(StringBuilder sb, IReadOnlyList<ProbeReport> probes)
    {
        sb.AppendLine("<section class=\"panel\">");
        sb.AppendLine("<h2>Live Endpoint Checks (TLS &amp; SSH)</h2>");
        sb.AppendLine("<div class=\"table-wrap\"><table><thead><tr><th>Endpoint</th><th>Protocol</th><th>Negotiated / Status</th><th>Quantum Protection</th><th>Legacy Risk</th><th>Cert Health</th></tr></thead><tbody>");
        foreach (ProbeReport probe in probes)
        {
            if (!probe.Succeeded)
            {
                (string cause, string hint, _) = DescribeProbeFailure(probe);
                sb.AppendLine($"<tr><td><code>{Html(probe.Target)}</code></td><td>{Html(probe.Protocol.ToString().ToUpperInvariant())}</td><td colspan=\"4\"><span class=\"pill badge-p1\">Unreachable / Blocked</span> {Html(cause)} <strong>Next step:</strong> {Html(hint)}</td></tr>");
            }
            else
            {
                (string versionCipher, string hybridStatus, string fallbackOrWeak, string certTrust) = DescribeProbeColumns(probe);
                sb.AppendLine($"<tr><td><code>{Html(probe.Target)}</code></td><td>{Html(probe.Protocol.ToString().ToUpperInvariant())}</td><td>{Html(versionCipher)}</td><td>{Html(hybridStatus)}</td><td>{Html(fallbackOrWeak)}</td><td>{Html(certTrust)}</td></tr>");
            }
        }
        sb.AppendLine("</tbody></table></div></section>");
    }

    private static void AppendHtmlDiagnostics(StringBuilder sb, IReadOnlyList<ScanDiagnostic> diagnostics)
    {
        if (diagnostics.Count == 0)
        {
            return;
        }

        sb.AppendLine("<section class=\"panel notice-panel\">");
        sb.AppendLine("<h2>Coverage &amp; Access Notices</h2>");
        sb.AppendLine("<p class=\"muted\">Glacier.Shield safely skipped unreadable directories, symlinks, or oversized files without modifying permissions. Scan results for all accessible files remain accurate.</p>");
        sb.AppendLine("<div class=\"table-wrap\"><table><thead><tr><th>Category</th><th class=\"num\">Count</th><th>Plain-English Reason</th><th>Suggested Action</th></tr></thead><tbody>");
        foreach (GroupedDiagnosticRow grp in BuildGroupedDiagnostics(diagnostics))
        {
            sb.AppendLine($"<tr><td><strong>{Html(grp.Label)}</strong></td><td class=\"num\">{grp.Count}</td><td>{Html(grp.PlainEnglishCause)}</td><td>{Html(grp.Remediation)}</td></tr>");
        }
        sb.AppendLine("</tbody></table></div>");
        sb.AppendLine("<details><summary>Inspect sample skipped paths (" + diagnostics.Count.ToString(CultureInfo.InvariantCulture) + " notice(s))</summary><ul class=\"loc-list\">");
        foreach (ScanDiagnostic diag in diagnostics.Take(50))
        {
            sb.AppendLine($"<li><code>[{Html(diag.Code)}]</code> <code>{Html(ShieldDeclarations.SanitizeUntrustedSingleLine(diag.Path, 200))}</code> — {Html(ShieldDeclarations.SanitizeUntrustedSingleLine(diag.Detail, 160))}</li>");
        }
        if (diagnostics.Count > 50)
        {
            sb.AppendLine($"<li class=\"muted\">...and {diagnostics.Count - 50} more notices.</li>");
        }
        sb.AppendLine("</ul></details></section>");
    }

    private static void AppendHtmlGroupedFindings(StringBuilder sb, IReadOnlyList<CryptoFinding> findings)
    {
        sb.AppendLine("<section class=\"panel\">");
        sb.AppendLine("<h2>Findings in Plain English</h2>");
        if (findings.Count == 0)
        {
            sb.AppendLine("<p class=\"muted\">No cryptographic findings recorded.</p></section>");
            return;
        }

        foreach (GroupedFindingDetail row in BuildGroupedFindingDetails(findings, maxLocations: 12))
        {
            string prioClass = PriorityBadgeClass(row.Priority);
            sb.AppendLine("<article class=\"finding-card\">");
            sb.AppendLine($"<div class=\"finding-head\"><span class=\"pill {prioClass}\">{Html(FormatPriorityPlain(row.Priority))}</span><code>{Html(row.RuleId)}</code><span class=\"affected-count num\">{row.Count} occurrence(s)</span></div>");
            sb.AppendLine($"<h3>{Html(row.Sample.Title)}</h3>");
            sb.AppendLine("<dl class=\"qa-grid\">");
            sb.AppendLine($"<dt>What was found</dt><dd>{Html(row.Guidance.WhatWasFound)}</dd>");
            sb.AppendLine($"<dt>Why it matters</dt><dd>{Html(row.Guidance.WhyItMatters)}</dd>");
            sb.AppendLine($"<dt>What to do next</dt><dd>{Html(row.Guidance.WhatToDoNext)}</dd>");
            sb.AppendLine("</dl>");
            if (IsSafeHttpsUrl(row.Guidance.ReferenceUrl))
            {
                sb.AppendLine($"<p class=\"ref-line\">Reference: <a href=\"{Html(row.Guidance.ReferenceUrl!)}\" target=\"_blank\" rel=\"noopener noreferrer\">{Html(row.Guidance.ReferenceUrl!)}</a></p>");
            }
            sb.AppendLine($"<details><summary>Affected locations ({row.DistinctLocations.Count})</summary><ul class=\"loc-list\">");
            foreach (string loc in row.DistinctLocations.Take(15))
            {
                sb.AppendLine($"<li><code>{Html(loc)}</code></li>");
            }
            if (row.DistinctLocations.Count > 15)
            {
                sb.AppendLine($"<li class=\"muted\">...and {row.DistinctLocations.Count - 15} more location(s).</li>");
            }
            sb.AppendLine("</ul></details></article>");
        }
        sb.AppendLine("</section>");
    }

    private static void AppendHtmlRecommendations(StringBuilder sb, IReadOnlyList<RecommendationItem> recs)
    {
        sb.AppendLine("<section class=\"panel\">");
        sb.AppendLine("<h2>Migration Recommendations &amp; Reference Snippets</h2>");
        if (recs.Count == 0)
        {
            sb.AppendLine("<p class=\"muted\">No action items generated.</p></section>");
            return;
        }

        foreach (RecommendationItem rec in recs)
        {
            string prioClass = PriorityBadgeClass(rec.Priority);
            sb.AppendLine("<article class=\"rec-card\">");
            sb.AppendLine($"<div class=\"finding-head\"><span class=\"pill {prioClass}\">{Html(FormatPriorityPlain(rec.Priority))}</span><code>{Html(rec.Id)}</code><span class=\"stack-tag\">{Html(rec.Stack)}</span></div>");
            sb.AppendLine($"<h3>{Html(rec.Title)}</h3>");
            if (!string.IsNullOrWhiteSpace(rec.PlainEnglishSummary))
            {
                sb.AppendLine($"<p><strong>Plain English:</strong> {Html(rec.PlainEnglishSummary)}</p>");
            }
            sb.AppendLine($"<p class=\"muted\">{Html(rec.Rationale)}</p>");
            if (rec.ActionSteps is { Count: > 0 })
            {
                sb.AppendLine("<ol class=\"step-list\">");
                foreach (string step in rec.ActionSteps)
                {
                    sb.AppendLine($"<li>{Html(step)}</li>");
                }
                sb.AppendLine("</ol>");
            }
            if (rec.ReferenceLinks is { Count: > 0 })
            {
                sb.AppendLine("<p class=\"ref-line\">Standards &amp; Guidance: ");
                for (int i = 0; i < rec.ReferenceLinks.Count; i++)
                {
                    ReferenceLink link = rec.ReferenceLinks[i];
                    if (i > 0)
                    {
                        sb.Append(" · ");
                    }
                    if (IsSafeHttpsUrl(link.Url))
                    {
                        sb.Append($"<a href=\"{Html(link.Url)}\" target=\"_blank\" rel=\"noopener noreferrer\">{Html(link.Label)}</a>");
                    }
                    else
                    {
                        sb.Append(Html(link.Label));
                    }
                }
                sb.AppendLine("</p>");
            }
            sb.AppendLine($"<div class=\"caution-box\">{Html(rec.SnippetWarning)}</div>");
            sb.AppendLine($"<details><summary>View illustrative reference snippet ({Html(rec.Stack)})</summary><pre><code>{Html(rec.IllustrativeSnippet)}</code></pre></details>");
            sb.AppendLine("</article>");
        }
        sb.AppendLine("</section>");
    }

    private static string WrapHtmlDocument(string title, DateTimeOffset generatedAtUtc, string bodyContent)
    {
        var sb = new StringBuilder(8192);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("<meta charset=\"utf-8\">");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.AppendLine($"<title>{Html(title)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("""
        :root {
          --bg-base: #0f1014;
          --bg-panel: #131419;
          --bg-elevated: #181a20;
          --bg-interactive: #1e2028;
          --bg-code: #0b0c0f;
          --border-subtle: #232630;
          --border-default: #2b2f3a;
          --text-primary: #e5e7eb;
          --text-secondary: #9ca3af;
          --text-muted: #8b93a3;
          --accent-primary: #06b6d4;
          --accent-hover: #0891b2;
          --accent-text: #22d3ee;
          --accent-subtle: rgba(6, 182, 212, 0.15);
          --status-ok: #10b981;
          --status-warn: #d97706;
          --status-err: #ef4444;
          --font-sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          --font-mono: "JetBrains Mono", "Cascadia Mono", Consolas, monospace;
        }
        * { box-sizing: border-box; }
        body {
          margin: 0;
          padding: 28px 20px 48px;
          background: var(--bg-base);
          color: var(--text-primary);
          font-family: var(--font-sans);
          line-height: 1.55;
        }
        .container { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 20px; }
        .topbar {
          display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px;
          background: var(--bg-panel); border: 1px solid var(--border-subtle); border-radius: 12px; padding: 18px 22px;
        }
        .brand { display: flex; align-items: center; gap: 14px; }
        .crest { width: 48px; height: 48px; padding: 8px; border-radius: 10px; background: var(--bg-elevated); border: 1px solid var(--border-default); flex-shrink: 0; }
        .eyebrow { font-family: var(--font-mono); font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--accent-text); }
        h1 { margin: 2px 0 0; font-size: 20px; font-weight: 700; color: var(--text-primary); }
        h2 { margin: 0 0 12px; font-size: 17px; font-weight: 600; color: var(--text-primary); }
        h3 { margin: 6px 0 8px; font-size: 15px; font-weight: 600; color: var(--text-primary); }
        p { margin: 6px 0; }
        a { color: var(--accent-text); text-decoration: none; }
        a:hover { text-decoration: underline; }
        code, pre { font-family: var(--font-mono); font-size: 12.5px; }
        code { background: var(--bg-code); border: 1px solid var(--border-subtle); border-radius: 5px; padding: 1px 6px; color: var(--accent-text); word-break: break-word; }
        pre { background: var(--bg-code); border: 1px solid var(--border-default); border-radius: 8px; padding: 14px; overflow-x: auto; margin: 8px 0 0; }
        pre code { border: none; padding: 0; background: transparent; color: var(--text-primary); }
        .num { font-variant-numeric: tabular-nums; }
        .muted { color: var(--text-secondary); font-size: 13.5px; }
        .readonly-pill {
          display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px; border-radius: 999px;
          background: var(--accent-subtle); border: 1px solid var(--accent-primary); color: var(--accent-text);
          font-size: 12.5px; font-weight: 600;
        }
        .panel {
          background: var(--bg-panel); border: 1px solid var(--border-subtle); border-radius: 12px; padding: 20px 22px;
        }
        .notice-panel { border-left: 3px solid var(--accent-primary); }
        .verdict-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
        .verdict-title { margin: 4px 0 0; font-size: 18px; }
        .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 16px; }
        .kpi { background: var(--bg-elevated); border: 1px solid var(--border-subtle); border-radius: 10px; padding: 14px 16px; border-top: 3px solid var(--border-default); }
        .kpi-p0 { border-top-color: var(--status-err); }
        .kpi-p1 { border-top-color: var(--status-warn); }
        .kpi-p2 { border-top-color: var(--accent-primary); }
        .kpi-info { border-top-color: var(--status-ok); }
        .kpi-label { font-size: 12.5px; font-weight: 600; color: var(--text-secondary); }
        .kpi-val { font-size: 28px; font-weight: 700; margin: 4px 0; color: var(--text-primary); }
        .kpi-sub { font-size: 12px; color: var(--text-muted); }
        .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; padding-top: 12px; border-top: 1px solid var(--border-subtle); }
        .meta-item { display: flex; flex-direction: column; gap: 2px; }
        .meta-label { font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }
        .meta-val { font-size: 13px; color: var(--text-primary); word-break: break-word; }
        .pill { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
        .badge-p0 { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid var(--status-err); }
        .badge-p1 { background: rgba(217, 119, 6, 0.18); color: #fcd34d; border: 1px solid var(--status-warn); }
        .badge-p2 { background: var(--accent-subtle); color: var(--accent-text); border: 1px solid var(--accent-primary); }
        .badge-ok { background: rgba(16, 185, 129, 0.18); color: #6ee7b7; border: 1px solid var(--status-ok); }
        .action-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
        .action-card, .finding-card, .rec-card {
          background: var(--bg-elevated); border: 1px solid var(--border-subtle); border-radius: 10px; padding: 15px 16px; margin-bottom: 12px;
        }
        .action-card { margin-bottom: 0; }
        .action-head, .finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }
        .rank-badge { font-family: var(--font-mono); font-weight: 700; color: var(--accent-text); }
        .affected-count, .stack-tag { font-size: 12px; color: var(--text-muted); margin-left: auto; }
        .sample-tags { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
        .table-wrap { overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; font-size: 13px; }
        th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border-subtle); vertical-align: top; }
        th { color: var(--text-secondary); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
        td.num, th.num { text-align: right; }
        .qa-grid { display: grid; grid-template-columns: 140px 1fr; gap: 6px 14px; margin: 8px 0; font-size: 13.5px; }
        .qa-grid dt { color: var(--text-muted); font-weight: 600; }
        .qa-grid dd { margin: 0; color: var(--text-primary); }
        .ref-line { font-size: 13px; color: var(--text-secondary); margin: 8px 0; }
        .step-list { margin: 8px 0; padding-left: 20px; font-size: 13.5px; }
        .step-list li { margin: 4px 0; }
        .caution-box {
          margin: 10px 0 6px; padding: 10px 12px; border-radius: 8px; font-size: 12.5px;
          background: rgba(217, 119, 6, 0.14); border: 1px solid var(--status-warn); color: #fcd34d;
        }
        details { margin-top: 8px; }
        summary { cursor: pointer; font-size: 13px; color: var(--accent-text); font-weight: 600; }
        .loc-list { margin: 8px 0 0; padding-left: 18px; font-size: 12.5px; }
        .loc-list li { margin: 3px 0; }
        .footer {
          background: var(--bg-panel); border: 1px solid var(--border-subtle); border-radius: 12px; padding: 16px 20px;
          font-size: 12.5px; color: var(--text-secondary);
        }
        @media (max-width: 640px) { .qa-grid { grid-template-columns: 1fr; } }
        @media print {
          :root {
            --bg-base: #f8fafc; --bg-panel: #ffffff; --bg-elevated: #ffffff; --bg-code: #f1f5f9;
            --border-subtle: #cbd5e1; --border-default: #94a3b8;
            --text-primary: #0f172a; --text-secondary: #334155; --text-muted: #475569;
            --accent-primary: #0891b2; --accent-text: #0e7490; --accent-subtle: rgba(8, 145, 178, 0.12);
          }
          body { padding: 0; background: #ffffff; }
          .panel, .topbar, .footer, .action-card, .finding-card, .rec-card { break-inside: avoid; }
          .badge-p0 { color: #b91c1c; }
          .badge-p1, .caution-box { color: #92400e; }
          .badge-ok { color: #047857; }
        }
        """);
        sb.AppendLine("</style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("<main class=\"container\">");
        sb.AppendLine("<header class=\"topbar\">");
        sb.AppendLine("<div class=\"brand\">");
        sb.AppendLine("<svg class=\"crest\" viewBox=\"0 0 64 64\" fill=\"none\" xmlns=\"http://www.w3.org/2000/svg\" aria-label=\"Glacier Software Crest\">");
        sb.AppendLine("  <path d=\"M32 6 L8 56 L22 56 L32 27 Z\" fill=\"#22d3ee\" />");
        sb.AppendLine("  <path d=\"M32 6 L56 56 L42 56 L32 27 Z\" fill=\"#06b6d4\" />");
        sb.AppendLine("  <path d=\"M32 35 L25 56 L39 56 Z\" fill=\"#0891b2\" />");
        sb.AppendLine("</svg>");
        sb.AppendLine($"<div><div class=\"eyebrow\">GLACIER SOFTWARE · POST-QUANTUM READINESS</div><h1>{Html(title)}</h1></div>");
        sb.AppendLine("</div>");
        sb.AppendLine($"<div class=\"readonly-pill\">Strictly Read-Only — Updates Nothing · <span class=\"num\">{Html(generatedAtUtc.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture))} UTC</span></div>");
        sb.AppendLine("</header>");

        sb.Append(bodyContent);

        sb.AppendLine("<section class=\"panel\">");
        sb.AppendLine("<h2>Authoritative Post-Quantum References</h2>");
        sb.AppendLine("<p class=\"muted\">Review these official specifications when planning upgrades or validating library support:</p>");
        sb.AppendLine("<p class=\"ref-line\">");
        ReferenceLink[] links =
        [
            RecommendationEngine.NistPqcPortal,
            RecommendationEngine.NistFips203,
            RecommendationEngine.NistFips204,
            RecommendationEngine.NistFips205,
            RecommendationEngine.CisaPqc,
            RecommendationEngine.NcscPqc,
            RecommendationEngine.IetfTlsHybridFramework,
            RecommendationEngine.IetfTlsHybridMlkem,
            RecommendationEngine.OpenSshPqc
        ];
        for (int i = 0; i < links.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(" · ");
            }
            sb.Append($"<a href=\"{Html(links[i].Url)}\" target=\"_blank\" rel=\"noopener noreferrer\">{Html(links[i].Label)}</a>");
        }
        sb.AppendLine("</p></section>");

        sb.AppendLine("<footer class=\"footer\">");
        sb.AppendLine($"<p><strong>{Html(ShieldDeclarations.ReadOnlyStatement)}</strong></p>");
        sb.AppendLine($"<p>{Html(ShieldDeclarations.KnowledgeCutoffStatement)}</p>");
        sb.AppendLine($"<p>{Html(ShieldDeclarations.AdvisoryDisclaimerStatement)}</p>");
        sb.AppendLine($"<p class=\"num\"><code>Tool={Html(ShieldDeclarations.ToolName)} v{Html(ShieldDeclarations.ToolVersion)}</code> · <code>CodeChangeDateUtc={Html(ShieldDeclarations.CodeChangeDateUtc)}</code> · <code>RulesetDateUtc={Html(ShieldDeclarations.RulesetDateUtc)}</code> · <code>GeneratedUtc={Html(generatedAtUtc.ToString("O", CultureInfo.InvariantCulture))}</code></p>");
        sb.AppendLine("</footer>");
        sb.AppendLine("</main>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");
        return sb.ToString();
    }

    // -------------------------------------------------------------------------
    // CycloneDX 1.6 CBOM & SARIF 2.1.0 Serialization
    // -------------------------------------------------------------------------

    private static string BuildCbom(
        DateTimeOffset timestamp,
        IReadOnlyList<CryptoFinding> findings,
        IReadOnlyList<RecommendationItem> recommendations,
        int? filesSkipped = null,
        int? diagnosticCount = null)
    {
        List<CycloneDxProperty> declProps = ShieldDeclarations.GetDeclarationMetadataPairs()
            .Select(static p => new CycloneDxProperty(p.Key, p.Value))
            .ToList();

        var toolProps = new List<CycloneDxProperty>
        {
            new("glacier-shield:codeChangeDateUtc", ShieldDeclarations.CodeChangeDateUtc),
            new("glacier-shield:rulesetDateUtc", ShieldDeclarations.RulesetDateUtc),
            new("glacier-shield:readOnly", "true")
        };

        if (filesSkipped.HasValue)
        {
            toolProps.Add(new("glacier-shield:filesSkipped", filesSkipped.Value.ToString(CultureInfo.InvariantCulture)));
        }

        if (diagnosticCount.HasValue)
        {
            toolProps.Add(new("glacier-shield:accessWarningCount", diagnosticCount.Value.ToString(CultureInfo.InvariantCulture)));
        }

        var components = new List<CycloneDxAssetComponent>(findings.Count);
        for (int i = 0; i < findings.Count; i++)
        {
            CryptoFinding f = findings[i];
            FindingGuidance guidance = RecommendationEngine.DescribeFinding(f);
            string assetType = f.AssetKind switch
            {
                CryptoAssetKind.Certificate => "certificate",
                CryptoAssetKind.PrivateKeyMetadata or CryptoAssetKind.PublicKey or CryptoAssetKind.Keystore => "related-crypto-material",
                CryptoAssetKind.ProtocolConfig or CryptoAssetKind.ProtocolEndpoint => "protocol",
                _ => "algorithm"
            };

            var props = new List<CycloneDxProperty>
            {
                new("glacier-shield:ruleId", f.RuleId),
                new("glacier-shield:priority", f.Priority.ToString()),
                new("glacier-shield:quantumRisk", f.QuantumRisk.ToString()),
                new("glacier-shield:standardsMapping", f.StandardsMapping),
                new("glacier-shield:canonicalEvidence", f.CanonicalEvidence),
                new("glacier-shield:whyItMatters", guidance.WhyItMatters)
            };

            if (!string.IsNullOrEmpty(f.RecommendationId))
            {
                props.Add(new("glacier-shield:recommendationId", f.RecommendationId));
            }

            if (f.IsEncrypted.HasValue)
            {
                props.Add(new("glacier-shield:isEncrypted", f.IsEncrypted.Value ? "true" : "false"));
            }

            var occurrence = new CycloneDxOccurrence(
                Location: f.LogicalLocation ?? ShieldDeclarations.NormalizeSarifUri(f.TargetPathOrEndpoint),
                Line: f.LineNumber);

            components.Add(new CycloneDxAssetComponent(
                Type: "cryptographic-asset",
                BomRef: $"crypto-asset-{i + 1}-{f.RuleId}",
                Name: f.Algorithm,
                Description: f.Title,
                CryptoProperties: new CycloneDxCryptoProperties(
                    AssetType: assetType,
                    ClassicalSecurityLevel: f.KeySizeBits),
                Evidence: new CycloneDxEvidence([occurrence]),
                Properties: props));
        }

        if (recommendations.Count > 0)
        {
            declProps.Add(new("glacier-shield:recommendationCount", recommendations.Count.ToString(CultureInfo.InvariantCulture)));
        }

        var bom = new CycloneDxBom(
            BomFormat: "CycloneDX",
            SpecVersion: "1.6",
            SerialNumber: $"urn:uuid:{Guid.NewGuid():D}",
            Version: 1,
            Metadata: new CycloneDxMetadata(
                Timestamp: timestamp.ToString("O", CultureInfo.InvariantCulture),
                Tools: new CycloneDxTools([
                    new CycloneDxToolComponent(
                        Type: "application",
                        Name: ShieldDeclarations.ToolName,
                        Version: ShieldDeclarations.ToolVersion,
                        Properties: toolProps)
                ]),
                Properties: declProps),
            Components: components);

        return JsonSerializer.Serialize(bom, ShieldJsonContext.Default.CycloneDxBom);
    }

    private static string BuildSarif(
        IReadOnlyList<CryptoFinding> findings,
        bool executionSuccessful,
        bool isProbe,
        int? filesSkipped = null,
        int? diagnosticCount = null)
    {
        var rules = new List<SarifRule>();
        var seenRuleIds = new HashSet<string>(StringComparer.Ordinal);
        var results = new List<SarifResult>(findings.Count);

        foreach (CryptoFinding f in findings)
        {
            FindingGuidance guidance = RecommendationEngine.DescribeFinding(f);
            if (seenRuleIds.Add(f.RuleId))
            {
                rules.Add(new SarifRule(
                    Id: f.RuleId,
                    Name: f.RuleId,
                    ShortDescription: new SarifMessage(f.Title),
                    HelpUri: guidance.ReferenceUrl));
            }

            string level = f.Severity switch
            {
                CryptoSeverity.Critical or CryptoSeverity.High => "error",
                CryptoSeverity.Medium or CryptoSeverity.Low => "warning",
                _ => "note"
            };

            SarifLocation location = (isProbe || !string.IsNullOrEmpty(f.LogicalLocation))
                ? new SarifLocation(
                    PhysicalLocation: null,
                    LogicalLocations:
                    [
                        new SarifLogicalLocation(
                            Name: f.LogicalLocation ?? f.TargetPathOrEndpoint,
                            Kind: "endpoint")
                    ])
                : new SarifLocation(
                    PhysicalLocation: new SarifPhysicalLocation(
                        ArtifactLocation: new SarifArtifactLocation(ShieldDeclarations.NormalizeSarifUri(f.TargetPathOrEndpoint)),
                        Region: f.LineNumber.HasValue ? new SarifRegion(Math.Max(1, f.LineNumber.Value)) : null));

            var resultProps = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["priority"] = f.Priority.ToString(),
                ["quantumRisk"] = f.QuantumRisk.ToString(),
                ["algorithm"] = f.Algorithm,
                ["standardsMapping"] = f.StandardsMapping,
                ["canonicalEvidence"] = f.CanonicalEvidence,
                ["whyItMatters"] = guidance.WhyItMatters,
                ["nextStep"] = guidance.WhatToDoNext
            };
            if (!string.IsNullOrEmpty(f.RecommendationId))
            {
                resultProps["recommendationId"] = f.RecommendationId;
            }

            results.Add(new SarifResult(
                RuleId: f.RuleId,
                Level: level,
                Message: new SarifMessage($"{guidance.WhatWasFound} {guidance.WhyItMatters}"),
                Locations: [location],
                Properties: resultProps));
        }

        Dictionary<string, string> declDict = ShieldDeclarations.GetDeclarationMetadataPairs()
            .ToDictionary(static p => p.Key, static p => p.Value, StringComparer.Ordinal);

        var invocationProps = new Dictionary<string, string>(declDict, StringComparer.Ordinal)
        {
            ["readOnlyMode"] = "true"
        };
        if (filesSkipped.HasValue)
        {
            invocationProps["filesSkipped"] = filesSkipped.Value.ToString(CultureInfo.InvariantCulture);
        }
        if (diagnosticCount.HasValue)
        {
            invocationProps["accessWarningCount"] = diagnosticCount.Value.ToString(CultureInfo.InvariantCulture);
        }

        var run = new SarifRun(
            Tool: new SarifTool(
                new SarifDriver(
                    Name: ShieldDeclarations.ToolName,
                    SemanticVersion: ShieldDeclarations.ToolVersion,
                    Rules: rules,
                    Properties: new Dictionary<string, string>(declDict, StringComparer.Ordinal))),
            Invocations:
            [
                new SarifInvocation(
                    ExecutionSuccessful: executionSuccessful,
                    Properties: invocationProps)
            ],
            Results: results,
            Properties: new Dictionary<string, string>(declDict, StringComparer.Ordinal));

        var log = new SarifLog(
            Schema: SarifSchemaUrl,
            Version: "2.1.0",
            Runs: [run]);

        return JsonSerializer.Serialize(log, ShieldJsonContext.Default.SarifLog);
    }

    // -------------------------------------------------------------------------
    // Shared Grouping, Plain-English Enrichment & Sanitization Helpers
    // -------------------------------------------------------------------------

    private sealed record GroupedFindingDetail(
        string RuleId,
        MigrationPriority Priority,
        CryptoFinding Sample,
        FindingGuidance Guidance,
        int Count,
        IReadOnlyList<string> DistinctLocations,
        string LocationsSummary);

    private sealed record GroupedDiagnosticRow(
        string Label,
        int Count,
        string PlainEnglishCause,
        string Remediation,
        string SamplePaths);

    private static IReadOnlyList<TopActionSummary> ResolveTopActions(
        IReadOnlyList<TopActionSummary>? existing,
        IReadOnlyList<CryptoFinding> findings,
        IReadOnlyList<RecommendationItem> recommendations)
        => existing is { Count: > 0 }
            ? existing
            : RecommendationEngine.BuildTopActions(findings, recommendations);

    private static IReadOnlyList<CryptoFinding> EnrichFindings(IReadOnlyList<CryptoFinding> findings)
    {
        if (findings.Count == 0)
        {
            return findings;
        }

        var enriched = new CryptoFinding[findings.Count];
        for (int i = 0; i < findings.Count; i++)
        {
            CryptoFinding f = findings[i];
            FindingGuidance g = RecommendationEngine.DescribeFinding(f);
            enriched[i] = f with
            {
                PlainEnglishSummary = g.WhatWasFound,
                WhyItMatters = g.WhyItMatters,
                NextStep = g.WhatToDoNext,
                ReferenceUrl = g.ReferenceUrl
            };
        }
        return enriched;
    }

    private static IReadOnlyList<ScanDiagnostic> EnrichDiagnostics(IReadOnlyList<ScanDiagnostic> diagnostics)
    {
        if (diagnostics.Count == 0)
        {
            return diagnostics;
        }

        var enriched = new ScanDiagnostic[diagnostics.Count];
        for (int i = 0; i < diagnostics.Count; i++)
        {
            ScanDiagnostic d = diagnostics[i];
            (DiagnosticCategory cat, _, string cause, string rem) = ClassifyDiagnostic(d);
            enriched[i] = d with
            {
                Category = cat,
                PlainEnglishCause = d.PlainEnglishCause ?? cause,
                Remediation = d.Remediation ?? rem
            };
        }
        return enriched;
    }

    private static IReadOnlyList<GroupedFindingDetail> BuildGroupedFindingDetails(
        IReadOnlyList<CryptoFinding> findings,
        int maxLocations = 5)
    {
        return findings
            .GroupBy(static f => (f.RuleId, f.Priority))
            .OrderByDescending(static g => g.Key.Priority)
            .ThenByDescending(static g => g.Count())
            .ThenBy(static g => g.Key.RuleId, StringComparer.Ordinal)
            .Select(g =>
            {
                CryptoFinding sample = g.First();
                FindingGuidance guidance = RecommendationEngine.DescribeFinding(sample);
                string[] distinctLocs = g
                    .Select(static f => f.LineNumber.HasValue
                        ? $"{ShieldDeclarations.SanitizeUntrustedSingleLine(f.TargetPathOrEndpoint, 120)}:{f.LineNumber.Value}"
                        : ShieldDeclarations.SanitizeUntrustedSingleLine(f.TargetPathOrEndpoint, 120))
                    .Distinct(StringComparer.Ordinal)
                    .ToArray();

                string locationsSummary = distinctLocs.Length <= 5
                    ? string.Join("; ", distinctLocs)
                    : $"{string.Join("; ", distinctLocs.Take(5))} (+{distinctLocs.Length - 5} more)";

                return new GroupedFindingDetail(
                    RuleId: g.Key.RuleId,
                    Priority: g.Key.Priority,
                    Sample: sample,
                    Guidance: guidance,
                    Count: g.Count(),
                    DistinctLocations: distinctLocs.Take(maxLocations).ToArray(),
                    LocationsSummary: locationsSummary);
            })
            .ToArray();
    }

    private static IReadOnlyList<GroupedDiagnosticRow> BuildGroupedDiagnostics(IReadOnlyList<ScanDiagnostic> diagnostics)
    {
        return diagnostics
            .GroupBy(static d => ClassifyDiagnostic(d).Label, StringComparer.Ordinal)
            .OrderByDescending(static g => g.Count())
            .ThenBy(static g => g.Key, StringComparer.Ordinal)
            .Select(static g =>
            {
                ScanDiagnostic first = g.First();
                (_, string label, string defaultCause, string defaultRem) = ClassifyDiagnostic(first);
                string cause = !string.IsNullOrWhiteSpace(first.PlainEnglishCause) ? first.PlainEnglishCause! : defaultCause;
                string rem = !string.IsNullOrWhiteSpace(first.Remediation) ? first.Remediation! : defaultRem;
                string[] paths = g
                    .Select(static d => ShieldDeclarations.SanitizeUntrustedSingleLine(d.Path, 100))
                    .Distinct(StringComparer.Ordinal)
                    .Take(3)
                    .ToArray();
                string samplePaths = g.Count() <= 3
                    ? string.Join(", ", paths)
                    : $"{string.Join(", ", paths)} (+{g.Count() - 3} more)";

                return new GroupedDiagnosticRow(label, g.Count(), cause, rem, samplePaths);
            })
            .ToArray();
    }

    private static (DiagnosticCategory Category, string Label, string Cause, string Remediation) ClassifyDiagnostic(ScanDiagnostic diag)
    {
        DiagnosticCategory cat = diag.Category;
        if (cat == DiagnosticCategory.Other)
        {
            cat = diag.Code switch
            {
                "DirectoryEnumError" or "SkippedUnreadableFile" or "SkippedDirectory" => DiagnosticCategory.PermissionDenied,
                "SkippedSymlinkDirectory" or "SkippedSymlinkFile" => DiagnosticCategory.SymlinkSkipped,
                "OversizedFile" or "SkippedLongLine" => DiagnosticCategory.OversizedFile,
                "MaxDepthReached" => DiagnosticCategory.MaxDepthReached,
                "MaxFilesReached" => DiagnosticCategory.MaxFilesReached,
                "SkippedSpecialFile" => DiagnosticCategory.SpecialFileSkipped,
                "OsStoreNotScanned" => DiagnosticCategory.OsStoreNotScanned,
                "TargetNotFound" => DiagnosticCategory.TargetNotFound,
                _ => DiagnosticCategory.Other
            };
        }

        return cat switch
        {
            DiagnosticCategory.PermissionDenied => (
                cat,
                "Permission Denied / Unreadable",
                "Some protected directories or files could not be read under your current user permissions.",
                "Run with read access (such as sudo or an admin prompt) only if you need those protected paths inspected."),
            DiagnosticCategory.FileLocked => (
                cat,
                "Files Locked by Another Process",
                "Another application held an exclusive lock on these files, so they were skipped safely.",
                "Close the process holding the lock or scan an offline copy if needed."),
            DiagnosticCategory.SymlinkSkipped or DiagnosticCategory.BrokenSymlink or DiagnosticCategory.SymlinkLoop => (
                cat,
                "Symbolic Links / Junctions Skipped",
                "Symlinks and junctions are skipped by default so traversal stays bounded and avoids loops.",
                "Pass --follow-symlinks only if you intentionally want linked targets scanned."),
            DiagnosticCategory.OversizedFile => (
                cat,
                "Large or Minified Files Skipped",
                "Files larger than the byte limit (default 4 MiB) or single minified lines over 16 KB were skipped to stay fast.",
                "Increase --max-file-bytes if large certificates or configs need inspection."),
            DiagnosticCategory.MaxDepthReached or DiagnosticCategory.MaxFilesReached => (
                cat,
                "Scan Safety Cap Reached",
                "Traversal stopped at the configured directory depth or max-file safety limit.",
                "Pass --max-depth or --max-files to expand coverage on very large trees."),
            DiagnosticCategory.OsStoreNotScanned => (
                cat,
                "OS Certificate Store / Keychain Not Scanned",
                "Operating system certificate stores (Windows Cert Store, macOS Keychain) are not read directly by filesystem scans.",
                "Export public .cer/.pem certificates to a directory and scan that folder if needed."),
            DiagnosticCategory.TargetNotFound => (
                cat,
                "Target Path Not Found",
                "One of the requested paths could not be found or its parent directory blocked access.",
                "Verify the path spelling and permissions; remaining targets were still scanned."),
            DiagnosticCategory.SpecialFileSkipped => (
                cat,
                "Special / Device Files Skipped",
                "Device nodes or non-regular files were skipped safely.",
                "No action required."),
            _ => (
                cat,
                "I/O or Timeout Notice",
                "A file encountered an I/O error or regex timeout and was skipped without stopping the scan.",
                "Inspect the listed file manually if it contains custom cryptographic configs.")
        };
    }

    private static (string Cause, string Hint, string RawDetail) DescribeProbeFailure(ProbeReport probe)
    {
        string raw = ShieldDeclarations.SanitizeUntrustedSingleLine(probe.ErrorMessage ?? "Probe failed.", 220);
        if (!string.IsNullOrWhiteSpace(probe.ErrorCausePlainEnglish))
        {
            string hint = !string.IsNullOrWhiteSpace(probe.ErrorRemediation)
                ? probe.ErrorRemediation!
                : "Verify hostname, port, firewall rules, and whether the service is listening.";
            return (probe.ErrorCausePlainEnglish!, hint, raw);
        }

        string cause = probe.ErrorKind switch
        {
            ProbeErrorKind.DnsResolutionFailed => "Hostname could not be resolved via DNS.",
            ProbeErrorKind.ConnectionRefused => "Target port refused the connection (service stopped or port closed).",
            ProbeErrorKind.Timeout => "Connection or handshake timed out (likely blocked by a firewall or unreachable).",
            ProbeErrorKind.MutualTlsRequired => "Server requested a client certificate (mutual TLS).",
            ProbeErrorKind.SniOrHostMismatch => "TLS handshake failed on SNI or hostname matching.",
            ProbeErrorKind.SshBannerFailed or ProbeErrorKind.SshProtocolUnsupported => "Target did not return a supported SSH 2.0 banner.",
            _ when raw.Contains("timed out", StringComparison.OrdinalIgnoreCase) => "Connection timed out (likely firewall or network reachability).",
            _ when raw.Contains("refused", StringComparison.OrdinalIgnoreCase) => "Connection refused by remote port.",
            _ => "Endpoint could not be reached or did not complete the passive handshake."
        };

        string remediation = !string.IsNullOrWhiteSpace(probe.ErrorRemediation)
            ? probe.ErrorRemediation!
            : "Confirm DNS, port number, and firewall rules (or increase --timeout); other targets and scans in this report remain valid.";

        return (cause, remediation, raw);
    }

    private static (string VersionCipher, string HybridStatus, string FallbackOrWeak, string CertTrust) DescribeProbeColumns(ProbeReport probe)
    {
        if (!probe.Succeeded)
        {
            (string cause, _, _) = DescribeProbeFailure(probe);
            return ($"UNREACHABLE: {cause}", "N/A", "N/A", "N/A");
        }

        if (probe.TlsDetails is { } tls)
        {
            string versionCipher = string.IsNullOrWhiteSpace(tls.SniHost)
                ? $"{tls.NegotiatedProtocol} / {tls.NegotiatedCipherSuite}"
                : $"{tls.NegotiatedProtocol} / {tls.NegotiatedCipherSuite} (SNI={tls.SniHost})";
            string hybridStatus = tls.HybridPqcObserved
                ? $"Protected ({tls.ObservedHybridGroup ?? "Hybrid PQC"})"
                : "Not Observed (Classical Only)";
            string fallbackStatus = tls.Tls12FallbackChecked
                ? (tls.Tls12Accepted == true
                    ? $"TLS 1.2 Accepted ({tls.Tls12CipherSuite ?? "unknown"})"
                    : "TLS 1.2 Rejected")
                : "Not Checked";
            string certTrust = tls.CertificateTrusted
                ? $"Trusted ({tls.CertificatePublicKeyAlgorithm ?? "X.509"})"
                : $"Untrusted ({tls.SslPolicyErrorsSummary})";
            return (versionCipher, hybridStatus, fallbackStatus, certTrust);
        }

        if (probe.SshDetails is { } ssh)
        {
            string hybridStatus = ssh.HybridPqcOffered
                ? $"Protected ({string.Join(", ", ssh.OfferedHybridKexAlgorithms)})"
                : "Classical Only";
            bool hasWeakCipherOrMac = probe.Findings.Any(static f =>
                string.Equals(f.RuleId, "SHIELD-PROBE-SSH-WEAK-CIPHER-MAC", StringComparison.Ordinal));
            string weakStatus = hasWeakCipherOrMac
                ? "Weak Cipher/MAC Offered"
                : "Strong AEAD + ETM MACs Only";
            return (ssh.ServerBanner, hybridStatus, weakStatus, "N/A (SSH)");
        }

        return ("Unknown", "Unknown", "Unknown", "Unknown");
    }

    private static string ComputeVerdictText(int p0, int p1, int p2, int info, bool allProbesOk)
    {
        string probeSuffix = allProbesOk ? string.Empty : " (with unreachable endpoint notices)";
        if (p0 > 0)
        {
            return $"Immediate action needed: {p0} broken classical item(s) found (P0), plus {p1} quantum upgrade item(s) (P1){probeSuffix}.";
        }
        if (p1 > 0)
        {
            return $"No broken classical algorithms found, but {p1} item(s) are exposed to future quantum decryption (P1){probeSuffix}.";
        }
        if (p2 > 0)
        {
            return $"Strong classical baseline; {p2} optional 256-bit quantum margin hardening item(s) noted (P2){probeSuffix}.";
        }
        if (info > 0)
        {
            return $"PQC/Hybrid protection observed ({info} ready signal(s)) and zero weaknesses detected{probeSuffix}.";
        }
        return $"No cryptographic risks detected across scanned inputs{probeSuffix}.";
    }

    private static string FormatPriorityPlain(MigrationPriority priority) => priority switch
    {
        MigrationPriority.P0 => "P0 · Fix Now",
        MigrationPriority.P1 => "P1 · Plan Upgrade",
        MigrationPriority.P2 => "P2 · Harden Margin",
        _ => "Info · PQC Ready"
    };

    private static string PriorityBadgeClass(MigrationPriority priority) => priority switch
    {
        MigrationPriority.P0 => "badge-p0",
        MigrationPriority.P1 => "badge-p1",
        MigrationPriority.P2 => "badge-p2",
        _ => "badge-ok"
    };

    private static string SummarizeList(IReadOnlyList<string> items, int maxItems)
    {
        if (items.Count == 0)
        {
            return "none";
        }

        string[] head = items.Take(maxItems).Select(static s => ShieldDeclarations.SanitizeUntrustedSingleLine(s, 80)).ToArray();
        return items.Count <= maxItems
            ? string.Join(", ", head)
            : $"{string.Join(", ", head)} (+{items.Count - maxItems} more)";
    }

    private static bool IsSafeHttpsUrl(string? url)
        => !string.IsNullOrWhiteSpace(url) && url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

    private static string Html(string? text)
        => string.IsNullOrEmpty(text) ? string.Empty : WebUtility.HtmlEncode(text);

    private static string EscapeMarkdownCell(string text)
        => ShieldDeclarations.SanitizeUntrustedSingleLine(text, 240).Replace("|", "\\|", StringComparison.Ordinal).Replace("`", "'", StringComparison.Ordinal);
}
