namespace Glacier.Shield.Core.Reporting;

using System;
using System.Collections.Generic;
using System.Linq;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Recommendations;

/// <summary>
/// Aggregates multi-target <see cref="ScanReport"/> and <see cref="ProbeReport"/> outputs
/// into a single deduplicated <see cref="ConsolidatedReport"/> with Top 3 priority actions.
/// </summary>
public static class ConsolidatedReportBuilder
{
    public static ConsolidatedReport Build(
        IReadOnlyList<ScanReport> scanReports,
        IReadOnlyList<ProbeReport> probeReports)
    {
        ArgumentNullException.ThrowIfNull(scanReports);
        ArgumentNullException.ThrowIfNull(probeReports);

        CryptoFinding[] allFindings = scanReports
            .SelectMany(static s => s.Findings)
            .Concat(probeReports.SelectMany(static p => p.Findings))
            .OrderByDescending(static f => f.Priority)
            .ThenBy(static f => f.TargetPathOrEndpoint, StringComparer.Ordinal)
            .ThenBy(static f => f.LineNumber ?? 0)
            .ThenBy(static f => f.RuleId, StringComparer.Ordinal)
            .ToArray();

        IReadOnlyList<RecommendationItem> recommendations = RecommendationEngine.BuildForFindings(allFindings);
        IReadOnlyList<TopActionSummary> topActions = RecommendationEngine.BuildTopActions(allFindings, recommendations);

        bool allSucceeded = probeReports.All(static p => p.Succeeded);
        int totalFiles = scanReports.Sum(static s => s.Summary.FilesScanned);
        int p0 = allFindings.Count(static f => f.Priority == MigrationPriority.P0);
        int p1 = allFindings.Count(static f => f.Priority == MigrationPriority.P1);
        int p2 = allFindings.Count(static f => f.Priority == MigrationPriority.P2);
        int info = allFindings.Count(static f => f.Priority == MigrationPriority.Info);

        return new ConsolidatedReport(
            GeneratedAtUtc: DateTimeOffset.UtcNow,
            ScanReports: scanReports,
            ProbeReports: probeReports,
            AllFindings: allFindings,
            Recommendations: recommendations,
            AllOperationsSucceeded: allSucceeded,
            TotalFilesScanned: totalFiles,
            P0Count: p0,
            P1Count: p1,
            P2Count: p2,
            InfoCount: info,
            TopActions: topActions);
    }
}
