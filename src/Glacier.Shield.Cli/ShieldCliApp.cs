namespace Glacier.Shield.Cli;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Entropy;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Probing;
using Glacier.Shield.Core.Recommendations;
using Glacier.Shield.Core.Reporting;
using Glacier.Shield.Core.Scanning;

public static class ShieldCliApp
{
    public static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);

        if (args == null || args.Length == 0)
        {
            WriteHelp(stdout);
            return 0;
        }

        string cmd = args[0].Trim();
        if (cmd.Equals("--help", StringComparison.OrdinalIgnoreCase) ||
            cmd.Equals("-h", StringComparison.OrdinalIgnoreCase) ||
            cmd.Equals("help", StringComparison.OrdinalIgnoreCase))
        {
            WriteHelp(stdout);
            return 0;
        }

        if (cmd.Equals("version", StringComparison.OrdinalIgnoreCase) ||
            cmd.Equals("--version", StringComparison.OrdinalIgnoreCase) ||
            cmd.Equals("-v", StringComparison.OrdinalIgnoreCase))
        {
            stdout.WriteLine(ShieldDeclarations.GetBannerText());
            return 0;
        }

        if (cmd.Equals("disclaimer", StringComparison.OrdinalIgnoreCase))
        {
            if (args.Length > 1 && (args[1].Equals("--help", StringComparison.OrdinalIgnoreCase) || args[1].Equals("-h", StringComparison.OrdinalIgnoreCase)))
            {
                WriteHelp(stdout);
                return 0;
            }
            stdout.WriteLine(ShieldDeclarations.GetFullLegalNotice());
            return 0;
        }

        if (cmd.Equals("scan", StringComparison.OrdinalIgnoreCase))
        {
            return RunScan(PreprocessArgs(args.AsSpan(1)), stdout, stderr, ct);
        }

        if (cmd.Equals("probe", StringComparison.OrdinalIgnoreCase))
        {
            return await RunProbeAsync(PreprocessArgs(args.AsSpan(1)), stdout, stderr, ct).ConfigureAwait(false);
        }

        if (cmd.Equals("report", StringComparison.OrdinalIgnoreCase))
        {
            return await RunReportAsync(PreprocessArgs(args.AsSpan(1)), stdout, stderr, ct).ConfigureAwait(false);
        }

        if (cmd.Equals("recommend", StringComparison.OrdinalIgnoreCase))
        {
            return RunRecommend(PreprocessArgs(args.AsSpan(1)), stdout, stderr);
        }

        if (cmd.Equals("entropy", StringComparison.OrdinalIgnoreCase))
        {
            return RunEntropy(PreprocessArgs(args.AsSpan(1)), stdout, stderr);
        }

        WriteErrorWithDeclarations(stderr, $"Unknown command '{cmd}'. Run 'glacier-pqc --help' for usage.");
        return 2;
    }

    private readonly record struct CliToken(string Value, bool IsLiteral);

    private static CliToken[] PreprocessArgs(ReadOnlySpan<string> args)
    {
        var tokens = new List<CliToken>(args.Length);
        bool endOfOptions = false;

        foreach (string raw in args)
        {
            if (endOfOptions)
            {
                tokens.Add(new CliToken(raw, IsLiteral: true));
                continue;
            }

            if (raw == "--")
            {
                endOfOptions = true;
                continue;
            }

            if (raw.StartsWith("--", StringComparison.Ordinal))
            {
                int eqIdx = raw.IndexOf('=');
                if (eqIdx > 2)
                {
                    tokens.Add(new CliToken(raw.Substring(0, eqIdx), IsLiteral: false));
                    tokens.Add(new CliToken(raw.Substring(eqIdx + 1), IsLiteral: true));
                    continue;
                }
            }

            tokens.Add(new CliToken(raw, IsLiteral: false));
        }

        return tokens.ToArray();
    }

    private static int RunScan(ReadOnlySpan<CliToken> args, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        var targets = new List<string>();
        ReportFormat format = ReportFormat.Text;
        FailOnLevel failOn = FailOnLevel.None;
        string? outPath = null;
        bool overwriteReport = false;
        int maxFileBytes = ScanOptions.DefaultMaxFileBytes;
        int maxDepth = ScanOptions.DefaultMaxDirectoryDepth;
        int maxFiles = ScanOptions.DefaultMaxFilesScanned;
        bool followSymlinks = false;
        bool discoverSystem = false;
        HashSet<string>? skipDirs = null;

        for (int i = 0; i < args.Length; i++)
        {
            CliToken token = args[i];
            string arg = token.Value;
            if (!token.IsLiteral && (arg.Equals("--help", StringComparison.OrdinalIgnoreCase) || arg.Equals("-h", StringComparison.OrdinalIgnoreCase)))
            {
                WriteHelp(stdout);
                return 0;
            }
            if (!token.IsLiteral && TryParseCommonReportOption(args, ref i, arg, ref format, ref outPath, ref overwriteReport, ref failOn, out string? commonErr))
            {
                if (commonErr != null)
                {
                    WriteErrorWithDeclarations(stderr, commonErr);
                    return 2;
                }
            }
            else if (!token.IsLiteral && TryParseScanOption(args, ref i, arg, ref maxFileBytes, ref maxDepth, ref maxFiles, ref followSymlinks, ref discoverSystem, ref skipDirs, out string? scanErr))
            {
                if (scanErr != null)
                {
                    WriteErrorWithDeclarations(stderr, scanErr);
                    return 2;
                }
            }
            else if (!token.IsLiteral && arg.StartsWith('-'))
            {
                WriteErrorWithDeclarations(stderr, $"Unknown option '{arg}' for 'scan'.");
                return 2;
            }
            else
            {
                targets.Add(arg);
            }
        }

        if (targets.Count == 0 && !discoverSystem)
        {
            WriteErrorWithDeclarations(stderr, "The 'scan' command requires at least one file/directory path or '--discover-system'.");
            return 2;
        }

        try
        {
            var defaultOptions = new ScanOptions();
            var options = new ScanOptions
            {
                MaxFileBytes = maxFileBytes,
                MaxDirectoryDepth = maxDepth,
                MaxFilesScanned = maxFiles,
                FollowSymlinks = followSymlinks,
                DiscoverSystemDefaults = discoverSystem,
                ContinueOnTargetError = targets.Count > 1,
                SkipDirectoryNames = skipDirs ?? defaultOptions.SkipDirectoryNames
            };
            options.Validate();

            ScanReport report = ShieldScanner.Scan(targets, options, ct);
            string rendered = ShieldReportFormatter.FormatScanReport(report, format);

            if (!string.IsNullOrEmpty(outPath))
            {
                string writtenPath = SafeReportWriter.WriteReport(outPath, rendered, report.ScannedTargets, overwriteReport);
                stdout.WriteLine(ShieldDeclarations.GetBannerText());
                stdout.WriteLine($"Report written (strictly read-only scan): {writtenPath}");
            }
            else
            {
                stdout.WriteLine(rendered);
            }

            return ShieldReportFormatter.EvaluateExitCode(report.Findings, failOn, operationSucceeded: true);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            WriteErrorWithDeclarations(stderr, "Scan cancelled before completion.");
            return 2;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or SecurityException or InvalidOperationException)
        {
            WriteErrorWithDeclarations(stderr, ex.Message);
            return 2;
        }
    }

    private static async Task<int> RunProbeAsync(
        CliToken[] args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct)
    {
        string? tlsTarget = null;
        string? sshTarget = null;
        string? sniHost = null;
        bool checkTls12Fallback = false;
        TimeSpan timeout = ProbeOptions.DefaultTimeout;
        ReportFormat format = ReportFormat.Text;
        FailOnLevel failOn = FailOnLevel.None;
        string? outPath = null;
        bool overwriteReport = false;

        for (int i = 0; i < args.Length; i++)
        {
            CliToken token = args[i];
            string arg = token.Value;
            if (!token.IsLiteral && (arg.Equals("--help", StringComparison.OrdinalIgnoreCase) || arg.Equals("-h", StringComparison.OrdinalIgnoreCase)))
            {
                WriteHelp(stdout);
                return 0;
            }
            if (!token.IsLiteral && arg.Equals("--tls", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryReadNextValue(args, ref i, "--tls", out tlsTarget, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
            }
            else if (!token.IsLiteral && arg.Equals("--ssh", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryReadNextValue(args, ref i, "--ssh", out sshTarget, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
            }
            else if (!token.IsLiteral && TryParseProbeOption(args, ref i, arg, ref sniHost, ref checkTls12Fallback, ref timeout, out string? probeErr))
            {
                if (probeErr != null)
                {
                    WriteErrorWithDeclarations(stderr, probeErr);
                    return 2;
                }
            }
            else if (!token.IsLiteral && TryParseCommonReportOption(args, ref i, arg, ref format, ref outPath, ref overwriteReport, ref failOn, out string? commonErr))
            {
                if (commonErr != null)
                {
                    WriteErrorWithDeclarations(stderr, commonErr);
                    return 2;
                }
            }
            else
            {
                WriteErrorWithDeclarations(stderr, $"Unknown argument '{arg}' for 'probe'.");
                return 2;
            }
        }

        if ((tlsTarget == null && sshTarget == null) || (tlsTarget != null && sshTarget != null))
        {
            WriteErrorWithDeclarations(stderr, "The 'probe' command requires exactly one of '--tls <host[:port]>' or '--ssh <host[:port]>'.");
            return 2;
        }

        try
        {
            var options = new ProbeOptions
            {
                Timeout = timeout,
                SniHostName = sniHost,
                CheckTls12Fallback = checkTls12Fallback
            };
            options.Validate();

            ProbeReport report;
            if (tlsTarget != null)
            {
                if (!ProbeTarget.TryParse(tlsTarget, 443, out ProbeTarget? target, out string? parseErr))
                {
                    WriteErrorWithDeclarations(stderr, parseErr ?? "Invalid TLS target.");
                    return 2;
                }
                report = await TlsProbeClient.ProbeAsync(target!, options, ct).ConfigureAwait(false);
            }
            else
            {
                if (!ProbeTarget.TryParse(sshTarget, 22, out ProbeTarget? target, out string? parseErr))
                {
                    WriteErrorWithDeclarations(stderr, parseErr ?? "Invalid SSH target.");
                    return 2;
                }
                if (!string.IsNullOrEmpty(target!.SniHost))
                {
                    WriteErrorWithDeclarations(stderr, "SSH targets do not support '@sni'; pass 'host[:port]'.");
                    return 2;
                }
                report = await SshProbeClient.ProbeAsync(target, options, ct).ConfigureAwait(false);
            }

            string rendered = ShieldReportFormatter.FormatProbeReport(report, format);

            if (!string.IsNullOrEmpty(outPath))
            {
                string writtenPath = SafeReportWriter.WriteReport(outPath, rendered, scannedTargets: null, overwriteReport);
                stdout.WriteLine(ShieldDeclarations.GetBannerText());
                stdout.WriteLine($"Report written (passive read-only probe): {writtenPath}");
            }
            else
            {
                stdout.WriteLine(rendered);
            }

            return ShieldReportFormatter.EvaluateExitCode(report.Findings, failOn, report.Succeeded);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            WriteErrorWithDeclarations(stderr, "Probe cancelled before completion.");
            return 2;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or SecurityException or InvalidOperationException)
        {
            WriteErrorWithDeclarations(stderr, ex.Message);
            return 2;
        }
    }

    private static async Task<int> RunReportAsync(
        CliToken[] args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct)
    {
        var scanTargets = new List<string>();
        var rawTlsTargets = new List<string>();
        var rawSshTargets = new List<string>();
        string? sniHost = null;
        bool checkTls12Fallback = false;
        TimeSpan timeout = ProbeOptions.DefaultTimeout;
        ReportFormat format = ReportFormat.Text;
        FailOnLevel failOn = FailOnLevel.None;
        string? outPath = null;
        bool overwriteReport = false;
        int maxFileBytes = ScanOptions.DefaultMaxFileBytes;
        int maxDepth = ScanOptions.DefaultMaxDirectoryDepth;
        int maxFiles = ScanOptions.DefaultMaxFilesScanned;
        bool followSymlinks = false;
        bool discoverSystem = false;
        HashSet<string>? skipDirs = null;

        ReadOnlySpan<CliToken> span = args;
        for (int i = 0; i < span.Length; i++)
        {
            CliToken token = span[i];
            string arg = token.Value;
            if (!token.IsLiteral && (arg.Equals("--help", StringComparison.OrdinalIgnoreCase) || arg.Equals("-h", StringComparison.OrdinalIgnoreCase)))
            {
                WriteHelp(stdout);
                return 0;
            }
            if (!token.IsLiteral && arg.Equals("--scan", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryReadNextValue(span, ref i, "--scan", out string? val, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
                scanTargets.Add(val!);
            }
            else if (!token.IsLiteral && arg.Equals("--tls", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryReadNextValue(span, ref i, "--tls", out string? val, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
                rawTlsTargets.Add(val!);
            }
            else if (!token.IsLiteral && arg.Equals("--ssh", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryReadNextValue(span, ref i, "--ssh", out string? val, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
                rawSshTargets.Add(val!);
            }
            else if (!token.IsLiteral && TryParseCommonReportOption(span, ref i, arg, ref format, ref outPath, ref overwriteReport, ref failOn, out string? commonErr))
            {
                if (commonErr != null)
                {
                    WriteErrorWithDeclarations(stderr, commonErr);
                    return 2;
                }
            }
            else if (!token.IsLiteral && TryParseProbeOption(span, ref i, arg, ref sniHost, ref checkTls12Fallback, ref timeout, out string? probeErr))
            {
                if (probeErr != null)
                {
                    WriteErrorWithDeclarations(stderr, probeErr);
                    return 2;
                }
            }
            else if (!token.IsLiteral && TryParseScanOption(span, ref i, arg, ref maxFileBytes, ref maxDepth, ref maxFiles, ref followSymlinks, ref discoverSystem, ref skipDirs, out string? scanErr))
            {
                if (scanErr != null)
                {
                    WriteErrorWithDeclarations(stderr, scanErr);
                    return 2;
                }
            }
            else
            {
                WriteErrorWithDeclarations(stderr, $"Unknown argument '{arg}' for 'report'. Run 'glacier-pqc --help' for usage.");
                return 2;
            }
        }

        if (scanTargets.Count == 0 && !discoverSystem && rawTlsTargets.Count == 0 && rawSshTargets.Count == 0)
        {
            WriteErrorWithDeclarations(stderr, "The 'report' command requires at least one '--scan <path>', '--discover-system', '--tls <host[:port][@sni]>', or '--ssh <host[:port]>' target.");
            return 2;
        }

        var parsedTlsTargets = new List<ProbeTarget>(rawTlsTargets.Count);
        foreach (string rawTls in rawTlsTargets)
        {
            if (!ProbeTarget.TryParse(rawTls, 443, out ProbeTarget? parsed, out string? parseErr))
            {
                WriteErrorWithDeclarations(stderr, parseErr ?? $"Invalid TLS target '{rawTls}'.");
                return 2;
            }
            parsedTlsTargets.Add(parsed!);
        }

        var parsedSshTargets = new List<ProbeTarget>(rawSshTargets.Count);
        foreach (string rawSsh in rawSshTargets)
        {
            if (!ProbeTarget.TryParse(rawSsh, 22, out ProbeTarget? parsed, out string? parseErr))
            {
                WriteErrorWithDeclarations(stderr, parseErr ?? $"Invalid SSH target '{rawSsh}'.");
                return 2;
            }
            if (!string.IsNullOrEmpty(parsed!.SniHost))
            {
                WriteErrorWithDeclarations(stderr, $"SSH target '{rawSsh}' cannot include '@sni'; pass 'host[:port]'.");
                return 2;
            }
            parsedSshTargets.Add(parsed);
        }

        try
        {
            var defaultScanOptions = new ScanOptions();
            var scanOptions = new ScanOptions
            {
                MaxFileBytes = maxFileBytes,
                MaxDirectoryDepth = maxDepth,
                MaxFilesScanned = maxFiles,
                FollowSymlinks = followSymlinks,
                ContinueOnTargetError = scanTargets.Count > 1,
                SkipDirectoryNames = skipDirs ?? defaultScanOptions.SkipDirectoryNames
            };
            scanOptions.Validate();

            var baseProbeOptions = new ProbeOptions
            {
                Timeout = timeout,
                SniHostName = sniHost,
                CheckTls12Fallback = checkTls12Fallback
            };
            baseProbeOptions.Validate();

            var scanReports = new List<ScanReport>(scanTargets.Count + (discoverSystem ? 1 : 0));
            foreach (string scanTarget in scanTargets)
            {
                scanReports.Add(ShieldScanner.Scan([scanTarget], scanOptions, ct));
            }
            if (discoverSystem)
            {
                var sysScanOpts = new ScanOptions
                {
                    MaxFileBytes = maxFileBytes,
                    MaxDirectoryDepth = maxDepth,
                    MaxFilesScanned = maxFiles,
                    FollowSymlinks = followSymlinks,
                    DiscoverSystemDefaults = true,
                    ContinueOnTargetError = true,
                    SkipDirectoryNames = skipDirs ?? defaultScanOptions.SkipDirectoryNames
                };
                sysScanOpts.Validate();
                scanReports.Add(ShieldScanner.Scan(Array.Empty<string>(), sysScanOpts, ct));
            }

            var probeReports = new List<ProbeReport>(parsedTlsTargets.Count + parsedSshTargets.Count);
            foreach (ProbeTarget tlsTarget in parsedTlsTargets)
            {
                var perTargetOpts = new ProbeOptions
                {
                    Timeout = timeout,
                    SniHostName = tlsTarget.SniHost ?? sniHost,
                    CheckTls12Fallback = checkTls12Fallback
                };
                perTargetOpts.Validate();
                probeReports.Add(await TlsProbeClient.ProbeAsync(tlsTarget, perTargetOpts, ct).ConfigureAwait(false));
            }

            foreach (ProbeTarget sshTarget in parsedSshTargets)
            {
                probeReports.Add(await SshProbeClient.ProbeAsync(sshTarget, baseProbeOptions, ct).ConfigureAwait(false));
            }

            ConsolidatedReport consolidated = ConsolidatedReportBuilder.Build(scanReports, probeReports);
            string rendered = ShieldReportFormatter.FormatConsolidatedReport(consolidated, format);

            if (!string.IsNullOrEmpty(outPath))
            {
                string[] allScannedTargets = scanReports.SelectMany(static s => s.ScannedTargets).ToArray();
                string writtenPath = SafeReportWriter.WriteReport(outPath, rendered, allScannedTargets, overwriteReport);
                stdout.WriteLine(ShieldDeclarations.GetBannerText());
                stdout.WriteLine($"Consolidated report written (strictly read-only): {writtenPath}");
            }
            else
            {
                stdout.WriteLine(rendered);
            }

            return ShieldReportFormatter.EvaluateExitCode(consolidated.AllFindings, failOn, consolidated.AllOperationsSucceeded);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            WriteErrorWithDeclarations(stderr, "Report cancelled before completion.");
            return 2;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or SecurityException or InvalidOperationException)
        {
            WriteErrorWithDeclarations(stderr, ex.Message);
            return 2;
        }
    }

    private static bool TryParseCommonReportOption(
        ReadOnlySpan<CliToken> args,
        ref int index,
        string arg,
        ref ReportFormat format,
        ref string? outPath,
        ref bool overwriteReport,
        ref FailOnLevel failOn,
        out string? error)
    {
        error = null;
        if (arg.Equals("--format", StringComparison.OrdinalIgnoreCase) || arg.Equals("-f", StringComparison.OrdinalIgnoreCase))
        {
            if (!TryReadNextValue(args, ref index, "--format", out string? val, out error) ||
                !TryParseFormat(val!, out format, out error))
            {
                return true;
            }
            return true;
        }
        if (arg.Equals("--out", StringComparison.OrdinalIgnoreCase) || arg.Equals("-o", StringComparison.OrdinalIgnoreCase))
        {
            TryReadNextValue(args, ref index, "--out", out outPath, out error);
            return true;
        }
        if (arg.Equals("--overwrite-report", StringComparison.OrdinalIgnoreCase))
        {
            overwriteReport = true;
            return true;
        }
        if (arg.Equals("--fail-on", StringComparison.OrdinalIgnoreCase))
        {
            if (!TryReadNextValue(args, ref index, "--fail-on", out string? val, out error) ||
                !TryParseFailOn(val!, out failOn, out error))
            {
                return true;
            }
            return true;
        }
        return false;
    }

    private static bool TryParseProbeOption(
        ReadOnlySpan<CliToken> args,
        ref int index,
        string arg,
        ref string? sniHost,
        ref bool checkTls12Fallback,
        ref TimeSpan timeout,
        out string? error)
    {
        error = null;
        if (arg.Equals("--sni", StringComparison.OrdinalIgnoreCase))
        {
            TryReadNextValue(args, ref index, "--sni", out sniHost, out error);
            return true;
        }
        if (arg.Equals("--check-tls12-fallback", StringComparison.OrdinalIgnoreCase))
        {
            checkTls12Fallback = true;
            return true;
        }
        if (arg.Equals("--timeout-ms", StringComparison.OrdinalIgnoreCase))
        {
            if (TryReadNextInt(args, ref index, "--timeout-ms", out int ms, out error))
            {
                timeout = TimeSpan.FromMilliseconds(ms);
            }
            return true;
        }
        if (arg.Equals("--timeout", StringComparison.OrdinalIgnoreCase))
        {
            if (TryReadNextInt(args, ref index, "--timeout", out int sec, out error))
            {
                timeout = TimeSpan.FromSeconds(sec);
            }
            return true;
        }
        return false;
    }

    private static bool TryParseScanOption(
        ReadOnlySpan<CliToken> args,
        ref int index,
        string arg,
        ref int maxFileBytes,
        ref int maxDepth,
        ref int maxFiles,
        ref bool followSymlinks,
        ref bool discoverSystem,
        ref HashSet<string>? skipDirs,
        out string? error)
    {
        error = null;
        if (arg.Equals("--max-file-bytes", StringComparison.OrdinalIgnoreCase))
        {
            TryReadNextInt(args, ref index, "--max-file-bytes", out maxFileBytes, out error);
            return true;
        }
        if (arg.Equals("--max-depth", StringComparison.OrdinalIgnoreCase))
        {
            TryReadNextInt(args, ref index, "--max-depth", out maxDepth, out error);
            return true;
        }
        if (arg.Equals("--max-files", StringComparison.OrdinalIgnoreCase))
        {
            TryReadNextInt(args, ref index, "--max-files", out maxFiles, out error);
            return true;
        }
        if (arg.Equals("--follow-symlinks", StringComparison.OrdinalIgnoreCase))
        {
            followSymlinks = true;
            return true;
        }
        if (arg.Equals("--discover-system", StringComparison.OrdinalIgnoreCase))
        {
            discoverSystem = true;
            return true;
        }
        if (arg.Equals("--skip-dirs", StringComparison.OrdinalIgnoreCase))
        {
            if (!TryReadNextValue(args, ref index, "--skip-dirs", out string? val, out error))
            {
                return true;
            }
            skipDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string part in val!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                skipDirs.Add(part);
            }
            return true;
        }
        return false;
    }

    private static int RunRecommend(ReadOnlySpan<CliToken> args, TextWriter stdout, TextWriter stderr)
    {
        RecommendationProfile profile = RecommendationProfile.All;
        ReportFormat format = ReportFormat.Text;
        string? outPath = null;
        bool overwriteReport = false;

        for (int i = 0; i < args.Length; i++)
        {
            CliToken token = args[i];
            string arg = token.Value;
            if (!token.IsLiteral && (arg.Equals("--help", StringComparison.OrdinalIgnoreCase) || arg.Equals("-h", StringComparison.OrdinalIgnoreCase)))
            {
                WriteHelp(stdout);
                return 0;
            }
            if (!token.IsLiteral && (arg.Equals("--stack", StringComparison.OrdinalIgnoreCase) || arg.Equals("--profile", StringComparison.OrdinalIgnoreCase)))
            {
                if (!TryReadNextValue(args, ref i, arg, out string? val, out string? err) ||
                    !TryParseProfile(val!, out profile, out err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
            }
            else if (!token.IsLiteral && (arg.Equals("--format", StringComparison.OrdinalIgnoreCase) || arg.Equals("-f", StringComparison.OrdinalIgnoreCase)))
            {
                if (!TryReadNextValue(args, ref i, "--format", out string? val, out string? err) ||
                    !TryParseFormat(val!, out format, out err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
            }
            else if (!token.IsLiteral && (arg.Equals("--out", StringComparison.OrdinalIgnoreCase) || arg.Equals("-o", StringComparison.OrdinalIgnoreCase)))
            {
                if (!TryReadNextValue(args, ref i, "--out", out outPath, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
            }
            else if (!token.IsLiteral && arg.Equals("--overwrite-report", StringComparison.OrdinalIgnoreCase))
            {
                overwriteReport = true;
            }
            else
            {
                WriteErrorWithDeclarations(stderr, $"Unknown argument '{arg}' for 'recommend'.");
                return 2;
            }
        }

        try
        {
            RecommendReport report = RecommendationEngine.BuildForProfile(profile);
            string rendered = ShieldReportFormatter.FormatRecommendReport(report, format);

            if (!string.IsNullOrEmpty(outPath))
            {
                string writtenPath = SafeReportWriter.WriteReport(outPath, rendered, scannedTargets: null, overwriteReport);
                stdout.WriteLine(ShieldDeclarations.GetBannerText());
                stdout.WriteLine($"Report written (advisory recommendations): {writtenPath}");
            }
            else
            {
                stdout.WriteLine(rendered);
            }

            return 0;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or SecurityException or InvalidOperationException)
        {
            WriteErrorWithDeclarations(stderr, ex.Message);
            return 2;
        }
    }

    private static int RunEntropy(ReadOnlySpan<CliToken> args, TextWriter stdout, TextWriter stderr)
    {
        const int DefaultSampleBytes = 131_072;
        const int MaxSampleBytes = 16 * 1024 * 1024;

        string? filePath = null;
        bool sampleOs = false;
        bool sampleHybrid = false;
        bool selfTest = false;
        bool fullGauntlet = false;
        bool threadRaceJitter = false;
        bool failOnEntropyFail = false;
        bool bytesSpecified = false;
        int sampleBytes = DefaultSampleBytes;
        double assumedMinEntropy = 6.0;
        ReportFormat format = ReportFormat.Text;
        string? outPath = null;
        bool overwriteReport = false;

        for (int i = 0; i < args.Length; i++)
        {
            CliToken token = args[i];
            string arg = token.Value;
            if (!token.IsLiteral && (arg.Equals("--help", StringComparison.OrdinalIgnoreCase) || arg.Equals("-h", StringComparison.OrdinalIgnoreCase)))
            {
                WriteHelp(stdout);
                return 0;
            }
            if (!token.IsLiteral && arg.Equals("--file", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryReadNextValue(args, ref i, "--file", out filePath, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
            }
            else if (!token.IsLiteral && arg.Equals("--sample-os-csprng", StringComparison.OrdinalIgnoreCase))
            {
                sampleOs = true;
            }
            else if (!token.IsLiteral && arg.Equals("--sample-hybrid", StringComparison.OrdinalIgnoreCase))
            {
                sampleHybrid = true;
            }
            else if (!token.IsLiteral && arg.Equals("--self-test", StringComparison.OrdinalIgnoreCase))
            {
                selfTest = true;
            }
            else if (!token.IsLiteral && arg.Equals("--full-gauntlet", StringComparison.OrdinalIgnoreCase))
            {
                fullGauntlet = true;
            }
            else if (!token.IsLiteral && arg.Equals("--thread-race-jitter", StringComparison.OrdinalIgnoreCase))
            {
                threadRaceJitter = true;
            }
            else if (!token.IsLiteral && arg.Equals("--fail-on-entropy-fail", StringComparison.OrdinalIgnoreCase))
            {
                failOnEntropyFail = true;
            }
            else if (!token.IsLiteral && arg.Equals("--bytes", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryReadNextInt(args, ref i, "--bytes", out sampleBytes, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
                bytesSpecified = true;
            }
            else if (!token.IsLiteral && arg.Equals("--assumed-min-entropy", StringComparison.OrdinalIgnoreCase))
            {
                if (!TryReadNextValue(args, ref i, "--assumed-min-entropy", out string? rawH, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
                if (!double.TryParse(rawH, NumberStyles.Float, CultureInfo.InvariantCulture, out assumedMinEntropy) ||
                    assumedMinEntropy <= 0.0 || assumedMinEntropy > 8.0 || double.IsNaN(assumedMinEntropy))
                {
                    WriteErrorWithDeclarations(stderr, $"Option '--assumed-min-entropy' expects a value in (0, 8] (got '{rawH}').");
                    return 2;
                }
            }
            else if (!token.IsLiteral && (arg.Equals("--format", StringComparison.OrdinalIgnoreCase) || arg.Equals("-f", StringComparison.OrdinalIgnoreCase)))
            {
                if (!TryReadNextValue(args, ref i, "--format", out string? val, out string? err) ||
                    !TryParseFormat(val!, out format, out err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
                if (format is not (ReportFormat.Text or ReportFormat.Markdown or ReportFormat.Json))
                {
                    WriteErrorWithDeclarations(stderr, $"Unsupported format '{val}' for 'entropy'. Expected: text, markdown, or json.");
                    return 2;
                }
            }
            else if (!token.IsLiteral && (arg.Equals("--out", StringComparison.OrdinalIgnoreCase) || arg.Equals("-o", StringComparison.OrdinalIgnoreCase)))
            {
                if (!TryReadNextValue(args, ref i, "--out", out outPath, out string? err))
                {
                    WriteErrorWithDeclarations(stderr, err!);
                    return 2;
                }
            }
            else if (!token.IsLiteral && arg.Equals("--overwrite-report", StringComparison.OrdinalIgnoreCase))
            {
                overwriteReport = true;
            }
            else
            {
                WriteErrorWithDeclarations(stderr, $"Unknown argument '{arg}' for 'entropy'.");
                return 2;
            }
        }

        int modeCount = (filePath != null ? 1 : 0) + (sampleOs ? 1 : 0) + (sampleHybrid ? 1 : 0) + (selfTest ? 1 : 0);
        if (modeCount != 1)
        {
            WriteErrorWithDeclarations(stderr, "The 'entropy' command requires exactly one of '--file <path>', '--sample-os-csprng', '--sample-hybrid', or '--self-test'.");
            return 2;
        }

        if (selfTest)
        {
            int selfTestBytes = bytesSpecified ? sampleBytes : (fullGauntlet ? 16_384 : EntropyStartupSelfTest.DefaultSampleBytes);
            if (selfTestBytes < EntropyStartupSelfTest.MinSampleBytes || selfTestBytes > EntropyStartupSelfTest.MaxSampleBytes)
            {
                WriteErrorWithDeclarations(stderr, $"Option '--bytes' for '--self-test' must be between {EntropyStartupSelfTest.MinSampleBytes} and {EntropyStartupSelfTest.MaxSampleBytes} (got {selfTestBytes}).");
                return 2;
            }
            if (format == ReportFormat.Markdown)
            {
                WriteErrorWithDeclarations(stderr, "Unsupported format 'markdown' for '--self-test'. Expected: text or json.");
                return 2;
            }

            try
            {
                EntropyStartupSelfTestResult selfTestResult = EntropyStartupSelfTest.Run(
                    selfTestBytes,
                    threadRaceJitter,
                    assumedMinEntropy,
                    fullGauntlet);
                string rendered = ShieldReportFormatter.FormatEntropySelfTestReport(selfTestResult, format);
                if (!string.IsNullOrEmpty(outPath))
                {
                    string writtenPath = SafeReportWriter.WriteReport(outPath, rendered, scannedTargets: null, overwriteReport);
                    stdout.WriteLine(ShieldDeclarations.GetBannerText());
                    stdout.WriteLine($"Entropy self-test report written (strictly read-only): {writtenPath}");
                }
                else
                {
                    stdout.WriteLine(rendered);
                }
                return selfTestResult.Passed ? 0 : 1;
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or SecurityException or InvalidOperationException)
            {
                WriteErrorWithDeclarations(stderr, ex.Message);
                return 2;
            }
        }

        if (sampleBytes < ShannonEntropyGauntlet.MinimumSampleBytes || sampleBytes > MaxSampleBytes)
        {
            WriteErrorWithDeclarations(stderr, $"Option '--bytes' must be between {ShannonEntropyGauntlet.MinimumSampleBytes} and {MaxSampleBytes} (got {sampleBytes}).");
            return 2;
        }

        byte[]? buffer = null;
        try
        {
            string sourceLabel;
            HybridEntropyAttestation? attestation = null;
            IReadOnlyCollection<string>? scannedTargets = null;

            if (filePath != null)
            {
                FileAttributes attrs = File.GetAttributes(filePath);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    WriteErrorWithDeclarations(stderr, $"Refusing to read symlink/reparse point '{filePath}'.");
                    return 2;
                }
                if ((attrs & FileAttributes.Directory) != 0 || (attrs & FileAttributes.Device) != 0)
                {
                    WriteErrorWithDeclarations(stderr, $"Target '{filePath}' is not a regular file.");
                    return 2;
                }

                using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                int toRead = (int)Math.Min(fs.Length, sampleBytes);
                if (toRead < ShannonEntropyGauntlet.MinimumSampleBytes)
                {
                    WriteErrorWithDeclarations(stderr, $"File '{filePath}' has only {toRead} bytes; at least {ShannonEntropyGauntlet.MinimumSampleBytes} bytes are required.");
                    return 2;
                }

                buffer = new byte[toRead];
                int offset = 0;
                while (offset < toRead)
                {
                    int read = fs.Read(buffer, offset, toRead - offset);
                    if (read == 0) break;
                    offset += read;
                }

                if (offset < ShannonEntropyGauntlet.MinimumSampleBytes)
                {
                    WriteErrorWithDeclarations(stderr, $"File '{filePath}' yielded only {offset} bytes; at least {ShannonEntropyGauntlet.MinimumSampleBytes} bytes are required.");
                    return 2;
                }

                sourceLabel = Path.GetFileName(filePath);
                scannedTargets = [filePath];
                EntropyAssessmentReport fileReport = ShannonEntropyGauntlet.Evaluate(buffer.AsSpan(0, offset), sourceLabel, assumedMinEntropy);
                return EmitEntropyReport(fileReport, null, format, outPath, scannedTargets, overwriteReport, failOnEntropyFail, stdout);
            }

            buffer = new byte[sampleBytes];
            if (sampleOs)
            {
                System.Security.Cryptography.RandomNumberGenerator.Fill(buffer);
                sourceLabel = "os-csprng";
            }
            else
            {
                attestation = HybridEntropySeeder.Fill(buffer, includeThreadRaceJitter: threadRaceJitter);
                sourceLabel = threadRaceJitter ? "hybrid-csprng-qpc-race" : "hybrid-csprng-qpc";
            }

            EntropyAssessmentReport report = ShannonEntropyGauntlet.Evaluate(buffer, sourceLabel, assumedMinEntropy);
            return EmitEntropyReport(report, attestation, format, outPath, scannedTargets: null, overwriteReport, failOnEntropyFail, stdout);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or SecurityException or InvalidOperationException)
        {
            WriteErrorWithDeclarations(stderr, ex.Message);
            return 2;
        }
        finally
        {
            if (buffer != null)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer);
            }
        }
    }

    private static int EmitEntropyReport(
        EntropyAssessmentReport report,
        HybridEntropyAttestation? attestation,
        ReportFormat format,
        string? outPath,
        IReadOnlyCollection<string>? scannedTargets,
        bool overwriteReport,
        bool failOnEntropyFail,
        TextWriter stdout)
    {
        string rendered = ShieldReportFormatter.FormatEntropyReport(report, format, attestation);
        if (!string.IsNullOrEmpty(outPath))
        {
            string writtenPath = SafeReportWriter.WriteReport(outPath, rendered, scannedTargets, overwriteReport);
            stdout.WriteLine(ShieldDeclarations.GetBannerText());
            stdout.WriteLine($"Entropy report written (strictly read-only): {writtenPath}");
        }
        else
        {
            stdout.WriteLine(rendered);
        }

        if (failOnEntropyFail && report.Verdict != EntropyVerdict.Pass)
        {
            return 1;
        }

        return 0;
    }

    private static void WriteHelp(TextWriter stdout)
    {
        var sb = new StringBuilder();
        sb.AppendLine(ShieldDeclarations.GetBannerText());
        sb.AppendLine();
        sb.AppendLine("USAGE:");
        sb.AppendLine("  glacier-pqc scan <path...> [--discover-system] [--format text|markdown|html|json|cbom|sarif] [--out <file>] [--overwrite-report]");
        sb.AppendLine("                             [--fail-on none|p2|p1|p0] [--max-file-bytes <n>] [--max-depth <n>] [--max-files <n>] [--follow-symlinks] [--skip-dirs <a,b>]");
        sb.AppendLine("  glacier-pqc probe (--tls <host[:port][@sni]> | --ssh <host[:port]>) [--timeout-ms <ms> | --timeout <s>] [--sni <host>]");
        sb.AppendLine("                              [--check-tls12-fallback] [--format text|markdown|html|json|cbom|sarif] [--out <file>] [--overwrite-report] [--fail-on none|p2|p1|p0]");
        sb.AppendLine("  glacier-pqc report [--scan <path>]... [--discover-system] [--tls <host[:port][@sni]>]... [--ssh <host[:port]>]... [--sni <host>]");
        sb.AppendLine("                     [--check-tls12-fallback] [--timeout-ms <ms> | --timeout <s>] [--format text|markdown|html|json|cbom|sarif]");
        sb.AppendLine("                     [--out <file>] [--overwrite-report] [--fail-on none|p2|p1|p0] [--max-file-bytes <n>] [--max-depth <n>] [--max-files <n>] [--follow-symlinks] [--skip-dirs <a,b>]");
        sb.AppendLine("  glacier-pqc recommend [--stack all|openssh|nginx|caddy|haproxy|dotnet|glacier-codec] [--format text|markdown|html|json|cbom|sarif] [--out <file>] [--overwrite-report]");
        sb.AppendLine("  glacier-pqc entropy (--file <path> | --sample-os-csprng | --sample-hybrid | --self-test) [--bytes <n>] [--assumed-min-entropy <h>]");
        sb.AppendLine("                      [--thread-race-jitter] [--full-gauntlet] [--format text|markdown|json] [--out <file>] [--overwrite-report] [--fail-on-entropy-fail]");
        sb.AppendLine("  glacier-pqc disclaimer");
        sb.AppendLine("  glacier-pqc version");
        sb.AppendLine();
        sb.AppendLine("EXIT CODES:");
        sb.AppendLine("  0  Completed cleanly (and below --fail-on threshold)");
        sb.AppendLine("  1  Finding met or exceeded --fail-on threshold");
        sb.AppendLine("  2  Invalid arguments, unreachable probe target, or unsafe --out path");
        stdout.WriteLine(sb.ToString().TrimEnd());
    }

    private static void WriteErrorWithDeclarations(TextWriter stderr, string message)
    {
        stderr.WriteLine(ShieldDeclarations.GetBannerText());
        stderr.WriteLine($"ERROR: {message}");
    }

    private static bool TryReadNextValue(
        ReadOnlySpan<CliToken> args,
        ref int index,
        string optionName,
        out string? value,
        out string? error)
    {
        if (index + 1 >= args.Length)
        {
            value = null;
            error = $"Option '{optionName}' requires a value.";
            return false;
        }
        value = args[++index].Value;
        error = null;
        return true;
    }

    private static bool TryReadNextInt(
        ReadOnlySpan<CliToken> args,
        ref int index,
        string optionName,
        out int value,
        out string? error)
    {
        if (!TryReadNextValue(args, ref index, optionName, out string? raw, out error))
        {
            value = 0;
            return false;
        }
        if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out value))
        {
            error = $"Option '{optionName}' expects an integer value (got '{raw}').";
            return false;
        }
        return true;
    }

    private static bool TryParseFormat(string raw, out ReportFormat format, out string? error)
    {
        error = null;
        switch (raw.Trim().ToLowerInvariant())
        {
            case "text":
            case "txt":
                format = ReportFormat.Text;
                return true;
            case "markdown":
            case "md":
                format = ReportFormat.Markdown;
                return true;
            case "html":
            case "htm":
                format = ReportFormat.Html;
                return true;
            case "json":
                format = ReportFormat.Json;
                return true;
            case "cbom":
            case "cyclonedx":
                format = ReportFormat.Cbom;
                return true;
            case "sarif":
                format = ReportFormat.Sarif;
                return true;
            default:
                format = ReportFormat.Text;
                error = $"Unsupported format '{raw}'. Expected: text, markdown, html, json, cbom, or sarif.";
                return false;
        }
    }

    private static bool TryParseFailOn(string raw, out FailOnLevel failOn, out string? error)
    {
        error = null;
        switch (raw.Trim().ToLowerInvariant())
        {
            case "none":
                failOn = FailOnLevel.None;
                return true;
            case "p2":
                failOn = FailOnLevel.P2;
                return true;
            case "p1":
                failOn = FailOnLevel.P1;
                return true;
            case "p0":
                failOn = FailOnLevel.P0;
                return true;
            default:
                failOn = FailOnLevel.None;
                error = $"Unsupported --fail-on value '{raw}'. Expected: none, p2, p1, or p0.";
                return false;
        }
    }

    private static bool TryParseProfile(string raw, out RecommendationProfile profile, out string? error)
    {
        error = null;
        switch (raw.Trim().ToLowerInvariant())
        {
            case "all":
                profile = RecommendationProfile.All;
                return true;
            case "openssh":
            case "ssh":
                profile = RecommendationProfile.OpenSsh;
                return true;
            case "nginx":
                profile = RecommendationProfile.Nginx;
                return true;
            case "caddy":
                profile = RecommendationProfile.Caddy;
                return true;
            case "haproxy":
                profile = RecommendationProfile.HAProxy;
                return true;
            case "dotnet":
            case "kestrel":
                profile = RecommendationProfile.DotNet;
                return true;
            case "glacier-codec":
            case "glaciercodec":
            case "glacier.codec":
                profile = RecommendationProfile.GlacierCodec;
                return true;
            default:
                profile = RecommendationProfile.All;
                error = $"Unsupported stack '{raw}'. Expected: all, openssh, nginx, caddy, haproxy, dotnet, or glacier-codec.";
                return false;
        }
    }
}
