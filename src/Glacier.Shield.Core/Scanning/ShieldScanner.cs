namespace Glacier.Shield.Core.Scanning;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Security.Cryptography;
using System.Threading;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Recommendations;

public sealed class ScanOptions
{
    public const int DefaultMaxFileBytes = 4 * 1024 * 1024;
    public const int HardMaxFileBytes = 16 * 1024 * 1024;
    public const int DefaultMaxDirectoryDepth = 64;
    public const int HardMaxDirectoryDepth = 128;
    public const int DefaultMaxFilesScanned = 50_000;
    public const int HardMaxFilesScanned = 500_000;

    public int MaxFileBytes { get; init; } = DefaultMaxFileBytes;
    public int MaxDirectoryDepth { get; init; } = DefaultMaxDirectoryDepth;
    public int MaxFilesScanned { get; init; } = DefaultMaxFilesScanned;
    public bool FollowSymlinks { get; init; }
    public bool DiscoverSystemDefaults { get; init; }
    public bool ContinueOnTargetError { get; init; }

    public IReadOnlySet<string> SkipDirectoryNames { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".hg", ".svn", ".vs", "bin", "obj", "node_modules", "packages", "__pycache__", "target", ".venv", "venv"
    };

    public void Validate()
    {
        if (MaxFileBytes is < 1024 or > HardMaxFileBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxFileBytes), $"MaxFileBytes must be in [1024, {HardMaxFileBytes}].");
        }
        if (MaxDirectoryDepth is < 1 or > HardMaxDirectoryDepth)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxDirectoryDepth), $"MaxDirectoryDepth must be in [1, {HardMaxDirectoryDepth}].");
        }
        if (MaxFilesScanned is < 1 or > HardMaxFilesScanned)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxFilesScanned), $"MaxFilesScanned must be in [1, {HardMaxFilesScanned}].");
        }
    }
}

/// <summary>
/// Strictly read-only repository, certificate, private-key metadata, and config scanner.
/// Opens target files with <see cref="FileAccess.Read"/> only and modifies nothing.
/// </summary>
public static class ShieldScanner
{
    public static IReadOnlyList<string> GetSystemDiscoveryPaths()
    {
        var candidates = new List<string>();
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        if (OperatingSystem.IsWindows())
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            if (!string.IsNullOrEmpty(programData))
            {
                candidates.Add(Path.Combine(programData, "ssh"));
                candidates.Add(Path.Combine(programData, "nginx"));
                candidates.Add(Path.Combine(programData, "caddy"));
            }
            if (!string.IsNullOrEmpty(home))
            {
                candidates.Add(Path.Combine(home, ".ssh"));
            }
            if (!string.IsNullOrEmpty(appData))
            {
                candidates.Add(Path.Combine(appData, "OpenSSL"));
                candidates.Add(Path.Combine(appData, "Caddy"));
            }
            if (!string.IsNullOrEmpty(localAppData))
            {
                candidates.Add(Path.Combine(localAppData, "Programs", "OpenSSL"));
            }
        }
        else if (OperatingSystem.IsMacOS())
        {
            candidates.Add("/etc/ssl");
            candidates.Add("/etc/ssh");
            candidates.Add("/opt/homebrew/etc");
            candidates.Add("/usr/local/etc");
            candidates.Add("/Library/Application Support");
            if (!string.IsNullOrEmpty(home))
            {
                candidates.Add(Path.Combine(home, ".ssh"));
                candidates.Add(Path.Combine(home, "Library", "Keychains"));
            }
        }
        else
        {
            candidates.Add("/etc/ssl");
            candidates.Add("/etc/pki");
            candidates.Add("/etc/ssh");
            candidates.Add("/etc/nginx");
            candidates.Add("/etc/apache2");
            candidates.Add("/etc/httpd");
            candidates.Add("/etc/caddy");
            candidates.Add("/etc/haproxy");
            if (!string.IsNullOrEmpty(home))
            {
                candidates.Add(Path.Combine(home, ".ssh"));
            }
        }

        StringComparer cmp = (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
            ? StringComparer.OrdinalIgnoreCase
            : StringComparer.Ordinal;

        var existing = new List<string>();
        var seen = new HashSet<string>(cmp);
        foreach (string raw in candidates)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            try
            {
                string full = Path.GetFullPath(raw);
                if (Directory.Exists(full) && seen.Add(full))
                {
                    existing.Add(full);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                // Ignore inaccessible optional OS discovery probe candidates.
            }
        }

        return existing;
    }

    public static ScanReport Scan(
        IReadOnlyList<string> targets,
        ScanOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(targets);
        ScanOptions opts = options ?? new ScanOptions();
        opts.Validate();

        var effectiveTargets = new List<string>(targets.Count);
        foreach (string t in targets)
        {
            if (string.IsNullOrWhiteSpace(t))
            {
                throw new ArgumentException("Scan target path cannot be empty.", nameof(targets));
            }
            effectiveTargets.Add(t);
        }

        var diagnostics = new List<ScanDiagnostic>();
        var discoveryTargetSet = new HashSet<string>(
            (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
                ? StringComparer.OrdinalIgnoreCase
                : StringComparer.Ordinal);

        if (opts.DiscoverSystemDefaults)
        {
            foreach (string sysPath in GetSystemDiscoveryPaths())
            {
                discoveryTargetSet.Add(sysPath);
                if (!effectiveTargets.Contains(sysPath, discoveryTargetSet.Comparer))
                {
                    effectiveTargets.Add(sysPath);
                }
            }

            AddOsStoreAdvisories(diagnostics);
        }

        if (effectiveTargets.Count == 0)
        {
            if (opts.DiscoverSystemDefaults)
            {
                DateTimeOffset now = DateTimeOffset.UtcNow;
                return new ScanReport(
                    ScannedTargets: Array.Empty<string>(),
                    StartedAtUtc: now,
                    CompletedAtUtc: now,
                    Summary: new ScanSummary(0, 0, 0, 0, 0, 0, 0, 0),
                    Findings: Array.Empty<CryptoFinding>(),
                    Diagnostics: diagnostics,
                    Recommendations: Array.Empty<RecommendationItem>());
            }

            throw new ArgumentException("At least one scan target path must be specified.", nameof(targets));
        }

        DateTimeOffset startedAt = DateTimeOffset.UtcNow;
        var findings = new List<CryptoFinding>();
        var normalizedTargets = new List<string>(effectiveTargets.Count);

        StringComparer pathComparer = (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
            ? StringComparer.OrdinalIgnoreCase
            : StringComparer.Ordinal;

        var visitedDirectories = new HashSet<string>(pathComparer);
        var visitedFiles = new HashSet<string>(pathComparer);
        int filesScanned = 0;
        int filesSkipped = 0;
        int dirsVisited = 0;
        int dirsSkipped = 0;
        int permissionErrors = 0;
        int ioErrors = 0;
        bool tolerateTargetErrors = opts.ContinueOnTargetError || effectiveTargets.Count > 1;

        foreach (string rawTarget in effectiveTargets)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string expanded = SafeReportWriter.ExpandUserTilde(rawTarget.Trim());
            string fullTarget;
            try
            {
                fullTarget = Path.GetFullPath(expanded);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                if (!tolerateTargetErrors && !discoveryTargetSet.Contains(rawTarget))
                {
                    throw;
                }

                ScanDiagnostic diag = ClassifyExceptionDiagnostic(expanded, ex, isDirectory: true);
                diagnostics.Add(diag);
                dirsSkipped++;
                CountDiagnosticError(diag, ref permissionErrors, ref ioErrors);
                continue;
            }

            normalizedTargets.Add(fullTarget);

            if (SafeReportWriter.IsReparseOrDanglingSymlink(fullTarget, out bool targetIsDangling) && targetIsDangling)
            {
                if (!tolerateTargetErrors && !discoveryTargetSet.Contains(fullTarget))
                {
                    throw new FileNotFoundException($"Scan target symlink '{fullTarget}' is broken (target does not exist).");
                }

                filesSkipped++;
                diagnostics.Add(new ScanDiagnostic(
                    "BrokenSymlinkTarget",
                    fullTarget,
                    "Target is a dangling symlink whose destination does not exist.",
                    DiagnosticCategory.BrokenSymlink,
                    "This path is a broken symbolic link pointing to a missing file or folder.",
                    "Fix or remove the broken symlink if unintended, or scan the real target path directly."));
                continue;
            }

            if (File.Exists(fullTarget))
            {
                ProcessFile(fullTarget, opts, visitedFiles, findings, diagnostics, ref filesScanned, ref filesSkipped, ref permissionErrors, ref ioErrors);
                continue;
            }

            if (!Directory.Exists(fullTarget))
            {
                Exception? accessProbeEx = ProbeParentAccessError(fullTarget);
                if (accessProbeEx != null)
                {
                    if (!tolerateTargetErrors && !discoveryTargetSet.Contains(fullTarget))
                    {
                        throw accessProbeEx;
                    }

                    ScanDiagnostic diag = ClassifyExceptionDiagnostic(fullTarget, accessProbeEx, isDirectory: true);
                    diagnostics.Add(diag);
                    dirsSkipped++;
                    permissionErrors++;
                    continue;
                }

                if (!tolerateTargetErrors && !discoveryTargetSet.Contains(fullTarget))
                {
                    throw new DirectoryNotFoundException($"Scan target path '{fullTarget}' does not exist.");
                }

                if (!discoveryTargetSet.Contains(fullTarget))
                {
                    dirsSkipped++;
                    diagnostics.Add(new ScanDiagnostic(
                        "TargetNotFound",
                        fullTarget,
                        $"Scan target path '{fullTarget}' does not exist.",
                        DiagnosticCategory.TargetNotFound,
                        "The specified file or directory path was not found on disk.",
                        "Verify the path spelling and that any required drive or network share is mounted."));
                }
                continue;
            }

            var stack = new Stack<(string Path, int Depth)>();
            stack.Push((fullTarget, 0));

            while (stack.Count > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (filesScanned >= opts.MaxFilesScanned)
                {
                    diagnostics.Add(new ScanDiagnostic(
                        "MaxFilesReached",
                        fullTarget,
                        $"Stopped traversal after reaching MaxFilesScanned={opts.MaxFilesScanned}.",
                        DiagnosticCategory.MaxFilesReached,
                        $"Stopped after inspecting {opts.MaxFilesScanned} files to keep scan runtime bounded.",
                        "Pass '--max-files <n>' (up to 500000) or scan smaller directory slices."));
                    break;
                }

                (string dirPath, int depth) = stack.Pop();
                if (depth > opts.MaxDirectoryDepth)
                {
                    dirsSkipped++;
                    diagnostics.Add(new ScanDiagnostic(
                        "MaxDepthReached",
                        dirPath,
                        $"Skipped directory beyond MaxDirectoryDepth={opts.MaxDirectoryDepth}.",
                        DiagnosticCategory.MaxDepthReached,
                        $"Folder depth exceeded the configured limit ({opts.MaxDirectoryDepth} levels).",
                        "Pass '--max-depth <n>' (up to 128) or target this deeper subfolder directly."));
                    continue;
                }

                DirectoryInfo dirInfo;
                bool isDirReparse;
                bool isDirDangling;
                try
                {
                    dirInfo = new DirectoryInfo(dirPath);
                    isDirReparse = SafeReportWriter.IsReparseOrDanglingSymlink(dirPath, out isDirDangling);
                    if (!dirInfo.Exists && !isDirDangling)
                    {
                        continue;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    dirsSkipped++;
                    ScanDiagnostic diag = ClassifyExceptionDiagnostic(dirPath, ex, isDirectory: true);
                    diagnostics.Add(diag);
                    CountDiagnosticError(diag, ref permissionErrors, ref ioErrors);
                    continue;
                }

                if (isDirDangling)
                {
                    dirsSkipped++;
                    diagnostics.Add(new ScanDiagnostic(
                        "BrokenSymlinkDirectory",
                        dirPath,
                        "Skipped broken/dangling symlink directory.",
                        DiagnosticCategory.BrokenSymlink,
                        "This directory link points to a target that no longer exists.",
                        "Verify or clean up the broken link if unintended."));
                    continue;
                }

                if (isDirReparse && !opts.FollowSymlinks)
                {
                    dirsSkipped++;
                    diagnostics.Add(new ScanDiagnostic(
                        "SkippedSymlinkDirectory",
                        dirPath,
                        "Skipped symlink/junction directory (FollowSymlinks=false).",
                        DiagnosticCategory.SymlinkSkipped,
                        "Skipped a symbolic link, junction, or cloud placeholder folder because '--follow-symlinks' is off.",
                        "Pass '--follow-symlinks' if you want Glacier.Shield to traverse directory links (loop protection remains active)."));
                    continue;
                }

                string canonicalDir;
                try
                {
                    canonicalDir = SafeReportWriter.ResolveFinalCanonicalTarget(dirPath);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    dirsSkipped++;
                    ScanDiagnostic diag = ClassifyExceptionDiagnostic(dirPath, ex, isDirectory: true);
                    diagnostics.Add(diag);
                    CountDiagnosticError(diag, ref permissionErrors, ref ioErrors);
                    continue;
                }

                if (!visitedDirectories.Add(canonicalDir))
                {
                    continue;
                }

                dirsVisited++;

                IEnumerable<FileSystemInfo> entries;
                try
                {
                    entries = dirInfo.EnumerateFileSystemInfos("*", new EnumerationOptions
                    {
                        AttributesToSkip = 0,
                        IgnoreInaccessible = false,
                        RecurseSubdirectories = false
                    });
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    dirsSkipped++;
                    ScanDiagnostic diag = ClassifyExceptionDiagnostic(dirPath, ex, isDirectory: true);
                    diagnostics.Add(diag);
                    CountDiagnosticError(diag, ref permissionErrors, ref ioErrors);
                    continue;
                }

                using IEnumerator<FileSystemInfo> enumerator = entries.GetEnumerator();
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    FileSystemInfo entry;
                    try
                    {
                        if (!enumerator.MoveNext())
                        {
                            break;
                        }
                        entry = enumerator.Current;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                    {
                        dirsSkipped++;
                        ScanDiagnostic diag = ClassifyExceptionDiagnostic(dirPath, ex, isDirectory: true);
                        diagnostics.Add(diag);
                        CountDiagnosticError(diag, ref permissionErrors, ref ioErrors);
                        break;
                    }

                    if (entry is DirectoryInfo subDir)
                    {
                        try
                        {
                            if (opts.SkipDirectoryNames.Contains(subDir.Name))
                            {
                                continue;
                            }

                            if (SafeReportWriter.IsReparseOrDanglingSymlink(subDir.FullName, out bool subDangling))
                            {
                                if (subDangling)
                                {
                                    dirsSkipped++;
                                    diagnostics.Add(new ScanDiagnostic(
                                        "BrokenSymlinkDirectory",
                                        subDir.FullName,
                                        "Skipped broken/dangling symlink directory.",
                                        DiagnosticCategory.BrokenSymlink,
                                        "This directory link points to a target that no longer exists.",
                                        "Verify or clean up the broken link if unintended."));
                                    continue;
                                }

                                if (!opts.FollowSymlinks)
                                {
                                    dirsSkipped++;
                                    diagnostics.Add(new ScanDiagnostic(
                                        "SkippedSymlinkDirectory",
                                        subDir.FullName,
                                        "Skipped symlink/junction directory.",
                                        DiagnosticCategory.SymlinkSkipped,
                                        "Skipped a symbolic link, junction, or cloud placeholder folder because '--follow-symlinks' is off.",
                                        "Pass '--follow-symlinks' if you want Glacier.Shield to traverse directory links."));
                                    continue;
                                }
                            }

                            if (depth + 1 > opts.MaxDirectoryDepth)
                            {
                                dirsSkipped++;
                                diagnostics.Add(new ScanDiagnostic(
                                    "MaxDepthReached",
                                    subDir.FullName,
                                    $"Skipped directory beyond MaxDirectoryDepth={opts.MaxDirectoryDepth}.",
                                    DiagnosticCategory.MaxDepthReached,
                                    $"Folder depth exceeded the configured limit ({opts.MaxDirectoryDepth} levels).",
                                    "Pass '--max-depth <n>' (up to 128) or target this subfolder directly."));
                                continue;
                            }

                            stack.Push((subDir.FullName, depth + 1));
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                        {
                            dirsSkipped++;
                            ScanDiagnostic diag = ClassifyExceptionDiagnostic(subDir.FullName, ex, isDirectory: true);
                            diagnostics.Add(diag);
                            CountDiagnosticError(diag, ref permissionErrors, ref ioErrors);
                        }
                    }
                    else if (entry is FileInfo file)
                    {
                        if (filesScanned >= opts.MaxFilesScanned)
                        {
                            diagnostics.Add(new ScanDiagnostic(
                                "MaxFilesReached",
                                fullTarget,
                                $"Stopped traversal after reaching MaxFilesScanned={opts.MaxFilesScanned}.",
                                DiagnosticCategory.MaxFilesReached,
                                $"Stopped after inspecting {opts.MaxFilesScanned} files to keep scan runtime bounded.",
                                "Pass '--max-files <n>' (up to 500000) or scan smaller directory slices."));
                            break;
                        }

                        ProcessFile(file.FullName, opts, visitedFiles, findings, diagnostics, ref filesScanned, ref filesSkipped, ref permissionErrors, ref ioErrors);
                    }
                }
            }
        }

        CryptoFinding[] orderedFindings = findings
            .OrderByDescending(static f => f.Priority)
            .ThenBy(static f => f.TargetPathOrEndpoint, StringComparer.Ordinal)
            .ThenBy(static f => f.LineNumber ?? 0)
            .ThenBy(static f => f.RuleId, StringComparer.Ordinal)
            .ToArray();

        int p0 = orderedFindings.Count(static f => f.Priority == MigrationPriority.P0);
        int p1 = orderedFindings.Count(static f => f.Priority == MigrationPriority.P1);
        int p2 = orderedFindings.Count(static f => f.Priority == MigrationPriority.P2);
        int info = orderedFindings.Count(static f => f.Priority == MigrationPriority.Info);
        int pqc = orderedFindings.Count(static f => f.QuantumRisk is QuantumRisk.HybridPqc or QuantumRisk.QuantumSafe);

        var summary = new ScanSummary(
            FilesScanned: filesScanned,
            FilesSkipped: filesSkipped,
            DirectoriesVisited: dirsVisited,
            P0Count: p0,
            P1Count: p1,
            P2Count: p2,
            InfoCount: info,
            HybridOrPqcCount: pqc,
            DirectoriesSkipped: dirsSkipped,
            PermissionErrorCount: permissionErrors,
            IoErrorCount: ioErrors);

        IReadOnlyList<RecommendationItem> recommendations = RecommendationEngine.BuildForFindings(orderedFindings);

        return new ScanReport(
            ScannedTargets: normalizedTargets,
            StartedAtUtc: startedAt,
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Summary: summary,
            Findings: orderedFindings,
            Diagnostics: diagnostics,
            Recommendations: recommendations);
    }

    private static void ProcessFile(
        string filePath,
        ScanOptions opts,
        HashSet<string> visitedFiles,
        List<CryptoFinding> findings,
        List<ScanDiagnostic> diagnostics,
        ref int filesScanned,
        ref int filesSkipped,
        ref int permissionErrors,
        ref int ioErrors)
    {
        try
        {
            bool isReparse = SafeReportWriter.IsReparseOrDanglingSymlink(filePath, out bool isDangling);
            if (isDangling)
            {
                filesSkipped++;
                diagnostics.Add(new ScanDiagnostic(
                    "BrokenSymlinkFile",
                    filePath,
                    "Skipped broken/dangling symlink file.",
                    DiagnosticCategory.BrokenSymlink,
                    "This file link points to a target that no longer exists.",
                    "Verify or clean up the broken link if unintended."));
                return;
            }

            if (isReparse && !opts.FollowSymlinks)
            {
                filesSkipped++;
                diagnostics.Add(new ScanDiagnostic(
                    "SkippedSymlinkFile",
                    filePath,
                    "Skipped symlink/reparse file.",
                    DiagnosticCategory.SymlinkSkipped,
                    "Skipped a symbolic link or Windows cloud placeholder file because '--follow-symlinks' is off.",
                    "Pass '--follow-symlinks' if you intentionally want Glacier.Shield to read linked files."));
                return;
            }

            FileInfo info = new(filePath);
            if (!info.Exists)
            {
                return;
            }

            FileAttributes attrs = info.Attributes;
            if ((attrs & FileAttributes.Device) != 0 || (attrs & FileAttributes.Directory) != 0)
            {
                filesSkipped++;
                diagnostics.Add(new ScanDiagnostic(
                    "SkippedSpecialFile",
                    filePath,
                    "Skipped device or non-regular file.",
                    DiagnosticCategory.SpecialFileSkipped,
                    "Skipped a non-regular filesystem object (such as a device node or named pipe).",
                    "No action needed; Glacier.Shield only scans regular files."));
                return;
            }

            string canonicalFile = SafeReportWriter.ResolveFinalCanonicalTarget(filePath);
            if (!visitedFiles.Add(canonicalFile))
            {
                return;
            }

            bool isCertOrKey = CertificateAndKeyDetector.IsCandidateFile(filePath);
            bool isConfig = ConfigCryptoDetector.IsCandidateFile(filePath);
            bool isSource = SourceCodeCryptoDetector.IsCandidateFile(filePath);
            if (!isCertOrKey && !isConfig && !isSource)
            {
                return;
            }

            if (info.Length > opts.MaxFileBytes)
            {
                filesSkipped++;
                diagnostics.Add(new ScanDiagnostic(
                    "OversizedFile",
                    filePath,
                    $"Skipped file exceeding MaxFileBytes ({info.Length} > {opts.MaxFileBytes}).",
                    DiagnosticCategory.OversizedFile,
                    $"File size ({info.Length:N0} bytes) exceeds the {opts.MaxFileBytes:N0}-byte per-file cap.",
                    "Pass '--max-file-bytes <n>' (up to 16777216) to inspect larger files."));
                return;
            }

            byte[]? buffer = null;
            int totalRead = 0;

            try
            {
                using (var fs = new FileStream(
                    canonicalFile,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete,
                    4096,
                    FileOptions.SequentialScan))
                {
                    long openLen = fs.Length;
                    if (openLen > opts.MaxFileBytes)
                    {
                        filesSkipped++;
                        diagnostics.Add(new ScanDiagnostic(
                            "OversizedFile",
                            filePath,
                            $"Skipped file exceeding MaxFileBytes ({openLen} > {opts.MaxFileBytes}).",
                            DiagnosticCategory.OversizedFile,
                            $"File size ({openLen:N0} bytes) exceeds the {opts.MaxFileBytes:N0}-byte per-file cap.",
                            "Pass '--max-file-bytes <n>' (up to 16777216) to inspect larger files."));
                        return;
                    }

                    int targetLen = (int)Math.Max(0, openLen);
                    buffer = ArrayPool<byte>.Shared.Rent(Math.Max(1, targetLen));
                    int readCap = Math.Min(targetLen, buffer.Length);
                    while (totalRead < readCap)
                    {
                        int n = fs.Read(buffer, totalRead, readCap - totalRead);
                        if (n <= 0)
                        {
                            break;
                        }
                        totalRead += n;
                    }
                }

                filesScanned++;
                ReadOnlySpan<byte> rawSpan = buffer.AsSpan(0, totalRead);

                if (isCertOrKey)
                {
                    CertificateAndKeyDetector.AnalyzeBytes(filePath, rawSpan, findings);
                }
                if (isConfig)
                {
                    ConfigCryptoDetector.AnalyzeFileContent(filePath, rawSpan, findings, diagnostics);
                }
                if (isSource)
                {
                    SourceCodeCryptoDetector.AnalyzeFileContent(filePath, rawSpan, findings, diagnostics);
                }
            }
            finally
            {
                if (buffer != null)
                {
                    CryptographicOperations.ZeroMemory(buffer.AsSpan(0, totalRead));
                    ArrayPool<byte>.Shared.Return(buffer);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            filesSkipped++;
            ScanDiagnostic diag = ClassifyExceptionDiagnostic(filePath, ex, isDirectory: false);
            diagnostics.Add(diag);
            CountDiagnosticError(diag, ref permissionErrors, ref ioErrors);
        }
    }

    private static void AddOsStoreAdvisories(List<ScanDiagnostic> diagnostics)
    {
        if (OperatingSystem.IsWindows())
        {
            diagnostics.Add(new ScanDiagnostic(
                Code: "WindowsCertStoreAdvisory",
                Path: @"Cert:\LocalMachine\My;Cert:\CurrentUser\My",
                Detail: "Windows Certificate Store is not a plain filesystem directory and was not directly walked.",
                Category: DiagnosticCategory.OsStoreNotScanned,
                PlainEnglishCause: "Windows stores installed TLS and signing certificates inside the Windows Certificate Store rather than plain PEM files.",
                Remediation: "Run PowerShell 'Get-ChildItem Cert:\\LocalMachine\\My' (read-only) or export public certs (.cer/.pem) to inspect them with Glacier.Shield."));
        }
        else if (OperatingSystem.IsMacOS())
        {
            diagnostics.Add(new ScanDiagnostic(
                Code: "MacOsKeychainAdvisory",
                Path: "/Library/Keychains;~/Library/Keychains",
                Detail: "macOS Keychain databases (.keychain/.keychain-db) are proprietary binary stores and are not parsed directly as PEM files.",
                Category: DiagnosticCategory.OsStoreNotScanned,
                PlainEnglishCause: "macOS stores system and user certificates inside binary Keychain databases rather than plain-text PEM files.",
                Remediation: "Export public certificates with 'security find-certificate -a -p > certs.pem' (read-only) and scan 'certs.pem' with Glacier.Shield."));
        }
    }

    private static Exception? ProbeParentAccessError(string fullPath)
    {
        try
        {
            string? parent = Path.GetDirectoryName(fullPath);
            while (!string.IsNullOrEmpty(parent))
            {
                if (Directory.Exists(parent))
                {
                    using IEnumerator<FileSystemInfo> enumerator = new DirectoryInfo(parent).EnumerateFileSystemInfos("*", new EnumerationOptions
                    {
                        IgnoreInaccessible = false,
                        RecurseSubdirectories = false
                    }).GetEnumerator();
                    enumerator.MoveNext();
                    break;
                }
                parent = Path.GetDirectoryName(parent);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            return ex;
        }
        catch (IOException)
        {
            // Ignore non-permission errors when probing missing parent path.
        }

        return null;
    }

    private static ScanDiagnostic ClassifyExceptionDiagnostic(string path, Exception ex, bool isDirectory)
    {
        string sanitizedDetail = ShieldDeclarations.SanitizeUntrustedSingleLine(ex.Message, 180);

        if (ex is UnauthorizedAccessException or SecurityException)
        {
            string remediation = OperatingSystem.IsWindows()
                ? "Re-run from an elevated Administrator shell if authorized, or check folder/file ACLs with 'icacls'. Glacier.Shield only reads metadata and modifies nothing."
                : "Re-run with appropriate read permissions (for example, 'sudo' or service-group membership) if authorized. Glacier.Shield operates strictly read-only.";

            return new ScanDiagnostic(
                Code: isDirectory ? "PermissionDeniedDirectory" : "PermissionDeniedFile",
                Path: path,
                Detail: sanitizedDetail,
                Category: DiagnosticCategory.PermissionDenied,
                PlainEnglishCause: $"Access denied while reading this {(isDirectory ? "folder" : "file")}. Protected private-key and service directories often restrict access to administrators or service accounts.",
                Remediation: remediation);
        }

        if (ex is PathTooLongException)
        {
            return new ScanDiagnostic(
                Code: "PathTooLong",
                Path: path,
                Detail: sanitizedDetail,
                Category: DiagnosticCategory.PathTooLong,
                PlainEnglishCause: "The file or folder path exceeded the operating system's maximum path length limit.",
                Remediation: OperatingSystem.IsWindows()
                    ? "Scan a deeper subfolder directly or enable Windows NTFS long paths (LongPathsEnabled)."
                    : "Scan a deeper subfolder directly.");
        }

        if (ex is IOException ioEx)
        {
            if (IsFileLockOrSharingViolation(ioEx))
            {
                return new ScanDiagnostic(
                    Code: "FileLocked",
                    Path: path,
                    Detail: sanitizedDetail,
                    Category: DiagnosticCategory.FileLocked,
                    PlainEnglishCause: "This file is currently locked exclusively by another running process (such as a database, active log, or keystore).",
                    Remediation: "Retry when the owning process releases the lock, or scan a read-only copy/backup.");
            }

            if (ioEx.Message.Contains("hops", StringComparison.OrdinalIgnoreCase) ||
                ioEx.Message.Contains("loop", StringComparison.OrdinalIgnoreCase) ||
                ioEx.HResult == unchecked((int)0x80070781))
            {
                return new ScanDiagnostic(
                    Code: "SymlinkLoop",
                    Path: path,
                    Detail: sanitizedDetail,
                    Category: DiagnosticCategory.SymlinkLoop,
                    PlainEnglishCause: "A circular symbolic link or junction loop prevented resolving this path.",
                    Remediation: "Run without '--follow-symlinks' or repair the circular link on disk.");
            }
        }

        return new ScanDiagnostic(
            Code: isDirectory ? "DirectoryIoError" : "FileIoError",
            Path: path,
            Detail: sanitizedDetail,
            Category: DiagnosticCategory.IoError,
            PlainEnglishCause: $"An I/O error prevented reading this {(isDirectory ? "folder" : "file")} (for example, a disconnected share or file removed mid-scan).",
            Remediation: "Verify the drive or network share is mounted and healthy, then re-run the scan.");
    }

    private static bool IsFileLockOrSharingViolation(IOException ex)
    {
        int hr = ex.HResult;
        // ERROR_SHARING_VIOLATION (0x80070020) or ERROR_LOCK_VIOLATION (0x80070021)
        if (hr == unchecked((int)0x80070020) || hr == unchecked((int)0x80070021))
        {
            return true;
        }

        return ex.Message.Contains("used by another process", StringComparison.OrdinalIgnoreCase) ||
               ex.Message.Contains("lock", StringComparison.OrdinalIgnoreCase);
    }

    private static void CountDiagnosticError(ScanDiagnostic diag, ref int permissionErrors, ref int ioErrors)
    {
        if (diag.Category == DiagnosticCategory.PermissionDenied)
        {
            permissionErrors++;
        }
        else if (diag.Category is DiagnosticCategory.IoError or DiagnosticCategory.FileLocked or DiagnosticCategory.PathTooLong or DiagnosticCategory.SymlinkLoop)
        {
            ioErrors++;
        }
    }
}
