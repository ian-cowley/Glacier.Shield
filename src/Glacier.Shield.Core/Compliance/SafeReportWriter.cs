namespace Glacier.Shield.Core.Compliance;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security;
using System.Text;

/// <summary>
/// Enforces safe report output writing: refuses symlinks/junctions anywhere along the path,
/// refuses Windows reserved device names and NTFS Alternate Data Streams, refuses writing inside
/// or equal to any scanned target file or directory, and uses FileMode.CreateNew unless --overwrite-report.
/// </summary>
public static class SafeReportWriter
{
    private const int MaxReparseHops = 64;

    private static readonly HashSet<string> WindowsReservedDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public static string WriteReport(
        string outputPath,
        string content,
        IReadOnlyCollection<string>? scannedTargets = null,
        bool overwriteReport = false)
    {
        if (string.IsNullOrWhiteSpace(outputPath))
        {
            throw new ArgumentException("Report output path cannot be empty.", nameof(outputPath));
        }

        ArgumentNullException.ThrowIfNull(content);

        string trimmed = ExpandUserTilde(outputPath.Trim());
        ValidateFileNameAndStreams(trimmed);

        string canonicalOut = ResolveNonSymlinkCanonicalPath(trimmed, rejectExistingReparse: true);
        ValidateFileNameAndStreams(canonicalOut);

        if (scannedTargets != null)
        {
            EnsureOutsideScannedTargets(canonicalOut, scannedTargets);
        }

        string? parentDir = Path.GetDirectoryName(canonicalOut);
        if (!string.IsNullOrEmpty(parentDir) && !Directory.Exists(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        if (IsReparseOrDanglingSymlink(canonicalOut, out _))
        {
            throw new UnauthorizedAccessException($"Refusing to write report through symlink/reparse point '{canonicalOut}'.");
        }

        if (Directory.Exists(canonicalOut))
        {
            throw new IOException($"Report output path '{canonicalOut}' refers to an existing directory.");
        }

        if (File.Exists(canonicalOut))
        {
            FileAttributes attrs = File.GetAttributes(canonicalOut);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException($"Refusing to write report through symlink/reparse point '{canonicalOut}'.");
            }
            if ((attrs & FileAttributes.Device) != 0 || (attrs & FileAttributes.Directory) != 0)
            {
                throw new UnauthorizedAccessException($"Refusing to write report to non-regular file '{canonicalOut}'.");
            }
            if (!overwriteReport)
            {
                throw new IOException($"Report file '{canonicalOut}' already exists. Pass --overwrite-report to replace it.");
            }
            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                throw new UnauthorizedAccessException($"Refusing to overwrite read-only file '{canonicalOut}'.");
            }
        }

        // Write to a fresh FileMode.CreateNew sibling temp file and atomically rename to avoid
        // symlink-swap TOCTOU races between the reparse check and FileMode.Create.
        string tempPath = Path.Combine(
            string.IsNullOrEmpty(parentDir) ? "." : parentDir,
            ".glacier_shield_" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 8192, FileOptions.SequentialScan))
            using (var writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
            {
                writer.Write(content);
                writer.Flush();
            }
            File.Move(tempPath, canonicalOut, overwrite: overwriteReport);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath)) File.Delete(tempPath);
            }
            catch
            {
                // Best-effort cleanup of temp file
            }
            throw;
        }

        return canonicalOut;
    }

    private static void ValidateFileNameAndStreams(string path)
    {
        if (path.IndexOf('\0') >= 0)
        {
            throw new ArgumentException("Path contains NUL character.", nameof(path));
        }

        // Reject Windows device namespace prefixes such as \\.\ or \\?\NUL
        if (path.StartsWith(@"\\.\", StringComparison.Ordinal) || path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            throw new ArgumentException($"Refusing device namespace output path '{path}'.", nameof(path));
        }

        // Reject NTFS Alternate Data Streams (Windows-only; ':' is valid in Linux/macOS filenames)
        if (OperatingSystem.IsWindows())
        {
            int colonSearchStart = path.Length >= 2 && char.IsLetter(path[0]) && path[1] == ':'
                ? 2
                : 0;
            if (path.IndexOf(':', colonSearchStart) >= 0)
            {
                throw new ArgumentException($"Refusing Alternate Data Stream syntax in output path '{path}'.", nameof(path));
            }

            string fileName = Path.GetFileName(path);
            string baseName = Path.GetFileNameWithoutExtension(path);
            if (WindowsReservedDeviceNames.Contains(fileName) || WindowsReservedDeviceNames.Contains(baseName))
            {
                throw new ArgumentException($"Refusing Windows reserved device name in output path '{path}'.", nameof(path));
            }
        }
    }

    internal static string ExpandUserTilde(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return rawPath;
        }

        string trimmed = rawPath.Trim();
        if (trimmed == "~")
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return string.IsNullOrEmpty(home) ? trimmed : home;
        }

        if (trimmed.StartsWith("~/", StringComparison.Ordinal) ||
            (OperatingSystem.IsWindows() && trimmed.StartsWith(@"~\", StringComparison.Ordinal)))
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(home))
            {
                string rest = trimmed.Substring(2).Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
                return Path.Combine(home, rest);
            }
        }

        return trimmed;
    }

    internal static bool IsReparseOrDanglingSymlink(string path, out bool isDangling)
    {
        isDangling = false;
        try
        {
            var fi = new FileInfo(path);
            if (fi.LinkTarget != null)
            {
                try
                {
                    FileSystemInfo? finalTarget = fi.ResolveLinkTarget(returnFinalTarget: true);
                    isDangling = finalTarget == null || (!File.Exists(finalTarget.FullName) && !Directory.Exists(finalTarget.FullName));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    isDangling = true;
                }
                return true;
            }

            if (File.Exists(path) || Directory.Exists(path))
            {
                FileAttributes attrs = File.GetAttributes(path);
                return (attrs & FileAttributes.ReparsePoint) != 0;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            // Leave access errors to caller diagnostics rather than guessing symlink state.
        }

        return false;
    }

    internal static string ResolveNonSymlinkCanonicalPath(string rawPath, bool rejectExistingReparse)
    {
        string full = Path.GetFullPath(ExpandUserTilde(rawPath));
        string? root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root))
        {
            return full;
        }

        string relative = full.Substring(root.Length);
        string[] segments = relative.Split(
            [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
            StringSplitOptions.RemoveEmptyEntries);

        string current = root;
        for (int i = 0; i < segments.Length; i++)
        {
            string seg = segments[i];
            if (OperatingSystem.IsWindows() && WindowsReservedDeviceNames.Contains(Path.GetFileNameWithoutExtension(seg)))
            {
                throw new ArgumentException($"Refusing reserved device segment '{seg}' in output path.", nameof(rawPath));
            }

            current = Path.Combine(current, seg);
            if (IsReparseOrDanglingSymlink(current, out bool isDangling))
            {
                // On macOS, /tmp, /var, and /etc are standard OS root symlinks to /private/*.
                if (i == 0 &&
                    OperatingSystem.IsMacOS() &&
                    !isDangling &&
                    (string.Equals(current, "/tmp", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(current, "/var", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(current, "/etc", StringComparison.OrdinalIgnoreCase)))
                {
                    current = ResolveFinalCanonicalTarget(current);
                    continue;
                }

                if (rejectExistingReparse)
                {
                    throw new UnauthorizedAccessException(
                        isDangling
                            ? $"Refusing output path traversing broken symlink '{current}'."
                            : $"Refusing output path traversing symlink or junction '{current}'.");
                }

                if (!isDangling)
                {
                    current = ResolveFinalCanonicalTarget(current);
                }
            }
        }

        return current;
    }

    internal static string ResolveFinalCanonicalTarget(string path)
    {
        string current = Path.GetFullPath(ExpandUserTilde(path));
        int hops = 0;

        while (true)
        {
            string? root = Path.GetPathRoot(current);
            if (string.IsNullOrEmpty(root))
            {
                return current;
            }

            string relative = current.Substring(root.Length);
            string[] segments = relative.Split(
                [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
                StringSplitOptions.RemoveEmptyEntries);

            if (segments.Length == 0)
            {
                return current;
            }

            string prefix = root;
            bool restarted = false;
            for (int i = 0; i < segments.Length; i++)
            {
                prefix = Path.Combine(prefix, segments[i]);
                if (TryResolveSingleSymlinkHop(prefix, out string? resolvedPrefix))
                {
                    hops++;
                    if (hops > MaxReparseHops)
                    {
                        throw new IOException($"Symlink resolution exceeded {MaxReparseHops} hops for '{path}'.");
                    }

                    string rebuilt = resolvedPrefix!;
                    for (int j = i + 1; j < segments.Length; j++)
                    {
                        rebuilt = Path.Combine(rebuilt, segments[j]);
                    }

                    current = Path.GetFullPath(rebuilt);
                    restarted = true;
                    break;
                }
            }

            if (!restarted)
            {
                return current;
            }
        }
    }

    private static bool TryResolveSingleSymlinkHop(string path, out string? resolvedTarget)
    {
        resolvedTarget = null;
        FileSystemInfo? info = Directory.Exists(path)
            ? new DirectoryInfo(path)
            : new FileInfo(path);

        bool isReparse = info.LinkTarget != null ||
                         (info.Exists && (info.Attributes & FileAttributes.ReparsePoint) != 0);
        if (!isReparse)
        {
            return false;
        }

        FileSystemInfo? target = info.ResolveLinkTarget(returnFinalTarget: false);
        if (target == null)
        {
            return false;
        }

        string baseDir = Path.GetDirectoryName(path) ?? path;
        resolvedTarget = Path.IsPathRooted(target.FullName)
            ? Path.GetFullPath(target.FullName)
            : Path.GetFullPath(target.FullName, baseDir);
        return true;
    }

    private static void EnsureOutsideScannedTargets(string canonicalOut, IReadOnlyCollection<string> scannedTargets)
    {
        StringComparison cmp = (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        foreach (string rawTarget in scannedTargets)
        {
            if (string.IsNullOrWhiteSpace(rawTarget))
            {
                continue;
            }

            string targetFull = Path.GetFullPath(ExpandUserTilde(rawTarget));
            string targetCanonical = (Directory.Exists(targetFull) || File.Exists(targetFull))
                ? ResolveFinalCanonicalTarget(targetFull)
                : targetFull;

            if (string.Equals(canonicalOut, targetCanonical, cmp))
            {
                throw new UnauthorizedAccessException($"Refusing to write report onto scanned target '{targetCanonical}'.");
            }

            if (Directory.Exists(targetCanonical))
            {
                string dirPrefix = targetCanonical.EndsWith(Path.DirectorySeparatorChar)
                    ? targetCanonical
                    : targetCanonical + Path.DirectorySeparatorChar;

                if (canonicalOut.StartsWith(dirPrefix, cmp))
                {
                    throw new UnauthorizedAccessException($"Refusing to write report '{canonicalOut}' inside scanned directory '{targetCanonical}'.");
                }
            }
        }
    }
}
