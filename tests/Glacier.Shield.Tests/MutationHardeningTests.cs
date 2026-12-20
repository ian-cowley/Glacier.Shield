namespace Glacier.Shield.Tests;

using System;
using System.IO;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Probing;
using Glacier.Shield.Core.Reporting;
using Xunit;

public sealed class MutationHardeningTests : IDisposable
{
    private readonly string _tempDir;

    public MutationHardeningTests()
    {
        string rawTemp = Path.Combine(Path.GetTempPath(), "glacier_shield_mut_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(rawTemp);
        _tempDir = SafeReportWriter.ResolveFinalCanonicalTarget(rawTemp);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                foreach (string file in Directory.EnumerateFiles(_tempDir, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        FileAttributes attrs = File.GetAttributes(file);
                        if ((attrs & FileAttributes.ReadOnly) != 0)
                        {
                            File.SetAttributes(file, attrs & ~FileAttributes.ReadOnly);
                        }
                    }
                    catch
                    {
                        // Best-effort cleanup
                    }
                }
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    // -------------------------------------------------------------------------
    // SafeReportWriter
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void WriteReport_EmptyOrWhitespacePath_ThrowsArgumentException(string? path)
    {
        ArgumentException ex = Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport(path!, "ok"));
        Assert.Contains("empty", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WriteReport_NullContent_ThrowsArgumentNullException()
    {
        string path = Path.Combine(_tempDir, "null_content.txt");
        Assert.Throws<ArgumentNullException>(() => SafeReportWriter.WriteReport(path, null!));
    }

    [Fact]
    public void WriteReport_CreatesMissingParentDirectory_WritesUtf8WithoutBom()
    {
        string path = Path.Combine(_tempDir, "nested", "deep", "report.json");
        string written = SafeReportWriter.WriteReport(path, "{\"ok\":true}");

        Assert.Equal(Path.GetFullPath(path), written);
        byte[] bytes = File.ReadAllBytes(written);
        Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF);
        Assert.Equal("{\"ok\":true}", Encoding.UTF8.GetString(bytes));
    }

    [Fact]
    public void WriteReport_ExistingDirectory_ThrowsIOException()
    {
        string dir = Path.Combine(_tempDir, "existing_dir");
        Directory.CreateDirectory(dir);

        IOException ex = Assert.Throws<IOException>(() => SafeReportWriter.WriteReport(dir, "x"));
        Assert.Contains("directory", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WriteReport_ExistingFile_RespectsOverwriteAndReadOnly()
    {
        string path = Path.Combine(_tempDir, "report.txt");
        SafeReportWriter.WriteReport(path, "v1");

        IOException ex = Assert.Throws<IOException>(() => SafeReportWriter.WriteReport(path, "v2", overwriteReport: false));
        Assert.Contains("already exists", ex.Message, StringComparison.OrdinalIgnoreCase);

        SafeReportWriter.WriteReport(path, "v2", overwriteReport: true);
        Assert.Equal("v2", File.ReadAllText(path));

        File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);
        UnauthorizedAccessException roEx = Assert.Throws<UnauthorizedAccessException>(
            () => SafeReportWriter.WriteReport(path, "v3", overwriteReport: true));
        Assert.Contains("read-only", roEx.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WriteReport_NulCharAndDeviceNamespaces_ThrowArgumentException()
    {
        Assert.Contains("NUL", Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport("\0bad.txt", "x")).Message, StringComparison.Ordinal);
        Assert.Contains("NUL", Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport(Path.Combine(_tempDir, "bad\0name.txt"), "x")).Message, StringComparison.Ordinal);
        Assert.Contains("device namespace", Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport(@"\\.\NUL", "x")).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("device namespace", Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport(@"\\?\C:\tmp\out.txt", "x")).Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("CON")]
    [InlineData("PRN")]
    [InlineData("AUX")]
    [InlineData("NUL")]
    [InlineData("COM1")]
    [InlineData("COM2")]
    [InlineData("COM3")]
    [InlineData("COM4")]
    [InlineData("COM5")]
    [InlineData("COM6")]
    [InlineData("COM7")]
    [InlineData("COM8")]
    [InlineData("COM9")]
    [InlineData("LPT1")]
    [InlineData("LPT2")]
    [InlineData("LPT3")]
    [InlineData("LPT4")]
    [InlineData("LPT5")]
    [InlineData("LPT6")]
    [InlineData("LPT7")]
    [InlineData("LPT8")]
    [InlineData("LPT9")]
    [InlineData("con.json")]
    public void WriteReport_WindowsReservedNames_RejectedOnWindows(string name)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string path = Path.Combine(_tempDir, name);
        Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport(path, "x"));
    }

    [Fact]
    public void WriteReport_AlternateDataStreamAndReservedParentSegment_RejectedOnWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string adsPath = Path.Combine(_tempDir, "report.txt:hidden");
        Assert.Contains("Alternate Data Stream", Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport(adsPath, "x")).Message, StringComparison.Ordinal);
        Assert.Contains("Alternate Data Stream", Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport("ab:c", "x")).Message, StringComparison.Ordinal);
        Assert.Contains("Alternate Data Stream", Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport(":hidden", "x")).Message, StringComparison.Ordinal);
        Assert.Contains("reserved device", Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport(Path.Combine(_tempDir, "CON.txt"), "x")).Message, StringComparison.OrdinalIgnoreCase);

        string reservedDir = Path.Combine(_tempDir, "NUL", "report.txt");
        Assert.Contains("reserved device", Assert.Throws<ArgumentException>(() => SafeReportWriter.WriteReport(reservedDir, "x")).Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WriteReport_SymlinkAndDanglingSymlink_RejectedWhenPermitted()
    {
        string targetFile = Path.Combine(_tempDir, "real_target.txt");
        File.WriteAllText(targetFile, "real");
        string linkFile = Path.Combine(_tempDir, "link_to_real.txt");
        string linkHop2 = Path.Combine(_tempDir, "link_hop2.txt");
        string danglingLink = Path.Combine(_tempDir, "dangling.txt");
        string missingTarget = Path.Combine(_tempDir, "missing_target.txt");
        string dirTarget = Path.Combine(_tempDir, "real_dir");
        Directory.CreateDirectory(dirTarget);
        string dirLink = Path.Combine(_tempDir, "link_dir");
        string loopA = Path.Combine(_tempDir, "loop_a.txt");
        string loopB = Path.Combine(_tempDir, "loop_b.txt");

        bool created;
        try
        {
            File.CreateSymbolicLink(linkFile, targetFile);
            File.CreateSymbolicLink(linkHop2, linkFile);
            File.CreateSymbolicLink(danglingLink, missingTarget);
            Directory.CreateSymbolicLink(dirLink, dirTarget);
            File.CreateSymbolicLink(loopA, loopB);
            File.CreateSymbolicLink(loopB, loopA);
            created = true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
        {
            created = false;
        }

        if (!created)
        {
            return;
        }

        Assert.True(SafeReportWriter.IsReparseOrDanglingSymlink(linkFile, out bool isDanglingReal));
        Assert.False(isDanglingReal);
        Assert.True(SafeReportWriter.IsReparseOrDanglingSymlink(danglingLink, out bool isDanglingBroken));
        Assert.True(isDanglingBroken);
        Assert.True(SafeReportWriter.IsReparseOrDanglingSymlink(loopA, out bool isDanglingLoop));
        Assert.True(isDanglingLoop);

        Assert.Contains("symlink", Assert.Throws<UnauthorizedAccessException>(
            () => SafeReportWriter.WriteReport(linkFile, "x", overwriteReport: true)).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("broken symlink", Assert.Throws<UnauthorizedAccessException>(
            () => SafeReportWriter.WriteReport(danglingLink, "x")).Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("symlink", Assert.Throws<UnauthorizedAccessException>(
            () => SafeReportWriter.WriteReport(Path.Combine(dirLink, "sub", "out.txt"), "x")).Message, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(Path.GetFullPath(targetFile), SafeReportWriter.ResolveFinalCanonicalTarget(linkHop2));
        Assert.Equal(Path.GetFullPath(targetFile), SafeReportWriter.ResolveNonSymlinkCanonicalPath(linkHop2, rejectExistingReparse: false));
        Assert.Equal(Path.Combine(Path.GetFullPath(dirTarget), "child.txt"), SafeReportWriter.ResolveFinalCanonicalTarget(Path.Combine(dirLink, "child.txt")));
        Assert.Contains("exceeded 64 hops", Assert.Throws<IOException>(() => SafeReportWriter.ResolveFinalCanonicalTarget(loopA)).Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WriteReport_ScannedTargetsProtection_RejectsExactAndNestedPathsAllowsSiblingPrefix()
    {
        string scannedDir = Path.Combine(_tempDir, "scan");
        Directory.CreateDirectory(scannedDir);
        string scannedFile = Path.Combine(_tempDir, "single.pem");
        File.WriteAllText(scannedFile, "dummy");

        Assert.Contains("onto scanned target", Assert.Throws<UnauthorizedAccessException>(
            () => SafeReportWriter.WriteReport(scannedFile, "x", [scannedFile], overwriteReport: true)).Message, StringComparison.Ordinal);
        Assert.Contains("inside scanned directory", Assert.Throws<UnauthorizedAccessException>(
            () => SafeReportWriter.WriteReport(Path.Combine(scannedDir, "sub", "out.json"), "x", [scannedDir + Path.DirectorySeparatorChar])).Message, StringComparison.Ordinal);

        // Empty/whitespace targets are ignored; sibling prefix ("scan2") is outside "scan".
        string siblingOut = Path.Combine(_tempDir, "scan2", "out.json");
        string written = SafeReportWriter.WriteReport(siblingOut, "ok", ["", "   ", scannedDir]);
        Assert.Equal("ok", File.ReadAllText(written));
    }

    [Fact]
    public void ExpandUserTilde_CoversEmptyBareSlashAndBackslashForms()
    {
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.Equal("", SafeReportWriter.ExpandUserTilde(""));
        Assert.Equal("   ", SafeReportWriter.ExpandUserTilde("   "));
        Assert.Equal(string.IsNullOrEmpty(home) ? "~" : home, SafeReportWriter.ExpandUserTilde("  ~  "));
        if (!string.IsNullOrEmpty(home))
        {
            Assert.Equal(Path.Combine(home, "sub", "file.txt"), SafeReportWriter.ExpandUserTilde("~/sub/file.txt"));
            if (OperatingSystem.IsWindows())
            {
                Assert.Equal(Path.Combine(home, "sub", "file.txt"), SafeReportWriter.ExpandUserTilde(@"~\sub\file.txt"));
            }
        }
        Assert.Equal("relative/path.txt", SafeReportWriter.ExpandUserTilde("relative/path.txt"));
    }

    [Fact]
    public void ResolveHelpers_NormalFileAndNonExistentPath()
    {
        string f = Path.Combine(_tempDir, "plain.txt");
        File.WriteAllText(f, "hi");
        Assert.False(SafeReportWriter.IsReparseOrDanglingSymlink(f, out bool isDangling));
        Assert.False(isDangling);

        Assert.Equal(Path.GetFullPath(f), SafeReportWriter.ResolveNonSymlinkCanonicalPath(f, rejectExistingReparse: true));
        Assert.Equal(Path.GetFullPath(f), SafeReportWriter.ResolveFinalCanonicalTarget(f));

        string missing = Path.Combine(_tempDir, "does_not_exist.txt");
        Assert.False(SafeReportWriter.IsReparseOrDanglingSymlink(missing, out isDangling));
        Assert.False(isDangling);
    }

    // -------------------------------------------------------------------------
    // ShieldDeclarations
    // -------------------------------------------------------------------------

    [Fact]
    public void ShieldDeclarations_BannerLegalNoticeAndMetadataPairs_ContainRequiredTokens()
    {
        string banner = ShieldDeclarations.GetBannerText();
        Assert.Contains(ShieldDeclarations.ToolName, banner, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.ToolVersion, banner, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.CodeChangeDateUtc, banner, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.RulesetDateUtc, banner, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.ReadOnlyStatement, banner, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.KnowledgeCutoffStatement, banner, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.AdvisoryDisclaimerStatement, banner, StringComparison.Ordinal);

        string legal = ShieldDeclarations.GetFullLegalNotice();
        Assert.Contains(ShieldDeclarations.ToolName, legal, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.ToolVersion, legal, StringComparison.Ordinal);
        Assert.Contains($"CodeChangeDateUtc: {ShieldDeclarations.CodeChangeDateUtc}", legal, StringComparison.Ordinal);
        Assert.Contains($"RulesetDateUtc:    {ShieldDeclarations.RulesetDateUtc}", legal, StringComparison.Ordinal);
        Assert.Contains("1. Strictly Read-Only Operation", legal, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.ReadOnlyStatement, legal, StringComparison.Ordinal);
        Assert.Contains("2. Point-in-Time Knowledge Cutoff", legal, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.KnowledgeCutoffStatement, legal, StringComparison.Ordinal);
        Assert.Contains("3. Advisory Notice", legal, StringComparison.Ordinal);
        Assert.Contains(ShieldDeclarations.AdvisoryDisclaimerStatement, legal, StringComparison.Ordinal);
        Assert.False(legal.EndsWith('\n'));

        var pairs = ShieldDeclarations.GetDeclarationMetadataPairs();
        Assert.Equal(7, pairs.Count);
        Assert.Contains(pairs, p => p.Key == "glacier-shield:toolName" && p.Value == ShieldDeclarations.ToolName);
        Assert.Contains(pairs, p => p.Key == "glacier-shield:toolVersion" && p.Value == ShieldDeclarations.ToolVersion);
        Assert.Contains(pairs, p => p.Key == "glacier-shield:codeChangeDateUtc" && p.Value == ShieldDeclarations.CodeChangeDateUtc);
        Assert.Contains(pairs, p => p.Key == "glacier-shield:rulesetDateUtc" && p.Value == ShieldDeclarations.RulesetDateUtc);
        Assert.Contains(pairs, p => p.Key == "glacier-shield:readOnly" && p.Value == ShieldDeclarations.ReadOnlyStatement);
        Assert.Contains(pairs, p => p.Key == "glacier-shield:knowledgeCutoff" && p.Value == ShieldDeclarations.KnowledgeCutoffStatement);
        Assert.Contains(pairs, p => p.Key == "glacier-shield:advisoryDisclaimer" && p.Value == ShieldDeclarations.AdvisoryDisclaimerStatement);
    }

    [Fact]
    public void SanitizeUntrustedSingleLine_StripsControlsCollapsesWhitespaceAndTruncates()
    {
        Assert.Equal(string.Empty, ShieldDeclarations.SanitizeUntrustedSingleLine(null));
        Assert.Equal(string.Empty, ShieldDeclarations.SanitizeUntrustedSingleLine(""));
        Assert.Equal(string.Empty, ShieldDeclarations.SanitizeUntrustedSingleLine("abc", 0));
        Assert.Equal(string.Empty, ShieldDeclarations.SanitizeUntrustedSingleLine("abc", -5));

        string dirty = "\x00\x1F  hello\x7F\x80\x9F\t\r\n  world\u00A0!  ";
        Assert.Equal("hello world !", ShieldDeclarations.SanitizeUntrustedSingleLine(dirty));
        Assert.Equal("abcde", ShieldDeclarations.SanitizeUntrustedSingleLine("abcdefgh", 5));
        Assert.Equal("a b", ShieldDeclarations.SanitizeUntrustedSingleLine("a\n\nb", 3));
        Assert.Equal("a", ShieldDeclarations.SanitizeUntrustedSingleLine("a\n\nb", 2));
        Assert.Equal("a", ShieldDeclarations.SanitizeUntrustedSingleLine("a  b", 2));
        Assert.Equal("~", ShieldDeclarations.SanitizeUntrustedSingleLine("\x7E\xA0"));
        Assert.Equal(string.Empty, ShieldDeclarations.SanitizeUntrustedSingleLine("\x20\x09"));
    }

    [Theory]
    [InlineData(null, "unknown")]
    [InlineData("", "unknown")]
    [InlineData("   ", "unknown")]
    [InlineData(@"././foo\bar.cs", "foo/bar.cs")]
    [InlineData(@"\\server\share\cert.pem", "file://server/share/cert.pem")]
    [InlineData(@"C:\dir\file.cs", "file:///C:/dir/file.cs")]
    [InlineData("C:/", "file:///C:/")]
    [InlineData("C:", "C:")]
    [InlineData("C:a", "C:a")]
    [InlineData("1:/foo", "1:/foo")]
    [InlineData("relative/path.txt", "relative/path.txt")]
    public void NormalizeSarifUri_CoversAllFormats(string? input, string expected)
    {
        Assert.Equal(expected, ShieldDeclarations.NormalizeSarifUri(input));
    }

    // -------------------------------------------------------------------------
    // ProbeOptions & ProbeNetworkHelper
    // -------------------------------------------------------------------------

    [Fact]
    public void ProbeOptions_Validate_EnforcesExactBoundaries()
    {
        new ProbeOptions { Timeout = ProbeOptions.MinTimeout }.Validate();
        new ProbeOptions { Timeout = ProbeOptions.MaxTimeout }.Validate();
        Assert.Contains("500 ms", Assert.Throws<ArgumentOutOfRangeException>(() => new ProbeOptions { Timeout = TimeSpan.FromMilliseconds(499) }.Validate()).Message, StringComparison.Ordinal);
        Assert.Contains("30 s", Assert.Throws<ArgumentOutOfRangeException>(() => new ProbeOptions { Timeout = TimeSpan.FromMilliseconds(30001) }.Validate()).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ClassifyProbeException_CancellationAndTimeout()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var cancelled = ProbeNetworkHelper.ClassifyProbeException(
            new OperationCanceledException(), ProbeProtocol.Tls, TimeSpan.FromSeconds(5), cts.Token);
        Assert.Equal(ProbeErrorKind.Cancelled, cancelled.Kind);
        Assert.Contains("TLS", cancelled.TechnicalMessage, StringComparison.Ordinal);
        Assert.Contains("cancelled", cancelled.PlainEnglishCause, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Re-run", cancelled.Remediation, StringComparison.Ordinal);

        var timedOut = ProbeNetworkHelper.ClassifyProbeException(
            new OperationCanceledException(), ProbeProtocol.Ssh, TimeSpan.FromSeconds(2.5), CancellationToken.None);
        Assert.Equal(ProbeErrorKind.Timeout, timedOut.Kind);
        Assert.Contains("SSH", timedOut.TechnicalMessage, StringComparison.Ordinal);
        Assert.Contains("2.5", timedOut.TechnicalMessage, StringComparison.Ordinal);
        Assert.Contains("2.5", timedOut.PlainEnglishCause, StringComparison.Ordinal);
        Assert.Contains("--timeout", timedOut.Remediation, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(SocketError.HostNotFound, ProbeProtocol.Tls, ProbeErrorKind.DnsResolutionFailed)]
    [InlineData(SocketError.TryAgain, ProbeProtocol.Ssh, ProbeErrorKind.DnsResolutionFailed)]
    [InlineData(SocketError.NoData, ProbeProtocol.Tls, ProbeErrorKind.DnsResolutionFailed)]
    [InlineData(SocketError.ConnectionRefused, ProbeProtocol.Tls, ProbeErrorKind.ConnectionRefused)]
    [InlineData(SocketError.TimedOut, ProbeProtocol.Ssh, ProbeErrorKind.Timeout)]
    [InlineData(SocketError.NetworkUnreachable, ProbeProtocol.Tls, ProbeErrorKind.NetworkUnreachable)]
    [InlineData(SocketError.HostUnreachable, ProbeProtocol.Tls, ProbeErrorKind.NetworkUnreachable)]
    [InlineData(SocketError.AddressNotAvailable, ProbeProtocol.Tls, ProbeErrorKind.NetworkUnreachable)]
    [InlineData(SocketError.AddressFamilyNotSupported, ProbeProtocol.Tls, ProbeErrorKind.NetworkUnreachable)]
    [InlineData(SocketError.ConnectionReset, ProbeProtocol.Ssh, ProbeErrorKind.SshConnectionDropped)]
    [InlineData(SocketError.Shutdown, ProbeProtocol.Ssh, ProbeErrorKind.SshConnectionDropped)]
    [InlineData(SocketError.ConnectionAborted, ProbeProtocol.Tls, ProbeErrorKind.TlsHandshakeFailed)]
    [InlineData(SocketError.Fault, ProbeProtocol.Tls, ProbeErrorKind.Unknown)]
    public void ClassifyProbeException_SocketErrors(SocketError error, ProbeProtocol protocol, ProbeErrorKind expectedKind)
    {
        var ex = new IOException("wrapper", new SocketException((int)error));
        var res = ProbeNetworkHelper.ClassifyProbeException(ex, protocol, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(expectedKind, res.Kind);
        Assert.NotEmpty(res.PlainEnglishCause);
        Assert.NotEmpty(res.Remediation);
    }

    [Theory]
    [InlineData("server requires client certificate", ProbeErrorKind.MutualTlsRequired)]
    [InlineData("alert certificate_required", ProbeErrorKind.MutualTlsRequired)]
    [InlineData("alert bad_certificate", ProbeErrorKind.MutualTlsRequired)]
    [InlineData("alert unrecognized_name", ProbeErrorKind.SniOrHostMismatch)]
    [InlineData("generic handshake failure", ProbeErrorKind.TlsHandshakeFailed)]
    public void ClassifyProbeException_AuthenticationExceptions(string message, ProbeErrorKind expectedKind)
    {
        var res = ProbeNetworkHelper.ClassifyProbeException(
            new AuthenticationException(message), ProbeProtocol.Tls, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(expectedKind, res.Kind);
        Assert.NotEmpty(res.PlainEnglishCause);
        Assert.NotEmpty(res.Remediation);
    }

    [Fact]
    public void ClassifyProbeException_EofInvalidDataAndDepthLimits()
    {
        var sshEof = ProbeNetworkHelper.ClassifyProbeException(new EndOfStreamException("eof"), ProbeProtocol.Ssh, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(ProbeErrorKind.SshConnectionDropped, sshEof.Kind);
        Assert.Contains("SSH-2.0", sshEof.PlainEnglishCause, StringComparison.Ordinal);
        Assert.Contains("MaxStartups", sshEof.Remediation, StringComparison.Ordinal);

        var tlsEof = ProbeNetworkHelper.ClassifyProbeException(new EndOfStreamException("eof"), ProbeProtocol.Tls, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(ProbeErrorKind.TlsHandshakeFailed, tlsEof.Kind);
        Assert.Contains("TLS", tlsEof.PlainEnglishCause, StringComparison.Ordinal);
        Assert.Contains("--sni", tlsEof.Remediation, StringComparison.Ordinal);

        var ssh1 = ProbeNetworkHelper.ClassifyProbeException(new InvalidDataException("SSH-1.5-OpenSSH"), ProbeProtocol.Ssh, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(ProbeErrorKind.SshProtocolUnsupported, ssh1.Kind);
        Assert.Contains("OpenSSH", ssh1.Remediation, StringComparison.Ordinal);

        Assert.Equal(
            ProbeErrorKind.ProtocolError,
            ProbeNetworkHelper.ClassifyProbeException(new InvalidDataException("SSH-1.5-OpenSSH"), ProbeProtocol.Tls, TimeSpan.FromSeconds(5), CancellationToken.None).Kind);

        var badBanner = ProbeNetworkHelper.ClassifyProbeException(new InvalidDataException("bad banner"), ProbeProtocol.Ssh, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(ProbeErrorKind.SshBannerFailed, badBanner.Kind);
        Assert.Contains("RFC 4253", badBanner.PlainEnglishCause, StringComparison.Ordinal);
        Assert.Contains("SSH server", badBanner.Remediation, StringComparison.Ordinal);

        Assert.Equal(
            ProbeErrorKind.SshBannerFailed,
            ProbeNetworkHelper.ClassifyProbeException(new InvalidDataException("missing identification"), ProbeProtocol.Ssh, TimeSpan.FromSeconds(5), CancellationToken.None).Kind);

        var corrupt = ProbeNetworkHelper.ClassifyProbeException(new InvalidDataException("corrupt packet"), ProbeProtocol.Ssh, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(ProbeErrorKind.ProtocolError, corrupt.Kind);
        Assert.Contains("SSH", corrupt.PlainEnglishCause, StringComparison.Ordinal);
        Assert.Contains("SSH", corrupt.Remediation, StringComparison.Ordinal);

        // Unwrap deduplicates repeated messages, joins distinct messages with " -> ", and caps at depth 6.
        Exception chain = new InvalidOperationException("m0",
            new InvalidOperationException("m0",
                new InvalidOperationException("m2",
                    new InvalidOperationException("m3",
                        new InvalidOperationException("m4",
                            new InvalidOperationException("m5",
                                new InvalidOperationException("m6")))))));
        var res = ProbeNetworkHelper.ClassifyProbeException(chain, ProbeProtocol.Tls, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(ProbeErrorKind.Unknown, res.Kind);
        Assert.Equal("m0 -> m2 -> m3 -> m4 -> m5", res.TechnicalMessage);
        Assert.DoesNotContain("m6", res.TechnicalMessage, StringComparison.Ordinal);

        // Deeply nested SocketException at depth 8 is ignored; at depth 7 it is found.
        Exception depth7 = new SocketException((int)SocketError.ConnectionRefused);
        for (int i = 0; i < 7; i++) depth7 = new InvalidOperationException($"lvl{i}", depth7);
        Assert.Equal(
            ProbeErrorKind.ConnectionRefused,
            ProbeNetworkHelper.ClassifyProbeException(depth7, ProbeProtocol.Tls, TimeSpan.FromSeconds(5), CancellationToken.None).Kind);

        Exception depth8 = new InvalidOperationException("extra", depth7);
        Assert.Equal(
            ProbeErrorKind.Unknown,
            ProbeNetworkHelper.ClassifyProbeException(depth8, ProbeProtocol.Tls, TimeSpan.FromSeconds(5), CancellationToken.None).Kind);
    }

    [Fact]
    public async System.Threading.Tasks.Task ConnectTcpAsync_LoopbackHostnameAndLiteralIp_ConnectsAndRefusesCleanly()
    {
        using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        ushort port = (ushort)((System.Net.IPEndPoint)listener.LocalEndpoint).Port;

        using (Socket s = await ProbeNetworkHelper.ConnectTcpAsync("127.0.0.1", port, CancellationToken.None))
        {
            Assert.True(s.Connected);
            Assert.True(s.NoDelay);
        }

        using (Socket s = await ProbeNetworkHelper.ConnectTcpAsync("localhost", port, CancellationToken.None))
        {
            Assert.True(s.Connected);
            Assert.True(s.NoDelay);
        }

        listener.Stop();
        SocketException sockEx = await Assert.ThrowsAsync<SocketException>(async () =>
        {
            using Socket s = await ProbeNetworkHelper.ConnectTcpAsync("localhost", port, CancellationToken.None);
        });
        Assert.Equal(SocketError.ConnectionRefused, sockEx.SocketErrorCode);
    }

    // -------------------------------------------------------------------------
    // ConsolidatedReportBuilder
    // -------------------------------------------------------------------------

    [Fact]
    public void ConsolidatedReportBuilder_ValidatesNullsAggregatesCountsAndOrdersDeterministically()
    {
        Assert.Equal("scanReports", Assert.Throws<ArgumentNullException>(() => ConsolidatedReportBuilder.Build(null!, [])).ParamName);
        Assert.Equal("probeReports", Assert.Throws<ArgumentNullException>(() => ConsolidatedReportBuilder.Build([], null!)).ParamName);

        static CryptoFinding F(string rule, MigrationPriority prio, string target, int? line) =>
            new(
                RuleId: rule,
                Title: rule,
                AssetKind: CryptoAssetKind.Algorithm,
                Algorithm: "RSA-2048",
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.High,
                Priority: prio,
                StandardsMapping: "FIPS 203",
                TargetPathOrEndpoint: target,
                LineNumber: line,
                LogicalLocation: null,
                CanonicalEvidence: "ev",
                RecommendationId: "REC-1");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var s1 = new ScanReport(["a"], now, now, new ScanSummary(3, 0, 1, 1, 0, 1, 0, 0),
            [F("R2", MigrationPriority.P1, "b.cs", 10), F("R1", MigrationPriority.P2, "a.cs", null), F("R5", MigrationPriority.P1, "a.cs", 99)], [], []);
        var s2 = new ScanReport(["b"], now, now, new ScanSummary(5, 0, 1, 0, 1, 0, 1, 0),
            [F("R0", MigrationPriority.P0, "z.cs", 5), F("R3", MigrationPriority.P1, "b.cs", 2), F("R1", MigrationPriority.P1, "b.cs", 2)], [], []);
        var pOk = new ProbeReport(ProbeProtocol.Tls, "h:443", now, now, true, null, null, null,
            [F("R4", MigrationPriority.Info, "h:443", null)], []);
        var pFail = new ProbeReport(ProbeProtocol.Ssh, "h:22", now, now, false, "refused", null, null, [], []);

        ConsolidatedReport allOk = ConsolidatedReportBuilder.Build([s1, s2], [pOk]);
        Assert.True(allOk.AllOperationsSucceeded);
        Assert.Equal(8, allOk.TotalFilesScanned);
        Assert.Equal(1, allOk.P0Count);
        Assert.Equal(4, allOk.P1Count);
        Assert.Equal(1, allOk.P2Count);
        Assert.Equal(1, allOk.InfoCount);

        Assert.Equal(["R0", "R5", "R1", "R3", "R2", "R1", "R4"], Array.ConvertAll([.. allOk.AllFindings], f => f.RuleId));

        ConsolidatedReport hasFail = ConsolidatedReportBuilder.Build([s1], [pOk, pFail]);
        Assert.False(hasFail.AllOperationsSucceeded);
    }
}
