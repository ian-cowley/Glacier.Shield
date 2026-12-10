namespace Glacier.Shield.Core.Models;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;

public enum CryptoSeverity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum MigrationPriority
{
    Info = 0,
    P2 = 1,
    P1 = 2,
    P0 = 3
}

public enum QuantumRisk
{
    Unknown = 0,
    QuantumSafe = 1,
    HybridPqc = 2,
    QuantumVulnerable = 3,
    BrokenClassical = 4
}

public enum CryptoAssetKind
{
    Algorithm = 0,
    Certificate = 1,
    PrivateKeyMetadata = 2,
    PublicKey = 3,
    ProtocolConfig = 4,
    Keystore = 5,
    Dependency = 6,
    ProtocolEndpoint = 7
}

public enum ReportFormat
{
    Text = 0,
    Markdown = 1,
    Cbom = 2,
    Sarif = 3,
    Html = 4,
    Json = 5
}

public enum DiagnosticCategory
{
    Other = 0,
    PermissionDenied = 1,
    IoError = 2,
    FileLocked = 3,
    SymlinkSkipped = 4,
    BrokenSymlink = 5,
    SymlinkLoop = 6,
    PathTooLong = 7,
    SpecialFileSkipped = 8,
    OversizedFile = 9,
    MaxDepthReached = 10,
    MaxFilesReached = 11,
    TargetNotFound = 12,
    OsStoreNotScanned = 13
}

public enum ProbeErrorKind
{
    None = 0,
    DnsResolutionFailed = 1,
    ConnectionRefused = 2,
    Timeout = 3,
    TlsHandshakeFailed = 4,
    MutualTlsRequired = 5,
    SniOrHostMismatch = 6,
    SshBannerFailed = 7,
    SshProtocolUnsupported = 8,
    SshConnectionDropped = 9,
    NetworkUnreachable = 10,
    Cancelled = 11,
    ProtocolError = 12,
    Unknown = 13
}

public enum FailOnLevel
{
    None = 0,
    P2 = 1,
    P1 = 2,
    P0 = 3
}

public enum ProbeProtocol
{
    Tls = 0,
    Ssh = 1
}

public enum RecommendationProfile
{
    All = 0,
    OpenSsh = 1,
    Nginx = 2,
    Caddy = 3,
    HAProxy = 4,
    DotNet = 5,
    GlacierCodec = 6
}

public sealed record ReferenceLink(string Label, string Url);

public sealed record TopActionSummary(
    int Rank,
    MigrationPriority Priority,
    string RecommendationId,
    string ActionTitle,
    string WhyItMattersPlainEnglish,
    int AffectedCount,
    IReadOnlyList<string> SampleTargets);

public sealed record CryptoFinding(
    string RuleId,
    string Title,
    CryptoAssetKind AssetKind,
    string Algorithm,
    QuantumRisk QuantumRisk,
    CryptoSeverity Severity,
    MigrationPriority Priority,
    string StandardsMapping,
    string TargetPathOrEndpoint,
    int? LineNumber,
    string? LogicalLocation,
    string CanonicalEvidence,
    string RecommendationId,
    int? KeySizeBits = null,
    bool? IsEncrypted = null,
    string? PlainEnglishSummary = null,
    string? WhyItMatters = null,
    string? NextStep = null,
    string? ReferenceUrl = null,
    bool IsPlaceholderOrTest = false,
    bool IsExpired = false);

public sealed record ScanDiagnostic(
    string Code,
    string Path,
    string Detail,
    DiagnosticCategory Category = DiagnosticCategory.Other,
    string? PlainEnglishCause = null,
    string? Remediation = null);

public sealed record ScanSummary(
    int FilesScanned,
    int FilesSkipped,
    int DirectoriesVisited,
    int P0Count,
    int P1Count,
    int P2Count,
    int InfoCount,
    int HybridOrPqcCount,
    int DirectoriesSkipped = 0,
    int PermissionErrorCount = 0,
    int IoErrorCount = 0);

public sealed record ScanReport(
    IReadOnlyList<string> ScannedTargets,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset CompletedAtUtc,
    ScanSummary Summary,
    IReadOnlyList<CryptoFinding> Findings,
    IReadOnlyList<ScanDiagnostic> Diagnostics,
    IReadOnlyList<RecommendationItem> Recommendations,
    IReadOnlyList<TopActionSummary>? TopActions = null);

public sealed record ProbeTarget(string Host, ushort Port, string RawTarget, string? SniHost = null)
{
    public static bool TryParse(string? raw, ushort defaultPort, out ProbeTarget? target, out string? error)
    {
        target = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            error = "Target host cannot be empty.";
            return false;
        }

        string trimmed = raw.Trim();
        foreach (char c in trimmed)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c))
            {
                error = "Target host contains invalid whitespace or control characters.";
                return false;
            }
        }

        string endpointPart = trimmed;
        string? sniHost = null;
        int atIdx = trimmed.IndexOf('@');
        if (atIdx >= 0)
        {
            int lastAtIdx = trimmed.LastIndexOf('@');
            if (atIdx != lastAtIdx || atIdx == 0 || atIdx == trimmed.Length - 1)
            {
                error = "Invalid @sni suffix. Expected '<host>[:port]@<sni-host>'.";
                return false;
            }

            endpointPart = trimmed.Substring(0, atIdx);
            string rawSni = trimmed.Substring(atIdx + 1);
            if (rawSni.IndexOfAny([':', '/', '\\', '[', ']']) >= 0)
            {
                error = "Invalid @sni hostname. Specify hostname only without port or path.";
                return false;
            }
            sniHost = rawSni;
        }

        string hostPart;
        ushort port = defaultPort;

        if (endpointPart.StartsWith('['))
        {
            int closeIdx = endpointPart.IndexOf(']');
            if (closeIdx <= 1)
            {
                error = "Invalid bracketed IPv6 target.";
                return false;
            }

            hostPart = endpointPart.Substring(1, closeIdx - 1);
            if (!IPAddress.TryParse(hostPart, out _))
            {
                error = "Invalid bracketed IPv6 address.";
                return false;
            }

            if (closeIdx + 1 < endpointPart.Length)
            {
                if (endpointPart[closeIdx + 1] != ':' || !TryParsePort(endpointPart.AsSpan(closeIdx + 2), out port))
                {
                    error = "Invalid port specification.";
                    return false;
                }
            }
        }
        else
        {
            int firstColon = endpointPart.IndexOf(':');
            int lastColon = endpointPart.LastIndexOf(':');
            if (firstColon >= 0 && firstColon == lastColon)
            {
                hostPart = endpointPart.Substring(0, firstColon);
                if (!TryParsePort(endpointPart.AsSpan(firstColon + 1), out port))
                {
                    error = "Invalid port specification (must be 1..65535).";
                    return false;
                }
            }
            else if (firstColon >= 0 && IPAddress.TryParse(endpointPart, out _))
            {
                hostPart = endpointPart;
            }
            else if (firstColon >= 0)
            {
                error = "Invalid host:port syntax. Use [ipv6]:port for IPv6 with an explicit port.";
                return false;
            }
            else
            {
                hostPart = endpointPart;
            }
        }

        if (string.IsNullOrEmpty(hostPart))
        {
            error = "Target host cannot be empty.";
            return false;
        }

        string canonicalBase = hostPart.Contains(':', StringComparison.Ordinal)
            ? $"[{hostPart}]:{port}"
            : $"{hostPart}:{port}";
        string canonicalRaw = sniHost != null ? $"{canonicalBase}@{sniHost}" : canonicalBase;
        target = new ProbeTarget(hostPart, port, canonicalRaw, sniHost);
        error = null;
        return true;
    }

    private static bool TryParsePort(ReadOnlySpan<char> span, out ushort port)
    {
        if (span.IsEmpty || !ushort.TryParse(span, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port == 0)
        {
            port = 0;
            return false;
        }

        return true;
    }
}

public sealed record TlsProbeDetails(
    string? SniHost,
    string NegotiatedProtocol,
    string NegotiatedCipherSuite,
    string? AlpnProtocol,
    bool CertificateTrusted,
    string SslPolicyErrorsSummary,
    string? CertificateSubject,
    string? CertificateIssuer,
    DateTimeOffset? CertificateNotBeforeUtc,
    DateTimeOffset? CertificateNotAfterUtc,
    string? CertificatePublicKeyAlgorithm,
    int? CertificateKeySizeBits,
    string? CertificateSignatureAlgorithm,
    string? CertificateSha256Thumbprint,
    bool HybridPqcObserved,
    string? ObservedHybridGroup,
    string HybridCheckNote,
    bool Tls12FallbackChecked,
    bool? Tls12Accepted,
    string? Tls12CipherSuite);

public sealed record SshProbeDetails(
    string ServerBanner,
    IReadOnlyList<string> KexAlgorithms,
    IReadOnlyList<string> ServerHostKeyAlgorithms,
    IReadOnlyList<string> EncryptionAlgorithmsC2S,
    IReadOnlyList<string> EncryptionAlgorithmsS2C,
    IReadOnlyList<string> MacAlgorithmsC2S,
    IReadOnlyList<string> MacAlgorithmsS2C,
    bool HybridPqcOffered,
    IReadOnlyList<string> OfferedHybridKexAlgorithms);

public sealed record ProbeReport(
    ProbeProtocol Protocol,
    string Target,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset CompletedAtUtc,
    bool Succeeded,
    string? ErrorMessage,
    TlsProbeDetails? TlsDetails,
    SshProbeDetails? SshDetails,
    IReadOnlyList<CryptoFinding> Findings,
    IReadOnlyList<RecommendationItem> Recommendations,
    ProbeErrorKind ErrorKind = ProbeErrorKind.None,
    string? ErrorCausePlainEnglish = null,
    string? ErrorRemediation = null,
    IReadOnlyList<TopActionSummary>? TopActions = null);

public sealed record RecommendationItem(
    string Id,
    MigrationPriority Priority,
    string Stack,
    string Title,
    string Rationale,
    string StandardsReference,
    string SnippetWarning,
    string IllustrativeSnippet,
    string? PlainEnglishSummary = null,
    IReadOnlyList<string>? ActionSteps = null,
    IReadOnlyList<ReferenceLink>? ReferenceLinks = null);

public sealed record RecommendReport(
    RecommendationProfile Profile,
    int FindingsEvaluated,
    DateTimeOffset GeneratedAtUtc,
    IReadOnlyList<RecommendationItem> Recommendations);

public sealed record ConsolidatedReport(
    DateTimeOffset GeneratedAtUtc,
    IReadOnlyList<ScanReport> ScanReports,
    IReadOnlyList<ProbeReport> ProbeReports,
    IReadOnlyList<CryptoFinding> AllFindings,
    IReadOnlyList<RecommendationItem> Recommendations,
    bool AllOperationsSucceeded,
    int TotalFilesScanned,
    int P0Count,
    int P1Count,
    int P2Count,
    int InfoCount,
    IReadOnlyList<TopActionSummary>? TopActions = null);
