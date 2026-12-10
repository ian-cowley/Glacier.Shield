namespace Glacier.Shield.Core.Compliance;

using System;
using System.Collections.Generic;
using System.Text;

/// <summary>
/// Mandatory legal, point-in-time knowledge cutoff, strictly read-only, and warranty disclaimers
/// emitted across every CLI command and every report format.
/// </summary>
public static class ShieldDeclarations
{
    public const string ToolName = "Glacier.Shield (glacier-pqc)";
    public const string ToolVersion = "1.0.0";
    public const string CodeChangeDateUtc = "2026-12-04";
    public const string RulesetDateUtc = "2026-12-04";

    public const string KnowledgeCutoffStatement =
        "Classifications, cryptographic standards mappings (NIST FIPS 203/204/205, NSA CNSA 2.0, TLS 1.3 hybrid KEX, OpenSSH PQC KEX, RFC 9106, RFC 8452), and migration recommendations are provided to the best of our knowledge at the time of production (code/ruleset date: 2026-12-04 UTC).";

    public const string ReadOnlyStatement =
        "STRICTLY READ-ONLY: Glacier.Shield inspects targets in read-only mode and updates nothing (zero edits, patches, key rotations, or service restarts).";

    public const string AdvisoryDisclaimerStatement =
        "ADVISORY ONLY — PROVIDED \"AS IS\" WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. Output does not constitute legal, regulatory, audit, or compliance certification, and the authors and maintainers disclaim all liability for any damages or losses arising from use or reliance. Operators must independently verify all findings against current NIST, CISA, NSA, and vendor guidance and validate all changes in non-production environments first.";

    public static string GetBannerText()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{ToolName} v{ToolVersion} | CodeDateUtc={CodeChangeDateUtc} | RulesetDateUtc={RulesetDateUtc}");
        sb.AppendLine($"[READ-ONLY] {ReadOnlyStatement}");
        sb.AppendLine($"[KNOWLEDGE] {KnowledgeCutoffStatement}");
        sb.Append($"[NOTICE] {AdvisoryDisclaimerStatement}");
        return sb.ToString();
    }

    public static string GetFullLegalNotice()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{ToolName} v{ToolVersion}");
        sb.AppendLine($"CodeChangeDateUtc: {CodeChangeDateUtc}");
        sb.AppendLine($"RulesetDateUtc:    {RulesetDateUtc}");
        sb.AppendLine();
        sb.AppendLine("1. Strictly Read-Only Operation");
        sb.AppendLine($"   {ReadOnlyStatement}");
        sb.AppendLine();
        sb.AppendLine("2. Point-in-Time Knowledge Cutoff");
        sb.AppendLine($"   {KnowledgeCutoffStatement}");
        sb.AppendLine();
        sb.AppendLine("3. Advisory Notice, Warranty Disclaimer, & Limitation of Liability");
        sb.AppendLine($"   {AdvisoryDisclaimerStatement}");
        return sb.ToString().TrimEnd();
    }

    public static IReadOnlyList<KeyValuePair<string, string>> GetDeclarationMetadataPairs() =>
    [
        new("glacier-shield:toolName", ToolName),
        new("glacier-shield:toolVersion", ToolVersion),
        new("glacier-shield:codeChangeDateUtc", CodeChangeDateUtc),
        new("glacier-shield:rulesetDateUtc", RulesetDateUtc),
        new("glacier-shield:readOnly", ReadOnlyStatement),
        new("glacier-shield:knowledgeCutoff", KnowledgeCutoffStatement),
        new("glacier-shield:advisoryDisclaimer", AdvisoryDisclaimerStatement)
    ];

    /// <summary>
    /// Strips C0/C1 control characters (including ANSI ESC, CR, LF, TAB) and bounds length
    /// for untrusted wire banners, certificate CNs, or algorithm names before rendering.
    /// </summary>
    public static string SanitizeUntrustedSingleLine(string? raw, int maxLength = 256)
    {
        if (string.IsNullOrEmpty(raw) || maxLength <= 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(raw.Length, maxLength));
        bool lastWasSpace = true;

        foreach (char c in raw)
        {
            if (c <= 0x1F || (c >= 0x7F && c <= 0x9F))
            {
                if (!lastWasSpace && sb.Length < maxLength)
                {
                    sb.Append(' ');
                    lastWasSpace = true;
                }
                continue;
            }

            if (char.IsWhiteSpace(c))
            {
                if (!lastWasSpace && sb.Length < maxLength)
                {
                    sb.Append(' ');
                    lastWasSpace = true;
                }
                continue;
            }

            if (sb.Length >= maxLength)
            {
                break;
            }

            sb.Append(c);
            lastWasSpace = false;
        }

        return sb.ToString().Trim();
    }

    public static string NormalizeSarifUri(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return "unknown";
        }

        string normalized = path.Trim().Replace('\\', '/');
        while (normalized.StartsWith("./", StringComparison.Ordinal))
        {
            normalized = normalized.Substring(2);
        }

        if (normalized.StartsWith("//", StringComparison.Ordinal))
        {
            return $"file:{normalized}";
        }

        if (normalized.Length >= 3 &&
            char.IsAsciiLetter(normalized[0]) &&
            normalized[1] == ':' &&
            normalized[2] == '/')
        {
            return $"file:///{normalized}";
        }

        return normalized;
    }
}
