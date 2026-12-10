namespace Glacier.Shield.Core.Probing;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Glacier.Shield.Core.Compliance;
using Glacier.Shield.Core.Models;
using Glacier.Shield.Core.Recommendations;

/// <summary>
/// Strictly passive, read-only RFC 4253 SSH KEXINIT probe.
/// Reads peer identification banner (max 256 B, max 4 pre-banner lines / 1024 B)
/// and one initial SSH_MSG_KEXINIT packet (max 32 KiB) without authenticating or modifying server state.
/// </summary>
public static class SshProbeClient
{
    public const int MaxBannerLineBytes = 256;
    public const int MaxPreBannerLines = 4;
    public const int MaxPreBannerTotalBytes = 1024;
    public const int MinKexInitPacketLength = 18;
    public const int MaxKexInitPacketLength = 32_768;
    private const byte SshMsgKexInit = 20;

    private static readonly string[] HybridKexNames =
    [
        "mlkem768x25519-sha256",
        "mlkem1024nistp384-sha384",
        "sntrup761x25519-sha512@openssh.com",
        "sntrup761x25519-sha512"
    ];

    public static async Task<ProbeReport> ProbeAsync(
        ProbeTarget target,
        ProbeOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ProbeOptions opts = options ?? new ProbeOptions();
        opts.Validate();

        DateTimeOffset startedAt = DateTimeOffset.UtcNow;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(opts.Timeout);
        CancellationToken ct = cts.Token;

        try
        {
            using Socket socket = await ProbeNetworkHelper.ConnectTcpAsync(target.Host, target.Port, ct).ConfigureAwait(false);
            using var stream = new NetworkStream(socket, ownsSocket: false);

            // 1. Read server identification string (RFC 4253 §4.2, capped at 256 B/line, max 4 pre-banner lines).
            string rawBanner = await ReadSshIdentificationLineAsync(stream, ct).ConfigureAwait(false);
            string safeBanner = ShieldDeclarations.SanitizeUntrustedSingleLine(rawBanner, MaxBannerLineBytes);

            // 2. Send benign client identification string (passive).
            byte[] clientIdent = "SSH-2.0-GlacierShield_1.0\r\n"u8.ToArray();
            await stream.WriteAsync(clientIdent, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);

            // 3. Read one binary SSH packet and enforce packet_length bounds BEFORE allocating payload.
            byte[] lenBuf = new byte[4];
            await ReadExactAsync(stream, lenBuf, ct).ConfigureAwait(false);
            uint packetLength = BinaryPrimitives.ReadUInt32BigEndian(lenBuf);

            if (packetLength < MinKexInitPacketLength || packetLength > MaxKexInitPacketLength)
            {
                throw new InvalidDataException($"Invalid SSH KEXINIT packet length {packetLength} (allowed [{MinKexInitPacketLength}, {MaxKexInitPacketLength}]).");
            }

            byte[] packet = new byte[packetLength];
            await ReadExactAsync(stream, packet, ct).ConfigureAwait(false);

            byte paddingLength = packet[0];
            if (paddingLength >= packetLength - 1)
            {
                throw new InvalidDataException($"Invalid SSH padding length {paddingLength} for packet length {packetLength}.");
            }

            int payloadLen = (int)packetLength - 1 - paddingLength;
            if (payloadLen < 17)
            {
                throw new InvalidDataException($"Truncated SSH_MSG_KEXINIT payload length {payloadLen} (< 17 bytes).");
            }

            ReadOnlySpan<byte> payload = packet.AsSpan(1, payloadLen);
            if (payload[0] != SshMsgKexInit)
            {
                throw new InvalidDataException($"Expected SSH_MSG_KEXINIT (20) but received message code {payload[0]}.");
            }

            // Skip message code (1B) + random cookie (16B) -> 10 RFC 4253 name-lists.
            int offset = 17;
            IReadOnlyList<string> kex = ReadNameList(payload, ref offset);
            IReadOnlyList<string> hostKeys = ReadNameList(payload, ref offset);
            IReadOnlyList<string> encC2S = ReadNameList(payload, ref offset);
            IReadOnlyList<string> encS2C = ReadNameList(payload, ref offset);
            IReadOnlyList<string> macC2S = ReadNameList(payload, ref offset);
            IReadOnlyList<string> macS2C = ReadNameList(payload, ref offset);
            _ = ReadNameList(payload, ref offset); // comp c2s
            _ = ReadNameList(payload, ref offset); // comp s2c
            _ = ReadNameList(payload, ref offset); // lang c2s
            _ = ReadNameList(payload, ref offset); // lang s2c

            var offeredHybrid = new List<string>();
            foreach (string alg in kex)
            {
                foreach (string hyb in HybridKexNames)
                {
                    if (alg.Equals(hyb, StringComparison.OrdinalIgnoreCase) && !offeredHybrid.Contains(alg))
                    {
                        offeredHybrid.Add(alg);
                    }
                }
            }

            var details = new SshProbeDetails(
                ServerBanner: safeBanner,
                KexAlgorithms: kex,
                ServerHostKeyAlgorithms: hostKeys,
                EncryptionAlgorithmsC2S: encC2S,
                EncryptionAlgorithmsS2C: encS2C,
                MacAlgorithmsC2S: macC2S,
                MacAlgorithmsS2C: macS2C,
                HybridPqcOffered: offeredHybrid.Count > 0,
                OfferedHybridKexAlgorithms: offeredHybrid);

            List<CryptoFinding> findings = AnalyzeSshProbe(target.RawTarget, details);
            IReadOnlyList<RecommendationItem> recs = RecommendationEngine.BuildForFindings(findings);

            return new ProbeReport(
                Protocol: ProbeProtocol.Ssh,
                Target: target.RawTarget,
                StartedAtUtc: startedAt,
                CompletedAtUtc: DateTimeOffset.UtcNow,
                Succeeded: true,
                ErrorMessage: null,
                TlsDetails: null,
                SshDetails: details,
                Findings: findings,
                Recommendations: recs);
        }
        catch (Exception ex)
        {
            (ProbeErrorKind errKind, string msg, string plainCause, string remediation) =
                ProbeNetworkHelper.ClassifyProbeException(ex, ProbeProtocol.Ssh, opts.Timeout, cancellationToken);

            return new ProbeReport(
                Protocol: ProbeProtocol.Ssh,
                Target: target.RawTarget,
                StartedAtUtc: startedAt,
                CompletedAtUtc: DateTimeOffset.UtcNow,
                Succeeded: false,
                ErrorMessage: msg,
                TlsDetails: null,
                SshDetails: null,
                Findings: Array.Empty<CryptoFinding>(),
                Recommendations: Array.Empty<RecommendationItem>(),
                ErrorKind: errKind,
                ErrorCausePlainEnglish: plainCause,
                ErrorRemediation: remediation);
        }
    }

    private static List<CryptoFinding> AnalyzeSshProbe(string endpoint, SshProbeDetails details)
    {
        var findings = new List<CryptoFinding>();
        string logicalLoc = $"ssh://{endpoint}";

        if (details.HybridPqcOffered)
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-SSH-HYBRID-PQC",
                Title: "SSH Endpoint Advertises Post-Quantum Hybrid Key Exchange",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: string.Join(", ", details.OfferedHybridKexAlgorithms),
                QuantumRisk: QuantumRisk.HybridPqc,
                Severity: CryptoSeverity.Info,
                Priority: MigrationPriority.Info,
                StandardsMapping: "NIST FIPS 203 / OpenSSH 9.9+",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: $"Protocol=SSH; Banner={details.ServerBanner}; HybridKex={string.Join(",", details.OfferedHybridKexAlgorithms)}",
                RecommendationId: string.Empty));
        }
        else
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-SSH-CLASSICAL-KEX",
                Title: "SSH Endpoint Offers Classical-Only Key Exchange (Vulnerable to SNDL)",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: details.KexAlgorithms.Count > 0 ? details.KexAlgorithms[0] : "Classical SSH KEX",
                QuantumRisk: QuantumRisk.QuantumVulnerable,
                Severity: CryptoSeverity.High,
                Priority: MigrationPriority.P1,
                StandardsMapping: "NIST FIPS 203 (mlkem768x25519-sha256) / OpenSSH 9.9+",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: $"Protocol=SSH; Banner={details.ServerBanner}; HybridKex=Absent",
                RecommendationId: "REC-P1-OPENSSH-HYBRID-KEX"));
        }

        if (ContainsAnyToken(details.KexAlgorithms, "group1-sha1", "group14-sha1", "group-exchange-sha1") ||
            ContainsAnyToken(details.ServerHostKeyAlgorithms, "ssh-dss", "ssh-rsa"))
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-SSH-WEAK-KEX-OR-SIG",
                Title: "SSH Endpoint Offers Legacy SHA-1 KEX or ssh-rsa/ssh-dss Host Key Algorithms",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: "SSH Legacy SHA-1 / ssh-rsa / ssh-dss",
                QuantumRisk: QuantumRisk.BrokenClassical,
                Severity: CryptoSeverity.Critical,
                Priority: MigrationPriority.P0,
                StandardsMapping: "RFC 8332 / NIST SP 800-131A Rev. 2",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: "Protocol=SSH; LegacySha1OrDss=Offered",
                RecommendationId: "REC-P0-PRIVATE-KEY-HYGIENE"));
        }

        if (ContainsAnyToken(details.EncryptionAlgorithmsC2S, "-cbc", "3des", "arcfour") ||
            ContainsAnyToken(details.EncryptionAlgorithmsS2C, "-cbc", "3des", "arcfour") ||
            ContainsAnyToken(details.MacAlgorithmsC2S, "hmac-sha1", "hmac-md5", "umac-64") ||
            ContainsAnyToken(details.MacAlgorithmsS2C, "hmac-sha1", "hmac-md5", "umac-64"))
        {
            findings.Add(new CryptoFinding(
                RuleId: "SHIELD-PROBE-SSH-WEAK-CIPHER-MAC",
                Title: "SSH Endpoint Offers Legacy CBC/3DES Ciphers or SHA-1/MD5/UMAC-64 MACs",
                AssetKind: CryptoAssetKind.ProtocolEndpoint,
                Algorithm: "SSH Legacy Cipher/MAC",
                QuantumRisk: QuantumRisk.BrokenClassical,
                Severity: CryptoSeverity.High,
                Priority: MigrationPriority.P0,
                StandardsMapping: "NIST SP 800-131A Rev. 2 / OpenSSH",
                TargetPathOrEndpoint: endpoint,
                LineNumber: null,
                LogicalLocation: logicalLoc,
                CanonicalEvidence: "Protocol=SSH; WeakCipherOrMac=Offered",
                RecommendationId: "REC-P0-SSH-WEAK-CIPHER-MAC"));
        }

        return findings;
    }

    private static bool ContainsAnyToken(IReadOnlyList<string> list, params string[] substrings)
    {
        foreach (string item in list)
        {
            foreach (string sub in substrings)
            {
                if (item.Contains(sub, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private static async Task<string> ReadSshIdentificationLineAsync(NetworkStream stream, CancellationToken ct)
    {
        byte[] single = new byte[1];
        byte[] lineBuf = new byte[MaxBannerLineBytes];
        int totalBytes = 0;

        for (int lineCount = 0; lineCount < MaxPreBannerLines + 1; lineCount++)
        {
            int len = 0;
            bool sawLf = false;

            while (len < MaxBannerLineBytes)
            {
                int n = await stream.ReadAsync(single.AsMemory(0, 1), ct).ConfigureAwait(false);
                if (n == 0)
                {
                    throw new EndOfStreamException("SSH peer closed connection before sending identification banner.");
                }

                totalBytes++;
                if (totalBytes > MaxPreBannerTotalBytes)
                {
                    throw new InvalidDataException($"SSH pre-banner exceeded {MaxPreBannerTotalBytes} byte cap.");
                }

                byte b = single[0];
                lineBuf[len++] = b;
                if (b == (byte)'\n')
                {
                    sawLf = true;
                    break;
                }
            }

            if (!sawLf)
            {
                throw new InvalidDataException($"SSH banner line exceeded {MaxBannerLineBytes} bytes.");
            }

            string line = Encoding.ASCII.GetString(lineBuf, 0, len).TrimEnd('\r', '\n');
            if (line.StartsWith("SSH-1.", StringComparison.Ordinal) &&
                !line.StartsWith("SSH-1.99-", StringComparison.Ordinal))
            {
                throw new InvalidDataException(
                    $"Peer advertised legacy SSH-1.x protocol ('{ShieldDeclarations.SanitizeUntrustedSingleLine(line, 64)}'), which is obsolete and lacks SSH-2.0 KEXINIT.");
            }
            if (line.StartsWith("SSH-", StringComparison.Ordinal))
            {
                return line;
            }
        }

        throw new InvalidDataException("Peer did not send an RFC 4253 SSH- identification line.");
    }

    private static IReadOnlyList<string> ReadNameList(ReadOnlySpan<byte> payload, ref int offset)
    {
        if (offset + 4 > payload.Length)
        {
            throw new InvalidDataException("Truncated SSH_MSG_KEXINIT name-list length.");
        }

        uint listLen = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(offset, 4));
        offset += 4;

        if (listLen > (uint)(payload.Length - offset))
        {
            throw new InvalidDataException($"SSH_MSG_KEXINIT name-list length {listLen} exceeds packet bounds.");
        }

        if (listLen == 0)
        {
            return Array.Empty<string>();
        }

        string rawList = Encoding.ASCII.GetString(payload.Slice(offset, (int)listLen));
        offset += (int)listLen;

        string[] parts = rawList.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var sanitized = new List<string>(parts.Length);
        foreach (string p in parts)
        {
            string clean = ShieldDeclarations.SanitizeUntrustedSingleLine(p, 96);
            if (!string.IsNullOrEmpty(clean))
            {
                sanitized.Add(clean);
            }
        }
        return sanitized;
    }

    private static async Task ReadExactAsync(Stream stream, Memory<byte> dest, CancellationToken ct)
    {
        int offset = 0;
        while (offset < dest.Length)
        {
            int n = await stream.ReadAsync(dest.Slice(offset), ct).ConfigureAwait(false);
            if (n == 0)
            {
                throw new EndOfStreamException("Unexpected EOF reading SSH probe packet.");
            }
            offset += n;
        }
    }
}
